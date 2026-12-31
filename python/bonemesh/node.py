"""A BoneMesh v3 mesh node (protocol.md §3, §5) over TCP.

One authenticated, encrypted session per neighbour, each served by an async frame
reader. It routes -- distance-vector discovery over a 1 s heartbeat (probe/echo
for link latency, disco for route advertisement with poisoned reverse) -- relays
data toward a next hop with TTL, and delivers payloads addressed to itself,
deduping by message id. Wire-compatible with the Java, Go, Rust, JS, PHP and
Elixir implementations.

Built on ``asyncio``, which is the closest structural match to the JS reference:
a single event loop means there is no shared-state race to guard (contrast the
Java node's synchronized routing tables), because each link's seal/open runs to
completion without interleaving.
"""

from __future__ import annotations

import asyncio
import base64
import errno
import ipaddress
import json
import os
import socket
import sys
import time

from bonemesh import message
from bonemesh.chunk import Reassembler, split
from bonemesh.frame import HANDSHAKE_CAP, TRANSPORT_CAP, classify, encode
from bonemesh.handshake import Handshake
from bonemesh.routing import Dedup, Table
from bonemesh.transport import Transport, TransportError
from bonemesh.tunables import load_tunables

DEDUP_WINDOW = 4096
HEARTBEAT_S = 1.0
# How long a deliberate close waits for queued frames to reach a peer that has
# stopped reading (the same 5000 ms the JS port's closeAfterFlush uses, D23/D26).
FLUSH_DEADLINE_S = 5.0
RETRY_QUEUE_MAX = 64

# Socket behavior, protocol.md §3.1. Every value is set explicitly rather than
# inherited from asyncio or the kernel, because those defaults differ by runtime
# and a peer must not be able to tell the ports apart by them.
#
# The listen backlog requested. The kernel caps it at its own maximum, so every
# port ends with the same queue the host allows.
LISTEN_BACKLOG = 65535
# One deadline for a whole dial: resolution and every address attempt share it.
DIAL_DEADLINE_S = 5.0
# The wildcard bound when Config.listen_host is unset, and the IPv4 wildcard it
# falls back to on a host with no IPv6.
DEFAULT_LISTEN_HOST = "::"
FALLBACK_LISTEN_HOST = "0.0.0.0"
# The errors that mean "this host has no IPv6", and so permit the fallback.
# Exactly the three §3.1 names. EPROTONOSUPPORT is what FreeBSD's socreate()
# returns for socket(AF_INET6) inside a jail that has no IPv6
# (prison_check_af): without it a default node cannot start on such a host.
NO_IPV6_ERRNOS = frozenset({errno.EAFNOSUPPORT, errno.EADDRNOTAVAIL, errno.EPROTONOSUPPORT})


def _now() -> int:
    """Unix seconds -- certificate validity."""
    return int(time.time())


def _now_ms() -> int:
    """Unix milliseconds -- probes, heartbeats and every tunable."""
    return int(time.time() * 1000)


def _th_prefix(session) -> str:
    """The first 16 hex chars of a session's transcript hash.

    A compact session label for the harness's ``--sessions`` dump; both ends of a
    session agree on it. The key log carries the full hash, not this prefix.
    """
    return session.h.hex()[:16] if session is not None and session.h else ""


class FrameError(Exception):
    """A frame was rejected at the framing layer (protocol.md §2)."""


class Config:
    """Everything a node needs to prove who it is, and where it listens.

    ``listen_host`` is the address the listener binds (protocol.md §3.1). Unset
    (None) means ``::`` dual-stack, falling back to ``0.0.0.0`` only on a host
    with no IPv6; an address set here is bound as given or the start fails.
    It must be a literal IP address: a name is refused, never resolved. The
    empty string means unset.
    """

    __slots__ = ("label", "mesh", "root_public", "cert", "id_private", "listen_host")

    def __init__(self, label: str, mesh: str, root_public: bytes, cert: dict,
                 id_private: bytes, *, listen_host: str | None = None) -> None:
        self.label = label
        self.mesh = mesh
        self.root_public = root_public
        self.cert = cert
        self.id_private = id_private
        self.listen_host = listen_host


def _tune_stream(sock) -> None:
    """TCP_NODELAY on, SO_KEEPALIVE off: every accepted and dialed socket (§3.1).

    Both are set here so neither rests on a runtime's choice -- and asyncio
    would not set TCP_NODELAY on these sockets anyway: its own call requires
    ``sock.proto == IPPROTO_TCP``, and a socket made with proto 0 (every one
    here, and every one accepted from them) reports 0. Frames are whole lines written at once, so Nagle only delays them;
    liveness is the protocol's own probe (§7), not a kernel keepalive.
    """
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 0)


def _literal(host: str):
    """The address family of an IP literal, or None for a name."""
    try:
        return socket.AF_INET6 if ipaddress.ip_address(host).version == 6 else socket.AF_INET
    except ValueError:
        return None


def _listen_address(host: str):
    """A listen host per protocol.md §3.1: a literal IPv4 or IPv6 address, never
    a name, with no zone and not IPv4-mapped. ``ipaddress`` already refuses
    brackets, spaces, shorthand IPv4 (127.1) and leading zeros. Raises
    ValueError for anything else."""
    try:
        a = ipaddress.ip_address(host)
    except ValueError:
        a = None
    if a is None or (a.version == 6 and (a.scope_id is not None or a.ipv4_mapped is not None)):
        raise ValueError(f"listen host {host!r} is not a literal IP address "
                         "(protocol.md 3.1: a listen host is never resolved)")
    return a


def _bind_listener(host: str, port: int, new_socket=socket.socket) -> socket.socket:
    """One listening socket on ``host``: SO_REUSEADDR before bind, IPV6_V6ONLY
    cleared on any IPv6 socket, LISTEN_BACKLOG requested.

    ``host`` is a literal (``_listen_address``); it is never resolved.
    ``new_socket`` is a seam for the suite: it lets a test hand in a socket
    that already has a platform's other defaults (FreeBSD's v6only=1), to prove
    they are overridden rather than relied on.
    """
    family = socket.AF_INET6 if _listen_address(host).version == 6 else socket.AF_INET
    addr = (host, port)
    sock = new_socket(family, socket.SOCK_STREAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if family == socket.AF_INET6:
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        sock.bind(addr)
        sock.listen(LISTEN_BACKLOG)
        sock.setblocking(False)
    except BaseException:
        sock.close()
        raise
    return sock


def _listener(listen_host: str | None, port: int, bind=_bind_listener) -> socket.socket:
    """The §3.1 listen-address decision. ``bind`` is a seam for the suite.

    Unset binds ``::``; only if that fails because the host has no IPv6 does it
    bind ``0.0.0.0``. A host the caller set never falls back, and no other
    failure (a port in use, say) is mistaken for a missing IPv6.
    """
    if listen_host:  # the empty string means unset, as in every port
        _listen_address(listen_host)  # refused before any socket is made
        return bind(listen_host, port)
    try:
        return bind(DEFAULT_LISTEN_HOST, port)
    except OSError as e:
        if e.errno not in NO_IPV6_ERRNOS:
            raise
    return bind(FALLBACK_LISTEN_HOST, port)


def _dial_order(addrs: list) -> list:
    """The §3.1 dial order of (family, sockaddr) pairs, computed from the set
    alone: duplicates removed, IPv6 first, then IPv4, each group ascending by
    address bytes. The resolver's own order is not used (it follows host
    policy, and not every runtime can obtain it), so every port dials alike.
    Addresses differing only in IPv6 scope keep their relative order (the sort
    is stable)."""
    distinct = list(dict.fromkeys((fam, addr) for fam, addr in addrs))

    def key(pair):
        ip = ipaddress.ip_address(pair[1][0])
        return (ip.version == 4, ip.packed)

    return sorted(distinct, key=key)


def _literal_sockaddr(family, host: str, port: int) -> tuple:
    """The sockaddr tuple for dialing an IP literal, built without a lookup.

    An IPv6 one is always the full (host, port, flowinfo, scope_id) form. On
    Windows, asyncio's proactor loop hands the tuple to ConnectEx as is, and its
    address parser reads every 2-tuple as IPv4, so ("::1", port) failed there
    with WinError 10022 (found by the Windows run under Wine). A zone (%eth0 or
    %5) becomes the scope id, as the resolver would make it.
    """
    if family != socket.AF_INET6:
        return (host, port)
    addr, _, zone = host.partition("%")
    scope = 0
    if zone:
        scope = int(zone) if zone.isdigit() else socket.if_nametoindex(zone)
    return (addr, port, 0, scope)


async def _resolve(host: str, port: int) -> list:
    """(family, sockaddr) pairs for a dial, as the resolver gave them.

    A literal is used in place and never handed to the resolver (D29: dialled as
    that IP); a name goes through getaddrinfo.
    """
    family = _literal(host)
    if family is not None:
        return [(family, _literal_sockaddr(family, host, port))]
    infos = await asyncio.get_running_loop().getaddrinfo(host, port, type=socket.SOCK_STREAM)
    return [(fam, addr) for fam, _, _, _, addr in infos]


async def _attempt(family, addr) -> socket.socket:
    """One connect to one address, tuned before the SYN goes out."""
    sock = socket.socket(family, socket.SOCK_STREAM)
    try:
        sock.setblocking(False)
        _tune_stream(sock)
        await asyncio.get_running_loop().sock_connect(sock, addr)
    except BaseException:
        sock.close()
        raise
    return sock


async def _dial(host: str, port: int, *, deadline_s: float | None = None,
                resolve=None, attempt=None) -> socket.socket:
    """Connect to ``host`` per §3.1: resolve, then each address in the dial
    order (``_dial_order``), one at a time (no Happy Eyeballs), all under ONE
    deadline -- each
    attempt may use whatever of it remains; it is never divided between
    addresses. ``resolve`` and ``attempt`` are seams for the suite.

    Raises TimeoutError when the deadline passes, else the last attempt's error.
    The defaults are looked up at call time, so the suite can replace them on
    the module and observe Node.connect going through this function.
    """
    deadline_s = DIAL_DEADLINE_S if deadline_s is None else deadline_s
    resolve = resolve or _resolve
    attempt = attempt or _attempt
    loop = asyncio.get_running_loop()
    async with asyncio.timeout_at(loop.time() + deadline_s):
        addrs = _dial_order(await resolve(host, port))
        last: OSError | None = None
        for family, addr in addrs:
            try:
                return await attempt(family, addr)
            except OSError as e:
                last = e
        if last is None:
            raise OSError(f"{host}: no addresses to dial")
        raise last


class _Link:
    """One authenticated session with a neighbour."""

    __slots__ = ("reader", "writer", "transport", "initiator", "established_at",
                 "last_inbound", "last_data", "th", "rekey_hs", "rekey_mid",
                 "rekey_started_at", "rekey_session", "rekey_epoch", "pump")

    def __init__(self, reader, writer, transport, initiator, th) -> None:
        now = _now_ms()
        self.reader = reader
        self.writer = writer
        self.transport = transport
        # Whether this node dialled the connection (protocol.md §3 -- the
        # simultaneous-dial tiebreak needs to know who initiated each competing
        # session). last_inbound/last_data feed the liveness and idle checks;
        # probe/echo/disco never count as data activity.
        self.initiator = initiator
        self.established_at = now
        self.last_inbound = now
        self.last_data = now
        self.th = th
        self.rekey_hs = None
        self.rekey_mid = None
        self.rekey_started_at = 0
        self.rekey_session = None
        self.rekey_epoch = 0
        self.pump = None


async def _read_frame(reader: asyncio.StreamReader, cap: int) -> dict:
    """Read exactly one frame, raising FrameError on any framing fault."""
    try:
        line = await reader.readuntil(b"\n")
    except asyncio.LimitOverrunError as e:
        raise FrameError("oversize") from e
    except (asyncio.IncompleteReadError, ConnectionError, OSError) as e:
        raise FrameError("connection closed") from e
    obj, reason = classify(line, cap)
    if reason:
        raise FrameError(reason)
    return obj


class Node:
    def __init__(self, config: Config) -> None:
        self.cfg = config
        self.tun = load_tunables()
        self.links: dict[str, _Link] = {}
        self.listeners: list = []
        self.ack_listeners: list = []
        # F2: per-destination bounded queue of origin data messages awaiting retry.
        self.pending: dict[str, list] = {}
        self.server: asyncio.Server | None = None
        self.table = Table(config.label)
        self.dedup = Dedup(DEDUP_WINDOW)
        self.reassembler = Reassembler()
        self._hb_task: asyncio.Task | None = None
        self._tasks: set[asyncio.Task] = set()
        # Connections still inside the handshake, i.e. accepted but not yet a
        # registered link. server.close() stops accepting but does NOT close
        # already-accepted sockets, so without this a node killed mid-handshake
        # leaves the socket open until the peer's probe timeout notices.
        self._handshaking: set = set()

    # --- lifecycle ---------------------------------------------------------

    @classmethod
    async def start(cls, config: Config, port: int) -> "Node":
        node = cls(config)
        sock = _listener(config.listen_host, port)
        # backlog is passed again because asyncio's Server re-listens every socket
        # it is given, with its own default of 100, when it starts serving.
        try:
            node.server = await asyncio.start_server(
                node._respond, sock=sock, backlog=LISTEN_BACKLOG, limit=TRANSPORT_CAP * 2
            )
        except BaseException:
            sock.close()
            raise
        node._hb_task = node._spawn(node._heartbeat())
        return node

    def port(self) -> int:
        return self.server.sockets[0].getsockname()[1]

    def kill(self) -> None:
        # Say goodbye before closing (protocol.md section 8, reason "shutdown"), so a
        # peer learns the close was deliberate instead of waiting out its probe
        # timeout. Best-effort: a link already broken simply cannot be told.
        for peer in list(self.links):
            try:
                self._send_to_link(peer, message.bye("shutdown"))
            except Exception:
                pass  # the link is going away regardless
        if self._hb_task:
            self._hb_task.cancel()
        for t in list(self._tasks):
            t.cancel()
        if self.server:
            self.server.close()
        for writer in list(self._handshaking):
            try:
                writer.close()
            except Exception:
                pass
        self._handshaking.clear()
        for link in list(self.links.values()):
            self._close(link)
        self.links.clear()

    def _spawn(self, coro) -> asyncio.Task:
        t = asyncio.ensure_future(coro)
        self._tasks.add(t)
        t.add_done_callback(self._tasks.discard)
        return t

    @staticmethod
    def _close(link: _Link) -> None:
        """Close a link after delivering what is already queued -- a bye, most often.

        `writer.close()` flushes the transport's buffer before closing, but with
        no limit: a peer that never reads could hold the socket open indefinitely.
        So it is aborted after FLUSH_DEADLINE_S, the bound every port's close now
        has (the JS port's closeAfterFlush since D23, the rest since D26).
        """
        try:
            link.writer.close()
            asyncio.get_running_loop().call_later(FLUSH_DEADLINE_S, link.writer.transport.abort)
        except Exception:
            pass

    # --- heartbeat ---------------------------------------------------------

    async def _heartbeat(self) -> None:
        """1 s maintenance: probe and advertise on each link, or tear it down."""
        while True:
            await asyncio.sleep(HEARTBEAT_S)
            now = _now_ms()
            for label, link in list(self.links.items()):
                if self._sweep_link(now, label, link):
                    self._maybe_rekey(link, now)
            self._drain_retries(now)

    # Internal, by the leading underscore: these are test seams for driving one
    # heartbeat step deterministically, not API a caller should reach for. They were
    # public, which under decision #23 is surface the protocol does not denote --
    # the Java port has had the same methods package-private all along.
    def _sweep_link(self, now: int, peer: str, link: _Link) -> bool:
        """Once-per-heartbeat maintenance for one link.

        Tears it down if it is probe-timeout dead (F3) or data-idle past the idle
        timeout (F4, disabled at ``idle_ms == 0``); otherwise sends a probe and a
        route advertisement. Returns whether the link survived.
        """
        if now - link.last_inbound > self.tun.probe_timeout_ms:
            self._deregister(peer, link)
            self._close(link)
            return False
        if self.tun.idle_ms > 0 and now - link.last_data > self.tun.idle_ms:
            self._send_to_link(peer, message.bye("idle"))
            self._deregister(peer, link)
            self._close(link)
            return False
        self._send_to_link(peer, message.probe(now))
        self._send_to_link(peer, message.disco(self.table.advertise_to(peer)))
        return True

    def _maybe_rekey(self, link: _Link, now_millis: int) -> None:
        """F5: drive the initiator side of a periodic rekey.

        Abandons a stalled pre-swap handshake at the rekey timeout, keeping the
        old keys -- the safe degrade against a peer that ignores rekey. Otherwise,
        on the session initiator only, starts a fresh BMX once the frame count or
        session age crosses the threshold.
        """
        if link.rekey_hs is not None:
            if now_millis - link.rekey_started_at > self.tun.rekey_timeout_ms:
                link.rekey_hs = None
            return
        if link.rekey_session is not None:
            return  # initiator swapped send, awaiting phase 4
        if not link.initiator:
            return
        due = (link.transport.send_seq >= self.tun.rekey_frames
               or link.transport.receive_seq >= self.tun.rekey_frames
               or now_millis - link.established_at >= self.tun.rekey_ms)
        if not due:
            return
        hs = Handshake.initiator(self.cfg.mesh, self.cfg.root_public, _now(),
                                 self.cfg.cert, self.cfg.id_private)
        mid = message.new_mid()
        self._write_on(link, {"type": "rekey", "mid": mid, "phase": 1,
                              "body": base64.b64encode(hs.write_message1()).decode("ascii")})
        link.rekey_hs = hs
        link.rekey_mid = mid
        link.rekey_started_at = now_millis

    def _drain_retries(self, now: int) -> None:
        """F2: re-attempt due pending sends once per heartbeat.

        A landed message is dropped, a still-stuck one backs off (the delay
        doubles to the cap), and one past its lifetime is dropped and reported to
        the origin's ack listeners as a synthesized ``nak{reason:"expired"}`` --
        which never appears on the wire.
        """
        for dest, queue in list(self.pending.items()):
            keep = []
            for p in queue:
                if now < p["next_at"]:
                    keep.append(p)
                    continue
                nh = self.table.next_hop(p["inner"]["to"])
                # A retry is a caller's send too, so it waits while its link is
                # over the mark (D27) rather than adding to the backlog it is
                # waiting on.
                delivered = (self._send_to_link(nh, p["inner"])
                             if nh and not self._over_mark(nh) else False)
                if delivered:
                    continue
                if now - p["enqueued_at"] > self.tun.retry_max_ms:
                    self._emit_to_ack_listeners({
                        "type": "nak", "mid": p["inner"]["mid"], "hop": self.cfg.label,
                        "reason": "expired", "to": self.cfg.label, "from": self.cfg.label,
                        "ttl": message.DEFAULT_TTL,
                    })
                    continue
                p["delay"] = min(p["delay"] * 2, self.tun.retry_cap_ms)
                p["next_at"] = now + p["delay"]
                keep.append(p)
            if keep:
                self.pending[dest] = keep
            else:
                del self.pending[dest]

    def _enqueue_retry(self, inner: dict) -> None:
        """Queue one origin data message (a single segment) for retry, under the
        same all-or-nothing rule as ``_enqueue_retry_all``."""
        self._enqueue_retry_all(str(inner["to"]), [inner])

    def _enqueue_retry_all(self, to: str, segments: list) -> None:
        """Queue every segment of one message for retry, or none of them (D27).

        A message the queue cannot hold whole is refused at the door rather than
        kept in part, which the receiver could not tell from one still arriving;
        the bound (RETRY_QUEUE_MAX per destination) counts segments. A refusal
        is not silent: the origin's ack listeners get a synthesized
        ``nak{reason:"queue-full"}`` (never on the wire), as they get
        ``"expired"`` when a queued message runs out of lifetime. A no-op when
        retry is disabled (``retry_max_ms == 0``).
        """
        if self.tun.retry_max_ms <= 0 or not segments:
            return
        dest = to.lower()
        q = self.pending.get(dest, [])
        if len(q) + len(segments) > RETRY_QUEUE_MAX:
            self._emit_to_ack_listeners({
                "type": "nak", "mid": segments[0]["mid"], "hop": self.cfg.label,
                "reason": "queue-full", "to": self.cfg.label, "from": self.cfg.label,
                "ttl": message.DEFAULT_TTL,
            })
            return
        now = _now_ms()
        for inner in segments:
            q.append({"inner": inner, "enqueued_at": now,
                      "next_at": now + self.tun.retry_base_ms, "delay": self.tun.retry_base_ms})
        self.pending[dest] = q

    @staticmethod
    def _unwritten(link: _Link) -> int:
        """Bytes handed to this link and not yet written to its socket: what the
        send mark (BONEMESH_SEND_HWM_BYTES) is measured against. The asyncio
        transport's own buffer is that count."""
        return link.writer.transport.get_write_buffer_size()

    def _over_mark(self, label: str) -> bool:
        """Whether the link to ``label`` holds the send mark's worth of unwritten
        bytes (D27). No mark (0) and no link are both "not over"."""
        if self.tun.send_hwm_bytes <= 0:
            return False
        link = self.links.get(label.lower())
        return link is not None and self._unwritten(link) >= self.tun.send_hwm_bytes

    # --- public API --------------------------------------------------------

    def route_table(self) -> dict:
        """A snapshot of learned destinations to their next hop."""
        return self.table.route_table()

    def broadcast(self, payload) -> int:
        """Send an application payload to every reachable label except this node's own
        (protocol.md section 6).

        Targets are every peer with a live session plus every destination with a next
        hop, compared case-insensitively so one peer is never targeted twice. This is
        not a message type: each destination gets its own ordinary data send with its
        own message id, which dedup and ack correlation both require -- a shared id
        would have the first relay suppress every other copy, and an ack names only an
        id.

        Excluding this node's own label is the D5 fix, and so is including direct
        session peers: the v2 implementation iterated indirect routes only and could
        list itself among them.

        Returns how many destinations the message was handed to a next hop for.
        """
        targets = {label.lower() for label in self.links}
        targets |= {dest.lower() for dest in self.table.route_table()}
        # Defence in depth, and honestly labelled: learn_route's first guard already
        # makes a route to ourselves impossible, and a session peer's label comes from
        # its certificate, so this line's condition cannot be reached from either
        # source. Kept because D5 was exactly this bug and the guard it duplicates
        # lives in another module -- but no broadcast test can distinguish it. What
        # pins D5 is test_no_route_is_ever_installed_to_ourselves, which IS
        # mutation-caught.
        targets.discard(self.cfg.label.lower())
        return sum(1 for to in sorted(targets) if self.send(to, payload))

    def on_message(self, cb) -> None:
        """Register a callback invoked with each delivered application payload."""
        self.listeners.append(cb)

    def on_ack(self, cb) -> None:
        """Register a callback invoked with each ack/nak addressed to this node."""
        self.ack_listeners.append(cb)

    def session_info(self) -> dict:
        """Per-neighbour rekey epoch and transcript-hash label.

        The observability the interop harness dumps via ``--sessions``; both ends
        of a session agree on ``th``.
        """
        return {peer: {"epoch": link.rekey_epoch, "th": link.th}
                for peer, link in self.links.items()}

    async def connect(self, host: str, port: int) -> str:
        """Dial a peer and complete the BMX handshake. Returns its label."""
        sock = await _dial(host, port)
        try:
            reader, writer = await asyncio.open_connection(sock=sock, limit=TRANSPORT_CAP * 2)
        except BaseException:
            sock.close()
            raise
        # A dial that fails anywhere past this point must close the socket before
        # it propagates. Without this a rejected handshake leaks a file
        # descriptor per attempt -- and tier 9's nemesis churn dials with a
        # foreign-root certificate over and over, so the leak would be unbounded.
        try:
            hs = Handshake.initiator(self.cfg.mesh, self.cfg.root_public, _now(),
                                     self.cfg.cert, self.cfg.id_private)
            writer.write(hs.write_message1())
            await writer.drain()
            m2 = await _read_frame(reader, HANDSHAKE_CAP)
            writer.write(hs.read_message2_write_message3(m2))
            await writer.drain()
        except BaseException:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
            raise
        peer = hs.session.peer_cert["label"]
        if self._register(peer, reader, writer, hs.session, True):
            self._write_keylog(0, True, hs.session)
        return peer

    def send(self, to: str, payload) -> bool:
        """Route an application payload. True if handed to a next hop.

        With retry disabled (``BONEMESH_RETRY_MAX_MS=0``) there is no queue, so
        False is the whole answer: no nak and no later delivery follow it --
        neither "queue-full" nor "expired" is ever synthesized for it."""
        return self.send_mid(to, payload)[1]

    def send_mid(self, to: str, payload) -> tuple[str, bool]:
        """Send, also returning the message id so a caller can correlate the
        ack/nak delivered to ``on_ack`` (protocol.md §7). The flag is ``send``'s
        answer, and with retry disabled it is the only one (see ``send``)."""
        return self._send_with_ttl(to, payload, message.DEFAULT_TTL)

    def _send_with_ttl(self, to: str, payload, ttl: int) -> tuple[str, bool]:
        """send_mid with an explicit initial TTL, so a test can force a relay to
        exhaust the hop limit and emit a NAK."""
        mid = message.new_mid()
        try:
            segments = split(mid, self.cfg.label, to, ttl, payload)
        except ValueError:
            # Over a §0 bound, so no conforming destination would reassemble it.
            # §6.1 requires the caller be told locally instead of the mesh carrying
            # a message that cannot arrive.
            return mid, False
        nh = self.table.next_hop(to)
        # The send mark (D27, protocol.md §7) is decided once per MESSAGE, before
        # any segment goes: while the next hop's link holds the mark's worth of
        # unwritten bytes, none of the message goes to it -- the whole message
        # waits in the retry queue instead (or nothing does, if the queue cannot
        # hold all of it) and the result is False. A send never waits, and a
        # message is never split across the mark: below it the whole message
        # goes, so a link runs over the mark by at most one message.
        if not nh or self._over_mark(nh):
            self._enqueue_retry_all(to, segments)  # F2: retry when a route or link appears
            return mid, False
        # A link that dies part-way through still takes the rest as one unit:
        # every segment that did not go is queued together, or none is (D27).
        failed = [msg for msg in segments if not self._send_to_link(nh, msg)]
        if failed:
            self._enqueue_retry_all(to, failed)
            return mid, False
        return mid, True

    # --- wire --------------------------------------------------------------

    def _write_on(self, link: _Link, inner: dict) -> None:
        """Seal and write directly on a link.

        Rekey uses this so seal-then-swap is one step with nothing interleaved.
        """
        if inner.get("type") == "data":
            link.last_data = _now_ms()
        link.writer.write(encode(link.transport.seal(inner)))

    def _send_to_link(self, label: str, inner: dict) -> bool:
        link = self.links.get(label.lower())
        if link is None:
            return False
        if inner.get("type") == "data":
            link.last_data = _now_ms()
        try:
            link.writer.write(encode(link.transport.seal(inner)))
            return True
        except Exception:
            return False

    async def _respond(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        hs = Handshake.responder(self.cfg.mesh, self.cfg.root_public, _now(),
                                 self.cfg.cert, self.cfg.id_private)
        self._handshaking.add(writer)
        try:
            _tune_stream(writer.get_extra_info("socket"))
            m1 = await _read_frame(reader, HANDSHAKE_CAP)
            writer.write(hs.read_message1_write_message2(m1))
            await writer.drain()
            m3 = await _read_frame(reader, HANDSHAKE_CAP)
            hs.read_message3(m3)
        except Exception:
            # Any handshake fault closes the connection with no reply and no
            # partial state (protocol.md §2). Deliberately broad: a malformed
            # peer must never take the listener down, which is what tier 5 and
            # tier 7 exist to prove.
            try:
                writer.close()
            except Exception:
                pass
            return
        finally:
            self._handshaking.discard(writer)
        peer = hs.session.peer_cert["label"]
        if self._register(peer, reader, writer, hs.session, False):
            self._write_keylog(0, False, hs.session)

    def _register(self, peer: str, reader, writer, session, initiator: bool) -> bool:
        transport = Transport(session.send_key, session.receive_key)
        link = _Link(reader, writer, transport, initiator, _th_prefix(session))
        k = peer.lower()
        prev = self.links.get(k)
        # F1 simultaneous-dial tiebreak (protocol.md §3): if an existing link was
        # initiated by the opposite side this is a genuine dial collision -- both
        # ends deterministically keep the session initiated by the lower-labelled
        # node, so the pair converges on one session. Same-initiator is a
        # reconnect (last writer wins).
        if prev is not None and prev.initiator != initiator:
            self_wins = self.cfg.label.lower() < peer.lower()
            if initiator != self_wins:
                self._close(link)  # this new link lost; keep the existing one
                return False
        self.links[k] = link
        if prev is not None and prev is not link:
            # Displaced an existing link (reconnect, or a collision the new link
            # won): close it. Its deregister is identity-guarded, so its death
            # cannot withdraw this new link's routes.
            self._close(prev)
        self.table.observe_neighbor(peer, 1)  # optimistic seed so it is routable
        link.pump = self._spawn(self._pump(peer, link))
        return True

    async def _pump(self, peer: str, link: _Link) -> None:
        """Read transport carriers for one link until it closes."""
        try:
            while True:
                try:
                    line = await link.reader.readuntil(b"\n")
                except (asyncio.LimitOverrunError, asyncio.IncompleteReadError,
                        ConnectionError, OSError):
                    return
                obj, reason = classify(line, TRANSPORT_CAP)
                if reason is not None:
                    # A framing fault closes the connection with no partial
                    # recovery (protocol.md §2), announced so the peer learns why
                    # (protocol.md §8, reason "protocol-error").
                    self._protocol_error(link)
                    return
                try:
                    inner = link.transport.open(obj)
                except TransportError:
                    # An AEAD or ordering fault tears the session down
                    # (protocol.md §4): receive_seq advances only on a successful
                    # open, so continuing here would leave this end expecting a
                    # seq the peer will never send again -- a link that is up and
                    # can never deliver (D20). Announce it and let the node
                    # re-dial into a fresh session.
                    self._protocol_error(link)
                    return
                link.last_inbound = _now_ms()
                if inner.get("type") == "data":
                    link.last_data = _now_ms()
                if inner.get("type") == "bye":
                    return  # peer is closing gracefully
                self._handle_inner(peer, link, inner)
        except asyncio.CancelledError:
            raise
        finally:
            self._deregister(peer, link)
            self._close(link)

    def _protocol_error(self, link: _Link) -> None:
        """Tell the peer why this session is closing (protocol.md §8).

        Send keys and counters are per-direction, so a receive-side fault leaves
        this end perfectly able to seal one last frame. It writes to the faulting
        link directly rather than looking the peer up: a reconnect may already
        have made a different link current, and announcing this link's fault on
        that one would be a lie sealed with the wrong keys. Best effort — the
        socket may already be gone, and the close happens either way.
        """
        try:
            link.writer.write(encode(link.transport.seal(message.bye("protocol-error"))))
        except Exception:
            pass

    def _deregister(self, peer: str, link: _Link) -> None:
        """Withdraw a dropped link's routes, but only if it is still current.

        A reconnect may have replaced it, and the stale link's death must not
        withdraw the live link's routes.
        """
        k = peer.lower()
        if self.links.get(k) is link:
            del self.links[k]
            self.table.remove_neighbor(peer)

    # --- inner-message dispatch -------------------------------------------

    def _handle_inner(self, peer: str, link: _Link, msg: dict) -> None:
        t = msg.get("type")
        if t == "probe":
            self._send_to_link(peer, message.echo(msg.get("token")))
        elif t == "echo":
            token = msg.get("token")
            if isinstance(token, int) and not isinstance(token, bool):
                self.table.observe_neighbor(peer, max(0, _now_ms() - token))
        elif t == "disco":
            routes = msg.get("routes")
            if isinstance(routes, dict):
                for dest, cost in routes.items():
                    if isinstance(cost, (int, float)) and not isinstance(cost, bool):
                        self.table.learn_route(dest, peer, cost)
        elif t == "data":
            self._handle_data(msg)
        elif t == "ack":
            self._handle_control(msg, "a:")
        elif t == "nak":
            self._handle_control(msg, "n:")
        elif t == "rekey":
            self._handle_rekey(link, msg)
        # Unknown inner types are ignored (protocol.md §8).

    def _handle_rekey(self, link: _Link, msg: dict) -> None:
        """F5: advance the tunneled-BMX rekey state machine for one link.

        The BMX messages ride inside transport frames, so they arrive through the
        normal reader with no raw-stream race; each side swaps its send key
        immediately after sealing its last old-key frame and its receive key
        immediately after opening the peer's (protocol.md §5 / security.md §6).
        """
        def decode_frame(b64: str) -> dict:
            return json.loads(base64.b64decode(b64).decode("utf-8"))

        phase = msg.get("phase")
        if phase == 1:  # responder: accept the fresh bmx1, reply bmx2
            hs = Handshake.responder(self.cfg.mesh, self.cfg.root_public, _now(),
                                     self.cfg.cert, self.cfg.id_private)
            try:
                m2 = hs.read_message1_write_message2(decode_frame(msg["body"]))
            except Exception:
                return
            link.rekey_hs = hs
            link.rekey_mid = msg.get("mid")
            link.rekey_started_at = _now_ms()
            self._write_on(link, {"type": "rekey", "mid": msg.get("mid"), "phase": 2,
                                  "body": base64.b64encode(m2).decode("ascii")})
        elif phase == 2:  # initiator: finish with bmx3, then swap its send key
            if link.rekey_hs is None:
                return
            try:
                m3 = link.rekey_hs.read_message2_write_message3(decode_frame(msg["body"]))
            except Exception:
                link.rekey_hs = None
                return
            sess = link.rekey_hs.session
            self._write_on(link, {"type": "rekey", "mid": msg.get("mid"), "phase": 3,
                                  "body": base64.b64encode(m3).decode("ascii")})
            link.transport.swap_send(sess.send_key)  # last old-key frame sent above
            link.rekey_session = sess
            link.rekey_hs = None
        elif phase == 3:  # responder: verify bmx3, swap receive, phase 4, swap send
            if link.rekey_hs is None:
                return
            try:
                link.rekey_hs.read_message3(decode_frame(msg["body"]))
            except Exception:
                link.rekey_hs = None
                return
            sess = link.rekey_hs.session
            link.transport.swap_receive(sess.receive_key)  # phase 3 was the last old inbound
            self._write_on(link, {"type": "rekey", "mid": msg.get("mid"), "phase": 4})
            link.transport.swap_send(sess.send_key)
            link.rekey_hs = None
            link.rekey_epoch += 1
            link.th = _th_prefix(sess)
            self._write_keylog(link.rekey_epoch, link.initiator, sess)
        elif phase == 4:  # initiator: swap receive; rekey complete
            if link.rekey_session is None:
                return
            rs = link.rekey_session
            link.transport.swap_receive(rs.receive_key)
            link.rekey_session = None
            link.rekey_epoch += 1
            link.th = _th_prefix(rs)
            self._write_keylog(link.rekey_epoch, link.initiator, rs)

    def _handle_data(self, msg: dict) -> None:
        chunk = msg.get("chunk")
        chunk_idx = -1
        if isinstance(chunk, dict) and isinstance(chunk.get("i"), int):
            chunk_idx = chunk["i"]
        if self.dedup.saw_before(f"d:{msg.get('mid')}:{chunk_idx}"):
            return
        frm = str(msg.get("from") or "")
        me = self.cfg.label.lower()
        if str(msg.get("to") or "").lower() == me:
            whole = self.reassembler.offer(msg, _now_ms())
            if whole is Reassembler.INCOMPLETE:
                return  # still incomplete, or refused by a §0 bound
            for cb in self.listeners:
                try:
                    cb(whole)
                except Exception:
                    pass  # a listener's errors are its own
            # F6: acknowledge receipt back toward the origin -- once, when the whole
            # message is reassembled, never per segment (§6.1, Ack).
            if frm and frm.lower() != me:
                self._route_control(
                    message.ack_to(msg.get("mid"), self.cfg.label, frm, message.DEFAULT_TTL))
            return
        ttl = msg.get("ttl")
        ttl = (ttl if isinstance(ttl, int) and not isinstance(ttl, bool) else 0) - 1
        if ttl <= 0:
            # F6/D4: the relay that dropped it names itself as the failing hop.
            self._emit_nak(msg.get("mid"), frm, "ttl")
            return
        nh = self.table.next_hop(str(msg.get("to") or ""))
        if not nh:
            self._emit_nak(msg.get("mid"), frm, "no-route")
            return
        onward = dict(msg)
        onward["ttl"] = ttl
        if self._over_mark(nh):
            # Relayed data is held to the same send mark as the origin's (D27):
            # without it the bound held at the sender and not one hop on. The
            # segment is dropped here and the origin told which onward link is
            # backed up; the receiver sweeps the partial (chunk timeout).
            self._emit_nak_hop(msg.get("mid"), frm, nh, "congested")
            return
        if not self._send_to_link(nh, onward):
            # The next-hop link died between routing and writing; name it so the
            # origin learns which hop broke (F2/D4).
            self._emit_nak_hop(msg.get("mid"), frm, nh, "link-dead")

    def _handle_control(self, msg: dict, prefix: str) -> None:
        """Relay or deliver an ack/nak, routed back toward the origin like data.

        A type-prefixed dedup key keeps a relayed ack from colliding with the data
        it answers (same mid). ack/nak are never themselves ack'd or nak'd.
        """
        if self.dedup.saw_before(f"{prefix}{msg.get('mid')}"):
            return
        if str(msg.get("to") or "").lower() == self.cfg.label.lower():
            self._emit_to_ack_listeners(msg)
            return
        ttl = msg.get("ttl")
        ttl = (ttl if isinstance(ttl, int) and not isinstance(ttl, bool) else 0) - 1
        if ttl <= 0:
            return  # drop silently; no nak-of-nak
        nh = self.table.next_hop(str(msg.get("to") or ""))
        if not nh:
            return
        onward = dict(msg)
        onward["ttl"] = ttl
        self._send_to_link(nh, onward)

    def _emit_to_ack_listeners(self, msg: dict) -> None:
        for cb in self.ack_listeners:
            try:
                cb(msg)
            except Exception:
                pass  # a listener's errors are its own

    def _emit_nak(self, mid, origin: str, reason: str) -> None:
        """Send a NAK back toward the origin naming this node as the failing hop."""
        self._emit_nak_hop(mid, origin, self.cfg.label, reason)

    def _emit_nak_hop(self, mid, origin: str, hop: str, reason: str) -> None:
        """Send a NAK naming an explicit failing hop.

        This node for a local drop, the next-hop label for a dead onward link.
        Best-effort: dropped if it cannot be routed, with no recursion.
        """
        if not origin or origin.lower() == self.cfg.label.lower():
            return
        self._route_control(
            message.nak(mid, self.cfg.label, origin, hop, reason, message.DEFAULT_TTL))

    def _route_control(self, msg: dict) -> None:
        """Send a freshly built ack/nak toward its destination.

        Dropped silently when there is no route, so a control message never
        produces a control-of-control.
        """
        nh = self.table.next_hop(str(msg.get("to") or ""))
        if not nh:
            return
        self._send_to_link(nh, msg)

    # --- key log -----------------------------------------------------------

    def _write_keylog(self, epoch: int, initiator: bool, session) -> None:
        """Append this session's directional transport keys to BONEMESH_KEYLOG.

        The pinned cross-language format (security.md §8)::

            BMX3_I2R_TRAFFIC_<epoch> <hex transcript-hash> <hex key>
            BMX3_R2I_TRAFFIC_<epoch> <hex transcript-hash> <hex key>

        A no-op unless the variable is set, and a loud warning on the first write
        because it defeats forward secrecy for anyone holding the file. The
        role-relative send/receive keys are mapped onto the absolute I2R/R2I
        directions so one inspector reads a log written by either end.
        """
        path = self.tun.keylog_path
        if not path or session is None:
            return
        i2r, r2i = session.send_key, session.receive_key
        if not initiator:
            i2r, r2i = session.receive_key, session.send_key
        th = session.h.hex()
        record = "".join(
            f"BMX3_{direction}_TRAFFIC_{epoch} {th} {key.hex()}\n"
            for direction, key in (("I2R", i2r), ("R2I", r2i))
        ).encode("ascii")
        # The file holds session keys, so a node that creates it makes it its
        # owner's alone (security.md section 8): mode 0600, which open() in text
        # mode cannot ask for. One write per record, so a record is never torn.
        # On Windows the mode only decides the read-only attribute.
        try:
            fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
            try:
                os.write(fd, record)
            finally:
                os.close(fd)
        except OSError:
            return
        # security.md section 8 says a node with the hook on warns "on every
        # session". This port warned once per node lifetime, so a long-lived node
        # that opened fifty sessions with the key log on said so once -- and the
        # warning exists precisely because every session it covers has had its
        # forward secrecy defeated. The other six warn per session.
        if epoch == 0:
            print(
                f"WARNING: BONEMESH_KEYLOG is on; transport keys written to {path}"
                " — forward secrecy is defeated for anyone holding that file",
                file=sys.stderr,
            )
