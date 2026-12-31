"""protocol.md §3.1, asserted for this port against real sockets where it can be.

Every option is read back from the kernel with getsockopt rather than trusted
from the code that set it. Where a claim needs IPv6 and the host has none (the
FreeBSD jail this suite is developed in returns EPROTONOSUPPORT for any
AF_INET6 socket), that test is skipped with the reason, and the host-without-IPv6
side is asserted instead; the reaper guest, which has IPv6, runs the other side.

What this does NOT prove:
- That asyncio does not change an option after these reads. They are taken on
  live sockets after the handshake, which is as late as the suite can look.
- That SO_KEEPALIVE needs clearing: the kernel default is already off, so
  deleting that one call changes no result here; a wrong value is what fails.
  (TCP_NODELAY is different: asyncio skips its own call for a proto-0 socket,
  so deleting ours does fail these tests.)
- The listen backlog on a platform other than FreeBSD and Linux, which have no
  readback this suite uses; the interop tier is the only other witness.
"""

from __future__ import annotations

import asyncio
import errno
import importlib.util
import json
import base64
import pathlib
import socket
import struct
import subprocess
import sys
import time

import pytest

from bonemesh import node as nodemod
from bonemesh.node import Config, Node
from tests.conftest import until


def _host_has_ipv6() -> bool:
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as s:
            s.bind(("::1", 0))
        return True
    except OSError:
        return False


HAS_IPV6 = _host_has_ipv6()
needs_ipv6 = pytest.mark.skipif(
    not HAS_IPV6, reason="host has no IPv6 (cannot bind ::1); asserted on an IPv6 host")


def _listening(node: Node) -> socket.socket:
    socks = node.server.sockets
    assert len(socks) == 1, f"expected one listening socket, got {socks}"
    return socks[0]


def _with(cfg: Config, listen_host: str) -> Config:
    return Config(cfg.label, cfg.mesh, cfg.root_public, cfg.cert, cfg.id_private,
                  listen_host=listen_host)


def _refused(host: str, port: int) -> bool:
    try:
        with socket.create_connection((host, port), timeout=2):
            return False
    except ConnectionRefusedError:
        return True


# --- the listening socket ---------------------------------------------------


def test_listener_has_so_reuseaddr(run_async, spawn, issue):
    async def body():
        alpha = await spawn(issue("alpha"))
        # BSD returns the option's bit, not 1, so "on" is nonzero.
        assert _listening(alpha).getsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR) != 0

    run_async(body())


def test_a_restarted_node_binds_its_port_through_time_wait(run_async, spawn, issue):
    """The behavior SO_REUSEADDR exists for, as a second oracle: the node closes
    an established link first (its side enters TIME_WAIT on its listening port),
    and a node started on that port at once must bind.

    Only Linux witnesses this: FreeBSD lets a bind through TIME_WAIT without
    SO_REUSEADDR, so there the readback above is the only oracle."""
    async def body():
        cfg = issue("alpha")
        alpha = await Node.start(cfg, 0)
        port = alpha.port()
        beta = await spawn(issue("beta"))
        assert await beta.connect("127.0.0.1", port) == "alpha"
        assert await until(lambda: "beta" in alpha.links)
        alpha.kill()
        assert await until(lambda: "alpha" not in beta.links), "beta never saw alpha close"
        await asyncio.sleep(0.2)
        again = await spawn(cfg, port)
        assert again.port() == port

    run_async(body())


@needs_ipv6
def test_default_listener_is_dual_stack_on_wildcard_v6(run_async, spawn, issue):
    async def body():
        alpha = await spawn(issue("alpha"))
        sock = _listening(alpha)
        assert sock.family == socket.AF_INET6
        assert sock.getsockname()[0] == "::"
        assert sock.getsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY) == 0
        # Behaviorally too: one listener answers both families.
        beta = await spawn(issue("beta"))
        gamma = await spawn(issue("gamma"))
        assert await beta.connect("127.0.0.1", alpha.port()) == "alpha"
        assert await gamma.connect("::1", alpha.port()) == "alpha"

    run_async(body())


@needs_ipv6
def test_v6only_is_cleared_even_where_the_platform_defaults_it_on():
    """FreeBSD's net.inet6.ip6.v6only defaults to 1; Linux's to 0. The socket is
    handed in already v6only=1, which is what FreeBSD gives, so this catches a
    listener that inherits the default on a Linux host too."""
    def freebsd_like(family, type_):
        s = socket.socket(family, type_)
        if family == socket.AF_INET6:
            s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        return s

    sock = nodemod._bind_listener("::", 0, new_socket=freebsd_like)
    try:
        assert sock.getsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY) == 0
        assert not _refused("127.0.0.1", sock.getsockname()[1]), \
            "an IPv4 dial was refused by the :: listener"
    finally:
        sock.close()


def test_listen_host_ipv4_binds_ipv4_only(run_async, spawn, issue):
    async def body():
        alpha = await spawn(_with(issue("alpha"), "127.0.0.1"))
        sock = _listening(alpha)
        assert sock.family == socket.AF_INET
        assert sock.getsockname()[0] == "127.0.0.1"

    run_async(body())


@needs_ipv6
def test_listen_host_ipv4_refuses_an_ipv6_dial(run_async, spawn, issue):
    async def body():
        alpha = await spawn(_with(issue("alpha"), "127.0.0.1"))
        assert _refused("::1", alpha.port()), "a ::1 dial reached a 127.0.0.1 listener"
        # Control: the same port is reachable over the family it was bound to.
        assert not _refused("127.0.0.1", alpha.port())

    run_async(body())


@pytest.mark.skipif(HAS_IPV6, reason="host has IPv6, so the fallback is not taken; "
                    "the decision is asserted through the seam below")
def test_a_host_without_ipv6_falls_back_to_the_ipv4_wildcard(run_async, spawn, issue):
    """The real fallback on a real IPv4-only host (a FreeBSD jail without ip6
    returns EPROTONOSUPPORT for socket(AF_INET6), not EAFNOSUPPORT)."""
    async def body():
        alpha = await spawn(issue("alpha"))
        sock = _listening(alpha)
        assert sock.family == socket.AF_INET
        assert sock.getsockname()[0] == "0.0.0.0"
        assert sock.getsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR) != 0

    run_async(body())


def _host_backlog_cap() -> int:
    if sys.platform.startswith("freebsd"):
        out = subprocess.run(["sysctl", "-n", "kern.ipc.soacceptqueue"],
                             capture_output=True, text=True, check=True)
        return int(out.stdout.strip())
    return int(pathlib.Path("/proc/sys/net/core/somaxconn").read_text().strip())


def _listen_queue_limit(sock: socket.socket) -> int:
    if sys.platform.startswith("freebsd"):
        # SO_LISTENQLIMIT from <sys/socket.h>; Python's socket module omits it.
        return sock.getsockopt(socket.SOL_SOCKET, 0x1011)
    # Linux: for a LISTEN socket, tcp_get_info() reports sk_max_ack_backlog in
    # tcpi_sacked, the u32 at offset 28 of struct tcp_info.
    raw = sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 104)
    return struct.unpack_from("I", raw, 28)[0]


@pytest.mark.skipif(not (sys.platform.startswith("freebsd") or sys.platform.startswith("linux")),
                    reason="no listen-queue readback on this platform; interop tier covers it")
def test_listen_backlog_is_65535_capped_by_the_host(run_async, spawn, issue):
    """asyncio re-listens the sockets it serves with its own default of 100, so a
    backlog set only at bind time would silently become 100."""
    cap = _host_backlog_cap()
    if cap <= 100:
        pytest.skip(f"host caps the listen queue at {cap}, which cannot tell 65535 from "
                    "asyncio's default of 100")

    async def body():
        alpha = await spawn(issue("alpha"))
        assert _listen_queue_limit(_listening(alpha)) == min(65535, cap)

    run_async(body())


# --- accepted and dialed sockets ---------------------------------------------


def _stream_opts(link) -> tuple[int, int]:
    s = link.writer.get_extra_info("socket")
    return (s.getsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY),
            s.getsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE))


def test_accepted_socket_has_nodelay_on_and_keepalive_off(run_async, spawn, issue):
    async def body():
        alpha = await spawn(issue("alpha"))
        beta = await spawn(issue("beta"))
        assert await alpha.connect("127.0.0.1", beta.port()) == "beta"
        assert await until(lambda: "alpha" in beta.links)
        nodelay, keepalive = _stream_opts(beta.links["alpha"])
        assert nodelay != 0, "accepted socket has TCP_NODELAY off"
        assert keepalive == 0, "accepted socket has SO_KEEPALIVE on"

    run_async(body())


def test_dialed_socket_has_nodelay_on_and_keepalive_off(run_async, spawn, issue):
    async def body():
        alpha = await spawn(issue("alpha"))
        beta = await spawn(issue("beta"))
        assert await alpha.connect("127.0.0.1", beta.port()) == "beta"
        nodelay, keepalive = _stream_opts(alpha.links["beta"])
        assert nodelay != 0, "dialed socket has TCP_NODELAY off"
        assert keepalive == 0, "dialed socket has SO_KEEPALIVE on"

    run_async(body())


# --- the listen-address decision, through its seam ---------------------------


class _Binds:
    """A bind seam that fails the first call with a chosen error."""

    def __init__(self, first_errno: int | None = None):
        self.calls: list[str] = []
        self.first_errno = first_errno

    def __call__(self, host: str, port: int):
        self.calls.append(host)
        if self.first_errno is not None and len(self.calls) == 1:
            raise OSError(self.first_errno, "seam")
        return f"bound:{host}"


def test_unset_listen_host_binds_wildcard_v6():
    binds = _Binds()
    assert nodemod._listener(None, 0, bind=binds) == "bound:::"
    assert binds.calls == ["::"]


@pytest.mark.parametrize("code", [errno.EAFNOSUPPORT, errno.EADDRNOTAVAIL, errno.EPROTONOSUPPORT])
def test_unset_listen_host_falls_back_when_the_host_has_no_ipv6(code):
    binds = _Binds(code)
    assert nodemod._listener(None, 0, bind=binds) == "bound:0.0.0.0"
    assert binds.calls == ["::", "0.0.0.0"]


def test_another_bind_failure_is_not_mistaken_for_missing_ipv6():
    binds = _Binds(errno.EADDRINUSE)
    with pytest.raises(OSError) as e:
        nodemod._listener(None, 0, bind=binds)
    assert e.value.errno == errno.EADDRINUSE
    assert binds.calls == ["::"]


# Listen host (§3.1): a literal IP address, never a name, refused before any
# socket is made; the empty string means unset. The same vectors are in every
# port's suite, written out rather than shared.
LISTEN_HOSTS_ACCEPTED = ["127.0.0.1", "0.0.0.0", "::", "::1", "2001:DB8::1", "1:2:3:4:5:6:1.2.3.4"]
LISTEN_HOSTS_REFUSED = [
    "localhost", "peer.example", "127.1", "01.2.3.4", "1.2.3.256", "1.2.3.4.5",
    "[::1]", "fe80::1%1", "::ffff:127.0.0.1", " 127.0.0.1", "127.0.0.1 ",
]


@pytest.mark.parametrize("host", LISTEN_HOSTS_ACCEPTED)
def test_a_literal_listen_host_is_accepted(host):
    nodemod._listen_address(host)


@pytest.mark.parametrize("host", LISTEN_HOSTS_REFUSED)
def test_a_listen_host_that_is_not_a_literal_is_refused_before_any_socket(host):
    binds = _Binds()
    with pytest.raises(ValueError, match="not a literal IP address"):
        nodemod._listener(host, 0, bind=binds)
    assert binds.calls == [], "a bind was attempted"
    # The real bind path refuses too, for a caller that reaches it directly.
    with pytest.raises(ValueError, match="not a literal IP address"):
        nodemod._bind_listener(host, 0)


def test_an_empty_listen_host_is_unset():
    binds = _Binds()
    assert nodemod._listener("", 0, bind=binds) == "bound:::"
    assert binds.calls == ["::"]


@pytest.mark.parametrize("host", ["::", "127.0.0.1"])
def test_a_listen_host_the_caller_set_never_falls_back(host):
    binds = _Binds(errno.EAFNOSUPPORT)
    with pytest.raises(OSError) as e:
        nodemod._listener(host, 0, bind=binds)
    assert e.value.errno == errno.EAFNOSUPPORT
    assert binds.calls == [host]


# --- dialing: sequential, one deadline -----------------------------------------


A, B, C = (socket.AF_INET, ("192.0.2.1", 1)), (socket.AF_INET, ("192.0.2.2", 1)), \
    (socket.AF_INET, ("192.0.2.3", 1))


def _resolver(addrs, delay: float = 0.0):
    async def resolve(host, port):
        if delay:
            await asyncio.sleep(delay)
        return list(addrs)
    return resolve


class _Attempts:
    """An attempt seam: per address, how long to take and whether to succeed."""

    def __init__(self, plan: dict):
        self.plan = plan  # addr -> (seconds, ok); seconds None = never returns
        self.order: list = []
        self.in_flight = 0
        self.max_in_flight = 0

    async def __call__(self, family, addr):
        self.order.append(addr)
        self.in_flight += 1
        self.max_in_flight = max(self.max_in_flight, self.in_flight)
        try:
            seconds, ok = self.plan[addr]
            await asyncio.sleep(3600 if seconds is None else seconds)
            if not ok:
                raise ConnectionRefusedError(errno.ECONNREFUSED, f"refused {addr[0]}")
            return f"sock:{addr[0]}"
        finally:
            self.in_flight -= 1


def test_dial_tries_the_spec_order_of_the_resolvers_set():
    # The dial order (§3.1) depends only on the set the resolver gave:
    # duplicates removed, IPv6 first, then IPv4, each ascending by address
    # bytes, so 192.0.2.2 comes before 192.0.2.10 where a text sort would not.
    # The same set is in every port's suite, written out rather than shared.
    def pair(ip):
        if ":" in ip:
            return (socket.AF_INET6, (ip, 7, 0, 0))
        return (socket.AF_INET, (ip, 7))
    given = ["192.0.2.2", "2001:db8::2", "192.0.2.10", "2001:db8::1", "192.0.2.2", "10.0.0.1", "2001:db8::1", "::1"]
    want = ["::1", "2001:db8::1", "2001:db8::2", "10.0.0.1", "192.0.2.2", "192.0.2.10"]
    att = _Attempts({pair(ip)[1]: (0, False) for ip in given})
    with pytest.raises(ConnectionRefusedError):
        asyncio.run(nodemod._dial("h", 7, deadline_s=2, resolve=_resolver([pair(ip) for ip in given]), attempt=att))
    assert [a[0] for a in att.order] == want


def test_an_ip_literal_is_dialed_with_its_full_sockaddr():
    # On Windows, asyncio's proactor loop hands the tuple straight to ConnectEx,
    # whose address parser reads every 2-tuple as IPv4: ("::1", port) failed with
    # WinError 10022. The Windows run under Wine proves the dial itself (the
    # dual-stack test above); this pins the tuple's form on every platform. A
    # zone becomes the scope id; an IPv4 literal keeps the 2-tuple.
    assert asyncio.run(nodemod._resolve("::1", 7)) == [(socket.AF_INET6, ("::1", 7, 0, 0))]
    assert asyncio.run(nodemod._resolve("fe80::1%3", 7)) == [(socket.AF_INET6, ("fe80::1", 7, 0, 3))]
    assert asyncio.run(nodemod._resolve("127.0.0.1", 7)) == [(socket.AF_INET, ("127.0.0.1", 7))]


def test_dial_tries_addresses_in_resolver_order_and_stops_at_the_first_success():
    att = _Attempts({A[1]: (0, False), B[1]: (0, True), C[1]: (0, True)})
    got = asyncio.run(nodemod._dial("h", 1, deadline_s=2, resolve=_resolver([A, B, C]), attempt=att))
    assert got == "sock:192.0.2.2"
    assert att.order == [A[1], B[1]]


def test_dial_never_has_two_attempts_in_flight():
    att = _Attempts({A[1]: (0.05, False), B[1]: (0.05, False), C[1]: (0.05, False)})
    with pytest.raises(ConnectionRefusedError) as e:
        asyncio.run(nodemod._dial("h", 1, deadline_s=2, resolve=_resolver([A, B, C]), attempt=att))
    assert "192.0.2.3" in str(e.value), "the error raised is not the last attempt's"
    assert att.order == [A[1], B[1], C[1]]
    assert att.max_in_flight == 1


def test_dial_deadline_is_one_for_the_whole_dial_not_per_attempt():
    att = _Attempts({A[1]: (0.4, False), B[1]: (None, True)})
    t0 = time.monotonic()
    with pytest.raises(TimeoutError):
        asyncio.run(nodemod._dial("h", 1, deadline_s=0.6, resolve=_resolver([A, B]), attempt=att))
    took = time.monotonic() - t0
    assert 0.55 <= took < 0.85, f"dial took {took:.2f}s against one 0.6s deadline"
    assert att.order == [A[1], B[1]]


def test_dial_deadline_covers_resolution():
    att = _Attempts({A[1]: (None, True)})
    t0 = time.monotonic()
    with pytest.raises(TimeoutError):
        asyncio.run(nodemod._dial("h", 1, deadline_s=0.6, resolve=_resolver([A], delay=0.4),
                                  attempt=att))
    took = time.monotonic() - t0
    assert 0.55 <= took < 0.85, f"dial took {took:.2f}s against one 0.6s deadline"


def test_an_attempt_may_use_all_that_remains_of_the_deadline():
    """Not divided between addresses: with three addresses and 0.6 s, a share
    would be 0.2 s, and B needs 0.4 s."""
    att = _Attempts({A[1]: (0, False), B[1]: (0.4, True), C[1]: (0, True)})
    got = asyncio.run(nodemod._dial("h", 1, deadline_s=0.6, resolve=_resolver([A, B, C]), attempt=att))
    assert got == "sock:192.0.2.2"


def test_node_connect_dials_under_the_five_second_deadline(run_async, spawn, issue, monkeypatch):
    """Node.connect goes through the §3.1 dial with its 5 s default: an attempt
    that never completes ends at 5 s, not never and not at another figure."""
    async def hangs(family, addr):
        await asyncio.sleep(3600)

    async def body():
        alpha = await spawn(issue("alpha"))
        beta = await spawn(issue("beta"))
        monkeypatch.setattr(nodemod, "_attempt", hangs)
        t0 = time.monotonic()
        with pytest.raises(TimeoutError):
            await alpha.connect("127.0.0.1", beta.port())
        took = time.monotonic() - t0
        assert 4.9 <= took < 5.6, f"dial gave up after {took:.2f}s, not 5s"
        assert "beta" not in alpha.links

    run_async(body())


# --- the interop driver ---------------------------------------------------------


def _driver():
    path = pathlib.Path(__file__).resolve().parents[1] / "bin" / "interop_node.py"
    spec = importlib.util.spec_from_file_location("interop_node_under_test", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _driver_flags(tmp_path, cfg: Config) -> dict:
    (tmp_path / "root.pub").write_text(base64.b64encode(cfg.root_public).decode())
    (tmp_path / "id.priv").write_text(base64.b64encode(cfg.id_private).decode())
    (tmp_path / "cert.json").write_text(json.dumps(cfg.cert))
    return {"root-pub": str(tmp_path / "root.pub"), "id-priv": str(tmp_path / "id.priv"),
            "cert": str(tmp_path / "cert.json"), "mesh": cfg.mesh}


def test_driver_listen_host_flag_reaches_the_node(tmp_path, issue):
    drv = _driver()
    f = _driver_flags(tmp_path, issue("alpha"))
    rest = sum(([f"--{k}", v] for k, v in f.items()), [])
    assert drv.config(drv.parse_flags(rest + ["--listen-host", "127.0.0.1"])).listen_host == "127.0.0.1"
    assert drv.config(drv.parse_flags(rest)).listen_host is None
