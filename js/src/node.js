// A BoneMesh v3 mesh node (protocol.md §3, §5) over TCP: one authenticated,
// encrypted session per neighbor, each served by an async frame reader. It
// routes — distance-vector discovery over a 1 s heartbeat (probe/echo for link
// latency, disco for route advertisement with poisoned reverse), relays data
// toward a next hop with TTL, and delivers payloads addressed to itself,
// deduping by message id. Wire-compatible with the Java, Elixir, Rust, Go, and
// PHP implementations.
//
// Node.js is single-threaded and event-driven, so there is no shared-state race
// to guard (contrast the Java node's synchronized routing tables): each link's
// seal/open runs to completion on the event loop.
import net from 'node:net';
import fs from 'node:fs';
import dns from 'node:dns';
import { Handshake } from './handshake.js';
import { Transport } from './transport.js';
import { classify, encode, HANDSHAKE_CAP, TRANSPORT_CAP } from './frame.js';
import * as message from './message.js';
import { Table, Dedup } from './routing.js';
import { split, Reassembler } from './chunk.js';
import { loadTunables } from './tunables.js';

// A per-socket frame reader: buffers bytes, splits on newlines under a cap, and
// hands complete frames either to awaiting readFrame() calls or to a push
// callback once the connection enters transport mode.
class FrameChannel {
  constructor(socket) {
    this.socket = socket;
    this.buf = Buffer.alloc(0);
    this.cap = HANDSHAKE_CAP;
    this.queue = [];
    this.waiters = [];
    this.onFrameCb = null;
    this.onErrorCb = null;
    this.closed = null;
    socket.on('data', (d) => this.#onData(d));
    socket.on('error', (e) => this.#fail(e));
    socket.on('close', () => this.#fail(new Error('connection closed')));
  }

  setCap(cap) { this.cap = cap; }

  #onData(d) {
    this.buf = Buffer.concat([this.buf, d]);
    let nl;
    while ((nl = this.buf.indexOf(0x0a)) >= 0) {
      const line = this.buf.subarray(0, nl + 1);
      this.buf = this.buf.subarray(nl + 1);
      const { obj, reason } = classify(line, this.cap);
      this.#emit(reason ? { error: new Error(reason) } : { obj });
    }
    if (this.buf.length > this.cap) {
      // An oversize frame is a protocol violation, not merely a dead socket, so
      // it is emitted before the channel is failed (protocol.md §8).
      this.#emit({ error: new Error('oversize') });
      this.#fail(new Error('oversize'));
    }
  }

  #emit(item) {
    if (this.onFrameCb) {
      if (item.error) { if (this.onErrorCb) this.onErrorCb(item.error); }
      else this.onFrameCb(item.obj);
      return;
    }
    const w = this.waiters.shift();
    if (w) { item.error ? w.reject(item.error) : w.resolve(item.obj); }
    else this.queue.push(item);
  }

  #fail(err) {
    if (this.closed) return;
    this.closed = err;
    for (const w of this.waiters.splice(0)) w.reject(err);
  }

  readFrame() {
    const item = this.queue.shift();
    if (item) return item.error ? Promise.reject(item.error) : Promise.resolve(item.obj);
    if (this.closed) return Promise.reject(this.closed);
    return new Promise((resolve, reject) => this.waiters.push({ resolve, reject }));
  }

  // onErr receives framing violations (a frame that is not one JSON object, or
  // one over the cap). It is separate from the socket simply closing, which is
  // not the peer's protocol error.
  onFrame(cb, onErr) {
    this.onFrameCb = cb;
    this.onErrorCb = onErr;
    for (const item of this.queue.splice(0)) {
      if (item.error) { if (onErr) onErr(item.error); }
      else cb(item.obj);
    }
  }
}

// Closing a socket that still has queued bytes needs both halves of the problem
// solved at once. destroy() discards the write buffer outright -- measured, 200 KB
// written and then destroyed arrives as about 49 KB -- so a bye written just
// before it survives only by being small enough to fit. end() alone flushes, but
// leaves the socket open for as long as a peer declines to read, which turns a
// hostile or wedged peer into a descriptor leak. So: end() starts the flush, and
// the deadline bounds it (D23).
//
// Used where the close is deliberate and something queued is meant to arrive. A
// peer already proven unresponsive (probe-timeout death), a rejected handshake and
// a dial that lost the tiebreak all still destroy() outright: there is nothing to
// deliver, and waiting out a deadline for a peer that is gone buys nothing.
const FLUSH_DEADLINE_MS = 5000;

function closeAfterFlush(socket) {
  if (!socket || socket.destroyed) return;
  const timer = setTimeout(() => socket.destroy(), FLUSH_DEADLINE_MS);
  // unref so a pending flush can never hold the process open after kill().
  if (typeof timer.unref === 'function') timer.unref();
  socket.once('close', () => clearTimeout(timer));
  try {
    socket.end();
  } catch {
    socket.destroy();
  }
}

// The retry queue's bound per destination, in segments (protocol.md §0, §7).
const RETRY_QUEUE_MAX = 64;

// ---- Sockets (protocol.md §3.1) -------------------------------------------
//
// Every implementation sets these explicitly rather than inheriting its runtime's
// choice, so a peer cannot tell the language from the sockets. Node's own
// defaults differ in three places: a dial with no deadline, autoSelectFamily
// (Happy Eyeballs, racing address families) on since Node 20, and a listen
// backlog of 511. Node also leaves NODELAY off, where §3.1 wants it on; its
// KEEPALIVE default (off) is already right, and is set anyway rather than
// inherited.
//
// SO_REUSEADDR and IPV6_V6ONLY are not reachable from JS; libuv sets both on bind
// (src/unix/tcp.c uv__tcp_bind, libuv 1.52): SO_REUSEADDR on, unconditionally,
// before bind, and IPV6_V6ONLY to exactly the ipv6Only flag on every AF_INET6
// socket -- so ipv6Only:false really clears it on FreeBSD, where it defaults on.

export const LISTEN_BACKLOG = 65535;
export const DIAL_DEADLINE_MS = 5000;

// The errors binding `::` raises on a host with no IPv6. EAFNOSUPPORT (Linux
// without the ipv6 stack) and EADDRNOTAVAIL are §3.1's; EPROTONOSUPPORT is what
// socket(AF_INET6) returns in a FreeBSD jail without ip6, measured on the host
// this was written on. It is the same cause the spec names, spelled by another
// kernel.
const NO_IPV6 = new Set(['EAFNOSUPPORT', 'EADDRNOTAVAIL', 'EPROTONOSUPPORT']);

function tuneSocket(socket) {
  socket.setNoDelay(true);
  socket.setKeepAlive(false);
}

function bindOnce(host, port, onConnection) {
  return new Promise((resolve, reject) => {
    const server = net.createServer(onConnection);
    server.once('error', reject);
    server.listen({ port, host, backlog: LISTEN_BACKLOG, ipv6Only: false }, () => {
      server.off('error', reject);
      server.on('error', () => {});
      resolve(server);
    });
  });
}

// Reads a listen host per protocol.md §3.1: a literal IPv4 or IPv6 address,
// never a name, with no zone and not IPv4-mapped. net.isIP already refuses
// brackets, spaces, shorthand IPv4 (127.1) and leading zeros, but accepts a
// zone, so that is refused here; a mapped address is recognized from the
// WHATWG URL parser's canonical IPv6 text (::ffff: and exactly two groups).
// Returns the family (4 or 6), or throws.
export function _listenAddress(host) {
  const family = host.includes('%') ? 0 : net.isIP(host);
  const mapped =
    family === 6 && /^\[::ffff:[0-9a-f]{1,4}:[0-9a-f]{1,4}\]$/.test(new URL(`http://[${host}]/`).hostname);
  if (family === 0 || mapped) {
    throw new Error(
      `listen host ${JSON.stringify(host)} is not a literal IP address (protocol.md 3.1: a listen host is never resolved)`,
    );
  }
  return family;
}

// Binds the listener: an explicit host as given or not at all; an unset one as
// dual-stack `::`, falling back to 0.0.0.0 only when the host has no IPv6.
// The empty string means unset, as in every port.
async function listenOn(listenHost, port, onConnection) {
  if (listenHost != null && listenHost !== '') {
    _listenAddress(listenHost); // refused before any socket is made
    return bindOnce(listenHost, port, onConnection);
  }
  try {
    return await bindOnce('::', port, onConnection);
  } catch (e) {
    if (!NO_IPV6.has(e.code)) throw e;
    return bindOnce('0.0.0.0', port, onConnection);
  }
}

function lookupAll(host) {
  // A literal is its own only address and never goes to the resolver (D29).
  const family = net.isIP(host);
  if (family) return Promise.resolve([{ address: host, family }]);
  return new Promise((resolve, reject) => {
    // order 'verbatim' keeps the process-wide default out of it; _dialOrder
    // then decides the order from the set alone.
    dns.lookup(host, { all: true, order: 'verbatim' }, (err, addrs) => (err ? reject(err) : resolve(addrs)));
  });
}

// An address's bytes (4 for IPv4, 16 for IPv6), for the dial order. The
// resolver hands back well-formed text, so this expands it rather than checks
// it: `::`, an embedded IPv4 tail, and a zone (ignored here) are all it meets.
function addressBytes(address) {
  const a = address.split('%')[0];
  if (net.isIPv4(a)) return a.split('.').map(Number);
  const words = (part) => (part === '' ? [] : part.split(':')).flatMap((g) => {
    if (!g.includes('.')) return [parseInt(g, 16)];
    const [w, x, y, z] = g.split('.').map(Number);
    return [(w << 8) | x, (y << 8) | z];
  });
  const [head, tail] = a.includes('::') ? a.split('::') : [a, null];
  const hw = words(head);
  const tw = tail === null ? [] : words(tail);
  const all = tail === null ? hw : [...hw, ...Array(8 - hw.length - tw.length).fill(0), ...tw];
  return all.flatMap((w) => [w >> 8, w & 0xff]);
}

// The §3.1 dial order, computed from the set alone: duplicates removed, IPv6
// first, then IPv4, each group ascending by address bytes. The resolver's own
// order is not used (it follows host policy, and not every runtime can obtain
// it), so every port dials alike. Addresses differing only in zone keep their
// relative order (Array.prototype.sort is stable).
export function _dialOrder(addrs) {
  const seen = new Set();
  const distinct = addrs.filter(({ address }) => !seen.has(address) && seen.add(address));
  const key = ({ address }) => [net.isIPv4(address.split('%')[0]) ? 1 : 0, ...addressBytes(address)];
  return distinct.sort((x, y) => {
    const kx = key(x);
    const ky = key(y);
    for (let i = 0; i < Math.min(kx.length, ky.length); i++) if (kx[i] !== ky[i]) return kx[i] - ky[i];
    return 0;
  });
}

function timeoutError(host, port) {
  return Object.assign(new Error(`connect ETIMEDOUT ${host}:${port} (${DIAL_DEADLINE_MS} ms dial deadline)`),
    { code: 'ETIMEDOUT' });
}

// One connect attempt, given ms to succeed. autoSelectFamily:false so Node does
// not race families inside the attempt either.
function attempt(address, port, ms) {
  return new Promise((resolve, reject) => {
    const socket = net.connect({ host: address, port, autoSelectFamily: false });
    const done = (err) => {
      clearTimeout(timer);
      socket.removeListener('connect', onConnect);
      socket.removeListener('error', done);
      if (err) { socket.destroy(); reject(err); } else resolve(socket);
    };
    const onConnect = () => done(null);
    const timer = setTimeout(() => done(timeoutError(address, port)), ms);
    socket.once('connect', onConnect);
    socket.once('error', done);
  });
}

// Dials host:port per §3.1: every resolved address in the dial order
// (_dialOrder), one at a time, under one deadline for the whole dial (resolution included), each attempt
// allowed all that remains of it. Resolves the connected socket. Internal, by the
// leading underscore: exported only as a test seam.
export async function _dial(host, port) {
  const deadline = Date.now() + DIAL_DEADLINE_MS;
  let timer;
  const expired = new Promise((_, reject) => {
    timer = setTimeout(() => reject(timeoutError(host, port)), DIAL_DEADLINE_MS);
  });
  let addrs;
  try {
    addrs = await Promise.race([lookupAll(host), expired]);
  } finally {
    clearTimeout(timer);
  }
  let last = timeoutError(host, port);
  for (const { address } of _dialOrder(addrs)) {
    const remaining = deadline - Date.now();
    if (remaining <= 0) { last = timeoutError(host, port); break; }
    try {
      return await attempt(address, port, remaining);
    } catch (e) {
      last = e;
    }
  }
  throw last;
}

export class Node {
  // config = { label, mesh, rootPublic, cert, idPrivate, listenHost? }
  // listenHost: the address to listen on (protocol.md §3.1). Unset is dual-stack
  // `::`, or 0.0.0.0 on a host with no IPv6; a set one is bound as given or start
  // fails.
  constructor(config) {
    this.cfg = config;
    this.tun = loadTunables();
    this.links = new Map();
    this.listeners = [];
    this.ackListeners = [];
    // F2: per-destination bounded queue of origin data messages awaiting retry.
    this.pending = new Map();
    this.server = null;
    this.table = new Table(config.label);
    this.dedup = new Dedup(4096);
    this.reassembler = new Reassembler();
    this.hb = null;
  }

  static async start(config, port) {
    const node = new Node(config);
    node.server = await listenOn(config.listenHost, port, (socket) => node.#respond(socket));
    // 1 s heartbeat: maintain each link (probe + route advertisement) or tear
    // it down if it is probe-timeout dead (F3) or idle (F4).
    node.hb = setInterval(() => {
      const now = nowMs();
      for (const [label, link] of [...node.links]) {
        if (node._sweepLink(now, label, link)) node._maybeRekey(link, now);
      }
      node._drainRetries(now);
    }, 1000);
    return node;
  }

  // Once-per-heartbeat maintenance for one link: tear it down if it is
  // probe-timeout dead (F3) or data-idle past the idle timeout (F4, disabled at
  // idleMs==0), otherwise send it a probe and a route advertisement.
  // Internal, by the leading underscore: these are test seams for driving one
  // heartbeat step deterministically, not API a caller should reach for. They were
  // plain public methods, which under decision #23 is surface the protocol does not
  // denote -- the Java port has had the same methods package-private all along. A
  // JS #private field cannot be reached from a test file, so the convention carries
  // what the language cannot enforce.
  _sweepLink(now, peer, link) {
    if (now - link.lastInbound > this.tun.probeTimeoutMs) {
      this.#deregister(peer, link);
      link.socket.destroy();
      return false;
    }
    if (this.tun.idleMs > 0 && now - link.lastData > this.tun.idleMs) {
      this.#sendToLink(peer, message.bye('idle'));
      this.#deregister(peer, link);
      closeAfterFlush(link.socket);
      return false;
    }
    this.#sendToLink(peer, message.probe(now));
    this.#sendToLink(peer, message.disco(this.table.advertiseTo(peer)));
    return true;
  }

  // F5: drive the initiator side of a periodic rekey. Abandon a stalled
  // pre-swap handshake at the rekey timeout (keeping the old keys — the safe
  // degrade against a peer that ignores rekey), else, on the session initiator
  // only, start a fresh BMX when the frame count or session age crosses the
  // threshold. JS is single-threaded, so sealing phase 1 here cannot race.
  _maybeRekey(link, nowMillis) {
    if (link.rekeyHs) {
      if (nowMillis - link.rekeyStartedAt > this.tun.rekeyTimeoutMs) link.rekeyHs = null;
      return;
    }
    if (link.rekeySession) return; // initiator swapped send, awaiting phase 4
    if (!link.initiator) return;
    const due = Number(link.transport.sendSeq_()) >= this.tun.rekeyFrames ||
      Number(link.transport.receiveSeq_()) >= this.tun.rekeyFrames ||
      nowMillis - link.establishedAt >= this.tun.rekeyMs;
    if (!due) return;
    const hs = Handshake.initiator(this.cfg.mesh, this.cfg.rootPublic, now(), this.cfg.cert, this.cfg.idPrivate);
    const mid = message.newMid();
    this.#writeOn(link, { type: 'rekey', mid, phase: 1, body: hs.writeMessage1().toString('base64') });
    link.rekeyHs = hs;
    link.rekeyMid = mid;
    link.rekeyStartedAt = nowMillis;
  }

  // F2: re-attempt due pending sends once per heartbeat. A landed message is
  // dropped, a still-stuck one backs off (delay doubles to the cap), and one
  // past its lifetime is dropped and reported to the origin's ack listeners as
  // a synthesized nak{reason:"expired"} (never on the wire).
  _drainRetries(now) {
    for (const [dest, q] of [...this.pending]) {
      const keep = [];
      for (const p of q) {
        if (now < p.nextAt) { keep.push(p); continue; }
        const nh = this.table.nextHop(p.inner.to);
        // A retry is a caller's send too, so it waits while its link is over the
        // mark (D27) rather than adding to the backlog it is waiting on.
        const delivered = nh && !this._overMark(nh) ? this.#sendToLink(nh, p.inner) : false;
        const expired = now - p.enqueuedAt > this.tun.retryMaxMs;
        if (delivered) continue;
        if (expired) {
          for (const cb of this.ackListeners) {
            try {
              cb({ type: 'nak', mid: p.inner.mid, hop: this.cfg.label, reason: 'expired',
                   to: this.cfg.label, from: this.cfg.label, ttl: message.DEFAULT_TTL });
            } catch { /* listener errors are its own */ }
          }
          continue;
        }
        p.delay = Math.min(p.delay * 2, this.tun.retryCapMs);
        p.nextAt = now + p.delay;
        keep.push(p);
      }
      if (keep.length) this.pending.set(dest, keep);
      else this.pending.delete(dest);
    }
  }

  // Queue one origin data message (a single segment) for retry, under the same
  // all-or-nothing rule as #enqueueRetryAll.
  #enqueueRetry(inner) {
    this.#enqueueRetryAll(String(inner.to), [inner]);
  }

  // Queue every segment of one message for retry, or none of them (D27): a
  // message the queue cannot hold whole is refused at the door rather than kept
  // in part, which the receiver could not tell from one still arriving. The
  // bound (RETRY_QUEUE_MAX per destination) counts segments. A refusal is not
  // silent: the origin's ack listeners get a synthesized nak{reason:"queue-full"}
  // (never on the wire), as they get "expired" when a queued message runs out
  // of lifetime. A no-op when retry is disabled (retryMaxMs === 0).
  #enqueueRetryAll(to, segments) {
    if (this.tun.retryMaxMs <= 0 || segments.length === 0) return;
    const dest = to.toLowerCase();
    const q = this.pending.get(dest) || [];
    if (q.length + segments.length > RETRY_QUEUE_MAX) {
      for (const cb of this.ackListeners) {
        try {
          cb({ type: 'nak', mid: segments[0].mid, hop: this.cfg.label, reason: 'queue-full',
               to: this.cfg.label, from: this.cfg.label, ttl: message.DEFAULT_TTL });
        } catch { /* listener errors are its own */ }
      }
      return;
    }
    const now = nowMs();
    for (const inner of segments) {
      q.push({ inner, enqueuedAt: now, nextAt: now + this.tun.retryBaseMs, delay: this.tun.retryBaseMs });
    }
    this.pending.set(dest, q);
  }

  // Bytes handed to this link and not yet written to its socket: what the send
  // mark (BONEMESH_SEND_HWM_BYTES) is measured against. The socket's own write
  // buffer is that count. A test seam, by the leading underscore.
  _unwritten(link) {
    return link.socket.writableLength;
  }

  // Whether the link to label holds the send mark's worth of unwritten bytes
  // (D27). No mark (0) and no link are both "not over".
  _overMark(label) {
    if (this.tun.sendHwmBytes <= 0) return false;
    const link = this.links.get(label.toLowerCase());
    return link !== undefined && this._unwritten(link) >= this.tun.sendHwmBytes;
  }

  // Seal and write directly on a link (rekey uses this so seal-then-swap is one
  // synchronous step with nothing interleaved).
  #writeOn(link, inner) {
    if (inner.type === 'data') link.lastData = nowMs();
    link.socket.write(encode(link.transport.seal(inner)));
  }

  port() { return this.server.address().port; }

  // A snapshot of learned destinations to their next hop.
  routeTable() { return this.table.routeTable(); }

  /**
   * Sends an application payload to every reachable label except this node's own
   * (protocol.md §6).
   *
   * Targets are every peer with a live session plus every destination with a next
   * hop, compared case-insensitively so one peer is never targeted twice. This is
   * not a message type: each destination gets its own ordinary data send with its
   * own message id, which dedup and ack correlation both require -- a shared id
   * would have the first relay suppress every other copy, and an ack names only an
   * id.
   *
   * Excluding this node's own label is the D5 fix, and so is including direct
   * session peers: the v2 implementation iterated indirect routes only and could
   * list itself among them.
   *
   * @returns how many destinations the message was handed to a next hop for
   */
  broadcast(payload) {
    const targets = new Set();
    for (const label of this.links.keys()) targets.add(label.toLowerCase());
    for (const dest of Object.keys(this.table.routeTable())) targets.add(dest.toLowerCase());
    // Defence in depth, and honestly labelled: learnRoute's first guard already makes
    // a route to ourselves impossible, and a session peer's label comes from its
    // certificate, so this line's condition cannot be reached from either source. Kept
    // because D5 was exactly this bug and the guard it duplicates lives in another
    // module -- but no broadcast test can distinguish it. What pins D5 is routing's
    // "no route is ever installed to ourselves", which IS mutation-caught.
    targets.delete(this.cfg.label.toLowerCase());
    let handed = 0;
    for (const to of targets) if (this.send(to, payload)) handed++;
    return handed;
  }

  // Register a callback invoked with each delivered application payload.
  onMessage(cb) { this.listeners.push(cb); }

  // Register a callback invoked with each ack/nak addressed to this node (the
  // origin), as the raw inner message.
  onAck(cb) { this.ackListeners.push(cb); }

  async connect(host, port) {
    const socket = await _dial(host, port);
    tuneSocket(socket);
    const ch = new FrameChannel(socket);
    ch.setCap(HANDSHAKE_CAP);
    const hs = Handshake.initiator(this.cfg.mesh, this.cfg.rootPublic, now(), this.cfg.cert, this.cfg.idPrivate);
    socket.write(hs.writeMessage1());
    const m2 = await ch.readFrame();
    socket.write(hs.readMessage2WriteMessage3(m2));
    const peer = hs.session.peerCert.label;
    if (this.#register(peer, socket, ch, hs.session, true)) this.#writeKeylog(0, true, hs.session);
    return peer;
  }

  // Routes an application payload toward any reachable destination. Returns
  // true if the message was handed to a next hop. With retry disabled
  // (BONEMESH_RETRY_MAX_MS=0) there is no queue, so false is the whole answer:
  // no nak and no later delivery follow it -- neither "queue-full" nor
  // "expired" is ever synthesized for that message.
  send(to, payload) {
    return this.sendMid(to, payload).ok;
  }

  // Send that also returns the message id, so a caller can correlate the
  // ack/nak delivered to onAck (protocol.md §7). Returns { mid, ok }; ok is
  // send's answer, and with retry disabled it is the only one (see send).
  sendMid(to, payload) {
    return this.#sendWithTtl(to, payload, message.DEFAULT_TTL);
  }

  // sendMid with an explicit initial TTL, used by tests to force a relay to
  // exhaust the hop limit and emit a NAK.
  _sendWithTtl(to, payload, ttl) {
    return this.#sendWithTtl(to, payload, ttl);
  }

  #sendWithTtl(to, payload, ttl) {
    const mid = message.newMid();
    let segments;
    try {
      segments = split(mid, this.cfg.label, to, ttl, payload);
    } catch {
      // Over a §0 bound, so no conforming destination would reassemble it. §6.1
      // requires the caller be told locally instead of the mesh carrying a message
      // that cannot arrive.
      return { mid, ok: false };
    }
    const nh = this.table.nextHop(to);
    // The send mark (D27, protocol.md §7) is decided once per MESSAGE, before any
    // segment goes: while the next hop's link holds the mark's worth of unwritten
    // bytes, none of the message goes to it -- the whole message waits in the
    // retry queue instead (or nothing does, if the queue cannot hold all of it)
    // and ok is false. A send never waits, and a message is never split across
    // the mark: below it the whole message goes, so a link runs over the mark by
    // at most one message.
    if (!nh || this._overMark(nh)) {
      this.#enqueueRetryAll(to, segments); // F2: retry when a route/link appears
      return { mid, ok: false };
    }
    // A link that dies part-way through still takes the rest as one unit: every
    // segment that did not go is queued together, or none is (D27).
    const failed = segments.filter((msg) => !this.#sendToLink(nh, msg));
    if (failed.length > 0) {
      this.#enqueueRetryAll(to, failed);
      return { mid, ok: false };
    }
    return { mid, ok: true };
  }

  #sendToLink(label, inner) {
    const link = this.links.get(label.toLowerCase());
    if (!link) return false;
    // A socket already closing must not be written to again. Node raises
    // ERR_STREAM_WRITE_AFTER_END for that and destroys the stream -- which
    // discards the queued bytes the flush exists to deliver, so a late reply
    // (an echo answering a probe that arrived during teardown) would undo the
    // whole point of closeAfterFlush (D23).
    if (link.socket.writableEnded || !link.socket.writable) return false;
    if (inner.type === 'data') link.lastData = nowMs();
    try {
      link.socket.write(encode(link.transport.seal(inner)));
      return true;
    } catch {
      return false;
    }
  }

  async #respond(socket) {
    tuneSocket(socket);
    const ch = new FrameChannel(socket);
    ch.setCap(HANDSHAKE_CAP);
    const hs = Handshake.responder(this.cfg.mesh, this.cfg.rootPublic, now(), this.cfg.cert, this.cfg.idPrivate);
    try {
      const m1 = await ch.readFrame();
      socket.write(hs.readMessage1WriteMessage2(m1));
      const m3 = await ch.readFrame();
      hs.readMessage3(m3);
    } catch {
      socket.destroy();
      return;
    }
    const peer = hs.session.peerCert.label;
    if (this.#register(peer, socket, ch, hs.session, false)) this.#writeKeylog(0, false, hs.session);
  }

  #register(peer, socket, ch, session, initiator) {
    ch.setCap(TRANSPORT_CAP);
    const now = nowMs();
    const transport = new Transport(session);
    // initiator: whether this node dialed the connection (protocol.md §3 —
    // the simultaneous-dial tiebreak needs to know who initiated each
    // competing session). lastInbound/lastData feed liveness and idle checks;
    // probe/echo/disco never count as data activity. th is a short transcript-
    // hash label both ends agree on, surfaced via sessionInfo().
    const link = { socket, ch, transport, initiator, establishedAt: now, lastInbound: now, lastData: now, th: thPrefix(session) };
    const k = peer.toLowerCase();
    const prev = this.links.get(k);
    // F1 simultaneous-dial tiebreak (protocol.md §3): if an existing link was
    // initiated by the opposite side, this is a genuine dial collision — both
    // ends deterministically keep the session initiated by the lower-labelled
    // node, so the pair converges on one session. Same-initiator = reconnect
    // (last writer wins).
    if (prev && prev.initiator !== initiator) {
      const selfWins = this.cfg.label.toLowerCase() < peer.toLowerCase();
      if (initiator !== selfWins) {
        // This new link lost the tiebreak; drop it and keep the existing one.
        socket.destroy();
        return false;
      }
    }
    this.links.set(k, link);
    if (prev && prev !== link) {
      // Displaced an existing link (reconnect, or collision the new link won):
      // close it. Its deregister is identity-guarded, so its death cannot
      // withdraw this new link's routes.
      prev.socket.destroy();
    }
    this.table.observeNeighbor(peer, 1); // optimistic seed so it is routable
    socket.on('close', () => this.#deregister(peer, link));
    const protocolError = () => {
      // Tell the peer why this session is closing (protocol.md §8). Send keys and
      // counters are per-direction, so a receive-side fault leaves this end able
      // to seal one last frame. It writes to THIS link rather than looking the
      // peer up: a reconnect may already have made a different link current, and
      // announcing this link's fault on that one would be a lie sealed with the
      // wrong keys. Best effort, and the close happens either way.
      try {
        link.socket.write(encode(transport.seal(message.bye('protocol-error'))));
      } catch { /* gone */ }
      this.#deregister(peer, link);
      closeAfterFlush(link.socket);
    };
    ch.onFrame((carrier) => {
      let inner;
      try {
        inner = transport.open(carrier);
      } catch {
        // An AEAD or ordering fault tears the session down (protocol.md §4):
        // receiveSeq advances only on a successful open, so returning here would
        // leave this end expecting a seq the peer will never send again -- a link
        // that is up and can never deliver (D20).
        protocolError();
        return;
      }
      link.lastInbound = nowMs();
      if (inner.type === 'data') link.lastData = nowMs();
      if (inner.type === 'bye') {
        // Peer is closing this session gracefully; tear it down.
        this.#deregister(peer, link);
        closeAfterFlush(link.socket);
        return;
      }
      this.#handleInner(peer, link, inner);
    }, protocolError);
    return true;
  }

  // Appends this session's directional transport keys to the file named by
  // BONEMESH_KEYLOG, in the pinned cross-language format (security.md §8):
  //   BMX3_I2R_TRAFFIC_<epoch> <hex transcript-hash> <hex key>
  //   BMX3_R2I_TRAFFIC_<epoch> <hex transcript-hash> <hex key>
  // A no-op unless the env var is set; a loud warning per session because it
  // defeats forward secrecy for anyone holding the file. Role-relative send/
  // receive keys are mapped onto the absolute I2R/R2I directions so one
  // inspector reads a log from either end.
  #writeKeylog(epoch, initiator, session) {
    const path = this.tun.keylogPath;
    if (!path || !session) return;
    let i2r = session.sendKey, r2i = session.receiveKey;
    if (!initiator) { i2r = session.receiveKey; r2i = session.sendKey; }
    const th = Buffer.from(session.h).toString('hex');
    const line = (dir, key) => `BMX3_${dir}_TRAFFIC_${epoch} ${th} ${Buffer.from(key).toString('hex')}\n`;
    try {
      // mode: the file holds session keys, so one this node creates is its owner's
      // alone (security.md §8). On Windows only the read-only attribute follows it.
      fs.appendFileSync(path, line('I2R', i2r) + line('R2I', r2i), { mode: 0o600 });
    } catch { return; }
    if (epoch === 0) {
      console.error(`WARNING: BONEMESH_KEYLOG is on; transport keys written to ${path} — forward secrecy is defeated for anyone holding that file`);
    }
  }

  // Per-neighbor rekey epoch and transcript-hash label — the observability the
  // interop harness dumps via --sessions (both ends of a session agree on th).
  sessionInfo() {
    const out = {};
    for (const [peer, link] of this.links) out[peer] = { epoch: link.rekeyEpoch || 0, th: link.th || '' };
    return out;
  }

  // Withdraws a dropped link's routes, but only if it is still the current
  // link — a reconnect may have replaced it, and the stale link's death must
  // not withdraw the live link's routes.
  #deregister(peer, link) {
    const k = peer.toLowerCase();
    if (this.links.get(k) === link) {
      this.links.delete(k);
      this.table.removeNeighbor(peer);
    }
  }

  #handleInner(peer, link, msg) {
    switch (msg.type) {
      case 'probe':
        this.#sendToLink(peer, message.echo(msg.token));
        break;
      case 'echo':
        this.table.observeNeighbor(peer, Math.max(0, nowMs() - msg.token));
        break;
      case 'disco':
        if (msg.routes) {
          for (const [dest, cost] of Object.entries(msg.routes)) this.table.learnRoute(dest, peer, cost);
        }
        break;
      case 'data':
        this.#handleData(msg);
        break;
      case 'ack':
        this.#handleControl(msg, 'a:');
        break;
      case 'nak':
        this.#handleControl(msg, 'n:');
        break;
      case 'rekey':
        this.#handleRekey(link, msg);
        break;
    }
  }

  // F5: advance the tunneled-BMX rekey state machine for one link. The BMX
  // messages ride inside transport frames, so they arrive through the normal
  // reader with no raw-stream race; each side swaps its send key immediately
  // after sealing its last old-key frame and its receive key immediately after
  // opening the peer's (protocol.md §5 / security.md §6).
  #handleRekey(link, msg) {
    const decodeFrame = (b64) => JSON.parse(Buffer.from(b64, 'base64').toString('utf8'));
    switch (msg.phase) {
      case 1: { // responder: accept the fresh bmx1, reply bmx2
        const hs = Handshake.responder(this.cfg.mesh, this.cfg.rootPublic, now(), this.cfg.cert, this.cfg.idPrivate);
        let m2;
        try { m2 = hs.readMessage1WriteMessage2(decodeFrame(msg.body)); } catch { return; }
        link.rekeyHs = hs;
        link.rekeyMid = msg.mid;
        link.rekeyStartedAt = nowMs();
        this.#writeOn(link, { type: 'rekey', mid: msg.mid, phase: 2, body: m2.toString('base64') });
        break;
      }
      case 2: { // initiator: finish with bmx3, then swap its send key
        if (!link.rekeyHs) return;
        let m3;
        try { m3 = link.rekeyHs.readMessage2WriteMessage3(decodeFrame(msg.body)); } catch { link.rekeyHs = null; return; }
        const sess = link.rekeyHs.session;
        this.#writeOn(link, { type: 'rekey', mid: msg.mid, phase: 3, body: m3.toString('base64') });
        link.transport.swapSend(sess.sendKey); // last old-key frame sent above
        link.rekeySession = sess;
        link.rekeyHs = null;
        break;
      }
      case 3: { // responder: verify bmx3, swap receive, send phase 4, swap send
        if (!link.rekeyHs) return;
        try { link.rekeyHs.readMessage3(decodeFrame(msg.body)); } catch { link.rekeyHs = null; return; }
        const sess = link.rekeyHs.session;
        link.transport.swapReceive(sess.receiveKey); // phase-3 was the last old-key inbound
        this.#writeOn(link, { type: 'rekey', mid: msg.mid, phase: 4 });
        link.transport.swapSend(sess.sendKey);
        link.rekeyHs = null;
        link.rekeyEpoch = (link.rekeyEpoch || 0) + 1;
        link.th = thPrefix(sess);
        this.#writeKeylog(link.rekeyEpoch, link.initiator, sess);
        break;
      }
      case 4: { // initiator: swap receive; rekey complete
        if (!link.rekeySession) return;
        const rs = link.rekeySession;
        link.transport.swapReceive(rs.receiveKey);
        link.rekeySession = null;
        link.rekeyEpoch = (link.rekeyEpoch || 0) + 1;
        link.th = thPrefix(rs);
        this.#writeKeylog(link.rekeyEpoch, link.initiator, rs);
        break;
      }
    }
  }

  #handleData(msg) {
    const chunkIdx =
      msg.chunk !== null && typeof msg.chunk === 'object' && typeof msg.chunk.i === 'number'
        ? msg.chunk.i
        : -1;
    if (this.dedup.sawBefore(`d:${msg.mid}:${chunkIdx}`)) return;
    const from = String(msg.from || '');
    if (String(msg.to || '').toLowerCase() === this.cfg.label.toLowerCase()) {
      const payload = this.reassembler.offer(msg, nowMs());
      if (payload === undefined) return; // still incomplete, or refused by a §0 bound
      for (const cb of this.listeners) {
        try { cb(payload); } catch { /* listener errors are its own */ }
      }
      // F6: acknowledge receipt back toward the origin -- once, when the whole
      // message is reassembled, never per segment (§6.1, Ack).
      if (from && from.toLowerCase() !== this.cfg.label.toLowerCase()) {
        this.#routeControl(message.ackTo(msg.mid, this.cfg.label, from, message.DEFAULT_TTL));
      }
      return;
    }
    const ttl = (msg.ttl | 0) - 1;
    if (ttl <= 0) {
      // F6/D4: the relay that dropped it names itself as the failing hop.
      this.#emitNak(msg.mid, from, 'ttl');
      return;
    }
    const nh = this.table.nextHop(msg.to);
    if (!nh) {
      this.#emitNak(msg.mid, from, 'no-route');
      return;
    }
    if (this._overMark(nh)) {
      // Relayed data is held to the same send mark as the origin's (D27):
      // without it the bound held at the sender and not one hop on. The segment
      // is dropped here and the origin told which onward link is backed up; the
      // receiver sweeps the partial (chunk timeout).
      this.#emitNakHop(msg.mid, from, nh, 'congested');
      return;
    }
    if (!this.#sendToLink(nh, { ...msg, ttl })) {
      // The next-hop link died between routing and writing; name it as the
      // failing hop so the origin learns which hop broke (F2/D4).
      this.#emitNakHop(msg.mid, from, nh, 'link-dead');
    }
  }

  // Relays or delivers an ack/nak (routed back toward the origin like data). A
  // type-prefixed dedup key keeps a relayed ack from colliding with the data it
  // answers (same mid). ack/nak are never themselves ack'd or nak'd.
  #handleControl(msg, prefix) {
    if (this.dedup.sawBefore(`${prefix}${msg.mid}`)) return;
    if (String(msg.to || '').toLowerCase() === this.cfg.label.toLowerCase()) {
      for (const cb of this.ackListeners) {
        try { cb(msg); } catch { /* listener errors are its own */ }
      }
      return;
    }
    const ttl = (msg.ttl | 0) - 1;
    if (ttl <= 0) return; // drop silently; no nak-of-nak
    const nh = this.table.nextHop(msg.to);
    if (!nh) return;
    this.#sendToLink(nh, { ...msg, ttl });
  }

  // Sends a NAK back toward the origin naming this node as the failing hop.
  #emitNak(mid, origin, reason) {
    this.#emitNakHop(mid, origin, this.cfg.label, reason);
  }

  // Sends a NAK naming an explicit failing hop (this node for a local drop, the
  // next-hop label for a dead onward link). Best-effort: dropped if it cannot
  // be routed (no recursion).
  #emitNakHop(mid, origin, hop, reason) {
    if (!origin || origin.toLowerCase() === this.cfg.label.toLowerCase()) return;
    this.#routeControl(message.nak(mid, this.cfg.label, origin, hop, reason, message.DEFAULT_TTL));
  }

  // Sends a freshly-built ack/nak toward its destination, dropping silently if
  // there is no route (never producing a control-of-control).
  #routeControl(msg) {
    const nh = this.table.nextHop(msg.to);
    if (!nh) return;
    this.#sendToLink(nh, msg);
  }

  kill() {
    // Say goodbye before closing (protocol.md §8, reason 'shutdown'), so a peer learns
    // the close was deliberate instead of waiting out its probe timeout. Best-effort:
    // a link already broken simply cannot be told.
    for (const peer of this.links.keys()) {
      try { this.#sendToLink(peer, message.bye('shutdown')); } catch { /* going away */ }
    }
    if (this.hb) clearInterval(this.hb);
    if (this.server) this.server.close();
    for (const link of this.links.values()) closeAfterFlush(link.socket);
  }
}

function now() { return Math.floor(Date.now() / 1000); }
function nowMs() { return Date.now(); }

// thPrefix is the first 16 hex chars of a session's transcript hash, a compact
// session label for the harness's --sessions dump.
function thPrefix(session) {
  return session && session.h ? Buffer.from(session.h).toString('hex').slice(0, 16) : '';
}
