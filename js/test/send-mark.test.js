// The send mark (protocol.md §7, defect D27): a link's unwritten backlog is
// bounded by refusing whole messages at the door, never by making a send wait
// (D26), and a refused message is queued whole or not at all.
//
// Most tests here put a stand-in link into a node that was never started: its
// socket reports a writableLength the test controls, which is the one thing the
// node reads (Node._unwritten). That makes "the link is over the mark" exact and
// deterministic. What the stand-in cannot prove is that the real socket's count
// is the right thing to read -- that it grows while a peer is not reading and
// falls as it drains. 'the mark reads the real socket' carries that claim. The
// relay tests run three real nodes, because a relayed frame only reaches the
// node through a live link; there the onward link is put over the mark by
// replacing _unwritten for that one link.
//
// What these tests do NOT prove: that two nodes under load settle at the mark.
// send-lock.test.js carries that.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { Node } from '../src/node.js';
import { build } from '../src/cert.js';
import { canonicalize } from '../src/canon.js';
import { mldsa65Generate } from '../src/crypto.js';
import { Transport } from '../src/transport.js';
import { classify } from '../src/frame.js';
import { split, MAX_SEGMENT_BYTES } from '../src/chunk.js';
import { loadTunables } from '../src/tunables.js';
import * as message from '../src/message.js';

const MESH = 'acme-prod';
// The retry queue's bound per destination, in segments (protocol.md §0). Stated
// here rather than imported, so the test checks the node's number against the
// spec's instead of against itself.
const RETRY_QUEUE_MAX = 64;
const KEY_A = Buffer.alloc(32, 0);
const KEY_B = Buffer.alloc(32, 1);

function newRoot() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ml-dsa-87');
  return { pubRaw: Buffer.from(publicKey.export({ format: 'jwk' }).pub, 'base64url'), privateKey };
}

function config(root, label) {
  const { pub, priv } = mldsa65Generate();
  const now = Math.floor(Date.now() / 1000);
  const cert = build(MESH, label, pub, now - 60, now + 3600);
  cert.sig = crypto.sign(null, Buffer.from(canonicalize(cert), 'utf8'), root.privateKey).toString('base64');
  return { label, mesh: MESH, rootPublic: root.pubRaw, cert, idPrivate: priv };
}

const waitFor = (predicate, timeoutMs = 10000) => new Promise((resolve) => {
  const started = Date.now();
  const tick = () => {
    if (predicate() || Date.now() - started > timeoutMs) return resolve();
    setTimeout(tick, 20);
  };
  tick();
});
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const ROOT = newRoot();

function bare() {
  const n = new Node(config(ROOT, 'self')); // never started: no server, no heartbeat
  n.tun.retryMaxMs = 100000;
  return n;
}

// A link whose socket nobody drains: every write stays counted as unwritten.
function stuckLink(n, label) {
  const socket = {
    writable: true,
    writableEnded: false,
    writableLength: 0,
    frames: [],
    write(b) {
      this.frames.push(b);
      this.writableLength += b.length;
      return false;
    },
    end() {},
    destroy() {},
  };
  const now = Date.now();
  n.links.set(label, {
    socket, transport: new Transport({ sendKey: KEY_A, receiveKey: KEY_B }), initiator: true,
    establishedAt: now, lastInbound: now, lastData: now, th: 'th',
  });
  n.table.observeNeighbor(label, 1);
  return socket;
}

function overTheMark(n, socket) {
  n.tun.sendHwmBytes = 1;
  socket.writableLength += 'backlog'.length;
  assert.ok(socket.writableLength >= n.tun.sendHwmBytes, 'precondition: the link is not over the mark');
}

function multi(k) {
  const p = { pad: 'x'.repeat((k - 1) * MAX_SEGMENT_BYTES + 100) };
  assert.equal(split('d'.repeat(32), 'self', 'peer', message.DEFAULT_TTL, p).length, k,
    `precondition: payload is not ${k} segments`);
  return p;
}

// count single-segment entries in dest's retry queue, laid out as the node's.
function fill(n, dest, count) {
  const q = [];
  const now = Date.now();
  for (let i = 0; i < count; i++) {
    q.push({ inner: message.data(String(i).padStart(32, '0'), 'self', dest, message.DEFAULT_TTL, {}),
      enqueuedAt: now, nextAt: now + 500, delay: 500 });
  }
  n.pending.set(dest, q);
}

test('the send mark defaults to one mebibyte and reads the environment', () => {
  delete process.env.BONEMESH_SEND_HWM_BYTES;
  assert.equal(loadTunables().sendHwmBytes, 1048576);
  process.env.BONEMESH_SEND_HWM_BYTES = '4096';
  assert.equal(loadTunables().sendHwmBytes, 4096);
  process.env.BONEMESH_SEND_HWM_BYTES = '0';
  assert.equal(loadTunables().sendHwmBytes, 0);
  process.env.BONEMESH_SEND_HWM_BYTES = '1_000';
  assert.equal(loadTunables().sendHwmBytes, 1048576, 'a malformed value was not ignored');
  delete process.env.BONEMESH_SEND_HWM_BYTES;
});

test('below the mark the whole message goes', () => {
  // Admission is decided once per message, so a message is never split across
  // the mark even though its first segment crosses it.
  const n = bare();
  n.tun.sendHwmBytes = 1;
  const s = stuckLink(n, 'peer');
  const { ok } = n.sendMid('peer', multi(3));
  assert.equal(ok, true, 'a send below the mark was refused');
  assert.equal(n.pending.has('peer'), false, 'segments went to the retry queue instead of the link');
  assert.equal(s.frames.length, 3, `only ${s.frames.length} of 3 segments reached the link`);
});

test('over the mark the whole message waits and nothing is written', () => {
  const n = bare();
  const s = stuckLink(n, 'peer');
  overTheMark(n, s);
  const before = s.frames.length;
  const { ok } = n.sendMid('peer', multi(3));
  assert.equal(ok, false, 'a send over the mark reported it was handed to the link');
  assert.equal(s.frames.length, before, 'the link took part of a message refused at the mark');
  assert.equal(n.pending.get('peer').length, 3, 'the retry queue does not hold the whole message');
});

test('a zero mark admits every send', () => {
  const n = bare();
  const s = stuckLink(n, 'peer');
  overTheMark(n, s);
  n.tun.sendHwmBytes = 0;
  assert.equal(n.send('peer', { x: 1 }), true, 'a send was refused with the mark disabled');
});

test('broadcast is held to the mark', () => {
  const n = bare();
  const s = stuckLink(n, 'peer');
  overTheMark(n, s);
  const before = s.frames.length;
  assert.equal(n.broadcast({ x: 1 }), 0, 'broadcast reported a send over the mark as handed on');
  assert.equal(s.frames.length, before);
  assert.equal(n.pending.get('peer').length, 1);
});

test('a message the queue cannot hold whole is refused and reported', () => {
  const n = bare();
  const acks = [];
  n.onAck((a) => acks.push(a));
  const s = stuckLink(n, 'peer');
  overTheMark(n, s);
  fill(n, 'peer', RETRY_QUEUE_MAX - 1);
  acks.length = 0;
  const { mid, ok } = n.sendMid('peer', multi(2));
  assert.equal(ok, false);
  assert.equal(n.pending.get('peer').length, RETRY_QUEUE_MAX - 1,
    'part of a message the queue could not hold whole was kept');
  assert.deepEqual(acks, [{ type: 'nak', mid, hop: 'self', reason: 'queue-full',
    to: 'self', from: 'self', ttl: message.DEFAULT_TTL }], 'the refusal was not reported to the origin');
});

test('a link that fails during the send queues the rest as one unit', () => {
  const n = bare();
  const acks = [];
  n.onAck((a) => acks.push(a));
  const s = stuckLink(n, 'peer');
  s.writable = false; // routed, but every write is now refused
  fill(n, 'peer', RETRY_QUEUE_MAX - 1);
  acks.length = 0;
  assert.equal(n.sendMid('peer', multi(2)).ok, false);
  assert.equal(n.pending.get('peer').length, RETRY_QUEUE_MAX - 1, 'the dead-link path queued part of a message');
  assert.deepEqual(acks.map((a) => a.reason), ['queue-full']);

  // And with room, all of it is queued.
  n.pending.clear();
  n.sendMid('peer', multi(3));
  assert.equal(n.pending.get('peer').length, 3);
});

test('a retry waits while its link is over the mark', () => {
  const n = bare();
  const s = stuckLink(n, 'peer');
  overTheMark(n, s);
  fill(n, 'peer', 1);
  const before = s.frames.length;
  n._drainRetries(Date.now() + 10000);
  assert.equal(n.pending.get('peer')?.length, 1, 'a retry was drained onto a link over the mark');
  assert.equal(s.frames.length, before, 'a retry wrote to a link over the mark');

  n.tun.sendHwmBytes = 0;
  n._drainRetries(Date.now() + 100000);
  assert.equal(n.pending.has('peer'), false, 'a retry was not sent once its link was under the mark');
});

test('control frames bypass the mark', () => {
  const n = bare();
  const s = stuckLink(n, 'peer');
  overTheMark(n, s);
  const before = s.frames.length;
  n._sweepLink(Date.now(), 'peer', n.links.get('peer')); // a probe and a route advertisement
  const peer = new Transport({ sendKey: KEY_B, receiveKey: KEY_A });
  const types = s.frames.slice(before).map((b) => peer.open(classify(b, 1 << 20).obj).type);
  assert.deepEqual(types, ['probe', 'disco'], 'control frames were held back by the send mark');
});

// origin -- relay -- next, with relay's link to next reported over the mark.
async function threeInALine(t) {
  const origin = await Node.start(config(ROOT, 'origin'), 0);
  const relay = await Node.start(config(ROOT, 'relay'), 0);
  const next = await Node.start(config(ROOT, 'next'), 0);
  t.after(() => { origin.kill(); relay.kill(); next.kill(); });
  await origin.connect('127.0.0.1', relay.port());
  await relay.connect('127.0.0.1', next.port());
  await waitFor(() => origin.routeTable().next !== undefined, 10000);
  assert.ok(origin.routeTable().next, 'precondition: origin never learned a route to next');
  return { origin, relay, next };
}

test('relayed data over the mark is dropped and naked congested', async (t) => {
  // Both sides: next never receives it, and the origin gets the nak.
  const { origin, relay, next } = await threeInALine(t);
  const real = relay._unwritten.bind(relay);
  relay.tun.sendHwmBytes = 1;
  relay._unwritten = (link) => (link === relay.links.get('next') ? 1 << 30 : real(link));
  const acks = [];
  const got = [];
  origin.onAck((a) => acks.push(a));
  next.onMessage((p) => got.push(p));
  const { mid, ok } = origin.sendMid('next', { x: 1 });
  assert.equal(ok, true, 'precondition: origin to relay is not over any mark');
  await waitFor(() => acks.length > 0, 5000);
  assert.equal(acks.length, 1, 'the origin was not told its relayed message was dropped');
  const nak = acks[0];
  assert.deepEqual([nak.type, nak.reason, nak.mid, nak.hop], ['nak', 'congested', mid, 'next']);
  await sleep(500);
  assert.deepEqual(got, [], 'a relayed segment went onto a link over the mark');
});

test('relayed data below the mark is forwarded', async (t) => {
  const { origin, relay, next } = await threeInALine(t);
  relay.tun.sendHwmBytes = 1 << 20;
  const got = [];
  next.onMessage((p) => got.push(p));
  origin.send('next', { x: 1 });
  await waitFor(() => got.length > 0, 5000);
  assert.deepEqual(got, [{ x: 1 }], 'a relayed segment below the mark was not forwarded');
});

test('the mark reads the real socket and clears as it drains', async (t) => {
  // The seam the tests above stub, read for real: a peer that stops reading
  // drives the socket's buffer over the mark, sends are then refused, and once
  // the peer reads again the count falls and sends go.
  const alpha = await Node.start(config(ROOT, 'alpha'), 0);
  const beta = await Node.start(config(ROOT, 'beta'), 0);
  t.after(() => { alpha.kill(); beta.kill(); });
  alpha.tun.sendHwmBytes = 64 * 1024;
  alpha.tun.retryMaxMs = 0;
  const got = [];
  beta.onMessage((p) => got.push(p));
  await alpha.connect('127.0.0.1', beta.port());
  await waitFor(() => alpha.links.has('beta') && beta.links.has('alpha'), 5000);
  beta.links.get('alpha').socket.pause();
  const link = alpha.links.get('beta');
  const pad = 'x'.repeat(20000);
  let refusedAt = null;
  for (let i = 0; i < 5000; i++) {
    if (!alpha.send('beta', { i, pad })) { refusedAt = i; break; }
    await new Promise((r) => setImmediate(r));
  }
  assert.notEqual(refusedAt, null, 'no send was ever refused while the peer was not reading');
  assert.ok(link.socket.writableLength >= 64 * 1024, 'a send was refused below the mark');

  beta.links.get('alpha').socket.resume();
  await waitFor(() => link.socket.writableLength === 0, 30000);
  assert.equal(link.socket.writableLength, 0, "the socket's buffer never drained");
  assert.equal(alpha.send('beta', { after: true }), true, 'a drained link was refused');
  await waitFor(() => got.some((p) => p.after), 30000);
  assert.equal(got.length, refusedAt + 1, 'a message admitted below the mark was lost');
});
