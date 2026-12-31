// protocol.md §3.1: every implementation sets its socket behavior explicitly, so
// a peer cannot tell which language a node is written in from how its sockets
// behave. This file pins each row of that table for the JS port.
//
// Node cannot getsockopt an arbitrary option, so the properties split in two:
//
//   proven on a real socket here
//     - the default listener accepts an IPv4 peer (dual-stack where the host has
//       IPv6, the 0.0.0.0 fallback where it does not -- the test asserts which)
//     - the default listener is a wildcard: it accepts on a non-loopback address
//     - an explicit listenHost binds exactly that address (127.0.0.1 refuses a
//       dial to the host's other address, and ::1 where the host has IPv6)
//     - an explicit listenHost that cannot be bound fails start, never falls back
//     - a node restarted on its port binds through TIME_WAIT (SO_REUSEADDR)
//
//   proven only by a spy on the call (the option cannot be read back from JS)
//     - TCP_NODELAY on and SO_KEEPALIVE off, on every dialed and accepted socket
//     - listen({host:'::', backlog:65535, ipv6Only:false})
//     - the fallback decision (which bind errors fall back, and only when unset)
//     - dial order, one attempt at a time, autoSelectFamily:false, one 5 s deadline
//
// What this does NOT prove: that the kernel honors the 65535 backlog (it caps it
// at somaxconn / kern.ipc.soacceptqueue, which is not readable from JS) -- that is
// left to the interop tier. Nor, on a host without IPv6, that IPV6_V6ONLY is
// really cleared: the dual-stack branch below only runs where `::` can be bound.
// libuv 1.52 sets IPV6_V6ONLY to the ipv6Only flag explicitly on every AF_INET6
// bind (src/unix/tcp.c uv__tcp_bind), and SO_REUSEADDR unconditionally before
// bind, which is what the spied listen options and the TIME_WAIT test rest on.
import { test, mock } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import dns from 'node:dns';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { EventEmitter } from 'node:events';
import { Node, _dial, _listenAddress, DIAL_DEADLINE_MS, LISTEN_BACKLOG } from '../src/node.js';
import { build } from '../src/cert.js';
import { canonicalize } from '../src/canon.js';
import { mldsa65Generate } from '../src/crypto.js';

const MESH = 'acme-prod';

// The spec's numbers, written out here rather than read back from the module, so
// a change to the module's constant is a test failure and not an agreement.
const SPEC_BACKLOG = 65535;
const SPEC_DIAL_DEADLINE_MS = 5000;

// The bind errors that mean "this host has no IPv6", duplicated from the module on
// purpose. EAFNOSUPPORT and EADDRNOTAVAIL are the spec's; EPROTONOSUPPORT is what
// socket(AF_INET6) returns in a FreeBSD jail without ip6 (this host).
const NO_IPV6 = ['EAFNOSUPPORT', 'EADDRNOTAVAIL', 'EPROTONOSUPPORT'];

function newRoot() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ml-dsa-87');
  return { pubRaw: Buffer.from(publicKey.export({ format: 'jwk' }).pub, 'base64url'), privateKey };
}

function config(root, label, extra = {}) {
  const { pub, priv } = mldsa65Generate();
  const now = Math.floor(Date.now() / 1000);
  const cert = build(MESH, label, pub, now - 60, now + 3600);
  cert.sig = crypto.sign(null, Buffer.from(canonicalize(cert), 'utf8'), root.privateKey).toString('base64');
  return { label, mesh: MESH, rootPublic: root.pubRaw, cert, idPrivate: priv, ...extra };
}

const waitFor = (predicate, timeoutMs = 5000) => new Promise((resolve, reject) => {
  const started = Date.now();
  const tick = () => {
    if (predicate()) return resolve();
    if (Date.now() - started > timeoutMs) return reject(new Error('timeout'));
    setTimeout(tick, 20);
  };
  tick();
});

// Whether this host can bind `::` at all, asked of a throwaway socket. Returns
// null when it can, else the error code -- which must be a no-IPv6 code, or the
// premise of the branch below is wrong and the test says so.
async function ipv6Bindable() {
  return new Promise((resolve) => {
    const s = net.createServer();
    s.once('error', (e) => resolve(e.code));
    s.listen({ port: 0, host: '::', ipv6Only: false }, () => s.close(() => resolve(null)));
  });
}

// A raw TCP connect, answering 'ok' or the error code. No handshake: this asks
// only whether the listening socket accepts the address.
function tcpProbe(host, port) {
  return new Promise((resolve) => {
    const c = net.connect({ host, port, autoSelectFamily: false });
    c.once('connect', () => { c.destroy(); resolve('ok'); });
    c.once('error', (e) => resolve(e.code));
  });
}

function nonLoopbackIPv4() {
  for (const addrs of Object.values(os.networkInterfaces())) {
    for (const a of addrs || []) if (a.family === 'IPv4' && !a.internal) return a.address;
  }
  return null;
}

// Replaces obj[name] for the rest of the test.
function patch(t, obj, name, fn) {
  const real = obj[name];
  obj[name] = fn(real);
  t.after(() => { obj[name] = real; });
}

// Asserts start rejects with code. A node that starts anyway is killed, so the
// failure is reported rather than leaving a listener holding the test process open.
async function assertStartFails(t, cfg, code) {
  let node = null;
  await assert.rejects(Node.start(cfg, 0).then((n) => { node = n; t.after(() => n.kill()); }),
    (e) => e.code === code);
  assert.equal(node, null);
}

// ---- listen address -------------------------------------------------------

test('the default listener accepts an IPv4 peer: dual-stack, or 0.0.0.0 without IPv6', async (t) => {
  const root = newRoot();
  const v6 = await ipv6Bindable();
  if (v6 !== null) assert.ok(NO_IPV6.includes(v6), `binding :: failed with ${v6}, which is not a no-IPv6 error`);
  const beta = await Node.start(config(root, 'beta'), 0);
  const alpha = await Node.start(config(root, 'alpha', { listenHost: '127.0.0.1' }), 0);
  t.after(() => { alpha.kill(); beta.kill(); });
  const addr = beta.server.address();
  if (v6 === null) {
    t.diagnostic('host has IPv6: asserting the dual-stack branch');
    assert.deepEqual([addr.address, addr.family], ['::', 'IPv6']);
  } else {
    t.diagnostic(`host has no IPv6 (${v6}): asserting the 0.0.0.0 fallback branch`);
    assert.deepEqual([addr.address, addr.family], ['0.0.0.0', 'IPv4']);
  }
  // An IPv4 peer completes a whole handshake against it, either way.
  assert.equal(await alpha.connect('127.0.0.1', beta.port()), 'beta');
});

test('the default listener is a wildcard: it accepts on a non-loopback address', async (t) => {
  const lan = nonLoopbackIPv4();
  assert.ok(lan, 'no non-loopback IPv4 address on this host to dial');
  const node = await Node.start(config(newRoot(), 'beta'), 0);
  t.after(() => node.kill());
  assert.equal(await tcpProbe(lan, node.port()), 'ok');
});

test('an explicit listenHost binds exactly that address', async (t) => {
  const lan = nonLoopbackIPv4();
  assert.ok(lan, 'no non-loopback IPv4 address on this host to dial');
  const node = await Node.start(config(newRoot(), 'beta', { listenHost: '127.0.0.1' }), 0);
  t.after(() => node.kill());
  const addr = node.server.address();
  assert.deepEqual([addr.address, addr.family], ['127.0.0.1', 'IPv4']);
  // Control first: the listener is up and reachable where it was bound.
  assert.equal(await tcpProbe('127.0.0.1', node.port()), 'ok');
  assert.equal(await tcpProbe(lan, node.port()), 'ECONNREFUSED');
  if ((await ipv6Bindable()) === null) {
    assert.notEqual(await tcpProbe('::1', node.port()), 'ok', 'a 127.0.0.1 listener accepted a ::1 dial');
  }
});

test('an explicit listenHost that cannot be bound fails start and never falls back', async (t) => {
  // 192.0.2.1 is TEST-NET-1: never a local address, so bind fails EADDRNOTAVAIL --
  // one of the very codes that makes an UNSET host fall back.
  await assertStartFails(t, config(newRoot(), 'beta', { listenHost: '192.0.2.1' }), 'EADDRNOTAVAIL');
});

// Listen host (§3.1): a literal IP address, never a name, refused before any
// socket is made; the empty string means unset. The same vectors are in every
// port's suite, written out rather than shared.
const LISTEN_HOSTS_ACCEPTED = ['127.0.0.1', '0.0.0.0', '::', '::1', '2001:DB8::1', '1:2:3:4:5:6:1.2.3.4'];
const LISTEN_HOSTS_REFUSED = [
  'localhost', 'peer.example', '127.1', '01.2.3.4', '1.2.3.256', '1.2.3.4.5',
  '[::1]', 'fe80::1%1', '::ffff:127.0.0.1', ' 127.0.0.1', '127.0.0.1 ',
];

test('a listen host is a literal IP address', () => {
  for (const h of LISTEN_HOSTS_ACCEPTED) assert.doesNotThrow(() => _listenAddress(h), `listen host ${h} refused`);
  for (const h of LISTEN_HOSTS_REFUSED) {
    assert.throws(() => _listenAddress(h), /not a literal IP address/, `listen host ${JSON.stringify(h)} accepted`);
  }
});

test('a listen host that is not a literal is refused before any socket', async (t) => {
  const calls = [];
  patch(t, net.Server.prototype, 'listen', (real) => function spy(...args) {
    calls.push(args[0]);
    return real.apply(this, args);
  });
  for (const h of LISTEN_HOSTS_REFUSED) {
    // A node that starts anyway is killed, so a failure here never leaves a
    // listener holding the test process open.
    const started = Node.start(config(newRoot(), 'beta', { listenHost: h }), 0).then((n) => {
      n.kill();
      return n;
    });
    await assert.rejects(started, /not a literal IP address/, JSON.stringify(h));
  }
  assert.deepEqual(calls, [], 'a listen was attempted');
});

test('an empty listenHost is unset', async (t) => {
  const calls = [];
  patch(t, net.Server.prototype, 'listen', (real) => function spy(...args) {
    calls.push(args[0].host);
    return real.apply(this, args);
  });
  const node = await Node.start(config(newRoot(), 'beta', { listenHost: '' }), 0);
  t.after(() => node.kill());
  assert.equal(calls[0], '::');
});

test('listen asks for :: with v6only off and backlog 65535', async (t) => {
  const calls = [];
  patch(t, net.Server.prototype, 'listen', (real) => function spy(...args) {
    calls.push(args[0]);
    return real.apply(this, args);
  });
  const node = await Node.start(config(newRoot(), 'beta'), 0);
  t.after(() => node.kill());
  assert.deepEqual(calls[0], { port: 0, host: '::', backlog: SPEC_BACKLOG, ipv6Only: false });
  assert.equal(LISTEN_BACKLOG, SPEC_BACKLOG);
  // Whatever the host, every bind attempt carries the same backlog and flag.
  for (const c of calls) assert.deepEqual([c.backlog, c.ipv6Only], [SPEC_BACKLOG, false]);
});

// Makes binding `::` fail with code, and lets every other bind through.
function failV6Bind(t, code) {
  const hosts = [];
  patch(t, net.Server.prototype, 'listen', (real) => function spy(opts, ...rest) {
    hosts.push(opts.host);
    if (opts.host === '::') {
      const e = Object.assign(new Error(`listen ${code}`), { code });
      process.nextTick(() => this.emit('error', e));
      return this;
    }
    return real.call(this, opts, ...rest);
  });
  return hosts;
}

for (const code of NO_IPV6) {
  test(`unset listenHost falls back to 0.0.0.0 when :: fails ${code}`, async (t) => {
    const hosts = failV6Bind(t, code);
    const node = await Node.start(config(newRoot(), 'beta'), 0);
    t.after(() => node.kill());
    assert.deepEqual(hosts, ['::', '0.0.0.0']);
    assert.equal(node.server.address().address, '0.0.0.0');
  });
}

test('unset listenHost does not fall back on an unrelated bind error', async (t) => {
  const hosts = failV6Bind(t, 'EACCES');
  await assertStartFails(t, config(newRoot(), 'beta'), 'EACCES');
  assert.deepEqual(hosts, ['::']);
});

test('an explicit :: never falls back, even on a no-IPv6 error', async (t) => {
  const hosts = failV6Bind(t, 'EAFNOSUPPORT');
  await assertStartFails(t, config(newRoot(), 'beta', { listenHost: '::' }), 'EAFNOSUPPORT');
  assert.deepEqual(hosts, ['::']);
});

// ---- SO_REUSEADDR ---------------------------------------------------------

// Whether a TIME_WAIT connection holds local port `port`, read from the kernel's
// own table. Linux only (/proc/net/tcp*, state 06); null where it cannot be read.
// On this FreeBSD jail host netstat shows no loopback TIME_WAIT at all, and a
// plain bind without SO_REUSEADDR succeeds through one, so there the restart below
// cannot distinguish SO_REUSEADDR from its absence.
function timeWaitOn(port) {
  if (process.platform !== 'linux') return null;
  for (const f of ['/proc/net/tcp', '/proc/net/tcp6']) {
    let text;
    try { text = fs.readFileSync(f, 'utf8'); } catch { continue; }
    for (const line of text.split('\n').slice(1)) {
      const cols = line.trim().split(/\s+/);
      if (cols.length < 4) continue;
      if (parseInt(cols[1].split(':')[1], 16) === port && cols[3] === '06') return true;
    }
  }
  return false;
}

test('a node restarted on its port binds through TIME_WAIT', async (t) => {
  // Guards inherited behavior: libuv sets SO_REUSEADDR before every TCP bind, and
  // this port relies on that rather than setting it (Node exposes no way to). The
  // listener closes first, so its port is the side left in TIME_WAIT. Where the
  // kernel's table is readable (Linux) the TIME_WAIT is asserted present before the
  // rebind, so a pass there means the rebind really went through one; elsewhere
  // this proves only that a restart on the same port works.
  const root = newRoot();
  const first = await Node.start(config(root, 'beta'), 0);
  const port = first.port();
  const alpha = await Node.start(config(root, 'alpha'), 0);
  t.after(() => alpha.kill());
  assert.equal(await alpha.connect('127.0.0.1', port), 'beta');
  await waitFor(() => first.links.has('alpha')); // so kill() has a session to close
  first.kill();
  await waitFor(() => alpha.links.size === 0);
  const tw = timeWaitOn(port);
  if (tw === null) t.diagnostic(`TIME_WAIT not observable on ${process.platform}: restart only`);
  else assert.equal(tw, true, `no TIME_WAIT on port ${port} before the rebind: the test proves nothing`);
  const second = await Node.start(config(root, 'beta'), port);
  t.after(() => second.kill());
  assert.equal(second.port(), port);
});

// ---- TCP_NODELAY / SO_KEEPALIVE ----------------------------------------------

test('every dialed and accepted socket gets NODELAY on and KEEPALIVE off, explicitly', async (t) => {
  const noDelay = new Map();
  const keepAlive = new Map();
  const dialOpts = [];
  patch(t, net.Socket.prototype, 'setNoDelay', (real) => function spy(...a) {
    noDelay.set(this, a); return real.apply(this, a);
  });
  patch(t, net.Socket.prototype, 'setKeepAlive', (real) => function spy(...a) {
    keepAlive.set(this, a); return real.apply(this, a);
  });
  patch(t, net, 'connect', (real) => function spy(opts, ...rest) {
    dialOpts.push(opts); return real.call(this, opts, ...rest);
  });
  const root = newRoot();
  const alpha = await Node.start(config(root, 'alpha'), 0);
  const beta = await Node.start(config(root, 'beta'), 0);
  t.after(() => { alpha.kill(); beta.kill(); });
  assert.equal(await alpha.connect('127.0.0.1', beta.port()), 'beta');
  await waitFor(() => beta.links.has('alpha'));
  const dialed = alpha.links.get('beta').socket;
  const accepted = beta.links.get('alpha').socket;
  assert.deepEqual(noDelay.get(dialed), [true], 'dialed socket: setNoDelay(true) not called');
  assert.deepEqual(keepAlive.get(dialed), [false], 'dialed socket: setKeepAlive(false) not called');
  assert.deepEqual(noDelay.get(accepted), [true], 'accepted socket: setNoDelay(true) not called');
  assert.deepEqual(keepAlive.get(accepted), [false], 'accepted socket: setKeepAlive(false) not called');
  assert.ok(dialOpts.length > 0 && dialOpts.every((o) => o.autoSelectFamily === false),
    `a real dial raced address families: ${JSON.stringify(dialOpts)}`);
});

// ---- dial -----------------------------------------------------------------

// A connect attempt the test drives by hand: it connects or fails only when told.
class FakeSocket extends EventEmitter {
  constructor(opts) { super(); this.opts = opts; this.destroyed = false; }
  destroy() { if (!this.destroyed) { this.destroyed = true; this.emit('close'); } }
  setNoDelay() { return this; }
  setKeepAlive() { return this; }
}

// Stubs the resolver to answer addrs for 'peer.test', and net.connect to hand out
// FakeSockets. Records each lookup's options and the most attempts ever open at once.
function fakeDial(t, addrs) {
  const state = { attempts: [], lookups: [], maxOpen: 0 };
  patch(t, dns, 'lookup', () => function stub(host, opts, cb) {
    state.lookups.push({ host, opts });
    process.nextTick(() => cb(null, addrs.map((address) => ({ address, family: net.isIP(address) }))));
  });
  patch(t, net, 'connect', () => function stub(opts) {
    const s = new FakeSocket(opts);
    state.attempts.push(s);
    const open = state.attempts.filter((a) => !a.destroyed && !a.done).length;
    state.maxOpen = Math.max(state.maxOpen, open);
    s.on('error', () => {}); // the fake's own sink; the dialer adds its own
    return s;
  });
  t.mock.timers.enable({ apis: ['setTimeout', 'Date'], now: 0 });
  return state;
}

const flush = () => new Promise((r) => setImmediate(r));

function refuse(s) {
  s.done = true;
  s.emit('error', Object.assign(new Error('refused'), { code: 'ECONNREFUSED' }));
}

// The dial order (§3.1) depends only on the set the resolver gave: duplicates
// removed, IPv6 first, then IPv4, each ascending by address bytes, so 192.0.2.2
// comes before 192.0.2.10 where a text sort would not. The same set is in every
// port's suite, written out rather than shared.
test('dial tries the spec order of the resolver set', async (t) => {
  const st = fakeDial(t, ['192.0.2.2', '2001:db8::2', '192.0.2.10', '2001:db8::1', '192.0.2.2', '10.0.0.1', '2001:db8::1', '::1']);
  // The rejection is awaited from the start, so it is handled when it happens.
  const rejected = assert.rejects(_dial('peer.test', 7000));
  // Refuse every attempt as it starts (more rounds than addresses, so a dial
  // that tries too many still ends rather than waits on a mocked clock).
  for (let i = 0; i < 10; i++) {
    await flush();
    const open = st.attempts.find((a) => !a.done);
    if (open) refuse(open);
  }
  await rejected;
  assert.deepEqual(st.attempts.map((a) => a.opts.host),
    ['::1', '2001:db8::1', '2001:db8::2', '10.0.0.1', '192.0.2.2', '192.0.2.10']);
});

test('dial tries each address one at a time, never racing', async (t) => {
  const st = fakeDial(t, ['2001:db8::1', '192.0.2.1', '192.0.2.2']);
  const p = _dial('peer.test', 7000);
  await flush();
  assert.deepEqual(st.lookups.map((l) => [l.host, l.opts.all, l.opts.order]), [['peer.test', true, 'verbatim']]);
  assert.equal(st.attempts.length, 1, 'more than one attempt was started before the first ended');
  refuse(st.attempts[0]);
  await flush();
  assert.equal(st.attempts.length, 2);
  refuse(st.attempts[1]);
  await flush();
  assert.equal(st.attempts.length, 3);
  st.attempts[2].emit('connect');
  assert.equal(await p, st.attempts[2]);
  assert.deepEqual(st.attempts.map((a) => [a.opts.host, a.opts.port]),
    [['2001:db8::1', 7000], ['192.0.2.1', 7000], ['192.0.2.2', 7000]]);
  assert.ok(st.attempts.every((a) => a.opts.autoSelectFamily === false), 'an attempt raced address families');
  assert.equal(st.maxOpen, 1);
});

test('the first address may use the whole dial deadline: it is not divided', async (t) => {
  assert.equal(DIAL_DEADLINE_MS, SPEC_DIAL_DEADLINE_MS);
  const st = fakeDial(t, ['192.0.2.1', '192.0.2.2', '192.0.2.3']);
  const p = _dial('peer.test', 7000);
  await flush();
  t.mock.timers.tick(SPEC_DIAL_DEADLINE_MS - 100);
  await flush();
  assert.equal(st.attempts.length, 1, 'the first attempt was cut short and the next address tried');
  assert.equal(st.attempts[0].destroyed, false);
  st.attempts[0].emit('connect');
  assert.equal(await p, st.attempts[0]);
});

test('one deadline covers the whole dial: a later attempt gets only what remains', async (t) => {
  const st = fakeDial(t, ['192.0.2.1', '192.0.2.2', '192.0.2.3']);
  let settled = null;
  const p = _dial('peer.test', 7000).then(() => { settled = 'connected'; }, (e) => { settled = e; });
  await flush();
  t.mock.timers.tick(3000);
  refuse(st.attempts[0]);
  await flush();
  assert.equal(st.attempts.length, 2);
  t.mock.timers.tick(SPEC_DIAL_DEADLINE_MS - 3000 - 1);
  await flush();
  assert.equal(settled, null, 'the dial gave up before its deadline');
  t.mock.timers.tick(1);
  await flush();
  assert.ok(settled instanceof Error, `the dial outlived its ${SPEC_DIAL_DEADLINE_MS} ms deadline: ${settled}`);
  assert.equal(settled.code, 'ETIMEDOUT');
  assert.equal(st.attempts[1].destroyed, true, 'the timed-out attempt was left open');
  assert.equal(st.attempts.length, 2, 'an address was tried after the deadline');
  await p;
});

test('the deadline covers resolution too: a resolver that never answers times the dial out', async (t) => {
  patch(t, dns, 'lookup', () => function never() {});
  t.mock.timers.enable({ apis: ['setTimeout', 'Date'], now: 0 });
  let settled = null;
  const p = _dial('peer.test', 7000).then(() => { settled = 'connected'; }, (e) => { settled = e; });
  await flush();
  t.mock.timers.tick(SPEC_DIAL_DEADLINE_MS - 1);
  await flush();
  assert.equal(settled, null, 'the dial gave up before its deadline');
  t.mock.timers.tick(1);
  await flush();
  assert.ok(settled instanceof Error && settled.code === 'ETIMEDOUT', `a hung resolver held the dial past its deadline: ${settled}`);
  await p;
});

test('a dial whose every address fails reports the last failure', async (t) => {
  const st = fakeDial(t, ['192.0.2.1', '192.0.2.2']);
  const p = _dial('peer.test', 7000);
  await flush();
  refuse(st.attempts[0]);
  await flush();
  refuse(st.attempts[1]);
  await assert.rejects(p, (e) => e.code === 'ECONNREFUSED');
});

// ---- the interop driver ----------------------------------------------------

const DRIVER = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'bin', 'interop_node.js');

async function freePort() {
  const s = net.createServer();
  await new Promise((r) => s.listen({ port: 0, host: '127.0.0.1' }, r));
  const { port } = s.address();
  await new Promise((r) => s.close(r));
  return port;
}

test('the interop driver passes --listen-host through to the node', async (t) => {
  const lan = nonLoopbackIPv4();
  assert.ok(lan, 'no non-loopback IPv4 address on this host to dial');
  const root = newRoot();
  const cfg = config(root, 'beta');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'bm-driver-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const file = (name, body) => { const p = path.join(dir, name); fs.writeFileSync(p, body); return p; };
  const port = await freePort();
  const child = spawn(process.execPath, [DRIVER, 'listen', '--listen-host', '127.0.0.1', '--port', String(port),
    '--mesh', MESH, '--root-pub', file('root.pub', root.pubRaw.toString('base64')),
    '--cert', file('cert.json', JSON.stringify(cfg.cert)), '--id-priv', file('id.priv', cfg.idPrivate.toString('base64')),
    '--out', path.join(dir, 'out.jsonl'), '--seconds', '10'], { stdio: 'ignore' });
  t.after(() => child.kill());
  let up = '';
  const started = Date.now();
  while (up !== 'ok' && Date.now() - started < 8000) {
    up = await tcpProbe('127.0.0.1', port);
    if (up !== 'ok') await new Promise((r) => setTimeout(r, 50));
  }
  assert.equal(up, 'ok', 'the driver never listened on 127.0.0.1');
  assert.equal(await tcpProbe(lan, port), 'ECONNREFUSED', 'the driver ignored --listen-host and bound a wildcard');
});
