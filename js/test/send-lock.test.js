// D26: when both ends of a link send at once, neither may wedge the other.
//
// Go, Rust, Java and Elixir wrote each frame from a context that held what the
// read side needed (a lock, or the one process that reads), and PHP waited up to
// 5 s inside a send with its one loop not reading; two such peers flooding each
// other stopped draining each other for good. This port never had that shape --
// socket.write buffers and returns -- so this is the same oracle every port now
// carries, there to keep it that way. Its close was already bounded (D23,
// close-flush.test.js).
//
// What this does not prove: anything about memory. Since 3.3.4 an app send is
// refused while its link is over the send mark (D27); send-mark.test.js carries
// that bound.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { Node } from '../src/node.js';
import { build } from '../src/cert.js';
import { canonicalize } from '../src/canon.js';
import { mldsa65Generate } from '../src/crypto.js';

const MESH = 'acme-prod';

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

const waitFor = (predicate, timeoutMs) => new Promise((resolve) => {
  const started = Date.now();
  const tick = () => {
    if (predicate() || Date.now() - started > timeoutMs) return resolve();
    setTimeout(tick, 20);
  };
  tick();
});

test('both ends sending at once do not wedge the link', async () => {
  const count = 1500;
  const pad = 'x'.repeat(8000);
  const root = newRoot();
  const alpha = await Node.start(config(root, 'alpha'), 0);
  const beta = await Node.start(config(root, 'beta'), 0);
  try {
    let atAlpha = 0;
    let atBeta = 0;
    // Count only the flood's own payloads: the warm-up below may be retried (F2).
    alpha.onMessage((p) => { if (p.pad) atAlpha++; });
    beta.onMessage((p) => { if (p.pad) atBeta++; });
    await alpha.connect('127.0.0.1', beta.port());
    await waitFor(() => beta.send('alpha', { warm: true }) , 5000);
    await waitFor(() => alpha.routeTable().beta && beta.routeTable().alpha, 5000);

    // A refused send is resent below, as a caller does (D27); the nodes' own
    // retry queues are off for the flood so each payload is delivered once.
    alpha.tun.retryMaxMs = 0;
    beta.tun.retryMaxMs = 0;
    const flood = async (node, to) => {
      for (let i = 0; i < count; i++) {
        // Over the send mark (D27) a send is refused rather than made to wait; a
        // caller backs off and sends again.
        while (!node.send(to, { i, pad })) await new Promise((r) => setTimeout(r, 5));
        if (i % 50 === 0) await new Promise((r) => setImmediate(r)); // let the readers run
      }
    };
    await Promise.all([flood(alpha, 'beta'), flood(beta, 'alpha')]);
    await waitFor(() => atAlpha >= count && atBeta >= count, 120_000);
    assert.deepEqual([atAlpha, atBeta], [count, count], 'link wedged');
  } finally {
    alpha.kill();
    beta.kill();
  }
});
