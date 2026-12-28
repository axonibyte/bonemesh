// D29's property, asserted for this port: a peer given by literal IP is dialled
// as that IP and never handed to the name resolver.
//
// D29 was an Elixir defect (OTP sends even a literal string through its native
// lookup helper, which under load can answer nxdomain). This port holds the
// property because net.connect connects to an IP literal directly and only
// calls dns.lookup for a name -- but nothing pinned that, so a later change to
// connect (an explicit lookup, say, to pick an address family) would bring the
// lookup back without a test noticing.
//
// Oracle: dns.lookup, which net.connect uses for a name, is counted for one
// dial. A dial by literal must make no call; the control dials the same peer by
// name and must make at least one, so a zero means "not looked up" and not
// "not measured".
//
// What this does NOT prove: anything about hostnames, which are still looked up.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import dns from 'node:dns';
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

// Counts dns.lookup calls until the test ends.
function countLookups(t) {
  const calls = [];
  const real = dns.lookup;
  dns.lookup = function counted(host, ...rest) {
    calls.push(host);
    return real.call(this, host, ...rest);
  };
  t.after(() => { dns.lookup = real; });
  return calls;
}

async function pair(t) {
  const root = newRoot();
  const alpha = await Node.start(config(root, 'alpha'), 0);
  const beta = await Node.start(config(root, 'beta'), 0);
  t.after(() => { alpha.kill(); beta.kill(); });
  return { alpha, beta };
}

test('a literal IP is dialled without a lookup', async (t) => {
  const { alpha, beta } = await pair(t);
  const calls = countLookups(t);
  assert.equal(await alpha.connect('127.0.0.1', beta.port()), 'beta');
  assert.deepEqual(calls, [], 'dialling a literal IP went through the resolver');
});

test('control: a name is looked up, and the counter sees it', async (t) => {
  const { alpha, beta } = await pair(t);
  const calls = countLookups(t);
  assert.equal(await alpha.connect('localhost', beta.port()), 'beta');
  assert.ok(calls.includes('localhost'), `a dial by name made no counted lookup: ${JSON.stringify(calls)}`);
});
