// Strict tunable reading (protocol.md §0). The 29 cases of
// spec/corpus/tunables.json, duplicated deliberately: this tenant cannot see
// spec/, and interop/check-tunables-js.sh is what stops this copy drifting from
// the corpus.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { loadTunables, parseTunableInt } from '../src/tunables.js';

// [input, the value read as a decimal string, or null for "refused"]
const CASES = [
  ['0', '0'], ['1200', '1200'], ['-1', '-1'], ['-0', '0'], ['007', '7'],
  ['9223372036854775807', '9223372036854775807'],
  ['-9223372036854775808', '-9223372036854775808'],
  ['', null], ['+12', null], ['-', null], ['+', null], ['--1', null],
  [' 12', null], ['12 ', null], ['\t12', null], ['12\n', null], ['\n12', null],
  ['1_000', null], ['1,000', null], ['12abc', null], ['abc', null],
  ['1.5', null], ['1e3', null], ['0x10', null],
  ['٣', null], ['１２', null],
  ['9223372036854775808', null], ['-9223372036854775809', null],
  ['99999999999999999999999', null],
];

test('a tunable value is read exactly, or refused, as the corpus pins', () => {
  assert.equal(CASES.length, 29);
  for (const [raw, want] of CASES) {
    const got = parseTunableInt(raw);
    assert.equal(got === null ? null : got.toString(), want, `${JSON.stringify(raw)}`);
  }
});

test('a node reads the environment through the same rule', () => {
  // Through the environment, as a node does: a refused value falls back to the
  // default, and an accepted one is the Number of the exact value -- which past
  // 2^53 is approximate, as tunables.js says.
  const saved = process.env.BONEMESH_PROBE_TIMEOUT_MS;
  try {
    for (const [raw, want] of CASES) {
      process.env.BONEMESH_PROBE_TIMEOUT_MS = raw;
      const got = loadTunables().probeTimeoutMs;
      const expect = want === null ? 15000 : Number(BigInt(want));
      assert.equal(got, expect, `${JSON.stringify(raw)}`);
    }
  } finally {
    if (saved === undefined) delete process.env.BONEMESH_PROBE_TIMEOUT_MS;
    else process.env.BONEMESH_PROBE_TIMEOUT_MS = saved;
  }
});
