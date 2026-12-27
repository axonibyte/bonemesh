// Operational knobs (protocol.md §0): local behavior, never part of the wire
// contract, read once from the environment at node start. Two nodes with
// different values still interoperate.

// An optional minus sign, then one or more ASCII digits, and nothing else
// (protocol.md §0, spec/corpus/tunables.json). No `m` flag, so `$` is the end
// of the string and a trailing newline is refused.
const INT = /^-?[0-9]+$/;
const I64_MIN = -(1n << 63n);
const I64_MAX = (1n << 63n) - 1n;

// Reads one tunable value strictly: the exact value as a BigInt, or null if the
// input is not one. The value must fit a signed 64-bit integer, as in every
// other port; before 3.3.4 this port read any length of digits as a lossy Number.
export function parseTunableInt(v) {
  if (typeof v !== 'string' || !INT.test(v)) return null;
  const n = BigInt(v);
  return n < I64_MIN || n > I64_MAX ? null : n;
}

function envInt(name, fallback) {
  const n = parseTunableInt(process.env[name]);
  // The node holds tunables as Numbers, because every consumer does Number
  // arithmetic with them (Date.now(), timers, byte counts). So a value past
  // 2^53 -- accepted, since it is within 64 bits -- is held approximately:
  // 9223372036854775807 becomes 9223372036854775808. Every such value is far
  // beyond any meaningful timeout, frame count or byte mark, and accepting and
  // refusing exactly as the other ports do is what the corpus pins.
  return n === null ? fallback : Number(n);
}

export function loadTunables() {
  return {
    probeTimeoutMs: envInt('BONEMESH_PROBE_TIMEOUT_MS', 15000),
    idleMs: envInt('BONEMESH_IDLE_MS', 0),
    retryBaseMs: envInt('BONEMESH_RETRY_BASE_MS', 500),
    retryCapMs: envInt('BONEMESH_RETRY_CAP_MS', 30000),
    retryMaxMs: envInt('BONEMESH_RETRY_MAX_MS', 60000),
    rekeyMs: envInt('BONEMESH_REKEY_MS', 3600000),
    rekeyFrames: envInt('BONEMESH_REKEY_FRAMES', 65536),
    rekeyTimeoutMs: envInt('BONEMESH_REKEY_TIMEOUT_MS', 10000),
    keylogPath: process.env.BONEMESH_KEYLOG ?? '',
    // D27 (protocol.md §7): an app send is refused, whole, while its next hop's
    // link holds this many unwritten bytes; 0 = no mark.
    sendHwmBytes: envInt('BONEMESH_SEND_HWM_BYTES', 1048576),
  };
}
