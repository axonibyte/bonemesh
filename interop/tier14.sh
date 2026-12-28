#!/bin/sh
# Tier 14 — the pressure arm (D27, bonemesh-d26). One node pushes many multi-segment
# messages at one live link far past the send mark, and every message is accounted for.
#
# What 3.3.4 promises and this tier measures:
#   - a message is delivered WHOLE or not at all (never a partial reassembly);
#   - a send never silently loses a message: every message not delivered either returned
#     False AND carries a nak the origin can see (queue-full, expired), or was handed to a
#     link (True) that then died -- the one loss the protocol allows, and only in the
#     link-dead arm, and only for sends made BEFORE the kill;
#   - no message arrives twice.
# Two arms: live link (over the mark, retry queue drains) and link-dead (the sender aborts
# its transport mid-flood; wren's case). The oracle is fed a fabricated broken record first
# and must refuse it, so a green here is a measurement and not an absence.
#
# Python-only on purpose: the arm exists for coop's transport, which is the Python node;
# the drivers' contract has no flood mode and this tier does not pretend to be a matrix.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/.." && pwd)
cabin="$repo/go/bonemesh-ca"
mesh="tier14-mesh"
work=$(mktemp -d)
fail=0
cleanup() { kill $(jobs -p) 2>/dev/null || true; rm -rf "$work"; }
trap cleanup EXIT

ca() { "$cabin" "$@" >/dev/null 2>&1; }
sh "$here/ensure-bin.sh" go bonemesh-ca
PY="$here/drivers/python.sh"

COUNT=${TIER14_COUNT:-120}      # messages per arm
BYTES=${TIER14_BYTES:-50000}    # payload bytes: three segments at the 24000-byte split
SECONDS_UP=${TIER14_SECONDS:-25}
export BONEMESH_SEND_HWM_BYTES=${TIER14_HWM:-65536}   # a small mark so the flood crosses it at once
export BONEMESH_RETRY_MAX_MS=${BONEMESH_RETRY_MAX_MS:-10000}   # short, so an expired nak is observed inside the arm

free_port() {
  p=34900
  while :; do
    if (exec 3<>/dev/tcp/127.0.0.1/$p) 2>/dev/null; then exec 3>&- 3<&-; p=$((p + 1)); else echo "$p"; return; fi
  done
}

# --- the oracle ---------------------------------------------------------------------------
# usage: oracle RESULTS ARRIVALS ACKS BYTES ARM   (ARM = live | dead)
oracle() {
  python3 - "$@" <<'PYO'
import json, sys
results, arrivals, acks, size, arm = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4]), sys.argv[5]
def lines(p):
    try:
        return [json.loads(l) for l in open(p) if l.strip()]
    except FileNotFoundError:
        return []
R = lines(results); A = lines(arrivals); K = lines(acks)
bad = []
if not R: bad.append("no sends recorded")
seqs_sent = {r["seq"] for r in R}
# 1. whole or nothing
for a in A:
    if not isinstance(a.get("fill"), str) or len(a["fill"]) != size or "seq" not in a:
        bad.append(f"partial or corrupt arrival: seq={a.get('seq')} fill={len(a.get('fill') or '')} of {size}")
# 2. no duplicates
seen = {}
for a in A:
    seen[a.get("seq")] = seen.get(a.get("seq"), 0) + 1
dups = [s for s, n in seen.items() if n > 1]
if dups: bad.append(f"duplicate arrivals: {dups[:5]}")
arrived = set(seen)
unknown = arrived - seqs_sent
if unknown: bad.append(f"arrivals that were never sent: {sorted(unknown)[:5]}")
# 3. accounting by mid
naks = {k.get("mid"): k.get("reason") for k in K if k.get("type") == "nak"}
silent, lost_true = [], []
for r in R:
    if r["seq"] in arrived:
        continue
    if r["mid"] in naks:
        continue                         # refused and told: queue-full / expired
    if r["ok"] and arm == "dead" and r.get("phase") == "live":
        lost_true.append(r["seq"])       # handed to a link that then died: allowed, counted
        continue
    silent.append((r["seq"], r["ok"]))
if silent:
    bad.append(f"{len(silent)} message(s) neither delivered nor nak'd: {silent[:5]} (seq, send result)")
n_true = sum(1 for r in R if r["ok"]); n_false = len(R) - n_true
reasons = {}
for v in naks.values(): reasons[v] = reasons.get(v, 0) + 1
print(f"  {arm}: sent={len(R)} (True {n_true}, False {n_false}) arrived={len(arrived)} naks={reasons} lost-with-link={len(lost_true)}")
if arm == "live" and n_false == 0:
    bad.append("the flood never crossed the mark (no send returned False): the arm did not test pressure")
if bad:
    for b in bad: print("  FAIL:", b)
    sys.exit(1)
print(f"  {arm}: every message accounted for; no partial; no duplicate")
PYO
}

# --- oracle self-test: a broken record must fail, a sound one must pass ------------------
st="$work/selftest"; mkdir -p "$st"
printf '{"seq":0,"mid":"m0","ok":true,"at_ms":1,"phase":"live"}\n{"seq":1,"mid":"m1","ok":false,"at_ms":2,"phase":"live"}\n{"seq":2,"mid":"m2","ok":false,"at_ms":3,"phase":"live"}\n' > "$st/r.jsonl"
printf '{"seq":0,"fill":"xxxx"}\n{"seq":1,"fill":"xxxx"}\n' > "$st/a.jsonl"
printf '{"type":"nak","mid":"m2","reason":"queue-full"}\n' > "$st/k.jsonl"
oracle "$st/r.jsonl" "$st/a.jsonl" "$st/k.jsonl" 4 live >/dev/null || { echo "tier 14: SELF-TEST FAIL -- a sound record was rejected"; exit 1; }
printf '{"seq":0,"fill":"xxxx"}\n{"seq":1,"fill":"xx"}\n' > "$st/a2.jsonl"          # truncated
oracle "$st/r.jsonl" "$st/a2.jsonl" "$st/k.jsonl" 4 live >/dev/null 2>&1 && { echo "tier 14: SELF-TEST FAIL -- a partial arrival passed"; exit 1; }
printf '{"seq":0,"fill":"xxxx"}\n' > "$st/a3.jsonl"; : > "$st/k3.jsonl"               # seq 1,2 vanished, no nak
oracle "$st/r.jsonl" "$st/a3.jsonl" "$st/k3.jsonl" 4 live >/dev/null 2>&1 && { echo "tier 14: SELF-TEST FAIL -- a silent loss passed"; exit 1; }
printf '{"seq":0,"fill":"xxxx"}\n{"seq":0,"fill":"xxxx"}\n{"seq":1,"fill":"xxxx"}\n' > "$st/a4.jsonl"  # duplicate
oracle "$st/r.jsonl" "$st/a4.jsonl" "$st/k.jsonl" 4 live >/dev/null 2>&1 && { echo "tier 14: SELF-TEST FAIL -- a duplicate passed"; exit 1; }
printf '{"seq":0,"mid":"m0","ok":true,"at_ms":1,"phase":"live"}\n' > "$st/r5.jsonl"; printf '{"seq":0,"fill":"xxxx"}\n' > "$st/a5.jsonl"
oracle "$st/r5.jsonl" "$st/a5.jsonl" "$st/k3.jsonl" 4 live >/dev/null 2>&1 && { echo "tier 14: SELF-TEST FAIL -- a flood that never crossed the mark passed as pressure"; exit 1; }
echo "oracle self-test passed: partial, silent loss, duplicate and no-pressure all fail; a sound record passes"

# --- provisioning -------------------------------------------------------------------------
ca init-root --out "$work/ca"
for l in one two; do
  "$PY" keygen --id-pub "$work/$l.pub" --id-priv "$work/$l.priv"
  ca issue --root-priv "$work/ca/root.priv" --root-pub "$work/ca/root.pub" --mesh "$mesh" --label "$l" --key "$work/$l.pub" --days 1 --out "$work/$l.cert.json"
done

run_arm() { # $1 = live | dead
  arm=$1; kill_after=0; [ "$arm" = dead ] && kill_after=$((COUNT / 3))
  port=$(free_port); out="$work/$arm.arrivals.jsonl"; res="$work/$arm.results.jsonl"; acks="$work/$arm.acks.jsonl"
  : > "$out"; : > "$res"; : > "$acks"
  "$PY" listen --port "$port" --mesh "$mesh" --root-pub "$work/ca/root.pub" --cert "$work/one.cert.json" \
    --id-pub "$work/one.pub" --id-priv "$work/one.priv" --out "$out" --seconds $((SECONDS_UP + 8)) >"$work/$arm.listen.log" 2>&1 &
  lpid=$!   # python.sh execs, so this is the listener itself
  # The live arm stalls the receiver for the duration of the flood (SIGSTOP once the link
  # is up, SIGCONT after the last send): without that, whether the backlog crosses the
  # mark is a race against how fast the listener reads, and a fast host never crosses it.
  stall=0; [ "$arm" = live ] && stall=$lpid
  tries=0
  while ! (exec 3<>/dev/tcp/127.0.0.1/$port) 2>/dev/null; do tries=$((tries + 1)); [ "$tries" -gt 100 ] && break; sleep 0.1; done
  exec 3>&- 3<&- 2>/dev/null || true
  "$PY" flood --mesh "$mesh" --root-pub "$work/ca/root.pub" --cert "$work/two.cert.json" \
    --id-pub "$work/two.pub" --id-priv "$work/two.priv" --host 127.0.0.1 --port "$port" --to one \
    --count "$COUNT" --bytes "$BYTES" --kill-after "$kill_after" --stall-pid "$stall" --results "$res" --acks "$acks" --seconds "$SECONDS_UP" >"$work/$arm.flood.log" 2>&1 || true
  sleep 2
  echo "== arm: $arm (count=$COUNT bytes=$BYTES hwm=$BONEMESH_SEND_HWM_BYTES kill-after=$kill_after stall-receiver=$([ "$stall" = 0 ] && echo no || echo yes))"
  if oracle "$res" "$out" "$acks" "$BYTES" "$arm"; then :; else fail=1; tail -3 "$work/$arm.flood.log" "$work/$arm.listen.log" 2>/dev/null | sed 's/^/    /'; fi
  kill -CONT "$lpid" 2>/dev/null || true   # never leave a stopped listener for wait to hang on
  kill $(jobs -p) 2>/dev/null || true; wait 2>/dev/null || true
}

run_arm live
run_arm dead

if [ "$fail" = 0 ]; then echo "tier 14 PASS: the pressure arm holds on both arms"; else echo "tier 14 FAIL"; fi
exit $fail
