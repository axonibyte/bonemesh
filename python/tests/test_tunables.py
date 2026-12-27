"""Tunable parsing (protocol.md section 0).

These are local knobs, never part of the wire contract, but how a malformed value is
treated is still a behaviour two implementations can disagree about -- and two did.
"""

from bonemesh.tunables import load_tunables


# The 29 cases of spec/corpus/tunables.json, duplicated deliberately: this tenant
# cannot see spec/, and interop/check-tunables-python.sh is what stops this copy
# drifting from the corpus. (input, the value read, or None for "refused").
CORPUS_CASES = [
    ("0", 0), ("1200", 1200), ("-1", -1), ("-0", 0), ("007", 7),
    ("9223372036854775807", 9223372036854775807),
    ("-9223372036854775808", -9223372036854775808),
    ("", None), ("+12", None), ("-", None), ("+", None), ("--1", None),
    (" 12", None), ("12 ", None), ("\t12", None), ("12\n", None), ("\n12", None),
    ("1_000", None), ("1,000", None), ("12abc", None), ("abc", None),
    ("1.5", None), ("1e3", None), ("0x10", None),
    ("\u0663", None), ("\uff11\uff12", None),
    ("9223372036854775808", None), ("-9223372036854775809", None),
    ("99999999999999999999999", None),
]


def test_a_tunable_value_is_parsed_strictly(monkeypatch):
    # protocol.md section 0: an optional minus sign, then ASCII digits, and nothing
    # else, within the signed 64-bit range. int() accepts digit separators and
    # surrounding whitespace, so int("1_000") is 1000 and int(" 12 ") is 12; a
    # pattern ending in "$" also matched "12\n", and Python's int is unbounded, so
    # this port read values every other port refused. All now fall back.
    # Read through the environment, as a node does, not through parse_int alone.
    assert len(CORPUS_CASES) == 29
    for raw, want in CORPUS_CASES:
        monkeypatch.setenv("BONEMESH_PROBE_TIMEOUT_MS", raw)
        got = load_tunables().probe_timeout_ms
        if want is None:
            assert got == 15000, f"{raw!r} was not ignored (read {got})"
        else:
            assert got == want, f"{raw!r} read {got}, want {want}"


def test_the_send_mark_defaults_to_one_mebibyte_and_reads_the_environment(monkeypatch):
    # D27 (protocol.md section 0 and 7).
    monkeypatch.delenv("BONEMESH_SEND_HWM_BYTES", raising=False)
    assert load_tunables().send_hwm_bytes == 1048576
    monkeypatch.setenv("BONEMESH_SEND_HWM_BYTES", "4096")
    assert load_tunables().send_hwm_bytes == 4096
    monkeypatch.setenv("BONEMESH_SEND_HWM_BYTES", "0")
    assert load_tunables().send_hwm_bytes == 0
    monkeypatch.setenv("BONEMESH_SEND_HWM_BYTES", "1_000")
    assert load_tunables().send_hwm_bytes == 1048576
