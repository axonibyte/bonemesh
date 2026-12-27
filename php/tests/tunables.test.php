<?php
// Strict tunable reading (protocol.md §0). The table mirrors every case in
// spec/corpus/tunables.json, duplicated here on purpose: this tenant syncs php/
// alone and cannot see spec/, and interop/check-tunables-php.sh is what stops
// this copy drifting from the corpus. Each row: input, the value read as a
// decimal string (null = refused, so the default is used), and why.
use Bonemesh\Tunables;

const TUNABLE_CASES = [
    ["0", '0', "zero"],
    ["1200", '1200', "plain"],
    ["-1", '-1', "a minus sign is allowed"],
    ["-0", '0', "negative zero is zero"],
    ["007", '7', "leading zeros are decimal, not octal"],
    ["9223372036854775807", '9223372036854775807', "the signed 64-bit maximum"],
    ["-9223372036854775808", '-9223372036854775808', "the signed 64-bit minimum"],
    ["", null, "empty: unset"],
    ["+12", null, "a plus sign is not part of the rule"],
    ["-", null, "a sign with no digits"],
    ["+", null, "a sign with no digits"],
    ["--1", null, "two signs"],
    [" 12", null, "leading whitespace"],
    ["12 ", null, "trailing whitespace"],
    ["\t12", null, "leading tab"],
    ["12\n", null, "trailing newline (a regex `\$` matches before it in several languages)"],
    ["\n12", null, "leading newline"],
    ["1_000", null, "digit separator"],
    ["1,000", null, "thousands separator"],
    ["12abc", null, "trailing text"],
    ["abc", null, "no digits"],
    ["1.5", null, "a decimal point"],
    ["1e3", null, "an exponent"],
    ["0x10", null, "a hex prefix"],
    ["\u{663}", null, "ARABIC-INDIC DIGIT THREE: a digit, but not ASCII"],
    ["\u{ff11}\u{ff12}", null, "FULLWIDTH DIGITS ONE TWO"],
    ["9223372036854775808", null, "one past the signed 64-bit maximum"],
    ["-9223372036854775809", null, "one past the signed 64-bit minimum"],
    ["99999999999999999999999", null, "far past the 64-bit range"],
];

test('every tunables corpus case reads as pinned', function () {
    assertEq(29, count(TUNABLE_CASES), 'the mirrored table lost or gained a case');
    foreach (TUNABLE_CASES as [$input, $want, $why]) {
        $got = Tunables::parse($input);
        $label = json_encode($input) . " ($why)";
        if ($want === null) {
            assertNull($got, "$label was accepted as " . var_export($got, true));
        } else {
            assertNotNull($got, "$label was refused");
            assertEq($want, (string) $got, $label);
        }
    }
});

// The other side: the environment path really goes through parse(), so a
// value the corpus refuses falls back to the default rather than being read.
test('a refused environment value falls back to the default', function () {
    foreach (["12\n", '+12', '9223372036854775808'] as $bad) {
        putenv("BONEMESH_PROBE_TIMEOUT_MS=$bad");
        assertEq(15000, Tunables::load()['probeTimeoutMs'], json_encode($bad) . ' was not ignored');
    }
    putenv('BONEMESH_PROBE_TIMEOUT_MS=-9223372036854775808');
    assertEq(PHP_INT_MIN, Tunables::load()['probeTimeoutMs'], 'the 64-bit minimum was not read');
    putenv('BONEMESH_PROBE_TIMEOUT_MS');
});
