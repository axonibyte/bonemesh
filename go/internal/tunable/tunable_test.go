package tunable

import "testing"

// The 29 cases of spec/corpus/tunables.json, duplicated on purpose: a tenant
// cannot see spec/, and interop/check-tunables-go.sh is what stops this copy
// drifting from the corpus.
var cases = []struct {
	in    string
	valid bool
	value int64
}{
	{"0", true, 0},       // zero
	{"1200", true, 1200}, // plain
	{"-1", true, -1},     // a minus sign is allowed
	{"-0", true, 0},      // negative zero is zero
	{"007", true, 7},     // leading zeros are decimal, not octal
	{"9223372036854775807", true, 9223372036854775807},   // the signed 64-bit maximum
	{"-9223372036854775808", true, -9223372036854775808}, // the signed 64-bit minimum
	{"", false, 0},                        // empty: unset
	{"+12", false, 0},                     // a plus sign is not part of the rule
	{"-", false, 0},                       // a sign with no digits
	{"+", false, 0},                       // a sign with no digits
	{"--1", false, 0},                     // two signs
	{" 12", false, 0},                     // leading whitespace
	{"12 ", false, 0},                     // trailing whitespace
	{"\t12", false, 0},                    // leading tab
	{"12\n", false, 0},                    // trailing newline (a regex `$` matches before it in several languages)
	{"\n12", false, 0},                    // leading newline
	{"1_000", false, 0},                   // digit separator
	{"1,000", false, 0},                   // thousands separator
	{"12abc", false, 0},                   // trailing text
	{"abc", false, 0},                     // no digits
	{"1.5", false, 0},                     // a decimal point
	{"1e3", false, 0},                     // an exponent
	{"0x10", false, 0},                    // a hex prefix
	{"\u0663", false, 0},                  // ARABIC-INDIC DIGIT THREE: a digit, but not ASCII
	{"\uff11\uff12", false, 0},            // FULLWIDTH DIGITS ONE TWO
	{"9223372036854775808", false, 0},     // one past the signed 64-bit maximum
	{"-9223372036854775809", false, 0},    // one past the signed 64-bit minimum
	{"99999999999999999999999", false, 0}, // far past the 64-bit range
}

func TestParseFollowsTheCorpus(t *testing.T) {
	if len(cases) != 29 {
		t.Fatalf("mirror holds %d cases, the corpus 29", len(cases))
	}
	for _, c := range cases {
		got, ok := Parse(c.in)
		if ok != c.valid {
			t.Errorf("Parse(%q) accepted=%v, want %v", c.in, ok, c.valid)
			continue
		}
		if ok && got != c.value {
			t.Errorf("Parse(%q) = %d, want %d", c.in, got, c.value)
		}
	}
}
