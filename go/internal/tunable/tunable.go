// Package tunable reads a BONEMESH_* integer value the one way protocol.md §0
// allows: an optional minus sign, then one or more ASCII digits 0-9, and
// nothing else, with a value that fits a signed 64-bit integer. Anything else
// is refused, so the caller uses the tunable's default rather than a partial
// reading. spec/corpus/tunables.json pins the cases for all seven ports.
//
// Internal, so the parser is shared by the node and the corpus checker
// without becoming part of the node's public surface.
package tunable

import "strconv"

// Parse returns the value of s and true, or 0 and false if s is not a
// strictly well-formed signed 64-bit decimal integer.
func Parse(s string) (int64, bool) {
	digits := s
	if len(digits) > 0 && digits[0] == '-' {
		digits = digits[1:]
	}
	if digits == "" {
		return 0, false
	}
	// strconv.ParseInt alone also accepts a leading '+'; checking every byte
	// is ASCII 0-9 refuses that and any non-ASCII digit (all of whose UTF-8
	// bytes are >= 0x80).
	for i := 0; i < len(digits); i++ {
		if digits[i] < '0' || digits[i] > '9' {
			return 0, false
		}
	}
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return 0, false // out of the signed 64-bit range
	}
	return v, true
}
