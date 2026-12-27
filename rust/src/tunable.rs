//! Reading a `BONEMESH_*` integer value the one way protocol.md §0 allows: an
//! optional minus sign, then one or more ASCII digits `0`-`9`, and nothing
//! else, with a value that fits an `i64`. Anything else is refused, so the
//! caller uses the tunable's default rather than a partial reading.
//! `spec/corpus/tunables.json` pins the cases for all seven ports.
//!
//! Public only so the corpus checker (`src/bin/interop_checks.rs`) can reach
//! it; hidden from the docs, and not part of the node's surface.

/// The value of `s`, or `None` if `s` is not a strictly well-formed signed
/// 64-bit decimal integer.
pub fn parse(s: &str) -> Option<i64> {
    let digits = s.strip_prefix('-').unwrap_or(s);
    // `str::parse::<i64>` alone also accepts a leading '+'; requiring every
    // byte to be ASCII 0-9 refuses that and any non-ASCII digit.
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok() // None past the i64 range
}

#[cfg(test)]
mod tests {
    use super::parse;

    /// The 29 cases of spec/corpus/tunables.json, duplicated on purpose: a
    /// tenant cannot see spec/, and interop/check-tunables-rust.sh is what
    /// stops this copy drifting from the corpus.
    const CASES: &[(&str, Option<i64>)] = &[
        ("0", Some(0)),                                     // zero
        ("1200", Some(1200)),                               // plain
        ("-1", Some(-1)),                                   // a minus sign is allowed
        ("-0", Some(0)),                                    // negative zero is zero
        ("007", Some(7)),                                   // leading zeros are decimal, not octal
        ("9223372036854775807", Some(9223372036854775807)), // the signed 64-bit maximum
        ("-9223372036854775808", Some(i64::MIN)),           // the signed 64-bit minimum
        ("", None),                                         // empty: unset
        ("+12", None),                                      // a plus sign is not part of the rule
        ("-", None),                                        // a sign with no digits
        ("+", None),                                        // a sign with no digits
        ("--1", None),                                      // two signs
        (" 12", None),                                      // leading whitespace
        ("12 ", None),                                      // trailing whitespace
        ("\t12", None),                                     // leading tab
        ("12\n", None), // trailing newline (a regex `$` matches before it in several languages)
        ("\n12", None), // leading newline
        ("1_000", None), // digit separator
        ("1,000", None), // thousands separator
        ("12abc", None), // trailing text
        ("abc", None),  // no digits
        ("1.5", None),  // a decimal point
        ("1e3", None),  // an exponent
        ("0x10", None), // a hex prefix
        ("\u{663}", None), // ARABIC-INDIC DIGIT THREE: a digit, but not ASCII
        ("\u{ff11}\u{ff12}", None), // FULLWIDTH DIGITS ONE TWO
        ("9223372036854775808", None), // one past the signed 64-bit maximum
        ("-9223372036854775809", None), // one past the signed 64-bit minimum
        ("99999999999999999999999", None), // far past the 64-bit range
    ];

    #[test]
    fn parse_follows_the_corpus() {
        assert_eq!(CASES.len(), 29, "the mirror must hold every corpus case");
        for (input, want) in CASES {
            assert_eq!(parse(input), *want, "parse({input:?})");
        }
    }
}
