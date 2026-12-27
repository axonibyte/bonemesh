/*
 * Copyright (c) 2026 Axonibyte Innovations, LLC
 *
 *   Licensed under the Blue Oak Model License 1.0.0.
 *   See LICENSE for the full terms.
 */

package com.axonibyte.bonemesh.v3;

import static org.junit.jupiter.api.Assertions.assertEquals;

import org.junit.jupiter.api.Test;

/**
 * Strict reading of BONEMESH_* values (protocol.md &sect;0).
 *
 * @author Caleb L. Power
 */
class TunablesParseTest {

  // The 29 cases of spec/corpus/tunables.json, duplicated on purpose: a tenant
  // cannot see spec/, and interop/check-tunables.sh is what stops this copy
  // drifting from the corpus.
  private static final Object[][] CASES = {
      {"0", 0L}, // zero
      {"1200", 1200L}, // plain
      {"-1", -1L}, // a minus sign is allowed
      {"-0", 0L}, // negative zero is zero
      {"007", 7L}, // leading zeros are decimal, not octal
      {"9223372036854775807", 9223372036854775807L}, // the signed 64-bit maximum
      {"-9223372036854775808", Long.MIN_VALUE}, // the signed 64-bit minimum
      {"", null}, // empty: unset
      {"+12", null}, // a plus sign is not part of the rule
      {"-", null}, // a sign with no digits
      {"+", null}, // a sign with no digits
      {"--1", null}, // two signs
      {" 12", null}, // leading whitespace
      {"12 ", null}, // trailing whitespace
      {"\t12", null}, // leading tab
      {"12\n", null}, // trailing newline (a regex `$` matches before it in several languages)
      {"\n12", null}, // leading newline
      {"1_000", null}, // digit separator
      {"1,000", null}, // thousands separator
      {"12abc", null}, // trailing text
      {"abc", null}, // no digits
      {"1.5", null}, // a decimal point
      {"1e3", null}, // an exponent
      {"0x10", null}, // a hex prefix
      {"\u0663", null}, // ARABIC-INDIC DIGIT THREE: a digit, but not ASCII
      {"\uff11\uff12", null}, // FULLWIDTH DIGITS ONE TWO
      {"9223372036854775808", null}, // one past the signed 64-bit maximum
      {"-9223372036854775809", null}, // one past the signed 64-bit minimum
      {"99999999999999999999999", null}, // far past the 64-bit range
  };

  @Test
  void parseFollowsTheCorpus() {
    assertEquals(29, CASES.length, "the mirror must hold every corpus case");
    for(Object[] c : CASES)
      assertEquals(c[1], Tunables.parse((String)c[0]), "parse(" + org.json.JSONObject.quote((String)c[0]) + ")");
  }
}
