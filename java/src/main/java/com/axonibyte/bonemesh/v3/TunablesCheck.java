/*
 * Copyright (c) 2026 Axonibyte Innovations, LLC
 *
 *   Licensed under the Blue Oak Model License 1.0.0.
 *   See LICENSE for the full terms.
 */

package com.axonibyte.bonemesh.v3;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;

import org.json.JSONArray;
import org.json.JSONObject;

/**
 * Cross-language tunable-value check: reads the shared corpus
 * (spec/corpus/tunables.json) and confirms this implementation accepts exactly
 * the inputs it marks valid, reading exactly the value given, and refuses
 * every other.
 *
 * <p>Invoked by interop/check-tunables.sh; exits non-zero on any disagreement.</p>
 *
 * @author Caleb L. Power
 */
public final class TunablesCheck {

  private TunablesCheck() { }

  /**
   * Runs the check.
   *
   * @param args a single argument: the path to tunables.json
   * @throws Exception if the corpus cannot be read
   */
  public static void main(String[] args) throws Exception {
    if(args.length != 1) {
      System.err.println("usage: TunablesCheck <path-to-tunables.json>");
      System.exit(2);
    }
    JSONObject doc = new JSONObject(
        new String(Files.readAllBytes(Paths.get(args[0])), StandardCharsets.UTF_8));
    JSONArray cases = doc.optJSONArray("cases");
    if(cases == null || cases.isEmpty()) {
      System.out.println("FAIL tunables: corpus has no cases");
      System.exit(1);
    }
    int fails = 0;
    for(int i = 0; i < cases.length(); i++) {
      JSONObject c = cases.getJSONObject(i);
      String input = c.getString("input");
      boolean valid = c.getBoolean("valid");
      Long got = Tunables.parse(input);
      if(valid && got == null) {
        System.out.println("FAIL tunables " + JSONObject.quote(input) + ": refused, want " + c.getString("value"));
        fails++;
      } else if(valid && !got.toString().equals(c.getString("value"))) {
        System.out.println("FAIL tunables " + JSONObject.quote(input) + ": read " + got + ", want " + c.getString("value"));
        fails++;
      } else if(!valid && got != null) {
        System.out.println("FAIL tunables " + JSONObject.quote(input) + ": accepted as " + got
            + ", want refused (" + c.getString("why") + ")");
        fails++;
      }
    }
    System.out.println("tunables: " + cases.length() + " cases checked, " + fails + " failed");
    if(fails > 0) System.exit(1);
  }
}
