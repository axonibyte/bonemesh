/*
 * Copyright (c) 2026 Axonibyte Innovations, LLC
 *
 *   Licensed under the Blue Oak Model License 1.0.0.
 *   See LICENSE for the full terms.
 */

package com.axonibyte.bonemesh.v3;

/**
 * A node's operational knobs (protocol.md &sect;0): local behavior, never part
 * of the wire contract, read once from the environment at node start. Two nodes
 * configured with different values still interoperate.
 *
 * @author Caleb L. Power
 */
final class Tunables {

  final long probeTimeoutMillis;
  final long idleMillis;
  final long retryBaseMillis;
  final long retryCapMillis;
  final long retryMaxMillis;
  final long rekeyMillis;
  final long rekeyFrames;
  final long rekeyTimeoutMillis;
  final String keylogPath;
  // An application send waits in the retry queue while its link holds this many
  // unwritten bytes; 0 = no mark (D27, protocol.md §7).
  final long sendHwmBytes;

  private Tunables() {
    this.probeTimeoutMillis = envLong("BONEMESH_PROBE_TIMEOUT_MS", 15000L);
    this.idleMillis = envLong("BONEMESH_IDLE_MS", 0L);
    this.retryBaseMillis = envLong("BONEMESH_RETRY_BASE_MS", 500L);
    this.retryCapMillis = envLong("BONEMESH_RETRY_CAP_MS", 30000L);
    this.retryMaxMillis = envLong("BONEMESH_RETRY_MAX_MS", 60000L);
    this.rekeyMillis = envLong("BONEMESH_REKEY_MS", 3600000L);
    this.rekeyFrames = envLong("BONEMESH_REKEY_FRAMES", 65536L);
    this.rekeyTimeoutMillis = envLong("BONEMESH_REKEY_TIMEOUT_MS", 10000L);
    String kl = System.getenv("BONEMESH_KEYLOG");
    this.keylogPath = kl == null ? "" : kl;
    this.sendHwmBytes = sendHwmFrom(System::getenv);
  }

  // BONEMESH_SEND_HWM_BYTES through an explicit lookup, so a test can check the
  // override without a process environment the JVM will not let it set.
  static long sendHwmFrom(java.util.function.Function<String, String> env) {
    return parseLong(env.apply("BONEMESH_SEND_HWM_BYTES"), 1L << 20);
  }

  // Package-visible test seam: build tunables with explicit values instead of
  // the environment (JDK 25 forbids reflective final-field writes).
  private Tunables(long probeTimeoutMillis, long idleMillis, long retryBaseMillis,
      long retryCapMillis, long retryMaxMillis, long rekeyMillis, long rekeyFrames,
      long rekeyTimeoutMillis) {
    this.probeTimeoutMillis = probeTimeoutMillis;
    this.idleMillis = idleMillis;
    this.retryBaseMillis = retryBaseMillis;
    this.retryCapMillis = retryCapMillis;
    this.retryMaxMillis = retryMaxMillis;
    this.rekeyMillis = rekeyMillis;
    this.rekeyFrames = rekeyFrames;
    this.rekeyTimeoutMillis = rekeyTimeoutMillis;
    this.keylogPath = "";
    this.sendHwmBytes = 1L << 20;
  }

  /** @return the tunables resolved from the current environment */
  static Tunables load() {
    return new Tunables();
  }

  // Explicit probe-timeout and idle; everything else at its pinned default.
  static Tunables forTest(long probeTimeoutMillis, long idleMillis) {
    return new Tunables(probeTimeoutMillis, idleMillis, 500L, 30000L, 60000L,
        3600000L, 65536L, 10000L);
  }

  // Explicit retry base and lifetime (0 lifetime disables retry); everything
  // else at its default.
  static Tunables forTestRetry(long retryBaseMillis, long retryMaxMillis) {
    return new Tunables(15000L, 0L, retryBaseMillis, 30000L, retryMaxMillis,
        3600000L, 65536L, 10000L);
  }

  // Explicit rekey frame threshold; everything else at its default.
  static Tunables forTestRekey(long rekeyFrames) {
    return new Tunables(15000L, 0L, 500L, 30000L, 60000L, 3600000L, rekeyFrames, 10000L);
  }

  // Explicit key-log path; everything else at its default.
  static Tunables forTestKeylog(String keylogPath) {
    return new Tunables(keylogPath);
  }

  private Tunables(String keylogPath) {
    this.probeTimeoutMillis = 15000L;
    this.idleMillis = 0L;
    this.retryBaseMillis = 500L;
    this.retryCapMillis = 30000L;
    this.retryMaxMillis = 60000L;
    this.rekeyMillis = 3600000L;
    this.rekeyFrames = 65536L;
    this.rekeyTimeoutMillis = 10000L;
    this.keylogPath = keylogPath;
    this.sendHwmBytes = 1L << 20;
  }

  // Explicit retry lifetime and send mark; everything else at its default.
  static Tunables forTestHwm(long retryMaxMillis, long sendHwmBytes) {
    return new Tunables(retryMaxMillis, sendHwmBytes);
  }

  private Tunables(long retryMaxMillis, long sendHwmBytes) {
    this.probeTimeoutMillis = 15000L;
    this.idleMillis = 0L;
    this.retryBaseMillis = 500L;
    this.retryCapMillis = 30000L;
    this.retryMaxMillis = retryMaxMillis;
    this.rekeyMillis = 3600000L;
    this.rekeyFrames = 65536L;
    this.rekeyTimeoutMillis = 10000L;
    this.keylogPath = "";
    this.sendHwmBytes = sendHwmBytes;
  }

  private static long envLong(String name, long fallback) {
    return parseLong(System.getenv(name), fallback);
  }

  private static long parseLong(String v, long fallback) {
    Long parsed = parse(v);
    return parsed == null ? fallback : parsed;
  }

  /**
   * Reads a BONEMESH_* integer value the one way protocol.md &sect;0 allows: an
   * optional minus sign, then one or more ASCII digits 0-9, and nothing else,
   * with a value that fits a {@code long}. Anything else -- including what
   * {@link Long#parseLong} alone would take: a leading '+' and non-ASCII digits
   * -- is refused, and surrounding whitespace is not trimmed. Package-visible
   * for {@link TunablesCheck}; spec/corpus/tunables.json pins the cases.
   *
   * @param v the raw value, possibly {@code null}
   * @return the value, or {@code null} if it is unset or malformed
   */
  static Long parse(String v) {
    if(v == null) return null;
    int start = v.startsWith("-") ? 1 : 0;
    if(start == v.length()) return null;
    for(int i = start; i < v.length(); i++) {
      char c = v.charAt(i);
      if(c < '0' || c > '9') return null;
    }
    try {
      return Long.parseLong(v);
    } catch(NumberFormatException e) {
      return null; // out of the signed 64-bit range
    }
  }
}
