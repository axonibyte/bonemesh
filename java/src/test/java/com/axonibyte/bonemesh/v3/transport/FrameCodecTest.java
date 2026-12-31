/*
 * Copyright (c) 2026 Axonibyte Innovations, LLC
 *
 *   Licensed under the Blue Oak Model License 1.0.0.
 *   See LICENSE for the full terms.
 */

package com.axonibyte.bonemesh.v3.transport;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;

import org.junit.jupiter.api.Test;

/**
 * Frame classification tests. The cases mirror the shared corpus
 * (spec/corpus/framing.json); byte-for-byte agreement between this classifier
 * and the Go one over that corpus is additionally checked on the driver by
 * interop/check-framing.sh (see FrameCheck).
 */
public class FrameCodecTest {

  private static byte[] ascii(String s) {
    return s.getBytes(StandardCharsets.US_ASCII);
  }

  private void expectAccept(byte[] raw) {
    FrameCodec.Verdict v = FrameCodec.classify(raw, FrameCodec.TRANSPORT_CAP);
    assertTrue(v.accepted(), "expected accept, got reject(" + v.reason() + ")");
  }

  private void expectReject(byte[] raw, String reason) {
    FrameCodec.Verdict v = FrameCodec.classify(raw, FrameCodec.TRANSPORT_CAP);
    assertFalse(v.accepted(), "expected reject(" + reason + "), got accept");
    assertEquals(reason, v.reason());
  }

  @Test void simpleObjectAccepts() {
    expectAccept(ascii("{\"a\":1}\n"));
  }

  @Test void missingTrailingNewlineRejected() {
    expectReject(ascii("{\"a\":1}"), "no-newline");
  }

  @Test void emptyLineRejected() {
    expectReject(ascii("\n"), "empty");
  }

  @Test void notJsonRejected() {
    expectReject(ascii("not json\n"), "invalid-json");
  }

  @Test void jsonArrayRejectedAsNotAnObject() {
    expectReject(ascii("[1,2,3]\n"), "not-an-object");
  }

  @Test void interiorNewlineSplitsFrameAndFailsJson() {
    // Bytes: {"a": <newline> 1} <newline> — the reader stops at the first
    // newline, leaving the invalid fragment {"a": to parse.
    expectReject(ascii("{\"a\":\n1}\n"), "invalid-json");
  }

  @Test void invalidUtf8Rejected() {
    byte[] raw = new byte[] { '{', '"', 'a', '"', ':', '"', (byte) 0xff, '"', '}', '\n' };
    expectReject(raw, "invalid-utf8");
  }

  @Test void trailingGarbageAfterObjectRejected() {
    expectReject(ascii("{\"a\":1} X\n"), "trailing-data");
  }

  // Lenient-JSON inputs that org.json's default tokener accepts but a strict
  // RFC 8259 parser (and the other five implementations) reject. These guard
  // the wire-compatibility divergence cured in 3.1.0; each mirrors a
  // 'lenient-*' case in spec/corpus/framing.json.

  @Test void unquotedKeyRejected() {
    expectReject(ascii("{a:1}\n"), "invalid-json");
  }

  @Test void singleQuotedStringRejected() {
    expectReject(ascii("{\"a\":'b'}\n"), "invalid-json");
  }

  @Test void trailingCommaRejected() {
    expectReject(ascii("{\"a\":1,}\n"), "invalid-json");
  }

  @Test void leadingZeroNumberRejected() {
    expectReject(ascii("{\"a\":01}\n"), "invalid-json");
  }

  @Test void nanLiteralRejected() {
    expectReject(ascii("{\"a\":NaN}\n"), "invalid-json");
  }

  @Test void frameExactlyAtCapAccepts() {
    expectAcceptAtCap(FrameCodec.TRANSPORT_CAP);
  }

  @Test void frameOneByteOverCapIsOversize() {
    byte[] raw = lineOfLength(FrameCodec.TRANSPORT_CAP + 1);
    FrameCodec.Verdict v = FrameCodec.classify(raw, FrameCodec.TRANSPORT_CAP);
    assertFalse(v.accepted());
    assertEquals("oversize", v.reason());
  }

  private void expectAcceptAtCap(int cap) {
    byte[] raw = lineOfLength(cap);
    FrameCodec.Verdict v = FrameCodec.classify(raw, cap);
    assertTrue(v.accepted(), "frame at exactly the cap should accept, got " + v.reason());
  }

  /**
   * D7: the stream reader is bounded before a newline arrives, not only once a
   * whole line is in hand. A peer sending bytes forever with no newline must be
   * refused as oversize after at most cap bytes; a reader that grew its buffer
   * instead reads until the stream ends (here, at the test's own backstop).
   */
  @Test void readFrameStopsAtTheCapWithoutANewline() {
    final long backstop = 16L * FrameCodec.TRANSPORT_CAP;
    final long[] consumed = {0};
    InputStream endless = new InputStream() {
      @Override public int read() {
        if(consumed[0] >= backstop) return -1;
        consumed[0]++;
        return 'A';
      }
    };
    FrameCodec.FrameException e = assertThrows(FrameCodec.FrameException.class,
        () -> FrameCodec.readFrame(endless, FrameCodec.TRANSPORT_CAP),
        "a frame with no newline was not refused");
    assertEquals("oversize", e.getMessage());
    assertTrue(consumed[0] <= FrameCodec.TRANSPORT_CAP + 1,
        "read " + consumed[0] + " bytes before refusing (cap " + FrameCodec.TRANSPORT_CAP + ")");
  }

  // {"p":"AAA..."} padded so total length including the newline equals n.
  private static byte[] lineOfLength(int n) {
    int fill = n - "{\"p\":\"\"}".length() - 1;
    StringBuilder sb = new StringBuilder("{\"p\":\"");
    for(int i = 0; i < fill; i++) sb.append('A');
    sb.append("\"}\n");
    return sb.toString().getBytes(StandardCharsets.US_ASCII);
  }
}
