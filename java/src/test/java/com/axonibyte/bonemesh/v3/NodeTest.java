/*
 * Copyright (c) 2026 Axonibyte Innovations, LLC
 *
 *   Licensed under the Blue Oak Model License 1.0.0.
 *   See LICENSE for the full terms.
 */

package com.axonibyte.bonemesh.v3;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import org.json.JSONObject;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import com.axonibyte.bonemesh.v3.cert.Certificate;
import com.axonibyte.bonemesh.v3.crypto.Signer;

/**
 * End-to-end node tests over real loopback sockets: two nodes complete the BMX
 * handshake and exchange authenticated, encrypted application messages in both
 * directions, and a three-node line relays a message across an intermediate
 * hop.
 *
 * <p>What this does not prove: behavior under partition, loss, or reordering
 * (the interop harness's job), nor throughput. It proves the v3 stack composes
 * into a working node.</p>
 */
public class NodeTest {

  private static final SecureRandom RNG = new SecureRandom();
  private static final String MESH = "acme-prod";

  private Signer root;
  private byte[] rootPub;
  private final List<Node> nodes = new ArrayList<>();

  private Node node(String label) throws Exception {
    Signer id = Signer.generate(Signer.Level.DSA65, RNG);
    long now = System.currentTimeMillis() / 1000L;
    Certificate cert = new Certificate(MESH, label, id.publicKey(), now - 100, now + 3600).sign(root);
    Node n = Node.start(label, MESH, rootPub, cert, id, 0);
    nodes.add(n);
    return n;
  }

  @AfterEach void tearDown() {
    for(Node n : nodes) n.kill();
    nodes.clear();
  }

  private static boolean await(CountDownLatch latch, long millis) throws InterruptedException {
    return latch.await(millis, TimeUnit.MILLISECONDS);
  }

  private void setUpRoot() {
    root = Signer.generate(Signer.Level.DSA87, RNG);
    rootPub = root.publicKey();
  }

  @Test void broadcastReachesEveryPeerButNeverTheSender() throws Exception {
    // protocol.md §6. Both halves of the D5 fix are asserted: direct session peers
    // ARE targeted (the v2 implementation iterated indirect routes only) and the
    // node's own label is NOT (it could appear among its own routes).
    setUpRoot();
    Node alpha = node("alpha");
    Node beta = node("beta");
    Node gamma = node("gamma");

    CountDownLatch betaGot = new CountDownLatch(1);
    CountDownLatch gammaGot = new CountDownLatch(1);
    java.util.List<JSONObject> alphaGot = java.util.Collections.synchronizedList(new ArrayList<>());
    beta.addDataListener(p -> { if("all".equals(p.optString("m"))) betaGot.countDown(); });
    gamma.addDataListener(p -> { if("all".equals(p.optString("m"))) gammaGot.countDown(); });
    alpha.addDataListener(alphaGot::add);

    alpha.connect("127.0.0.1", beta.port());
    alpha.connect("127.0.0.1", gamma.port());

    int handed = alpha.broadcast(new JSONObject().put("m", "all"));
    assertEquals(2, handed, "both peers should have been handed the message");
    assertTrue(await(betaGot, 5000), "beta never received the broadcast");
    assertTrue(await(gammaGot, 5000), "gamma never received the broadcast");

    // Assert the absence with time allowed to pass, and after the positives, so a
    // failure reads as "the sender got its own broadcast" rather than as a timeout.
    Thread.sleep(500);
    assertTrue(alphaGot.isEmpty(), "the sender received its own broadcast: " + alphaGot);
  }

  @Test void broadcastGivesEachDestinationItsOwnMessageId() throws Exception {
    // Forced, not stylistic: dedup keys on (mid, chunk index), so a shared mid would
    // have the first relay suppress every other copy, and an ack names only a mid.
    setUpRoot();
    Node alpha = node("alpha");
    Node beta = node("beta");
    Node gamma = node("gamma");

    java.util.List<String> mids = java.util.Collections.synchronizedList(new ArrayList<>());
    alpha.addAckListener(a -> mids.add(a.optString("mid")));
    CountDownLatch both = new CountDownLatch(2);
    beta.addDataListener(p -> both.countDown());
    gamma.addDataListener(p -> both.countDown());

    alpha.connect("127.0.0.1", beta.port());
    alpha.connect("127.0.0.1", gamma.port());
    assertEquals(2, alpha.broadcast(new JSONObject().put("m", "all")));
    assertTrue(await(both, 5000), "the broadcast did not reach both peers");

    // Both destinations ack, and the ids they name must differ.
    long deadline = System.currentTimeMillis() + 5000;
    while(mids.size() < 2 && System.currentTimeMillis() < deadline) Thread.sleep(50);
    assertEquals(2, mids.size(), "expected one ack per destination, got " + mids);
    assertNotEquals(mids.get(0), mids.get(1), "both destinations acked the same mid");
  }

  @Test void twoNodesExchangeMessagesBothDirections() throws Exception {
    setUpRoot();
    Node alpha = node("alpha");
    Node beta = node("beta");

    CountDownLatch betaGot = new CountDownLatch(1);
    CountDownLatch alphaGot = new CountDownLatch(1);
    beta.addDataListener(p -> { if("ping".equals(p.optString("m"))) betaGot.countDown(); });
    alpha.addDataListener(p -> { if("pong".equals(p.optString("m"))) alphaGot.countDown(); });

    alpha.connect("127.0.0.1", beta.port());

    assertTrue(alpha.send("beta", new JSONObject().put("m", "ping")), "alpha could not route to beta");
    assertTrue(await(betaGot, 5000), "beta never received alpha's message");

    assertTrue(beta.send("alpha", new JSONObject().put("m", "pong")), "beta could not route to alpha");
    assertTrue(await(alphaGot, 5000), "alpha never received beta's reply");
  }

  @Test void largePayloadIsChunkedAndReassembledEndToEnd() throws Exception {
    setUpRoot();
    Node alpha = node("alpha");
    Node beta = node("beta");

    // A payload well over the 64 KiB transport frame cap must be chunked by the
    // sender and reassembled by the receiver.
    StringBuilder blob = new StringBuilder();
    for(int i = 0; i < 200_000; i++) blob.append((char) ('a' + (i % 26)));
    String expected = blob.toString();

    CountDownLatch betaGot = new CountDownLatch(1);
    beta.addDataListener(p -> { if(expected.equals(p.optString("blob"))) betaGot.countDown(); });

    alpha.connect("127.0.0.1", beta.port());
    assertTrue(alpha.send("beta", new JSONObject().put("blob", expected)), "could not route large payload");
    assertTrue(await(betaGot, 8000), "beta never reassembled the large payload");
  }

  @Test void deliveredMessageIsAcknowledgedToTheOrigin() throws Exception {
    setUpRoot();
    Node alpha = node("alpha");
    Node beta = node("beta");

    java.util.concurrent.atomic.AtomicReference<JSONObject> ack = new java.util.concurrent.atomic.AtomicReference<>();
    CountDownLatch got = new CountDownLatch(1);
    alpha.addAckListener(a -> { ack.set(a); got.countDown(); });

    alpha.connect("127.0.0.1", beta.port());
    Node.SendResult sent = alpha.sendMid("beta", new JSONObject().put("m", "hi"));
    String mid = sent.mid();

    // The flag says it went (protocol.md §6, 3.4.0); the ack is the second,
    // independent witness that it did.
    assertTrue(sent.ok(), "sendMid said a message to a connected peer did not go");
    assertTrue(await(got, 5000), "origin never received an ack for its delivered message");
    assertEquals("ack", ack.get().optString("type"), "expected an ack");
    assertEquals(mid, ack.get().optString("mid"), "ack mid must match the sent mid");
  }

  @Test void nakNamesTheFailingRelayNotTheDestination() throws Exception {
    setUpRoot();
    Node alpha = node("alpha");
    Node beta = node("beta");
    Node gamma = node("gamma");

    // Line alpha <-> beta <-> gamma. Sending toward gamma with ttl=1 makes beta
    // (the relay) exhaust the hop limit — the NAK must name beta, not gamma
    // (defect D4).
    alpha.connect("127.0.0.1", beta.port());
    gamma.connect("127.0.0.1", beta.port());

    long deadline = System.currentTimeMillis() + 15000;
    while(System.currentTimeMillis() < deadline && !"beta".equals(alpha.routeTable().get("gamma")))
      Thread.sleep(100);
    assertEquals("beta", alpha.routeTable().get("gamma"), "alpha never learned a route to gamma via beta");

    java.util.concurrent.atomic.AtomicReference<JSONObject> nak = new java.util.concurrent.atomic.AtomicReference<>();
    CountDownLatch got = new CountDownLatch(1);
    alpha.addAckListener(a -> { if("nak".equals(a.optString("type"))) { nak.set(a); got.countDown(); } });

    String mid = alpha.sendWithTtl("gamma", new JSONObject().put("m", "doomed"), 1);

    assertTrue(await(got, 5000), "origin never received a NAK for the TTL-dropped message");
    assertEquals("beta", nak.get().optString("hop"),
        "the NAK must name the relay beta, not the destination (the D4 bug names the destination)");
    assertEquals("ttl", nak.get().optString("reason"), "nak reason should be ttl");
    assertEquals(mid, nak.get().optString("mid"), "nak mid must match the sent mid");
  }

  @Test void threeNodeLineRelaysAcrossTheMiddleHop() throws Exception {
    setUpRoot();
    Node alpha = node("alpha");
    Node beta = node("beta");
    Node gamma = node("gamma");

    CountDownLatch gammaGot = new CountDownLatch(1);
    gamma.addDataListener(p -> { if("relayed".equals(p.optString("m"))) gammaGot.countDown(); });

    // Line topology: alpha <-> beta <-> gamma. Alpha and gamma are not direct
    // neighbors; the message must relay through beta.
    alpha.connect("127.0.0.1", beta.port());
    gamma.connect("127.0.0.1", beta.port());

    // Wait for discovery to give alpha a route to gamma (learned via beta).
    long deadline = System.currentTimeMillis() + 15000;
    boolean routed = false;
    while(System.currentTimeMillis() < deadline) {
      if(alpha.send("gamma", new JSONObject().put("m", "relayed"))) { routed = true; break; }
      Thread.sleep(200);
    }
    assertTrue(routed, "alpha never learned a route to gamma");
    assertTrue(await(gammaGot, 5000), "gamma never received the relayed message");

    // The route to the non-neighbor gamma is via the middle hop beta — the
    // accessor the interop convergence tier reads.
    assertEquals("beta", alpha.routeTable().get("gamma"),
        "alpha's route to gamma should be via beta");
  }

  // sendMid returns the id together with send's answer, in every case (protocol.md
  // §6, 3.4.0). Not routable yet: the id comes back, because the queued message's
  // expiry nak names it, and the flag is false, because nothing went.
  @Test void sendMidReturnsTheIdAndFalseWhenTheDestinationIsNotRoutable() throws Exception {
    setUpRoot();
    Node alpha = node("alpha");
    Node.SendResult sent = alpha.sendMid("nowhere", new JSONObject().put("m", "queued"));
    assertEquals(32, sent.mid().length(), "an unroutable send lost its mid, so its expiry nak cannot be correlated");
    assertFalse(sent.ok(), "sendMid said a message with no route went");
  }

  // Over a §0 bound is the one permanent failure: nothing is emitted, ever. Until
  // 3.4.0 this port returned only the id, so a caller could not tell this case
  // from a message that went.
  @Test void sendMidReturnsTheIdAndFalseForAMessageOverABound() throws Exception {
    setUpRoot();
    Node alpha = node("alpha");
    String blob = "x".repeat(com.axonibyte.bonemesh.v3.message.Chunker.MAX_REASSEMBLY_BUFFER + 1);
    Node.SendResult sent = alpha.sendMid("nowhere", new JSONObject().put("blob", blob));
    assertEquals(32, sent.mid().length(), "a mid is 32 hex characters, also for a refused message");
    assertFalse(sent.ok(), "sendMid said a message over a §0 bound went");
  }

  // F2: a message sent while its destination is unroutable is delivered once a
  // route appears, on a later heartbeat drain.
  @Test void retryDeliversAfterRouteAppears() throws Exception {
    setUpRoot();
    Node alpha = node("alpha");
    Node beta = node("beta");
    alpha.useTunablesForTest(Tunables.forTestRetry(50L, 60000L));

    CountDownLatch got = new CountDownLatch(1);
    beta.addDataListener(p -> { if("queued".equals(p.optString("m"))) got.countDown(); });

    alpha.sendMid("beta", new JSONObject().put("m", "queued")); // no route yet -> queued
    alpha.connect("127.0.0.1", beta.port());                    // route appears

    assertTrue(await(got, 8000), "a queued message was not delivered after the route appeared");
  }

  // F5: under a low frame threshold the session initiator rekeys the live link;
  // both ends advance their rekey epoch and delivery continues across the swap.
  @Test void rekeyUnderTrafficAdvancesEpochAndKeepsDelivering() throws Exception {
    setUpRoot();
    Node alpha = node("alpha");
    Node beta = node("beta");
    alpha.useTunablesForTest(Tunables.forTestRekey(6L));
    beta.useTunablesForTest(Tunables.forTestRekey(6L));

    CountDownLatch got = new CountDownLatch(1);
    beta.addDataListener(p -> { if("after-rekey".equals(p.optString("m"))) got.countDown(); });

    alpha.connect("127.0.0.1", beta.port());

    long deadline = System.currentTimeMillis() + 15000;
    while(System.currentTimeMillis() < deadline
        && (rekeyEpoch(alpha, "beta") < 1 || rekeyEpoch(beta, "alpha") < 1))
      Thread.sleep(200);
    assertTrue(rekeyEpoch(alpha, "beta") >= 1, "initiator never rekeyed");
    assertTrue(rekeyEpoch(beta, "alpha") >= 1, "responder never completed a rekey");

    deadline = System.currentTimeMillis() + 10000;
    while(System.currentTimeMillis() < deadline) {
      if(alpha.send("beta", new JSONObject().put("m", "after-rekey"))) break;
      Thread.sleep(100);
    }
    assertTrue(await(got, 5000), "delivery broke across the rekey");
  }

  // M5: with BONEMESH_KEYLOG set, both ends of a session write the same
  // directional keys and transcript hash — proof the emitted keys are the real
  // shared session keys and the role->direction mapping is correct.
  @Test void keylogEmitsAgreeingDirectionalKeys() throws Exception {
    setUpRoot();
    Node alpha = node("alpha");
    Node beta = node("beta");
    Path fa = Files.createTempFile("bonemesh-a", ".keylog");
    Path fb = Files.createTempFile("bonemesh-b", ".keylog");
    fa.toFile().deleteOnExit();
    fb.toFile().deleteOnExit();
    alpha.useTunablesForTest(Tunables.forTestKeylog(fa.toString()));
    beta.useTunablesForTest(Tunables.forTestKeylog(fb.toString()));

    alpha.connect("127.0.0.1", beta.port());
    long deadline = System.currentTimeMillis() + 5000;
    while(System.currentTimeMillis() < deadline && (Files.size(fa) == 0 || Files.size(fb) == 0))
      Thread.sleep(50);

    Map<String, String[]> a = parseKeylog(fa);
    Map<String, String[]> b = parseKeylog(fb);
    for(String dir : new String[] { "I2R", "R2I" }) {
      assertNotNull(a.get(dir), "missing " + dir + " entry on alpha");
      assertNotNull(b.get(dir), "missing " + dir + " entry on beta");
      assertEquals(64, a.get(dir)[1].length(), dir + " key is not a 32-byte hex value");
      assertEquals(a.get(dir)[1], b.get(dir)[1],
          dir + " key disagrees between ends (role->direction mapping wrong)");
      assertEquals(a.get(dir)[0], b.get(dir)[0], dir + " transcript-hash disagrees");
    }
    assertNotEquals(a.get("I2R")[1], a.get("R2I")[1], "I2R and R2I keys are identical");
  }

  // Parses epoch-0 key-log lines "BMX3_<DIR>_TRAFFIC_0 <hex th> <hex key>" into
  // dir -> {th, key}.
  private static Map<String, String[]> parseKeylog(Path path) throws Exception {
    Map<String, String[]> out = new HashMap<>();
    for(String ln : Files.readAllLines(path)) {
      String[] parts = ln.trim().split("\\s+");
      if(parts.length != 3 || !parts[0].endsWith("_TRAFFIC_0")) continue;
      String dir = parts[0].substring("BMX3_".length(), parts[0].length() - "_TRAFFIC_0".length());
      out.put(dir, new String[] { parts[1], parts[2] });
    }
    return out;
  }

  // Reads a peer link's completed-rekey count through the private links map.
  private static int rekeyEpoch(Node n, String peer) throws Exception {
    java.lang.reflect.Field lf = Node.class.getDeclaredField("links");
    lf.setAccessible(true);
    java.util.Map<?, ?> links = (java.util.Map<?, ?>) lf.get(n);
    Object link = links.get(peer.toLowerCase(java.util.Locale.ROOT));
    if(link == null) return -1;
    java.lang.reflect.Method m = link.getClass().getDeclaredMethod("rekeyEpoch");
    m.setAccessible(true);
    return (int) m.invoke(link);
  }
}
