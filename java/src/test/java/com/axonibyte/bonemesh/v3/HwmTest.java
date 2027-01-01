/*
 * Copyright (c) 2026 Axonibyte Innovations, LLC
 *
 *   Licensed under the Blue Oak Model License 1.0.0.
 *   See LICENSE for the full terms.
 */

package com.axonibyte.bonemesh.v3;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

import java.io.BufferedInputStream;
import java.io.InputStream;
import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;

import org.json.JSONObject;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import com.axonibyte.bonemesh.v3.cert.Certificate;
import com.axonibyte.bonemesh.v3.crypto.Signer;
import com.axonibyte.bonemesh.v3.message.Chunker;
import com.axonibyte.bonemesh.v3.message.Messages;
import com.axonibyte.bonemesh.v3.transport.FrameCodec;
import com.axonibyte.bonemesh.v3.transport.TransportSession;

/**
 * The send mark (protocol.md &sect;7, defect D27): a link's unwritten backlog
 * is bounded by refusing whole messages at the door, never by making a send
 * wait (D26), and a refused message is queued whole or not at all.
 *
 * <p>A stuck link here is one whose outbox writer is held ({@link Outbox#hold}),
 * so every push stays counted in {@code queuedBytes}. An unread loopback socket
 * is not enough on its own -- its buffer swallows whole segments, and a test
 * would race the writer -- and filling that buffer first pins megabytes of
 * kernel memory per socket. Each node's heartbeat is stopped, so no probe,
 * advertisement or retry drain moves a count between two reads of it.
 *
 * <p>What these tests do NOT prove: that two real nodes under load settle at
 * the mark. The flood test in {@link OutboxTest} carries that.
 *
 * @author Caleb L. Power
 */
public final class HwmTest {

  private static final SecureRandom RNG = new SecureRandom();
  private final List<Node> nodes = new ArrayList<>();
  private final List<Socket> sockets = new ArrayList<>();

  @AfterEach void tearDown() throws Exception {
    for(Node n : nodes) n.kill();
    for(Socket s : sockets) s.close();
  }

  /** Below the mark every segment goes, even though the first one crosses it. */
  @Test void belowTheMarkTheWholeMessageGoes() throws Exception {
    Node n = node(1);
    Object lk = stuckLink(n, "peer");
    assertEquals(0, outbox(lk).queuedBytes(), "precondition: nothing queued yet");
    assertTrue(n.send("peer", multi(3)), "a send below the mark was refused");
    assertEquals(0, pending(n, "peer"), "segments went to the retry queue instead of the link");
    long b = outbox(lk).queuedBytes();
    assertTrue(b >= 2L * Chunker.MAX_SEGMENT_BYTES, "only " + b + " bytes reached the link: the message was cut at the mark");
  }

  /**
   * At or over the mark none of the message goes to the link, all of it waits in
   * the retry queue, and the send reports false. Asserted from both sides.
   */
  @Test void overTheMarkTheWholeMessageWaitsAndNothingIsWritten() throws Exception {
    Node n = node(1);
    Object lk = stuckLink(n, "peer");
    overTheMark(lk);
    long before = outbox(lk).queuedBytes();
    assertFalse(n.send("peer", multi(3)), "a send over the mark reported it was handed to the link");
    assertEquals(before, outbox(lk).queuedBytes(), "the link took bytes of a message refused at the mark");
    assertEquals(3, pending(n, "peer"), "the retry queue does not hold the whole message");
  }

  /** With the mark at 0 there is no mark: 3.3.3's behaviour. */
  @Test void aZeroMarkAdmitsEverySend() throws Exception {
    Node n = node(0);
    Object lk = stuckLink(n, "peer");
    overTheMark(lk);
    assertTrue(n.send("peer", new JSONObject().put("x", 1)), "a send was refused with the mark disabled");
  }

  /**
   * A message the retry queue cannot hold whole is refused at the door -- none of
   * it is queued -- and the origin hears so at once.
   */
  @Test void aMessageTheQueueCannotHoldWholeIsRefusedAndReported() throws Exception {
    Node n = node(1);
    BlockingQueue<JSONObject> acks = acks(n);
    Object lk = stuckLink(n, "peer");
    overTheMark(lk);
    fill(n, "peer", 63);
    String mid = n.sendMid("peer", multi(2)).mid();
    assertEquals(63, pending(n, "peer"), "part of a message the queue could not hold whole was kept");
    assertEquals(mid, nakOf(acks, "queue-full").getString("mid"));
  }

  /**
   * The link-dead path takes the same rule: a link that fails during the send
   * loop queues every segment that did not go as one unit, or none of them.
   */
  @Test void aLinkThatFailsDuringTheSendQueuesTheRestAsOneUnit() throws Exception {
    Node n = node(1);
    BlockingQueue<JSONObject> acks = acks(n);
    Object lk = stuckLink(n, "peer");
    outbox(lk).failPushes(); // routed, but every push now fails
    fill(n, "peer", 63);
    assertFalse(n.send("peer", multi(2)), "a send on a dead link reported success");
    assertEquals(63, pending(n, "peer"), "the dead-link path queued part of a message");
    nakOf(acks, "queue-full");

    // And with room, all of it is queued.
    pendingMap(n).clear();
    n.send("peer", multi(3));
    assertEquals(3, pending(n, "peer"), "the dead-link path did not queue the whole message");
  }

  /** A retry waits while its link is over the mark. */
  @Test void aRetryWaitsWhileItsLinkIsOverTheMark() throws Exception {
    Node n = node(1);
    Object lk = stuckLink(n, "peer");
    overTheMark(lk);
    fill(n, "peer", 1);
    long before = outbox(lk).queuedBytes();
    drainRetries(n, System.currentTimeMillis() + 10_000);
    assertEquals(1, pending(n, "peer"), "a retry was drained onto a link over the mark");
    assertEquals(before, outbox(lk).queuedBytes(), "a retry wrote bytes to a link over the mark");
  }

  /** ...and goes once its link is under it (the control for the test above). */
  @Test void aRetryGoesOnceItsLinkIsUnderTheMark() throws Exception {
    Node n = node(1L << 20);
    stuckLink(n, "peer");
    fill(n, "peer", 1);
    drainRetries(n, System.currentTimeMillis() + 10_000);
    assertEquals(0, pending(n, "peer"), "a retry was not sent with its link under the mark");
  }

  /**
   * Relayed data is held to the mark too: the relay drops the segment and tells
   * the origin which onward link was backed up. Asserted from both sides.
   */
  @Test void relayedDataOverTheMarkIsDroppedAndNakedCongested() throws Exception {
    Node n = node(1);
    Object next = stuckLink(n, "next");
    Object[] origin = readLink(n, "origin");
    overTheMark(next);
    long before = outbox(next).queuedBytes();
    String mid = "e".repeat(32);
    handleInner(n, "origin", origin[0], Messages.data(mid, "origin", "next", Messages.DEFAULT_TTL, new JSONObject().put("x", 1)));
    assertEquals(before, outbox(next).queuedBytes(), "a relayed segment went onto a link over the mark");
    @SuppressWarnings("unchecked")
    JSONObject got = ((BlockingQueue<JSONObject>) origin[1]).poll(2, TimeUnit.SECONDS);
    assertNotNull(got, "the origin was not told its relayed message was dropped");
    assertEquals("nak", got.optString("type"), "got " + got);
    assertEquals("congested", got.optString("reason"), "got " + got);
    assertEquals(mid, got.optString("mid"), "got " + got);
    assertEquals("next", got.optString("hop"), "got " + got);
  }

  /** Below the mark a relay forwards as before (the control for the test above). */
  @Test void relayedDataBelowTheMarkIsForwarded() throws Exception {
    Node n = node(1L << 20);
    Object next = stuckLink(n, "next");
    Object[] origin = readLink(n, "origin");
    handleInner(n, "origin", origin[0], Messages.data("f".repeat(32), "origin", "next", Messages.DEFAULT_TTL, new JSONObject().put("x", 1)));
    assertTrue(outbox(next).queuedBytes() > 0, "a relayed segment below the mark was not forwarded");
  }

  /** Control frames bypass the mark (D26). */
  @Test void controlFramesBypassTheMark() throws Exception {
    Node n = node(1);
    Object lk = stuckLink(n, "peer");
    overTheMark(lk);
    long before = outbox(lk).queuedBytes();
    Method m = Node.class.getDeclaredMethod("routeControl", JSONObject.class);
    m.setAccessible(true);
    m.invoke(n, Messages.ackTo("ab".repeat(16), "self", "peer", Messages.DEFAULT_TTL));
    assertTrue(outbox(lk).queuedBytes() > before, "an ack was held back by the send mark");
  }

  /**
   * The count falls as bytes are written, so a link that drains is admitted
   * again: a mark that only ever rose would refuse a healthy link for good.
   */
  @Test void theMarkClearsAsTheBacklogIsWritten() throws Exception {
    Node n = node(1);
    Object[] peer = readLink(n, "peer");
    assertTrue(n.send("peer", new JSONObject().put("x", 1)), "first send refused");
    @SuppressWarnings("unchecked")
    BlockingQueue<JSONObject> got = (BlockingQueue<JSONObject>) peer[1];
    assertNotNull(got.poll(2, TimeUnit.SECONDS), "first send never arrived");
    long deadline = System.currentTimeMillis() + 2000;
    while(outbox(peer[0]).queuedBytes() != 0 && System.currentTimeMillis() < deadline) Thread.sleep(5);
    assertEquals(0, outbox(peer[0]).queuedBytes(), "bytes still counted after the backlog was written");
    assertTrue(n.send("peer", new JSONObject().put("x", 2)), "a drained link was refused");
  }

  // ---- helpers ----

  // A node with retry on, the given send mark, and its heartbeat stopped.
  private Node node(long hwm) throws Exception {
    Certificate self = new Certificate("m", "self", new byte[0], 0, 0);
    Signer id = Signer.generate(Signer.Level.DSA65, RNG);
    Node n = Node.start("self", "m", new byte[0], self, id, 0);
    nodes.add(n);
    n.useTunablesForTest(Tunables.forTestHwm(100_000L, hwm));
    Field f = Node.class.getDeclaredField("heartbeatThread");
    f.setAccessible(true);
    Thread hb = (Thread) f.get(n);
    hb.interrupt();
    hb.join(5000);
    assertFalse(hb.isAlive(), "precondition: the heartbeat stopped");
    return n;
  }

  private Socket[] pair() throws Exception {
    try(ServerSocket server = new ServerSocket()) {
      server.bind(new InetSocketAddress("127.0.0.1", 0));
      Socket client = java.nio.channels.SocketChannel.open(new InetSocketAddress("127.0.0.1", server.getLocalPort())).socket();
      Socket accepted = server.accept();
      sockets.add(client);
      sockets.add(accepted);
      return new Socket[] { client, accepted };
    }
  }

  // Registers a link to label whose outbox writer is held.
  private Object stuckLink(Node n, String label) throws Exception {
    Object lk = peerLink(n, label, pair()[0]);
    registerLink(n, label, lk);
    outbox(lk).hold();
    return lk;
  }

  // Registers a link to label whose far end is read; returns the link and a
  // queue of the inner messages the node writes to it.
  private Object[] readLink(Node n, String label) throws Exception {
    Socket[] s = pair();
    Object lk = peerLink(n, label, s[0]);
    registerLink(n, label, lk);
    BlockingQueue<JSONObject> got = new LinkedBlockingQueue<>();
    InputStream in = new BufferedInputStream(s[1].getInputStream());
    TransportSession open = mirror();
    Thread t = new Thread(() -> {
      try {
        for(;;) got.add(open.open(FrameCodec.readFrame(in, FrameCodec.TRANSPORT_CAP)));
      } catch(Exception ignored) { }
    }, "test-read-" + label);
    t.setDaemon(true);
    t.start();
    return new Object[] { lk, got };
  }

  // Makes the link hold at least one byte unwritten.
  private static void overTheMark(Object lk) throws Exception {
    assertTrue(outbox(lk).push("backlog".getBytes()));
    assertTrue(outbox(lk).queuedBytes() >= 1, "precondition: the link is not over the mark");
  }

  // A payload that splits into exactly k segments.
  private static JSONObject multi(int k) {
    JSONObject p = new JSONObject().put("pad", "x".repeat((k - 1) * Chunker.MAX_SEGMENT_BYTES + 100));
    assertEquals(k, Chunker.split("d".repeat(32), "self", "peer", Messages.DEFAULT_TTL, p).size(),
        "precondition: payload segment count");
    return p;
  }

  private static void fill(Node n, String dest, int count) throws Exception {
    Method m = Node.class.getDeclaredMethod("enqueueRetry", JSONObject.class);
    m.setAccessible(true);
    for(int i = 0; i < count; i++)
      m.invoke(n, Messages.data(String.format("%032d", i), "self", dest, Messages.DEFAULT_TTL, new JSONObject()));
    assertEquals(count, pending(n, dest), "precondition: queue fill");
  }

  private static Map<?, ?> pendingMap(Node n) throws Exception {
    Field f = Node.class.getDeclaredField("pending");
    f.setAccessible(true);
    return (Map<?, ?>) f.get(n);
  }

  private static int pending(Node n, String dest) throws Exception {
    Map<?, ?> p = pendingMap(n);
    synchronized(p) {
      List<?> q = (List<?>) p.get(dest);
      return q == null ? 0 : q.size();
    }
  }

  private static void drainRetries(Node n, long now) throws Exception {
    Method m = Node.class.getDeclaredMethod("drainRetries", long.class);
    m.setAccessible(true);
    m.invoke(n, now);
  }

  private static BlockingQueue<JSONObject> acks(Node n) {
    BlockingQueue<JSONObject> q = new LinkedBlockingQueue<>();
    n.addAckListener(q::add);
    return q;
  }

  private static JSONObject nakOf(BlockingQueue<JSONObject> acks, String reason) throws Exception {
    JSONObject a = acks.poll(2, TimeUnit.SECONDS);
    if(a == null) fail("no nak{reason:" + reason + "} reached the ack listener");
    assertEquals("nak", a.optString("type"), "got " + a);
    assertEquals(reason, a.optString("reason"), "got " + a);
    return a;
  }

  private static void handleInner(Node n, String peer, Object link, JSONObject inner) throws Exception {
    Method m = Node.class.getDeclaredMethod("handleInner", String.class,
        Class.forName("com.axonibyte.bonemesh.v3.Node$PeerLink"), JSONObject.class);
    m.setAccessible(true);
    m.invoke(n, peer, link, inner);
  }

  // The same reflection OutboxTest and TransportFaultTest use.

  private static Object session(String peer) throws Exception {
    Class<?> sessClass = Class.forName("com.axonibyte.bonemesh.v3.handshake.Session");
    Constructor<?> ctor = sessClass.getDeclaredConstructor(
        byte[].class, byte[].class, Certificate.class, byte[].class);
    ctor.setAccessible(true);
    return ctor.newInstance(new byte[32], new byte[32],
        new Certificate("m", peer, new byte[0], 0, 0), new byte[32]);
  }

  private static Object peerLink(Node node, String peer, Socket socket) throws Exception {
    Class<?> plClass = Class.forName("com.axonibyte.bonemesh.v3.Node$PeerLink");
    Class<?> sessClass = Class.forName("com.axonibyte.bonemesh.v3.handshake.Session");
    Object ts = TransportSession.class.getConstructor(sessClass).newInstance(session(peer));
    Constructor<?> plCtor = plClass.getDeclaredConstructor(
        Node.class, String.class, Socket.class, TransportSession.class, boolean.class, String.class);
    plCtor.setAccessible(true);
    return plCtor.newInstance(node, peer, socket, ts, true, "0000000000000000");
  }

  private static void registerLink(Node node, String peer, Object link) throws Exception {
    Method m = Node.class.getDeclaredMethod("registerLink", String.class,
        Class.forName("com.axonibyte.bonemesh.v3.Node$PeerLink"));
    m.setAccessible(true);
    m.invoke(node, peer, link);
  }

  private static Outbox outbox(Object link) throws Exception {
    Method m = link.getClass().getDeclaredMethod("outbox");
    m.setAccessible(true);
    Outbox o = (Outbox) m.invoke(link);
    assertNotNull(o);
    return o;
  }

  private static TransportSession mirror() throws Exception {
    Class<?> sessClass = Class.forName("com.axonibyte.bonemesh.v3.handshake.Session");
    return (TransportSession) TransportSession.class.getConstructor(sessClass).newInstance(session("self"));
  }
}
