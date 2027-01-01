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

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.lang.reflect.Constructor;
import java.lang.reflect.Method;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

import org.json.JSONObject;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import com.axonibyte.bonemesh.v3.cert.Certificate;
import com.axonibyte.bonemesh.v3.crypto.Signer;
import com.axonibyte.bonemesh.v3.message.Messages;
import com.axonibyte.bonemesh.v3.transport.FrameCodec;
import com.axonibyte.bonemesh.v3.transport.TransportSession;

/**
 * D26: a send must never hold the link's monitor across a blocking write.
 *
 * <p>What these tests do NOT prove: anything about memory. The outbox is
 * unbounded by design, as the JS and Python ports' socket buffers always were.
 *
 * @author Caleb L. Power
 */
public final class OutboxTest {

  private static final SecureRandom RNG = new SecureRandom();
  private final List<Node> nodes = new ArrayList<>();
  private final List<Socket> sockets = new ArrayList<>();

  @AfterEach void tearDown() throws Exception {
    for(Node n : nodes) n.kill();
    for(Socket s : sockets) s.close();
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

  /**
   * Two nodes flood each other at once. The send used to hold the link's monitor
   * across the socket write, and the reader takes that monitor to answer the
   * peer, so once both sockets' buffers filled each side's reader waited on its
   * own blocked writer and neither ever drained the other. The volume fills
   * loopback buffers many times over. The oracle is the payloads: every one each
   * side sent arrives at the other.
   *
   * A wedge is no progress, so that is what fails the test: 30 s with no new
   * delivery in either direction. A fixed total deadline (120 s, before) also
   * failed a link that was only slow -- under load on a 4-core box, delivery was
   * measured climbing steadily at ~8 a second each way when that deadline called
   * it "wedged" at about 1000 of 1500, on 3.3.3 and 3.3.4 alike. The outer cap
   * stays so a crawl that never finishes still ends.
   */
  @Test void bothEndsSendingAtOnceDoNotWedgeTheLink() throws Exception {
    Signer root = Signer.generate(Signer.Level.DSA87, RNG);
    Node a = node("alpha", root);
    Node b = node("beta", root);
    final int count = 1500;
    String pad = "x".repeat(8000);
    AtomicInteger atA = new AtomicInteger();
    AtomicInteger atB = new AtomicInteger();
    // A refused send is retried below, as a caller does (D27); the nodes' own
    // retry queues are off so each payload is delivered exactly once.
    a.useTunablesForTest(Tunables.forTestHwm(0L, 1L << 20));
    b.useTunablesForTest(Tunables.forTestHwm(0L, 1L << 20));
    a.addDataListener(p -> atA.incrementAndGet());
    b.addDataListener(p -> atB.incrementAndGet());
    a.connect("127.0.0.1", b.port());
    long until = System.currentTimeMillis() + 5000;
    while(b.routeTable().get("alpha") == null && System.currentTimeMillis() < until) Thread.sleep(20);

    AtomicInteger senders = new AtomicInteger();
    for(Object[] pair : new Object[][] { { a, "beta" }, { b, "alpha" } }) {
      Node from = (Node) pair[0];
      String to = (String) pair[1];
      Thread t = new Thread(() -> {
        for(int i = 0; i < count; i++)
          // Over the send mark (D27) a send is refused rather than made to wait;
          // a caller backs off and sends again.
          while(!from.send(to, new JSONObject().put("i", i).put("pad", pad))) {
            try {
              Thread.sleep(5);
            } catch(InterruptedException e) {
              return;
            }
          }
        senders.incrementAndGet();
      });
      t.setDaemon(true);
      t.start();
    }

    final long stallMillis = 30_000;
    final long capMillis = 600_000;
    long start = System.currentTimeMillis();
    long lastProgress = start;
    int seen = atA.get() + atB.get();
    while(senders.get() < 2 || atA.get() < count || atB.get() < count) {
      long now = System.currentTimeMillis();
      int delivered = atA.get() + atB.get();
      if(delivered != seen) {
        seen = delivered;
        lastProgress = now;
      }
      String where = senders.get() + " of 2 senders finished; alpha received "
          + atA.get() + " of " + count + ", beta received " + atB.get() + " of " + count;
      if(now - lastProgress > stallMillis)
        fail("link wedged: nothing delivered for " + stallMillis / 1000 + " s; " + where);
      if(now - start > capMillis)
        fail("still delivering but not done after " + capMillis / 1000 + " s; " + where);
      Thread.sleep(20);
    }
  }

  /**
   * A deliberate close delivers what is already queued -- the bye above all --
   * before the socket goes, in order, and then closes it. Driven through a real
   * link, so it also covers the link's close() choosing the flush. The peer reads
   * nothing until after the close was requested, and enough is sent first to back
   * the socket up, so frames are provably still queued at that moment.
   */
  @Test void closeDeliversWhatIsQueuedFirst() throws Exception {
    Node n = bareNode();
    Socket[] s = pair();
    Object link = peerLink(n, "peer", s[0]);
    registerLink(n, "peer", link);
    Method send = link.getClass().getDeclaredMethod("send", JSONObject.class);
    send.setAccessible(true);
    String pad = "y".repeat(30_000);
    final int queued = 200;
    for(int i = 0; i < queued; i++)
      assertTrue((Boolean) send.invoke(link, new JSONObject().put("type", "probe").put("token", i).put("pad", pad)),
          "frame " + i + " refused before any close");
    send.invoke(link, Messages.bye("shutdown"));
    Thread.sleep(200);
    Outbox out = outbox(link);
    assertTrue(out.queued() > 1, "nothing was still queued at close; the test proves nothing");
    Method close = link.getClass().getDeclaredMethod("close");
    close.setAccessible(true);
    close.invoke(link);
    assertFalse((Boolean) send.invoke(link, Messages.probe(-1)), "a send after close was accepted");

    s[1].setSoTimeout(5000);
    java.io.InputStream in = new java.io.BufferedInputStream(s[1].getInputStream());
    TransportSession open = mirror();
    // The live node's heartbeat may interleave its own probe and disco frames;
    // only the padded ones are the test's, and the bye must come after all of them.
    int next = 0;
    for(;;) {
      JSONObject inner = open.open(FrameCodec.readFrame(in, FrameCodec.TRANSPORT_CAP));
      if(inner.has("pad")) {
        assertEquals(next, inner.getInt("token"), "frame " + next + " out of order");
        next++;
      } else if("bye".equals(inner.optString("type"))) {
        assertEquals(queued, next, "the bye overtook queued frames");
        assertEquals("shutdown", inner.getString("reason"));
        break;
      }
    }
    assertEquals(-1, in.read(), "socket was not closed after the flush");
  }

  /**
   * The flush is bounded: a peer that never reads cannot keep a closed link's
   * socket open (and its writer thread alive) past the deadline.
   */
  @Test void closeGivesUpOnAPeerThatNeverReads() throws Exception {
    Socket[] s = pair();
    Outbox out = new Outbox(s[0], "test-writer");
    byte[] frame = ("z".repeat(60_000) + "\n").getBytes(StandardCharsets.UTF_8);
    for(int i = 0; i < 200; i++) out.push(frame);
    long start = System.currentTimeMillis();
    out.closeAfterFlush();
    while(!out.finished()) {
      if(System.currentTimeMillis() - start > Outbox.FLUSH_DEADLINE_MILLIS + 3000)
        fail("writer still alive " + (System.currentTimeMillis() - start) + " ms after close");
      Thread.sleep(20);
    }
    long took = System.currentTimeMillis() - start;
    assertTrue(took >= Outbox.FLUSH_DEADLINE_MILLIS - 500, "gave up after " + took + " ms, before the deadline");
  }

  /**
   * A destroyed link's writer stops at once, even when it is stuck mid-frame on a
   * peer that never reads (D40). On Unix the socket close destroy() also does
   * would wake it anyway, so this cannot tell the designs apart there; on
   * Windows (the tenant's Wine run) a close from another thread does not wake a
   * blocked write, and only the writer's own check between slices stops it.
   */
  @Test void destroyStopsAWriterStuckOnAPeerThatNeverReads() throws Exception {
    Socket[] s = pair();
    Outbox out = new Outbox(s[0], "test-writer");
    byte[] frame = ("z".repeat(60_000) + "\n").getBytes(StandardCharsets.UTF_8);
    for(int i = 0; i < 200; i++) out.push(frame);
    Thread.sleep(200); // the writer is now blocked on the full socket
    assertTrue(out.queued() > 0, "nothing was still queued; the test proves nothing");
    long start = System.currentTimeMillis();
    out.destroy();
    while(!out.finished()) {
      if(System.currentTimeMillis() - start > 2000)
        fail("writer still alive " + (System.currentTimeMillis() - start) + " ms after destroy");
      Thread.sleep(20);
    }
  }

  /**
   * Once closed, a link stops reading even while its flush is still running: a
   * frame the peer sends after the close is never handled, as with the old
   * immediate close. Driven through a real link and its real read loop, and
   * staged with a backlog the peer never reads, so the flush is provably still
   * running when that frame arrives.
   */
  @Test void aClosedLinkStopsReadingDuringItsFlush() throws Exception {
    Node n = bareNode();
    AtomicInteger delivered = new AtomicInteger();
    n.addDataListener(p -> delivered.incrementAndGet());
    Socket[] s = pair();
    Object link = peerLink(n, "peer", s[0]);
    registerLink(n, "peer", link);
    Method readLoop = link.getClass().getDeclaredMethod("readLoop");
    readLoop.setAccessible(true);
    Thread reader = new Thread(() -> {
      try {
        readLoop.invoke(link);
      } catch(Exception ignored) { }
    }, "test-read-loop");
    reader.setDaemon(true);
    reader.start();

    Method send = link.getClass().getDeclaredMethod("send", JSONObject.class);
    send.setAccessible(true);
    String pad = "y".repeat(30_000);
    for(int i = 0; i < 200; i++)
      send.invoke(link, new JSONObject().put("type", "probe").put("token", i).put("pad", pad));
    Thread.sleep(200);
    Method close = link.getClass().getDeclaredMethod("close");
    close.setAccessible(true);
    close.invoke(link);
    assertFalse(outbox(link).finished(), "the flush ended early; the test proves nothing");

    TransportSession seal = mirror();
    JSONObject late = Messages.data("d".repeat(32), "peer", "self", 8, new JSONObject().put("late", true));
    s[1].getOutputStream().write(FrameCodec.encodeFrame(seal.seal(late), FrameCodec.TRANSPORT_CAP));
    s[1].getOutputStream().flush();
    Thread.sleep(1500);
    assertEquals(0, delivered.get(), "a frame sent after close was delivered");
  }

  // ---- helpers (the same reflection TransportFaultTest uses) ----

  private Node node(String label, Signer root) throws Exception {
    Signer id = Signer.generate(Signer.Level.DSA65, RNG);
    long now = System.currentTimeMillis() / 1000L;
    Certificate cert = new Certificate("m", label, id.publicKey(), now - 100, now + 3600).sign(root);
    Node n = Node.start(label, "m", root.publicKey(), cert, id, 0);
    nodes.add(n);
    return n;
  }

  private Node bareNode() throws Exception {
    Certificate self = new Certificate("m", "self", new byte[0], 0, 0);
    Signer id = Signer.generate(Signer.Level.DSA65, RNG);
    Node n = Node.start("self", "m", new byte[0], self, id, 0);
    nodes.add(n);
    return n;
  }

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
