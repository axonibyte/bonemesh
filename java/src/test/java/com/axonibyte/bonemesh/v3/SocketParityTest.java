/*
 * Copyright (c) 2026 Axonibyte Innovations, LLC
 *
 *   Licensed under the Blue Oak Model License 1.0.0.
 *   See LICENSE for the full terms.
 */

package com.axonibyte.bonemesh.v3;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeFalse;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.IOException;
import java.net.BindException;
import java.net.ConnectException;
import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketException;
import java.net.SocketTimeoutException;
import java.net.StandardProtocolFamily;
import java.net.StandardSocketOptions;
import java.nio.channels.ServerSocketChannel;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import com.axonibyte.bonemesh.v3.cert.Certificate;
import com.axonibyte.bonemesh.v3.crypto.Signer;

/**
 * protocol.md &sect;3.1: the socket behavior every implementation fixes rather
 * than inheriting from its runtime, asserted for this port.
 *
 * <p>Real sockets where the property can be observed from one host: options are
 * read back from the listening, an accepted and a dialed socket, and binds are
 * judged by which peers get through. Two decisions are driven through seams
 * instead, because a single host cannot stage them: whether a failed bind of
 * {@code ::} falls back to {@code 0.0.0.0}, and how a dial spends its one
 * deadline across several resolved addresses.</p>
 *
 * <p>What this does NOT prove:</p>
 * <ul>
 * <li>The listen backlog. It cannot be read back from a socket; the interop tier
 * carries it.</li>
 * <li>That {@code IPV6_V6ONLY} is off on a host whose default is on (FreeBSD).
 * Java has no option to read it; the JDK clears it on every IPv6 socket it
 * opens, and {@link #defaultListenerIsDualStack} observes the consequence -- an
 * IPv4 peer is accepted -- but only on a host that has IPv6. The tests that need
 * IPv6, or its absence, say so through an assumption, so a host without it
 * reports them skipped rather than passed.</li>
 * <li>That deleting {@code setKeepAlive(false)} or {@code setReuseAddress(true)}
 * is caught: the JDK's own defaults on Unix already match, so only a call that
 * sets the wrong value fails these tests. The calls are there so no runtime's
 * default is relied on.</li>
 * </ul>
 */
public class SocketParityTest {

  private static final SecureRandom RNG = new SecureRandom();
  private static final String MESH = "acme-prod";

  private static boolean hostHasIPv6;

  private Signer root;
  private final List<Node> nodes = new ArrayList<>();

  // Independent of the code under test: can this JVM open an IPv6 socket and
  // bind the IPv6 loopback at all?
  @BeforeAll static void probeIPv6() {
    try(ServerSocketChannel ch = ServerSocketChannel.open(StandardProtocolFamily.INET6)) {
      ch.bind(new InetSocketAddress(InetAddress.getByName("::1"), 0));
      hostHasIPv6 = true;
    } catch(IOException | UnsupportedOperationException e) {
      hostHasIPv6 = false;
    }
    System.out.println("SocketParityTest: host has IPv6 = " + hostHasIPv6);
  }

  @BeforeEach void setUp() {
    root = Signer.generate(Signer.Level.DSA87, RNG);
  }

  @AfterEach void tearDown() {
    for(Node n : nodes) n.kill();
    nodes.clear();
  }

  private Node node(String label, String listenHost) throws Exception {
    Signer id = Signer.generate(Signer.Level.DSA65, RNG);
    long now = System.currentTimeMillis() / 1000L;
    Certificate cert = new Certificate(MESH, label, id.publicKey(), now - 100, now + 3600).sign(root);
    Node n = Node.start(label, MESH, root.publicKey(), cert, id, 0, listenHost);
    nodes.add(n);
    return n;
  }

  // A bare TCP dial: true if the listener accepted it.
  private static boolean tcpReaches(String host, int port) {
    try(Socket s = new Socket()) {
      s.connect(new InetSocketAddress(host, port), 2000);
      return true;
    } catch(IOException e) {
      return false;
    }
  }

  // -- options read back from real sockets ---------------------------------

  @Test void listenerSetsReuseAddress() throws Exception {
    Node beta = node("beta", "127.0.0.1");
    ServerSocket ss = beta.listenSocketForTest();
    assertTrue(ss.getReuseAddress(), "SO_REUSEADDR is off on the listening socket");
    assertTrue(ss.getOption(StandardSocketOptions.SO_REUSEADDR),
        "SO_REUSEADDR read through getOption is off on the listening socket");
  }

  @Test void dialedSocketHasNoDelayAndNoKeepalive() throws Exception {
    Node alpha = node("alpha", "127.0.0.1");
    Node beta = node("beta", "127.0.0.1");
    assertEquals("beta", alpha.connect("127.0.0.1", beta.port()));
    Socket dialed = alpha.socketForTest("beta");
    assertTrue(dialed.getTcpNoDelay(), "TCP_NODELAY is off on the dialed socket");
    assertFalse(dialed.getKeepAlive(), "SO_KEEPALIVE is on on the dialed socket");
  }

  @Test void acceptedSocketHasNoDelayAndNoKeepalive() throws Exception {
    Node alpha = node("alpha", "127.0.0.1");
    Node beta = node("beta", "127.0.0.1");
    alpha.connect("127.0.0.1", beta.port());
    Socket accepted = null;
    long until = System.currentTimeMillis() + 5000;
    while(accepted == null && System.currentTimeMillis() < until) {
      accepted = beta.socketForTest("alpha");
      if(accepted == null) Thread.sleep(20);
    }
    assertTrue(accepted != null, "beta never registered alpha's link");
    assertTrue(accepted.getTcpNoDelay(), "TCP_NODELAY is off on the accepted socket");
    assertFalse(accepted.getKeepAlive(), "SO_KEEPALIVE is on on the accepted socket");
  }

  // -- where the listener binds ---------------------------------------------

  @Test void defaultListenerIsDualStack() throws Exception {
    assumeTrue(hostHasIPv6, "host has no IPv6: the dual-stack default cannot be observed here");
    Node beta = node("beta", null);
    InetAddress local = beta.listenSocketForTest().getInetAddress();
    assertInstanceOf(Inet6Address.class, local, "default listener is not IPv6: " + local);
    assertTrue(local.isAnyLocalAddress(), "default listener is not the wildcard: " + local);
    Node alpha = node("alpha", "127.0.0.1");
    assertEquals("beta", alpha.connect("127.0.0.1", beta.port()),
        "an IPv4 peer was not accepted by the default (::) listener");
    assertTrue(tcpReaches("::1", beta.port()), "an IPv6 peer was not accepted by the default listener");
  }

  @Test void defaultListenerFallsBackToIPv4WithoutIPv6() throws Exception {
    assumeFalse(hostHasIPv6, "host has IPv6: the fallback is not taken here (the seam test covers it)");
    Node beta = node("beta", null);
    InetAddress local = beta.listenSocketForTest().getInetAddress();
    assertInstanceOf(Inet4Address.class, local, "fallback listener is not IPv4: " + local);
    assertTrue(local.isAnyLocalAddress(), "fallback listener is not 0.0.0.0: " + local);
    Node alpha = node("alpha", "127.0.0.1");
    assertEquals("beta", alpha.connect("127.0.0.1", beta.port()));
  }

  @Test void explicitIPv4HostBindsIPv4Only() throws Exception {
    Node beta = node("beta", "127.0.0.1");
    assertEquals(InetAddress.getByName("127.0.0.1"), beta.listenSocketForTest().getInetAddress());
    assertTrue(tcpReaches("127.0.0.1", beta.port()), "control: the IPv4 loopback dial failed");
    assertFalse(tcpReaches("::1", beta.port()), "a ::1 dial reached a listener bound to 127.0.0.1");
    if(hostHasIPv6) {
      try(Socket s = new Socket()) {
        assertThrows(ConnectException.class,
            () -> s.connect(new InetSocketAddress("::1", beta.port()), 2000),
            "a ::1 dial to a 127.0.0.1 listener was not refused");
      }
    }
  }

  @Test void explicitIPv4WildcardDoesNotAcceptIPv6() throws Exception {
    // The JDK binds an IPv6 socket to 0.0.0.0 as if it were ::, so a listener
    // opened the default way would accept IPv6 here; the spec's 0.0.0.0 does not.
    assumeTrue(hostHasIPv6, "host has no IPv6: nothing could reach the listener over IPv6 anyway");
    Node beta = node("beta", "0.0.0.0");
    assertTrue(tcpReaches("127.0.0.1", beta.port()), "control: the IPv4 loopback dial failed");
    assertFalse(tcpReaches("::1", beta.port()), "a ::1 dial reached a listener bound to 0.0.0.0");
  }

  @Test void explicitIPv6HostNeverFallsBackOnARealHostWithoutIPv6() {
    assumeFalse(hostHasIPv6, "host has IPv6: :: binds (the seam test covers the refusal)");
    assertThrows(IOException.class, () -> node("beta", "::"),
        "an explicit :: on a host without IPv6 started instead of failing");
  }

  // -- the fallback decision, through the bind seam ------------------------

  private static final class FakeBinder implements Node.Binder {
    final List<String> calls = new ArrayList<>();
    final IOException onIPv6;
    FakeBinder(IOException onIPv6) { this.onIPv6 = onIPv6; }
    @Override public ServerSocket bind(InetAddress addr, int port) throws IOException {
      calls.add(addr.getHostAddress());
      if(addr instanceof Inet6Address && onIPv6 != null) throw onIPv6;
      return new ServerSocket(); // unbound stand-in; the caller only returns it
    }
  }

  @Test void unsetHostFallsBackWhenIPv6IsMissing() throws Exception {
    FakeBinder b = new FakeBinder(new Node.NoIPv6Exception("no IPv6"));
    try(ServerSocket ss = Node.listen(null, 0, b)) {
      assertEquals(List.of("0:0:0:0:0:0:0:0", "0.0.0.0"), b.calls);
    }
  }

  @Test void unsetHostDoesNotFallBackOnOtherErrors() {
    FakeBinder b = new FakeBinder(new BindException("Address already in use"));
    assertThrows(BindException.class, () -> Node.listen(null, 0, b));
    assertEquals(List.of("0:0:0:0:0:0:0:0"), b.calls,
        "an in-use port was retried on 0.0.0.0");
  }

  @Test void explicitHostNeverFallsBack() {
    FakeBinder b = new FakeBinder(new Node.NoIPv6Exception("no IPv6"));
    assertThrows(Node.NoIPv6Exception.class, () -> Node.listen("::", 0, b));
    assertEquals(List.of("0:0:0:0:0:0:0:0"), b.calls, "an explicit :: fell back");
  }

  // Listen host (§3.1): a literal IP address, never a name, refused before any
  // socket is made; the empty string means unset. The same vectors are in every
  // port's suite, written out rather than shared.
  private static final List<String> LISTEN_HOSTS_ACCEPTED =
      List.of("127.0.0.1", "0.0.0.0", "::", "::1", "2001:DB8::1", "1:2:3:4:5:6:1.2.3.4");
  private static final List<String> LISTEN_HOSTS_REFUSED = List.of(
      "localhost", "peer.example", "127.1", "01.2.3.4", "1.2.3.256", "1.2.3.4.5",
      "[::1]", "fe80::1%1", "::ffff:127.0.0.1", " 127.0.0.1", "127.0.0.1 ");

  @Test void listenHostIsALiteralAddress() {
    for(String h : LISTEN_HOSTS_ACCEPTED) Node.listenAddress(h);
    for(String h : LISTEN_HOSTS_REFUSED)
      assertThrows(IllegalArgumentException.class, () -> Node.listenAddress(h), "accepted \"" + h + "\"");
  }

  @Test void listenHostRefusedBeforeAnySocket() {
    for(String h : LISTEN_HOSTS_REFUSED) {
      FakeBinder b = new FakeBinder(null);
      IllegalArgumentException e =
          assertThrows(IllegalArgumentException.class, () -> Node.listen(h, 0, b), "accepted \"" + h + "\"");
      assertTrue(e.getMessage().contains("not a literal IP address"), e.getMessage());
      assertEquals(List.of(), b.calls, "a bind was attempted for \"" + h + "\"");
    }
  }

  @Test void emptyListenHostIsUnset() throws Exception {
    FakeBinder b = new FakeBinder(null);
    try(ServerSocket ss = Node.listen("", 0, b)) {
      assertEquals(List.of("0:0:0:0:0:0:0:0"), b.calls);
    }
  }

  @Test void lacksIPv6ClassifiesTheErrnosTheSpecNames() {
    assertTrue(Node.lacksIPv6(new Node.NoIPv6Exception("x")));
    // EADDRNOTAVAIL and EAFNOSUPPORT as the JDK surfaces them (strerror text:
    // Linux, then FreeBSD) and the JDK's own wording for a missing family.
    assertTrue(Node.lacksIPv6(new BindException("Cannot assign requested address")));
    assertTrue(Node.lacksIPv6(new BindException("Can't assign requested address")));
    assertTrue(Node.lacksIPv6(new SocketException("Address family not supported by protocol")));
    assertTrue(Node.lacksIPv6(new SocketException("Address family not supported by protocol family")));
    assertTrue(Node.lacksIPv6(new SocketException("Protocol family unavailable")));
    // EPROTONOSUPPORT, spelled the same by Linux and FreeBSD.
    assertTrue(Node.lacksIPv6(new SocketException("Protocol not supported")));
    assertFalse(Node.lacksIPv6(new BindException("Address already in use")));
    assertFalse(Node.lacksIPv6(new SocketException("Permission denied")));
    assertFalse(Node.lacksIPv6(new SocketException((String) null)));
  }

  // -- the dial, through the connect seam ----------------------------------

  private static final class Attempt {
    final InetAddress addr; final int timeout;
    Attempt(InetAddress addr, int timeout) { this.addr = addr; this.timeout = timeout; }
  }

  private static InetAddress v4(int last) throws Exception {
    return InetAddress.getByAddress(new byte[] { 10, 0, 0, (byte) last });
  }

  // The dial order (§3.1) depends only on the set the resolver gave: duplicates
  // removed, IPv6 first, then IPv4, each ascending by address bytes, so
  // 192.0.2.2 comes before 192.0.2.10 where a text sort would not. The same set
  // is in every port's suite, written out rather than shared.
  @Test void dialTriesTheSpecOrderOfTheResolverSet() throws Exception {
    List<String> given = List.of("192.0.2.2", "2001:db8::2", "192.0.2.10", "2001:db8::1", "192.0.2.2",
        "10.0.0.1", "2001:db8::1", "::1");
    InetAddress[] addrs = new InetAddress[given.size()];
    for(int i = 0; i < addrs.length; i++) addrs[i] = InetAddress.ofLiteral(given.get(i));
    List<InetAddress> tried = new ArrayList<>();
    Node.Connector c = (addr, timeout) -> {
      tried.add(addr.getAddress());
      throw new ConnectException("refused");
    };
    assertThrows(ConnectException.class, () -> Node.dial(addrs, 9, 5000, c));
    List<InetAddress> want = new ArrayList<>();
    for(String a : List.of("::1", "2001:db8::1", "2001:db8::2", "10.0.0.1", "192.0.2.2", "192.0.2.10"))
      want.add(InetAddress.ofLiteral(a));
    assertEquals(want, tried);
  }

  @Test void dialTriesEachAddressInOrderOneAtATimeUnderOneDeadline() throws Exception {
    List<Attempt> attempts = new CopyOnWriteArrayList<>();
    AtomicInteger inFlight = new AtomicInteger();
    AtomicInteger maxInFlight = new AtomicInteger();
    InetAddress[] addrs = { v4(1), v4(2), v4(3) };
    Node.Connector c = (addr, timeout) -> {
      maxInFlight.accumulateAndGet(inFlight.incrementAndGet(), Math::max);
      try {
        attempts.add(new Attempt(addr.getAddress(), timeout));
        Thread.sleep(300);
      } catch(InterruptedException e) {
        throw new IOException(e);
      } finally {
        inFlight.decrementAndGet();
      }
      if(addr.getAddress().equals(addrs[2])) return new Socket();
      throw new ConnectException("refused");
    };
    try(Socket s = Node.dial(addrs, 9, 5000, c)) {
      assertEquals(3, attempts.size(), "not every address was tried");
      for(int i = 0; i < 3; i++)
        assertEquals(addrs[i], attempts.get(i).addr, "attempt " + i + " out of order");
      assertEquals(1, maxInFlight.get(), "two attempts were in flight at once");
      // Each attempt gets what remains of the one deadline, not a slice of it.
      assertTrue(attempts.get(0).timeout > 4800, "first attempt got " + attempts.get(0).timeout);
      assertTrue(attempts.get(1).timeout <= 4700 && attempts.get(1).timeout > 4000,
          "second attempt got " + attempts.get(1).timeout);
      assertTrue(attempts.get(2).timeout <= 4400 && attempts.get(2).timeout > 3500,
          "third attempt got " + attempts.get(2).timeout);
    }
  }

  @Test void dialStopsWhenTheOneDeadlineIsSpent() throws Exception {
    List<Attempt> attempts = new CopyOnWriteArrayList<>();
    InetAddress[] addrs = { v4(1), v4(2), v4(3) };
    Node.Connector c = (addr, timeout) -> {
      attempts.add(new Attempt(addr.getAddress(), timeout));
      try {
        Thread.sleep(timeout);
      } catch(InterruptedException e) {
        throw new IOException(e);
      }
      throw new SocketTimeoutException("connect timed out");
    };
    long t0 = System.nanoTime();
    assertThrows(SocketTimeoutException.class, () -> Node.dial(addrs, 9, 600, c));
    long ms = (System.nanoTime() - t0) / 1_000_000L;
    assertEquals(1, attempts.size(), "a dial whose deadline was spent tried another address");
    assertTrue(ms < 1200, "the dial ran " + ms + " ms against a 600 ms deadline");
  }

  // The one deadline covers resolution (protocol.md §3.1): a name whose lookup
  // never answers ends the dial at 5 s (within 10 %), through the real dial and
  // the JVM's real resolver path, with only the resolver replaced. The dial runs
  // on a thread the test bounds, so a dial that does hang fails here with a
  // message rather than hanging the suite.
  @Test void aResolverThatNeverAnswersEndsTheDialAtItsDeadline() throws Exception {
    CountDownLatch hold = new CountDownLatch(1);
    CountingResolverProvider.hang = hold;
    String name = "peer-" + System.nanoTime() + CountingResolverProvider.HANG_SUFFIX;
    try {
      long t0 = System.nanoTime();
      CompletableFuture<Socket> dial = CompletableFuture.supplyAsync(() -> {
        try {
          return Node.dial(name, 9);
        } catch(IOException e) {
          throw new CompletionException(e);
        }
      });
      Throwable failure;
      try {
        dial.get(10, TimeUnit.SECONDS).close();
        throw new AssertionError("a name that never resolved was dialed");
      } catch(TimeoutException e) {
        throw new AssertionError("a resolver that never answers held the dial past 10 s");
      } catch(ExecutionException e) {
        failure = e.getCause();
      }
      long ms = (System.nanoTime() - t0) / 1_000_000L;
      assertTrue(CountingResolverProvider.LOOKUPS.contains("name:" + name), "the name never reached the resolver");
      assertInstanceOf(SocketTimeoutException.class, failure, "the dial failed, but not on its deadline");
      assertTrue(ms >= 4500 && ms <= 5500, "the dial ended after " + ms + " ms, not at 5000");
    } finally {
      hold.countDown();
    }
  }

  @Test void dialFallsThroughToTheNextResolvedAddress() throws Exception {
    // The name resolves to [::1, 127.0.0.1] (CountingResolverProvider); beta
    // listens on 127.0.0.1 only, so the first address fails -- refused on a host
    // with IPv6, unsupported on one without -- and only the second can succeed.
    Node beta = node("beta", "127.0.0.1");
    Node alpha = node("alpha", "127.0.0.1");
    String name = "peer-" + System.nanoTime() + CountingResolverProvider.V6_FIRST_SUFFIX;
    assertEquals("beta", alpha.connect(name, beta.port()));
  }
}
