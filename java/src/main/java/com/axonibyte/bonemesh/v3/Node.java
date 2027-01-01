/*
 * Copyright (c) 2026 Axonibyte Innovations, LLC
 *
 *   Licensed under the Blue Oak Model License 1.0.0.
 *   See LICENSE for the full terms.
 */

package com.axonibyte.bonemesh.v3;

import java.io.IOException;
import java.io.InputStream;
import java.io.InterruptedIOException;
import java.io.OutputStream;
import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ProtocolFamily;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketException;
import java.net.SocketTimeoutException;
import java.net.StandardProtocolFamily;
import java.nio.ByteBuffer;
import java.nio.channels.SeekableByteChannel;
import java.nio.channels.ServerSocketChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.FileAttribute;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.function.Consumer;
import java.util.regex.Pattern;

import org.json.JSONObject;

import com.axonibyte.bonemesh.v3.cert.Certificate;
import com.axonibyte.bonemesh.v3.crypto.Signer;
import com.axonibyte.bonemesh.v3.handshake.Handshake;
import com.axonibyte.bonemesh.v3.handshake.Session;
import com.axonibyte.bonemesh.v3.message.Chunker;
import com.axonibyte.bonemesh.v3.message.Dedup;
import com.axonibyte.bonemesh.v3.message.Messages;
import com.axonibyte.bonemesh.v3.message.Reassembler;
import com.axonibyte.bonemesh.v3.routing.Router;
import com.axonibyte.bonemesh.v3.routing.RoutingTable;
import com.axonibyte.bonemesh.v3.transport.FrameCodec;
import com.axonibyte.bonemesh.v3.transport.TransportSession;

/**
 * A BoneMesh v3 mesh node: the facade that ties the handshake, transport,
 * message, and routing layers together over real TCP sockets (protocol.md
 * &sect;3). A node holds one authenticated, encrypted session per neighbor,
 * reuses it for all traffic, delivers messages addressed to itself to its data
 * listeners, and relays the rest toward the next hop.
 *
 * <p>This is the v3 reference node. It is deliberately straightforward — one
 * reader thread per neighbor link — and favors clarity over throughput.</p>
 *
 * @author Caleb L. Power
 */
public final class Node {

  private final String label;
  private final String mesh;
  private final byte[] rootPublicKey;
  private final Certificate certificate;
  private final Signer identity;
  private final SecureRandom rng = new SecureRandom();

  private Tunables tunables = Tunables.load();
  private final RoutingTable routing;
  private final Router router;
  private final Dedup dedup = new Dedup(4096);
  private final Reassembler reassembler = new Reassembler();
  private final Map<String, PeerLink> links = new ConcurrentHashMap<>();
  private final CopyOnWriteArrayList<Consumer<JSONObject>> dataListeners = new CopyOnWriteArrayList<>();
  private final CopyOnWriteArrayList<Consumer<JSONObject>> ackListeners = new CopyOnWriteArrayList<>();
  // Origin data messages awaiting bounded retry (F2), keyed by destination.
  private final Map<String, List<PendingSend>> pending = new java.util.HashMap<>();
  private static final Base64.Encoder B64ENC = Base64.getEncoder();
  private static final Base64.Decoder B64DEC = Base64.getDecoder();
  private static final HexFormat HEX = HexFormat.of();
  // Serializes key-log appends so a session's two directional lines stay paired.
  private final Object keylogLock = new Object();

  private final ServerSocket serverSocket;
  private final Thread acceptThread;
  private volatile boolean running = true;

  private Node(String label, String mesh, byte[] rootPublicKey, Certificate certificate,
      Signer identity, int port, String listenHost) throws IOException {
    this.label = label;
    this.mesh = mesh;
    this.rootPublicKey = rootPublicKey;
    this.certificate = certificate;
    this.identity = identity;
    this.routing = new RoutingTable(label);
    this.router = new Router(label, routing);
    this.serverSocket = listen(listenHost, port, Node::bindListener);
    this.acceptThread = new Thread(this::acceptLoop, "bonemesh-accept-" + label);
    this.acceptThread.setDaemon(true);
    this.acceptThread.start();
    this.heartbeatThread = new Thread(this::heartbeatLoop, "bonemesh-heartbeat-" + label);
    this.heartbeatThread.setDaemon(true);
    this.heartbeatThread.start();
  }

  private final Thread heartbeatThread;
  private static final long HEARTBEAT_INTERVAL_MILLIS = 1000L;

  /**
   * Builds and starts a node listening on the given port.
   *
   * @param label this node's label
   * @param mesh the mesh identifier
   * @param rootPublicKey the pinned raw ML-DSA-87 root public key
   * @param certificate this node's membership certificate
   * @param identity this node's ML-DSA-65 identity (with private key)
   * @param port the listening port (0 for an ephemeral port)
   * @return the started node
   * @throws IOException if the server socket cannot be opened
   */
  public static Node start(String label, String mesh, byte[] rootPublicKey,
      Certificate certificate, Signer identity, int port) throws IOException {
    return start(label, mesh, rootPublicKey, certificate, identity, port, null);
  }

  /**
   * Builds and starts a node listening on the given address and port
   * (protocol.md &sect;3.1).
   *
   * <p>With {@code listenHost} {@code null} the node listens on {@code ::},
   * accepting IPv6 peers and IPv4 peers as v4-mapped, and only if this host has
   * no IPv6 on {@code 0.0.0.0} instead. A host given here is bound as given --
   * an IPv4 address on an IPv4-only socket -- or the start fails; it never falls
   * back. It must be a literal IP address: a name is refused, never resolved.
   * The empty string means unset.</p>
   *
   * @param label this node's label
   * @param mesh the mesh identifier
   * @param rootPublicKey the pinned raw ML-DSA-87 root public key
   * @param certificate this node's membership certificate
   * @param identity this node's ML-DSA-65 identity (with private key)
   * @param port the listening port (0 for an ephemeral port)
   * @param listenHost the address to listen on, or {@code null} for the default
   * @return the started node
   * @throws IOException if the server socket cannot be opened
   * @throws IllegalArgumentException if {@code listenHost} is not a literal IP address
   */
  public static Node start(String label, String mesh, byte[] rootPublicKey,
      Certificate certificate, Signer identity, int port, String listenHost) throws IOException {
    return new Node(label, mesh, rootPublicKey, certificate, identity, port, listenHost);
  }

  /** The listen backlog every implementation requests (protocol.md &sect;3.1). */
  static final int LISTEN_BACKLOG = 65535;

  /** One deadline for a whole dial, across every resolved address (&sect;3.1). */
  static final int DIAL_DEADLINE_MILLIS = 5000;

  /** Opens a listening socket on one address; the seam {@link #listen} decides through. */
  @FunctionalInterface
  interface Binder {
    ServerSocket bind(InetAddress addr, int port) throws IOException;
  }

  /** Makes one connection attempt within the given timeout; the seam {@link #dial} spends through. */
  @FunctionalInterface
  interface Connector {
    Socket connect(InetSocketAddress addr, int timeoutMillis) throws IOException;
  }

  /** The host cannot open or bind an IPv6 socket at all. */
  static final class NoIPv6Exception extends SocketException {
    private static final long serialVersionUID = 1L;
    NoIPv6Exception(String msg) { super(msg); }
  }

  // The listener decision (protocol.md §3.1): an unset host binds ::, and falls
  // back to 0.0.0.0 only when that bind failed for want of IPv6. A host the
  // caller gave is bound as given or the start fails. The empty string means
  // unset, as in every port.
  static ServerSocket listen(String listenHost, int port, Binder binder) throws IOException {
    if(listenHost != null && !listenHost.isEmpty()) return binder.bind(listenAddress(listenHost), port);
    try {
      return binder.bind(InetAddress.getByAddress(new byte[16]), port);
    } catch(IOException e) {
      if(!lacksIPv6(e)) throw e;
      return binder.bind(InetAddress.getByAddress(new byte[4]), port);
    }
  }

  // Dotted-decimal IPv4 as protocol.md §3.1 fixes it: four parts, each 0-255,
  // no leading zeros. InetAddress.ofLiteral alone also takes 127.1 and 01.2.3.4.
  private static final Pattern IPV4_LITERAL = Pattern.compile(
      "(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])(\\.(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])){3}");

  // Reads a listen host per protocol.md §3.1: a literal IPv4 or IPv6 address,
  // never a name, with no brackets, no zone and not IPv4-mapped. Refused before
  // any socket is made. ofLiteral never resolves; it accepts brackets and zones,
  // and reads a mapped address as IPv4, so those are refused here.
  static InetAddress listenAddress(String host) {
    InetAddress a = null;
    if(IPV4_LITERAL.matcher(host).matches()) {
      a = InetAddress.ofLiteral(host);
    } else if(host.indexOf(':') >= 0 && host.indexOf('[') < 0 && host.indexOf('%') < 0) {
      try {
        a = InetAddress.ofLiteral(host);
      } catch(IllegalArgumentException e) {
        a = null;
      }
      if(a instanceof Inet4Address) a = null; // ::ffff:a.b.c.d
    }
    if(a == null)
      throw new IllegalArgumentException("listen host \"" + host
          + "\" is not a literal IP address (protocol.md 3.1: a listen host is never resolved)");
    return a;
  }

  // Whether a failed bind of :: means "this host has no IPv6": EAFNOSUPPORT,
  // EADDRNOTAVAIL or EPROTONOSUPPORT, per the spec (the last is what a FreeBSD
  // jail without ip6 returns from socket(AF_INET6)). The JDK surfaces no errno,
  // only strerror text (Linux and FreeBSD spell the first two differently) or,
  // when the JVM found no IPv6 at startup, an UnsupportedOperationException that
  // bindListener turns into NoIPv6Exception. Everything else -- a port in use
  // above all -- is a real failure and must not be retried on IPv4.
  static boolean lacksIPv6(IOException e) {
    if(e instanceof NoIPv6Exception) return true;
    String m = e.getMessage();
    if(m == null) return false;
    return m.contains("assign requested address")       // EADDRNOTAVAIL
        || m.contains("family not supported")           // EAFNOSUPPORT
        || m.contains("Protocol not supported")         // EPROTONOSUPPORT
        || m.contains("Protocol family unavailable");    // the JDK, IPv6 absent
  }

  // Opens the listening socket for one address, in that address's own family:
  // an IPv4 address gets an IPv4 socket. (A plain ServerSocket on a dual-stack
  // JVM is always IPv6 and treats 0.0.0.0 as ::, which would accept IPv6 peers
  // on a listener the caller asked to keep to IPv4.) The JDK clears
  // IPV6_V6ONLY on every IPv6 socket it opens, which is what lets :: accept
  // IPv4 peers on FreeBSD, where the system default is on; Java has no option
  // through which to set or read it.
  static ServerSocket bindListener(InetAddress addr, int port) throws IOException {
    boolean v6 = addr instanceof Inet6Address;
    ProtocolFamily family = v6 ? StandardProtocolFamily.INET6 : StandardProtocolFamily.INET;
    ServerSocketChannel ch;
    try {
      ch = ServerSocketChannel.open(family);
    } catch(UnsupportedOperationException e) {
      throw new NoIPv6Exception("IPv6 is not available on this host: " + e.getMessage());
    }
    try {
      ServerSocket ss = ch.socket();
      ss.setReuseAddress(true);
      ss.bind(new InetSocketAddress(addr, port), LISTEN_BACKLOG);
      return ss;
    } catch(IOException | RuntimeException e) {
      closeQuietly(ch);
      throw e;
    }
  }

  // Resolves the host and dials it under one deadline (protocol.md §3.1). The
  // clock starts before resolution, so a slow lookup spends the same budget,
  // and a lookup that outlives the whole budget ends the dial.
  static Socket dial(String host, int port) throws IOException {
    long start = System.nanoTime();
    InetAddress[] addrs = resolve(host, DIAL_DEADLINE_MILLIS);
    long spent = (System.nanoTime() - start) / 1_000_000L;
    return dial(addrs, port, DIAL_DEADLINE_MILLIS - spent, Node::connectOnce);
  }

  // InetAddress.getAllByName, given up on after budgetMillis. The lookup has no
  // timeout and cannot be interrupted (the system resolver is a blocking native
  // call), so it runs on a daemon thread of its own and the dial waits for it
  // only as long as the budget allows. A lookup that outlives the budget is
  // abandoned: its thread ends whenever the resolver finally answers, and the
  // answer goes nowhere. A literal address is parsed by getAllByName without a
  // lookup (D29). The JVM's resolver is the seam: the suite installs one through
  // InetAddressResolverProvider.
  static InetAddress[] resolve(String host, long budgetMillis) throws IOException {
    FutureTask<InetAddress[]> lookup = new FutureTask<>(() -> InetAddress.getAllByName(host));
    Thread worker = new Thread(lookup, "bonemesh-resolve");
    worker.setDaemon(true);
    worker.start();
    try {
      return lookup.get(budgetMillis, TimeUnit.MILLISECONDS);
    } catch(TimeoutException e) {
      throw new SocketTimeoutException("dial timed out after " + budgetMillis + " ms resolving " + host);
    } catch(InterruptedException e) {
      Thread.currentThread().interrupt();
      throw new InterruptedIOException("interrupted resolving " + host);
    } catch(ExecutionException e) {
      Throwable cause = e.getCause();
      if(cause instanceof IOException io) throw io;
      if(cause instanceof RuntimeException re) throw re;
      if(cause instanceof Error err) throw err;
      throw new IOException("resolving " + host, cause);
    }
  }

  // The §3.1 dial order, computed from the set alone: duplicates removed, IPv6
  // first, then IPv4, each group ascending by address bytes. The resolver's own
  // order is not used (getAllByName reorders by the JVM-wide
  // java.net.preferIPv6Addresses, and every resolver follows host policy), so
  // every port dials alike. Addresses differing only in IPv6 scope keep their
  // relative order (List.sort is stable).
  static List<InetAddress> dialOrder(InetAddress[] addrs) {
    // Keyed by the text, which carries an IPv6 scope: InetAddress.equals ignores
    // it, and two scopes are two addresses.
    Map<String, InetAddress> distinct = new LinkedHashMap<>();
    for(InetAddress a : addrs) distinct.putIfAbsent(a.getHostAddress(), a);
    List<InetAddress> out = new ArrayList<>(distinct.values());
    out.sort((x, y) -> {
      boolean x4 = x instanceof Inet4Address, y4 = y instanceof Inet4Address;
      if(x4 != y4) return x4 ? 1 : -1;
      return java.util.Arrays.compareUnsigned(x.getAddress(), y.getAddress());
    });
    return out;
  }

  // Tries each address in the dial order (dialOrder), one at a time and never
  // two at once, and gives each attempt everything that remains of the one
  // deadline: the deadline is not divided between addresses. When it is spent,
  // no further address is tried.
  static Socket dial(InetAddress[] addrs, int port, long deadlineMillis, Connector connector)
      throws IOException {
    long end = System.nanoTime() + deadlineMillis * 1_000_000L;
    IOException last = null;
    for(InetAddress addr : dialOrder(addrs)) {
      long remaining = (end - System.nanoTime()) / 1_000_000L;
      // Never 0: Socket.connect reads a zero timeout as "wait forever".
      if(remaining <= 0) {
        SocketTimeoutException t = new SocketTimeoutException(
            "dial timed out after " + deadlineMillis + " ms");
        if(last != null) t.addSuppressed(last);
        throw t;
      }
      try {
        return connector.connect(new InetSocketAddress(addr, port),
            (int) Math.min(remaining, Integer.MAX_VALUE));
      } catch(IOException e) {
        last = e;
      }
    }
    if(last == null) throw new java.net.UnknownHostException("no address to dial");
    throw last;
  }

  // The socket comes from a SocketChannel, as an accepted one does, so the link
  // can make it non-blocking (LinkIO, D40); it connects in blocking mode first.
  private static Socket connectOnce(InetSocketAddress addr, int timeoutMillis) throws IOException {
    Socket socket = java.nio.channels.SocketChannel.open().socket();
    try {
      socket.connect(addr, timeoutMillis);
      return socket;
    } catch(IOException | RuntimeException e) {
      closeQuietly(socket);
      throw e;
    }
  }

  // Every accepted and every dialed socket (protocol.md §3.1): Nagle off, since
  // a frame is a whole line written at once; kernel keepalive off, since
  // liveness is the protocol's own probe. Both set, never inherited.
  private static Socket configure(Socket socket) throws SocketException {
    socket.setTcpNoDelay(true);
    socket.setKeepAlive(false);
    return socket;
  }

  // Package-visible test seams: the listening socket, and the socket under a
  // registered link (null when there is none), so a test can read options back.
  ServerSocket listenSocketForTest() {
    return serverSocket;
  }

  Socket socketForTest(String peer) {
    PeerLink link = links.get(peer);
    return link == null ? null : link.socket;
  }

  // Package-visible test seam: swap in tunables with explicit values so the
  // liveness/idle sweep can be exercised without setting process environment.
  void useTunablesForTest(Tunables t) {
    this.tunables = t;
  }

  /** @return the port this node is listening on */
  public int port() {
    return serverSocket.getLocalPort();
  }

  /**
   * A snapshot of the distance-vector routing table: each learned destination
   * mapped to the next-hop neighbor it is reached through. Used by the interop
   * convergence tier to assert no route runs through a downed node.
   *
   * @return an immutable-enough copy of destination to next-hop
   */
  public java.util.Map<String, String> routeTable() {
    java.util.Map<String, String> table = new java.util.LinkedHashMap<>();
    for(String dest : routing.knownRouteDestinations())
      table.put(dest, routing.nextHop(dest));
    return table;
  }

  /**
   * Registers a listener for application payloads delivered to this node.
   *
   * @param listener the listener
   */
  public void addDataListener(Consumer<JSONObject> listener) {
    dataListeners.add(listener);
  }

  /**
   * Dials a peer, completes the BMX handshake as initiator, and keeps the
   * resulting session as a neighbor link.
   *
   * @param host the peer's host
   * @param port the peer's port
   * @return the peer's authenticated label
   * @throws IOException on a network error
   * @throws Handshake.HandshakeException if the handshake fails
   */
  public String connect(String host, int port)
      throws IOException, Handshake.HandshakeException {
    Socket socket = dial(host, port);
    try {
      configure(socket);
    } catch(IOException e) {
      closeQuietly(socket);
      throw e;
    }
    long now = System.currentTimeMillis() / 1000L;
    Handshake hs = Handshake.initiator(mesh, rootPublicKey, now, certificate, identity, rng);
    LinkIO io;
    try {
      io = LinkIO.of(socket);
    } catch(IOException e) {
      LinkIO.release(socket);
      throw e;
    }
    OutputStream out = io.output();
    InputStream in = io.input();

    writeRaw(out, hs.writeMessage1());
    byte[] m2 = readRawLine(in, FrameCodec.HANDSHAKE_CAP);
    writeRaw(out, hs.readMessage2WriteMessage3(m2));

    Session sess = hs.session();
    String peer = sess.peerCertificate().label();
    PeerLink link = new PeerLink(peer, socket, new TransportSession(sess), true, thPrefix(sess));
    if(registerLink(peer, link)) {
      writeKeylog(0, true, sess);
      Thread reader = new Thread(link::readLoop, "bonemesh-read-" + label + "-" + peer);
      reader.setDaemon(true);
      reader.start();
    }
    return peer;
  }

  /**
   * Sends an application payload toward a destination.
   *
   * <p>With retry disabled ({@code BONEMESH_RETRY_MAX_MS=0}) there is no queue,
   * so the result is the whole answer: a {@code false} is followed by no nak and
   * no later delivery &mdash; neither "queue-full" nor "expired" is ever
   * synthesized for that message.</p>
   *
   * @param to the destination label
   * @param payload the application payload
   * @return <code>true</code> if the message was handed to a next hop
   */
  public boolean send(String to, JSONObject payload) {
    return sendInternal(to, payload, Messages.DEFAULT_TTL).ok;
  }

  /**
   * Sends an application payload to every reachable label except this node's own
   * (protocol.md &sect;6).
   *
   * <p>Targets are every peer with a live session plus every destination with a
   * next hop, compared case-insensitively so one peer is never targeted twice.
   * This is not a message type: each destination gets its own ordinary
   * {@code data} send with its own message id, which dedup and ack correlation
   * both require — a shared id would have the first relay suppress every other
   * copy, and an ack names only an id.</p>
   *
   * <p>Excluding this node's own label is the D5 fix, and so is including direct
   * session peers: the v2 implementation iterated indirect routes only and could
   * list itself among them.</p>
   *
   * @param payload the application payload
   * @return how many destinations the message was handed to a next hop for
   */
  public int broadcast(JSONObject payload) {
    java.util.Set<String> targets = new java.util.TreeSet<>(String.CASE_INSENSITIVE_ORDER);
    targets.addAll(links.keySet());
    targets.addAll(routing.knownRouteDestinations());
    // Defence in depth, and honestly labelled: the routing layer's first guard in
    // learnRoute already makes a route to ourselves impossible, and a session peer's
    // label comes from its certificate, so this line's condition cannot be reached
    // from either source. It is kept because D5 was exactly this bug and the guard it
    // duplicates lives in another module that broadcast does not own -- but no
    // broadcast test can distinguish it. What pins D5 is
    // RoutingTest.noRouteIsEverInstalledToOurselves, which IS mutation-caught.
    targets.remove(label);
    int handed = 0;
    for(String to : targets)
      if(send(to, payload)) handed++;
    return handed;
  }

  /**
   * Sends an application payload and returns its message id together with
   * {@link #send}'s answer, so one call both correlates the ack or nak later
   * delivered to {@link #addAckListener} and says whether the message went
   * (protocol.md &sect;6, 3.4.0).
   *
   * <p>Both halves come back in every case: handed on, queued for bounded
   * retry, refused, or over a &sect;0 bound. The flag matters most with retry
   * disabled, where a message that did not go is not queued and no nak will
   * ever name this id.</p>
   *
   * <p>Until 3.4.0 this returned the id alone, so a caller could not tell a
   * message that went from one that never would.</p>
   *
   * @param to the destination label
   * @param payload the application payload
   * @return the message id and whether every segment was handed to a next hop now
   */
  public SendResult sendMid(String to, JSONObject payload) {
    return sendInternal(to, payload, Messages.DEFAULT_TTL);
  }

  // Package-visible: send with an explicit initial TTL so a test can force a
  // relay to exhaust the hop limit and emit a NAK. Returns the message id.
  String sendWithTtl(String to, JSONObject payload, int ttl) {
    return sendInternal(to, payload, ttl).mid;
  }

  private SendResult sendInternal(String to, JSONObject payload, int ttl) {
    String mid = Messages.newMid(rng);
    List<JSONObject> segments;
    try {
      segments = Chunker.split(mid, label, to, ttl, payload);
    } catch(IllegalArgumentException e) {
      // Over a bound §0 pins, so no conforming destination would reassemble it.
      // §6.1 requires the caller be told locally instead of the mesh carrying a
      // message that cannot arrive.
      return new SendResult(mid, false);
    }
    // The send mark (D27, protocol.md §7 BONEMESH_SEND_HWM_BYTES) is decided once
    // per MESSAGE, before any segment is sealed: while the next hop's link
    // already holds the mark's worth of unwritten bytes, none of the message goes
    // to it -- the whole message waits in the retry queue instead, or, if the
    // queue has no room for all of it, nothing is queued -- and the result is
    // false. A send never waits (a caller's event loop must not stall on it), and
    // a message is never split across the mark. Below the mark the whole message
    // goes, so the link can run over the mark by at most one message. Relayed
    // data is held to the mark too (handleInner, nak "congested"); the node's own
    // control frames bypass it, so the read side never waits and D26 cannot
    // return.
    String nh = routing.nextHop(to);
    if(nh == null || overMark(nh)) {
      enqueueRetryAll(to, segments);
      return new SendResult(mid, false);
    }
    // A link that dies part-way through still takes the rest as one unit: every
    // segment that did not go is queued together, or none is (D27).
    List<JSONObject> failed = new ArrayList<>();
    for(JSONObject msg : segments)
      if(!forward(msg)) failed.add(msg);
    if(!failed.isEmpty()) {
      enqueueRetryAll(to, failed);
      return new SendResult(mid, false);
    }
    return new SendResult(mid, true);
  }

  // The retry queue's bound per destination, in segments.
  private static final int RETRY_QUEUE_MAX = 64;

  // Whether the link to label holds the send mark's worth of unwritten bytes
  // (D27). No mark (0), no label and no link are all "not over".
  private boolean overMark(String nh) {
    if(tunables.sendHwmBytes <= 0 || nh == null) return false;
    PeerLink link = links.get(key(nh));
    return link != null && link.outbox().queuedBytes() >= tunables.sendHwmBytes;
  }

  /**
   * What {@link #sendMid} returns: the message id, and whether every segment of
   * the message was handed to a next hop now -- {@link #send}'s answer.
   *
   * @param mid the message id, for correlating a later ack or nak
   * @param ok true if the whole message was handed to a next hop now
   */
  public record SendResult(String mid, boolean ok) { }

  // An origin data message awaiting retry (F2): re-tried each heartbeat with
  // exponential backoff until it lands or its lifetime is spent.
  private static final class PendingSend {
    final JSONObject inner;
    final long enqueuedAt;
    long nextAt;
    long delay;

    PendingSend(JSONObject inner, long enqueuedAt, long nextAt, long delay) {
      this.inner = inner;
      this.enqueuedAt = enqueuedAt;
      this.nextAt = nextAt;
      this.delay = delay;
    }
  }

  // Queues one origin data message (a single segment) for retry, under the same
  // all-or-nothing rule as enqueueRetryAll. Every send path queues whole
  // messages through enqueueRetryAll; this one is the tests' way to stage single
  // entries.
  private void enqueueRetry(JSONObject inner) {
    enqueueRetryAll(inner.optString("to", ""), List.of(inner));
  }

  // Queues every segment of one message for retry, or none of them: a message
  // the queue cannot hold whole is refused at the door rather than kept in part,
  // which the receiver could not tell from one still arriving (D27). A refusal
  // is not silent: the origin's ack listener gets a synthesized
  // nak{reason:"queue-full"} (never on the wire), as it gets "expired" when a
  // queued message runs out of lifetime. A no-op when retry is disabled
  // (retryMaxMillis == 0).
  private void enqueueRetryAll(String to, List<JSONObject> segments) {
    if(tunables.retryMaxMillis <= 0 || segments.isEmpty()) return;
    long now = System.currentTimeMillis();
    synchronized(pending) {
      List<PendingSend> q = pending.get(key(to));
      int held = q == null ? 0 : q.size();
      if(held + segments.size() <= RETRY_QUEUE_MAX) {
        if(q == null) {
          q = new ArrayList<>();
          pending.put(key(to), q);
        }
        for(JSONObject msg : segments)
          q.add(new PendingSend(msg, now, now + tunables.retryBaseMillis, tunables.retryBaseMillis));
        return;
      }
    }
    deliverAck(new JSONObject()
        .put("type", "nak").put("mid", segments.get(0).optString("mid", ""))
        .put("hop", label).put("reason", "queue-full")
        .put("to", label).put("from", label).put("ttl", Messages.DEFAULT_TTL));
  }

  // Re-attempts due pending sends once per heartbeat: a landed message is
  // dropped, a still-stuck one backs off (delay doubles to the cap), and one
  // past its lifetime is dropped and reported to the origin's ack listener as a
  // synthesized nak{reason:"expired"} (never on the wire).
  private void drainRetries(long now) {
    List<PendingSend> due = new ArrayList<>();
    synchronized(pending) {
      for(List<PendingSend> q : pending.values())
        for(PendingSend p : q)
          if(now >= p.nextAt) due.add(p);
    }
    for(PendingSend p : due) {
      String to = p.inner.optString("to", "");
      // A retry is a caller's send too, so it waits while its link is over the
      // mark (D27) rather than adding to the backlog it is waiting on.
      boolean delivered = !overMark(routing.nextHop(to)) && forward(p.inner);
      boolean expired = now - p.enqueuedAt > tunables.retryMaxMillis;
      if(delivered || expired) {
        removePending(key(to), p);
        if(!delivered && expired)
          deliverAck(new JSONObject()
              .put("type", "nak").put("mid", p.inner.optString("mid", ""))
              .put("hop", label).put("reason", "expired")
              .put("to", label).put("from", label).put("ttl", Messages.DEFAULT_TTL));
        continue;
      }
      p.delay = Math.min(p.delay * 2, tunables.retryCapMillis);
      p.nextAt = now + p.delay;
    }
  }

  private void removePending(String dest, PendingSend p) {
    synchronized(pending) {
      List<PendingSend> q = pending.get(dest);
      if(q == null) return;
      q.remove(p);
      if(q.isEmpty()) pending.remove(dest);
    }
  }

  /**
   * Registers a listener for ack and nak messages addressed to this node (the
   * origin), each delivered as the raw inner JSON.
   *
   * @param listener the listener
   */
  public void addAckListener(Consumer<JSONObject> listener) {
    ackListeners.add(listener);
  }

  private boolean forward(JSONObject dataMessage) {
    String next = routing.nextHop(dataMessage.getString("to"));
    if(next == null) return false;
    PeerLink link = links.get(key(next));
    if(link == null) return false;
    return link.send(dataMessage);
  }

  /**
   * Stops the node: closes the server and every neighbor link.
   */
  public void kill() {
    running = false;
    // Say goodbye before closing (protocol.md §8, reason "shutdown"), so a peer
    // learns the close was deliberate instead of waiting out its probe timeout.
    // Best-effort: a link already broken simply cannot be told.
    for(PeerLink link : links.values()) {
      try {
        link.send(Messages.bye("shutdown"));
      } catch(Exception ignored) {
        // the link is going away regardless
      }
    }
    acceptThread.interrupt();
    heartbeatThread.interrupt();
    closeQuietly(serverSocket);
    for(PeerLink link : links.values()) link.close();
    links.clear();
  }

  // Periodically probes each neighbor (for RTT) and advertises reachability
  // (for route learning), and runs the per-link liveness/idle sweep. Keeps the
  // mesh's routing tables converging.
  private void heartbeatLoop() {
    try {
      while(running) {
        Thread.sleep(HEARTBEAT_INTERVAL_MILLIS);
        long now = System.currentTimeMillis();
        for(Map.Entry<String, PeerLink> e : links.entrySet())
          if(sweepLink(now, e.getValue())) e.getValue().maybeRekey(now);
        drainRetries(now);
      }
    } catch(InterruptedException ignored) { }
  }

  // Once-per-heartbeat maintenance for one link: tear it down if it is
  // probe-timeout dead (F3) or data-idle past the idle timeout (F4, disabled at
  // idleMillis==0), otherwise send it a probe and a route advertisement.
  // Returns true if the link was kept.
  private boolean sweepLink(long now, PeerLink link) {
    if(now - link.lastInboundMillis > tunables.probeTimeoutMillis) {
      link.close();
      return false;
    }
    if(tunables.idleMillis > 0 && now - link.lastDataMillis > tunables.idleMillis) {
      link.send(Messages.bye("idle"));
      link.close();
      return false;
    }
    link.send(Messages.probe(now));
    link.send(Messages.disco(routing.advertiseTo(link.peer)));
    return true;
  }

  private void acceptLoop() {
    while(running) {
      try {
        Socket socket = serverSocket.accept();
        try {
          configure(socket);
        } catch(IOException e) {
          closeQuietly(socket);
          continue;
        }
        Thread t = new Thread(() -> respondAndServe(socket), "bonemesh-conn-" + label);
        t.setDaemon(true);
        t.start();
      } catch(IOException e) {
        if(running) continue;
        return;
      }
    }
  }

  private void respondAndServe(Socket socket) {
    try {
      long now = System.currentTimeMillis() / 1000L;
      Handshake hs = Handshake.responder(mesh, rootPublicKey, now, certificate, identity, rng);
      LinkIO io = LinkIO.of(socket);
      InputStream in = io.input();
      OutputStream out = io.output();

      byte[] m1 = readRawLine(in, FrameCodec.HANDSHAKE_CAP);
      writeRaw(out, hs.readMessage1WriteMessage2(m1));
      byte[] m3 = readRawLine(in, FrameCodec.HANDSHAKE_CAP);
      hs.readMessage3(m3);

      Session sess = hs.session();
      String peer = sess.peerCertificate().label();
      PeerLink link = new PeerLink(peer, socket, new TransportSession(sess), false, thPrefix(sess));
      if(registerLink(peer, link)) {
        writeKeylog(0, false, sess);
        link.readLoop();
      }
    } catch(Exception e) {
      LinkIO.release(socket);
    }
  }

  // Installs a new link for peer, returning true if it was kept. On a collision
  // with an existing link (protocol.md §3): if the two links were initiated by
  // the same side it is a reconnect (last writer wins); if by opposite sides it
  // is a genuine dial collision, and both ends deterministically keep the
  // session initiated by the lexicographically-lower label, so the pair
  // converges on exactly one session.
  private boolean registerLink(String peer, PeerLink link) {
    PeerLink toClose = null;
    boolean keepNew = true;
    synchronized(links) {
      PeerLink previous = links.get(key(peer));
      if(previous != null && previous.initiator != link.initiator) {
        boolean selfWins = key(label).compareTo(key(peer)) < 0;
        keepNew = link.initiator == selfWins;
      }
      if(keepNew) {
        links.put(key(peer), link);
        if(previous != null && previous != link) toClose = previous;
      }
    }
    if(!keepNew) {
      // This new link lost the tiebreak; drop it and keep the existing one. Its
      // close() is identity-guarded (it was never in the map), so it cannot
      // withdraw the surviving link's routes.
      link.destroy();
      return false;
    }
    if(toClose != null) toClose.destroy();
    // A fresh neighbor starts with an optimistic small latency until probes
    // refine it; that is enough for it to be a routable next hop.
    routing.observeNeighbor(peer, 1);
    return true;
  }

  // Handles one decrypted inner message.
  private void handleInner(String peer, PeerLink link, JSONObject inner) {
    String type = inner.optString("type", "");
    switch(type) {
      case "data": {
        // optJSONObject yields null for a chunk that is not an object and
        // optInt yields the default for a non-integer index, so a hostile
        // chunk degrades to the unsplit dedup key instead of throwing out of
        // the read loop and killing the session.
        JSONObject chunkMeta = inner.optJSONObject("chunk");
        int chunkIndex = chunkMeta == null ? -1 : chunkMeta.optInt("i", -1);
        String mid = inner.getString("mid");
        // Dedup per (mid, chunk) with a type prefix so a relayed ack, which
        // carries the same mid as the data it answers, cannot be mistaken for a
        // duplicate of that data.
        if(dedup.seenBefore("d:" + mid + ":" + chunkIndex)) return;
        String from = inner.optString("from", "");
        Router.Decision d = router.route(inner);
        switch(d.action()) {
          case DELIVER:
            // Ack once the full message is reassembled (one ack per completed
            // application message), routed back toward the origin.
            reassembler.offer(inner).ifPresent(payload -> {
              for(Consumer<JSONObject> l : dataListeners) l.accept(payload);
              if(!from.isEmpty() && !from.equalsIgnoreCase(label))
                routeControl(Messages.ackTo(mid, label, from, Messages.DEFAULT_TTL));
            });
            break;
          case FORWARD:
            // Relayed data is held to the same send mark as the origin's (D27):
            // without it the bound held at the sender and not one hop on. The
            // segment is dropped here and the origin told which onward link is
            // backed up; the receiver sweeps the partial.
            String onward = routing.nextHop(inner.getString("to"));
            if(overMark(onward)) {
              emitNakHop(mid, from, onward, "congested");
              break;
            }
            // If the onward write fails, the next-hop link died between routing
            // and writing; name it as the failing hop (F2/D4, link-dead).
            if(!forward(d.message())) {
              String nh = routing.nextHop(inner.getString("to"));
              emitNakHop(mid, from, nh == null ? label : nh, "link-dead");
            }
            break;
          case DROP_TTL:
            // F6/D4: the relay that dropped it names ITSELF as the failing hop.
            emitNak(mid, from, "ttl");
            break;
          case UNREACHABLE:
            emitNak(mid, from, "no-route");
            break;
          default:
            break;
        }
        break;
      }
      case "ack":
        handleControl(inner, "a:");
        break;
      case "nak":
        handleControl(inner, "n:");
        break;
      case "rekey":
        link.handleRekey(inner);
        break;
      case "probe":
        link.send(Messages.echo(inner.getLong("token")));
        break;
      case "echo":
        long rtt = System.currentTimeMillis() - inner.getLong("token");
        routing.observeNeighbor(peer, Math.max(0, rtt));
        break;
      case "disco":
        JSONObject routes = inner.getJSONObject("routes");
        for(String dest : routes.keySet())
          routing.learnRoute(dest, peer, routes.getLong(dest));
        break;
      default:
        break;
    }
  }

  // Relays or delivers an ack/nak (routed back toward the origin like data). A
  // type-prefixed dedup key keeps a relayed ack from colliding with the data it
  // answers. ack/nak are never themselves ack'd or nak'd.
  private void handleControl(JSONObject msg, String prefix) {
    String mid = msg.getString("mid");
    if(dedup.seenBefore(prefix + mid)) return;
    String to = msg.optString("to", "");
    if(to.equalsIgnoreCase(label)) {
      deliverAck(msg);
      return;
    }
    int ttl = msg.getInt("ttl") - 1;
    if(ttl <= 0) return; // drop silently; no nak-of-nak
    String nh = routing.nextHop(to);
    if(nh == null) return;
    PeerLink link = links.get(key(nh));
    if(link != null) link.send(new JSONObject(msg.toString()).put("ttl", ttl));
  }

  // Sends a NAK back toward the origin naming this node as the failing hop.
  // Best-effort: if the NAK itself cannot be routed it is dropped (no recursion).
  private void emitNak(String mid, String origin, String reason) {
    emitNakHop(mid, origin, label, reason);
  }

  // Sends a NAK naming an explicit failing hop (this node for a local drop, the
  // next-hop label for a dead onward link).
  private void emitNakHop(String mid, String origin, String hop, String reason) {
    if(origin == null || origin.isEmpty() || origin.equalsIgnoreCase(label)) return;
    routeControl(Messages.nak(mid, label, origin, hop, reason, Messages.DEFAULT_TTL));
  }

  // Sends a freshly-built ack/nak toward its destination, dropping silently if
  // there is no route (never producing a control-of-control).
  private void routeControl(JSONObject msg) {
    String to = msg.getString("to");
    String nh = routing.nextHop(to);
    if(nh == null) return;
    PeerLink link = links.get(key(nh));
    if(link != null) link.send(msg);
  }

  // Hands an ack/nak addressed to this node to the ack listeners.
  private void deliverAck(JSONObject msg) {
    for(Consumer<JSONObject> l : ackListeners) l.accept(msg);
  }

  private static void writeRaw(OutputStream out, byte[] bytes) throws IOException {
    out.write(bytes);
    out.flush();
  }

  // Reads one newline-terminated line (including the newline), bounded by cap.
  private static byte[] readRawLine(InputStream in, int cap) throws IOException {
    byte[] buffer = new byte[cap];
    int len = 0;
    for(;;) {
      int b = in.read();
      if(b < 0) throw new IOException("stream ended before a line newline");
      if(len >= cap) throw new IOException("line exceeded cap");
      buffer[len++] = (byte) b;
      if(b == '\n') break;
    }
    byte[] line = new byte[len];
    System.arraycopy(buffer, 0, line, 0, len);
    return line;
  }

  private static void closeQuietly(java.io.Closeable c) {
    try {
      if(c != null) c.close();
    } catch(IOException ignored) { }
  }

  private static String key(String label) {
    return label.toLowerCase(java.util.Locale.ROOT);
  }

  // A short hex prefix of a session's transcript hash — a session label both
  // ends agree on, surfaced to the interop harness via sessionInfo().
  private static String thPrefix(Session sess) {
    String h = HEX.formatHex(sess.transcriptHash());
    return h.length() > 16 ? h.substring(0, 16) : h;
  }

  /**
   * Reports, per neighbor, its rekey epoch and transcript-hash label — the
   * observability the interop harness dumps via <code>--sessions</code> (both
   * ends of a session agree on <code>th</code>, and <code>epoch</code> advances
   * on rekey).
   *
   * @return an ordered map of neighbor label to its session info
   */
  public Map<String, JSONObject> sessionInfo() {
    Map<String, JSONObject> out = new LinkedHashMap<>();
    for(Map.Entry<String, PeerLink> e : links.entrySet())
      out.put(e.getKey(), new JSONObject().put("epoch", e.getValue().rekeyEpoch())
          .put("th", e.getValue().th()));
    return out;
  }

  // Appends this session's directional transport keys to the file named by
  // BONEMESH_KEYLOG (security.md §8), in the pinned cross-language format:
  //   BMX3_I2R_TRAFFIC_<epoch> <hex transcript-hash> <hex key>
  //   BMX3_R2I_TRAFFIC_<epoch> <hex transcript-hash> <hex key>
  // No-op unless the env var is set. Logs a loud warning once per session
  // (epoch 0) because it defeats forward secrecy for holders of the file. The
  // node maps its role-relative send/receive keys onto absolute I2R/R2I so one
  // inspector reads logs from either end.
  private void writeKeylog(int epoch, boolean initiator, Session sess) {
    if(tunables.keylogPath == null || tunables.keylogPath.isEmpty()) return;
    byte[] i2r = initiator ? sess.sendKey() : sess.receiveKey();
    byte[] r2i = initiator ? sess.receiveKey() : sess.sendKey();
    String th = HEX.formatHex(sess.transcriptHash());
    String lines = "BMX3_I2R_TRAFFIC_" + epoch + " " + th + " " + HEX.formatHex(i2r) + "\n"
        + "BMX3_R2I_TRAFFIC_" + epoch + " " + th + " " + HEX.formatHex(r2i) + "\n";
    synchronized(keylogLock) {
      try {
        appendKeylog(Path.of(tunables.keylogPath), lines);
      } catch(IOException ignored) {
        return;
      }
    }
    if(epoch == 0)
      System.err.println("WARNING: BONEMESH_KEYLOG is on; transport keys written to "
          + tunables.keylogPath + " — forward secrecy is defeated for anyone holding that file");
  }

  // Appends one key-log record in one write. The file holds session keys, so a
  // file this creates is its owner's alone (security.md §8): mode 0600, given at
  // creation so it is never briefly open to others. A file system without POSIX
  // permissions (Windows) gets its default, the directory's inherited ACL.
  static void appendKeylog(Path path, String lines) throws IOException {
    FileAttribute<?>[] attrs = path.getFileSystem().supportedFileAttributeViews().contains("posix")
        ? new FileAttribute<?>[] { PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")) }
        : new FileAttribute<?>[0];
    try(SeekableByteChannel ch = Files.newByteChannel(path,
        Set.of(StandardOpenOption.CREATE, StandardOpenOption.APPEND, StandardOpenOption.WRITE), attrs)) {
      ByteBuffer buf = ByteBuffer.wrap(lines.getBytes(StandardCharsets.UTF_8));
      while(buf.hasRemaining()) ch.write(buf);
    }
  }

  /** One authenticated, encrypted link to a neighbor. */
  private final class PeerLink {
    private final String peer;
    private final Socket socket;
    private final TransportSession session;
    private final InputStream in;
    // The only path to the socket's output for sealed frames (D26): a push never
    // blocks, so a peer that stops reading cannot stall this link's reader.
    private final Outbox outbox;
    // Whether this node dialed the connection this link runs over (protocol.md
    // §3: the simultaneous-dial tiebreak needs to know who initiated each
    // competing session).
    private final boolean initiator;
    // Short hex prefix of the session transcript hash — a session identifier
    // both ends agree on, surfaced via sessionInfo(); updated on rekey.
    private volatile String th;
    // When the handshake completed.
    private final long establishedAtMillis;
    // The last successfully opened inbound frame — any authenticated frame
    // proves the peer is alive.
    private volatile long lastInboundMillis;
    // The last data frame sent over or received on this link; probe/echo/disco
    // never count as activity.
    private volatile long lastDataMillis;
    // Rekey state (F5), all guarded by this PeerLink's monitor. rekeyHS is the
    // in-flight handshake before any key swap has happened (abandonable, keeping
    // the old keys); rekeySession is the initiator's new session between
    // swapping its send key (after phase 2) and its receive key (on phase 4).
    private Handshake rekeyHS;
    private Session rekeySession;
    private String rekeyMid;
    private long rekeyStartedAt;
    private int rekeyEpoch;

    PeerLink(String peer, Socket socket, TransportSession session, boolean initiator, String th)
        throws IOException {
      this.peer = peer;
      this.socket = socket;
      this.session = session;
      this.in = LinkIO.of(socket).input();
      this.outbox = new Outbox(socket, "bonemesh-writer-" + peer);
      this.initiator = initiator;
      this.th = th;
      long now = System.currentTimeMillis();
      this.establishedAtMillis = now;
      this.lastInboundMillis = now;
      this.lastDataMillis = now;
    }

    // Seals and writes an inner message. Returns true if it was written; on a
    // write failure the link is closed and false is returned (F2 needs to know
    // whether the frame was handed off).
    //
    // Seals under this link's monitor, so wire order is seal order, and queues
    // the frame rather than writing it here: a write that blocks on a peer that
    // has stopped reading must never hold the monitor the reader needs (D26).
    synchronized boolean send(JSONObject inner) {
      try {
        if("data".equals(inner.optString("type", ""))) lastDataMillis = System.currentTimeMillis();
        return outbox.push(FrameCodec.encodeFrame(session.seal(inner), FrameCodec.TRANSPORT_CAP));
      } catch(Exception e) {
        close();
        return false;
      }
    }

    void readLoop() {
      try {
        while(running && !socket.isClosed()) {
          JSONObject carrier = FrameCodec.readFrame(in, FrameCodec.TRANSPORT_CAP);
          if(outbox.isClosing()) return; // closed while the flush runs: handle nothing more (D26)
          JSONObject inner = session.open(carrier);
          lastInboundMillis = System.currentTimeMillis();
          String t = inner.optString("type", "");
          if("data".equals(t)) lastDataMillis = System.currentTimeMillis();
          if("bye".equals(t)) {
            // Peer is closing this session gracefully; tear it down and stop.
            close();
            return;
          }
          handleInner(peer, this, inner);
        }
      } catch(FrameCodec.FrameException | TransportSession.TransportException e) {
        // The peer's protocol error, as distinct from the stream merely ending:
        // an oversize or non-object frame, an AEAD failure, or a seq out of order.
        // Say why before closing (protocol.md §8) -- send keys and counters are
        // per-direction, so a receive-side fault leaves this end able to seal one
        // last frame. Best effort; the close happens either way.
        send(Messages.bye("protocol-error"));
        close();
      } catch(Exception e) {
        close();
      }
    }

    // F5: on the session initiator only, start a fresh BMX when the frame count
    // or session age crosses the threshold; abandon a stalled pre-swap handshake
    // at the rekey timeout, keeping the old keys (the safe degrade against a
    // peer that does not understand rekey). Runs under this link's monitor so
    // the phase-1 frame is sealed with the current keys without racing a sender.
    synchronized void maybeRekey(long nowMs) {
      if(rekeyHS != null) {
        if(nowMs - rekeyStartedAt > tunables.rekeyTimeoutMillis) rekeyHS = null;
        return;
      }
      if(rekeySession != null) return; // initiator swapped send, awaiting phase 4
      if(!initiator) return;
      boolean due = session.sendSeq() >= tunables.rekeyFrames
          || session.receiveSeq() >= tunables.rekeyFrames
          || nowMs - establishedAtMillis >= tunables.rekeyMillis;
      if(!due) return;
      long nowSecs = System.currentTimeMillis() / 1000L;
      Handshake hs = Handshake.initiator(mesh, rootPublicKey, nowSecs, certificate, identity, rng);
      String mid = Messages.newMid(rng);
      try {
        writeRekey(mid, 1, hs.writeMessage1());
      } catch(Exception e) {
        return;
      }
      rekeyHS = hs;
      rekeyMid = mid;
      rekeyStartedAt = nowMs;
    }

    // F5: advance the tunneled-BMX rekey state machine. The BMX messages ride
    // inside transport frames, so they arrive through the normal reader with no
    // raw-stream race; each side swaps its send key immediately after sealing
    // its last old-key frame, and its receive key immediately after opening the
    // peer's (protocol.md §5 / security.md §6).
    synchronized void handleRekey(JSONObject msg) {
      int phase = msg.getInt("phase");
      String mid = msg.optString("mid", "");
      try {
        switch(phase) {
          case 1: { // responder: accept the fresh bmx1 and reply bmx2
            long nowSecs = System.currentTimeMillis() / 1000L;
            Handshake hs = Handshake.responder(mesh, rootPublicKey, nowSecs, certificate, identity, rng);
            byte[] m2 = hs.readMessage1WriteMessage2(B64DEC.decode(msg.getString("body")));
            rekeyHS = hs;
            rekeyMid = mid;
            rekeyStartedAt = System.currentTimeMillis();
            writeRekey(mid, 2, m2);
            break;
          }
          case 2: { // initiator: finish with bmx3, then swap its send key
            if(rekeyHS == null) return;
            byte[] m3 = rekeyHS.readMessage2WriteMessage3(B64DEC.decode(msg.getString("body")));
            Session sess = rekeyHS.session();
            writeRekey(mid, 3, m3); // last old-key frame in this direction
            session.swapSend(sess.sendKey());
            rekeySession = sess;
            rekeyHS = null;
            break;
          }
          case 3: { // responder: verify bmx3, swap receive, send phase 4, swap send
            if(rekeyHS == null) return;
            rekeyHS.readMessage3(B64DEC.decode(msg.getString("body")));
            Session sess = rekeyHS.session();
            session.swapReceive(sess.receiveKey()); // phase-3 was the last old-key inbound
            writeRekey(mid, 4, null);
            session.swapSend(sess.sendKey());
            rekeyHS = null;
            rekeyEpoch++;
            th = thPrefix(sess);
            writeKeylog(rekeyEpoch, initiator, sess);
            break;
          }
          case 4: { // initiator: swap receive; rekey complete
            if(rekeySession == null) return;
            session.swapReceive(rekeySession.receiveKey());
            rekeyEpoch++;
            th = thPrefix(rekeySession);
            writeKeylog(rekeyEpoch, initiator, rekeySession);
            rekeySession = null;
            break;
          }
          default:
            break;
        }
      } catch(Exception e) {
        // A failed rekey exchange abandons the attempt; the link stays on its
        // current keys and is torn down by liveness if it has truly broken.
        rekeyHS = null;
      }
    }

    // Writes a rekey control frame with the caller already holding the monitor,
    // so a seal-then-swap is atomic against other senders. body may be null
    // (phase 4 carries no BMX bytes).
    private void writeRekey(String mid, int phase, byte[] body) throws Exception {
      JSONObject m = new JSONObject().put("type", "rekey").put("mid", mid).put("phase", phase);
      if(body != null) m.put("body", B64ENC.encodeToString(body));
      outbox.push(FrameCodec.encodeFrame(session.seal(m), FrameCodec.TRANSPORT_CAP));
    }

    // Test-only: the current completed-rekey count.
    synchronized int rekeyEpoch() {
      return rekeyEpoch;
    }

    String th() {
      return th;
    }

    // Closes the link and withdraws its routes — but the route withdrawal only
    // fires if this link is still the registered one for peer. A reconnect may
    // have displaced it, and a stale link's death must not withdraw the live
    // link's routes. The map mutation shares the links monitor with
    // registerLink so a register/close race cannot resurrect a removed peer.
    void close() {
      boolean wasCurrent;
      synchronized(links) {
        wasCurrent = links.remove(key(peer), this);
      }
      if(wasCurrent) routing.removeNeighbor(peer);
      // Deliver whatever is already queued (a bye, most often) before closing.
      outbox.closeAfterFlush();
    }

    // Closes the socket now, discarding anything queued: for a link that lost a
    // dial tiebreak or was displaced, where there is nothing to deliver.
    void destroy() {
      outbox.destroy();
      close();
    }

    // Test seam: the link's outbox.
    Outbox outbox() {
      return outbox;
    }
  }
}
