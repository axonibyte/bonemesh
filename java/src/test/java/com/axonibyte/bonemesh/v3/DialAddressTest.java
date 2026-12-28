/*
 * Copyright (c) 2026 Axonibyte Innovations, LLC
 *
 *   Licensed under the Blue Oak Model License 1.0.0.
 *   See LICENSE for the full terms.
 */

package com.axonibyte.bonemesh.v3;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import com.axonibyte.bonemesh.v3.cert.Certificate;
import com.axonibyte.bonemesh.v3.crypto.Signer;

/**
 * D29's property, asserted for this port: a peer given by literal IP is dialled
 * as that IP and never handed to the name resolver.
 *
 * <p>D29 was an Elixir defect (OTP sends even a literal string through its
 * native lookup helper, which under load can answer nxdomain). This port holds
 * the property because {@code InetSocketAddress} parses a literal in place --
 * but nothing pinned that, and Java has a classic way to bring a lookup back: a
 * reverse lookup ({@code getHostName}, {@code getCanonicalHostName}) added to
 * the dial, to log the peer, say.</p>
 *
 * <p>Oracle: {@link CountingResolverProvider} records every forward and reverse
 * lookup the JVM makes. A dial by literal must record none; the control dials
 * by a fresh name (answered by the provider, so never cached and no network)
 * and must record that name, so an empty record means "not looked up"
 * and not "not measured".</p>
 *
 * <p>What this does NOT prove: anything about hostnames, which are still looked
 * up.</p>
 */
public class DialAddressTest {

  private static final SecureRandom RNG = new SecureRandom();
  private static final String MESH = "acme-prod";

  private Signer root;
  private final List<Node> nodes = new ArrayList<>();

  @BeforeEach void setUp() {
    root = Signer.generate(Signer.Level.DSA87, RNG);
  }

  @AfterEach void tearDown() {
    for(Node n : nodes) n.kill();
    nodes.clear();
  }

  private Node node(String label) throws Exception {
    Signer id = Signer.generate(Signer.Level.DSA65, RNG);
    long now = System.currentTimeMillis() / 1000L;
    Certificate cert = new Certificate(MESH, label, id.publicKey(), now - 100, now + 3600).sign(root);
    Node n = Node.start(label, MESH, root.publicKey(), cert, id, 0);
    nodes.add(n);
    return n;
  }

  @Test void aLiteralIpIsDialledWithoutALookup() throws Exception {
    Node alpha = node("alpha");
    Node beta = node("beta");
    CountingResolverProvider.reset();
    String peer = alpha.connect("127.0.0.1", beta.port());
    assertEquals(List.of(), List.copyOf(CountingResolverProvider.LOOKUPS),
        "dialling a literal IP went through the resolver");
    assertEquals("beta", peer);
  }

  @Test void controlANameIsLookedUpAndTheCounterSeesIt() throws Exception {
    Node alpha = node("alpha");
    Node beta = node("beta");
    // A fresh name each run, so no JVM address cache can answer it first.
    String name = "peer-" + System.nanoTime() + CountingResolverProvider.TEST_SUFFIX;
    CountingResolverProvider.reset();
    assertEquals("beta", alpha.connect(name, beta.port()));
    assertTrue(CountingResolverProvider.LOOKUPS.contains("name:" + name),
        "a dial by name made no recorded lookup: " + CountingResolverProvider.LOOKUPS);
  }
}
