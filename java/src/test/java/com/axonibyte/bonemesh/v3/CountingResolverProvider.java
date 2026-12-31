/*
 * Copyright (c) 2026 Axonibyte Innovations, LLC
 *
 *   Licensed under the Blue Oak Model License 1.0.0.
 *   See LICENSE for the full terms.
 */

package com.axonibyte.bonemesh.v3;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.net.spi.InetAddressResolver;
import java.net.spi.InetAddressResolverProvider;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.stream.Stream;

/**
 * The test JVM's name resolver (installed through
 * {@code META-INF/services/java.net.spi.InetAddressResolverProvider}): the
 * built-in resolver, unchanged, with every forward and reverse lookup recorded
 * so {@link DialAddressTest} can see whether a dial consulted it. One addition:
 * a name under {@link #TEST_SUFFIX} resolves to 127.0.0.1 here, so a test can
 * dial a fresh, never-cached name without the network; and a name under
 * {@link #V6_FIRST_SUFFIX} resolves to two addresses; and a name under
 * {@link #HANG_SUFFIX} never answers until a test releases it.
 *
 * <p>It is JVM-wide by design of the SPI, so every test in this JVM resolves
 * through it; it only records and delegates, so their behaviour is the
 * built-in resolver's.</p>
 */
public class CountingResolverProvider extends InetAddressResolverProvider {

  /** Every lookup since the last {@link #reset}: "name:host" or "addr:a.b.c.d". */
  static final List<String> LOOKUPS = new CopyOnWriteArrayList<>();

  /** Names under this suffix resolve to 127.0.0.1 without leaving the JVM. */
  static final String TEST_SUFFIX = ".bonemesh-test";

  /**
   * Names under this suffix resolve to [::1, 127.0.0.1], in that order, so
   * {@link SocketParityTest} can watch a dial fall through to a second address.
   */
  static final String V6_FIRST_SUFFIX = ".v6first" + TEST_SUFFIX;

  /**
   * Names under this suffix hang the lookup, as a resolver that never answers
   * would, until {@link #hang} is counted down. The wait ignores interrupts, as
   * the system resolver's blocking native call does.
   */
  static final String HANG_SUFFIX = ".hang" + TEST_SUFFIX;

  /** Holds every lookup under {@link #HANG_SUFFIX}; a test replaces and releases it. */
  static volatile CountDownLatch hang = new CountDownLatch(1);

  static void reset() { LOOKUPS.clear(); }

  @Override public InetAddressResolver get(Configuration configuration) {
    InetAddressResolver builtin = configuration.builtinResolver();
    return new InetAddressResolver() {
      @Override public Stream<InetAddress> lookupByName(String host, LookupPolicy policy)
          throws UnknownHostException {
        LOOKUPS.add("name:" + host);
        if(host.endsWith(HANG_SUFFIX)) {
          CountDownLatch hold = hang;
          boolean interrupted = false;
          while(true) {
            try {
              hold.await();
              break;
            } catch(InterruptedException e) {
              interrupted = true;
            }
          }
          if(interrupted) Thread.currentThread().interrupt();
          throw new UnknownHostException(host + ": released by the test");
        }
        if(host.endsWith(V6_FIRST_SUFFIX))
          return Stream.of(
              InetAddress.getByAddress(host, new byte[] { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 }),
              InetAddress.getByAddress(host, new byte[] { 127, 0, 0, 1 }));
        if(host.endsWith(TEST_SUFFIX))
          return Stream.of(InetAddress.getByAddress(host, new byte[] { 127, 0, 0, 1 }));
        return builtin.lookupByName(host, policy);
      }

      @Override public String lookupByAddress(byte[] addr) throws UnknownHostException {
        LOOKUPS.add("addr:" + (addr[0] & 0xff) + "." + (addr[1] & 0xff) + "."
            + (addr[2] & 0xff) + "." + (addr[3] & 0xff));
        return builtin.lookupByAddress(addr);
      }
    };
  }

  @Override public String name() { return "bonemesh-test-counting-resolver"; }
}
