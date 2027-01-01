/*
 * Copyright (c) 2026 Axonibyte Innovations, LLC
 *
 *   Licensed under the Blue Oak Model License 1.0.0.
 *   See LICENSE for the full terms.
 */

package com.axonibyte.bonemesh.v3;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.Socket;
import java.net.SocketException;
import java.nio.ByteBuffer;
import java.nio.channels.ClosedChannelException;
import java.nio.channels.SelectionKey;
import java.nio.channels.Selector;
import java.nio.channels.SocketChannel;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.BooleanSupplier;

/**
 * A link socket's reads and writes, neither of which ever blocks for longer than
 * {@link #SLICE_MILLIS} at a time (D40).
 *
 * <p>The outbox used to bound a flush to a peer that never reads by closing the
 * socket from another thread, which on Unix wakes a write blocked on a full send
 * buffer. On Windows (Wine, at least) it does not: the writer stayed stuck and
 * the link never closed, as Rust's did before 3.5.0. So the socket's channel is
 * non-blocking, and each direction waits on a selector of its own one slice at a
 * time, asking between slices whether to go on: whether the socket is still
 * open, and for a write also its caller (the outbox gives up when the link was
 * destroyed or its flush deadline has passed). {@link #release} also closes the
 * selectors, which wakes a wait in progress at once, by Java's own wakeup rather
 * than the kernel's. A peer that is slow but still reading is waited for as long
 * as it takes; nothing times out on its own.
 *
 * <p>Reads are buffered: the frame reader takes a byte at a time, and on a raw
 * socket stream each of those was a system call of its own.
 *
 * <p>One LinkIO per socket, found by {@link #of}, so the handshake and the link
 * that follows it read through the same buffer and nothing read ahead is lost.
 */
final class LinkIO {

  /** The longest any one wait lasts before the next check. */
  static final long SLICE_MILLIS = 100;

  private static final Map<Socket, LinkIO> OPEN = new ConcurrentHashMap<>();

  private final Socket socket;
  private final SocketChannel channel;
  private final Selector readable;
  private final Selector writable;
  private final InputStream input;

  private LinkIO(Socket socket) throws IOException {
    SocketChannel ch = socket.getChannel();
    if(ch == null)
      throw new IOException("a link socket must come from a SocketChannel");
    this.socket = socket;
    this.channel = ch;
    ch.configureBlocking(false);
    this.readable = Selector.open();
    this.writable = Selector.open();
    try {
      ch.register(readable, SelectionKey.OP_READ);
      ch.register(writable, SelectionKey.OP_WRITE);
    } catch(IOException | RuntimeException e) {
      readable.close();
      writable.close();
      throw e;
    }
    this.input = new Input();
  }

  /** The LinkIO of a socket, made on first use. */
  static LinkIO of(Socket socket) throws IOException {
    LinkIO io = OPEN.get(socket);
    if(io != null) return io;
    synchronized(OPEN) {
      io = OPEN.get(socket);
      if(io == null) {
        io = new LinkIO(socket);
        OPEN.put(socket, io);
      }
      return io;
    }
  }

  /** Closes a socket and frees its LinkIO, if it has one. */
  static void release(Socket socket) {
    LinkIO io = OPEN.remove(socket);
    try {
      socket.close();
    } catch(IOException ignored) {
      // already closed
    }
    if(io != null) io.closeSelectors();
  }

  /** The socket's buffered input. */
  InputStream input() {
    return input;
  }

  /** An output that waits as long as it takes (for the handshake). */
  OutputStream output() {
    return new OutputStream() {
      @Override public void write(int b) throws IOException {
        write(new byte[] { (byte) b }, 0, 1);
      }

      @Override public void write(byte[] b, int off, int len) throws IOException {
        LinkIO.this.write(ByteBuffer.wrap(b, off, len), () -> false);
      }
    };
  }

  /**
   * Writes all of {@code buf}, waiting one slice at a time while the socket is
   * full, and giving up with an IOException as soon as {@code giveUp} says so.
   */
  void write(ByteBuffer buf, BooleanSupplier giveUp) throws IOException {
    while(buf.hasRemaining()) {
      if(channel.write(buf) > 0) continue;
      if(giveUp.getAsBoolean()) throw new IOException("gave up writing to the peer");
      awaitReady(writable);
    }
  }

  private void awaitReady(Selector selector) throws IOException {
    if(!channel.isOpen()) {
      release(socket);
      throw new SocketException("Socket closed");
    }
    // release() closes the selectors, which wakes a select in progress; every
    // use of a closed selector throws ClosedSelectorException, unchecked, which
    // would otherwise end the calling thread without its cleanup.
    try {
      selector.select(SLICE_MILLIS);
      selector.selectedKeys().clear();
    } catch(java.nio.channels.ClosedSelectorException e) {
      throw new SocketException("Socket closed");
    }
  }

  private void closeSelectors() {
    try {
      readable.close();
    } catch(IOException ignored) { }
    try {
      writable.close();
    } catch(IOException ignored) { }
  }

  private final class Input extends InputStream {
    private final ByteBuffer buf = ByteBuffer.allocate(64 * 1024).flip();

    @Override public synchronized int read() throws IOException {
      if(!fill()) return -1;
      return buf.get() & 0xff;
    }

    @Override public synchronized int read(byte[] b, int off, int len) throws IOException {
      if(len == 0) return 0;
      if(!fill()) return -1;
      int n = Math.min(len, buf.remaining());
      buf.get(b, off, n);
      return n;
    }

    @Override public synchronized int available() {
      return buf.remaining();
    }

    // Makes at least one byte available; false at the end of the stream.
    private boolean fill() throws IOException {
      while(!buf.hasRemaining()) {
        buf.clear();
        int n;
        try {
          n = channel.read(buf);
        } catch(ClosedChannelException e) {
          buf.flip();
          release(socket);
          throw new SocketException("Socket closed");
        }
        buf.flip();
        if(n < 0) return false;
        if(n == 0) awaitReady(readable);
      }
      return true;
    }
  }
}
