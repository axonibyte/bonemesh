/*
 * Copyright (c) 2026 Axonibyte Innovations, LLC
 *
 *   Licensed under the Blue Oak Model License 1.0.0.
 *   See LICENSE for the full terms.
 */

package com.axonibyte.bonemesh.v3;

import java.io.IOException;
import java.net.Socket;
import java.nio.ByteBuffer;
import java.util.ArrayDeque;

/**
 * A link's outbound queue and the one thread that writes it (D26).
 *
 * <p>A send used to hold the link's monitor across a blocking socket write, and
 * the read loop takes that monitor to answer the peer -- an echo, an ack, a rekey
 * phase -- so when both ends of a link were writing faster than the other read,
 * each write blocked on a full socket buffer, each reader blocked behind it, and
 * neither side ever drained the other: the link wedged for good. Callers now seal
 * under the monitor and push here, which never blocks, so wire order is still
 * seal order; only this thread touches the socket's output, and reading never
 * waits for writing. This is how the JS and Python ports have always behaved --
 * their socket writes buffer rather than block. The queue itself is unbounded;
 * what bounds it is the send mark (D27, protocol.md &sect;7), which refuses a
 * caller's next message while {@link #queuedBytes} is at or over
 * BONEMESH_SEND_HWM_BYTES.
 */
final class Outbox {

  /**
   * How long a deliberate close waits for queued frames to reach a peer that has
   * stopped reading (the same 5000 ms the JS port's closeAfterFlush uses, D23).
   */
  static final long FLUSH_DEADLINE_MILLIS = 5000;

  private final Socket socket;
  private final LinkIO io;
  private final ArrayDeque<byte[]> queue = new ArrayDeque<>();
  private boolean closing; // no further pushes; close once drained
  private boolean dead;    // the writer has stopped; nothing more will be written
  private boolean finished;
  private long flushDeadline; // when closing began, plus FLUSH_DEADLINE_MILLIS
  private long queuedBytes; // pushed and not yet written, the frame being written included
  // Test hook: the writer does nothing at all -- writes nothing, and does not
  // react to a close -- so every push stays counted and the socket stays open.
  // A stuck peer, without filling a kernel buffer to make one.
  private boolean held;

  Outbox(Socket socket, String name) throws IOException {
    this.socket = socket;
    this.io = LinkIO.of(socket);
    Thread t = new Thread(this::run, name);
    t.setDaemon(true);
    t.start();
  }

  /**
   * Queues one encoded frame.
   *
   * @return false once the outbox is closing or its writer has failed, so a
   *         caller learns the frame will never be written
   */
  synchronized boolean push(byte[] frame) {
    if(closing || dead) return false;
    queuedBytes += frame.length;
    queue.addLast(frame);
    notifyAll();
    return true;
  }

  /**
   * Stops further pushes and closes the socket once what is already queued has
   * been written -- or after {@link #FLUSH_DEADLINE_MILLIS}, so a peer that never
   * reads cannot hold it open. Does not wait.
   */
  void closeAfterFlush() {
    synchronized(this) {
      if(closing) return;
      closing = true;
      flushDeadline = System.currentTimeMillis() + FLUSH_DEADLINE_MILLIS;
      notifyAll();
    }
    Thread t = new Thread(() -> {
      long deadline = System.currentTimeMillis() + FLUSH_DEADLINE_MILLIS;
      synchronized(this) {
        long left;
        while(!finished && (left = deadline - System.currentTimeMillis()) > 0) {
          try {
            wait(left);
          } catch(InterruptedException e) {
            break;
          }
        }
        if(finished) return;
      }
      closeSocket(); // on Unix this also wakes a writer stuck mid-frame; the writer
                     // checks the deadline itself, which is what works on Windows
    }, "bonemesh-flush-deadline");
    t.setDaemon(true);
    t.start();
  }

  /**
   * Closes the socket now, discarding anything queued: for a link that lost a
   * dial tiebreak, where there is nothing to deliver.
   */
  void destroy() {
    synchronized(this) {
      dead = true;
      queue.clear();
      queuedBytes = 0;
      notifyAll();
    }
    closeSocket();
  }

  /**
   * Whether a deliberate close has begun. The reader checks it before handling
   * each frame, so a link that is no longer registered stops reading at once, as
   * the old immediate close made it. It is checked rather than left to a
   * read-side shutdown because the kernels disagree about that: FreeBSD discards
   * what arrives after SHUT_RD, Linux still delivers it.
   */
  synchronized boolean isClosing() {
    return closing;
  }

  /**
   * How many bytes are pushed and not yet written: what the send mark
   * (BONEMESH_SEND_HWM_BYTES, D27) is measured against.
   */
  synchronized long queuedBytes() {
    return queuedBytes;
  }

  /** Holds the writer (test hook; see {@code held}). */
  synchronized void hold() {
    held = true;
  }

  /**
   * Makes every later push fail without touching the socket or the writer, as a
   * writer that has just died would (test hook; use with {@link #hold}).
   */
  synchronized void failPushes() {
    dead = true;
  }

  /** How many frames are queued and not yet handed to the socket. */
  synchronized int queued() {
    return queue.size();
  }

  /** Whether the writer thread has exited. */
  synchronized boolean finished() {
    return finished;
  }

  // Whether a write blocked on a full socket should stop: the link was destroyed,
  // or it is closing and the flush deadline has passed. Asked between slices.
  private synchronized boolean giveUp() {
    return dead || (closing && System.currentTimeMillis() >= flushDeadline);
  }

  private void run() {
    for(;;) {
      byte[] next;
      synchronized(this) {
        while(held || (queue.isEmpty() && !closing && !dead)) {
          try {
            wait();
          } catch(InterruptedException e) {
            dead = true;
          }
        }
        next = dead ? null : queue.pollFirst();
      }
      boolean ok = false;
      if(next != null) {
        try {
          io.write(ByteBuffer.wrap(next), this::giveUp);
          ok = true;
        } catch(IOException e) {
          ok = false;
        }
        synchronized(this) {
          queuedBytes -= next.length;
        }
      }
      if(!ok) {
        closeSocket();
        synchronized(this) {
          dead = true;
          queue.clear();
          queuedBytes = 0;
          finished = true;
          notifyAll();
        }
        return;
      }
    }
  }

  private void closeSocket() {
    LinkIO.release(socket);
  }
}
