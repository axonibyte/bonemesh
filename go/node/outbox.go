package node

import (
	"net"
	"sync"
	"time"
)

// flushDeadline bounds how long a deliberate close waits for queued frames to
// reach a peer that has stopped reading (the same 5000 ms the JS port's
// closeAfterFlush uses, D23).
const flushDeadline = 5 * time.Second

// outbox is a link's outbound queue and the one goroutine that writes it (D26).
//
// A send used to hold the link's lock across a blocking conn.Write, and the
// read loop needs that lock to open a frame and, through handleInner, to send
// the acks the peer is waiting for. When both ends of a link are writing faster
// than the other reads, each write blocks on a full socket buffer and each read
// loop blocks behind it, so neither side ever drains the other and the link
// wedges for good. Callers now seal under the link's lock and push here, which
// never blocks, so wire order is still seal order; only this goroutine touches
// the network, and reading never waits for writing. This is how the JS and
// Python ports have always behaved -- their socket writes buffer rather than
// block -- and, like theirs, the queue is unbounded.
type outbox struct {
	conn     net.Conn
	mu       sync.Mutex
	cond     *sync.Cond
	q        [][]byte
	queued   int64 // bytes pushed and not yet written, the one being written included
	closing  bool  // no further pushes; close once drained
	failPush bool  // test seam: every push fails while the socket and route stay up
	dead     bool  // the writer has stopped; nothing more will be written
	done     chan struct{}
}

func newOutbox(conn net.Conn) *outbox {
	o := &outbox{conn: conn, done: make(chan struct{})}
	o.cond = sync.NewCond(&o.mu)
	go o.run()
	return o
}

// push queues one encoded frame. It reports false once the outbox is closing or
// its writer has failed, so a caller learns the frame will never be written.
func (o *outbox) push(b []byte) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.closing || o.dead || o.failPush {
		return false
	}
	o.q = append(o.q, b)
	o.queued += int64(len(b))
	o.cond.Signal()
	return true
}

// queuedBytes is how much is pushed and not yet written: what the send mark
// (BONEMESH_SEND_HWM_BYTES) is measured against.
func (o *outbox) queuedBytes() int64 {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.queued
}

func (o *outbox) run() {
	defer close(o.done)
	for {
		o.mu.Lock()
		for len(o.q) == 0 && !o.closing && !o.dead {
			o.cond.Wait()
		}
		if len(o.q) == 0 || o.dead {
			o.dead = true
			o.q = nil
			o.queued = 0
			o.mu.Unlock()
			o.conn.Close()
			return
		}
		b := o.q[0]
		o.q[0] = nil
		o.q = o.q[1:]
		o.mu.Unlock()
		_, err := o.conn.Write(b)
		o.mu.Lock()
		o.queued -= int64(len(b))
		o.mu.Unlock()
		if err != nil {
			o.mu.Lock()
			o.dead = true
			o.q = nil
			o.queued = 0
			o.mu.Unlock()
			o.conn.Close()
			return
		}
	}
}

// closeAfterFlush stops further pushes and closes the connection once what is
// already queued has been written -- or after flushDeadline, so a peer that
// never reads cannot hold the descriptor open. It does not wait.
func (o *outbox) closeAfterFlush() {
	o.mu.Lock()
	if o.closing {
		o.mu.Unlock()
		return
	}
	o.closing = true
	o.cond.Signal()
	o.mu.Unlock()
	go func() {
		select {
		case <-o.done:
		case <-time.After(flushDeadline):
			o.conn.Close() // unblocks a writer stuck in Write
		}
	}()
}

// isClosing reports whether a deliberate close has begun. The read loop checks
// it before handling each frame, so a link that is no longer registered stops
// reading at once, as the old immediate close made it. It is checked rather
// than left to a read-side shutdown because the kernels disagree about that:
// FreeBSD discards what arrives after SHUT_RD, Linux still delivers it.
func (o *outbox) isClosing() bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.closing
}

// destroy closes the connection now, discarding anything queued: for a link
// that lost a dial tiebreak, where there is nothing to deliver.
func (o *outbox) destroy() {
	o.mu.Lock()
	o.dead = true
	o.q = nil
	o.queued = 0
	o.cond.Signal()
	o.mu.Unlock()
	o.conn.Close()
}
