//! A link's outbound queue and the one thread that writes it (D26).
//!
//! A send used to hold the link's mutex across a blocking `write_all`, and the
//! read loop needs that mutex to open each frame and, through `handle_inner`, to
//! send the acks the peer is waiting for. When both ends of a link were writing
//! faster than the other read, each write blocked on a full socket buffer and
//! each read loop blocked behind it, so neither side ever drained the other and
//! the link wedged for good. Callers now seal under the link's mutex and push
//! here, which never blocks, so wire order is still seal order; only this
//! thread touches the socket's write side, and reading never waits for writing.
//! This is how the JS and Python ports have always behaved -- their socket
//! writes buffer rather than block. The queue itself is unbounded; what bounds
//! it is the send mark (D27, protocol.md §7), which refuses a caller's next
//! message while `queued_bytes` is at or over BONEMESH_SEND_HWM_BYTES.

use std::collections::VecDeque;
use std::net::{Shutdown, TcpStream};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

/// How long a deliberate close waits for queued frames to reach a peer that has
/// stopped reading (the same 5000 ms the JS port's closeAfterFlush uses, D23).
pub(crate) const FLUSH_DEADLINE: Duration = Duration::from_secs(5);

#[derive(Default)]
struct State {
    q: VecDeque<Vec<u8>>,
    /// Bytes pushed and not yet written, the frame being written included.
    queued: i64,
    /// No further pushes; close once drained.
    closing: bool,
    /// When a closing writer stops waiting for the peer and gives up.
    flush_deadline: Option<Instant>,
    /// The writer has stopped; nothing more will be written.
    dead: bool,
    /// The writer thread has exited.
    finished: bool,
    /// Test hook: the writer does nothing at all -- writes nothing, and does
    /// not react to a close -- so every push stays counted and the socket stays
    /// open. A stuck peer, without filling a kernel buffer to make one.
    #[cfg(test)]
    held: bool,
}

#[cfg(test)]
fn held(st: &State) -> bool {
    st.held
}

#[cfg(not(test))]
fn held(_: &State) -> bool {
    false
}

pub(crate) struct Outbox {
    shared: Arc<(Mutex<State>, Condvar)>,
    stream: TcpStream,
}

impl Outbox {
    pub(crate) fn new(stream: TcpStream) -> Outbox {
        let shared = Arc::new((Mutex::new(State::default()), Condvar::new()));
        let writer = stream.try_clone();
        let s = shared.clone();
        match writer {
            Ok(w) => {
                thread::spawn(move || run(s, w));
            }
            Err(_) => {
                let mut st = shared.0.lock().unwrap();
                st.dead = true;
                st.finished = true;
            }
        }
        Outbox { shared, stream }
    }

    /// The link's socket, so a test can read its options back.
    #[cfg(test)]
    pub(crate) fn stream(&self) -> &TcpStream {
        &self.stream
    }

    /// Queues one encoded frame. Returns false once the outbox is closing or its
    /// writer has failed, so a caller learns the frame will never be written.
    pub(crate) fn push(&self, bytes: Vec<u8>) -> bool {
        let (m, cv) = &*self.shared;
        let mut st = m.lock().unwrap();
        if st.closing || st.dead {
            return false;
        }
        st.queued += bytes.len() as i64;
        st.q.push_back(bytes);
        cv.notify_all();
        true
    }

    /// Stops further pushes and shuts the socket once what is already queued has
    /// been written -- or after FLUSH_DEADLINE, so a peer that never reads cannot
    /// hold it open. Does not wait.
    ///
    /// The writer enforces the deadline itself, between bounded waits
    /// (sockets::write_all_until). It used to be another thread's `shutdown`
    /// that unblocked a writer stuck in `write_all`, which works on Unix and not
    /// on Windows, where the writer stayed stuck.
    pub(crate) fn close_after_flush(&self) {
        let (m, cv) = &*self.shared;
        let mut st = m.lock().unwrap();
        if st.closing {
            return;
        }
        st.closing = true;
        st.flush_deadline = Some(Instant::now() + FLUSH_DEADLINE);
        cv.notify_all();
    }

    /// Whether a deliberate close has begun. The read loop checks it before
    /// handling each frame, so a link that is no longer registered stops reading
    /// at once, as the old immediate close made it. It is checked rather than
    /// left to a read-side shutdown because the kernels disagree about that:
    /// FreeBSD discards what arrives after SHUT_RD, Linux still delivers it.
    pub(crate) fn is_closing(&self) -> bool {
        self.shared.0.lock().unwrap().closing
    }

    /// Shuts the socket now, discarding anything queued: for a link that lost a
    /// dial tiebreak, where there is nothing to deliver. The writer sees `dead`
    /// within one wait slice even when a send is in progress, and stops; the
    /// shutdown here is for the read side and the peer.
    pub(crate) fn destroy(&self) {
        let (m, cv) = &*self.shared;
        {
            let mut st = m.lock().unwrap();
            st.dead = true;
            st.q.clear();
            st.queued = 0;
            cv.notify_all();
        }
        let _ = self.stream.shutdown(Shutdown::Both);
    }

    /// How many bytes are pushed and not yet written: what the send mark
    /// (BONEMESH_SEND_HWM_BYTES, D27) is measured against.
    pub(crate) fn queued_bytes(&self) -> i64 {
        self.shared.0.lock().unwrap().queued
    }

    /// How many frames are queued and not yet handed to the socket (test hook).
    #[cfg(test)]
    pub(crate) fn queued(&self) -> usize {
        self.shared.0.lock().unwrap().q.len()
    }

    /// Holds the writer (test hook; see `State::held`).
    #[cfg(test)]
    pub(crate) fn hold(&self) {
        self.shared.0.lock().unwrap().held = true;
    }

    /// Makes every later push fail without touching the socket or the writer, as
    /// a writer that has just died would (test hook; use with `hold`).
    #[cfg(test)]
    pub(crate) fn fail_pushes(&self) {
        self.shared.0.lock().unwrap().dead = true;
    }

    /// Whether the writer thread has exited (test hook).
    #[cfg(test)]
    pub(crate) fn finished(&self) -> bool {
        self.shared.0.lock().unwrap().finished
    }
}

// Whether the writer should stop now, mid-frame if need be: the link was
// destroyed, or it is closing and its flush deadline has passed.
fn give_up(st: &State) -> bool {
    st.dead || st.flush_deadline.is_some_and(|d| Instant::now() >= d)
}

fn run(shared: Arc<(Mutex<State>, Condvar)>, w: TcpStream) {
    let (m, cv) = &*shared;
    loop {
        let next = {
            let mut st = m.lock().unwrap();
            while held(&st) || (st.q.is_empty() && !st.closing && !st.dead) {
                st = cv.wait(st).unwrap();
            }
            if give_up(&st) || st.q.is_empty() {
                None
            } else {
                st.q.pop_front()
            }
        };
        let ok = match next {
            Some(bytes) => {
                let ok = crate::sockets::write_all_until(&w, &bytes, &mut || give_up(&m.lock().unwrap())).is_ok();
                m.lock().unwrap().queued -= bytes.len() as i64;
                ok
            }
            None => false,
        };
        if !ok {
            let _ = w.shutdown(Shutdown::Both);
            let mut st = m.lock().unwrap();
            st.dead = true;
            st.q.clear();
            st.queued = 0;
            st.finished = true;
            cv.notify_all();
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    //! The writer's check between frames (issue #22). `write_all_until` asks
    //! `give_up` only while the socket is full, so a small frame is written whole
    //! without the in-write callback ever being consulted: the check between
    //! frames is the only thing that keeps a writer that has given up from
    //! starting the next frame. The in-write callback is covered by node.rs's
    //! `close_gives_up_on_a_peer_that_never_reads`, which needs a full socket.
    use super::*;
    use std::io::Read;
    use std::net::TcpListener;

    fn pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();
        (client, server)
    }

    // Reads from `far` until `want` bytes have arrived or the stream ends.
    fn read_exactly(far: &mut TcpStream, want: usize) -> Vec<u8> {
        let mut got = Vec::new();
        let mut buf = [0u8; 64];
        while got.len() < want {
            match far.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => got.extend_from_slice(&buf[..n]),
            }
        }
        got
    }

    // Three frames are queued. The first is written; then, with the other two
    // queued, the flush deadline passes. The writer must stop there: neither
    // queued frame may reach the peer, and the socket is shut.
    #[test]
    fn no_frame_starts_once_the_writer_has_given_up() {
        let (near, mut far) = pair();
        far.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let out = Outbox::new(near);

        assert!(out.push(b"first\n".to_vec()));
        assert_eq!(read_exactly(&mut far, 6), b"first\n", "the first frame never arrived");

        // Hold the writer so it cannot take the next frames while they are
        // staged, then queue them and pass the flush deadline in one step.
        out.hold();
        assert!(out.push(b"second\n".to_vec()));
        assert!(out.push(b"third\n".to_vec()));
        {
            let (m, cv) = &*out.shared;
            let mut st = m.lock().unwrap();
            assert_eq!(st.q.len(), 2, "precondition: both frames are queued, unwritten");
            st.closing = true;
            st.flush_deadline = Some(Instant::now()); // give_up holds from here on
            st.held = false;
            cv.notify_all();
        }

        // Oracle 1: the peer sees the stream end, and no byte of either frame.
        let mut rest = Vec::new();
        let r = far.read_to_end(&mut rest);
        assert!(r.is_ok(), "the socket was never shut: {r:?}");
        assert!(
            rest.is_empty(),
            "a frame started after the writer gave up: {:?}",
            String::from_utf8_lossy(&rest)
        );

        // Oracle 2: the writer itself stopped and dropped what it held.
        let start = Instant::now();
        while !out.finished() {
            assert!(start.elapsed() < Duration::from_secs(2), "the writer never exited");
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(out.queued(), 0, "the given-up writer kept its queue");
        assert_eq!(out.queued_bytes(), 0, "the given-up writer still counts bytes");
    }
}
