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
