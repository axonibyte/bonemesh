//! A BoneMesh v3 mesh node (protocol.md §3, §5) over std TCP: one
//! authenticated, encrypted session per neighbor, each owned by a reader
//! thread. It routes — distance-vector discovery over a 1 s heartbeat
//! (probe/echo for link latency, disco for route advertisement with poisoned
//! reverse), relays data toward a next hop with TTL, and delivers payloads
//! addressed to itself, deduping by message id. Wire-compatible with the
//! Java, Elixir, Go, JS, and PHP implementations.

use std::collections::HashMap;
use std::io::{BufReader, Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Sender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use serde_json::{json, Value};

use crate::handshake::Handshake;
use crate::outbox::Outbox;
use crate::routing;
use crate::sockets;
use crate::transport::Transport;
use crate::{chunk, frame, message};

/// A node configuration and identity.
#[derive(Clone)]
pub struct Config {
    pub label: String,
    pub mesh: String,
    pub root_public: Vec<u8>,
    pub cert: Value,
    pub id_private: [u8; 32],
    /// The address the listener binds (protocol.md §3.1). `None` binds `::` with
    /// `IPV6_V6ONLY` cleared, so one socket takes IPv6 and IPv4 peers, and falls
    /// back to `0.0.0.0` only when the host has no IPv6. An address set here is
    /// bound as given or `start` fails; it never falls back.
    pub listen_host: Option<String>,
}

struct Link {
    /// The only path to the socket's write side for sealed frames (D26): a push
    /// never blocks, so a peer that stops reading cannot stall the read loop.
    out: Outbox,
    transport: Transport,
    /// Whether this node dialed the connection this link runs over
    /// (protocol.md §3: the simultaneous-dial tiebreak needs to know who
    /// initiated each competing session).
    initiator: bool,
    /// Short hex prefix of the session's transcript hash — a session identifier
    /// both ends agree on, surfaced for the interop harness (--sessions).
    th: String,
    /// When the handshake completed, in unix millis.
    established_at: i64,
    /// Unix-millis time of the last successfully opened inbound frame —
    /// any authenticated frame proves the peer is alive.
    last_inbound: i64,
    /// Unix-millis time of the last data frame sent over or received on this
    /// link (probe/echo/disco never count as activity).
    last_data: i64,
    /// Rekey state (F5). rekey_hs is the in-flight handshake before any key
    /// swap has happened (abandonable, keeping the old keys); rekey_pending_recv
    /// holds the initiator's new (i2r, r2i, transcript-hash) between swapping
    /// its send key (after phase 2) and swapping its receive key (on phase 4).
    rekey_hs: Option<Handshake>,
    rekey_pending: Option<(Vec<u8>, Vec<u8>, [u8; 32])>,
    rekey_started_at: i64,
    rekey_epoch: i64,
}

struct Inner {
    config: Config,
    tun: Tunables,
    links: Mutex<HashMap<String, Arc<Mutex<Link>>>>,
    listeners: Mutex<Vec<Sender<Value>>>,
    ack_listeners: Mutex<Vec<Sender<Value>>>,
    pending: Mutex<HashMap<String, Vec<PendingSend>>>,
    table: Mutex<routing::Table>,
    dedup: Mutex<routing::Dedup>,
    reassembler: Mutex<chunk::Reassembler>,
    stop: AtomicBool,
}

/// An origin data message awaiting retry (F2): it could not be handed to a next
/// hop yet. Retried on each heartbeat with exponential backoff until it lands
/// or its lifetime is spent.
struct PendingSend {
    inner: Value,
    enqueued_at: i64,
    next_at: i64,
    delay: i64,
}

/// Operational knobs (protocol.md §0): local behavior, never part of the wire
/// contract, read once from the environment at node start.
struct Tunables {
    probe_timeout_ms: i64,
    idle_ms: i64,
    retry_base_ms: i64,
    retry_cap_ms: i64,
    retry_max_ms: i64,
    rekey_ms: i64,
    rekey_frames: i64,
    rekey_timeout_ms: i64,
    keylog_path: String,
    /// An application send waits in the retry queue while its link holds this
    /// many unwritten bytes; 0 = no mark (D27, protocol.md §7).
    send_hwm: i64,
}

fn load_tunables() -> Tunables {
    let t = Tunables {
        probe_timeout_ms: env_i64("BONEMESH_PROBE_TIMEOUT_MS", 15000),
        idle_ms: env_i64("BONEMESH_IDLE_MS", 0),
        retry_base_ms: env_i64("BONEMESH_RETRY_BASE_MS", 500),
        retry_cap_ms: env_i64("BONEMESH_RETRY_CAP_MS", 30000),
        retry_max_ms: env_i64("BONEMESH_RETRY_MAX_MS", 60000),
        rekey_ms: env_i64("BONEMESH_REKEY_MS", 3600000),
        rekey_frames: env_i64("BONEMESH_REKEY_FRAMES", 65536),
        rekey_timeout_ms: env_i64("BONEMESH_REKEY_TIMEOUT_MS", 10000),
        keylog_path: std::env::var("BONEMESH_KEYLOG").unwrap_or_default(),
        send_hwm: 0,
    };
    Tunables { send_hwm: send_hwm_from(&|n| std::env::var(n).ok()), ..t }
}

// BONEMESH_SEND_HWM_BYTES through an explicit lookup, so a test can check the
// override without setting the process environment, which every concurrently
// running test reads when it builds a node.
fn send_hwm_from(lookup: &dyn Fn(&str) -> Option<String>) -> i64 {
    match lookup("BONEMESH_SEND_HWM_BYTES") {
        Some(v) => crate::tunable::parse(&v).unwrap_or(1 << 20),
        None => 1 << 20,
    }
}

fn env_i64(name: &str, fallback: i64) -> i64 {
    match std::env::var(name) {
        Ok(v) => crate::tunable::parse(&v).unwrap_or(fallback),
        Err(_) => fallback,
    }
}

/// A running node.
pub struct Node {
    inner: Arc<Inner>,
    port: u16,
    /// Where kill() connects to wake the accept loop (see sockets::wake_addr).
    wake: std::net::SocketAddr,
}

impl Node {
    /// Starts a node listening on `port` (0 for an ephemeral port).
    pub fn start(config: Config, port: u16) -> std::io::Result<Node> {
        let listener = sockets::listen(config.listen_host.as_deref(), port)?;
        let bound = listener.local_addr()?;
        let port = bound.port();
        let label = config.label.clone();
        let inner = Arc::new(Inner {
            config,
            tun: load_tunables(),
            links: Mutex::new(HashMap::new()),
            listeners: Mutex::new(Vec::new()),
            ack_listeners: Mutex::new(Vec::new()),
            pending: Mutex::new(HashMap::new()),
            table: Mutex::new(routing::Table::new(&label)),
            dedup: Mutex::new(routing::Dedup::new(4096)),
            reassembler: Mutex::new(chunk::Reassembler::new()),
            stop: AtomicBool::new(false),
        });

        let hb_inner = inner.clone();
        thread::spawn(move || heartbeat(hb_inner));

        let accept_inner = inner.clone();
        thread::spawn(move || {
            for stream in listener.incoming() {
                if accept_inner.stop.load(Ordering::SeqCst) {
                    break; // kill() unblocks this loop so the port is released
                }
                if let Ok(stream) = stream {
                    let inner = accept_inner.clone();
                    thread::spawn(move || {
                        let _ = respond(&inner, stream);
                    });
                }
            }
        });

        Ok(Node { inner, port, wake: sockets::wake_addr(bound) })
    }

    /// The port this node listens on.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Registers a listener; delivered payloads are sent on the returned channel.
    pub fn add_listener(&self) -> std::sync::mpsc::Receiver<Value> {
        let (tx, rx) = channel();
        self.inner.listeners.lock().unwrap().push(tx);
        rx
    }

    /// Dials a peer and completes the handshake as initiator. Returns the peer label.
    pub fn connect(&self, host: &str, port: u16) -> Result<String, String> {
        let stream = sockets::dial(host, port).map_err(|e| e.to_string())?;
        stream.set_read_timeout(Some(Duration::from_secs(5))).ok();
        let mut reader = BufReader::new(stream.try_clone().map_err(|e| e.to_string())?);
        let mut write = stream;

        let c = &self.inner.config;
        let now = now_secs();
        let mut hs = Handshake::initiator(&c.mesh, &c.root_public, now, c.cert.clone(), c.id_private);
        write.write_all(&hs.write_message1()).map_err(|e| e.to_string())?;
        write.flush().ok();
        let m2 = read_line(&mut reader, frame::HANDSHAKE_CAP).map_err(|e| e.to_string())?;
        let m3 = hs.read_message2_write_message3(&m2)?;
        write.write_all(&m3).map_err(|e| e.to_string())?;
        write.flush().ok();

        let peer = hs.session().peer_cert["label"].as_str().unwrap_or("").to_string();
        let (sk, rk, h) = {
            let s = hs.session();
            (s.send_key.clone(), s.receive_key.clone(), s.h)
        };
        // Handshake done: drop the dial read-timeout so it cannot masquerade
        // as a liveness timer; liveness is the probe-timeout's job.
        write.set_read_timeout(None).ok();
        if register(&self.inner, &peer, write, reader, Transport::new(hs.session()), true, &th16(&h)) {
            // Initiator: send key is i2r, receive key is r2i.
            write_keylog(&self.inner, 0, &sk, &rk, &h);
        }
        Ok(peer)
    }

    /// Routes an application payload toward any reachable destination. Returns
    /// true if the message was handed to a next hop.
    ///
    /// False also when the message was queued for retry -- not routable yet, or
    /// its next hop's link over the send mark (D27) -- as in every other port.
    /// Until 3.3.4 this returned `send_mid(..).is_some()`, true for a queued
    /// message, which contradicted the line above.
    ///
    /// With retry disabled (`BONEMESH_RETRY_MAX_MS=0`) there is no queue, so the
    /// boolean is the whole answer: a false is followed by no nak and no later
    /// delivery -- neither "queue-full" nor "expired" is ever synthesized for it.
    pub fn send(&self, to: &str, payload: Value) -> bool {
        self.send_segments(to, payload).1
    }

    /// Send that also returns the message id, so a caller can correlate the ack/nak
    /// delivered to `add_ack_listener` (protocol.md §7).
    ///
    /// Returns the id together with [`Node::send`]'s boolean, in every case --
    /// handed on, queued for bounded retry (F2), refused, or over a §0 bound
    /// (protocol.md §6, 3.4.0). The flag matters most with retry disabled
    /// (`BONEMESH_RETRY_MAX_MS=0`): a false is then followed by no nak naming this
    /// id, so the flag is the only answer the caller will get.
    ///
    /// Until 3.4.0 this returned `Option<String>`: the id alone, and None for a
    /// message over a §0 bound, so a caller could not tell a message that went
    /// from one that never would.
    pub fn send_mid(&self, to: &str, payload: Value) -> (String, bool) {
        self.send_segments(to, payload)
    }

    // The one application send path: the mid, and whether every segment was
    // handed to a next hop now.
    //
    // The send mark (D27, protocol.md §7 BONEMESH_SEND_HWM_BYTES) is decided once
    // per MESSAGE, before any segment is sealed: while the next hop's link already
    // holds the mark's worth of unwritten bytes, none of the message goes to it --
    // the whole message waits in the retry queue instead, or, if the queue has no
    // room for all of it, nothing is queued -- and the result is false. A send
    // never waits (a caller's event loop must not stall on it), and a message is
    // never split across the mark. Below the mark the whole message goes, so the
    // link can run over the mark by at most one message. Relayed data is held to
    // the mark too (handle_data, nak "congested"); the node's own control frames
    // bypass it, so the read side never waits and D26 cannot return.
    fn send_segments(&self, to: &str, payload: Value) -> (String, bool) {
        let mid = message::new_mid();
        // Over a §0 bound means no conforming destination would reassemble it, so
        // the caller is told locally rather than the mesh carrying a message that
        // cannot arrive (§6.1, Bounds): nothing was emitted and nothing will be.
        let Ok(segments) = chunk::split(&mid, &self.inner.config.label, to, message::DEFAULT_TTL, payload) else {
            return (mid, false);
        };
        let nh = self.inner.table.lock().unwrap().next_hop(to);
        let nh = match nh {
            Some(nh) if !over_mark(&self.inner, &nh) => nh,
            _ => {
                enqueue_retry_all(&self.inner, to, &segments);
                return (mid, false);
            }
        };
        // A link that dies part-way through still takes the rest as one unit:
        // every segment that did not go is queued together, or none is (D27).
        let failed: Vec<Value> = segments.into_iter().filter(|msg| !send_to_link(&self.inner, &nh, msg)).collect();
        if !failed.is_empty() {
            enqueue_retry_all(&self.inner, to, &failed);
            return (mid, false);
        }
        (mid, true)
    }

    /// Send with an explicit initial TTL — used by tests to force a relay to
    /// exhaust the hop limit and emit a NAK.
    /// Send with an explicit initial TTL.
    ///
    /// Not API: a test seam for forcing a relay to exhaust the hop limit and emit a
    /// NAK. Hidden from the docs rather than made `pub(crate)`, because an integration
    /// test is a separate crate and could not reach it otherwise -- the Java port has
    /// the same method package-private, which is the same intent expressed in a
    /// language that can enforce it (decision #23).
    #[doc(hidden)]
    pub fn send_with_ttl(&self, to: &str, payload: Value, ttl: i64) -> Option<String> {
        let mid = message::new_mid();
        let segments = chunk::split(&mid, &self.inner.config.label, to, ttl, payload).ok()?;
        let nh = self.inner.table.lock().unwrap().next_hop(to)?;
        let mut all = true;
        for msg in &segments {
            if !send_to_link(&self.inner, &nh, msg) {
                all = false;
            }
        }
        if all {
            Some(mid)
        } else {
            None
        }
    }

    /// Registers an ack listener; ack and nak messages addressed to this node
    /// (the origin) are sent on the returned channel as the raw inner value.
    pub fn add_ack_listener(&self) -> std::sync::mpsc::Receiver<Value> {
        let (tx, rx) = channel();
        self.inner.ack_listeners.lock().unwrap().push(tx);
        rx
    }

    /// A snapshot of learned destinations to their next hop.
    pub fn route_table(&self) -> HashMap<String, String> {
        self.inner.table.lock().unwrap().route_table()
    }

    /// Sends an application payload to every reachable label except this node's own
    /// (protocol.md §6).
    ///
    /// Targets are every peer with a live session plus every destination with a next
    /// hop, compared case-insensitively so one peer is never targeted twice. This is
    /// not a message type: each destination gets its own ordinary data send with its
    /// own message id, which dedup and ack correlation both require — a shared id
    /// would have the first relay suppress every other copy, and an ack names only an
    /// id.
    ///
    /// Excluding this node's own label is the D5 fix, and so is including direct
    /// session peers: the v2 implementation iterated indirect routes only and could
    /// list itself among them.
    ///
    /// Returns how many destinations the message was handed to a next hop for.
    pub fn broadcast(&self, payload: Value) -> usize {
        let mut targets: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
        for label in self.inner.links.lock().unwrap().keys() {
            targets.insert(label.to_lowercase());
        }
        for dest in self.inner.table.lock().unwrap().route_table().keys() {
            targets.insert(dest.to_lowercase());
        }
        // Defence in depth, and honestly labelled: learn_route's first guard already
        // makes a route to ourselves impossible, and a session peer's label comes from
        // its certificate, so this line's condition cannot be reached from either
        // source. Kept because D5 was exactly this bug and the guard it duplicates
        // lives in another module -- but no broadcast test can distinguish it. What
        // pins D5 is routing_test::no_route_is_ever_installed_to_ourselves, which IS
        // mutation-caught.
        targets.remove(&self.inner.config.label.to_lowercase());

        targets
            .iter()
            .filter(|to| self.send_segments(to, payload.clone()).1)
            .count()
    }

    /// Per-neighbor rekey epoch and transcript-hash label — the observability
    /// the interop harness dumps via --sessions.
    pub fn session_info(&self) -> Value {
        let links: Vec<(String, Arc<Mutex<Link>>)> = {
            let map = self.inner.links.lock().unwrap();
            map.iter().map(|(k, v)| (k.clone(), v.clone())).collect()
        };
        let mut obj = serde_json::Map::new();
        for (peer, link) in links {
            let l = link.lock().unwrap();
            obj.insert(peer, json!({"epoch": l.rekey_epoch, "th": l.th}));
        }
        Value::Object(obj)
    }

    /// The number of completed rekeys on the link to `peer`, or -1 if there is
    /// no such link (F5 observability).
    /// Not API: a test seam. The epoch is part of `session_info()`, which is how the
    /// other six expose it and what the interop driver reads; this exists only so the
    /// rekey test can wait on one peer's count directly. Hidden rather than made
    /// `pub(crate)` because an integration test is a separate crate (decision #23).
    #[doc(hidden)]
    pub fn rekey_epoch(&self, peer: &str) -> i64 {
        match self.inner.links.lock().unwrap().get(&peer.to_lowercase()) {
            Some(l) => l.lock().unwrap().rekey_epoch,
            None => -1,
        }
    }

    /// Stops the node's heartbeat.
    /// Stops the node: every session is closed with a `bye` naming `shutdown`
    /// (protocol.md §8), the links are shut down, and the listening socket is
    /// released.
    ///
    /// This used to be the single `stop` store below and nothing else, which left a
    /// "killed" node still bound to its port and still serving every open link until
    /// the process exited -- where the other six closed both. The accept loop blocks
    /// in `incoming()`, so setting the flag alone cannot wake it; a throwaway
    /// connection to our own port does.
    pub fn kill(&self) {
        self.inner.stop.store(true, Ordering::SeqCst);

        // Say goodbye before closing, so a peer learns this was deliberate rather
        // than waiting out its probe timeout to find out.
        let peers: Vec<String> = self.inner.links.lock().unwrap().keys().cloned().collect();
        for peer in &peers {
            send_to_link(&self.inner, peer, &message::bye(Some("shutdown")));
        }

        let links: Vec<_> = self.inner.links.lock().unwrap().drain().collect();
        for (_peer, link) in links {
            if let Ok(l) = link.lock() {
                l.out.close_after_flush(); // the shutdown bye is queued; deliver it
            }
        }

        // Unblock the accept loop so it observes `stop`, exits, and frees the port.
        let _ = std::net::TcpStream::connect(self.wake);
    }
}

// For tests that build a Node around a bare Inner with no listener: kill() is
// never called on those, so the wake address is never dialed.
#[cfg(test)]
const UNUSED_WAKE: std::net::SocketAddr =
    std::net::SocketAddr::V4(std::net::SocketAddrV4::new(std::net::Ipv4Addr::LOCALHOST, 0));

fn respond(inner: &Arc<Inner>, stream: TcpStream) -> Result<(), String> {
    sockets::tune(&stream).map_err(|e| e.to_string())?;
    stream.set_read_timeout(Some(Duration::from_secs(10))).ok();
    let mut reader = BufReader::new(stream.try_clone().map_err(|e| e.to_string())?);
    let mut write = stream;
    let c = &inner.config;
    let now = now_secs();
    let mut hs = Handshake::responder(&c.mesh, &c.root_public, now, c.cert.clone(), c.id_private);

    let m1 = read_line(&mut reader, frame::HANDSHAKE_CAP).map_err(|e| e.to_string())?;
    let m2 = hs.read_message1_write_message2(&m1)?;
    write.write_all(&m2).map_err(|e| e.to_string())?;
    write.flush().ok();
    let m3 = read_line(&mut reader, frame::HANDSHAKE_CAP).map_err(|e| e.to_string())?;
    hs.read_message3(&m3)?;

    let peer = hs.session().peer_cert["label"].as_str().unwrap_or("").to_string();
    let (sk, rk, h) = {
        let s = hs.session();
        (s.send_key.clone(), s.receive_key.clone(), s.h)
    };
    // Handshake done: drop the accept read-timeout so it cannot masquerade
    // as a liveness timer; liveness is the probe-timeout's job.
    write.set_read_timeout(None).ok();
    if register(inner, &peer, write, reader, Transport::new(hs.session()), false, &th16(&h)) {
        // Responder: receive key is i2r, send key is r2i.
        write_keylog(inner, 0, &rk, &sk, &h);
    }
    Ok(())
}

// Registers a new link for peer and starts its reader. Returns true if the new
// link was kept. On a collision it applies the simultaneous-dial tiebreak
// (protocol.md §3): same-initiator links are a reconnect (last writer wins);
// opposite-initiator links are a genuine dial collision, and both ends
// deterministically keep the session initiated by the lexicographically-lower
// label, so the pair converges on exactly one session. A displaced link is shut
// down; its deregister is identity-guarded, so its death cannot withdraw the
// surviving link's routes.
fn register(
    inner: &Arc<Inner>,
    peer: &str,
    write: TcpStream,
    reader: BufReader<TcpStream>,
    transport: Transport,
    initiator: bool,
    th: &str,
) -> bool {
    let now = now_millis();
    let link = Arc::new(Mutex::new(Link {
        out: Outbox::new(write),
        transport,
        initiator,
        th: th.to_string(),
        established_at: now,
        last_inbound: now,
        last_data: now,
        rekey_hs: None,
        rekey_pending: None,
        rekey_started_at: 0,
        rekey_epoch: 0,
    }));

    let (keep_new, displaced) = {
        let mut links = inner.links.lock().unwrap();
        let prev = links.get(&peer.to_lowercase()).cloned();
        let keep_new = match &prev {
            Some(p) if p.lock().unwrap().initiator != initiator => {
                // Dial collision: keep the session the lower-labelled node
                // initiated. Both ends compute the same winner.
                let self_wins = inner.config.label.to_lowercase() < peer.to_lowercase();
                initiator == self_wins
            }
            _ => true, // no collision, or a same-initiator reconnect (last wins)
        };
        if keep_new {
            links.insert(peer.to_lowercase(), link.clone());
        }
        (keep_new, prev)
    };

    if !keep_new {
        // The new link lost the tiebreak; drop it and keep the existing one.
        link.lock().unwrap().out.destroy();
        return false;
    }
    if let Some(old) = displaced {
        if !Arc::ptr_eq(&old, &link) {
            old.lock().unwrap().out.destroy();
        }
    }
    inner.table.lock().unwrap().observe_neighbor(peer, 1); // optimistic seed

    let inner = inner.clone();
    let peer = peer.to_string();
    thread::spawn(move || read_loop(inner, peer, reader, link));
    true
}

fn read_loop(inner: Arc<Inner>, peer: String, mut reader: BufReader<TcpStream>, link: Arc<Mutex<Link>>) {
    loop {
        let raw = match read_line(&mut reader, frame::TRANSPORT_CAP) {
            Ok(r) => r,
            Err(fault) => {
                // An oversize frame is the peer's protocol error and is named as
                // such; a stream that merely ended is not (protocol.md §8).
                if matches!(fault, ReadFault::Oversize) {
                    protocol_error(&link);
                }
                deregister(&inner, &peer, &link);
                break;
            }
        };
        if link.lock().unwrap().out.is_closing() {
            break; // closed while the flush runs: handle nothing more (D26)
        }
        let carrier: Value = match serde_json::from_slice(&raw) {
            Ok(v) => v,
            Err(_) => {
                protocol_error(&link);
                deregister(&inner, &peer, &link);
                break;
            }
        };
        let inner_msg = {
            let mut l = link.lock().unwrap();
            match l.transport.open(&carrier) {
                Ok(v) => {
                    l.last_inbound = now_millis();
                    if v["type"] == "data" {
                        l.last_data = now_millis();
                    }
                    v
                }
                // An AEAD or ordering fault tears the session down
                // (protocol.md §4): receive_seq advances only on a successful
                // open, so continuing here would leave this end expecting a seq
                // the peer will never send again — a link that is up and can
                // never deliver (D20).
                Err(_) => {
                    drop(l);
                    protocol_error(&link);
                    deregister(&inner, &peer, &link);
                    break;
                }
            }
        };
        if inner_msg["type"] == "bye" {
            // Peer is closing this session gracefully; tear it down and stop.
            deregister(&inner, &peer, &link);
            return;
        }
        handle_inner(&inner, &peer, &link, inner_msg);
    }
}

fn handle_inner(inner: &Arc<Inner>, peer: &str, link: &Arc<Mutex<Link>>, msg: Value) {
    match msg["type"].as_str() {
        Some("probe") => {
            if let Some(token) = msg["token"].as_i64() {
                send_to_link(inner, peer, &message::echo(token));
            }
        }
        Some("echo") => {
            if let Some(token) = msg["token"].as_i64() {
                let rtt = (now_millis() - token).max(0);
                inner.table.lock().unwrap().observe_neighbor(peer, rtt);
            }
        }
        Some("disco") => {
            if let Some(routes) = msg["routes"].as_object() {
                let mut table = inner.table.lock().unwrap();
                for (dest, cost) in routes {
                    if let Some(c) = cost.as_i64() {
                        table.learn_route(dest, peer, c);
                    }
                }
            }
        }
        Some("data") => handle_data(inner, msg),
        Some("ack") => handle_control(inner, msg, "a:"),
        Some("nak") => handle_control(inner, msg, "n:"),
        Some("rekey") => handle_rekey(inner, link, msg),
        _ => {}
    }
}

fn handle_data(inner: &Arc<Inner>, msg: Value) {
    let mid = msg["mid"].as_str().unwrap_or("");
    let chunk_idx = msg
        .get("chunk")
        .and_then(|c| c.as_object())
        .and_then(|c| c.get("i"))
        .and_then(|v| v.as_i64())
        .unwrap_or(-1);
    if inner.dedup.lock().unwrap().seen(&format!("d:{}:{}", mid, chunk_idx)) {
        return;
    }
    let to = msg["to"].as_str().unwrap_or("");
    let from = msg["from"].as_str().unwrap_or("");
    let self_label = inner.config.label.to_lowercase();
    if to.to_lowercase() == self_label {
        let whole = inner.reassembler.lock().unwrap().offer(&msg, now_millis());
        let payload = match whole {
            Some(p) => p,
            None => return, // still incomplete, or refused by a §0 bound
        };
        for tx in inner.listeners.lock().unwrap().iter() {
            let _ = tx.send(payload.clone());
        }
        // F6: acknowledge receipt back toward the origin -- once, when the whole
        // message is reassembled, never per segment (§6.1, Ack).
        if !from.is_empty() && from.to_lowercase() != self_label {
            route_control(
                inner,
                &message::ack_to(mid, &inner.config.label, from, message::DEFAULT_TTL),
            );
        }
        return;
    }
    let ttl = msg["ttl"].as_i64().unwrap_or(0) - 1;
    if ttl <= 0 {
        // F6/D4: the relay that dropped it names itself as the failing hop.
        emit_nak(inner, mid, from, "ttl");
        return;
    }
    let nh = inner.table.lock().unwrap().next_hop(to);
    match nh {
        Some(nh) => {
            if over_mark(inner, &nh) {
                // Relayed data is held to the same send mark as the origin's
                // (D27): without it the bound held at the sender and not one hop
                // on. The segment is dropped here and the origin told which
                // onward link is backed up; the receiver sweeps the partial.
                emit_nak_hop(inner, mid, from, &nh, "congested");
                return;
            }
            let mut fwd = msg.clone();
            fwd["ttl"] = json!(ttl);
            if !send_to_link(inner, &nh, &fwd) {
                // The next-hop link died between routing and writing; name it as
                // the failing hop so the origin learns which hop broke (F2/D4).
                emit_nak_hop(inner, mid, from, &nh, "link-dead");
            }
        }
        None => emit_nak(inner, mid, from, "no-route"),
    }
}

// Relays or delivers an ack/nak (routed back toward the origin like data). A
// type-prefixed dedup key keeps a relayed ack from colliding with the data it
// answers (same mid). ack/nak are never themselves ack'd or nak'd.
fn handle_control(inner: &Arc<Inner>, msg: Value, prefix: &str) {
    let mid = msg["mid"].as_str().unwrap_or("");
    if inner.dedup.lock().unwrap().seen(&format!("{}{}", prefix, mid)) {
        return;
    }
    let to = msg["to"].as_str().unwrap_or("");
    if to.to_lowercase() == inner.config.label.to_lowercase() {
        deliver_ack(inner, msg);
        return;
    }
    let ttl = msg["ttl"].as_i64().unwrap_or(0) - 1;
    if ttl <= 0 {
        return; // drop silently; no nak-of-nak
    }
    let nh = inner.table.lock().unwrap().next_hop(to);
    if let Some(nh) = nh {
        let mut fwd = msg.clone();
        fwd["ttl"] = json!(ttl);
        send_to_link(inner, &nh, &fwd);
    }
}

// Sends a NAK back toward the origin naming this node as the failing hop.
// Best-effort: if the NAK itself cannot be routed it is dropped (no recursion).
fn emit_nak(inner: &Arc<Inner>, mid: &str, origin: &str, reason: &str) {
    let hop = inner.config.label.clone();
    emit_nak_hop(inner, mid, origin, &hop, reason);
}

// Sends a NAK naming an explicit failing hop (this node for a local drop, the
// next-hop label for a dead onward link).
fn emit_nak_hop(inner: &Arc<Inner>, mid: &str, origin: &str, hop: &str, reason: &str) {
    if origin.is_empty() || origin.to_lowercase() == inner.config.label.to_lowercase() {
        return;
    }
    route_control(
        inner,
        &message::nak(mid, &inner.config.label, origin, hop, reason, message::DEFAULT_TTL),
    );
}

// Sends a freshly-built ack/nak toward its destination, dropping silently if
// there is no route (never producing a control-of-control).
fn route_control(inner: &Arc<Inner>, msg: &Value) {
    let to = msg["to"].as_str().unwrap_or("");
    let nh = inner.table.lock().unwrap().next_hop(to);
    if let Some(nh) = nh {
        send_to_link(inner, &nh, msg);
    }
}

// Hands an ack/nak addressed to this node to the ack listeners.
fn deliver_ack(inner: &Arc<Inner>, msg: Value) {
    for tx in inner.ack_listeners.lock().unwrap().iter() {
        let _ = tx.send(msg.clone());
    }
}

// Withdraws a dropped link's routes, but only if it is still the current link —
// a reconnect may have replaced it, and the stale link's death must not
// withdraw the live link's routes.
fn deregister(inner: &Arc<Inner>, peer: &str, link: &Arc<Mutex<Link>>) {
    // Deliver whatever is already queued (a bye, most often) before closing.
    link.lock().unwrap().out.close_after_flush();
    let key = peer.to_lowercase();
    let was_current = {
        let mut links = inner.links.lock().unwrap();
        match links.get(&key) {
            Some(cur) if Arc::ptr_eq(cur, link) => {
                links.remove(&key);
                true
            }
            _ => false,
        }
    };
    if was_current {
        inner.table.lock().unwrap().remove_neighbor(peer);
    }
}

fn heartbeat(inner: Arc<Inner>) {
    loop {
        thread::sleep(Duration::from_secs(1));
        if inner.stop.load(Ordering::SeqCst) {
            return;
        }
        let now = now_millis();
        let pairs: Vec<(String, Arc<Mutex<Link>>)> = {
            let links = inner.links.lock().unwrap();
            links.iter().map(|(k, v)| (k.clone(), v.clone())).collect()
        };
        for (peer, link) in pairs {
            if sweep_link(&inner, now, &peer, &link) {
                maybe_rekey(&inner, now, &link);
            }
        }
        drain_retries(&inner, now);
    }
}

// Once-per-heartbeat maintenance for one link: tear it down if it is
// probe-timeout dead (F3) or data-idle past the idle timeout (F4, disabled at
// idle_ms==0), otherwise send it a probe and a route advertisement.
// Returns true if the link was kept.
fn sweep_link(inner: &Arc<Inner>, now: i64, peer: &str, link: &Arc<Mutex<Link>>) -> bool {
    let (last_inbound, last_data) = {
        let l = link.lock().unwrap();
        (l.last_inbound, l.last_data)
    };
    if now - last_inbound > inner.tun.probe_timeout_ms {
        deregister(inner, peer, link);
        return false;
    }
    if inner.tun.idle_ms > 0 && now - last_data > inner.tun.idle_ms {
        send_to_link(inner, peer, &message::bye(Some("idle")));
        deregister(inner, peer, link);
        return false;
    }
    send_to_link(inner, peer, &message::probe(now));
    let adv = inner.table.lock().unwrap().advertise_to(peer);
    send_to_link(inner, peer, &message::disco(adv));
    true
}

/// The retry queue's bound per destination, in segments.
const RETRY_QUEUE_MAX: usize = 64;

// Whether the link to `label` holds the send mark's worth of unwritten bytes
// (D27). No mark (0) and no link are both "not over".
fn over_mark(inner: &Arc<Inner>, label: &str) -> bool {
    if inner.tun.send_hwm <= 0 {
        return false;
    }
    let link = { inner.links.lock().unwrap().get(&label.to_lowercase()).cloned() };
    match link {
        Some(link) => link.lock().unwrap().out.queued_bytes() >= inner.tun.send_hwm,
        None => false,
    }
}

// Queues one origin data message (a single segment) for retry, under the same
// all-or-nothing rule as enqueue_retry_all. A no-op when retry is disabled (F2).
// Every send path queues whole messages through enqueue_retry_all; this one is
// the tests' way to stage single entries.
#[cfg(test)]
fn enqueue_retry(inner: &Arc<Inner>, msg: &Value) {
    let to = msg["to"].as_str().unwrap_or("").to_string();
    enqueue_retry_all(inner, &to, std::slice::from_ref(msg));
}

// Queues every segment of one message for retry, or none of them: a message the
// queue cannot hold whole is refused at the door rather than kept in part, which
// the receiver could not tell from one still arriving (D27). A refusal is not
// silent: the origin's ack listener gets a synthesized nak{reason:"queue-full"}
// (never on the wire), as it gets "expired" when a queued message runs out of
// lifetime. A no-op when retry is disabled (retry_max_ms == 0) (F2): no queue,
// so no nak either -- send's false is the whole answer.
fn enqueue_retry_all(inner: &Arc<Inner>, to: &str, segments: &[Value]) {
    if inner.tun.retry_max_ms <= 0 || segments.is_empty() {
        return;
    }
    let to = to.to_lowercase();
    let now = now_millis();
    let refused = {
        let mut pending = inner.pending.lock().unwrap();
        let held = pending.get(&to).map_or(0, |q| q.len());
        if held + segments.len() > RETRY_QUEUE_MAX {
            true
        } else {
            let q = pending.entry(to).or_default();
            for msg in segments {
                q.push(PendingSend {
                    inner: msg.clone(),
                    enqueued_at: now,
                    next_at: now + inner.tun.retry_base_ms,
                    delay: inner.tun.retry_base_ms,
                });
            }
            false
        }
    };
    if refused {
        let mid = segments[0]["mid"].as_str().unwrap_or("").to_string();
        let label = &inner.config.label;
        deliver_ack(
            inner,
            json!({"type":"nak","mid":mid,"hop":label,"reason":"queue-full","to":label,"from":label,"ttl":message::DEFAULT_TTL}),
        );
    }
}

// Re-attempts due pending sends once per heartbeat: a landed message is dropped,
// a still-stuck one backs off (delay doubles to the cap), and one past its
// lifetime is dropped and reported to the origin's ack listener as a
// synthesized nak{reason:"expired"} (never on the wire) (F2).
fn drain_retries(inner: &Arc<Inner>, now: i64) {
    // Take the whole map so send_to_link (which locks links) never runs under
    // the pending lock; survivors and any concurrent enqueues merge back after.
    let taken: Vec<(String, Vec<PendingSend>)> = {
        let mut p = inner.pending.lock().unwrap();
        std::mem::take(&mut *p).into_iter().collect()
    };
    let mut survivors: HashMap<String, Vec<PendingSend>> = HashMap::new();
    for (dest, entries) in taken {
        for mut e in entries {
            if now < e.next_at {
                survivors.entry(dest.clone()).or_default().push(e);
                continue;
            }
            let to = e.inner["to"].as_str().unwrap_or("").to_string();
            let nh = inner.table.lock().unwrap().next_hop(&to);
            // A retry is a caller's send too, so it waits while its link is over
            // the mark (D27) rather than adding to the backlog it is waiting on.
            let delivered = matches!(nh, Some(ref h) if !over_mark(inner, h) && send_to_link(inner, h, &e.inner));
            if delivered {
                continue;
            }
            if now - e.enqueued_at > inner.tun.retry_max_ms {
                let mid = e.inner["mid"].as_str().unwrap_or("").to_string();
                let label = &inner.config.label;
                deliver_ack(
                    inner,
                    json!({"type":"nak","mid":mid,"hop":label,"reason":"expired","to":label,"from":label,"ttl":message::DEFAULT_TTL}),
                );
                continue;
            }
            e.delay = (e.delay * 2).min(inner.tun.retry_cap_ms);
            e.next_at = now + e.delay;
            survivors.entry(dest.clone()).or_default().push(e);
        }
    }
    let mut p = inner.pending.lock().unwrap();
    for (dest, mut entries) in survivors {
        p.entry(dest).or_default().append(&mut entries);
    }
}

// Seals and writes an inner message on a link the caller already holds locked —
// used inside the rekey machine so a seal-then-swap is atomic against other
// senders.
fn write_locked(l: &mut Link, inner_msg: &Value) {
    if inner_msg["type"] == "data" {
        l.last_data = now_millis();
    }
    let carrier = l.transport.seal(inner_msg);
    l.out.push(frame::encode(&carrier));
}

// Drives the initiator side of a periodic rekey (F5): abandon a stalled pre-swap
// handshake at the rekey timeout (keeping the old keys — the safe degrade
// against a peer that does not understand rekey), else, on the session
// initiator only, start a fresh BMX when the frame count or session age crosses
// the threshold. Runs under the link lock so phase 1 is sealed with the current
// keys without racing another sender.
fn maybe_rekey(inner: &Arc<Inner>, now_ms: i64, link: &Arc<Mutex<Link>>) {
    let mut l = link.lock().unwrap();
    if l.rekey_hs.is_some() {
        if now_ms - l.rekey_started_at > inner.tun.rekey_timeout_ms {
            l.rekey_hs = None; // no swap has happened yet; the old keys stand
        }
        return;
    }
    if l.rekey_pending.is_some() {
        return; // initiator has swapped its send key and is awaiting phase 4
    }
    if !l.initiator {
        return; // only the session's original initiator drives rekey
    }
    let due = l.transport.send_seq() >= inner.tun.rekey_frames as u64
        || l.transport.receive_seq() >= inner.tun.rekey_frames as u64
        || now_ms - l.established_at >= inner.tun.rekey_ms;
    if !due {
        return;
    }
    let c = &inner.config;
    let mut hs = Handshake::initiator(&c.mesh, &c.root_public, now_secs(), c.cert.clone(), c.id_private);
    let m1 = hs.write_message1();
    let mid = message::new_mid();
    write_locked(&mut l, &json!({"type":"rekey","mid":mid,"phase":1,"body":B64.encode(m1)}));
    l.rekey_hs = Some(hs);
    l.rekey_started_at = now_ms;
}

// Advances the tunneled-BMX rekey state machine for one link. The BMX messages
// ride inside transport frames, so they arrive through the normal reader with no
// raw-stream race; each side swaps its send key immediately after sealing its
// last old-key frame, and its receive key immediately after opening the peer's
// (protocol.md §5 / security.md §6).
fn handle_rekey(inner: &Arc<Inner>, link: &Arc<Mutex<Link>>, msg: Value) {
    let phase = msg["phase"].as_i64().unwrap_or(0);
    let mid = msg["mid"].as_str().unwrap_or("").to_string();
    let body = B64.decode(msg["body"].as_str().unwrap_or("")).unwrap_or_default();
    let c = &inner.config;
    let mut l = link.lock().unwrap();
    match phase {
        1 => {
            // Responder: accept the fresh bmx1 and reply bmx2.
            let mut hs = Handshake::responder(&c.mesh, &c.root_public, now_secs(), c.cert.clone(), c.id_private);
            let m2 = match hs.read_message1_write_message2(&body) {
                Ok(m) => m,
                Err(_) => return,
            };
            l.rekey_started_at = now_millis();
            write_locked(&mut l, &json!({"type":"rekey","mid":mid,"phase":2,"body":B64.encode(m2)}));
            l.rekey_hs = Some(hs);
        }
        2 => {
            // Initiator: finish with bmx3, then swap its send key.
            let (m3, send_key, recv_key, h) = {
                let hs = match l.rekey_hs.as_mut() {
                    Some(h) => h,
                    None => return,
                };
                let m3 = match hs.read_message2_write_message3(&body) {
                    Ok(m) => m,
                    Err(_) => {
                        l.rekey_hs = None;
                        return;
                    }
                };
                let s = hs.session();
                (m3, s.send_key.clone(), s.receive_key.clone(), s.h)
            };
            write_locked(&mut l, &json!({"type":"rekey","mid":mid,"phase":3,"body":B64.encode(m3)}));
            l.transport.swap_send(&send_key); // last old-key frame sent above; initiator send = i2r
            l.rekey_pending = Some((send_key, recv_key, h));
            l.rekey_hs = None;
        }
        3 => {
            // Responder: verify bmx3, swap receive, send phase 4, swap send.
            let (send_key, recv_key, h) = {
                let hs = match l.rekey_hs.as_mut() {
                    Some(h) => h,
                    None => return,
                };
                if hs.read_message3(&body).is_err() {
                    l.rekey_hs = None;
                    return;
                }
                let s = hs.session();
                (s.send_key.clone(), s.receive_key.clone(), s.h)
            };
            l.transport.swap_receive(&recv_key); // phase-3 frame was the last old-key inbound
            write_locked(&mut l, &json!({"type":"rekey","mid":mid,"phase":4}));
            l.transport.swap_send(&send_key);
            l.rekey_hs = None;
            l.rekey_epoch += 1;
            l.th = th16(&h);
            // Responder: receive key is i2r, send key is r2i.
            write_keylog(inner, l.rekey_epoch, &recv_key, &send_key, &h);
        }
        4 => {
            // Initiator: swap receive; rekey complete.
            if let Some((i2r, r2i, h)) = l.rekey_pending.take() {
                l.transport.swap_receive(&r2i);
                l.rekey_epoch += 1;
                l.th = th16(&h);
                write_keylog(inner, l.rekey_epoch, &i2r, &r2i, &h);
            }
        }
        _ => {}
    }
}

fn now_millis() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64
}

fn to_hex(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for byte in b {
        s.push_str(&format!("{:02x}", byte));
    }
    s
}

/// th16 is the first 16 hex chars of a transcript hash — a compact session
/// label for the harness's --sessions dump.
fn th16(h: &[u8]) -> String {
    let full = to_hex(h);
    full.chars().take(16).collect()
}

/// write_keylog appends a session's directional transport keys to the file
/// named by BONEMESH_KEYLOG in the pinned format (security.md §8), keyed by the
/// transcript hash. Callers pass the ABSOLUTE i2r/r2i keys (mapping their
/// role-relative send/receive onto direction), so one inspector reads either
/// end. A loud warning is printed once per session (epoch 0).
/// Serializes every key-log write in the process (see write_keylog).
static KEYLOG_MU: Mutex<()> = Mutex::new(());

fn write_keylog(inner: &Arc<Inner>, epoch: i64, i2r: &[u8], r2i: &[u8], h: &[u8]) {
    if inner.tun.keylog_path.is_empty() {
        return;
    }
    let th = to_hex(h);
    // The whole record is formatted first and handed to the file in one write.
    // `write!` straight to a File issues one write(2) per piece of the format --
    // twelve for this record -- so a reader could see a torn record, and two
    // nodes sharing the file could interleave theirs into lines no inspector
    // can parse (#25). One O_APPEND write per record is what the other six
    // ports do. The lock is the process's, not the node's: appends through
    // separate handles are atomic on Unix and on NTFS but not everywhere (Wine
    // emulates them, and lost records there), so nodes in one process never
    // rely on it.
    let record = format!(
        "BMX3_I2R_TRAFFIC_{epoch} {th} {}\nBMX3_R2I_TRAFFIC_{epoch} {th} {}\n",
        to_hex(i2r),
        to_hex(r2i)
    );
    let _g = KEYLOG_MU.lock().unwrap_or_else(|e| e.into_inner());
    let mut opts = std::fs::OpenOptions::new();
    opts.append(true).create(true);
    // The file holds session keys, so one this node creates is its owner's
    // alone (security.md §8). Windows has no file mode; the file gets the
    // directory's inherited ACL, as in every port there.
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
    if let Ok(mut f) = opts.open(&inner.tun.keylog_path) {
        let _ = f.write_all(record.as_bytes());
    }
    if epoch == 0 {
        eprintln!(
            "WARNING: BONEMESH_KEYLOG is on; transport keys written to {} — forward secrecy is defeated for anyone holding that file",
            inner.tun.keylog_path
        );
    }
}

/// Tells the peer why this session is closing (protocol.md §8).
///
/// Send keys and counters are per-direction, so a receive-side fault leaves this
/// end able to seal one last frame. It writes to the faulting link directly
/// rather than looking the peer up: a reconnect may already have made a different
/// link current, and announcing this link's fault on that one would be a lie
/// sealed with the wrong keys. Best effort — the socket may already be gone, and
/// the close happens either way.
fn protocol_error(link: &Arc<Mutex<Link>>) {
    let mut l = link.lock().unwrap();
    let carrier = l.transport.seal(&message::bye(Some("protocol-error")));
    l.out.push(frame::encode(&carrier));
}

fn send_to_link(inner: &Arc<Inner>, label: &str, inner_msg: &Value) -> bool {
    let link = { inner.links.lock().unwrap().get(&label.to_lowercase()).cloned() };
    match link {
        None => false,
        Some(link) => {
            // Seal under the link's mutex, so wire order is seal order, and queue
            // the frame rather than writing it here: a write that blocks on a
            // peer that has stopped reading must never hold this mutex, which
            // the read loop needs (D26).
            let mut l = link.lock().unwrap();
            if inner_msg["type"] == "data" {
                l.last_data = now_millis();
            }
            let carrier = l.transport.seal(inner_msg);
            l.out.push(frame::encode(&carrier))
        }
    }
}

/// Reads one newline-terminated frame, refusing to buffer past `cap`.
///
/// The cap is not decoration: `read_until` on its own grows without limit, so a
/// peer could make this node buffer arbitrarily much (D21 — the same class as D7,
/// and the one port where §0's frame cap was never enforced on the wire path).
/// `Oversize` is distinguished from a closed stream because only a violation
/// earns a bye naming "protocol-error" (protocol.md §8).
fn read_line(reader: &mut BufReader<TcpStream>, cap: usize) -> Result<Vec<u8>, ReadFault> {
    let mut buf = Vec::new();
    loop {
        let mut byte = [0u8; 1];
        match reader.read(&mut byte) {
            Ok(0) => return Err(ReadFault::Closed),
            Ok(_) => {}
            Err(_) => return Err(ReadFault::Closed),
        }
        if buf.len() >= cap {
            return Err(ReadFault::Oversize);
        }
        buf.push(byte[0]);
        if byte[0] == b'\n' {
            return Ok(buf);
        }
    }
}

/// Why a frame read ended. Only `Oversize` is the peer's protocol error.
enum ReadFault {
    Closed,
    Oversize,
}

impl std::fmt::Display for ReadFault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ReadFault::Closed => write!(f, "stream closed"),
            ReadFault::Oversize => write!(f, "oversize frame"),
        }
    }
}

fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

// White-box tests for link registration lifecycle (protocol.md §3): a stale
// link's death must never withdraw the live link's routes, a displaced link
// must be closed, and per-link metadata must be recorded at register time.
#[cfg(test)]
mod lifecycle_tests {
    use super::*;
    use std::io::Read;
    use std::net::TcpListener;

    fn bare_inner() -> Arc<Inner> {
        Arc::new(Inner {
            config: Config {
                label: "self".into(),
                mesh: "m".into(),
                root_public: vec![],
                cert: Value::Null,
                id_private: [0u8; 32],
                listen_host: None,
            },
            tun: load_tunables(),
            links: Mutex::new(HashMap::new()),
            listeners: Mutex::new(Vec::new()),
            ack_listeners: Mutex::new(Vec::new()),
            pending: Mutex::new(HashMap::new()),
            table: Mutex::new(routing::Table::new("self")),
            dedup: Mutex::new(routing::Dedup::new(16)),
            reassembler: Mutex::new(chunk::Reassembler::new()),
            stop: AtomicBool::new(false),
        })
    }

    // A bare Inner with a chosen probe timeout and idle timeout, for the
    // heartbeat-sweep feature tests (F3/F4).
    fn inner_with_tun(probe_timeout_ms: i64, idle_ms: i64) -> Arc<Inner> {
        Arc::new(Inner {
            config: Config {
                label: "self".into(),
                mesh: "m".into(),
                root_public: vec![],
                cert: Value::Null,
                id_private: [0u8; 32],
                listen_host: None,
            },
            tun: Tunables {
                probe_timeout_ms,
                idle_ms,
                retry_base_ms: 500,
                retry_cap_ms: 30000,
                retry_max_ms: 60000,
                rekey_ms: 3600000,
                rekey_frames: 65536,
                rekey_timeout_ms: 10000,
                keylog_path: String::new(),
                send_hwm: 1 << 20,
            },
            links: Mutex::new(HashMap::new()),
            listeners: Mutex::new(Vec::new()),
            ack_listeners: Mutex::new(Vec::new()),
            pending: Mutex::new(HashMap::new()),
            table: Mutex::new(routing::Table::new("self")),
            dedup: Mutex::new(routing::Dedup::new(16)),
            reassembler: Mutex::new(chunk::Reassembler::new()),
            stop: AtomicBool::new(false),
        })
    }

    fn tcp_pair(listener: &TcpListener) -> (TcpStream, TcpStream) {
        let addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(addr).unwrap();
        let (server, _) = listener.accept().unwrap();
        (client, server)
    }

    fn dummy_transport() -> Transport {
        Transport::new(&crate::handshake::Session {
            send_key: vec![0u8; 32],
            receive_key: vec![0u8; 32],
            peer_cert: json!({"label": "peer"}),
            h: [0u8; 32],
        })
    }

    // A bare Inner with an explicit retry lifetime (others default), for F2.
    fn inner_retry(retry_max_ms: i64) -> Arc<Inner> {
        Arc::new(Inner {
            config: Config {
                label: "self".into(),
                mesh: "m".into(),
                root_public: vec![],
                cert: Value::Null,
                id_private: [0u8; 32],
                listen_host: None,
            },
            tun: Tunables {
                probe_timeout_ms: 1_000_000,
                idle_ms: 0,
                retry_base_ms: 1,
                retry_cap_ms: 30000,
                retry_max_ms,
                rekey_ms: 3_600_000,
                rekey_frames: 65536,
                rekey_timeout_ms: 10000,
                keylog_path: String::new(),
                send_hwm: 1 << 20,
            },
            links: Mutex::new(HashMap::new()),
            listeners: Mutex::new(Vec::new()),
            ack_listeners: Mutex::new(Vec::new()),
            pending: Mutex::new(HashMap::new()),
            table: Mutex::new(routing::Table::new("self")),
            dedup: Mutex::new(routing::Dedup::new(16)),
            reassembler: Mutex::new(chunk::Reassembler::new()),
            stop: AtomicBool::new(false),
        })
    }

    // F2: a message enqueued while its destination is unroutable is delivered
    // once a route appears, on a later heartbeat drain.
    #[test]
    fn retry_delivers_after_route_appears() {
        let inner = inner_retry(100_000);
        let msg = message::data("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "self", "peer", message::DEFAULT_TTL, json!({"x":1}));
        enqueue_retry(&inner, &msg);
        assert_eq!(inner.pending.lock().unwrap().get("peer").map(|q| q.len()), Some(1));

        // A route to peer appears.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let (c1, _s1) = tcp_pair(&listener);
        let r1 = BufReader::new(c1.try_clone().unwrap());
        register(&inner, "peer", c1, r1, dummy_transport(), true, "");

        drain_retries(&inner, now_millis() + 10_000); // well past next_at
        assert!(
            inner.pending.lock().unwrap().get("peer").is_none_or(|q| q.is_empty()),
            "a deliverable retry was not drained from the queue"
        );
    }

    // F2: a message that never becomes routable is dropped at its lifetime cap
    // and reported to the origin's ack listener as a nak{reason:"expired"}.
    #[test]
    fn retry_reports_expired_to_ack_listener() {
        let inner = inner_retry(100);
        let (tx, rx) = channel();
        inner.ack_listeners.lock().unwrap().push(tx);
        let mid = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let msg = message::data(mid, "self", "peer", message::DEFAULT_TTL, json!({"x":1}));
        enqueue_retry(&inner, &msg);
        {
            let mut p = inner.pending.lock().unwrap();
            let e = &mut p.get_mut("peer").unwrap()[0];
            e.enqueued_at = now_millis() - 100_000; // past its lifetime
            e.next_at = 0; // due now
        }
        drain_retries(&inner, now_millis());
        assert!(
            inner.pending.lock().unwrap().get("peer").is_none_or(|q| q.is_empty()),
            "expired retry not dropped"
        );
        let a = rx.recv_timeout(Duration::from_secs(1)).expect("no expiry report");
        assert_eq!(a["type"], "nak");
        assert_eq!(a["reason"], "expired");
        assert_eq!(a["mid"], json!(mid));
    }

    // F2 disabled: with retry_max_ms==0 nothing is queued.
    #[test]
    fn retry_disabled_queues_nothing() {
        let inner = inner_retry(0);
        let msg = message::data("cccccccccccccccccccccccccccccccc", "self", "peer", message::DEFAULT_TTL, json!({}));
        enqueue_retry(&inner, &msg);
        assert!(inner.pending.lock().unwrap().is_empty(), "retry queued even though disabled");
    }

    // F2 disabled, from the caller's side: send's false is the whole answer, and
    // no nak follows it. Drained past any lifetime, a queued message would have
    // expired into nak{"expired"}; with no queue there is nothing to report.
    #[test]
    fn retry_disabled_send_is_followed_by_no_nak() {
        let inner = inner_retry(0);
        let n = Node { inner: inner.clone(), port: 0, wake: UNUSED_WAKE };
        let acks = n.add_ack_listener();
        assert!(!n.send("ghost", json!({"x": 1})), "a send with no route reported it was handed to a next hop");
        drain_retries(&inner, now_millis() + 1_000);
        drain_retries(&inner, now_millis() + 60_000);
        if let Ok(a) = acks.recv_timeout(Duration::from_millis(200)) {
            panic!("a nak followed a send with retry disabled: {a}");
        }
        assert!(inner.pending.lock().unwrap().is_empty(), "a send was queued with retry disabled");
    }

    #[test]
    fn stale_link_death_does_not_withdraw_live_neighbor() {
        let inner = bare_inner();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let (c1, s1) = tcp_pair(&listener);
        let (c2, _s2) = tcp_pair(&listener);
        let r1 = BufReader::new(c1.try_clone().unwrap());
        let r2 = BufReader::new(c2.try_clone().unwrap());

        register(&inner, "peer", c1, r1, dummy_transport(), true, "");
        let first = inner.links.lock().unwrap().get("peer").cloned().unwrap();

        // Reconnect: displaces the first link.
        register(&inner, "peer", c2, r2, dummy_transport(), true, "");
        let cur = inner.links.lock().unwrap().get("peer").cloned().unwrap();
        assert!(!Arc::ptr_eq(&first, &cur), "reconnect did not replace the link");

        // The displaced socket must be shut down — its far end sees EOF.
        let mut s1 = s1;
        s1.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let mut buf = [0u8; 1];
        match s1.read(&mut buf) {
            Ok(0) => {}
            other => panic!("displaced link was not closed: {:?}", other),
        }

        // The stale link's death must not withdraw the live neighbor entry.
        deregister(&inner, "peer", &first);
        assert!(
            inner.table.lock().unwrap().next_hop("peer").is_some(),
            "stale link death withdrew the live link's neighbor entry"
        );
        assert!(inner.links.lock().unwrap().get("peer").is_some(), "live link lost");

        // Control: the CURRENT link's death does withdraw the neighbor.
        deregister(&inner, "peer", &cur);
        assert!(
            inner.table.lock().unwrap().next_hop("peer").is_none(),
            "current link death failed to withdraw the neighbor"
        );
    }

    #[test]
    fn register_records_initiator_and_timestamps() {
        let inner = bare_inner();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let (c1, _s1) = tcp_pair(&listener);
        let r1 = BufReader::new(c1.try_clone().unwrap());
        let before = now_millis();
        register(&inner, "peer", c1, r1, dummy_transport(), true, "");
        let link = inner.links.lock().unwrap().get("peer").cloned().unwrap();
        let l = link.lock().unwrap();
        assert!(l.initiator, "initiator flag not recorded");
        assert!(
            l.established_at >= before && l.last_inbound >= before && l.last_data >= before,
            "timestamps not initialized at register"
        );
    }

    #[test]
    fn tunables_env_and_defaults() {
        std::env::set_var("BONEMESH_PROBE_TIMEOUT_MS", "1234");
        let t = load_tunables();
        assert_eq!(t.probe_timeout_ms, 1234, "env override ignored");
        // The node reads through the strict parser (protocol.md §0,
        // spec/corpus/tunables.json): str::parse alone would take "+1234".
        std::env::set_var("BONEMESH_PROBE_TIMEOUT_MS", "+1234");
        assert_eq!(load_tunables().probe_timeout_ms, 15000, "a leading '+' was read");
        std::env::set_var("BONEMESH_PROBE_TIMEOUT_MS", "garbage");
        assert_eq!(load_tunables().probe_timeout_ms, 15000, "unparseable env did not fall back");
        std::env::remove_var("BONEMESH_PROBE_TIMEOUT_MS");
        let d = load_tunables();
        assert_eq!(
            (d.idle_ms, d.retry_base_ms, d.retry_cap_ms, d.retry_max_ms),
            (0, 500, 30000, 60000)
        );
        assert_eq!((d.rekey_ms, d.rekey_frames, d.rekey_timeout_ms), (3600000, 65536, 10000));
        assert_eq!(d.send_hwm, 1048576, "send mark default (D27)");
        // Through a lookup rather than set_var: a 4096 mark leaking into the
        // flood test beside this one slowed it enough to starve the D26 close test.
        let env = |v: &'static str| move |n: &str| (n == "BONEMESH_SEND_HWM_BYTES").then(|| v.to_string());
        assert_eq!(send_hwm_from(&env("4096")), 4096, "BONEMESH_SEND_HWM_BYTES override ignored");
        assert_eq!(send_hwm_from(&env("4k")), 1048576, "unparseable mark did not fall back");
        assert_eq!(send_hwm_from(&env("+4096")), 1048576, "a leading '+' on the mark was read");
    }

    // F1: on a dial collision both ends keep the session initiated by the
    // lower-labelled node, regardless of which link registered first. self="self":
    // against a higher peer ("zzz") self keeps its own-initiated link; against a
    // lower peer ("aaa") it keeps the one it accepted.
    #[test]
    fn tiebreak_keeps_lower_label_initiated_session() {
        for (peer, want_initiator) in [("zzz", true), ("aaa", false)] {
            for first_initiator in [true, false] {
                let inner = inner_with_tun(1_000_000, 0);
                let listener = TcpListener::bind("127.0.0.1:0").unwrap();
                let (c1, _s1) = tcp_pair(&listener);
                let (c2, _s2) = tcp_pair(&listener);
                let r1 = BufReader::new(c1.try_clone().unwrap());
                let r2 = BufReader::new(c2.try_clone().unwrap());
                register(&inner, peer, c1, r1, dummy_transport(), first_initiator, "");
                register(&inner, peer, c2, r2, dummy_transport(), !first_initiator, "");
                let lk = inner.links.lock().unwrap().get(peer).cloned().unwrap();
                let got = lk.lock().unwrap().initiator;
                assert_eq!(
                    got, want_initiator,
                    "peer={peer} first_initiator={first_initiator}: wrong survivor"
                );
            }
        }
    }

    // F3: a link silent past the probe timeout is torn down and its routes
    // withdrawn; a fresh link is kept.
    #[test]
    fn probe_timeout_closes_silent_link() {
        let inner = inner_with_tun(100, 0);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let (c1, _s1) = tcp_pair(&listener); // hold _s1 so the socket stays open
        let r1 = BufReader::new(c1.try_clone().unwrap());
        register(&inner, "peer", c1, r1, dummy_transport(), true, "");
        let lk = inner.links.lock().unwrap().get("peer").cloned().unwrap();

        sweep_link(&inner, now_millis(), "peer", &lk); // fresh: kept
        assert!(inner.links.lock().unwrap().contains_key("peer"), "fresh link wrongly torn down");

        lk.lock().unwrap().last_inbound = now_millis() - 5000; // now silent past the timeout
        sweep_link(&inner, now_millis(), "peer", &lk);
        assert!(!inner.links.lock().unwrap().contains_key("peer"), "probe-dead link not torn down");
        assert!(
            inner.table.lock().unwrap().next_hop("peer").is_none(),
            "neighbor not withdrawn after probe-timeout death"
        );
    }

    // F4: with idle teardown enabled, a link with no data past the idle timeout
    // is torn down; disabled (idle_ms==0), the same idle link stays up.
    #[test]
    fn idle_teardown_only_when_enabled() {
        let enabled = inner_with_tun(1_000_000, 100);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let (c1, _s1) = tcp_pair(&listener);
        let r1 = BufReader::new(c1.try_clone().unwrap());
        register(&enabled, "peer", c1, r1, dummy_transport(), true, "");
        let lk = enabled.links.lock().unwrap().get("peer").cloned().unwrap();
        {
            let mut l = lk.lock().unwrap();
            l.last_inbound = now_millis(); // not probe-dead
            l.last_data = now_millis() - 5000; // idle
        }
        sweep_link(&enabled, now_millis(), "peer", &lk);
        assert!(
            !enabled.links.lock().unwrap().contains_key("peer"),
            "idle link not torn down when idle teardown is enabled"
        );

        let disabled = inner_with_tun(1_000_000, 0);
        let (c2, _s2) = tcp_pair(&listener);
        let r2 = BufReader::new(c2.try_clone().unwrap());
        register(&disabled, "peer", c2, r2, dummy_transport(), true, "");
        let lk2 = disabled.links.lock().unwrap().get("peer").cloned().unwrap();
        {
            let mut l = lk2.lock().unwrap();
            l.last_inbound = now_millis();
            l.last_data = now_millis() - 5000;
        }
        sweep_link(&disabled, now_millis(), "peer", &lk2);
        assert!(
            disabled.links.lock().unwrap().contains_key("peer"),
            "idle teardown fired even though it is disabled (idle_ms=0)"
        );
    }
}

// A transport-level fault tears the session down and names the reason
// (protocol.md §4 and §8, defects D20 and D21).
//
// The injection is a seq gap rather than a flipped ciphertext byte: it is
// deterministic and it exercises the ordering rule §4 actually states. Both take
// the same branch (Transport::open returns Err either way).
//
// What these tests do NOT prove: that the node re-dials and recovers. That is
// tier 10's job over real sockets. The claim here is narrower — the link is torn
// down instead of being kept in a state where receive_seq can never again match
// what the peer sends, and the peer is told why.
#[cfg(test)]
mod transport_fault_tests {
    use super::*;
    use std::io::BufRead;
    use std::net::TcpListener;

    fn bare_inner() -> Arc<Inner> {
        Arc::new(Inner {
            config: Config {
                label: "self".into(),
                mesh: "m".into(),
                root_public: vec![],
                cert: Value::Null,
                id_private: [0u8; 32],
                listen_host: None,
            },
            tun: load_tunables(),
            links: Mutex::new(HashMap::new()),
            listeners: Mutex::new(Vec::new()),
            ack_listeners: Mutex::new(Vec::new()),
            pending: Mutex::new(HashMap::new()),
            table: Mutex::new(routing::Table::new("self")),
            dedup: Mutex::new(routing::Dedup::new(16)),
            reassembler: Mutex::new(chunk::Reassembler::new()),
            stop: AtomicBool::new(false),
        })
    }

    fn mirror() -> Transport {
        // Both directions use the same all-zero key, so one constructor serves as
        // the peer-side mirror of the link the node registered.
        Transport::new(&crate::handshake::Session {
            send_key: vec![0u8; 32],
            receive_key: vec![0u8; 32],
            peer_cert: json!({"label": "peer"}),
            h: [0u8; 32],
        })
    }

    fn pair(listener: &TcpListener) -> (TcpStream, TcpStream) {
        let addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(addr).unwrap();
        let (server, _) = listener.accept().unwrap();
        (client, server)
    }

    /// Reads one inner message, or None if nothing arrives before the deadline.
    ///
    /// The deadline matters: without it a regression that stops sending the bye
    /// makes this block forever, so the suite would hang rather than fail — a
    /// worse outcome than a red test (the callers' `set_read_timeout` supplies it).
    fn read_inner(reader: &mut BufReader<TcpStream>, peer: &mut Transport) -> Option<Value> {
        let mut line = String::new();
        match reader.read_line(&mut line) {
            Ok(0) | Err(_) => None,
            Ok(_) => {
                let carrier: Value = serde_json::from_str(&line).ok()?;
                peer.open(&carrier).ok()
            }
        }
    }

    fn wait_gone(inner: &Arc<Inner>) -> bool {
        for _ in 0..250 {
            if !inner.links.lock().unwrap().contains_key("peer") {
                return true;
            }
            thread::sleep(std::time::Duration::from_millis(20));
        }
        false
    }

    #[test]
    fn out_of_order_frame_tears_session_down_naming_protocol_error() {
        let inner = bare_inner();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let (c1, s1) = pair(&listener);
        let r1 = BufReader::new(c1.try_clone().unwrap());
        register(&inner, "peer", c1, r1, mirror(), true, "");

        let mut peer = mirror();
        peer.seal(&json!({"type":"probe","token":1})); // burns seq 0, never written
        let gap = peer.seal(&message::data(
            "m-gap", "peer", "self", message::DEFAULT_TTL, json!({"x":1}),
        ));

        s1.set_read_timeout(Some(std::time::Duration::from_secs(5))).unwrap();
        let mut reader = BufReader::new(s1.try_clone().unwrap());
        let mut writer = s1;
        writer.write_all(&frame::encode(&gap)).unwrap();
        writer.flush().unwrap();

        // Oracle 1: the reason is read off the wire, not inferred from the close.
        let inner_msg = read_inner(&mut reader, &mut peer)
            .expect("the node closed the session without saying why");
        assert_eq!(inner_msg["type"], "bye", "expected a bye, got {inner_msg}");
        assert_eq!(
            inner_msg["reason"], "protocol-error",
            "wrong close reason: {inner_msg}"
        );

        // Oracle 2: the session is gone, not merely silent.
        assert!(
            wait_gone(&inner),
            "the node kept a session whose nonce stream it can never follow again"
        );
    }

    // §8 requires ignoring inner types a node does not recognize, so an unknown
    // type is NOT a protocol error. This is the guard on the test above: making
    // every unparseable thing close the link would break forward compatibility.
    #[test]
    fn unrecognized_inner_type_does_not_close_the_session() {
        let inner = bare_inner();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let (c1, s1) = pair(&listener);
        let r1 = BufReader::new(c1.try_clone().unwrap());
        register(&inner, "peer", c1, r1, mirror(), true, "");

        let mut peer = mirror();
        let carrier = peer.seal(&json!({"type":"quux-from-the-future","mid":"m1"}));
        s1.set_read_timeout(Some(std::time::Duration::from_secs(5))).unwrap();
        let mut reader = BufReader::new(s1.try_clone().unwrap());
        let mut writer = s1;
        writer.write_all(&frame::encode(&carrier)).unwrap();
        writer.flush().unwrap();

        // Assert the absence with time allowed to pass, then prove the link is
        // still usable rather than merely still listed.
        thread::sleep(std::time::Duration::from_millis(500));
        assert!(
            inner.links.lock().unwrap().contains_key("peer"),
            "the node closed a session over an inner type it must ignore"
        );
        assert!(
            send_to_link(&inner, "peer", &message::bye(Some("idle"))),
            "the link survived the unknown type but could no longer be written to"
        );
        let echoed = read_inner(&mut reader, &mut peer)
            .expect("the link survived the unknown type but carried nothing afterwards");
        assert_eq!(
            echoed["type"], "bye",
            "the link survived but its frames no longer open: {echoed}"
        );
    }

    // D21: the node must refuse to buffer past §0's transport cap. An oversize
    // frame is a protocol error, and the read must stop rather than grow a Vec
    // without limit.
    #[test]
    fn an_oversize_frame_is_refused_and_named() {
        let inner = bare_inner();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let (c1, s1) = pair(&listener);
        let r1 = BufReader::new(c1.try_clone().unwrap());
        register(&inner, "peer", c1, r1, mirror(), true, "");

        let mut peer = mirror();
        s1.set_read_timeout(Some(std::time::Duration::from_secs(5))).unwrap();
        let mut reader = BufReader::new(s1.try_clone().unwrap());
        let mut writer = s1;
        // No newline: a peer that never terminates its frame must not be able to
        // make this node buffer unboundedly.
        let flood = vec![b'x'; frame::TRANSPORT_CAP + 4096];
        let _ = writer.write_all(&flood);
        let _ = writer.flush();

        let inner_msg = read_inner(&mut reader, &mut peer)
            .expect("an oversize frame produced no bye at all");
        assert_eq!(
            inner_msg["reason"], "protocol-error",
            "an oversize frame was not reported as a protocol error: {inner_msg}"
        );
        assert!(wait_gone(&inner), "the node kept a session after an oversize frame");
    }

    // The bye goes out on the link that faulted, not on whatever link is current
    // for that peer. A reconnect can make a different link current between the
    // fault and the announcement; sealing this link's fault with that link's keys
    // would write a frame the peer cannot open, on a session that is fine.
    //
    // This is a white-box property about which socket is written, so it is
    // staged directly: link 2 is made current WITHOUT going through register,
    // which would destroy the displaced link and with it the state under test.
    // The fault is then driven for real, by a seq gap on link 1, so it is the read
    // loop that chooses where the bye goes. (Go's test calls protocolError
    // directly; going through the read loop also covers its call sites, where a
    // lookup by label could equally be restored.)
    #[test]
    fn protocol_error_announces_on_the_faulting_link_not_the_current_one() {
        let inner = bare_inner();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let (c1, s1) = pair(&listener);
        let (c2, s2) = pair(&listener);
        let r1 = BufReader::new(c1.try_clone().unwrap());
        register(&inner, "peer", c1, r1, mirror(), true, "");

        let now = now_millis();
        let current = Arc::new(Mutex::new(Link {
            out: Outbox::new(c2),
            transport: Transport::new(&crate::handshake::Session {
                send_key: vec![0x11; 32],
                receive_key: vec![0x22; 32],
                peer_cert: json!({"label": "peer"}),
                h: [0u8; 32],
            }),
            initiator: true,
            th: String::new(),
            established_at: now,
            last_inbound: now,
            last_data: now,
            rekey_hs: None,
            rekey_pending: None,
            rekey_started_at: 0,
            rekey_epoch: 0,
        }));
        // A reconnect won; the faulting link is now stale.
        inner.links.lock().unwrap().insert("peer".into(), current.clone());

        // Which link a frame reached, in arrival order. The faulting link's far
        // end opens what it reads, so it can say what arrived; the current
        // link's far end reports any line at all.
        let (tx, got) = std::sync::mpsc::channel::<(&str, Option<Value>)>();
        let mut peer = mirror();
        peer.seal(&json!({"type":"probe","token":1})); // burns seq 0, never written
        let gap = peer.seal(&message::data(
            "m-gap", "peer", "self", message::DEFAULT_TTL, json!({"x":1}),
        ));
        let mut writer = s1.try_clone().unwrap();
        let faulting_tx = tx.clone();
        thread::spawn(move || {
            let mut r = BufReader::new(s1);
            // Only a frame that opens is reported: the link closing after the
            // bye (or instead of it) is not an arrival.
            if let Some(v) = read_inner(&mut r, &mut peer) {
                let _ = faulting_tx.send(("faulting", Some(v)));
            }
        });
        thread::spawn(move || {
            let mut r = BufReader::new(s2);
            let mut line = String::new();
            if matches!(r.read_line(&mut line), Ok(n) if n > 0) {
                let _ = tx.send(("current", None));
            }
        });

        writer.write_all(&frame::encode(&gap)).unwrap();
        writer.flush().unwrap();

        let (which, msg) = got
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("the bye was written to neither link");
        assert_eq!(which, "faulting", "the bye was written to the {which} link");
        let msg = msg.expect("the faulting link carried nothing that opens");
        assert_eq!(msg["type"], "bye", "expected a bye, got {msg}");
        assert_eq!(msg["reason"], "protocol-error", "wrong close reason: {msg}");

        // And nothing reached the healthy link: assert the absence with time
        // allowed to pass, after the precondition above has already been
        // established.
        if let Ok((which, _)) = got.recv_timeout(std::time::Duration::from_millis(300)) {
            panic!("a second frame reached the {which} link");
        }
        current.lock().unwrap().out.destroy();
    }
}

#[cfg(test)]
mod sendlock_tests {
    //! D26: a send must never hold the link's mutex across a blocking write.
    use super::*;
    use std::net::TcpListener;
    use std::sync::mpsc::Receiver;
    use std::time::Instant;

    fn inner(label: &str) -> Arc<Inner> {
        inner_tun(label, load_tunables())
    }

    fn inner_tun(label: &str, tun: Tunables) -> Arc<Inner> {
        Arc::new(Inner {
            config: Config {
                label: label.into(),
                mesh: "m".into(),
                root_public: vec![],
                cert: Value::Null,
                id_private: [0u8; 32],
                listen_host: None,
            },
            tun,
            links: Mutex::new(HashMap::new()),
            listeners: Mutex::new(Vec::new()),
            ack_listeners: Mutex::new(Vec::new()),
            pending: Mutex::new(HashMap::new()),
            table: Mutex::new(routing::Table::new(label)),
            dedup: Mutex::new(routing::Dedup::new(4096)),
            reassembler: Mutex::new(chunk::Reassembler::new()),
            stop: AtomicBool::new(false),
        })
    }

    fn transport() -> Transport {
        Transport::new(&crate::handshake::Session {
            send_key: vec![0u8; 32],
            receive_key: vec![0u8; 32],
            peer_cert: json!({"label": "peer"}),
            h: [0u8; 32],
        })
    }

    fn pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();
        (client, server)
    }

    // What the close tests below queue: STUCK_FRAMES frames of STUCK_PAD bytes,
    // about 13 KB each once sealed, a few hundred KB in all.
    const STUCK_FRAMES: i64 = 24;
    const STUCK_PAD: usize = 10_000;
    // The send and receive buffers a stuck pair is pinned to (Linux doubles it).
    const SMALL_BUF: i32 = 8 * 1024;

    // A pair whose near end's send buffer and far end's receive buffer are
    // pinned small, so a backlog of a few hundred KB stays in the outbox while
    // the far end is not read. These tests used to queue 200 frames of about
    // 40 KB instead, because a default loopback socket autotunes its buffers
    // up to several MB and swallowed smaller backlogs whole, which let a test
    // pass with nothing queued. But a peer that then had to read about 8 MB
    // inside the 5 s flush deadline missed it on a loaded host (117 of 120
    // runs failed with 12 copies in parallel on a 4-CPU host). Setting a buffer turns
    // its autotuning off on Linux and FreeBSD. The receive buffer is set on the
    // listener so the accepted socket has it from the handshake on, and the
    // window it advertises is small from the start.
    fn stuck_pair() -> (TcpStream, TcpStream) {
        use crate::sockets::tests::{k, set_opt};
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        set_opt(&listener, k::SOL_SOCKET, k::SO_RCVBUF, SMALL_BUF);
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        set_opt(&client, k::SOL_SOCKET, k::SO_SNDBUF, SMALL_BUF);
        let (server, _) = listener.accept().unwrap();
        (client, server)
    }

    fn listen(i: &Arc<Inner>) -> Receiver<Value> {
        let (tx, rx) = channel();
        i.listeners.lock().unwrap().push(tx);
        rx
    }

    // Two nodes flood each other at once. The send used to hold the link's
    // mutex across write_all, and the read loop needs that mutex to open a frame
    // and, through handle_inner, to send the ack the peer waits for -- so once
    // both sockets' buffers filled, each side's reader waited on its own blocked
    // writer and neither ever drained the other. The volume is chosen to fill
    // loopback buffers many times over. The oracle is the payloads: every one
    // each side sent arrives at the other, inside a deadline the old code never
    // met. Not proven: anything about memory (the outbox is unbounded by design,
    // as JS's and Python's socket buffers always were).
    #[test]
    fn both_ends_sending_at_once_do_not_wedge_the_link() {
        const COUNT: usize = 1500;
        let pad = "x".repeat(8000);
        // A refused send is retried below, as a caller does (D27); the node's own
        // retry queue is off so each payload is delivered exactly once.
        let no_retry = || Tunables { retry_max_ms: 0, ..load_tunables() };
        let (ia, ib) = (inner_tun("a", no_retry()), inner_tun("b", no_retry()));
        let (rx_a, rx_b) = (listen(&ia), listen(&ib));
        let (ca, cb) = pair();
        let (ra, rb) = (BufReader::new(ca.try_clone().unwrap()), BufReader::new(cb.try_clone().unwrap()));
        assert!(register(&ia, "b", ca, ra, transport(), true, ""));
        assert!(register(&ib, "a", cb, rb, transport(), false, ""));
        let na = Node { inner: ia.clone(), port: 0, wake: UNUSED_WAKE };
        let nb = Node { inner: ib.clone(), port: 0, wake: UNUSED_WAKE };

        let (done_tx, done_rx) = channel();
        for (node, to) in [(na, "b"), (nb, "a")] {
            let pad = pad.clone();
            let done = done_tx.clone();
            thread::spawn(move || {
                for i in 0..COUNT {
                    // Over the send mark (D27) a send is refused rather than made
                    // to wait; a caller backs off and sends again.
                    while !node.send(to, json!({"i": i, "pad": pad})) {
                        thread::sleep(Duration::from_millis(5));
                    }
                }
                let _ = done.send(to.to_string());
            });
        }

        let deadline = Instant::now() + Duration::from_secs(120);
        let (mut senders, mut at_a, mut at_b) = (0, 0, 0);
        while senders < 2 || at_a < COUNT || at_b < COUNT {
            assert!(
                Instant::now() < deadline,
                "link wedged: {senders} of 2 senders finished; a received {at_a} of {COUNT}, b received {at_b} of {COUNT}"
            );
            while done_rx.try_recv().is_ok() {
                senders += 1;
            }
            while rx_a.try_recv().is_ok() {
                at_a += 1;
            }
            while rx_b.try_recv().is_ok() {
                at_b += 1;
            }
            thread::sleep(Duration::from_millis(10));
        }
        // Nothing was queued for retry: every segment went straight to the link.
        assert!(ia.pending.lock().unwrap().values().all(|q| q.is_empty()));
        assert!(ib.pending.lock().unwrap().values().all(|q| q.is_empty()));
    }

    // A deliberate close delivers what is already queued -- the bye above all --
    // before the socket goes, in order, and then closes it. The peer reads
    // nothing until after the close was requested, and enough is sent first to
    // back the socket up, so frames are provably still queued at that moment
    // (asserted: a loopback buffer otherwise swallows them all and a writer that
    // quit on close would pass).
    #[test]
    fn close_delivers_what_is_queued_first() {
        let i = inner("self");
        let (near, far) = stuck_pair();
        let r = BufReader::new(near.try_clone().unwrap());
        register(&i, "peer", near, r, transport(), true, "");
        let link = i.links.lock().unwrap().get("peer").cloned().unwrap();
        let big = "y".repeat(STUCK_PAD);
        const QUEUED: i64 = STUCK_FRAMES;
        for t in 0..QUEUED {
            assert!(send_to_link(&i, "peer", &json!({"type": "probe", "token": t, "pad": big})), "frame {t} refused before any close");
        }
        send_to_link(&i, "peer", &message::bye(Some("shutdown")));
        thread::sleep(Duration::from_millis(200));
        let backlog = link.lock().unwrap().out.queued();
        assert!(backlog > 1, "nothing was still queued at close ({backlog}); the test proves nothing");
        deregister(&i, "peer", &link);
        assert!(!send_to_link(&i, "peer", &message::probe(-1)), "a send after deregister was accepted");
        // A sender that looked the link up before deregister removed it reaches
        // the outbox itself and must hear that the frame will never be written.
        assert!(!link.lock().unwrap().out.push(b"late\n".to_vec()), "the outbox accepted a frame after close");

        far.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut rd = BufReader::new(far);
        let mut open = transport();
        for n in 0..=QUEUED {
            let raw = read_line(&mut rd, frame::TRANSPORT_CAP).unwrap_or_else(|_| panic!("frame {n} of {} never arrived", QUEUED + 1));
            let carrier: Value = serde_json::from_slice(&raw).unwrap();
            let msg = open.open(&carrier).unwrap();
            if n < QUEUED {
                assert_eq!(msg["token"], json!(n), "frame {n} out of order");
            } else {
                assert_eq!((msg["type"].as_str(), msg["reason"].as_str()), (Some("bye"), Some("shutdown")));
            }
        }
        let mut b = [0u8; 1];
        assert_eq!(rd.read(&mut b).unwrap(), 0, "socket was not closed after the flush");
    }

    // Once closed, a link stops reading even while its flush is still running:
    // a frame the peer sends after the close is never delivered, as with the old
    // immediate close. Staged with a backlog the peer never reads, so the flush
    // is provably still running when that frame arrives.
    #[test]
    fn a_closed_link_stops_reading_during_its_flush() {
        let i = inner("self");
        let got = listen(&i);
        let (near, mut far) = stuck_pair();
        let r = BufReader::new(near.try_clone().unwrap());
        register(&i, "peer", near, r, transport(), true, "");
        let link = i.links.lock().unwrap().get("peer").cloned().unwrap();
        let big = "y".repeat(STUCK_PAD);
        for t in 0..STUCK_FRAMES {
            send_to_link(&i, "peer", &json!({"type": "probe", "token": t, "pad": big}));
        }
        thread::sleep(Duration::from_millis(200));
        let backlog = link.lock().unwrap().out.queued();
        assert!(backlog > 1, "nothing was still queued at close ({backlog}); the test proves nothing");
        deregister(&i, "peer", &link);
        assert!(!link.lock().unwrap().out.finished(), "the flush ended early; the test proves nothing");

        let mut seal = transport();
        let late = message::data("dddddddddddddddddddddddddddddddd", "peer", "self", 8, json!({"late": true}));
        let _ = far.write_all(&frame::encode(&seal.seal(&late)));
        let delivered = got.recv_timeout(Duration::from_millis(1500));
        assert!(delivered.is_err(), "a frame sent after close was delivered: {:?}", delivered);
    }

    // The flush is bounded: a peer that never reads cannot keep a closed link's
    // socket open (and its writer thread alive) past FLUSH_DEADLINE.
    #[test]
    fn close_gives_up_on_a_peer_that_never_reads() {
        let i = inner("self");
        let (near, _far) = stuck_pair();
        let r = BufReader::new(near.try_clone().unwrap());
        register(&i, "peer", near, r, transport(), true, "");
        let link = i.links.lock().unwrap().get("peer").cloned().unwrap();
        // Far more than the pinned buffers hold, so the writer is stuck in write_all.
        let big = "y".repeat(STUCK_PAD);
        for _ in 0..STUCK_FRAMES {
            send_to_link(&i, "peer", &message::data("cccccccccccccccccccccccccccccccc", "self", "peer", 8, json!(big)));
        }
        let start = Instant::now();
        deregister(&i, "peer", &link);
        let limit = crate::outbox::FLUSH_DEADLINE + Duration::from_secs(3);
        while !link.lock().unwrap().out.finished() {
            assert!(start.elapsed() < limit, "writer still alive {:?} after close", start.elapsed());
            thread::sleep(Duration::from_millis(20));
        }
        assert!(
            start.elapsed() >= crate::outbox::FLUSH_DEADLINE - Duration::from_millis(500),
            "gave up after {:?}, before the deadline",
            start.elapsed()
        );
    }

    // destroy() stops a writer that is mid-send to a peer that never reads, at
    // once rather than at any deadline. Unix would also stop it through the
    // socket shutdown destroy() does; Windows only through the writer noticing.
    #[test]
    fn destroy_stops_a_writer_stuck_on_a_peer_that_never_reads() {
        let i = inner("self");
        let (near, _far) = stuck_pair();
        let r = BufReader::new(near.try_clone().unwrap());
        register(&i, "peer", near, r, transport(), true, "");
        let link = i.links.lock().unwrap().get("peer").cloned().unwrap();
        let big = "y".repeat(STUCK_PAD);
        for _ in 0..STUCK_FRAMES {
            send_to_link(&i, "peer", &message::data("cccccccccccccccccccccccccccccccc", "self", "peer", 8, json!(big)));
        }
        thread::sleep(Duration::from_millis(300));
        assert!(!link.lock().unwrap().out.finished(), "the writer had already stopped; the test proves nothing");
        let backlog = link.lock().unwrap().out.queued();
        assert!(backlog > 1, "nothing was still queued ({backlog}), so no send was stuck; the test proves nothing");
        let start = Instant::now();
        link.lock().unwrap().out.destroy();
        while !link.lock().unwrap().out.finished() {
            assert!(start.elapsed() < Duration::from_secs(2), "writer still alive {:?} after destroy", start.elapsed());
            thread::sleep(Duration::from_millis(20));
        }
    }
}

#[cfg(test)]
mod hwm_tests {
    //! The send mark (protocol.md §7, defect D27): a link's unwritten backlog is
    //! bounded by refusing whole messages at the door, never by making a send
    //! wait (D26), and a refused message is queued whole or not at all.
    //!
    //! A stuck link here is one whose outbox writer is held (outbox `hold`), so
    //! every push stays counted in `queued_bytes`. An unread loopback socket is
    //! not enough on its own -- its buffer swallows whole segments, and a test
    //! would race the writer -- and filling that buffer first pins up to 16 MiB
    //! of kernel memory per socket on this box, which starved the D26 close test
    //! running beside these.
    //!
    //! What these tests do NOT prove: that two real nodes under load settle at
    //! the mark. The flood test in sendlock_tests carries that.
    use super::*;
    use std::net::TcpListener;
    use std::sync::mpsc::Receiver;
    use std::time::Instant;

    fn node(send_hwm: i64) -> Node {
        let inner = Arc::new(Inner {
            config: Config {
                label: "self".into(),
                mesh: "m".into(),
                root_public: vec![],
                cert: Value::Null,
                id_private: [0u8; 32],
                listen_host: None,
            },
            tun: Tunables { retry_max_ms: 100_000, send_hwm, ..load_tunables() },
            links: Mutex::new(HashMap::new()),
            listeners: Mutex::new(Vec::new()),
            ack_listeners: Mutex::new(Vec::new()),
            pending: Mutex::new(HashMap::new()),
            table: Mutex::new(routing::Table::new("self")),
            dedup: Mutex::new(routing::Dedup::new(16)),
            reassembler: Mutex::new(chunk::Reassembler::new()),
            stop: AtomicBool::new(false),
        });
        Node { inner, port: 0, wake: UNUSED_WAKE }
    }

    fn transport() -> Transport {
        Transport::new(&crate::handshake::Session {
            send_key: vec![0u8; 32],
            receive_key: vec![0u8; 32],
            peer_cert: json!({"label": "peer"}),
            h: [0u8; 32],
        })
    }

    fn pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();
        (client, server)
    }

    fn link_of(n: &Node, label: &str) -> Arc<Mutex<Link>> {
        n.inner.links.lock().unwrap().get(label).cloned().unwrap()
    }

    fn queued(n: &Node, label: &str) -> i64 {
        link_of(n, label).lock().unwrap().out.queued_bytes()
    }

    // Registers a link to `label` whose outbox writer is held, so nothing it is
    // given is written and every push stays counted. Returns the far end, which
    // must outlive the test.
    fn stuck_link(n: &Node, label: &str) -> TcpStream {
        let (near, far) = pair();
        let r = BufReader::new(near.try_clone().unwrap());
        register(&n.inner, label, near, r, transport(), true, "");
        link_of(n, label).lock().unwrap().out.hold();
        far
    }

    // Registers a link to `label` whose far end is read; returns the inner
    // messages the node writes to it, opened with the mirror transport.
    fn read_link(n: &Node, label: &str) -> Receiver<Value> {
        let (near, far) = pair();
        let r = BufReader::new(near.try_clone().unwrap());
        register(&n.inner, label, near, r, transport(), true, "");
        let (tx, rx) = channel();
        thread::spawn(move || {
            let mut rd = BufReader::new(far);
            let mut open = transport();
            while let Ok(raw) = read_line(&mut rd, frame::TRANSPORT_CAP) {
                let Ok(carrier) = serde_json::from_slice::<Value>(&raw) else { return };
                let Ok(msg) = open.open(&carrier) else { return };
                if tx.send(msg).is_err() {
                    return;
                }
            }
        });
        rx
    }

    // Makes the link hold at least one byte unwritten; the mark must be 1.
    fn over_the_mark(n: &Node, label: &str) {
        assert_eq!(n.inner.tun.send_hwm, 1);
        assert!(link_of(n, label).lock().unwrap().out.push(b"backlog".to_vec()));
        assert!(queued(n, label) >= 1, "precondition: the link is not over the mark");
    }

    // A payload that splits into exactly k segments.
    fn multi(k: usize) -> Value {
        let p = json!({"pad": "x".repeat((k - 1) * chunk::MAX_SEGMENT_BYTES + 100)});
        let segs = chunk::split("dddddddddddddddddddddddddddddddd", "self", "peer", message::DEFAULT_TTL, p.clone()).unwrap();
        assert_eq!(segs.len(), k, "precondition: payload segment count");
        p
    }

    fn pending(n: &Node, dest: &str) -> usize {
        n.inner.pending.lock().unwrap().get(dest).map_or(0, |q| q.len())
    }

    fn fill(n: &Node, dest: &str, count: usize) {
        for i in 0..count {
            let mid = format!("{:032}", i);
            enqueue_retry(&n.inner, &message::data(&mid, "self", dest, message::DEFAULT_TTL, json!({})));
        }
        assert_eq!(pending(n, dest), count, "precondition: queue fill");
    }

    fn nak_of(acks: &Receiver<Value>, reason: &str) -> Value {
        let a = acks.recv_timeout(Duration::from_secs(2)).unwrap_or_else(|_| panic!("no nak{{reason:{reason}}} reached the ack listener"));
        assert_eq!((a["type"].as_str(), a["reason"].as_str()), (Some("nak"), Some(reason)), "got {a}");
        a
    }

    // Below the mark every segment goes, even though the first one crosses it:
    // admission is decided once per message, so a message is never split across
    // the mark.
    #[test]
    fn below_the_mark_the_whole_message_goes() {
        let n = node(1);
        let _far = stuck_link(&n, "peer");
        assert_eq!(queued(&n, "peer"), 0, "precondition: nothing queued yet");
        assert!(n.send("peer", multi(3)), "a send below the mark was refused");
        assert_eq!(pending(&n, "peer"), 0, "segments went to the retry queue instead of the link");
        let b = queued(&n, "peer");
        assert!(b >= 2 * chunk::MAX_SEGMENT_BYTES as i64, "only {b} bytes reached the link: the message was cut at the mark");
    }

    // At or over the mark none of the message goes to the link, all of it waits
    // in the retry queue, and the send reports false. Asserted from both sides.
    #[test]
    fn over_the_mark_the_whole_message_waits_and_nothing_is_written() {
        let n = node(1);
        let _far = stuck_link(&n, "peer");
        over_the_mark(&n, "peer");
        let before = queued(&n, "peer");
        assert!(!n.send("peer", multi(3)), "a send over the mark reported it was handed to the link");
        assert_eq!(queued(&n, "peer"), before, "the link took bytes of a message refused at the mark");
        assert_eq!(pending(&n, "peer"), 3, "the retry queue does not hold the whole message");
    }

    // With the mark at 0 there is no mark: 3.3.3's behaviour.
    #[test]
    fn a_zero_mark_admits_every_send() {
        let n = node(0);
        let _far = stuck_link(&n, "peer");
        assert!(link_of(&n, "peer").lock().unwrap().out.push(b"backlog".to_vec()));
        assert!(queued(&n, "peer") >= 1, "precondition: the link holds a backlog");
        assert!(n.send("peer", json!({"x": 1})), "a send was refused with the mark disabled");
    }

    // A message the retry queue cannot hold whole is refused at the door -- none
    // of it is queued -- and the origin hears so at once, instead of 64 segments
    // of it being kept and the rest dropped without a word.
    #[test]
    fn a_message_the_queue_cannot_hold_whole_is_refused_and_reported() {
        let n = node(1);
        let acks = n.add_ack_listener();
        let _far = stuck_link(&n, "peer");
        over_the_mark(&n, "peer");
        fill(&n, "peer", RETRY_QUEUE_MAX - 1);
        let (mid, _) = n.send_mid("peer", multi(2));
        assert_eq!(pending(&n, "peer"), RETRY_QUEUE_MAX - 1, "part of a message the queue could not hold whole was kept");
        assert_eq!(nak_of(&acks, "queue-full")["mid"], json!(mid));
    }

    // The link-dead path takes the same rule: a link that fails during the send
    // loop queues every segment that did not go as one unit, or none of them.
    #[test]
    fn a_link_that_fails_during_the_send_queues_the_rest_as_one_unit() {
        let n = node(1);
        let acks = n.add_ack_listener();
        let _far = stuck_link(&n, "peer");
        link_of(&n, "peer").lock().unwrap().out.fail_pushes(); // routed, but every push now fails
        fill(&n, "peer", RETRY_QUEUE_MAX - 1);
        assert!(!n.send("peer", multi(2)), "a send on a dead link reported success");
        assert_eq!(pending(&n, "peer"), RETRY_QUEUE_MAX - 1, "the dead-link path queued part of a message");
        nak_of(&acks, "queue-full");

        // And with room, all of it is queued.
        n.inner.pending.lock().unwrap().clear();
        n.send("peer", multi(3));
        assert_eq!(pending(&n, "peer"), 3, "the dead-link path did not queue the whole message");
    }

    // A retry waits while its link is over the mark rather than adding to the
    // backlog it is waiting on.
    #[test]
    fn a_retry_waits_while_its_link_is_over_the_mark() {
        let n = node(1);
        let _far = stuck_link(&n, "peer");
        over_the_mark(&n, "peer");
        fill(&n, "peer", 1);
        let before = queued(&n, "peer");
        drain_retries(&n.inner, now_millis() + 10_000);
        assert_eq!(pending(&n, "peer"), 1, "a retry was drained onto a link over the mark");
        assert_eq!(queued(&n, "peer"), before, "a retry wrote bytes to a link over the mark");
    }

    // ...and goes once the link is under it (the control for the test above).
    #[test]
    fn a_retry_goes_once_its_link_is_under_the_mark() {
        let n = node(1 << 20);
        let _far = stuck_link(&n, "peer");
        fill(&n, "peer", 1);
        drain_retries(&n.inner, now_millis() + 10_000);
        assert_eq!(pending(&n, "peer"), 0, "a retry was not sent with its link under the mark");
    }

    // Relayed data is held to the mark too: the relay drops the segment and tells
    // the origin which onward link was backed up. Asserted from both sides.
    #[test]
    fn relayed_data_over_the_mark_is_dropped_and_naked_congested() {
        let n = node(1);
        let _far = stuck_link(&n, "next");
        let from_origin = read_link(&n, "origin");
        over_the_mark(&n, "next");
        let before = queued(&n, "next");
        let mid = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
        handle_data(&n.inner, message::data(mid, "origin", "next", message::DEFAULT_TTL, json!({"x": 1})));
        assert_eq!(queued(&n, "next"), before, "a relayed segment went onto a link over the mark");
        let got = from_origin.recv_timeout(Duration::from_secs(2)).expect("the origin was not told its relayed message was dropped");
        assert_eq!(
            (got["type"].as_str(), got["reason"].as_str(), got["mid"].as_str(), got["hop"].as_str()),
            (Some("nak"), Some("congested"), Some(mid), Some("next")),
            "got {got}"
        );
    }

    // Below the mark a relay forwards as before (the control for the test above).
    #[test]
    fn relayed_data_below_the_mark_is_forwarded() {
        let n = node(1 << 20);
        let _far = stuck_link(&n, "next");
        let _o = read_link(&n, "origin");
        handle_data(&n.inner, message::data("ffffffffffffffffffffffffffffffff", "origin", "next", message::DEFAULT_TTL, json!({"x": 1})));
        assert!(queued(&n, "next") > 0, "a relayed segment below the mark was not forwarded");
    }

    // Control frames bypass the mark, so a link over it still carries the acks,
    // echoes and routing its peer is waiting on (D26).
    #[test]
    fn control_frames_bypass_the_mark() {
        let n = node(1);
        let _far = stuck_link(&n, "peer");
        over_the_mark(&n, "peer");
        let before = queued(&n, "peer");
        route_control(&n.inner, &message::ack_to("abababababababababababababababab", "self", "peer", message::DEFAULT_TTL));
        assert!(queued(&n, "peer") > before, "an ack was held back by the send mark");
    }

    // The count falls as bytes are written, so a link that drains is admitted
    // again: a mark that only ever rose would refuse a healthy link for good.
    #[test]
    fn the_mark_clears_as_the_backlog_is_written() {
        let n = node(1);
        let got = read_link(&n, "peer");
        assert!(n.send("peer", json!({"x": 1})), "first send refused");
        got.recv_timeout(Duration::from_secs(2)).expect("first send never arrived");
        let deadline = Instant::now() + Duration::from_secs(2);
        while queued(&n, "peer") != 0 && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(queued(&n, "peer"), 0, "bytes still counted after the backlog was written");
        assert!(n.send("peer", json!({"x": 2})), "a drained link was refused");
    }
}

// protocol.md §3.1 on the sockets a running node actually holds: the one it
// dialed and the one it accepted, read back from each end's registered link.
// What this does not prove: that SO_KEEPALIVE is cleared rather than inherited
// off. Both ends start with it off, so only the sockets::tests unit test, which
// turns it on first, can see a missing clear.
#[cfg(test)]
mod socket_tests {
    use super::*;
    use crate::{cert, crypto};
    use crate::sockets::tests::{k, opt_on};
    use std::time::Instant;

    fn config(root_priv: &[u8; 32], root_pub: &[u8], label: &str) -> Config {
        let (pub_key, priv_seed) = crypto::mldsa65_generate();
        let now = now_secs();
        let c = cert::sign(cert::build("m", label, &pub_key, now - 100, now + 100_000), root_priv);
        Config {
            label: label.into(),
            mesh: "m".into(),
            root_public: root_pub.to_vec(),
            cert: c,
            id_private: priv_seed,
            // Explicit, so this runs on a host without IPv6 too; the default
            // listener has its own tests in sockets.rs.
            listen_host: Some("127.0.0.1".into()),
        }
    }

    fn link_stream_opts(n: &Node, peer: &str) -> (bool, bool) {
        let end = Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(l) = n.inner.links.lock().unwrap().get(peer) {
                let l = l.lock().unwrap();
                let s = l.out.stream();
                return (
                    opt_on(s, k::IPPROTO_TCP, k::TCP_NODELAY),
                    opt_on(s, k::SOL_SOCKET, k::SO_KEEPALIVE),
                );
            }
            assert!(Instant::now() < end, "{peer} never registered");
            thread::sleep(Duration::from_millis(20));
        }
    }

    #[test]
    fn dialed_and_accepted_sockets_have_nodelay_and_no_keepalive() {
        let (root_pub, root_priv) = crypto::mldsa87_generate();
        let alpha = Node::start(config(&root_priv, &root_pub, "alpha"), 0).unwrap();
        let beta = Node::start(config(&root_priv, &root_pub, "beta"), 0).unwrap();
        alpha.connect("127.0.0.1", beta.port()).unwrap();

        assert_eq!(link_stream_opts(&alpha, "beta"), (true, false), "dialed socket: (TCP_NODELAY, SO_KEEPALIVE)");
        assert_eq!(link_stream_opts(&beta, "alpha"), (true, false), "accepted socket: (TCP_NODELAY, SO_KEEPALIVE)");
        alpha.kill();
        beta.kill();
    }
}

#[cfg(test)]
mod keylog_tests {
    //! #25: a keylog record reaches the file whole, and none goes missing.
    //! Each record is one O_APPEND write, and nodes in one process also share
    //! one lock (KEYLOG_MU). On Unix the append alone keeps four writers'
    //! records whole and complete; under Wine it did not (1598 of 1600 lines
    //! in the Windows tenant run), which is what the process-wide lock fixes.
    //! tests/keylog_test.rs runs two such nodes against one file.
    //!
    //! What this does NOT prove: that a reader can never observe a record half
    //! written. A single write(2) is not promised atomic against a concurrent
    //! read by POSIX; tests/keylog_test.rs therefore waits for the entries it
    //! asserts rather than for a line count.
    use super::*;
    use std::sync::Barrier;

    fn logging_to(path: &str) -> Arc<Inner> {
        Arc::new(Inner {
            config: Config {
                label: "self".into(),
                mesh: "m".into(),
                root_public: vec![],
                cert: Value::Null,
                id_private: [0u8; 32],
                listen_host: None,
            },
            tun: Tunables { keylog_path: path.into(), ..load_tunables() },
            links: Mutex::new(HashMap::new()),
            listeners: Mutex::new(Vec::new()),
            ack_listeners: Mutex::new(Vec::new()),
            pending: Mutex::new(HashMap::new()),
            table: Mutex::new(routing::Table::new("self")),
            dedup: Mutex::new(routing::Dedup::new(16)),
            reassembler: Mutex::new(chunk::Reassembler::new()),
            stop: AtomicBool::new(false),
        })
    }

    #[test]
    fn nodes_sharing_a_keylog_never_tear_each_others_records() {
        const WRITERS: u8 = 4;
        const RECORDS: usize = 200;
        let dir = std::env::temp_dir().join(format!("bonemesh-keylog-unit-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("keys.log").to_string_lossy().to_string();
        let _ = std::fs::remove_file(&path);

        let start = Arc::new(Barrier::new(WRITERS as usize));
        let writers: Vec<_> = (0..WRITERS)
            .map(|w| {
                let inner = logging_to(&path);
                let start = start.clone();
                thread::spawn(move || {
                    start.wait();
                    // Epochs from 1: epoch 0 prints the per-session warning.
                    for r in 0..RECORDS {
                        write_keylog(&inner, 1 + r as i64, &[w; 32], &[w + 100; 32], &[w; 32]);
                    }
                })
            })
            .collect();
        for t in writers {
            t.join().unwrap();
        }

        let raw = std::fs::read_to_string(&path).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        let lines: Vec<&str> = raw.lines().collect();
        let torn: Vec<&&str> = lines
            .iter()
            .filter(|ln| {
                let f: Vec<&str> = ln.split(' ').collect();
                !(f.len() == 3
                    && (f[0].starts_with("BMX3_I2R_TRAFFIC_") || f[0].starts_with("BMX3_R2I_TRAFFIC_"))
                    && f[0][17..].parse::<u32>().is_ok()
                    && f[1].len() == 64
                    && f[2].len() == 64)
            })
            .collect();
        assert!(torn.is_empty(), "{} torn lines, first: {:?}", torn.len(), torn[0]);
        assert_eq!(lines.len(), 2 * RECORDS * WRITERS as usize, "a record went missing");
        // Each writer's two directions stayed together, in order.
        for pair in lines.chunks(2) {
            let (a, b): (Vec<&str>, Vec<&str>) = (pair[0].split(' ').collect(), pair[1].split(' ').collect());
            assert!(a[0].starts_with("BMX3_I2R_") && b[0].starts_with("BMX3_R2I_"), "a record was split: {pair:?}");
            assert_eq!(a[1], b[1], "a record's two lines came from different writers: {pair:?}");
        }
    }

    // The key log holds session keys, so a node that creates it makes it its
    // owner's alone: mode 0600 (security.md §8). The umask is cleared for the
    // write, so a permissive creation mode cannot be hidden by a restrictive
    // umask on the machine running the suite. The umask is process-wide: files
    // other tests create meanwhile are more open than usual, which nothing
    // here asserts on. Unix only; Windows has no file mode, so there the test is
    // ignored by name and reported as such rather than compiled out.
    #[test]
    #[cfg_attr(not(unix), ignore = "Windows has no POSIX file mode to check")]
    fn the_key_log_is_created_owner_only() {
        #[cfg(unix)]
        key_log_mode();
    }

    #[cfg(unix)]
    fn key_log_mode() {
        use std::os::unix::fs::PermissionsExt;
        struct Umask(libc::mode_t);
        impl Drop for Umask {
            fn drop(&mut self) {
                // SAFETY: umask only swaps the process's file-creation mask.
                unsafe { libc::umask(self.0) };
            }
        }

        let dir = std::env::temp_dir().join(format!("bonemesh-keylog-mode-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("keys.log");
        let _ = std::fs::remove_file(&path);
        let inner = logging_to(&path.to_string_lossy());
        {
            // SAFETY: as above.
            let _restore = Umask(unsafe { libc::umask(0) });
            write_keylog(&inner, 1, &[1; 32], &[2; 32], &[3; 32]);
        }
        let meta = std::fs::metadata(&path).expect("the key log was not created");
        let _ = std::fs::remove_dir_all(&dir);
        let mode = meta.permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "the key log was created with mode {mode:o}, want 600");
        assert!(meta.len() > 0, "the key log was created but nothing was written to it");
    }
}
