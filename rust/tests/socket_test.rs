//! A node's listener as a peer sees it (protocol.md §3.1). Which family a node
//! answers on depends on whether the host has IPv6, so each test asks the kernel
//! first and asserts the behavior §3.1 requires on that host: dual-stack where
//! there is IPv6, the 0.0.0.0 fallback (or a failed start, for an explicit IPv6
//! host) where there is not. The reaper guest has IPv6; this FreeBSD jail does
//! not. The socket options themselves are read back in src/sockets.rs and
//! src/node.rs (socket_tests).
use std::net::{Ipv6Addr, TcpListener, TcpStream};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bonemesh::node::{Config, Node};
use bonemesh::{cert, crypto};

const MESH: &str = "acme-prod";

fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64
}

fn config(label: &str, listen_host: Option<&str>) -> Config {
    let (root_pub, root_priv) = crypto::mldsa87_generate();
    let (pub_key, priv_seed) = crypto::mldsa65_generate();
    let c = cert::sign(cert::build(MESH, label, &pub_key, now() - 100, now() + 100_000), &root_priv);
    Config {
        label: label.to_string(),
        mesh: MESH.to_string(),
        root_public: root_pub.to_vec(),
        cert: c,
        id_private: priv_seed,
        listen_host: listen_host.map(str::to_string),
    }
}

// The no-IPv6 errors of §3.1, duplicated here on purpose rather than imported:
// the test's idea of "no IPv6" must not be the code's.
fn host_has_ipv6() -> bool {
    match TcpListener::bind((Ipv6Addr::LOCALHOST, 0)) {
        Ok(_) => true,
        Err(e) => {
            let code = e.raw_os_error();
            #[cfg(unix)]
            let no_ipv6 = [libc::EAFNOSUPPORT, libc::EADDRNOTAVAIL, libc::EPROTONOSUPPORT];
            // WSAEAFNOSUPPORT, WSAEADDRNOTAVAIL, WSAEPROTONOSUPPORT.
            #[cfg(windows)]
            let no_ipv6 = [10047, 10049, 10043];
            assert!(no_ipv6.map(Some).contains(&code), "IPv6 probe failed for a reason that is not 'no IPv6': {e}");
            false
        }
    }
}

// Unset listen_host: the node starts on every host, and one listener answers
// both families where there is IPv6.
#[test]
fn default_node_answers_ipv6_and_ipv4() {
    let n = Node::start(config("alpha", None), 0).expect("default node did not start");
    if host_has_ipv6() {
        TcpStream::connect(("::1", n.port())).expect("default node refused an IPv6 peer");
    }
    TcpStream::connect(("127.0.0.1", n.port())).expect("default node refused an IPv4 peer");
    n.kill();
}

// listen_host reaches the listener: an IPv4 host leaves IPv6 peers refused.
#[test]
fn listen_host_ipv4_refuses_ipv6_peers() {
    let n = Node::start(config("alpha", Some("127.0.0.1")), 0).unwrap();
    TcpStream::connect(("127.0.0.1", n.port())).expect("node refused a peer on its own address");
    // Without IPv6 a ::1 dial fails whatever the node does, so it proves nothing.
    if host_has_ipv6() {
        let e = TcpStream::connect(("::1", n.port())).expect_err("an IPv4-only node took an IPv6 peer");
        assert_eq!(e.kind(), std::io::ErrorKind::ConnectionRefused, "{e}");
    }
    n.kill();
}

// kill() must wake the accept loop wherever the node is bound. It used to
// connect to 127.0.0.1, which never reaches a listener on ::1, so the port
// stayed held. Without IPv6 the explicit ::1 must fail the start instead: an
// address the caller set never falls back.
#[test]
fn kill_releases_a_port_bound_to_ipv6_loopback() {
    let started = Node::start(config("alpha", Some("::1")), 0);
    if !host_has_ipv6() {
        assert!(started.is_err(), "explicit ::1 started on a host without IPv6");
        return;
    }
    let n = started.unwrap();
    let port = n.port();
    // Let the accept loop block in incoming() (see kill_test.rs for why).
    std::thread::sleep(Duration::from_millis(500));
    n.kill();
    let mut bound = false;
    for _ in 0..50 {
        if TcpListener::bind(("::1", port)).is_ok() {
            bound = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(bound, "kill() did not release [::1]:{port}");
}
