//! Socket behavior every implementation shares (protocol.md §3.1).
//!
//! std's defaults are not the contract: `TcpListener::bind` takes one address
//! family, leaves `IPV6_V6ONLY` at the host's default (on on FreeBSD), and asks
//! for a fixed backlog of 128; `TcpStream::connect` has no deadline at all; and
//! `TCP_NODELAY` and `SO_KEEPALIVE` are whatever the kernel starts with. Each of
//! those is observable from a peer, so each is set here explicitly rather than
//! inherited. std cannot clear `IPV6_V6ONLY` before bind or choose a backlog,
//! so the listening socket is built by the platform half (libc on Unix, our own
//! Winsock FFI on Windows) and handed to std; the rest uses std where it can.

use std::ffi::c_int;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::mpsc::RecvTimeoutError;
use std::time::{Duration, Instant};

#[cfg(unix)]
mod unix;
#[cfg(unix)]
use unix as sys;
#[cfg(windows)]
mod windows;
#[cfg(windows)]
use windows as sys;

use sys::{bind_one, host_lacks_ipv6};

/// The listen backlog every implementation requests (§3.1). The kernel caps it at
/// its own maximum, so all seven end with the queue the host allows.
pub(crate) const LISTEN_BACKLOG: c_int = 65535;

/// One deadline for a whole dial, across every resolved address (§3.1).
pub(crate) const DIAL_BUDGET: Duration = Duration::from_secs(5);

/// Binds the node's listener: `listen_host` as given, or, when it is unset, `::`
/// dual-stack, falling back to `0.0.0.0` only when the host has no IPv6.
pub(crate) fn listen(listen_host: Option<&str>, port: u16) -> io::Result<TcpListener> {
    listen_with(listen_host, port, bind_one)
}

/// [`listen`] with the per-address bind supplied, so the fallback decision can be
/// tested on a host that has IPv6.
pub(crate) fn listen_with(
    listen_host: Option<&str>,
    port: u16,
    mut bind: impl FnMut(SocketAddr) -> io::Result<TcpListener>,
) -> io::Result<TcpListener> {
    // The empty string means unset in every implementation (§3.1).
    match listen_host.filter(|h| !h.is_empty()) {
        // An address the caller chose is bound as given or the start fails.
        Some(host) => bind(SocketAddr::new(listen_addr(host)?, port)),
        None => match bind(SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port)) {
            Err(e) if host_lacks_ipv6(&e) => bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port)),
            other => other,
        },
    }
}

/// Reads a listen host per §3.1: a literal IPv4 or IPv6 address, never a name,
/// refused before any socket is made. std's parser already refuses brackets,
/// zones, spaces, shorthand IPv4 (`127.1`) and leading zeros; an IPv4-mapped
/// IPv6 address is refused here.
pub(crate) fn listen_addr(host: &str) -> io::Result<IpAddr> {
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V6(a)) if a.to_ipv4_mapped().is_some() => Err(not_literal(host)),
        Ok(ip) => Ok(ip),
        Err(_) => Err(not_literal(host)),
    }
}

fn not_literal(host: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        format!("listen host {host:?} is not a literal IP address (protocol.md 3.1: a listen host is never resolved)"),
    )
}

/// Sets the per-connection options §3.1 fixes, on an accepted or a dialed socket.
pub(crate) fn tune(stream: &TcpStream) -> io::Result<()> {
    stream.set_nodelay(true)?;
    sys::clear_keepalive(stream)
}

/// How long the writer waits for a full socket to take more before it checks
/// again whether it should give up (a closed link past its flush deadline, or a
/// destroyed one). The longest a give-up can lag.
pub(crate) const WRITE_WAIT_SLICE: Duration = Duration::from_millis(100);

/// Writes all of `buf` to `stream`, never blocking for longer than
/// [`WRITE_WAIT_SLICE`] at a time, and asks `give_up` between waits: true stops
/// with `TimedOut`, possibly partway through `buf`. That is only for a link
/// being torn down. A peer that is slow but still reading is waited for as long
/// as it takes, because nothing here times a write out on its own.
///
/// The writer used to block in `write_all` and rely on another thread's
/// `shutdown` to unblock it at the deadline. Unix kernels wake a blocked send
/// that way; Windows (Wine, at least) does not, so a closed link's writer stayed
/// stuck on a peer that never read.
pub(crate) fn write_all_until(stream: &TcpStream, buf: &[u8], give_up: &mut dyn FnMut() -> bool) -> io::Result<()> {
    sys::write_all_until(stream, buf, give_up)
}

fn gave_up() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "writer gave up on a link being torn down")
}

/// Dials `host:port`: resolves it, puts the answers in the §3.1 dial order
/// ([`dial_order`]), then tries each address one at a time, all under one
/// [`DIAL_BUDGET`]. The returned stream is already [`tune`]d.
pub(crate) fn dial(host: &str, port: u16) -> io::Result<TcpStream> {
    dial_via(host, port, system_resolve)
}

/// [`dial`] with the resolver supplied, so a resolver that hangs can be tested.
pub(crate) fn dial_via(host: &str, port: u16, resolve: Resolver) -> io::Result<TcpStream> {
    let stream = dial_resolving(host, port, resolve, TcpStream::connect_timeout)?;
    tune(&stream)?;
    Ok(stream)
}

/// [`dial_via`] with the per-address connector supplied too, so the order the
/// dial tries a resolver's answers in can be tested.
pub(crate) fn dial_resolving(
    host: &str,
    port: u16,
    resolve: Resolver,
    connect: impl FnMut(&SocketAddr, Duration) -> io::Result<TcpStream>,
) -> io::Result<TcpStream> {
    let start = Instant::now();
    let addrs = dial_order(resolve_within(host, port, DIAL_BUDGET, resolve)?);
    let budget = DIAL_BUDGET.saturating_sub(start.elapsed());
    dial_with(&addrs, budget, Instant::now, connect)
}

/// The §3.1 dial order, computed from the set alone: duplicates removed, IPv6
/// first, then IPv4, each group ascending by address bytes. The resolver's own
/// order is not used (it follows host policy, and not every runtime can obtain
/// it), so every port dials alike. Addresses differing only in IPv6 scope keep
/// their relative order (a stable sort).
pub(crate) fn dial_order(addrs: Vec<SocketAddr>) -> Vec<SocketAddr> {
    let mut out: Vec<SocketAddr> = Vec::with_capacity(addrs.len());
    for a in addrs {
        if !out.contains(&a) {
            out.push(a);
        }
    }
    out.sort_by_key(|a| match a.ip() {
        IpAddr::V6(ip) => (false, ip.octets()),
        IpAddr::V4(ip) => (true, ip.to_ipv6_mapped().octets()),
    });
    out
}

/// A name resolver: `host`'s addresses, with `port`, as the resolver gave them.
pub(crate) type Resolver = fn(&str, u16) -> io::Result<Vec<SocketAddr>>;

/// The system resolver: std's blocking getaddrinfo, which has no timeout.
fn system_resolve(host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
    Ok((host, port).to_socket_addrs()?.collect())
}

/// Resolves `host` for a dial, giving up with `TimedOut` once `budget` passes.
///
/// A literal address is that one address and never reaches `resolve` (D29). A
/// name is looked up by `resolve` on a thread of its own, because getaddrinfo
/// cannot be interrupted: the dial waits for the answer only as long as the
/// budget allows, and a lookup that outlives it is abandoned. Its thread finishes
/// whenever the resolver finally answers (or never, if it never does), and its
/// result goes nowhere. `resolve` is a seam for the suite.
pub(crate) fn resolve_within(
    host: &str,
    port: u16,
    budget: Duration,
    resolve: Resolver,
) -> io::Result<Vec<SocketAddr>> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    let name = host.to_owned();
    std::thread::Builder::new().name("bonemesh-resolve".into()).spawn(move || {
        // The dial may have given up and dropped the receiver; nothing to tell.
        let _ = tx.send(resolve(&name, port));
    })?;
    match rx.recv_timeout(budget) {
        Ok(result) => result,
        Err(RecvTimeoutError::Timeout) => {
            Err(io::Error::new(io::ErrorKind::TimedOut, format!("dial deadline passed resolving {host}")))
        }
        Err(RecvTimeoutError::Disconnected) => {
            Err(io::Error::new(io::ErrorKind::Other, format!("resolving {host}: the lookup thread died")))
        }
    }
}

/// The address loop of [`dial`], with the clock and the per-address connector
/// supplied so the sequencing and the shared deadline can be tested exactly.
///
/// Each attempt gets everything that remains of `budget`, not a share of it, and
/// no address is tried once the budget is spent.
pub(crate) fn dial_with(
    addrs: &[SocketAddr],
    budget: Duration,
    now: impl Fn() -> Instant,
    mut connect: impl FnMut(&SocketAddr, Duration) -> io::Result<TcpStream>,
) -> io::Result<TcpStream> {
    let deadline = now() + budget;
    let mut last = None;
    for addr in addrs {
        let remaining = deadline.saturating_duration_since(now());
        if remaining.is_zero() {
            // connect_timeout refuses a zero duration; the budget is simply gone.
            return Err(io::Error::new(io::ErrorKind::TimedOut, "dial deadline passed"));
        }
        match connect(addr, remaining) {
            Ok(stream) => return Ok(stream),
            Err(e) => last = Some(e),
        }
    }
    Err(last.unwrap_or_else(|| io::Error::new(io::ErrorKind::AddrNotAvailable, "host resolved to no address")))
}

/// The address `kill()` connects to so the blocked accept loop wakes: the bound
/// address itself, or 127.0.0.1 for either wildcard. A `::` listener here always
/// has `IPV6_V6ONLY` cleared, so IPv4 loopback reaches it as a v4-mapped peer.
/// A fixed 127.0.0.1 never reaches a listener bound to `::1`.
pub(crate) fn wake_addr(bound: SocketAddr) -> SocketAddr {
    let ip = if bound.ip().is_unspecified() { IpAddr::V4(Ipv4Addr::LOCALHOST) } else { bound.ip() };
    SocketAddr::new(ip, bound.port())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};

    // The constants the tests need, spelled out per platform here rather than
    // taken from the code under test, so a wrong value there cannot agree with
    // itself.
    #[cfg(unix)]
    pub(crate) mod k {
        pub(crate) use libc::{
            EACCES, EADDRINUSE, EADDRNOTAVAIL, EAFNOSUPPORT, ECONNREFUSED, EPROTONOSUPPORT, ETIMEDOUT, IPPROTO_IPV6,
            IPPROTO_TCP, IPV6_V6ONLY, SOL_SOCKET, SO_KEEPALIVE, SO_RCVBUF, SO_REUSEADDR, SO_SNDBUF, TCP_NODELAY,
        };
    }
    #[cfg(windows)]
    pub(crate) mod k {
        pub(crate) const SOL_SOCKET: i32 = 0xffff;
        pub(crate) const SO_REUSEADDR: i32 = 4;
        pub(crate) const SO_KEEPALIVE: i32 = 8;
        pub(crate) const SO_SNDBUF: i32 = 0x1001;
        pub(crate) const SO_RCVBUF: i32 = 0x1002;
        pub(crate) const IPPROTO_TCP: i32 = 6;
        pub(crate) const TCP_NODELAY: i32 = 1;
        pub(crate) const IPPROTO_IPV6: i32 = 41;
        pub(crate) const IPV6_V6ONLY: i32 = 27;
        pub(crate) const EAFNOSUPPORT: i32 = 10047;
        pub(crate) const EADDRNOTAVAIL: i32 = 10049;
        pub(crate) const EPROTONOSUPPORT: i32 = 10043;
        pub(crate) const EADDRINUSE: i32 = 10048;
        pub(crate) const EACCES: i32 = 10013;
        pub(crate) const ECONNREFUSED: i32 = 10061;
        pub(crate) const ETIMEDOUT: i32 = 10060;
    }

    // getsockopt called directly, with the level and name given at each call
    // site. Nonzero means on: BSDs return the option's flag bit (SO_REUSEADDR
    // reads back as 4 on FreeBSD), not 1.
    #[cfg(unix)]
    pub(crate) fn opt_on(s: &impl std::os::fd::AsRawFd, level: c_int, name: c_int) -> bool {
        let mut v: c_int = 0;
        let mut len = std::mem::size_of::<c_int>() as libc::socklen_t;
        // SAFETY: getsockopt writes at most `len` bytes to the pointer, which is
        // `v`, a c_int alive for the call, and updates `len`, also alive.
        let r = unsafe { libc::getsockopt(s.as_raw_fd(), level, name, &mut v as *mut c_int as *mut _, &mut len) };
        assert_eq!(r, 0, "getsockopt({level}, {name}): {}", io::Error::last_os_error());
        v != 0
    }

    // As above. Winsock may write fewer bytes than asked (TCP_NODELAY has been
    // read back as a one-byte BOOLEAN), so `v` starts at zero.
    #[cfg(windows)]
    pub(crate) fn opt_on(s: &impl std::os::windows::io::AsRawSocket, level: c_int, name: c_int) -> bool {
        let mut v: c_int = 0;
        let mut len = std::mem::size_of::<c_int>() as c_int;
        // SAFETY: getsockopt writes at most `len` bytes to the pointer, which is
        // `v`, a c_int alive for the call, and updates `len`, also alive.
        let r = unsafe {
            sys::getsockopt(s.as_raw_socket() as usize, level, name, &mut v as *mut c_int as *mut _, &mut len)
        };
        assert_eq!(r, 0, "getsockopt({level}, {name}): {}", io::Error::last_os_error());
        v != 0
    }

    // setsockopt called directly, for a test to put a socket in the state the
    // code under test must change, or to pin a socket's buffers small.
    #[cfg(unix)]
    pub(crate) fn set_opt(s: &impl std::os::fd::AsRawFd, level: c_int, name: c_int, value: c_int) {
        // SAFETY: setsockopt reads `len` bytes from `value`, alive for the call.
        let r = unsafe {
            libc::setsockopt(
                s.as_raw_fd(),
                level,
                name,
                &value as *const c_int as *const _,
                std::mem::size_of::<c_int>() as libc::socklen_t,
            )
        };
        assert_eq!(r, 0, "setsockopt({level}, {name}): {}", io::Error::last_os_error());
    }

    #[cfg(windows)]
    pub(crate) fn set_opt(s: &impl std::os::windows::io::AsRawSocket, level: c_int, name: c_int, value: c_int) {
        // SAFETY: setsockopt reads `len` bytes from `value`, alive for the call.
        let r = unsafe {
            sys::setsockopt(
                s.as_raw_socket() as usize,
                level,
                name,
                &value as *const c_int as *const _,
                std::mem::size_of::<c_int>() as c_int,
            )
        };
        assert_eq!(r, 0, "setsockopt({level}, {name}): {}", io::Error::last_os_error());
    }

    fn os_err(code: i32) -> io::Error {
        io::Error::from_raw_os_error(code)
    }

    // A real listener on IPv4 loopback, standing in for whatever the seam's bind
    // "succeeded" with; the tests below assert which addresses were asked for.
    fn any_listener() -> io::Result<TcpListener> {
        TcpListener::bind("127.0.0.1:0")
    }

    fn pair() -> (TcpStream, TcpStream) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let c = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let (s, _) = l.accept().unwrap();
        (c, s)
    }

    // Whether this host has IPv6, asked of the kernel directly rather than of the
    // code under test: an IPv6 socket bound to ::1. Without IPv6 the error must be
    // one §3.1 names, or the probe itself is broken and the test says so instead
    // of quietly taking the no-IPv6 branch.
    fn host_has_ipv6() -> bool {
        match TcpListener::bind((Ipv6Addr::LOCALHOST, 0)) {
            Ok(_) => true,
            Err(e) => {
                assert!(host_lacks_ipv6(&e), "IPv6 probe failed for a reason that is not 'no IPv6': {e}");
                false
            }
        }
    }

    // The default listener. With IPv6: `::`, IPV6_V6ONLY read back as 0 (FreeBSD's
    // default is 1, so this fails there unless it is cleared), SO_REUSEADDR read
    // back as 1, and one socket takes both families (the second oracle for
    // v6only). Without IPv6 (this FreeBSD jail: socket(AF_INET6) is
    // EPROTONOSUPPORT) the real fallback runs: 0.0.0.0, still SO_REUSEADDR, still
    // answering IPv4. Each branch proves only its own half; the reaper guest has
    // IPv6 and carries the first.
    #[test]
    fn default_listener_is_dual_stack_with_reuseaddr() {
        let l = listen(None, 0).unwrap();
        let addr = l.local_addr().unwrap();
        assert!(opt_on(&l, k::SOL_SOCKET, k::SO_REUSEADDR), "SO_REUSEADDR is off on the default listener");
        if host_has_ipv6() {
            assert_eq!(addr.ip(), IpAddr::V6(Ipv6Addr::UNSPECIFIED), "default did not bind ::");
            assert!(!opt_on(&l, k::IPPROTO_IPV6, k::IPV6_V6ONLY), "IPV6_V6ONLY is set on the default listener");
            TcpStream::connect(("::1", addr.port())).expect("IPv6 peer refused by the default listener");
        } else {
            assert_eq!(addr.ip(), IpAddr::V4(Ipv4Addr::UNSPECIFIED), "no-IPv6 fallback did not bind 0.0.0.0");
        }
        TcpStream::connect(("127.0.0.1", addr.port())).expect("IPv4 peer refused by the default listener");
    }

    // An explicit IPv4 host binds exactly that, and (with IPv6, where the refusal
    // means something) an IPv6 dial to the port is refused.
    #[test]
    fn explicit_ipv4_host_binds_ipv4_only() {
        let l = listen(Some("127.0.0.1"), 0).unwrap();
        let addr = l.local_addr().unwrap();
        assert_eq!(addr.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert!(opt_on(&l, k::SOL_SOCKET, k::SO_REUSEADDR), "SO_REUSEADDR is off on an explicit listener");
        if host_has_ipv6() {
            let e = TcpStream::connect(("::1", addr.port())).expect_err("an IPv4-only listener took an IPv6 peer");
            assert_eq!(e.kind(), io::ErrorKind::ConnectionRefused, "{e}");
        }
    }

    // An explicit IPv6 host on a host without IPv6 fails the start for real; it
    // does not fall back. (With IPv6 it simply binds, which the node-level kill
    // test in tests/socket_test.rs uses.)
    #[test]
    fn explicit_ipv6_host_without_ipv6_fails_rather_than_falls_back() {
        let r = listen(Some("::1"), 0);
        if host_has_ipv6() {
            assert_eq!(r.unwrap().local_addr().unwrap().ip(), IpAddr::V6(Ipv6Addr::LOCALHOST));
        } else {
            let e = r.expect_err("explicit ::1 started on a host without IPv6");
            assert!(host_lacks_ipv6(&e), "{e}");
        }
    }

    // Unset host, `::` fails for want of IPv6: the node binds 0.0.0.0, and only
    // for the three errors §3.1 names.
    #[test]
    fn unset_host_falls_back_to_ipv4_only_without_ipv6() {
        for code in [k::EAFNOSUPPORT, k::EADDRNOTAVAIL, k::EPROTONOSUPPORT] {
            let asked = RefCell::new(Vec::new());
            let r = listen_with(None, 7000, |a| {
                asked.borrow_mut().push(a);
                if a.is_ipv6() {
                    Err(os_err(code))
                } else {
                    any_listener()
                }
            });
            assert!(r.is_ok(), "errno {code}: no fallback: {r:?}");
            assert_eq!(
                *asked.borrow(),
                vec!["[::]:7000".parse::<SocketAddr>().unwrap(), "0.0.0.0:7000".parse().unwrap()],
                "errno {code}"
            );
        }
    }

    // Any other failure binding `::` is the start failing, not a cue to bind a
    // different address.
    #[test]
    fn unset_host_does_not_fall_back_on_other_errors() {
        for code in [k::EADDRINUSE, k::EACCES] {
            let asked = Cell::new(0);
            let r = listen_with(None, 7000, |_| {
                asked.set(asked.get() + 1);
                Err(os_err(code))
            });
            assert_eq!(r.unwrap_err().raw_os_error(), Some(code));
            assert_eq!(asked.get(), 1, "errno {code}: tried a second address");
        }
    }

    // An address the caller set never falls back, even for the no-IPv6 errors.
    #[test]
    fn explicit_host_never_falls_back() {
        for code in [k::EAFNOSUPPORT, k::EADDRNOTAVAIL, k::EPROTONOSUPPORT] {
            let asked = RefCell::new(Vec::new());
            let r = listen_with(Some("::"), 7000, |a| {
                asked.borrow_mut().push(a);
                Err(os_err(code))
            });
            assert_eq!(r.unwrap_err().raw_os_error(), Some(code));
            assert_eq!(*asked.borrow(), vec!["[::]:7000".parse::<SocketAddr>().unwrap()], "errno {code}");
        }
    }

    // The dial order (§3.1) depends only on the set the resolver gave: duplicates
    // removed, IPv6 first, then IPv4, each ascending by address bytes, so
    // 192.0.2.2 comes before 192.0.2.10 where a text sort would not. The same set
    // is in every port's suite, written out rather than shared.
    fn unsorted_resolver(_: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
        let set = ["192.0.2.2", "2001:db8::2", "192.0.2.10", "2001:db8::1", "192.0.2.2", "10.0.0.1", "2001:db8::1", "::1"];
        Ok(set.iter().map(|s| SocketAddr::new(s.parse().unwrap(), port)).collect())
    }

    #[test]
    fn dial_tries_the_spec_order() {
        let tried = RefCell::new(Vec::new());
        let r = dial_resolving("peer.test", 7, unsorted_resolver, |a, _| {
            tried.borrow_mut().push(a.ip().to_string());
            Err(os_err(k::ECONNREFUSED))
        });
        assert!(r.is_err());
        assert_eq!(*tried.borrow(), ["::1", "2001:db8::1", "2001:db8::2", "10.0.0.1", "192.0.2.2", "192.0.2.10"]);
    }

    // Listen host (§3.1): a literal IP address, never a name, refused before any
    // socket is made; the empty string means unset. The same vectors are in every
    // port's suite, written out rather than shared.
    const LISTEN_HOSTS_ACCEPTED: &[&str] = &["127.0.0.1", "0.0.0.0", "::", "::1", "2001:DB8::1", "1:2:3:4:5:6:1.2.3.4"];
    const LISTEN_HOSTS_REFUSED: &[&str] = &[
        "localhost",
        "peer.example",
        "127.1",
        "01.2.3.4",
        "1.2.3.256",
        "1.2.3.4.5",
        "[::1]",
        "fe80::1%1",
        "::ffff:127.0.0.1",
        " 127.0.0.1",
        "127.0.0.1 ",
    ];

    #[test]
    fn listen_host_is_a_literal_address() {
        for h in LISTEN_HOSTS_ACCEPTED {
            assert!(listen_addr(h).is_ok(), "listen host {h:?} refused");
        }
        for h in LISTEN_HOSTS_REFUSED {
            assert!(listen_addr(h).is_err(), "listen host {h:?} accepted, want refused");
        }
    }

    #[test]
    fn listen_host_refused_before_any_socket() {
        for h in LISTEN_HOSTS_REFUSED {
            let bound = Cell::new(false);
            let r = listen_with(Some(h), 7000, |_| {
                bound.set(true);
                Err(os_err(k::EADDRINUSE))
            });
            assert!(!bound.get(), "listen host {h:?}: a bind was attempted, want a refusal before any socket");
            let e = r.unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::InvalidInput, "listen host {h:?}: {e}");
            assert!(e.to_string().contains("not a literal IP address"), "listen host {h:?}: {e}");
        }
    }

    #[test]
    fn empty_listen_host_is_unset() {
        let asked = RefCell::new(Vec::new());
        let _ = listen_with(Some(""), 7000, |a| {
            asked.borrow_mut().push(a);
            Err(os_err(k::EADDRINUSE))
        });
        assert_eq!(*asked.borrow(), vec!["[::]:7000".parse::<SocketAddr>().unwrap()]);
    }

    // Both options are set, not inherited: the socket starts with the opposite of
    // each so leaving either call out shows.
    #[test]
    fn tune_sets_nodelay_and_clears_keepalive() {
        let (c, _s) = pair();
        c.set_nodelay(false).unwrap();
        set_opt(&c, k::SOL_SOCKET, k::SO_KEEPALIVE, 1);
        assert!(!opt_on(&c, k::IPPROTO_TCP, k::TCP_NODELAY) && opt_on(&c, k::SOL_SOCKET, k::SO_KEEPALIVE));
        tune(&c).unwrap();
        assert!(opt_on(&c, k::IPPROTO_TCP, k::TCP_NODELAY), "TCP_NODELAY is off after tune");
        assert!(!opt_on(&c, k::SOL_SOCKET, k::SO_KEEPALIVE), "SO_KEEPALIVE is on after tune");
    }

    // A fake clock the fake connector advances, so the budgets are exact.
    struct Clock {
        t0: Instant,
        elapsed: Cell<Duration>,
    }
    impl Clock {
        fn new() -> Clock {
            Clock { t0: Instant::now(), elapsed: Cell::new(Duration::ZERO) }
        }
        fn now(&self) -> Instant {
            self.t0 + self.elapsed.get()
        }
        fn spend(&self, d: Duration) {
            self.elapsed.set(self.elapsed.get() + d);
        }
    }

    fn addrs() -> Vec<SocketAddr> {
        vec!["[2001:db8::1]:1".parse().unwrap(), "192.0.2.1:1".parse().unwrap(), "192.0.2.2:1".parse().unwrap()]
    }

    // In the order given, one at a time, stopping at the first that connects; the
    // first attempt may use the whole budget (not a share), the next whatever the
    // first left.
    #[test]
    fn dial_is_sequential_under_one_deadline() {
        let clock = Clock::new();
        let calls = RefCell::new(Vec::new());
        let (stream, _peer) = pair();
        let mut stream = Some(stream);
        let r = dial_with(
            &addrs(),
            DIAL_BUDGET,
            || clock.now(),
            |a, budget| {
                calls.borrow_mut().push((*a, budget));
                clock.spend(Duration::from_secs(2));
                if calls.borrow().len() == 1 {
                    Err(os_err(k::ECONNREFUSED))
                } else {
                    Ok(stream.take().unwrap())
                }
            },
        );
        assert!(r.is_ok(), "{r:?}");
        let a = addrs();
        assert_eq!(*calls.borrow(), vec![(a[0], Duration::from_secs(5)), (a[1], Duration::from_secs(3))]);
    }

    // Once the deadline is spent no further address is tried, and the error says
    // it timed out.
    #[test]
    fn dial_stops_when_the_deadline_is_spent() {
        let clock = Clock::new();
        let calls = Cell::new(0);
        let r = dial_with(
            &addrs(),
            DIAL_BUDGET,
            || clock.now(),
            |_, budget| {
                calls.set(calls.get() + 1);
                clock.spend(budget);
                Err(os_err(k::ETIMEDOUT))
            },
        );
        assert_eq!(calls.get(), 1, "an address was tried after the deadline");
        assert_eq!(r.unwrap_err().kind(), io::ErrorKind::TimedOut);
    }

    // Every address refused inside the budget: each was tried, and the caller
    // gets the last real error rather than a made-up one.
    #[test]
    fn dial_reports_the_last_error_when_every_address_fails() {
        let clock = Clock::new();
        let calls = Cell::new(0);
        let r = dial_with(
            &addrs(),
            DIAL_BUDGET,
            || clock.now(),
            |_, _| {
                calls.set(calls.get() + 1);
                clock.spend(Duration::from_millis(10));
                Err(os_err(k::ECONNREFUSED))
            },
        );
        assert_eq!(calls.get(), 3);
        assert_eq!(r.unwrap_err().raw_os_error(), Some(k::ECONNREFUSED));
    }

    // A real dial comes back tuned.
    #[test]
    fn dial_returns_a_tuned_stream() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let s = dial("127.0.0.1", l.local_addr().unwrap().port()).unwrap();
        assert!(opt_on(&s, k::IPPROTO_TCP, k::TCP_NODELAY), "dialed socket has TCP_NODELAY off");
        assert!(!opt_on(&s, k::SOL_SOCKET, k::SO_KEEPALIVE), "dialed socket has SO_KEEPALIVE on");
    }

    // A resolver that never answers: the dial's one deadline covers resolution,
    // so the lookup is abandoned at the budget and the dial fails TimedOut, not
    // whenever (if ever) getaddrinfo returns. Real time, at the real budget:
    // the spec's 5 s, within 10 %.
    #[test]
    fn a_resolver_that_never_answers_ends_the_dial_at_its_deadline() {
        fn never(_: &str, _: u16) -> io::Result<Vec<SocketAddr>> {
            loop {
                std::thread::park();
            }
        }
        // The dial runs on a thread the test waits on with its own bound, so a
        // dial that does hang fails here with a message instead of hanging the
        // suite.
        let spec = Duration::from_secs(5);
        let (tx, rx) = std::sync::mpsc::channel();
        let start = Instant::now();
        std::thread::spawn(move || {
            let _ = tx.send(dial_via("peer.test", 7000, never));
        });
        let r = rx.recv_timeout(spec * 2).expect("a resolver that never answers held the dial past 10 s");
        let took = start.elapsed();
        assert_eq!(r.unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert!(took >= spec * 9 / 10 && took <= spec * 11 / 10, "the dial ended after {took:?}, not at 5 s");
    }

    // A resolver that answers inside the budget is used, and a literal address
    // is that address without a lookup.
    #[test]
    fn resolve_within_returns_the_resolvers_answer_and_skips_it_for_a_literal() {
        fn one(host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
            assert_eq!(host, "peer.test", "a literal reached the resolver");
            Ok(vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)), port)])
        }
        assert_eq!(resolve_within("peer.test", 9, DIAL_BUDGET, one).unwrap(), vec!["192.0.2.7:9".parse().unwrap()]);
        let literal = resolve_within("2001:db8::5", 9, DIAL_BUDGET, one).unwrap();
        assert_eq!(literal, vec!["[2001:db8::5]:9".parse().unwrap()]);
    }

    #[test]
    fn wake_addr_reaches_the_bound_address() {
        let w = |s: &str| wake_addr(s.parse().unwrap()).to_string();
        assert_eq!(w("[::]:9"), "127.0.0.1:9");
        assert_eq!(w("0.0.0.0:9"), "127.0.0.1:9");
        assert_eq!(w("[::1]:9"), "[::1]:9");
        assert_eq!(w("10.0.0.5:9"), "10.0.0.5:9");
    }
}
