//! The Unix half of sockets.rs: the listening socket built with libc, because
//! std cannot clear `IPV6_V6ONLY` before bind or choose a backlog.

use std::io;
use std::mem;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

use libc::{c_int, c_void, socklen_t};

// The three errors §3.1 names as "this host has no IPv6": no IPv6 socket family
// at all (EAFNOSUPPORT), no IPv6 address to bind `::` to (EADDRNOTAVAIL), or no
// TCP over IPv6 (EPROTONOSUPPORT, what socket(AF_INET6) returns in a FreeBSD
// jail without ip6). Anything else (the port is taken, a
// permission error) is a real failure and must not be papered over by binding a
// different address than the default.
pub(super) fn host_lacks_ipv6(e: &io::Error) -> bool {
    matches!(e.raw_os_error(), Some(libc::EAFNOSUPPORT) | Some(libc::EADDRNOTAVAIL) | Some(libc::EPROTONOSUPPORT))
}

// -1 from a libc call is an error whose cause is in errno.
fn cvt(r: c_int) -> io::Result<c_int> {
    if r == -1 {
        Err(io::Error::last_os_error())
    } else {
        Ok(r)
    }
}

fn set_int_opt(fd: RawFd, level: c_int, name: c_int, value: c_int) -> io::Result<()> {
    // SAFETY: setsockopt reads exactly `len` bytes from the pointer, which points
    // at `value`, a c_int alive for the whole call, and `len` is its size. A bad
    // fd or option is reported through errno, not undefined behavior.
    let r = unsafe {
        libc::setsockopt(fd, level, name, &value as *const c_int as *const c_void, mem::size_of::<c_int>() as socklen_t)
    };
    cvt(r).map(drop)
}

// The socket address in the kernel's layout, and its length.
fn sockaddr(addr: SocketAddr) -> (libc::sockaddr_storage, socklen_t) {
    // SAFETY: sockaddr_storage, sockaddr_in and sockaddr_in6 are plain C structs
    // of integers and byte arrays, for which all-zero bytes is a valid value
    // (and the value the kernel expects in every field not set below).
    let mut storage: libc::sockaddr_storage = unsafe { mem::zeroed() };
    let len = match addr {
        SocketAddr::V4(a) => {
            // SAFETY: all-zero is a valid sockaddr_in, as above.
            let mut sin: libc::sockaddr_in = unsafe { mem::zeroed() };
            sin.sin_family = libc::AF_INET as libc::sa_family_t;
            sin.sin_port = a.port().to_be();
            sin.sin_addr = libc::in_addr { s_addr: u32::from_ne_bytes(a.ip().octets()) };
            #[cfg(any(
                target_os = "freebsd",
                target_os = "dragonfly",
                target_os = "netbsd",
                target_os = "openbsd",
                target_vendor = "apple"
            ))]
            {
                sin.sin_len = mem::size_of::<libc::sockaddr_in>() as u8;
            }
            // SAFETY: sockaddr_storage is defined to be large enough and aligned
            // for every socket address type, so a sockaddr_in fits at its start.
            unsafe { (&mut storage as *mut libc::sockaddr_storage as *mut libc::sockaddr_in).write(sin) };
            mem::size_of::<libc::sockaddr_in>()
        }
        SocketAddr::V6(a) => {
            // SAFETY: all-zero is a valid sockaddr_in6, as above.
            let mut sin6: libc::sockaddr_in6 = unsafe { mem::zeroed() };
            sin6.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            sin6.sin6_port = a.port().to_be();
            sin6.sin6_flowinfo = a.flowinfo();
            sin6.sin6_addr = libc::in6_addr { s6_addr: a.ip().octets() };
            sin6.sin6_scope_id = a.scope_id();
            #[cfg(any(
                target_os = "freebsd",
                target_os = "dragonfly",
                target_os = "netbsd",
                target_os = "openbsd",
                target_vendor = "apple"
            ))]
            {
                sin6.sin6_len = mem::size_of::<libc::sockaddr_in6>() as u8;
            }
            // SAFETY: as above; sockaddr_storage holds a sockaddr_in6.
            unsafe { (&mut storage as *mut libc::sockaddr_storage as *mut libc::sockaddr_in6).write(sin6) };
            mem::size_of::<libc::sockaddr_in6>()
        }
    };
    (storage, len as socklen_t)
}

// A new TCP socket for `domain`, close-on-exec as std's own are, owned so that
// every early return below closes it.
fn tcp_socket(domain: c_int) -> io::Result<OwnedFd> {
    #[cfg(any(
        target_os = "linux",
        target_os = "android",
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "illumos",
        target_os = "solaris"
    ))]
    let fd = {
        // SAFETY: socket takes only integers and returns a new descriptor or -1.
        cvt(unsafe { libc::socket(domain, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, libc::IPPROTO_TCP) })?
    };
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "illumos",
        target_os = "solaris"
    )))]
    let fd = {
        // SAFETY: as above; this platform has no SOCK_CLOEXEC, so it is set next.
        cvt(unsafe { libc::socket(domain, libc::SOCK_STREAM, libc::IPPROTO_TCP) })?
    };
    // SAFETY: fd was just returned by socket(), is open, and nothing else owns
    // it, so OwnedFd may take sole ownership and close it on drop.
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "illumos",
        target_os = "solaris"
    )))]
    {
        // SAFETY: fcntl on a descriptor we own, with integer arguments only.
        cvt(unsafe { libc::fcntl(owned.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) })?;
    }
    Ok(owned)
}

// One listening socket on one address: SO_REUSEADDR before bind, IPV6_V6ONLY
// cleared on an IPv6 socket, and the §3.1 backlog.
pub(super) fn bind_one(addr: SocketAddr) -> io::Result<TcpListener> {
    let domain = if addr.is_ipv6() { libc::AF_INET6 } else { libc::AF_INET };
    let fd = tcp_socket(domain)?;
    let raw = fd.as_raw_fd();
    set_int_opt(raw, libc::SOL_SOCKET, libc::SO_REUSEADDR, 1)?;
    if addr.is_ipv6() {
        set_int_opt(raw, libc::IPPROTO_IPV6, libc::IPV6_V6ONLY, 0)?;
    }
    let (storage, len) = sockaddr(addr);
    // SAFETY: the pointer is to `storage`, alive for the call, holding a socket
    // address of `len` bytes for this socket's family (built by sockaddr()).
    cvt(unsafe { libc::bind(raw, &storage as *const libc::sockaddr_storage as *const libc::sockaddr, len) })?;
    // SAFETY: integer arguments only, on a descriptor we own.
    cvt(unsafe { libc::listen(raw, super::LISTEN_BACKLOG) })?;
    // A bound, listening TCP socket is exactly what TcpListener wraps; the safe
    // From<OwnedFd> conversion transfers ownership.
    Ok(TcpListener::from(fd))
}

pub(super) fn clear_keepalive(stream: &TcpStream) -> io::Result<()> {
    set_int_opt(stream.as_raw_fd(), libc::SOL_SOCKET, libc::SO_KEEPALIVE, 0)
}

// MSG_NOSIGNAL where the platform has it, as std's own writes use: a peer that
// has gone must surface as EPIPE, not as a SIGPIPE to the whole process.
// MSG_DONTWAIT makes this one send non-blocking without touching the socket's
// mode, which the reader shares (try_clone dups the same file description).
#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "freebsd",
    target_os = "dragonfly",
    target_os = "netbsd",
    target_os = "openbsd"
))]
const SEND_FLAGS: c_int = libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL;
#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "freebsd",
    target_os = "dragonfly",
    target_os = "netbsd",
    target_os = "openbsd"
)))]
const SEND_FLAGS: c_int = libc::MSG_DONTWAIT;

// Non-blocking sends, and poll(POLLOUT) for at most one slice whenever the
// socket is full. A send takes as much as fits and says how much that was, so
// a frame is never cut or repeated on a link that stays up.
pub(super) fn write_all_until(stream: &TcpStream, mut buf: &[u8], give_up: &mut dyn FnMut() -> bool) -> io::Result<()> {
    let fd = stream.as_raw_fd();
    let slice_ms = super::WRITE_WAIT_SLICE.as_millis() as c_int;
    while !buf.is_empty() {
        // SAFETY: send reads at most buf.len() bytes from buf, which is borrowed
        // and alive for the call.
        let n = unsafe { libc::send(fd, buf.as_ptr() as *const c_void, buf.len(), SEND_FLAGS) };
        if n > 0 {
            buf = &buf[n as usize..];
            continue;
        }
        if n == 0 {
            return Err(io::Error::from(io::ErrorKind::WriteZero));
        }
        let e = io::Error::last_os_error();
        match e.kind() {
            io::ErrorKind::Interrupted => continue,
            io::ErrorKind::WouldBlock => {}
            _ => return Err(e),
        }
        // Full: wait for room one slice at a time, asking between slices.
        loop {
            if give_up() {
                return Err(super::gave_up());
            }
            let mut p = libc::pollfd { fd, events: libc::POLLOUT, revents: 0 };
            // SAFETY: poll reads and writes exactly one pollfd, `p`, alive for
            // the call.
            let r = unsafe { libc::poll(&mut p, 1, slice_ms) };
            if r > 0 {
                break; // writable, or an error or hangup the next send reports
            }
            if r < 0 {
                let e = io::Error::last_os_error();
                if e.kind() != io::ErrorKind::Interrupted {
                    return Err(e);
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // The kernel-layout address, checked byte by byte against values written
    // out here: every test that binds uses port 0, where a wrong byte order would
    // not show, and this host has no IPv6 to exercise the sockaddr_in6 half.
    #[test]
    fn sockaddr_is_laid_out_as_the_kernel_expects() {
        let (st, len) = sockaddr("10.1.2.3:8080".parse().unwrap());
        assert_eq!(len as usize, mem::size_of::<libc::sockaddr_in>());
        // SAFETY: sockaddr() wrote a sockaddr_in at the start of `st`, which is
        // large enough and aligned for one.
        let sin = unsafe { *(&st as *const libc::sockaddr_storage as *const libc::sockaddr_in) };
        assert_eq!(sin.sin_family as c_int, libc::AF_INET);
        assert_eq!(sin.sin_port.to_ne_bytes(), [0x1f, 0x90], "port not in network byte order");
        assert_eq!(sin.sin_addr.s_addr.to_ne_bytes(), [10, 1, 2, 3]);

        let (st, len) = sockaddr("[2001:db8::7%3]:8080".parse().unwrap());
        assert_eq!(len as usize, mem::size_of::<libc::sockaddr_in6>());
        // SAFETY: as above, for the sockaddr_in6 sockaddr() wrote.
        let sin6 = unsafe { *(&st as *const libc::sockaddr_storage as *const libc::sockaddr_in6) };
        assert_eq!(sin6.sin6_family as c_int, libc::AF_INET6);
        assert_eq!(sin6.sin6_port.to_ne_bytes(), [0x1f, 0x90], "port not in network byte order");
        assert_eq!(sin6.sin6_addr.s6_addr, [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7]);
        assert_eq!(sin6.sin6_scope_id, 3);
    }
}
