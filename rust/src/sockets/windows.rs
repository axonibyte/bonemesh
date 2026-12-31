//! The Windows half of sockets.rs: the listening socket built with Winsock,
//! because std cannot clear `IPV6_V6ONLY` before bind or choose a backlog.
//!
//! A minimal FFI of our own, as getrandom does for bcrypt, so no crate is added.
//! Constants and signatures are Winsock's own: the values match std's generated
//! bindings (library/std/src/sys/pal/windows/c/windows_sys.rs) where std has
//! them, and the SDK headers where it does not (SO_REUSEADDR in ws2def.h,
//! SOMAXCONN_HINT in winsock2.h).

use std::ffi::{c_char, c_int, c_void};
use std::io;
use std::mem;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::windows::io::{AsRawSocket, FromRawSocket, OwnedSocket, RawSocket};

type Socket = usize; // SOCKET (UINT_PTR)

const INVALID_SOCKET: Socket = !0;
const SOCKET_ERROR: c_int = -1;
const AF_INET: c_int = 2;
const AF_INET6: c_int = 23;
const SOCK_STREAM: c_int = 1;
const IPPROTO_TCP: c_int = 6;
const SOL_SOCKET: c_int = 0xffff;
const SO_REUSEADDR: c_int = 0x0004;
const SO_KEEPALIVE: c_int = 0x0008;
const IPPROTO_IPV6: c_int = 41;
const IPV6_V6ONLY: c_int = 27;
const WSA_FLAG_OVERLAPPED: u32 = 0x01;
const WSA_FLAG_NO_HANDLE_INHERIT: u32 = 0x80;
const WSAEAFNOSUPPORT: i32 = 10047;
const WSAEADDRNOTAVAIL: i32 = 10049;
const WSAEPROTONOSUPPORT: i32 = 10043;
const WSAEPROTOTYPE: i32 = 10041;
const WSAEINVAL: i32 = 10022;
const HANDLE_FLAG_INHERIT: u32 = 0x01;

// SOMAXCONN_HINT(N) is -N: "the backlog value will be N, adjusted to be within
// the range (200, 65535)" (listen, winsock2.h). A plain 65535 is instead
// "limited (silently) to a reasonable value" by the provider, so the hint is
// what actually requests 65535.
const fn somaxconn_hint(n: c_int) -> c_int {
    -n
}

#[link(name = "ws2_32")]
extern "system" {
    fn WSAGetLastError() -> c_int;
    fn WSASocketW(af: c_int, ty: c_int, protocol: c_int, info: *const c_void, group: u32, flags: u32) -> Socket;
    pub(super) fn setsockopt(s: Socket, level: c_int, name: c_int, value: *const c_char, len: c_int) -> c_int;
    // Read back by the tests only; declared for them alone so a non-test build
    // carries no unused import (clippy on the Windows target refuses one).
    #[cfg(test)]
    pub(super) fn getsockopt(s: Socket, level: c_int, name: c_int, value: *mut c_char, len: *mut c_int) -> c_int;
    fn bind(s: Socket, addr: *const c_void, len: c_int) -> c_int;
    fn listen(s: Socket, backlog: c_int) -> c_int;
}

#[link(name = "kernel32")]
extern "system" {
    fn SetHandleInformation(handle: *mut c_void, mask: u32, flags: u32) -> i32;
}

// The three errors §3.1 names as "this host has no IPv6", in Winsock's numbering
// (std reports Winsock errors by these codes). Anything else is a real failure.
pub(super) fn host_lacks_ipv6(e: &io::Error) -> bool {
    matches!(e.raw_os_error(), Some(WSAEAFNOSUPPORT) | Some(WSAEADDRNOTAVAIL) | Some(WSAEPROTONOSUPPORT))
}

fn last_error() -> io::Error {
    // SAFETY: WSAGetLastError takes nothing and reads this thread's error slot.
    io::Error::from_raw_os_error(unsafe { WSAGetLastError() })
}

fn cvt(r: c_int) -> io::Result<()> {
    if r == SOCKET_ERROR {
        Err(last_error())
    } else {
        Ok(())
    }
}

// Winsock must be started (WSAStartup) before the first socket call. std
// starts it exactly once, under its own Once, at the top of TcpListener::bind,
// before it looks at the addresses; an empty list creates no socket and only
// returns an error, so this is std's start with no other effect. Starting it
// here as well would be a second WSAStartup that can run concurrently with
// std's, which is not thread-safe on Wine (std cites Wine bug 60084), and would
// need WSADATA, whose layout differs between 32- and 64-bit Windows. If std ever
// stops starting Winsock there, the socket call below fails with
// WSANOTINITIALISED (10093) rather than misbehaving.
fn startup() {
    let none: &[SocketAddr] = &[];
    let _ = TcpListener::bind(none);
}

fn set_int_opt(s: Socket, level: c_int, name: c_int, value: c_int) -> io::Result<()> {
    // SAFETY: setsockopt reads exactly `len` bytes from the pointer, which points
    // at `value`, a c_int (DWORD/BOOL) alive for the call, and `len` is its size.
    // A bad socket or option is reported through WSAGetLastError.
    cvt(unsafe {
        setsockopt(s, level, name, &value as *const c_int as *const c_char, mem::size_of::<c_int>() as c_int)
    })
}

// SOCKADDR_IN and SOCKADDR_IN6 (ws2def.h, ws2ipdef.h). Windows has no sa_len
// byte; the family is a 16-bit ADDRESS_FAMILY.
#[repr(C)]
#[derive(Clone, Copy)]
struct SockaddrIn {
    family: u16,
    port: u16,
    addr: [u8; 4],
    zero: [u8; 8],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SockaddrIn6 {
    family: u16,
    port: u16,
    flowinfo: u32,
    addr: [u8; 16],
    scope_id: u32,
}

#[repr(C)]
union Sockaddr {
    v4: SockaddrIn,
    v6: SockaddrIn6,
}

// The socket address in Winsock's layout, and its length.
fn sockaddr(addr: SocketAddr) -> (Sockaddr, c_int) {
    match addr {
        SocketAddr::V4(a) => {
            let v4 = SockaddrIn { family: AF_INET as u16, port: a.port().to_be(), addr: a.ip().octets(), zero: [0; 8] };
            (Sockaddr { v4 }, mem::size_of::<SockaddrIn>() as c_int)
        }
        SocketAddr::V6(a) => {
            let v6 = SockaddrIn6 {
                family: AF_INET6 as u16,
                port: a.port().to_be(),
                flowinfo: a.flowinfo(),
                addr: a.ip().octets(),
                scope_id: a.scope_id(),
            };
            (Sockaddr { v6 }, mem::size_of::<SockaddrIn6>() as c_int)
        }
    }
}

// A new TCP socket, not inheritable by child processes (as std's are), owned so
// every early return below closes it.
fn tcp_socket(af: c_int) -> io::Result<OwnedSocket> {
    startup();
    // SAFETY: integer arguments and a null protocol-info pointer, which WSASocketW
    // documents as "use the af, type and protocol given".
    let s = unsafe {
        WSASocketW(af, SOCK_STREAM, IPPROTO_TCP, std::ptr::null(), 0, WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT)
    };
    if s != INVALID_SOCKET {
        // SAFETY: `s` was just returned by WSASocketW, is open, and nothing else
        // owns it, so OwnedSocket may take sole ownership and closesocket it on
        // drop.
        return Ok(unsafe { OwnedSocket::from_raw_socket(s as RawSocket) });
    }
    // Windows before 7 SP1 rejects WSA_FLAG_NO_HANDLE_INHERIT; std retries
    // without it on these two errors and clears inheritance afterwards, and so
    // does this.
    let e = last_error();
    if !matches!(e.raw_os_error(), Some(WSAEPROTOTYPE) | Some(WSAEINVAL)) {
        return Err(e);
    }
    // SAFETY: as above.
    let s = unsafe { WSASocketW(af, SOCK_STREAM, IPPROTO_TCP, std::ptr::null(), 0, WSA_FLAG_OVERLAPPED) };
    if s == INVALID_SOCKET {
        return Err(last_error());
    }
    // SAFETY: as above.
    let owned = unsafe { OwnedSocket::from_raw_socket(s as RawSocket) };
    // SAFETY: a SOCKET is a kernel handle, which is what SetHandleInformation
    // takes; it is open and ours for the call.
    if unsafe { SetHandleInformation(s as *mut c_void, HANDLE_FLAG_INHERIT, 0) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(owned)
}

// One listening socket on one address: SO_REUSEADDR before bind, IPV6_V6ONLY
// cleared on an IPv6 socket (Windows defaults it on too), and the §3.1 backlog.
pub(super) fn bind_one(addr: SocketAddr) -> io::Result<TcpListener> {
    let sock = tcp_socket(if addr.is_ipv6() { AF_INET6 } else { AF_INET })?;
    let s = sock.as_raw_socket() as Socket;
    // On Windows SO_REUSEADDR also lets another socket bind this port while it is
    // held (port stealing); §3.1 asks for it regardless, as Go's port does.
    set_int_opt(s, SOL_SOCKET, SO_REUSEADDR, 1)?;
    if addr.is_ipv6() {
        set_int_opt(s, IPPROTO_IPV6, IPV6_V6ONLY, 0)?;
    }
    let (sa, len) = sockaddr(addr);
    // SAFETY: the pointer is to `sa`, alive for the call, holding a socket address
    // of `len` bytes for this socket's family (built by sockaddr()).
    cvt(unsafe { bind(s, &sa as *const Sockaddr as *const c_void, len) })?;
    // SAFETY: integer arguments only, on a socket we own.
    cvt(unsafe { listen(s, somaxconn_hint(super::LISTEN_BACKLOG)) })?;
    // A bound, listening TCP socket is exactly what TcpListener wraps; the safe
    // From<OwnedSocket> conversion transfers ownership.
    Ok(TcpListener::from(sock))
}

pub(super) fn clear_keepalive(stream: &TcpStream) -> io::Result<()> {
    set_int_opt(stream.as_raw_socket() as Socket, SOL_SOCKET, SO_KEEPALIVE, 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    // The Winsock-layout address, checked against values written out here:
    // every test that binds uses port 0, where a wrong byte order would not show.
    #[test]
    fn sockaddr_is_laid_out_as_winsock_expects() {
        assert_eq!(mem::size_of::<SockaddrIn>(), 16);
        assert_eq!(mem::size_of::<SockaddrIn6>(), 28);

        let (sa, len) = sockaddr("10.1.2.3:8080".parse().unwrap());
        assert_eq!(len, 16);
        // SAFETY: sockaddr() initialized the v4 member for an IPv4 address.
        let sin = unsafe { sa.v4 };
        assert_eq!(sin.family, 2);
        assert_eq!(sin.port.to_ne_bytes(), [0x1f, 0x90], "port not in network byte order");
        assert_eq!(sin.addr, [10, 1, 2, 3]);

        let (sa, len) = sockaddr("[2001:db8::7%3]:8080".parse().unwrap());
        assert_eq!(len, 28);
        // SAFETY: sockaddr() initialized the v6 member for an IPv6 address.
        let sin6 = unsafe { sa.v6 };
        assert_eq!(sin6.family, 23);
        assert_eq!(sin6.port.to_ne_bytes(), [0x1f, 0x90], "port not in network byte order");
        assert_eq!(sin6.addr, [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7]);
        assert_eq!(sin6.scope_id, 3);
    }
}
