package node

import (
	"errors"
	"syscall"
)

// setListenerSockopts: see sockopt_unix.go.
func setListenerSockopts(fd uintptr, v6 bool) error {
	h := syscall.Handle(fd)
	if err := syscall.SetsockoptInt(h, syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1); err != nil {
		return err
	}
	if v6 {
		return syscall.SetsockoptInt(h, syscall.IPPROTO_IPV6, syscall.IPV6_V6ONLY, 0)
	}
	return nil
}

// socketOpen creates a TCP socket for listenTCP. socket() hands out an
// overlapped socket, which net.FileListener needs for the runtime's IOCP, and
// an inheritable handle, so inheritance is cleared under the fork lock.
func socketOpen(v6 bool) (uintptr, error) {
	family := syscall.AF_INET
	if v6 {
		family = syscall.AF_INET6
	}
	syscall.ForkLock.RLock()
	defer syscall.ForkLock.RUnlock()
	h, err := syscall.Socket(family, syscall.SOCK_STREAM, syscall.IPPROTO_TCP)
	if err != nil {
		return 0, err
	}
	if err := syscall.SetHandleInformation(h, syscall.HANDLE_FLAG_INHERIT, 0); err != nil {
		syscall.Closesocket(h)
		return 0, err
	}
	return uintptr(h), nil
}

func socketBind(fd uintptr, sa syscall.Sockaddr) error { return syscall.Bind(syscall.Handle(fd), sa) }

func socketListen(fd uintptr, backlog int) error { return syscall.Listen(syscall.Handle(fd), backlog) }

// isNoIPv6: see sockopt_unix.go. Winsock reports these as WSAEAFNOSUPPORT,
// WSAEADDRNOTAVAIL and WSAEPROTONOSUPPORT, which syscall's Errno constants do
// not match.
func isNoIPv6(err error) bool {
	return errors.Is(err, syscall.Errno(10047)) || errors.Is(err, syscall.Errno(10049)) ||
		errors.Is(err, syscall.Errno(10043))
}
