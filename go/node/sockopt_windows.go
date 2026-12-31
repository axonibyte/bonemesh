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

// isNoIPv6: see sockopt_unix.go. Winsock reports these as WSAEAFNOSUPPORT,
// WSAEADDRNOTAVAIL and WSAEPROTONOSUPPORT, which syscall's Errno constants do
// not match.
func isNoIPv6(err error) bool {
	return errors.Is(err, syscall.Errno(10047)) || errors.Is(err, syscall.Errno(10049)) ||
		errors.Is(err, syscall.Errno(10043))
}
