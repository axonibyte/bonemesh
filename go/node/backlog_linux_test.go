//go:build linux && !386

package node

import (
	"net"
	"os"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"unsafe"
)

// listenQueueLimit reads the listening socket's queue limit and the host
// maximum it is capped at (net.core.somaxconn). On a listening socket Linux
// reports sk_max_ack_backlog, the limit itself, in tcp_info's tcpi_sacked
// (net/ipv4/tcp.c, tcp_get_info). linux/386 is left out only because syscall
// has no SYS_GETSOCKOPT there (it goes through socketcall).
func listenQueueLimit(t *testing.T, l net.Listener) (limit, hostMax int, why string) {
	t.Helper()
	b, err := os.ReadFile("/proc/sys/net/core/somaxconn")
	if err != nil {
		return 0, 0, err.Error()
	}
	max, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil {
		return 0, 0, "net.core.somaxconn: " + err.Error()
	}
	rc, err := l.(*net.TCPListener).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var info syscall.TCPInfo
	var errno syscall.Errno
	if err := rc.Control(func(fd uintptr) {
		n := uint32(unsafe.Sizeof(info))
		_, _, errno = syscall.Syscall6(syscall.SYS_GETSOCKOPT, fd, syscall.IPPROTO_TCP, syscall.TCP_INFO,
			uintptr(unsafe.Pointer(&info)), uintptr(unsafe.Pointer(&n)), 0)
	}); err != nil {
		t.Fatal(err)
	}
	if errno != 0 {
		t.Fatalf("getsockopt(TCP_INFO) on the listener: %v", errno)
	}
	if info.State != 10 { // TCP_LISTEN
		t.Fatalf("tcp_info state %d, want 10 (TCP_LISTEN)", info.State)
	}
	return int(info.Sacked), max, ""
}
