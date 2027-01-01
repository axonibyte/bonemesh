//go:build !unix

package node

import "testing"

// The unix build carries the real test (keylog_mode_unix_test.go). Here it is
// skipped by name, so a Windows run reports it rather than leaving it out.
func TestKeylogIsCreatedOwnerOnly(t *testing.T) {
	t.Skip("Windows has no POSIX file mode to check")
}
