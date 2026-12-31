//go:build unix

// The key log holds session keys, so a node that creates it makes it readable
// and writable by its owner only: mode 0600 (security.md §8). Unix only, where
// a file has a mode to assert; on Windows the mode passed to OpenFile sets
// only the read-only attribute.
package node

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// The umask is cleared for the test, so a permissive creation mode cannot be
// hidden by a restrictive umask on the machine running it. It is process-wide;
// the tests in this package run one at a time unless they call t.Parallel,
// and this one does not.
func TestKeylogIsCreatedOwnerOnly(t *testing.T) {
	old := syscall.Umask(0)
	defer syscall.Umask(old)

	path := filepath.Join(t.TempDir(), "keys.log")
	n := bareNode()
	n.tun.keylogPath = path
	n.writeKeylog(0, true, dummySession("peer"))

	fi, err := os.Stat(path)
	if err != nil {
		t.Fatalf("the key log was not created: %v", err)
	}
	if got := fi.Mode().Perm(); got != 0o600 {
		t.Fatalf("the key log was created with mode %#o, want 0600", got)
	}
	if fi.Size() == 0 {
		t.Fatal("the key log was created but nothing was written to it")
	}
}
