package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestNMFileReaders(t *testing.T) {
	for _, c := range []struct {
		owners []string
		sudo   string
		want   []string
	}{
		{[]string{"bob"}, "alice", []string{"bob"}},
		{nil, "alice", []string{"alice"}},
		{nil, "root", nil},
		{nil, "", nil},
	} {
		if got := nmFileReaders(c.owners, c.sudo); !slices.Equal(got, c.want) {
			t.Errorf("nmFileReaders(%q, %q) = %q, want %q", c.owners, c.sudo, got, c.want)
		}
	}
}

// Issue #134: a NetworkManager connection's files are read as the users
// who could choose them. Needs root (setpriv); `make test` runs as a user
// and skips it.
func TestReadNMFileAsOwner(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	dir := t.TempDir() // 0700, root's
	secret := filepath.Join(dir, "root-only.pem")
	if err := os.WriteFile(secret, []byte("ROOT-ONLY\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := readNMFile(secret, nil); err != nil || got != "ROOT-ONLY\n" {
		t.Fatalf("system-wide connection: %q %v", got, err)
	}
	_, err := readNMFile(secret, []string{"nobody"})
	if err == nil || !strings.Contains(err.Error(), "Permission denied") || strings.Contains(err.Error(), "ROOT-ONLY") {
		t.Fatalf("private connection, root-only file: %v", err)
	}
	if got, err := readNMFile("/etc/hostname", []string{"nobody"}); err != nil || got == "" {
		t.Fatalf("private connection, world-readable file: %q %v", got, err)
	}
	if got, err := readNMFile(secret, []string{"root"}); err != nil || got != "ROOT-ONLY\n" {
		t.Fatalf("connection private to root: %q %v", got, err)
	}
	if _, err := readNMFile(secret, []string{"root", "nobody"}); err == nil {
		t.Fatal("a file one of the users cannot read was accepted")
	}
	if _, err := readNMFile("/etc/hostname", []string{"vpncell-no-such-user"}); err == nil {
		t.Fatal("unknown user accepted")
	}
	if _, err := readNMFile("/dev/zero", []string{"nobody"}); err == nil {
		t.Fatal("device file accepted")
	}
}
