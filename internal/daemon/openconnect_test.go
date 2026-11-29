package daemon

import (
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gallbotond/vpncell/internal/backend/openconnect"
	"github.com/gallbotond/vpncell/internal/control"
	"github.com/gallbotond/vpncell/internal/profile"
)

const ocTestPin = "pin-sha256:puYCKX01vyyTlaQ9QtZelkAi5E2K/DR4GLVshhzb5l8="

// The OpenConnect import writes a profile that loads, a root-only password
// file, and nothing of the password into the profile or the report.
func TestImportOpenConnect(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "openconnect")
	os.WriteFile(bin, []byte("#!/bin/sh\n"), 0o755)
	old := openconnect.Binary
	openconnect.Binary = bin
	defer func() { openconnect.Binary = old }()

	// A test password made at runtime (none in the repository).
	b := make([]byte, 9)
	rand.Read(b)
	pw := "t-" + hex.EncodeToString(b)
	stage := filepath.Join(t.TempDir(), "stage")
	d := &Daemon{}
	req := &control.ImportRequest{Name: "t-x", Kind: "openconnect", OpenConnect: &control.OpenConnectImport{
		URL: "https://vpn.example.com/eng", ServerCert: []string{ocTestPin}, User: "alice", Usergroup: "Eng VPN",
		Password: pw + "\n", HasPassword: true, NoDTLS: true, AllowHosts: []string{"node2.example.com"},
	}}
	im, rep, err := d.importOpenConnect(req, stage, "/etc/vpncell/secrets/t-x")
	if err != nil {
		t.Fatal(err)
	}
	text, _, _, _, _ := profileText(req, im, nil)
	p := mustParse(t, text)
	o := p.OpenConnect
	if p.Backend != profile.BackendOpenConnect || o.Gateway != "https://vpn.example.com/eng" || o.User != "alice" ||
		o.Usergroup != "Eng VPN" || o.DTLSEnabled() || o.PasswordFile != "/etc/vpncell/secrets/t-x/password" ||
		len(o.AllowedHosts) != 1 || !p.UsePushedDNS() {
		t.Fatalf("profile:\n%s", text)
	}
	if strings.Contains(text, pw) || strings.Contains(strings.Join(rep.Kept, " "), pw) {
		t.Fatal("password in the profile or the report")
	}
	got, err := os.ReadFile(filepath.Join(stage, "password"))
	st, _ := os.Stat(filepath.Join(stage, "password"))
	if err != nil || string(got) != pw+"\n" || st.Mode().Perm() != 0o600 {
		t.Fatalf("password file: %v %v (content matches: %v)", err, st.Mode(), string(got) == pw+"\n")
	}

	// Without openconnect, the import fails and says how to install it.
	openconnect.Binary = filepath.Join(t.TempDir(), "missing")
	if _, _, err := d.importOpenConnect(req, filepath.Join(t.TempDir(), "s2"), "/x"); err == nil || !strings.Contains(err.Error(), "apt install openconnect") {
		t.Errorf("missing openconnect: %v", err)
	}
}
