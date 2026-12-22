package main

import (
	"flag"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/gallbotond/vpncell/internal/nmimport"
)

func TestParseInterspersed(t *testing.T) {
	fs := flag.NewFlagSet("import", flag.ContinueOnError)
	var users multi
	fs.Var(&users, "user", "")
	oc := addOCFlags(fs)
	pos, err := parseInterspersed(fs, []string{"--user", "vctest1", "t-oc1", "--openconnect", "https://127.0.99.21/",
		"--servercert", "pin-sha256:x", "--login-user", "u1", "--password-file", "/p", "--user", "vctest2"})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(pos, []string{"t-oc1"}) || oc.url != "https://127.0.99.21/" || oc.loginUser != "u1" ||
		!slices.Equal(users, multi{"vctest1", "vctest2"}) || !slices.Equal(oc.servercert, multi{"pin-sha256:x"}) {
		t.Errorf("pos %v oc %+v users %v", pos, oc, users)
	}
	fs2 := flag.NewFlagSet("import", flag.ContinueOnError)
	addOCFlags(fs2)
	pos, err = parseInterspersed(fs2, []string{"a", "--", "--b"})
	if err != nil || !slices.Equal(pos, []string{"a", "--b"}) {
		t.Errorf("%v %v", pos, err)
	}
}

// import --from-nm: what NetworkManager has fills the options, and what the
// user passes on the command line wins (OC7).
func TestWithNM(t *testing.T) {
	pass := &nmimport.OpenConnect{URL: "https://vpn.example.com/staff", Usergroup: "Staff", User: "alice", Login: "interactive"}
	cert := &nmimport.OpenConnect{URL: "https://vpn.example.com", Login: "certificate", Cert: "/c/cert.pem", Key: "/c/key.pem", NoDTLS: true, Protocol: "anyconnect"}
	parse := func(args ...string) ocFlags {
		fs := flag.NewFlagSet("import", flag.ContinueOnError)
		oc := addOCFlags(fs)
		if _, err := parseInterspersed(fs, args); err != nil {
			t.Fatal(err)
		}
		return *oc
	}
	type want struct{ url, group, user, login, cert, key string }
	for _, c := range []struct {
		name string
		nm   *nmimport.OpenConnect
		args []string
		want want
	}{
		{"password connection", pass, nil, want{"https://vpn.example.com/staff", "Staff", "alice", "interactive", "", ""}},
		{"flags win", pass, []string{"--usergroup", "Other", "--login-user", "bob", "--login", "sso"}, want{"https://vpn.example.com/staff", "Other", "bob", "sso", "", ""}},
		{"certificate connection", cert, nil, want{"https://vpn.example.com", "", "", "certificate", "/c/cert.pem", "/c/key.pem"}},
		{"own certificate", cert, []string{"--cert", "/mine.pem"}, want{"https://vpn.example.com", "", "", "certificate", "/mine.pem", ""}},
		// A password file leaves the login to the importer: password and certificate.
		{"password file with certificate", cert, []string{"--password-file", "/pw", "--login-user", "u"}, want{"https://vpn.example.com", "", "u", "", "/c/cert.pem", "/c/key.pem"}},
		// interactive/sso never take the NetworkManager certificate.
		{"sso drops the certificate", cert, []string{"--login", "sso"}, want{"https://vpn.example.com", "", "", "sso", "", ""}},
		// --key alone replaces NetworkManager's key (an encrypted one), not the certificate.
		{"own key only", cert, []string{"--key", "/mine.key"}, want{"https://vpn.example.com", "", "", "certificate", "/c/cert.pem", "/mine.key"}},
		{"password-file login with certificate", cert, []string{"--login", "password-file", "--password-file", "/pw"}, want{"https://vpn.example.com", "", "", "password-file", "/c/cert.pem", "/c/key.pem"}},
		// --key with interactive stays, so the importer says "--key needs --cert".
		{"key with interactive stays", pass, []string{"--key", "/mine.key"}, want{"https://vpn.example.com/staff", "Staff", "alice", "interactive", "", "/mine.key"}},
	} {
		o := parse(c.args...).withNM(c.nm)
		if got := (want{o.url, o.usergroup, o.loginUser, o.login, o.cert, o.key}); got != c.want {
			t.Errorf("%s: got %+v, want %+v", c.name, got, c.want)
		}
	}
	if o := parse().withNM(cert); !o.noDTLS || o.protocol != "anyconnect" {
		t.Errorf("disable_udp/protocol not carried: %+v", o)
	}
	if o := parse("--protocol", "gp").withNM(cert); o.protocol != "gp" {
		t.Errorf("--protocol does not win: %q", o.protocol)
	}
	// The flags of the caller are not changed (withNM works on a copy).
	orig := parse()
	_ = orig.withNM(pass)
	if orig.url != "" || orig.loginUser != "" {
		t.Errorf("withNM changed its receiver: %+v", orig)
	}
}

// Issue #134: the certificate and key a NetworkManager connection names are
// read as whoever could choose their paths; --cert and --key as root (here:
// the test's user). The owner does not exist, so reading as them fails
// without needing root.
func TestImportNMOpenConnectReaders(t *testing.T) {
	const noUser = "vpncell-no-such-user"
	dir := t.TempDir()
	file := func(name string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("not a certificate"), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	nmCert, nmKey, ownCert, ownKey := file("nm.pem"), file("nm.key"), file("own.pem"), file("own.key")
	c := nmimport.Connection{ID: "corp", UUID: "u"}
	for _, tc := range []struct {
		name   string
		owners []string
		sudo   string
		args   []string
		want   string // path that could not be read as noUser; "" if none
	}{
		{"private", []string{noUser}, "", nil, nmCert},
		{"system-wide with sudo", nil, noUser, nil, nmCert},
		{"system-wide without SUDO_USER", nil, "", nil, ""},
		{"own certificate and key", []string{noUser}, noUser, []string{"--cert", ownCert, "--key", ownKey}, ""},
		{"own key, connection's certificate", []string{noUser}, "", []string{"--key", ownKey}, nmCert},
	} {
		t.Setenv("SUDO_USER", tc.sudo)
		fs := flag.NewFlagSet("import", flag.ContinueOnError)
		oc := addOCFlags(fs)
		if _, err := parseInterspersed(fs, tc.args); err != nil {
			t.Fatal(err)
		}
		r := &nmimport.Result{Kind: "openconnect", Summary: "s", Owners: tc.owners,
			OpenConnect: &nmimport.OpenConnect{URL: "https://vpn.example.com", Login: "certificate", Cert: nmCert, Key: nmKey}}
		_, err := buildImportNMOpenConnect("p", c, r, oc)
		if err == nil {
			t.Errorf("%s: a file that is not a certificate was accepted", tc.name)
			continue
		}
		refused := strings.Contains(err.Error(), noUser+" cannot read ")
		if tc.want == "" && refused || tc.want != "" && !strings.Contains(err.Error(), noUser+" cannot read "+tc.want) {
			t.Errorf("%s: %v (want unreadable: %q)", tc.name, err, tc.want)
		}
	}
	// The key is read as the owner too, also next to a readable certificate.
	o := ocFlags{url: "https://vpn.example.com", login: "certificate", cert: ownCert, key: nmKey, nmKey: true, nmReaders: []string{noUser}}
	if _, err := o.build("p"); err == nil || !strings.Contains(err.Error(), noUser+" cannot read "+nmKey) {
		t.Errorf("connection's key: %v", err)
	}
}

func TestBuildImportNMOpenConnect(t *testing.T) {
	t.Setenv("SUDO_USER", "") // read the test's files directly, also under sudo
	dir := t.TempDir()
	certFile := filepath.Join(dir, "cert.pem")
	if err := os.WriteFile(certFile, []byte("not a certificate"), 0o600); err != nil {
		t.Fatal(err)
	}
	c := nmimport.Connection{ID: "corp", UUID: "u"}
	flags := func(args ...string) *ocFlags {
		fs := flag.NewFlagSet("import", flag.ContinueOnError)
		oc := addOCFlags(fs)
		if _, err := parseInterspersed(fs, args); err != nil {
			t.Fatal(err)
		}
		return oc
	}
	// Unsupported protocol: refused before any connection or question
	// (no --servercert and no terminal would otherwise fail on the pin).
	r := &nmimport.Result{Kind: "openconnect", Summary: "s", OpenConnect: &nmimport.OpenConnect{URL: "https://vpn.example.com", Protocol: "bogus", Login: "interactive"}}
	if _, err := buildImportNMOpenConnect("p", c, r, flags()); err == nil || !strings.Contains(err.Error(), "protocol") || strings.Contains(err.Error(), "--servercert") {
		t.Errorf("unsupported protocol: %v", err)
	}
	// A bad certificate file is refused before the question about the pin
	// (the daemon checks it again when the pin is given).
	r = &nmimport.Result{Kind: "openconnect", Summary: "s", OpenConnect: &nmimport.OpenConnect{URL: "https://vpn.example.com", Login: "certificate", Cert: certFile}}
	if _, err := buildImportNMOpenConnect("p", c, r, flags()); err == nil || !strings.Contains(err.Error(), "NetworkManager connection \"corp\"") || !strings.Contains(err.Error(), "--cert") || strings.Contains(err.Error(), "--servercert") {
		t.Errorf("bad certificate: %v", err)
	}
	// vpncell's own files are never read for a connection.
	r = &nmimport.Result{Kind: "openconnect", Summary: "s", OpenConnect: &nmimport.OpenConnect{URL: "https://vpn.example.com", Login: "certificate", Cert: "/etc/vpncell/secrets/x/cert.pem", Key: "/etc/vpncell/secrets/x/key.pem"}}
	if _, err := buildImportNMOpenConnect("p", c, r, flags("--servercert", "pin-sha256:"+strings.Repeat("A", 43)+"=")); err == nil || !strings.Contains(err.Error(), "inside /etc/vpncell") {
		t.Errorf("path in /etc/vpncell: %v", err)
	}
	// Interactive profile with a pin: the request carries the mapped fields and no secret.
	r = &nmimport.Result{Kind: "openconnect", Summary: "s", OpenConnect: &nmimport.OpenConnect{URL: "https://vpn.example.com/staff", Login: "interactive", User: "alice", Usergroup: "Staff"}}
	req, err := buildImportNMOpenConnect("p", c, r, flags("--servercert", "pin-sha256:"+strings.Repeat("A", 43)+"=", "--reconnect-timeout", "60"))
	if err != nil {
		t.Fatal(err)
	}
	in := req.OpenConnect
	if req.Kind != "openconnect" || in.URL != "https://vpn.example.com/staff" || in.Login != "interactive" || in.User != "alice" || in.Usergroup != "Staff" ||
		in.HasPassword || in.Password != "" || len(in.Cert) > 0 || in.ReconnectTimeout != 60 || len(in.ServerCert) != 1 {
		t.Errorf("request: %+v", in)
	}
}
