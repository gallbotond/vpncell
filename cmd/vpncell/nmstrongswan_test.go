package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"flag"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gallbotond/vpncell/internal/importer"
	"github.com/gallbotond/vpncell/internal/nmimport"
)

func TestBuildImportNMStrongSwan(t *testing.T) {
	t.Setenv("SUDO_USER", "") // read the test's files directly, also under sudo
	dir := t.TempDir()
	file := func(name string, data []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	der := func(isCA bool) []byte {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "x"}, IsCA: isCA, BasicConstraintsValid: true,
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
		b, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	// NetworkManager takes DER, too.
	ca, server := file("ca.der", der(true)), file("server.der", der(false))
	secret := file("secret", []byte("a made-up line of text\n"))
	link := filepath.Join(dir, "link.pem")
	os.Symlink("/etc/vpncell", link)
	// Without the package (CI) the link leads nowhere: refused all the same.
	linkErr := "inside /etc/vpncell"
	if _, err := os.Stat("/etc/vpncell"); os.IsNotExist(err) {
		linkErr = "no such file"
	}

	const noUser = "vpncell-no-such-user"
	eap := func(kv ...string) map[string]string {
		m := map[string]string{"address": "vpn.example.com", "method": "eap", "user": "alice", "virtual": "yes", "certificate": ca, "password-flags": "2"}
		for i := 0; i < len(kv); i += 2 {
			m[kv[i]] = kv[i+1]
		}
		return m
	}
	for _, tc := range []struct {
		name   string
		data   map[string]string
		owners []string
		args   []string
		err    string // "" = accepted
		has    string // in the import file
	}{
		{"typed", eap(), nil, nil, "", "login = \"interactive\""},
		{"other method", eap(), nil, []string{"--auth", "eap-gtc"}, "", "auth = \"eap-gtc\""},
		{"password file", eap(), nil, []string{"--password-file", secret}, "", "password_file = \"password\""},
		{"user", eap("user", ""), nil, []string{"--login-user", "bob"}, "", "eap_identity = \"bob\""},
		{"no user", eap("user", ""), nil, nil, "--login-user", ""},
		{"no certificate", eap("certificate", ""), nil, nil, "pass --ca FILE", ""},
		{"--ca", eap("certificate", ""), nil, []string{"--ca", ca}, "", "ca = \"ca.pem\""},
		{"the gateway's certificate", eap("certificate", server), nil, nil, "not a CA certificate", ""},
		{"vpncell's own file", eap("certificate", "/etc/vpncell/secrets/x/ca.pem"), nil, nil, "inside /etc/vpncell", ""},
		{"link to vpncell's folder", eap("certificate", link), nil, nil, linkErr, ""},
		{"read as the owner", eap(), []string{noUser}, nil, noUser + " cannot read " + ca, ""},
		{"own CA, private connection", eap(), []string{noUser}, []string{"--ca", ca}, "", ""},
		{"psk without a file", eap("method", "psk"), nil, nil, "--psk-file", ""},
		{"psk", eap("method", "psk"), nil, []string{"--psk-file", secret}, "", "psk_file = \"psk\""},
		{"unused option", eap(), nil, []string{"--psk-file", secret}, "--psk-file is not used", ""},
		{"unused certificate", eap(), nil, []string{"--cert", ca}, "--cert is not used", ""},
		{"OpenConnect option", eap(), nil, []string{"--protocol", "gp"}, "it is an IKEv2 connection", ""},
		{"unknown method", eap(), nil, []string{"--auth", "eap-md5"}, "--auth eap-md5", ""},
	} {
		s, err := nmimport.StrongSwanFromNM(tc.data)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		fs := flag.NewFlagSet("import", flag.ContinueOnError)
		oc, ss := addOCFlags(fs), addSSFlags(fs)
		if _, err := parseInterspersed(fs, tc.args); err != nil {
			t.Fatal(err)
		}
		req, err := buildImportNMStrongSwan("p", nmimport.Connection{ID: "corp", UUID: "u"},
			&nmimport.Result{Kind: "ikev2", Summary: "s", Owners: tc.owners, StrongSwan: s}, oc, ss)
		if tc.err != "" {
			if err == nil || !strings.Contains(err.Error(), tc.err) {
				t.Errorf("%s: %v, want %q", tc.name, err, tc.err)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", tc.name, err)
			continue
		}
		if req.Kind != "ikev2" || !strings.Contains(req.Config, tc.has) || strings.Contains(req.Config, dir) {
			t.Errorf("%s: %+v", tc.name, req)
		}
		// The daemon's importer takes it.
		if _, _, err := importer.ParseIKEv2(req.Config, req.Files); err != nil {
			t.Errorf("%s: %v\n%s", tc.name, err, req.Config)
		}
	}
}
