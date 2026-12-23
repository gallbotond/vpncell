package nmimport

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/gallbotond/vpncell/internal/importer"
)

func testCA(t *testing.T) string {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test-ca"}, IsCA: true, BasicConstraintsValid: true,
		NotBefore: time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC), NotAfter: time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC), KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// ssReport maps a vpn.data, renders the import file and runs it through the
// real importer, as `vpncell import --from-nm` does.
func ssReport(t *testing.T, s *StrongSwan, stored bool) string {
	t.Helper()
	text, err := s.Render(stored)
	if err != nil {
		t.Fatal(err)
	}
	cert, key := testCert(t)
	_, rep, err := importer.ParseIKEv2(text, map[string]string{SSCAFile: testCA(t), SSCertFile: string(cert), SSKeyFile: string(key),
		SSPSKFile: strings.Repeat("k", 32), SSPasswordFile: "x"})
	if err != nil {
		t.Fatalf("import: %v\n%s", err, text)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%sca: %q cert: %q key: %q\nkept:\n", text, s.CA, s.Cert, s.Key)
	for _, k := range rep.Kept {
		b.WriteString("  " + k + "\n")
	}
	b.WriteString("not carried over:\n")
	for _, k := range s.NotCarried {
		b.WriteString("  " + k + "\n")
	}
	for _, w := range rep.Warnings {
		b.WriteString("warning: " + w + "\n")
	}
	return b.String()
}

// Golden tests (IK6): made-up vpn.data in the form the NetworkManager plugin
// 1.6.4 writes.
func TestStrongSwanGolden(t *testing.T) {
	for _, tc := range []struct {
		name, auth string
		stored     bool
	}{
		{name: "strongswan-eap"},
		{name: "strongswan-eap-ask", auth: "eap-gtc"},
		{name: "strongswan-cert"},
		{name: "strongswan-eap-tls"},
		{name: "strongswan-psk"},
	} {
		s, err := StrongSwanFromNM(readVPNData(t, tc.name+".vpn.data"))
		if err != nil {
			t.Errorf("%s: %v", tc.name, err)
			continue
		}
		if tc.auth != "" {
			if err := s.SetAuth(tc.auth); err != nil {
				t.Fatal(err)
			}
		}
		golden(t, tc.name+".golden", ssReport(t, s, tc.stored))
	}
	// A password file instead of typing.
	s, err := StrongSwanFromNM(readVPNData(t, "strongswan-eap.vpn.data"))
	if err != nil {
		t.Fatal(err)
	}
	if got := ssReport(t, s, true); !strings.Contains(got, "password_file = \"password\"") || strings.Contains(got, "interactive") {
		t.Errorf("with a password file:\n%s", got)
	}
}

func TestStrongSwanRefuses(t *testing.T) {
	_, err := StrongSwanFromNM(readVPNData(t, "strongswan-refused.vpn.data"))
	if err == nil {
		t.Fatal("no error")
	}
	golden(t, "strongswan-refused.golden", strings.ReplaceAll(err.Error(), "; ", ";\n")+"\n")

	base := func(kv ...string) map[string]string {
		m := map[string]string{"address": "vpn.example.com", "method": "eap", "user": "alice", "virtual": "yes", "certificate": "/c/ca.pem"}
		for i := 0; i < len(kv); i += 2 {
			m[kv[i]] = kv[i+1]
		}
		return m
	}
	for _, tc := range []struct {
		data map[string]string
		want string // "" = accepted
	}{
		{base(), ""},
		{base("server-port", "500"), ""},
		{base("server-port", "4500"), "server-port"},
		{base("address", ""), "no address"},
		{base("method", ""), "no method"},
		{base("method", "xauth"), "method xauth"},
		{base("method", "agent", "usercert", "/c"), "SSH agent"},
		{base("method", "smartcard"), "smart card"},
		{base("method", "cert", "cert-source", "smartcard"), "smart card"},
		{base("method", "eap-tls", "cert-source", "agent", "usercert", "/c", "userkey", "/k"), "SSH agent"},
		{base("method", "cert", "cert-source", "tpm", "usercert", "/c", "userkey", "/k"), "cert-source tpm"},
		{base("method", "cert", "usercert", "/c"), "userkey"},
		{base("method", "key", "usercert", "/c", "userkey", "/k"), ""},
		{base("local-ts", "10.0.0.0/8", "virtual", "no"), "local-ts"},
		{base("local-ts", "10.0.0.0/8"), ""},
		{base("esn", "yes"), "does not know how to import: esn"},
		{base("bad\x1bkey", "yes"), `"bad\x1bkey"`},
	} {
		_, err := StrongSwanFromNM(tc.data)
		if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
			t.Errorf("%v: %v, want %q", tc.data, err, tc.want)
		}
	}
	// What the plugin allows and vpncell's importer does not.
	for k, want := range map[string]string{"remote-ts": "remote_ts", "ike": "ike_proposals", "address": "server"} {
		s, err := StrongSwanFromNM(base(k, "3des;%x", "proposal", "yes"))
		if err != nil {
			t.Fatal(err)
		}
		text, err := s.Render(false)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := importer.ParseIKEv2(text, map[string]string{SSCAFile: testCA(t)}); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", k, err)
		}
	}
	// Whether the password is a one-time code.
	for flags, reuse := range map[string]bool{"0": true, "1": true, "2": false, "4": false} {
		if s, err := StrongSwanFromNM(base("password-flags", flags)); err != nil || s.ReusePassword != reuse {
			t.Errorf("password-flags %s: %+v %v", flags, s, err)
		}
	}
	s, _ := StrongSwanFromNM(base())
	if err := s.SetAuth("eap-md5"); err == nil {
		t.Error("--auth eap-md5 accepted")
	}
	s, _ = StrongSwanFromNM(base("method", "psk"))
	if err := s.SetAuth("eap-gtc"); err == nil {
		t.Error("--auth for a psk connection accepted")
	}
}
