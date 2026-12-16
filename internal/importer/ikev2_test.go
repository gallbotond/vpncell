package importer

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/gallbotond/vpncell/internal/profile"
)

// ikFiles returns a CA, a client certificate and key made at runtime.
func ikFiles(t testing.TB) (ca, cert, key string) {
	t.Helper()
	cak, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ct := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	cad, err := x509.CreateCertificate(rand.Reader, ct, ct, &cak.PublicKey, cak)
	if err != nil {
		t.Fatal(err)
	}
	cert0, key0, _, _ := testCert(t)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cad})), string(cert0), string(key0)
}

const ikBase = `server = "vpn.example.com"
ca = "ca.pem"
cert = "client.pem"
key = "client.key"
`

func ikImport(t *testing.T, extra string) (*IKEv2Config, *Report, error) {
	ca, cert, key := ikFiles(t)
	return ParseIKEv2(ikBase+extra, map[string]string{"ca.pem": ca, "client.pem": cert, "client.key": key})
}

func TestParseIKEv2(t *testing.T) {
	c, rep, err := ikImport(t, "")
	if err != nil {
		t.Fatal(err)
	}
	if c.Server != "vpn.example.com" || c.Auth != "pubkey" || !c.MOBIKE || len(c.RemoteTS) != 1 || c.RemoteTS[0] != "0.0.0.0/0" {
		t.Errorf("defaults: %+v", c)
	}
	if !strings.Contains(string(c.CA), "BEGIN CERTIFICATE") || !strings.Contains(string(c.Key), "PRIVATE KEY") || c.Subject != "CN=alice" {
		t.Errorf("files: %+v", c)
	}
	if len(rep.Kept) == 0 {
		t.Error("nothing kept")
	}
	c, rep, err = ikImport(t, `remote_id = "gw.example.com"
local_id = "alice@example.com"
ipv6 = false
remote_ts = ["10.0.0.0/8", "10.1.2.3/8", "192.168.0.0/16"]
ike_proposals = ["aes256-sha256-modp2048", "aes256-sha1-modp2048"]
esp_proposals = ["aes256gcm16-ecp256"]
mobike = false
`)
	if err != nil {
		t.Fatal(err)
	}
	if c.RemoteID != "gw.example.com" || c.LocalID != "alice@example.com" || c.MOBIKE || strings.Join(c.RemoteTS, " ") != "10.0.0.0/8 192.168.0.0/16" || len(c.IKEProposals) != 2 {
		t.Errorf("%+v", c)
	}
	var legacy bool
	for _, w := range rep.Warnings {
		legacy = legacy || strings.Contains(w, "sha1")
	}
	if !legacy {
		t.Errorf("no sha1 warning: %v", rep.Warnings)
	}
	// The result must be a valid profile section.
	for _, s := range rep.Warnings {
		if strings.Contains(s, "BEGIN") || strings.Contains(s, "PRIVATE") {
			t.Errorf("secret material in a warning: %q", s)
		}
	}
}

func TestParseIKEv2Rejects(t *testing.T) {
	for _, tc := range []struct{ extra, want string }{
		{`updown = "/bin/x"`, "runs a program"},
		{`if_id_in = "5"`, "if_id"},
		{`mark_in = "5"`, "firewall marks"},
		{`vips = "0.0.0.0"`, "virtual IP"},
		{`local_addrs = "1.2.3.4"`, "source address"},
		{`start_action = "start"`, "starts and stops"},
		{`install_policy = false`, "vpncell sets it"},
		{`policies = false`, "vpncell sets it"},
		{`version = 1`, "only IKEv2"},
		{`aggressive = true`, "aggressive"},
		{`xauth = "client"`, "XAuth"},
		{`frobnicate = 1`, "unknown keys: frobnicate"},
		{`auth = "psk"`, "not supported by this version"},
		{`auth = "eap-mschapv2"`, "not supported by this version"},
		{`auth = "x"`, "not supported"},
		{`psk_file = "psk.txt"`, "not supported by this version"},
		{`password_file = "p.txt"`, "not supported by this version"},
		{`eap_identity = "a"`, "not supported by this version"},
		{`ipv6 = true`, "IPv6 virtual IP"},
		{`remote_ts = ["::/0"]`, "IPv4 prefix"},
		{`remote_ts = ["x"]`, "IPv4 prefix"},
		{`remote_id = "fqdn:gw"`, "remote_id"},
		{`local_id = "C=CH, CN=a"`, "local_id"},
		{`ike_proposals = ["aes256-sha256-modp1024"]`, "weak"},
		{`ike_proposals = ["3des-sha256-modp2048"]`, "weak"},
		{`esp_proposals = ["aes128-md5"]`, "weak"},
		{`esp_proposals = ["aes128-prfmd5"]`, "weak"},
		{`ike_proposals = ["aes256-sha256-modp1024s160"]`, "weak"},
		{`esp_proposals = ["aes128-md5_128"]`, "weak"},
		{`ike_proposals = ["3des-sha256-modp2048"]`, "weak"},
		{`ike_proposals = ["AES"]`, "not a proposal"},
		{`mobike = "yes"`, "import file"},
		{`[nested]
x = 1`, "unknown keys: nested"},
	} {
		_, _, err := ikImport(t, tc.extra)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: want error containing %q, got %v", tc.extra, tc.want, err)
		}
	}
	ca, cert, key := ikFiles(t)
	files := map[string]string{"ca.pem": ca, "client.pem": cert, "client.key": key}
	for _, tc := range []struct {
		name, cfg string
		files     map[string]string
		want      string
	}{
		{"no server", strings.Replace(ikBase, `server = "vpn.example.com"`, "", 1), files, "server: missing"},
		{"server with port", strings.Replace(ikBase, "vpn.example.com", "vpn.example.com:500", 1), files, "server"},
		{"no ca", strings.Replace(ikBase, `ca = "ca.pem"`, "", 1), files, "ca: missing"},
		{"ca file not read", ikBase, map[string]string{"client.pem": cert, "client.key": key}, "was not read"},
		{"key in the CA file", ikBase, map[string]string{"ca.pem": ca + key, "client.pem": cert, "client.key": key}, "never a private key"},
		{"ca garbage", ikBase, map[string]string{"ca.pem": "hello", "client.pem": cert, "client.key": key}, "no PEM certificate"},
		{"key mismatch", ikBase, map[string]string{"ca.pem": ca, "client.pem": cert, "client.key": func() string { _, _, k := ikFiles(t); return k }()}, "do not match"},
		{"encrypted key", ikBase, map[string]string{"ca.pem": ca, "client.pem": cert, "client.key": "-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----\n"}, "encrypted"},
		{"too big", "server = \"x.example\"\n#" + strings.Repeat("a", maxIKEv2Config), files, "larger than"},
		{"not toml", "this is = = not toml", files, "import file"},
	} {
		_, _, err := ParseIKEv2(tc.cfg, tc.files)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: want error containing %q, got %v", tc.name, tc.want, err)
		}
	}
}

func TestIKEv2KeyInCertFile(t *testing.T) {
	ca, cert, key := ikFiles(t)
	c, _, err := ParseIKEv2("server = \"vpn.example.com\"\nca = \"ca.pem\"\ncert = \"both.pem\"\n", map[string]string{"ca.pem": ca, "both.pem": cert + key})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(c.Key), "PRIVATE KEY") {
		t.Error("key not found")
	}
}

func TestIKEv2FileRefs(t *testing.T) {
	got := IKEv2FileRefs(ikBase)
	if strings.Join(got, " ") != "ca.pem client.pem client.key" {
		t.Errorf("refs %v", got)
	}
	if r := IKEv2FileRefs("garbage = = ="); len(r) != 0 {
		t.Errorf("refs of garbage: %v", r)
	}
}

// Every import must produce a profile the daemon accepts.
func TestIKEv2ImportMakesValidProfile(t *testing.T) {
	c, _, err := ikImport(t, "remote_ts = [\"10.0.0.0/8\"]\n")
	if err != nil {
		t.Fatal(err)
	}
	text := "backend = \"ikev2\"\n[ikev2]\nserver = \"" + c.Server + "\"\nauth = \"pubkey\"\nca = \"/etc/vpncell/secrets/x/ca.pem\"\ncert = \"/etc/vpncell/secrets/x/cert.pem\"\nkey = \"/etc/vpncell/secrets/x/key.pem\"\nremote_ts = [\"10.0.0.0/8\"]\n"
	if _, err := profile.Parse("x", []byte(text)); err != nil {
		t.Fatal(err)
	}
}

func FuzzParseIKEv2(f *testing.F) {
	ca, cert, key := ikFiles(f)
	f.Add(ikBase, ca, cert, key)
	f.Add(ikBase+"remote_ts = [\"10.0.0.0/8\"]\nike_proposals = [\"aes256-sha256-modp2048\"]\n", ca, cert, key)
	f.Add("updown = \"x\"\n", "", "", "")
	f.Fuzz(func(t *testing.T, cfg, caf, certf, keyf string) {
		files := map[string]string{"ca.pem": caf, "client.pem": certf, "client.key": keyf}
		c, rep, err := ParseIKEv2(cfg, files)
		IKEv2FileRefs(cfg)
		if err != nil {
			return
		}
		// An accepted import is complete and safe to turn into a profile.
		if c.Server == "" || len(c.CA) == 0 || len(c.Cert) == 0 || len(c.Key) == 0 || len(c.RemoteTS) == 0 {
			t.Fatalf("incomplete: %+v", c)
		}
		if err := profile.CheckIKEServer(c.Server); err != nil {
			t.Fatal(err)
		}
		for _, w := range rep.Warnings {
			if strings.Contains(w, "PRIVATE KEY") {
				t.Fatalf("secret in warning: %q", w)
			}
		}
		for _, p := range append(append([]string{}, c.IKEProposals...), c.ESPProposals...) {
			if w, _ := weakTokens(p); len(w) > 0 {
				t.Fatalf("weak proposal accepted: %q", p)
			}
		}
	})
}
