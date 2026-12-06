package daemon

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gallbotond/vpncell/internal/control"
	"github.com/gallbotond/vpncell/internal/profile"
)

func ikTestFiles(t *testing.T) map[string]string {
	t.Helper()
	mk := func(isCA bool, cn string) (*ecdsa.PrivateKey, []byte) {
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: isCA, BasicConstraintsValid: isCA}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
		if err != nil {
			t.Fatal(err)
		}
		return k, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	}
	_, ca := mk(true, "ca")
	k, cert := mk(false, "client")
	kd, _ := x509.MarshalPKCS8PrivateKey(k)
	return map[string]string{"ca.pem": string(ca), "client.pem": string(cert),
		"client.key": string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd}))}
}

// The IKEv2 import writes a profile that loads, root-only credential
// files, and no key material in the profile or the report.
func TestImportIKEv2(t *testing.T) {
	files := ikTestFiles(t)
	stage := filepath.Join(t.TempDir(), "stage")
	d := &Daemon{}
	req := &control.ImportRequest{Name: "t-ik", Kind: "ikev2", Files: files, Config: `
server = "vpn.example.com"
remote_id = "gw.example.com"
local_id = "client@example.com"
ca = "ca.pem"
cert = "client.pem"
key = "client.key"
remote_ts = ["10.0.0.0/8"]
esp_proposals = ["aes256gcm16-ecp256"]
mobike = false
`}
	im, rep, err := d.importIKEv2(req, stage, "/etc/vpncell/secrets/t-ik")
	if err != nil {
		t.Fatal(err)
	}
	text, _, _, _, _ := profileText(req, im, nil)
	p := mustParse(t, text)
	o := p.IKEv2
	if p.Backend != profile.BackendIKEv2 || o.Server != "vpn.example.com" || o.RemoteIdentity() != "gw.example.com" ||
		o.LocalID != "client@example.com" || o.CA != "/etc/vpncell/secrets/t-ik/ca.pem" || o.MOBIKEEnabled() ||
		len(o.RemoteTS) != 1 || len(o.ESPProposals) != 1 || !p.UsePushedDNS() {
		t.Fatalf("profile:\n%s", text)
	}
	for _, s := range append(rep.Kept, rep.Warnings...) {
		if strings.Contains(s, "PRIVATE") || strings.Contains(text, "PRIVATE") {
			t.Fatal("key material in the profile or the report")
		}
	}
	for _, f := range []string{"ca.pem", "cert.pem", "key.pem"} {
		st, err := os.Stat(filepath.Join(stage, f))
		if err != nil || st.Mode().Perm() != 0o600 {
			t.Errorf("%s: %v %v", f, st, err)
		}
	}
	if k, _ := os.ReadFile(filepath.Join(stage, "key.pem")); !strings.Contains(string(k), "PRIVATE KEY") {
		t.Error("key file")
	}
	// A rejected import writes nothing into the stage.
	req.Config = strings.Replace(req.Config, `ca = "ca.pem"`, `updown = "/bin/x"`+"\n"+`ca = "ca.pem"`, 1)
	stage2 := filepath.Join(t.TempDir(), "s2")
	if _, _, err := d.importIKEv2(req, stage2, "/x"); err == nil || !strings.Contains(err.Error(), "updown") {
		t.Errorf("updown accepted: %v", err)
	}
	if _, err := os.Stat(stage2); err == nil {
		t.Error("a rejected import wrote files")
	}
}
