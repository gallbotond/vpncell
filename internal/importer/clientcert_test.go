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

	"software.sslmate.com/src/go-pkcs12"
)

func testCert(t testing.TB) (certPEM, keyPEM []byte, key *ecdsa.PrivateKey, cert *x509.Certificate) {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "alice"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	kd, _ := x509.MarshalPKCS8PrivateKey(k)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd}), k, c
}

func TestCheckClientCert(t *testing.T) {
	cert, key, k, c := testCert(t)
	cc, err := CheckClientCert(cert, key)
	if err != nil || cc.Subject != "CN=alice" || cc.FromP12 {
		t.Fatalf("PEM pair: %+v %v", cc, err)
	}
	if _, err := CheckClientCert(append(append([]byte{}, cert...), key...), nil); err != nil {
		t.Errorf("combined PEM: %v", err)
	}
	p12, err := pkcs12.Modern.Encode(k, c, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	cc, err = CheckClientCert(p12, nil)
	if err != nil || !cc.FromP12 || !strings.Contains(string(cc.KeyPEM), "PRIVATE KEY") {
		t.Fatalf("PKCS#12: %+v %v", cc, err)
	}
	locked, err := pkcs12.Modern.Encode(k, c, nil, testPW) // a passphrase made at runtime
	if err != nil {
		t.Fatal(err)
	}
	if _, err := CheckClientCert(locked, nil); err == nil || !strings.Contains(err.Error(), "needs a passphrase") {
		t.Errorf("PKCS#12 with a passphrase: %v", err)
	}
	if _, err := CheckClientCert([]byte("not a certificate at all"), nil); err == nil || strings.Contains(err.Error(), "passphrase") {
		t.Errorf("garbage: %v", err)
	}
	// A bundle that lists the CA first: the certificate that matches the
	// key goes first.
	caPEM, _, _, _ := testCert(t)
	cc, err = CheckClientCert(append(append([]byte{}, caPEM...), cert...), key)
	if err != nil {
		t.Fatalf("CA first: %v", err)
	}
	if cc.Subject != "CN=alice" || !strings.HasPrefix(string(cc.CertPEM), strings.TrimSpace(string(cert))) {
		t.Errorf("CA first: leaf is %s, chain starts %.40q", cc.Subject, cc.CertPEM)
	}
	// A --key file that is not PEM is refused, not ignored.
	if _, err := CheckClientCert(append(append([]byte{}, cert...), key...), []byte{0x30, 0x82, 0x01}); err == nil || !strings.Contains(err.Error(), "--key") {
		t.Errorf("DER --key: %v", err)
	}
	if _, err := CheckClientCert(p12, key); err == nil {
		t.Error("PKCS#12 with --key accepted")
	}
	enc := []byte("-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----\n")
	if _, err := CheckClientCert(cert, enc); err == nil || !strings.Contains(err.Error(), "encrypted") {
		t.Errorf("encrypted key: %v", err)
	}
	legacy := []byte("-----BEGIN EC PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00000000000000000000000000000000\n\nAAAA\n-----END EC PRIVATE KEY-----\n")
	if _, err := CheckClientCert(cert, legacy); err == nil || !strings.Contains(err.Error(), "encrypted") {
		t.Errorf("legacy encrypted key: %v", err)
	}
	_, otherKey, _, _ := testCert(t)
	if _, err := CheckClientCert(cert, otherKey); err == nil {
		t.Error("mismatched key accepted")
	}
	if _, err := CheckClientCert(cert, nil); err == nil {
		t.Error("certificate without key accepted")
	}
	if _, err := CheckClientCert(cert, append(append([]byte{}, key...), key...)); err == nil {
		t.Error("two keys accepted")
	}
}

func FuzzCheckClientCert(f *testing.F) {
	cert, key, _, _ := testCert(f)
	f.Add(cert, key)
	f.Add([]byte("garbage"), []byte(nil))
	f.Fuzz(func(t *testing.T, c, k []byte) {
		cc, err := CheckClientCert(c, k)
		if err != nil {
			return
		}
		if strings.Contains(string(cc.KeyPEM), "ENCRYPTED") || len(cc.CertPEM) == 0 {
			t.Fatalf("bad result %+v", cc)
		}
	})
}
