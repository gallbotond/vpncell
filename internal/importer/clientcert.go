package importer

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"

	"software.sslmate.com/src/go-pkcs12"
)

// ClientCert is a checked client certificate and key for an OpenConnect
// profile (DESIGN.md §10.2: PEM or PKCS#12; encrypted keys and PKCS#12
// with a passphrase are rejected, since nothing could type it). Both are
// stored as PEM: a PKCS#12 file is converted at import, so openconnect
// never needs a passphrase prompt.
type ClientCert struct {
	CertPEM  []byte // the certificate, then any chain certificates
	KeyPEM   []byte // PKCS#8 "PRIVATE KEY", or the PEM block as given
	Subject  string
	NotAfter string
	FromP12  bool
}

const maxCertFile = 64 << 10

// CheckClientCert checks a certificate file and an optional separate key
// file. cert may be PEM (certificate and maybe the key) or PKCS#12.
func CheckClientCert(cert, key []byte) (*ClientCert, error) {
	if len(cert) == 0 {
		return nil, fmt.Errorf("empty certificate file")
	}
	if len(cert) > maxCertFile || len(key) > maxCertFile {
		return nil, fmt.Errorf("certificate or key file larger than %d KiB", maxCertFile>>10)
	}
	if !bytes.Contains(cert, []byte("-----BEGIN")) {
		return fromP12(cert, key)
	}
	var certs, keys []*pem.Block
	for i, data := range [][]byte{cert, key} {
		rest := data
		blocks := 0
		for {
			var b *pem.Block
			b, rest = pem.Decode(rest)
			if b == nil {
				break
			}
			blocks++
			if _, enc := b.Headers["Proc-Type"]; enc || strings.Contains(b.Type, "ENCRYPTED") {
				return nil, fmt.Errorf("the private key is encrypted: decrypt it first (nothing could type its passphrase)")
			}
			switch b.Type {
			case "CERTIFICATE":
				certs = append(certs, b)
			case "PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY":
				keys = append(keys, b)
			case "EC PARAMETERS":
			default:
				return nil, fmt.Errorf("unexpected PEM block %q", printable(b.Type))
			}
		}
		if len(bytes.TrimSpace(rest)) > 0 && bytes.Contains(rest, []byte("-----BEGIN")) {
			return nil, fmt.Errorf("unreadable PEM data")
		}
		if i == 1 && len(key) > 0 && blocks == 0 {
			return nil, fmt.Errorf("the --key file has no PEM private key (PEM only; a DER file or a PKCS#12 file does not work here)")
		}
	}
	if len(certs) == 0 {
		return nil, fmt.Errorf("no certificate in the certificate file")
	}
	if len(keys) != 1 {
		return nil, fmt.Errorf("want exactly one private key (in the certificate file or with --key), found %d", len(keys))
	}
	kb := pem.EncodeToMemory(&pem.Block{Type: keys[0].Type, Bytes: keys[0].Bytes})
	// The key belongs to one of the certificates (not necessarily the
	// first: bundles often list the CA first): that one goes first.
	var cb bytes.Buffer
	first := -1
	for i, b := range certs {
		if _, err := tls.X509KeyPair(pem.EncodeToMemory(&pem.Block{Type: b.Type, Bytes: b.Bytes}), kb); err == nil {
			first = i
			break
		}
	}
	if first < 0 {
		first = 0 // finish reports the mismatch
	}
	order := append([]*pem.Block{certs[first]}, append(append([]*pem.Block{}, certs[:first]...), certs[first+1:]...)...)
	for _, b := range order {
		pem.Encode(&cb, &pem.Block{Type: b.Type, Bytes: b.Bytes})
	}
	return finish(cb.Bytes(), kb, false)
}

func fromP12(data, key []byte) (*ClientCert, error) {
	if len(key) > 0 {
		return nil, fmt.Errorf("a PKCS#12 file holds its own key: do not give --key")
	}
	k, leaf, chain, err := pkcs12.DecodeChain(data, "")
	if errors.Is(err, pkcs12.ErrIncorrectPassword) {
		return nil, fmt.Errorf("the PKCS#12 file needs a passphrase: nothing could type it; export it without a passphrase, or as PEM")
	}
	if err != nil {
		return nil, fmt.Errorf("neither a PEM file nor a PKCS#12 file (%v)", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return nil, fmt.Errorf("PKCS#12 key: %v", err)
	}
	var cb bytes.Buffer
	pem.Encode(&cb, &pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw})
	for _, c := range chain {
		pem.Encode(&cb, &pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
	}
	return finish(cb.Bytes(), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), true)
}

// finish checks that the key belongs to the first certificate.
func finish(certPEM, keyPEM []byte, p12 bool) (*ClientCert, error) {
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("certificate and key do not match or cannot be read: %v", err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, err
	}
	return &ClientCert{CertPEM: certPEM, KeyPEM: keyPEM, Subject: printable(leaf.Subject.String()),
		NotAfter: leaf.NotAfter.UTC().Format("2006-01-02"), FromP12: p12}, nil
}
