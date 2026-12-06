package importer

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/BurntSushi/toml"
	"github.com/gallbotond/vpncell/internal/profile"
)

// IKEv2 import (DESIGN.md §10.2): vendors have no common client file, so
// vpncell takes its own small TOML file with an allowlist of keys. This
// file's parser is a pure function, unit-tested and fuzzed.

const (
	maxIKEv2Config = 64 << 10
	maxCAFile      = 256 << 10
	maxCAs         = 8
)

// ikeFile is the import file. Pointers tell "absent" from "false".
type ikeFile struct {
	Server       string   `toml:"server"`
	RemoteID     string   `toml:"remote_id"`
	LocalID      string   `toml:"local_id"`
	Auth         string   `toml:"auth"`
	CA           string   `toml:"ca"`
	Cert         string   `toml:"cert"`
	Key          string   `toml:"key"`
	PSKFile      string   `toml:"psk_file"`
	EAPIdentity  string   `toml:"eap_identity"`
	PasswordFile string   `toml:"password_file"`
	RemoteTS     []string `toml:"remote_ts"`
	IPv6         *bool    `toml:"ipv6"`
	IKEProposals []string `toml:"ike_proposals"`
	ESPProposals []string `toml:"esp_proposals"`
	MOBIKE       *bool    `toml:"mobike"`
}

// ikeRejected are keys that are refused with a reason of their own, not
// as "unknown": they run programs or change what vpncell sets itself.
var ikeRejected = map[string]string{
	"updown":         "runs a program as root; vpncell sets its own hook",
	"if_id_in":       "vpncell sets the XFRM interface's if_id",
	"if_id_out":      "vpncell sets the XFRM interface's if_id",
	"if_id":          "vpncell sets the XFRM interface's if_id",
	"mark_in":        "vpncell uses an XFRM interface, not firewall marks",
	"mark_out":       "vpncell uses an XFRM interface, not firewall marks",
	"mark":           "vpncell uses an XFRM interface, not firewall marks",
	"vips":           "vpncell asks for the virtual IP itself",
	"local_addrs":    "vpncell lets the host choose the source address",
	"local_port":     "charon uses random ports so it never competes for 500/4500",
	"remote_port":    "the gateway's IKE port is 500 (4500 with NAT-T)",
	"start_action":   "vpncell starts and stops the connection itself",
	"close_action":   "vpncell sets it",
	"dpd_action":     "vpncell sets it",
	"install_policy": "vpncell sets it",
	"policies":       "vpncell sets it",
	"version":        "only IKEv2 is supported (no IKEv1, no XAuth)",
	"aggressive":     "IKEv1 aggressive mode is not supported",
	"xauth":          "IKEv1 XAuth is not supported",
	"script":         "runs a program as root",
	"command":        "runs a program as root",
}

// weak and legacy proposal tokens (DESIGN.md §10.2).
var (
	ikeWeakExact    = map[string]bool{"des": true, "null": true}
	ikeWeakPrefixes = []string{"modp768", "modp1024", "3des", "des3", "md5", "prfmd5"} // also modp1024s160, md5_128, …
	ikeLegacy       = []string{"sha1", "prfsha1"}                                      // also sha1_160
)

func hasPrefixIn(t string, ps []string) bool {
	for _, p := range ps {
		if strings.HasPrefix(t, p) {
			return true
		}
	}
	return false
}

// IKEv2Config is a checked IKEv2 import. The certificate and key are
// stored root-only; the rest becomes the profile's [ikev2] table.
type IKEv2Config struct {
	Server, RemoteID, LocalID, Auth string
	CA                              []byte // the CAs to pin, PEM
	Cert                            []byte // the client certificate, then any chain, PEM
	Key                             []byte // PEM
	RemoteTS                        []string
	IKEProposals, ESPProposals      []string
	MOBIKE                          bool
	Subject, NotAfter               string // of the client certificate
}

// IKEv2FileRefs returns the file names an import file refers to, as
// written, so that the client can read them. A file that does not parse
// refers to none (ParseIKEv2 reports it).
func IKEv2FileRefs(config string) []string {
	var f ikeFile
	if len(config) > maxIKEv2Config {
		return nil
	}
	if _, err := toml.Decode(config, &f); err != nil {
		return nil
	}
	var out []string
	for _, r := range []string{f.CA, f.Cert, f.Key, f.PSKFile, f.PasswordFile} {
		if r != "" {
			out = append(out, r)
		}
	}
	return out
}

// ParseIKEv2 checks an IKEv2 import file. files maps each file name the
// import file refers to (as written there) to its content. Secrets never
// appear in the report or in errors.
func ParseIKEv2(config string, files map[string]string) (*IKEv2Config, *Report, error) {
	rep := &Report{}
	var rej []string
	if len(config) > maxIKEv2Config {
		return nil, rep, &ImportError{Reasons: []string{fmt.Sprintf("the import file is larger than %d KiB", maxIKEv2Config>>10)}}
	}
	var f ikeFile
	md, err := toml.Decode(config, &f)
	if err != nil {
		return nil, rep, &ImportError{Reasons: []string{"import file: " + printable(firstLineOf(err.Error()))}}
	}
	var unknown []string
	seenKeys := map[string]bool{}
	for _, k := range md.Undecoded() {
		top := k[0]
		if seenKeys[top] {
			continue
		}
		seenKeys[top] = true
		if why, ok := ikeRejected[top]; ok {
			rej = append(rej, fmt.Sprintf("%s: %s", printable(top), why))
		} else {
			unknown = append(unknown, printable(top))
		}
	}
	sort.Strings(unknown)
	if len(unknown) > 0 {
		rej = append(rej, "unknown keys: "+strings.Join(unknown, ", "))
	}
	for _, k := range []string{"psk_file", "eap_identity", "password_file"} {
		if md.IsDefined(k) {
			rej = append(rej, k+": not supported by this version (PSK and EAP logins come later)")
		}
	}
	c := &IKEv2Config{Server: f.Server, RemoteID: f.RemoteID, LocalID: f.LocalID, Auth: f.Auth, MOBIKE: f.MOBIKE == nil || *f.MOBIKE}
	if err := profile.CheckIKEServer(f.Server); err != nil {
		rej = append(rej, "server: "+err.Error())
	}
	if f.RemoteID != "" {
		if err := profile.CheckIKEIdentity(f.RemoteID); err != nil {
			rej = append(rej, "remote_id: "+err.Error())
		}
	}
	if f.LocalID != "" {
		if err := profile.CheckIKEIdentity(f.LocalID); err != nil {
			rej = append(rej, "local_id: "+err.Error())
		}
	}
	switch f.Auth {
	case "":
		c.Auth = profile.IKEAuthPubkey
	case profile.IKEAuthPubkey:
	case profile.IKEAuthPSK, profile.IKEAuthEAPMSCHAPv2, profile.IKEAuthEAPTLS:
		rej = append(rej, fmt.Sprintf("auth = %q is not supported by this version (supported: %s)", f.Auth, profile.IKEAuthPubkey))
	default:
		rej = append(rej, fmt.Sprintf("auth = %q is not supported (supported: %s)", printable(f.Auth), profile.IKEAuthPubkey))
	}
	if f.IPv6 != nil && *f.IPv6 {
		rej = append(rej, "ipv6 = true: an IPv6 virtual IP is not supported by this version (set ipv6 = false or leave it out)")
	}
	if f.IPv6 == nil {
		rep.Warnings = append(rep.Warnings, "no IPv6 virtual IP is requested (IPv6 inside the tunnel is not supported by this version); IPv6 fails closed in the profile")
	}

	// Files. Each is read by the client; a name that is not in files was
	// not given.
	get := func(key, name string) ([]byte, bool) {
		if name == "" {
			rej = append(rej, key+": missing (the gateway's CA, the client certificate and its key are required for auth = pubkey)")
			return nil, false
		}
		if len(name) > 4096 || hasCtlString(name) {
			rej = append(rej, key+": not a file name")
			return nil, false
		}
		b, ok := files[name]
		if !ok {
			rej = append(rej, fmt.Sprintf("%s: file %s was not read", key, printable(name)))
			return nil, false
		}
		return []byte(b), true
	}
	if ca, ok := get("ca", f.CA); ok {
		pemCA, warns, err := CheckCABundle(ca)
		if err != nil {
			rej = append(rej, "ca: "+err.Error())
		} else {
			c.CA = pemCA
			rep.Warnings = append(rep.Warnings, warns...)
		}
	}
	cert, okCert := get("cert", f.Cert)
	var key []byte
	okKey := false
	if f.Key != "" {
		key, okKey = get("key", f.Key)
	} else if okCert {
		okKey = true // the key may be in the certificate file; CheckClientCert says
	}
	if okCert && okKey {
		cc, err := CheckClientCert(cert, key)
		if err != nil {
			rej = append(rej, "cert: "+err.Error())
		} else {
			c.Cert, c.Key, c.Subject, c.NotAfter = cc.CertPEM, cc.KeyPEM, cc.Subject, cc.NotAfter
			if t, err := time.Parse("2006-01-02", cc.NotAfter); err == nil && t.Before(time.Now()) {
				rep.Warnings = append(rep.Warnings, "the client certificate expired on "+cc.NotAfter)
			}
			if c.LocalID == "" {
				rep.Warnings = append(rep.Warnings, "no local_id: charon identifies itself by the certificate's subject ("+cc.Subject+"); set local_id if the gateway expects another identity")
			}
		}
	}

	// Selectors.
	seen := map[string]bool{}
	if len(f.RemoteTS) > profile.MaxIKETS {
		rej = append(rej, fmt.Sprintf("remote_ts: at most %d selectors", profile.MaxIKETS))
	}
	for _, s := range f.RemoteTS {
		pf, err := netip.ParsePrefix(s)
		if err != nil || !pf.Addr().Is4() || pf.Addr().Zone() != "" {
			rej = append(rej, fmt.Sprintf("remote_ts: %q is not an IPv4 prefix (IPv6 selectors are not supported by this version)", printable(s)))
			continue
		}
		if m := pf.Masked().String(); !seen[m] {
			seen[m] = true
			c.RemoteTS = append(c.RemoteTS, m)
		}
	}
	if len(c.RemoteTS) == 0 {
		c.RemoteTS = append([]string{}, profile.DefaultRemoteTS...)
	}

	// Proposals.
	for _, l := range []struct {
		key  string
		in   []string
		dest *[]string
	}{{"ike_proposals", f.IKEProposals, &c.IKEProposals}, {"esp_proposals", f.ESPProposals, &c.ESPProposals}} {
		if len(l.in) > profile.MaxIKEProposals {
			rej = append(rej, fmt.Sprintf("%s: at most %d proposals", l.key, profile.MaxIKEProposals))
			continue
		}
		for _, p := range l.in {
			if err := profile.CheckIKEProposal(p); err != nil {
				rej = append(rej, l.key+": "+printableErr(err))
				continue
			}
			bad, legacy := weakTokens(p)
			if len(bad) > 0 {
				rej = append(rej, fmt.Sprintf("%s: %q uses weak algorithms (%s)", l.key, p, strings.Join(bad, ", ")))
				continue
			}
			if len(legacy) > 0 {
				rep.Warnings = append(rep.Warnings, fmt.Sprintf("%s: %q uses %s, which is legacy", l.key, p, strings.Join(legacy, ", ")))
			}
			*l.dest = append(*l.dest, p)
		}
	}
	if len(rej) > 0 {
		return nil, rep, &ImportError{Reasons: rej}
	}
	rep.Kept = append(rep.Kept, "server "+c.Server, "auth "+c.Auth, "CA (pinned for this gateway only)", "client certificate and key (stored root-only)")
	if c.RemoteID != "" {
		rep.Kept = append(rep.Kept, "remote_id "+c.RemoteID)
	}
	if c.LocalID != "" {
		rep.Kept = append(rep.Kept, "local_id "+c.LocalID)
	}
	rep.Kept = append(rep.Kept, "remote_ts "+strings.Join(c.RemoteTS, ", "))
	if len(c.IKEProposals)+len(c.ESPProposals) > 0 {
		rep.Kept = append(rep.Kept, fmt.Sprintf("%d IKE and %d ESP proposals", len(c.IKEProposals), len(c.ESPProposals)))
	}
	return c, rep, nil
}

// weakTokens lists the weak and the legacy algorithm names in a proposal.
func weakTokens(p string) (weak, legacy []string) {
	for _, t := range strings.Split(strings.TrimSuffix(p, "!"), "-") {
		// A key length or an integrity length suffix does not change the
		// algorithm: "aes256gcm16", "sha256_128".
		switch {
		case ikeWeakExact[t] || hasPrefixIn(t, ikeWeakPrefixes):
			weak = append(weak, t)
		case hasPrefixIn(t, ikeLegacy):
			legacy = append(legacy, t)
		}
	}
	return weak, legacy
}

// CheckCABundle checks a CA file: PEM certificates only (no key, nothing
// else), at most maxCAs. It returns the certificates re-encoded, and
// warnings (not a CA, not valid now).
func CheckCABundle(data []byte) ([]byte, []string, error) {
	if len(data) == 0 {
		return nil, nil, fmt.Errorf("empty CA file")
	}
	if len(data) > maxCAFile {
		return nil, nil, fmt.Errorf("CA file larger than %d KiB", maxCAFile>>10)
	}
	var out bytes.Buffer
	var warns []string
	rest := data
	n := 0
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		if b.Type != "CERTIFICATE" {
			return nil, nil, fmt.Errorf("unexpected PEM block %q (only CA certificates belong here; never a private key)", printable(b.Type))
		}
		cert, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return nil, nil, fmt.Errorf("unreadable certificate: %v", printableErr(err))
		}
		n++
		if n > maxCAs {
			return nil, nil, fmt.Errorf("more than %d certificates in the CA file", maxCAs)
		}
		name := printable(cert.Subject.String())
		now := time.Now()
		switch {
		case now.After(cert.NotAfter):
			warns = append(warns, fmt.Sprintf("the CA certificate %q expired on %s", name, cert.NotAfter.UTC().Format("2006-01-02")))
		case now.Before(cert.NotBefore):
			warns = append(warns, fmt.Sprintf("the CA certificate %q is not valid before %s", name, cert.NotBefore.UTC().Format("2006-01-02")))
		}
		if !cert.IsCA {
			warns = append(warns, fmt.Sprintf("the certificate %q is not marked as a CA; charon pins it as given", name))
		}
		pem.Encode(&out, &pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
	}
	if n == 0 {
		return nil, nil, fmt.Errorf("no PEM certificate in the CA file")
	}
	if len(bytes.TrimSpace(rest)) > 0 && bytes.Contains(rest, []byte("-----BEGIN")) {
		return nil, nil, fmt.Errorf("unreadable PEM data")
	}
	return out.Bytes(), warns, nil
}

func firstLineOf(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

func printableErr(err error) string { return printable(err.Error()) }

func hasCtlString(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}
