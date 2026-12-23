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
	Login        string   `toml:"login"`
	ReusePW      bool     `toml:"reuse_password"`
	RemoteTS     []string `toml:"remote_ts"`
	IPv6         *bool    `toml:"ipv6"`
	IKEProposals []string `toml:"ike_proposals"`
	ESPProposals []string `toml:"esp_proposals"`
	MOBIKE       *bool    `toml:"mobike"`
	DNSSearch    []string `toml:"dns_search"`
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

// minPSK is the length below which a pre-shared key gets a warning: whoever
// answers in the gateway's place can test guesses offline.
const minPSK = 20

// IKEv2Config is a checked IKEv2 import. The certificate, key and secrets
// are stored root-only (each empty when auth does not use it); the rest
// becomes the profile's [ikev2] table.
type IKEv2Config struct {
	Server, RemoteID, LocalID, Auth string
	CA                              []byte // the CAs to pin, PEM
	Cert                            []byte // the client certificate, then any chain, PEM
	Key                             []byte // PEM
	RemoteTS                        []string
	IKEProposals, ESPProposals      []string
	MOBIKE                          bool
	IPv6                            bool
	EAPIdentity                     string
	PSK, Password                   string   // secrets: stored root-only, never reported
	Login                           string   // "interactive": the user types the password
	ReusePassword                   bool     // … and it stays valid
	DNSSearch                       []string // charon does not pass on pushed search domains
	Subject, NotAfter               string   // of the client certificate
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
	for _, r := range []string{f.CA, f.Cert, f.Key, f.PSKFile, f.PasswordFile} { // interactive: ParseIKEv2 refuses a password_file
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
	if c.Auth == "" {
		c.Auth = profile.IKEAuthPubkey
	}
	keys, okAuth := profile.IKEAuthKeys(c.Auth)
	if !okAuth {
		rej = append(rej, fmt.Sprintf("auth = %q is not supported (supported: %s)", printable(f.Auth), profile.IKEAuths))
	}
	c.Login, c.ReusePassword = f.Login, f.ReusePW
	if okAuth {
		var err error
		if keys, err = profile.CheckIKELogin(c.Auth, f.Login, f.ReusePW); err != nil {
			rej = append(rej, printableErr(err))
		}
	}
	interactive := f.Login == profile.LoginInteractive
	need := map[string]bool{}
	for _, k := range keys {
		need[k] = true
	}
	for _, k := range []string{"ca", "cert", "key", "psk_file", "eap_identity", "password_file"} {
		if k == "password_file" && interactive && okAuth && md.IsDefined(k) {
			rej = append(rej, fmt.Sprintf("%s: not used with login = %q (the user types the password)", k, f.Login))
		} else if okAuth && !need[k] && md.IsDefined(k) {
			rej = append(rej, fmt.Sprintf("%s: not used with auth = %q (remove it, or choose another auth)", k, c.Auth))
		}
	}

	// IPv6: asked for unless the file says no, or names only IPv4 selectors.
	// A gateway without IPv6 just assigns no address.
	if f.IPv6 != nil {
		c.IPv6 = *f.IPv6
	} else {
		c.IPv6 = len(f.RemoteTS) == 0
		for _, s := range f.RemoteTS {
			if pf, err := netip.ParsePrefix(s); err == nil && pf.Addr().Is6() {
				c.IPv6 = true
			}
		}
	}
	if !c.IPv6 {
		rep.Warnings = append(rep.Warnings, "no IPv6 virtual IP is requested; IPv6 fails closed in the profile")
	}

	// Files. Each is read by the client; a name that is not in files was
	// not given.
	get := func(key, name string) ([]byte, bool) {
		if name == "" {
			rej = append(rej, fmt.Sprintf("%s: missing (auth = %q needs %s)", key, c.Auth, strings.Join(keys, ", ")))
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
	if need["ca"] {
		if ca, ok := get("ca", f.CA); ok {
			pemCA, warns, err := CheckCABundle(ca)
			if err != nil {
				rej = append(rej, "ca: "+err.Error())
			} else {
				c.CA = pemCA
				rep.Warnings = append(rep.Warnings, warns...)
			}
		}
	}
	var cert, key []byte
	okCert, okKey := false, false
	if need["cert"] {
		cert, okCert = get("cert", f.Cert)
		if f.Key != "" {
			key, okKey = get("key", f.Key)
		} else if okCert {
			okKey = true // the key may be in the certificate file; CheckClientCert says
		}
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
			if c.Auth == profile.IKEAuthEAPTLS && c.LocalID != "" && !certHasName(cc.CertPEM, c.LocalID) {
				rej = append(rej, fmt.Sprintf("local_id: the client certificate is not issued for %s (auth = eap-tls finds the certificate by this name: use one of its alternative names, or leave local_id out)", c.LocalID))
			}
			if c.LocalID == "" {
				rep.Warnings = append(rep.Warnings, "no local_id: charon identifies itself by the certificate's subject ("+cc.Subject+"); set local_id if the gateway expects another identity")
			}
		}
	}

	secret := func(key, name string) string {
		b, ok := get(key, name)
		if !ok {
			return ""
		}
		line, err := firstLine(string(b))
		if err != nil {
			rej = append(rej, key+": "+err.Error())
			return ""
		}
		return line
	}
	if need["psk_file"] {
		if c.PSK = secret("psk_file", f.PSKFile); c.PSK != "" {
			if len(c.PSK) < minPSK {
				rep.Warnings = append(rep.Warnings, fmt.Sprintf("the pre-shared key is shorter than %d bytes: whoever answers in the gateway's place can guess it offline; use a long random one", minPSK))
			}
			if strings.HasPrefix(c.PSK, "0x") || strings.HasPrefix(c.PSK, "0s") {
				rep.Warnings = append(rep.Warnings, "the pre-shared key starts with 0x or 0s: vpncell uses it as written and does not decode it as strongSwan's files do")
			}
		}
		if c.LocalID == "" {
			rep.Warnings = append(rep.Warnings, "no local_id: charon identifies itself by this computer's address; set local_id if the gateway expects another identity")
		}
	}
	if need["eap_identity"] {
		c.EAPIdentity = f.EAPIdentity
		if err := profile.CheckEAPIdentity(f.EAPIdentity); err != nil {
			rej = append(rej, "eap_identity: "+printableErr(err))
		}
	}
	if need["password_file"] {
		c.Password = secret("password_file", f.PasswordFile)
		for _, r := range c.Password {
			if r > 0x7e && c.Auth == profile.IKEAuthEAPMSCHAPv2 {
				rep.Warnings = append(rep.Warnings, "the password has characters outside ASCII: strongSwan does not convert them for MSCHAPv2, so the gateway may refuse it")
				break
			}
		}
	}
	for _, d := range f.DNSSearch {
		if d == "" || !profile.ValidDomain(d) {
			rej = append(rej, fmt.Sprintf("dns_search: %q is not a domain", printable(d)))
			continue
		}
		c.DNSSearch = append(c.DNSSearch, d)
	}

	// Selectors.
	seen := map[string]bool{}
	if len(f.RemoteTS) > profile.MaxIKETS {
		rej = append(rej, fmt.Sprintf("remote_ts: at most %d selectors", profile.MaxIKETS))
	}
	for _, s := range f.RemoteTS {
		pf, err := profile.CheckIKESelector(s, c.IPv6)
		if err != nil {
			rej = append(rej, "remote_ts: "+printableErr(err))
			continue
		}
		if m := pf.String(); !seen[m] {
			seen[m] = true
			c.RemoteTS = append(c.RemoteTS, m)
		}
	}
	if len(c.RemoteTS) == 0 {
		c.RemoteTS = append([]string{}, profile.DefaultRemoteTS...)
		if c.IPv6 {
			c.RemoteTS = append(c.RemoteTS, profile.DefaultRemoteTS6...)
		}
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
	rep.Kept = append(rep.Kept, "server "+c.Server, "auth "+c.Auth)
	if len(c.CA) > 0 {
		rep.Kept = append(rep.Kept, "CA (pinned for this gateway only)")
	}
	if len(c.Cert) > 0 {
		rep.Kept = append(rep.Kept, "client certificate and key (stored root-only)")
	}
	if c.PSK != "" {
		rep.Kept = append(rep.Kept, "pre-shared key (stored root-only)")
	}
	if c.EAPIdentity != "" {
		rep.Kept = append(rep.Kept, "eap_identity "+c.EAPIdentity)
	}
	if c.Password != "" {
		rep.Kept = append(rep.Kept, "password (stored root-only)")
	}
	if c.ReusePassword {
		rep.Kept = append(rep.Kept, "login interactive: the user types the password (vpncell login), and vpncell reconnects with it (reuse_password)")
	} else if interactive {
		rep.Kept = append(rep.Kept, "login interactive: the user types the password or one-time code for each connection (vpncell login)")
	}
	if c.Auth == profile.IKEAuthEAPGTC {
		rep.Warnings = append(rep.Warnings, "eap-gtc shows the password to the gateway in readable form (inside IKEv2's encryption, after vpncell has checked the gateway's certificate)")
	}
	if c.RemoteID != "" {
		rep.Kept = append(rep.Kept, "remote_id "+c.RemoteID)
	}
	if c.LocalID != "" {
		rep.Kept = append(rep.Kept, "local_id "+c.LocalID)
	}
	rep.Kept = append(rep.Kept, "remote_ts "+strings.Join(c.RemoteTS, ", "))
	if len(c.DNSSearch) > 0 {
		rep.Kept = append(rep.Kept, "dns_search "+strings.Join(c.DNSSearch, ", "))
	}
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

// certHasName reports whether the first certificate has the identity as an
// alternative name.
func certHasName(certPEM []byte, id string) bool {
	b, _ := pem.Decode(certPEM)
	if b == nil {
		return false
	}
	cert, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		return false
	}
	names := append(append([]string{}, cert.DNSNames...), cert.EmailAddresses...)
	for _, ip := range cert.IPAddresses {
		names = append(names, ip.String())
	}
	for _, n := range names {
		if strings.EqualFold(n, id) {
			return true
		}
	}
	return false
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
