package profile

import (
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
)

// IKEv2 is a profile's [ikev2] table (DESIGN.md §4.6, §10.1). Every field
// has a fixed meaning; nothing is passed to charon as a free-form option.
// The files are in the profile's secrets folder and are given to charon
// over vici by the daemon (charon never reads them).
type IKEv2 struct {
	Server   string `toml:"server"`
	RemoteID string `toml:"remote_id"`
	LocalID  string `toml:"local_id"`
	Auth     string `toml:"auth"`
	CA       string `toml:"ca"`
	Cert     string `toml:"cert"`
	Key      string `toml:"key"`
	// PSKFile holds the pre-shared key (auth = psk), PasswordFile the
	// password of EAPIdentity (auth = eap-mschapv2, eap-gtc): the first line.
	PSKFile      string `toml:"psk_file"`
	EAPIdentity  string `toml:"eap_identity"`
	PasswordFile string `toml:"password_file"`
	// Login says where the password of eap-mschapv2 and eap-gtc comes from:
	// password-file (default) or interactive (typed in `vpncell login`, never
	// stored). ReusePassword: what is typed is a password that stays valid, not
	// a one-time code, so the daemon may log in with it again (DESIGN.md
	// §4.6.7).
	Login         string `toml:"login"`
	ReusePassword bool   `toml:"reuse_password"`
	// RemoteTS are the traffic selectors vpncell asks for (what goes into
	// the tunnel); default 0.0.0.0/0, and ::/0 with ipv6.
	RemoteTS []string `toml:"remote_ts"`
	// IPv6 asks for an IPv6 virtual IP too (default: no, so that profiles
	// written before it existed keep their meaning; the import writes it).
	IPv6         *bool    `toml:"ipv6"`
	IKEProposals []string `toml:"ike_proposals"`
	ESPProposals []string `toml:"esp_proposals"`
	MOBIKE       *bool    `toml:"mobike"`
}

// IKEv2 authentication methods (DESIGN.md §4.6.7).
const (
	IKEAuthPubkey      = "pubkey"
	IKEAuthPSK         = "psk"
	IKEAuthEAPMSCHAPv2 = "eap-mschapv2"
	IKEAuthEAPGTC      = "eap-gtc"
	IKEAuthEAPTLS      = "eap-tls"

	// MaxIKEProposals limits ike_proposals and esp_proposals; MaxIKETS
	// limits remote_ts.
	MaxIKEProposals = 8
	MaxIKETS        = 16
)

// IKEAuths lists the supported methods, for messages.
const IKEAuths = IKEAuthPubkey + ", " + IKEAuthPSK + ", " + IKEAuthEAPMSCHAPv2 + ", " + IKEAuthEAPGTC + ", " + IKEAuthEAPTLS

// IKEAuthKeys returns the credential keys a method uses (ok: it is
// supported). Any other credential key is refused, so that a file never
// says one thing and does another.
func IKEAuthKeys(auth string) (keys []string, ok bool) {
	keys, ok = map[string][]string{
		IKEAuthPubkey:      {"ca", "cert", "key"},
		IKEAuthPSK:         {"psk_file"},
		IKEAuthEAPMSCHAPv2: {"ca", "eap_identity", "password_file"},
		IKEAuthEAPGTC:      {"ca", "eap_identity", "password_file"},
		IKEAuthEAPTLS:      {"ca", "cert", "key"},
	}[auth]
	return keys, ok
}

// IKEPasswordAuth reports whether a method logs in with a user name and a
// password (or a one-time code), which can be typed.
func IKEPasswordAuth(auth string) bool {
	return auth == IKEAuthEAPMSCHAPv2 || auth == IKEAuthEAPGTC
}

// CheckIKELogin checks login and reuse_password for a method and returns the
// credential keys the profile uses: a typed password has no password_file.
func CheckIKELogin(auth, login string, reuse bool) ([]string, error) {
	keys, ok := IKEAuthKeys(auth)
	if !ok {
		return nil, fmt.Errorf("auth: %q is not supported (supported: %s)", auth, IKEAuths)
	}
	if reuse && login != LoginInteractive {
		return keys, fmt.Errorf("reuse_password: only used with login = %q", LoginInteractive)
	}
	if login == "" {
		return keys, nil
	}
	if !IKEPasswordAuth(auth) {
		return keys, fmt.Errorf("login: not used with auth = %q", auth)
	}
	switch login {
	case LoginPasswordFile:
	case LoginInteractive:
		keys = slices.DeleteFunc(slices.Clone(keys), func(k string) bool { return k == "password_file" })
	default:
		return keys, fmt.Errorf("login: %q is not supported (supported: %s, %s)", login, LoginPasswordFile, LoginInteractive)
	}
	return keys, nil
}

// Interactive reports whether a user types the password (vpncell login).
func (o *IKEv2) Interactive() bool { return o.Login == LoginInteractive }

// CredentialKeys are the credential keys the profile uses.
func (o *IKEv2) CredentialKeys() []string {
	keys, _ := CheckIKELogin(o.Auth, o.Login, o.ReusePassword)
	return keys
}

// DefaultRemoteTS is the selector of a full tunnel, DefaultRemoteTS6 its
// IPv6 half (with ipv6 = true).
var (
	DefaultRemoteTS  = []string{"0.0.0.0/0"}
	DefaultRemoteTS6 = []string{"::/0"}
)

// WantIPv6 reports whether the profile asks for an IPv6 virtual IP.
func (o *IKEv2) WantIPv6() bool { return o.IPv6 != nil && *o.IPv6 }

// LocalIdentity is the identity vpncell sends: local_id, or for
// password logins the user name. Empty: charon uses the certificate's subject
// (pubkey, eap-tls) or the host's address (psk).
func (o *IKEv2) LocalIdentity() string {
	if o.LocalID == "" && IKEPasswordAuth(o.Auth) {
		return o.EAPIdentity
	}
	return o.LocalID
}

// MOBIKEEnabled reports whether MOBIKE is on (default true).
func (o *IKEv2) MOBIKEEnabled() bool { return o.MOBIKE == nil || *o.MOBIKE }

// RemoteIdentity is the gateway's identity: remote_id, or the server.
func (o *IKEv2) RemoteIdentity() string {
	if o.RemoteID != "" {
		return o.RemoteID
	}
	return o.Server
}

// Selectors returns remote_ts (default: everything), masked.
func (o *IKEv2) Selectors() []netip.Prefix {
	ts := o.RemoteTS
	if len(ts) == 0 {
		ts = DefaultRemoteTS
		if o.WantIPv6() {
			ts = append(append([]string{}, ts...), DefaultRemoteTS6...)
		}
	}
	out := make([]netip.Prefix, 0, len(ts))
	for _, s := range ts {
		if pf, err := netip.ParsePrefix(s); err == nil {
			out = append(out, pf.Masked())
		}
	}
	return out
}

func (o *IKEv2) validate() error {
	if err := CheckIKEServer(o.Server); err != nil {
		return fmt.Errorf("server: %w", err)
	}
	if o.RemoteID != "" {
		if err := CheckIKEIdentity(o.RemoteID); err != nil {
			return fmt.Errorf("remote_id: %w", err)
		}
	}
	if o.LocalID != "" {
		if err := CheckIKEIdentity(o.LocalID); err != nil {
			return fmt.Errorf("local_id: %w", err)
		}
	}
	if o.Auth == "" {
		o.Auth = IKEAuthPubkey
	}
	keys, err := CheckIKELogin(o.Auth, o.Login, o.ReusePassword)
	if err != nil {
		return err
	}
	need := map[string]bool{}
	for _, k := range keys {
		need[k] = true
	}
	for _, f := range []struct{ name, val string }{{"ca", o.CA}, {"cert", o.Cert}, {"key", o.Key}, {"psk_file", o.PSKFile}, {"password_file", o.PasswordFile}} {
		if !need[f.name] {
			if f.val != "" {
				if f.name == "password_file" && o.Interactive() {
					return fmt.Errorf("%s: not used with login = %q", f.name, o.Login)
				}
				return fmt.Errorf("%s: not used with auth = %q", f.name, o.Auth)
			}
			continue
		}
		if err := checkAbsPath(f.val); err != nil {
			return fmt.Errorf("%s: %w", f.name, err)
		}
	}
	if need["eap_identity"] {
		if err := CheckEAPIdentity(o.EAPIdentity); err != nil {
			return fmt.Errorf("eap_identity: %w", err)
		}
	} else if o.EAPIdentity != "" {
		return fmt.Errorf("eap_identity: not used with auth = %q", o.Auth)
	}
	if len(o.RemoteTS) > MaxIKETS {
		return fmt.Errorf("remote_ts: at most %d selectors", MaxIKETS)
	}
	for _, s := range o.RemoteTS {
		if _, err := CheckIKESelector(s, o.WantIPv6()); err != nil {
			return fmt.Errorf("remote_ts: %w", err)
		}
	}
	for _, l := range []struct {
		name string
		ps   []string
	}{{"ike_proposals", o.IKEProposals}, {"esp_proposals", o.ESPProposals}} {
		if len(l.ps) > MaxIKEProposals {
			return fmt.Errorf("%s: at most %d proposals", l.name, MaxIKEProposals)
		}
		for _, p := range l.ps {
			if err := CheckIKEProposal(p); err != nil {
				return fmt.Errorf("%s: %w", l.name, err)
			}
		}
	}
	return nil
}

// CheckIKEServer checks the gateway's host name or IP address (no port,
// no brackets, no identity prefix).
func CheckIKEServer(s string) error {
	if s == "" {
		return fmt.Errorf("missing")
	}
	if len(s) > 253 {
		return fmt.Errorf("too long")
	}
	return CheckHost(s)
}

var ikeIDRE = regexp.MustCompile(`^[A-Za-z0-9_]([A-Za-z0-9._@+-]{0,253}[A-Za-z0-9_])?$`)

// CheckIKEIdentity checks a remote_id or local_id: a host name, an IP
// address or an e-mail address. strongSwan's identity prefixes (fqdn:,
// keyid:, %any, a leading '@') and distinguished names are not accepted.
func CheckIKEIdentity(s string) error {
	if s == "" {
		return fmt.Errorf("empty")
	}
	if a, err := netip.ParseAddr(s); err == nil && a.Zone() == "" {
		return nil
	}
	if !ikeIDRE.MatchString(s) || strings.Count(s, "@") > 1 {
		return fmt.Errorf("%q: want a host name, an IP address or an e-mail address (no prefixes, no distinguished names)", s)
	}
	return nil
}

// CheckIKESelector checks one remote_ts entry and returns it masked. IPv6
// ones need ipv6 = true: without an IPv6 virtual IP nothing could use them.
func CheckIKESelector(s string, ipv6 bool) (netip.Prefix, error) {
	pf, err := netip.ParsePrefix(s)
	if err != nil || pf.Addr().Zone() != "" || pf.Addr().Is4In6() {
		return netip.Prefix{}, fmt.Errorf("%q is not an address prefix (e.g. 10.0.0.0/8)", s)
	}
	if pf.Addr().Is6() && !ipv6 {
		return netip.Prefix{}, fmt.Errorf("%q is IPv6: it needs ipv6 = true", s)
	}
	return pf.Masked(), nil
}

var eapIDRE = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._@+\\-]{0,252}$`)

// CheckEAPIdentity checks an EAP user name: like an identity, and also
// DOMAIN\user. strongSwan would read '=', ':', '%', '#' and a leading '@'
// as something else, so they are refused.
func CheckEAPIdentity(s string) error {
	if s == "" {
		return fmt.Errorf("missing (the user name)")
	}
	if !eapIDRE.MatchString(s) || strings.Count(s, "@") > 1 || strings.Count(s, `\`) > 1 || strings.HasSuffix(s, `\`) {
		return fmt.Errorf("%q: want a user name: letters, digits and . _ @ + - , or DOMAIN\\user", s)
	}
	return nil
}

var ikeProposalRE = regexp.MustCompile(`^[a-z0-9_]+(-[a-z0-9_]+){0,7}!?$`)

// CheckIKEProposal checks the syntax of one strongSwan proposal string
// ("aes256-sha256-modp2048", "aes256gcm16-prfsha256-ecp256", optionally
// ending in "!"). Whether the algorithms exist is for charon to say; weak
// ones are the importer's business (DESIGN.md §10.2).
func CheckIKEProposal(p string) error {
	if len(p) > 128 || !ikeProposalRE.MatchString(p) {
		return fmt.Errorf("%q is not a proposal (lowercase algorithm names joined by '-', e.g. aes256-sha256-modp2048)", p)
	}
	return nil
}
