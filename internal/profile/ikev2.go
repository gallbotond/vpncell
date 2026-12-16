package profile

import (
	"fmt"
	"net/netip"
	"regexp"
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
	// RemoteTS are the traffic selectors vpncell asks for (what goes into
	// the tunnel); default 0.0.0.0/0.
	RemoteTS []string `toml:"remote_ts"`
	// IPv6 asks for an IPv6 virtual IP too (IK3; true is refused now).
	IPv6         *bool    `toml:"ipv6"`
	IKEProposals []string `toml:"ike_proposals"`
	ESPProposals []string `toml:"esp_proposals"`
	MOBIKE       *bool    `toml:"mobike"`
}

// IKEv2 authentication methods. IK2 implements pubkey; the others come with
// IK3 (DESIGN.md §4.6.9).
const (
	IKEAuthPubkey      = "pubkey"
	IKEAuthPSK         = "psk"
	IKEAuthEAPMSCHAPv2 = "eap-mschapv2"
	IKEAuthEAPTLS      = "eap-tls"

	// MaxIKEProposals limits ike_proposals and esp_proposals; MaxIKETS
	// limits remote_ts.
	MaxIKEProposals = 8
	MaxIKETS        = 16
)

var supportedIKEAuth = map[string]bool{IKEAuthPubkey: true}

// DefaultRemoteTS is the selector of a full tunnel.
var DefaultRemoteTS = []string{"0.0.0.0/0"}

// MOBIKEEnabled reports whether MOBIKE is on (default true).
func (o *IKEv2) MOBIKEEnabled() bool { return o.MOBIKE == nil || *o.MOBIKE }

// RemoteIdentity is the gateway's identity: remote_id, or the server.
func (o *IKEv2) RemoteIdentity() string {
	if o.RemoteID != "" {
		return o.RemoteID
	}
	return o.Server
}

// Selectors returns remote_ts (default 0.0.0.0/0), masked.
func (o *IKEv2) Selectors() []netip.Prefix {
	ts := o.RemoteTS
	if len(ts) == 0 {
		ts = DefaultRemoteTS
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
	if !supportedIKEAuth[o.Auth] {
		switch o.Auth {
		case IKEAuthPSK, IKEAuthEAPMSCHAPv2, IKEAuthEAPTLS:
			return fmt.Errorf("auth: %q is not supported by this version (supported: %s)", o.Auth, IKEAuthPubkey)
		}
		return fmt.Errorf("auth: %q is not supported (supported: %s)", o.Auth, IKEAuthPubkey)
	}
	for _, f := range []struct{ name, path string }{{"ca", o.CA}, {"cert", o.Cert}, {"key", o.Key}} {
		if err := checkAbsPath(f.path); err != nil {
			return fmt.Errorf("%s: %w", f.name, err)
		}
	}
	if o.IPv6 != nil && *o.IPv6 {
		return fmt.Errorf("ipv6: an IPv6 virtual IP is not supported by this version")
	}
	if len(o.RemoteTS) > MaxIKETS {
		return fmt.Errorf("remote_ts: at most %d selectors", MaxIKETS)
	}
	for _, s := range o.RemoteTS {
		pf, err := netip.ParsePrefix(s)
		if err != nil || !pf.Addr().Is4() || pf.Addr().Zone() != "" {
			return fmt.Errorf("remote_ts: %q is not an IPv4 prefix (IPv6 selectors are not supported by this version)", s)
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
