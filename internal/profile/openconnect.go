package profile

import (
	"encoding/base64"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// OpenConnect is a profile's [openconnect] table (DESIGN.md §4.5, §10.1).
// Every field has a fixed meaning; nothing is passed to openconnect as a
// free-form option.
type OpenConnect struct {
	Gateway      string   `toml:"gateway"`
	Protocol     string   `toml:"protocol"`
	ServerCert   []string `toml:"server_cert"`
	AllowedHosts []string `toml:"allowed_hosts"`
	Login        string   `toml:"login"`
	User         string   `toml:"user"`
	Usergroup    string   `toml:"usergroup"`
	PasswordFile string   `toml:"password_file"`
	Cert         string   `toml:"cert"`
	Key          string   `toml:"key"`
	DTLS         *bool    `toml:"dtls"`
	// ReconnectTimeout is openconnect's --reconnect-timeout in seconds
	// (0: DefaultReconnectTimeout).
	ReconnectTimeout int `toml:"reconnect_timeout"`
}

// OpenConnect protocols and login methods.
const (
	ProtocolAnyConnect = "anyconnect"
	// The other vendors (OC8, DESIGN.md §4.5.10): the names are
	// openconnect's own --protocol values.
	ProtocolGlobalProtect = "gp"       // Palo Alto GlobalProtect
	ProtocolPulse         = "pulse"    // Ivanti / Pulse Connect Secure
	ProtocolNC            = "nc"       // Juniper Network Connect
	ProtocolF5            = "f5"       // F5 BIG-IP
	ProtocolFortinet      = "fortinet" // FortiGate SSL VPN
	ProtocolArray         = "array"    // Array Networks

	LoginPasswordFile = "password-file"
	LoginCertificate  = "certificate"
	LoginInteractive  = "interactive"
	LoginSSO          = "sso"

	DefaultReconnectTimeout = 300
	// MaxPins limits server_cert and allowed_hosts.
	MaxPins = 8
)

// supportedLogins are the login methods this build implements; the others
// come with later layers (DESIGN.md §4.5.10).
var supportedLogins = map[string]bool{LoginPasswordFile: true, LoginCertificate: true, LoginInteractive: true, LoginSSO: true}

// Protocols lists the OpenConnect protocols a profile may use, in the order
// messages show them.
var Protocols = []string{ProtocolAnyConnect, ProtocolGlobalProtect, ProtocolPulse, ProtocolNC, ProtocolF5, ProtocolFortinet, ProtocolArray}

// ValidProtocol reports whether p is one of Protocols.
func ValidProtocol(p string) bool {
	for _, q := range Protocols {
		if p == q {
			return true
		}
	}
	return false
}

// ProtocolList is Protocols as "a, b, c" for messages.
func ProtocolList() string { return strings.Join(Protocols, ", ") }

// SSOSupported reports whether login = "sso" works with a protocol:
// vpncell's SSO login is openconnect's --external-browser, which only
// AnyConnect's single-sign-on-v2 uses. openconnect 9.12's GlobalProtect
// SAML flow ignores it (it prints the SAML URL and wants the cookie back
// through a form field), and the other vendors' SAML flows are not covered
// (DESIGN.md §4.5.8, OC8).
func SSOSupported(protocol string) bool { return protocol == ProtocolAnyConnect }

// DTLSEnabled reports whether openconnect may use DTLS (default true).
func (o *OpenConnect) DTLSEnabled() bool { return o.DTLS == nil || *o.DTLS }

// Timeout returns the reconnect timeout in seconds.
func (o *OpenConnect) Timeout() int {
	if o.ReconnectTimeout == 0 {
		return DefaultReconnectTimeout
	}
	return o.ReconnectTimeout
}

// GatewayHost returns the host of the gateway URL (without brackets).
func (o *OpenConnect) GatewayHost() string {
	u, err := url.Parse(o.Gateway)
	if err != nil {
		return ""
	}
	return u.Hostname()
}

func (o *OpenConnect) validate() error {
	if err := CheckGatewayURL(o.Gateway); err != nil {
		return fmt.Errorf("gateway: %w", err)
	}
	if o.Protocol == "" {
		o.Protocol = ProtocolAnyConnect
	}
	if !ValidProtocol(o.Protocol) {
		return fmt.Errorf("protocol: %q is not supported (supported: %s)", o.Protocol, ProtocolList())
	}
	if len(o.ServerCert) == 0 {
		return fmt.Errorf("server_cert: at least one pin-sha256: pin is required")
	}
	if len(o.ServerCert) > MaxPins {
		return fmt.Errorf("server_cert: at most %d pins", MaxPins)
	}
	for _, p := range o.ServerCert {
		if err := CheckPin(p); err != nil {
			return fmt.Errorf("server_cert: %w", err)
		}
	}
	if len(o.AllowedHosts) > MaxPins {
		return fmt.Errorf("allowed_hosts: at most %d hosts", MaxPins)
	}
	for _, h := range o.AllowedHosts {
		if err := CheckHost(h); err != nil {
			return fmt.Errorf("allowed_hosts: %w", err)
		}
	}
	if o.Login == "" {
		return fmt.Errorf("login is required")
	}
	if !supportedLogins[o.Login] {
		return fmt.Errorf("login: %q is not supported by this version (supported: %s, %s, %s, %s)", o.Login, LoginPasswordFile, LoginCertificate, LoginInteractive, LoginSSO)
	}
	if o.Login == LoginSSO && !SSOSupported(o.Protocol) {
		return fmt.Errorf("login: %q works only with protocol = %q (the %s protocol's single sign-on does not use openconnect's --external-browser)", LoginSSO, ProtocolAnyConnect, o.Protocol)
	}
	if o.User != "" {
		if err := CheckLoginName(o.User); err != nil {
			return fmt.Errorf("user: %w", err)
		}
	}
	if o.Usergroup != "" {
		if err := CheckLoginName(o.Usergroup); err != nil {
			return fmt.Errorf("usergroup: %w", err)
		}
	}
	switch o.Login {
	case LoginPasswordFile:
		if o.User == "" {
			return fmt.Errorf("user is required with login = %q", LoginPasswordFile)
		}
		if err := checkAbsPath(o.PasswordFile); err != nil {
			return fmt.Errorf("password_file: %w", err)
		}
	case LoginCertificate:
		if o.Cert == "" {
			return fmt.Errorf("cert is required with login = %q", LoginCertificate)
		}
		fallthrough
	default:
		if o.PasswordFile != "" {
			return fmt.Errorf("password_file is only for login = %q", LoginPasswordFile)
		}
	}
	// A client certificate can go with an automatic login (some gateways
	// ask for both; DESIGN.md §4.5.2). Not with a login the user runs: it
	// runs as the user, and the key is readable by root only.
	if o.Cert != "" && (o.Login == LoginInteractive || o.Login == LoginSSO) {
		return fmt.Errorf("cert: not supported with login = %q (the login runs as the user; the key is root-only)", o.Login)
	}
	if o.Cert != "" {
		if err := checkAbsPath(o.Cert); err != nil {
			return fmt.Errorf("cert: %w", err)
		}
	}
	if o.Key != "" {
		if o.Cert == "" {
			return fmt.Errorf("key needs cert")
		}
		if err := checkAbsPath(o.Key); err != nil {
			return fmt.Errorf("key: %w", err)
		}
	}
	if o.ReconnectTimeout != 0 && (o.ReconnectTimeout < 10 || o.ReconnectTimeout > 86400) {
		return fmt.Errorf("reconnect_timeout: %d out of range (10–86400 s)", o.ReconnectTimeout)
	}
	return nil
}

func checkAbsPath(p string) error {
	if p == "" {
		return fmt.Errorf("missing")
	}
	if !filepath.IsAbs(p) || filepath.Clean(p) != p || hasControl(p) {
		return fmt.Errorf("%q is not a clean absolute path", p)
	}
	return nil
}

func hasControl(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			return true
		}
	}
	return false
}

// CheckGatewayURL checks an OpenConnect gateway URL (DESIGN.md §10.2):
// https://host[:port][/path] only, no user info, query or fragment. The path
// stays (some ASAs choose the user group from it).
func CheckGatewayURL(s string) error {
	if s == "" {
		return fmt.Errorf("missing")
	}
	if len(s) > 1024 {
		return fmt.Errorf("too long")
	}
	if hasControl(s) || strings.ContainsAny(s, " \\\"'`<>{}|^@") || !utf8.ValidString(s) {
		return fmt.Errorf("%q contains characters a URL may not have", s)
	}
	if !strings.HasPrefix(s, "https://") {
		return fmt.Errorf("%q: only https:// URLs are accepted", s)
	}
	u, err := url.Parse(s)
	if err != nil {
		return fmt.Errorf("%q: %v", s, err)
	}
	if u.Scheme != "https" || u.Opaque != "" {
		return fmt.Errorf("%q: only https:// URLs are accepted", s)
	}
	if u.User != nil {
		return fmt.Errorf("%q: user info is not allowed in the URL (use the user setting)", s)
	}
	if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.ContainsAny(s, "?#") {
		return fmt.Errorf("%q: no query or fragment allowed", s)
	}
	if err := CheckHost(u.Hostname()); err != nil {
		return fmt.Errorf("%q: %w", s, err)
	}
	if strings.HasPrefix(u.Host, "[") != strings.Contains(u.Hostname(), ":") {
		return fmt.Errorf("%q: bad host", s)
	}
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != p {
			return fmt.Errorf("%q: bad port", s)
		}
	} else if strings.HasSuffix(u.Host, ":") {
		return fmt.Errorf("%q: bad port", s)
	}
	if u.Path != "" && !strings.HasPrefix(u.Path, "/") {
		return fmt.Errorf("%q: bad path", s)
	}
	return nil
}

// CheckHost checks a host name or IP literal (no brackets, port, scheme or
// path), e.g. an allowed_hosts entry.
func CheckHost(h string) error {
	if h == "" {
		return fmt.Errorf("empty host")
	}
	if a, err := netip.ParseAddr(h); err == nil {
		if a.Zone() != "" {
			return fmt.Errorf("%q: no IPv6 zone allowed", h)
		}
		return nil
	}
	if strings.HasPrefix(h, "-") || strings.HasSuffix(h, ".") || !ValidDomain(h) || net.ParseIP(h) != nil {
		return fmt.Errorf("%q is not a host name or IP address", h)
	}
	// All-numeric labels look like a (malformed) IPv4 address.
	last := h[strings.LastIndex(h, ".")+1:]
	if _, err := strconv.Atoi(last); err == nil {
		return fmt.Errorf("%q is not a host name or IP address", h)
	}
	return nil
}

// CheckPin checks a server certificate pin: "pin-sha256:" and the base64
// SHA-256 of the SubjectPublicKeyInfo. vpncell accepts only complete pins
// (openconnect also takes a prefix; DESIGN.md §10.2).
func CheckPin(p string) error {
	b64, ok := strings.CutPrefix(p, "pin-sha256:")
	if !ok {
		return fmt.Errorf("%q: want pin-sha256:<base64 SHA-256>", p)
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(b64)
	if err != nil || len(raw) != 32 {
		return fmt.Errorf("%q: want pin-sha256: and 44 base64 characters (a complete SHA-256)", p)
	}
	return nil
}

// CheckLoginName checks a gateway user name or user group: printable, no
// control characters or newlines, not starting with "-", at most 256 bytes.
func CheckLoginName(s string) error {
	if s == "" {
		return fmt.Errorf("empty")
	}
	if len(s) > 256 || !utf8.ValidString(s) || hasControl(s) || strings.HasPrefix(s, "-") {
		return fmt.Errorf("%q is not acceptable (printable, at most 256 bytes, not starting with '-')", s)
	}
	for _, r := range s {
		if !unicode.IsPrint(r) {
			return fmt.Errorf("%q is not acceptable (printable characters only)", s)
		}
	}
	return nil
}
