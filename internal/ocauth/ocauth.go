// Package ocauth handles the login phase of OpenConnect profiles (DESIGN.md
// §4.5.2, §4.5.8): it parses what `openconnect --authenticate` prints and
// checks it against the profile before a cookie is used. It is portable;
// the tunnel side lives in internal/backend/openconnect.
package ocauth

import (
	"fmt"
	"net/netip"
	"net/url"
	"strings"

	"github.com/gallbotond/vpncell/internal/profile"
)

// Result is the five assignments `openconnect --authenticate` prints on
// stdout (DESIGN.md §4.5.1). Cookie is a secret: never log or print it.
type Result struct {
	Cookie      string
	Host        string
	ConnectURL  string
	Fingerprint string
	Resolve     string
}

// MaxCookie is the largest cookie accepted (DESIGN.md §4.5.8 step 5).
const MaxCookie = 4096

// Parse reads the shell assignments of `openconnect --authenticate`. Each
// line is NAME='value' (openconnect quotes with single quotes and writes an
// embedded quote as '\”). Unknown names are ignored; COOKIE is required.
// Errors never contain a value.
func Parse(stdout string) (Result, error) {
	var r Result
	seen := map[string]bool{}
	for _, line := range strings.Split(stdout, "\n") {
		line = strings.TrimRight(line, "\r")
		if line == "" {
			continue
		}
		name, raw, ok := strings.Cut(line, "=")
		if !ok {
			return Result{}, fmt.Errorf("unexpected line in openconnect's output")
		}
		v, err := unquote(raw)
		if err != nil {
			return Result{}, fmt.Errorf("%s: %v", printableName(name), err)
		}
		if seen[name] {
			return Result{}, fmt.Errorf("%s twice in openconnect's output", printableName(name))
		}
		seen[name] = true
		switch name {
		case "COOKIE":
			r.Cookie = v
		case "HOST":
			r.Host = v
		case "CONNECT_URL":
			r.ConnectURL = v
		case "FINGERPRINT":
			r.Fingerprint = v
		case "RESOLVE":
			r.Resolve = v
		}
	}
	if r.Cookie == "" {
		return Result{}, fmt.Errorf("no COOKIE in openconnect's output")
	}
	return r, nil
}

func printableName(s string) string {
	if len(s) > 32 {
		s = s[:32]
	}
	return strings.Map(func(r rune) rune {
		if (r >= 'A' && r <= 'Z') || r == '_' {
			return r
		}
		return '?'
	}, s)
}

// unquote undoes POSIX single quoting: 'abc', 'a'\”b', or a bare word.
func unquote(s string) (string, error) {
	var b strings.Builder
	for i := 0; i < len(s); {
		switch s[i] {
		case '\'':
			j := strings.IndexByte(s[i+1:], '\'')
			if j < 0 {
				return "", fmt.Errorf("unterminated quote")
			}
			b.WriteString(s[i+1 : i+1+j])
			i += j + 2
		case '\\':
			if i+1 >= len(s) {
				return "", fmt.Errorf("trailing backslash")
			}
			b.WriteByte(s[i+1])
			i += 2
		default:
			c := s[i]
			if c <= ' ' || c == 0x7f || strings.IndexByte("\"`$;&|<>()*?[]{}~#!", c) >= 0 {
				return "", fmt.Errorf("unexpected character")
			}
			b.WriteByte(c)
			i++
		}
	}
	return b.String(), nil
}

// Checked is a login that passed Check: what oc-exec passes to the tunnel
// openconnect.
type Checked struct {
	Cookie     string
	ConnectURL string
	// Resolve is "host:ip" for --resolve, or empty.
	Resolve string
}

// Check checks a login result against the profile (DESIGN.md §4.5.3 step
// 2, §4.5.8 step 5): the fingerprint is one of the pins (when given),
// CONNECT_URL is https and its host is the gateway's or in allowed_hosts,
// RESOLVE names that host and an IP literal, and the cookie is printable
// ASCII (spaces allowed) without newlines, at most 4 KiB. Errors name hosts but never the
// cookie.
func Check(o *profile.OpenConnect, r Result) (Checked, error) {
	if err := CheckCookie(r.Cookie); err != nil {
		return Checked{}, err
	}
	if r.Fingerprint != "" {
		ok := false
		for _, p := range o.ServerCert {
			if r.Fingerprint == p {
				ok = true
			}
		}
		if !ok {
			return Checked{}, fmt.Errorf("the gateway's certificate (%s) matches none of the profile's pins", printableValue(r.Fingerprint))
		}
	}
	cu := r.ConnectURL
	if cu == "" {
		cu = o.Gateway
	}
	u, err := url.Parse(cu)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Hostname() == "" || u.Opaque != "" {
		return Checked{}, fmt.Errorf("the login's connect URL %q is not an https URL", printableValue(cu))
	}
	if err := profile.CheckHost(u.Hostname()); err != nil {
		return Checked{}, fmt.Errorf("the login's connect URL: %v", err)
	}
	if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.ContainsAny(cu, "?#") {
		return Checked{}, fmt.Errorf("the login's connect URL has a query or a fragment")
	}
	host := u.Hostname()
	if !HostAllowed(o, host) {
		return Checked{}, fmt.Errorf("the login was redirected to %s, which is neither the gateway (%s) nor in the profile's allowed_hosts; add it with --allow-host if it belongs to the VPN", host, o.GatewayHost())
	}
	// The gateway's own host keeps the gateway's port; a host the profile
	// allows for redirects may use any (DESIGN.md §4.5.8).
	if strings.EqualFold(host, o.GatewayHost()) && portOf(u) != gatewayPort(o) {
		return Checked{}, fmt.Errorf("the login's connect URL uses port %s, not the gateway's %s", portOf(u), gatewayPort(o))
	}
	c := Checked{Cookie: r.Cookie, ConnectURL: u.String()}
	if r.Resolve != "" {
		ip, ok := resolveIP(r.Resolve, host)
		if !ok {
			return Checked{}, fmt.Errorf("the login's resolve entry %q does not name %s and an IP address", printableValue(r.Resolve), host)
		}
		if _, perr := netip.ParseAddr(host); perr != nil && (ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsMulticast() || ip.IsUnspecified()) {
			// A host name must not be pointed at this machine or its link.
			return Checked{}, fmt.Errorf("the login's resolve entry points %s at a local address", host)
		}
		// A gateway given as an IP address needs no name resolution:
		// --resolve is only passed on for a host name.
		if _, err := netip.ParseAddr(host); err != nil {
			c.Resolve = host + ":" + ip.String()
		}
	}
	return c, nil
}

func portOf(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	return "443"
}

func gatewayPort(o *profile.OpenConnect) string {
	if u, err := url.Parse(o.Gateway); err == nil {
		return portOf(u)
	}
	return "443"
}

// HostAllowed reports whether host is the profile's gateway host or one of
// its allowed_hosts (case-insensitive).
func HostAllowed(o *profile.OpenConnect, host string) bool {
	if strings.EqualFold(host, o.GatewayHost()) {
		return true
	}
	for _, h := range o.AllowedHosts {
		if strings.EqualFold(host, h) {
			return true
		}
	}
	return false
}

// resolveIP splits "host:ip" for the expected host. The host part is the
// host as openconnect prints it: an IPv6 literal comes in brackets
// ("[2001:db8::1]:2001:db8::1", seen against a real gateway); the IP may
// be an IPv6 literal, with or without brackets.
func resolveIP(s, host string) (netip.Addr, bool) {
	for i := 0; i < len(s); i++ {
		if s[i] != ':' {
			continue
		}
		if !strings.EqualFold(s[:i], host) && !strings.EqualFold(s[:i], "["+host+"]") {
			continue
		}
		v := strings.TrimSuffix(strings.TrimPrefix(s[i+1:], "["), "]")
		if a, err := netip.ParseAddr(v); err == nil && a.Zone() == "" {
			return a.Unmap(), true
		}
	}
	return netip.Addr{}, false
}

// CheckCookie: printable ASCII (0x20–0x7e; AnyConnect cookies have spaces
// and ';'), no newline or other control character, at most MaxCookie
// bytes (DESIGN.md §4.5.8 step 5, changed 2026-11-30). It goes to
// openconnect as one line on a pipe.
func CheckCookie(c string) error {
	if c == "" {
		return fmt.Errorf("empty cookie")
	}
	if len(c) > MaxCookie {
		return fmt.Errorf("cookie longer than %d bytes", MaxCookie)
	}
	for i := 0; i < len(c); i++ {
		if c[i] < ' ' || c[i] >= 0x7f {
			return fmt.Errorf("cookie has characters other than printable ASCII")
		}
	}
	return nil
}

func printableValue(s string) string {
	if len(s) > 128 {
		s = s[:128] + "…"
	}
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return '?'
		}
		return r
	}, s)
}
