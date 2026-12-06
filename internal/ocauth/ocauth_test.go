package ocauth

import (
	"strings"
	"testing"

	"github.com/gallbotond/vpncell/internal/profile"
)

const pinA = "pin-sha256:puYCKX01vyyTlaQ9QtZelkAi5E2K/DR4GLVshhzb5l8="
const pinB = "pin-sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="

// As printed by openconnect 9.12 against the OC1 lab (DESIGN.md §4.5.1),
// with a made-up cookie.
const labOut = `COOKIE='abc 123;DEF/+=='
HOST='127.0.99.21'
CONNECT_URL='https://127.0.99.21/'
FINGERPRINT='` + pinA + `'
RESOLVE='127.0.99.21:127.0.99.21'
`

func prof() *profile.OpenConnect {
	return &profile.OpenConnect{Gateway: "https://127.0.99.21/", ServerCert: []string{pinA}}
}

func TestParse(t *testing.T) {
	r, err := Parse(labOut)
	if err != nil {
		t.Fatal(err)
	}
	if r.Cookie != "abc 123;DEF/+==" || r.Host != "127.0.99.21" || r.ConnectURL != "https://127.0.99.21/" || r.Fingerprint != pinA || r.Resolve != "127.0.99.21:127.0.99.21" {
		t.Errorf("%+v", r)
	}
	r, err = Parse("COOKIE='a'\\''b'\n")
	if err != nil || r.Cookie != "a'b" {
		t.Errorf("quote: %q %v", r.Cookie, err)
	}
	for _, bad := range []string{"", "HOST='x'\n", "COOKIE='abc\n", "COOKIE=$(id)\n", "COOKIE='a'\nCOOKIE='b'\n", "garbage\n"} {
		if _, err := Parse(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if _, err := Parse("COOKIE='supersecretvalue\n"); err == nil || strings.Contains(err.Error(), "supersecret") {
		t.Errorf("error leaks the cookie or is missing: %v", err)
	}
}

func TestCheck(t *testing.T) {
	r, _ := Parse(labOut)
	c, err := Check(prof(), r)
	if err != nil {
		t.Fatal(err)
	}
	if c.ConnectURL != "https://127.0.99.21/" || c.Resolve != "" /* a literal address needs no --resolve */ || c.Cookie != r.Cookie {
		t.Errorf("%+v", c)
	}
	// A redirect to a host that is neither the gateway nor allowed.
	o := &profile.OpenConnect{Gateway: "https://vpn.example.com/", ServerCert: []string{pinA}}
	red := Result{Cookie: "x", ConnectURL: "https://node2.example.com/", Resolve: "node2.example.com:192.0.2.7", Fingerprint: pinA}
	if _, err := Check(o, red); err == nil || !strings.Contains(err.Error(), "node2.example.com") {
		t.Errorf("redirect not refused or host not named: %v", err)
	}
	o.AllowedHosts = []string{"NODE2.example.com"}
	if c, err := Check(o, red); err != nil || c.Resolve != "node2.example.com:192.0.2.7" {
		t.Errorf("allowed redirect: %+v %v", c, err)
	}
	for name, mod := range map[string]func(*Result){
		"pin":             func(r *Result) { r.Fingerprint = pinB },
		"http":            func(r *Result) { r.ConnectURL = "http://node2.example.com/" },
		"resolve host":    func(r *Result) { r.Resolve = "evil.example.com:192.0.2.7" },
		"resolve name":    func(r *Result) { r.Resolve = "node2.example.com:evil.example.com" },
		"cookie newline":  func(r *Result) { r.Cookie = "a\nb" },
		"cookie tab":      func(r *Result) { r.Cookie = "a\tb" },
		"cookie 8bit":     func(r *Result) { r.Cookie = "a\xffb" },
		"cookie long":     func(r *Result) { r.Cookie = strings.Repeat("a", MaxCookie+1) },
		"cookie empty":    func(r *Result) { r.Cookie = "" },
		"user info":       func(r *Result) { r.ConnectURL = "https://u@node2.example.com/" },
		"other host":      func(r *Result) { r.ConnectURL = "https://other.example.com/" },
		"option-ish host": func(r *Result) { r.ConnectURL = "https://-x/" },
	} {
		rr := red
		mod(&rr)
		if _, err := Check(o, rr); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// An IPv6 gateway as openconnect 9.12 prints it against a real gateway
	// (found on the test VM): the host part has brackets. No --resolve is
	// needed for a literal address.
	o6lit := &profile.OpenConnect{Gateway: "https://[2001:db8::1]/", ServerCert: []string{pinA}}
	r6, err := Parse("COOKIE='c'\nHOST='[2001:db8::1]'\nCONNECT_URL='https://[2001:db8::1]:443/'\nFINGERPRINT='" + pinA + "'\nRESOLVE='[2001:db8::1]:2001:db8::1'\n")
	if err != nil {
		t.Fatal(err)
	}
	if c, err := Check(o6lit, r6); err != nil || c.Resolve != "" || c.ConnectURL != "https://[2001:db8::1]:443/" {
		t.Errorf("IPv6 literal gateway: %+v %v", c, err)
	}
	r6.Resolve = "[2001:db8::2]:2001:db8::1" // another host: refused
	if _, err := Check(o6lit, r6); err == nil {
		t.Error("resolve entry for another host accepted")
	}
	// IPv6 resolve entries, with and without brackets.
	o6 := &profile.OpenConnect{Gateway: "https://vpn.example.com/", ServerCert: []string{pinA}}
	for _, rs := range []string{"vpn.example.com:2001:db8::1", "vpn.example.com:[2001:db8::1]"} {
		c, err := Check(o6, Result{Cookie: "x", ConnectURL: "https://vpn.example.com/", Resolve: rs})
		if err != nil || c.Resolve != "vpn.example.com:2001:db8::1" {
			t.Errorf("%s: %+v %v", rs, c, err)
		}
	}
}

func FuzzParse(f *testing.F) {
	f.Add(labOut)
	f.Add("COOKIE='a'\\''b'\n")
	f.Fuzz(func(t *testing.T, s string) {
		r, err := Parse(s)
		if err != nil {
			return
		}
		if r.Cookie == "" {
			t.Fatal("accepted without a cookie")
		}
		c, err := Check(prof(), r)
		if err != nil {
			return
		}
		if !HostAllowed(prof(), "127.0.99.21") || !strings.HasPrefix(c.ConnectURL, "https://127.0.99.21") {
			t.Fatalf("checked login for another host: %+v", c)
		}
		if CheckCookie(c.Cookie) != nil {
			t.Fatalf("bad cookie passed")
		}
	})
}
