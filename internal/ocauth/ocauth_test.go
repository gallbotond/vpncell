package ocauth

import (
	"os"
	"path/filepath"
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

func TestArgs(t *testing.T) {
	a := Args(Params{Gateway: "https://vpn.example.com/eng", Protocol: "anyconnect", ServerCert: []string{pinA, pinB}, Usergroup: "Eng", User: "alice", Method: "interactive"})
	want := []string{"--authenticate", "--protocol=anyconnect", "--servercert=" + pinA, "--servercert=" + pinB, "--authgroup=Eng", "--user=alice", "--", "https://vpn.example.com/eng"}
	if strings.Join(a, "\n") != strings.Join(want, "\n") {
		t.Errorf("%q", a)
	}
	// No password option can appear: the user types it at the prompt.
	for _, x := range a {
		if strings.Contains(x, "passwd") || strings.Contains(x, "cookie") {
			t.Errorf("unexpected option %q", x)
		}
	}
	sso := Args(Params{Gateway: "https://g/", Protocol: "anyconnect", ServerCert: []string{pinA}, Method: "sso"})
	if sso[len(sso)-3] != "--external-browser=/usr/bin/xdg-open" {
		t.Errorf("sso: %q", sso)
	}
	// The user's own browser command. openconnect runs it with posix_spawn
	// (no PATH search), so a name is resolved here and the result is an
	// absolute path; one that cannot be used falls back with a warning.
	dir := t.TempDir()
	exe := filepath.Join(dir, "my-browser")
	if err := os.WriteFile(exe, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	plain := filepath.Join(dir, "not-executable")
	os.WriteFile(plain, []byte("x"), 0o644)
	spaced := filepath.Join(dir, "my browser")
	os.WriteFile(spaced, []byte("#!/bin/sh\n"), 0o755)
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	for _, c := range []struct {
		val, want string
		warn      bool
	}{
		{"", DefaultBrowser, false},
		{"my-browser", exe, false}, // a name: found on PATH
		{exe, exe, false},          // an absolute path
		{spaced, spaced, false},    // a path with a space is one word for posix_spawn
		{"no-such-browser", DefaultBrowser, true},
		{plain, DefaultBrowser, true},
		{"/nonexistent/browser", DefaultBrowser, true},
		{"a\nb", DefaultBrowser, true},
	} {
		t.Setenv(BrowserEnv, c.val)
		got, w := Browser()
		if got != c.want || (w != "") != c.warn {
			t.Errorf("%s=%q: %q (warning %q), want %q (warning: %v)", BrowserEnv, c.val, got, w, c.want, c.warn)
		}
	}
	// A relative path with a slash is made absolute.
	wd, _ := os.Getwd()
	os.Chdir(dir)
	defer os.Chdir(wd)
	t.Setenv(BrowserEnv, "./my-browser")
	if got, w := Browser(); got != exe || w != "" {
		t.Errorf("relative path: %q %q, want %q", got, w, exe)
	}
}

// What a login may ask the tunnel to connect to (OC5 review): no query or
// fragment, the gateway's own port, and no host name pointed at a local
// address.
func TestCheckConnectTarget(t *testing.T) {
	o := &profile.OpenConnect{Gateway: "https://vpn.example.com/eng", ServerCert: []string{pinA}, AllowedHosts: []string{"node2.example.com"}}
	ok := func(r Result) error { _, err := Check(o, r); return err }
	if err := ok(Result{Cookie: "c", ConnectURL: "https://vpn.example.com/eng", Resolve: "vpn.example.com:192.0.2.1"}); err != nil {
		t.Errorf("the gateway: %v", err)
	}
	if err := ok(Result{Cookie: "c", ConnectURL: "https://node2.example.com:8443/", Resolve: "node2.example.com:192.0.2.7"}); err != nil {
		t.Errorf("an allowed host on another port: %v", err)
	}
	for name, r := range map[string]Result{
		"query":            {Cookie: "c", ConnectURL: "https://vpn.example.com/eng?x=1"},
		"fragment":         {Cookie: "c", ConnectURL: "https://vpn.example.com/eng#x"},
		"empty query":      {Cookie: "c", ConnectURL: "https://vpn.example.com/eng?"},
		"gateway's port":   {Cookie: "c", ConnectURL: "https://vpn.example.com:8443/eng"},
		"loopback resolve": {Cookie: "c", ConnectURL: "https://vpn.example.com/eng", Resolve: "vpn.example.com:127.0.0.1"},
		"link-local":       {Cookie: "c", ConnectURL: "https://vpn.example.com/eng", Resolve: "vpn.example.com:169.254.1.1"},
		"IPv6 loopback":    {Cookie: "c", ConnectURL: "https://vpn.example.com/eng", Resolve: "vpn.example.com:[::1]"},
		"unspecified":      {Cookie: "c", ConnectURL: "https://vpn.example.com/eng", Resolve: "vpn.example.com:0.0.0.0"},
	} {
		if err := ok(r); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// A gateway given as a loopback literal (the lab) is fine.
	lab := &profile.OpenConnect{Gateway: "https://127.0.99.21/", ServerCert: []string{pinA}}
	if _, err := Check(lab, Result{Cookie: "c", ConnectURL: "https://127.0.99.21/", Resolve: "127.0.99.21:127.0.99.21"}); err != nil {
		t.Errorf("loopback literal gateway: %v", err)
	}
}
