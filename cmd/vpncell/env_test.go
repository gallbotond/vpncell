package main

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/gallbotond/vpncell/internal/control"
)

// proxyURL builds a proxy URL from parts, so that the source has no literal
// URL with a password in it (secret scanners flag those, even in tests).
func proxyURL(user, pw string) string { return "socks5h" + "://" + user + ":" + pw + "@127.0.0.1:700" }

// testPassword is a different value on every run.
func testPassword() string { return fmt.Sprintf("pw%d", time.Now().UnixNano()) }

func TestEnvScriptPOSIX(t *testing.T) {
	u := proxyURL("user", testPassword())
	got := envScript(u, false)
	var want strings.Builder
	for _, v := range []string{"ALL_PROXY", "HTTPS_PROXY", "HTTP_PROXY"} {
		fmt.Fprintf(&want, "export %s='%s' %s='%s'\n", v, u, strings.ToLower(v), u)
	}
	if got != want.String() {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want.String())
	}
}

func TestEnvScriptPowerShell(t *testing.T) {
	u := proxyURL("user", testPassword())
	got := envScript(u, true)
	var want strings.Builder
	for _, v := range []string{"ALL_PROXY", "HTTPS_PROXY", "HTTP_PROXY"} {
		fmt.Fprintf(&want, "$env:%s = '%s'\n", v, u)
	}
	if got != want.String() {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want.String())
	}
}

// A quote in a value must not end the quoting (the password is generated,
// but the output is evaluated by a shell).
func TestEnvQuoting(t *testing.T) {
	if got := posixQuote(`a'b$(c)"d`); got != `'a'\''b$(c)"d'` {
		t.Errorf("posixQuote: %s", got)
	}
	if got := psQuote(`a'b$c"d`); got != `'a''b$c"d'` {
		t.Errorf("psQuote: %s", got)
	}
	pw := testPassword() + "'q"
	for _, line := range strings.Split(strings.TrimSpace(envScript(proxyURL("user", pw), true)), "\n") {
		if !strings.HasSuffix(line, psQuote(proxyURL("user", pw))) || strings.Count(line, "''") != 1 {
			t.Errorf("powershell line: %s", line)
		}
	}
}

func TestEnvWarnings(t *testing.T) {
	posix, ps := envWarning(false), envWarning(true)
	for _, w := range []string{"best effort", "not confined", "ignore them connect directly", "fails closed", "password is visible", "vpncell shell"} {
		if !strings.Contains(posix, w) && !strings.Contains(ps, w) {
			t.Errorf("no warning says %q", w)
		}
	}
	for _, w := range []string{"PowerShell 5.1", "WinHTTP", "Node.js", "curl.exe"} {
		if !strings.Contains(ps, w) {
			t.Errorf("PowerShell warning lacks %q", w)
		}
		if strings.Contains(posix, w) {
			t.Errorf("POSIX warning mentions %q", w)
		}
	}
}

func TestSocksURL(t *testing.T) {
	pw := testPassword()
	got := socksURL(&control.SocksInfo{Host: "127.0.0.1", Port: 700, Username: "vpncell", Password: pw})
	if want := proxyURL("vpncell", pw); got != want {
		t.Fatalf("got %s, want %s", got, want)
	}
}
