//go:build integration

package integration

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gallbotond/vpncell/test/lab"
)

// OC6 (#87, DESIGN.md §4.5.8, §4.5.10): the SSO login. ocserv 1.6.0 with
// auth = oidc[mode=browser] and Dex in a lab namespace; the "browser" is a
// script (curl with a cookie jar) that `vpncell login` runs through
// $VPNCELL_BROWSER, as the user: it fills in Dex's login form and follows
// the redirects, through ocserv's callback and openconnect's listener on
// the local port, to the final page. No human is involved.

// needSSO: SSO needs the lab's ocserv 1.6 and Dex, and IPv6 loopback
// (openconnect 9.12 listens for the browser's callback on [::1] only).
func needSSO(t *testing.T) {
	t.Helper()
	needOC(t)
	l, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Fatalf("no IPv6 loopback ([::1]): openconnect listens there for the SSO callback, so SSO cannot work on this host: %v", err)
	}
	l.Close()
}

// browserScript writes the scripted browser and returns its path. It reads
// the account from its environment (VPNCELL_TEST_SSO_*), so the file holds
// no secret; the password goes to curl on stdin, not on a command line.
func browserScript(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "vpncell-browser-")
	if err != nil {
		t.Fatal(err)
	}
	os.Chmod(dir, 0o755)
	t.Cleanup(func() { os.RemoveAll(dir) })
	const script = `#!/bin/bash
# Test-only scripted browser: $1 is the login page's URL.
set -u
J=$(mktemp); trap 'rm -f "$J"' EXIT
[ -n "${VPNCELL_TEST_BROWSER_LOG:-}" ] && echo "$1" >> "$VPNCELL_TEST_BROWSER_LOG"
C="curl -sS -k -m 30 -c $J -b $J -L --connect-to 127.0.0.1:5556:$VPNCELL_TEST_SSO_DEX"
page=$($C "$1") || exit 1
action=$(printf '%s' "$page" | grep -o '<form[^>]*action="[^"]*"' | head -1 | sed 's/.*action="//; s/"$//; s/&amp;/\&/g')
[ -n "$action" ] || { echo "scripted browser: no login form" >&2; exit 1; }
login=${VPNCELL_TEST_SSO_LOGIN//@/%40}
printf 'login=%s&password=%s' "$login" "$VPNCELL_TEST_SSO_PASSWORD" |
  $C -o /dev/null -w '%{http_code} %{url_effective}\n' -H 'Content-Type: application/x-www-form-urlencoded' --data-binary @- "http://127.0.0.1:5556$action" >> "${VPNCELL_TEST_BROWSER_LOG:-/dev/null}"
`
	p := filepath.Join(dir, "browser")
	if err := os.WriteFile(p, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

// ssoEnv is the environment of a `vpncell login` that uses the scripted
// browser (and an extra PATH directory).
func ssoEnv(s *lab.Server, browser, logfile, password string, extra ...string) []string {
	return append([]string{
		"VPNCELL_BROWSER=" + browser,
		"VPNCELL_TEST_SSO_DEX=" + s.DexAddr,
		"VPNCELL_TEST_SSO_LOGIN=" + s.SSOLogin,
		"VPNCELL_TEST_SSO_PASSWORD=" + password,
		"VPNCELL_TEST_BROWSER_LOG=" + logfile,
	}, extra...)
}

// browserLog creates a log file the test user can append to.
func browserLog(t *testing.T) string {
	t.Helper()
	f, err := os.CreateTemp("", "vpncell-browser-log-")
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	os.Chmod(f.Name(), 0o666)
	t.Cleanup(func() { os.Remove(f.Name()) })
	return f.Name()
}

// TestOpenConnectSSO: a profile with login = "sso" against ocserv's OIDC
// browser login at Dex.
func TestOpenConnectSSO(t *testing.T) {
	needSSO(t)
	const p, name, idx = "t-ocsso", "ocsso", 44
	s := ocVariant(t, name, idx, lab.OcservOptions{SSO: true})
	ocProfile(t, p, s, "--login", "sso")
	browser, blog := browserScript(t), browserLog(t)
	ev := subscribe(t)

	// Without a terminal, up fails closed with login-needed.
	if r := vc(t, userAllowed, "up", p); r.code == 0 || !strings.Contains(r.stderr, "vpncell login "+p) {
		t.Errorf("up without a login: %v", r)
	}
	ev.waitEvent(t, p, "login-needed", 10*time.Second)
	probeBlocked(t, p, marker())

	// The login: the browser gets the login page of the provider, the
	// profile comes up, nothing was typed.
	start := time.Now()
	wrapDir, wrapOut := cookieWrapper(t)
	env := ssoEnv(s, browser, blog, s.SSOPassword, "PATH="+wrapDir+":/usr/local/bin:/usr/bin:/bin")
	sess := startCLI(t, userAllowed, env, "login", p)
	sess.expect(`logged in; profile `+p+` is up`, 60*time.Second)
	if code := sess.wait(10 * time.Second); code != 0 {
		t.Errorf("vpncell login exit %d", code)
	}
	ev.waitEvent(t, p, "up", 10*time.Second)
	bl, _ := os.ReadFile(blog)
	if !strings.Contains(string(bl), "http://127.0.0.1:5556/dex/auth?") || !strings.Contains(string(bl), "redirect_uri=https%3A%2F%2F"+s.Gateway) {
		t.Errorf("the browser was not sent to the provider's authorization endpoint with the gateway's callback:\n%s", bl)
	}
	if !strings.Contains(string(bl), "200 https://"+s.Gateway+"/+CSCOE+/saml_ac_login.html") {
		t.Errorf("the browser did not end on the gateway's final page:\n%s", bl)
	}
	st := statusOf(t, p)
	if st.State != "up" || st.LoginUser != userAllowed {
		t.Errorf("after the login: state %q login_user %q", st.State, st.LoginUser)
	}
	if r := inProfile(t, userAllowed, p, "curl", "-sS", "-m", "10", "http://10.99.0.10/"); r.code != 0 || !strings.Contains(r.stdout, "lab-server "+name) {
		t.Errorf("through the tunnel: %v", r)
	}
	t.Run("cookie not exposed", func(t *testing.T) {
		raw, _ := os.ReadFile(wrapOut)
		cookie := assignments(string(raw))["COOKIE"]
		if cookie == "" {
			t.Fatal("the wrapper saw no cookie")
		}
		os.Remove(wrapOut)
		assertSecretAbsent(t, "SSO cookie", cookie, start)
		assertSecretAbsent(t, "provider password", s.SSOPassword, start)
	})

	// down logs the session off; the next up needs a new login.
	ensureDown(t, p)
	if r := vc(t, userAllowed, "up", p); r.code == 0 || !strings.Contains(r.stderr, "needs a login") {
		t.Errorf("up after down: %v", r)
	}
	ensureDown(t, p)

	// A wrong password at the provider: the login does not complete (the
	// provider shows its form again); giving up (Ctrl-C) exits non-zero and
	// the profile stays down.
	badlog := browserLog(t)
	bad := startCLI(t, userAllowed, ssoEnv(s, browser, badlog, "not-"+s.SSOPassword), "login", p)
	bad.expect(`(?i)complete authentication in the browser`, 30*time.Second)
	time.Sleep(3 * time.Second)
	bad.send("\x03")
	if code := bad.wait(30 * time.Second); code == 0 {
		t.Error("a login with a wrong provider password, given up, exited 0")
	}
	// The provider refused the password (it shows its form again, 401), and
	// the browser never reached the gateway's final page.
	if b, _ := os.ReadFile(badlog); !strings.Contains(string(b), "401 http://127.0.0.1:5556/dex/auth/local/login") || strings.Contains(string(b), "saml_ac_login") {
		t.Errorf("the scripted browser's log does not show the provider refusing the password:\n%s", b)
	}
	if st := statusOf(t, p); st.State == "up" {
		t.Error("the profile is up after a refused SSO login")
	}
	waitFor(t, 20*time.Second, "port 29786 free", func() bool { return listenersOn(29786) == "" })
}

// listenersOn returns ss's listing of TCP listeners on a local port.
func listenersOn(port int) string {
	out, _ := run("", "ss", "-Hltn", fmt.Sprintf("sport = :%d", port))
	return strings.TrimSpace(out)
}

// TestOpenConnectSSOPort: the login's callback port (DESIGN.md §4.5.8):
// openconnect listens on [::1]:29786 only; while one login holds it, a
// second one fails at once with a clear message; a process on 127.0.0.1
// gets nothing from it.
func TestOpenConnectSSOPort(t *testing.T) {
	needSSO(t)
	const p, name, idx = "t-ocssop", "ocssop", 45
	s := ocVariant(t, name, idx, lab.OcservOptions{SSO: true})
	ocProfile(t, p, s, "--login", "sso")
	dir, err := os.MkdirTemp("", "vpncell-stall-")
	if err != nil {
		t.Fatal(err)
	}
	os.Chmod(dir, 0o755)
	t.Cleanup(func() { os.RemoveAll(dir) })
	stall := filepath.Join(dir, "browser")
	os.WriteFile(stall, []byte("#!/bin/sh\nexec sleep 120\n"), 0o755) // a browser that never finishes

	first := startCLI(t, userAllowed, []string{"VPNCELL_BROWSER=" + stall}, "login", p)
	first.expect(`(?i)complete authentication in the browser`, 30*time.Second)
	var l string
	waitFor(t, 10*time.Second, "openconnect listening", func() bool { l = listenersOn(29786); return l != "" })
	if !strings.Contains(l, "[::1]:29786") || strings.Contains(l, "127.0.0.1:29786") || strings.Contains(l, "0.0.0.0:29786") || strings.Contains(l, "[::]:29786") {
		t.Errorf("listeners on 29786: %q, want only [::1]", l)
	}
	if out, err := exec.Command("timeout", "3", "bash", "-c", "exec 3<>/dev/tcp/127.0.0.1/29786").CombinedOutput(); err == nil {
		t.Errorf("127.0.0.1:29786 accepts a connection: %s", out)
	}
	// A second login at the same time: openconnect cannot listen.
	second := startCLI(t, userAllowed, []string{"VPNCELL_BROWSER=" + stall}, "login", p)
	second.expect(`Failed to listen on local port 29786`, 30*time.Second)
	if code := second.wait(20 * time.Second); code == 0 {
		t.Error("the second login exited 0")
	}
	// The first one is not disturbed; give it up.
	select {
	case <-first.done:
		t.Error("the first login ended when the second failed")
	default:
	}
	first.send("\x03")
	if code := first.wait(30 * time.Second); code == 0 {
		t.Error("the first login, given up, exited 0")
	}
	waitFor(t, 20*time.Second, "port 29786 free", func() bool { return listenersOn(29786) == "" })
	if st := statusOf(t, p); st.State == "up" {
		t.Error("the profile is up without a login")
	}
}

// TestOpenConnectSSOExpiry: an SSO session that the gateway ends (ocserv
// session-timeout 25 s) leaves the profile in login-needed, fail-closed; a
// new SSO login brings it back.
func TestOpenConnectSSOExpiry(t *testing.T) {
	needSSO(t)
	const p, name, idx = "t-ocssoe", "ocssoe", 46
	s := ocVariant(t, name, idx, lab.OcservOptions{SSO: true, SessionTimeout: 25})
	ocProfile(t, p, s, "--login", "sso")
	browser, blog := browserScript(t), browserLog(t)
	ev := subscribe(t)
	login := func() {
		sess := startCLI(t, userAllowed, ssoEnv(s, browser, blog, s.SSOPassword), "login", p)
		sess.expect(`logged in; profile `+p+` is up`, 60*time.Second)
		if code := sess.wait(10 * time.Second); code != 0 {
			t.Errorf("vpncell login exit %d", code)
		}
	}
	login()
	if st := statusOf(t, p); st.LoginExpires == 0 {
		t.Error("no login_expires in status")
	} else if d := time.Until(time.Unix(st.LoginExpires, 0)); d <= 0 || d > 30*time.Second {
		t.Errorf("login_expires in %s, want within 25 s", d)
	}
	e := ev.waitEvent(t, p, "login-needed", 90*time.Second)
	if e.Reason != "cookie-rejected" && e.Reason != "expired" {
		t.Errorf("reason %q", e.Reason)
	}
	probeBlocked(t, p, marker())
	login()
	if st := statusOf(t, p); st.State != "up" {
		t.Errorf("after logging in again: %q", st.State)
	}
	ensureDown(t, p)
}
