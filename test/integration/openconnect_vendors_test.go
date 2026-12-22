//go:build integration

package integration

import (
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/gallbotond/vpncell/test/lab"
)

// OC8 (#89, DESIGN.md §4.5.10): the other vendors' protocols, tested at the
// login phase against OpenConnect's own fake servers (test/lab/fake.go).
// Each fake serves the login and the gateway's configuration, and ends the
// session at the tunnel request, so no tunnel is ever up: these tests show
// that vpncell's own login path (profile, oc-exec, openconnect
// --authenticate, the checks of the cookie and the connect URL, the cookie
// handed to the tunnel openconnect) works for each protocol, up to the
// gateway refusing the tunnel. Tunnel behaviour is the same hook as for
// AnyConnect and is not tested for these protocols.

// vendor is what the test needs to know about one fake server.
type vendor struct {
	kind string
	idx  int
	// The login request (counted in the stub's log: one login attempt)
	// and the request that uses the cookie.
	loginMethod, loginPath   string
	tunnelMethod, tunnelPath string
}

var vendors = []vendor{
	{"gp", 81, "POST", "/ssl-vpn/login.esp", "POST", "/ssl-vpn/getconfig.esp"},
	{"f5", 82, "POST", "/my.policy", "GET", "/vdesk/vpn/connect.php3"},
	{"fortinet", 83, "POST", "/remote/logincheck", "GET", "/remote/sslvpn-tunnel"},
	{"nc", 84, "POST", "/dana-na/auth/url_default/login.cgi", "POST", "/dana/js"},
}

// protocolLine matches the protocol line of a profile file (the daemon
// aligns the equals signs).
func protocolLine(pr string) *regexp.Regexp {
	return regexp.MustCompile(`(?m)^protocol\s*= "` + regexp.QuoteMeta(pr) + `"$`)
}

// fakeLab adds a fake server that is removed when the test ends.
func fakeLab(t *testing.T, name string, idx int, kind string) *lab.Server {
	t.Helper()
	s, err := theLab.AddFake(name, idx, kind)
	if err != nil {
		theLab.Remove(name)
		t.Fatalf("lab fake %s: %v", kind, err)
	}
	t.Cleanup(func() { theLab.Remove(name) })
	return s
}

// vendorProfile imports a profile for a fake server: its protocol, the
// test user and, unless opts say otherwise, the password file.
func vendorProfile(t *testing.T, p string, s *lab.Server, opts ...string) {
	t.Helper()
	args := []string{"--protocol", s.Protocol, "--login-user", s.User}
	login := true
	for _, o := range opts {
		if o == "--login" {
			login = false
		}
	}
	if login {
		args = append(args, "--password-file", s.PasswordFile)
	}
	ocProfile(t, p, s, append(args, opts...)...)
}

// TestOpenConnectVendorLogin: for each protocol, a profile with a password
// file logs in through vpncell's own path and uses the cookie at the
// gateway; the gateway ends the session at the tunnel request, so the
// profile ends as `failed: cookie-rejected` (a login failure would be
// auth-failure or login-failed). Exactly one login attempt, the cookie used
// once, nothing left in the host namespace.
func TestOpenConnectVendorLogin(t *testing.T) {
	needOC(t)
	before := mustHostState(t)
	for _, v := range vendors {
		t.Run(v.kind, func(t *testing.T) {
			p := "t-ocv-" + v.kind
			s := fakeLab(t, "ocv-"+v.kind, v.idx, v.kind)
			vendorProfile(t, p, s)
			if b, _ := os.ReadFile("/etc/vpncell/profiles.d/" + p + ".toml"); !protocolLine(s.Protocol).Match(b) {
				t.Errorf("profile file has no protocol %s:\n%s", s.Protocol, b)
			}
			start := time.Now()
			root(t, "up", p)
			waitState(t, p, "failed: cookie-rejected", 40*time.Second)
			if st := statusOf(t, p); st.Reason != "cookie-rejected" {
				t.Errorf("reason %q", st.Reason)
			}
			if x := unitProp(t, ocUnit(p), "ExecMainStatus"); x != "3" {
				t.Errorf("unit exit %s, want 3", x)
			}
			if n := s.FakeRequests(v.loginMethod, v.loginPath); n != 1 {
				t.Errorf("%d logins at the gateway (%s %s), want 1\n%s", n, v.loginMethod, v.loginPath, s.FakeLog())
			}
			if n := s.FakeRequests(v.tunnelMethod, v.tunnelPath); n != 1 {
				t.Errorf("%d tunnel requests (%s %s), want 1: the cookie was not used\n%s", n, v.tunnelMethod, v.tunnelPath, s.FakeLog())
			}
			j := journalSince(ocUnit(p), start)
			if !strings.Contains(j, "oc-exec: result reason=cookie-rejected exit=3") {
				t.Errorf("journal:\n%s", j)
			}
			if strings.Contains(j, s.Password) {
				t.Error("the password is in the journal")
			}
			// The stubs' cookies hold the password only as base64, so look
			// for the start of the cookie (its name and the base64 of the
			// stubs' JSON, "eyJ"): it is in no process's argv or
			// environment, the journal or a file under /run/vpncell.
			assertSecretAbsent(t, v.kind+" cookie", fakeCookiePrefix[v.kind]+"eyJ", start)
			time.Sleep(8 * time.Second) // not retried
			if n := s.FakeRequests(v.loginMethod, v.loginPath); n != 1 {
				t.Errorf("%d logins after 8 s: a refused cookie was retried", n)
			}
			if l := hostOcLinks(t); l != "" {
				t.Errorf("tun devices in the host namespace: %s", l)
			}
			ensureDown(t, p)
		})
	}
	if d := lab.DiffState(before, mustHostState(t)); len(d) > 0 {
		t.Errorf("the host namespace changed:\n%s", strings.Join(d, "\n"))
	}
}

// TestOpenConnectVendorFormNotExpected: a second factor on a password-file
// profile is a form vpncell does not know: login-failed, exit 3, exactly
// one attempt (DESIGN.md §4.5.10 OC3), for the protocols whose stubs have
// one. A refused password for Fortinet is auth-failure.
func TestOpenConnectVendorFormNotExpected(t *testing.T) {
	needOC(t)
	for _, c := range []struct {
		v     vendor
		conf  url.Values
		count string // the request that is made exactly once
	}{
		{vendors[0], url.Values{"portal_2fa": {"xml"}}, "/global-protect/getconfig.esp"},
		{vendors[2], url.Values{"want_2fa": {"1"}, "type_2fa": {"tokeninfo"}}, "/remote/logincheck"},
	} {
		t.Run(c.v.kind, func(t *testing.T) {
			p := "t-ocv-2fa-" + c.v.kind
			s := fakeLab(t, "ocv2-"+c.v.kind, c.v.idx, c.v.kind)
			if err := s.FakeConfigure(c.conf); err != nil {
				t.Fatal(err)
			}
			vendorProfile(t, p, s)
			root(t, "up", p)
			waitState(t, p, "failed: login-failed", 40*time.Second)
			if x := unitProp(t, ocUnit(p), "ExecMainStatus"); x != "3" {
				t.Errorf("unit exit %s, want 3", x)
			}
			time.Sleep(8 * time.Second)
			if n := s.FakeRequests("POST", c.count); n != 1 {
				t.Errorf("%d requests to %s, want exactly one attempt\n%s", n, c.count, s.FakeLog())
			}
			if n := s.FakeRequests(c.v.tunnelMethod, c.v.tunnelPath); n != 0 {
				t.Errorf("%d tunnel requests after a failed login", n)
			}
			ensureDown(t, p)
		})
	}
}

// TestOpenConnectGlobalProtectGateway: GlobalProtect's portal names a
// gateway on another host. The login ends there, so it works only with the
// gateway host in allowed_hosts (and its key pinned: here the same key), for
// a password-file login (oc-exec checks) and an interactive one (the daemon
// checks); without it the login is refused with a message that names the
// host, and the cookie is never used.
func TestOpenConnectGlobalProtectGateway(t *testing.T) {
	needOC(t)
	v := vendors[0]
	s := fakeLab(t, "ocv-gpgw", v.idx+10, "gp")
	portal := *s
	portal.URL = s.PortalURL
	if portal.URL == "" || strings.Contains(portal.URL, s.Gateway) {
		t.Fatalf("portal URL %q, gateway %s", portal.URL, s.Gateway)
	}
	t.Run("password-file, gateway not allowed", func(t *testing.T) {
		const p = "t-ocv-gp-na"
		vendorProfile(t, p, &portal)
		start := time.Now()
		root(t, "up", p)
		waitState(t, p, "failed: login-failed", 40*time.Second)
		if j := journalSince(ocUnit(p), start); !strings.Contains(j, "redirected to "+s.Gateway+", which is neither the gateway") {
			t.Errorf("oc-exec does not name the host:\n%s", j)
		}
		// The login reached the gateway (openconnect logs in before
		// vpncell can check the host); the cookie was never used.
		if n := s.FakeRequests(v.loginMethod, v.loginPath); n != 1 {
			t.Errorf("%d logins at the gateway host, want 1", n)
		}
		if n := s.FakeRequests(v.tunnelMethod, v.tunnelPath); n != 0 {
			t.Errorf("the cookie was used at the gateway %d times", n)
		}
		ensureDown(t, p)
	})
	t.Run("password-file, gateway allowed", func(t *testing.T) {
		const p = "t-ocv-gp-ok"
		n0 := s.FakeRequests(v.tunnelMethod, v.tunnelPath)
		vendorProfile(t, p, &portal, "--allow-host", s.Gateway)
		root(t, "up", p)
		waitState(t, p, "failed: cookie-rejected", 40*time.Second)
		if n := s.FakeRequests(v.tunnelMethod, v.tunnelPath) - n0; n != 1 {
			t.Errorf("%d tunnel requests at the gateway host, want 1\n%s", n, s.FakeLog())
		}
		ensureDown(t, p)
	})
	t.Run("interactive, gateway not allowed", func(t *testing.T) {
		const p = "t-ocv-gp-in-na"
		vendorProfile(t, p, &portal, "--login", "interactive")
		sess := login(t, userAllowed, p, s, "")
		sess.expect(`redirected to `+s.Gateway+`, which is neither the gateway`, 40*time.Second)
		if code := sess.wait(10 * time.Second); code == 0 {
			t.Error("exit 0")
		}
		if st := statusOf(t, p); st.State == "up" {
			t.Error("up after a refused redirect")
		}
	})
	t.Run("interactive, gateway allowed", func(t *testing.T) {
		const p = "t-ocv-gp-in-ok"
		ev := subscribe(t)
		vendorProfile(t, p, &portal, "--login", "interactive", "--allow-host", s.Gateway)
		n0 := s.FakeRequests(v.tunnelMethod, v.tunnelPath)
		sess := login(t, userAllowed, p, s, "")
		// The daemon accepted the login (the gateway host is allowed),
		// the unit used the cookie, and the gateway refused the tunnel.
		if e := ev.waitEvent(t, p, "login-needed", 60*time.Second); e.Reason != "cookie-rejected" {
			t.Errorf("event reason %q, want cookie-rejected", e.Reason)
		}
		if n := s.FakeRequests(v.tunnelMethod, v.tunnelPath) - n0; n != 1 {
			t.Errorf("%d tunnel requests at the gateway host, want 1", n)
		}
		if code := sess.wait(30 * time.Second); code == 0 {
			t.Error("vpncell login exited 0 though the profile is not up")
		}
		ensureDown(t, p)
	})
}

// TestImportVendorProtocols: the importer takes every protocol, rejects
// others with the list, and refuses sso for the protocols that do not use
// openconnect's --external-browser.
func TestImportVendorProtocols(t *testing.T) {
	needOC(t)
	pin := theLab.Servers[ocGW1].Pin
	imp := func(name, protocol string, extra ...string) result {
		args := []string{"import", "--replace", name, "--openconnect", "https://vpn.example.com/", "--servercert", pin}
		if protocol != "" {
			args = append(args, "--protocol", protocol)
		}
		return root(t, append(args, extra...)...)
	}
	for _, pr := range []string{"anyconnect", "gp", "pulse", "nc", "f5", "fortinet", "array"} {
		const p = "t-ocv-imp"
		if r := imp(p, pr, "--login", "interactive"); r.code != 0 {
			t.Errorf("import with protocol %s: %v", pr, r)
		}
		if b, _ := os.ReadFile("/etc/vpncell/profiles.d/" + p + ".toml"); !protocolLine(pr).Match(b) {
			t.Errorf("profile for %s:\n%s", pr, b)
		}
		r := imp(p, pr, "--login", "sso")
		if (r.code == 0) != (pr == "anyconnect") {
			t.Errorf("sso with %s: %v", pr, r)
		}
		root(t, "remove", "--kill", p)
	}
	if r := imp("t-ocv-bad", "ipsec", "--login", "interactive"); r.code == 0 || !strings.Contains(r.stderr, "anyconnect, gp, pulse, nc, f5, fortinet, array") {
		t.Errorf("unknown protocol: %v", r)
	}
	if _, err := os.Stat("/etc/vpncell/profiles.d/t-ocv-bad.toml"); err == nil {
		t.Error("a profile was written for an unknown protocol")
	}
}
