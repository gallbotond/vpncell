//go:build integration

package integration

import (
	"bytes"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"os/user"
	"strings"
	"testing"

	"github.com/gallbotond/vpncell/test/lab"
)

// fakeAuthenticate runs `openconnect --authenticate` for any protocol
// against an URL as the non-root test user (the way `vpncell login` does),
// the password on stdin, the pin on the command line, no terminal.
func fakeAuthenticate(t *testing.T, protocol, url, user_, password, pin string) authResult {
	t.Helper()
	u, err := user.Lookup(userAllowed)
	if err != nil {
		t.Fatalf("test user %s: %v", userAllowed, err)
	}
	cmd := exec.Command("setpriv", "--reuid="+u.Uid, "--regid="+u.Gid, "--clear-groups", "--",
		"openconnect", "--authenticate", "--protocol="+protocol, "--non-inter",
		"--user", user_, "--passwd-on-stdin", "--servercert", pin, url)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C", "HOME=" + u.HomeDir}
	cmd.Stdin = strings.NewReader(password + "\n")
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err = cmd.Run()
	r := authResult{stdout: out.String(), stderr: errb.String()}
	if ee, ok := err.(*exec.ExitError); ok {
		r.code = ee.ExitCode()
	} else if err != nil {
		t.Fatalf("openconnect: %v", err)
	}
	return r
}

// fakeCookiePrefix is how each stub's cookie starts: the shapes differ
// (DESIGN.md §4.5.10 OC8).
var fakeCookiePrefix = map[string]string{
	"gp": "authcookie=", "f5": "MRHSession=", "fortinet": "SVPNCOOKIE=", "nc": "DSID=",
}

// TestLabFakeServers is the OC8 harness self-test (#89, DESIGN.md §4.5.10):
// OpenConnect's fake servers for GlobalProtect, F5, Fortinet and Juniper
// (protocol nc) run in their lab namespaces, each answers `openconnect
// --authenticate` as a non-root user with a cookie and the pin (the five
// assignments of §4.5.1), refuses a wrong pin, runs outside the host
// namespace, and the host namespace's routes, rules, nftables, XFRM state
// and DNS are the same before, while the servers run and after. Pulse has
// no fake (the Juniper stub answers its IF-T/TLS request with 501) and
// Array has none.
func TestLabFakeServers(t *testing.T) {
	before, err := lab.HostState()
	if err != nil {
		t.Fatal(err)
	}
	hostNS, _ := os.Readlink("/proc/1/ns/net")
	kinds := []string{"gp", "f5", "fortinet", "nc"}
	servers := map[string]*lab.Server{}
	for i, k := range kinds {
		name := "fk-" + k
		s, err := theLab.AddFake(name, 71+i, k)
		if err != nil {
			theLab.Remove(name)
			t.Fatal(err)
		}
		servers[k] = s
		defer theLab.Remove(name)
		nsLink, err := os.Readlink(fmt.Sprintf("/proc/%d/ns/net", s.FakePID()))
		if err != nil || nsLink == hostNS {
			t.Fatalf("%s (pid %d) is not in a lab namespace: %q (host %q) %v", k, s.FakePID(), nsLink, hostNS, err)
		}
		t.Logf("%s: %s at %s, protocol %s, %s", k, lab.FakeKinds[k].Script, s.URL, s.Protocol, s.Pin)
	}

	for _, k := range kinds {
		s := servers[k]
		t.Run(k+"/login", func(t *testing.T) {
			r := fakeAuthenticate(t, s.Protocol, s.URL, s.User, s.Password, s.Pin)
			if r.code != 0 {
				t.Fatalf("exit %d, want 0; stderr:\n%s", r.code, r.stderr)
			}
			a := assignments(r.stdout)
			var keys []string
			for key := range a {
				keys = append(keys, key)
			}
			for _, key := range []string{"COOKIE", "HOST", "CONNECT_URL", "FINGERPRINT", "RESOLVE"} {
				if _, ok := a[key]; !ok {
					t.Errorf("stdout has no %s (keys: %v)", key, keys)
				}
			}
			if len(a) != 5 {
				t.Errorf("stdout has %d assignments, want the 5 of DESIGN.md §4.5.1: %v", len(a), keys)
			}
			if !strings.HasPrefix(a["COOKIE"], fakeCookiePrefix[k]) {
				t.Errorf("cookie does not start with %s (%d bytes)", fakeCookiePrefix[k], len(a["COOKIE"]))
			}
			if a["FINGERPRINT"] != s.Pin {
				t.Errorf("FINGERPRINT %q, want %q", a["FINGERPRINT"], s.Pin)
			}
			if a["HOST"] != s.Gateway || !strings.HasPrefix(a["CONNECT_URL"], "https://"+s.Gateway+":") {
				t.Errorf("HOST %q, CONNECT_URL %q, want the gateway %s", a["HOST"], a["CONNECT_URL"], s.Gateway)
			}
			if strings.Contains(r.stderr, a["COOKIE"]) {
				t.Error("the cookie is on stderr")
			}
		})
		t.Run(k+"/wrong pin", func(t *testing.T) {
			r := fakeAuthenticate(t, s.Protocol, s.URL, s.User, s.Password, "pin-sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
			if r.code == 0 || strings.Contains(r.stdout, "COOKIE") {
				t.Fatalf("exit %d with a wrong pin", r.code)
			}
			if !strings.Contains(r.stderr, "fingerprint(s) specified via --servercert match") {
				t.Errorf("stderr:\n%s", r.stderr)
			}
		})
	}

	// The two stubs that check the password's presence refuse an empty one.
	for _, k := range []string{"gp", "fortinet"} {
		s := servers[k]
		t.Run(k+"/empty password", func(t *testing.T) {
			r := fakeAuthenticate(t, s.Protocol, s.URL, s.User, "", s.Pin)
			if r.code == 0 || strings.Contains(r.stdout, "COOKIE") {
				t.Fatalf("exit %d, cookie %v", r.code, strings.Contains(r.stdout, "COOKIE"))
			}
			if !strings.Contains(r.stderr, "User input required in non-interactive mode") {
				t.Errorf("stderr:\n%s", r.stderr)
			}
		})
	}

	// GlobalProtect's portal on another host than the gateway the stub
	// names: the login ends at the gateway (HOST, CONNECT_URL).
	t.Run("gp/portal on another host", func(t *testing.T) {
		s := servers["gp"]
		if s.PortalURL == "" || s.PortalURL == s.URL {
			t.Fatalf("portal URL %q", s.PortalURL)
		}
		r := fakeAuthenticate(t, "gp", s.PortalURL, s.User, s.Password, s.Pin)
		if r.code != 0 {
			t.Fatalf("exit %d; stderr:\n%s", r.code, r.stderr)
		}
		a := assignments(r.stdout)
		if a["HOST"] != s.Gateway || !strings.HasPrefix(a["CONNECT_URL"], "https://"+s.Gateway+":") || strings.Contains(a["CONNECT_URL"], "127.0.98.") {
			t.Errorf("HOST %q, CONNECT_URL %q: the login should end at the gateway %s", a["HOST"], a["CONNECT_URL"], s.Gateway)
		}
	})

	// Pulse: the Juniper stub does not speak it.
	t.Run("pulse is not served", func(t *testing.T) {
		s := servers["nc"]
		r := fakeAuthenticate(t, "pulse", s.URL, s.User, s.Password, s.Pin)
		if r.code == 0 || !strings.Contains(r.stderr, "501") {
			t.Errorf("exit %d; stderr:\n%s", r.code, r.stderr)
		}
	})

	// /CONFIGURE works for a stub's variants (2FA for Fortinet here).
	t.Run("fortinet/configure", func(t *testing.T) {
		s := servers["fortinet"]
		if err := s.FakeConfigure(url.Values{"want_2fa": {"1"}, "type_2fa": {"tokeninfo"}}); err != nil {
			t.Fatal(err)
		}
		defer s.FakeConfigure(nil)
		r := fakeAuthenticate(t, s.Protocol, s.URL, s.User, s.Password, s.Pin)
		if r.code == 0 || strings.Contains(r.stdout, "COOKIE") {
			t.Errorf("a second factor on a non-interactive login: exit %d", r.code)
		}
		if err := s.FakeConfigure(nil); err != nil {
			t.Fatal(err)
		}
		if r := fakeAuthenticate(t, s.Protocol, s.URL, s.User, s.Password, s.Pin); r.code != 0 {
			t.Errorf("after the reset: exit %d\n%s", r.code, r.stderr)
		}
	})

	if d := lab.DiffState(before, mustHostState(t)); len(d) > 0 {
		t.Errorf("the host namespace changed while the fake servers ran:\n%s", strings.Join(d, "\n"))
	}
	for _, k := range kinds {
		theLab.Remove("fk-" + k)
		if _, err := os.Stat("/run/netns/" + lab.NetnsPrefix + "fk-" + k); err == nil {
			t.Errorf("lab namespace of %s still there after Remove", k)
		}
	}
	if d := lab.DiffState(before, mustHostState(t)); len(d) > 0 {
		t.Errorf("the host namespace changed:\n%s", strings.Join(d, "\n"))
	}
}
