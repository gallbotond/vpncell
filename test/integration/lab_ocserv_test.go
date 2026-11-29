//go:build integration

package integration

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"strings"
	"testing"

	"github.com/gallbotond/vpncell/test/lab"
)

// authResult is one `openconnect --authenticate` run.
type authResult struct {
	code           int
	stdout, stderr string
}

// ocAuthenticate runs `openconnect --authenticate` against an ocserv lab
// server as the non-root test user, the way `vpncell login` will (OC5,
// DESIGN.md §4.5.8): password on stdin, pin on the command line, no
// terminal.
func ocAuthenticate(t *testing.T, s *lab.Server, password, pin string) authResult {
	t.Helper()
	u, err := user.Lookup(userAllowed)
	if err != nil {
		t.Fatalf("test user %s: %v", userAllowed, err)
	}
	cmd := exec.Command("setpriv", "--reuid="+u.Uid, "--regid="+u.Gid, "--clear-groups", "--",
		"openconnect", "--authenticate", "--protocol=anyconnect", "--non-inter",
		"--user", s.User, "--passwd-on-stdin", "--servercert", pin, s.URL)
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

// assignments parses openconnect --authenticate's stdout (shell
// assignments, DESIGN.md §4.5.1).
func assignments(stdout string) map[string]string {
	m := map[string]string{}
	for _, l := range strings.Split(strings.TrimSpace(stdout), "\n") {
		if k, v, ok := strings.Cut(l, "="); ok {
			m[k] = strings.Trim(v, "'")
		}
	}
	return m
}

// TestLabOcserv is the OC1 harness self-test (#82, DESIGN.md §4.5.10): the
// ocserv lab server runs in its lab namespace, `openconnect --authenticate`
// as a non-root user succeeds with the test password and the pin, fails
// with a wrong password and with a wrong pin, and the host namespace's
// routes, rules, nftables, XFRM state and DNS are the same before, during
// and after.
func TestLabOcserv(t *testing.T) {
	before, err := lab.HostState()
	if err != nil {
		t.Fatal(err)
	}
	const name = "oc1"
	s, err := theLab.AddOcserv(name, 21)
	if err != nil {
		theLab.Remove(name)
		t.Fatal(err)
	}
	removed := false
	defer func() {
		if !removed {
			theLab.Remove(name)
		}
	}()
	out, _ := exec.Command(lab.OcservBin, "--version").CombinedOutput() // prints to stderr
	t.Logf("%s at %s (TCP and UDP %d), user %s, %s", strings.SplitN(string(out), "\n", 2)[0], s.URL, lab.OcservPort, s.User, s.Pin)

	// ocserv runs in the lab namespace, not in the host's.
	hostNS, _ := os.Readlink("/proc/1/ns/net")
	ocNS, err := os.Readlink(fmt.Sprintf("/proc/%d/ns/net", s.OcservPID()))
	if err != nil || ocNS == hostNS {
		t.Fatalf("ocserv (pid %d) is not in a lab namespace: %q (host %q) %v", s.OcservPID(), ocNS, hostNS, err)
	}

	t.Run("password and pin", func(t *testing.T) {
		r := ocAuthenticate(t, s, s.Password, s.Pin)
		if r.code != 0 {
			t.Fatalf("exit %d, want 0; stderr:\n%s", r.code, r.stderr)
		}
		a := assignments(r.stdout)
		var keys []string
		for k := range a {
			keys = append(keys, k)
		}
		for _, k := range []string{"COOKIE", "HOST", "CONNECT_URL", "FINGERPRINT", "RESOLVE"} {
			if _, ok := a[k]; !ok {
				t.Errorf("stdout has no %s (keys: %v)", k, keys)
			}
		}
		if len(a) != 5 {
			t.Errorf("stdout has %d assignments, want the 5 of DESIGN.md §4.5.1: %v", len(a), keys)
		}
		if a["COOKIE"] == "" {
			t.Error("empty COOKIE")
		}
		if a["FINGERPRINT"] != s.Pin {
			t.Errorf("FINGERPRINT %q, want the lab pin %q", a["FINGERPRINT"], s.Pin)
		}
		if a["CONNECT_URL"] != s.URL && a["CONNECT_URL"] != strings.TrimSuffix(s.URL, "/") {
			t.Errorf("CONNECT_URL %q, want %s", a["CONNECT_URL"], s.URL)
		}
		if strings.Contains(r.stderr, a["COOKIE"]) {
			t.Error("the cookie is on stderr")
		}
		t.Logf("exit 0, assignments %v (cookie %d bytes, not logged)", keys, len(a["COOKIE"]))
	})

	t.Run("wrong password", func(t *testing.T) {
		r := ocAuthenticate(t, s, s.Password+"x", s.Pin)
		if r.code == 0 || strings.Contains(r.stdout, "COOKIE") {
			t.Fatalf("exit %d with a wrong password; stdout has a cookie: %v", r.code, strings.Contains(r.stdout, "COOKIE"))
		}
		if !strings.Contains(r.stderr, "Login failed") {
			t.Errorf("stderr has no %q:\n%s", "Login failed", r.stderr)
		}
		t.Logf("exit %d, %q", r.code, firstLine(r.stderr, "Login failed"))
	})

	t.Run("wrong pin", func(t *testing.T) {
		b := make([]byte, 32)
		rand.Read(b)
		other := sha256.Sum256(b)
		pin := "pin-sha256:" + base64.StdEncoding.EncodeToString(other[:])
		r := ocAuthenticate(t, s, s.Password, pin)
		if r.code == 0 || strings.Contains(r.stdout, "COOKIE") {
			t.Fatalf("exit %d with a wrong pin; stdout has a cookie: %v", r.code, strings.Contains(r.stdout, "COOKIE"))
		}
		const want = "None of the 1 fingerprint(s) specified via --servercert match"
		if !strings.Contains(r.stderr, want) {
			t.Errorf("stderr has no %q:\n%s", want, r.stderr)
		}
		t.Logf("exit %d, %q", r.code, firstLine(r.stderr, "fingerprint"))
	})

	// The password never reaches ocserv's log.
	logb, _ := os.ReadFile(s.Dir() + "/ocserv.log")
	if bytes.Contains(logb, []byte(s.Password)) {
		t.Error("the test password is in ocserv's log")
	}

	if d := lab.DiffState(before, mustHostState(t)); len(d) > 0 {
		t.Errorf("the host namespace changed while the lab server ran:\n%s", strings.Join(d, "\n"))
	}
	theLab.Remove(name)
	removed = true
	if _, err := os.Stat("/run/netns/" + lab.NetnsPrefix + name); err == nil {
		t.Error("lab namespace still there after Remove")
	}
	if d := lab.DiffState(before, mustHostState(t)); len(d) > 0 {
		t.Errorf("the host namespace changed:\n%s", strings.Join(d, "\n"))
	} else {
		t.Logf("host namespace unchanged during and after: %s", strings.Join(lab.HostStateKeys(), ", "))
	}
}

func mustHostState(t *testing.T) map[string]string {
	t.Helper()
	st, err := lab.HostState()
	if err != nil {
		t.Fatal(err)
	}
	return st
}

// firstLine returns the first line of s that contains sub.
func firstLine(s, sub string) string {
	for _, l := range strings.Split(s, "\n") {
		if strings.Contains(l, sub) {
			return strings.TrimSpace(l)
		}
	}
	return ""
}
