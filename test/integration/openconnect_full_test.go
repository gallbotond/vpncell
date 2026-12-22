//go:build integration

package integration

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gallbotond/vpncell/test/lab"
)

// OC3 (#84, DESIGN.md §4.5.10): what a real gateway pushes (IPv6, split
// routes, search domains), certificate logins, failure reasons and byte
// counts, each against its own ocserv lab variant.

// ocVariant starts an ocserv lab variant and removes it when the test
// ends.
func ocVariant(t *testing.T, name string, index int, opt lab.OcservOptions) *lab.Server {
	t.Helper()
	s, err := theLab.AddOcservWith(name, index, opt)
	if err != nil {
		theLab.Remove(name)
		t.Fatalf("lab %s: %v", name, err)
	}
	t.Cleanup(func() { theLab.Remove(name) })
	return s
}

// ocProfile imports an OpenConnect profile with the given options (no
// password file unless given) and removes it when the test ends.
func ocProfile(t *testing.T, name string, s *lab.Server, opts ...string) {
	t.Helper()
	args := []string{"import", "--replace", "--user", userAllowed, name, "--openconnect", s.URL, "--servercert", s.Pin}
	if r := root(t, append(args, opts...)...); r.code != 0 {
		t.Fatalf("import %s: %v", name, r)
	}
	t.Cleanup(func() { root(t, "remove", "--kill", name) })
}

// ocLog returns the lab gateway's log.
func ocLog(t testing.TB, s *lab.Server) string {
	b, _ := os.ReadFile(filepath.Join(s.Dir(), "ocserv.log"))
	return string(b)
}

// TestOpenConnectIPv6SplitDomains: an IPv6 address and the profile's
// "::/0" route in the namespace; split include and exclude routes and
// split DNS reported in status (not applied: vpncell routes the profile's
// own routes); search domains in the profile's resolv.conf; byte counts.
func TestOpenConnectIPv6SplitDomains(t *testing.T) {
	needOC(t)
	const p, name, idx = "t-oc6", "ocv6", 32
	s := ocVariant(t, name, idx, lab.OcservOptions{IPv6: true,
		Routes: []string{"10.99.0.0/24", "fd99::/64"}, NoRoutes: []string{"10.99.0.200/32"},
		Domains: []string{"lab.test", "corp.test"}, SplitDNS: []string{"lab.test"}})
	ocProfile(t, p, s, "--login-user", s.User, "--password-file", s.PasswordFile)
	before := mustHostState(t)
	ensureUp(t, p)
	st := statusOf(t, p)
	if st.State != "up" {
		t.Fatalf("status %+v", st)
	}
	var has4, has6 bool
	for _, a := range st.Addresses {
		pf := netip.MustParsePrefix(a)
		has4 = has4 || netip.MustParsePrefix(fmt.Sprintf("10.202.%d.0/24", idx)).Contains(pf.Addr())
		has6 = has6 || netip.MustParsePrefix(fmt.Sprintf("fd00:202:%d::/112", idx)).Contains(pf.Addr())
	}
	if !has4 || !has6 {
		t.Errorf("addresses %v: want IPv4 from 10.202.%d.0/24 and IPv6 from fd00:202:%d::/112", st.Addresses, idx, idx)
	}
	out, _ := netnsExec(p, "ip", "-6", "route", "show", "default")
	if !strings.Contains(out, "default dev "+st.Interface) {
		t.Errorf("no IPv6 default route into the tunnel: %q", out)
	}
	r := inProfile(t, userAllowed, p, "curl", "-6", "-sS", "-m", "10", "http://[fd99::10]/")
	if r.code != 0 || !strings.Contains(r.stdout, "lab-server "+name) {
		t.Errorf("IPv6 through the tunnel: %v", r)
	}
	r = inProfile(t, userAllowed, p, "curl", "-4", "-sS", "-m", "10", "http://10.99.0.10/")
	if r.code != 0 || !strings.Contains(r.stdout, "lab-server "+name) {
		t.Errorf("IPv4 through the tunnel: %v", r)
	}
	// Split routes are reported, not applied. The gateway splits both
	// families here, so neither default route counts.
	if st.RoutesSource != "pushed" || st.RedirectGateway || !st.SplitTunnel {
		t.Errorf("routes: source %q redirect %v split %v", st.RoutesSource, st.RedirectGateway, st.SplitTunnel)
	}
	for _, want := range []string{"10.99.0.0/24", "fd99::/64"} {
		if !slices.Contains(st.Routes, want) {
			t.Errorf("routes %v lack %s", st.Routes, want)
		}
	}
	if !slices.Equal(st.ExcludedRoutes, []string{"10.99.0.200/32"}) || !slices.Equal(st.SplitDNS, []string{"lab.test"}) {
		t.Errorf("excluded %v split DNS %v", st.ExcludedRoutes, st.SplitDNS)
	}
	out, _ = netnsExec(p, "ip", "-4", "route", "show")
	if !strings.Contains(out, "default dev "+st.Interface) || strings.Contains(out, "10.99.0.0/24") {
		t.Errorf("the profile's own routes must stay (default route, no split routes): %q", out)
	}
	r = inProfile(t, userAllowed, p, "cat", "/etc/resolv.conf")
	if !strings.Contains(r.stdout, "search lab.test corp.test") {
		t.Errorf("resolv.conf has no pushed search domains:\n%s", r.stdout)
	}
	if r := inProfile(t, userAllowed, p, "getent", "hosts", "web"); r.code != 0 || !strings.HasPrefix(r.stdout, fmt.Sprintf("10.99.0.%d", 100+idx)) {
		t.Errorf("short name through the search domain: %v", r)
	}
	// Byte counts grow with traffic.
	rx, tx := st.RxBytes, st.TxBytes
	inProfile(t, userAllowed, p, "curl", "-sS", "-m", "10", "-o", "/dev/null", "http://10.99.0.10/")
	st2 := statusOf(t, p)
	if st2.RxBytes <= rx || st2.TxBytes <= tx {
		t.Errorf("byte counts did not grow: rx %d→%d tx %d→%d", rx, st2.RxBytes, tx, st2.TxBytes)
	}
	r = vc(t, userAllowed, "status", p)
	for _, want := range []string{"gateway routes:", "split tunnel", "excludes:       10.99.0.200/32", "split DNS:      lab.test"} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("vpncell status lacks %q:\n%s", want, r.stdout)
		}
	}
	ensureDown(t, p)
	if d := lab.DiffState(before, mustHostState(t)); len(d) > 0 {
		t.Errorf("host namespace changed:\n%s", strings.Join(d, "\n"))
	}
}

// TestOpenConnectCertificate: certificate logins with PEM (separate key)
// and PKCS#12 without a passphrase; an encrypted key is rejected at import.
func TestOpenConnectCertificate(t *testing.T) {
	needOC(t)
	const name, idx = "occert", 33
	s := ocVariant(t, name, idx, lab.OcservOptions{CertAuth: true})
	for _, c := range []struct {
		p    string
		opts []string
	}{
		{"t-occ-pem", []string{"--cert", s.ClientCert, "--key", s.ClientKey}},
		{"t-occ-p12", []string{"--cert", s.ClientP12}},
	} {
		t.Run(c.p, func(t *testing.T) {
			ocProfile(t, c.p, s, c.opts...)
			prof, _ := os.ReadFile("/etc/vpncell/profiles.d/" + c.p + ".toml")
			if !strings.Contains(string(prof), `login       = "certificate"`) {
				t.Errorf("profile:\n%s", prof)
			}
			for _, f := range []string{"cert.pem", "key.pem"} {
				st, err := os.Stat("/etc/vpncell/secrets/" + c.p + "/" + f)
				if err != nil || st.Mode().Perm() != 0o600 {
					t.Errorf("%s: %v %v", f, st, err)
				}
			}
			ensureUp(t, c.p)
			if st := statusOf(t, c.p); st.State != "up" {
				t.Fatalf("status %+v", st)
			}
			r := inProfile(t, userAllowed, c.p, "curl", "-sS", "-m", "10", "http://10.99.0.10/")
			if r.code != 0 || !strings.Contains(r.stdout, "lab-server "+name) {
				t.Errorf("through the tunnel: %v", r)
			}
			ensureDown(t, c.p)
		})
	}
	// An encrypted key is rejected (nothing could type its passphrase).
	dir := t.TempDir()
	enc := filepath.Join(dir, "enc.key")
	if out, err := exec.Command("openssl", "pkey", "-in", s.ClientKey, "-aes256", "-passout", "pass:x", "-out", enc).CombinedOutput(); err != nil {
		t.Fatalf("openssl: %v %s", err, out)
	}
	r := root(t, "import", "t-occ-enc", "--openconnect", s.URL, "--servercert", s.Pin, "--cert", s.ClientCert, "--key", enc)
	if r.code == 0 || !strings.Contains(r.stderr, "encrypted") {
		t.Errorf("encrypted key: %v", r)
		root(t, "remove", "t-occ-enc")
	}
	p12 := filepath.Join(dir, "locked.p12")
	if out, err := exec.Command("openssl", "pkcs12", "-export", "-in", s.ClientCert, "-inkey", s.ClientKey, "-out", p12, "-passout", "pass:x").CombinedOutput(); err != nil {
		t.Fatalf("openssl: %v %s", err, out)
	}
	r = root(t, "import", "t-occ-enc", "--openconnect", s.URL, "--servercert", s.Pin, "--cert", p12)
	if r.code == 0 || !strings.Contains(r.stderr, "passphrase") {
		t.Errorf("PKCS#12 with a passphrase: %v", r)
		root(t, "remove", "t-occ-enc")
	}
}

// waitState waits until the profile's state has the prefix.
func waitState(t *testing.T, p, prefix string, d time.Duration) {
	t.Helper()
	var last string
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		last = statusOf(t, p).State
		if strings.HasPrefix(last, prefix) {
			return
		}
		time.Sleep(500 * time.Millisecond)
	}
	t.Fatalf("%s: state %q, want %q…", p, last, prefix)
}

// dropListener listens on a host loopback address and closes every
// connection at once, before TLS: a connection the network drops.
func dropListener(t *testing.T) (string, func()) {
	ln, err := net.Listen("tcp", "127.0.99.251:443")
	if err != nil {
		t.Fatalf("drop listener: %v", err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.(*net.TCPConn).SetLinger(0)
			c.Close()
		}
	}()
	return "127.0.99.251", func() { ln.Close() }
}

// TestOpenConnectFailureReasons: each failure shows its reason in status.
// A pin mismatch (exit 4) and a login form vpncell does not expect (a
// second factor on a password-file profile, exit 3) are not retried, and
// the gateway sees one login; transport failures (a name that does not
// resolve, a connection dropped before TLS) are retried (DESIGN.md
// §4.5.6). A wrong password and a gateway that is down: OC2's
// TestOpenConnectLoginRefused and TestOpenConnectUnreachable.
func TestOpenConnectFailureReasons(t *testing.T) {
	needOC(t)
	s := theLab.Servers[ocGW1]
	notRetried := func(t *testing.T, p, reason string, exit int) {
		t.Helper()
		waitState(t, p, "failed: "+reason, 30*time.Second)
		st := statusOf(t, p)
		if st.Reason != reason || st.ReasonText == "" || st.Hint == "" {
			t.Errorf("reason %q text %q hint %q", st.Reason, st.ReasonText, st.Hint)
		}
		if got := unitProp(t, ocUnit(p), "ExecMainStatus"); got != fmt.Sprint(exit) {
			t.Errorf("exit %s, want %d", got, exit)
		}
		time.Sleep(12 * time.Second)
		if r := unitProp(t, ocUnit(p), "NRestarts"); r != "0" {
			t.Errorf("NRestarts %s", r)
		}
		if a := unitProp(t, ocUnit(p), "ActiveState"); a == "active" || a == "activating" {
			t.Errorf("unit %s: retried", a)
		}
		if st := statusOf(t, p); !strings.HasPrefix(st.State, "failed: "+reason) {
			t.Errorf("12 s later: %q", st.State)
		}
	}
	t.Run("server-cert", func(t *testing.T) {
		const p = "t-ocf-pin"
		other := *s
		other.Pin = s.Pin[:len(s.Pin)-6] + "AAAAA=" // a complete pin of another key
		ocProfile(t, p, &other, "--login-user", s.User, "--password-file", s.PasswordFile)
		n0 := ocservAttempts(t, s)
		root(t, "up", p)
		notRetried(t, p, "server-cert", 4)
		if n := ocservAttempts(t, s) - n0; n != 0 {
			t.Errorf("%d logins at a gateway whose pin does not match, want 0", n)
		}
	})
	t.Run("login-failed (second factor)", func(t *testing.T) {
		const p, name, idx = "t-ocf-otp", "ocotp", 34
		so := ocVariant(t, name, idx, lab.OcservOptions{OTP: true})
		ocProfile(t, p, so, "--login-user", so.User, "--password-file", so.PasswordFile)
		root(t, "up", p)
		notRetried(t, p, "login-failed", 3)
		if n := ocservAttempts(t, so); n != 1 {
			t.Errorf("%d logins at the gateway, want 1", n)
		}
	})
	retried := func(t *testing.T, p string) {
		t.Helper()
		root(t, "up", p)
		waitFor(t, 40*time.Second, "a retry", func() bool { return unitProp(t, ocUnit(p), "NRestarts") != "0" })
		st := statusOf(t, p)
		if st.State != "connecting" || st.Reason != "unreachable" || st.Retries < 1 {
			t.Errorf("state %q reason %q retries %d, want connecting/unreachable", st.State, st.Reason, st.Retries)
		}
		ensureDown(t, p)
	}
	t.Run("unreachable: name not resolved", func(t *testing.T) {
		const p = "t-ocf-dns"
		nx := *s
		nx.URL = "https://vpncell-lab-" + marker() + ".invalid/"
		ocProfile(t, p, &nx, "--login-user", s.User, "--password-file", s.PasswordFile)
		retried(t, p)
	})
	t.Run("unreachable: client certificate refused", func(t *testing.T) {
		// A certificate from another CA: the gateway ends the TLS
		// handshake, which looks like a dropped connection. Retried (no
		// password is sent while TLS fails), and status says it may be
		// the certificate.
		const p, name, idx = "t-ocf-cert", "occertf", 39
		sc := ocVariant(t, name, idx, lab.OcservOptions{CertAuth: true})
		dir := t.TempDir()
		for _, c := range [][]string{
			{"req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", dir + "/ca.key", "-out", dir + "/ca.pem", "-subj", "/CN=otherca", "-days", "2"},
			{"req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", dir + "/bad.key", "-out", dir + "/bad.csr", "-subj", "/CN=" + sc.User},
			{"x509", "-req", "-in", dir + "/bad.csr", "-CA", dir + "/ca.pem", "-CAkey", dir + "/ca.key", "-CAcreateserial", "-out", dir + "/bad.pem", "-days", "2"},
		} {
			if out, err := exec.Command("openssl", c...).CombinedOutput(); err != nil {
				t.Fatalf("openssl %v: %v %s", c[0], err, out)
			}
		}
		ocProfile(t, p, sc, "--cert", dir+"/bad.pem", "--key", dir+"/bad.key")
		root(t, "up", p)
		waitFor(t, 40*time.Second, "a retry", func() bool { return unitProp(t, ocUnit(p), "NRestarts") != "0" })
		st := statusOf(t, p)
		if st.State != "connecting" || st.Reason != "unreachable" || !strings.Contains(st.ReasonText, "client certificate") {
			t.Errorf("state %q reason %q text %q", st.State, st.Reason, st.ReasonText)
		}
		ensureDown(t, p)
	})
	t.Run("unreachable: connection dropped", func(t *testing.T) {
		const p = "t-ocf-drop"
		addr, stop := dropListener(t)
		defer stop()
		dr := *s
		dr.URL = "https://" + addr + "/"
		ocProfile(t, p, &dr, "--login-user", s.User, "--password-file", s.PasswordFile)
		retried(t, p)
	})
}

// ocRun runs openconnect inside the gateway's lab namespace against
// 127.0.0.1 (never in the host namespace: its script is /bin/true and any
// tun stays in the lab namespace) and returns stdout, stderr and the exit
// code.
func ocRun(t *testing.T, s *lab.Server, stdin string, timeout time.Duration, args ...string) (string, string, int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "ip", append([]string{"netns", "exec", lab.NetnsPrefix + s.Name, "openconnect",
		"--protocol=anyconnect", "--non-inter", "--script=/bin/true", "--servercert=" + s.Pin}, args...)...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C", "LC_ALL=C"}
	cmd.Stdin = strings.NewReader(stdin)
	var so, se bytes.Buffer
	cmd.Stdout, cmd.Stderr = &so, &se
	err := cmd.Run()
	code := 0
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	}
	return so.String(), se.String(), code
}

// TestOpenConnectOutputLines pins the openconnect 9.12 output lines that
// oc-exec classifies (DESIGN.md §4.5.6), with the stream each one uses:
// with --authenticate everything goes to stderr; in the tunnel phase
// errors go to stderr and information to stdout.
func TestOpenConnectOutputLines(t *testing.T) {
	needOC(t)
	// Its own gateway: the last case ends the user's sessions with occtl,
	// which would end the profile t-oc1's session too.
	s := ocVariant(t, "ocout", 41, lab.OcservOptions{})
	gw := "https://127.0.0.1/"
	type want struct{ stream, line string }
	check := func(t *testing.T, so, se string, ws ...want) {
		t.Helper()
		for _, w := range ws {
			out := se
			if w.stream == "stdout" {
				out = so
			}
			if !strings.Contains(out, w.line) {
				t.Errorf("%s lacks %q\nstdout:\n%s\nstderr:\n%s", w.stream, w.line, so, se)
			}
		}
	}
	t.Run("login ok", func(t *testing.T) {
		so, se, code := ocRun(t, s, s.Password+"\n", 30*time.Second, "--authenticate", "--user="+s.User, "--passwd-on-stdin", gw)
		if code != 0 || !strings.Contains(so, "COOKIE=") {
			t.Fatalf("exit %d", code)
		}
		check(t, "", se, want{"stderr", "Connected to HTTPS on"}, want{"stderr", "XML POST enabled"})
	})
	t.Run("wrong password", func(t *testing.T) {
		so, se, code := ocRun(t, s, "x"+s.Password+"\n", 30*time.Second, "--authenticate", "--user="+s.User, "--passwd-on-stdin", gw)
		if code != 1 || so != "" {
			t.Errorf("exit %d stdout %q", code, so)
		}
		check(t, so, se, want{"stderr", "Login failed."})
	})
	t.Run("wrong pin", func(t *testing.T) {
		other := *s
		other.Pin = s.Pin[:len(s.Pin)-6] + "AAAAA="
		so, se, code := ocRun(t, &other, s.Password+"\n", 30*time.Second, "--authenticate", "--user="+s.User, "--passwd-on-stdin", gw)
		if code != 1 || so != "" {
			t.Errorf("exit %d stdout %q", code, so)
		}
		check(t, so, se, want{"stderr", "fingerprint(s) specified via --servercert match"})
	})
	t.Run("refused", func(t *testing.T) {
		so, se, code := ocRun(t, s, "x\n", 30*time.Second, "--authenticate", "--user="+s.User, "--passwd-on-stdin", "https://127.0.0.1:4443/")
		if code != 1 || so != "" {
			t.Errorf("exit %d stdout %q", code, so)
		}
		check(t, so, se, want{"stderr", "Connection refused"}, want{"stderr", "Failed to open HTTPS connection"})
	})
	t.Run("session terminated by server", func(t *testing.T) {
		so, _, code := ocRun(t, s, s.Password+"\n", 30*time.Second, "--authenticate", "--user="+s.User, "--passwd-on-stdin", gw)
		if code != 0 {
			t.Fatalf("login: exit %d", code)
		}
		cookie := assignments(so)["COOKIE"]
		type res struct {
			so, se string
			code   int
		}
		done := make(chan res, 1)
		go func() {
			so, se, code := ocRun(t, s, cookie+"\n", 60*time.Second, "--cookie-on-stdin", "--interface=vclabtun9", gw)
			done <- res{so, se, code}
		}()
		time.Sleep(3 * time.Second)
		if out, err := exec.Command("occtl", "-s", filepath.Join(s.Dir(), "occtl.sock"), "disconnect", "user", s.User).CombinedOutput(); err != nil {
			t.Fatalf("occtl: %v %s", err, out)
		}
		r := <-done
		if r.code != 1 {
			t.Errorf("exit %d, want 1", r.code)
		}
		check(t, r.so, r.se, want{"stdout", "Got CONNECT response"}, want{"stderr", "Session terminated by server"})
		// The ended session's cookie is refused: exit 2 (a made-up cookie
		// gets "VPN service unavailable" and exit 1 instead).
		so, se, code := ocRun(t, s, cookie+"\n", 30*time.Second, "--cookie-on-stdin", "--interface=vclabtun9", gw)
		if code != 2 {
			t.Errorf("reused cookie: exit %d, want 2", code)
		}
		check(t, so, se, want{"stderr", "Cookie was rejected by server"})
	})
}

// TestOpenConnectSplitFamilies: a gateway that splits IPv4 but tunnels all
// IPv6 (the common setup): status counts ::/0 as reachable, not 0.0.0.0/0;
// and an IPv4-only gateway gives no IPv6 route at all.
func TestOpenConnectSplitFamilies(t *testing.T) {
	needOC(t)
	const p, name, idx = "t-ocfam", "ocfam", 40
	s := ocVariant(t, name, idx, lab.OcservOptions{IPv6: true, Routes: []string{"10.99.0.0/24"}})
	ocProfile(t, p, s, "--login-user", s.User, "--password-file", s.PasswordFile)
	ensureUp(t, p)
	st := statusOf(t, p)
	if st.State != "up" || !st.SplitTunnel || st.RedirectGateway {
		t.Fatalf("status %q split %v redirect %v", st.State, st.SplitTunnel, st.RedirectGateway)
	}
	if !slices.Contains(st.Routes, "::/0") || slices.Contains(st.Routes, "0.0.0.0/0") || !slices.Contains(st.Routes, "10.99.0.0/24") {
		t.Errorf("routes %v: want ::/0 and 10.99.0.0/24, not 0.0.0.0/0", st.Routes)
	}
	if !strings.Contains(st.Reaches, "all IPv6") {
		t.Errorf("reaches %q, want all IPv6", st.Reaches)
	}
	ensureDown(t, p)
}
