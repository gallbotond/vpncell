//go:build integration

package integration

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gallbotond/vpncell/test/lab"
)

// OpenConnect profiles (DESIGN.md §4.5, layers OC2–): ocserv lab gateways
// on the host loopback (test/lab/ocserv.go) with the same overlapping
// service range as the other lab servers.

const (
	ocGW1    = "ocgw1"
	ocGW1Idx = 31 // gateway 127.0.99.31, pool 10.202.31.0/24, service 10.99.0.131
	ocGW2    = "ocgw2"
	ocGW2Idx = 35 // the second gateway (OC4): overlap with the first
)

func setupOpenConnectLab() error {
	for _, g := range []struct {
		name, profile string
		idx           int
	}{{ocGW1, "t-oc1", ocGW1Idx}, {ocGW2, "t-oc2", ocGW2Idx}} {
		s, err := theLab.AddOcserv(g.name, g.idx)
		if err != nil {
			return err
		}
		if err := importOC(g.profile, s); err != nil {
			return err
		}
	}
	return nil
}

// openConnectLabSets: OpenConnect profiles in the shared scenarios
// (DESIGN.md §15.6 "Isolation and overlap"): two gateways, and each mixed
// with WireGuard and OpenVPN on the same 10.99.0.0/24.
func openConnectLabSets() []profileSet {
	return []profileSet{
		{"openconnect", "t-oc1", "t-oc2", ocGW1, ocGW2},
		{"oc+wireguard", "t-oc1", "t-wg1", ocGW1, "wg1"},
		{"oc+openvpn", "t-ovpn1", "t-oc2", "ovpn1", ocGW2},
	}
}

// importOC imports an OpenConnect profile for a lab gateway with its
// password file (DESIGN.md §10.2).
func importOC(name string, s *lab.Server, extra ...string) error {
	args := []string{"import", "--replace", "--user", userAllowed, "--user", browserUser, name,
		"--openconnect", s.URL, "--servercert", s.Pin, "--login-user", s.User, "--password-file", s.PasswordFile}
	out, err := run("", cliPath, append(args, extra...)...)
	if err != nil {
		return fmt.Errorf("import %s: %v: %s", name, err, out)
	}
	return nil
}

// needOC skips a test when the OpenConnect lab is off (VPNCELL_TEST_OC=0).
func needOC(t testing.TB) {
	t.Helper()
	if !useOC {
		t.Skip("VPNCELL_TEST_OC=0")
	}
}

func ocUnit(p string) string { return "vpncell-openconnect@" + p + ".service" }

// unitProp returns one systemd property of a unit.
func unitProp(t testing.TB, unit, prop string) string {
	t.Helper()
	out, err := run("", "systemctl", "show", "-p", prop, "--value", unit)
	if err != nil {
		t.Fatalf("systemctl show %s: %v %s", unit, err, out)
	}
	return strings.TrimSpace(out)
}

// ocState reads a profile's oc-state.json (DESIGN.md §4.5.4).
func ocState(t testing.TB, p string) map[string]any {
	t.Helper()
	b, err := os.ReadFile("/run/vpncell/profiles/" + p + "/oc-state.json")
	if err != nil {
		return nil
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatalf("oc-state.json: %v: %s", err, b)
	}
	return m
}

// hostLinks lists vpnoc* links in the host namespace.
func hostOcLinks(t testing.TB) string {
	out, _ := run("", "ip", "-o", "link", "show")
	var found []string
	for _, l := range strings.Split(out, "\n") {
		if f := strings.Fields(l); len(f) > 1 && strings.HasPrefix(f[1], "vpnoc") {
			found = append(found, f[1])
		}
	}
	return strings.Join(found, " ")
}

// assertSecretAbsent checks that a secret appears in no process's argv or
// environment, in the journal since since, and in no file under
// /run/vpncell (DESIGN.md §4.5.10 OC2, §11).
func assertSecretAbsent(t *testing.T, what, secret string, since time.Time) {
	t.Helper()
	if len(secret) < 8 {
		t.Fatalf("%s too short to search for", what)
	}
	procs, _ := filepath.Glob("/proc/[0-9]*")
	for _, p := range procs {
		for _, f := range []string{"cmdline", "environ"} {
			if b, err := os.ReadFile(filepath.Join(p, f)); err == nil && strings.Contains(string(b), secret) {
				comm, _ := os.ReadFile(filepath.Join(p, "comm"))
				t.Errorf("the %s is in %s/%s (%s)", what, p, f, strings.TrimSpace(string(comm)))
			}
		}
	}
	out, err := run("", "journalctl", "--no-pager", "-q", "-o", "cat", "--since", "@"+strconv.FormatInt(since.Unix(), 10))
	if err != nil || !strings.Contains(out, "vpncell-openconnect@") {
		t.Errorf("journalctl returned no vpncell lines (err %v); the journal check would be empty", err)
	}
	if strings.Contains(out, secret) {
		t.Errorf("the %s is in the journal", what)
	}
	filepath.WalkDir("/run/vpncell", func(path string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return nil
		}
		if b, err := os.ReadFile(path); err == nil && strings.Contains(string(b), secret) {
			t.Errorf("the %s is in %s", what, path)
		}
		return nil
	})
}

// watchProcs polls /proc until the returned function is called, for
// processes whose argv contains match; it reports a test error if secret
// is in their argv or environment, and returns how often it saw one.
func watchProcs(t *testing.T, match, secret string) func() int {
	done := make(chan struct{})
	result := make(chan int, 1)
	go func() {
		seen := 0
		for {
			select {
			case <-done:
				result <- seen
				return
			default:
			}
			procs, _ := filepath.Glob("/proc/[0-9]*")
			for _, p := range procs {
				cmd, err := os.ReadFile(p + "/cmdline")
				if err != nil || !strings.Contains(string(cmd), match) {
					continue
				}
				seen++
				env, _ := os.ReadFile(p + "/environ")
				if strings.Contains(string(cmd), secret) || strings.Contains(string(env), secret) {
					t.Errorf("secret in the argv or environment of %s", p)
				}
			}
			time.Sleep(2 * time.Millisecond)
		}
	}()
	return func() int { close(done); return <-result }
}

// ocTunnelPID returns the pid of the profile's tunnel openconnect (the
// child of the unit's main process, oc-exec).
func ocTunnelPID(t testing.TB, p string) int {
	main := unitProp(t, ocUnit(p), "MainPID")
	out, _ := run("", "pgrep", "-P", main, "-x", "openconnect")
	pid, _ := strconv.Atoi(strings.TrimSpace(strings.Split(out, "\n")[0]))
	return pid
}

// ocservAttempts counts login sessions in a lab gateway's log (ocserv 1.3
// logs one line per session it authenticates, at the default log level).
func ocservAttempts(t testing.TB, s *lab.Server) int {
	b, _ := os.ReadFile(filepath.Join(s.Dir(), "ocserv.log"))
	return strings.Count(string(b), "authentication to authenticate user (session:")
}

// TestOpenConnectSkeleton is OC2's walking skeleton (#83, DESIGN.md
// §4.5.10): a password-file profile against the ocserv lab gateway comes
// up; the shell and SOCKS reach the services behind it; DNS answers come
// from the pushed server; only TCP/UDP 443 goes to the gateway; the host's
// routes, rules, firewall and DNS are the same before, during and after;
// the password is never in ps, the journal or /run/vpncell; down stops
// the unit and the tun is gone.
func TestOpenConnectSkeleton(t *testing.T) {
	needOC(t)
	const p = "t-oc1"
	s := theLab.Servers[ocGW1]
	start := time.Now()
	ensureDown(t, p)
	before := mustHostState(t)
	phys := startCapture(t)
	lo := startCaptureOn(t, "lo")
	// Watch the short-lived login process (openconnect --authenticate)
	// while the profile comes up: the password must not be in its argv or
	// environment.
	stopWatch := watchProcs(t, "--authenticate", s.Password)
	if r := root(t, "up", p); r.code != 0 || !strings.Contains(r.stdout, "is up") {
		t.Fatalf("up: %v", r)
	}
	if seen := stopWatch(); seen == 0 {
		t.Log("the login process was too short-lived to be seen; its argv and environment were not checked")
	} else {
		t.Logf("login process seen %d times; no password in its argv or environment", seen)
	}
	// The tunnel openconnect gets the cookie on stdin only.
	if pid := ocTunnelPID(t, p); pid == 0 {
		t.Error("no tunnel openconnect found")
	} else if b, _ := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid)); !strings.Contains(string(b), "--cookie-on-stdin") || strings.Contains(string(b), "--cookie=") || strings.Contains(string(b), "-C\x00") {
		t.Errorf("tunnel openconnect argv: %q", strings.ReplaceAll(string(b), "\x00", " "))
	}
	st := statusOf(t, p)
	if st.State != "up" || st.Backend != "openconnect" || !strings.HasPrefix(st.Interface, "vpnoc") {
		t.Fatalf("status: %+v", st)
	}
	if len(st.Addresses) != 1 || !netip.MustParsePrefix("10.202.31.0/24").Contains(netip.MustParsePrefix(st.Addresses[0]).Addr()) {
		t.Errorf("addresses %v, want one in 10.202.31.0/24", st.Addresses)
	}
	if strings.Join(st.DNS, " ") != "10.99.0.53" {
		t.Errorf("DNS %v, want the pushed 10.99.0.53", st.DNS)
	}
	if a := unitProp(t, ocUnit(p), "ActiveState"); a != "active" {
		t.Errorf("unit %s", a)
	}
	if m := ocState(t, p); m == nil || m["phase"] != "connected" {
		t.Errorf("oc-state.json: %v", m)
	}
	if l := hostOcLinks(t); l != "" {
		t.Errorf("tun in the host namespace: %s", l)
	}
	if tunnelIf(t, p) != st.Interface {
		t.Errorf("tun %q not in the profile namespace", st.Interface)
	}
	if d := lab.DiffState(before, mustHostState(t)); len(d) > 0 {
		t.Errorf("host namespace changed while up:\n%s", strings.Join(d, "\n"))
	}

	mk := marker()
	t.Run("shell", func(t *testing.T) {
		for _, u := range []string{"http://10.99.0.10/", "http://10.99.0.131/"} {
			r := inProfile(t, userAllowed, p, "curl", "-sS", "-m", "10", u)
			if r.code != 0 || !strings.Contains(r.stdout, "lab-server "+ocGW1) {
				t.Errorf("%s: %v", u, r)
			}
		}
	})
	t.Run("dns", func(t *testing.T) {
		r := inProfile(t, userAllowed, p, "getent", "hosts", "web.lab.test")
		if r.code != 0 || !strings.HasPrefix(r.stdout, "10.99.0.131") {
			t.Errorf("web.lab.test: %v (want the pushed server's answer 10.99.0.131)", r)
		}
		r = inProfile(t, userAllowed, p, "cat", "/etc/resolv.conf")
		if !strings.Contains(r.stdout, "nameserver 10.99.0.53") {
			t.Errorf("resolv.conf:\n%s", r.stdout)
		}
		inProfile(t, userAllowed, p, "getent", "hosts", mk+".lab.test")
		inProfile(t, userAllowed, p, "curl", "-sS", "-m", "5", "http://web.lab.test/"+mk)
	})
	t.Run("ipv4 only", func(t *testing.T) {
		// This gateway has no IPv6 pool: no IPv6 address, no IPv6 route,
		// IPv6 fails at once (DECISIONS.md: IPv6 fails closed).
		if out, _ := netnsExec(p, "ip", "-6", "route", "show", "default"); strings.TrimSpace(out) != "" {
			t.Errorf("IPv6 default route in an IPv4-only profile: %q", out)
		}
		if r := inProfile(t, userAllowed, p, "curl", "-6", "-sS", "-m", "5", "http://[fd99::10]/"); r.code == 0 || !strings.Contains(r.stderr, "etwork is unreachable") && !strings.Contains(r.stderr, "Could not connect") {
			t.Errorf("IPv6 through an IPv4-only profile: %v", r)
		}
		for _, a := range st.Addresses {
			if strings.Contains(a, ":") {
				t.Errorf("IPv6 address %s on an IPv4-only gateway", a)
			}
		}
	})
	t.Run("socks", func(t *testing.T) {
		si, r := socksOf(t, userAllowed, p)
		if r.code != 0 {
			t.Fatalf("socks: %v", r)
		}
		for _, u := range []string{"http://10.99.0.10/", "http://web.lab.test/"} {
			body, err := socksGet(si, u, 10*time.Second)
			if err != nil || !strings.Contains(body, "lab-server "+ocGW1) {
				t.Errorf("SOCKS %s: %q %v", u, body, err)
			}
		}
	})
	t.Run("password", func(t *testing.T) {
		assertSecretAbsent(t, "gateway password", s.Password, start)
	})

	// Leaks: nothing to test destinations or with the marker on the
	// physical interface; to the gateway on the loopback only TCP/UDP 443.
	phys.stop()
	lo.stop()
	if n, smp := phys.count("net 10.99.0.0/24 or net 10.202.0.0/16"); n > 0 {
		t.Errorf("LEAK: %d packets to test destinations on %s:\n%s", n, phys.iface, smp)
	}
	if phys.containsMarker(mk) {
		t.Errorf("LEAK: marker on %s", phys.iface)
	}
	if n, smp := lo.count(fmt.Sprintf("host %s and not (tcp port 443 or udp port 443)", s.Gateway)); n > 0 {
		t.Errorf("LEAK: %d packets to the gateway %s other than TCP/UDP 443:\n%s", n, s.Gateway, smp)
	}
	if n, _ := lo.count(fmt.Sprintf("host %s and (tcp port 443 or udp port 443)", s.Gateway)); n == 0 {
		t.Errorf("no tunnel packets to %s:443 captured on lo", s.Gateway)
	}
	if n, smp := lo.count("net 10.99.0.0/24 or net 10.202.0.0/16"); n > 0 {
		t.Errorf("LEAK: %d packets to test destinations on lo:\n%s", n, smp)
	}
	if lo.containsMarker(mk) {
		t.Errorf("LEAK: marker in clear text on lo")
	}
	os.RemoveAll(filepath.Dir(phys.file))
	os.RemoveAll(filepath.Dir(lo.file))

	ensureDown(t, p)
	if a := unitProp(t, ocUnit(p), "ActiveState"); a != "inactive" {
		t.Errorf("unit after down: %s", a)
	}
	if m := ocState(t, p); m != nil {
		t.Errorf("oc-state.json after down: %v", m)
	}
	if l := hostOcLinks(t); l != "" {
		t.Errorf("tun in the host namespace after down: %s", l)
	}
	if _, err := os.Stat("/run/netns/vpncell-" + p); err == nil {
		t.Error("profile namespace still there after down")
	}
	if d := lab.DiffState(before, mustHostState(t)); len(d) > 0 {
		t.Errorf("host namespace changed:\n%s", strings.Join(d, "\n"))
	} else {
		t.Logf("host namespace unchanged before, during and after: %s", strings.Join(lab.HostStateKeys(), ", "))
	}
}

// TestOpenConnectFailClosed: with the tun down or deleted nothing gets out
// (with and without the nftables layer), and the supervisor restores the
// tunnel (DESIGN.md §4.5.5: a connected tunnel whose tun is gone is
// restarted).
func TestOpenConnectFailClosed(t *testing.T) {
	needOC(t)
	const p = "t-oc1"
	for _, nft := range []bool{true, false} {
		t.Run(fmt.Sprintf("nftables=%v", nft), func(t *testing.T) {
			setNftables(t, p, nft)
			defer setNftables(t, p, true)
			ensureUp(t, p)
			if r := inProfile(t, userAllowed, p, "curl", "-sS", "-m", "5", "http://10.99.0.10/"); r.code != 0 {
				t.Fatalf("baseline: %v", r)
			}
			ifn := tunnelIf(t, p)
			mk := marker()
			cap := startCapture(t)
			if out, err := netnsExec(p, "ip", "link", "set", ifn, "down"); err != nil {
				t.Fatalf("link down: %v %s", err, out)
			}
			probeBlocked(t, p, mk)
			if out, err := netnsExec(p, "ip", "link", "del", ifn); err != nil {
				t.Fatalf("link del: %v %s", err, out)
			}
			probeBlocked(t, p, mk)
			cap.stop()
			if n, smp := cap.count("net 10.99.0.0/24 or net 10.202.0.0/16"); n > 0 {
				t.Errorf("LEAK: %d packets to test destinations:\n%s", n, smp)
			}
			if cap.containsMarker(mk) {
				t.Errorf("LEAK: marker on %s", cap.iface)
			}
			os.RemoveAll(filepath.Dir(cap.file))
			since := time.Now()
			waitFor(t, 90*time.Second, "tunnel restored", func() bool {
				return inProfile(t, userAllowed, p, "curl", "-sS", "-m", "3", "http://10.99.0.10/").code == 0
			})
			// openconnect keeps running without its tun; the supervisor
			// noticed and restarted the unit (DESIGN.md §4.5.7).
			out, _ := run("", "journalctl", "-u", "vpncelld", "-o", "cat", "--no-pager", "--since", "@"+strconv.FormatInt(since.Add(-20*time.Second).Unix(), 10))
			if !strings.Contains(out, `tunnel missing; restarting it" profile=`+p) {
				t.Errorf("the supervisor did not restart the tunnel (no %q in the daemon's log since %s)", "tunnel missing", since.Add(-20*time.Second).Format(time.TimeOnly))
			}
			if l := hostOcLinks(t); l != "" {
				t.Errorf("tun in the host namespace: %s", l)
			}
		})
	}
}

// TestOpenConnectHookFailure: when the hook cannot configure the tun on
// connect (here: the profile namespace is missing from the unit's view),
// the profile shows "failed: hook: …", not "down"; openconnect exits, the
// tun is not left in the host namespace, and nothing retries it — not
// systemd, not the supervisor, not a daemon restart (DESIGN.md §4.5.4,
// §4.5.11 item 6). `vpncell up` starts it again.
func TestOpenConnectHookFailure(t *testing.T) {
	needOC(t)
	const p = "t-oc1"
	ensureDown(t, p)
	// A test-only drop-in hides /run/netns from this profile's unit, so the
	// hook finds no profile namespace while the daemon sees it.
	dropDir := "/run/systemd/system/" + ocUnit(p) + ".d"
	os.MkdirAll(dropDir, 0o755)
	drop := filepath.Join(dropDir, "zz-test-hide-netns.conf")
	if err := os.WriteFile(drop, []byte("[Service]\nInaccessiblePaths=/run/netns\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	removeDrop := func() {
		os.Remove(drop)
		os.Remove(dropDir)
		sh("systemctl daemon-reload")
	}
	defer removeDrop()
	sh("systemctl daemon-reload")

	root(t, "up", p)
	waitFor(t, 40*time.Second, "hook failure", func() bool {
		m := ocState(t, p)
		return m != nil && m["phase"] == "failed" && unitProp(t, ocUnit(p), "ActiveState") != "active"
	})
	m := ocState(t, p)
	if e, _ := m["error"].(string); !strings.HasPrefix(e, "hook: ") || !strings.Contains(e, "namespace") {
		t.Errorf("oc-state error %q", e)
	}
	if s := unitProp(t, ocUnit(p), "ExecMainStatus"); s != "0" {
		t.Errorf("unit exit status %s, want 0 (openconnect ended by the hook's SIGHUP)", s)
	}
	if l := hostOcLinks(t); l != "" {
		t.Errorf("tun left in the host namespace: %s", l)
	}
	check := func(when string) {
		st := statusOf(t, p)
		if !strings.HasPrefix(st.State, "failed: hook: ") || st.Reason != "hook" {
			t.Errorf("%s: status %q reason %q, want failed: hook: …", when, st.State, st.Reason)
		}
	}
	check("after the failure")
	inv := unitProp(t, ocUnit(p), "InvocationID")
	time.Sleep(15 * time.Second) // RestartSec is 5 s; the supervisor runs every 5 s
	check("15 s later")
	if a := unitProp(t, ocUnit(p), "ActiveState"); a == "active" || a == "activating" {
		t.Errorf("the unit was started again: %s", a)
	}
	if i := unitProp(t, ocUnit(p), "InvocationID"); i != inv {
		t.Error("the unit was started again (new invocation)")
	}
	if r := unitProp(t, ocUnit(p), "NRestarts"); r != "0" {
		t.Errorf("NRestarts %s", r)
	}
	// A daemon restart adopts the failure; it does not retry.
	if out, err := sh("systemctl restart vpncelld"); err != nil {
		t.Fatalf("restart daemon: %v %s", err, out)
	}
	time.Sleep(8 * time.Second)
	check("after a daemon restart")
	if i := unitProp(t, ocUnit(p), "InvocationID"); i != inv {
		t.Error("the daemon restart started the unit again")
	}

	removeDrop()
	ensureDown(t, p)
	if m := ocState(t, p); m != nil {
		t.Errorf("oc-state.json after down: %v", m)
	}
	ensureUp(t, p)
	if st := statusOf(t, p); st.State != "up" {
		t.Errorf("after down and up: %s", st.State)
	}
	ensureDown(t, p)
}

// TestImportSafetyOpenConnect: bad gateway URLs, pins, user names and
// options are rejected; a non-interactive import without a pin fails;
// the password is never in the profile or the report.
func TestImportSafetyOpenConnect(t *testing.T) {
	needOC(t)
	s := theLab.Servers[ocGW1]
	base := []string{"import", "t-ocrej", "--openconnect", s.URL, "--servercert", s.Pin, "--login-user", s.User, "--password-file", s.PasswordFile}
	with := func(k, v string) []string {
		out := append([]string{}, base...)
		for i := range out {
			if out[i] == k {
				out[i+1] = v
				return out
			}
		}
		return append(out, k, v)
	}
	for _, args := range [][]string{
		with("--openconnect", "http://"+s.Gateway+"/"),
		with("--openconnect", "https://user:pw@"+s.Gateway+"/"),
		with("--openconnect", "https://"+s.Gateway+"/?x=1"),
		with("--openconnect", "--script=/bin/sh"),
		with("--servercert", "pin-sha256:short"),
		with("--servercert", "sha1:0123456789abcdef0123456789abcdef01234567"),
		with("--login-user", "-x"),
		with("--protocol", "ipsec"), // not one of openconnect's (OC8 accepts gp, pulse, nc, f5, fortinet, array)
		with("--allow-host", "https://x/"),
		with("--reconnect-timeout", "1"),
		with("--login", "interactive"),
		{"import", "t-ocrej", "--openconnect", s.URL, "--login-user", s.User, "--password-file", s.PasswordFile}, // no pin, no terminal
		{"import", "t-ocrej", "--openconnect", s.URL, "--servercert", s.Pin, "--password-file", s.PasswordFile},  // no user
		{"import", "t-ocrej", s.ClientConfig, "--servercert", s.Pin},                                             // OpenConnect option without --openconnect
	} {
		r := root(t, args...)
		if r.code == 0 {
			t.Errorf("%q: accepted: %v", args[2:], r)
		}
		if _, err := os.Stat("/etc/vpncell/profiles.d/t-ocrej.toml"); err == nil {
			t.Errorf("%q: profile written", args[2:])
			root(t, "remove", "t-ocrej")
		}
	}
	r := root(t, base...)
	if r.code != 0 {
		t.Fatalf("good import: %v", r)
	}
	defer root(t, "remove", "t-ocrej")
	prof, _ := os.ReadFile("/etc/vpncell/profiles.d/t-ocrej.toml")
	if strings.Contains(string(prof)+r.stdout+r.stderr, s.Password) {
		t.Error("the password is in the profile or the import report")
	}
	st, err := os.Stat("/etc/vpncell/secrets/t-ocrej/password")
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Errorf("password file: %v %v", st, err)
	}
	if !strings.Contains(string(prof), `backend   = "openconnect"`) || !strings.Contains(string(prof), s.Pin) {
		t.Errorf("profile:\n%s", prof)
	}
}

// TestOpenConnectLoginRefused: a wrong password gives "failed:
// auth-failure" with exit 3, and is never tried again: not by systemd, not
// by the supervisor, not after `systemctl reset-failed` and not after a
// daemon restart; the gateway sees exactly one login (DESIGN.md §4.5.3,
// §4.5.6). `vpncell up` tries again on request.
func TestOpenConnectLoginRefused(t *testing.T) {
	needOC(t)
	const p = "t-ocpw"
	s := theLab.Servers[ocGW1]
	wrong := filepath.Join(t.TempDir(), "pw")
	os.WriteFile(wrong, []byte("wrong-"+s.Password+"\n"), 0o600)
	bad := *s
	bad.PasswordFile = wrong
	if err := importOC(p, &bad); err != nil {
		t.Fatal(err)
	}
	defer root(t, "remove", "--kill", p)
	n0 := ocservAttempts(t, s)
	start := time.Now()
	r := root(t, "up", p)
	if !strings.Contains(r.stdout, "does not retry") {
		t.Errorf("up output: %v", r)
	}
	check := func(when string) {
		t.Helper()
		st := statusOf(t, p)
		if st.State != "failed: auth-failure" || st.Reason != "auth-failure" || st.ReasonText == "" {
			t.Errorf("%s: state %q reason %q text %q", when, st.State, st.Reason, st.ReasonText)
		}
	}
	waitFor(t, 20*time.Second, "failed state", func() bool { return strings.HasPrefix(statusOf(t, p).State, "failed") })
	check("after up")
	if x := unitProp(t, ocUnit(p), "ExecMainStatus"); x != "3" {
		t.Errorf("unit exit %s, want 3", x)
	}
	time.Sleep(12 * time.Second)
	check("12 s later")
	sh("systemctl reset-failed " + ocUnit(p))
	time.Sleep(12 * time.Second)
	check("after reset-failed")
	if out, err := sh("systemctl restart vpncelld"); err != nil {
		t.Fatalf("restart daemon: %v %s", err, out)
	}
	time.Sleep(8 * time.Second)
	check("after a daemon restart")
	// (InvocationID cannot tell: reset-failed unloads the unit.)
	out, _ := run("", "journalctl", "-u", ocUnit(p), "-o", "cat", "--no-pager", "--since", "@"+strconv.FormatInt(start.Unix()-1, 10))
	if n := strings.Count(out, "Started "+ocUnit(p)); n != 1 {
		t.Errorf("the unit was started %d times, want 1", n)
	}
	if n := ocservAttempts(t, s) - n0; n != 1 {
		t.Errorf("%d logins at the gateway, want 1", n)
	}
	if !strings.Contains(vc(t, userAllowed, "status", p).stdout, "refused the user name or password") {
		t.Error("vpncell status does not explain the failure")
	}
}

// TestOpenConnectUnreachable: a gateway that does not answer is retried
// (exit 1), with the reason in status.
func TestOpenConnectUnreachable(t *testing.T) {
	needOC(t)
	const p = "t-ocdown"
	s := theLab.Servers[ocGW1]
	down := *s
	down.URL = "https://127.0.99.250/" // nothing listens there
	if err := importOC(p, &down); err != nil {
		t.Fatal(err)
	}
	defer root(t, "remove", "--kill", p)
	root(t, "up", p)
	waitFor(t, 40*time.Second, "a retry", func() bool { return unitProp(t, ocUnit(p), "NRestarts") != "0" })
	st := statusOf(t, p)
	if st.State != "connecting" || st.Reason != "unreachable" || st.Retries < 1 {
		t.Errorf("state %q reason %q retries %d, want connecting, unreachable, ≥ 1", st.State, st.Reason, st.Retries)
	}
	ensureDown(t, p)
	if a := unitProp(t, ocUnit(p), "ActiveState"); a != "inactive" {
		t.Errorf("unit after down: %s", a)
	}
}
