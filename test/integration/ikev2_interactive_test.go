//go:build integration

package integration

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gallbotond/vpncell/internal/backend/ikev2"
	"github.com/gallbotond/vpncell/internal/control"
	"github.com/gallbotond/vpncell/test/lab"
	"github.com/godbus/dbus/v5"
	"golang.org/x/sys/unix"
)

// IK6 (#97, DESIGN.md §4.6.7): IKEv2 passwords and one-time codes typed in
// `vpncell login`, and the import of NetworkManager strongSwan connections.

// ikTyped is the import file's line for a typed login (importIKLogin).
const ikTyped = `login = "interactive"`

// quiet is longer than two rounds of the supervisor and the first backoffs:
// a login that is tried again would show in the gateway's log by then.
const quiet = 14 * time.Second

func newCode() string {
	b := make([]byte, 12)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// gwLog counts what the responder got: attempts to connect, and answers that
// carry (GTC) or prove (MSCHAPv2) the secret.
type gwLog struct{ attempts, answers int }

func ikGWLog(t *testing.T, s *lab.Server) gwLog {
	t.Helper()
	b := mustRead(t, s.Responder.LogPath())
	// A successful MSCHAPv2 login has one more message, without the secret:
	// the client confirms the gateway's "success".
	return gwLog{attempts: strings.Count(b, "parsed IKE_SA_INIT request 0 "),
		answers: len(regexp.MustCompile(`parsed IKE_AUTH request \d+ \[ EAP/RES/(GTC|MSCHAPV2) \]`).FindAllString(b, -1)) -
			strings.Count(b, "EAP method EAP_MSCHAPV2 succeeded")}
}

// typeLogin runs a command in a pty that asks for the secret, and types it.
func typeLogin(t *testing.T, user, secret string, args ...string) *ptySession {
	t.Helper()
	sess := startCLI(t, user, nil, args...)
	sess.expect(`(one-time code|Password): `, 20*time.Second)
	sess.send(secret + "\r")
	return sess
}

// hunt looks for a secret where it must never be, again and again until
// stop: command lines and environments of all processes, and /run/vpncell.
func hunt(t *testing.T, secret string) (stop func()) {
	done, wg := make(chan struct{}), sync.WaitGroup{}
	self := fmt.Sprint(os.Getpid())
	wg.Add(1)
	rounds := 0
	look := func() {
		rounds++
		ps, _ := filepath.Glob("/proc/[0-9]*")
		for _, p := range ps {
			if filepath.Base(p) == self {
				continue
			}
			for _, f := range []string{"cmdline", "environ"} {
				if b, err := os.ReadFile(p + "/" + f); err == nil && strings.Contains(string(b), secret) {
					cmd, _ := os.ReadFile(p + "/comm")
					t.Errorf("the secret is in %s/%s (%s)", p, f, strings.TrimSpace(string(cmd)))
				}
			}
		}
		filepath.WalkDir("/run/vpncell", func(path string, d fs.DirEntry, err error) error {
			if err == nil && d.Type().IsRegular() {
				if b, err := os.ReadFile(path); err == nil && strings.Contains(string(b), secret) {
					t.Errorf("the secret is in %s", path)
				}
			}
			return nil
		})
	}
	go func() {
		defer wg.Done()
		for {
			look()
			select {
			case <-done:
				look() // and once more, after the login
				return
			case <-time.After(20 * time.Millisecond):
			}
		}
	}()
	return func() {
		close(done)
		wg.Wait()
		t.Logf("looked %d times", rounds)
	}
}

func assertLoginNeeded(t *testing.T, p, reason string) {
	t.Helper()
	st := statusOf(t, p)
	if st.State != "login-needed" || st.LoginCommand != "vpncell login "+p || st.Reason != reason || st.LoginUser != "" || strings.Contains(st.Hint, "keeps trying") {
		t.Errorf("status %+v, want login-needed with reason %q", st, reason)
	}
}

// TestIKEv2InteractiveLogin follows a one-time code: asked for, refused,
// accepted, never seen elsewhere, never used again.
func TestIKEv2InteractiveLogin(t *testing.T) {
	needIK(t)
	guardUserProfiles(t)
	ensureDown(t, "t-ik1", "t-ik2")
	s, logins := ikLoginsLab(t, lab.IKEVariant{Name: "gtc", Auth: "eap-gtc"}, lab.IKEVariant{Name: "ms", Auth: "eap-mschapv2"})
	for _, name := range []string{"gtc", "ms"} {
		t.Run(name, func(t *testing.T) {
			const p = "t-ik3"
			l := logins[name]
			start := time.Now()
			importIKLogin(t, p, s.HostGateway, l, ikTyped)
			before := mustHostState(t)
			ev := subscribe(t)

			// Without a terminal nothing asks, and nothing is tried.
			g0 := ikGWLog(t, s)
			if r := vc(t, userAllowed, "up", p); r.code == 0 || !strings.Contains(r.stderr, "vpncell login "+p) {
				t.Errorf("up without a login: %v", r)
			}
			if e := ev.waitEvent(t, p, "login-needed", 10*time.Second); e.Reason != "no-login" {
				t.Errorf("event reason %q, want no-login", e.Reason)
			}
			assertLoginNeeded(t, p, "")
			probeBlocked(t, p, marker())

			// The login request: who may send it, and what.
			req := func(user, from, secret string) control.Response {
				r := control.Request{Type: "login", Profile: p}
				if secret != "" {
					r.Login = &control.LoginRequest{Secret: secret}
				}
				return rawRequest(t, user, from, r)
			}
			if r := req(userAllowed, "", ""); r.Login == nil || r.Login.Backend != "ikev2" || r.Login.User != l.User || r.Login.Reuse {
				t.Errorf("login parameters: %+v %+v", r.Login, r.Error)
			}
			for _, tc := range []struct{ user, from, secret, code string }{
				{userDenied, "", "x", control.ErrNotFound},
				{userAllowed, "", "a\nb", control.ErrBadRequest},
				{userAllowed, "", strings.Repeat("a", 1025), control.ErrBadRequest},
			} {
				if r := req(tc.user, tc.from, tc.secret); r.Error == nil || r.Error.Code != tc.code {
					t.Errorf("%s, %d bytes: %+v, want %s", tc.user, len(tc.secret), r.Error, tc.code)
				}
			}
			if g := ikGWLog(t, s); g != g0 {
				t.Errorf("the gateway was contacted without a login: %+v, then %+v", g0, g)
			}

			// A wrong code: refused, sent once, not tried again.
			wrong, code := newCode(), newCode()
			if err := s.SetIKESecret(l, code); err != nil {
				t.Fatal(err)
			}
			sess := typeLogin(t, userAllowed, wrong, "login", p)
			sess.expect(`the login was refused`, 40*time.Second)
			sess.expect(`log in again:\s+vpncell login `+p, 5*time.Second)
			if c := sess.wait(10 * time.Second); c == 0 {
				t.Error("a refused login exits 0")
			}
			if e := ev.waitEvent(t, p, "login-needed", 10*time.Second); e.Reason != "login-refused" {
				t.Errorf("event reason %q, want login-refused", e.Reason)
			}
			assertLoginNeeded(t, p, "auth-failure")
			g1 := ikGWLog(t, s)
			if g1.answers != g0.answers+1 {
				t.Errorf("the wrong code was sent %d times", g1.answers-g0.answers)
			}
			time.Sleep(quiet)
			if g := ikGWLog(t, s); g != g1 {
				t.Errorf("tried again after the refusal: %+v, then %+v", g1, g)
			}
			assertLoginNeeded(t, p, "auth-failure")
			noSecretInLogs(t, start, wrong)

			// The right one, typed at `up`.
			stop := hunt(t, code)
			sess = typeLogin(t, userAllowed, code, "up", p)
			out := sess.expect(`(?s).*is up`, 40*time.Second)[0]
			if c := sess.wait(10 * time.Second); c != 0 {
				t.Errorf("exit %d", c)
			}
			stop()
			if strings.Contains(out, code) {
				t.Errorf("the code is echoed:\n%s", out)
			}
			st := statusOf(t, p)
			if st.State != "up" || st.LoginUser != userAllowed || st.Reason != "" || st.LoginCommand != "" {
				t.Fatalf("after the login: %+v", st)
			}
			if b, _ := json.Marshal(st); strings.Contains(string(b), code) {
				t.Error("the code is in status")
			}
			if r := inProfile(t, userAllowed, p, "curl", "-sS", "-m", "10", "http://10.99.0.10/"); r.code != 0 {
				t.Errorf("traffic: %v", r)
			}
			if slices.Contains(charonSecrets(t), ikev2.SecretID(p)) {
				t.Error("the code is still in charon")
			}
			noSecretInLogs(t, start, code)
			// The code is used up.
			if err := s.SetIKESecret(l, ""); err != nil {
				t.Fatal(err)
			}
			sess = startCLI(t, userAllowed, nil, "login", p)
			sess.expect(`already has a login in use \(by `+userAllowed+`\)`, 20*time.Second)

			// A daemon restart needs no login.
			if out, err := sh("systemctl restart vpncelld"); err != nil {
				t.Fatalf("restart: %v %s", err, out)
			}
			waitFor(t, 30*time.Second, "up after the restart", func() bool { return statusOf(t, p).State == "up" })
			ev = subscribe(t)

			// The gateway ends the tunnel: nobody has a code, so nobody tries.
			g2 := ikGWLog(t, s)
			if g2.answers != g1.answers+1 {
				t.Errorf("the code was sent %d times", g2.answers-g1.answers)
			}
			if err := s.DropIKE(name); err != nil {
				t.Fatal(err)
			}
			if e := ev.waitEvent(t, p, "login-needed", 30*time.Second); e.Reason != "login-used" {
				t.Errorf("event reason %q, want login-used", e.Reason)
			}
			time.Sleep(quiet)
			if g := ikGWLog(t, s); g != g2 {
				t.Errorf("a drop made vpncell contact the gateway: %+v, then %+v", g2, g)
			}
			assertLoginNeeded(t, p, "login-used")
			probeBlocked(t, p, marker())

			// The next code brings it back; down forgets everything.
			next := newCode()
			if err := s.SetIKESecret(l, next); err != nil {
				t.Fatal(err)
			}
			sess = typeLogin(t, userAllowed, next, "login", p)
			sess.expect(`logged in; profile `+p+` is up`, 40*time.Second)
			ensureDown(t, p)
			if r := vc(t, userAllowed, "up", p); r.code == 0 || !strings.Contains(r.stderr, "needs a login") {
				t.Errorf("up after down: %v", r)
			}
			ensureDown(t, p)
			noSecretInLogs(t, start, next)
			if d := lab.DiffState(before, mustHostState(t)); len(d) > 0 {
				t.Errorf("host namespace changed:\n%s", strings.Join(d, "\n"))
			}
		})
	}
	t.Run("ctrl-c gives the echo back", func(t *testing.T) {
		const p = "t-ik3"
		importIKLogin(t, p, s.HostGateway, logins["gtc"], ikTyped)
		sess := startCLI(t, userAllowed, nil, "login", p)
		sess.expect(`one-time code: `, 20*time.Second)
		echo := func() bool {
			tio, err := unix.IoctlGetTermios(int(sess.ptmx.Fd()), unix.TCGETS)
			if err != nil {
				t.Fatal(err)
			}
			return tio.Lflag&unix.ECHO != 0
		}
		waitFor(t, 5*time.Second, "echo off", func() bool { return !echo() })
		sess.send("\x03")
		if c := sess.wait(10 * time.Second); c != 130 {
			t.Errorf("exit %d, want 130", c)
		}
		if !echo() {
			t.Error("the terminal's echo is still off")
		}
	})
}

// TestIKEv2InteractiveReuse: with reuse_password the daemon reconnects with
// the typed password, until the gateway refuses it: once.
func TestIKEv2InteractiveReuse(t *testing.T) {
	needIK(t)
	guardUserProfiles(t)
	ensureDown(t, "t-ik1", "t-ik2")
	s, logins := ikLoginsLab(t, lab.IKEVariant{Name: "ms", Auth: "eap-mschapv2"})
	const p = "t-ik3"
	l := logins["ms"]
	importIKLogin(t, p, s.HostGateway, l, ikTyped, "reuse_password = true")
	ev := subscribe(t)
	typeLogin(t, userAllowed, l.Secret, "login", p).expect(`logged in; profile `+p+` is up`, 40*time.Second)
	n := ikGWLog(t, s)
	if err := s.DropIKE("ms"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 60*time.Second, "a new login", func() bool { return ikGWLog(t, s).answers == n.answers+1 && statusOf(t, p).State == "up" })
	if r := inProfile(t, userAllowed, p, "curl", "-sS", "-m", "10", "http://10.99.0.10/"); r.code != 0 {
		t.Errorf("traffic after the reconnect: %v", r)
	}
	if st := statusOf(t, p); st.LoginUser != userAllowed {
		t.Errorf("login_user: %+v", st)
	}
	// The password is changed at the gateway.
	if err := s.SetIKESecret(l, newCode()); err != nil {
		t.Fatal(err)
	}
	n = ikGWLog(t, s)
	if err := s.DropIKE("ms"); err != nil {
		t.Fatal(err)
	}
	if e := ev.waitEvent(t, p, "login-needed", 60*time.Second); e.Reason != "login-refused" {
		t.Errorf("event reason %q, want login-refused", e.Reason)
	}
	time.Sleep(quiet)
	if g := ikGWLog(t, s); g.answers != n.answers+1 {
		t.Errorf("the refused password was sent %d times", g.answers-n.answers)
	}
	assertLoginNeeded(t, p, "auth-failure")
}

// TestIKEv2InteractiveLifetime: a gateway that limits how long a login is
// good for (AUTH_LIFETIME) makes charon log in again by itself before the
// end. It has no code then: the gateway may see one attempt, but no answer.
func TestIKEv2InteractiveLifetime(t *testing.T) {
	needIK(t)
	guardUserProfiles(t)
	ensureDown(t, "t-ik1", "t-ik2")
	s, logins := ikLoginsLab(t, lab.IKEVariant{Name: "lease", Auth: "eap-gtc", ReauthTime: "100s"})
	const p = "t-ik3"
	l := logins["lease"]
	importIKLogin(t, p, s.HostGateway, l, ikTyped)
	ev := subscribe(t)
	n := ikGWLog(t, s)
	typeLogin(t, userAllowed, l.Secret, "login", p).expect(`logged in; profile `+p+` is up`, 40*time.Second)
	up := time.Now()
	if e := ev.waitEvent(t, p, "login-needed", 130*time.Second); e.Reason != "login-used" {
		t.Errorf("event reason %q, want login-used", e.Reason)
	}
	t.Logf("the tunnel lived %s", time.Since(up).Round(time.Second))
	if d := time.Since(up); d < 95*time.Second {
		t.Errorf("the tunnel ended before the gateway's limit, after %s", d)
	}
	end := ikGWLog(t, s)
	if end.answers != n.answers+1 || end.attempts > n.attempts+2 {
		t.Errorf("at the gateway: %+v, then %+v; want one answer and at most one more attempt", n, end)
	}
	time.Sleep(quiet)
	if g := ikGWLog(t, s); g != end {
		t.Errorf("vpncell tried again: %+v, then %+v", end, g)
	}
	assertLoginNeeded(t, p, "login-used")
}

// TestIKEv2InteractiveSafety: gateways that get no code, and what happens to
// a code that was not used.
func TestIKEv2InteractiveSafety(t *testing.T) {
	needIK(t)
	guardUserProfiles(t)
	ensureDown(t, "t-ik1", "t-ik2")
	s, logins := ikLoginsLab(t,
		lab.IKEVariant{Name: "gtc", Auth: "eap-gtc"},
		lab.IKEVariant{Name: "rogue", Auth: "eap-gtc", EAPOnly: true},
		lab.IKEVariant{Name: "atonce", Auth: "eap-gtc", NoEAPIdentity: true},
		lab.IKEVariant{Name: "ms", Auth: "eap-mschapv2"},
	)
	const p = "t-ik3"
	otherMethod := *logins["ms"]
	otherMethod.Auth = "eap-gtc"
	for _, tc := range []struct {
		name, reason string
		l            *lab.IKELogin
		off          bool // the gateway does not answer
	}{
		{"gateway without a certificate", "server-cert", logins["rogue"], false},
		{"certificate and request in one message", "password-withheld", logins["atonce"], false},
		{"gateway wants the other method", "eap-method", &otherMethod, false},
		{"gateway does not answer", "unreachable", logins["gtc"], true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			start := time.Now()
			importIKLogin(t, p, s.HostGateway, tc.l, ikTyped)
			if tc.off {
				s.StopIKERelay()
			}
			n := ikGWLog(t, s)
			sess := typeLogin(t, userAllowed, tc.l.Secret, "login", p)
			sess.expect(`log in again:`, 70*time.Second)
			if tc.off {
				if err := s.RelayIKE(); err != nil {
					t.Fatal(err)
				}
			}
			assertLoginNeeded(t, p, tc.reason)
			t.Logf("%s; %s", statusOf(t, p).ReasonText, statusOf(t, p).Hint)
			after := ikGWLog(t, s)
			time.Sleep(quiet)
			g := ikGWLog(t, s)
			if g.answers != n.answers {
				t.Errorf("the gateway got the code %d times", g.answers-n.answers)
			}
			if g.attempts != after.attempts {
				t.Errorf("vpncell tried again: %+v, then %+v", after, g)
			}
			noSecretInLogs(t, start, tc.l.Secret)
		})
	}
}

// fakeNM is a stand-in for NetworkManager on a D-Bus of its own, so that no
// strongSwan connection is ever in this host's NetworkManager.
type fakeNM struct {
	conns   []map[string]map[string]dbus.Variant
	mu      sync.Mutex
	secrets int // calls of GetSecrets
}

type fakeNMConn struct {
	nm *fakeNM
	i  int
}

func (n *fakeNM) ListConnections() (out []dbus.ObjectPath, _ *dbus.Error) {
	for i := range n.conns {
		out = append(out, dbus.ObjectPath(fmt.Sprintf("/org/freedesktop/NetworkManager/Settings/%d", i)))
	}
	return out, nil
}

func (c *fakeNMConn) GetSettings() (map[string]map[string]dbus.Variant, *dbus.Error) {
	return c.nm.conns[c.i], nil
}

func (c *fakeNMConn) GetSecrets(string) (map[string]map[string]dbus.Variant, *dbus.Error) {
	c.nm.mu.Lock()
	defer c.nm.mu.Unlock()
	c.nm.secrets++
	return nil, dbus.MakeFailedError(fmt.Errorf("the import must not ask"))
}

// startFakeNM serves the connections and returns the bus address.
func startFakeNM(t *testing.T, nm *fakeNM) string {
	t.Helper()
	cmd := exec.Command("dbus-daemon", "--session", "--nofork", "--nopidfile", "--print-address=1", "--address=unix:path="+filepath.Join(t.TempDir(), "bus"))
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	addr, err := bufio.NewReader(out).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	addr = strings.TrimSpace(addr)
	c, err := dbus.Connect(addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	const name, path = "org.freedesktop.NetworkManager", "/org/freedesktop/NetworkManager/Settings"
	c.Export(nm, path, name+".Settings")
	for i := range nm.conns {
		c.Export(&fakeNMConn{nm, i}, dbus.ObjectPath(fmt.Sprintf("%s/%d", path, i)), name+".Settings.Connection")
	}
	if r, err := c.RequestName(name, 0); err != nil || r != dbus.RequestNameReplyPrimaryOwner {
		t.Fatalf("RequestName: %v %v", r, err)
	}
	return addr
}

// TestImportFromNMStrongSwan: a NetworkManager strongSwan connection becomes
// a profile that connects with a typed password.
func TestImportFromNMStrongSwan(t *testing.T) {
	needIK(t)
	guardUserProfiles(t)
	ensureDown(t, "t-ik1", "t-ik2")
	s, logins := ikLoginsLab(t, lab.IKEVariant{Name: "gtc", Auth: "eap-gtc"})
	l := logins["gtc"]
	const p = "t-fromnmik"
	// The user running sudo must be able to read the connection's files.
	dir, err := os.MkdirTemp("", "vpncell-nmik-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	os.Chmod(dir, 0o755)
	ca := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(ca, []byte(mustRead(t, filepath.Join(l.Dir, "ca.pem"))), 0o644); err != nil {
		t.Fatal(err)
	}
	conn := func(id string, data map[string]string) map[string]map[string]dbus.Variant {
		return map[string]map[string]dbus.Variant{
			"connection": {"id": dbus.MakeVariant(id), "uuid": dbus.MakeVariant(newUUID()), "type": dbus.MakeVariant("vpn")},
			"vpn":        {"service-type": dbus.MakeVariant("org.freedesktop.NetworkManager.strongswan"), "data": dbus.MakeVariant(data)},
		}
	}
	nm := &fakeNM{conns: []map[string]map[string]dbus.Variant{
		conn("t-ok", map[string]string{"address": s.HostGateway, "remote-identity": l.ServerID, "certificate": ca, "method": "eap",
			"user": l.User, "password-flags": "2", "virtual": "yes", "encap": "yes", "ipcomp": "no", "proposal": "no"}),
		conn("t-odd", map[string]string{"address": s.HostGateway, "certificate": ca, "method": "eap", "user": l.User, "virtual": "yes", "split-dns": "x"}),
		conn("t-card", map[string]string{"address": s.HostGateway, "certificate": ca, "method": "cert", "cert-source": "smartcard", "virtual": "yes"}),
	}}
	addr := startFakeNM(t, nm)
	vpncell := func(args ...string) (string, error) {
		cmd := exec.Command(cliPath, args...)
		cmd.Env = append(os.Environ(), "DBUS_SYSTEM_BUS_ADDRESS="+addr)
		b, err := cmd.CombinedOutput()
		return string(b), err
	}
	t.Cleanup(func() { removeProfile(t, p) })
	if out, err := vpncell("import", "--from-nm"); err != nil || !regexp.MustCompile(`t-ok\s+ikev2`).MatchString(out) {
		t.Fatalf("list: %v\n%s", err, out)
	}
	for id, want := range map[string]string{"t-odd": "split-dns", "t-card": "smart card"} {
		out, err := vpncell("import", "--from-nm", "--user", userAllowed, id, p)
		if err == nil || !strings.Contains(out, want) {
			t.Errorf("%s: %v\n%s", id, err, out)
		}
		if _, err := os.Stat("/etc/vpncell/profiles.d/" + p + ".toml"); err == nil {
			t.Fatalf("a refused import left %s", p)
		}
	}
	out, err := vpncell("import", "--from-nm", "--user", userAllowed, "--auth", "eap-gtc", "t-ok", p)
	if err != nil {
		t.Fatalf("import: %v\n%s", err, out)
	}
	for _, want := range []string{"not carried over from NetworkManager:", "encap:", "you type it with `vpncell login " + p + "`", "auth eap-gtc", "one-time code"} {
		if !strings.Contains(out, want) {
			t.Errorf("the output lacks %q:\n%s", want, out)
		}
	}
	nm.mu.Lock()
	if nm.secrets != 0 {
		t.Errorf("the import asked NetworkManager for secrets %d times", nm.secrets)
	}
	nm.mu.Unlock()
	typeLogin(t, userAllowed, l.Secret, "login", p).expect(`logged in; profile `+p+` is up`, 40*time.Second)
	if r := inProfile(t, userAllowed, p, "curl", "-sS", "-m", "10", "http://10.99.0.10/"); r.code != 0 {
		t.Errorf("traffic: %v", r)
	}
	assertNoSecret(t, p, l.Secret)
}
