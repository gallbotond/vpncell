//go:build integration

package integration

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/creack/pty"
	"github.com/gallbotond/vpncell/internal/control"
	"github.com/gallbotond/vpncell/test/lab"
)

// OC5 (#86, DESIGN.md §4.5.8, §4.5.10): interactive logins (password and a
// TOTP code typed in a terminal), the login request, tunnel_secret, the
// login-needed state and its event, login_expires, login_user and
// allowed_hosts.

// startCLI runs the CLI as a user on a new pty, with env added to the
// usual one.
func startCLI(t *testing.T, name string, env []string, args ...string) *ptySession {
	t.Helper()
	c := credsOf(name)
	cmd := exec.Command(cliPath, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: c.uid, Gid: c.gid, Groups: c.groups}, Setsid: true, Setctty: true}
	cmd.Dir = "/tmp"
	cmd.Env = append([]string{"PATH=/usr/local/bin:/usr/bin:/bin", "HOME=" + c.home, "USER=" + name, "TERM=xterm", "SHELL=/bin/bash", "LANG=C.UTF-8"}, env...)
	ptmx, err := pty.StartWithAttrs(cmd, &pty.Winsize{Rows: 40, Cols: 120}, cmd.SysProcAttr)
	if err != nil {
		t.Fatalf("start %v: %v", args, err)
	}
	s := &ptySession{t: t, cmd: cmd, ptmx: ptmx, done: make(chan struct{})}
	go func() {
		b := make([]byte, 4096)
		for {
			n, err := ptmx.Read(b)
			s.mu.Lock()
			s.buf.Write(b[:n])
			s.mu.Unlock()
			if err != nil {
				return
			}
		}
	}()
	go func() {
		cmd.Wait()
		s.code = cmd.ProcessState.ExitCode()
		close(s.done)
	}()
	t.Cleanup(func() {
		select {
		case <-s.done:
		default:
			// The CLI is a session leader (Setsid): its openconnect, and
			// the browser it started, must not outlive a test (they would
			// hold the SSO callback port).
			syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
			cmd.Process.Kill()
		}
		ptmx.Close()
	})
	return s
}

// cookieWrapper is a PATH directory whose `openconnect` runs the real one
// and keeps a copy of its stdout, so that the test knows the cookie the
// login produced and can search for it (DESIGN.md §4.5.10 OC5: "grep for
// it"). It is test-only: the CLI finds openconnect on the user's PATH.
func cookieWrapper(t *testing.T) (dir, out string) {
	// Directly under /tmp: the test user must be able to reach it (a
	// t.TempDir() sits in a 0700 parent).
	dir, err := os.MkdirTemp("", "vpncell-wrap-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	os.Chmod(dir, 0o755)
	out = filepath.Join(dir, "stdout")
	os.WriteFile(out, nil, 0o666)
	os.Chmod(out, 0o666)
	script := "#!/bin/bash\nset -o pipefail\n/usr/sbin/openconnect \"$@\" | tee -a " + out + "\n"
	if err := os.WriteFile(filepath.Join(dir, "openconnect"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return dir, out
}

// totp is the current TOTP code for a lab gateway's secret (oathtool).
func totp(t *testing.T, secretHex string) string {
	out, err := exec.Command("oathtool", "--totp", secretHex).Output()
	if err != nil {
		t.Fatalf("oathtool: %v", err)
	}
	return strings.TrimSpace(string(out))
}

// login runs `vpncell login` in a pty as user and answers the gateway's
// password (and, with otpSecret, the TOTP) prompts.
func login(t *testing.T, user, p string, s *lab.Server, otpSecret string, env ...string) *ptySession {
	t.Helper()
	sess := startCLI(t, user, env, "login", p)
	sess.expect(`(?i)password:`, 20*time.Second)
	sess.send(s.Password + "\r")
	if otpSecret != "" {
		sess.expect(`(?i)otp`, 20*time.Second)
		sess.expect(`(?i)password:`, 5*time.Second)
		sess.send(totp(t, otpSecret) + "\r")
	}
	return sess
}

// events subscribes to the daemon's event stream as root.
type events struct {
	c  net.Conn
	ch chan control.Event
}

func subscribe(t *testing.T) *events {
	t.Helper()
	c, err := net.Dial("unix", "/run/vpncell/control.sock")
	if err != nil {
		t.Fatal(err)
	}
	send := func(v any) {
		b, _ := json.Marshal(v)
		var h [4]byte
		binary.BigEndian.PutUint32(h[:], uint32(len(b)))
		c.Write(append(h[:], b...))
	}
	r := bufio.NewReader(c)
	recv := func() (control.Response, error) {
		var h [4]byte
		if _, err := ioReadFull(r, h[:]); err != nil {
			return control.Response{}, err
		}
		b := make([]byte, binary.BigEndian.Uint32(h[:]))
		if _, err := ioReadFull(r, b); err != nil {
			return control.Response{}, err
		}
		var resp control.Response
		return resp, json.Unmarshal(b, &resp)
	}
	send(control.Request{Type: "hello", Version: control.Version})
	if _, err := recv(); err != nil {
		t.Fatal(err)
	}
	send(control.Request{Type: "subscribe"})
	if _, err := recv(); err != nil {
		t.Fatal(err)
	}
	e := &events{c: c, ch: make(chan control.Event, 64)}
	go func() {
		for {
			resp, err := recv()
			if err != nil {
				close(e.ch)
				return
			}
			if resp.Event != nil && resp.Event.Kind != "ping" {
				e.ch <- *resp.Event
			}
		}
	}()
	t.Cleanup(func() { c.Close() })
	return e
}

// rawReqEnv holds the JSON of a control.Request for helper mode.
const rawReqEnv = "VPNCELL_TEST_RAW_REQUEST"

// rawRequestMain sends the request in rawReqEnv to the control socket and
// prints the reply as JSON: it runs as the user (and in the namespace) that
// starts the test binary in helper mode.
func rawRequestMain() int {
	c, err := net.Dial("unix", "/run/vpncell/control.sock")
	if err != nil {
		fmt.Println(`{"type":"error","error":{"code":"dial","message":"` + err.Error() + `"}}`)
		return 0
	}
	defer c.Close()
	send := func(b []byte) {
		var h [4]byte
		binary.BigEndian.PutUint32(h[:], uint32(len(b)))
		c.Write(append(h[:], b...))
	}
	recv := func() []byte {
		var h [4]byte
		if _, err := io.ReadFull(c, h[:]); err != nil {
			return nil
		}
		b := make([]byte, binary.BigEndian.Uint32(h[:]))
		io.ReadFull(c, b)
		return b
	}
	hello, _ := json.Marshal(control.Request{Type: "hello", Version: control.Version})
	send(hello)
	recv()
	send([]byte(os.Getenv(rawReqEnv)))
	fmt.Println(string(recv()))
	return 0
}

// helperBin is a copy of the test binary that every test user can run.
var helperBin string

func helperPath(t *testing.T) string {
	t.Helper()
	if helperBin != "" {
		return helperBin
	}
	dir, err := os.MkdirTemp("", "vpncell-helper-")
	if err != nil {
		t.Fatal(err)
	}
	os.Chmod(dir, 0o755)
	src, err := os.ReadFile(os.Args[0])
	if err != nil {
		t.Fatal(err)
	}
	helperBin = filepath.Join(dir, "helper")
	if err := os.WriteFile(helperBin, src, 0o755); err != nil {
		t.Fatal(err)
	}
	return helperBin
}

// rawRequest sends req as user, from the host network or, with profile
// set, from inside that profile's namespace; user "" is root on the host.
func rawRequest(t *testing.T, user, profile string, req control.Request) control.Response {
	t.Helper()
	b, _ := json.Marshal(req)
	var out string
	switch {
	case profile != "":
		r := vc(t, user, "run", "-T", profile, "--", "env", rawReqEnv+"="+string(b), helperPath(t))
		out = r.stdout
	case user != "":
		c := credsOf(user)
		cmd := exec.Command(helperPath(t))
		cmd.Env = []string{rawReqEnv + "=" + string(b)}
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: c.uid, Gid: c.gid, Groups: c.groups}}
		o, _ := cmd.Output()
		out = string(o)
	default:
		cmd := exec.Command(helperPath(t))
		cmd.Env = []string{rawReqEnv + "=" + string(b)}
		o, _ := cmd.Output()
		out = string(o)
	}
	var resp control.Response
	if err := json.Unmarshal([]byte(strings.TrimSpace(out)), &resp); err != nil {
		t.Fatalf("raw request %s as %q in %q: %v: %q", req.Type, user, profile, err, out)
	}
	return resp
}

func ioReadFull(r *bufio.Reader, b []byte) (int, error) {
	n := 0
	for n < len(b) {
		m, err := r.Read(b[n:])
		n += m
		if err != nil {
			return n, err
		}
	}
	return n, nil
}

// waitEvent waits for a profile_changed event of p with the state.
func (e *events) waitEvent(t *testing.T, p, state string, d time.Duration) control.Event {
	t.Helper()
	deadline := time.After(d)
	for {
		select {
		case ev, ok := <-e.ch:
			if !ok {
				t.Fatal("event stream closed")
			}
			if ev.Profile == p && ev.State == state {
				return ev
			}
		case <-deadline:
			t.Fatalf("no %s event for %s", state, p)
		}
	}
}

// TestOpenConnectInteractiveLogin: a profile with login = "interactive"
// against a gateway that asks for a password and a TOTP code.
func TestOpenConnectInteractiveLogin(t *testing.T) {
	const p, name, idx = "t-ocint", "ocint", 37
	s := ocVariant(t, name, idx, lab.OcservOptions{OTP: true})
	ocProfile(t, p, s, "--login", "interactive", "--login-user", s.User, "--user", browserUser)
	ev := subscribe(t)

	// Without a terminal, up fails closed with login-needed.
	r := vc(t, userAllowed, "up", p)
	if r.code == 0 || !strings.Contains(r.stderr, "vpncell login "+p) {
		t.Errorf("up without a login: %v", r)
	}
	if e := ev.waitEvent(t, p, "login-needed", 10*time.Second); e.Reason != "no-login" {
		t.Errorf("event reason %q, want no-login", e.Reason)
	}
	st := statusOf(t, p)
	if st.State != "login-needed" || st.LoginCommand != "vpncell login "+p {
		t.Errorf("status %q command %q", st.State, st.LoginCommand)
	}
	if a := unitProp(t, ocUnit(p), "ActiveState"); a == "active" || a == "activating" {
		t.Errorf("the unit was started without a login: %s", a)
	}
	probeBlocked(t, p, marker())
	if r := inProfile(t, userAllowed, p, "true"); r.code == 0 || !strings.Contains(r.stderr, "needs a login") {
		t.Errorf("run without a terminal: %v", r)
	}

	// A user who may not use the profile cannot log in.
	if r := vc(t, userDenied, "login", p); r.code == 0 || !strings.Contains(r.stderr, "no profile") {
		t.Errorf("login by a user without access: %v", r)
	}

	// Log in with password and TOTP; the cookie never leaves memory.
	start := time.Now()
	wrapDir, wrapOut := cookieWrapper(t)
	sess := login(t, userAllowed, p, s, s.OTPSecret, "PATH="+wrapDir+":/usr/local/bin:/usr/bin:/bin")
	sess.expect(`logged in; profile `+p+` is up`, 40*time.Second)
	if code := sess.wait(10 * time.Second); code != 0 {
		t.Errorf("vpncell login exit %d", code)
	}
	ev.waitEvent(t, p, "up", 10*time.Second)
	st = statusOf(t, p)
	if st.State != "up" || st.LoginUser != userAllowed {
		t.Errorf("after login: state %q login_user %q", st.State, st.LoginUser)
	}
	if r := inProfile(t, userAllowed, p, "curl", "-sS", "-m", "10", "http://10.99.0.10/"); r.code != 0 || !strings.Contains(r.stdout, "lab-server "+name) {
		t.Errorf("through the tunnel: %v", r)
	}
	raw, _ := os.ReadFile(wrapOut)
	cookie := assignments(string(raw))["COOKIE"]
	if cookie == "" {
		t.Fatal("the wrapper saw no cookie")
	}
	t.Run("cookie not exposed", func(t *testing.T) {
		os.Remove(wrapOut)
		assertSecretAbsent(t, "cookie", cookie, start)
		assertSecretAbsent(t, "password", s.Password, start)
	})

	// A second user cannot replace a login in use; the first one's
	// sessions keep working.
	l := startLoop(t, p)
	defer l.stop()
	waitFor(t, 15*time.Second, "loop ok", func() bool { return l.okCount() > 0 })
	second := startCLI(t, browserUser, nil, "login", p)
	second.expect(`already has a login in use \(by `+userAllowed+`\)`, 20*time.Second)
	if code := second.wait(10 * time.Second); code == 0 {
		t.Error("second login: exit 0")
	}
	l.reset()
	time.Sleep(2 * time.Second)
	if l.failCount() > 0 || l.okCount() == 0 {
		t.Errorf("the first login's traffic was disturbed: ok=%d fail=%d", l.okCount(), l.failCount())
	}

	// A daemon restart loses the cookie, but the running tunnel stays up
	// (not login-needed).
	if out, err := sh("systemctl restart vpncelld"); err != nil {
		t.Fatalf("restart: %v %s", err, out)
	}
	waitFor(t, 20*time.Second, "daemon back", func() bool { return root(t, "list").code == 0 })
	if st := statusOf(t, p); st.State != "up" || st.LoginUser != "" {
		t.Errorf("after a daemon restart: state %q login_user %q (want up, none)", st.State, st.LoginUser)
	}

	// down logs the session off at the gateway; the next up needs a login.
	ensureDown(t, p)
	if r := vc(t, userAllowed, "up", p); r.code == 0 || !strings.Contains(r.stderr, "needs a login") {
		t.Errorf("up after down: %v", r)
	}
	ensureDown(t, p)
}

// TestOpenConnectLoginExpiry: when the gateway ends the session (a short
// ocserv session-timeout) an interactive profile goes to login-needed and
// stays fail-closed; a password-file profile logs in again by itself and
// never shows login-needed.
func TestOpenConnectLoginExpiry(t *testing.T) {
	const name, idx = "ocshort", 38
	s := ocVariant(t, name, idx, lab.OcservOptions{SessionTimeout: 25})
	const pi, pf = "t-ocexpi", "t-ocexpf"
	ocProfile(t, pi, s, "--login", "interactive", "--login-user", s.User)
	ocProfile(t, pf, s, "--login-user", s.User, "--password-file", s.PasswordFile)
	ev := subscribe(t)

	ensureUp(t, pf)
	sess := login(t, userAllowed, pi, s, "")
	sess.expect(`logged in; profile `+pi+` is up`, 40*time.Second)
	if st := statusOf(t, pi); st.LoginExpires == 0 {
		b, _ := os.ReadFile("/run/vpncell/profiles/" + pi + "/oc-state.json")
		j := journalSince(ocUnit(pi), time.Now().Add(-time.Minute))
		t.Errorf("no login_expires in status (state %q); oc-state.json: %s; journal:\n%s", st.State, b, j)
	} else if d := time.Until(time.Unix(st.LoginExpires, 0)); d <= 0 || d > 30*time.Second {
		t.Errorf("login_expires in %s, want within 25 s", d)
	}
	e := ev.waitEvent(t, pi, "login-needed", 90*time.Second)
	if e.Reason != "cookie-rejected" && e.Reason != "expired" {
		t.Errorf("reason %q", e.Reason)
	}
	probeBlocked(t, pi, marker())
	if st := statusOf(t, pi); st.State != "login-needed" || st.LoginUser != "" {
		t.Errorf("interactive after expiry: %q %q", st.State, st.LoginUser)
	}
	// A new login brings it back.
	again := login(t, userAllowed, pi, s, "")
	again.expect(`logged in; profile `+pi+` is up`, 40*time.Second)
	if st := statusOf(t, pi); st.State != "up" || st.LoginUser != userAllowed {
		t.Errorf("after logging in again: %q %q", st.State, st.LoginUser)
	}
	// The password-file profile came back up by itself, never login-needed.
	waitFor(t, 60*time.Second, "password-file profile up again", func() bool {
		return statusOf(t, pf).State == "up" && unitProp(t, ocUnit(pf), "NRestarts") != "0"
	})
	for {
		select {
		case x := <-ev.ch:
			if x.Profile == pf && x.State == "login-needed" {
				t.Errorf("password-file profile showed login-needed")
			}
			continue
		default:
		}
		break
	}
}

// redirector is a TLS server on the host loopback that answers every
// request with a 302 to target: a load-balanced gateway sending the login
// to a cluster member (DESIGN.md §4.5.8).
func redirector(t *testing.T, addr, target string) (pin string) {
	t.Helper()
	certPEM, keyPEM, p := selfSigned(t)
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", addr, &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatalf("redirector: %v", err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target, http.StatusFound)
	}), ErrorLog: nil}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	return p
}

// TestOpenConnectRedirect: a login redirected to another host works only
// when that host's key is pinned (openconnect checks the pins again after
// the redirect) and the host is in allowed_hosts (vpncell's check), for an
// interactive login (the daemon checks) and a password-file login (oc-exec
// checks).
func TestOpenConnectRedirect(t *testing.T) {
	s := theLab.Servers[ocGW1]
	const front = "127.0.99.252"
	rpin := redirector(t, front+":443", s.URL)
	t.Run("target not pinned", func(t *testing.T) {
		u, _ := user.Lookup(userAllowed)
		cmd := exec.Command("setpriv", "--reuid="+u.Uid, "--regid="+u.Gid, "--clear-groups", "--",
			"openconnect", "--authenticate", "--protocol=anyconnect", "--non-inter", "--user", s.User, "--passwd-on-stdin",
			"--servercert", rpin, "https://"+front+"/")
		cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C"}
		cmd.Stdin = strings.NewReader(s.Password + "\n")
		var so, se bytes.Buffer
		cmd.Stdout, cmd.Stderr = &so, &se
		err := cmd.Run()
		if err == nil || strings.Contains(so.String(), "COOKIE") {
			t.Fatalf("a redirect to an unpinned host succeeded")
		}
		if !strings.Contains(se.String(), "fingerprint(s) specified via --servercert match") {
			t.Errorf("stderr:\n%s", se.String())
		}
	})
	t.Run("pinned, not allowed: password-file", func(t *testing.T) {
		const p = "t-ocred-pf"
		red := *s
		red.URL, red.Pin = "https://"+front+"/", rpin
		ocProfile(t, p, &red, "--servercert", s.Pin, "--login-user", s.User, "--password-file", s.PasswordFile)
		root(t, "up", p)
		waitState(t, p, "failed: login-failed", 30*time.Second)
		if j := journalSince(ocUnit(p), time.Now().Add(-time.Minute)); !strings.Contains(j, "redirected to "+s.Gateway) {
			t.Errorf("oc-exec does not name the host:\n%s", j)
		}
	})
	t.Run("pinned, not allowed: interactive", func(t *testing.T) {
		const p = "t-ocred-in"
		red := *s
		red.URL, red.Pin = "https://"+front+"/", rpin
		ocProfile(t, p, &red, "--servercert", s.Pin, "--login", "interactive", "--login-user", s.User)
		sess := login(t, userAllowed, p, s, "")
		sess.expect(`redirected to `+s.Gateway+`, which is neither the gateway`, 30*time.Second)
		if code := sess.wait(10 * time.Second); code == 0 {
			t.Error("exit 0")
		}
		if st := statusOf(t, p); st.State == "up" {
			t.Error("up after a refused redirect")
		}
	})
	t.Run("pinned and allowed", func(t *testing.T) {
		const p = "t-ocred-ok"
		red := *s
		red.URL, red.Pin = "https://"+front+"/", rpin
		ocProfile(t, p, &red, "--servercert", s.Pin, "--allow-host", s.Gateway, "--login", "interactive", "--login-user", s.User)
		sess := login(t, userAllowed, p, s, "")
		sess.expect(`logged in; profile `+p+` is up`, 40*time.Second)
		if r := inProfile(t, userAllowed, p, "curl", "-sS", "-m", "10", "http://10.99.0.10/"); r.code != 0 || !strings.Contains(r.stdout, "lab-server "+ocGW1) {
			t.Errorf("through the tunnel: %v", r)
		}
		ensureDown(t, p)
	})
}

// selfSigned makes a self-signed server certificate and its pin.
func selfSigned(t *testing.T) (certPEM, keyPEM []byte, pin string) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "vclab-redirector"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	kd, _ := x509.MarshalECPrivateKey(k)
	c, _ := x509.ParseCertificate(der)
	sum := sha256.Sum256(c.RawSubjectPublicKeyInfo)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd}),
		"pin-sha256:" + base64.StdEncoding.EncodeToString(sum[:])
}

// grepLines returns the lines of s that contain sub.
func grepLines(s, sub string) string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if strings.Contains(l, sub) {
			out = append(out, l)
		}
	}
	return strings.Join(out, "\n")
}

// TestOpenConnectLoginAuthorization: who may do what (DESIGN.md §4.5.8,
// §11): tunnel_secret only for the profile's own unit; login only from the
// host network and only with what fits the profile; the cookie of a login
// in use is not given to anyone else.
func TestOpenConnectLoginAuthorization(t *testing.T) {
	needOC(t)
	const p, name, idx = "t-ocaz", "ocauthz", 42
	s := ocVariant(t, name, idx, lab.OcservOptions{})
	ocProfile(t, p, s, "--login", "interactive", "--login-user", s.User)
	ensureUp(t, "t-wg1")
	if r := vc(t, userAllowed, "up", p); r.code == 0 {
		t.Fatalf("up without a login succeeded: %v", r)
	}

	// The parameters request works from the host, not from a profile.
	if r := rawRequest(t, userAllowed, "", control.Request{Type: "login", Profile: p}); r.Login == nil || r.Login.Gateway != s.URL || r.Login.Method != "interactive" {
		t.Errorf("login parameters from the host: %+v %+v", r, r.Error)
	}
	if r := rawRequest(t, userAllowed, "t-wg1", control.Request{Type: "login", Profile: p}); r.Error == nil || r.Error.Code != control.ErrDenied {
		t.Errorf("login from inside a profile: %+v", r)
	}
	// A user without access sees no such profile.
	if r := rawRequest(t, userDenied, "", control.Request{Type: "login", Profile: p}); r.Error == nil || r.Error.Code != control.ErrNotFound {
		t.Errorf("login by a user without access: %+v", r)
	}
	// Hand-made logins that do not fit the profile are refused, whatever
	// the cookie.
	bad := map[string]control.LoginRequest{
		"pin not the profile's": {Cookie: "abc", ConnectURL: s.URL, Fingerprint: "pin-sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="},
		"host not allowed":      {Cookie: "abc", ConnectURL: "https://evil.example/", Fingerprint: s.Pin},
		"http":                  {Cookie: "abc", ConnectURL: "http://" + s.Gateway + "/", Fingerprint: s.Pin},
		"query":                 {Cookie: "abc", ConnectURL: s.URL + "?x=1", Fingerprint: s.Pin},
		"other port":            {Cookie: "abc", ConnectURL: "https://" + s.Gateway + ":8443/", Fingerprint: s.Pin},
		"newline in cookie":     {Cookie: "ab\nc", ConnectURL: s.URL, Fingerprint: s.Pin},
		"no fingerprint":        {Cookie: "abc", ConnectURL: s.URL},
	}
	for what, l := range bad {
		l := l
		if r := rawRequest(t, userAllowed, "", control.Request{Type: "login", Profile: p, Login: &l}); r.Error == nil || r.Error.Code != control.ErrBadRequest {
			t.Errorf("%s: %+v %+v", what, r, r.Error)
		}
	}
	if a := unitProp(t, ocUnit(p), "ActiveState"); a == "active" || a == "activating" {
		t.Errorf("a refused login started the unit (%s)", a)
	}
	if st := statusOf(t, p); st.State != "login-needed" {
		t.Errorf("after the refused logins: %q", st.State)
	}

	// With a real login in place, nobody else gets the cookie.
	sess := login(t, userAllowed, p, s, "")
	sess.expect(`logged in; profile `+p+` is up`, 40*time.Second)
	for _, who := range []struct{ user, profile string }{{"", ""}, {userAllowed, ""}, {userDenied, ""}, {userAllowed, "t-wg1"}} {
		r := rawRequest(t, who.user, who.profile, control.Request{Type: "tunnel_secret", Profile: p})
		if r.Error == nil || r.Error.Code != control.ErrDenied || r.Secret != nil {
			t.Errorf("tunnel_secret as %q in %q: %+v %+v", who.user, who.profile, r, r.Error)
		}
	}
	// The unit itself got it (it is up).
	if st := statusOf(t, p); st.State != "up" {
		t.Errorf("state %q", st.State)
	}
	// A login with a wrong password makes `vpncell login` fail with a
	// status other than 0 (after down, so it is not "already in use").
	ensureDown(t, p)
	bad2 := startCLI(t, userAllowed, nil, "login", p)
	bad2.expect(`(?i)password:`, 20*time.Second)
	bad2.send("not-" + s.Password + "\r")
	// openconnect asks again after a refused password; give up (Ctrl-C).
	bad2.expect(`(?i)login failed|password:`, 20*time.Second)
	time.Sleep(500 * time.Millisecond)
	bad2.send("\x03")
	if code := bad2.wait(30 * time.Second); code == 0 {
		t.Error("a login with a wrong password, given up, exited 0")
	}
	// (Down stays down: a failed login does not bring the profile up.)
	if st := statusOf(t, p); st.State != "down" {
		t.Errorf("after the failed login: %q, want down", st.State)
	}
	ensureDown(t, "t-wg1")
	ensureDown(t, p)
}

// TestOpenConnectUpPrompts: `vpncell up` and `vpncell run` ask for the
// login in a terminal and carry on once it is given (DESIGN.md §4.5.11
// item 4); without a terminal they fail with login-needed.
func TestOpenConnectUpPrompts(t *testing.T) {
	needOC(t)
	const p, name, idx = "t-ocup", "ocup", 43
	s := ocVariant(t, name, idx, lab.OcservOptions{})
	ocProfile(t, p, s, "--login", "interactive", "--login-user", s.User)
	if r := inProfile(t, userAllowed, p, "true"); r.code == 0 || !strings.Contains(r.stderr, "needs a login") {
		t.Errorf("run without a terminal: %v", r)
	}
	up := startCLI(t, userAllowed, nil, "up", p)
	up.expect(`profile `+p+` needs a login`, 20*time.Second)
	up.expect(`(?i)password:`, 20*time.Second)
	up.send(s.Password + "\r")
	up.expect(`logged in; profile `+p+` is up`, 40*time.Second)
	if code := up.wait(10 * time.Second); code != 0 {
		t.Errorf("up exit %d", code)
	}
	ensureDown(t, p)
	run := startCLI(t, userAllowed, nil, "run", p, "--", "curl", "-sS", "-m", "10", "http://10.99.0.10/")
	run.expect(`(?i)password:`, 20*time.Second)
	run.send(s.Password + "\r")
	run.expect(`lab-server `+name, 40*time.Second)
	if code := run.wait(20 * time.Second); code != 0 {
		t.Errorf("run exit %d", code)
	}
	ensureDown(t, p)
}
