package openconnect

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"

	"github.com/gallbotond/vpncell/internal/brand"
	"github.com/gallbotond/vpncell/internal/ocauth"
	"github.com/gallbotond/vpncell/internal/profile"
)

// Binary is openconnect (Ubuntu's package; `Recommends: openconnect`).
var Binary = "/usr/sbin/openconnect"

// ErrSecretDenied: vpncelld refused tunnel_secret (not this unit's cgroup,
// or not root): a setup problem, not a missing login.
var ErrSecretDenied = errors.New("tunnel_secret denied")

// ErrNotInstalled is returned when openconnect is missing (DESIGN.md
// §4.5.11 item 8).
var ErrNotInstalled = errors.New("openconnect is not installed; install it with: sudo apt install openconnect")

// Installed reports whether the openconnect binary is present.
func Installed() bool {
	st, err := os.Stat(Binary)
	return err == nil && st.Mode().IsRegular() && st.Mode()&0o111 != 0
}

// ExecDeps are what oc-exec needs from the daemon package.
type ExecDeps struct {
	// Ifname returns the profile's tunnel interface name (vpnoc<N>).
	Ifname func(profile string) (string, error)
	// Hook is the vpncelld binary openconnect runs as its script.
	Hook string
	// TunnelSecret asks the daemon for the cookie of a login a user ran
	// (interactive, sso): found is false when it holds none.
	TunnelSecret func(profile string) (c ocauth.Checked, found bool, err error)
}

// childEnv is the environment of openconnect and, through it, the hook:
// English messages (the classification reads them), and the development
// path overrides of internal/brand if set.
func childEnv() []string {
	env := []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C", "LC_ALL=C"}
	for _, k := range []string{"VPNCELL_ETC", "VPNCELL_RUN", "VPNCELL_STATE", "VPNCELL_SOCKET"} {
		if v := os.Getenv(k); v != "" {
			env = append(env, k+"="+v)
		}
	}
	return env
}

// LoginArgs are the arguments of `openconnect --authenticate` for a
// profile, built only from validated fields (DESIGN.md §4.5.3 step 1).
func LoginArgs(o *profile.OpenConnect) []string {
	a := []string{"--authenticate", "--non-inter", "--protocol=" + o.Protocol}
	for _, pin := range o.ServerCert {
		a = append(a, "--servercert="+pin)
	}
	if o.Usergroup != "" {
		a = append(a, "--authgroup="+o.Usergroup)
	}
	if o.User != "" {
		a = append(a, "--user="+o.User)
	}
	a = append(a, certArgs(o)...)
	if o.Login == profile.LoginPasswordFile {
		a = append(a, "--passwd-on-stdin")
	}
	return append(a, "--", o.Gateway)
}

// certArgs: the client certificate and key (PEM, DESIGN.md §10.2), if any.
func certArgs(o *profile.OpenConnect) []string {
	var a []string
	if o.Cert != "" {
		a = append(a, "--certificate="+o.Cert)
	}
	if o.Key != "" {
		a = append(a, "--sslkey="+o.Key)
	}
	return a
}

// safeHookPath: openconnect runs --script through /bin/sh -c, so the path
// must not need quoting.
var safeHookPath = regexp.MustCompile(`^/[A-Za-z0-9/._+-]+$`)

// HookCommand is openconnect's --script value.
func HookCommand(hook, name string) string {
	if !safeHookPath.MatchString(hook) {
		hook = brand.DaemonBinary
	}
	return hook + " oc-hook " + name
}

// TunnelArgs are the arguments of the tunnel openconnect. The cookie comes
// on stdin, never in argv.
func TunnelArgs(name string, o *profile.OpenConnect, ifname, hook string, c ocauth.Checked) []string {
	a := []string{"--protocol=" + o.Protocol}
	for _, pin := range o.ServerCert {
		a = append(a, "--servercert="+pin)
	}
	// The gateway may check the client certificate on the tunnel's
	// connection too.
	a = append(a, certArgs(o)...)
	if !o.DTLSEnabled() {
		a = append(a, "--no-dtls")
	}
	a = append(a,
		"--reconnect-timeout="+strconv.Itoa(o.Timeout()),
		"--interface="+ifname,
		"--script="+HookCommand(hook, name),
		"--non-inter",
		"--cookie-on-stdin")
	if c.Resolve != "" {
		a = append(a, "--resolve="+c.Resolve)
	}
	return append(a, "--", c.ConnectURL)
}

// maxLine: longer output lines are cut (the rest of the line is dropped,
// later lines are still read and classified).
const maxLine = 4096

// lineLog copies an output stream to stderr (the journal) line by line and
// keeps the last lines for the classification.
type lineLog struct {
	mu    sync.Mutex
	lines []string
}

func (l *lineLog) add(s string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, s)
	if len(l.lines) > 400 {
		l.lines = l.lines[len(l.lines)-200:]
	}
}

func (l *lineLog) all() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.lines...)
}

func (l *lineLog) copy(r io.Reader, wg *sync.WaitGroup) {
	defer wg.Done()
	br := bufio.NewReaderSize(r, maxLine)
	for {
		line, isPrefix, err := br.ReadLine()
		if len(line) > 0 || (err == nil && !isPrefix) {
			s := string(line)
			fmt.Fprintln(os.Stderr, s)
			l.add(s)
		}
		for isPrefix && err == nil {
			_, isPrefix, err = br.ReadLine() // drop the rest of a long line
		}
		if err != nil {
			return
		}
	}
}

// signals oc-exec handles for its whole life, so that none of them kills it
// with Go's default action (a SIGHUP death counts as a clean exit for
// systemd).
var (
	sigs     = make(chan os.Signal, 8)
	stopping atomic.Bool
	childMu  sync.Mutex
	child    *os.Process
	loginNow bool
)

func handleSignals() {
	signal.Notify(sigs, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGUSR2, syscall.SIGINT)
	go func() {
		for s := range sigs {
			if s == syscall.SIGTERM || s == syscall.SIGINT {
				stopping.Store(true)
			}
			childMu.Lock()
			p, login := child, loginNow
			childMu.Unlock()
			switch {
			case p == nil:
				if stopping.Load() {
					os.Exit(0) // stopped before openconnect started
				}
			case login && (s == syscall.SIGHUP || s == syscall.SIGUSR2):
				// Nothing to reconnect during the login.
			default:
				// KillMode=mixed: systemd signals oc-exec only, so
				// openconnect gets exactly one of each.
				p.Signal(s)
			}
		}
	}()
}

func setChild(p *os.Process, login bool) {
	childMu.Lock()
	child, loginNow = p, login
	childMu.Unlock()
	if p != nil && stopping.Load() {
		p.Signal(syscall.SIGTERM)
	}
}

// RunExec is `vpncelld oc-exec <profile>`, the main process of
// vpncell-openconnect@<profile>.service (DESIGN.md §4.5.3). It returns the
// unit's exit code: 1 is retried by systemd, 2–5 are not. Before it
// returns, it records the result in oc-state.json: a result that is not
// retried stays "failed" there (with its reason and exit code) until the
// next start or `vpncell down`, so nothing retries it even if systemd's
// failed state is cleared.
func RunExec(args []string, deps ExecDeps) int {
	handleSignals()
	if len(args) != 1 || !profile.ValidName(args[0]) {
		fmt.Fprintln(os.Stderr, "oc-exec: bad profile")
		return ExitProfile
	}
	name := args[0]
	// A new run: this clears a failed phase of an earlier one.
	if err := WriteState(name, State{Phase: PhaseStarting}); err != nil {
		fmt.Fprintln(os.Stderr, "oc-exec: state:", err)
	}
	reason, code := run(name, deps)
	return finish(name, reason, code)
}

// finish records the result and returns the exit code.
func finish(name, reason string, code int) int {
	if stopping.Load() {
		// Stopped (vpncell down): not a failure.
		if code != 0 {
			fmt.Fprintf(os.Stderr, "oc-exec: stopped (exit %d ignored)\n", code)
		}
		code, reason = 0, ""
	}
	st, _ := ReadState(name)
	if st.Phase == PhaseFailed && st.Reason == ReasonHook {
		// A hook failure: its phase and error stay; exit 0 (DESIGN.md
		// §4.5.4).
		fmt.Fprintf(os.Stderr, "oc-exec: openconnect ended after a hook failure: %s; not retried\n", st.Error)
		return 0
	}
	if reason != "" {
		fmt.Fprintf(os.Stderr, "oc-exec: result reason=%s exit=%d%s\n", reason, code, retryNote(code))
	}
	st.Reason, st.Exit, st.Error, st.At = reason, code, "", 0
	if code >= ExitLoginNeeded && code <= ExitProfile {
		st.Phase = PhaseFailed
		st.Error = reason
	} else {
		st.Phase = PhaseDisconnected
	}
	if err := WriteState(name, st); err != nil {
		fmt.Fprintln(os.Stderr, "oc-exec: state:", err)
	}
	return code
}

func run(name string, deps ExecDeps) (reason string, code int) {
	data, err := os.ReadFile(filepath.Join(brand.ProfilesDir(), name+".toml"))
	if err != nil {
		fmt.Fprintln(os.Stderr, "oc-exec: profile:", err)
		return ReasonProfile, ExitProfile
	}
	p, err := profile.Parse(name, data)
	if err != nil {
		fmt.Fprintln(os.Stderr, "oc-exec:", err)
		return ReasonProfile, ExitProfile
	}
	if p.Backend != profile.BackendOpenConnect {
		fmt.Fprintf(os.Stderr, "oc-exec: profile %s is a %s profile\n", name, p.Backend)
		return ReasonProfile, ExitProfile
	}
	if !Installed() {
		fmt.Fprintln(os.Stderr, "oc-exec:", ErrNotInstalled)
		return ReasonProfile, ExitProfile
	}
	ifname, err := deps.Ifname(name)
	if err != nil {
		fmt.Fprintln(os.Stderr, "oc-exec: interface name:", err)
		return ReasonProfile, ExitProfile
	}
	o := &p.OpenConnect
	var checked ocauth.Checked
	switch o.Login {
	case profile.LoginPasswordFile, profile.LoginCertificate:
		pw := ""
		if o.Login == profile.LoginPasswordFile {
			if pw, err = readPassword(o.PasswordFile); err != nil {
				fmt.Fprintln(os.Stderr, "oc-exec: password file:", err)
				return ReasonProfile, ExitProfile
			}
		}
		checked, reason, code = login(o, pw)
		pw = ""
		if code != 0 {
			return reason, code
		}
	case profile.LoginInteractive, profile.LoginSSO:
		// The user logged in; the daemon holds the cookie in memory and
		// gives it to this unit only (DESIGN.md §4.5.3 step 2).
		if deps.TunnelSecret == nil {
			fmt.Fprintln(os.Stderr, "oc-exec: no way to ask vpncelld for the login")
			return ReasonProfile, ExitProfile
		}
		c, found, err := deps.TunnelSecret(name)
		switch {
		case errors.Is(err, ErrSecretDenied):
			fmt.Fprintln(os.Stderr, "oc-exec: vpncelld refused to hand out the login:", err)
			return ReasonProfile, ExitProfile
		case err != nil:
			fmt.Fprintln(os.Stderr, "oc-exec: ask vpncelld for the login:", err)
			return ReasonLost, ExitRetry
		case !found:
			fmt.Fprintf(os.Stderr, "oc-exec: no login held; run: vpncell login %s\n", name)
			return ReasonLoginNeeded, ExitLoginNeeded
		}
		// The login was checked against the profile as it was then; the
		// profile may have been edited since (vpncell reload).
		chk, cerr := ocauth.Check(o, ocauth.Result{Cookie: c.Cookie, ConnectURL: c.ConnectURL, Resolve: c.Resolve})
		if cerr != nil {
			fmt.Fprintln(os.Stderr, "oc-exec: the held login does not fit the profile any more:", cerr)
			return ReasonLoginNeeded, ExitLoginNeeded
		}
		checked = chk
	default:
		fmt.Fprintf(os.Stderr, "oc-exec: login %q is not supported\n", o.Login)
		return ReasonProfile, ExitProfile
	}
	if stopping.Load() {
		return "", 0
	}
	return tunnel(name, o, ifname, deps.Hook, checked)
}

func readPassword(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	line, _, _ := strings.Cut(string(data), "\n")
	line = strings.TrimSuffix(line, "\r")
	if line == "" {
		return "", fmt.Errorf("%s: the first line is empty", path)
	}
	return line, nil
}

// login runs `openconnect --authenticate` with the password on a pipe and
// returns the checked login, or the reason and the unit's exit code.
func login(o *profile.OpenConnect, password string) (ocauth.Checked, string, int) {
	cmd := exec.Command(Binary, LoginArgs(o)...)
	cmd.Env = childEnv()
	if o.Login == profile.LoginPasswordFile {
		cmd.Stdin = strings.NewReader(password + "\n")
	}
	var out bytes.Buffer
	cmd.Stdout = &limitWriter{w: &out, n: 64 << 10}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		fmt.Fprintln(os.Stderr, "oc-exec:", err)
		return ocauth.Checked{}, ReasonUnreachable, ExitRetry
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGTERM}
	who := o.User
	if who == "" {
		who = "(certificate)"
	}
	fmt.Fprintf(os.Stderr, "oc-exec: logging in to %s as %s\n", o.Gateway, who)
	if err := cmd.Start(); err != nil {
		fmt.Fprintln(os.Stderr, "oc-exec: start openconnect:", err)
		return ocauth.Checked{}, ReasonProfile, ExitProfile
	}
	setChild(cmd.Process, true)
	var lines lineLog
	var wg sync.WaitGroup
	wg.Add(1)
	go lines.copy(stderr, &wg)
	wg.Wait()
	err = cmd.Wait()
	setChild(nil, false)
	if stopping.Load() {
		return ocauth.Checked{}, "", 0
	}
	if err != nil {
		reason, code := ClassifyLogin(lines.all())
		fmt.Fprintf(os.Stderr, "oc-exec: login failed (%v)\n", err)
		return ocauth.Checked{}, reason, code
	}
	r, err := ocauth.Parse(out.String())
	out.Reset()
	if err != nil {
		fmt.Fprintln(os.Stderr, "oc-exec: login output:", err)
		return ocauth.Checked{}, ReasonLoginFailed, ExitLogin
	}
	c, err := ocauth.Check(o, r)
	if err != nil {
		fmt.Fprintln(os.Stderr, "oc-exec: login refused:", err)
		return ocauth.Checked{}, ReasonLoginFailed, ExitLogin
	}
	return c, "", 0
}

func retryNote(code int) string {
	switch code {
	case 0:
		return ""
	case ExitRetry:
		return " (retried)"
	}
	return " (not retried)"
}

type limitWriter struct {
	w io.Writer
	n int
}

func (l *limitWriter) Write(p []byte) (int, error) {
	n := len(p)
	if len(p) > l.n {
		p = p[:l.n]
	}
	l.n -= len(p)
	l.w.Write(p)
	return n, nil
}

// tunnel runs openconnect with the cookie on stdin and supervises it until
// it exits.
func tunnel(name string, o *profile.OpenConnect, ifname, hook string, c ocauth.Checked) (string, int) {
	pr, pw, err := os.Pipe()
	if err != nil {
		fmt.Fprintln(os.Stderr, "oc-exec:", err)
		return ReasonLost, ExitRetry
	}
	// The pipe buffer (64 KiB) holds the cookie (at most 4 KiB), so the
	// write never blocks.
	_, werr := io.WriteString(pw, c.Cookie+"\n")
	pw.Close()
	c.Cookie = ""
	if werr != nil {
		pr.Close()
		fmt.Fprintln(os.Stderr, "oc-exec: cookie pipe:", werr)
		return ReasonLost, ExitRetry
	}
	cmd := exec.Command(Binary, TunnelArgs(name, o, ifname, hook, c)...)
	cmd.Env = childEnv()
	cmd.Stdin = pr
	so, err := cmd.StdoutPipe()
	if err != nil {
		pr.Close()
		return ReasonLost, ExitRetry
	}
	se, err := cmd.StderrPipe()
	if err != nil {
		pr.Close()
		return ReasonLost, ExitRetry
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGTERM}
	fmt.Fprintf(os.Stderr, "oc-exec: connecting to %s (interface %s)\n", c.ConnectURL, ifname)
	if err := cmd.Start(); err != nil {
		pr.Close()
		fmt.Fprintln(os.Stderr, "oc-exec: start openconnect:", err)
		return ReasonProfile, ExitProfile
	}
	pr.Close()
	setChild(cmd.Process, false)
	var lines lineLog
	var wg sync.WaitGroup
	wg.Add(2)
	go lines.copy(so, &wg)
	go lines.copy(se, &wg)
	wg.Wait()
	err = cmd.Wait()
	setChild(nil, false)
	code := 0
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			code = ee.ExitCode() // -1 when killed by a signal
		} else {
			code = ExitRetry
		}
	}
	st, _ := ReadState(name)
	automatic := o.Login == profile.LoginPasswordFile || o.Login == profile.LoginCertificate
	reason := ClassifyTunnel(lines.all())
	exit := TunnelExit(code, reason, st.ConnectedAt != 0, automatic)
	switch {
	case reason == ReasonLoginNeeded && exit == ExitRetry:
		reason = ReasonExpired // the session of an automatic login expired
	case reason == ReasonLoginNeeded && exit == ExitLogin:
		reason = ReasonCookieRejected
	case reason == "" && exit == ExitRetry:
		reason = ReasonLost
	}
	fmt.Fprintf(os.Stderr, "oc-exec: openconnect exited (%d)\n", code)
	return reason, exit
}
