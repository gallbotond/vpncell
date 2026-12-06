package ocauth

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// Params are what the daemon replies to a login request without a cookie
// (DESIGN.md §4.5.8 step 1).
type Params struct {
	Gateway    string
	Protocol   string
	ServerCert []string
	Usergroup  string
	User       string
	Method     string // "interactive" | "sso"
}

// Args are the arguments of the user's `openconnect --authenticate`
// (§4.5.8 step 3), built from the daemon's parameters only.
func Args(p Params) []string {
	a := []string{"--authenticate", "--protocol=" + p.Protocol}
	for _, pin := range p.ServerCert {
		a = append(a, "--servercert="+pin)
	}
	if p.Usergroup != "" {
		a = append(a, "--authgroup="+p.Usergroup)
	}
	if p.User != "" {
		a = append(a, "--user="+p.User)
	}
	if p.Method == "sso" {
		b, _ := Browser()
		a = append(a, "--external-browser="+b)
	}
	return append(a, "--", p.Gateway)
}

// BrowserEnv names the environment variable with the browser command for
// SSO logins; openconnect runs it with the login page's URL as its only
// argument, as the calling user.
const BrowserEnv = "VPNCELL_BROWSER"

// DefaultBrowser opens the login page when $VPNCELL_BROWSER is not set.
const DefaultBrowser = "/usr/bin/xdg-open"

// Browser returns the absolute path of the command that opens the login
// page: $VPNCELL_BROWSER, else /usr/bin/xdg-open. openconnect runs the
// value with posix_spawn (no shell, no PATH search, no word splitting), so
// a bare name is looked up on PATH here and a relative path made absolute.
// If the value cannot be used (not an executable file), the default is
// returned with a warning for the user: a silent fallback would open a
// different browser than the one they chose.
func Browser() (cmd, warning string) {
	b := os.Getenv(BrowserEnv)
	if b == "" {
		return DefaultBrowser, ""
	}
	if strings.ContainsAny(b, "\n\r\x00") {
		return DefaultBrowser, BrowserEnv + " has a line break; using " + DefaultBrowser
	}
	p := b
	if !strings.Contains(b, "/") {
		lp, err := exec.LookPath(b)
		if err != nil {
			return DefaultBrowser, fmt.Sprintf("%s=%q: %v; using %s", BrowserEnv, b, err, DefaultBrowser)
		}
		p = lp
	}
	if abs, err := filepath.Abs(p); err == nil {
		p = abs
	}
	if st, err := os.Stat(p); err != nil || !st.Mode().IsRegular() || st.Mode()&0o111 == 0 {
		return DefaultBrowser, fmt.Sprintf("%s=%q is not an executable file; using %s", BrowserEnv, b, DefaultBrowser)
	}
	return p, ""
}

// LoginTimeout bounds one `openconnect --authenticate` (ocserv's own
// default for a browser login is 10 minutes).
const LoginTimeout = 10 * time.Minute

// ErrNotInstalled: openconnect is missing on this machine.
var ErrNotInstalled = errors.New("openconnect is not installed; install it with: sudo apt install openconnect")

// binary finds openconnect: on PATH, else Ubuntu's path.
func binary() (string, error) {
	if p, err := exec.LookPath("openconnect"); err == nil {
		return p, nil
	}
	if st, err := os.Stat("/usr/sbin/openconnect"); err == nil && st.Mode()&0o111 != 0 {
		return "/usr/sbin/openconnect", nil
	}
	return "", ErrNotInstalled
}

// Authenticate runs `openconnect --authenticate` as the calling user, with
// its prompts on the terminal (stdin, stderr) and its stdout — the five
// assignments — on a pipe, and returns what it printed. The cookie stays
// in memory.
//
// The login is cancelled (openconnect killed) when ctx ends, after
// LoginTimeout, and, on Linux, when this process dies: an SSO login that
// nobody completes would keep the callback port (29786) for every later
// login.
func Authenticate(ctx context.Context, p Params, stdin io.Reader, stderr io.Writer) (Result, error) {
	bin, err := binary()
	if err != nil {
		return Result{}, err
	}
	if p.Method == "sso" {
		if _, w := Browser(); w != "" {
			fmt.Fprintln(stderr, "vpncell: "+w)
		}
	}
	ctx, cancel := context.WithTimeout(ctx, LoginTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, Args(p)...)
	cmd.Stdin, cmd.Stderr = stdin, stderr
	var out bytes.Buffer
	cmd.Stdout = &capped{w: &out, n: 64 << 10}
	dieWithParent(cmd)
	if err := cmd.Run(); err != nil {
		if ctx.Err() == context.DeadlineExceeded {
			return Result{}, fmt.Errorf("the login was not completed within %s; openconnect was stopped", LoginTimeout)
		}
		if ctx.Err() != nil {
			return Result{}, fmt.Errorf("login cancelled")
		}
		return Result{}, fmt.Errorf("openconnect --authenticate: %v (see its messages above)", err)
	}
	r, err := Parse(out.String())
	out.Reset()
	return r, err
}

type capped struct {
	w io.Writer
	n int
}

func (c *capped) Write(p []byte) (int, error) {
	n := len(p)
	if len(p) > c.n {
		p = p[:c.n]
	}
	c.n -= len(p)
	c.w.Write(p)
	return n, nil
}
