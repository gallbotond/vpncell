package ocauth

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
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
		a = append(a, "--external-browser="+Browser())
	}
	return append(a, "--", p.Gateway)
}

// BrowserEnv names the environment variable with the browser command for
// SSO logins; openconnect runs it with the login page's URL as its only
// argument, as the calling user.
const BrowserEnv = "VPNCELL_BROWSER"

// Browser returns the command that opens the login page: $VPNCELL_BROWSER
// if set to a command name or an absolute path (no spaces: openconnect
// gets it as one word), else /usr/bin/xdg-open.
func Browser() string {
	if b := os.Getenv(BrowserEnv); b != "" && !strings.ContainsAny(b, " \t\n\r\x00") && !strings.HasPrefix(b, "-") {
		return b
	}
	return "/usr/bin/xdg-open"
}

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
func Authenticate(p Params, stdin io.Reader, stderr io.Writer) (Result, error) {
	bin, err := binary()
	if err != nil {
		return Result{}, err
	}
	cmd := exec.Command(bin, Args(p)...)
	cmd.Stdin, cmd.Stderr = stdin, stderr
	var out bytes.Buffer
	cmd.Stdout = &capped{w: &out, n: 64 << 10}
	if err := cmd.Run(); err != nil {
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
