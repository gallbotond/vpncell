package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/gallbotond/vpncell/internal/client"
	"github.com/gallbotond/vpncell/internal/control"
	"github.com/gallbotond/vpncell/internal/ocauth"
	"github.com/gallbotond/vpncell/internal/profile"
	"golang.org/x/term"
)

// cmdLogin is `vpncell login <profile>` (DESIGN.md §4.5.8).
func cmdLogin(args []string) error {
	if len(args) != 1 {
		return fmt.Errorf("usage: vpncell login <profile>")
	}
	r, err := loginFlow(args[0])
	if err != nil {
		return err
	}
	return printLoginResult(r)
}

// loginFlow asks the daemon for the login parameters, runs openconnect
// --authenticate as this user in the host namespace (prompts on the
// terminal) and hands the result to the daemon, which brings the profile
// up.
func loginFlow(name string) (*control.Response, error) {
	cur, err := client.Call(control.Request{Type: "current"})
	if err != nil {
		return nil, err
	}
	if cur.Current != nil && cur.Current.Network != "host" {
		return nil, fmt.Errorf("run vpncell login outside vpncell profiles: the login must use the host's network, as the tunnel does")
	}
	r, err := client.Call(control.Request{Type: "login", Profile: name})
	if err != nil {
		return nil, err
	}
	if r.Login == nil {
		return nil, fmt.Errorf("no login parameters from vpncelld")
	}
	lp := r.Login
	if lp.Backend == profile.BackendIKEv2 {
		return ikeLogin(name, lp)
	}
	fmt.Fprintf(os.Stderr, "vpncell: logging in to %s for profile %s\n", lp.Gateway, name)
	// SIGTERM and SIGHUP (a closed terminal) cancel the login and stop
	// openconnect; Ctrl-C reaches it with the process group anyway.
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	res, err := ocauth.Authenticate(ctx, ocauth.Params{Gateway: lp.Gateway, Protocol: lp.Protocol, ServerCert: lp.ServerCert,
		Usergroup: lp.Usergroup, User: lp.User, Method: lp.Method}, os.Stdin, os.Stderr)
	if err != nil {
		return nil, err
	}
	resp, err := client.Call(control.Request{Type: "login", Profile: name, Login: &control.LoginRequest{
		Cookie: res.Cookie, ConnectURL: res.ConnectURL, Fingerprint: res.Fingerprint, Resolve: res.Resolve}})
	res.Cookie = ""
	return resp, err
}

// ikeLogin asks for the password or one-time code of an IKEv2 profile
// (DESIGN.md §4.6.7). It goes to the daemon only, never into an argument,
// the environment or a file.
func ikeLogin(name string, lp *control.LoginParams) (*control.Response, error) {
	fmt.Fprintf(os.Stderr, "vpncell: logging in to %s as %s for profile %s\n", safe(lp.Gateway), safe(lp.User), name)
	prompt := "Password or one-time code: "
	if lp.Reuse {
		prompt = "Password: "
	}
	secret, err := readSecret(prompt)
	if err != nil {
		return nil, err
	}
	if secret == "" {
		return nil, fmt.Errorf("nothing was typed; no login was sent")
	}
	return client.Call(control.Request{Type: "login", Profile: name, Login: &control.LoginRequest{Secret: secret}})
}

// readSecret reads a line from the terminal without echo, or the first line
// of a stdin that is not a terminal.
func readSecret(prompt string) (string, error) {
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		line, err := bufio.NewReader(io.LimitReader(os.Stdin, 4096)).ReadString('\n')
		if err != nil && err != io.EOF {
			return "", err
		}
		return strings.TrimRight(line, "\r\n"), nil
	}
	old, err := term.GetState(fd)
	if err != nil {
		return "", err
	}
	// ReadPassword turns the echo off; a signal must not leave it off.
	sig := make(chan os.Signal, 1)
	done := make(chan struct{})
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer func() { signal.Stop(sig); close(done) }()
	go func() {
		select {
		case <-sig:
			term.Restore(fd, old)
			fmt.Fprintln(os.Stderr)
			os.Exit(130)
		case <-done:
		}
	}()
	fmt.Fprint(os.Stderr, prompt)
	b, err := term.ReadPassword(fd)
	fmt.Fprintln(os.Stderr)
	return string(b), err
}

// printLoginResult prints the outcome; it returns an error (exit status 1)
// when the profile did not come up, so scripts can tell.
func printLoginResult(r *control.Response) error {
	if len(r.Status) == 1 {
		s := r.Status[0]
		if s.State != "up" {
			fmt.Printf("login sent, but profile %s is %s\n", s.Name, stateLine(s))
			printReason(os.Stdout, s, "  ")
			if s.LoginCommand != "" {
				fmt.Printf("  log in again:   %s\n", s.LoginCommand)
			}
			if strings.HasPrefix(s.State, "connecting") {
				return errNotConnected
			}
			return fmt.Errorf("profile %s is %s", s.Name, s.State)
		}
		fmt.Printf("logged in; profile %s is up\n", s.Name)
		if s.LoginExpires != 0 {
			fmt.Printf("  login expires:  %s\n", until(s.LoginExpires))
		}
		return nil
	}
	fmt.Println(r.Message)
	return nil
}

// isLoginNeeded reports whether err says the profile needs a login.
func isLoginNeeded(err error) bool {
	var ce *control.Error
	return errors.As(err, &ce) && ce.Code == control.ErrLoginNeeded
}

// promptLogin: when stdin is a terminal, log in (vpncell up, shell and run
// ask for the login; DESIGN.md §4.5.11 item 4). Otherwise it returns the
// original error.
func promptLogin(name string, orig error) (*control.Response, error) {
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		return nil, orig
	}
	fmt.Fprintf(os.Stderr, "vpncell: profile %s needs a login\n", name)
	return loginFlow(name)
}

// until says when a unix time is, e.g. "in 7 h 12 min (18:40)".
func until(unix int64) string {
	t := time.Unix(unix, 0)
	d := time.Until(t).Round(time.Minute)
	if d < 0 {
		return "expired at " + t.Format("15:04")
	}
	h, m := int(d.Hours()), int(d.Minutes())%60
	if h > 0 {
		return fmt.Sprintf("in %d h %d min (%s)", h, m, t.Format("15:04"))
	}
	return fmt.Sprintf("in %d min (%s)", m, t.Format("15:04"))
}

// execWithLogin runs client.Exec; if the profile needs a login and stdin is
// a terminal, it logs in first and tries once more.
func execWithLogin(o client.ExecOptions) (int, error) {
	code, err := client.Exec(o)
	if !isLoginNeeded(err) {
		return code, err
	}
	if _, lerr := promptLogin(o.Profile, err); lerr != nil {
		return 1, lerr
	}
	return client.Exec(o)
}
