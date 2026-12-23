package daemon

import (
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gallbotond/vpncell/internal/backend"
	"github.com/gallbotond/vpncell/internal/backend/ikev2"
	"github.com/gallbotond/vpncell/internal/brand"
	"github.com/gallbotond/vpncell/internal/profile"
)

// The states of a typed IKEv2 login (DESIGN.md §4.6.7).
func TestIKELoginStatus(t *testing.T) {
	old := brand.RunDir
	brand.RunDir = t.TempDir()
	defer func() { brand.RunDir = old }()
	d := &Daemon{log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	p := &profile.Profile{Name: "t-x", Backend: profile.BackendIKEv2}
	p.IKEv2.Auth, p.IKEv2.Login = profile.IKEAuthEAPGTC, profile.LoginInteractive
	os.MkdirAll(filepath.Dir(desiredPath(p.Name)), 0o755)

	gone := func() backend.Status { return backend.Status{State: backend.StateConnecting} }
	up := func() backend.Status { return backend.Status{State: backend.StateUp, Present: true} }
	const again = "check it; vpncell keeps trying"
	// check applies the rules twice: the reason must not change by itself.
	check := func(what string, mk func() backend.Status, why, reason string) {
		t.Helper()
		for i := 0; i < 2; i++ {
			st := mk()
			r := d.adjustLoginStatus(p, &st)
			if r != why {
				t.Errorf("%s: %q, want %q", what, r, why)
			}
			if why == "" {
				continue
			}
			if st.State != backend.StateLoginNeeded || !st.Present || !st.Terminal || st.Reason != reason || strings.Contains(st.Hint, "keeps trying") {
				t.Errorf("%s: %+v", what, st)
			}
			if d.logins.get(p.Name) != nil {
				t.Errorf("%s: a login is still held", what)
			}
		}
	}
	if !needsLogin(p) {
		t.Fatal("does not need a login")
	}
	check("not wanted", gone, "", "")
	setDesired(p.Name, true)
	check("nothing typed", func() backend.Status {
		st := gone()
		st.Reason = ikev2.ReasonCharon
		return st
	}, "no-login", "")

	typed := func(reuse bool) { d.logins.put(p.Name, &heldLogin{secret: "x", reuse: reuse}) }
	refused := func() backend.Status {
		return backend.Status{State: "failed: x", Present: true, Terminal: true, Reason: ikev2.ReasonAuthFailure}
	}
	typed(false)
	if s, ok := d.logins.typed(p.Name); !ok || s != "x" || !d.logins.usable(p.Name) {
		t.Error("the typed secret is not there")
	}
	check("waits for its attempt", gone, "", "")
	d.logins.spend(p.Name, false)
	if _, ok := d.logins.typed(p.Name); ok || d.logins.usable(p.Name) || d.logins.get(p.Name) == nil {
		t.Error("a used secret can be used again, or who logged in is forgotten")
	}
	check("refused", refused, "login-refused", ikev2.ReasonAuthFailure)

	typed(false)
	d.logins.spend(p.Name, false)
	check("unreachable", func() backend.Status {
		return backend.Status{State: backend.StateConnecting, Reason: ikev2.ReasonUnreachable, Hint: again}
	}, "login-failed", ikev2.ReasonUnreachable)

	typed(false)
	d.logins.spend(p.Name, false)
	check("another method", func() backend.Status {
		return backend.Status{State: "failed: x", Present: true, Terminal: true, Reason: ikev2.ReasonMethod}
	}, "login-failed", ikev2.ReasonMethod)

	typed(false)
	d.logins.spend(p.Name, false)
	check("connected", up, "", "")
	if d.logins.get(p.Name) == nil {
		t.Error("who logged in is forgotten while up")
	}
	check("the tunnel ended", func() backend.Status { // also when charon crashed
		st := gone()
		st.Reason = ikev2.ReasonCharon
		return st
	}, "login-used", "login-used")

	// Adopted after a daemon restart: no login is held.
	d.logins.forget(p.Name)
	check("adopted", up, "", "")
	check("the adopted tunnel ended", gone, "login-used", "login-used")

	// reuse_password: tried again until it is refused.
	typed(true)
	d.logins.spend(p.Name, false)
	check("connected with a password", up, "", "")
	check("reconnects", gone, "", "")
	if _, ok := d.logins.typed(p.Name); !ok {
		t.Error("the reusable password is gone")
	}
	check("the password is refused", refused, "login-refused", ikev2.ReasonAuthFailure)

	// A password file: never login-needed.
	p.IKEv2.Login = ""
	check("password file", gone, "", "")
}

func TestCheckTypedSecret(t *testing.T) {
	for s, ok := range map[string]bool{
		"123456": true, "p\u00e4ss w\u00f6rd": true, "a\nb": false, "a\x00": false, "\xff\xfe": false,
		strings.Repeat("a", maxTypedSecret): true, strings.Repeat("a", maxTypedSecret+1): false,
	} {
		err := checkTypedSecret(s)
		if (err == nil) != ok {
			t.Errorf("%.20q: %v", s, err)
		}
		if err != nil && len(s) < 20 && strings.Contains(err.Error(), s) {
			t.Errorf("the error quotes the secret: %v", err)
		}
	}
}
