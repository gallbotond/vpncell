package daemon

import (
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gallbotond/vpncell/internal/backend"
	"github.com/gallbotond/vpncell/internal/brand"
	"github.com/gallbotond/vpncell/internal/profile"
)

func TestLoginStoreAndStatus(t *testing.T) {
	old := brand.RunDir
	brand.RunDir = t.TempDir()
	defer func() { brand.RunDir = old }()
	d := &Daemon{log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	p := &profile.Profile{Name: "t-x", Backend: profile.BackendOpenConnect}
	p.OpenConnect.Login = profile.LoginInteractive
	if !needsLogin(p) {
		t.Fatal("interactive profile does not need a login")
	}
	// Wanted, no cookie, unit stopped: login-needed (no-login).
	os.MkdirAll(filepath.Dir(desiredPath(p.Name)), 0o755)
	setDesired(p.Name, true)
	st := backend.Status{State: backend.StateDown}
	if r := d.adjustLoginStatus(p, &st); r != "no-login" || st.State != backend.StateLoginNeeded || !st.Terminal {
		t.Errorf("no cookie: %q %+v", r, st)
	}
	// Exit 2 with a held cookie: forgotten, cookie-rejected.
	d.logins.put(p.Name, &heldLogin{cookie: "c"})
	st = backend.Status{State: backend.StateLoginNeeded, Terminal: true}
	if r := d.adjustLoginStatus(p, &st); r != "cookie-rejected" || d.logins.get(p.Name) != nil {
		t.Errorf("exit 2: %q held=%v", r, d.logins.get(p.Name) != nil)
	}
	// An expired login is forgotten; a running tunnel stays up.
	d.logins.put(p.Name, &heldLogin{cookie: "c"})
	st = backend.Status{State: backend.StateUp, LoginExpires: time.Now().Add(-time.Second)}
	if r := d.adjustLoginStatus(p, &st); r != "" || st.State != backend.StateUp || d.logins.get(p.Name) != nil {
		t.Errorf("expired while up: %q %+v", r, st)
	}
	// After an expiry the login-needed state says "expired", then "no-login"
	// once a new login ended too (down).
	d.logins.put(p.Name, &heldLogin{cookie: "c"})
	st = backend.Status{State: backend.StateUp, LoginExpires: time.Now().Add(-time.Second)}
	d.adjustLoginStatus(p, &st)
	st = backend.Status{State: backend.StateLoginNeeded, Terminal: true}
	if r := d.adjustLoginStatus(p, &st); r != "expired" {
		t.Errorf("after the expiry: %q, want expired", r)
	}
	// Password-file profiles never become login-needed.
	pf := &profile.Profile{Name: "t-y", Backend: profile.BackendOpenConnect}
	pf.OpenConnect.Login = profile.LoginPasswordFile
	st = backend.Status{State: backend.StateDown}
	if r := d.adjustLoginStatus(pf, &st); r != "" || st.State != backend.StateDown {
		t.Errorf("password-file: %q %+v", r, st)
	}
}

func TestInUnitCgroup(t *testing.T) {
	// The test's own process is not in the unit's cgroup.
	if inUnitCgroup(int32(os.Getpid()), "vpncell-openconnect@t-x.service") {
		t.Error("own process taken for the unit")
	}
	if inUnitCgroup(0, "x") {
		t.Error("pid 0")
	}
}

func TestCgroupIsUnit(t *testing.T) {
	const u = "vpncell-openconnect@work.service"
	for _, c := range []struct {
		name, content string
		want          bool
	}{
		{"the unit's cgroup", "0::/system.slice/system-vpncell\\x2dopenconnect.slice/" + u + "\n", true},
		{"a child process of the unit", "0::/system.slice/system-vpncell\\x2dopenconnect.slice/" + u + "/sub\n", true},
		{"deleted", "0::/system.slice/x.slice/" + u + " (deleted)\n", true},
		{"another profile", "0::/system.slice/system-vpncell\\x2dopenconnect.slice/vpncell-openconnect@work2.service\n", false},
		{"a prefix of another name", "0::/system.slice/vpncell-openconnect@work.service.d/x\n", false},
		{"a user service with the same name", "0::/user.slice/user-1000.slice/user@1000.service/app.slice/" + u + "\n", false},
		{"the daemon itself", "0::/system.slice/vpncelld.service\n", false},
		{"cgroup v1 only", "12:cpu:/system.slice/" + u + "\n", false},
		{"empty", "", false},
	} {
		if got := cgroupIsUnit(c.content, u); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}
