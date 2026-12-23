package daemon

import (
	"context"
	"fmt"
	"os"
	"os/user"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gallbotond/vpncell/internal/backend"
	"github.com/gallbotond/vpncell/internal/backend/openconnect"
	"github.com/gallbotond/vpncell/internal/brand"
	"github.com/gallbotond/vpncell/internal/control"
	"github.com/gallbotond/vpncell/internal/netns"
	"github.com/gallbotond/vpncell/internal/ocauth"
	"github.com/gallbotond/vpncell/internal/profile"
)

// OpenConnect logins a user runs (interactive, sso; DESIGN.md §4.5.8): the
// daemon keeps the cookie in memory only, with the uid that logged in, and
// hands it only to the profile's own unit (tunnel_secret). It forgets it on
// down, on exit 2 (the gateway refused it), when the login expires, and on
// remove. A daemon restart loses it (§4.5.11 item 3).

type heldLogin struct {
	cookie     Secret
	connectURL string
	resolve    string
	uid        uint32
	user       string // the local user name, looked up once at login
	at         time.Time
	// IKEv2 (iklogin.go): the typed password or code instead of a cookie;
	// reuse: it may be used for more than one login; spent: it was used and
	// is gone.
	secret Secret
	reuse  bool
	spent  bool
}

// loginLimiter: a user can send a few login requests a minute; each is a
// failed or successful authentication from the host at the gateway.
var loginLimiter = &rateLimiter{hits: map[uint32][]time.Time{}, burst: 20, window: time.Minute}

type loginStore struct {
	mu sync.Mutex
	m  map[string]*heldLogin
	// ended: why the last login of a profile was lost ("expired"), for the
	// reason of the login-needed state that follows; cleared by put and
	// forget.
	ended map[string]string
}

func (s *loginStore) get(name string) *heldLogin {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.m[name]
}

func (s *loginStore) put(name string, l *heldLogin) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.m == nil {
		s.m = map[string]*heldLogin{}
	}
	s.m[name] = l
	delete(s.ended, name)
}

// forgetWhy drops a held cookie and remembers why (the login-needed reason).
func (s *loginStore) forgetWhy(name, why string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.m, name)
	if s.ended == nil {
		s.ended = map[string]string{}
	}
	s.ended[name] = why
}

func (s *loginStore) endedWhy(name string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ended[name]
}

// forget drops a held cookie and reports whether there was one.
func (s *loginStore) forget(name string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.m[name]
	delete(s.m, name)
	delete(s.ended, name)
	return ok
}

// needsLogin: an OpenConnect profile whose login a user runs, or an IKEv2
// profile whose password a user types.
func needsLogin(p *profile.Profile) bool {
	return needsIKELogin(p) || p != nil && p.Backend == profile.BackendOpenConnect &&
		(p.OpenConnect.Login == profile.LoginInteractive || p.OpenConnect.Login == profile.LoginSSO)
}

func loginCommand(p string) string { return brand.Name + " login " + p }

func errLoginNeeded(p string) *control.Error {
	return control.Errorf(control.ErrLoginNeeded, "profile %q needs a login: run %s", p, loginCommand(p))
}

// upNeedsLogin is upLocked's first step for a profile without a held
// cookie: the namespace is prepared (fail closed: no tunnel, no route) and
// the profile goes to login-needed without starting the unit (§4.5.7).
// Called with rt.op held.
func (d *Daemon) upNeedsLogin(p *profile.Profile, rt *rtProfile, ifn string) error {
	if _, err := netns.Create(p.Name); err != nil {
		d.setState(p.Name, rt, "failed: "+err.Error(), err.Error())
		return fmt.Errorf("namespace: %w", err)
	}
	if err := d.prepareNamespace(p, ifn); err != nil {
		d.setState(p.Name, rt, "failed: "+err.Error(), err.Error())
		return err
	}
	d.setLoginNeeded(p, rt, "no-login")
	return errLoginNeeded(p.Name)
}

func (d *Daemon) setLoginNeeded(p *profile.Profile, rt *rtProfile, reason string) {
	rt.mu.Lock()
	changed := rt.state != backend.StateLoginNeeded
	rt.state = backend.StateLoginNeeded
	rt.lastErr = ""
	// Nothing is connected: no stale "trying since" or exit address.
	rt.upSince, rt.exitIP = time.Time{}, ""
	if rt.status.State != backend.StateLoginNeeded {
		rt.status = backend.Status{State: backend.StateLoginNeeded, Present: true, Terminal: true}
	}
	rt.mu.Unlock()
	if changed {
		d.log.Info("profile state", "profile", p.Name, "state", backend.StateLoginNeeded, "reason", reason)
		d.events.publish(control.Event{Kind: "profile_changed", Profile: p.Name, State: backend.StateLoginNeeded, Reason: reason})
	}
}

// adjustLoginStatus applies the login rules to a backend status (§4.5.5):
// exit 2 forgets the cookie and means login-needed; an expired login is
// forgotten; a wanted profile without a cookie and without a running unit
// is login-needed. It returns the login-needed reason, or "".
func (d *Daemon) adjustLoginStatus(p *profile.Profile, st *backend.Status) string {
	if !needsLogin(p) {
		return ""
	}
	if needsIKELogin(p) {
		return d.adjustIKELogin(p, st)
	}
	held := d.logins.get(p.Name) != nil
	if held && !st.LoginExpires.IsZero() && time.Now().After(st.LoginExpires) {
		// Only the cookie goes: a unit that still runs keeps its own copy
		// and its tunnel; when it ends, the next start finds no cookie
		// and the state becomes login-needed ("expired").
		d.logins.forgetWhy(p.Name, "expired")
		held = false
		d.log.Info("login expired; cookie forgotten", "profile", p.Name)
	}
	if st.State == backend.StateLoginNeeded {
		reason := "no-login"
		if why := d.logins.endedWhy(p.Name); why != "" {
			reason = why
		}
		if d.logins.forget(p.Name) {
			reason = "cookie-rejected" // the gateway refused the cookie we held
		}
		return reason
	}
	if !held && st.State == backend.StateDown && isDesired(p.Name) {
		st.State, st.Present, st.Terminal = backend.StateLoginNeeded, true, true
		if why := d.logins.endedWhy(p.Name); why != "" {
			return why
		}
		return "no-login"
	}
	return ""
}

// loginInUse: a held cookie or a running unit (§4.5.8: a login in use is
// never replaced).
func (d *Daemon) loginInUse(p *profile.Profile, rt *rtProfile) bool {
	if d.logins.usable(p.Name) {
		return true
	}
	if needsIKELogin(p) {
		// charon has an IKE_SA of the profile.
		ctx, cancel := context.WithTimeout(d.ctx, 10*time.Second)
		defer cancel()
		st, _ := d.backends[p.Backend].Status(ctx, p, rt.ifname)
		return st.Present && !st.Terminal
	}
	ctx, cancel := context.WithTimeout(d.ctx, 10*time.Second)
	defer cancel()
	running, err := openconnect.UnitRunning(ctx, p.Name)
	if err != nil {
		d.log.Warn("cannot tell whether the unit runs; treating the login as in use", "profile", p.Name, "err", err)
	}
	return running || err != nil
}

func userName(uid uint32) string {
	s := strconv.FormatUint(uint64(uid), 10)
	if u, err := user.LookupId(s); err == nil {
		return u.Username
	}
	return s
}

// handleLogin is the login request (§4.5.8, §11).
func (d *Daemon) handleLogin(c *caller, req *control.Request) (*control.Response, error) {
	p, rt, err := d.allowedProfile(c, req.Profile)
	if err != nil {
		return nil, err
	}
	if !needsLogin(p) {
		how := p.OpenConnect.Login
		if p.Backend == profile.BackendIKEv2 {
			how = p.IKEv2.Auth
		}
		return nil, control.Errorf(control.ErrBadRequest, "profile %q does not use a login you run (its login is %q)", p.Name, how)
	}
	// The login must take the host's network path, like the tunnel.
	// (callerNetwork reads the caller's namespace the way `current` does:
	// the daemon may not open another user's /proc/<pid>/ns/net itself.)
	if n := d.callerNetwork(c); n != "host" {
		return nil, control.Errorf(control.ErrDenied, "log in from outside vpncell profiles (the login must use the host's network, as the tunnel does); your network here is %q", n)
	}
	rt.op.Lock()
	defer rt.op.Unlock()
	if rt.removed {
		return nil, control.Errorf(control.ErrNotFound, "no profile %q (or you may not use it)", p.Name)
	}
	if d.loginInUse(p, rt) {
		who := ""
		if l := d.logins.get(p.Name); l != nil {
			who = " (by " + l.user + ")"
		}
		return nil, errDownFirst(p.Name, who)
	}
	if needsIKELogin(p) {
		return d.ikeLogin(c, p, rt, req.Login)
	}
	o := &p.OpenConnect
	if req.Login == nil || req.Login.Cookie == "" {
		return &control.Response{Type: "ok", Login: &control.LoginParams{
			Gateway: o.Gateway, Protocol: o.Protocol, ServerCert: o.ServerCert,
			Usergroup: o.Usergroup, User: o.User, Method: o.Login,
		}}, nil
	}
	l := req.Login
	if l.Fingerprint == "" {
		return nil, control.Errorf(control.ErrBadRequest, "login: no server certificate fingerprint")
	}
	checked, err := ocauth.Check(o, ocauth.Result{Cookie: l.Cookie, ConnectURL: l.ConnectURL, Fingerprint: l.Fingerprint, Resolve: l.Resolve})
	if err != nil {
		return nil, control.Errorf(control.ErrBadRequest, "login refused: %v", err)
	}
	// Only a login that fits the profile counts: it starts the unit and
	// touches the gateway; the refused ones cost nothing.
	if !loginLimiter.allow(c.UID) {
		return nil, control.Errorf(control.ErrDenied, "too many logins; wait a minute")
	}
	d.logins.put(p.Name, &heldLogin{cookie: Secret(checked.Cookie), connectURL: checked.ConnectURL, resolve: checked.Resolve,
		uid: c.UID, user: userName(c.UID), at: time.Now()})
	d.log.Info("login received", "profile", p.Name, "uid", c.UID)
	if err := d.upLocked(p, rt); err != nil {
		if ce, ok := err.(*control.Error); ok {
			return nil, ce
		}
		return nil, control.Errorf(control.ErrInternal, "bring up %s: %v", p.Name, err)
	}
	return &control.Response{Type: "ok", Message: "profile " + p.Name + " is " + rt.getState(),
		Status: []control.ProfileStatus{d.profileStatus(c, p, rt)}}, nil
}

// handleTunnelSecret hands the held cookie to the profile's own unit only:
// root, and the caller's cgroup is vpncell-openconnect@<profile>.service
// (§11).
func (d *Daemon) handleTunnelSecret(c *caller, name string) (*control.Response, error) {
	if !c.admin || !profile.ValidName(name) || !inUnitCgroup(c.PID, openconnect.UnitName(name)) {
		return nil, control.Errorf(control.ErrDenied, "tunnel_secret is only for the profile's own unit")
	}
	l := d.logins.get(name)
	if l == nil {
		return nil, control.Errorf(control.ErrNotFound, "no login held for %q", name)
	}
	return &control.Response{Type: "ok", Secret: &control.TunnelSecret{
		Cookie: l.cookie.Reveal(), ConnectURL: l.connectURL, Resolve: l.resolve,
	}}, nil
}

// inUnitCgroup reports whether pid runs in the cgroup of unit (the last
// path segment of its cgroup v2 path).
func inUnitCgroup(pid int32, unit string) bool {
	if pid <= 0 {
		return false
	}
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", pid))
	if err != nil {
		return false
	}
	return cgroupIsUnit(string(b), unit)
}

// cgroupIsUnit reads a /proc/<pid>/cgroup file (cgroup v2: one "0::<path>"
// line): the process is in the unit's own cgroup, or below it, when the
// path is under /system.slice and a segment of it is exactly the unit.
func cgroupIsUnit(content, unit string) bool {
	for _, line := range strings.Split(strings.TrimSpace(content), "\n") {
		path, ok := strings.CutPrefix(line, "0::")
		if !ok {
			continue
		}
		path = strings.TrimSuffix(path, " (deleted)")
		if !strings.HasPrefix(path, "/system.slice/") {
			return false
		}
		for _, seg := range strings.Split(path, "/") {
			if seg == unit {
				return true
			}
		}
		return false
	}
	return false
}
