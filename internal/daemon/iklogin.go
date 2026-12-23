package daemon

import (
	"context"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gallbotond/vpncell/internal/backend"
	"github.com/gallbotond/vpncell/internal/backend/ikev2"
	"github.com/gallbotond/vpncell/internal/brand"
	"github.com/gallbotond/vpncell/internal/control"
	"github.com/gallbotond/vpncell/internal/profile"
)

// IKEv2 logins a user types (DESIGN.md §4.6.7): the daemon holds the password
// or one-time code in memory, the backend gives it to charon once the gateway
// has proved itself. What was typed is good for one login attempt, unless the
// profile says reuse_password: a one-time code that is sent twice, or late, is
// a wrong code, and wrong codes lock accounts.

// Reasons of the login-needed state of these profiles.
const (
	loginRefused = "login-refused" // the gateway refused what was typed
	loginFailed  = "login-failed"  // the attempt failed for another reason
	loginUsed    = "login-used"    // it worked, and the tunnel has ended since
)

const maxTypedSecret = 1024

func (d *Daemon) registerIKEv2() {
	b := ikev2.New(d.log, hookBinary())
	b.Typed = d.logins.typed
	b.Sent = func(name string) { d.logins.spend(name, false) }
	d.backends[profile.BackendIKEv2] = b
}

func needsIKELogin(p *profile.Profile) bool {
	return p != nil && p.Backend == profile.BackendIKEv2 && p.IKEv2.Interactive()
}

// typed returns the held password or code of a profile.
func (s *loginStore) typed(name string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	l := s.m[name]
	if l == nil || l.spent || l.secret == "" {
		return "", false
	}
	return l.secret.Reveal(), true
}

// spend forgets a typed secret that may be used only once; who logged in is
// kept for status. With always it forgets a reusable one, too.
func (s *loginStore) spend(name string, always bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if l := s.m[name]; l != nil && (always || !l.reuse) {
		c := *l
		c.secret, c.spent = "", true
		s.m[name] = &c
	}
}

// usable reports whether a login is held that the profile can start with.
func (s *loginStore) usable(name string) bool {
	l := s.get(name)
	return l != nil && !l.spent
}

// noteEnded remembers what to say about a profile's login when the tunnel is
// gone, without touching what is held.
func (s *loginStore) noteEnded(name, why string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ended == nil {
		s.ended = map[string]string{}
	}
	s.ended[name] = why
}

// adjustIKELogin is adjustLoginStatus for a typed IKEv2 login: without a
// tunnel and without a secret to start one, the profile needs a login. The
// daemon then starts no attempt.
func (d *Daemon) adjustIKELogin(p *profile.Profile, st *backend.Status) string {
	if st.State == backend.StateUp {
		d.logins.noteEnded(p.Name, loginUsed) // from here on the login has worked
	}
	if !isDesired(p.Name) || st.Present && !st.Terminal {
		return "" // charon has an IKE_SA of the profile
	}
	l, why := d.logins.get(p.Name), d.logins.endedWhy(p.Name)
	switch {
	case st.Terminal && st.Reason == ikev2.ReasonAuthFailure:
		why = loginRefused
	case st.Terminal:
		why = loginFailed
	case l != nil && !l.spent:
		return "" // the supervisor tries (again)
	case why != "":
	case l != nil:
		why = loginFailed
	default:
		why = "no-login"
	}
	if why != "no-login" {
		d.logins.forgetWhy(p.Name, why)
	}
	st.State, st.Present, st.Terminal = backend.StateLoginNeeded, true, true
	switch why {
	case "no-login":
		// Nothing was tried: that charon does not run is no news.
		st.Reason, st.ReasonText, st.Hint = "", "", ""
	case loginRefused:
		st.Hint = "check the user name (eap_identity) and what you typed; it was sent once and is not sent again"
	case loginFailed:
		// "vpncell keeps trying" is not true here.
		st.Hint = strings.TrimRight(strings.TrimSuffix(st.Hint, "vpncell keeps trying"), "; .")
	case loginUsed:
		st.Reason, st.ReasonText = loginUsed, "the tunnel ended, and what you typed was good for one login only"
		st.Hint = "log in again. If it is a password that stays valid, reuse_password = true in the profile lets vpncell reconnect with it"
	}
	return why
}

// ikeLogin is the login request for an IKEv2 profile. Called with rt.op held,
// after the checks that all logins share.
func (d *Daemon) ikeLogin(c *caller, p *profile.Profile, rt *rtProfile, req *control.LoginRequest) (*control.Response, error) {
	if req == nil || req.Secret == "" {
		if b, ok := d.backends[p.Backend].(*ikev2.Backend); ok {
			ctx, cancel := context.WithTimeout(d.ctx, 10*time.Second)
			defer cancel()
			if err := b.CheckLogin(ctx, p); err != nil {
				return nil, control.Errorf(control.ErrInternal, "profile %q cannot connect, so there is no point in a login: %v", p.Name, err)
			}
		}
		return &control.Response{Type: "ok", Login: &control.LoginParams{
			Backend: p.Backend, Gateway: p.IKEv2.Server, User: p.IKEv2.EAPIdentity, Method: p.IKEv2.Login, Reuse: p.IKEv2.ReusePassword,
		}}, nil
	}
	if err := checkTypedSecret(req.Secret); err != nil {
		return nil, control.Errorf(control.ErrBadRequest, "login refused: %v", err)
	}
	if !loginLimiter.allow(c.UID) {
		return nil, control.Errorf(control.ErrDenied, "too many logins; wait a minute")
	}
	d.logins.put(p.Name, &heldLogin{secret: Secret(req.Secret), reuse: p.IKEv2.ReusePassword,
		uid: c.UID, user: userName(c.UID), at: time.Now()})
	d.log.Info("login received", "profile", p.Name, "uid", c.UID)
	if err := d.upLocked(p, rt); err != nil {
		d.logins.spend(p.Name, false) // also when no attempt was made
		if d.logins.usable(p.Name) {
			return nil, control.Errorf(control.ErrInternal, "bring up %s: %v (vpncell has the password and keeps trying)", p.Name, err)
		}
		// A login that did not work is an answer, not an error: status says
		// why, and how to log in again.
		if ce, ok := err.(*control.Error); !ok || ce.Code != control.ErrLoginNeeded {
			d.refreshStatus(p, rt)
			return nil, control.Errorf(control.ErrInternal, "bring up %s: %v", p.Name, err)
		}
	}
	return &control.Response{Type: "ok", Message: "profile " + p.Name + " is " + rt.getState(),
		Status: []control.ProfileStatus{d.profileStatus(c, p, rt)}}, nil
}

// checkTypedSecret checks what a client sent as a password or code. The error
// never quotes it.
func checkTypedSecret(s string) error {
	if len(s) > maxTypedSecret {
		return fmt.Errorf("the password is longer than %d bytes", maxTypedSecret)
	}
	if !utf8.ValidString(s) || strings.ContainsFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		return fmt.Errorf("the password has control characters or is not UTF-8")
	}
	return nil
}

// errDownFirst is the answer to a login while one is in use.
func errDownFirst(name, who string) *control.Error {
	return control.Errorf(control.ErrAlreadyUp, "profile %q already has a login in use%s; it is never replaced: run %s down %s first", name, who, brand.Name, name)
}
