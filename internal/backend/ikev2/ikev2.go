// Package ikev2 implements the IKEv2 backend (DESIGN.md §4.6): one
// strongSwan charon for all profiles (vpncell-charon.service), driven over
// vici; one XFRM interface per profile, created in the host namespace and
// moved into the profile namespace before any SA exists; charon's updown
// script is `vpncelld ik-hook <profile>`, which configures the interface in
// the namespace.
package ikev2

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/gallbotond/vpncell/internal/backend"
	"github.com/gallbotond/vpncell/internal/brand"
	"github.com/gallbotond/vpncell/internal/netns"
	"github.com/gallbotond/vpncell/internal/profile"
	"github.com/strongswan/govici/vici"
	"github.com/vishvananda/netlink"
)

// Failure reasons (short codes in backend.Status.Reason).
const (
	ReasonUnreachable = "unreachable"
	ReasonResolve     = "name-not-found"
	ReasonServerCert  = "server-cert"
	ReasonAuthFailure = "auth-failure"
	ReasonProposal    = "no-proposal"
	ReasonSelectors   = "no-selectors"
	ReasonNoAddress   = "no-address"
	ReasonBadAnswer   = "bad-answer"
	ReasonWithheld    = "password-withheld"
	ReasonConflict    = "identity-conflict"
	ReasonMethod      = "eap-method"
	ReasonSecond      = "second-prompt"
	ReasonCharon      = "charon"
	ReasonHook        = "hook"
	ReasonFailed      = "failed"
)

// reasonTexts: a line for people and what to check, per reason.
var reasonTexts = map[string][2]string{
	ReasonUnreachable: {"the gateway did not answer", "check the network and the gateway's address; vpncell keeps trying"},
	ReasonResolve:     {"the gateway's name could not be resolved", "check server in the profile and this computer's DNS; vpncell keeps trying"},
	ReasonServerCert:  {"the gateway did not prove its identity", "check that the CA file is the CA of the gateway's certificate and that remote_id is a name in that certificate; if both are right, something else answers in the gateway's place. vpncell keeps trying"},
	ReasonAuthFailure: {"the login was refused", ""}, // the hint depends on the login: authHints
	ReasonProposal:    {"the gateway accepts none of the proposed algorithms", "set ike_proposals and esp_proposals to what the gateway uses; vpncell keeps trying"},
	ReasonSelectors:   {"the gateway offers none of the requested networks", "set remote_ts to networks behind the gateway; vpncell keeps trying"},
	ReasonNoAddress:   {"the gateway assigned no virtual IP address", "the gateway must have an address pool for this login (is it full?); vpncell keeps trying"},
	ReasonBadAnswer:   {"the gateway answers, but its answer breaks the IKEv2 rules and is refused", "a libreswan gateway before 5.5 does this when it pushes an IPv6 DNS server: take that out of its modecfgdns. Otherwise see the log. vpncell keeps trying"},
	ReasonWithheld:    {"the gateway wants the password at once, so vpncell cannot check its certificate first and did not send it", "vpncell needs a gateway that sends an EAP identity request (strongSwan: eap_id = %any in the remote section), or another login"},
	ReasonConflict:    {"another profile that is up uses the same identity", "bring that profile down, or give the two profiles different identities"},
	ReasonMethod:      {"the gateway wants another EAP method", "set auth in the profile to the method the gateway wants, if vpncell has it (eap-mschapv2, eap-gtc, eap-tls); the password was not sent"},
	ReasonSecond:      {"the gateway asked for a second password or code in the same login", "strongSwan can answer only once. If the gateway takes the password and the code together, type them in one line; vpncell does not retry this"},
	ReasonCharon:      {"vpncell's charon is not running", "see journalctl -u " + brand.CharonUnit + "; vpncell starts it again"},
	ReasonHook:        {"the gateway's configuration could not be applied", "see journalctl -u " + brand.CharonUnit + " (ik-hook); vpncell keeps trying"},
	ReasonFailed:      {"the connection could not be established", "see the log; vpncell keeps trying"},
}

// authHints: what to check when the login was refused, per auth.
var authHints = map[string]string{
	profile.IKEAuthPubkey:      "check that the client certificate is valid and from a CA the gateway trusts, and that remote_id and local_id are the identities the gateway uses; vpncell keeps trying",
	profile.IKEAuthPSK:         "check the pre-shared key, and that remote_id and local_id are the identities the gateway uses; vpncell keeps trying",
	profile.IKEAuthEAPMSCHAPv2: "check that eap_identity, local_id and remote_id are the identities the gateway uses (the password was not sent yet); vpncell keeps trying",
	profile.IKEAuthEAPGTC:      "check that eap_identity, local_id and remote_id are the identities the gateway uses (the password was not sent yet); vpncell keeps trying",
	profile.IKEAuthEAPTLS:      "check that the client certificate is valid, from a CA the gateway trusts and issued for local_id, and that remote_id is the identity the gateway uses; vpncell keeps trying",
}

// refusedHint: the gateway refused the password itself.
const refusedHint = "check eap_identity and the password; vpncell does not retry a refused password, so the account is not locked. Fix it, then run vpncell up"

// failure is the last failed attempt of a profile (memory only).
type failure struct {
	reason string
	text   string
	at     time.Time
	// refused: the gateway refused the password, or its login needs
	// something vpncell cannot do. Not retried until the next `vpncell up`, as
	// for OpenConnect.
	refused bool
}

// Backend implements backend.Backend.
type Backend struct {
	Log *slog.Logger
	// Hook is the path of vpncelld (charon runs it as the updown script).
	Hook string
	// Typed returns the password or code a user typed for a profile with login
	// = "interactive" (the daemon holds it, in memory), Sent tells the daemon
	// that it went to the gateway.
	Typed func(profile string) (string, bool)
	Sent  func(profile string)

	// mu serializes starting and stopping charon with the set of profiles
	// that use it.
	mu     sync.Mutex
	active map[string]bool
	// logins of the profiles in active, to refuse a combination in which
	// charon would confuse their credentials (secrets.go).
	logins map[string]login

	// inLogin: the password logins that are running, with the owners of
	// their secret (enterLogin).
	inMu    sync.Mutex
	inLogin map[string][]string

	// checking: the profiles whose path is being checked (path.go).
	checkMu  sync.Mutex
	checking map[string]bool

	failMu sync.Mutex
	fails  map[string]failure
}

// New returns the backend; hook is the vpncelld path for the updown
// script.
func New(log *slog.Logger, hook string) *Backend {
	return &Backend{Log: log, Hook: hook, active: map[string]bool{}, logins: map[string]login{}, inLogin: map[string][]string{}, checking: map[string]bool{}, fails: map[string]failure{}}
}

// IfPrefix implements backend.Backend.
func (b *Backend) IfPrefix() string { return brand.IkIfPrefix }

func logHint() string { return "journalctl -u " + brand.CharonUnit }

// KeyIDPath is where the daemon keeps the vici id of the profile's loaded
// private key (a public hash, no secret), so that a later daemon can
// unload it.
func KeyIDPath(p string) string { return filepath.Join(brand.ProfileRunDir(p), "ik-key") }

func (b *Backend) setFailure(p, reason, text string) {
	b.failMu.Lock()
	b.fails[p] = failure{reason: reason, text: text, at: time.Now()}
	b.failMu.Unlock()
}

func (b *Backend) lastFailure(p string) (failure, bool) {
	b.failMu.Lock()
	defer b.failMu.Unlock()
	f, ok := b.fails[p]
	return f, ok
}

func (b *Backend) clearFailure(p string) {
	b.failMu.Lock()
	delete(b.fails, p)
	b.failMu.Unlock()
}

// viciCall sends one command and fails on an error reply.
func viciCall(ctx context.Context, s *vici.Session, cmd string, in *vici.Message) (*vici.Message, error) {
	out, err := s.Call(ctx, cmd, in)
	if err != nil {
		return out, fmt.Errorf("%s: %w", cmd, err)
	}
	if out != nil {
		if e := out.Err(); e != nil {
			return out, fmt.Errorf("%s: %w", cmd, e)
		}
	}
	return out, nil
}

func msg(kv ...any) *vici.Message {
	m := vici.NewMessage()
	for i := 0; i+1 < len(kv); i += 2 {
		m.Set(kv[i].(string), kv[i+1])
	}
	return m
}

// claimAndStart claims the profile's login and starts charon if needed. On
// an error it also returns the failure reason.
func (b *Backend) claimAndStart(ctx context.Context, p *profile.Profile, creds *Credentials) (string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if err := b.claim(p.Name, loginOf(p, creds)); err != nil {
		return ReasonConflict, err
	}
	started, err := b.ensureCharonWith(ctx, p)
	if err != nil {
		delete(b.logins, p.Name)
		return ReasonCharon, err
	}
	b.active[p.Name] = true
	if started {
		// A charon that was not running knows no SAs: whatever vpncell's
		// range still has in the kernel is left from one that died. Under
		// the lock, so that no other profile's Up installs SAs before this
		// wipe is done.
		CleanupXFRM(b.Log, 0)
	}
	return "", nil
}

// ErrNoLogin: nobody typed a password for an interactive profile.
var ErrNoLogin = errors.New("the profile needs a login")

// CheckLogin reports what would stop a login of the profile whatever the user
// types, so that nobody types a one-time code for nothing.
func (b *Backend) CheckLogin(ctx context.Context, p *profile.Profile) error {
	if err := CheckPreconditions(ctx); err != nil {
		return err
	}
	if _, err := ReadCredentials(p); err != nil {
		return err
	}
	if pkgs := MissingPlugins(p.IKEv2.Auth); len(pkgs) > 0 {
		return ErrMissingPlugins(p.IKEv2.Auth, pkgs)
	}
	return nil
}

// Up implements backend.Backend. An error without a reason of its own
// becomes the reason in status, too.
func (b *Backend) Up(ctx context.Context, p *profile.Profile, ifname string) error {
	b.clearFailure(p.Name)
	err := b.up(ctx, p, ifname)
	if err != nil {
		if _, ok := b.lastFailure(p.Name); !ok {
			b.setFailure(p.Name, ReasonFailed, cleanLine(err.Error()))
		}
	}
	return err
}

// up is Up (DESIGN.md §4.6.6): start charon if
// needed, delete stale XFRM entries with the profile's if_id, create and
// move the XFRM interface, load the credentials and the connection,
// initiate, wait (bounded) for the hook to configure the interface.
func (b *Backend) up(ctx context.Context, p *profile.Profile, ifname string) error {
	if err := CheckPreconditions(ctx); err != nil {
		return err
	}
	ifid, err := IfID(ifname)
	if err != nil {
		return err
	}
	creds, err := ReadCredentials(p)
	if err != nil {
		return err
	}
	if pkgs := MissingPlugins(p.IKEv2.Auth); len(pkgs) > 0 {
		return ErrMissingPlugins(p.IKEv2.Auth, pkgs)
	}
	if p.IKEv2.Interactive() {
		if b.Typed != nil {
			creds.Password, _ = b.Typed(p.Name)
		}
		if creds.Password == "" {
			return ErrNoLogin
		}
	}
	if reason, err := b.claimAndStart(ctx, p, creds); err != nil {
		b.setFailure(p.Name, reason, err.Error())
		return err
	}
	sess, err := viciSession()
	if err != nil {
		return fmt.Errorf("charon's vici socket: %w", err)
	}
	defer sess.Close()
	b.dropConn(ctx, sess, p.Name)
	if _, _, err := CleanupXFRM(b.Log, ifid); err != nil {
		b.Log.Warn("ikev2: clean up XFRM", "profile", p.Name, "err", err)
	}
	os.Remove(PushedPath(p.Name))
	os.Remove(HookStatePath(p.Name))
	if err := CreateInterface(p.Name, ifname, ifid); err != nil {
		return err
	}
	// Credentials: the key or the PSK, and the connection (certificate
	// inline, the CA pinned for this connection only). A password is not
	// loaded yet: initiate does it once the gateway has proved itself.
	if creds.Key != "" {
		kout, err := viciCall(ctx, sess, "load-key", msg("type", "any", "data", creds.Key))
		if err != nil {
			return fmt.Errorf("load the private key into charon: %w", err)
		}
		if id, ok := kout.Get("id").(string); ok && id != "" {
			os.MkdirAll(brand.ProfileRunDir(p.Name), 0o755)
			os.WriteFile(KeyIDPath(p.Name), []byte(id+"\n"), 0o600)
		}
	}
	if creds.PSK != "" {
		if err := loadSecret(ctx, sess, p, creds); err != nil {
			return fmt.Errorf("load the pre-shared key into charon: %w", err)
		}
	}
	conn, err := BuildConn(p, ifid, b.Hook, creds)
	if err != nil {
		return err
	}
	lc, err := loadConnMessage(p, conn)
	if err != nil {
		return err
	}
	if _, err := viciCall(ctx, sess, "load-conn", lc); err != nil {
		b.dropConn(ctx, sess, p.Name)
		return fmt.Errorf("load the connection into charon: %w", err)
	}
	if err := b.initiate(ctx, sess, p, creds); err != nil {
		b.dropConn(ctx, sess, p.Name)
		return err
	}
	// initiate returns when the CHILD_SA is installed; the updown hook
	// configures the interface about then.
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) && ctx.Err() == nil {
		if st, _ := b.Status(ctx, p, ifname); st.State == backend.StateUp {
			return nil
		}
		if h, ok := readHookState(p.Name); ok && h.Verb == "failed" {
			// The SA is installed but the interface could not be
			// configured (no virtual IP, a bad value): nothing carries
			// traffic. End the attempt so the profile shows why and the
			// daemon tries again with backoff.
			text := "the gateway's configuration could not be applied: " + cleanLine(h.Err)
			b.setFailure(p.Name, ReasonHook, text)
			b.dropConn(ctx, sess, p.Name)
			return fmt.Errorf("%s", text)
		}
		time.Sleep(200 * time.Millisecond)
	}
	return nil
}

// ensureCharonWith starts charon if needed and makes sure that it has the
// plugins of the profile's login. Callers hold b.mu.
func (b *Backend) ensureCharonWith(ctx context.Context, p *profile.Profile) (started bool, err error) {
	if started, err = EnsureCharon(ctx); err != nil {
		return started, err
	}
	check := func() (bool, error) {
		s, err := viciSession()
		if err != nil {
			return false, fmt.Errorf("charon's vici socket: %w", err)
		}
		defer s.Close()
		return pluginsLoaded(ctx, s, p.IKEv2.Auth)
	}
	ok, err := check()
	if err != nil || ok {
		return started, err
	}
	// charon has run since before the plugins were installed. Restarting it
	// would cut the other profiles, so only do it for the first one.
	if started {
		return true, errPluginsNotLoaded(p.IKEv2.Auth)
	}
	if b.othersUp(ctx, p.Name) {
		return false, fmt.Errorf("vpncell's charon runs without the strongSwan plugins that auth = %q needs: bring the other IKEv2 profiles down once, so that vpncell can restart it (see journalctl -u %s)", p.IKEv2.Auth, brand.CharonUnit)
	}
	b.Log.Info("ikev2: restarting "+brand.CharonUnit+" to load the plugins of the login", "profile", p.Name, "auth", p.IKEv2.Auth)
	StopCharon(ctx)
	if _, err := EnsureCharon(ctx); err != nil {
		return true, err
	}
	if ok, err = check(); err == nil && !ok {
		err = errPluginsNotLoaded(p.IKEv2.Auth)
	}
	return true, err
}

func errPluginsNotLoaded(auth string) error {
	return fmt.Errorf("strongSwan did not load the plugins that auth = %q needs (see journalctl -u %s)", auth, brand.CharonUnit)
}

// othersUp reports whether another profile uses charon.
func (b *Backend) othersUp(ctx context.Context, name string) bool {
	for n := range b.active {
		if n != name {
			return true
		}
	}
	s, err := viciSession()
	if err != nil {
		return false
	}
	defer s.Close()
	return otherVpncellConn(ctx, s, ConnName(name))
}

// initiate runs vici's initiate and keeps charon's log lines for a failure
// reason. For a password login it follows them to load the password at the
// moment the gateway has proved itself (gatewayProved), and unloads it as
// soon as charon has used it (secretSent), at the latest when the attempt is
// over.
func (b *Backend) initiate(ctx context.Context, sess *vici.Session, p *profile.Profile, creds *Credentials) error {
	name := p.Name
	conn := ConnName(name)
	onLine := func(string) {}
	proved, sent := false, false
	if creds.Password != "" {
		leave, err := b.enterLogin(ctx, name, owners(p))
		if err != nil {
			return err
		}
		defer leave() // after the password is unloaded
	}
	ictx, cancel := context.WithTimeout(ctx, 40*time.Second)
	defer cancel()
	if creds.Password != "" {
		// A second session: the first one is busy with the log.
		s2, err := viciSession()
		if err != nil {
			return fmt.Errorf("charon's vici socket: %w", err)
		}
		defer s2.Close()
		defer func() {
			uctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			unloadSecret(uctx, s2, name)
		}()
		onLine = func(l string) {
			if proved && !sent && secretSent(l) {
				sent = true
				unloadSecret(ictx, s2, name)
				if b.Sent != nil {
					b.Sent(name)
				}
			}
			if proved || !gatewayProved(l, p.IKEv2.RemoteIdentity()) {
				return
			}
			proved = true
			if err := loadSecret(ictx, s2, p, creds); err != nil {
				b.Log.Warn("ikev2: load the password into charon", "profile", name, "err", err)
			}
		}
	}
	var lines []string
	var ierr error
	for m, err := range sess.CallStreaming(ictx, "initiate", "control-log", msg(
		"child", conn, "ike", conn, "timeout", "30000", "loglevel", "1")) {
		if err != nil {
			ierr = err
			break
		}
		if t, ok := m.Get("msg").(string); ok {
			onLine(t)
			if len(lines) < 400 {
				lines = append(lines, t)
			}
		}
	}
	if ierr == nil {
		return nil
	}
	reason, text := classify(ierr.Error(), lines)
	b.setFailure(name, reason, text)
	if reason == ReasonMethod || reason == ReasonSecond || proved && reason == ReasonAuthFailure {
		b.failMu.Lock()
		f := b.fails[name]
		f.refused = true
		b.fails[name] = f
		b.failMu.Unlock()
	}
	return fmt.Errorf("%s", text)
}

// failureLines: what charon says for each kind of failure (test/ikspike,
// TestLogins), most telling first; matched in lower case. Lines about
// single messages ("parsed IKE_AUTH response 1 [ N(AUTH_FAILED) ]") are
// not used: they quote both sides' payloads.
var failureLines = []struct{ sub, reason string }{
	{"unable to resolve", ReasonResolve},
	{"constraint check failed", ReasonServerCert},
	{"no trusted", ReasonServerCert},
	{"no issuer certificate", ReasonServerCert},
	{"signature validation failed", ReasonServerCert},
	{"non-mutual eap-only", ReasonServerCert},
	{"eap-only authentication requires", ReasonServerCert},
	{"no_proposal_chosen notify", ReasonProposal},
	{"no proposal chosen", ReasonProposal},
	{"ts_unacceptable notify", ReasonSelectors},
	{"no acceptable traffic selectors", ReasonSelectors}, // the gateway answered with others
	{"internal_address_failure notify", ReasonNoAddress},
	{"eap-ms-chapv2 failed", ReasonAuthFailure},
	{"mac mismatched", ReasonAuthFailure},
	{"no shared key found", ReasonAuthFailure},
	{"no private key found", ReasonAuthFailure},
	{"no tls peer certificate", ReasonAuthFailure},
	{"eap authentication failed", ReasonAuthFailure},
	{"method failed", ReasonAuthFailure},
	{"authentication_failed notify", ReasonAuthFailure},
	{"auth_failed notify", ReasonAuthFailure},
	// Answers that charon drops and asks for again, so a time-out follows.
	{"invalid attribute length", ReasonBadAnswer},
	{"could not decrypt payloads", ReasonBadAnswer},
	{"message verification failed", ReasonBadAnswer},
	{"giving up after", ReasonUnreachable},
	{"retransmit", ReasonUnreachable},
	{"unreachable", ReasonUnreachable},
	{"no route", ReasonUnreachable},
}

// classify picks a reason code and a one-line text from a failed
// initiate: charon's error and its log lines (DESIGN.md §4.6.6).
func classify(errText string, lines []string) (reason, text string) {
	reason, line := ReasonFailed, failureLine(lines)
	eapOnly, noPassword, atOnce, sent := false, false, false, false
	wants, nak := "", false // the EAP method the gateway asked for last; charon refused it
	for _, l := range lines {
		// Certificate and challenge in one message (no EAP identity
		// request): charon needs the password right after it checked the
		// certificate, before vpncell can load it.
		if strings.HasPrefix(l, "parsed IKE_AUTH response ") {
			f := strings.Fields(l)
			atOnce = atOnce || slices.Contains(f, "AUTH") && (slices.Contains(f, "EAP/REQ/MSCHAPV2") || slices.Contains(f, "EAP/REQ/GTC"))
		}
		sent = sent || secretSent(l)
		if rest, ok := strings.CutPrefix(l, "server requested "); ok {
			wants, _, _ = strings.Cut(rest, " ")
			nak = false
		}
		nak = nak || strings.HasPrefix(l, "requesting EAP_") && strings.HasSuffix(l, " authentication, sending EAP_NAK")
		// The gateway sent no certificate, so charon got no password.
		eapOnly = eapOnly || strings.HasPrefix(l, "allow mutual EAP-only")
		noPassword = noPassword || strings.HasPrefix(l, "no EAP key found")
	}
	if eapOnly && noPassword {
		return ReasonServerCert, reasonTexts[ReasonServerCert][0] + " (it asked for the password without showing its certificate; vpncell did not send it)"
	}
	if noPassword && sent {
		return ReasonSecond, reasonTexts[ReasonSecond][0]
	}
	if nak && !sent {
		return ReasonMethod, reasonTexts[ReasonMethod][0] + " (" + cleanLine(methodName(wants)) + ")"
	}
	if noPassword && atOnce {
		return ReasonWithheld, reasonTexts[ReasonWithheld][0]
	}
	if noPassword {
		// The gateway was fine, but the password came too late.
		return ReasonFailed, reasonTexts[ReasonFailed][0] + " (charon asked for the password before vpncell had loaded it; nothing was sent)"
	}
	found := false
	for _, f := range failureLines {
		for i := len(lines) - 1; i >= 0 && !found; i-- {
			if strings.Contains(strings.ToLower(lines[i]), f.sub) {
				reason, line, found = f.reason, lines[i], true
			}
		}
		if found {
			break
		}
	}
	if e := strings.ToLower(errText); !found && (strings.Contains(e, "not established after") || strings.Contains(e, "not finished after") ||
		strings.Contains(e, "timed out") || strings.Contains(e, "deadline exceeded")) {
		reason = ReasonUnreachable
	}
	t := reasonTexts[reason][0]
	if l := cleanLine(line); l != "" {
		t += " (charon: " + l + ")"
	} else if e := cleanLine(errText); e != "" {
		t += " (" + e + ")"
	}
	return reason, t
}

// methodName turns charon's name of an EAP method into the profile's
// ("EAP_GTC" -> "eap-gtc").
func methodName(s string) string { return strings.ReplaceAll(strings.ToLower(s), "_", "-") }

// cleanLine keeps printable characters and at most 300 bytes: charon's
// lines carry identities and addresses from the network.
func cleanLine(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
	s = strings.TrimSpace(s)
	if len(s) > 300 {
		s = s[:300] + "…"
	}
	return s
}

// dropConn takes a profile's connection out of charon: terminates its
// IKE_SA, unloads the connection and the private key. Errors are only
// logged: it runs on every up, and the connection may not be there.
func (b *Backend) dropConn(ctx context.Context, sess *vici.Session, name string) {
	conn := ConnName(name)
	tctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if sas, err := ListSAs(tctx, sess, conn); err == nil && len(sas) > 0 {
		if _, err := viciCall(tctx, sess, "terminate", msg("ike", conn, "force", "yes", "timeout", "10000")); err != nil {
			b.Log.Debug("ikev2: terminate", "profile", name, "err", err)
		}
	}
	if loaded, err := connLoaded(tctx, sess, conn); err == nil && loaded {
		if _, err := viciCall(tctx, sess, "unload-conn", msg("name", conn)); err != nil {
			b.Log.Debug("ikev2: unload-conn", "profile", name, "err", err)
		}
	}
	unloadSecret(tctx, sess, name)
	if id, err := os.ReadFile(KeyIDPath(name)); err == nil {
		// Two profiles may use the same key file, and charon names a key
		// by a hash of it: the last one out unloads it.
		if k := strings.TrimSpace(string(id)); k != "" && !keyInUse(name, k) {
			if _, err := viciCall(tctx, sess, "unload-key", msg("id", k)); err != nil {
				b.Log.Debug("ikev2: unload-key", "profile", name, "err", err)
			}
		}
		os.Remove(KeyIDPath(name))
	}
}

// Down implements backend.Backend (DESIGN.md §4.6.6): terminate, unload
// the connection and the profile's credentials, delete its SAs and
// policies, delete the interface; stop charon when no profile uses it.
func (b *Backend) Down(ctx context.Context, p *profile.Profile, ifname string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.active, p.Name)
	delete(b.logins, p.Name)
	b.clearFailure(p.Name)
	if CharonActive(ctx) {
		if sess, err := viciSession(); err == nil {
			b.dropConn(ctx, sess, p.Name)
			sess.Close()
		}
	}
	if ifid, err := IfID(ifname); err == nil {
		if _, _, err := CleanupXFRM(b.Log, ifid); err != nil {
			b.Log.Warn("ikev2: clean up XFRM", "profile", p.Name, "err", err)
		}
	}
	DeleteInterface(p.Name, ifname)
	os.Remove(PushedPath(p.Name))
	os.Remove(HookStatePath(p.Name))
	os.Remove(KeyIDPath(p.Name))
	b.stopCharonIfIdle(ctx)
	return nil
}

// Forget takes the connection of a profile that no longer exists out of
// charon (its file was deleted while the daemon was stopped, issue #17).
func (b *Backend) Forget(ctx context.Context, name string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.active, name)
	delete(b.logins, name)
	if CharonActive(ctx) {
		if sess, err := viciSession(); err == nil {
			b.dropConn(ctx, sess, name)
			sess.Close()
		}
	}
	b.clearFailure(name)
	os.Remove(PushedPath(name))
	os.Remove(HookStatePath(name))
	os.Remove(KeyIDPath(name))
	b.stopCharonIfIdle(ctx)
}

// stopCharonIfIdle stops vpncell-charon.service when no IKEv2 profile uses
// it. Callers hold b.mu.
func (b *Backend) stopCharonIfIdle(ctx context.Context) {
	if len(b.active) > 0 || !CharonActive(ctx) {
		return
	}
	// Another profile's connection that this daemon does not know about
	// (adopted by an earlier daemon) keeps charon running.
	if sess, err := viciSession(); err == nil {
		defer sess.Close()
		cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		if names, err := loadedConns(cctx, sess); err == nil {
			for _, k := range names {
				if strings.HasPrefix(k, "vpncell-") {
					return
				}
			}
		}
	}
	sctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	StopCharon(sctx)
	b.Log.Info("ikev2: no IKEv2 profile is up; stopped " + brand.CharonUnit)
}

// Adopt implements backend.Backend: charon runs, knows the profile's
// IKE_SA, and the interface is in the namespace. The profile then counts
// as using charon again.
func (b *Backend) Adopt(ctx context.Context, p *profile.Profile, ifname string) (bool, error) {
	if !CharonActive(ctx) {
		return false, nil
	}
	sess, err := viciSession()
	if err != nil {
		return false, nil
	}
	defer sess.Close()
	if profile.IKEPasswordAuth(p.IKEv2.Auth) {
		// A daemon that died during a login left the password in charon.
		// It belongs there only while initiate watches the gateway.
		unloadSecret(ctx, sess, p.Name)
	}
	sas, err := ListSAs(ctx, sess, ConnName(p.Name))
	if err != nil || len(sas) == 0 {
		return false, nil
	}
	if !linkInNS(p.Name, ifname) {
		return false, nil
	}
	if ifid, err := IfID(ifname); err != nil || kernelLost(current(sas), ifid) {
		return false, nil
	}
	b.mu.Lock()
	b.active[p.Name] = true
	if c, err := ReadCredentials(p); err == nil {
		b.logins[p.Name] = loginOf(p, c)
	}
	b.mu.Unlock()
	return true, nil
}

func linkInNS(name, ifname string) bool {
	found := false
	netns.Do(name, func() error {
		_, err := netlink.LinkByName(ifname)
		found = err == nil
		return nil
	})
	return found
}

// inspectLink fills in addresses and byte counts from the interface in the
// profile namespace and reports whether it is there.
func inspectLink(name, ifname string, st *backend.Status) bool {
	found := false
	netns.Do(name, func() error {
		l, err := netlink.LinkByName(ifname)
		if err != nil {
			return nil
		}
		found = true
		addrs, _ := netlink.AddrList(l, netlink.FAMILY_ALL)
		for _, a := range addrs {
			if a.Scope != 0 {
				continue
			}
			if ap, ok := netip.AddrFromSlice(a.IP); ok {
				ones, _ := a.Mask.Size()
				st.Addresses = append(st.Addresses, netip.PrefixFrom(ap.Unmap(), ones))
			}
		}
		return nil
	})
	return found
}

// Status implements backend.Backend (DESIGN.md §4.6.6): the state comes
// from vici's list-sas and the interface. "up" means an ESTABLISHED
// IKE_SA, an INSTALLED CHILD_SA and an interface the hook has configured.
// Present is false (the daemon brings the profile up again, with backoff)
// when charon is not running, or knows no IKE_SA of the profile, or the
// interface is gone.
func (b *Backend) Status(ctx context.Context, p *profile.Profile, ifname string) (backend.Status, error) {
	st := backend.Status{LogHint: logHint()}
	link := inspectLink(p.Name, ifname, &st)
	setReason := func(r, text string) {
		t := reasonTexts[r]
		st.Reason, st.ReasonText, st.Hint = r, t[0], t[1]
		if r == ReasonAuthFailure {
			st.Hint = authHints[p.IKEv2.Auth]
		}
		if text != "" {
			st.ReasonText = text
		}
	}
	if f, ok := b.lastFailure(p.Name); ok {
		setReason(f.reason, f.text)
		st.ReasonAt = f.at
		if f.refused {
			if f.reason == ReasonAuthFailure {
				st.Hint = refusedHint
			}
			st.State, st.Present, st.Terminal = "failed: "+f.text, true, true
			return st, nil
		}
	}
	st.State = backend.StateConnecting
	if !CharonActive(ctx) {
		// After a failed typed login charon may well be stopped: nothing
		// runs until the next login, and why it failed is the news.
		if st.Reason == "" || !p.IKEv2.Interactive() {
			setReason(ReasonCharon, "")
		}
		return st, nil
	}
	sess, err := viciSession()
	if err != nil {
		setReason(ReasonCharon, "")
		return st, nil
	}
	defer sess.Close()
	sctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	sas, err := ListSAs(sctx, sess, ConnName(p.Name))
	if err != nil || len(sas) == 0 || !link {
		return st, nil
	}
	sa := current(sas)
	if ifid, err := IfID(ifname); err == nil && kernelLost(sa, ifid) {
		b.Log.Warn("ikev2: the kernel's IPsec entries of the tunnel are gone (another IPsec program flushed them?)", "profile", p.Name)
		return st, nil // not present: brought up again
	}
	st.Present = true
	if a, err := netip.ParseAddr(sa.RemoteHost); err == nil && sa.RemotePort > 0 {
		st.Endpoints = []netip.AddrPort{netip.AddrPortFrom(a.Unmap(), uint16(sa.RemotePort))}
	}
	for _, c := range sa.Children {
		st.RxBytes += c.BytesIn
		st.TxBytes += c.BytesOut
	}
	if !sa.IsEstablished() {
		return st, nil
	}
	child, ok := sa.Installed()
	if !ok {
		return st, nil
	}
	b.clearFailure(p.Name)
	st.Reason, st.ReasonText, st.Hint, st.ReasonAt = "", "", "", time.Time{}
	st.ConnectedAt = since(sa.Established)
	// What the tunnel carries: the traffic selectors the gateway agreed
	// to (advisory; vpncell sends the profile's routes into the interface
	// and the policy drops what does not match).
	st.RoutesSource = "pushed"
	st.Routes, st.RedirectGateway = carried(child.RemoteTS, sa.LocalVIPs)
	if pu, ok := pushedFile(p.Name); ok {
		for _, d := range pu.DNS {
			if a, err := netip.ParseAddr(d); err == nil {
				st.PushedDNS = append(st.PushedDNS, a)
			}
		}
		st.PushedSearch = pu.Search
	}
	// Configured by the hook: every virtual IP is on the interface.
	on := map[netip.Addr]bool{}
	for _, a := range st.Addresses {
		on[a.Addr()] = true
	}
	configured := len(sa.LocalVIPs) > 0
	for _, v := range sa.LocalVIPs {
		configured = configured && on[v]
	}
	if configured {
		st.State = backend.StateUp
	}
	return st, nil
}

// carried returns the selectors the tunnel can carry, those of a family
// that has a virtual IP (a gateway may agree to ::/0 and assign no IPv6
// address), and whether they are a full tunnel.
func carried(ts []netip.Prefix, vips []netip.Addr) (routes []netip.Prefix, full bool) {
	has4, has6 := false, false
	for _, v := range vips {
		has4, has6 = has4 || v.Is4(), has6 || v.Is6()
	}
	for _, r := range ts {
		if r.Addr().Is4() && !has4 || r.Addr().Is6() && !has6 {
			continue
		}
		routes = append(routes, r)
		// With an IPv4 address, "full" is about IPv4, as for OpenVPN.
		full = full || r.Bits() == 0 && (r.Addr().Is4() || !has4)
	}
	return routes, full
}
