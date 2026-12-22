// Package ikev2 implements the IKEv2 backend (DESIGN.md §4.6): one
// strongSwan charon for all profiles (vpncell-charon.service), driven over
// vici; one XFRM interface per profile, created in the host namespace and
// moved into the profile namespace before any SA exists; charon's updown
// script is `vpncelld ik-hook <profile>`, which configures the interface in
// the namespace.
package ikev2

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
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
	ReasonAuthFailure = "auth-failure"
	ReasonProposal    = "no-proposal"
	ReasonCharon      = "charon"
	ReasonHook        = "hook"
	ReasonFailed      = "failed"
)

// reasonTexts: a line for people and what to check, per reason.
var reasonTexts = map[string][2]string{
	ReasonUnreachable: {"the gateway did not answer", "check the network and the gateway's address; vpncell keeps trying"},
	ReasonAuthFailure: {"the gateway or the client certificate was refused", "check that the CA file is the gateway certificate's CA, that remote_id and local_id are the identities the gateway uses, and that the client certificate is valid and from a CA the gateway trusts; vpncell keeps trying"},
	ReasonProposal:    {"the gateway accepts none of the proposed algorithms", "set ike_proposals and esp_proposals to what the gateway uses; vpncell keeps trying"},
	ReasonCharon:      {"vpncell's charon is not running", "see journalctl -u " + brand.CharonUnit + "; vpncell starts it again"},
	ReasonHook:        {"the gateway's configuration could not be applied", "see journalctl -u " + brand.CharonUnit + " (ik-hook); vpncell keeps trying"},
	ReasonFailed:      {"the connection could not be established", "see the log; vpncell keeps trying"},
}

// failure is the last failed attempt of a profile (memory only).
type failure struct {
	reason string
	text   string
	at     time.Time
}

// Backend implements backend.Backend.
type Backend struct {
	Log *slog.Logger
	// Hook is the path of vpncelld (charon runs it as the updown script).
	Hook string

	// mu serializes starting and stopping charon with the set of profiles
	// that use it.
	mu     sync.Mutex
	active map[string]bool

	failMu sync.Mutex
	fails  map[string]failure
}

// New returns the backend; hook is the vpncelld path for the updown
// script.
func New(log *slog.Logger, hook string) *Backend {
	return &Backend{Log: log, Hook: hook, active: map[string]bool{}, fails: map[string]failure{}}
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

// Up implements backend.Backend (DESIGN.md §4.6.6): start charon if
// needed, delete stale XFRM entries with the profile's if_id, create and
// move the XFRM interface, load the credentials and the connection,
// initiate, wait (bounded) for the hook to configure the interface.
func (b *Backend) Up(ctx context.Context, p *profile.Profile, ifname string) error {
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
	b.clearFailure(p.Name)
	b.mu.Lock()
	started, err := EnsureCharon(ctx)
	if err == nil {
		b.active[p.Name] = true
		if started {
			// A charon that was not running knows no SAs: whatever
			// vpncell's range still has in the kernel is left from one
			// that died. Under the lock, so that no other profile's Up
			// installs SAs before this wipe is done.
			CleanupXFRM(b.Log, 0)
		}
	}
	b.mu.Unlock()
	if err != nil {
		b.setFailure(p.Name, ReasonCharon, err.Error())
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
	// Credentials: the key and the connection (certificate inline, the CA
	// pinned for this connection only).
	kout, err := viciCall(ctx, sess, "load-key", msg("type", "any", "data", creds.Key))
	if err != nil {
		return fmt.Errorf("load the private key into charon: %w", err)
	}
	if id, ok := kout.Get("id").(string); ok && id != "" {
		os.MkdirAll(brand.ProfileRunDir(p.Name), 0o755)
		os.WriteFile(KeyIDPath(p.Name), []byte(id+"\n"), 0o600)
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
	if err := b.initiate(ctx, sess, p.Name); err != nil {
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

// initiate runs vici's initiate and keeps charon's log lines for a failure
// reason.
func (b *Backend) initiate(ctx context.Context, sess *vici.Session, name string) error {
	conn := ConnName(name)
	ictx, cancel := context.WithTimeout(ctx, 40*time.Second)
	defer cancel()
	var lines []string
	var ierr error
	for m, err := range sess.CallStreaming(ictx, "initiate", "control-log", msg(
		"child", conn, "ike", conn, "timeout", "30000", "loglevel", "1")) {
		if err != nil {
			ierr = err
			break
		}
		if t, ok := m.Get("msg").(string); ok && len(lines) < 200 {
			lines = append(lines, t)
		}
	}
	if ierr == nil {
		return nil
	}
	reason, text := classify(ierr.Error(), lines)
	b.setFailure(name, reason, text)
	return fmt.Errorf("%s", text)
}

// classify picks a reason code and a one-line text from a failed
// initiate: charon's error and its log lines (DESIGN.md §4.6.6; IK3 adds
// finer reasons).
func classify(errText string, lines []string) (reason, text string) {
	all := strings.ToLower(errText + "\n" + strings.Join(lines, "\n"))
	switch {
	case strings.Contains(all, "no_proposal_chosen") || strings.Contains(all, "no proposal chosen"):
		reason = ReasonProposal
	case strings.Contains(all, "auth_failed") || strings.Contains(all, "no trusted") ||
		strings.Contains(all, "constraint check failed") || strings.Contains(all, "no issuer certificate") ||
		strings.Contains(all, "authentication failed") || strings.Contains(all, "no private key found") ||
		strings.Contains(all, "ike_sa_init response") && strings.Contains(all, "unauthorized"):
		reason = ReasonAuthFailure
	case strings.Contains(all, "giving up after") || strings.Contains(all, "retransmit") ||
		strings.Contains(all, "not finished after") || strings.Contains(all, "timed out") ||
		strings.Contains(all, "unreachable") || strings.Contains(all, "no route"):
		reason = ReasonUnreachable
	default:
		reason = ReasonFailed
	}
	t := reasonTexts[reason][0]
	if l := cleanLine(failureLine(lines)); l != "" {
		t += " (charon: " + l + ")"
	} else if e := cleanLine(errText); e != "" {
		t += " (" + e + ")"
	}
	return reason, t
}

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
	if id, err := os.ReadFile(KeyIDPath(name)); err == nil {
		// Two profiles may use the same key file, and charon names a key
		// by a hash of it: unload it only when no other vpncell
		// connection is loaded (the last one out unloads it).
		if k := strings.TrimSpace(string(id)); k != "" && !otherVpncellConn(tctx, sess, conn) {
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
	if CharonActive(ctx) {
		if sess, err := viciSession(); err == nil {
			b.dropConn(ctx, sess, name)
			sess.Close()
		}
	}
	b.clearFailure(name)
	os.Remove(PushedPath(name))
	os.Remove(HookStatePath(name))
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
	sas, err := ListSAs(ctx, sess, ConnName(p.Name))
	if err != nil || len(sas) == 0 {
		return false, nil
	}
	if !linkInNS(p.Name, ifname) {
		return false, nil
	}
	b.mu.Lock()
	b.active[p.Name] = true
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
		if text != "" {
			st.ReasonText = text
		}
	}
	if f, ok := b.lastFailure(p.Name); ok {
		setReason(f.reason, f.text)
		st.ReasonAt = f.at
	}
	st.State = backend.StateConnecting
	if !CharonActive(ctx) {
		setReason(ReasonCharon, "")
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
	sa := sas[0]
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
	st.Routes = child.RemoteTS
	for _, r := range child.RemoteTS {
		if r.Bits() == 0 && r.Addr().Is4() {
			st.RedirectGateway = true
		}
	}
	if pu, ok := pushedFile(p.Name); ok {
		for _, d := range pu.DNS {
			if a, err := netip.ParseAddr(d); err == nil {
				st.PushedDNS = append(st.PushedDNS, a)
			}
		}
		st.PushedSearch = pu.Search
	}
	// Configured by the hook: the virtual IP is on the interface.
	for _, a := range st.Addresses {
		for _, v := range sa.LocalVIPs {
			if a.Addr() == v {
				st.State = backend.StateUp
			}
		}
	}
	return st, nil
}

// OnHostNetworkChange implements backend.Backend. MOBIKE moves the IKE_SA
// to a new address by itself (on by default); a gateway without MOBIKE and
// the other cases are IK4's (DESIGN.md §4.6.9).
func (b *Backend) OnHostNetworkChange(ctx context.Context, p *profile.Profile, ifname string) {
	b.Log.Debug("ikev2: host network changed; MOBIKE handles it", "profile", p.Name)
}
