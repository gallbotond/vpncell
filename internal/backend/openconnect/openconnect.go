// Package openconnect implements the OpenConnect backend (DESIGN.md §4.5):
// `vpncelld oc-exec <profile>` runs as the systemd unit
// vpncell-openconnect@<profile> in the host namespace, logs in, and starts
// openconnect with the cookie on stdin; openconnect runs `vpncelld oc-hook
// <profile>` as its script, which moves the tun into the profile namespace
// and configures it there.
package openconnect

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"strings"
	"syscall"
	"time"

	sdbus "github.com/coreos/go-systemd/v22/dbus"
	"github.com/gallbotond/vpncell/internal/backend"
	"github.com/gallbotond/vpncell/internal/backend/openvpn"
	"github.com/gallbotond/vpncell/internal/brand"
	"github.com/gallbotond/vpncell/internal/netns"
	"github.com/gallbotond/vpncell/internal/profile"
	"github.com/vishvananda/netlink"
)

type Backend struct {
	Log *slog.Logger
}

func New(log *slog.Logger) *Backend { return &Backend{Log: log} }

func (b *Backend) IfPrefix() string { return brand.OcIfPrefix }

func systemd() (*sdbus.Conn, error) {
	return sdbus.NewSystemConnectionContext(context.Background())
}

// Up implements backend.Backend: start the unit and wait (bounded) for the
// hook to report a connection (DESIGN.md §4.5.7).
func (b *Backend) Up(ctx context.Context, p *profile.Profile, ifname string) error {
	if !Installed() {
		return ErrNotInstalled
	}
	os.Remove(PushedPath(p.Name))
	RemoveState(p.Name)
	c, err := systemd()
	if err != nil {
		return fmt.Errorf("systemd: %w", err)
	}
	defer c.Close()
	unit := UnitName(p.Name)
	c.ResetFailedUnitContext(ctx, unit)
	ch := make(chan string, 1)
	if _, err := c.RestartUnitContext(ctx, unit, "replace", ch); err != nil {
		return fmt.Errorf("start %s: %w", unit, err)
	}
	select {
	case r := <-ch:
		if r != "done" {
			return fmt.Errorf("start %s: %s (see journalctl -u %s)", unit, r, unit)
		}
	case <-ctx.Done():
		return ctx.Err()
	}
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) && ctx.Err() == nil {
		st, _ := b.Status(ctx, p, ifname)
		if st.State == backend.StateUp || st.Terminal {
			return nil
		}
		time.Sleep(250 * time.Millisecond)
	}
	return nil
}

// Down implements backend.Backend: stopping the unit sends SIGTERM, which
// logs the session off at the gateway (DESIGN.md §4.5.7).
func (b *Backend) Down(ctx context.Context, p *profile.Profile, ifname string) error {
	if c, err := systemd(); err == nil {
		ch := make(chan string, 1)
		if _, err := c.StopUnitContext(ctx, UnitName(p.Name), "replace", ch); err == nil {
			select {
			case <-ch:
			case <-time.After(20 * time.Second):
			}
		}
		c.ResetFailedUnitContext(ctx, UnitName(p.Name))
		c.Close()
	}
	// The tun goes away with openconnect; remove a leftover anyway.
	if l, err := netlink.LinkByName(ifname); err == nil {
		netlink.LinkDel(l)
	}
	if netns.Exists(p.Name) {
		netns.Do(p.Name, func() error {
			if l, err := netlink.LinkByName(ifname); err == nil {
				return netlink.LinkDel(l)
			}
			return nil
		})
	}
	RemoveState(p.Name)
	os.Remove(PushedPath(p.Name))
	return nil
}

// unitInfo is what Status needs from systemd.
type unitInfo struct {
	active, sub string
	exitCode    int32  // ExecMainCode: 1 exited, 2 killed, 3 dumped
	exitStatus  int32  // ExecMainStatus
	restarts    uint32 // NRestarts
}

func getUnit(ctx context.Context, p string) (unitInfo, error) {
	c, err := systemd()
	if err != nil {
		return unitInfo{}, err
	}
	defer c.Close()
	var u unitInfo
	props, err := c.GetUnitPropertiesContext(ctx, UnitName(p))
	if err != nil {
		return u, err
	}
	u.active, _ = props["ActiveState"].(string)
	u.sub, _ = props["SubState"].(string)
	sp, err := c.GetUnitTypePropertiesContext(ctx, UnitName(p), "Service")
	if err == nil {
		u.exitCode, _ = sp["ExecMainCode"].(int32)
		u.exitStatus, _ = sp["ExecMainStatus"].(int32)
		u.restarts, _ = sp["NRestarts"].(uint32)
	}
	return u, nil
}

// UnitRunning reports whether the profile's unit is active, starting,
// stopping or waiting to restart.
func UnitRunning(ctx context.Context, p string) (bool, error) {
	u, err := getUnit(ctx, p)
	if err != nil {
		return false, err
	}
	return running(u.active), nil
}

func running(active string) bool {
	switch active {
	case "active", "activating", "deactivating", "reloading":
		return true
	}
	return false
}

// Adopt implements backend.Backend. An active unit is adopted (the tunnel
// keeps running across daemon restarts), unless the hook reported a
// connection and the tun is gone (deleted): then the unit is started again.
// A unit that stopped with a failure that is not retried (a hook failure,
// exit 2–5) is adopted too, so that the profile keeps showing the failure
// instead of being started again: a retry could send a refused password
// again (DESIGN.md §4.5.3). If systemd cannot be asked, the profile is
// adopted as well (never started again blindly); the supervisor looks
// again on its next round.
func (b *Backend) Adopt(ctx context.Context, p *profile.Profile, ifname string) (bool, error) {
	u, err := getUnit(ctx, p.Name)
	if err != nil {
		b.Log.Warn("openconnect adopt: unit state unknown; adopting", "profile", p.Name, "err", err)
		return true, nil
	}
	st := b.status(u, p, ifname)
	if running(u.active) {
		return st.Present, nil
	}
	return st.Terminal, nil
}

// Status implements backend.Backend (DESIGN.md §4.5.5).
func (b *Backend) Status(ctx context.Context, p *profile.Profile, ifname string) (backend.Status, error) {
	u, err := getUnit(ctx, p.Name)
	if err != nil {
		// Unknown: never a reason to start the unit again.
		st := backend.Status{State: backend.StateConnecting, Present: true, LogHint: logHint(p.Name)}
		if s, _ := ReadState(p.Name); s.Phase == PhaseFailed {
			st.Terminal = true
		}
		return st, nil
	}
	return b.status(u, p, ifname), nil
}

func logHint(p string) string { return "journalctl -u " + UnitName(p) }

// exitReasons: the reason for an exit code 2–5 when oc-exec could not
// record one (DESIGN.md §4.5.6).
var exitReasons = map[int32]string{
	ExitLoginNeeded: ReasonLoginNeeded,
	ExitLogin:       ReasonLoginFailed,
	ExitServerCert:  ReasonServerCert,
	ExitProfile:     ReasonProfile,
}

// reasonTexts: a line for people and what to check, per reason.
var reasonTexts = map[string][2]string{
	ReasonServerCert:     {"the gateway's certificate matches none of the profile's pins", "if the gateway got a new key, import the profile again with its new pin; otherwise someone may be impersonating the gateway. Not retried"},
	ReasonAuthFailure:    {"the gateway refused the user name or password", "check the login; vpncell does not retry a refused login, so the account is not locked. Fix it, then run vpncell up"},
	ReasonLoginFailed:    {"the gateway refused the login or asked for something vpncell did not expect (a second factor, a password change, a message)", "see the log. Not retried"},
	ReasonLoginNeeded:    {"a login is needed (none held, or the gateway refused or ended it)", "log in with: vpncell login <profile>"},
	ReasonCookieRejected: {"the gateway refused the session it had just granted", "see the log. Not retried"},
	ReasonUnreachable:    {"the gateway could not be reached", "check the network and the gateway's address; vpncell keeps trying"},
	ReasonLost:           {"the connection to the gateway was lost", "vpncell keeps trying"},
	ReasonServerEnded:    {"the gateway ended the session", "vpncell logs in again"},
	ReasonExpired:        {"the login expired", "vpncell logs in again"},
	ReasonProfile:        {"the profile cannot be used (or openconnect is missing)", "see the log; run vpncell up after fixing it"},
}

func (b *Backend) status(u unitInfo, p *profile.Profile, ifname string) backend.Status {
	st := backend.Status{LogHint: logHint(p.Name)}
	s, _ := ReadState(p.Name)
	tun := b.inspectTun(p.Name, ifname, &st)
	setReason := func(r string) {
		t := reasonTexts[r]
		st.Reason, st.ReasonText, st.Hint = r, t[0], t[1]
		if r == ReasonUnreachable && p.OpenConnect.Cert != "" {
			// A gateway that refuses the client certificate ends the TLS
			// handshake, which looks like a dropped connection.
			st.ReasonText = "the gateway could not be reached, or it refused the client certificate"
			st.Hint = "check the network, the gateway's address and the client certificate (valid, from a CA the gateway trusts); vpncell keeps trying, and sends no password while TLS fails"
		}
		if s.At != 0 {
			st.ReasonAt = time.Unix(s.At, 0)
		}
	}
	switch {
	case s.Phase == PhaseFailed && (s.Reason == ReasonHook || s.Reason == ""):
		// A hook failure, whether the unit is still stopping or not.
		st.State, st.Present, st.Terminal = "failed: "+s.Error, true, true
		st.Reason, st.ReasonText, st.Hint = ReasonHook, s.Error, "a hook failure is not retried; run vpncell down, then vpncell up"
		if s.At != 0 {
			st.ReasonAt = time.Unix(s.At, 0)
		}
	case s.Phase == PhaseFailed && s.Reason == ReasonLoginNeeded:
		// Exit 2: no cookie, or the gateway refused it (DESIGN.md §4.5.5).
		st.State, st.Present, st.Terminal = backend.StateLoginNeeded, true, true
		setReason(ReasonLoginNeeded)
	case s.Phase == PhaseFailed:
		// oc-exec ended with a failure that is not retried (exit 2–5).
		// This holds even if systemd's failed state was cleared.
		st.State, st.Present, st.Terminal = "failed: "+s.Reason, true, true
		setReason(s.Reason)
	case running(u.active):
		st.Present = true
		switch {
		case s.Phase == PhaseConnected && tun:
			st.State = backend.StateUp
			st.ConnectedAt = time.Unix(s.ConnectedAt, 0)
		case s.Phase == PhaseConnected && u.active == "active" && u.sub == "running":
			// Connected, but the tun is gone: report it, so the supervisor
			// restarts the unit (fail closed meanwhile: no tun, no route).
			st.State, st.Present = backend.StateConnecting, false
		default:
			// Starting, reconnecting, or waiting to retry after exit 1
			// (SubState auto-restart): say why it is retrying.
			st.State = backend.StateConnecting
			if s.Phase == PhaseDisconnected && s.Reason != "" {
				setReason(s.Reason)
			}
			st.Retries = int(u.restarts)
		}
	case u.active == "failed" && u.exitCode == 1 && u.exitStatus == ExitLoginNeeded:
		st.State, st.Present, st.Terminal = backend.StateLoginNeeded, true, true
		setReason(ReasonLoginNeeded)
	case u.active == "failed" && u.exitCode == 1 && exitReasons[u.exitStatus] != "":
		r := exitReasons[u.exitStatus]
		st.State, st.Present, st.Terminal = "failed: "+r, true, true
		setReason(r)
	case u.active == "failed":
		st.State, st.Present, st.Terminal = "failed: openconnect unit failed (see "+logHint(p.Name)+")", true, true
	default:
		st.State = backend.StateDown
	}
	if s.LoginExpires != 0 && (s.Phase == PhaseConnected || s.Phase == PhaseReconnecting) {
		st.LoginExpires = time.Unix(s.LoginExpires, 0)
	}
	if data, err := os.ReadFile(PushedPath(p.Name)); err == nil && tun {
		var pu openvpn.Pushed
		if json.Unmarshal(data, &pu) == nil {
			pushedStatus(&st, pu)
		}
	}
	return st
}

// pushedStatus fills in what the hook recorded: pushed DNS and search
// domains, and the gateway's split routes (DESIGN.md §4.5.4; advisory,
// like OpenVPN's pushed routes: vpncell routes the profile's own routes
// into the tunnel).
func pushedStatus(st *backend.Status, pu openvpn.Pushed) {
	for _, d := range pu.DNS {
		if a, err := netip.ParseAddr(d); err == nil {
			st.PushedDNS = append(st.PushedDNS, a)
		}
	}
	st.PushedSearch = pu.Search
	st.SplitDNS = pu.SplitDNS
	if !pu.RoutesKnown {
		return
	}
	st.RoutesSource = "pushed"
	var has4, has6 bool
	for _, a := range pu.Addresses {
		if pf, err := netip.ParsePrefix(a); err == nil {
			st.Routes = append(st.Routes, pf.Masked())
			has4, has6 = has4 || pf.Addr().Is4(), has6 || pf.Addr().Is6()
		}
	}
	// Split include routes: only those of a family the tunnel has an
	// address for (vpncell installs no IPv6 route without an IPv6
	// address, and nothing at all for a family without one).
	for _, r := range pu.Routes {
		pf, err := netip.ParsePrefix(r)
		if err != nil || (pf.Addr().Is6() && !has6) || (pf.Addr().Is4() && !has4) {
			continue
		}
		st.Routes = append(st.Routes, pf)
	}
	// A family the gateway tunnels in full counts as its default route.
	if pu.RedirectGateway && has4 {
		st.Routes = append(st.Routes, netip.MustParsePrefix("0.0.0.0/0"))
	}
	if pu.RedirectGateway6 && has6 {
		st.Routes = append(st.Routes, netip.MustParsePrefix("::/0"))
	}
	// "Full tunnel" only if every family the tunnel has is full.
	st.RedirectGateway = (!has4 || pu.RedirectGateway) && (!has6 || pu.RedirectGateway6)
	for _, r := range pu.Excluded {
		if pf, err := netip.ParsePrefix(r); err == nil {
			st.ExcludedRoutes = append(st.ExcludedRoutes, pf)
		}
	}
}

// inspectTun fills in addresses and byte counts from the tun in the
// profile namespace and reports whether it is there.
func (b *Backend) inspectTun(name, ifname string, st *backend.Status) bool {
	found := false
	netns.Do(name, func() error {
		l, err := netlink.LinkByName(ifname)
		if err != nil {
			return nil
		}
		found = true
		if s := l.Attrs().Statistics; s != nil {
			st.RxBytes, st.TxBytes = s.RxBytes, s.TxBytes
		}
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

// OnHostNetworkChange implements backend.Backend: after a host network
// change or resume, a connected openconnect reconnects at once (SIGUSR2
// to the unit's main process, oc-exec, which forwards it; DESIGN.md
// §4.5.7). Only while the hook reports "connected" (the rule of §12 item
// 37): one that is still connecting or reconnecting is left alone.
func (b *Backend) OnHostNetworkChange(ctx context.Context, p *profile.Profile, ifname string) {
	if s, ok := ReadState(p.Name); !ok || s.Phase != PhaseConnected {
		b.Log.Debug("openconnect not connected; no reconnect signal", "profile", p.Name)
		return
	}
	if err := killMain(ctx, UnitName(p.Name), syscall.SIGUSR2); err != nil {
		b.Log.Debug("openconnect reconnect signal", "profile", p.Name, "err", err)
		return
	}
	b.Log.Info("openconnect: reconnect after a host network change", "profile", p.Name)
}

// killMain signals the main process of a unit (a variable so that tests
// can replace it). systemd answers an error for a unit without a main
// process, for example one waiting to restart.
var killMain = func(ctx context.Context, unit string, sig syscall.Signal) error {
	c, err := systemd()
	if err != nil {
		return err
	}
	defer c.Close()
	return c.KillUnitWithTarget(ctx, unit, sdbus.Main, int32(sig))
}

// CleanupUnits stops vpncell-openconnect@ units left from before a crash or
// reboot (first daemon start since boot, and package removal).
func CleanupUnits(log *slog.Logger) {
	c, err := systemd()
	if err != nil {
		return
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	units, err := c.ListUnitsByPatternsContext(ctx, nil, []string{brand.OpenConnectUnit + "*.service"})
	if err != nil {
		return
	}
	for _, u := range units {
		if u.ActiveState == "inactive" {
			continue
		}
		log.Info("stopping leftover OpenConnect unit", "unit", u.Name)
		StopUnit(ctx, c, u.Name)
	}
}

// StopUnit stops a unit and waits for the job.
func StopUnit(ctx context.Context, c *sdbus.Conn, unit string) {
	ch := make(chan string, 1)
	if _, err := c.StopUnitContext(ctx, unit, "replace", ch); err == nil {
		select {
		case <-ch:
		case <-ctx.Done():
		}
	}
	c.ResetFailedUnitContext(ctx, unit)
}

// StopProfileUnit stops a profile's unit (a profile that no longer exists,
// DESIGN.md issue #17 handling in the daemon).
func StopProfileUnit(ctx context.Context, name string) {
	if c, err := systemd(); err == nil {
		StopUnit(ctx, c, UnitName(name))
		c.Close()
	}
	RemoveState(name)
	os.Remove(PushedPath(name))
}

// IsUnit reports whether unit is an OpenConnect unit name.
func IsUnit(unit string) bool { return strings.HasPrefix(unit, brand.OpenConnectUnit) }
