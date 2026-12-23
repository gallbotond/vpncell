package daemon

import (
	"context"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/gallbotond/vpncell/internal/backend"
	"github.com/gallbotond/vpncell/internal/brand"
	"github.com/gallbotond/vpncell/internal/control"
	"github.com/gallbotond/vpncell/internal/dnsfiles"
	"github.com/gallbotond/vpncell/internal/firewall"
	"github.com/gallbotond/vpncell/internal/netns"
	"github.com/gallbotond/vpncell/internal/platform"
	"github.com/gallbotond/vpncell/internal/profile"
	"github.com/gallbotond/vpncell/internal/reach"
	"github.com/vishvananda/netlink"
)

const factoryWorkers = 4

func (d *Daemon) setState(name string, rt *rtProfile, state, errMsg string) {
	rt.mu.Lock()
	changed := rt.state != state
	rt.state = state
	rt.lastErr = errMsg
	rt.mu.Unlock()
	if changed {
		d.log.Info("profile state", "profile", name, "state", state)
		d.events.publish(control.Event{Kind: "profile_changed", Profile: name, State: state})
	}
}

// up brings a profile up (idempotent).
func (d *Daemon) up(p *profile.Profile, rt *rtProfile) error {
	rt.op.Lock()
	defer rt.op.Unlock()
	return d.upLocked(p, rt)
}

func (d *Daemon) upLocked(p *profile.Profile, rt *rtProfile) error {
	if rt.removed {
		return fmt.Errorf("profile %q was removed", p.Name)
	}
	b := d.backends[p.Backend]
	if b == nil {
		return fmt.Errorf("backend %q is not available", p.Backend)
	}
	ifn, err := d.ifname(p)
	if err != nil {
		return err
	}
	rt.ifname = ifn
	setDesired(p.Name, true)
	if s := rt.getState(); s == backend.StateUp || s == backend.StateConnecting {
		if ok, _ := b.Adopt(d.ctx, p, ifn); ok {
			// An interactive profile whose unit already ended (the state
			// has not caught up yet) must start again with a login that
			// was just given: adopting would throw it away.
			if st, _ := b.Status(d.ctx, p, ifn); !(needsLogin(p) && st.Terminal) {
				return nil
			}
		}
	}
	if needsLogin(p) && !d.logins.usable(p.Name) {
		// No cookie, or no typed password (§4.6.7): login-needed without
		// starting the unit (§4.5.7). A unit that still runs (adopted after
		// a daemon restart) keeps its own cookie and was handled above.
		return d.upNeedsLogin(p, rt, ifn)
	}
	if err := d.wslModuleError(p); err != nil {
		d.setState(p.Name, rt, "failed: "+err.Error(), err.Error())
		return err
	}
	d.setState(p.Name, rt, backend.StateConnecting, "")
	if _, err := netns.Create(p.Name); err != nil {
		d.setState(p.Name, rt, "failed: "+err.Error(), err.Error())
		return fmt.Errorf("namespace: %w", err)
	}
	// Firewall before the tunnel exists, so the tunnel is never up without it.
	if err := d.prepareNamespace(p, ifn); err != nil {
		d.setState(p.Name, rt, "failed: "+err.Error(), err.Error())
		return err
	}
	ctx, cancel := context.WithTimeout(d.ctx, 60*time.Second)
	defer cancel()
	err = b.Up(ctx, p, ifn)
	if needsIKELogin(p) {
		d.logins.spend(p.Name, false) // one attempt, whatever came of it
		if err != nil && d.refreshStatus(p, rt).State == backend.StateLoginNeeded {
			d.log.Info("the login did not bring the profile up", "profile", p.Name, "err", err)
			return errLoginNeeded(p.Name)
		}
	}
	if err != nil {
		d.setState(p.Name, rt, "failed: "+err.Error(), err.Error())
		rt.mu.Lock()
		rt.retryAt = time.Now().Add(nextBackoff(rt))
		rt.mu.Unlock()
		return fmt.Errorf("tunnel: %w", err)
	}
	if err := d.startRuntime(p, rt); err != nil {
		d.setState(p.Name, rt, "failed: "+err.Error(), err.Error())
		return err
	}
	rt.mu.Lock()
	rt.upSince = time.Now()
	rt.backoff = 0
	rt.mu.Unlock()
	d.refreshStatus(p, rt)
	for _, e := range d.exts {
		e.profileUp(p, rt)
	}
	return nil
}

func nextBackoff(rt *rtProfile) time.Duration {
	if rt.backoff == 0 {
		rt.backoff = 2 * time.Second
	} else {
		rt.backoff *= 2
	}
	if rt.backoff > 2*time.Minute {
		rt.backoff = 2 * time.Minute
	}
	return rt.backoff
}

// prepareNamespace installs nftables and writes the resolver files.
func (d *Daemon) prepareNamespace(p *profile.Profile, ifn string) error {
	// Unprivileged ping in the profile (issue #10). Runs on every up and on
	// adoption, so namespaces made by older versions get it too.
	if err := setPingGroupRange(p.Name); err != nil {
		d.log.Warn("ping_group_range", "profile", p.Name, "err", err)
	}
	if p.NftablesEnabled() {
		if err := firewall.Install(p.Name, ifn); err != nil {
			return fmt.Errorf("nftables: %w", err)
		}
	} else {
		d.log.Warn("nftables layer disabled for profile (test setting)", "profile", p.Name)
		if err := firewall.Remove(p.Name); err != nil {
			return err
		}
	}
	return d.writeDNSFiles(p, nil, nil)
}

// writeDNSFiles writes resolv.conf and nsswitch.conf for the profile.
// pushed servers are appended when the profile uses pushed DNS.
func (d *Daemon) writeDNSFiles(p *profile.Profile, pushed []netip.Addr, pushedSearch []string) error {
	dir := filepath.Join(brand.ProfileRunDir(p.Name), "resolve")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	os.Chmod(brand.ProfileRunDir(p.Name), 0o755)
	servers, search := d.dnsFor(p, pushed, pushedSearch)
	rc := dnsfiles.ResolvConf(p.Name, servers, search)
	for _, n := range []string{"resolv.conf", "stub-resolv.conf"} {
		if err := dnsfiles.WriteAtomic(filepath.Join(dir, n), rc, 0o644); err != nil {
			return err
		}
	}
	ns, err := dnsfiles.NsswitchConf(platform.NsswitchConf)
	if err != nil {
		return err
	}
	return dnsfiles.WriteAtomic(filepath.Join(brand.ProfileRunDir(p.Name), "nsswitch.conf"), ns, 0o644)
}

// dnsFor returns the effective servers and search domains.
func (d *Daemon) dnsFor(p *profile.Profile, pushed []netip.Addr, pushedSearch []string) ([]netip.Addr, []string) {
	servers := append([]netip.Addr{}, p.DNSServers...)
	search := append([]string{}, p.DNS.Search...)
	if p.UsePushedDNS() {
		seen := map[netip.Addr]bool{}
		for _, s := range servers {
			seen[s] = true
		}
		for _, s := range pushed {
			if !seen[s] {
				servers = append(servers, s)
				seen[s] = true
			}
		}
		for _, s := range pushedSearch {
			if profile.ValidDomain(s) {
				search = append(search, s)
			}
		}
	}
	return servers, search
}

// startRuntime starts the per-profile socket factory.
func (d *Daemon) startRuntime(p *profile.Profile, rt *rtProfile) error {
	d.mu.Lock()
	f := rt.factory
	d.mu.Unlock()
	if f != nil {
		if id, err := netns.IDOfPath(brand.NetnsPath(p.Name)); err == nil && id == f.ID() {
			return nil
		}
		f.Close()
	}
	nf, err := netns.NewFactory(p.Name, factoryWorkers)
	if err != nil {
		return fmt.Errorf("socket factory: %w", err)
	}
	d.mu.Lock()
	rt.factory = nf
	d.mu.Unlock()
	return nil
}

// down takes a profile down. Without force or kill it refuses while
// sessions run.
func (d *Daemon) down(p *profile.Profile, rt *rtProfile, force, kill bool) error {
	rt.op.Lock()
	defer rt.op.Unlock()
	return d.downLocked(p, rt, force, kill)
}

func (d *Daemon) downLocked(p *profile.Profile, rt *rtProfile, force, kill bool) error {
	live := d.sessions.list(p.Name)
	if len(live) > 0 && !force && !kill {
		return &control.Error{Code: control.ErrBusy,
			Message:  fmt.Sprintf("profile %q has %d active session(s); use --force to drop their network or --kill to end them", p.Name, len(live)),
			Sessions: live}
	}
	if kill {
		d.sessions.killProfile(d, p.Name)
	}
	setDesired(p.Name, false)
	for _, e := range d.exts {
		e.profileDown(p, rt)
	}
	ifn := rt.ifname
	if ifn == "" {
		ifn, _ = d.ifname(p)
	}
	err := d.backends[p.Backend].Down(d.ctx, p, ifn)
	// `down` ends the session at the gateway; a login a user ran is
	// needed again (§4.5.11 item 2).
	if d.logins.forget(p.Name) {
		d.log.Info("login forgotten", "profile", p.Name)
	}
	d.mu.Lock()
	f := rt.factory
	rt.factory = nil
	d.mu.Unlock()
	if f != nil {
		f.Close()
	}
	rt.mu.Lock()
	rt.status = backend.Status{}
	rt.exitIP = ""
	rt.upSince = time.Time{}
	// The next connection logs its routes and writes its pushed DNS again,
	// even when they are the same as this one's.
	rt.routesKey, rt.pushedKey = "", ""
	rt.mu.Unlock()
	d.maybeDeleteNamespace(p.Name)
	d.setState(p.Name, rt, backend.StateDown, "")
	return err
}

// maybeDeleteNamespace removes a down profile's namespace once no session
// uses it. With sessions alive (down --force), the namespace stays with only
// lo, so a later `up` gives those sessions network again.
func (d *Daemon) maybeDeleteNamespace(name string) {
	if isDesired(name) || !netns.Exists(name) {
		return
	}
	if d.sessions.countLive(name) > 0 {
		return
	}
	if err := netns.Delete(name); err != nil {
		d.log.Warn("delete namespace", "profile", name, "err", err)
	}
	os.RemoveAll(brand.ProfileRunDir(name))
}

// refreshStatus asks the backend for the current state.
func (d *Daemon) refreshStatus(p *profile.Profile, rt *rtProfile) backend.Status {
	ctx, cancel := context.WithTimeout(d.ctx, 10*time.Second)
	defer cancel()
	st, err := d.backends[p.Backend].Status(ctx, p, rt.ifname)
	if err != nil {
		st.State = "failed: " + err.Error()
	}
	rt.mu.Lock()
	rt.status = st
	key := fmt.Sprint(st.PushedDNS, st.PushedSearch)
	changed := p.UsePushedDNS() && key != rt.pushedKey
	if changed {
		rt.pushedKey = key
	}
	routesChanged := rt.noteRoutes(st)
	rt.mu.Unlock()
	loginReason := d.adjustLoginStatus(p, &st)
	if loginReason != "" {
		rt.mu.Lock()
		rt.status = st
		rt.mu.Unlock()
	}
	if routesChanged {
		// What the tunnel carries (issue #15): OpenVPN's pushed routes and
		// redirect-gateway, WireGuard's AllowedIPs.
		var rs []string
		for _, r := range st.Routes {
			rs = append(rs, r.String())
		}
		d.log.Info("tunnel routes", "profile", p.Name, "source", st.RoutesSource, "routes", strings.Join(rs, ","),
			"redirect_gateway", st.RedirectGateway, "reaches", reach.Describe(reach.Intersect(p.RoutesP, st.Routes)))
	}
	if changed {
		// OpenVPN pushed (new) DNS settings: rewrite the resolver files.
		// The hook does this too, so it also works while the daemon is
		// restarting.
		if err := d.writeDNSFiles(p, st.PushedDNS, st.PushedSearch); err != nil {
			d.log.Warn("write DNS files", "profile", p.Name, "err", err)
		}
	}
	if st.State == backend.StateLoginNeeded {
		if loginReason == "" {
			loginReason = "no-login"
		}
		d.setLoginNeeded(p, rt, loginReason)
		return st
	}
	d.setState(p.Name, rt, st.State, "")
	return st
}

// supervise checks every profile periodically: repairs missing tunnels with
// backoff, updates states, garbage-collects namespaces and sessions.
func (d *Daemon) supervise() {
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-d.ctx.Done():
			return
		case <-t.C:
		}
		d.sessions.gc(d)
		d.collectRemoved()
		d.mu.Lock()
		names := profile.Names(d.profiles)
		d.mu.Unlock()
		for _, n := range names {
			p, rt := d.getProfile(n)
			if p == nil {
				continue
			}
			if !isDesired(n) {
				d.maybeDeleteNamespace(n)
				continue
			}
			if !rt.op.TryLock() {
				continue
			}
			st := d.refreshStatus(p, rt)
			if !st.Terminal && (!st.Present || !netns.Exists(n)) {
				rt.mu.Lock()
				due := time.Now().After(rt.retryAt)
				rt.mu.Unlock()
				if due {
					d.log.Warn("tunnel missing; restarting it", "profile", n)
					if err := d.upLocked(p, rt); err != nil {
						d.log.Error("restart failed", "profile", n, "err", err)
					}
				}
			}
			rt.op.Unlock()
		}
	}
}

// watchHostNetwork reacts to host address/route changes and resume from
// suspend by re-resolving endpoints (debounced).
func (d *Daemon) watchHostNetwork() {
	kick := make(chan struct{}, 1)
	notify := func() {
		select {
		case kick <- struct{}{}:
		default:
		}
	}
	go keepSubscribed(d.ctx, d.log, "address", watchAddrs(d.log, notify))
	go keepSubscribed(d.ctx, d.log, "route", watchRoutes(d.log, notify))
	go d.watchSleep(notify)
	if d.wsl.on {
		go watchClockJump(d.ctx, func(jump time.Duration) {
			d.log.Info("wall clock jumped; treating it as a resume (WSL2)", "jump", jump.Round(time.Second))
			notify()
		})
	}
	for {
		select {
		case <-d.ctx.Done():
			return
		case <-kick:
		}
		// Debounce.
		timer := time.NewTimer(2 * time.Second)
	drain:
		for {
			select {
			case <-kick:
			case <-timer.C:
				break drain
			}
		}
		d.log.Info("host network changed; refreshing tunnels")
		d.mu.Lock()
		names := profile.Names(d.profiles)
		d.mu.Unlock()
		for _, n := range names {
			p, rt := d.getProfile(n)
			if p == nil || !isDesired(n) || rt.ifname == "" {
				continue
			}
			d.backends[p.Backend].OnHostNetworkChange(d.ctx, p, rt.ifname)
			// A tunnel that failed while the host was offline does not wait
			// for the end of its backoff.
			rt.mu.Lock()
			rt.retryAt = time.Time{}
			rt.mu.Unlock()
		}
	}
}

// Netlink access of the host network watcher; variables so that tests can
// replace them.
var (
	addrSubscribe = func(ch chan<- netlink.AddrUpdate, done <-chan struct{}, onErr func(error)) error {
		return netlink.AddrSubscribeWithOptions(ch, done, netlink.AddrSubscribeOptions{ErrorCallback: onErr})
	}
	routeSubscribe = func(ch chan<- netlink.RouteUpdate, done <-chan struct{}, onErr func(error)) error {
		return netlink.RouteSubscribeWithOptions(ch, done, netlink.RouteSubscribeOptions{ErrorCallback: onErr})
	}
	addrList = func() ([]netlink.Addr, error) { return netlink.AddrList(nil, netlink.FAMILY_ALL) }
	// watchRetry is the first wait before subscribing again; it doubles
	// up to watchRetryMax while subscriptions keep failing.
	watchRetry    = 2 * time.Second
	watchRetryMax = time.Minute
)

// watchError logs the netlink library's errors for a subscription, except
// the failed receive that follows closing done on purpose (shutdown).
func watchError(log *slog.Logger, what string, done <-chan struct{}) func(error) {
	return func(err error) {
		select {
		case <-done:
		default:
			log.Warn(what+" watch error", "err", err)
		}
	}
}

// isLinkLocal6 reports whether ip is an IPv6 link-local address (fe80::/10).
// A link's own link-local address and fe80::/64 route appear and go with
// every link that comes up or goes away, among them the transient links
// charon's kernel-netlink plugin makes to probe for XFRM interface support
// when vpncell's charon starts. They say nothing about how the host reaches
// a VPN gateway, so they are no host network change: reacting to them
// reconnected the user's other VPN profiles at every IKEv2 start.
func isLinkLocal6(ip net.IP) bool {
	return len(ip) > 0 && ip.To4() == nil && ip.IsLinkLocalUnicast()
}

// hostAddrs lists the host's addresses, without the IPv6 link-local ones
// the watcher ignores.
func hostAddrs() (addrSet, error) {
	addrs, err := addrList()
	if err != nil {
		// Also netlink.ErrDumpInterrupted: the addresses changed while they
		// were read, and the list may lack some.
		return nil, fmt.Errorf("list addresses: %w", err)
	}
	s := addrSet{}
	for _, a := range addrs {
		if a.IPNet != nil && !isLinkLocal6(a.IP) {
			s[addrKey(a.LinkIndex, a.IPNet)] = true
		}
	}
	return s, nil
}

// watchAddrs returns a keepSubscribed function that calls notify when a host
// address appears or goes away. If the addresses cannot be listed it returns
// an error, so that keepSubscribed tries again and then reports a change:
// without the list, the loss of an address would go unnoticed (issue #137).
func watchAddrs(log *slog.Logger, notify func()) func(done <-chan struct{}, resumed bool) error {
	return func(done <-chan struct{}, resumed bool) error {
		before, err := hostAddrs()
		if err != nil {
			return err
		}
		ch := make(chan netlink.AddrUpdate, 64)
		if err := addrSubscribe(ch, done, watchError(log, "address", done)); err != nil {
			return err
		}
		// Seed after subscribing so that no change falls between the two. An
		// address that came in between is in the seed, so its update looks
		// like a lifetime refresh below; the first list tells them apart
		// (issue #137).
		seen, err := hostAddrs()
		if err != nil {
			go func() { // let the library's goroutine end
				for range ch {
				}
			}()
			return err
		}
		// After a break, changes may have been missed while unsubscribed.
		if resumed || !maps.Equal(before, seen) {
			notify()
		}
		for u := range ch {
			if isLinkLocal6(u.LinkAddress.IP) {
				continue
			}
			if seen.changed(u) {
				notify()
			}
		}
		return nil
	}
}

// watchRoutes returns a keepSubscribed function that calls notify on changes
// to the host's main routing table.
func watchRoutes(log *slog.Logger, notify func()) func(done <-chan struct{}, resumed bool) error {
	return func(done <-chan struct{}, resumed bool) error {
		ch := make(chan netlink.RouteUpdate, 64)
		if err := routeSubscribe(ch, done, watchError(log, "route", done)); err != nil {
			return err
		}
		if resumed {
			notify()
		}
		for u := range ch {
			// A link's own fe80::/64 route comes with every link that
			// comes up (see isLinkLocal6).
			if u.Dst != nil && isLinkLocal6(u.Dst.IP) {
				continue
			}
			if u.Table == 254 || u.Table == 0 {
				notify()
			}
		}
		return nil
	}
}

// keepSubscribed runs sub until ctx ends (issue #30). sub subscribes, then
// reads updates until the channel closes; the netlink library closes it when
// a receive fails (for example ENOBUFS after a burst of events). It returns
// an error if subscribing failed. Either way keepSubscribed logs it, waits
// and calls sub again with resumed set, so that sub can report a change
// that may have been missed. done is closed when sub returns, which closes
// the netlink socket.
func keepSubscribed(ctx context.Context, log *slog.Logger, what string, sub func(done <-chan struct{}, resumed bool) error) {
	wait := watchRetry
	resumed := false
	for ctx.Err() == nil {
		done := make(chan struct{})
		var once sync.Once
		closeDone := func() { once.Do(func() { close(done) }) }
		stop := context.AfterFunc(ctx, closeDone)
		start := time.Now()
		err := sub(done, resumed)
		ran := time.Since(start)
		stop()
		closeDone()
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			log.Warn(what+" watch unavailable; trying again", "err", err, "in", wait)
		} else {
			log.Warn(what+" watch stopped; subscribing again", "in", wait)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		if err == nil && ran > watchRetryMax {
			wait = watchRetry // it had worked for a while
		} else {
			wait = min(2*wait, watchRetryMax)
		}
		resumed = true
	}
}

// addrSet tracks host addresses so that a lifetime refresh is not taken for a
// change: every IPv6 router advertisement re-announces the SLAAC addresses
// (RTM_NEWADDR), and some routers send one every few seconds.
type addrSet map[string]bool

func addrKey(link int, ipn *net.IPNet) string {
	return fmt.Sprintf("%d %s", link, ipn)
}

// changed records u and reports whether an address appeared or went away.
func (s addrSet) changed(u netlink.AddrUpdate) bool {
	k := addrKey(u.LinkIndex, &u.LinkAddress)
	if s[k] == u.NewAddr {
		return false
	}
	if u.NewAddr {
		s[k] = true
	} else {
		delete(s, k)
	}
	return true
}

// removeHostLinks deletes vpncell tunnel devices left in the host namespace.
func removeHostLinks(log *slog.Logger) {
	links, err := netlink.LinkList()
	if err != nil {
		return
	}
	for _, l := range links {
		n := l.Attrs().Name
		if strings.HasPrefix(n, brand.WGIfPrefix) || strings.HasPrefix(n, brand.TunIfPrefix) || strings.HasPrefix(n, brand.OcIfPrefix) || strings.HasPrefix(n, brand.IkIfPrefix) {
			log.Info("removing stale host link", "link", n)
			netlink.LinkDel(l)
		}
	}
}

// setPingGroupRange copies the host's net.ipv4.ping_group_range into the
// profile namespace (DECISIONS.md, issue #10). The setting is per network
// namespace and starts as "1 0" (nobody) in a new one; the host's value is
// the administrator's policy for who may use ICMP datagram sockets.
func setPingGroupRange(name string) error {
	host, err := os.ReadFile(platform.PingGroupRangeFile)
	if err != nil {
		return err
	}
	v := strings.Join(strings.Fields(string(host)), " ")
	return netns.Do(name, func() error {
		cur, err := os.ReadFile(platform.PingGroupRangeFile)
		if err == nil && strings.Join(strings.Fields(string(cur)), " ") == v {
			return nil
		}
		return os.WriteFile(platform.PingGroupRangeFile, []byte(v+"\n"), 0o644)
	})
}
