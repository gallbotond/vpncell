package ikev2

import (
	"context"
	"log/slog"
	"net"
	"net/netip"
	"time"

	"github.com/gallbotond/vpncell/internal/profile"
	"github.com/strongswan/govici/vici"
	"github.com/vishvananda/netlink"
)

// What charon does not do by itself after a host network change or a resume
// (DESIGN.md §4.6.6; test/ikspike, TestRobustness). With MOBIKE it moves the
// tunnel to the new address. Without it, it logs in again, which needs the
// password of a password login: that fails, and charon then keeps an IKE_SA
// that works and ESP SAs with an address the host no longer has. And after a
// resume it notices a gateway that forgot the tunnel only by DPD.

// Limits of the check; variables so that tests can shorten them.
var (
	// checkWait covers the first request and two retransmits (after 4 s and
	// 11 s).
	checkWait = 13 * time.Second
	// staleWait is the time charon gets to move the ESP SAs to an address the
	// host has.
	staleWait = 5 * time.Second
	checkStep = 500 * time.Millisecond
)

// OnHostNetworkChange implements backend.Backend: it checks in the
// background that the tunnel still works, and drops it if not, so that the
// daemon brings the profile up again.
func (b *Backend) OnHostNetworkChange(ctx context.Context, p *profile.Profile, ifname string) {
	ifid, err := IfID(ifname)
	if err != nil || !CharonActive(ctx) {
		return
	}
	b.checkMu.Lock()
	defer b.checkMu.Unlock()
	if b.checking[p.Name] {
		return
	}
	b.checking[p.Name] = true
	go func() {
		defer func() {
			b.checkMu.Lock()
			delete(b.checking, p.Name)
			b.checkMu.Unlock()
		}()
		sess, err := viciSession()
		if err != nil {
			return
		}
		defer sess.Close()
		b.checkPath(ctx, p.Name, viciPath{sess, ConnName(p.Name), ifid})
	}()
}

// pathIO is what checkPath needs from charon and the kernel.
type pathIO interface {
	sas(ctx context.Context) ([]SA, error)
	// probe sends the gateway a request.
	probe(ctx context.Context) error
	terminate(ctx context.Context, sa SA) error
	// reachable: the host has a route to the gateway.
	reachable(sa SA) bool
	// sourceLocal: the outgoing ESP SA uses an address the host has.
	sourceLocal(sa SA) bool
}

// CheckPath is the check for a connection of the charon at sess, whose SAs
// are in the calling thread's network namespace (for test/ikspike, which can
// change a host's addresses there).
func CheckPath(ctx context.Context, log *slog.Logger, sess *vici.Session, conn string, ifid uint32) {
	New(log, "").checkPath(ctx, conn, viciPath{sess, conn, ifid})
}

// checkPath makes charon send a request and waits for the answer. Any answer
// will do, also a refusal: what counts is that no request is left waiting.
func (b *Backend) checkPath(ctx context.Context, name string, io pathIO) {
	sas, err := io.sas(ctx)
	if err != nil || len(sas) == 0 {
		return // the daemon brings it up
	}
	sa := current(sas)
	if !sa.IsEstablished() {
		return // charon is on it
	}
	if !io.reachable(sa) {
		// Offline. charon keeps the tunnel for when the network is back;
		// that is another change.
		b.Log.Debug("ikev2: no route to the gateway", "profile", name)
		return
	}
	spi, start := sa.SPI, time.Now()
	if err := io.probe(ctx); err != nil {
		return
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(checkStep):
		}
		if sas, err = io.sas(ctx); err != nil || len(sas) == 0 {
			return
		}
		sa = current(sas)
		waited := time.Since(start)
		// charon starts the request in the background: give it a moment.
		answered := sa.SPI != spi || len(sa.Active) == 0 && waited > 2*checkStep
		local := io.sourceLocal(sa)
		if answered && local {
			b.Log.Debug("ikev2: the tunnel works after a host network change", "profile", name)
			return
		}
		why := ""
		switch {
		case !local && waited > staleWait:
			why = "it uses an address this host no longer has"
		case !answered && waited > checkWait:
			why = "the gateway does not answer"
		default:
			continue
		}
		if !io.reachable(sa) {
			return
		}
		b.Log.Info("ikev2: reconnecting after a host network change", "profile", name, "why", why)
		if err := io.terminate(ctx, sa); err != nil {
			b.Log.Warn("ikev2: terminate", "profile", name, "err", err)
		}
		return
	}
}

type viciPath struct {
	sess *vici.Session
	conn string
	ifid uint32
}

func (v viciPath) sas(ctx context.Context) ([]SA, error) {
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	return ListSAs(ctx, v.sess, v.conn)
}

// probe rekeys the IKE_SA: vici has no other command that makes charon send
// a request. It needs no login and does not touch the ESP SAs.
func (v viciPath) probe(ctx context.Context) error {
	_, err := viciCall(ctx, v.sess, "rekey", msg("ike", v.conn))
	return err
}

// terminate drops this IKE_SA only (by its number): a new one may be on its
// way. It does not wait for the gateway.
func (v viciPath) terminate(ctx context.Context, sa SA) error {
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	_, err := viciCall(ctx, v.sess, "terminate", msg("ike-id", sa.UniqueID, "force", "yes", "timeout", "1000"))
	if err == nil {
		return nil
	}
	// charon reports a failure when the gateway did not answer the DELETE,
	// also when it dropped the IKE_SA (force).
	sas, lerr := v.sas(ctx)
	if lerr != nil {
		return err
	}
	for _, s := range sas {
		if s.UniqueID == sa.UniqueID {
			return err
		}
	}
	return nil
}

func (v viciPath) reachable(sa SA) bool {
	ip := net.ParseIP(sa.RemoteHost)
	if ip == nil {
		return false
	}
	r, err := netlink.RouteGet(ip)
	return err == nil && len(r) > 0
}

func (v viciPath) sourceLocal(sa SA) bool {
	remote, err := netip.ParseAddr(sa.RemoteHost)
	if err != nil {
		return true
	}
	states, err := netlink.XfrmStateList(netlink.FAMILY_ALL)
	if err != nil {
		return true // unknown: never reconnect on a guess
	}
	addrs, err := netlink.AddrList(nil, netlink.FAMILY_ALL)
	if err != nil {
		return true
	}
	return espSourceLocal(states, addrs, v.ifid, remote)
}

// espSourceLocal reports whether an outgoing SA of the tunnel (to the
// gateway) has a source address of this host. Without any it is true: that
// is kernelLost's case.
func espSourceLocal(states []netlink.XfrmState, addrs []netlink.Addr, ifid uint32, remote netip.Addr) bool {
	have := map[netip.Addr]bool{}
	for _, a := range addrs {
		if ip, ok := netip.AddrFromSlice(a.IP); ok {
			have[ip.Unmap()] = true
		}
	}
	found := false
	for _, s := range states {
		dst, ok := netip.AddrFromSlice(s.Dst)
		src, ok2 := netip.AddrFromSlice(s.Src)
		if uint32(s.Ifid) != ifid || !ok || !ok2 || dst.Unmap() != remote.Unmap() {
			continue
		}
		if have[src.Unmap()] {
			return true
		}
		found = true
	}
	return !found
}

// kernelLost reports whether charon thinks that the tunnel is up while the
// kernel has no SA or no policy of it. Another IPsec program can flush the
// tables of the host namespace, and charon does not notice.
func kernelLost(sa SA, ifid uint32) bool {
	if _, ok := sa.Installed(); !ok || !sa.IsEstablished() {
		return false
	}
	// Look twice: charon may be replacing the entries (rekey).
	for i := 0; i < 2; i++ {
		if i > 0 {
			time.Sleep(300 * time.Millisecond)
		}
		if ok, err := kernelHas(ifid); err != nil || ok {
			return false
		}
	}
	return true
}

var kernelHas = func(ifid uint32) (bool, error) {
	states, err := netlink.XfrmStateList(netlink.FAMILY_ALL)
	if err != nil {
		return false, err
	}
	policies, err := netlink.XfrmPolicyList(netlink.FAMILY_ALL)
	if err != nil {
		return false, err
	}
	st, pol := false, false
	for _, s := range states {
		st = st || uint32(s.Ifid) == ifid
	}
	for _, p := range policies {
		pol = pol || uint32(p.Ifid) == ifid
	}
	return st && pol, nil
}
