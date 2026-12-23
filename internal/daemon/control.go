package daemon

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"sort"
	"sync"
	"time"

	"github.com/gallbotond/vpncell/internal/backend"
	"github.com/gallbotond/vpncell/internal/control"
	"github.com/gallbotond/vpncell/internal/netns"
	"github.com/gallbotond/vpncell/internal/profile"
	"github.com/gallbotond/vpncell/internal/reach"
)

// caller is an authenticated client.
type caller struct {
	*control.PeerCred
	admin bool
}

// may reports whether the caller may use p. It can block on a user or group
// lookup (LDAP, sssd): do not call it with a lock held.
func (c *caller) may(p *profile.Profile) bool { return p != nil && mayUse(c, p) }

// mayUse is a variable for tests.
var mayUse = func(c *caller, p *profile.Profile) bool { return p.Allowed(c.UID, c.GID, c.Groups) }

func (d *Daemon) serveControl(ln *net.UnixListener) {
	for {
		uc, err := ln.AcceptUnix()
		if err != nil {
			if d.ctx.Err() != nil {
				return
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			d.log.Error("accept", "err", err)
			time.Sleep(100 * time.Millisecond)
			continue
		}
		go d.serveConn(uc)
	}
}

// errNoReply means the handler already took over the connection.
var errHandedOff = errors.New("handed off")

func (d *Daemon) serveConn(uc *net.UnixConn) {
	conn := control.NewConn(uc)
	// Closing our descriptor never affects a session helper that received a
	// duplicate of it (Close does not shut the socket down).
	defer conn.Close()
	cred, err := control.Peer(uc)
	if err != nil {
		return
	}
	defer func() { logPanic(d.log, recover(), "uid", cred.UID, "pid", cred.PID) }()
	if !d.conns.acquire(cred.UID, maxConnsPerUID) {
		if d.connsLog.pass(time.Now(), time.Minute) {
			d.log.Warn("too many control connections of one user; refusing more", "uid", cred.UID, "limit", maxConnsPerUID)
		}
		// Answered without reading the hello: waiting for it would keep
		// the connection open.
		uc.SetWriteDeadline(time.Now().Add(time.Second))
		conn.Send(control.Response{Type: "error", Error: control.Errorf(control.ErrDenied, "too many open connections to the daemon (at most %d per user)", maxConnsPerUID)})
		return
	}
	defer d.conns.release(cred.UID)
	c := &caller{PeerCred: cred, admin: cred.UID == 0}
	// hello first, within a short time.
	uc.SetReadDeadline(time.Now().Add(10 * time.Second))
	var hello control.Request
	files, err := conn.RecvInto(&hello)
	control.CloseFiles(files)
	if err != nil || hello.Type != "hello" {
		conn.Send(control.Response{Type: "error", Error: control.Errorf(control.ErrBadRequest, "expected hello")})
		return
	}
	if hello.Version != control.Version {
		conn.Send(control.Response{Type: "error", Error: control.Errorf(control.ErrUnsupported, "protocol version %d not supported (server speaks %d)", hello.Version, control.Version)})
		return
	}
	conn.Send(control.Response{Type: "hello", ServerVersion: control.Version, UID: c.UID, Admin: c.admin})
	for {
		uc.SetReadDeadline(time.Now().Add(10 * time.Minute))
		raw, files, err := conn.Recv()
		if err != nil {
			if !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
				d.log.Debug("control read", "uid", c.UID, "err", err)
			}
			return
		}
		uc.SetReadDeadline(time.Time{})
		var req control.Request
		if err := json.Unmarshal(raw, &req); err != nil {
			control.CloseFiles(files)
			conn.Send(control.Response{Type: "error", Error: control.Errorf(control.ErrBadRequest, "bad request")})
			continue
		}
		resp, err := d.handle(c, conn, &req, files)
		if errors.Is(err, errHandedOff) {
			return
		}
		if err != nil {
			var ce *control.Error
			if !errors.As(err, &ce) {
				ce = control.Errorf(control.ErrInternal, "%v", err)
			}
			resp = &control.Response{Type: "error", Error: ce}
		}
		if resp != nil {
			if err := conn.Send(resp); err != nil {
				return
			}
		}
		if req.Type == "subscribe" {
			return
		}
	}
}

func (d *Daemon) handle(c *caller, conn *control.Conn, req *control.Request, files []*os.File) (*control.Response, error) {
	if req.Type != "exec" {
		control.CloseFiles(files)
	}
	switch req.Type {
	case "list":
		return d.handleList(c), nil
	case "current":
		return d.handleCurrent(c), nil
	case "status":
		return d.handleStatus(c, req.Profile)
	case "up":
		p, rt, err := d.allowedProfile(c, req.Profile)
		if err != nil {
			return nil, err
		}
		if err := d.up(p, rt); err != nil {
			if ce, ok := err.(*control.Error); ok {
				return nil, ce
			}
			return nil, control.Errorf(control.ErrInternal, "bring up %s: %v", p.Name, err)
		}
		return &control.Response{Type: "ok", Message: "profile " + p.Name + " is " + rt.getState(),
			Status: []control.ProfileStatus{d.profileStatus(c, p, rt)}}, nil
	case "down":
		p, rt, err := d.allowedProfile(c, req.Profile)
		if err != nil {
			return nil, err
		}
		if !c.admin && (req.Force || req.Kill) {
			for _, s := range d.sessions.list(p.Name) {
				if s.UID != c.UID {
					return nil, control.Errorf(control.ErrDenied, "profile %q has sessions of other users; only root may use --force or --kill", p.Name)
				}
			}
		}
		if err := d.down(p, rt, req.Force, req.Kill); err != nil {
			var ce *control.Error
			if errors.As(err, &ce) {
				ce.Sessions = d.redactSessions(c, ce.Sessions)
				return nil, ce
			}
			return nil, control.Errorf(control.ErrInternal, "take down %s: %v", p.Name, err)
		}
		return &control.Response{Type: "ok", Message: "profile " + p.Name + " is down"}, nil
	case "exec":
		return d.handleExec(c, conn, req, files)
	case "socks":
		return d.handleSocks(c, req.Profile)
	case "login":
		return d.handleLogin(c, req)
	case "tunnel_secret":
		return d.handleTunnelSecret(c, req.Profile)
	case "subscribe":
		d.handleSubscribe(c, conn)
		return nil, nil
	case "import":
		if !c.admin {
			return nil, control.Errorf(control.ErrDenied, "import is for root only (use sudo)")
		}
		return d.handleImport(req.Import)
	case "remove":
		return d.handleRemove(c, req.Profile, req.Force, req.Kill)
	case "debug":
		if !c.admin {
			return nil, control.Errorf(control.ErrDenied, "debug is for root only")
		}
		return &control.Response{Type: "ok", Debug: map[string]uint64{
			"socket_namespace_mismatches": netns.MismatchCount.Load(),
			"sockets_created":             netns.SocketsCreated.Load(),
		}}, nil
	case "reload":
		if !c.admin {
			return nil, control.Errorf(control.ErrDenied, "reload is for root only")
		}
		d.loadProfiles()
		return &control.Response{Type: "ok", Message: "profiles reloaded"}, nil
	default:
		return nil, control.Errorf(control.ErrBadRequest, "unknown request %q", req.Type)
	}
}

func (d *Daemon) allowedProfile(c *caller, name string) (*profile.Profile, *rtProfile, error) {
	p, rt := d.getProfile(name)
	// Do not reveal whether a profile exists to users who may not use it.
	if p == nil || !c.may(p) {
		return nil, nil, control.Errorf(control.ErrNotFound, "no profile %q (or you may not use it)", name)
	}
	return p, rt, nil
}

// profileRef is a profile with its runtime state, looked up together: the
// profile may be removed at any time after that, and a second lookup would
// then find nothing (issue #136).
type profileRef struct {
	p  *profile.Profile
	rt *rtProfile
}

// visibleProfiles returns the profiles the caller may use, sorted by name.
// Whether the caller may use one can need a user or group lookup, which can
// block (LDAP, sssd), so that is decided without holding d.mu.
func (d *Daemon) visibleProfiles(c *caller) []profileRef {
	var out []profileRef
	for _, r := range d.allProfiles() {
		if c.may(r.p) {
			out = append(out, r)
		}
	}
	return out
}

func (d *Daemon) allProfiles() []profileRef {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]profileRef, 0, len(d.profiles))
	for _, n := range profile.Names(d.profiles) {
		if rt := d.rt[n]; rt != nil {
			out = append(out, profileRef{d.profiles[n], rt})
		}
	}
	return out
}

func (d *Daemon) handleList(c *caller) *control.Response {
	resp := &control.Response{Type: "ok", Profiles: []control.ProfileInfo{}}
	for _, r := range d.visibleProfiles(c) {
		resp.Profiles = append(resp.Profiles, control.ProfileInfo{Name: r.p.Name, Backend: r.p.Backend, State: r.rt.getState()})
	}
	return resp
}

func (d *Daemon) redactSessions(c *caller, in []control.SessionInfo) []control.SessionInfo {
	out := make([]control.SessionInfo, 0, len(in))
	// Mark the caller's own session and its outer sessions (issue #12).
	own := d.callerSession(c)
	outer := map[string]bool{}
	for _, r := range d.chain(own) {
		outer[r.ID] = r.ID != own
	}
	for _, s := range in {
		s.Current = own != "" && s.ID == own
		s.Outer = outer[s.ID]
		if !c.admin && s.UID != c.UID {
			s.Command = []string{"(session of another user)"}
			s.PID = 0
		}
		out = append(out, s)
	}
	return out
}

func (d *Daemon) handleStatus(c *caller, only string) (*control.Response, error) {
	var ps []profileRef
	if only != "" {
		p, rt, err := d.allowedProfile(c, only)
		if err != nil {
			return nil, err
		}
		ps = []profileRef{{p, rt}}
	} else {
		ps = d.visibleProfiles(c)
	}
	resp := &control.Response{Type: "ok", Status: []control.ProfileStatus{}}
	var wg sync.WaitGroup
	out := make([]control.ProfileStatus, len(ps))
	for i, r := range ps {
		wg.Add(1)
		go func() {
			defer wg.Done()
			// The recover in serveConn does not cover this goroutine.
			defer func() {
				if logPanic(d.log, recover(), "profile", r.p.Name, "uid", c.UID) {
					out[i] = control.ProfileStatus{Name: r.p.Name, Backend: r.p.Backend, Autostart: r.p.Autostart,
						State: "failed: internal error, see the daemon's log", Sessions: []control.SessionInfo{}}
				}
			}()
			out[i] = d.profileStatus(c, r.p, r.rt)
		}()
	}
	wg.Wait()
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	resp.Status = out
	return resp, nil
}

func (d *Daemon) profileStatus(c *caller, p *profile.Profile, rt *rtProfile) control.ProfileStatus {
	if isDesired(p.Name) {
		d.tryRefreshStatus(p, rt)
	}
	rt.mu.Lock()
	st := rt.status
	ps := control.ProfileStatus{
		Name: p.Name, Backend: p.Backend, Autostart: p.Autostart,
		State: rt.state, ExitIP: rt.exitIP, Interface: rt.ifname,
	}
	upSince := rt.upSince
	rt.mu.Unlock()
	if ps.State == "" {
		ps.State = backend.StateDown
	}
	if ps.State == backend.StateDown {
		ps.Interface = ""
	}
	if !st.LastHandshake.IsZero() {
		ps.LastHandshake = st.LastHandshake.Unix()
	}
	// "connected" only while up (issue #14); otherwise "trying since".
	switch {
	case ps.State == backend.StateUp && !st.ConnectedAt.IsZero():
		ps.ConnectedAt = st.ConnectedAt.Unix()
	case ps.State == backend.StateUp && !upSince.IsZero():
		ps.ConnectedAt = upSince.Unix()
	case ps.State != backend.StateDown && !st.LostAt.IsZero():
		ps.TryingSince = st.LostAt.Unix()
	case ps.State != backend.StateDown && !upSince.IsZero():
		ps.TryingSince = upSince.Unix()
	}
	if ps.State != backend.StateDown {
		ps.Log = st.LogHint
		if ps.State != backend.StateUp && st.Reason != "" {
			ps.Reason, ps.ReasonText, ps.Hint, ps.Retries = st.Reason, st.ReasonText, st.Hint, st.Retries
			if !st.ReasonAt.IsZero() {
				ps.ReasonAt = st.ReasonAt.Unix()
			}
		}
	}
	ps.RxBytes, ps.TxBytes = st.RxBytes, st.TxBytes
	for _, a := range st.Addresses {
		ps.Addresses = append(ps.Addresses, a.String())
	}
	servers, _ := d.dnsFor(p, st.PushedDNS, st.PushedSearch)
	for _, s := range servers {
		ps.DNS = append(ps.DNS, s.String())
	}
	if ps.State != backend.StateDown {
		describeReach(&ps, p, st, servers)
		ps.Warnings = identityWarnings(p, false)
		if d.wsl.on {
			ps.Warnings = append(ps.Warnings, wslEndpointWarnings(d.wsl.mode, st.Endpoints)...)
		}
	}
	if p.Backend == profile.BackendOpenConnect || needsLogin(p) {
		if !st.LoginExpires.IsZero() && ps.State != backend.StateDown {
			ps.LoginExpires = st.LoginExpires.Unix()
		}
		if l := d.logins.get(p.Name); l != nil && needsLogin(p) {
			ps.LoginUser = l.user
		}
		if ps.State == backend.StateLoginNeeded {
			ps.LoginCommand = loginCommand(p.Name)
		}
	}
	ps.SocksPort = d.socksPort(p)
	ps.Sessions = d.redactSessions(c, d.sessions.list(p.Name))
	if ps.Sessions == nil {
		ps.Sessions = []control.SessionInfo{}
	}
	return ps
}

// tryRefreshStatus refreshes the status unless an operation on the profile
// is running.
func (d *Daemon) tryRefreshStatus(p *profile.Profile, rt *rtProfile) {
	if rt.op.TryLock() {
		defer rt.op.Unlock()
		d.refreshStatus(p, rt)
	}
}

func (d *Daemon) handleSubscribe(c *caller, conn *control.Conn) {
	ch := d.events.subscribe()
	defer d.events.unsubscribe(ch)
	if err := conn.Send(control.Response{Type: "ok"}); err != nil {
		return
	}
	// Detect the client closing the connection.
	closed := make(chan struct{})
	go func() {
		defer close(closed)
		defer func() { logPanic(d.log, recover(), "uid", c.UID) }()
		for {
			_, files, err := conn.Recv()
			control.CloseFiles(files)
			if err != nil {
				return
			}
		}
	}()
	ping := time.NewTicker(30 * time.Second)
	defer ping.Stop()
	for {
		select {
		case <-d.ctx.Done():
			return
		case <-closed:
			return
		case <-ping.C:
			if conn.Send(control.Response{Type: "event", Event: &control.Event{Kind: "ping"}}) != nil {
				return
			}
		case e := <-ch:
			p, _ := d.getProfile(e.Profile)
			if p == nil || !c.may(p) {
				continue
			}
			ev := e
			if conn.Send(control.Response{Type: "event", Event: &ev}) != nil {
				return
			}
		}
	}
}

// describeReach fills in what the profile reaches through its tunnel and
// whether its DNS servers are among it (issue #15). vpncell routes the
// profile's [routing] routes into the tunnel and never falls back to the
// host connection, so anything the server does not carry fails.
func describeReach(ps *control.ProfileStatus, p *profile.Profile, st backend.Status, dns []netip.Addr) {
	ps.NoDNS = len(dns) == 0
	if st.RoutesSource == "" {
		return
	}
	routes := reach.Intersect(p.RoutesP, st.Routes)
	for _, r := range routes {
		ps.Routes = append(ps.Routes, r.String())
	}
	ps.RoutesSource, ps.RedirectGateway = st.RoutesSource, st.RedirectGateway
	for _, r := range st.ExcludedRoutes {
		ps.ExcludedRoutes = append(ps.ExcludedRoutes, r.String())
	}
	ps.SplitDNS = st.SplitDNS
	ps.SplitTunnel = !reach.Default4(routes)
	ps.Reaches = reach.Describe(routes)
	if ps.SplitTunnel {
		for _, a := range dns {
			if !reach.Covers(routes, a) {
				ps.DNSUnreachable = append(ps.DNSUnreachable, a.String())
			}
		}
	}
}
