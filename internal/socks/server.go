// Package socks is the per-profile SOCKS5 server (RFC 1928, CONNECT only,
// RFC 1929 username/password). It listens in the host namespace on
// 127.0.0.1; every outbound socket, including DNS, is created inside the
// profile namespace by the profile's socket factory (DESIGN.md §6, §7).
//
// The server is portable: it reaches the profile only through the Dialer
// that Backend.Get returns. On Linux that is the profile namespace's
// netns.Factory (socks_linux.go).
package socks

import (
	"container/list"
	"context"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"runtime/debug"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// Reply codes.
const (
	repSuccess         = 0x00
	repGeneralFailure  = 0x01
	repNotAllowed      = 0x02
	repNetUnreachable  = 0x03
	repHostUnreachable = 0x04
	repConnRefused     = 0x05
	repTTLExpired      = 0x06
	repCmdUnsupported  = 0x07
	repAddrUnsupported = 0x08
)

// Dialer connects to dst from inside the profile (network "tcp" or "udp").
// On Linux it is the profile namespace's *netns.Factory.
type Dialer interface {
	Dial(ctx context.Context, network string, dst netip.AddrPort) (net.Conn, error)
}

// Backend gives the server what it needs per connection. Get returns an
// error when the profile is not usable (down, failed), which makes the
// request fail closed.
type Backend interface {
	Get(ctx context.Context) (Dialer, *Resolver, error)
}

// Server is one profile's SOCKS5 server.
type Server struct {
	Profile string
	Log     *slog.Logger
	Backend Backend
	// MaxConns bounds the logged-in connections (default DefaultMaxConns).
	MaxConns int64
	// MaxPreAuth bounds the connections that have not logged in yet
	// (default DefaultMaxPreAuth). Any local user can open those, so they
	// have their own budget: when it is full the oldest one is closed, and
	// logged-in connections are never affected (issue #136).
	MaxPreAuth int
	// PreAuthTimeout is how long a connection may take to log in (default
	// DefaultPreAuthTimeout).
	PreAuthTimeout time.Duration
	// PreAuthGrace: a connection younger than this is not closed to make
	// room; the accept loop waits instead (default DefaultPreAuthGrace).
	PreAuthGrace time.Duration
	// DrainGrace: Shutdown also waits for connections that started
	// relaying less than this long ago (default DefaultDrainGrace).
	DrainGrace time.Duration

	mu     sync.Mutex
	user   []byte
	pass   []byte
	ln     net.Listener
	conns  atomic.Int64 // logged in
	active map[net.Conn]*connState
	// preAuth holds the *connState of the connections that have not
	// logged in, oldest first.
	preAuth *list.List
	// preAuthFree gets a value when preAuth shrinks.
	preAuthFree chan struct{}
	lastWarn    atomic.Int64
	// closed: Shutdown was called; Serve does not start.
	closed bool
	// serving is closed when the accept loop has returned.
	serving chan struct{}
	// Accepted counts handled connections (for tests and status).
	Accepted atomic.Uint64
}

// DefaultDrainGrace is the default Server.DrainGrace.
const DefaultDrainGrace = 2 * time.Second

const (
	DefaultMaxConns   = 4096
	DefaultMaxPreAuth = 2048
	// The client is on this host (or its WSL2 host) and sends its login at
	// once; the time is for a busy machine.
	DefaultPreAuthTimeout = 5 * time.Second
	// A login takes about a millisecond. The grace lets a burst of real
	// clients finish theirs (the rest wait in the backlog). Under a flood
	// the listener takes at most MaxPreAuth connections per grace; that must
	// be more than a client can open, or real clients queue behind it.
	DefaultPreAuthGrace = 50 * time.Millisecond

	// requestTimeout bounds the request after the login, reply included.
	requestTimeout = 15 * time.Second
)

// connState is what Shutdown needs to know about one connection.
type connState struct {
	// relaySince is when the request succeeded and relaying started (Unix
	// nanoseconds); 0 while the handshake is in progress.
	relaySince atomic.Int64

	c        net.Conn
	accepted time.Time
	// elem is the entry in Server.preAuth; nil once the connection has
	// logged in or was closed to make room. Guarded by Server.mu.
	elem *list.Element
}

// SetCredentials replaces the username and password.
func (s *Server) SetCredentials(user, pass string) {
	s.mu.Lock()
	s.user, s.pass = []byte(user), []byte(pass)
	s.mu.Unlock()
}

// Serve accepts connections until the listener is closed.
func (s *Server) Serve(ln net.Listener) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.ln = ln
	s.initLocked()
	done := make(chan struct{})
	s.serving = done
	s.mu.Unlock()
	defer close(done)
	for {
		c, err := ln.Accept()
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			if errors.Is(err, net.ErrClosed) {
				return
			}
			s.Log.Warn("socks accept", "profile", s.Profile, "err", err)
			time.Sleep(50 * time.Millisecond)
			continue
		}
		st := s.admit(c)
		go func() {
			s.Accepted.Add(1)
			s.serveOne(c, st)
		}()
	}
}

func (s *Server) initLocked() {
	if s.active == nil {
		s.active = map[net.Conn]*connState{}
		s.preAuth = list.New()
		s.preAuthFree = make(chan struct{}, 1)
	}
	if s.MaxConns == 0 {
		s.MaxConns = DefaultMaxConns
	}
	if s.MaxPreAuth == 0 {
		s.MaxPreAuth = DefaultMaxPreAuth
	}
	if s.PreAuthTimeout == 0 {
		s.PreAuthTimeout = DefaultPreAuthTimeout
	}
	if s.PreAuthGrace == 0 {
		s.PreAuthGrace = DefaultPreAuthGrace
	}
}

// admit registers a new connection. When the connections that have not
// logged in use up their budget, it makes room by closing the oldest one,
// as soon as that is older than PreAuthGrace. All clients come from
// 127.0.0.1, so there is no source to limit by; but a real client logs in
// at once and does not stay in the budget, whoever fills it.
func (s *Server) admit(c net.Conn) *connState {
	st := &connState{c: c}
	for {
		old, wait := s.tryAdmit(st)
		if old != nil {
			reset(old.c)
			now := time.Now()
			last := s.lastWarn.Load()
			if (last == 0 || now.Sub(time.Unix(0, last)) >= time.Minute) && s.lastWarn.CompareAndSwap(last, now.UnixNano()) {
				s.Log.Warn("too many SOCKS connections without a login; closing the oldest", "profile", s.Profile, "limit", s.MaxPreAuth)
			}
		}
		if wait <= 0 {
			return st
		}
		t := time.NewTimer(wait)
		select {
		case <-s.preAuthFree:
		case <-t.C:
		}
		t.Stop()
	}
}

// tryAdmit registers st, or returns how long to wait before trying again.
// old is a connection that lost its place; the caller closes it.
func (s *Server) tryAdmit(st *connState) (old *connState, wait time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	if s.preAuth.Len() >= s.MaxPreAuth {
		old = s.preAuth.Front().Value.(*connState)
		if wait := s.PreAuthGrace - now.Sub(old.accepted); wait > 0 {
			return nil, wait
		}
		s.preAuth.Remove(old.elem)
		old.elem = nil
	}
	st.accepted = now
	st.elem = s.preAuth.PushBack(st)
	s.active[st.c] = st
	return old, 0
}

// loggedIn moves st out of the pre-login budget. It returns false when the
// connection was closed to make room, or when there are MaxConns logged-in
// connections already. After true, the caller owes a s.conns.Add(-1).
func (s *Server) loggedIn(st *connState) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if st.elem == nil {
		return false
	}
	s.leavePreAuthLocked(st)
	if s.conns.Add(1) > s.MaxConns {
		s.conns.Add(-1)
		return false
	}
	return true
}

func (s *Server) leavePreAuthLocked(st *connState) {
	if st.elem == nil {
		return
	}
	s.preAuth.Remove(st.elem)
	st.elem = nil
	select {
	case s.preAuthFree <- struct{}{}:
	default:
	}
}

// forget removes st, and reports whether it never logged in.
func (s *Server) forget(st *connState) (stranger bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	stranger = st.elem != nil
	s.leavePreAuthLocked(st)
	delete(s.active, st.c)
	return stranger
}

// reset closes c with a TCP reset. After a normal close, a client that does
// not close its end keeps its local port in use towards this listener;
// enough of those and nobody on the host can connect to it any more. A
// reply sent before it (wrong password) still arrives: on the loopback
// interface it is in the client's buffer already.
func reset(c net.Conn) {
	if tc, ok := c.(*net.TCPConn); ok {
		tc.SetLinger(0)
	}
	c.Close()
}

// serveOne handles one admitted connection and closes it. A panic ends only
// this connection, not the daemon (issue #136).
func (s *Server) serveOne(c net.Conn, st *connState) {
	defer func() {
		if s.forget(st) {
			reset(c)
		} else {
			c.Close()
		}
	}()
	defer func() {
		if v := recover(); v != nil {
			s.Log.Error("internal error (panic) in a SOCKS connection; the daemon continues", "profile", s.Profile, "panic", v, "stack", string(debug.Stack()))
		}
	}()
	s.handleConn(c, st)
}

// Shutdown stops accepting and waits until the requests in progress are
// done, or ctx ends (DESIGN.md §7, §13). It closes only the listener's Go
// handle: when the descriptor stays in systemd's fd store, new connections
// wait in the backlog for the next daemon instead of being accepted by one
// that is about to exit. A request is in progress while its handshake runs
// (the profile's namespace factory must still be open) and for DrainGrace
// after relaying starts, so a short request that has just been sent still
// gets its answer. Relays older than that are not waited for; they close
// when the daemon exits. Shutdown returns the number of connections still
// open.
func (s *Server) Shutdown(ctx context.Context) int {
	s.mu.Lock()
	s.closed = true
	ln, serving := s.ln, s.serving
	grace := s.DrainGrace
	s.mu.Unlock()
	if grace == 0 {
		grace = DefaultDrainGrace
	}
	if ln != nil {
		ln.Close()
	}
	if serving != nil {
		// Once the accept loop has returned, every accepted connection is
		// tracked.
		select {
		case <-serving:
		case <-ctx.Done():
		}
	}
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for {
		busy, open := s.busy(time.Now(), grace)
		if busy == 0 {
			return open
		}
		select {
		case <-ctx.Done():
			return open
		case <-tick.C:
		}
	}
}

// busy counts the connections Shutdown waits for, and all open ones.
func (s *Server) busy(now time.Time, grace time.Duration) (busy, open int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, st := range s.active {
		since := st.relaySince.Load()
		if since == 0 || now.Sub(time.Unix(0, since)) < grace {
			busy++
		}
	}
	return busy, len(s.active)
}

// Stop closes the listener's Go handle (the descriptor itself may stay in
// systemd's fd store) and all active connections.
func (s *Server) Stop() {
	s.mu.Lock()
	ln := s.ln
	conns := make([]net.Conn, 0, len(s.active))
	for c := range s.active {
		conns = append(conns, c)
	}
	s.mu.Unlock()
	if ln != nil {
		ln.Close()
	}
	for _, c := range conns {
		c.Close()
	}
}

// CloseActive closes the established connections (profile down).
func (s *Server) CloseActive() {
	s.mu.Lock()
	conns := make([]net.Conn, 0, len(s.active))
	for c := range s.active {
		conns = append(conns, c)
	}
	s.mu.Unlock()
	for _, c := range conns {
		c.Close()
	}
}

func readN(r io.Reader, n int) ([]byte, error) {
	b := make([]byte, n)
	_, err := io.ReadFull(r, b)
	return b, err
}

// handle serves one connection without a listener (tests).
func (s *Server) handle(c net.Conn) {
	s.mu.Lock()
	s.initLocked()
	s.mu.Unlock()
	s.serveOne(c, s.admit(c))
}

func (s *Server) handleConn(c net.Conn, st *connState) {
	c.SetDeadline(time.Now().Add(s.PreAuthTimeout))
	// Greeting.
	h, err := readN(c, 2)
	if err != nil || h[0] != 5 || h[1] == 0 {
		return
	}
	methods, err := readN(c, int(h[1]))
	if err != nil {
		return
	}
	hasUP := false
	for _, m := range methods {
		if m == 2 {
			hasUP = true
		}
	}
	if !hasUP {
		c.Write([]byte{5, 0xff})
		return
	}
	if _, err := c.Write([]byte{5, 2}); err != nil {
		return
	}
	// RFC 1929.
	v, err := readN(c, 2)
	if err != nil || v[0] != 1 {
		return
	}
	u, err := readN(c, int(v[1]))
	if err != nil {
		return
	}
	pl, err := readN(c, 1)
	if err != nil {
		return
	}
	p, err := readN(c, int(pl[0]))
	if err != nil {
		return
	}
	s.mu.Lock()
	wantU, wantP := s.user, s.pass
	s.mu.Unlock()
	okU := subtle.ConstantTimeCompare(u, wantU)
	okP := subtle.ConstantTimeCompare(p, wantP)
	if len(wantU) == 0 || okU&okP != 1 {
		c.Write([]byte{1, 1})
		return
	}
	if !s.loggedIn(st) {
		return
	}
	defer s.conns.Add(-1)
	c.SetDeadline(time.Now().Add(requestTimeout))
	if _, err := c.Write([]byte{1, 0}); err != nil {
		return
	}
	// Request.
	req, err := readN(c, 4)
	if err != nil || req[0] != 5 {
		return
	}
	if req[1] != 1 { // CONNECT only
		reply(c, repCmdUnsupported, nil)
		return
	}
	var host string
	var ip netip.Addr
	switch req[3] {
	case 1:
		b, err := readN(c, 4)
		if err != nil {
			return
		}
		ip = netip.AddrFrom4([4]byte(b))
	case 4:
		b, err := readN(c, 16)
		if err != nil {
			return
		}
		ip = netip.AddrFrom16([16]byte(b)).Unmap()
	case 3:
		l, err := readN(c, 1)
		if err != nil || l[0] == 0 {
			return
		}
		b, err := readN(c, int(l[0]))
		if err != nil {
			return
		}
		host = string(b)
		if a, err := netip.ParseAddr(host); err == nil {
			ip, host = a.Unmap(), ""
		}
	default:
		reply(c, repAddrUnsupported, nil)
		return
	}
	pb, err := readN(c, 2)
	if err != nil {
		return
	}
	port := binary.BigEndian.Uint16(pb)
	if port == 0 {
		reply(c, repGeneralFailure, nil)
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	f, res, err := s.Backend.Get(ctx)
	if err != nil {
		s.Log.Debug("socks: profile not usable", "profile", s.Profile, "err", err)
		reply(c, repGeneralFailure, nil)
		return
	}
	var addrs []netip.Addr
	if host != "" {
		addrs, err = res.Lookup(ctx, host)
		if err != nil || len(addrs) == 0 {
			// Not "host unreachable": Firefox treats that reply as a DNS
			// failure and then looks the name up itself, through the host
			// resolver (a DNS leak, found by the browser tests). A general
			// failure is reported as a proxy error and nothing else happens.
			reply(c, repGeneralFailure, nil)
			return
		}
	} else {
		addrs = []netip.Addr{ip}
	}
	out, err := dialRace(ctx, f, addrs, port)
	if err != nil {
		code := errCode(err)
		if host != "" {
			// For named targets Firefox treats some replies (host
			// unreachable) as a DNS failure and then resolves the name
			// itself through the host resolver. Report every failure as a
			// general failure instead.
			code = repGeneralFailure
		}
		reply(c, code, nil)
		return
	}
	defer out.Close()
	st.relaySince.Store(time.Now().UnixNano())
	if err := reply(c, repSuccess, out.LocalAddr()); err != nil {
		return
	}
	c.SetDeadline(time.Time{})
	splice(c, out)
}

func errCode(err error) byte {
	switch {
	case errors.Is(err, syscall.ENETUNREACH):
		return repNetUnreachable
	case errors.Is(err, syscall.EHOSTUNREACH):
		return repHostUnreachable
	case errors.Is(err, syscall.ECONNREFUSED):
		return repConnRefused
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, syscall.ETIMEDOUT):
		return repTTLExpired
	case namespaceClosed(err):
		return repGeneralFailure
	}
	return repHostUnreachable
}

// dialRace connects to the first reachable address, starting a new attempt
// every 250 ms while earlier ones are still pending (happy eyeballs).
func dialRace(ctx context.Context, f Dialer, addrs []netip.Addr, port uint16) (net.Conn, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type res struct {
		c   net.Conn
		err error
	}
	ch := make(chan res, len(addrs))
	pending := 0
	var firstErr error
	start := func(a netip.Addr) {
		pending++
		go func() {
			c, err := f.Dial(ctx, "tcp", netip.AddrPortFrom(a, port))
			ch <- res{c, err}
		}()
	}
	i := 0
	start(addrs[i])
	i++
	tick := time.NewTicker(250 * time.Millisecond)
	defer tick.Stop()
	for pending > 0 || i < len(addrs) {
		if pending == 0 {
			start(addrs[i])
			i++
			continue
		}
		select {
		case r := <-ch:
			pending--
			if r.err == nil {
				// Close any late winners.
				go func(n int) {
					for ; n > 0; n-- {
						if x := <-ch; x.c != nil {
							x.c.Close()
						}
					}
				}(pending)
				return r.c, nil
			}
			if firstErr == nil || errors.Is(firstErr, syscall.ENETUNREACH) {
				firstErr = r.err
			}
			if i < len(addrs) {
				start(addrs[i])
				i++
			}
		case <-tick.C:
			if i < len(addrs) {
				start(addrs[i])
				i++
			}
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if firstErr == nil {
		firstErr = fmt.Errorf("no address")
	}
	return nil, firstErr
}

func reply(c net.Conn, code byte, bound net.Addr) error {
	b := []byte{5, code, 0, 1, 0, 0, 0, 0, 0, 0}
	if ta, ok := bound.(*net.TCPAddr); ok {
		ap := ta.AddrPort()
		if ap.Addr().Is4() || ap.Addr().Is4In6() {
			a := ap.Addr().Unmap().As4()
			b = append([]byte{5, code, 0, 1}, a[:]...)
		} else {
			a := ap.Addr().As16()
			b = append([]byte{5, code, 0, 4}, a[:]...)
		}
		b = binary.BigEndian.AppendUint16(b, ap.Port())
	}
	_, err := c.Write(b)
	return err
}

func splice(a, b net.Conn) {
	done := make(chan struct{}, 2)
	cp := func(dst, src net.Conn) {
		io.Copy(dst, src)
		if tc, ok := dst.(interface{ CloseWrite() error }); ok {
			tc.CloseWrite()
		} else {
			dst.Close()
		}
		done <- struct{}{}
	}
	go cp(a, b)
	go cp(b, a)
	<-done
	// Give the other direction a moment to finish its half-close.
	t := time.NewTimer(30 * time.Second)
	select {
	case <-done:
	case <-t.C:
	}
	t.Stop()
	a.Close()
	b.Close()
}
