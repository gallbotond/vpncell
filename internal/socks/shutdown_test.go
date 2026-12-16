package socks

import (
	"context"
	"io"
	"net"
	"testing"
	"time"
)

// gateBackend blocks Get until release is closed, so a request can be
// held in its handshake.
type gateBackend struct {
	d       *fakeDialer
	called  chan struct{}
	release chan struct{}
}

func newGate() *gateBackend {
	return &gateBackend{d: &fakeDialer{}, called: make(chan struct{}, 16), release: make(chan struct{})}
}

func (b *gateBackend) Get(ctx context.Context) (Dialer, *Resolver, error) {
	b.called <- struct{}{}
	select {
	case <-b.release:
	case <-ctx.Done():
		return nil, nil, ctx.Err()
	}
	return b.d, nil, nil
}

// tcpRequest sends a CONNECT to 10.0.0.1:80 over TCP. The reply arrives on
// the returned channel (0xff when the connection ends before a reply).
func tcpRequest(t *testing.T, addr string) (net.Conn, <-chan byte) {
	t.Helper()
	c, err := net.Dial("tcp4", addr)
	if err != nil {
		t.Fatal(err)
	}
	c.SetDeadline(time.Now().Add(10 * time.Second))
	req := append(auth("user", "pass"), 5, 1, 0, 1, 10, 0, 0, 1, 0, 80)
	if _, err := c.Write(req); err != nil {
		t.Fatal(err)
	}
	ch := make(chan byte, 1)
	go func() {
		hdr := make([]byte, 2+2+10)
		if _, err := io.ReadFull(c, hdr); err != nil {
			ch <- 0xff
			return
		}
		ch <- hdr[5]
	}()
	return c, ch
}

func wantReply(t *testing.T, ch <-chan byte, want byte) {
	t.Helper()
	select {
	case got := <-ch:
		if got != want {
			t.Fatalf("reply %#x, want %#x", got, want)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no reply")
	}
}

// The daemon restart in small (DESIGN.md §7, §13): the listener's
// descriptor is also held elsewhere (systemd's fd store, here a dup). After
// Shutdown the old server accepts nothing; a connection made then waits in
// the backlog and is served by the next server on the same descriptor.
// Before the fix the stopping daemon kept accepting and answered such
// requests with a general failure.
func TestShutdownLeavesBacklogToNextServer(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	stored, err := ln.(*net.TCPListener).File()
	if err != nil {
		t.Fatal(err)
	}
	defer stored.Close()
	addr := ln.Addr().String()

	old := newServer(&fakeBackend{d: &fakeDialer{}})
	go old.Serve(ln)
	c, ch := tcpRequest(t, addr)
	wantReply(t, ch, repSuccess)
	c.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	old.Shutdown(ctx)
	accepted := old.Accepted.Load()

	// The port stays bound; the request waits.
	c, ch = tcpRequest(t, addr)
	defer c.Close()
	select {
	case got := <-ch:
		t.Fatalf("a stopped server answered %#x", got)
	case <-time.After(200 * time.Millisecond):
	}
	if n := old.Accepted.Load(); n != accepted {
		t.Fatalf("stopped server accepted %d more connections", n-accepted)
	}

	ln2, err := net.FileListener(stored)
	if err != nil {
		t.Fatal(err)
	}
	next := newServer(&fakeBackend{d: &fakeDialer{}})
	go next.Serve(ln2)
	defer ln2.Close()
	wantReply(t, ch, repSuccess)
}

// A request whose handshake is in progress when Shutdown starts completes
// (the daemon closes the namespace factories only after Shutdown returns).
func TestShutdownWaitsForHandshake(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	b := newGate()
	s := newServer(b)
	s.DrainGrace = 50 * time.Millisecond
	go s.Serve(ln)
	c, ch := tcpRequest(t, ln.Addr().String())
	defer c.Close()
	<-b.called

	done := make(chan int)
	go func() { done <- s.Shutdown(context.Background()) }()
	select {
	case <-done:
		t.Fatal("Shutdown returned while a handshake was in progress")
	case <-time.After(150 * time.Millisecond):
	}
	close(b.release)
	wantReply(t, ch, repSuccess)
	// The relay is young; Shutdown waits DrainGrace for it, then returns
	// with the connection still open.
	select {
	case open := <-done:
		if open != 1 {
			t.Fatalf("open = %d, want 1", open)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Shutdown did not return after DrainGrace")
	}
}

// The wait is bounded by ctx, and established relays older than
// DrainGrace are not waited for.
func TestShutdownBounded(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	b := newGate()
	s := newServer(b)
	s.DrainGrace = 20 * time.Millisecond
	go s.Serve(ln)
	close(b.release)
	relay, ch := tcpRequest(t, ln.Addr().String())
	defer relay.Close()
	wantReply(t, ch, repSuccess)
	time.Sleep(50 * time.Millisecond)

	t0 := time.Now()
	if open := s.Shutdown(context.Background()); open != 1 {
		t.Fatalf("open = %d, want 1", open)
	}
	if d := time.Since(t0); d > time.Second {
		t.Fatalf("Shutdown waited %v for an old relay", d)
	}

	// A handshake that never ends: ctx bounds the wait.
	ln2, _ := net.Listen("tcp4", "127.0.0.1:0")
	b2 := newGate()
	s2 := newServer(b2)
	go s2.Serve(ln2)
	c, _ := tcpRequest(t, ln2.Addr().String())
	defer c.Close()
	<-b2.called
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	t0 = time.Now()
	if open := s2.Shutdown(ctx); open != 1 {
		t.Fatalf("open = %d, want 1", open)
	}
	if d := time.Since(t0); d > time.Second {
		t.Fatalf("Shutdown ignored its deadline: %v", d)
	}
	close(b2.release)
}

// Serve after Shutdown does not start (a reload racing with SIGTERM).
func TestServeAfterShutdown(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	s := newServer(&fakeBackend{d: &fakeDialer{}})
	s.Shutdown(context.Background())
	done := make(chan struct{})
	go func() { s.Serve(ln); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Serve ran after Shutdown")
	}
}
