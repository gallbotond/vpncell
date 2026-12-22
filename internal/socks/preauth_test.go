package socks

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

func listen(t *testing.T, s *Server) string {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Stop)
	go s.Serve(ln)
	return ln.Addr().String()
}

func dialIdle(t *testing.T, addr string) net.Conn {
	t.Helper()
	c, err := net.Dial("tcp4", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

// closedWithin reports whether the server closes c within d.
func closedWithin(c net.Conn, d time.Duration) bool {
	err := readErr(c, d)
	var ne net.Error
	return err != nil && !(errors.As(err, &ne) && ne.Timeout())
}

func readErr(c net.Conn, d time.Duration) error {
	c.SetReadDeadline(time.Now().Add(d))
	_, err := c.Read(make([]byte, 1))
	return err
}

// Connections that never log in fill their budget many times over; a real
// client still gets through, and a logged-in connection is not touched
// (issue #136, item 5).
func TestIdleConnectionsDoNotBlockClients(t *testing.T) {
	s := newServer(&fakeBackend{d: &fakeDialer{}})
	s.MaxPreAuth, s.PreAuthGrace, s.PreAuthTimeout = 4, time.Millisecond, time.Minute
	addr := listen(t, s)

	relay, ch := tcpRequest(t, addr)
	defer relay.Close()
	wantReply(t, ch, repSuccess)

	var idle []net.Conn
	for i := 0; i < 40; i++ {
		idle = append(idle, dialIdle(t, addr))
	}
	c, ch := tcpRequest(t, addr)
	defer c.Close()
	wantReply(t, ch, repSuccess)

	// Reset, not closed: a client that keeps its end open must not keep the
	// local port.
	if err := readErr(idle[0], 5*time.Second); !errors.Is(err, syscall.ECONNRESET) {
		t.Errorf("the oldest idle connection: %v, want a reset", err)
	}
	if closedWithin(relay, 100*time.Millisecond) {
		t.Error("a logged-in connection was closed to make room")
	}
	s.mu.Lock()
	n := s.preAuth.Len()
	s.mu.Unlock()
	if n > s.MaxPreAuth {
		t.Errorf("%d connections without a login, limit %d", n, s.MaxPreAuth)
	}
}

// A burst of real clients larger than the budget waits; none is closed.
func TestBurstOfClientsIsNotCut(t *testing.T) {
	s := newServer(&fakeBackend{d: &fakeDialer{}})
	s.MaxPreAuth, s.PreAuthGrace = 2, 10*time.Second
	addr := listen(t, s)
	var wg sync.WaitGroup
	for i := 0; i < 100; i++ {
		c, ch := tcpRequest(t, addr)
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer c.Close()
			if got := <-ch; got != repSuccess {
				t.Errorf("reply %#x", got)
			}
		}()
	}
	wg.Wait()
}

func TestPreAuthTimeout(t *testing.T) {
	g := newGate()
	s := newServer(g)
	s.PreAuthTimeout = 200 * time.Millisecond
	addr := listen(t, s)

	if err := readErr(dialIdle(t, addr), 5*time.Second); !errors.Is(err, syscall.ECONNRESET) {
		t.Fatalf("a connection without a login after PreAuthTimeout: %v, want a reset", err)
	}
	// The short time is for the login only, not for the request after it.
	c, ch := tcpRequest(t, addr)
	defer c.Close()
	<-g.called
	time.Sleep(2 * s.PreAuthTimeout)
	close(g.release)
	wantReply(t, ch, repSuccess)
}

// MaxConns counts the logged-in connections, and a closed one frees its
// place.
func TestMaxConnsCountsLoggedIn(t *testing.T) {
	s := newServer(&fakeBackend{d: &fakeDialer{}})
	s.MaxConns = 1
	addr := listen(t, s)
	for i := 0; i < 5; i++ {
		dialIdle(t, addr)
	}
	first, ch := tcpRequest(t, addr)
	wantReply(t, ch, repSuccess)
	second, ch := tcpRequest(t, addr)
	defer second.Close()
	wantReply(t, ch, 0xff)
	s.CloseActive()
	first.Close()
	deadline := time.Now().Add(5 * time.Second)
	for s.conns.Load() != 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	third, ch := tcpRequest(t, addr)
	defer third.Close()
	wantReply(t, ch, repSuccess)
}

type panicBackend struct{}

func (panicBackend) Get(context.Context) (Dialer, *Resolver, error) { panic("test panic") }

func TestPanicEndsOnlyItsConnection(t *testing.T) {
	var log bytes.Buffer
	s := newServer(panicBackend{})
	s.Log = slog.New(slog.NewTextHandler(&log, nil))
	in := append(auth("user", "pass"), 5, 1, 0, 1, 10, 0, 0, 1, 0, 80)
	a, b := net.Pipe()
	go a.Write(in)
	go io.Copy(io.Discard, a)
	s.handle(b) // returns
	if !strings.Contains(log.String(), "test panic") {
		t.Errorf("not logged: %s", log.String())
	}
	if s.conns.Load() != 0 || len(s.active) != 0 || s.preAuth.Len() != 0 {
		t.Errorf("left behind: %d logged in, %d active, %d without a login", s.conns.Load(), len(s.active), s.preAuth.Len())
	}
}

// Whatever a client without a login does wrong, it is reset (see reset),
// and it still gets the reply that says why.
func TestRefusedClientsAreReset(t *testing.T) {
	addr := listen(t, newServer(&fakeBackend{d: &fakeDialer{}}))
	for _, x := range []struct {
		name     string
		in, want []byte
	}{
		{"not SOCKS", []byte("GE"), nil},
		{"no password method", []byte{5, 1, 0}, []byte{5, 0xff}},
		{"wrong password", auth("user", "nope"), []byte{5, 2, 1, 1}},
	} {
		for i := 0; i < 100; i++ {
			c := dialIdle(t, addr)
			c.SetDeadline(time.Now().Add(5 * time.Second))
			c.Write(x.in)
			got, err := io.ReadAll(c)
			if !bytes.Equal(got, x.want) || !errors.Is(err, syscall.ECONNRESET) {
				t.Fatalf("%s: got %v, %v; want %v and a reset", x.name, got, err, x.want)
			}
		}
	}
}
