package daemon

import (
	"bytes"
	"context"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gallbotond/vpncell/internal/backend"
	"github.com/gallbotond/vpncell/internal/control"
	"github.com/gallbotond/vpncell/internal/profile"
)

// syncBuffer is a log target several goroutines write to.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// controlDaemon serves a control socket for a daemon with one profile that
// the test's user may use. sessions is nil on purpose: a request that lists
// sessions panics.
func controlDaemon(t *testing.T) (*Daemon, string, *syncBuffer) {
	t.Helper()
	if os.Getuid() == 0 {
		t.Skip("root is not limited")
	}
	log := &syncBuffer{}
	ctx, cancel := context.WithCancel(context.Background())
	p := &profile.Profile{Name: "t-dos", Backend: profile.BackendWireGuard}
	p.Access.Users = []string{strconv.Itoa(os.Getuid())}
	d := &Daemon{
		log: slog.New(slog.NewTextHandler(log, nil)), ctx: ctx, events: newBroker(),
		profiles: map[string]*profile.Profile{p.Name: p},
		rt:       map[string]*rtProfile{p.Name: {name: p.Name}},
	}
	path := filepath.Join(t.TempDir(), "c.sock")
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cancel(); ln.Close() })
	go d.serveControl(ln)
	return d, path, log
}

func hello(t *testing.T, path string) (*control.Conn, control.Response) {
	t.Helper()
	c, err := control.Dial(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	c.Unix().SetDeadline(time.Now().Add(10 * time.Second))
	c.Send(control.Request{Type: "hello", Version: control.Version})
	var r control.Response
	if _, err := c.RecvInto(&r); err != nil {
		t.Fatal(err)
	}
	return c, r
}

func request(c *control.Conn, req control.Request) (control.Response, error) {
	var r control.Response
	if err := c.Send(req); err != nil {
		return r, err
	}
	_, err := c.RecvInto(&r)
	return r, err
}

// Item 1: a panic costs the client its connection, not the daemon.
func TestPanicClosesOnlyItsConnection(t *testing.T) {
	d, path, log := controlDaemon(t)
	bad, _ := hello(t, path)
	other, _ := hello(t, path)
	if r, err := request(bad, control.Request{Type: "down", Profile: "t-dos", Force: true}); err == nil {
		t.Fatalf("the test request did not panic: %+v", r)
	}
	if !strings.Contains(log.String(), "panic") || !strings.Contains(log.String(), "control.go") {
		t.Errorf("no panic with a stack in the log:\n%s", log.String())
	}
	if r, err := request(other, control.Request{Type: "list"}); err != nil || len(r.Profiles) != 1 {
		t.Fatalf("another connection after the panic: %+v, %v", r, err)
	}
	other.Close()
	waitFor(t, "the slots to be free", func() bool {
		d.conns.mu.Lock()
		defer d.conns.mu.Unlock()
		return len(d.conns.open) == 0
	})
}

// The per-profile goroutines of status are not covered by the recover of
// the connection: the profile is shown as failed and the reply still comes.
func TestPanicInStatus(t *testing.T) {
	_, path, log := controlDaemon(t)
	c, _ := hello(t, path)
	r, err := request(c, control.Request{Type: "status"})
	if err != nil || len(r.Status) != 1 {
		t.Fatalf("status = %+v, %v", r, err)
	}
	if s := r.Status[0]; s.Name != "t-dos" || !strings.HasPrefix(s.State, "failed: internal error") {
		t.Errorf("status = %+v", s)
	}
	if !strings.Contains(log.String(), "profile=t-dos") {
		t.Errorf("log:\n%s", log.String())
	}
}

type panicBackend struct{ backend.Backend }

func (panicBackend) Status(context.Context, *profile.Profile, string) (backend.Status, error) {
	panic("test panic")
}

// A recovered panic must not leave the profile locked.
func TestPanicReleasesProfileLock(t *testing.T) {
	d, _, _ := controlDaemon(t)
	d.backends = map[string]backend.Backend{profile.BackendWireGuard: panicBackend{}}
	r := d.allProfiles()[0]
	func() {
		defer func() {
			if recover() == nil {
				t.Error("no panic")
			}
		}()
		d.tryRefreshStatus(r.p, r.rt)
	}()
	if !r.rt.op.TryLock() {
		t.Fatal("rt.op is still held after the panic")
	}
}

// Item 2: profiles come and go while clients list them. With a second
// lookup of the runtime state this dereferenced nil.
func TestListWhileProfilesChange(t *testing.T) {
	d, _, _ := controlDaemon(t)
	c := &caller{PeerCred: &control.PeerCred{}, admin: true}
	p := d.profiles["t-dos"]
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			d.mu.Lock()
			if d.rt[p.Name] == nil {
				d.profiles[p.Name], d.rt[p.Name] = p, &rtProfile{name: p.Name}
			} else {
				delete(d.profiles, p.Name)
				delete(d.rt, p.Name)
			}
			d.mu.Unlock()
		}
	}()
	for i := 0; i < 20000; i++ {
		d.handleList(c)
	}
	close(stop)
	wg.Wait()
}

// Item 3.
func TestControlConnectionLimit(t *testing.T) {
	d, path, log := controlDaemon(t)
	for i := 0; i < maxConnsPerUID; i++ {
		if _, r := hello(t, path); r.Type != "hello" {
			t.Fatalf("connection %d refused: %+v", i, r)
		}
	}
	for i := 0; i < 3; i++ {
		c, r := refused(t, path)
		if r.Error == nil || r.Error.Code != control.ErrDenied || !strings.Contains(r.Error.Message, "too many open connections") {
			t.Fatalf("one connection too many got %+v", r)
		}
		c.Close()
	}
	if n := strings.Count(log.String(), "too many control connections"); n != 1 {
		t.Errorf("%d log lines for 3 refusals, want 1", n)
	}
	// A place is free again when a connection ends.
	d.conns.release(uint32(os.Getuid()))
	if _, r := hello(t, path); r.Type != "hello" {
		t.Fatalf("after a release: %+v", r)
	}
}

func refused(t *testing.T, path string) (*control.Conn, control.Response) {
	t.Helper()
	c, err := control.Dial(path)
	if err != nil {
		t.Fatal(err)
	}
	c.Unix().SetDeadline(time.Now().Add(10 * time.Second))
	var r control.Response
	if _, err := c.RecvInto(&r); err != nil {
		t.Fatal(err)
	}
	return c, r
}

func TestConnLimiter(t *testing.T) {
	var l connLimiter
	if !l.acquire(1000, 2) || !l.acquire(1000, 2) || l.acquire(1000, 2) {
		t.Fatal("limit of 2 not kept")
	}
	if !l.acquire(1001, 2) {
		t.Fatal("another user is limited too")
	}
	for i := 0; i < 10; i++ {
		if !l.acquire(0, 2) {
			t.Fatal("root is limited")
		}
	}
	l.release(1000)
	if !l.acquire(1000, 2) {
		t.Fatal("release did not free a place")
	}
}

// Item 4: who may use a profile is decided without d.mu, which every SOCKS
// request needs. A profile whose access check blocks stands for a slow LDAP
// server; here the check itself takes d.mu, and would deadlock.
func TestVisibleProfilesDoesNotHoldLock(t *testing.T) {
	d, _, _ := controlDaemon(t)
	c := &caller{PeerCred: &control.PeerCred{UID: 1}}
	done := make(chan struct{})
	old := mayUse
	mayUse = func(*caller, *profile.Profile) bool {
		d.getProfile("t-dos")
		return true
	}
	defer func() { mayUse = old }()
	go func() {
		defer close(done)
		if n := len(d.visibleProfiles(c)); n != 1 {
			t.Errorf("%d profiles", n)
		}
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("visibleProfiles checks access with d.mu held")
	}
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); !ok(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("timeout waiting for %s", what)
		}
	}
}
