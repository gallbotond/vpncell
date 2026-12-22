package daemon

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gallbotond/vpncell/internal/brand"
	"github.com/gallbotond/vpncell/internal/control"
	"github.com/vishvananda/netlink"
)

// Issue #137: session and profile bookkeeping.

// bookDaemon is a daemon whose files are all in a temporary folder, enough
// to import WireGuard profiles.
func bookDaemon(t *testing.T) *Daemon {
	t.Helper()
	etc, run, state, ns := brand.EtcDir, brand.RunDir, brand.StateDir, brand.NetnsDir
	t.Cleanup(func() { brand.EtcDir, brand.RunDir, brand.StateDir, brand.NetnsDir = etc, run, state, ns })
	base := t.TempDir()
	brand.EtcDir, brand.RunDir = filepath.Join(base, "etc"), filepath.Join(base, "run")
	brand.StateDir, brand.NetnsDir = filepath.Join(base, "state"), filepath.Join(base, "netns")
	for _, d := range []string{brand.ProfilesDir(), brand.SecretsDir(), sessionsDir()} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	st, err := loadState()
	if err != nil {
		t.Fatal(err)
	}
	return &Daemon{
		log: slog.New(slog.NewTextHandler(io.Discard, nil)), ctx: context.Background(), events: newBroker(),
		state: st, rt: map[string]*rtProfile{}, removed: map[string]bool{}, sessions: newSessionTable(),
	}
}

const testWGConf = `[Interface]
PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE=
Address = 10.8.0.2/32
[Peer]
PublicKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAI=
Endpoint = 192.0.2.1:51820
AllowedIPs = 0.0.0.0/0
`

func wgImportReq(name string, replace bool) *control.ImportRequest {
	return &control.ImportRequest{Name: name, Kind: "wireguard", Config: testWGConf, Replace: replace, DefaultUser: "carol"}
}

// fakeSession records a live session: a process whose command line looks
// like a session helper's. The returned function ends it.
func fakeSession(t *testing.T, d *Daemon, id, profile, parent string, uid uint32) (end func()) {
	t.Helper()
	cmd := exec.Command("sh", "-c", "read x", "session-helper")
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	var once sync.Once
	end = func() { once.Do(func() { in.Close(); cmd.Wait() }) }
	t.Cleanup(end)
	r := &sessionRec{SessionInfo: control.SessionInfo{ID: id, Profile: profile, UID: uid, PID: cmd.Process.Pid, Parent: parent}, HelperPID: cmd.Process.Pid}
	d.sessions.add(r)
	waitFor(t, "the session "+id, func() bool { return d.sessions.live(r) })
	return end
}

// tree maps every file below dir to its content.
func tree(t *testing.T, dir string) map[string]string {
	t.Helper()
	m := map[string]string{}
	err := filepath.WalkDir(dir, func(p string, e os.DirEntry, err error) error {
		if err != nil || e.IsDir() {
			m[p] = "dir"
			return err
		}
		b, err := os.ReadFile(p)
		m[p] = string(b)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func sameTree(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if w, ok := b[k]; !ok || w != v {
			return false
		}
	}
	return true
}

// Item 1: a scope named like another user's session does not put the caller
// in that session.
func TestCallerSessionChecksUser(t *testing.T) {
	d := bookDaemon(t)
	fakeSession(t, d, "aaaaaaaaaaaa", "t-a", "", 1000)
	fakeSession(t, d, "bbbbbbbbbbbb", "t-b", "aaaaaaaaaaaa", 1000)
	old := readCgroup
	t.Cleanup(func() { readCgroup = old })
	cgroup := ""
	readCgroup = func(int32) ([]byte, error) { return []byte(cgroup), nil }
	as := func(uid uint32) *caller {
		return &caller{PeerCred: &control.PeerCred{PID: int32(os.Getpid()), UID: uid}, admin: uid == 0}
	}
	const (
		real = "0::/vpncell.slice/vpncell-sessions.slice/vpncell-s-t-b-1000-bbbbbbbbbbbb.scope\n"
		fake = "0::/user.slice/user-1001.slice/user@1001.service/app.slice/vpncell-s-t-b-1000-bbbbbbbbbbbb.scope\n"
	)
	for _, c := range []struct {
		name, cgroup string
		uid          uint32
		want         string
	}{
		{"own session", real, 1000, "bbbbbbbbbbbb"},
		{"root in a user's session (sudo)", real, 0, "bbbbbbbbbbbb"},
		{"another user's scope name", fake, 1001, ""},
		{"no session", "0::/user.slice\n", 1000, ""},
	} {
		cgroup = c.cgroup
		if got := d.callerSession(as(c.uid)); got != c.want {
			t.Errorf("%s: session %q, want %q", c.name, got, c.want)
		}
		// current and the marks of status follow it.
		cur := d.handleCurrent(as(c.uid)).Current
		if (cur.Session != nil) != (c.want != "") || (len(cur.Chain) == 2) != (c.want != "") {
			t.Errorf("%s: current = %+v", c.name, cur)
		}
		for _, s := range d.redactSessions(as(c.uid), d.sessions.list("")) {
			if s.Current != (c.want == s.ID) || s.Outer != (c.want != "" && s.ID == "aaaaaaaaaaaa") {
				t.Errorf("%s: marks of %s: current=%v outer=%v", c.name, s.ID, s.Current, s.Outer)
			}
		}
	}
}

// Item 2: import --replace refuses when the old settings cannot be read,
// and writes nothing.
func TestReplaceRefusesBrokenProfile(t *testing.T) {
	d := bookDaemon(t)
	if _, err := d.handleImport(wgImportReq("t-x", false)); err != nil {
		t.Fatal(err)
	}
	path := profilePath("t-x")
	good, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	broken := strings.Replace(string(good), `["carol"]`, `["alice"]`, 1) + "\n[routing]\nroutes = [\"10.0.0.0/8\"\n"
	if err := os.WriteFile(path, []byte(broken), 0o600); err != nil {
		t.Fatal(err)
	}
	before := tree(t, brand.EtcDir)
	req := wgImportReq("t-x", true)
	req.Config = strings.Replace(testWGConf, "192.0.2.1", "192.0.2.9", 1)
	refused := func(what string) {
		t.Helper()
		r, err := d.handleImport(req)
		if err == nil {
			t.Fatalf("%s: replaced: %+v", what, r.Report)
		}
		for _, want := range []string{path, "nothing was changed", "Fix the file", "vpncell remove t-x"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("%s: error lacks %q: %v", what, want, err)
			}
		}
	}
	refused("broken file")
	if !sameTree(before, tree(t, brand.EtcDir)) {
		t.Errorf("files changed:\n%v\n%v", before, tree(t, brand.EtcDir))
	}
	// Access flags do not help: [routing] and [socks] would still be lost.
	req.Users = []string{"alice"}
	refused("broken file, with --user")
	// A file that cannot be read at all is not a missing one.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	refused("unreadable file")

	// The fixed file works again and its settings are kept.
	os.Remove(path)
	if err := os.WriteFile(path, []byte(broken+"]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	req.Users = nil
	if _, err := d.handleImport(req); err != nil {
		t.Fatalf("after the fix: %v", err)
	}
	text, _ := os.ReadFile(path)
	if !strings.Contains(string(text), `["alice"]`) || !strings.Contains(string(text), "10.0.0.0/8") {
		t.Errorf("settings not kept:\n%s", text)
	}
}

// Item 3: the name of a removed profile is free again only when its last
// session has ended.
func TestImportWaitsForRemovedSessions(t *testing.T) {
	d := bookDaemon(t)
	end1 := fakeSession(t, d, "aaaaaaaaaaaa", "t-gone", "", 1000)
	end2 := fakeSession(t, d, "bbbbbbbbbbbb", "t-gone", "", 1001)
	refused := func(left string, sessions int) {
		t.Helper()
		for _, replace := range []bool{false, true} {
			_, err := d.handleImport(wgImportReq("t-gone", replace))
			var ce *control.Error
			if !errors.As(err, &ce) || ce.Code != control.ErrBusy || len(ce.Sessions) != sessions || !strings.Contains(ce.Message, left) {
				t.Fatalf("import (replace=%v) with %s: %v", replace, left, err)
			}
		}
		if _, err := os.Stat(profilePath("t-gone")); err == nil {
			t.Fatal("profile file written")
		}
	}
	refused("2 session(s)", 2)
	// Other names are not affected.
	if _, err := d.handleImport(wgImportReq("t-other", false)); err != nil {
		t.Fatalf("another name: %v", err)
	}
	end1()
	refused("1 session(s)", 1)
	end2()
	if _, err := d.handleImport(wgImportReq("t-gone", false)); err != nil {
		t.Fatalf("after the last session ended: %v", err)
	}
}

func testAddr(t *testing.T, cidr string) netlink.Addr {
	t.Helper()
	ip, ipn, err := net.ParseCIDR(cidr)
	if err != nil {
		t.Fatal(err)
	}
	ipn.IP = ip
	return netlink.Addr{IPNet: ipn, LinkIndex: 3}
}

// fakeAddrs replaces the watcher's netlink access and runs the watcher.
// onSub is called at every subscription, before the watcher lists the
// addresses again. The returned channel has each subscription's updates.
func fakeAddrs(t *testing.T, list func() ([]netlink.Addr, error), onSub func()) (<-chan chan<- netlink.AddrUpdate, *atomic.Int32) {
	t.Helper()
	oldSub, oldList, oldRetry := addrSubscribe, addrList, watchRetry
	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan struct{})
	t.Cleanup(func() {
		cancel()
		<-stopped
		addrSubscribe, addrList, watchRetry = oldSub, oldList, oldRetry
	})
	watchRetry = 10 * time.Millisecond
	addrList = list
	subs := make(chan chan<- netlink.AddrUpdate, 10)
	addrSubscribe = func(ch chan<- netlink.AddrUpdate, done <-chan struct{}, _ func(error)) error {
		onSub()
		go func() {
			<-done
			close(ch)
		}()
		subs <- ch
		return nil
	}
	var notified atomic.Int32
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	go func() {
		keepSubscribed(ctx, log, "address", watchAddrs(log, func() { notified.Add(1) }))
		close(stopped)
	}()
	return subs, &notified
}

// Item 4: when the addresses cannot be listed, the watcher tries again and
// then reports one change; the loss of an address is noticed afterwards.
func TestAddressWatchRetriesFailedList(t *testing.T) {
	known := testAddr(t, "192.0.2.5/24")
	for _, c := range []struct {
		name string
		fail int32 // the call of addrList that fails
	}{{"before subscribing", 1}, {"after subscribing", 2}} {
		t.Run(c.name, func(t *testing.T) {
			var calls atomic.Int32
			subs, notified := fakeAddrs(t, func() ([]netlink.Addr, error) {
				if calls.Add(1) == c.fail {
					return nil, netlink.ErrDumpInterrupted
				}
				return []netlink.Addr{known}, nil
			}, func() {})
			waitUntil(t, "one notification after the retry", func() bool { return notified.Load() == 1 })
			// The working subscription is the last one.
			ch := <-subs
			for len(subs) > 0 {
				ch = <-subs
			}
			ch <- netlink.AddrUpdate{LinkAddress: *known.IPNet, LinkIndex: 3, NewAddr: false}
			waitUntil(t, "the loss of the address", func() bool { return notified.Load() == 2 })
		})
	}
}

// Item 4: a change between subscribing and listing is reported once, also
// when its update arrives; an IPv6 link-local address still is no change.
func TestAddressWatchSeesChangeWhileStarting(t *testing.T) {
	known, added, ll := testAddr(t, "192.0.2.5/24"), testAddr(t, "2a02:db8::5/64"), testAddr(t, "fe80::5/64")
	for _, c := range []struct {
		name  string
		after []netlink.Addr // the addresses once subscribed
		upd   netlink.AddrUpdate
		want  int32
	}{
		{"address added", []netlink.Addr{known, added}, netlink.AddrUpdate{LinkAddress: *added.IPNet, LinkIndex: 3, NewAddr: true}, 1},
		{"address gone", nil, netlink.AddrUpdate{LinkAddress: *known.IPNet, LinkIndex: 3, NewAddr: false}, 1},
		{"link-local added", []netlink.Addr{known, ll}, netlink.AddrUpdate{LinkAddress: *ll.IPNet, LinkIndex: 3, NewAddr: true}, 0},
		{"nothing changed", []netlink.Addr{known}, netlink.AddrUpdate{LinkAddress: *known.IPNet, LinkIndex: 3, NewAddr: true}, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			var mu sync.Mutex
			now := []netlink.Addr{known}
			subs, notified := fakeAddrs(t, func() ([]netlink.Addr, error) {
				mu.Lock()
				defer mu.Unlock()
				return now, nil
			}, func() {
				mu.Lock()
				defer mu.Unlock()
				now = c.after
			})
			ch := <-subs
			ch <- c.upd
			if c.want > 0 {
				waitUntil(t, "a notification", func() bool { return notified.Load() >= c.want })
			}
			time.Sleep(50 * time.Millisecond)
			if n := notified.Load(); n != c.want {
				t.Fatalf("%d notifications, want %d", n, c.want)
			}
		})
	}
}
