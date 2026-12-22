//go:build integration

package integration

import (
	"context"
	"io"
	"log/slog"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/gallbotond/vpncell/internal/backend/ikev2"
	"github.com/gallbotond/vpncell/internal/profile"
	"github.com/gallbotond/vpncell/test/lab"
	"github.com/strongswan/govici/vici"
)

// IK4 (#95, DESIGN.md §4.6.9): what happens to a running IKEv2 tunnel.
// Overlap with the other backends, daemon restarts and kill -9 of vpncelld
// during traffic run in the shared scenarios (ikLabSets). Address changes
// are in test/ikspike (TestRobustness): this host's addresses never change
// for a test.

// ikVici runs one vici command on vpncell's charon.
func ikVici(t testing.TB, cmd string, kv ...string) {
	t.Helper()
	s, err := vici.NewSession(vici.WithSocketPath("/run/vpncell/charon.vici"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	m := vici.NewMessage()
	for i := 0; i < len(kv); i += 2 {
		m.Set(kv[i], kv[i+1])
	}
	if _, err := s.Call(context.Background(), cmd, m); err != nil {
		t.Fatalf("vici %s: %v", cmd, err)
	}
}

// TestIKEv2Robust: rekeys, reauthentication, a NAT that loses its mapping,
// a gateway that dies or forgets the tunnel, entries flushed from the
// kernel, and a restart of charon, each during traffic.
func TestIKEv2Robust(t *testing.T) {
	needIK(t)
	guardUserProfiles(t)
	s, logins := ikLoginsLab(t,
		lab.IKEVariant{Name: "psk", Auth: "psk"},
		lab.IKEVariant{Name: "pw", Auth: "eap-mschapv2"},
		// vpncell logs in again 90 s before the end: 10 s after the login.
		lab.IKEVariant{Name: "lease", Auth: "psk", ReauthTime: "100s"},
		lab.IKEVariant{Name: "pwlease", Auth: "eap-mschapv2", ReauthTime: "100s"},
	)
	const p = "t-ik3"
	ensureDown(t, "t-ik1", "t-ik2")
	before := mustHostState(t)
	relayOff := false
	relay := func(t *testing.T, on bool) {
		t.Helper()
		if !on {
			s.StopIKERelay()
		} else if relayOff {
			if err := s.RelayIKE(); err != nil {
				t.Fatal(err)
			}
		}
		relayOff = !on
	}
	start := func(t *testing.T, login string) *loop {
		t.Helper()
		importIKLogin(t, p, s.HostGateway, logins[login])
		ensureUp(t, p)
		l := startLoop(t, p)
		t.Cleanup(l.stop)
		waitFor(t, 20*time.Second, "loop ok", func() bool { return l.okCount() > 0 })
		l.reset()
		return l
	}
	sa := func(t *testing.T) ikev2.SA {
		t.Helper()
		// Not one that is only being set up (a new login).
		for _, s := range viciSAs(t, p) {
			if s.IsEstablished() {
				return s
			}
		}
		return ikev2.SA{}
	}
	// steady: the traffic did not notice.
	steady := func(t *testing.T, l *loop, what string) {
		t.Helper()
		if !l.alive() || l.failCount() > 0 || l.okCount() == 0 {
			t.Errorf("%s: traffic interrupted: ok=%d fail=%d", what, l.okCount(), l.failCount())
		}
		if st := statusOf(t, p); st.State != "up" {
			t.Errorf("%s: %+v", what, st)
		}
	}
	// back waits until traffic flows again and logs how long that took.
	back := func(t *testing.T, l *loop, limit time.Duration, what string) {
		t.Helper()
		t0 := time.Now()
		l.reset()
		waitFor(t, limit, "traffic after "+what, func() bool { return l.okCount() > 0 })
		waitFor(t, 20*time.Second, "up after "+what, func() bool { return statusOf(t, p).State == "up" })
		t.Logf("%s: traffic after %s", what, time.Since(t0).Round(time.Second))
		ifid := xfrmIfID(t, statusOf(t, p).Interface)
		waitFor(t, 15*time.Second, "only the new tunnel's SAs", func() bool {
			sas, _, _ := assertHostXfrm(t, ifid)
			return sas[ifid] == 2
		})
	}

	t.Run("rekey", func(t *testing.T) {
		l := start(t, "pw")
		old := sa(t)
		c, _ := old.Installed()
		ikVici(t, "rekey", "ike", "vpncell-"+p)
		waitFor(t, 10*time.Second, "IKE_SA rekeyed", func() bool { n := sa(t); return n.IsEstablished() && n.SPI != old.SPI })
		ikVici(t, "rekey", "child", "vpncell-"+p)
		waitFor(t, 10*time.Second, "CHILD_SA rekeyed", func() bool {
			n, ok := sa(t).Installed()
			return ok && n.UniqueID != c.UniqueID
		})
		time.Sleep(3 * time.Second)
		steady(t, l, "rekey")
		assertHostXfrm(t, xfrmIfID(t, statusOf(t, p).Interface)) // the new SAs have the if_id too
	})
	t.Run("nat rebinding", func(t *testing.T) {
		l := start(t, "pw")
		old := sa(t)
		s.RebindIKERelay()
		back(t, l, 10*time.Second, "NAT rebinding")
		if n := sa(t); n.UniqueID != old.UniqueID {
			t.Errorf("IKE_SA %s was replaced by %s", old.UniqueID, n.UniqueID)
		}
	})
	t.Run("reauthentication", func(t *testing.T) {
		l := start(t, "lease")
		old := sa(t)
		// The gateway uses the new SAs when it sends its answer; vpncell's
		// charon takes that answer 50 ms later (receive_delay). Packets of the
		// gateway in between are lost: one every 10 ms shows how many.
		type result struct {
			out string
			err error
		}
		ping := make(chan result, 1)
		go func() {
			out, err := netnsExec(p, "ping", "-q", "-i", "0.01", "-w", "14", "10.99.0.10")
			ping <- result{out, err}
		}()
		waitFor(t, 30*time.Second, "a new login", func() bool { n := sa(t); return n.IsEstablished() && n.UniqueID != old.UniqueID })
		n := sa(t).UniqueID
		r := <-ping
		var sent, got int
		if m := regexp.MustCompile(`(\d+) packets transmitted, (\d+) received`).FindStringSubmatch(r.out); m != nil {
			sent, _ = strconv.Atoi(m[1])
			got, _ = strconv.Atoi(m[2])
		}
		t.Logf("%d of %d pings lost, one every 10 ms", sent-got, sent)
		if sent < 500 || sent-got > 15 {
			t.Errorf("reauthentication interrupts the tunnel for more than 150 ms: %v %s", r.err, r.out)
		}
		// A request can fall into the gap (curl gives up after 1 s).
		if !l.alive() || l.failCount() > 1 || l.okCount() == 0 {
			t.Errorf("traffic interrupted: ok=%d fail=%d", l.okCount(), l.failCount())
		}
		if st := statusOf(t, p); st.State != "up" {
			t.Errorf("%+v", st)
		}
		// Not again and again (over_time).
		if m := sa(t).UniqueID; m != n {
			t.Errorf("logged in again after some seconds: IKE_SA %s, %s", n, m)
		}
	})
	t.Run("reauthentication with a password", func(t *testing.T) {
		// The password is not in charon, so the tunnel stays until the
		// gateway ends it; then the daemon logs in.
		l := start(t, "pwlease")
		old := sa(t)
		waitFor(t, 130*time.Second, "the gateway ends the tunnel", func() bool { return sa(t).UniqueID != old.UniqueID })
		if n := l.failCount(); n > 0 {
			t.Logf("%d failures so far", n)
		}
		back(t, l, 30*time.Second, "the end of the login")
	})
	t.Run("flushed", func(t *testing.T) {
		// What another IPsec program's flush does to this tunnel (only
		// this profile's entries here: the tables are the host's).
		l := start(t, "psk")
		ifid := xfrmIfID(t, statusOf(t, p).Interface)
		if n, _, err := ikev2.CleanupXFRM(slog.New(slog.NewTextHandler(io.Discard, nil)), ifid); err != nil || n == 0 {
			t.Fatalf("deleted %d SAs: %v", n, err)
		}
		time.Sleep(time.Second)
		back(t, l, 40*time.Second, "the flush")
	})
	for _, login := range []string{"psk", "pw"} {
		t.Run("gateway forgot the tunnel, "+login, func(t *testing.T) {
			// As after a long suspend. The daemon's check after a resume is
			// run from here: it finds out much sooner than DPD (up to 77 s).
			l := start(t, login)
			relay(t, false)
			err := s.DropIKE(login)
			relay(t, true)
			if err != nil {
				t.Fatal(err)
			}
			st := statusOf(t, p)
			b := ikev2.New(slog.New(slog.NewTextHandler(testWriter{t}, nil)), "")
			b.OnHostNetworkChange(context.Background(), &profile.Profile{Name: p}, st.Interface)
			back(t, l, 40*time.Second, "the check")
		})
	}
	t.Run("check of a tunnel that works", func(t *testing.T) {
		l := start(t, "pw")
		old := sa(t)
		b := ikev2.New(slog.New(slog.NewTextHandler(testWriter{t}, nil)), "")
		b.OnHostNetworkChange(context.Background(), &profile.Profile{Name: p}, statusOf(t, p).Interface)
		time.Sleep(15 * time.Second)
		steady(t, l, "the check")
		if n := sa(t); n.UniqueID == "" || n.SPI == old.SPI {
			t.Errorf("no request was sent: %+v", n)
		}
	})
	t.Run("dead gateway", func(t *testing.T) {
		l := start(t, "psk")
		relay(t, false)
		defer relay(t, true)
		t0 := time.Now()
		waitFor(t, 100*time.Second, "charon gives the gateway up", func() bool { return !sa(t).IsEstablished() })
		t.Logf("given up after %s", time.Since(t0).Round(time.Second))
		waitFor(t, 70*time.Second, "the reason", func() bool { return statusOf(t, p).Reason == "unreachable" })
		relay(t, true)
		back(t, l, 90*time.Second, "the gateway's return")
	})
	t.Run("charon restarted", func(t *testing.T) {
		// Two profiles; another profile's tunnel comes back too.
		l := start(t, "pw")
		ensureUp(t, "t-ik1")
		defer ensureDown(t, "t-ik1")
		pid := charonMainPID(t)
		if out, err := sh("systemctl restart vpncell-charon.service"); err != nil {
			t.Fatalf("%v %s", err, out)
		}
		if n := charonMainPID(t); n == pid || n < 2 {
			t.Fatalf("charon %d -> %d", pid, n)
		}
		back(t, l, 60*time.Second, "charon's restart")
		waitFor(t, 60*time.Second, "the other profile", func() bool {
			return inProfile(t, userAllowed, "t-ik1", "curl", "-sS", "-m", "3", "http://10.99.0.10/").code == 0
		})
	})
	t.Run("charon and vpncelld killed", func(t *testing.T) {
		l := start(t, "pw")
		syscall.Kill(charonMainPID(t), syscall.SIGKILL)
		if out, err := sh("systemctl kill -s KILL vpncelld"); err != nil {
			t.Fatalf("%v %s", err, out)
		}
		time.Sleep(time.Second)
		waitFor(t, 20*time.Second, "daemon back", func() bool { return root(t, "list").code == 0 })
		waitFor(t, 60*time.Second, "a new tunnel", func() bool { return statusOf(t, p).State == "up" && sa(t).IsEstablished() })
		back(t, l, 30*time.Second, "both were killed")
	})
	if d := lab.DiffState(before, mustHostState(t)); len(d) > 0 {
		t.Errorf("host namespace changed:\n%s", strings.Join(d, "\n"))
	}
}

type testWriter struct{ t *testing.T }

func (w testWriter) Write(b []byte) (int, error) {
	w.t.Log(strings.TrimSpace(string(b)))
	return len(b), nil
}
