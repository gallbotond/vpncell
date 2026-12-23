//go:build integration

package integration

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gallbotond/vpncell/internal/backend/ikev2"
	"github.com/gallbotond/vpncell/test/lab"
)

// IK5 (#96, DESIGN.md §4.6.9): the same profiles against a gateway that is
// not strongSwan. This libreswan offers no MOBIKE (test/lab/libreswan.go),
// so it also stands for the gateways without it.

const (
	ikGW4    = "ikgw4"
	ikGW4Idx = 53 // relay 127.0.99.53 and [::1], pools 10.203.53.0/24 and fd97:53::/112
)

func ikLibreswanLab(t *testing.T, variants ...lab.IKEVariant) (*lab.Server, map[string]*lab.IKELogin) {
	t.Helper()
	needIK(t)
	guardUserProfiles(t)
	ensureDown(t, "t-ik1", "t-ik2")
	s, logins, err := theLab.AddLibreswan(ikGW4, ikGW4Idx, variants...)
	t.Cleanup(func() { theLab.Remove(ikGW4) })
	if err != nil {
		t.Fatal(err)
	}
	if err := s.RelayIKE(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if t.Failed() {
			b, _ := os.ReadFile(s.Pluto.LogPath())
			i := max(0, strings.Index(string(b), "listening for IKE messages"))
			t.Logf("pluto's log:\n%s", b[max(i, len(b)-12000):])
		}
	})
	return s, logins
}

// TestIKEv2Libreswan: the logins that work with libreswan 5.2 (no EAP, see
// AddLibreswan), with ECDSA and RSA
// certificates, IPv6 inside and outside, and split routes.
func TestIKEv2Libreswan(t *testing.T) {
	split := []string{"10.99.0.0/24", "10.98.0.0/16", "fd99::/64"}
	s, logins := ikLibreswanLab(t,
		lab.IKEVariant{Name: "psk", Auth: "psk"},
		lab.IKEVariant{Name: "ecdsa", Auth: "pubkey"},
		lab.IKEVariant{Name: "rsa", Auth: "pubkey", RSA: true},
		lab.IKEVariant{Name: "only4", Auth: "psk", NoIPv6: true},
		lab.IKEVariant{Name: "split", Auth: "psk", LocalTS: split},
		lab.IKEVariant{Name: "over6", Auth: "pubkey", Over6: true},
	)
	if err := s.RelayIKE6(); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []ikLoginCase{
		{"psk", "psk", s.HostGateway, nil, true, "0.0.0.0/0 ::/0"},
		{"ecdsa certificates", "ecdsa", s.HostGateway, nil, true, "0.0.0.0/0 ::/0"},
		{"rsa certificates", "rsa", s.HostGateway, nil, true, "0.0.0.0/0 ::/0"},
		{"over ipv6", "over6", lab.IKEHostGateway6, nil, true, "0.0.0.0/0 ::/0"},
		{"gateway without ipv6", "only4", s.HostGateway, nil, false, "0.0.0.0/0"},
		{"ipv6 not wanted", "psk", s.HostGateway, []string{"ipv6 = false"}, false, "0.0.0.0/0"},
		{"split", "split", s.HostGateway, nil, true, strings.Join(split, " ")},
	} {
		t.Run(tc.name, func(t *testing.T) { checkIKLogin(t, s, logins[tc.login], "t-ik4", tc) })
	}
}

// TestIKEv2LibreswanReasons: libreswan's refusals, in status.
func TestIKEv2LibreswanReasons(t *testing.T) {
	s, logins := ikLibreswanLab(t,
		lab.IKEVariant{Name: "psk", Auth: "psk"},
		lab.IKEVariant{Name: "cert", Auth: "pubkey"},
		lab.IKEVariant{Name: "other", Auth: "pubkey"},
		lab.IKEVariant{Name: "esp", Auth: "psk", ESPProposals: []string{"aes256-sha2_512"}},
		lab.IKEVariant{Name: "ts", Auth: "psk", LocalTS: []string{"10.98.0.0/16"}},
		lab.IKEVariant{Name: "dns6", Auth: "psk", DNS6: true},
	)
	const p = "t-ik4"
	// swap is a login with one file of another one.
	swap := func(login, file, from string) *lab.IKELogin {
		l := *logins[login]
		l.Dir = t.TempDir()
		for _, f := range []string{"ca.pem", "client.pem", "client.key", "secret"} {
			src := logins[login].Dir
			if strings.Contains(file, f) {
				src = logins[from].Dir
			}
			b, err := os.ReadFile(filepath.Join(src, f))
			if err != nil {
				t.Fatal(err)
			}
			os.WriteFile(filepath.Join(l.Dir, f), b, 0o600)
		}
		return &l
	}
	for _, tc := range []struct {
		name  string
		l     *lab.IKELogin
		extra []string
		want  string
	}{
		{"wrong psk", swap("psk", "secret", "esp"), nil, "auth-failure"},
		{"wrong client certificate", swap("cert", "client.pem client.key", "other"), nil, "auth-failure"},
		{"another CA pinned", swap("cert", "ca.pem", "other"), nil, "server-cert"},
		{"ike proposal", logins["psk"], []string{`ike_proposals = ["aes128-sha1-modp1536"]`}, "no-proposal"},
		{"esp proposal", logins["esp"], []string{`esp_proposals = ["aes128gcm16"]`}, "no-proposal"},
		{"selectors", logins["ts"], []string{`remote_ts = ["10.99.0.0/24"]`}, "no-selectors"},
		// Not a refusal: libreswan's answer is malformed, and charon drops it.
		{"ipv6 dns", logins["dns6"], nil, "bad-answer"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			importIKLogin(t, p, s.HostGateway, tc.l, tc.extra...)
			if r := root(t, "up", p); r.code == 0 {
				t.Fatalf("up succeeded: %v", r)
			}
			st := statusOf(t, p)
			if st.Reason != tc.want || st.ReasonText == "" || st.Hint == "" || st.State == "up" {
				t.Errorf("reason %q, want %s (%+v)", st.Reason, tc.want, st)
			}
			t.Logf("%s: %s", st.Reason, st.ReasonText)
			probeBlocked(t, p, marker())
		})
	}
}

// TestIKEv2LibreswanRobust: rekeys from both sides, a NAT that loses its
// mapping without MOBIKE to help, and a gateway that stops, crashes or ends
// the tunnel.
func TestIKEv2LibreswanRobust(t *testing.T) {
	s, logins := ikLibreswanLab(t, lab.IKEVariant{Name: "cert", Auth: "pubkey"})
	const p = "t-ik4"
	before := mustHostState(t)
	importIKLogin(t, p, s.HostGateway, logins["cert"])
	start := func(t *testing.T) *loop {
		t.Helper()
		ensureUp(t, p)
		l := startLoop(t, p)
		t.Cleanup(l.stop)
		waitFor(t, 20*time.Second, "loop ok", func() bool { return l.okCount() > 0 })
		l.reset()
		return l
	}
	sa := func(t *testing.T) ikev2.SA {
		t.Helper()
		for _, s := range viciSAs(t, p) {
			if s.IsEstablished() {
				return s
			}
		}
		return ikev2.SA{}
	}
	back := func(t *testing.T, l *loop, limit time.Duration, what string) {
		t.Helper()
		t0 := time.Now()
		l.reset()
		waitFor(t, limit, "traffic after "+what, func() bool { return l.okCount() > 0 })
		waitFor(t, 20*time.Second, "up after "+what, func() bool { return statusOf(t, p).State == "up" })
		t.Logf("%s: traffic after %s", what, time.Since(t0).Round(time.Second))
	}
	whack := func(t *testing.T, args ...string) {
		t.Helper()
		if out, err := s.Pluto.Whack(args...); err != nil {
			t.Fatalf("%v %s", err, out)
		}
	}
	for _, tc := range []struct {
		name  string
		child bool
		do    func(t *testing.T)
	}{
		{"ike rekey by vpncell", false, func(t *testing.T) { ikVici(t, "rekey", "ike", "vpncell-"+p) }},
		{"child rekey by vpncell", true, func(t *testing.T) { ikVici(t, "rekey", "child", "vpncell-"+p) }},
		{"ike rekey by the gateway", false, func(t *testing.T) { whack(t, "--rekey-ike", "--name", "cert", "--asynchronous") }},
		{"child rekey by the gateway", true, func(t *testing.T) { whack(t, "--rekey-child", "--name", "cert", "--asynchronous") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := start(t)
			old := sa(t)
			c, _ := old.Installed()
			tc.do(t)
			waitFor(t, 15*time.Second, tc.name, func() bool {
				n := sa(t)
				if !tc.child {
					return n.IsEstablished() && n.SPI != old.SPI
				}
				k, ok := n.Installed()
				return ok && k.UniqueID != c.UniqueID
			})
			time.Sleep(3 * time.Second)
			if !l.alive() || l.failCount() > 0 || l.okCount() == 0 {
				t.Errorf("traffic interrupted: ok=%d fail=%d", l.okCount(), l.failCount())
			}
			ifid := xfrmIfID(t, statusOf(t, p).Interface)
			waitFor(t, 15*time.Second, "only the new SAs", func() bool {
				sas, _, _ := assertHostXfrm(t, ifid)
				return sas[ifid] == 2
			})
		})
	}
	t.Run("nat rebinding", func(t *testing.T) {
		l := start(t)
		s.RebindIKERelay()
		back(t, l, 120*time.Second, "NAT rebinding")
	})
	t.Run("gateway ends the tunnel", func(t *testing.T) {
		l := start(t)
		old := sa(t)
		whack(t, "--terminate", "--name", "cert")
		waitFor(t, 20*time.Second, "the end", func() bool { return sa(t).UniqueID != old.UniqueID })
		back(t, l, 60*time.Second, "the gateway ended the tunnel")
	})
	t.Run("gateway restarted", func(t *testing.T) {
		l := start(t)
		s.Pluto.Stop()
		if err := s.Pluto.Restart(); err != nil {
			t.Fatal(err)
		}
		back(t, l, 60*time.Second, "the gateway's restart")
	})
	t.Run("gateway crashed", func(t *testing.T) {
		// No goodbye, and it knows nothing of the tunnel afterwards: DPD.
		l := start(t)
		if err := s.Pluto.Crash(); err != nil {
			t.Fatal(err)
		}
		if err := s.Pluto.Restart(); err != nil {
			t.Fatal(err)
		}
		back(t, l, 130*time.Second, "the gateway's crash")
	})
	ensureDown(t, p)
	if d := lab.DiffState(before, mustHostState(t)); len(d) > 0 {
		t.Errorf("host namespace changed:\n%s", strings.Join(d, "\n"))
	}
}
