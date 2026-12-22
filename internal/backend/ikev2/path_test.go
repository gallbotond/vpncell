package ikev2

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
)

// fakePath is charon and the kernel for checkPath.
type fakePath struct {
	first, then []SA // before and after the probe
	stale, away bool
	probeErr    error
	probes      int
	terminated  string
	looks       int
	awayLater   bool
}

func (f *fakePath) sas(context.Context) ([]SA, error) {
	f.looks++
	if f.probes == 0 {
		return f.first, nil
	}
	return f.then, nil
}
func (f *fakePath) probe(context.Context) error { f.probes++; return f.probeErr }
func (f *fakePath) terminate(_ context.Context, sa SA) error {
	f.terminated = sa.UniqueID
	return nil
}
func (f *fakePath) reachable(SA) bool   { return !f.away && !(f.awayLater && f.probes > 0) }
func (f *fakePath) sourceLocal(SA) bool { return !f.stale }

func TestCheckPath(t *testing.T) {
	w, s, st := checkWait, staleWait, checkStep
	checkWait, staleWait, checkStep = 60*time.Millisecond, 30*time.Millisecond, 5*time.Millisecond
	defer func() { checkWait, staleWait, checkStep = w, s, st }()
	child := []ChildSA{{State: "INSTALLED"}}
	sa := func(id, spi string, active ...string) []SA {
		return []SA{{UniqueID: id, State: "ESTABLISHED", SPI: spi, Active: active, Children: child}}
	}
	for _, tc := range []struct {
		name   string
		io     fakePath
		drop   string // the IKE_SA that is terminated
		probes int
		log    string
	}{
		{"answers", fakePath{first: sa("1", "a"), then: sa("1", "b")}, "", 1, "works"},
		// A gateway that refuses the rekey answered too.
		{"refuses the rekey", fakePath{first: sa("1", "a"), then: sa("1", "a")}, "", 1, "works"},
		{"no answer", fakePath{first: sa("1", "a"), then: sa("1", "a", "IKE_REKEY")}, "1", 1, "does not answer"},
		// IKE goes on from the new address, ESP does not (no MOBIKE, and the
		// login needs the password).
		{"stale ESP address", fakePath{first: sa("1", "a"), then: sa("1", "b"), stale: true}, "1", 1, "no longer has"},
		// charon logged in again by itself.
		{"new IKE_SA", fakePath{first: sa("1", "a"), then: sa("2", "c")}, "", 1, "works"},
		{"new IKE_SA, dead", fakePath{first: sa("1", "a"), then: append(sa("2", "a", "IKE_REKEY"), sa("3", "a")...)}, "2", 1, "does not answer"},
		{"offline", fakePath{first: sa("1", "a"), away: true}, "", 0, ""},
		{"offline during the check", fakePath{first: sa("1", "a"), then: sa("1", "a", "IKE_REKEY"), awayLater: true}, "", 1, ""},
		{"no tunnel", fakePath{}, "", 0, ""},
		{"gone during the check", fakePath{first: sa("1", "a")}, "", 1, ""},
		{"connecting", fakePath{first: []SA{{UniqueID: "1", State: "CONNECTING"}}}, "", 0, ""},
		{"probe fails", fakePath{first: sa("1", "a"), then: sa("1", "a"), probeErr: errors.New("x")}, "", 1, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var log bytes.Buffer
			b := New(slog.New(slog.NewTextHandler(&log, &slog.HandlerOptions{Level: slog.LevelDebug})), "")
			b.checkPath(context.Background(), "corp", &tc.io)
			if tc.io.terminated != tc.drop || tc.io.probes != tc.probes {
				t.Errorf("terminated %q, want %q; %d probes, want %d", tc.io.terminated, tc.drop, tc.io.probes, tc.probes)
			}
			if !strings.Contains(log.String(), tc.log) {
				t.Errorf("log %q lacks %q", log.String(), tc.log)
			}
		})
	}
	// The daemon stops: the check ends without touching the tunnel.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	io := fakePath{first: sa("1", "a"), then: sa("1", "a", "IKE_REKEY")}
	New(slog.New(slog.DiscardHandler), "").checkPath(ctx, "corp", &io)
	if io.terminated != "" {
		t.Error("terminated although the daemon stops")
	}
}

func TestESPSourceLocal(t *testing.T) {
	st := func(id int, src, dst string) netlink.XfrmState {
		return netlink.XfrmState{Ifid: id, Src: net.ParseIP(src), Dst: net.ParseIP(dst)}
	}
	addr := func(a string) netlink.Addr {
		return netlink.Addr{IPNet: &net.IPNet{IP: net.ParseIP(a), Mask: net.CIDRMask(24, 32)}}
	}
	addrs := []netlink.Addr{addr("192.0.2.5"), addr("2001:db8::5")}
	gw, gw6 := netip.MustParseAddr("203.0.113.1"), netip.MustParseAddr("2001:db8:1::1")
	for _, tc := range []struct {
		name   string
		states []netlink.XfrmState
		remote netip.Addr
		want   bool
	}{
		{"local", []netlink.XfrmState{st(7, "192.0.2.5", "203.0.113.1"), st(7, "203.0.113.1", "192.0.2.5")}, gw, true},
		{"ipv6", []netlink.XfrmState{st(7, "2001:db8::5", "2001:db8:1::1")}, gw6, true},
		{"stale", []netlink.XfrmState{st(7, "192.0.2.4", "203.0.113.1"), st(7, "203.0.113.1", "192.0.2.4")}, gw, false},
		{"old one of a rekey left", []netlink.XfrmState{st(7, "192.0.2.4", "203.0.113.1"), st(7, "192.0.2.5", "203.0.113.1")}, gw, true},
		{"only another profile's", []netlink.XfrmState{st(8, "192.0.2.4", "203.0.113.1")}, gw, true},
		{"none", nil, gw, true},
	} {
		if got := espSourceLocal(tc.states, addrs, 7, tc.remote); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestKernelLostAndCurrent(t *testing.T) {
	old := kernelHas
	defer func() { kernelHas = old }()
	up := SA{UniqueID: "1", State: "ESTABLISHED", Children: []ChildSA{{State: "INSTALLED"}}}
	answers := func(a ...bool) {
		kernelHas = func(uint32) (bool, error) {
			v := a[0]
			if len(a) > 1 {
				a = a[1:]
			}
			return v, nil
		}
	}
	answers(false)
	if !kernelLost(up, 7) {
		t.Error("entries gone: not noticed")
	}
	if kernelLost(SA{State: "CONNECTING"}, 7) || kernelLost(SA{State: "ESTABLISHED"}, 7) {
		t.Error("a tunnel that is not up cannot have lost its entries")
	}
	answers(false, true) // being replaced
	if kernelLost(up, 7) {
		t.Error("one look is not enough")
	}
	kernelHas = func(uint32) (bool, error) { return false, errors.New("netlink") }
	if kernelLost(up, 7) {
		t.Error("an error is not a loss")
	}
	// During a reauthentication there are two IKE_SAs.
	if got := current([]SA{{UniqueID: "2", State: "CONNECTING"}, up}); got.UniqueID != "1" {
		t.Errorf("current: %+v", got)
	}
	if got := current([]SA{{UniqueID: "2", State: "CONNECTING"}}); got.UniqueID != "2" {
		t.Errorf("current: %+v", got)
	}
}
