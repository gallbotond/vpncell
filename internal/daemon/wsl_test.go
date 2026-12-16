package daemon

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/gallbotond/vpncell/internal/platform"
	"github.com/gallbotond/vpncell/internal/profile"
)

func TestWSLEndpointWarnings(t *testing.T) {
	v6 := netip.MustParseAddrPort("[2001:db8::1]:51820")
	v4 := netip.MustParseAddrPort("192.0.2.1:51820")
	lo := netip.MustParseAddrPort("127.0.0.1:51900")
	mapped := netip.MustParseAddrPort("[::ffff:192.0.2.1]:51820")
	for _, c := range []struct {
		mode string
		eps  []netip.AddrPort
		want []string // substrings, one per warning
	}{
		{platform.WSLModeNAT, []netip.AddrPort{v6, v6}, []string{"NAT networking has no IPv6"}},
		{platform.WSLModeNAT, []netip.AddrPort{v4, mapped, lo}, nil},
		{platform.WSLModeMirrored, []netip.AddrPort{v6, v4}, nil},
		{platform.WSLModeMirrored, []netip.AddrPort{lo}, []string{"sends loopback traffic to Windows"}},
		{"", []netip.AddrPort{v6, lo}, nil}, // mode unknown: say nothing
	} {
		got := wslEndpointWarnings(c.mode, c.eps)
		if len(got) != len(c.want) {
			t.Errorf("mode %q %v: %d warnings %q, want %d", c.mode, c.eps, len(got), got, len(c.want))
			continue
		}
		for i, w := range c.want {
			if !strings.Contains(got[i], w) {
				t.Errorf("mode %q: warning %q lacks %q", c.mode, got[i], w)
			}
		}
	}
}

func TestClockJumped(t *testing.T) {
	base := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	s := func(wall, mono time.Duration) clockSample { return clockSample{wall: base.Add(wall), mono: mono} }
	const th = 20 * time.Second
	for _, c := range []struct {
		prev, cur clockSample
		want      bool
	}{
		{s(0, 0), s(10*time.Second, 10*time.Second), false},                      // normal tick
		{s(0, 0), s(10*time.Second+500*time.Millisecond, 10*time.Second), false}, // NTP slew
		{s(0, 0), s(10*time.Minute, 10*time.Second), true},                       // paused VM, clock set on resume
		{s(0, 0), s(-50*time.Second, 10*time.Second), true},                      // clock set back
	} {
		if got := clockJumped(c.prev, c.cur, th); got != c.want {
			t.Errorf("clockJumped(%v, %v) = %v, want %v", c.prev, c.cur, got, c.want)
		}
	}
}

func TestWSLModuleMessage(t *testing.T) {
	m := wslModuleMessage([]string{"wireguard"}, profile.BackendWireGuard)
	for _, want := range []string{"kernel module wireguard", "wireguard profiles", "kernelModules", "wsl --shutdown"} {
		if !strings.Contains(m, want) {
			t.Errorf("message %q lacks %q", m, want)
		}
	}
}

func TestWSLModuleErrorOffWSL(t *testing.T) {
	d := &Daemon{}
	if err := d.wslModuleError(&profile.Profile{Backend: profile.BackendWireGuard}); err != nil {
		t.Fatalf("not on WSL: %v", err)
	}
}
