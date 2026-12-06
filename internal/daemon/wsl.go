package daemon

// WSL2 (DESIGN.md §17.4 items 3, 5, 6). Nothing here runs on plain Ubuntu:
// wslInfo.on is false there.

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/gallbotond/vpncell/internal/platform"
	"github.com/gallbotond/vpncell/internal/profile"
)

type wslInfo struct {
	on   bool
	mode string // networking mode; "" unknown
}

// initWSL runs at daemon start, in the distro's own network namespace.
func (d *Daemon) initWSL() {
	if !platform.WSL() {
		return
	}
	d.wsl.on = true
	d.wsl.mode = platform.WSLNetworkingMode()
	d.log.Info("running on WSL2", "networking_mode", modeOrUnknown(d.wsl.mode))
	d.checkWSLModules()
}

func modeOrUnknown(m string) string {
	if m == "" {
		return "unknown"
	}
	return m
}

// wslModules: kernel modules each backend needs. Microsoft's WSL kernel
// builds them as modules (DESIGN.md §17.4, "Kernel features").
var wslModules = map[string][]string{
	profile.BackendWireGuard:   {"wireguard"},
	profile.BackendOpenVPN:     {"tun"},
	profile.BackendOpenConnect: {"tun"},
}

func (d *Daemon) checkWSLModules() {
	seen := map[string]bool{}
	var all []string
	for _, ms := range wslModules {
		for _, m := range ms {
			if !seen[m] {
				seen[m] = true
				all = append(all, m)
			}
		}
	}
	sort.Strings(all)
	if missing := platform.UnavailableKernelModules(all...); len(missing) > 0 {
		d.log.Error(wslModuleMessage(missing, ""))
	}
}

// wslModuleError is nil unless p's backend needs a kernel module that is
// not available. Checked on every up, so a fixed WSL setup works without
// a daemon restart.
func (d *Daemon) wslModuleError(p *profile.Profile) error {
	if !d.wsl.on {
		return nil
	}
	if missing := platform.UnavailableKernelModules(wslModules[p.Backend]...); len(missing) > 0 {
		return errors.New(wslModuleMessage(missing, p.Backend))
	}
	return nil
}

func wslModuleMessage(missing []string, backend string) string {
	what := "vpncell's tunnels"
	if backend != "" {
		what = backend + " profiles"
	}
	return fmt.Sprintf("kernel module %s is not available in this WSL2 kernel, and %s need it. "+
		"WSL loads kernel modules since WSL 2.5.1; check the kernelModules setting in %%USERPROFILE%%\\.wslconfig "+
		"and any custom kernel, then restart WSL (wsl --shutdown)", strings.Join(missing, ", "), what)
}

// wslEndpointWarnings explains endpoints that cannot work in the current
// networking mode (DESIGN.md §17.4 item 6, and the loopback note of the W1
// baseline, #112).
func wslEndpointWarnings(mode string, endpoints []netip.AddrPort) []string {
	var ws []string
	seen := map[string]bool{}
	add := func(s string) {
		if !seen[s] {
			seen[s] = true
			ws = append(ws, s)
		}
	}
	for _, ep := range endpoints {
		a := ep.Addr().Unmap()
		switch {
		case mode == platform.WSLModeNAT && a.Is6() && !a.IsLoopback():
			add(fmt.Sprintf("WSL2 NAT networking has no IPv6, so the endpoint %s cannot be reached. "+
				"Use mirrored mode: networkingMode=mirrored under [wsl2] in %%USERPROFILE%%\\.wslconfig, then wsl --shutdown.", ep))
		case mode == platform.WSLModeMirrored && a.IsLoopback():
			add(fmt.Sprintf("WSL2 mirrored networking sends loopback traffic to Windows, and kernel WireGuard gets no replies "+
				"from a relay on %s. Run the relay on another address, or use NAT mode.", ep))
		}
	}
	return ws
}

// clockSample is a wall-clock reading and a monotonic reading taken
// together.
type clockSample struct {
	wall time.Time     // without monotonic reading
	mono time.Duration // since an arbitrary start, monotonic
}

// clockJumped reports whether the wall clock moved more than threshold
// away from the monotonic clock between two samples. WSL pauses the VM
// while Windows sleeps (no logind PrepareForSleep) and sets the clock on
// resume (DESIGN.md §17.4 item 5).
func clockJumped(prev, cur clockSample, threshold time.Duration) bool {
	d := cur.wall.Sub(prev.wall) - (cur.mono - prev.mono)
	return d > threshold || d < -threshold
}

const (
	clockCheckEvery    = 10 * time.Second
	clockJumpThreshold = 20 * time.Second
)

// watchClockJump calls notify when the wall clock jumps (WSL only).
func watchClockJump(ctx context.Context, notify func(jump time.Duration)) {
	start := time.Now()
	sample := func() clockSample {
		now := time.Now()
		return clockSample{wall: now.Round(0), mono: now.Sub(start)}
	}
	prev := sample()
	t := time.NewTicker(clockCheckEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		cur := sample()
		if clockJumped(prev, cur, clockJumpThreshold) {
			notify(cur.wall.Sub(prev.wall) - (cur.mono - prev.mono))
		}
		prev = cur
	}
}
