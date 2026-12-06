package openconnect

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/gallbotond/vpncell/internal/backend/openvpn"
	"github.com/gallbotond/vpncell/internal/backend/wireguard"
	"github.com/gallbotond/vpncell/internal/brand"
	"github.com/gallbotond/vpncell/internal/netns"
	"github.com/gallbotond/vpncell/internal/profile"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// Limits of the hook's input checks (DESIGN.md §4.5.4). maxSplitRoutes
// bounds the lists the hook only reports (split include and exclude routes,
// split DNS domains): gateways push hundreds of routes, and the hook never
// applies them, so the cap only keeps pushed.json and the status reply
// (control.MaxFrame, 1 MiB) small.
const (
	maxSplitRoutes = 1024
	maxDNS         = 8
	maxSearch      = 8
)

var tunDevRE = regexp.MustCompile(`^` + brand.OcIfPrefix + `[0-9]{1,4}$`)

// HookEnv is the part of openconnect's vpnc-script environment the hook
// uses, checked (DESIGN.md §4.5.1, §4.5.4). Every value comes from the
// gateway.
type HookEnv struct {
	Reason string
	TunDev string
	VPNPID int
	Addr4  netip.Prefix // INTERNAL_IP4_ADDRESS/32
	Addr6  netip.Prefix // INTERNAL_IP6_NETMASK or INTERNAL_IP6_ADDRESS/128
	MTU    int
	DNS    []netip.Addr
	Search []string
	// Reported only (DESIGN.md §4.5.4): the gateway's split DNS domains and
	// split include/exclude routes.
	SplitDNS []string
	SplitInc []netip.Prefix
	SplitExc []netip.Prefix
	// Full4 and Full6: the gateway tunnels every address of that family:
	// there is an address of that family and no split include route for
	// it, or one that is the default route (vpnc-script's rule).
	Full4, Full6 bool
	// SessionRemaining is X-CSTP-Session-Timeout-Remaining in seconds; -1
	// when absent, 0 or "none".
	SessionRemaining int64
}

// ParseHookEnv checks everything the hook uses before anything changes. An
// invalid value is an error naming the variable.
func ParseHookEnv(get func(string) string) (*HookEnv, error) {
	e := &HookEnv{Reason: get("reason"), SessionRemaining: -1}
	for _, k := range []string{"reason", "TUNDEV", "VPNPID", "INTERNAL_IP4_ADDRESS", "INTERNAL_IP4_MTU",
		"INTERNAL_IP4_DNS", "INTERNAL_IP6_DNS", "INTERNAL_IP6_ADDRESS", "INTERNAL_IP6_NETMASK", "CISCO_DEF_DOMAIN",
		"CISCO_SPLIT_DNS"} {
		if hasCtl(get(k)) {
			return nil, fmt.Errorf("%s: invalid", k)
		}
	}
	switch e.Reason {
	case "pre-init", "connect", "attempt-reconnect", "reconnect", "disconnect":
	default:
		return nil, fmt.Errorf("reason: invalid")
	}
	if v := get("VPNPID"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n <= 1 {
			return nil, fmt.Errorf("VPNPID: invalid")
		}
		e.VPNPID = n
	}
	if e.Reason != "connect" && e.Reason != "reconnect" {
		return e, nil
	}
	e.TunDev = get("TUNDEV")
	if !tunDevRE.MatchString(e.TunDev) {
		return nil, fmt.Errorf("TUNDEV: invalid")
	}
	if v := get("INTERNAL_IP4_ADDRESS"); v != "" {
		a, err := netip.ParseAddr(v)
		if err != nil || !a.Is4() {
			return nil, fmt.Errorf("INTERNAL_IP4_ADDRESS: invalid")
		}
		e.Addr4 = netip.PrefixFrom(a, 32)
	}
	if v := get("INTERNAL_IP6_NETMASK"); v != "" {
		pf, err := netip.ParsePrefix(v)
		if err != nil || !pf.Addr().Is6() || pf.Addr().Is4In6() || pf.Addr().Zone() != "" {
			return nil, fmt.Errorf("INTERNAL_IP6_NETMASK: invalid")
		}
		e.Addr6 = pf
	} else if v := get("INTERNAL_IP6_ADDRESS"); v != "" {
		a, err := netip.ParseAddr(v)
		if err != nil || !a.Is6() || a.Is4In6() || a.Zone() != "" {
			return nil, fmt.Errorf("INTERNAL_IP6_ADDRESS: invalid")
		}
		e.Addr6 = netip.PrefixFrom(a, 128)
	}
	if !e.Addr4.IsValid() && !e.Addr6.IsValid() {
		return nil, fmt.Errorf("INTERNAL_IP4_ADDRESS: missing")
	}
	if v := get("INTERNAL_IP4_MTU"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 576 || n > 9000 || (e.Addr6.IsValid() && n < 1280) {
			return nil, fmt.Errorf("INTERNAL_IP4_MTU: invalid")
		}
		e.MTU = n
	}
	// INTERNAL_IP4_DNS also carries IPv6 servers (DESIGN.md §4.5.1).
	seen := map[netip.Addr]bool{}
	for _, k := range []string{"INTERNAL_IP4_DNS", "INTERNAL_IP6_DNS"} {
		for _, f := range strings.Fields(get(k)) {
			a, err := netip.ParseAddr(f)
			if err != nil || a.Zone() != "" {
				return nil, fmt.Errorf("%s: invalid", k)
			}
			a = a.Unmap()
			if !seen[a] {
				seen[a] = true
				e.DNS = append(e.DNS, a)
			}
		}
	}
	if len(e.DNS) > maxDNS {
		return nil, fmt.Errorf("INTERNAL_IP4_DNS: invalid (more than %d servers)", maxDNS)
	}
	var err error
	if e.Search, err = domains(get, "CISCO_DEF_DOMAIN", maxSearch); err != nil {
		return nil, err
	}
	if e.SplitDNS, err = domains(get, "CISCO_SPLIT_DNS", maxSplitRoutes); err != nil {
		return nil, err
	}
	if e.SplitInc, err = splitRoutes(get, "CISCO_SPLIT_INC", false); err != nil {
		return nil, err
	}
	if e.SplitExc, err = splitRoutes(get, "CISCO_SPLIT_EXC", false); err != nil {
		return nil, err
	}
	inc6, err := splitRoutes(get, "CISCO_IPV6_SPLIT_INC", true)
	if err != nil {
		return nil, err
	}
	exc6, err := splitRoutes(get, "CISCO_IPV6_SPLIT_EXC", true)
	if err != nil {
		return nil, err
	}
	e.Full4 = e.Addr4.IsValid() && fullFamily(e.SplitInc)
	e.Full6 = e.Addr6.IsValid() && fullFamily(inc6)
	e.SplitInc, e.SplitExc = append(e.SplitInc, inc6...), append(e.SplitExc, exc6...)
	switch v := cstpHeader(get, "X-CSTP-Session-Timeout-Remaining"); v {
	case "", "0", "none":
	default:
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 0 || n > 10*365*86400 {
			return nil, fmt.Errorf("X-CSTP-Session-Timeout-Remaining: invalid")
		}
		e.SessionRemaining = n
	}
	return e, nil
}

// cstpHeader returns a value of the gateway's CSTP response headers. openconnect
// puts every header in CISCO_CSTP_OPTIONS, one "Name=value" per line, and
// also sets a variable named like the header; but a name with a '-' is
// not a valid shell name, and `/bin/sh -c` (dash, how openconnect runs
// "vpncelld oc-hook <profile>") drops it. So the hook reads the lines of
// CISCO_CSTP_OPTIONS (found in OC5: the OC0 spike's script ran without a
// shell and saw the variable). The value is checked for control
// characters.
func cstpHeader(get func(string) string, name string) string {
	for _, l := range strings.Split(get("CISCO_CSTP_OPTIONS"), "\n") {
		if v, ok := strings.CutPrefix(l, name+"="); ok {
			if hasCtl(v) {
				return "invalid\x00"
			}
			return v
		}
	}
	return get(name)
}

func hasCtl(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

// domains reads a space- or comma-separated domain list.
func domains(get func(string) string, k string, max int) ([]string, error) {
	var out []string
	for _, f := range strings.FieldsFunc(get(k), func(r rune) bool { return r == ' ' || r == ',' }) {
		if !profile.ValidDomain(f) {
			return nil, fmt.Errorf("%s: invalid", k)
		}
		out = append(out, strings.TrimSuffix(f, "."))
	}
	if len(out) > max {
		return nil, fmt.Errorf("%s: invalid (more than %d)", k, max)
	}
	return out, nil
}

// splitRoutes reads CISCO_SPLIT_INC=n with CISCO_SPLIT_INC_<i>_ADDR and
// _MASKLEN (IPv4: or _MASK), i from 0 to n-1.
func splitRoutes(get func(string) string, k string, v6 bool) ([]netip.Prefix, error) {
	nv := get(k)
	if nv == "" {
		return nil, nil
	}
	n, err := strconv.Atoi(nv)
	if err != nil || n < 0 || n > maxSplitRoutes {
		return nil, fmt.Errorf("%s: invalid", k)
	}
	var out []netip.Prefix
	for i := 0; i < n; i++ {
		pk := fmt.Sprintf("%s_%d_", k, i)
		addr, ml := get(pk+"ADDR"), get(pk+"MASKLEN")
		if hasCtl(addr) || hasCtl(ml) {
			return nil, fmt.Errorf("%sADDR: invalid", pk)
		}
		a, err := netip.ParseAddr(addr)
		if err != nil || a.Is6() != v6 || a.Zone() != "" {
			return nil, fmt.Errorf("%sADDR: invalid", pk)
		}
		bits, err := strconv.Atoi(ml)
		if err != nil {
			if v6 || ml != "" {
				return nil, fmt.Errorf("%sMASKLEN: invalid", pk)
			}
			m, err := netip.ParseAddr(get(pk + "MASK"))
			if err != nil || !m.Is4() {
				return nil, fmt.Errorf("%sMASK: invalid", pk)
			}
			bits = maskBits(m)
			if bits < 0 {
				return nil, fmt.Errorf("%sMASK: invalid", pk)
			}
		}
		if bits < 0 || bits > a.BitLen() {
			return nil, fmt.Errorf("%sMASKLEN: invalid", pk)
		}
		out = append(out, netip.PrefixFrom(a, bits).Masked())
	}
	return out, nil
}

// fullFamily: no split include route of the family, or the routes cover
// it all: a /0 entry, or the two /1 halves that gateways of other vendors
// push instead (F5's fake server sends ::/1 and 8000::/1; the same trick
// as OpenVPN's 0.0.0.0/1 and 128.0.0.0/1). The routes are all in one
// family.
func fullFamily(inc []netip.Prefix) bool {
	if len(inc) == 0 {
		return true
	}
	var low, high bool
	for _, r := range inc {
		switch {
		case r.Bits() == 0:
			return true
		case r.Bits() == 1:
			// The low half starts at the unspecified address (the
			// routes are masked already).
			if r.Masked().Addr().IsUnspecified() {
				low = true
			} else {
				high = true
			}
		}
	}
	return low && high
}

// maskBits returns the prefix length of a contiguous IPv4 netmask, or -1.
func maskBits(m netip.Addr) int {
	b := m.As4()
	v := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
	n := 0
	for v&0x80000000 != 0 {
		n++
		v <<= 1
	}
	if v != 0 {
		return -1
	}
	return n
}

// HookDeps are what the hook needs from the daemon package.
type HookDeps struct {
	// Ifname returns the profile's tunnel interface name: TUNDEV must be
	// it, so the hook never moves another profile's tun.
	Ifname func(profile string) (string, error)
	// WriteDNS rewrites the profile's resolver files (daemon.WriteProfileDNS).
	WriteDNS func(p *profile.Profile, servers []netip.Addr, search []string) error
}

// RunHook is `vpncelld oc-hook <profile>`, openconnect's --script, run as
// root in the host namespace inside the unit (DESIGN.md §4.5.4). It moves
// the tun into the profile namespace and configures it there itself, so
// reconnects work while the daemon restarts. It never touches the host's
// routes, rules, firewall or DNS, and never runs vpnc-script.
func RunHook(args []string, deps HookDeps) int {
	if len(args) != 1 || !profile.ValidName(args[0]) {
		fmt.Fprintln(os.Stderr, "oc-hook: bad profile")
		return 1
	}
	name := args[0]
	e, err := ParseHookEnv(os.Getenv)
	if err != nil {
		return hookFail(name, pidOf(os.Getenv("VPNPID")), err)
	}
	st, _ := ReadState(name)
	switch e.Reason {
	case "pre-init":
		return 0
	case "attempt-reconnect":
		if st.Phase != PhaseFailed {
			st.Phase, st.Error, st.At = PhaseReconnecting, "", 0
			WriteState(name, st)
		}
		return 0
	case "disconnect":
		// A failed phase and its error stay (DESIGN.md §4.5.4).
		if st.Phase != PhaseFailed {
			st.Phase, st.Error, st.At = PhaseDisconnected, "", 0
			WriteState(name, st)
		}
		return 0
	}
	// connect, reconnect
	if deps.Ifname != nil {
		want, err := deps.Ifname(name)
		if err != nil {
			return hookFail(name, e.VPNPID, fmt.Errorf("interface name: %w", err))
		}
		if want != e.TunDev {
			return hookFail(name, e.VPNPID, fmt.Errorf("TUNDEV: invalid (not this profile's %s)", want))
		}
	}
	if err := configure(name, e, deps); err != nil {
		return hookFail(name, e.VPNPID, err)
	}
	now := time.Now().Unix()
	st.Phase, st.Error, st.At = PhaseConnected, "", now
	if st.ConnectedAt == 0 {
		st.ConnectedAt = now
	}
	st.LoginExpires = 0
	if e.SessionRemaining > 0 {
		st.LoginExpires = now + e.SessionRemaining
	}
	if err := WriteState(name, st); err != nil {
		fmt.Fprintln(os.Stderr, "oc-hook: state:", err)
	}
	fmt.Fprintf(os.Stderr, "oc-hook: %s: %s configured in %s\n", e.Reason, e.TunDev, brand.NetnsName(name))
	return 0
}

func configure(name string, e *HookEnv, deps HookDeps) error {
	data, err := os.ReadFile(filepath.Join(brand.ProfilesDir(), name+".toml"))
	if err != nil {
		return fmt.Errorf("profile: %w", err)
	}
	p, err := profile.Parse(name, data)
	if err != nil {
		return err
	}
	if p.Backend != profile.BackendOpenConnect {
		return fmt.Errorf("profile %s is not an openconnect profile", name)
	}
	if !netns.Exists(name) {
		return fmt.Errorf("profile namespace %s is missing", brand.NetnsName(name))
	}
	// The tun is in the host namespace after a connect; after a reconnect
	// it is normally in the profile namespace already.
	if l, err := netlink.LinkByName(e.TunDev); err == nil {
		// A stale link with the same name in the profile namespace (left
		// only if a killed openconnect's fd is still open somewhere).
		netns.Do(name, func() error {
			if old, err := netlink.LinkByName(e.TunDev); err == nil {
				return netlink.LinkDel(old)
			}
			return nil
		})
		fd, err := unix.Open(brand.NetnsPath(name), unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if err != nil {
			netlink.LinkSetDown(l)
			return fmt.Errorf("profile namespace: %w", err)
		}
		err = netlink.LinkSetNsFd(l, fd)
		unix.Close(fd)
		if err != nil {
			netlink.LinkSetDown(l)
			return fmt.Errorf("move %s: %w", e.TunDev, err)
		}
	}
	// The profile's routes; "::/0" only with an IPv6 address (IPv6 fails
	// closed otherwise). The gateway's split routes are only reported.
	var addrs []netip.Prefix
	for _, a := range []netip.Prefix{e.Addr4, e.Addr6} {
		if a.IsValid() {
			addrs = append(addrs, a)
		}
	}
	if err := wireguard.ConfigureInside(p, e.TunDev, addrs, e.MTU); err != nil {
		return fmt.Errorf("configure %s: %w", e.TunDev, err)
	}
	pu := openvpn.Pushed{Time: time.Now().Unix(), Search: e.Search, RoutesKnown: true,
		RedirectGateway: e.Full4, RedirectGateway6: e.Full6}
	for _, d := range e.DNS {
		pu.DNS = append(pu.DNS, d.String())
	}
	for _, a := range addrs {
		pu.Addresses = append(pu.Addresses, a.String())
	}
	for _, r := range e.SplitInc {
		pu.Routes = append(pu.Routes, r.String())
	}
	for _, r := range e.SplitExc {
		pu.Excluded = append(pu.Excluded, r.String())
	}
	pu.SplitDNS = e.SplitDNS
	out, _ := json.Marshal(pu)
	tmp := PushedPath(name) + ".tmp"
	if err := os.WriteFile(tmp, out, 0o644); err == nil {
		os.Rename(tmp, PushedPath(name))
	}
	if deps.WriteDNS != nil {
		if err := deps.WriteDNS(p, e.DNS, e.Search); err != nil {
			fmt.Fprintln(os.Stderr, "oc-hook: dns files:", err)
		}
	}
	return nil
}

func pidOf(s string) int {
	n, err := strconv.Atoi(s)
	if err != nil || n <= 1 {
		return 0
	}
	return n
}

// hookFail records the failure and makes openconnect exit cleanly with
// SIGHUP (it ignores the script's exit status, DESIGN.md §4.5.1): exit 0,
// so systemd does not restart it, and the cookie stays valid.
func hookFail(name string, vpnpid int, err error) int {
	msg := "hook: " + err.Error()
	fmt.Fprintln(os.Stderr, "oc-hook:", err)
	WriteState(name, State{Phase: PhaseFailed, Error: msg, Reason: ReasonHook})
	if vpnpid > 0 && isAncestorOpenconnect(vpnpid) {
		syscall.Kill(vpnpid, syscall.SIGHUP)
	} else if vpnpid > 0 {
		fmt.Fprintln(os.Stderr, "oc-hook: VPNPID is not this hook's openconnect; not signalled")
	}
	return 1
}

// isAncestorOpenconnect reports whether pid is an openconnect process that
// is this process's parent or grandparent (openconnect runs the script
// through /bin/sh -c).
func isAncestorOpenconnect(pid int) bool {
	comm, err := os.ReadFile(fmt.Sprintf("/proc/%d/comm", pid))
	if err != nil || strings.TrimSpace(string(comm)) != "openconnect" {
		return false
	}
	p := os.Getppid()
	for i := 0; i < 3 && p > 1; i++ {
		if p == pid {
			return true
		}
		p = ppidOf(p)
	}
	return false
}

func ppidOf(pid int) int {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0
	}
	s := string(data)
	i := strings.LastIndexByte(s, ')')
	if i < 0 {
		return 0
	}
	f := strings.Fields(s[i+1:])
	if len(f) < 2 {
		return 0
	}
	n, _ := strconv.Atoi(f[1])
	return n
}
