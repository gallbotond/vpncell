package ikev2

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"time"

	"github.com/gallbotond/vpncell/internal/backend/openvpn"
	"github.com/gallbotond/vpncell/internal/backend/wireguard"
	"github.com/gallbotond/vpncell/internal/brand"
	"github.com/gallbotond/vpncell/internal/netns"
	"github.com/gallbotond/vpncell/internal/profile"
	"github.com/vishvananda/netlink"
)

// Limits of the hook's input checks (DESIGN.md §4.6.2): every value comes
// from the gateway's configuration payload.
const (
	maxVIPs = 8
	maxDNS  = 8
	// espOverhead is subtracted from the path MTU: outer IPv4 header, UDP
	// (NAT-T), ESP header, IV, padding and ICV, rounded up (WireGuard uses
	// 80 as well). The outer IPv6 header is 20 bytes longer.
	espOverhead  = 80
	espOverhead6 = espOverhead + 20
	// fallbackMTU is used when the path to the gateway cannot be measured
	// (the spike used 1400).
	fallbackMTU = pathMTU - espOverhead6
	minMTU      = 576
	// minMTU6 is the least an interface needs to carry IPv6.
	minMTU6 = 1280
)

var ifnameRE = regexp.MustCompile(`^` + brand.IkIfPrefix + `([0-9]{1,4})$`)

// IfID returns the XFRM interface id of a profile's interface name
// (vpnik<N>): brand.IkIfIDBase + N.
func IfID(ifname string) (uint32, error) {
	m := ifnameRE.FindStringSubmatch(ifname)
	if m == nil {
		return 0, fmt.Errorf("%q is not an IKEv2 interface name", ifname)
	}
	n, _ := strconv.Atoi(m[1])
	return brand.IkIfIDBase + uint32(n), nil
}

// ConnName is the vici connection (and child) name of a profile.
func ConnName(profile string) string { return "vpncell-" + profile }

// HookEnv is the part of charon's updown environment the hook uses, checked
// (DESIGN.md §4.6.2).
type HookEnv struct {
	Verb       string
	Conn       string
	IfIDIn     uint32
	IfIDOut    uint32
	VIPs       []netip.Addr // virtual addresses, IPv4 first
	DNS        []netip.Addr
	Peer       netip.Addr // the gateway's address as charon sees it
	PeerClient netip.Prefix
}

// ParseHookEnv checks everything the hook uses before anything changes. An
// invalid value is an error naming the variable.
func ParseHookEnv(get func(string) string) (*HookEnv, error) {
	e := &HookEnv{Verb: get("PLUTO_VERB"), Conn: get("PLUTO_CONNECTION")}
	for _, k := range []string{"PLUTO_VERB", "PLUTO_CONNECTION", "PLUTO_IF_ID_IN", "PLUTO_IF_ID_OUT", "PLUTO_PEER", "PLUTO_PEER_CLIENT"} {
		if hasCtl(get(k)) {
			return nil, fmt.Errorf("%s: invalid", k)
		}
	}
	switch e.Verb {
	case "up-client", "down-client", "up-client-v6", "down-client-v6":
	default:
		return nil, fmt.Errorf("PLUTO_VERB: invalid")
	}
	if e.Conn == "" || len(e.Conn) > 64 {
		return nil, fmt.Errorf("PLUTO_CONNECTION: invalid")
	}
	var err error
	if e.IfIDIn, err = ifID(get("PLUTO_IF_ID_IN")); err != nil {
		return nil, fmt.Errorf("PLUTO_IF_ID_IN: invalid")
	}
	if e.IfIDOut, err = ifID(get("PLUTO_IF_ID_OUT")); err != nil {
		return nil, fmt.Errorf("PLUTO_IF_ID_OUT: invalid")
	}
	if v := get("PLUTO_PEER"); v != "" {
		a, err := netip.ParseAddr(v)
		if err != nil || a.Zone() != "" {
			return nil, fmt.Errorf("PLUTO_PEER: invalid")
		}
		e.Peer = a.Unmap()
	}
	if v := get("PLUTO_PEER_CLIENT"); v != "" {
		pf, err := netip.ParsePrefix(v)
		if err != nil {
			return nil, fmt.Errorf("PLUTO_PEER_CLIENT: invalid")
		}
		e.PeerClient = pf.Masked()
	}
	if !e.up() {
		return e, nil
	}
	// Both families are in every call, whichever selector it is for.
	for _, fam := range []string{"4", "6"} {
		for n := 1; n <= maxVIPs; n++ {
			k := fmt.Sprintf("PLUTO_MY_SOURCEIP%s_%d", fam, n)
			v := get(k)
			if v == "" {
				continue
			}
			a, err := netip.ParseAddr(v)
			if err != nil || a.Is4() != (fam == "4") || a.Is4In6() || a.Zone() != "" ||
				a.IsUnspecified() || a.IsMulticast() || a.IsLoopback() || a.IsLinkLocalUnicast() {
				return nil, fmt.Errorf("%s: invalid", k)
			}
			e.VIPs = append(e.VIPs, a)
		}
	}
	if len(e.VIPs) == 0 {
		return nil, fmt.Errorf("PLUTO_MY_SOURCEIP4_1, PLUTO_MY_SOURCEIP6_1: missing (the gateway sent no virtual address)")
	}
	seen := map[netip.Addr]bool{}
	for n := 1; n <= maxDNS+1; n++ {
		for _, fam := range []string{"4", "6"} {
			k := fmt.Sprintf("PLUTO_DNS%s_%d", fam, n)
			v := get(k)
			if hasCtl(v) {
				return nil, fmt.Errorf("%s: invalid", k)
			}
			if v == "" {
				continue
			}
			a, err := netip.ParseAddr(v)
			if err != nil || a.Zone() != "" || a.IsUnspecified() || a.IsMulticast() {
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
		return nil, fmt.Errorf("PLUTO_DNS4_n: invalid (more than %d servers)", maxDNS)
	}
	return e, nil
}

// up reports whether the call installs a CHILD_SA. charon calls the hook
// once per pair of selectors (up-client for IPv4, up-client-v6 for IPv6),
// each time with all addresses and DNS servers, so every call configures
// the same.
func (e *HookEnv) up() bool { return e.Verb == "up-client" || e.Verb == "up-client-v6" }

func ifID(s string) (uint32, error) {
	n, err := strconv.ParseUint(s, 10, 32)
	if err != nil || n == 0 {
		return 0, fmt.Errorf("invalid")
	}
	return uint32(n), nil
}

func hasCtl(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

// HookDeps are what the hook needs from the daemon package.
type HookDeps struct {
	// Ifname returns the profile's interface name (vpnik<N>).
	Ifname func(profile string) (string, error)
	// WriteDNS rewrites the profile's resolver files (daemon.WriteProfileDNS).
	WriteDNS func(p *profile.Profile, servers []netip.Addr, search []string) error
}

// HookState is ik-hook.json, the last updown call (for diagnosis; Status
// does not depend on it, because a rekey calls up-client for the new SA
// before down-client for the old one).
type HookState struct {
	Verb string `json:"verb"`
	At   int64  `json:"at"`
	Err  string `json:"error,omitempty"`
}

// HookStatePath is the profile's ik-hook.json.
func HookStatePath(p string) string { return filepath.Join(brand.ProfileRunDir(p), "ik-hook.json") }

// PushedPath is pushed.json (the format OpenVPN's and OpenConnect's hooks
// write).
func PushedPath(p string) string { return filepath.Join(brand.ProfileRunDir(p), "pushed.json") }

func writeFile(path string, data []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, mode); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func readHookState(name string) (HookState, bool) {
	var h HookState
	data, err := os.ReadFile(HookStatePath(name))
	if err != nil || json.Unmarshal(data, &h) != nil {
		return h, false
	}
	return h, true
}

func writeHookState(name string, s HookState) {
	s.At = time.Now().Unix()
	data, _ := json.Marshal(s)
	writeFile(HookStatePath(name), data, 0o600)
}

// RunHook is `vpncelld ik-hook <profile>`, charon's updown script, run as
// root in the host namespace as a child of charon (DESIGN.md §4.6.2). It
// checks that the call is for this profile's connection and interface,
// then configures the XFRM interface inside the profile namespace. It
// never touches the host's routes, rules, firewall or DNS.
func RunHook(args []string, deps HookDeps) int {
	if len(args) != 1 || !profile.ValidName(args[0]) {
		fmt.Fprintln(os.Stderr, "ik-hook: bad profile")
		return 1
	}
	name := args[0]
	e, err := ParseHookEnv(os.Getenv)
	if err != nil {
		return hookFail(name, err)
	}
	if e.Conn != ConnName(name) {
		return hookFail(name, fmt.Errorf("PLUTO_CONNECTION: invalid (not this profile's %s)", ConnName(name)))
	}
	ifn := ""
	if deps.Ifname != nil {
		if ifn, err = deps.Ifname(name); err != nil {
			return hookFail(name, fmt.Errorf("interface name: %w", err))
		}
	}
	want, err := IfID(ifn)
	if err != nil {
		return hookFail(name, err)
	}
	if e.IfIDIn != want || e.IfIDOut != want {
		return hookFail(name, fmt.Errorf("PLUTO_IF_ID_IN/OUT: invalid (not this profile's %d)", want))
	}
	if e.up() {
		if err := configure(name, ifn, e, deps); err != nil {
			return hookFail(name, err)
		}
		fmt.Fprintf(os.Stderr, "ik-hook: %s: %s configured in %s\n", e.Verb, ifn, brand.NetnsName(name))
	}
	// down-client(-v6): the interface stays (no policy means the kernel
	// drops its packets: fail closed until the next up-client).
	writeHookState(name, HookState{Verb: e.Verb})
	return 0
}

func hookFail(name string, err error) int {
	fmt.Fprintln(os.Stderr, "ik-hook:", err)
	if profile.ValidName(name) {
		writeHookState(name, HookState{Verb: "failed", Err: err.Error()})
	}
	return 1
}

// pathMTU is the most that TunnelMTU assumes for the path to a gateway. The
// host only knows its own link (1500) until a router complains, and the
// gateway's side has the same problem with what it sends back: on a path with
// 1460 (Google Cloud), full-size replies were lost and connections hung (IK4,
// TestVMIKEv2). 1420 fits PPPoE, DS-Lite, cloud networks and most mobile ones.
const pathMTU = 1420

// TunnelMTU is the inner MTU for a tunnel to peer: the MTU of the host's
// route to it minus the ESP overhead, within [minMTU, pathMTU - overhead] (at
// least minMTU6 when the tunnel carries IPv6); fallbackMTU if the route
// cannot be found. (Loopback gets the largest.)
func TunnelMTU(peer netip.Addr, ipv6 bool) int {
	if !peer.IsValid() {
		return fallbackMTU
	}
	routes, err := netlink.RouteGet(peer.AsSlice())
	if err != nil || len(routes) == 0 {
		return fallbackMTU
	}
	r := routes[0]
	mtu := r.MTU
	if mtu == 0 && r.LinkIndex != 0 {
		if l, err := netlink.LinkByIndex(r.LinkIndex); err == nil {
			mtu = l.Attrs().MTU
		}
	}
	if mtu == 0 {
		return fallbackMTU
	}
	overhead, least := espOverhead, minMTU
	if peer.Is6() {
		overhead = espOverhead6
	}
	if ipv6 {
		least = minMTU6
	}
	return min(max(mtu-overhead, least), pathMTU-overhead)
}

func configure(name, ifn string, e *HookEnv, deps HookDeps) error {
	data, err := os.ReadFile(filepath.Join(brand.ProfilesDir(), name+".toml"))
	if err != nil {
		return fmt.Errorf("profile: %w", err)
	}
	p, err := profile.Parse(name, data)
	if err != nil {
		return err
	}
	if p.Backend != profile.BackendIKEv2 {
		return fmt.Errorf("profile %s is not an ikev2 profile", name)
	}
	if !netns.Exists(name) {
		return fmt.Errorf("profile namespace %s is missing", brand.NetnsName(name))
	}
	// The interface must already be in the profile namespace (the daemon
	// moves it there before any SA exists, DESIGN.md §4.6.2). The hook
	// never moves or creates it.
	var found bool
	netns.Do(name, func() error {
		_, err := netlink.LinkByName(ifn)
		found = err == nil
		return nil
	})
	if !found {
		return fmt.Errorf("%s is not in %s", ifn, brand.NetnsName(name))
	}
	var addrs []netip.Prefix
	ipv6 := false
	for _, a := range e.VIPs {
		addrs = append(addrs, netip.PrefixFrom(a, a.BitLen()))
		ipv6 = ipv6 || a.Is6()
	}
	if err := wireguard.ConfigureInside(p, ifn, addrs, TunnelMTU(e.Peer, ipv6)); err != nil {
		return fmt.Errorf("configure %s: %w", ifn, err)
	}
	pu := openvpn.Pushed{Time: time.Now().Unix()}
	for _, d := range e.DNS {
		pu.DNS = append(pu.DNS, d.String())
	}
	for _, a := range addrs {
		pu.Addresses = append(pu.Addresses, a.String())
	}
	out, _ := json.Marshal(pu)
	if err := writeFile(PushedPath(name), out, 0o644); err != nil {
		fmt.Fprintln(os.Stderr, "ik-hook: pushed.json:", err)
	}
	if deps.WriteDNS != nil {
		if err := deps.WriteDNS(p, e.DNS, nil); err != nil {
			fmt.Fprintln(os.Stderr, "ik-hook: dns files:", err)
		}
	}
	return nil
}

// pushedFile reads pushed.json for Status.
func pushedFile(name string) (openvpn.Pushed, bool) {
	var pu openvpn.Pushed
	data, err := os.ReadFile(PushedPath(name))
	if err != nil || json.Unmarshal(data, &pu) != nil {
		return pu, false
	}
	return pu, true
}
