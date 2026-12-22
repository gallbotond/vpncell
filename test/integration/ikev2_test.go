//go:build integration

package integration

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/gallbotond/vpncell/internal/backend/ikev2"
	"github.com/gallbotond/vpncell/internal/brand"
	"github.com/gallbotond/vpncell/internal/control"
	"github.com/gallbotond/vpncell/internal/platform"
	"github.com/gallbotond/vpncell/test/lab"
	"github.com/strongswan/govici/vici"
	"github.com/vishvananda/netlink"
)

// IKEv2 profiles (DESIGN.md §4.6, layer IK2): strongSwan lab responders
// (test/lab/strongswan.go) reached through a UDP relay on the host loopback
// (4.6.10 item 6), with the same overlapping service range as the other lab
// servers. The relay changes the client's address, so charon uses NAT
// traversal and the SAs carry ESP in UDP: the tests assert `encap espinudp`.

const (
	ikGW1    = "ikgw1"
	ikGW1Idx = 41 // relay 127.0.99.41, pool 10.203.41.0/24, service 10.99.0.141
	ikGW2    = "ikgw2"
	ikGW2Idx = 45 // the second responder: overlap with the first
)

// useIK: the IKEv2 lab is on unless VPNCELL_TEST_IK=0, or the host cannot
// run it. ikOff says why not; ikBroken is set when an installed package
// should have been able to (TestIKEv2Prerequisites fails then).
var (
	useIK    bool
	ikOff    string
	ikBroken bool
)

// ikOffReason decides whether the IKEv2 lab can run here ("" if it can).
func ikOffReason() (why string, broken bool) {
	if os.Getenv("VPNCELL_TEST_IK") == "0" {
		return "VPNCELL_TEST_IK=0", false
	}
	if platform.WSL() && kernelConfigLacks("CONFIG_XFRM_INTERFACE") {
		return "WSL2 kernel without CONFIG_XFRM_INTERFACE (DESIGN.md §17.6.1)", false
	}
	if _, err := os.Stat(brand.CharonBinary); err != nil {
		return "charon-systemd is not installed (sudo apt install charon-systemd; mask strongswan.service first)", !platform.WSL()
	}
	conf := "/usr/lib/vpncell/strongswan.conf"
	if !installed {
		conf = "/usr/local/libexec/vpncell-test/strongswan.conf"
	}
	if _, err := os.Stat(conf); err != nil {
		return "no " + conf + ": the IKEv2 tests need the package or a dev install with it", installed
	}
	if err := ikev2.CheckAppArmor(); err != nil {
		return err.Error(), installed
	}
	return "", false
}

func needIK(t testing.TB) {
	t.Helper()
	if !useIK {
		t.Skip("IKEv2 lab off: " + ikOff)
	}
}

// setupIKEv2Lab creates the two responders with their relays and imports
// the profiles t-ik1 and t-ik2.
func setupIKEv2Lab() error {
	for _, g := range []struct {
		name, profile string
		idx           int
	}{{ikGW1, "t-ik1", ikGW1Idx}, {ikGW2, "t-ik2", ikGW2Idx}} {
		s, err := theLab.AddStrongSwan(g.name, g.idx)
		if err != nil {
			return err
		}
		if err := s.RelayIKE(); err != nil {
			return err
		}
		if err := importIK(g.profile, s, ""); err != nil {
			return err
		}
	}
	return nil
}

// ikImportFile returns the import file (DESIGN.md §10.2) for a responder,
// in a new temporary folder. caFile overrides the CA to pin.
func ikImportFile(s *lab.Server, caFile, extra string) (string, error) {
	dir, err := os.MkdirTemp("", "vpncell-ikimport-")
	if err != nil {
		return "", err
	}
	if caFile == "" {
		caFile = filepath.Join(s.ClientDir, "ca.pem")
	}
	// The CLI reads only files in the import file's folder (issue #134).
	for src, dst := range map[string]string{
		caFile:                                   "ca.pem",
		filepath.Join(s.ClientDir, "client.pem"): "client.pem",
		filepath.Join(s.ClientDir, "client.key"): "client.key",
	} {
		b, err := os.ReadFile(src)
		if err != nil {
			return "", err
		}
		if err := os.WriteFile(filepath.Join(dir, dst), b, 0o600); err != nil {
			return "", err
		}
	}
	text := fmt.Sprintf("server = %q\nremote_id = %q\nlocal_id = %q\nca = %q\ncert = %q\nkey = %q\n%s",
		s.HostGateway, s.ServerID, s.ClientID, "ca.pem", "client.pem", "client.key", extra)
	f := filepath.Join(dir, "ikev2.toml")
	return f, os.WriteFile(f, []byte(text), 0o600)
}

// importIK imports an IKEv2 profile for a lab responder.
func importIK(name string, s *lab.Server, caFile string, extra ...string) error {
	f, err := ikImportFile(s, caFile, strings.Join(extra, "\n"))
	if err != nil {
		return err
	}
	defer os.RemoveAll(filepath.Dir(f))
	return importIKFile(name, f)
}

// importIKFile imports an IKEv2 profile from its import file.
func importIKFile(name, f string) error {
	out, err := run("", cliPath, "import", "--replace", "--user", userAllowed, "--user", browserUser, name, "--ikev2", f)
	if err != nil {
		return fmt.Errorf("import %s: %v: %s", name, err, out)
	}
	return nil
}

// ikLabSets: IKEv2 profiles in the shared scenarios (DESIGN.md §15.6
// "Isolation and overlap"): two responders, and each mixed with
// WireGuard and OpenVPN on the same 10.99.0.0/24.
func ikLabSets() []profileSet {
	return []profileSet{
		{"ikev2", "t-ik1", "t-ik2", ikGW1, ikGW2},
		{"ikev2+wireguard", "t-ik1", "t-wg1", ikGW1, "wg1"},
		{"ikev2+openvpn", "t-ovpn1", "t-ik2", "ovpn1", ikGW2},
	}
}

// ---- host XFRM state ----

var (
	xfrmBlockRE = regexp.MustCompile(`(?m)^src `)
	xfrmIfIDRE  = regexp.MustCompile(`if_id 0x([0-9a-f]+)`)
)

// xfrmBlocks splits `ip xfrm state|policy` output into its entries.
func xfrmBlocks(out string) []string {
	idx := xfrmBlockRE.FindAllStringIndex(out, -1)
	var blocks []string
	for i, ix := range idx {
		end := len(out)
		if i+1 < len(idx) {
			end = idx[i+1][0]
		}
		blocks = append(blocks, out[ix[0]:end])
	}
	return blocks
}

func hostXfrm(t testing.TB, what string) string {
	t.Helper()
	out, err := run("", "nsenter", "--net=/proc/1/ns/net", "--", "ip", "xfrm", what)
	if err != nil {
		t.Fatalf("ip xfrm %s: %v %s", what, err, out)
	}
	return out
}

// xfrmIfID is the XFRM if_id of an interface name vpnik<N>.
func xfrmIfID(t testing.TB, ifname string) uint32 {
	t.Helper()
	id, err := ikev2.IfID(ifname)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// assertHostXfrm checks the host namespace's XFRM tables (DESIGN.md
// §4.6.5): every SA and every policy carries one of the vpncell if_ids in
// allowed, except charon's per-socket policies on its own IKE sockets.
// It returns the ESP SAs and the policies per if_id.
func assertHostXfrm(t testing.TB, allowed ...uint32) (sas, policies map[uint32]int, encap map[uint32]int) {
	t.Helper()
	ok := map[uint32]bool{}
	for _, a := range allowed {
		ok[a] = true
	}
	// Other IKEv2 profiles that are up (an earlier test may have left one
	// up) have their own entries, with their own vpncell if_ids.
	if r := root(t, "status", "--json"); r.code == 0 {
		var all []control.ProfileStatus
		if json.Unmarshal([]byte(r.stdout), &all) == nil {
			for _, ps := range all {
				if ps.Backend == "ikev2" && strings.HasPrefix(ps.Interface, "vpnik") && ps.State != "down" {
					if id, err := ikev2.IfID(ps.Interface); err == nil {
						ok[id] = true
					}
				}
			}
		}
	}
	sas, policies, encap = map[uint32]int{}, map[uint32]int{}, map[uint32]int{}
	for _, b := range xfrmBlocks(hostXfrm(t, "state")) {
		m := xfrmIfIDRE.FindStringSubmatch(b)
		if m == nil {
			t.Errorf("host SA without an if_id:\n%s", b)
			continue
		}
		id64, _ := strconv.ParseUint(m[1], 16, 32)
		id := uint32(id64)
		if !ok[id] {
			t.Errorf("host SA with if_id %#x, not one of %v:\n%s", id, allowed, b)
		}
		sas[id]++
		if strings.Contains(b, "encap type espinudp") {
			encap[id]++
		}
	}
	for _, b := range xfrmBlocks(hostXfrm(t, "policy")) {
		if strings.Contains(b, "\tsocket ") {
			continue // charon's bypass policy for its own IKE socket
		}
		m := xfrmIfIDRE.FindStringSubmatch(b)
		if m == nil {
			t.Errorf("host policy without an if_id:\n%s", b)
			continue
		}
		id64, _ := strconv.ParseUint(m[1], 16, 32)
		id := uint32(id64)
		if !ok[id] {
			t.Errorf("host policy with if_id %#x, not one of %v:\n%s", id, allowed, b)
		}
		policies[id]++
	}
	return sas, policies, encap
}

// withoutXfrm drops the XFRM entries of a host state: they change while an
// IKEv2 tunnel is up, and the tests check them separately.
func withoutXfrm(st map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range st {
		if k != "ip xfrm state" && k != "ip xfrm policy" {
			out[k] = v
		}
	}
	return out
}

func charonMainPID(t testing.TB) int {
	t.Helper()
	n, _ := strconv.Atoi(unitProp(t, "vpncell-charon.service", "MainPID"))
	return n
}

// viciSession opens a session to vpncell's charon (root, host namespace).
func viciSession(t testing.TB) *vici.Session {
	t.Helper()
	s, err := vici.NewSession(vici.WithSocketPath("/run/vpncell/charon.vici"))
	if err != nil {
		t.Fatalf("vpncell's vici socket: %v", err)
	}
	return s
}

func viciSAs(t testing.TB, p string) []ikev2.SA {
	t.Helper()
	s := viciSession(t)
	defer s.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	sas, err := ikev2.ListSAs(ctx, s, "vpncell-"+p)
	if err != nil {
		t.Fatal(err)
	}
	return sas
}

// ikPoolOf is the virtual IP pool of a responder.
func ikPoolOf(name string) netip.Prefix { return theLab.Servers[name].Pool4 }

// ---- the user's own profiles ----

// guardUserProfiles makes the test fail if any profile that is not a test
// profile (not t-* or vm-*) changes state while it runs: those are the
// user's own tunnels, and an IKEv2 test must never touch them (a transient
// link made by charon at start once made the daemon reconnect them). It
// records their states and the daemon's journal position now; when the test
// ends it checks that their states are the same and that the daemon logged
// no state change for them (a reconnect shows as "connecting").
func guardUserProfiles(t testing.TB) {
	t.Helper()
	states := func() map[string]string {
		out, _ := run("", cliPath, "list")
		m := map[string]string{}
		for i, l := range strings.Split(out, "\n") {
			f := strings.Fields(l)
			if i == 0 || len(f) < 3 || strings.HasPrefix(f[0], "t-") || strings.HasPrefix(f[0], "vm-") {
				continue
			}
			m[f[0]] = f[2]
		}
		return m
	}
	before := states()
	start := time.Now()
	t.Cleanup(func() {
		after := states()
		for p, s := range before {
			if after[p] != s {
				t.Errorf("the user's profile %s was %s before this test and is %q after it", p, s, after[p])
			}
			out, _ := run("", "journalctl", "-u", "vpncelld", "-o", "cat", "--no-pager", "--since", "@"+strconv.FormatInt(start.Unix(), 10))
			for _, l := range strings.Split(out, "\n") {
				if strings.Contains(l, "profile="+p+" ") && strings.Contains(l, `msg="profile state"`) && !strings.Contains(l, "state=up") {
					t.Errorf("the daemon logged a state change of the user's profile %s during this test: %s", p, l)
				}
			}
		}
		t.Logf("the user's own profiles %v kept their state during this test", before)
	})
}

// ---- tests ----

// TestIKEv2Prerequisites fails (instead of skipping every IKEv2 test) when
// the installed package should be able to run IKEv2 but cannot.
func TestIKEv2Prerequisites(t *testing.T) {
	if ikBroken {
		t.Fatalf("the IKEv2 lab cannot run: %s", ikOff)
	}
	if !useIK {
		t.Skip("IKEv2 lab off: " + ikOff)
	}
	for _, u := range []string{"strongswan.service", "strongswan-starter.service", "strongswan-swanctl.service", "ipsec.service"} {
		out, _ := run("", "systemctl", "is-enabled", u)
		if s := strings.TrimSpace(out); s != "masked" {
			t.Errorf("%s is %q, not masked", u, s)
		}
	}
}

// TestIKEv2Skeleton is the IK2 walking skeleton (#93): certificate login,
// virtual IPv4 and DNS from the configuration payload, applied by vpncell
// inside the namespace, full tunnel, status from vici; isolation, leak
// capture, the host's routes, rules, nftables and DNS unchanged, host XFRM
// entries only with the profile's if_id.
func TestIKEv2Skeleton(t *testing.T) {
	needIK(t)
	guardUserProfiles(t)
	const p = "t-ik1"
	s := theLab.Servers[ikGW1]
	// No other IKEv2 profile may be up: charon must stop with this one.
	ensureDown(t, p, "t-ik2")
	before := mustHostState(t)
	phys := startCapture(t)
	lo := startCaptureOn(t, "lo")
	if r := root(t, "up", p); r.code != 0 || !strings.Contains(r.stdout, "is up") {
		t.Fatalf("up: %v", r)
	}
	st := statusOf(t, p)
	if st.State != "up" || st.Backend != "ikev2" || !strings.HasPrefix(st.Interface, "vpnik") {
		t.Fatalf("status: %+v", st)
	}
	ifid := xfrmIfID(t, st.Interface)
	if len(st.Addresses) != 1 || !ikPoolOf(ikGW1).Contains(netip.MustParsePrefix(st.Addresses[0]).Addr()) {
		t.Errorf("addresses %v, want one in %s", st.Addresses, ikPoolOf(ikGW1))
	}
	if strings.Join(st.DNS, " ") != "10.99.0.53" {
		t.Errorf("DNS %v, want the pushed 10.99.0.53", st.DNS)
	}
	vip := netip.MustParsePrefix(st.Addresses[0]).Addr().String()

	t.Run("charon", func(t *testing.T) {
		if a := unitProp(t, "vpncell-charon.service", "ActiveState"); a != "active" {
			t.Fatalf("vpncell-charon.service %s", a)
		}
		pid := charonMainPID(t)
		host, _ := os.Readlink("/proc/1/ns/net")
		if ns, err := os.Readlink(fmt.Sprintf("/proc/%d/ns/net", pid)); err != nil || ns != host {
			t.Errorf("charon %d is not in the host namespace: %q %v", pid, ns, err)
		}
		if cmd, _ := os.ReadFile(fmt.Sprintf("/proc/%d/environ", pid)); !strings.Contains(string(cmd), "STRONGSWAN_CONF=/usr/lib/vpncell/strongswan.conf") && installed {
			t.Errorf("charon without vpncell's strongswan.conf")
		}
		// charon binds no IKE port 500/4500: its ports are random.
		out, _ := run("", "ss", "-Hlnup")
		for _, l := range strings.Split(out, "\n") {
			if strings.Contains(l, fmt.Sprintf("pid=%d,", pid)) && (strings.Contains(l, ":500 ") || strings.Contains(l, ":4500 ")) {
				t.Errorf("charon listens on %s", strings.Fields(l)[3])
			}
		}
		// No resolve plugin (it would change the host's DNS).
		if b, _ := os.ReadFile(fmt.Sprintf("/proc/%d/maps", pid)); strings.Contains(string(b), "resolve") {
			t.Error("charon mapped a resolve plugin")
		}
		sas := viciSAs(t, p)
		if len(sas) != 1 || !sas[0].IsEstablished() {
			t.Fatalf("vici SAs: %+v", sas)
		}
		c, ok := sas[0].Installed()
		if !ok || c.IfIDIn != ifid || c.IfIDOut != ifid || !c.Encap {
			t.Errorf("CHILD_SA %+v (want if_id %#x, ESP in UDP)", c, ifid)
		}
		if len(sas[0].LocalVIPs) != 1 || sas[0].LocalVIPs[0].String() != vip {
			t.Errorf("local-vips %v, want %s", sas[0].LocalVIPs, vip)
		}
	})
	t.Run("interface", func(t *testing.T) {
		if tunnelIf(t, p) != st.Interface {
			t.Errorf("%s is not in the profile namespace", st.Interface)
		}
		if _, err := run("", "ip", "-o", "link", "show", st.Interface); err == nil {
			t.Errorf("%s is visible in the host namespace", st.Interface)
		}
		out, _ := netnsExec(p, "ip", "-d", "-o", "link", "show", st.Interface)
		if !strings.Contains(out, "xfrm") || !strings.Contains(out, fmt.Sprintf("if_id 0x%x", ifid)) {
			t.Errorf("interface %s is no XFRM interface with if_id %#x:\n%s", st.Interface, ifid, out)
		}
		if out, _ := netnsExec(p, "ip", "-o", "link", "show"); strings.Count(strings.TrimSpace(out), "\n")+1 != 2 {
			t.Errorf("the namespace has more than lo and %s:\n%s", st.Interface, out)
		}
		if r, _ := netnsExec(p, "ip", "route", "show", "default"); !strings.Contains(r, st.Interface) {
			t.Errorf("no default route through %s: %q", st.Interface, r)
		}
		// No key material, no SA, no policy inside the profile namespace.
		for _, w := range []string{"state", "policy"} {
			if out, err := netnsExec(p, "ip", "xfrm", w); err != nil || strings.TrimSpace(out) != "" {
				t.Errorf("ip xfrm %s inside the profile namespace: %v %q", w, err, out)
			}
		}
		if out, _ := netnsExec(p, "nft", "list", "table", "inet", "vpncell"); !strings.Contains(out, "policy drop") {
			t.Errorf("nftables table missing:\n%s", out)
		}
		if mtu, _ := netnsExec(p, "cat", "/sys/class/net/"+st.Interface+"/mtu"); strings.TrimSpace(mtu) == "" || strings.TrimSpace(mtu) == "1500" {
			t.Errorf("MTU %q: want the path MTU minus the ESP overhead", mtu)
		}
	})
	t.Run("host xfrm", func(t *testing.T) {
		sas, pols, encap := assertHostXfrm(t, ifid)
		if sas[ifid] < 2 || pols[ifid] == 0 {
			t.Errorf("host XFRM: %d SAs, %d policies for if_id %#x", sas[ifid], pols[ifid], ifid)
		}
		// The relay changes the source address: NAT-T, ESP in UDP.
		if encap[ifid] != sas[ifid] {
			t.Errorf("%d of %d ESP SAs have encap espinudp; the relay should force NAT-T", encap[ifid], sas[ifid])
		}
		t.Logf("host XFRM: %d ESP SAs (%d with encap espinudp) and %d policies, all with if_id %#x", sas[ifid], encap[ifid], pols[ifid], ifid)
	})
	if d := lab.DiffState(withoutXfrm(before), withoutXfrm(mustHostState(t))); len(d) > 0 {
		t.Errorf("host namespace changed while up:\n%s", strings.Join(d, "\n"))
	}

	mk := marker()
	t.Run("shell", func(t *testing.T) {
		for _, u := range []string{"http://10.99.0.10/", "http://10.99.0.141/"} {
			r := inProfile(t, userAllowed, p, "curl", "-sS", "-m", "10", u)
			if r.code != 0 || !strings.Contains(r.stdout, "lab-server "+ikGW1) || !strings.Contains(r.stdout, "client "+vip) {
				t.Errorf("%s: %v (want lab-server %s, client %s)", u, r, ikGW1, vip)
			}
		}
	})
	t.Run("dns", func(t *testing.T) {
		r := inProfile(t, userAllowed, p, "getent", "hosts", "web.lab.test")
		if r.code != 0 || !strings.HasPrefix(r.stdout, "10.99.0.141") {
			t.Errorf("web.lab.test: %v (want the pushed server's answer 10.99.0.141)", r)
		}
		r = inProfile(t, userAllowed, p, "cat", "/etc/resolv.conf")
		if !strings.Contains(r.stdout, "nameserver 10.99.0.53") {
			t.Errorf("resolv.conf:\n%s", r.stdout)
		}
		inProfile(t, userAllowed, p, "getent", "hosts", mk+".lab.test")
		inProfile(t, userAllowed, p, "curl", "-sS", "-m", "5", "http://web.lab.test/"+mk)
	})
	t.Run("ipv4 only", func(t *testing.T) {
		// This responder has no IPv6 pool, although the profile asks for
		// an IPv6 address: no IPv6 route, IPv6 fails at once (DECISIONS.md).
		if out, _ := netnsExec(p, "ip", "-6", "route", "show", "default"); strings.TrimSpace(out) != "" {
			t.Errorf("IPv6 default route in an IPv4-only profile: %q", out)
		}
		if r := inProfile(t, userAllowed, p, "curl", "-6", "-sS", "-m", "5", "http://[fd99::10]/"); r.code == 0 {
			t.Errorf("IPv6 through an IPv4-only profile worked: %v", r)
		}
	})
	t.Run("socks", func(t *testing.T) {
		si, r := socksOf(t, userAllowed, p)
		if r.code != 0 {
			t.Fatalf("socks: %v", r)
		}
		for _, u := range []string{"http://10.99.0.10/", "http://web.lab.test/"} {
			body, err := socksGet(si, u, 10*time.Second)
			if err != nil || !strings.Contains(body, "lab-server "+ikGW1) {
				t.Errorf("SOCKS %s: %q %v", u, body, err)
			}
		}
	})
	t.Run("status", func(t *testing.T) {
		if st.RxBytes == 0 && statusOf(t, p).RxBytes == 0 {
			t.Error("status shows no received bytes")
		}
		r := root(t, "status", p)
		if r.code != 0 || !strings.Contains(r.stdout, "up") || !strings.Contains(r.stdout, vip) {
			t.Errorf("status: %v", r)
		}
	})

	// Leaks: nothing to test destinations or with the marker on the
	// physical interface; to the gateway on the loopback only UDP 500 and
	// 4500.
	phys.stop()
	lo.stop()
	if n, smp := phys.count("net 10.99.0.0/24 or net 10.203.0.0/16"); n > 0 {
		t.Errorf("LEAK: %d packets to test destinations on %s:\n%s", n, phys.iface, smp)
	}
	if phys.containsMarker(mk) {
		t.Errorf("LEAK: marker on %s", phys.iface)
	}
	if n, smp := lo.count(fmt.Sprintf("host %s and not (udp port 500 or udp port 4500)", s.HostGateway)); n > 0 {
		t.Errorf("LEAK: %d packets to the gateway %s other than UDP 500/4500:\n%s", n, s.HostGateway, smp)
	}
	if n, _ := lo.count(fmt.Sprintf("host %s and (udp port 500 or udp port 4500)", s.HostGateway)); n == 0 {
		t.Errorf("no IKE or ESP-in-UDP packets to %s captured on lo", s.HostGateway)
	}
	if n, _ := lo.count(fmt.Sprintf("host %s and udp port 4500", s.HostGateway)); n == 0 {
		t.Errorf("no packets to %s:4500 on lo: NAT-T was not used", s.HostGateway)
	}
	if n, smp := lo.count("net 10.99.0.0/24 or net 10.203.0.0/16"); n > 0 {
		t.Errorf("LEAK: %d packets to test destinations on lo:\n%s", n, smp)
	}
	if lo.containsMarker(mk) {
		t.Errorf("LEAK: marker in clear text on lo")
	}
	os.RemoveAll(filepath.Dir(phys.file))
	os.RemoveAll(filepath.Dir(lo.file))

	ensureDown(t, p)
	if a := unitProp(t, "vpncell-charon.service", "ActiveState"); a != "inactive" {
		t.Errorf("vpncell-charon.service after the last IKEv2 profile went down: %s", a)
	}
	if _, err := os.Stat("/run/netns/vpncell-" + p); err == nil {
		t.Error("profile namespace still there after down")
	}
	if _, err := os.Stat("/run/vpncell/profiles/" + p); err == nil {
		t.Error("runtime files still there after down")
	}
	if out, _ := run("", "ip", "-o", "link", "show"); strings.Contains(out, "vpnik") {
		t.Errorf("vpnik link in the host namespace after down:\n%s", out)
	}
	if d := lab.DiffState(before, mustHostState(t)); len(d) > 0 {
		t.Errorf("host namespace changed:\n%s", strings.Join(d, "\n"))
	} else {
		t.Logf("host namespace unchanged before, during (XFRM aside: only if_id %#x entries) and after: %s", ifid, strings.Join(lab.HostStateKeys(), ", "))
	}
}

// TestIKEv2Isolation: two IKEv2 profiles, and one with WireGuard, up at
// the same time with the same 10.99.0.0/24 behind them: each reaches its
// own server; the charon unit runs while one of them is up and stops with
// the last.
func TestIKEv2Isolation(t *testing.T) {
	needIK(t)
	guardUserProfiles(t)
	for _, set := range ikLabSets() {
		set := set
		t.Run(set.name, func(t *testing.T) {
			ensureDown(t, set.a, set.b)
			ensureUp(t, set.a, set.b)
			for _, c := range []struct{ p, srv string }{{set.a, set.sa}, {set.b, set.sb}} {
				r := inProfile(t, userAllowed, c.p, "curl", "-sS", "-m", "10", "http://10.99.0.10/")
				if r.code != 0 || !strings.Contains(r.stdout, "lab-server "+c.srv) {
					t.Errorf("%s: %v (want lab-server %s)", c.p, r, c.srv)
				}
			}
			var ids []uint32
			for _, p := range []string{set.a, set.b} {
				if strings.HasPrefix(statusOf(t, p).Interface, "vpnik") {
					ids = append(ids, xfrmIfID(t, statusOf(t, p).Interface))
				}
			}
			sas, _, _ := assertHostXfrm(t, ids...)
			for _, id := range ids {
				if sas[id] < 2 {
					t.Errorf("if_id %#x has %d SAs", id, sas[id])
				}
			}
			// One down: the other keeps working, charon stays while it is up.
			ensureDown(t, set.a)
			if r := inProfile(t, userAllowed, set.b, "curl", "-sS", "-m", "10", "http://10.99.0.10/"); r.code != 0 || !strings.Contains(r.stdout, "lab-server "+set.sb) {
				t.Errorf("%s after %s went down: %v", set.b, set.a, r)
			}
			ensureDown(t, set.b)
			if a := unitProp(t, "vpncell-charon.service", "ActiveState"); a != "inactive" {
				t.Errorf("vpncell-charon.service %s with no IKEv2 profile up", a)
			}
			assertHostXfrm(t) // nothing of vpncell's is left
		})
	}
}

// TestIKEv2FailClosed: with the SA gone, the interface down or deleted, or
// charon killed, nothing gets out and nothing leaks; the supervisor
// brings the tunnel back; a killed charon's stale SAs are replaced, not
// left next to the new ones (DESIGN.md §4.6.5, §4.6.6).
func TestIKEv2FailClosed(t *testing.T) {
	needIK(t)
	guardUserProfiles(t)
	const p = "t-ik1"
	ensureDown(t, p)
	ensureUp(t, p)
	defer ensureDown(t, p)
	curlOK := func() bool {
		return inProfile(t, userAllowed, p, "curl", "-sS", "-m", "3", "http://10.99.0.10/").code == 0
	}
	if !curlOK() {
		t.Fatal("baseline: the tunnel does not work")
	}
	st := statusOf(t, p)
	ifid := xfrmIfID(t, st.Interface)
	restored := func(what string) {
		t.Helper()
		waitFor(t, 90*time.Second, "tunnel restored after "+what, func() bool { return curlOK() })
		waitFor(t, 30*time.Second, "state up after "+what, func() bool { return statusOf(t, p).State == "up" })
		sas, _, _ := assertHostXfrm(t, ifid)
		// Exactly the new tunnel's two ESP SAs (more would be rekey
		// overlap or stale ones; give a rekey a moment).
		if sas[ifid] != 2 {
			time.Sleep(3 * time.Second)
			sas, _, _ = assertHostXfrm(t, ifid)
			if sas[ifid] != 2 {
				t.Errorf("after %s: %d ESP SAs with if_id %#x, want 2 (stale ones left?)", what, sas[ifid], ifid)
			}
		}
	}

	t.Run("sa terminated", func(t *testing.T) {
		// Someone ends the IKE_SA behind the daemon's back: no SA, no
		// policy; the profile's packets are dropped, none leaves.
		mk := marker()
		cap := startCapture(t)
		s := viciSession(t)
		m := vici.NewMessage()
		m.Set("ike", "vpncell-"+p)
		m.Set("force", "yes")
		if _, err := s.Call(context.Background(), "terminate", m); err != nil {
			t.Fatalf("terminate: %v", err)
		}
		s.Close()
		probeBlocked(t, p, mk)
		cap.stop()
		if n, smp := cap.count("net 10.99.0.0/24 or net 10.203.0.0/16"); n > 0 {
			t.Errorf("LEAK: %d packets to test destinations:\n%s", n, smp)
		}
		if cap.containsMarker(mk) {
			t.Errorf("LEAK: marker on %s", cap.iface)
		}
		os.RemoveAll(filepath.Dir(cap.file))
		restored("the IKE_SA was terminated")
	})
	t.Run("interface down and deleted", func(t *testing.T) {
		mk := marker()
		cap := startCapture(t)
		if out, err := netnsExec(p, "ip", "link", "set", st.Interface, "down"); err != nil {
			t.Fatalf("link down: %v %s", err, out)
		}
		probeBlocked(t, p, mk)
		if out, err := netnsExec(p, "ip", "link", "del", st.Interface); err != nil {
			t.Fatalf("link del: %v %s", err, out)
		}
		probeBlocked(t, p, mk)
		cap.stop()
		if n, smp := cap.count("net 10.99.0.0/24 or net 10.203.0.0/16"); n > 0 {
			t.Errorf("LEAK: %d packets to test destinations:\n%s", n, smp)
		}
		if cap.containsMarker(mk) {
			t.Errorf("LEAK: marker on %s", cap.iface)
		}
		os.RemoveAll(filepath.Dir(cap.file))
		restored("the interface was deleted")
	})
	t.Run("charon killed", func(t *testing.T) {
		// SIGKILL: charon's SAs and policies stay in the kernel; systemd
		// starts a new charon that knows none of them. The daemon replaces
		// them (never a flush).
		pid := charonMainPID(t)
		if pid <= 1 {
			t.Fatal("no charon")
		}
		syscall.Kill(pid, syscall.SIGKILL)
		waitFor(t, 20*time.Second, "systemd restarts charon", func() bool {
			n := charonMainPID(t)
			return n > 1 && n != pid
		})
		restored("charon was killed")
		if n := charonMainPID(t); n == pid {
			t.Error("charon was not replaced")
		}
	})
}

// TestIKEv2Unreachable: with the gateway silent (the relay is stopped),
// the profile shows why, stays fail closed, and nothing leaves; when the
// gateway is back, the daemon connects without help.
func TestIKEv2Unreachable(t *testing.T) {
	needIK(t)
	guardUserProfiles(t)
	const p = "t-ik2"
	s := theLab.Servers[ikGW2]
	ensureDown(t, p)
	before := mustHostState(t)
	mk := marker()
	phys := startCapture(t)
	s.StopIKERelay()
	relayBack := false
	defer func() {
		if !relayBack {
			s.RelayIKE()
		}
		ensureDown(t, p)
	}()
	r := root(t, "up", p)
	if r.code == 0 {
		t.Fatalf("up succeeded without a gateway: %v", r)
	}
	if !strings.Contains(r.stderr+r.stdout, "gateway did not answer") {
		t.Errorf("up's message does not say that the gateway did not answer: %v", r)
	}
	st := statusOf(t, p)
	if st.State == "up" || !strings.HasPrefix(st.State, "failed") && st.State != "connecting" {
		t.Errorf("state %q", st.State)
	}
	if st.Reason != "unreachable" {
		t.Errorf("reason %q, want unreachable (%+v)", st.Reason, st)
	}
	probeBlocked(t, p, mk)
	phys.stop()
	if n, smp := phys.count("net 10.99.0.0/24 or net 10.203.0.0/16"); n > 0 {
		t.Errorf("LEAK: %d packets to test destinations:\n%s", n, smp)
	}
	if phys.containsMarker(mk) {
		t.Errorf("LEAK: marker on %s", phys.iface)
	}
	os.RemoveAll(filepath.Dir(phys.file))
	// The gateway is back: the supervisor's retry brings the tunnel up.
	if err := s.RelayIKE(); err != nil {
		t.Fatal(err)
	}
	relayBack = true
	waitFor(t, 4*time.Minute, "tunnel up after the gateway came back", func() bool {
		return statusOf(t, p).State == "up"
	})
	if r := inProfile(t, userAllowed, p, "curl", "-sS", "-m", "10", "http://10.99.0.10/"); r.code != 0 || !strings.Contains(r.stdout, "lab-server "+ikGW2) {
		t.Errorf("after reconnecting: %v", r)
	}
	ensureDown(t, p)
	if d := lab.DiffState(before, mustHostState(t)); len(d) > 0 {
		t.Errorf("host namespace changed:\n%s", strings.Join(d, "\n"))
	}
}

// TestIKEv2WrongCA: a gateway certificate from another CA than the
// profile's is refused (the CA is pinned per connection, DESIGN.md
// §4.6.2), while a profile with the right CA works at the same time.
func TestIKEv2WrongCA(t *testing.T) {
	needIK(t)
	guardUserProfiles(t)
	s := theLab.Servers[ikGW1]
	rogue, err := lab.NewIKEPKI("ik-rogue", s.ServerID, s.ClientID)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	rogueCA := filepath.Join(dir, "rogue-ca.pem")
	if err := os.WriteFile(rogueCA, rogue.CACert, 0o600); err != nil {
		t.Fatal(err)
	}
	const bad, good = "t-ikbad", "t-ik2"
	if err := importIK(bad, s, rogueCA); err != nil {
		t.Fatal(err)
	}
	defer func() {
		ensureDown(t, bad)
		os.Remove("/etc/vpncell/profiles.d/" + bad + ".toml")
		os.RemoveAll("/etc/vpncell/secrets/" + bad)
		root(t, "reload")
	}()
	ensureDown(t, bad, good)
	ensureUp(t, good)
	before := mustHostState(t)
	r := root(t, "up", bad)
	if r.code == 0 {
		t.Fatalf("up with the wrong CA succeeded: %v", r)
	}
	st := statusOf(t, bad)
	if st.Reason != "server-cert" {
		t.Errorf("reason %q, want server-cert (%+v)", st.Reason, st)
	}
	if st.State == "up" || len(st.Addresses) > 0 {
		t.Errorf("state %q, addresses %v", st.State, st.Addresses)
	}
	if sas := viciSAs(t, bad); len(sas) > 0 {
		for _, sa := range sas {
			if _, ok := sa.Installed(); ok {
				t.Errorf("an installed CHILD_SA for the refused connection: %+v", sa)
			}
		}
	}
	probeBlocked(t, bad, marker())
	// The other profile is unaffected.
	if r := inProfile(t, userAllowed, good, "curl", "-sS", "-m", "10", "http://10.99.0.10/"); r.code != 0 || !strings.Contains(r.stdout, "lab-server "+ikGW2) {
		t.Errorf("%s while %s was refused: %v", good, bad, r)
	}
	gid := xfrmIfID(t, statusOf(t, good).Interface)
	assertHostXfrm(t, gid)
	_ = before
	ensureDown(t, bad, good)
}

// TestIKEv2Preconditions: the daemon refuses an IKEv2 up while the AppArmor
// include is missing (DESIGN.md §4.6.4). (A system strongSwan unit that
// is active is refused the same way; the units stay masked on this host,
// so that case is a unit test.)
func TestIKEv2Preconditions(t *testing.T) {
	needIK(t)
	guardUserProfiles(t)
	if !installed {
		t.Skip("needs the package: its postinst writes the include")
	}
	const local = "/etc/apparmor.d/local/usr.sbin.charon-systemd"
	if _, err := os.Stat("/etc/apparmor.d/usr.sbin.charon-systemd"); err != nil {
		t.Skip("no AppArmor profile for charon-systemd on this host")
	}
	orig, err := os.ReadFile(local)
	if err != nil {
		t.Fatal(err)
	}
	line := `#include "/usr/share/vpncell/apparmor/charon-systemd"`
	if !strings.Contains(string(orig), line) {
		t.Fatalf("%s has no include line: the package's postinst did not add it", local)
	}
	const p = "t-ik1"
	ensureDown(t, p)
	restore := func() {
		os.WriteFile(local, orig, 0o644)
	}
	defer restore()
	// Remove only vpncell's line.
	var kept []string
	for _, l := range strings.Split(string(orig), "\n") {
		if strings.TrimSpace(l) != line {
			kept = append(kept, l)
		}
	}
	if err := os.WriteFile(local, []byte(strings.Join(kept, "\n")), 0o644); err != nil {
		t.Fatal(err)
	}
	r := root(t, "up", p)
	restore()
	if r.code == 0 || !strings.Contains(r.stderr+r.stdout, "dpkg-reconfigure vpncell") {
		t.Errorf("up without the include: %v", r)
	}
	if a := unitProp(t, "vpncell-charon.service", "ActiveState"); a != "inactive" {
		t.Errorf("charon started although up was refused: %s", a)
	}
	if _, err := os.Stat("/run/netns/vpncell-" + p); err == nil {
		// The namespace may exist while the failed profile waits; it
		// must hold no interface.
		if tunnelIf(t, p) != "" {
			t.Error("an interface in the namespace of a refused profile")
		}
	}
	ensureDown(t, p)
	// And with the include back, up works.
	ensureUp(t, p)
	ensureDown(t, p)
}

// TestIKEv2DaemonRestart: restarting vpncelld during traffic leaves the
// tunnel and charon alone; the new daemon adopts the profile.
func TestIKEv2DaemonRestart(t *testing.T) {
	needIK(t)
	guardUserProfiles(t)
	const p = "t-ik1"
	ensureDown(t, p)
	ensureUp(t, p)
	defer ensureDown(t, p)
	pid := charonMainPID(t)
	if out, err := sh("systemctl restart vpncelld"); err != nil {
		t.Fatalf("restart: %v %s", err, out)
	}
	waitFor(t, 30*time.Second, "tunnel after the daemon restart", func() bool {
		return statusOf(t, p).State == "up"
	})
	if r := inProfile(t, userAllowed, p, "curl", "-sS", "-m", "10", "http://10.99.0.10/"); r.code != 0 || !strings.Contains(r.stdout, "lab-server "+ikGW1) {
		t.Errorf("after the daemon restart: %v", r)
	}
	if n := charonMainPID(t); n != pid {
		t.Errorf("charon was restarted with the daemon (%d -> %d)", pid, n)
	}
	out, _ := run("", "journalctl", "-u", "vpncelld", "-o", "cat", "--no-pager", "--since", "-30s")
	if !strings.Contains(out, "adopted profile") || !strings.Contains(out, "profile="+p) {
		t.Errorf("the daemon did not log that it adopted %s:\n%s", p, out)
	}
	ifid := xfrmIfID(t, statusOf(t, p).Interface)
	if sas, _, _ := assertHostXfrm(t, ifid); sas[ifid] != 2 {
		t.Errorf("%d ESP SAs after the daemon restart, want 2", sas[ifid])
	}
}

// TestImportSafetyIKEv2: the import file's allowlist (DESIGN.md §10.2) and
// what the daemon stores.
func TestImportSafetyIKEv2(t *testing.T) {
	needIK(t)
	guardUserProfiles(t)
	s := theLab.Servers[ikGW1]
	const name = "t-ikimp"
	defer func() {
		os.Remove("/etc/vpncell/profiles.d/" + name + ".toml")
		os.RemoveAll("/etc/vpncell/secrets/" + name)
		root(t, "reload")
	}()
	for _, bad := range []struct{ extra, want string }{
		{`updown = "/tmp/x"`, "runs a program"},
		{`if_id_in = "5"`, "if_id"},
		{`vips = "0.0.0.0"`, "virtual IP"},
		{`start_action = "start"`, "starts and stops"},
		{`version = 1`, "only IKEv2"},
		{`auth = "psk"`, "cert: not used with"}, // the file has a certificate
		{`psk_file = "client.key"`, "psk_file: not used with"},
		{`ike_proposals = ["aes256-md5-modp1024"]`, "weak"},
		{`bogus = true`, "unknown keys"},
	} {
		f, err := ikImportFile(s, "", bad.extra)
		if err != nil {
			t.Fatal(err)
		}
		out, err := run("", cliPath, "import", name, "--ikev2", f)
		os.RemoveAll(filepath.Dir(f))
		if err == nil || !strings.Contains(out, bad.want) {
			t.Errorf("%s: want a refusal mentioning %q, got %v: %s", bad.extra, bad.want, err, out)
		}
		if _, err := os.Stat("/etc/vpncell/profiles.d/" + name + ".toml"); err == nil {
			t.Fatalf("%s: a profile was written", bad.extra)
		}
	}
	if err := importIK(name, s, "", `remote_ts = ["10.99.0.0/24"]`, `esp_proposals = ["aes256gcm16-ecp256"]`); err != nil {
		t.Fatal(err)
	}
	text, err := os.ReadFile("/etc/vpncell/profiles.d/" + name + ".toml")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(text), "PRIVATE") {
		t.Error("key material in the profile file")
	}
	for _, want := range []string{`backend   = "ikev2"`, `server    = "127.0.99.41"`, `remote_ts = ["10.99.0.0/24"]`, `esp_proposals = ["aes256gcm16-ecp256"]`} {
		if !strings.Contains(string(text), want) {
			t.Errorf("profile lacks %q:\n%s", want, text)
		}
	}
	for _, f := range []string{"/etc/vpncell/profiles.d/" + name + ".toml", "/etc/vpncell/secrets/" + name + "/ca.pem", "/etc/vpncell/secrets/" + name + "/cert.pem", "/etc/vpncell/secrets/" + name + "/key.pem"} {
		st, err := os.Stat(f)
		if err != nil || st.Mode().Perm() != 0o600 {
			t.Errorf("%s: %v %v", f, st, err)
		}
	}
	if st, _ := os.Stat("/etc/vpncell/secrets/" + name); st == nil || st.Mode().Perm() != 0o700 {
		t.Errorf("secrets dir: %v", st)
	}
	// Unprivileged users cannot import.
	if r := vc(t, userAllowed, "import", name, "--ikev2", "/dev/null"); r.code == 0 {
		t.Errorf("an unprivileged import worked: %v", r)
	}
}

// TestIKEv2CleanupXFRM: the stale-entry cleanup deletes the SAs and
// policies of one if_id, or of vpncell's whole range, and nothing else:
// not other if_ids, not entries without one (DESIGN.md §4.6.5). It runs in
// a lab namespace, never in the host's.
func TestIKEv2CleanupXFRM(t *testing.T) {
	const ns = "t-xfrmclean"
	if err := lab.CreateNamespace(ns); err != nil {
		t.Fatal(err)
	}
	defer lab.DeleteNamespace(ns)
	lab.InNS(ns, func() error {
		t.Helper()
		const mine, other, plain = 0x76630007, 0x76630008, 0x2a // 0x2a: not vpncell's range
		add := func(spi, ifid int, dst string) {
			if err := xfrmAddSA(spi, ifid, dst); err != nil {
				t.Fatalf("add SA: %v", err)
			}
			if err := xfrmAddPolicy(ifid, dst); err != nil {
				t.Fatalf("add policy: %v", err)
			}
		}
		add(0x1001, mine, "10.1.0.1")
		add(0x1002, other, "10.1.0.2")
		add(0x1003, plain, "10.1.0.3")
		if err := xfrmAddSA(0x1004, 0, "10.1.0.4"); err != nil { // no if_id at all
			t.Fatalf("add SA: %v", err)
		}
		count := func() (int, int) {
			out, _ := run("", "ip", "xfrm", "state")
			p, _ := run("", "ip", "xfrm", "policy")
			return len(xfrmBlocks(out)), len(xfrmBlocks(p))
		}
		if s, p := count(); s != 4 || p != 3*2 { // out+fwd... see xfrmAddPolicy: in and out
			t.Fatalf("setup: %d states, %d policies", s, p)
		}
		nsLog := testLogger(t)
		// One if_id.
		s, p, err := ikev2.CleanupXFRM(nsLog, mine)
		if err != nil || s != 1 || p != 2 {
			t.Errorf("cleanup of one if_id: %d states, %d policies, %v", s, p, err)
		}
		if s, p := count(); s != 3 || p != 4 {
			t.Errorf("after one if_id: %d states, %d policies", s, p)
		}
		// vpncell's range: the other vpncell if_id goes, the foreign if_id
		// and the entry without one stay.
		s, p, err = ikev2.CleanupXFRM(nsLog, 0)
		if err != nil || s != 1 || p != 2 {
			t.Errorf("cleanup of the range: %d states, %d policies, %v", s, p, err)
		}
		out, _ := run("", "ip", "xfrm", "state")
		if s, _ := count(); s != 2 || !strings.Contains(out, "if_id 0x2a") || strings.Contains(out, "0x76630") {
			t.Errorf("after the range cleanup, states:\n%s", out)
		}
		return nil
	})
}

func testLogger(t testing.TB) *slog.Logger {
	return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))
}

// xfrmAddSA adds an ESP SA (tunnel mode, AES-GCM, a throw-away key) to the
// current namespace; ifid 0 adds one without an if_id.
func xfrmAddSA(spi, ifid int, dst string) error {
	key := make([]byte, 20) // AES-128 key and the 4-byte salt
	return netlink.XfrmStateAdd(&netlink.XfrmState{
		Src: net.ParseIP("10.9.9.9"), Dst: net.ParseIP(dst), Proto: netlink.XFRM_PROTO_ESP, Mode: netlink.XFRM_MODE_TUNNEL,
		Spi: spi, Reqid: spi, Ifid: ifid,
		Aead: &netlink.XfrmStateAlgo{Name: "rfc4106(gcm(aes))", Key: key, ICVLen: 128},
	})
}

// xfrmAddPolicy adds an in and an out policy for dst with that if_id to
// the current namespace.
func xfrmAddPolicy(ifid int, dst string) error {
	for _, dir := range []netlink.Dir{netlink.XFRM_DIR_IN, netlink.XFRM_DIR_OUT} {
		sel := &net.IPNet{IP: net.ParseIP(dst).To4(), Mask: net.CIDRMask(32, 32)}
		any := &net.IPNet{IP: net.IPv4zero, Mask: net.CIDRMask(0, 32)}
		pol := &netlink.XfrmPolicy{Src: any, Dst: sel, Dir: dir, Ifid: ifid,
			Tmpls: []netlink.XfrmPolicyTmpl{{Src: net.ParseIP("10.9.9.9"), Dst: net.ParseIP(dst), Proto: netlink.XFRM_PROTO_ESP, Mode: netlink.XFRM_MODE_TUNNEL, Reqid: ifid & 0xffff}}}
		if dir == netlink.XFRM_DIR_IN {
			pol.Src, pol.Dst = sel, any
		}
		if err := netlink.XfrmPolicyAdd(pol); err != nil {
			return err
		}
	}
	return nil
}
