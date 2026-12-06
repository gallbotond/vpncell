//go:build integration

package integration

import (
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/gallbotond/vpncell/internal/platform"
	"github.com/gallbotond/vpncell/test/lab"
	"github.com/miekg/dns"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// ikHook is the client's updown script in TestLabStrongSwan (as in the IK0
// spike): it logs charon's PLUTO_* variables and configures the virtual
// IP, MTU and default route on the XFRM interface in the profile
// namespace.
const ikHook = `#!/bin/sh
ns=$1 dev=$2 log=$3
{ echo "=== $PLUTO_VERB"; env | grep -E '^PLUTO_' | sort; } >> "$log"
case "$PLUTO_VERB" in
up-client)
  ip -n "$ns" link set "$dev" mtu 1400 up
  for v in $(env | sed -n 's/^PLUTO_MY_SOURCEIP4_[0-9]*=//p'); do
    ip -n "$ns" addr replace "$v/32" dev "$dev"
  done
  ip -n "$ns" route replace default dev "$dev"
  ;;
esac
exit 0
`

var (
	ifIDRE      = regexp.MustCompile(`if_id 0x([0-9a-f]+)`)
	policyStart = regexp.MustCompile(`(?m)^src `)
)

func nsOut(t *testing.T, ns string, args ...string) string {
	t.Helper()
	out, err := exec.Command("ip", append([]string{"netns", "exec", ns}, args...)...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s in %s: %v\n%s", strings.Join(args, " "), ns, err, out)
	}
	return string(out)
}

// strongswanUnitsMasked fails the test unless the system strongSwan units
// are masked (DESIGN.md §4.6.4; lab-setup.sh masks them).
func strongswanUnitsMasked(t *testing.T) {
	t.Helper()
	for _, u := range []string{"strongswan.service", "strongswan-starter.service", "strongswan-swanctl.service", "ipsec.service"} {
		out, _ := exec.Command("systemctl", "is-enabled", u).Output()
		if s := strings.TrimSpace(string(out)); s != "masked" {
			t.Errorf("%s is %q, not masked", u, s)
		}
		if exec.Command("systemctl", "is-active", "--quiet", u).Run() == nil {
			t.Errorf("%s is active", u)
		}
	}
}

// runCharonFiles lists files in /run that a charon with default paths
// would create (pid file, vici and stroke sockets).
func runCharonFiles() []string {
	var f []string
	for _, g := range []string{"/run/charon*", "/run/strongswan*", "/run/starter*", "/var/run/charon*"} {
		m, _ := filepath.Glob(g)
		f = append(f, m...)
	}
	return f
}

// TestLabStrongSwan is the IK1 harness self-test (#92, DESIGN.md §4.6.9):
// a client charon in the responder's host-side lab namespace is refused
// with credentials from another CA (the CA pin, both ways), then connects
// with the test client certificate (CA pinned), its XFRM interface in a profile
// namespace gets a virtual IP and the pushed DNS server, and reaches the
// lab responder's services. The SAs and policies are only in lab
// namespaces; the host's routes, rules, nftables, XFRM state and policies
// and DNS are the same before, during and after.
// kernelConfigLacks reports whether /proc/config.gz shows that option is
// not set. Unreadable: false (the test runs and shows the real error).
func kernelConfigLacks(option string) bool {
	out, err := exec.Command("sh", "-c", "zcat /proc/config.gz").Output()
	if err != nil {
		return false
	}
	return !regexp.MustCompile(`(?m)^` + regexp.QuoteMeta(option) + `=[ym]$`).Match(out)
}

func TestLabStrongSwan(t *testing.T) {
	if platform.WSL() && kernelConfigLacks("CONFIG_XFRM_INTERFACE") {
		// DESIGN.md §17.6.1: Microsoft's x64 WSL kernel has no XFRM
		// interfaces, so IKEv2 does not run in WSL2.
		t.Skip("WSL2 kernel without CONFIG_XFRM_INTERFACE: IKEv2 is not available in WSL2 (DESIGN.md §17.6.1)")
	}
	strongswanUnitsMasked(t)
	before, err := lab.HostState()
	if err != nil {
		t.Fatal(err)
	}
	runBefore := runCharonFiles()
	const name, index = "ik1", 31
	const prof = "ik1-p" // profile namespace stand-in: lo + the XFRM interface
	const ifname = "vclabik0"
	const ifID = 0x6c610000 + index
	s, err := theLab.AddStrongSwan(name, index)
	if err != nil {
		theLab.Remove(name)
		t.Fatal(err)
	}
	removed := false
	defer func() {
		lab.DeleteNamespace(prof)
		if !removed {
			theLab.Remove(name)
		}
	}()
	if err := lab.CreateNamespace(prof); err != nil {
		t.Fatal(err)
	}
	profNS := lab.NetnsPrefix + prof
	srvNS := lab.NetnsPrefix + name
	// Never run CharonBin to ask for its version: it has no --version
	// and would start a charon in the host namespace (lab.CharonBin).
	out, _ := exec.Command("dpkg-query", "-W", "-f", "${Version}", "charon-systemd").Output()
	t.Logf("responder %s (charon-systemd %s) on %s, pool %s, CA %s/ca.pem", name, out, s.Gateway, s.Pool4, s.ClientDir)

	// The XFRM interface: created in the host side, moved into the profile
	// namespace before any SA exists (DESIGN.md §4.6.2).
	err = lab.InNS(name+"-h", func() error {
		l := &netlink.Xfrmi{LinkAttrs: netlink.LinkAttrs{Name: ifname}, Ifid: ifID}
		if err := netlink.LinkAdd(l); err != nil {
			return err
		}
		fd, err := unix.Open("/run/netns/"+profNS, unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if err != nil {
			return err
		}
		defer unix.Close(fd)
		return netlink.LinkSetNsFd(l, fd)
	})
	if err != nil {
		t.Fatalf("XFRM interface: %v", err)
	}

	// The client: charon in the host side, random IKE ports, the CA pinned
	// for this connection (remote.cacerts), certificate inline.
	dir := t.TempDir()
	os.Chmod(dir, 0o700)
	read := func(f string) string {
		b, err := os.ReadFile(filepath.Join(s.ClientDir, f))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	hook := filepath.Join(dir, "hook.sh")
	hookLog := filepath.Join(dir, "hook.log")
	if err := os.WriteFile(hook, []byte(ikHook), 0o700); err != nil {
		t.Fatal(err)
	}
	cli, err := lab.StartCharon(s.HostSideNS, dir, "client", 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Stop()
	must := func(m *lab.ViciMessage, err error) *lab.ViciMessage {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	call := func(c *lab.Charon, cmd string, kv ...any) *lab.ViciMessage {
		t.Helper()
		return must(c.Call(cmd, must(lab.Msg(kv...))))
	}
	call(cli, "load-key", "type", "ecdsa", "data", read("client.key"))
	// loadConn loads the client's connection conn (child of the same name)
	// with its certificate and the CA it pins.
	loadConn := func(conn, cert, ca string) {
		t.Helper()
		call(cli, "load-conn", conn, must(lab.Msg(
			"version", "2",
			"remote_addrs", []string{s.Gateway},
			"vips", []string{"0.0.0.0"},
			"local", must(lab.Msg("auth", "pubkey", "id", s.ClientID, "certs", []string{cert})),
			"remote", must(lab.Msg("auth", "pubkey", "id", s.ServerID, "cacerts", []string{ca})),
			"children", must(lab.Msg(conn, must(lab.Msg(
				"remote_ts", []string{"0.0.0.0/0"},
				"if_id_in", fmt.Sprint(ifID),
				"if_id_out", fmt.Sprint(ifID),
				"updown", fmt.Sprintf("%s %s %s %s", hook, profNS, ifname, hookLog),
				"start_action", "none",
			)))),
		)))
	}
	espSAs := func() int {
		return strings.Count(nsOut(t, srvNS, "ip", "xfrm", "state")+nsOut(t, s.HostSideNS, "ip", "xfrm", "state"), "proto esp")
	}

	// The CA pin, both ways, before the real connection: credentials from
	// a second CA with the same identities must be refused, and no SA may
	// stay in either namespace.
	rogue, err := lab.NewIKEPKI(name+"-rogue", s.ServerID, s.ClientID)
	if err != nil {
		t.Fatal(err)
	}
	call(cli, "load-key", "type", "ecdsa", "data", string(rogue.ClientKey))
	logSize := func(c *lab.Charon) int {
		b, _ := os.ReadFile(c.LogPath())
		return len(b)
	}
	for _, tc := range []struct {
		conn, cert, ca string
		refuser        *lab.Charon // the side that must refuse
		want           []string    // in its log for this attempt
		notWant        string
		what           string
	}{
		{"bad-ca", read("client.pem"), string(rogue.CACert), cli,
			[]string{fmt.Sprintf("no trusted ECDSA public key found for '%s'", s.ServerID)},
			fmt.Sprintf("authentication of '%s' with", s.ServerID),
			"the client pins another CA: it must refuse the gateway's certificate"},
		// The responder may still have the real client certificate from
		// bad-ca in its cache: it then finds the rogue one's issuer
		// untrusted, tries the cached one and fails on the signature.
		{"bad-cert", string(rogue.ClientCert), read("ca.pem"), s.Responder,
			[]string{
				fmt.Sprintf(`no issuer certificate found for "CN=%s"`, s.ClientID),
				"generating IKE_AUTH response 1 [ N(AUTH_FAILED) ]",
			},
			fmt.Sprintf("authentication of '%s' with", s.ClientID),
			"the client presents a certificate from another CA: the responder must refuse it"},
	} {
		loadConn(tc.conn, tc.cert, tc.ca)
		mark := logSize(tc.refuser)
		_, err := cli.Call("initiate", must(lab.Msg("child", tc.conn, "ike", tc.conn, "timeout", "20000")))
		if err == nil {
			t.Errorf("%s: initiate succeeded", tc.what)
		}
		b, _ := os.ReadFile(tc.refuser.LogPath())
		log := string(b[min(mark, len(b)):])
		ok := !strings.Contains(log, tc.notWant)
		for _, w := range tc.want {
			ok = ok && strings.Contains(log, w)
		}
		if !ok {
			t.Errorf("%s: %s's log for this attempt: want %q, not %q:\n%s", tc.what, tc.refuser.Name, tc.want, tc.notWant, log)
		}
		deadline := time.Now().Add(10 * time.Second)
		for espSAs() > 0 && time.Now().Before(deadline) {
			time.Sleep(100 * time.Millisecond)
		}
		if n := espSAs(); n > 0 {
			t.Errorf("%s: %d ESP SAs left in %s and %s", tc.what, n, srvNS, s.HostSideNS)
		}
		if a := nsOut(t, profNS, "ip", "-4", "-br", "addr", "show", "dev", ifname); len(strings.Fields(a)) > 2 {
			t.Errorf("%s: %s has an address: %s", tc.what, ifname, a)
		}
		call(cli, "unload-conn", "name", tc.conn)
		if ok {
			t.Logf("%s: refused (%v); %s logged %q; no SA", tc.conn, err, tc.refuser.Name, tc.want)
		}
	}
	if hl, _ := os.ReadFile(hookLog); strings.Contains(string(hl), "up-client") {
		t.Errorf("the updown hook ran up-client for a refused connection:\n%s", hl)
	}

	loadConn("lab", read("client.pem"), read("ca.pem"))
	call(cli, "initiate", "child", "lab", "ike", "lab", "timeout", "20000")

	// Virtual IP and default route in the profile namespace.
	var vip string
	deadline := time.Now().Add(10 * time.Second)
	for vip == "" && time.Now().Before(deadline) {
		f := strings.Fields(nsOut(t, profNS, "ip", "-4", "-br", "addr", "show", "dev", ifname))
		if len(f) >= 3 && strings.Contains(nsOut(t, profNS, "ip", "route", "show", "default"), "dev "+ifname) {
			vip = strings.Split(f[2], "/")[0]
		} else {
			time.Sleep(100 * time.Millisecond)
		}
	}
	if vip == "" {
		log, _ := os.ReadFile(cli.LogPath())
		t.Fatalf("no virtual IP on %s in %s\nclient log:\n%s", ifname, profNS, log)
	}
	if !s.Pool4.Contains(mustAddr(t, vip)) {
		t.Errorf("virtual IP %s not in the pool %s", vip, s.Pool4)
	}
	hl, _ := os.ReadFile(hookLog)
	if !strings.Contains(string(hl), "PLUTO_DNS4_1=10.99.0.53") {
		t.Errorf("the updown hook got no DNS 10.99.0.53 from the configuration payload:\n%s", hl)
	}
	t.Logf("virtual IP %s on %s (if_id %#x) in %s; pushed DNS 10.99.0.53", vip, ifname, ifID, profNS)

	// The profile namespace reaches the responder's services through the
	// tunnel, from its virtual IP.
	body := nsOut(t, profNS, "curl", "-sS", "-m", "10", "http://10.99.0.10/")
	if !strings.Contains(body, "lab-server "+name) || !strings.Contains(body, "client "+vip) {
		t.Errorf("http://10.99.0.10/ from %s: want lab-server %s, client %s; got:\n%s", profNS, name, vip, body)
	}
	var answer string
	err = lab.InNS(prof, func() error {
		m := new(dns.Msg)
		m.SetQuestion("web.lab.test.", dns.TypeA)
		r, _, err := (&dns.Client{Timeout: 5 * time.Second}).Exchange(m, "10.99.0.53:53")
		if err != nil {
			return err
		}
		for _, rr := range r.Answer {
			if a, ok := rr.(*dns.A); ok {
				answer = a.A.String()
			}
		}
		return nil
	})
	if err != nil || answer != s.SvcIP.String() {
		t.Errorf("DNS web.lab.test through the tunnel: %q, %v; want %s", answer, err, s.SvcIP)
	}
	t.Logf("from %s: http://10.99.0.10/ answered by lab-server %s, DNS web.lab.test = %s", profNS, name, answer)

	// SAs and policies: in the responder's and the host side's namespaces
	// only. The host side's policies all carry the interface's if_id,
	// apart from charon's per-socket bypass policies (DESIGN.md §4.6.1).
	for _, ns := range []string{srvNS, s.HostSideNS} {
		st := nsOut(t, ns, "ip", "xfrm", "state")
		if strings.Count(st, "proto esp") < 2 {
			t.Errorf("%s: want the two ESP SAs, got:\n%s", ns, st)
		}
	}
	pol := nsOut(t, s.HostSideNS, "ip", "xfrm", "policy")
	n, sock := len(policyStart.FindAllStringIndex(pol, -1)), strings.Count(pol, "\tsocket ")
	ids := ifIDRE.FindAllStringSubmatch(pol, -1)
	if len(ids) != n-sock || n-sock == 0 {
		t.Errorf("host side: %d policies, %d socket policies, %d with an if_id:\n%s", n, sock, len(ids), pol)
	}
	for _, m := range ids {
		if m[1] != fmt.Sprintf("%x", ifID) {
			t.Errorf("host side: policy with if_id 0x%s, want %#x", m[1], ifID)
		}
	}
	if st := nsOut(t, profNS, "ip", "xfrm", "state") + nsOut(t, profNS, "ip", "xfrm", "policy"); strings.TrimSpace(st) != "" {
		t.Errorf("XFRM state visible in the profile namespace:\n%s", st)
	}
	for _, out := range []string{nsOut(t, s.HostSideNS, "ip", "rule"), nsOut(t, srvNS, "ip", "rule")} {
		if strings.Contains(out, "lookup 220") {
			t.Errorf("charon added ip rule 220 (routing_table = 0 missing):\n%s", out)
		}
	}
	t.Logf("SAs and policies only in %s and %s (%d policies with if_id %#x, %d socket policies)", srvNS, s.HostSideNS, n-sock, ifID, sock)

	// The charons run in lab namespaces, with their files in the lab
	// directories.
	hostNS, _ := os.Readlink("/proc/1/ns/net")
	for _, c := range []*lab.Charon{s.Responder, cli} {
		ns, err := os.Readlink(fmt.Sprintf("/proc/%d/ns/net", c.PID()))
		if err != nil || ns == hostNS {
			t.Errorf("charon %s (pid %d) not in a lab namespace: %q %v", c.Name, c.PID(), ns, err)
		}
	}
	if d := lab.DiffState(before, mustHostState(t)); len(d) > 0 {
		t.Errorf("the host namespace changed while the tunnel was up:\n%s", strings.Join(d, "\n"))
	}

	call(cli, "terminate", "ike", "lab", "timeout", "10000")
	cli.Stop()
	theLab.Remove(name)
	removed = true
	lab.DeleteNamespace(prof)
	for _, ns := range []string{srvNS, s.HostSideNS, profNS} {
		if _, err := os.Stat("/run/netns/" + ns); err == nil {
			t.Errorf("%s still there", ns)
		}
	}
	if after := runCharonFiles(); strings.Join(after, " ") != strings.Join(runBefore, " ") {
		t.Errorf("charon files in /run: before %v, after %v", runBefore, after)
	}
	if d := lab.DiffState(before, mustHostState(t)); len(d) > 0 {
		t.Errorf("the host namespace changed:\n%s", strings.Join(d, "\n"))
	} else {
		t.Logf("host namespace unchanged during and after: %s", strings.Join(lab.HostStateKeys(), ", "))
	}
	strongswanUnitsMasked(t)
}

func mustAddr(t *testing.T, s string) netip.Addr {
	t.Helper()
	a, err := netip.ParseAddr(s)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// TestLabCheckNetns checks the guard in front of every charon the lab and
// the IK0 spike start (lab.CheckNetns): a lab namespace passes; a missing
// one, and a /run/netns entry that is a bind mount of the host's network
// namespace, fail. It only calls the check and never starts charon.
func TestLabCheckNetns(t *testing.T) {
	const name = "t-checkns"
	if err := lab.CreateNamespace(name); err != nil {
		t.Fatal(err)
	}
	defer lab.DeleteNamespace(name)
	if err := lab.CheckNetns(lab.NetnsPrefix + name); err != nil {
		t.Errorf("lab namespace %s refused: %v", lab.NetnsPrefix+name, err)
	}
	if err := lab.CheckNetns(lab.NetnsPrefix + "t-missing"); err == nil {
		t.Errorf("missing namespace accepted")
	}
	host := "/run/netns/" + lab.NetnsPrefix + "t-hostns"
	f, err := os.Create(host)
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	defer func() {
		unix.Unmount(host, unix.MNT_DETACH)
		os.Remove(host)
	}()
	if err := unix.Mount("/proc/1/ns/net", host, "none", unix.MS_BIND, ""); err != nil {
		t.Fatal(err)
	}
	err = lab.CheckNetns(lab.NetnsPrefix + "t-hostns")
	if err == nil {
		t.Fatalf("%s (bind mount of the host namespace) accepted", host)
	}
	t.Logf("lab namespace accepted; missing and host-namespace entries refused: %v", err)
}
