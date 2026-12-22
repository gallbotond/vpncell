//go:build integration

package integration

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gallbotond/vpncell/test/lab"
)

// ocserv on the test VM (OC4, #85; test/scripts/vm-ocserv-setup.sh): the
// real IPv6 internet path, the VM's exit address and leak captures on the
// physical interface. Its details (user, password, pin) are in
// /var/lib/vpncell-test/vm/vm-oc.env, root-only.

const vmOCProfile = "vm-oc"

// vmOC is the VM gateway as a lab.Server (URL, pin, login, password file);
// vmOCDir holds its password file (removed at the end of the run).
var (
	vmOC    *lab.Server
	vmOCDir string
)

func setupOpenConnectVM() error {
	env := filepath.Join(vmConfigs, "vm-oc.env")
	b, err := os.ReadFile(env)
	if err != nil {
		return fmt.Errorf("VM ocserv details missing (run test/scripts/vm-ocserv-setup.sh or set VPNCELL_TEST_VM=0): %w", err)
	}
	kv := map[string]string{}
	for _, l := range strings.Split(string(b), "\n") {
		if k, v, ok := strings.Cut(l, "="); ok {
			kv[k] = v
		}
	}
	for _, k := range []string{"OC_USER", "OC_PASSWORD", "OC_PIN"} {
		if kv[k] == "" {
			return fmt.Errorf("%s: no %s", env, k)
		}
	}
	dir, err := os.MkdirTemp("", "vpncell-vmoc-")
	if err != nil {
		return err
	}
	vmOCDir = dir
	pw := filepath.Join(dir, "password")
	if err := os.WriteFile(pw, []byte(kv["OC_PASSWORD"]+"\n"), 0o600); err != nil {
		return err
	}
	vmOC = &lab.Server{Name: "vm-oc", Kind: "ocserv", URL: "https://" + net.JoinHostPort(vmEndpoint, "443") + "/", Pin: kv["OC_PIN"],
		User: kv["OC_USER"], Password: kv["OC_PASSWORD"], PasswordFile: pw}
	return importOC(vmOCProfile, vmOC)
}

// TestVMOpenConnect: the profile against ocserv on the VM, over IPv6 on the
// real internet: the page behind the gateway, the VM's exit address, the
// gateway's pushed DNS, a daemon restart and `kill -9` of vpncelld during
// traffic, and a capture on the physical interface (only TCP/UDP 443 to the
// gateway; nothing in clear text).
func TestVMOpenConnect(t *testing.T) {
	needOC(t)
	const p = vmOCProfile
	if !useVM {
		t.Skip("VPNCELL_TEST_VM=0") // as the other VM tests
	}
	if a := net.ParseIP(vmEndpoint); a == nil || a.To4() != nil {
		t.Fatalf("the VM endpoint %q is not an IPv6 address; this test is about the real IPv6 path (DECISIONS.md: the VM's endpoints are IPv6)", vmEndpoint)
	}
	// Learn the VM's IPv4 exit address through vm-wg first, then take the
	// other VM test profiles down, so only vm-oc runs during the capture.
	isVMExit(t, "")
	if vmExit4 == "" {
		t.Fatal("could not learn the VM's IPv4 exit address through vm-wg")
	}
	ensureDown(t, "vm-wg", "vm-ovpn")
	// Later tests' leak captures treat TCP/UDP 443 to the VM as foreign
	// traffic, so this profile must not stay up.
	t.Cleanup(func() { root(t, "down", "--kill", p) })
	ensureUp(t, p)
	waitFor(t, 60*time.Second, "up", func() bool { return statusOf(t, p).State == "up" })
	mk := marker()
	cap := startCapture(t)
	r := inProfile(t, userAllowed, p, "curl", "-sS", "-m", "15", "http://10.99.0.10/")
	if r.code != 0 || !strings.Contains(r.stdout, "lab-server vm-oc") {
		t.Fatalf("page behind the gateway: %v", r)
	}
	// Exit address: the VM's IPv4 egress (the container NATs the tunnel).
	r = inProfile(t, userAllowed, p, "curl", "-4", "-sS", "-m", "20", "https://ifconfig.me")
	if r.code != 0 || !isVMExit(t, r.stdout) {
		t.Errorf("exit address %v: not the VM's", r)
	}
	host, _ := run("", "curl", "-4", "-sS", "-m", "20", "https://ifconfig.me")
	if strings.TrimSpace(host) == strings.TrimSpace(r.stdout) {
		t.Errorf("the host exits through the VM too; the test would be meaningless")
	}
	if r := inProfile(t, userAllowed, p, "getent", "hosts", mk+".example.com"); r.code == 0 {
		t.Errorf("a nonexistent name resolved: %v", r)
	}
	if r := inProfile(t, userAllowed, p, "getent", "hosts", "example.com"); r.code != 0 {
		t.Errorf("pushed DNS (1.1.1.1 through the tunnel): %v", r)
	}
	st := statusOf(t, p)
	if strings.Join(st.DNS, " ") != "1.1.1.1" || st.RxBytes == 0 || st.TxBytes == 0 {
		t.Errorf("status: DNS %v rx %d tx %d", st.DNS, st.RxBytes, st.TxBytes)
	}

	// Daemon restart and kill -9 during traffic.
	l := startLoop(t, p)
	defer l.stop()
	waitFor(t, 20*time.Second, "loop ok", func() bool { return l.okCount() > 0 })
	for _, how := range []string{"systemctl restart vpncelld", "systemctl kill -s KILL vpncelld"} {
		l.reset()
		if out, err := sh(how); err != nil {
			t.Fatalf("%s: %v %s", how, err, out)
		}
		time.Sleep(4 * time.Second)
		if !l.alive() || l.failCount() > 0 || l.okCount() == 0 {
			t.Fatalf("%s: traffic interrupted: ok=%d fail=%d", how, l.okCount(), l.failCount())
		}
		waitFor(t, 20*time.Second, "daemon back", func() bool { return root(t, "list").code == 0 })
		if st := statusOf(t, p); st.State != "up" {
			t.Fatalf("%s: state %s", how, st.State)
		}
	}
	l.stop()

	// Fail closed against the real gateway.
	ifn := tunnelIf(t, p)
	netnsExec(p, "ip", "link", "del", ifn)
	probeBlocked(t, p, mk)
	cap.stop()
	if n := cap.tunnelPacketsPorts(ocPorts); n == 0 {
		t.Errorf("no packets to the gateway on port 443 captured; the capture is not working")
	}
	// With DTLS up the TLS channel is nearly silent: TCP or UDP 443.
	if n, smp := cap.count(fmt.Sprintf("ip6 and host %s and (tcp port 443 or udp port 443)", vmEndpoint)); n == 0 {
		t.Errorf("no IPv6 packets to the gateway on port 443: the real IPv6 path was not used (%s)", smp)
	}
	// To the endpoint: TCP/UDP 443 of this profile, and the WireGuard and
	// OpenVPN ports that this host's own live profiles (demo-wireguard,
	// demo-openvpn) use to the same VM; nothing else, nothing in clear.
	cap.assertNoLeaksPorts(ocPorts+" or "+vpnPorts, append(append([]int{}, ocICMPPorts...), vpnICMPPorts...), mk)
	waitFor(t, 90*time.Second, "tunnel restored", func() bool {
		return inProfile(t, userAllowed, p, "curl", "-sS", "-m", "5", "http://10.99.0.10/").code == 0
	})
}

// TestVMOpenConnectOverlap: the VM's OpenConnect profile together with the
// VM's WireGuard and OpenVPN profiles: each sees its own pages.
func TestVMOpenConnectOverlap(t *testing.T) {
	needOC(t)
	if !useVM {
		t.Skip("VPNCELL_TEST_VM=0")
	}
	t.Cleanup(func() { root(t, "down", "--kill", vmOCProfile) })
	ensureUp(t, vmOCProfile, "vm-wg", "vm-ovpn")
	for p, want := range map[string]string{vmOCProfile: "lab-server vm-oc"} {
		if r := inProfile(t, userAllowed, p, "curl", "-sS", "-m", "15", "http://10.99.0.10/"); r.code != 0 || !strings.Contains(r.stdout, want) {
			t.Errorf("%s: %v", p, r)
		}
	}
	for p, want := range map[string]string{"vm-wg": "WireGuard", "vm-ovpn": "OpenVPN"} {
		if r := inProfile(t, userAllowed, p, "curl", "-sS", "-m", "15", "http://172.30.0.80/"); r.code != 0 || !strings.Contains(r.stdout, want) {
			t.Errorf("%s: %v", p, r)
		}
		// The VM's OpenConnect page is not visible from the others.
		if r := inProfile(t, userAllowed, p, "curl", "-sS", "-m", "5", "http://10.99.0.10/"); r.code == 0 {
			t.Errorf("%s reaches the other profile's 10.99.0.10: %v", p, r)
		}
	}
}
