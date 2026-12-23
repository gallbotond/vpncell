//go:build integration

package integration

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gallbotond/vpncell/internal/platform"
)

// strongSwan on the test VM (IK4, #95; test/scripts/vm-strongswan-setup.sh):
// the real IPv6 internet path without NAT, so with plain ESP (IP protocol
// 50; the local lab only has ESP in UDP), the VM's exit address and leak
// captures on the physical interface. Its details are in
// /var/lib/vpncell-test/vm/vm-ik/, root-only.

const (
	vmIKProfile     = "vm-ik"     // user name and password
	vmIKCertProfile = "vm-ikcert" // client certificate
	ikPorts         = "udp port 500 or udp port 4500 or ip6 proto 50"
)

// vmIKAddr is the gateway: an address of its own, not vmEndpoint.
var vmIKAddr string

func setupIKEv2VM() error {
	dir := filepath.Join(vmConfigs, "vm-ik")
	read := func(f string) (string, error) {
		b, err := os.ReadFile(filepath.Join(dir, f))
		if err != nil {
			return "", fmt.Errorf("VM strongSwan details missing (run test/scripts/vm-strongswan-setup.sh or set VPNCELL_TEST_VM=0): %w", err)
		}
		return strings.TrimSpace(string(b)), nil
	}
	if _, err := os.Stat(dir); os.IsNotExist(err) && platform.WSL() {
		return nil // lab-win11's run does not bring them (test/lab/win11/itest.sh)
	}
	addr, err := read("address")
	if err != nil {
		return err
	}
	if a, err := netip.ParseAddr(addr); err != nil || !a.Is6() {
		return fmt.Errorf("%s/address: %q is not an IPv6 address", dir, addr)
	}
	user, err := read("user")
	if err != nil {
		return err
	}
	vmIKAddr = addr
	for p, text := range map[string]string{
		vmIKProfile: fmt.Sprintf("server = %q\nremote_id = \"pw.vm-ik.test\"\nauth = \"eap-mschapv2\"\nca = %q\neap_identity = %q\npassword_file = %q\n",
			addr, "ca.pem", user, "password"),
		vmIKCertProfile: fmt.Sprintf("server = %q\nremote_id = \"cert.vm-ik.test\"\nauth = \"pubkey\"\nlocal_id = \"client.vm-ik.test\"\nca = %q\ncert = %q\nkey = %q\n",
			addr, "ca.pem", "client.pem", "client.key"),
	} {
		f := filepath.Join(dir, p+".toml")
		if err := os.WriteFile(f, []byte(text), 0o600); err != nil {
			return err
		}
		if err := importIKFile(p, f); err != nil {
			return err
		}
	}
	return nil
}

func needVMIK(t *testing.T) {
	t.Helper()
	needIK(t)
	if !useVM {
		t.Skip("VPNCELL_TEST_VM=0") // as the other VM tests
	}
	if vmIKAddr == "" {
		t.Skip("no details of the VM's strongSwan in this WSL distro")
	}
	guardUserProfiles(t)
	// Later tests' captures and charon checks expect no other IKEv2 tunnel.
	t.Cleanup(func() { root(t, "down", "--kill", vmIKProfile); root(t, "down", "--kill", vmIKCertProfile) })
}

// waitTunnelQuiet waits until p's tunnel has carried no packet for 2 s, so
// that no reply is on its way when the test deletes the link. The kernel
// still decrypts an ESP packet that arrives after that, and with no XFRM
// link to receive it, a capture on the physical interface sees the inner
// packet (then dropped) as if it had come in there in clear text.
func waitTunnelQuiet(t *testing.T, p string) {
	t.Helper()
	dir := "/sys/class/net/" + tunnelIf(t, p) + "/statistics/"
	var last string
	var since time.Time
	waitFor(t, 20*time.Second, "no more packets in the tunnel", func() bool {
		out, err := netnsExec(p, "cat", dir+"rx_packets", dir+"tx_packets")
		if err != nil {
			t.Fatalf("tunnel counters: %v %s", err, out)
		}
		if out != last {
			last, since = out, time.Now()
		}
		return time.Since(since) >= 2*time.Second
	})
}

// TestVMIKEv2: both logins against strongSwan on the VM, over IPv6 on the
// real internet: the page behind the gateway, the exit addresses, the
// pushed DNS, rekeys, restarts of the daemon and of charon during traffic,
// fail closed, and a capture on the physical interface (IKE and ESP to the
// gateway only, nothing in clear text).
func TestVMIKEv2(t *testing.T) {
	needVMIK(t)
	isVMExit(t, "") // learns the VM's IPv4 exit address through vm-wg
	if vmExit4 == "" {
		t.Fatal("could not learn the VM's IPv4 exit address through vm-wg")
	}
	ensureDown(t, "vm-wg", "vm-ovpn", "t-ik1", "t-ik2")
	for _, p := range []string{vmIKProfile, vmIKCertProfile} {
		t.Run(p, func(t *testing.T) {
			mk := marker()
			cap := startCapture(t)
			ensureUp(t, p)
			defer ensureDown(t, p)
			page := func() bool {
				r := inProfile(t, userAllowed, p, "curl", "-sS", "-m", "10", "http://10.99.0.10/")
				return r.code == 0 && strings.Contains(r.stdout, "lab-server vm-ik")
			}
			waitFor(t, 30*time.Second, "page behind the gateway", page)
			st := statusOf(t, p)
			ifid := xfrmIfID(t, st.Interface)

			// The path has 1460, the host's link 1500. A tunnel that starts
			// with more than the path carries hangs on full-size replies
			// until the host has learned better (kept for 10 minutes).
			if out, err := netnsExec(p, "cat", "/sys/class/net/"+st.Interface+"/mtu"); err != nil {
				t.Errorf("mtu: %v %s", err, out)
			} else if m, _ := strconv.Atoi(strings.TrimSpace(out)); m < 1280 || m > 1360 {
				t.Errorf("tunnel MTU %d, want 1280 to 1360", m)
			}

			// No NAT on the way: plain ESP.
			sas, _, encap := assertHostXfrm(t, ifid)
			if sas[ifid] != 2 || encap[ifid] != 0 {
				t.Errorf("%d SAs, %d with ESP in UDP; want 2 with plain ESP", sas[ifid], encap[ifid])
			}
			host4, _ := run("", "curl", "-4", "-sS", "-m", "20", "https://ifconfig.me")
			if r := inProfile(t, userAllowed, p, "curl", "-4", "-sS", "-m", "20", "https://ifconfig.me"); r.code != 0 || !isVMExit(t, r.stdout) {
				t.Errorf("IPv4 exit address %v: not the VM's", r)
			} else if strings.TrimSpace(host4) == strings.TrimSpace(r.stdout) {
				t.Error("the host exits through the VM too; the test would be meaningless")
			}
			if r := inProfile(t, userAllowed, p, "curl", "-6", "-sS", "-m", "20", "https://ifconfig.me"); r.code != 0 || strings.TrimSpace(r.stdout) != vmIKAddr {
				t.Errorf("IPv6 exit address %v: not the gateway's", r)
			}
			if r := inProfile(t, userAllowed, p, "getent", "hosts", "example.com"); r.code != 0 {
				t.Errorf("pushed DNS (1.1.1.1 through the tunnel): %v", r)
			}
			if r := inProfile(t, userAllowed, p, "getent", "hosts", mk+".example.com"); r.code == 0 {
				t.Errorf("a nonexistent name resolved: %v", r)
			}
			// A large download: packets of full size fit (outer MTU).
			if r := inProfile(t, userAllowed, p, "curl", "-sS", "-m", "60", "-o", "/dev/null", "-w", "%{size_download}", "https://speed.cloudflare.com/__down?bytes=3000000"); r.code != 0 || strings.TrimSpace(r.stdout) != "3000000" {
				t.Errorf("3 MB download: %v", r)
			}
			if st := statusOf(t, p); strings.Join(st.DNS, " ") != "1.1.1.1" || st.RxBytes == 0 || st.TxBytes == 0 {
				t.Errorf("status: DNS %v rx %d tx %d", st.DNS, st.RxBytes, st.TxBytes)
			}

			l := startLoop(t, p)
			defer l.stop()
			waitFor(t, 20*time.Second, "loop ok", func() bool { return l.okCount() > 0 })
			steady := func(what string, do func()) {
				t.Helper()
				l.reset()
				do()
				time.Sleep(4 * time.Second)
				if !l.alive() || l.failCount() > 0 || l.okCount() == 0 {
					t.Errorf("%s: traffic interrupted: ok=%d fail=%d", what, l.okCount(), l.failCount())
				}
				waitFor(t, 20*time.Second, "daemon back", func() bool { return root(t, "list").code == 0 })
				if st := statusOf(t, p); st.State != "up" {
					t.Errorf("%s: state %s", what, st.State)
				}
			}
			steady("rekey", func() {
				ikVici(t, "rekey", "ike", "vpncell-"+p)
				ikVici(t, "rekey", "child", "vpncell-"+p)
			})
			for _, how := range []string{"systemctl restart vpncelld", "systemctl kill -s KILL vpncelld"} {
				steady(how, func() {
					if out, err := sh(how); err != nil {
						t.Fatalf("%s: %v %s", how, err, out)
					}
				})
			}
			if out, err := sh("systemctl restart vpncell-charon.service"); err != nil {
				t.Fatalf("%v %s", err, out)
			}
			l.reset()
			waitFor(t, 60*time.Second, "traffic after charon's restart", func() bool { return l.okCount() > 0 })
			l.stop()

			// Fail closed against the real gateway.
			waitTunnelQuiet(t, p)
			if out, err := netnsExec(p, "ip", "link", "del", tunnelIf(t, p)); err != nil {
				t.Fatalf("%v %s", err, out)
			}
			probeBlocked(t, p, mk)
			cap.stop()
			for _, f := range []string{"ip6 proto 50", "udp port 500"} {
				if n, _ := cap.count(fmt.Sprintf("host %s and %s", vmIKAddr, f)); n == 0 {
					t.Errorf("no packets %q to the gateway captured", f)
				}
			}
			if n, smp := cap.count(fmt.Sprintf("host %s and not (%s) and not icmp6", vmIKAddr, ikPorts)); n > 0 {
				t.Errorf("LEAK: %d packets to the gateway outside the tunnel:\n%s", n, smp)
			}
			if n, smp := cap.count("net 10.205.0.0/24 or net fd97::/16"); n > 0 {
				t.Errorf("LEAK: %d packets with tunnel addresses:\n%s", n, smp)
			}
			// The user's own profiles may use the same VM (vpnPorts).
			cap.assertNoLeaksPorts(vpnPorts, vpnICMPPorts, mk)
			waitFor(t, 90*time.Second, "tunnel restored", page)
		})
	}
}

// TestVMIKEv2Overlap: the VM's IKEv2 profile together with its WireGuard
// and OpenVPN profiles: each sees its own pages.
func TestVMIKEv2Overlap(t *testing.T) {
	needVMIK(t)
	ensureUp(t, vmIKProfile, "vm-wg", "vm-ovpn")
	if r := inProfile(t, userAllowed, vmIKProfile, "curl", "-sS", "-m", "15", "http://10.99.0.10/"); r.code != 0 || !strings.Contains(r.stdout, "lab-server vm-ik") {
		t.Errorf("%s: %v", vmIKProfile, r)
	}
	for p, want := range map[string]string{"vm-wg": "WireGuard", "vm-ovpn": "OpenVPN"} {
		if r := inProfile(t, userAllowed, p, "curl", "-sS", "-m", "15", "http://172.30.0.80/"); r.code != 0 || !strings.Contains(r.stdout, want) {
			t.Errorf("%s: %v", p, r)
		}
		if r := inProfile(t, userAllowed, p, "curl", "-sS", "-m", "5", "http://10.99.0.10/"); r.code == 0 {
			t.Errorf("%s reaches the other profile's 10.99.0.10: %v", p, r)
		}
	}
}
