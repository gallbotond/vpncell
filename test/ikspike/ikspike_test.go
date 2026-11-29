//go:build integration

// Package ikspike is the IK0 spike (#91, DESIGN.md §4.6): it proves on this
// host that an XFRM interface created in one namespace and moved into a
// profile namespace carries IKEv2 traffic negotiated by strongSwan's charon,
// while the SAs and policies stay in the namespace that created the
// interface. Test-only; nothing here is product code.
//
// Everything runs in test namespaces, connected by a veth pair:
//
//	vcspike-ikresp   lab responder: charon (policy-based), virtual IP pools,
//	                 services 10.99.0.10 / fd99::10 on a dummy link
//	vcspike-ikhost   stands in for the host namespace: the client charon and
//	                 its SAs and policies; the XFRM interfaces are created here
//	vcspike-ikprof1  profile namespaces: lo + one XFRM interface each
//	vcspike-ikprof2  (if_id 42 and 43)
//
// The real host namespace is only read (ip rule/route, nft, ip xfrm), before
// and after; the test fails if anything there changed.
//
// Run as root (no daemon, no vpncell profiles, no test VM), with
// `make spike-ikev2` or:
//
//	go test -c -tags integration -o bin/ikspike ./test/ikspike
//	sudo bin/ikspike -test.v
//
// Results: DESIGN.md §4.6.1. Needs charon-systemd and the strongSwan
// plugin packages; mask the system strongSwan units before installing them
// (docs/progress/linux.md).
package ikspike

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/strongswan/govici/vici"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

const (
	nsResp  = "vcspike-ikresp"
	nsHost  = "vcspike-ikhost"
	nsProf1 = "vcspike-ikprof1"
	nsProf2 = "vcspike-ikprof2"

	respAddr4 = "198.51.100.1"
	hostAddr4 = "198.51.100.2"
	respAddr6 = "2001:db8:1::1"
	hostAddr6 = "2001:db8:1::2"

	charonBin = "/usr/sbin/charon-systemd"
)

// profiles under test: one XFRM interface and one IKE connection each.
var profiles = []struct {
	name, ns, ifname, clientID string
	ifID                       uint32
}{
	{"p1", nsProf1, "xfrm-ik1", "client1.vcspike.test", 42},
	{"p2", nsProf2, "xfrm-ik2", "client2.vcspike.test", 43},
}

// Plugins both charons load: exactly the list in DESIGN.md §4.6.3.
// Explicit, so that nothing that changes host state can load: no resolve
// (calls resolvconf, which is resolvectl on Ubuntu 26.04, i.e. the host's
// systemd-resolved over D-Bus, even from a test namespace), no bypass-lan,
// connmark, farp, dhcp. The responder's pools come over vici, so it needs
// no attr plugin either.
const plugins = "random nonce openssl pem pkcs1 pkcs8 x509 revocation constraints pubkey socket-default kernel-netlink vici updown"

// The main goroutine keeps Go's main thread, so a goroutine that enters a
// namespace (inNS) never runs on it: Go destroys locked threads when their
// goroutine exits, except the main thread, which would stay in the
// namespace.
func init() { runtime.LockOSThread() }

func TestMain(m *testing.M) {
	if os.Geteuid() != 0 {
		fmt.Fprintln(os.Stderr, "ikspike must run as root")
		os.Exit(2)
	}
	if _, err := os.Stat(charonBin); err != nil {
		// charon-systemd's postinst enables and starts strongswan.service,
		// which adds "ip rule ... lookup 220" on the host: mask it first.
		fmt.Fprintln(os.Stderr, "ikspike needs charon-systemd. Mask the system units first, then install it:\n"+
			"  sudo systemctl mask strongswan.service strongswan-starter.service ipsec.service strongswan-swanctl.service\n"+
			"  sudo apt install --no-install-recommends charon-systemd")
		os.Exit(2)
	}
	os.Exit(m.Run())
}

// ---- host state ---------------------------------------------------------

var volatile = regexp.MustCompile(`expires [0-9]+sec|packets [0-9]+ bytes [0-9]+`)

// hostState reads the real host namespace's routing, rules, firewall and
// XFRM tables. Read-only.
func hostState(t *testing.T) map[string]string {
	t.Helper()
	cmds := map[string][]string{
		"ip rule":                    {"ip", "rule"},
		"ip -6 rule":                 {"ip", "-6", "rule"},
		"ip route show table all":    {"ip", "route", "show", "table", "all"},
		"ip -6 route show table all": {"ip", "-6", "route", "show", "table", "all"},
		"nft list ruleset":           {"nft", "list", "ruleset"},
		"ip xfrm state":              {"ip", "xfrm", "state"},
		"ip xfrm policy":             {"ip", "xfrm", "policy"},
		// charon's kernel-netlink writes it at start (per namespace)
		"xfrm_acq_expires": {"cat", "/proc/sys/net/core/xfrm_acq_expires"},
	}
	st := map[string]string{}
	for k, c := range cmds {
		// Through PID 1's network namespace, the real host's, whichever
		// thread forks the command.
		out, err := exec.Command("nsenter", append([]string{"--net=/proc/1/ns/net", "--"}, c...)...).Output()
		if err != nil {
			t.Fatalf("%s: %v", k, err)
		}
		st[k] = volatile.ReplaceAllString(string(out), "")
	}
	return st
}

func diffState(a, b map[string]string) []string {
	var d []string
	for k := range a {
		if a[k] != b[k] {
			d = append(d, fmt.Sprintf("%s changed:\n--- before\n%s--- after\n%s", k, a[k], b[k]))
		}
	}
	sort.Strings(d)
	return d
}

// ---- namespaces ---------------------------------------------------------

func sh(t *testing.T, args ...string) string {
	t.Helper()
	out, err := exec.Command(args[0], args[1:]...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return string(out)
}

func nsRun(t *testing.T, ns string, args ...string) string {
	t.Helper()
	return sh(t, append([]string{"ip", "netns", "exec", ns}, args...)...)
}

func nsTry(ns string, args ...string) (string, error) {
	out, err := exec.Command("ip", append([]string{"netns", "exec", ns}, args...)...).CombinedOutput()
	return string(out), err
}

// inNS runs fn on a locked thread inside ns; the thread is discarded.
func inNS(ns string, fn func() error) error {
	errc := make(chan error, 1)
	go func() {
		runtime.LockOSThread() // never unlocked: the thread dies with the goroutine
		fd, err := unix.Open("/run/netns/"+ns, unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if err != nil {
			errc <- err
			return
		}
		err = unix.Setns(fd, unix.CLONE_NEWNET)
		unix.Close(fd)
		if err != nil {
			errc <- err
			return
		}
		errc <- fn()
	}()
	return <-errc
}

// tableNS are TestRoutingTableRule's scratch namespaces.
var tableNS = []string{"vcspike-iktable0", "vcspike-iktable1"}

// delNS kills the processes in ns (charon left by an aborted run) and
// deletes it.
func delNS(ns string) {
	if pids, err := exec.Command("ip", "netns", "pids", ns).Output(); err == nil {
		for _, p := range strings.Fields(string(pids)) {
			// Never this test. It cannot be listed: init keeps the main
			// thread, the one "ip netns pids" looks at, out of namespaces.
			if p != fmt.Sprint(os.Getpid()) {
				exec.Command("kill", "-9", p).Run()
			}
		}
	}
	exec.Command("ip", "netns", "del", ns).Run()
}

// cleanupNamespaces removes every namespace of this spike, also those of
// an earlier run that a timeout or a signal stopped before its cleanups.
func cleanupNamespaces() {
	for _, n := range append([]string{nsResp, nsHost, nsProf1, nsProf2}, tableNS...) {
		delNS(n)
	}
}

func setupNamespaces(t *testing.T) {
	cleanupNamespaces()
	t.Cleanup(cleanupNamespaces)
	for _, n := range []string{nsResp, nsHost, nsProf1, nsProf2} {
		sh(t, "ip", "netns", "add", n)
		sh(t, "ip", "-n", n, "link", "set", "lo", "up")
	}
	sh(t, "ip", "-n", nsResp, "link", "add", "resp0", "type", "veth", "peer", "name", "host0", "netns", nsHost)
	sh(t, "ip", "-n", nsResp, "addr", "add", respAddr4+"/24", "dev", "resp0")
	sh(t, "ip", "-n", nsResp, "addr", "add", respAddr6+"/64", "dev", "resp0", "nodad")
	sh(t, "ip", "-n", nsHost, "addr", "add", hostAddr4+"/24", "dev", "host0")
	sh(t, "ip", "-n", nsHost, "addr", "add", hostAddr6+"/64", "dev", "host0", "nodad")
	sh(t, "ip", "-n", nsResp, "link", "set", "resp0", "up")
	sh(t, "ip", "-n", nsHost, "link", "set", "host0", "up")
	// services behind the responder (like the lab's 10.99.0.0/24)
	sh(t, "ip", "-n", nsResp, "link", "add", "svc0", "type", "dummy")
	for _, a := range []string{"10.99.0.10/24", "10.99.0.53/24"} {
		sh(t, "ip", "-n", nsResp, "addr", "add", a, "dev", "svc0")
	}
	sh(t, "ip", "-n", nsResp, "addr", "add", "fd99::10/64", "dev", "svc0", "nodad")
	sh(t, "ip", "-n", nsResp, "link", "set", "svc0", "up")
	// return routes to the virtual IP pools (the responder installs no
	// routes of its own: routing_table = 0 there too)
	sh(t, "ip", "-n", nsResp, "route", "add", "10.97.0.0/24", "via", hostAddr4)
	sh(t, "ip", "-n", nsResp, "-6", "route", "add", "fd97::/112", "via", hostAddr6)
	sh(t, "ip", "netns", "exec", nsResp, "sysctl", "-qw", "net.ipv4.ip_forward=1", "net.ipv6.conf.all.forwarding=1")
}

// ---- PKI (generated at runtime, never committed) ------------------------

type pki struct {
	caPEM []byte
	key   *ecdsa.PrivateKey
	cert  *x509.Certificate
}

func newCA(t *testing.T, cn string) *pki {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(48 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return &pki{caPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), key: k, cert: c}
}

var serial int64 = 1

// issue returns a certificate (PEM) and key (PEM) with a DNS SAN = id.
func (ca *pki) issue(t *testing.T, id string, server bool) ([]byte, []byte) {
	serial++
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: id}, DNSNames: []string{id},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(48 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature,
	}
	if server {
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &k.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	kd, _ := x509.MarshalECPrivateKey(k)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd})
}

// ---- charon -------------------------------------------------------------

type charon struct {
	name, ns, dir string
	cmd           *exec.Cmd
	sess          *vici.Session
}

func (c *charon) socket() string  { return filepath.Join(c.dir, c.name+".vici") }
func (c *charon) logPath() string { return filepath.Join(c.dir, c.name+".log") }

// conf is the strongswan.conf of DESIGN.md §4.6.3: its own vici socket,
// random IKE ports, no routes, no virtual IPs, no routing table or ip rule,
// the same explicit plugin list. It differs only in logging (a file the
// test reads instead of the journal) and in the vici socket path.
func (c *charon) conf(port, portNATT int) string {
	return c.confTable(port, portNATT, "routing_table = 0")
}

func (c *charon) confTable(port, portNATT int, table string) string {
	return fmt.Sprintf(`charon-systemd {
  journal {
    default = -1
  }
  filelog {
    spike {
      path = %[1]s
      time_format = %%T
      default = 1
      knl = 2
      cfg = 2
    }
  }
}
charon {
  load_modular = no
  load = %[2]s
  port = %[3]d
  port_nat_t = %[4]d
  install_routes = no
  install_virtual_ip = no
  %[6]s
  plugins {
    vici {
      socket = unix://%[5]s
    }
    # DNS servers from the configuration payload go to the updown hook
    # (PLUTO_DNS4_n, PLUTO_DNS6_n); without this, charon logs "handling
    # INTERNAL_IP4_DNS attribute failed" and drops them.
    updown {
      dns_handler = yes
    }
  }
}
`, c.logPath(), plugins, port, portNATT, c.socket(), table)
}

func startCharon(t *testing.T, name, ns, dir string, port, portNATT int) *charon {
	return startCharonTable(t, name, ns, dir, port, portNATT, "routing_table = 0")
}

func startCharonTable(t *testing.T, name, ns, dir string, port, portNATT int, table string) *charon {
	t.Helper()
	c := &charon{name: name, ns: ns, dir: dir}
	confPath := filepath.Join(dir, name+".conf")
	if err := os.WriteFile(confPath, []byte(c.confTable(port, portNATT, table)), 0o600); err != nil {
		t.Fatal(err)
	}
	c.cmd = exec.Command("ip", "netns", "exec", ns, charonBin)
	// Only what charon needs: no inherited desktop or sudo variables.
	c.cmd.Env = []string{"STRONGSWAN_CONF=" + confPath, "PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	out, _ := os.Create(filepath.Join(dir, name+".stdout"))
	c.cmd.Stdout, c.cmd.Stderr = out, out
	if err := c.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.stop() })
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if s, err := vici.NewSession(vici.WithSocketPath(c.socket())); err == nil {
			c.sess = s
			return c
		}
		time.Sleep(100 * time.Millisecond)
	}
	log, _ := os.ReadFile(c.logPath())
	t.Fatalf("%s: vici socket did not appear\n%s", name, log)
	return nil
}

func (c *charon) stop() {
	if c.sess != nil {
		c.sess.Close()
		c.sess = nil
	}
	if c.cmd != nil && c.cmd.Process != nil {
		c.cmd.Process.Signal(unix.SIGTERM)
		done := make(chan struct{})
		go func() { c.cmd.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			c.cmd.Process.Kill()
			<-done
		}
		c.cmd = nil
	}
}

func msg(t *testing.T, kv ...any) *vici.Message {
	t.Helper()
	m := vici.NewMessage()
	for i := 0; i < len(kv); i += 2 {
		if err := m.Set(kv[i].(string), kv[i+1]); err != nil {
			t.Fatalf("vici message %v: %v", kv[i], err)
		}
	}
	return m
}

func (c *charon) call(t *testing.T, cmd string, in *vici.Message) *vici.Message {
	t.Helper()
	out, err := c.try(cmd, in)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// try is call without t.Fatal, for commands that are expected to fail.
func (c *charon) try(cmd string, in *vici.Message) (*vici.Message, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	out, err := c.sess.Call(ctx, cmd, in)
	if err != nil {
		return out, fmt.Errorf("%s %s: %v", c.name, cmd, err)
	}
	if out != nil && out.Get("success") == "no" {
		return out, fmt.Errorf("%s %s: %v", c.name, cmd, out.Get("errmsg"))
	}
	return out, nil
}

func (c *charon) loadCert(t *testing.T, pemData []byte, ca bool) {
	flag := "NONE"
	if ca {
		flag = "CA"
	}
	c.call(t, "load-cert", msg(t, "type", "X509", "flag", flag, "data", string(pemData)))
}

func (c *charon) loadKey(t *testing.T, pemData []byte) {
	c.call(t, "load-key", msg(t, "type", "ecdsa", "data", string(pemData)))
}

// ---- services and capture ------------------------------------------------

// serveHTTP answers with the caller's address, inside the responder.
func serveHTTP(t *testing.T) {
	var lns []net.Listener
	err := inNS(nsResp, func() error {
		for _, a := range []string{"10.99.0.10:80", "[fd99::10]:80"} {
			ln, err := net.Listen("tcp", a)
			if err != nil {
				return err
			}
			lns = append(lns, ln)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, _ := net.SplitHostPort(r.RemoteAddr)
		fmt.Fprintf(w, "ikspike-responder from %s\n", host)
	})
	for _, ln := range lns {
		srv := &http.Server{Handler: h}
		go srv.Serve(ln)
		t.Cleanup(func() { srv.Close() })
	}
}

// fetch runs curl inside ns and returns the responder's answer.
func fetch(ns, url string) (string, error) {
	out, err := exec.Command("ip", "netns", "exec", ns, "curl", "-sS", "-m", "5", "-g", url).CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

// packet is one frame seen on the host stand-in's veth.
type packet struct {
	out       bool
	proto     uint8 // IP protocol
	src, dst  net.IP
	dport     uint16
	plaintext bool // TCP/ICMP/UDP other than IKE (500/4500 or charon's ports)
}

// capture records the IP packets on host0 in the host stand-in (AF_PACKET,
// so no tcpdump is needed; see the harness note in progress/linux.md).
type capture struct {
	mu      sync.Mutex
	packets []packet
	fd      int
}

func startCapture(t *testing.T) *capture {
	c := &capture{fd: -1}
	err := inNS(nsHost, func() error {
		fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM, int(htons(unix.ETH_P_ALL)))
		if err != nil {
			return err
		}
		l, err := net.InterfaceByName("host0")
		if err != nil {
			unix.Close(fd)
			return err
		}
		if err := unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: htons(unix.ETH_P_ALL), Ifindex: l.Index}); err != nil {
			unix.Close(fd)
			return err
		}
		c.fd = fd
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// close does not wake a blocked recvfrom, and a closed fd number can be
	// reused by another file. So the loop wakes every 200 ms to check done,
	// and the fd is closed only after the loop has returned.
	if err := unix.SetsockoptTimeval(c.fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Usec: 200000}); err != nil {
		unix.Close(c.fd)
		t.Fatal(err)
	}
	done, exited := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(exited)
		buf := make([]byte, 65536)
		for {
			select {
			case <-done:
				return
			default:
			}
			n, from, err := unix.Recvfrom(c.fd, buf, 0)
			if err == unix.EAGAIN || err == unix.EINTR {
				continue
			}
			if err != nil {
				return
			}
			ll, _ := from.(*unix.SockaddrLinklayer)
			if p, ok := parseIP(buf[:n]); ok {
				p.out = ll != nil && ll.Pkttype == unix.PACKET_OUTGOING
				c.mu.Lock()
				c.packets = append(c.packets, p)
				c.mu.Unlock()
			}
		}
	}()
	t.Cleanup(func() {
		close(done)
		<-exited
		unix.Close(c.fd)
	})
	return c
}

func htons(v uint16) uint16 { return v<<8 | v>>8 }

func parseIP(b []byte) (packet, bool) {
	var p packet
	if len(b) < 1 {
		return p, false
	}
	var l4 []byte
	switch b[0] >> 4 {
	case 4:
		if len(b) < 20 {
			return p, false
		}
		ihl := int(b[0]&0x0f) * 4
		p.proto, p.src, p.dst = b[9], net.IP(b[12:16]), net.IP(b[16:20])
		if len(b) > ihl {
			l4 = b[ihl:]
		}
	case 6:
		if len(b) < 40 {
			return p, false
		}
		p.proto, p.src, p.dst = b[6], net.IP(b[8:24]), net.IP(b[24:40])
		l4 = b[40:]
		// Walk the extension headers to the upper-layer protocol: MLD
		// reports come after a Hop-by-Hop header.
		for ext := true; ext; {
			switch p.proto {
			case unix.IPPROTO_HOPOPTS, unix.IPPROTO_ROUTING, unix.IPPROTO_DSTOPTS:
				if len(l4) < 2 || len(l4) < (int(l4[1])+1)*8 {
					p.plaintext = true // malformed: counted as a leak
					return p, true
				}
				p.proto, l4 = l4[0], l4[(int(l4[1])+1)*8:]
			case unix.IPPROTO_FRAGMENT:
				if len(l4) < 8 {
					p.plaintext = true
					return p, true
				}
				p.proto, l4 = l4[0], l4[8:]
			default:
				ext = false
			}
		}
	default:
		return p, false
	}
	switch p.proto {
	case unix.IPPROTO_ESP:
	case unix.IPPROTO_IGMP:
		// multicast group reports on the veth are expected
	case unix.IPPROTO_UDP:
		if len(l4) >= 4 {
			p.dport = binary.BigEndian.Uint16(l4[2:4])
			sport := binary.BigEndian.Uint16(l4[0:2])
			// IKE to or from the responder (500/4500); the client's own
			// port is random.
			p.plaintext = !(p.dport == 500 || p.dport == 4500 || sport == 500 || sport == 4500)
		}
	case unix.IPPROTO_ICMPV6:
		// neighbour discovery (133-137) and MLD (130-132, 143) on the veth
		// are expected
		if len(l4) > 0 {
			ty := l4[0]
			p.plaintext = !(ty >= 130 && ty <= 137 || ty == 143)
		}
	default:
		p.plaintext = true
	}
	return p, true
}

func (c *capture) since(i int) []packet {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]packet(nil), c.packets[i:]...)
}

func (c *capture) mark() int {
	time.Sleep(200 * time.Millisecond)
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.packets)
}

// ---- XFRM inspection ------------------------------------------------------

// xfrm returns "ip xfrm state" and "ip xfrm policy" in ns.
func xfrm(t *testing.T, ns string) (string, string) {
	return nsRun(t, ns, "ip", "xfrm", "state"), nsRun(t, ns, "ip", "xfrm", "policy")
}

var (
	ifIDRE = regexp.MustCompile(`if_id 0x([0-9a-f]+)`)
	// a policy or state block starts with "src" at the start of a line
	// ("tmpl src" lines are inside a block)
	policyStart = regexp.MustCompile(`(?m)^src `)
)

// blocks counts the policy or state blocks in ip xfrm output.
func blocks(s string) int { return len(policyStart.FindAllStringIndex(s, -1)) }

// policyIfIDs returns the if_id of every SPD policy block ("" if none).
// Per-socket policies ("dir" is "socket in/out") are left out: charon
// attaches them to its own IKE sockets so that IKE bypasses IPsec; they
// apply only to those sockets. socketPolicies counts them.
func policyIfIDs(policies string) []string {
	var ids []string
	for _, blk := range policyStart.Split(policies, -1)[1:] {
		if strings.Contains(blk, "\tsocket ") {
			continue
		}
		m := ifIDRE.FindStringSubmatch(blk)
		if m == nil {
			ids = append(ids, "")
		} else {
			ids = append(ids, m[1])
		}
	}
	return ids
}

func socketPolicies(policies string) int { return strings.Count(policies, "\tsocket ") }

// ---- the spike ------------------------------------------------------------

// hookScript is the updown script charon runs for each CHILD_SA event; it
// stands in for `vpncelld ik-hook <profile>`: it records the environment and,
// on up-client, configures the XFRM interface inside the profile namespace
// (virtual IPs, MTU, default routes). It never changes charon's namespace.
const hookScript = `#!/bin/sh
ns=$1 dev=$2 log=$3
{ echo "=== $PLUTO_VERB"; env | grep -E '^PLUTO_' | sort; } >> "$log"
case "$PLUTO_VERB" in
up-client|up-client-v6)
  ip -n "$ns" link set "$dev" mtu 1400 up
  for v in $(env | sed -n 's/^PLUTO_MY_SOURCEIP[46]_[0-9]*=//p'); do
    case "$v" in *:*) ip -n "$ns" addr replace "$v/128" dev "$dev" nodad ;; *) ip -n "$ns" addr replace "$v/32" dev "$dev" ;; esac
  done
  ip -n "$ns" route replace default dev "$dev"
  ip -n "$ns" -6 route replace default dev "$dev" 2>/dev/null
  ;;
esac
exit 0
`

func TestXFRMInterfaceInNamespace(t *testing.T) {
	dir, err := os.MkdirTemp("", "vcspike-ik-")
	if err != nil {
		t.Fatal(err)
	}
	os.Chmod(dir, 0o711)
	// Registered first, so it runs last (cleanups run in reverse order):
	// after the host-state check below, so a failure there keeps the logs.
	t.Cleanup(func() {
		if t.Failed() || os.Getenv("IKSPIKE_KEEP") != "" {
			t.Logf("logs kept in %s", dir)
			return
		}
		os.RemoveAll(dir)
	})
	before := hostState(t)
	t.Cleanup(func() {
		// Runs after the namespaces are gone.
		if d := diffState(before, hostState(t)); len(d) > 0 {
			t.Errorf("the real host namespace changed:\n%s", strings.Join(d, "\n"))
		} else {
			t.Log("real host namespace unchanged: ip rule, ip -6 rule, ip route/-6 route show table all, nft list ruleset, ip xfrm state/policy, xfrm_acq_expires")
		}
	})
	hook := filepath.Join(dir, "hook.sh")
	os.WriteFile(hook, []byte(hookScript), 0o700)

	setupNamespaces(t)
	serveHTTP(t)
	// Wait for the kernel's IPv6 link-local route on host0, so that the
	// stand-in's snapshot does not change by itself.
	waitFor(t, 10*time.Second, "link-local route on host0", func() bool {
		return strings.Contains(nsRun(t, nsHost, "ip", "-6", "route", "show", "table", "all"), "multicast ff00::/8 dev host0")
	})
	hostStandIn := map[string]string{
		"rule":   nsRun(t, nsHost, "ip", "rule"),
		"rule6":  nsRun(t, nsHost, "ip", "-6", "rule"),
		"route":  nsRun(t, nsHost, "ip", "route", "show", "table", "all"),
		"route6": nsRun(t, nsHost, "ip", "-6", "route", "show", "table", "all"),
		"addr":   nsRun(t, nsHost, "ip", "-br", "addr"),
	}

	// XFRM interfaces: created in the host stand-in, moved into the
	// profile namespaces before any SA exists.
	for _, p := range profiles {
		p := p
		err := inNS(nsHost, func() error {
			l := &netlink.Xfrmi{LinkAttrs: netlink.LinkAttrs{Name: p.ifname}, Ifid: p.ifID}
			if err := netlink.LinkAdd(l); err != nil {
				return fmt.Errorf("create %s: %w", p.ifname, err)
			}
			fd, err := unix.Open("/run/netns/"+p.ns, unix.O_RDONLY|unix.O_CLOEXEC, 0)
			if err != nil {
				return err
			}
			defer unix.Close(fd)
			return netlink.LinkSetNsFd(l, fd)
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("%s (if_id %d) created in %s, moved to %s: %s", p.ifname, p.ifID, nsHost, p.ns,
			strings.TrimSpace(nsRun(t, p.ns, "ip", "-d", "-o", "link", "show", p.ifname)))
	}

	// PKI and the responder.
	ca := newCA(t, "vcspike IKEv2 CA")
	gwCert, gwKey := ca.issue(t, "gw.vcspike.test", true)
	resp := startCharon(t, "responder", nsResp, dir, 500, 4500)
	resp.loadCert(t, ca.caPEM, true)
	resp.loadCert(t, gwCert, false)
	resp.loadKey(t, gwKey)
	resp.call(t, "load-pool", msg(t, "pool4", msg(t, "addrs", "10.97.0.0/24", "dns", []string{"10.99.0.53"})))
	resp.call(t, "load-pool", msg(t, "pool6", msg(t, "addrs", "fd97::/112", "dns", []string{"fd99::53"})))
	resp.call(t, "load-conn", msg(t, "gw", msg(t,
		"version", "2",
		"local_addrs", []string{respAddr4, respAddr6},
		"pools", []string{"pool4", "pool6"},
		"local", msg(t, "auth", "pubkey", "id", "gw.vcspike.test"),
		"remote", msg(t, "auth", "pubkey", "id", "*.vcspike.test"),
		"children", msg(t, "gw", msg(t, "local_ts", []string{"10.99.0.0/24", "fd99::/64", "0.0.0.0/0", "::/0"})),
	)))

	// The client: one charon for all profiles, random IKE ports. As in
	// DESIGN.md §4.6.2, no global CA (no load-cert with the CA flag): each
	// connection pins its CA with remote.cacerts and carries its own
	// certificate in local.certs, both inline; only the key is loaded.
	acqBefore := strings.TrimSpace(nsRun(t, nsHost, "cat", "/proc/sys/net/core/xfrm_acq_expires"))
	cli := startCharon(t, "client", nsHost, dir, 0, 0)
	t.Logf("host stand-in xfrm_acq_expires: %s before the client charon, %s after it started (kernel-netlink writes it; DESIGN.md §4.6.5)",
		acqBefore, strings.TrimSpace(nsRun(t, nsHost, "cat", "/proc/sys/net/core/xfrm_acq_expires")))
	for _, p := range profiles {
		cert, key := ca.issue(t, p.clientID, false)
		cli.loadKey(t, key)
		cli.call(t, "load-conn", msg(t, p.name, msg(t,
			"version", "2",
			"remote_addrs", []string{respAddr4},
			"vips", []string{"0.0.0.0", "::"},
			"dpd_delay", "10s",
			"local", msg(t, "auth", "pubkey", "id", p.clientID, "certs", []string{string(cert)}),
			"remote", msg(t, "auth", "pubkey", "id", "gw.vcspike.test", "cacerts", []string{string(ca.caPEM)}),
			"children", msg(t, p.name, msg(t,
				"remote_ts", []string{"0.0.0.0/0", "::/0"},
				"if_id_in", fmt.Sprint(p.ifID),
				"if_id_out", fmt.Sprint(p.ifID),
				"updown", fmt.Sprintf("%s %s %s %s", hook, p.ns, p.ifname, filepath.Join(dir, p.name+".hook.log")),
				"dpd_action", "restart",
				"start_action", "none",
			)),
		)))
	}
	cliPorts := nsRun(t, nsHost, "ss", "-uanp")
	t.Logf("client charon sockets in the host stand-in:\n%s", grepLines(cliPorts, "charon"))
	for _, l := range strings.Split(grepLines(cliPorts, "charon"), "\n") {
		if strings.Contains(l, ":500 ") || strings.Contains(l, ":4500 ") {
			t.Errorf("client charon bound a fixed IKE port (port = 0 should give random ones): %s", l)
		}
	}

	cap := startCapture(t)
	for _, p := range profiles {
		cli.call(t, "initiate", msg(t, "child", p.name, "ike", p.name, "timeout", "20000"))
	}
	// The updown hook runs asynchronously, once per address family, and
	// adds the IPv6 default route last.
	waitFor(t, 10*time.Second, "IPv4 and IPv6 addresses and default routes in the profile namespaces", func() bool {
		for _, p := range profiles {
			addr := nsRun(t, p.ns, "ip", "-br", "addr", "show", "dev", p.ifname)
			if !strings.Contains(addr, "10.97.0.") || !strings.Contains(addr, "fd97::") {
				return false
			}
			if !strings.Contains(nsRun(t, p.ns, "ip", "route", "show", "default"), "dev "+p.ifname) ||
				!strings.Contains(nsRun(t, p.ns, "ip", "-6", "route", "show", "default"), "dev "+p.ifname) {
				return false
			}
		}
		return true
	})

	// 1. Traffic flows through each profile's own XFRM interface.
	m0 := cap.mark()
	seen := map[string]string{}
	for _, p := range profiles {
		for _, url := range []string{"http://10.99.0.10/", "http://[fd99::10]/"} {
			out, err := fetch(p.ns, url)
			if err != nil || !strings.HasPrefix(out, "ikspike-responder from ") {
				t.Fatalf("%s: %s: %v %s", p.name, url, err, out)
			}
			from := strings.TrimPrefix(out, "ikspike-responder from ")
			if !strings.HasPrefix(from, "10.97.0.") && !strings.HasPrefix(from, "fd97::") {
				t.Errorf("%s: responder saw %s, not a virtual IP", p.name, from)
			}
			if prev, ok := seen[from]; ok {
				t.Errorf("%s and %s share the virtual IP %s", prev, p.name, from)
			}
			seen[from] = p.name
			t.Logf("%s: %s -> %s", p.name, url, out)
		}
	}
	for _, pk := range cap.since(m0) {
		if pk.plaintext {
			t.Errorf("plaintext on the wire while profiles used their tunnels: proto %d %s -> %s port %d", pk.proto, pk.src, pk.dst, pk.dport)
		}
	}

	// 2. The profile namespaces see no SAs and no policies.
	for _, p := range profiles {
		st, pol := xfrm(t, p.ns)
		if strings.TrimSpace(st+pol) != "" {
			t.Errorf("%s: XFRM state visible inside the profile namespace:\n%s%s", p.ns, st, pol)
		}
		if out, _ := nsTry(p.ns, "ip", "xfrm", "state", "list"); strings.Contains(out, "enc ") {
			t.Errorf("%s: key material readable inside the profile namespace", p.ns)
		}
	}
	t.Log("profile namespaces: ip xfrm state and ip xfrm policy are empty")

	// 3. In the host stand-in, every policy carries a profile's if_id; the
	//    SAs carry it too. charon added no routes, rules or addresses there.
	st, pol := xfrm(t, nsHost)
	ids := policyIfIDs(pol)
	want := map[string]bool{fmt.Sprintf("%x", profiles[0].ifID): true, fmt.Sprintf("%x", profiles[1].ifID): true}
	for _, id := range ids {
		if !want[id] {
			t.Errorf("host stand-in: a policy without a profile's if_id (%q):\n%s", id, pol)
		}
	}
	t.Logf("host stand-in: %d SPD policies, if_ids %v; %d per-socket policies (charon's IKE sockets); %d SAs", len(ids), uniq(ids), socketPolicies(pol), blocks(st))
	t.Logf("host stand-in policies:\n%s", pol)
	if strings.Count(st, "if_id 0x") != blocks(st) {
		t.Errorf("host stand-in: an SA without if_id:\n%s", st)
	}
	for k, v := range map[string]string{
		"rule":   nsRun(t, nsHost, "ip", "rule"),
		"rule6":  nsRun(t, nsHost, "ip", "-6", "rule"),
		"route":  nsRun(t, nsHost, "ip", "route", "show", "table", "all"),
		"route6": nsRun(t, nsHost, "ip", "-6", "route", "show", "table", "all"),
		"addr":   nsRun(t, nsHost, "ip", "-br", "addr"),
	} {
		if v != hostStandIn[k] {
			t.Errorf("host stand-in %s changed while tunnels were up:\n--- before\n%s--- after\n%s", k, hostStandIn[k], v)
		}
	}

	// 4. The if_id policies do not match the host stand-in's own traffic:
	//    with a plain route to the services, the stand-in reaches them in
	//    plaintext, from its own address.
	sh(t, "ip", "-n", nsHost, "route", "add", "10.99.0.0/24", "via", respAddr4)
	m1 := cap.mark()
	out, err := fetch(nsHost, "http://10.99.0.10/")
	if err != nil || out != "ikspike-responder from "+hostAddr4 {
		t.Errorf("host stand-in's own request: %v %q (want plaintext from %s)", err, out, hostAddr4)
	}
	plain := 0
	for _, pk := range cap.since(m1) {
		if pk.proto == unix.IPPROTO_TCP && pk.out && pk.src.String() == hostAddr4 {
			plain++
		}
	}
	if plain == 0 {
		t.Errorf("host stand-in's own request did not leave in plaintext")
	}
	sh(t, "ip", "-n", nsHost, "route", "del", "10.99.0.0/24", "via", respAddr4)
	t.Logf("host stand-in's own traffic to 10.99.0.10 left in plaintext (%d TCP packets), untouched by the if_id policies", plain)

	// 5. Configuration payload: virtual IPs and DNS reach the updown hook.
	for _, p := range profiles {
		log, _ := os.ReadFile(filepath.Join(dir, p.name+".hook.log"))
		for _, want := range []string{"PLUTO_VERB=up-client", "PLUTO_DNS4_1=10.99.0.53", "PLUTO_DNS6_1=fd99::53",
			"PLUTO_MY_SOURCEIP4_1=10.97.0.", "PLUTO_MY_SOURCEIP6_1=fd97::", fmt.Sprintf("PLUTO_IF_ID_IN=%d", p.ifID)} {
			if !strings.Contains(string(log), want) {
				t.Errorf("%s: updown environment lacks %s:\n%s", p.name, want, log)
			}
		}
	}
	t.Logf("updown environment (p1, first event):\n%s", firstBlock(filepath.Join(dir, "p1.hook.log")))

	// 6. vici reports the virtual IPs and byte counts (status source).
	sas := listSAs(t, cli)
	for _, p := range profiles {
		if !strings.Contains(sas[p.name], "10.97.0.") {
			t.Errorf("%s: list-sas without the virtual IP: %s", p.name, sas[p.name])
		}
	}
	t.Logf("vici list-sas p1: %s", sas["p1"])

	// 6b. The CA pin holds across connections in the one charon: a
	//     connection that pins another CA refuses the gateway, although
	//     the gateway's CA is in charon's memory (p1 and p2 pinned it).
	rogueCA := newCA(t, "vcspike other CA")
	rCert, rKey := ca.issue(t, "client3.vcspike.test", false)
	cli.loadKey(t, rKey)
	cli.call(t, "load-conn", msg(t, "pin", msg(t,
		"version", "2",
		"remote_addrs", []string{respAddr4},
		"local", msg(t, "auth", "pubkey", "id", "client3.vcspike.test", "certs", []string{string(rCert)}),
		"remote", msg(t, "auth", "pubkey", "id", "gw.vcspike.test", "cacerts", []string{string(rogueCA.caPEM)}),
		"children", msg(t, "pin", msg(t,
			"remote_ts", []string{"10.99.0.0/24"},
			"if_id_in", "44",
			"if_id_out", "44",
			"start_action", "none",
		)),
	)))
	if _, err := cli.try("initiate", msg(t, "child", "pin", "ike", "pin", "timeout", "10000")); err == nil {
		t.Errorf("a connection pinned to another CA accepted the gateway's certificate")
	} else {
		t.Logf("connection pinned to another CA: refused (%v)", err)
	}
	if log, err := os.ReadFile(cli.logPath()); err == nil {
		t.Logf("client charon on the pinned connection:\n%s", grepLines(string(log), "constraint check failed"))
	}
	if _, ok := listSAs(t, cli)["pin"]; ok {
		t.Errorf("an IKE_SA for the pinned connection is left")
	}
	cli.call(t, "unload-conn", msg(t, "name", "pin"))
	// The responder had accepted client3 and installed its side; the
	// client's AUTHENTICATION_FAILED must make it delete that again.
	waitFor(t, 10*time.Second, "the responder to drop client3's IKE_SA", func() bool {
		return !hasRemoteID(t, resp, "client3.vcspike.test")
	})

	// 7. Rekey keeps the if_id and the traffic.
	cli.call(t, "rekey", msg(t, "child", "p1"))
	time.Sleep(time.Second)
	if out, err := fetch(nsProf1, "http://10.99.0.10/"); err != nil {
		t.Errorf("p1 after CHILD_SA rekey: %v %s", err, out)
	}
	cli.call(t, "rekey", msg(t, "ike", "p1", "reauth", "no"))
	time.Sleep(time.Second)
	if out, err := fetch(nsProf1, "http://10.99.0.10/"); err != nil {
		t.Errorf("p1 after IKE_SA rekey: %v %s", err, out)
	}
	_, pol = xfrm(t, nsHost)
	for _, id := range policyIfIDs(pol) {
		if !want[id] {
			t.Errorf("after rekey: a policy without a profile's if_id (%q)", id)
		}
	}

	// 8. Fail closed: terminate p1. Its policies go away, the interface
	//    stays in the profile namespace, nothing from p1 leaves in plaintext,
	//    and p2 is not affected.
	cli.call(t, "terminate", msg(t, "ike", "p1", "timeout", "10000"))
	time.Sleep(500 * time.Millisecond)
	_, pol = xfrm(t, nsHost)
	for _, id := range policyIfIDs(pol) {
		if id == fmt.Sprintf("%x", profiles[0].ifID) {
			t.Errorf("p1's policies are still installed after terminate:\n%s", pol)
		}
	}
	m2 := cap.mark()
	for _, url := range []string{"http://10.99.0.10/", "http://[fd99::10]/"} {
		if out, err := fetch(nsProf1, url); err == nil {
			t.Errorf("p1 still reaches %s after terminate: %s", url, out)
		}
	}
	for _, pk := range cap.since(m2) {
		if pk.plaintext || strings.HasPrefix(pk.src.String(), "10.97.0.") || strings.HasPrefix(pk.src.String(), "fd97::") {
			t.Errorf("p1 leaked after terminate: proto %d %s -> %s", pk.proto, pk.src, pk.dst)
		}
	}
	if out, err := fetch(nsProf2, "http://10.99.0.10/"); err != nil {
		t.Errorf("p2 broke when p1 went down: %v %s", err, out)
	}
	t.Logf("p1 terminated: no policy with if_id %d, IPv4 and IPv6 requests fail, no packets on the wire; p2 still works", profiles[0].ifID)

	// 9. Observation for the design (not a pass/fail check): what a
	//    SIGKILLed charon leaves in the host stand-in's XFRM tables.
	cli.cmd.Process.Kill()
	cli.cmd.Wait()
	cli.cmd = nil
	st, pol = xfrm(t, nsHost)
	t.Logf("after SIGKILL of the client charon: %d SAs, %d SPD policies (if_ids %v), %d socket policies left in the host stand-in; p2 still reaches the responder: %v",
		blocks(st), len(policyIfIDs(pol)), uniq(policyIfIDs(pol)), socketPolicies(pol), func() bool { _, err := fetch(nsProf2, "http://10.99.0.10/"); return err == nil }())
	cli2 := startCharon(t, "client-restarted", nsHost, dir, 0, 0)
	time.Sleep(time.Second)
	st, pol = xfrm(t, nsHost)
	t.Logf("after a new charon started: %d SAs, %d SPD policies (if_ids %v), %d socket policies; it knows no SAs (list-sas: %v)", blocks(st), len(policyIfIDs(pol)), uniq(policyIfIDs(pol)), socketPolicies(pol), listSAs(t, cli2))
	cli2.stop()
	sh(t, "ip", "netns", "exec", nsHost, "ip", "xfrm", "state", "flush")
	sh(t, "ip", "netns", "exec", nsHost, "ip", "xfrm", "policy", "flush")

	if log, err := os.ReadFile(cli.logPath()); err == nil {
		if m := regexp.MustCompile(`loaded plugins: .*`).Find(log); m != nil {
			t.Logf("client charon %s", m)
			if bytes.Contains(m, []byte("resolve")) {
				t.Errorf("the resolve plugin was loaded")
			}
		}
	}
}

// TestRoutingTableRule shows why vpncell's strongswan.conf needs
// "routing_table = 0": with only "install_routes = no", charon still adds
// "ip rule 220: from all lookup 220" (IPv4 and IPv6) when it starts. Each
// case in its own scratch namespace, checked to have no such rule before
// charon starts; the real host namespace is checked as above.
func TestRoutingTableRule(t *testing.T) {
	before := hostState(t)
	t.Cleanup(func() {
		if d := diffState(before, hostState(t)); len(d) > 0 {
			t.Errorf("the real host namespace changed:\n%s", strings.Join(d, "\n"))
		}
	})
	dir := t.TempDir()
	os.Chmod(dir, 0o711)
	for i, tc := range []struct {
		table    string
		wantRule bool
	}{
		{"# routing_table not set (default 220)", true},
		{"routing_table = 0", false},
	} {
		ns := tableNS[i]
		delNS(ns)
		sh(t, "ip", "netns", "add", ns)
		t.Cleanup(func() { delNS(ns) })
		for _, fam := range []string{"-4", "-6"} {
			if r := nsRun(t, ns, "ip", fam, "rule"); strings.Contains(r, "lookup 220") {
				t.Fatalf("%s: ip %s rule has a table 220 rule before charon started:\n%s", ns, fam, r)
			}
		}
		c := startCharonTable(t, fmt.Sprintf("table%d", i), ns, dir, 0, 0, tc.table)
		time.Sleep(500 * time.Millisecond)
		r4, r6 := nsRun(t, ns, "ip", "-4", "rule"), nsRun(t, ns, "ip", "-6", "rule")
		c.stop()
		// Each family on its own: the rule in both for the default, in
		// neither with routing_table = 0.
		got4, got6 := strings.Contains(r4, "lookup 220"), strings.Contains(r6, "lookup 220")
		if got4 != tc.wantRule || got6 != tc.wantRule {
			t.Errorf("install_routes = no, %s: table 220 rule present IPv4 = %v, IPv6 = %v, want %v in both\n%s%s", tc.table, got4, got6, tc.wantRule, r4, r6)
		}
		t.Logf("install_routes = no, %s: ip rule for table 220: IPv4 %v, IPv6 %v", tc.table, got4, got6)
	}
}

func listSAs(t *testing.T, c *charon) map[string]string {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	res := map[string]string{}
	for m, err := range c.sess.CallStreaming(ctx, "list-sas", "list-sa", vici.NewMessage()) {
		if err != nil {
			t.Fatalf("list-sas: %v", err)
		}
		for _, k := range m.Keys() {
			if sa, ok := m.Get(k).(*vici.Message); ok {
				res[k] = fmt.Sprintf("state=%v local-vips=%v children=%s", sa.Get("state"), sa.Get("local-vips"), childSummary(sa))
			}
		}
	}
	return res
}

// hasRemoteID reports whether c has an IKE_SA with that remote identity.
func hasRemoteID(t *testing.T, c *charon, id string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	found := false
	for m, err := range c.sess.CallStreaming(ctx, "list-sas", "list-sa", vici.NewMessage()) {
		if err != nil {
			t.Fatalf("list-sas: %v", err)
		}
		for _, k := range m.Keys() {
			if sa, ok := m.Get(k).(*vici.Message); ok && sa.Get("remote-id") == id {
				found = true
			}
		}
	}
	return found
}

func childSummary(sa *vici.Message) string {
	ch, ok := sa.Get("child-sas").(*vici.Message)
	if !ok {
		return "none"
	}
	var parts []string
	for _, k := range ch.Keys() {
		if c, ok := ch.Get(k).(*vici.Message); ok {
			parts = append(parts, fmt.Sprintf("%v(state=%v if-id-in=%v bytes-in=%v bytes-out=%v)", c.Get("name"), c.Get("state"), c.Get("if-id-in"), c.Get("bytes-in"), c.Get("bytes-out")))
		}
	}
	return strings.Join(parts, " ")
}

func waitFor(t *testing.T, d time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func grepLines(s, sub string) string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if strings.Contains(l, sub) {
			out = append(out, l)
		}
	}
	return strings.Join(out, "\n")
}

func uniq(s []string) []string {
	m := map[string]bool{}
	var out []string
	for _, v := range s {
		if !m[v] {
			m[v] = true
			out = append(out, v)
		}
	}
	return out
}

func firstBlock(path string) string {
	b, _ := os.ReadFile(path)
	parts := strings.SplitN(string(b), "=== ", 3)
	if len(parts) < 2 {
		return string(b)
	}
	return "=== " + parts[1]
}
