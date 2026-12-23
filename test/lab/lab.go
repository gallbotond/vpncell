// Package lab is a local, test-only VPN lab (DESIGN.md §15.1). Each lab
// server is a network namespace "vclab-<name>" that acts as a VPN server with
// services behind 10.99.0.0/24 (the same range in every server, on purpose):
//
//	10.99.0.10      HTTP responder that names its server
//	10.99.0.53      DNS responder (web.lab.test is the same name everywhere,
//	                answered with a server-specific address)
//	10.99.0.(100+i) server-specific address, also served by the HTTP responder
//	fd99::10        the HTTP responder over IPv6
//
// The tunnel's encrypted side uses the host loopback (127.0.0.0/8), so the
// lab never adds addresses or routes to the host namespace.
package lab

import (
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

const NetnsPrefix = "vclab-"

// Server is one lab VPN server.
type Server struct {
	Name     string
	Kind     string // "wireguard" | "openvpn" | "ocserv" | "strongswan" | "fake-gp" | "fake-f5" | "fake-fortinet" | "fake-nc"
	Index    int
	Port     int
	SvcIP    netip.Addr // server-specific service address 10.99.0.(100+i)
	TunAddr4 netip.Prefix
	TunAddr6 netip.Prefix
	// ClientConfig is the path of the generated client config.
	ClientConfig string
	// RevokedClientConfig (OpenVPN only) uses a client certificate that
	// the server's CRL revokes.
	RevokedClientConfig string

	// OpenConnect (ocserv) servers: the gateway on the host loopback,
	// its URL, the server key's pin for openconnect --servercert, and the
	// test login, generated at runtime. PasswordFile holds the password
	// (0600, root).
	Gateway string
	URL     string
	// Fake servers (OC8): Protocol is the openconnect --protocol value
	// the stub speaks; PortalURL (GlobalProtect only) reaches the same
	// server through another host than the gateway the stub names.
	Protocol, PortalURL string
	Pin                 string
	User                string
	Password            string
	PasswordFile        string
	// OTPSecret (hex) for ocserv's OTP variant; ClientCert, ClientKey
	// (PEM) and ClientP12 (PKCS#12, no passphrase) for its certificate
	// variant.
	OTPSecret string
	// SSO variant (OC6): the OIDC login at Dex. SSOUser and SSOPassword
	// are the Dex account; DexAddr is Dex on the host loopback (a
	// forwarder into the lab namespace), where a scripted browser can
	// reach what the authorization request calls http://127.0.0.1:5556.
	SSOUser, SSOLogin, SSOPassword, DexAddr string
	ocBin                                   string
	ClientCert, ClientKey, ClientP12        string

	// IKEv2 servers (strongSwan, libreswan): Gateway is the responder's IKE address
	// (IKEServerAddr), reached from HostSideNS (full namespace name), the
	// lab namespace where a client's charon runs. Pool4 is the virtual IP
	// pool; ServerID and ClientID the certificate identities; ClientDir
	// holds ca.pem, client.pem and client.key. Responder is the
	// responder's charon (vici).
	HostSideNS string
	Pool4      netip.Prefix
	Pool6      netip.Prefix // set by AddIKELogins and AddLibreswan
	ServerID   string
	ClientID   string
	ClientDir  string
	Responder  *Charon
	Pluto      *Pluto // libreswan servers: instead of Responder
	// HostGateway is the relay's address on the host loopback (RelayIKE),
	// where vpncell's charon reaches the responder.
	HostGateway string

	lab       *Lab
	listeners []net.Listener
	udp       []net.PacketConn
	stop      []func()
	ovpn      *os.Process
	procs     []*proc
	fwd       []*forwarder
	relay     []*forwarder // RelayIKE's, stopped by StopIKERelay
	charons   []*Charon
	extraNS   []string // more lab namespaces (short names) of this server
}

// proc is a server process the lab started and stops in Close.
type proc struct {
	cmd  *exec.Cmd
	done chan struct{} // closed when the process has exited
}

func startProc(cmd *exec.Cmd) (*proc, error) {
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	p := &proc{cmd: cmd, done: make(chan struct{})}
	go func() { cmd.Wait(); close(p.done) }()
	return p, nil
}

// stop sends SIGTERM and, if the process has not exited after 5 s,
// SIGKILL.
func (p *proc) stop() {
	p.cmd.Process.Signal(unix.SIGTERM)
	select {
	case <-p.done:
	case <-time.After(5 * time.Second):
		p.cmd.Process.Kill()
		<-p.done
	}
}

// Lab holds all lab servers.
type Lab struct {
	Dir     string
	Servers map[string]*Server
	// OcservHostPort is AddOcserv's port (forwarder on the host loopback
	// and ocserv in the lab namespace); 0 means 443 (OcservPort).
	OcservHostPort int
	mu             sync.Mutex
	dnsLog         map[string][]string // server -> queried names
	httpLog        map[string][]string // server -> "remote host path"
}

func New(dir string) *Lab {
	return &Lab{Dir: dir, Servers: map[string]*Server{}, dnsLog: map[string][]string{}, httpLog: map[string][]string{}}
}

// Go's main thread must never run an inNS goroutine: Go destroys a locked
// thread when its goroutine exits, except the main thread, which would stay
// in the lab namespace. Locking it to the main goroutine here, in init,
// protects every binary that imports this package.
func init() { runtime.LockOSThread() }

// MaxIndex is the largest server index: 10.99.0.(100+index) and the
// per-kind 10.20x.<index>.0/24 pools must stay valid IPv4 addresses.
const MaxIndex = 155

func checkIndex(kind string, index int) error {
	if index < 1 || index > MaxIndex {
		return fmt.Errorf("%s lab server: index %d out of range 1–%d", kind, index, MaxIndex)
	}
	return nil
}

func nsPath(name string) string { return "/run/netns/" + NetnsPrefix + name }

// CheckNetns returns an error unless /run/netns/<ns> exists and is a
// network namespace other than the host's (PID 1's). Call it before
// running a daemon with ip netns exec: a bind mount of the host namespace
// would put the daemon on the host.
func CheckNetns(ns string) error {
	var n, h unix.Stat_t
	if err := unix.Stat("/run/netns/"+ns, &n); err != nil {
		return fmt.Errorf("namespace %s: %w", ns, err)
	}
	if err := unix.Stat("/proc/1/ns/net", &h); err != nil {
		return fmt.Errorf("host namespace: %w", err)
	}
	if n.Dev == h.Dev && n.Ino == h.Ino {
		return fmt.Errorf("namespace %s is the host's network namespace", ns)
	}
	return nil
}

// inNS runs fn on a thread inside the lab namespace; the thread is never
// returned to the scheduler.
func inNS(name string, fn func() error) error {
	errc := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		fd, err := unix.Open(nsPath(name), unix.O_RDONLY|unix.O_CLOEXEC, 0)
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

func createNS(name string) error {
	os.MkdirAll("/run/netns", 0o755)
	p := nsPath(name)
	deleteNS(name)
	f, err := os.Create(p)
	if err != nil {
		return err
	}
	f.Close()
	errc := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
			errc <- err
			return
		}
		errc <- unix.Mount(fmt.Sprintf("/proc/self/task/%d/ns/net", unix.Gettid()), p, "none", unix.MS_BIND, "")
	}()
	return <-errc
}

func deleteNS(name string) {
	unix.Unmount(nsPath(name), unix.MNT_DETACH)
	os.Remove(nsPath(name))
}

func ipnet(p netip.Prefix) *net.IPNet {
	return &net.IPNet{IP: p.Addr().AsSlice(), Mask: net.CIDRMask(p.Bits(), p.Addr().BitLen())}
}

// setupServices creates the dummy service interface and starts the HTTP and
// DNS responders inside the server namespace.
func (s *Server) setupServices() error {
	addrs := []netip.Prefix{
		netip.MustParsePrefix("10.99.0.10/24"),
		netip.MustParsePrefix("10.99.0.53/32"),
		netip.PrefixFrom(s.SvcIP, 32),
		netip.MustParsePrefix("fd99::10/64"),
	}
	err := inNS(s.Name, func() error {
		lo, _ := netlink.LinkByName("lo")
		netlink.LinkSetUp(lo)
		d := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "svc0"}}
		if err := netlink.LinkAdd(d); err != nil {
			return err
		}
		l, err := netlink.LinkByName("svc0")
		if err != nil {
			return err
		}
		for _, a := range addrs {
			na := &netlink.Addr{IPNet: ipnet(a)}
			if a.Addr().Is6() {
				na.Flags = unix.IFA_F_NODAD
			}
			if err := netlink.AddrAdd(l, na); err != nil {
				return err
			}
		}
		if err := netlink.LinkSetUp(l); err != nil {
			return err
		}
		// Listeners are created here, inside the namespace.
		for _, a := range []string{"10.99.0.10:80", s.SvcIP.String() + ":80", "[fd99::10]:80"} {
			ln, err := net.Listen("tcp", a)
			if err != nil {
				return err
			}
			s.listeners = append(s.listeners, ln)
		}
		dl, err := net.Listen("tcp", "10.99.0.53:53")
		if err != nil {
			return err
		}
		s.listeners = append(s.listeners, dl)
		du, err := net.ListenPacket("udp", "10.99.0.53:53")
		if err != nil {
			return err
		}
		s.udp = append(s.udp, du)
		return nil
	})
	if err != nil {
		return err
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		host, _, _ := net.SplitHostPort(r.RemoteAddr)
		s.lab.mu.Lock()
		s.lab.httpLog[s.Name] = append(s.lab.httpLog[s.Name], host+" "+r.Host+" "+r.URL.Path)
		s.lab.mu.Unlock()
		w.Header().Set("Cache-Control", "no-store")
		if r.URL.Path == "/webrtc" {
			// WebRTC leak probe: gathers ICE candidates with a public STUN
			// server and lists them.
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			io.WriteString(w, webrtcPage)
			return
		}
		if r.URL.Path == "/ip" {
			fmt.Fprintln(w, host)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, "<!doctype html><title>lab-server %s</title><body>lab-server %s<br>client %s<br>host %s</body>\n", s.Name, s.Name, host, r.Host)
	})
	for _, ln := range s.listeners[:3] {
		srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
		go srv.Serve(ln)
		s.stop = append(s.stop, func() { srv.Close() })
	}
	h := dns.HandlerFunc(s.serveDNS)
	tcpSrv := &dns.Server{Listener: s.listeners[3], Handler: h}
	udpSrv := &dns.Server{PacketConn: s.udp[0], Handler: h}
	go tcpSrv.ActivateAndServe()
	go udpSrv.ActivateAndServe()
	s.stop = append(s.stop, func() { tcpSrv.Shutdown(); udpSrv.Shutdown() })
	return nil
}

func (s *Server) serveDNS(w dns.ResponseWriter, req *dns.Msg) {
	m := new(dns.Msg)
	m.SetReply(req)
	m.Authoritative = true
	for _, q := range req.Question {
		name := strings.ToLower(q.Name)
		s.lab.mu.Lock()
		s.lab.dnsLog[s.Name] = append(s.lab.dnsLog[s.Name], name)
		s.lab.mu.Unlock()
		switch {
		case (name == "web.lab.test." || name == "web.") && q.Qtype == dns.TypeA:
			m.Answer = append(m.Answer, &dns.A{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 5}, A: s.SvcIP.AsSlice()})
		case strings.HasSuffix(name, ".ok.lab.test."):
			// Any name under ok.lab.test resolves (lets tests use marker
			// names that work inside the profile).
			if q.Qtype == dns.TypeA {
				m.Answer = append(m.Answer, &dns.A{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 5}, A: s.SvcIP.AsSlice()})
			}
		case name == "svc.lab.test." && q.Qtype == dns.TypeA:
			m.Answer = append(m.Answer, &dns.A{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 5}, A: net.ParseIP("10.99.0.10")})
		case name == "svc6.lab.test." && q.Qtype == dns.TypeAAAA:
			m.Answer = append(m.Answer, &dns.AAAA{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 5}, AAAA: net.ParseIP("fd99::10")})
		case name == "id.lab.test." && q.Qtype == dns.TypeTXT:
			m.Answer = append(m.Answer, &dns.TXT{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 5}, Txt: []string{s.Name}})
		case strings.HasSuffix(name, ".lab.test.") || name == "lab.test.":
			// Known zone, no data (NODATA for other types of known names).
			if !strings.HasPrefix(name, "web.") && !strings.HasPrefix(name, "svc") && !strings.HasPrefix(name, "id.") {
				m.Rcode = dns.RcodeNameError
			}
		default:
			m.Rcode = dns.RcodeNameError
		}
	}
	w.WriteMsg(m)
}

// DNSQueries returns the names a server's DNS responder was asked.
func (l *Lab) DNSQueries(server string) []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string{}, l.dnsLog[server]...)
}

// HTTPRequests returns "client host path" lines a server's HTTP responder saw.
func (l *Lab) HTTPRequests(server string) []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string{}, l.httpLog[server]...)
}

// AddWireGuard creates a WireGuard lab server.
func (l *Lab) AddWireGuard(name string, index int) (*Server, error) {
	if err := checkIndex("wireguard", index); err != nil {
		return nil, err
	}
	s := &Server{Name: name, Kind: "wireguard", Index: index, Port: 51900 + index, lab: l,
		SvcIP:    netip.AddrFrom4([4]byte{10, 99, 0, byte(100 + index)}),
		TunAddr4: netip.MustParsePrefix(fmt.Sprintf("10.200.%d.1/24", index)),
		TunAddr6: netip.MustParsePrefix(fmt.Sprintf("fd00:200:%d::1/64", index)),
	}
	if err := createNS(name); err != nil {
		return nil, err
	}
	l.Servers[name] = s
	if err := s.setupServices(); err != nil {
		return nil, err
	}
	srvKey, _ := wgtypes.GeneratePrivateKey()
	cliKey, _ := wgtypes.GeneratePrivateKey()
	ifn := fmt.Sprintf("vclabwg%d", index)
	if l, err := netlink.LinkByName(ifn); err == nil {
		netlink.LinkDel(l)
	}
	if err := netlink.LinkAdd(&netlink.Wireguard{LinkAttrs: netlink.LinkAttrs{Name: ifn}}); err != nil {
		return nil, err
	}
	wc, err := wgctrl.New()
	if err != nil {
		return nil, err
	}
	port := s.Port
	cli4 := netip.MustParsePrefix(fmt.Sprintf("10.200.%d.2/32", index))
	cli6 := netip.MustParsePrefix(fmt.Sprintf("fd00:200:%d::2/128", index))
	err = wc.ConfigureDevice(ifn, wgtypes.Config{PrivateKey: &srvKey, ListenPort: &port, ReplacePeers: true,
		Peers: []wgtypes.PeerConfig{{PublicKey: cliKey.PublicKey(), AllowedIPs: []net.IPNet{*ipnet(cli4), *ipnet(cli6)}}}})
	wc.Close()
	if err != nil {
		return nil, err
	}
	link, err := netlink.LinkByName(ifn)
	if err != nil {
		return nil, err
	}
	fd, err := unix.Open(nsPath(name), unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	err = netlink.LinkSetNsFd(link, fd)
	unix.Close(fd)
	if err != nil {
		return nil, err
	}
	err = inNS(name, func() error {
		l, err := netlink.LinkByName(ifn)
		if err != nil {
			return err
		}
		netlink.AddrAdd(l, &netlink.Addr{IPNet: ipnet(s.TunAddr4)})
		netlink.AddrAdd(l, &netlink.Addr{IPNet: ipnet(s.TunAddr6), Flags: unix.IFA_F_NODAD})
		return netlink.LinkSetUp(l)
	})
	if err != nil {
		return nil, err
	}
	conf := fmt.Sprintf(`[Interface]
PrivateKey = %s
Address = 10.200.%d.2/24, fd00:200:%d::2/64
DNS = 10.99.0.53, lab.test

[Peer]
PublicKey = %s
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = 127.0.0.1:%d
`, base64.StdEncoding.EncodeToString(cliKey[:]), index, index, srvKey.PublicKey().String(), port)
	os.MkdirAll(filepath.Join(l.Dir, "clients"), 0o700)
	s.ClientConfig = filepath.Join(l.Dir, "clients", name+".conf")
	if err := os.WriteFile(s.ClientConfig, []byte(conf), 0o600); err != nil {
		return nil, err
	}
	return s, nil
}

// close stops one server's processes and responders and deletes its
// namespace.
func (s *Server) close() {
	for _, f := range s.fwd {
		f.Close()
	}
	s.StopIKERelay()
	for _, p := range s.procs {
		p.stop()
	}
	for _, c := range s.charons {
		c.Stop()
	}
	for _, f := range s.stop {
		f()
	}
	for _, ln := range s.listeners {
		ln.Close()
	}
	for _, u := range s.udp {
		u.Close()
	}
	if s.ovpn != nil {
		s.ovpn.Kill()
		s.ovpn.Wait()
	}
	for _, n := range s.extraNS {
		killNS(n)
		deleteNS(n)
	}
	killNS(s.Name)
	deleteNS(s.Name)
}

// Remove stops one server and deletes its namespace.
func (l *Lab) Remove(name string) {
	if s := l.Servers[name]; s != nil {
		s.close()
		delete(l.Servers, name)
	}
}

// killNS kills what is left running in a lab namespace (ocserv's sec-mod
// and workers if its main process died first, leftovers of an aborted run).
// Never this process.
func killNS(name string) {
	out, err := exec.Command("ip", "netns", "pids", NetnsPrefix+name).Output()
	if err != nil {
		return
	}
	for _, f := range strings.Fields(string(out)) {
		if pid, err := strconv.Atoi(f); err == nil && pid != os.Getpid() && pid > 1 {
			unix.Kill(pid, unix.SIGKILL)
		}
	}
}

// Close tears the lab down.
func (l *Lab) Close() {
	for name := range l.Servers {
		l.Remove(name)
	}
	// Host-side leftovers (none expected: links move into the lab netns).
	links, _ := netlink.LinkList()
	for _, lk := range links {
		if strings.HasPrefix(lk.Attrs().Name, "vclab") {
			netlink.LinkDel(lk)
		}
	}
}

// Cleanup removes leftovers of a previous run.
func Cleanup() {
	ents, _ := os.ReadDir("/run/netns")
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), NetnsPrefix) {
			killNS(strings.TrimPrefix(e.Name(), NetnsPrefix))
			deleteNS(strings.TrimPrefix(e.Name(), NetnsPrefix))
		}
	}
	links, _ := netlink.LinkList()
	for _, lk := range links {
		if strings.HasPrefix(lk.Attrs().Name, "vclab") {
			netlink.LinkDel(lk)
		}
	}
}

var _ = context.Background

const webrtcPage = `<!doctype html><title>webrtc probe</title><body><pre id="c">pending</pre><script>
const out = [];
const pc = new RTCPeerConnection({iceServers: [{urls: "stun:stun.l.google.com:19302"}]});
pc.createDataChannel("x");
const done = () => { document.getElementById("c").textContent = "DONE\n" + (out.join("\n") || "no-candidates"); };
pc.onicecandidate = (e) => { if (e.candidate && e.candidate.candidate) out.push(e.candidate.candidate); else done(); };
pc.createOffer().then((o) => pc.setLocalDescription(o)).catch((e) => { out.push("error " + e); done(); });
setTimeout(done, 8000);
</script></body>`
