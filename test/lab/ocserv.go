package lab

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// OcservBin is the system ocserv 1.3.0 (Ubuntu universe). ocserv.service
// and ocserv.socket stay masked; the lab runs ocserv as its own child.
const OcservBin = "/usr/sbin/ocserv"

// OcservPort is the gateway's default TCP (TLS) and UDP (DTLS) port.
// Lab.OcservHostPort sets another; ocserv then listens on that port inside
// the lab namespace too, because it announces its UDP port to the client
// (X-DTLS-Port) and the client sends DTLS to the gateway on that port.
const OcservPort = 443

// AddOcserv creates an AnyConnect-compatible lab server (ocserv, DESIGN.md
// §4.5.10 OC1): password-file login with a test user and password
// generated at runtime, IPv4 only, full tunnel, the lab DNS responder
// pushed as the DNS server.
//
// ocserv runs in the foreground (-f) inside the lab namespace, with its own
// config, pid, socket and log files in the lab directory. Its tun devices
// live in the lab namespace, next to the services. Clients reach it on the
// host loopback, at s.Gateway TCP and UDP s.Port (443 unless
// l.OcservHostPort is set): a forwarder in the test process relays each
// connection into the lab namespace, so the host namespace gets no
// addresses or routes.
func (l *Lab) AddOcserv(name string, index int) (*Server, error) {
	return l.AddOcservWith(name, index, OcservOptions{})
}

// OcservOptions are the variants of the ocserv lab server (OC3, DESIGN.md
// §4.5.10). The zero value is OC1's server.
type OcservOptions struct {
	// IPv6 adds an IPv6 pool fd00:202:<index>::/112 (one address per
	// client) next to the IPv4 one.
	IPv6 bool
	// Routes are split include routes ("route ="; empty: full tunnel),
	// NoRoutes split exclude routes ("no-route ="), CIDR.
	Routes, NoRoutes []string
	// Domains replaces the default search domain "lab.test"; SplitDNS
	// adds split-dns domains.
	Domains, SplitDNS []string
	// CertAuth: client certificate login instead of the password
	// (auth = "certificate", the certificate's CN is the user name).
	// ClientCert, ClientKey and ClientP12 (PKCS#12 without a passphrase)
	// are written to the server directory.
	CertAuth bool
	// OTP: password and a TOTP code (a second form after the password).
	// The TOTP secret (hex) is in Server.OTPSecret.
	OTP bool
	// SessionTimeout: ocserv's session-timeout in seconds (0: none).
	SessionTimeout int
	// SSO: ocserv 1.6 from /opt/vpncell-lab with auth = oidc[mode=browser]
	// and Dex (also under /opt/vpncell-lab) as the identity provider, both
	// in the lab namespace (OC6, DESIGN.md §4.5.10). The login is a
	// browser flow: see Server.SSOUser, SSOPassword and DexAddr.
	SSO bool
}

// AddOcservWith is AddOcserv with a variant.
func (l *Lab) AddOcservWith(name string, index int, opt OcservOptions) (*Server, error) {
	if err := checkIndex("ocserv", index); err != nil {
		return nil, err
	}
	if opt.SSO && (opt.OTP || opt.CertAuth) {
		return nil, fmt.Errorf("ocserv lab server %s: SSO cannot be combined with OTP or CertAuth (one auth line)", name)
	}
	port := OcservPort
	if l.OcservHostPort != 0 {
		port = l.OcservHostPort
	}
	s := &Server{Name: name, Kind: "ocserv", Index: index, Port: port, lab: l,
		SvcIP:    netip.AddrFrom4([4]byte{10, 99, 0, byte(100 + index)}),
		TunAddr4: netip.MustParsePrefix(fmt.Sprintf("10.202.%d.1/24", index)),
		Gateway:  fmt.Sprintf("127.0.99.%d", index),
	}
	s.URL = "https://" + s.Gateway + "/"
	if port != 443 {
		s.URL = "https://" + net.JoinHostPort(s.Gateway, fmt.Sprint(port)) + "/"
	}
	if err := createNS(name); err != nil {
		return nil, err
	}
	l.Servers[name] = s
	if err := s.setupServices(); err != nil {
		return nil, err
	}
	p, err := newPKI(name)
	if err != nil {
		return nil, err
	}
	if s.Pin, err = pinSHA256(p.srvCert); err != nil {
		return nil, err
	}
	dir := filepath.Join(l.Dir, "servers", name)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	// ocserv's workers run as nobody and connect to sec-mod's socket in
	// dir: they need to traverse the path (not to list it). The files stay
	// 0600 root.
	for _, d := range []string{l.Dir, filepath.Join(l.Dir, "servers"), dir} {
		if err := os.Chmod(d, 0o711); err != nil {
			return nil, err
		}
	}
	for f, b := range map[string][]byte{"ca.pem": p.caCert, "server.pem": p.srvCert, "server.key": p.srvKey} {
		if err := os.WriteFile(filepath.Join(dir, f), b, 0o600); err != nil {
			return nil, err
		}
	}

	// Test user and password, generated now; never in the repository.
	s.User = "vclab-" + randHex(4)
	s.Password = randPassword()
	s.PasswordFile = filepath.Join(dir, "password")
	if err := os.WriteFile(s.PasswordFile, []byte(s.Password+"\n"), 0o600); err != nil {
		return nil, err
	}
	passwd := filepath.Join(dir, "ocpasswd")
	cmd := exec.Command("ocpasswd", "-c", passwd, "-g", "users", s.User)
	// ocpasswd asks twice; the password goes through stdin, not argv.
	cmd.Stdin = strings.NewReader(s.Password + "\n" + s.Password + "\n")
	if out, err := cmd.CombinedOutput(); err != nil {
		return nil, fmt.Errorf("ocpasswd: %v: %s", err, out)
	}
	os.Chmod(passwd, 0o600)

	auth := fmt.Sprintf(`auth = "plain[passwd=%s/ocpasswd]"`, dir)
	s.ocBin = OcservBin
	if opt.SSO {
		a, err := s.setupSSO(dir, port)
		if err != nil {
			return nil, err
		}
		auth = a
	}
	if opt.OTP {
		// TOTP (RFC 6238, 30 s) through ocserv's HOTP/TOTP users file
		// (liboath format); generated at runtime.
		s.OTPSecret = randHex(20)
		otp := filepath.Join(dir, "otp")
		if err := os.WriteFile(otp, []byte(fmt.Sprintf("HOTP/T30 %s - %s\n", s.User, s.OTPSecret)), 0o600); err != nil {
			return nil, err
		}
		auth = fmt.Sprintf(`auth = "plain[passwd=%s/ocpasswd,otp=%s]"`, dir, otp)
	}
	if opt.CertAuth {
		// The client certificate's CN is the user name.
		cert, key, err := p.clientFor(s.User)
		if err != nil {
			return nil, err
		}
		s.ClientCert, s.ClientKey, s.ClientP12 = filepath.Join(dir, "client.pem"), filepath.Join(dir, "client.key"), filepath.Join(dir, "client.p12")
		if err := os.WriteFile(s.ClientCert, cert, 0o600); err != nil {
			return nil, err
		}
		if err := os.WriteFile(s.ClientKey, key, 0o600); err != nil {
			return nil, err
		}
		// PKCS#12 without a passphrase (OpenSSL 3 defaults: AES-256-CBC,
		// PBKDF2, empty password).
		if out, err := exec.Command("openssl", "pkcs12", "-export", "-in", s.ClientCert, "-inkey", s.ClientKey,
			"-out", s.ClientP12, "-passout", "pass:").CombinedOutput(); err != nil {
			return nil, fmt.Errorf("openssl pkcs12: %v: %s", err, out)
		}
		os.Chmod(s.ClientP12, 0o600)
		auth = fmt.Sprintf("auth = \"certificate\"\nca-cert = %s/ca.pem\ncert-user-oid = 2.5.4.3", dir)
	}
	var extra strings.Builder
	if opt.IPv6 {
		fmt.Fprintf(&extra, "ipv6-network = fd00:202:%d::/112\nipv6-subnet-prefix = 128\n", index)
	}
	for _, r := range opt.Routes {
		fmt.Fprintf(&extra, "route = %s\n", r)
	}
	for _, r := range opt.NoRoutes {
		fmt.Fprintf(&extra, "no-route = %s\n", r)
	}
	for _, d := range opt.SplitDNS {
		fmt.Fprintf(&extra, "split-dns = %s\n", d)
	}
	if opt.SessionTimeout > 0 {
		fmt.Fprintf(&extra, "session-timeout = %d\n", opt.SessionTimeout)
	}
	domains := "lab.test"
	if len(opt.Domains) > 0 {
		domains = strings.Join(opt.Domains, " ")
	}

	conf := fmt.Sprintf(`# vpncell test lab server %[1]s (ocserv 1.3, DESIGN.md §4.5.10 OC1, OC3)
%[5]s
listen-host = 127.0.0.1
tcp-port = %[3]d
udp-port = %[3]d
run-as-user = nobody
run-as-group = nogroup
socket-file = %[2]s/ocserv.sock
occtl-socket-file = %[2]s/occtl.sock
use-occtl = true
pid-file = %[2]s/ocserv.pid
use-utmp = false
server-cert = %[2]s/server.pem
server-key = %[2]s/server.key
isolate-workers = false
max-clients = 16
max-same-clients = 4
keepalive = 30
dpd = 20
mobile-dpd = 60
try-mtu-discovery = false
cookie-timeout = 300
persistent-cookies = false
deny-roaming = false
rekey-time = 172800
rekey-method = ssl
device = vclaboc
predictable-ips = true
ipv4-network = 10.202.%[4]d.0/24
dns = 10.99.0.53
default-domain = %[6]s
tunnel-all-dns = true
ping-leases = false
cisco-client-compat = true
dtls-legacy = true
# variant (IPv6, split routes, split DNS, session timeout; none: IPv4 only,
# full tunnel)
%[7]s`, name, dir, s.Port, index, auth, domains, extra.String())
	confPath := filepath.Join(dir, "ocserv.conf")
	if err := os.WriteFile(confPath, []byte(conf), 0o600); err != nil {
		return nil, err
	}

	os.Remove(filepath.Join(dir, "ocserv.log")) // a log of an earlier run with this name
	if err := s.startOcserv(); err != nil {
		return nil, err
	}
	nsAddr := net.JoinHostPort("127.0.0.1", fmt.Sprint(s.Port))
	hostAddr := net.JoinHostPort(s.Gateway, fmt.Sprint(s.Port))
	f, err := newForwarder(name, hostAddr, nsAddr, true, true)
	if err != nil {
		// A wildcard listener on the same port in the host namespace
		// (a web server on *:443, QUIC on UDP 443) takes 127.0.99.x too.
		return nil, fmt.Errorf("ocserv lab server %s: forwarder on %s (TCP and UDP) in the host namespace: %w; "+
			"if another service listens on port %d there, set Lab.OcservHostPort to a free port", name, hostAddr, err, s.Port)
	}
	s.fwd = append(s.fwd, f)
	return s, nil
}

// startOcserv starts ocserv with the server's config in its lab namespace
// and waits until it accepts TCP inside the namespace. The log is appended
// to.
func (s *Server) startOcserv() error {
	dir := s.Dir()
	logf, err := os.OpenFile(filepath.Join(dir, "ocserv.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer logf.Close()
	// ip netns exec execs ocserv (no fork), so the process is ocserv's main
	// process. Only what ocserv needs from the environment.
	oc := exec.Command("ip", "netns", "exec", NetnsPrefix+s.Name, s.ocBin, "-f", "--log-stderr", "-c", filepath.Join(dir, "ocserv.conf"))
	oc.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C"}
	oc.Stdout, oc.Stderr = logf, logf
	pr, err := startProc(oc)
	if err != nil {
		return err
	}
	s.procs = append([]*proc{pr}, s.procs...)
	exited := pr.done

	// Ready when ocserv accepts TCP on 127.0.0.1:<port> inside the namespace.
	nsAddr := net.JoinHostPort("127.0.0.1", fmt.Sprint(s.Port))
	ready := false
	for i := 0; i < 100 && !ready; i++ {
		select {
		case <-exited:
			i = 100
			continue
		default:
		}
		inNS(s.Name, func() error {
			c, err := net.DialTimeout("tcp", nsAddr, time.Second)
			if err == nil {
				c.Close()
				ready = true
			}
			return nil
		})
		if !ready {
			time.Sleep(100 * time.Millisecond)
		}
	}
	if !ready {
		log, _ := os.ReadFile(filepath.Join(dir, "ocserv.log"))
		return fmt.Errorf("ocserv lab server %s did not come up:\n%s", s.Name, log)
	}
	return nil
}

// RotateKey gives the gateway a new server key and certificate and
// restarts ocserv (its sessions end; clients reconnect and meet the new
// key). It returns the new pin.
func (s *Server) RotateKey() (string, error) {
	if s.Kind != "ocserv" || len(s.procs) == 0 {
		return "", fmt.Errorf("%s is not an ocserv lab server", s.Name)
	}
	p, err := newPKI(s.Name)
	if err != nil {
		return "", err
	}
	pin, err := pinSHA256(p.srvCert)
	if err != nil {
		return "", err
	}
	// A hard stop (no goodbye to the clients), as the client sees a gateway
	// whose key was replaced and restarted.
	killNS(s.Name) // ocserv, sec-mod and workers
	<-s.procs[0].done
	s.procs = s.procs[1:]
	for f, b := range map[string][]byte{"server.pem": p.srvCert, "server.key": p.srvKey} {
		if err := os.WriteFile(filepath.Join(s.Dir(), f), b, 0o600); err != nil {
			return "", err
		}
	}
	if err := s.startOcserv(); err != nil {
		return "", err
	}
	s.Pin = pin
	return pin, nil
}

// BlockUDP drops (on) or passes (off) UDP to the gateway's port inside its
// lab namespace, so DTLS fails and openconnect falls back to TLS. The rule
// lives in the lab namespace only.
func (s *Server) BlockUDP(on bool) error {
	var script string
	if on {
		// Both directions: a one-way block leaves the client receiving the
		// server's DTLS packets, so it never judges DTLS dead.
		script = fmt.Sprintf("table inet vclab_block {\n chain input {\n  type filter hook input priority 0; policy accept;\n  udp dport %[1]d drop\n }\n chain output {\n  type filter hook output priority 0; policy accept;\n  udp sport %[1]d drop\n }\n}\n", s.Port)
	} else {
		script = "delete table inet vclab_block\n"
	}
	cmd := exec.Command("ip", "netns", "exec", NetnsPrefix+s.Name, "nft", "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("nft in %s: %v: %s", s.Name, err, out)
	}
	return nil
}

// OcservPID returns the pid of the server's ocserv main process.
func (s *Server) OcservPID() int {
	if s.Kind != "ocserv" || len(s.procs) == 0 {
		return 0
	}
	return s.procs[0].cmd.Process.Pid
}

// Dir is the server's directory (config, logs, generated files).
func (s *Server) Dir() string { return filepath.Join(s.lab.Dir, "servers", s.Name) }

// pinSHA256 returns the openconnect --servercert pin of a PEM certificate:
// "pin-sha256:" and the base64 SHA-256 of its SubjectPublicKeyInfo.
func pinSHA256(certPEM []byte) (string, error) {
	b, _ := pem.Decode(certPEM)
	if b == nil {
		return "", fmt.Errorf("no PEM certificate")
	}
	c, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(c.RawSubjectPublicKeyInfo)
	return "pin-sha256:" + base64.StdEncoding.EncodeToString(sum[:]), nil
}

func randHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// randPassword returns a random test password (no shell or config
// metacharacters).
func randPassword() string {
	b := make([]byte, 18)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}
