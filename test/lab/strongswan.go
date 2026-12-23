package lab

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/strongswan/govici/vici"
)

// CharonBin is strongSwan's IKE daemon from Ubuntu's charon-systemd 6.0.4.
// strongswan*.service and ipsec.service stay masked: the lab runs its own
// charons, never the system's.
//
// Run it only through StartCharon (ip netns exec into a lab namespace, with
// STRONGSWAN_CONF). It ignores its arguments: "charon-systemd --version"
// starts a charon in the calling namespace with /etc/strongswan.conf, which
// on the host adds "ip rule ... lookup 220", binds UDP 500/4500, loads
// resolve and writes xfrm_acq_expires (seen on 2026-11-29). Ask dpkg-query
// for its version.
const CharonBin = "/usr/sbin/charon-systemd"

// CharonPlugins is the explicit plugin list of DESIGN.md §4.6.3, for every
// lab charon. Nothing that changes host state can load: no resolve (it
// calls resolvconf, which is resolvectl on Ubuntu 26.04, i.e. the host's
// systemd-resolved over D-Bus, even from a lab namespace), no bypass-lan,
// connmark, farp, dhcp. The responder's pools come over vici, so no attr.
const CharonPlugins = "random nonce openssl pem pkcs1 pkcs8 x509 revocation constraints pubkey socket-default kernel-netlink vici updown eap-identity eap-mschapv2 eap-tls eap-gtc"

// serverPlugins is what the responder's side of EAP-GTC needs besides: it
// checks the password against the shared EAP secrets (the default is PAM).
const serverPlugins = " xauth-generic"

// IKE side of a strongSwan lab server: the responder's namespace and a
// second lab namespace, the "host side", where a client's charon runs (the
// stand-in for the host namespace, as in the IK0 spike), joined by a veth
// pair. IPv4 here; AddIKELogins adds IPv6.
const (
	IKEServerAddr = "198.51.100.1"
	IKEHostAddr   = "198.51.100.2"
)

// Charon is a charon-systemd process in a lab namespace with its own
// strongswan.conf, vici socket and log file, all in its directory. It uses
// no pid file and no file under the default piddir (/run): charon-systemd
// writes none, and every socket path is set.
type Charon struct {
	Name string // file prefix in Dir
	NS   string // full namespace name
	Dir  string
	proc *proc
	sess *vici.Session
}

// Socket is the charon's vici socket.
func (c *Charon) Socket() string { return filepath.Join(c.Dir, c.Name+".vici") }

// LogPath is the charon's log file.
func (c *Charon) LogPath() string { return filepath.Join(c.Dir, c.Name+".log") }

// PID is the charon's process ID.
func (c *Charon) PID() int { return c.proc.cmd.Process.Pid }

// charonConf is the strongswan.conf of DESIGN.md §4.6.3 (random or given
// IKE ports, no routes, no virtual IPs installed, routing_table = 0 so no
// "ip rule ... lookup 220", the explicit plugin list, pushed DNS to the
// updown hook), with logging to a file and the vici socket in the lab
// directory. It does not include /etc/strongswan.d.
func (c *Charon) conf(port, portNATT int) string {
	return fmt.Sprintf(`# vpncell test lab charon %[1]s (DESIGN.md §4.6.3)
charon-systemd {
  journal {
    default = -1
  }
  filelog {
    lab {
      path = %[2]s
      # a new log per start, every line written at once (tests read it)
      append = no
      flush_line = yes
      time_format = %%T
      default = 1
      knl = 2
      cfg = 2
    }
  }
}
charon {
  load_modular = no
  load = %[3]s
  port = %[4]d
  port_nat_t = %[5]d
  install_routes = no
  install_virtual_ip = no
  routing_table = 0
  plugins {
    vici {
      socket = unix://%[6]s
    }
    updown {
      dns_handler = yes
    }
    eap-gtc {
      backend = generic
    }
  }
}
`, c.Name, c.LogPath(), CharonPlugins+serverPlugins, port, portNATT, c.Socket())
}

// StartCharon starts charon-systemd in the namespace ns (full name) with
// its files in dir, IKE on port and portNATT (0: random ports), and
// connects to its vici socket.
func StartCharon(ns, dir, name string, port, portNATT int) (*Charon, error) {
	// Never outside a lab namespace: a charon in the host namespace would
	// change its XFRM state and policies.
	if !strings.HasPrefix(ns, NetnsPrefix) {
		return nil, fmt.Errorf("charon %s: %q is not a lab namespace", name, ns)
	}
	if err := CheckNetns(ns); err != nil {
		return nil, fmt.Errorf("charon %s: %w", name, err)
	}
	c := &Charon{Name: name, NS: ns, Dir: dir}
	confPath := filepath.Join(dir, name+".conf")
	if err := os.WriteFile(confPath, []byte(c.conf(port, portNATT)), 0o600); err != nil {
		return nil, err
	}
	os.Remove(c.Socket())
	out, err := os.Create(filepath.Join(dir, name+".stdout"))
	if err != nil {
		return nil, err
	}
	defer out.Close()
	cmd := exec.Command("ip", "netns", "exec", ns, CharonBin)
	// Only what charon needs: no inherited desktop or sudo variables.
	cmd.Env = []string{"STRONGSWAN_CONF=" + confPath, "PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C"}
	cmd.Stdout, cmd.Stderr = out, out
	if c.proc, err = startProc(cmd); err != nil {
		return nil, err
	}
	os.WriteFile(filepath.Join(dir, name+".pid"), []byte(fmt.Sprintln(c.PID())), 0o600)
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-c.proc.done:
			deadline = time.Time{}
			continue
		default:
		}
		if s, err := vici.NewSession(vici.WithSocketPath(c.Socket())); err == nil {
			c.sess = s
			return c, nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	c.Stop()
	log, _ := os.ReadFile(c.LogPath())
	so, _ := os.ReadFile(filepath.Join(dir, name+".stdout"))
	return nil, fmt.Errorf("charon %s in %s: vici socket did not appear\n%s%s", name, ns, log, so)
}

// Stop closes the vici session and stops charon (SIGTERM, then SIGKILL).
// SAs and policies of a killed charon stay in its namespace's kernel
// tables until the namespace is deleted.
func (c *Charon) Stop() {
	if c.sess != nil {
		c.sess.Close()
		c.sess = nil
	}
	if c.proc != nil {
		c.proc.stop()
		c.proc = nil
	}
}

// Msg builds a vici message from key/value pairs (values: string,
// []string or *vici.Message).
func Msg(kv ...any) (*vici.Message, error) {
	m := vici.NewMessage()
	for i := 0; i+1 < len(kv); i += 2 {
		if err := m.Set(kv[i].(string), kv[i+1]); err != nil {
			return nil, fmt.Errorf("vici message %v: %w", kv[i], err)
		}
	}
	return m, nil
}

// Call sends one vici command and fails on an error reply.
func (c *Charon) Call(cmd string, in *vici.Message) (*vici.Message, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	out, err := c.sess.Call(ctx, cmd, in)
	if err != nil {
		return out, fmt.Errorf("%s %s: %v", c.Name, cmd, err)
	}
	if out != nil && out.Get("success") == "no" {
		return out, fmt.Errorf("%s %s: %v", c.Name, cmd, out.Get("errmsg"))
	}
	return out, nil
}

// call is Call with a message built from key/value pairs.
func (c *Charon) call(cmd string, kv ...any) error {
	m, err := Msg(kv...)
	if err != nil {
		return err
	}
	_, err = c.Call(cmd, m)
	return err
}

// IKEPKI is a lab IKE CA with a gateway and a client certificate (PEM,
// identities as DNS SANs), generated at runtime.
type IKEPKI struct {
	CACert, CAKey         []byte
	ServerCert, ServerKey []byte
	ClientCert, ClientKey []byte
}

// NewIKEPKI generates a CA "vclab-ike-ca-<name>" and certificates for
// serverID and clientID. AddStrongSwan uses one per server; tests use a
// second one for credentials the server must refuse.
// The keys are ECDSA P-256.
func NewIKEPKI(name, serverID, clientID string) (*IKEPKI, error) {
	return newIKEPKI(name, serverID, clientID, false)
}

// newIKEPKI is NewIKEPKI with RSA 2048 keys if useRSA is set.
func newIKEPKI(name, serverID, clientID string, useRSA bool) (*IKEPKI, error) {
	newKey := func() (crypto.Signer, []byte, error) {
		if useRSA {
			k, err := rsa.GenerateKey(rand.Reader, 2048)
			if err != nil {
				return nil, nil, err
			}
			return k, pemBlock("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(k)), nil
		}
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, nil, err
		}
		der, err := x509.MarshalECPrivateKey(k)
		return k, pemBlock("EC PRIVATE KEY", der), err
	}
	now := time.Now().Add(-time.Hour)
	caKey, caKeyPEM, err := newKey()
	if err != nil {
		return nil, err
	}
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "vclab-ike-ca-" + name},
		NotBefore: now, NotAfter: now.Add(10 * 365 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caKey.Public(), caKey)
	if err != nil {
		return nil, err
	}
	ca, _ := x509.ParseCertificate(caDER)
	leaf := func(id string, serial int64, eku x509.ExtKeyUsage) ([]byte, []byte, error) {
		k, keyPEM, err := newKey()
		if err != nil {
			return nil, nil, err
		}
		t := &x509.Certificate{
			SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: id}, DNSNames: []string{id},
			NotBefore: now, NotAfter: now.Add(10 * 365 * 24 * time.Hour),
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{eku},
		}
		der, err := x509.CreateCertificate(rand.Reader, t, ca, k.Public(), caKey)
		if err != nil {
			return nil, nil, err
		}
		return pemBlock("CERTIFICATE", der), keyPEM, nil
	}
	p := &IKEPKI{CACert: pemBlock("CERTIFICATE", caDER), CAKey: caKeyPEM}
	if p.ServerCert, p.ServerKey, err = leaf(serverID, 2, x509.ExtKeyUsageServerAuth); err != nil {
		return nil, err
	}
	if p.ClientCert, p.ClientKey, err = leaf(clientID, 3, x509.ExtKeyUsageClientAuth); err != nil {
		return nil, err
	}
	return p, nil
}

// addIKEServer makes what every IKEv2 responder in the lab has: its
// namespace with the services, the "host side" namespace, the veth pair
// between them (IKEServerAddr, IKEHostAddr) and the return route to the
// virtual IPs. Remove deletes it all.
func (l *Lab) addIKEServer(kind, name string, index int) (*Server, error) {
	if err := checkIndex(kind, index); err != nil {
		return nil, err
	}
	s := &Server{Name: name, Kind: kind, Index: index, Port: 500, lab: l,
		SvcIP:      netip.AddrFrom4([4]byte{10, 99, 0, byte(100 + index)}),
		Pool4:      netip.MustParsePrefix(fmt.Sprintf("10.203.%d.0/24", index)),
		Gateway:    IKEServerAddr,
		HostSideNS: NetnsPrefix + name + "-h",
		ServerID:   "gw." + name + ".lab.test",
		ClientID:   "client." + name + ".lab.test",
	}
	if err := createNS(name); err != nil {
		return nil, err
	}
	l.Servers[name] = s
	if err := s.setupServices(); err != nil {
		return nil, err
	}
	if err := createNS(name + "-h"); err != nil {
		return nil, err
	}
	s.extraNS = append(s.extraNS, name+"-h")
	srvNS := NetnsPrefix + name
	for _, c := range [][]string{
		{"ip", "-n", s.HostSideNS, "link", "set", "lo", "up"},
		{"ip", "-n", srvNS, "link", "add", "ike0", "type", "veth", "peer", "name", "ike0", "netns", s.HostSideNS},
		{"ip", "-n", srvNS, "addr", "add", IKEServerAddr + "/24", "dev", "ike0"},
		{"ip", "-n", s.HostSideNS, "addr", "add", IKEHostAddr + "/24", "dev", "ike0"},
		{"ip", "-n", srvNS, "link", "set", "ike0", "up"},
		{"ip", "-n", s.HostSideNS, "link", "set", "ike0", "up"},
		// Return route to the virtual IPs: the responders install no
		// routes, the IPsec policy needs one to match.
		{"ip", "-n", srvNS, "route", "add", s.Pool4.String(), "via", IKEHostAddr},
	} {
		if out, err := exec.Command(c[0], c[1:]...).CombinedOutput(); err != nil {
			return nil, fmt.Errorf("%s: %v: %s", strings.Join(c, " "), err, out)
		}
	}
	return s, nil
}

// AddStrongSwan creates an IKEv2 lab responder (DESIGN.md §4.6.9 IK1):
// charon in the lab namespace vclab-<name>, certificate login against a CA
// generated at runtime, a virtual IPv4 pool 10.203.<index>.0/24, the lab
// DNS responder 10.99.0.53 in the configuration payload, full tunnel
// (local_ts 0.0.0.0/0).
//
// The responder listens on IKEServerAddr (UDP 500 and 4500) on a veth pair
// to a second lab namespace, s.HostSideNS (IKEHostAddr), where a client's
// charon runs. Both namespaces belong to the lab: the responder's SAs and
// policies, and the client's, never touch the host namespace.
//
// The client's files are in s.ClientDir: ca.pem (the CA to pin),
// client.pem and client.key; its identity is s.ClientID, the gateway's
// s.ServerID.
func (l *Lab) AddStrongSwan(name string, index int) (*Server, error) {
	s, err := l.addIKEServer("strongswan", name, index)
	if err != nil {
		return nil, err
	}
	srvNS := NetnsPrefix + name

	p, err := NewIKEPKI(name, s.ServerID, s.ClientID)
	if err != nil {
		return nil, err
	}
	dir := filepath.Join(l.Dir, "servers", name)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	s.ClientDir = filepath.Join(l.Dir, "clients", name)
	if err := os.MkdirAll(s.ClientDir, 0o700); err != nil {
		return nil, err
	}
	for f, b := range map[string][]byte{
		filepath.Join(dir, "ca.pem"): p.CACert, filepath.Join(dir, "server.pem"): p.ServerCert,
		filepath.Join(s.ClientDir, "ca.pem"): p.CACert, filepath.Join(s.ClientDir, "client.pem"): p.ClientCert,
		filepath.Join(s.ClientDir, "client.key"): p.ClientKey,
	} {
		if err := os.WriteFile(f, b, 0o600); err != nil {
			return nil, err
		}
	}

	c, err := StartCharon(srvNS, dir, "charon", 500, 4500)
	if err != nil {
		return nil, err
	}
	s.charons = append(s.charons, c)
	s.Responder = c
	pool := name + "-pool4"
	pm, err := Msg("addrs", s.Pool4.String(), "dns", []string{"10.99.0.53"})
	if err != nil {
		return nil, err
	}
	local, _ := Msg("auth", "pubkey", "id", s.ServerID, "certs", []string{string(p.ServerCert)})
	// The CA is pinned for this connection only (remote.cacerts), as
	// vpncell's client does (DESIGN.md §4.6.2).
	remote, _ := Msg("auth", "pubkey", "id", s.ClientID, "cacerts", []string{string(p.CACert)})
	child, _ := Msg("local_ts", []string{"0.0.0.0/0"})
	children, _ := Msg(name, child)
	conn, err := Msg(
		"version", "2",
		"local_addrs", []string{IKEServerAddr},
		"pools", []string{pool},
		"local", local,
		"remote", remote,
		"children", children,
	)
	if err != nil {
		return nil, err
	}
	if err := c.call("load-key", "type", "ecdsa", "data", string(p.ServerKey)); err != nil {
		return nil, err
	}
	if err := c.call("load-pool", pool, pm); err != nil {
		return nil, err
	}
	if err := c.call("load-conn", name, conn); err != nil {
		return nil, err
	}
	return s, nil
}

// CreateNamespace creates the lab namespace vclab-<name> with lo up, for a
// test's own client or profile stand-in. Cleanup removes it after an
// aborted run; the test deletes it with DeleteNamespace.
func CreateNamespace(name string) error {
	if err := createNS(name); err != nil {
		return err
	}
	if out, err := exec.Command("ip", "-n", NetnsPrefix+name, "link", "set", "lo", "up").CombinedOutput(); err != nil {
		return fmt.Errorf("lo up in %s: %v: %s", name, err, out)
	}
	return nil
}

// DeleteNamespace kills what runs in vclab-<name> and deletes it.
func DeleteNamespace(name string) {
	killNS(name)
	deleteNS(name)
}

// InNS runs fn on a thread inside the lab namespace vclab-<name>; the
// thread is discarded afterwards.
func InNS(name string, fn func() error) error { return inNS(name, fn) }

// ViciMessage is govici's message type, for callers of Msg and Call.
type ViciMessage = vici.Message

// IKEPorts are the responder's IKE ports: UDP 500, and 4500 for NAT
// traversal and ESP in UDP.
var IKEPorts = []int{500, 4500}

// RelayIKE makes the responder reachable from the real host namespace
// (DESIGN.md §4.6.10 item 6): vpncell's charon runs there, and the lab has
// no veth into it (that would add host routes). A UDP relay in the test
// process listens on UDP 500 and 4500 of the host loopback address
// 127.0.99.<index> and forwards each client's datagrams to the responder
// from the "host side" lab namespace, so the responder sees a client at
// IKEHostAddr. The relay changes the source address and port, so charon
// detects NAT, moves to port 4500 and uses ESP in UDP (`encap espinudp`);
// raw ESP is not tested here (the free-vm tests of IK4 cover it). No
// address and no route is added to the host namespace. It sets
// s.HostGateway to the address vpncell's profile uses as server.
func (s *Server) RelayIKE() error {
	if s.HostSideNS == "" {
		return fmt.Errorf("%s is not an IKEv2 lab server", s.Name)
	}
	if len(s.relay) > 0 {
		return nil
	}
	addr := fmt.Sprintf("127.0.99.%d", s.Index)
	for _, port := range IKEPorts {
		f, err := newForwarder(s.Name+"-h", net.JoinHostPort(addr, fmt.Sprint(port)), net.JoinHostPort(IKEServerAddr, fmt.Sprint(port)), false, true)
		if err != nil {
			s.StopIKERelay()
			return fmt.Errorf("IKEv2 lab server %s: UDP relay on %s:%d in the host namespace: %w (another service on that port?)", s.Name, addr, port, err)
		}
		s.relay = append(s.relay, f)
	}
	s.HostGateway = addr
	return nil
}

// RebindIKERelay gives the client a new address:port at the responder, as a
// NAT on the way does when it loses its mapping.
func (s *Server) RebindIKERelay() {
	for _, f := range s.relay {
		f.rebind()
	}
}

// StopIKERelay stops the relay: the responder becomes unreachable from the
// host namespace (the tunnel's SAs and the responder stay).
func (s *Server) StopIKERelay() {
	for _, f := range s.relay {
		f.Close()
	}
	s.relay = nil
}
