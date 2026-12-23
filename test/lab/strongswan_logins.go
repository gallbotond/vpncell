package lab

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// The IK3 variants of the IKEv2 responder (#94, DESIGN.md §4.6.7): one
// connection per login method and per kind of answer, all in one charon,
// chosen by the gateway identity the client asks for.

// Outer IPv6 addresses of the responder and of the host side.
const (
	IKEServerAddr6 = "2001:db8:99::1"
	IKEHostAddr6   = "2001:db8:99::2"
	// IKEHostGateway6 is the host side of the IPv6 relay: the only IPv6
	// loopback address there is, so one responder at a time.
	IKEHostGateway6 = "::1"
)

// IKEVariant describes one more connection of an IKEv2 lab server.
// AddLibreswan knows Name, Auth (psk and pubkey), RSA, Over6, DNS6, LocalTS, NoIPv6 and
// ESPProposals (in libreswan's own notation).
type IKEVariant struct {
	Name string
	// Auth is the client's login: "psk", "eap-mschapv2", "eap-gtc", "eap-tls" or, for
	// libreswan, "pubkey".
	Auth string
	// RSA: RSA keys in the certificates instead of ECDSA (libreswan).
	RSA bool
	// Over6: the responder's IPv6 address instead of its IPv4 one
	// (libreswan: a connection has one address).
	Over6 bool
	// DNS6: the gateway pushes an IPv6 DNS server too (libreswan;
	// strongSwan always does when it has an IPv6 pool).
	DNS6 bool
	// LocalTS is what the gateway carries (default: everything, both
	// families); a client's wider request is narrowed to it.
	LocalTS []string
	// NoIPv6: no IPv6 pool. NoPool: no pool at all (the gateway answers
	// INTERNAL_ADDRESS_FAILURE).
	NoIPv6, NoPool bool
	// ESPProposals: the only ones the gateway accepts.
	ESPProposals []string
	// EAPOnly: the gateway leaves its certificate out and starts EAP at
	// once (RFC 5998), like someone in its place who has none.
	EAPOnly bool
	// NoEAPIdentity: the gateway sends no EAP identity request, so its
	// certificate and the MSCHAPv2 challenge come in one message.
	NoEAPIdentity bool
	// ReauthTime: the gateway limits how long a login is good for
	// (AUTH_LIFETIME) and ends the tunnel 10 s after that. "" for no limit.
	ReauthTime string
}

// IKELogin is what a client needs for a variant. The files are in Dir:
// ca.pem, client.pem, client.key and secret (the PSK or the password).
type IKELogin struct {
	IKEVariant
	ServerID string
	ClientID string // the identity in client.pem
	User     string // the PSK identity or the EAP user name
	Secret   string
	Dir      string
}

// addIKE6 adds the pool fd97:<index>::/112 and IPv6 between the two lab
// namespaces.
func (s *Server) addIKE6() error {
	srvNS := NetnsPrefix + s.Name
	s.Pool6 = netip.MustParsePrefix(fmt.Sprintf("fd97:%d::/112", s.Index))
	for _, c := range [][]string{
		{"ip", "-n", srvNS, "addr", "add", IKEServerAddr6 + "/64", "dev", "ike0", "nodad"},
		{"ip", "-n", s.HostSideNS, "addr", "add", IKEHostAddr6 + "/64", "dev", "ike0", "nodad"},
		{"ip", "-n", srvNS, "route", "add", s.Pool6.String(), "via", IKEHostAddr6},
	} {
		if out, err := exec.Command(c[0], c[1:]...).CombinedOutput(); err != nil {
			return fmt.Errorf("%s: %v: %s", strings.Join(c, " "), err, out)
		}
	}
	return nil
}

// newIKELogin makes a variant's identities, secret and certificates and
// writes the client's files.
func (s *Server) newIKELogin(v IKEVariant) (*IKELogin, *IKEPKI, error) {
	l := &IKELogin{IKEVariant: v, ServerID: v.Name + "." + s.Name + ".lab.test", ClientID: "client." + v.Name + ".lab.test",
		User: "user-" + v.Name, Dir: filepath.Join(s.lab.Dir, "clients", s.Name+"-"+v.Name)}
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return nil, nil, err
	}
	l.Secret = hex.EncodeToString(b)
	// A CA of its own per variant: a client must pin the right one.
	p, err := newIKEPKI(s.Name+"-"+v.Name, l.ServerID, l.ClientID, v.RSA)
	if err != nil {
		return nil, nil, err
	}
	if err := os.MkdirAll(l.Dir, 0o700); err != nil {
		return nil, nil, err
	}
	for f, b := range map[string][]byte{"ca.pem": p.CACert, "client.pem": p.ClientCert, "client.key": p.ClientKey, "secret": []byte(l.Secret + "\n")} {
		if err := os.WriteFile(filepath.Join(l.Dir, f), b, 0o600); err != nil {
			return nil, nil, err
		}
	}
	return l, p, nil
}

// AddIKELogins adds the variants to the responder, with an IPv6 pool
// fd97:<index>::/112 next to the IPv4 one, and IPv6 between the two lab
// namespaces.
func (s *Server) AddIKELogins(variants ...IKEVariant) (map[string]*IKELogin, error) {
	if s.Kind != "strongswan" {
		return nil, fmt.Errorf("%s is not a strongSwan lab server", s.Name)
	}
	if err := s.addIKE6(); err != nil {
		return nil, err
	}
	c := s.Responder
	pool4, pool6 := s.Name+"-pool4", s.Name+"-pool6"
	pm, err := Msg("addrs", s.Pool6.String(), "dns", []string{"fd99::53"})
	if err != nil {
		return nil, err
	}
	if err := c.call("load-pool", pool6, pm); err != nil {
		return nil, err
	}
	out := map[string]*IKELogin{}
	for _, v := range variants {
		l, p, err := s.newIKELogin(v)
		if err != nil {
			return nil, err
		}
		local, _ := Msg("auth", "pubkey", "id", l.ServerID, "certs", []string{string(p.ServerCert)})
		remote, _ := Msg("auth", v.Auth, "eap_id", "%any")
		secretType := "EAP"
		switch v.Auth {
		case "psk":
			local, _ = Msg("auth", "psk", "id", l.ServerID)
			remote, _ = Msg("auth", "psk", "id", l.User)
			secretType = "IKE"
		case "eap-tls":
			// The responder's side of EAP-TLS trusts global CAs only.
			if err := c.call("load-cert", "type", "X509", "flag", "CA", "data", string(p.CACert)); err != nil {
				return nil, err
			}
		case "eap-mschapv2", "eap-gtc":
		default:
			return nil, fmt.Errorf("variant %s: auth %q", v.Name, v.Auth)
		}
		if v.NoEAPIdentity {
			remote, _ = Msg("auth", v.Auth, "id", l.User)
		}
		if v.EAPOnly {
			local, _ = Msg("auth", v.Auth, "id", l.ServerID)
		}
		if v.Auth != "psk" {
			if err := c.call("load-key", "type", "ecdsa", "data", string(p.ServerKey)); err != nil {
				return nil, err
			}
		}
		if v.Auth != "eap-tls" {
			if err := c.call("load-shared", "id", s.Name+"-"+v.Name, "type", secretType, "data", l.Secret, "owners", []string{l.User, l.ServerID}); err != nil {
				return nil, err
			}
		}
		ts := v.LocalTS
		if len(ts) == 0 {
			ts = []string{"0.0.0.0/0", "::/0"}
		}
		child, _ := Msg("local_ts", ts)
		if len(v.ESPProposals) > 0 {
			child.Set("esp_proposals", v.ESPProposals)
		}
		children, _ := Msg(v.Name, child)
		conn, err := Msg("version", "2", "local", local, "remote", remote, "children", children)
		if err != nil {
			return nil, err
		}
		switch {
		case v.NoPool:
		case v.NoIPv6:
			conn.Set("pools", []string{pool4})
		default:
			conn.Set("pools", []string{pool4, pool6})
		}
		if v.ReauthTime != "" {
			for _, kv := range [][2]string{{"reauth_time", v.ReauthTime}, {"over_time", "10s"}, {"rand_time", "0s"}} {
				conn.Set(kv[0], kv[1])
			}
		}
		if err := c.call("load-conn", v.Name, conn); err != nil {
			return nil, err
		}
		out[v.Name] = l
	}
	return out, nil
}

// SetIKESecret changes the password a variant's gateway takes; "" takes it
// away: a one-time code that was used.
func (s *Server) SetIKESecret(l *IKELogin, secret string) error {
	id := s.Name + "-" + l.Name
	if err := s.Responder.call("unload-shared", "id", id); err != nil || secret == "" {
		return err
	}
	return s.Responder.call("load-shared", "id", id, "type", "EAP", "data", secret, "owners", []string{l.User, l.ServerID})
}

// RelayIKE6 is RelayIKE over IPv6: UDP 500 and 4500 of the host's ::1,
// forwarded to the responder's IPv6 address. StopIKERelay stops it too.
func (s *Server) RelayIKE6() error {
	for _, port := range IKEPorts {
		f, err := newForwarder(s.Name+"-h", net.JoinHostPort(IKEHostGateway6, fmt.Sprint(port)), net.JoinHostPort(IKEServerAddr6, fmt.Sprint(port)), false, true)
		if err != nil {
			s.StopIKERelay()
			return fmt.Errorf("IKEv2 lab server %s: UDP relay on [%s]:%d in the host namespace: %w (another service on that port?)", s.Name, IKEHostGateway6, port, err)
		}
		s.relay = append(s.relay, f)
	}
	return nil
}

// DropIKE ends a variant's tunnels at the responder without a word to the
// client, if the relay is stopped: a gateway that was restarted.
func (s *Server) DropIKE(variant string) error {
	c := s.Responder
	// "failed" only means that the client did not answer the DELETE in time.
	c.call("terminate", "ike", variant, "force", "yes", "timeout", "500")
	m, err := Msg("ike", variant)
	if err != nil {
		return err
	}
	for i := 0; i < 50; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		n := 0
		for _, e := range c.sess.CallStreaming(ctx, "list-sas", "list-sa", m) {
			if err = e; e != nil {
				break
			}
			n++
		}
		cancel()
		if err != nil {
			return err
		}
		if n == 0 {
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return fmt.Errorf("%s: the tunnel of %s is still there", s.Name, variant)
}
