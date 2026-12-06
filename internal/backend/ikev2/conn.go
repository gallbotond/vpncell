package ikev2

import (
	"encoding/pem"
	"fmt"
	"os"
	"strings"

	"github.com/gallbotond/vpncell/internal/profile"
	"github.com/strongswan/govici/vici"
)

// Credentials are what the daemon reads from the profile's root-only files
// and gives to charon over vici (DESIGN.md §4.6.2): charon never reads a
// key file itself, and nothing is written for it.
type Credentials struct {
	CAs   []string // PEM, one certificate each: pinned per connection
	Certs []string // the client certificate first, then its chain
	Key   string   // PEM, unencrypted
}

// ReadCredentials reads the profile's CA, certificate and key files.
func ReadCredentials(p *profile.Profile) (*Credentials, error) {
	o := &p.IKEv2
	read := func(what, path string) ([]byte, error) {
		b, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", what, err)
		}
		return b, nil
	}
	ca, err := read("ca", o.CA)
	if err != nil {
		return nil, err
	}
	cert, err := read("cert", o.Cert)
	if err != nil {
		return nil, err
	}
	key, err := read("key", o.Key)
	if err != nil {
		return nil, err
	}
	c := &Credentials{CAs: splitCerts(ca), Certs: splitCerts(cert), Key: string(key)}
	if len(c.CAs) == 0 {
		return nil, fmt.Errorf("ca: no certificate in %s", o.CA)
	}
	if len(c.Certs) == 0 {
		return nil, fmt.Errorf("cert: no certificate in %s", o.Cert)
	}
	if !strings.Contains(c.Key, "PRIVATE KEY") {
		return nil, fmt.Errorf("key: no private key in %s", o.Key)
	}
	return c, nil
}

// splitCerts returns each PEM certificate of data as its own string.
func splitCerts(data []byte) []string {
	var out []string
	for {
		var b *pem.Block
		b, data = pem.Decode(data)
		if b == nil {
			return out
		}
		if b.Type == "CERTIFICATE" {
			out = append(out, string(pem.EncodeToMemory(b)))
		}
	}
}

// updownCommand is the child's updown script: the hook, given as a
// command line that charon runs through /bin/sh. The path is the daemon's
// own and the profile name was checked, so nothing here needs quoting.
func updownCommand(hook, profileName string) string {
	return hook + " ik-hook " + profileName
}

// BuildConn builds the vici load-conn message of a profile's connection
// (DESIGN.md §4.6.2): IKEv2, a virtual IPv4 address from the configuration
// payload, the profile's CA pinned in remote.cacerts, the client
// certificate inline, one child with the profile's if_id and the hook.
// charon never starts it by itself (start_action = none): the daemon
// initiates.
func BuildConn(p *profile.Profile, ifID uint32, hook string, c *Credentials) (*vici.Message, error) {
	o := &p.IKEv2
	local := vici.NewMessage()
	set := func(m *vici.Message, kv ...any) error {
		for i := 0; i < len(kv); i += 2 {
			if err := m.Set(kv[i].(string), kv[i+1]); err != nil {
				return fmt.Errorf("vici %v: %w", kv[i], err)
			}
		}
		return nil
	}
	if err := set(local, "auth", "pubkey", "certs", c.Certs); err != nil {
		return nil, err
	}
	if o.LocalID != "" {
		if err := set(local, "id", o.LocalID); err != nil {
			return nil, err
		}
	}
	remote := vici.NewMessage()
	if err := set(remote, "auth", "pubkey", "id", o.RemoteIdentity(), "cacerts", c.CAs); err != nil {
		return nil, err
	}
	var ts []string
	for _, pf := range o.Selectors() {
		ts = append(ts, pf.String())
	}
	child := vici.NewMessage()
	if err := set(child,
		"remote_ts", ts,
		"if_id_in", fmt.Sprint(ifID),
		"if_id_out", fmt.Sprint(ifID),
		"updown", updownCommand(hook, p.Name),
		"start_action", "none",
		"dpd_action", "restart",
		"close_action", "none",
	); err != nil {
		return nil, err
	}
	if len(o.ESPProposals) > 0 {
		if err := set(child, "esp_proposals", o.ESPProposals); err != nil {
			return nil, err
		}
	}
	children := vici.NewMessage()
	if err := set(children, ConnName(p.Name), child); err != nil {
		return nil, err
	}
	conn := vici.NewMessage()
	if err := set(conn,
		"version", "2",
		"remote_addrs", []string{o.Server},
		"vips", []string{"0.0.0.0"},
		"mobike", o.MOBIKEEnabled(),
		// Detect a dead gateway (dpd_action = restart acts on it).
		"dpd_delay", "30s",
		"local", local,
		"remote", remote,
		"children", children,
	); err != nil {
		return nil, err
	}
	if len(o.IKEProposals) > 0 {
		if err := set(conn, "proposals", o.IKEProposals); err != nil {
			return nil, err
		}
	}
	return conn, nil
}

// loadConnMessage wraps BuildConn's message in the load-conn envelope
// (the connection name is the key).
func loadConnMessage(p *profile.Profile, conn *vici.Message) (*vici.Message, error) {
	m := vici.NewMessage()
	if err := m.Set(ConnName(p.Name), conn); err != nil {
		return nil, err
	}
	return m, nil
}
