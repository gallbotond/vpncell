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
	// PSK (auth = psk) or Password (eap-mschapv2, eap-gtc; for login =
	// "interactive" it is what a user typed: Backend.Typed).
	PSK      string
	Password string
}

// ReadCredentials reads the files the profile's login uses. A password that
// is typed is not among them.
func ReadCredentials(p *profile.Profile) (*Credentials, error) {
	o := &p.IKEv2
	c := &Credentials{}
	for _, k := range o.CredentialKeys() {
		path := map[string]string{"ca": o.CA, "cert": o.Cert, "key": o.Key, "psk_file": o.PSKFile, "password_file": o.PasswordFile}[k]
		if path == "" {
			continue // eap_identity: not a file
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", k, err)
		}
		switch k {
		case "ca":
			if c.CAs = splitCerts(b); len(c.CAs) == 0 {
				return nil, fmt.Errorf("ca: no certificate in %s", path)
			}
		case "cert":
			if c.Certs = splitCerts(b); len(c.Certs) == 0 {
				return nil, fmt.Errorf("cert: no certificate in %s", path)
			}
		case "key":
			if c.Key = string(b); !strings.Contains(c.Key, "PRIVATE KEY") {
				return nil, fmt.Errorf("key: no private key in %s", path)
			}
		case "psk_file", "password_file":
			line, _, _ := strings.Cut(string(b), "\n")
			if line = strings.TrimSuffix(line, "\r"); line == "" {
				return nil, fmt.Errorf("%s: the first line of %s is empty", k, path)
			}
			if k == "psk_file" {
				c.PSK = line
			} else {
				c.Password = line
			}
		}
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
// (DESIGN.md §4.6.2, §4.6.7): IKEv2, virtual addresses from the
// configuration payload, the login, the profile's CA pinned in
// remote.cacerts, the client certificate inline, one child with the
// profile's if_id and the hook. charon never starts it by itself
// (start_action = none): the daemon initiates. No secret is in it.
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
	// How the gateway proves itself: its certificate, against the pinned
	// CA, for every login but psk.
	remote := vici.NewMessage()
	if err := set(remote, "id", o.RemoteIdentity()); err != nil {
		return nil, err
	}
	var err error
	if o.Auth == profile.IKEAuthPSK {
		err = set(remote, "auth", "psk")
	} else {
		err = set(remote, "auth", "pubkey", "cacerts", c.CAs)
	}
	if err != nil {
		return nil, err
	}
	if err := set(local, "auth", o.Auth); err != nil {
		return nil, err
	}
	if len(c.Certs) > 0 {
		if err := set(local, "certs", c.Certs); err != nil {
			return nil, err
		}
	}
	if o.EAPIdentity != "" {
		if err := set(local, "eap_id", o.EAPIdentity); err != nil {
			return nil, err
		}
	}
	if id := o.LocalIdentity(); id != "" {
		if err := set(local, "id", id); err != nil {
			return nil, err
		}
	}
	vips := []string{"0.0.0.0"}
	if o.WantIPv6() {
		vips = append(vips, "::")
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
		// A dead gateway: charon drops the IKE_SA, and the daemon brings the
		// profile up again. "restart" would try once, without a reason for
		// status, and has no password (secrets.go).
		"dpd_action", "clear",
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
		"vips", vips,
		"mobike", o.MOBIKEEnabled(),
		"dpd_delay", "30s",
		// How long before the end of the lifetime the gateway gives a login
		// (AUTH_LIFETIME, RFC 4478) charon logs in again. With a lifetime
		// below this it does so at once, again and again. The default is 10% of
		// the rekey time: 24 minutes (test/ikspike, TestRobustness).
		"over_time", "90s",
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
