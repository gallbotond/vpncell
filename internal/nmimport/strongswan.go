package nmimport

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/BurntSushi/toml"
	"github.com/gallbotond/vpncell/internal/profile"
)

// NetworkManager-strongswan (IK6, DESIGN.md §10.2). The keys are those of the
// plugin 1.6.4 (properties/nm-strongswan.c) and of charon-nm 6.0.4
// (src/charon-nm/nm/nm_service.c), which decides what they mean. The result
// is a vpncell IKEv2 import file, so that the import goes through the same
// checks as a file. No secret is read from NetworkManager.

const strongswanSvc = "org.freedesktop.NetworkManager.strongswan"

// StrongSwan is what a NetworkManager-strongswan connection maps to.
type StrongSwan struct {
	Server, RemoteID, LocalID string
	Auth                      string // the profile's auth
	EAPIdentity               string
	CA, Cert, Key             string // paths NetworkManager keeps them at
	RemoteTS, IKE, ESP        []string
	// ReusePassword: NetworkManager keeps the password, so it is not a
	// one-time code.
	ReusePassword bool
	NotCarried    []string
}

// The names the files get in the rendered import file: the user's paths do
// not end up in it.
const (
	SSCAFile       = "ca.pem"
	SSCertFile     = "client.pem"
	SSKeyFile      = "client.key"
	SSPSKFile      = "psk"
	SSPasswordFile = "password"
)

var ssKnown = map[string]bool{
	"address": true, "server-port": true, "certificate": true, "remote-identity": true, "method": true,
	"cert-source": true, "usercert": true, "userkey": true, "user": true, "local-identity": true,
	"password-flags": true, "virtual": true, "encap": true, "ipcomp": true, "proposal": true, "ike": true,
	"esp": true, "local-ts": true, "remote-ts": true,
}

// StrongSwanFromNM maps a NetworkManager-strongswan `vpn.data`. It refuses
// what vpncell cannot do the same way, and notes what it does not carry over.
func StrongSwanFromNM(data map[string]string) (*StrongSwan, error) {
	var rej, unknown, notes []string
	for k := range data {
		if !ssKnown[k] {
			unknown = append(unknown, safeText(k))
		}
	}
	sort.Strings(unknown)
	if len(unknown) > 0 {
		rej = append(rej, "vpn.data has settings vpncell does not know how to import: "+strings.Join(unknown, ", "))
	}
	// charon-nm compares with "yes" only.
	on := func(k string) bool { return data[k] == "yes" }
	list := func(k string) []string {
		var out []string
		for _, s := range strings.Split(data[k], ";") {
			if s = strings.TrimSpace(s); s != "" {
				out = append(out, s)
			}
		}
		return out
	}

	s := &StrongSwan{Server: data["address"], RemoteID: data["remote-identity"], LocalID: data["local-identity"],
		CA: data["certificate"], RemoteTS: list("remote-ts")}
	if s.Server == "" {
		rej = append(rej, "vpn.data has no address")
	}
	if p := data["server-port"]; p != "" && p != "0" && p != "500" {
		rej = append(rej, fmt.Sprintf("server-port %s: vpncell uses the IKE ports 500 and 4500 only", safeText(p)))
	}
	if s.RemoteID == "%any" {
		s.RemoteID = "" // charon-nm then uses the address, too
	}

	method := data["method"]
	source := data["cert-source"]
	switch method {
	case "cert", "key":
		s.Auth = profile.IKEAuthPubkey
	case "agent", "smartcard": // plugin versions before cert-source
		s.Auth, source = profile.IKEAuthPubkey, method
	case "eap-tls":
		s.Auth = profile.IKEAuthEAPTLS
	case "eap":
		s.Auth = profile.IKEAuthEAPMSCHAPv2
	case "psk":
		s.Auth = profile.IKEAuthPSK
	case "":
		rej = append(rej, "vpn.data has no method")
	default:
		rej = append(rej, fmt.Sprintf("method %s is not supported", safeText(method)))
	}
	switch s.Auth {
	case profile.IKEAuthPubkey, profile.IKEAuthEAPTLS:
		switch source {
		case "", "file", "cert", "key", "eap-tls":
			s.Cert, s.Key = data["usercert"], data["userkey"]
			if s.Cert == "" || s.Key == "" {
				rej = append(rej, "the connection has no certificate file and key file (usercert, userkey)")
			}
		case "smartcard":
			rej = append(rej, "the private key is on a smart card, which is not supported")
		case "agent":
			rej = append(rej, "the private key is in an SSH agent, which is not supported (vpncell needs a key file)")
		default:
			rej = append(rej, fmt.Sprintf("cert-source %s is not supported", safeText(source)))
		}
	case profile.IKEAuthEAPMSCHAPv2:
		s.EAPIdentity = data["user"]
		if s.LocalID == s.EAPIdentity {
			s.LocalID = "" // the default
		}
		// 0: in the connection, 1: in the user's keyring; 2: always ask,
		// 4: not needed.
		f := data["password-flags"]
		s.ReusePassword = f == "" || f == "0" || f == "1"
		notes = append(notes, "any EAP method: NetworkManager takes the one the gateway asks for, a vpncell profile names one (--auth eap-mschapv2, the default, or --auth eap-gtc)")
	case profile.IKEAuthPSK:
		if s.LocalID == "" {
			s.LocalID = data["user"] // charon-nm's order
		}
	}
	if s.Auth != profile.IKEAuthPSK && s.Auth != "" && s.RemoteID == "" {
		notes = append(notes, "loose identity check: NetworkManager accepts any identity of the gateway if its certificate also has the address; vpncell expects the address itself (set remote_id in the profile if the gateway sends another one)")
	}

	if v := list("local-ts"); len(v) > 0 {
		if on("virtual") {
			notes = append(notes, "local-ts: vpncell always uses the virtual IP the gateway gives")
		} else {
			rej = append(rej, "local-ts without a virtual IP connects a network behind this computer to the gateway; vpncell needs a virtual IP")
		}
	} else if s.Auth != "" && !on("virtual") {
		notes = append(notes, "virtual = no: vpncell always asks the gateway for a virtual IP")
	}
	if on("encap") {
		notes = append(notes, "encap: vpncell uses UDP encapsulation only when there is a NAT")
	}
	if on("ipcomp") {
		notes = append(notes, "ipcomp: vpncell does not use IP compression")
	}
	ike, esp := list("ike"), list("esp")
	if on("proposal") {
		s.IKE, s.ESP = ike, esp
	} else if len(ike)+len(esp) > 0 {
		notes = append(notes, "ike, esp: the custom proposals are switched off in NetworkManager (proposal = no)")
	}
	if len(rej) > 0 {
		return nil, errors.New(strings.Join(rej, "; "))
	}
	sort.Strings(notes)
	s.NotCarried = notes
	return s, nil
}

// SetAuth chooses the EAP method of a password login (`--auth`):
// NetworkManager does not say which one the gateway wants.
func (s *StrongSwan) SetAuth(auth string) error {
	if !profile.IKEPasswordAuth(s.Auth) {
		return fmt.Errorf("--auth chooses the EAP method of a password login; this connection's login is %s", s.Auth)
	}
	if !profile.IKEPasswordAuth(auth) {
		return fmt.Errorf("--auth %s is not supported here (supported: %s, %s)", safeText(auth), profile.IKEAuthEAPMSCHAPv2, profile.IKEAuthEAPGTC)
	}
	s.Auth = auth
	return nil
}

// Render writes the vpncell IKEv2 import file (DESIGN.md §10.2).
// storedPassword: the administrator gives a password file; otherwise the
// user types the password.
func (s *StrongSwan) Render(storedPassword bool) (string, error) {
	f := struct {
		Server       string   `toml:"server"`
		RemoteID     string   `toml:"remote_id,omitempty"`
		LocalID      string   `toml:"local_id,omitempty"`
		Auth         string   `toml:"auth"`
		EAPIdentity  string   `toml:"eap_identity,omitempty"`
		Login        string   `toml:"login,omitempty"`
		ReusePW      bool     `toml:"reuse_password,omitempty"`
		PasswordFile string   `toml:"password_file,omitempty"`
		PSKFile      string   `toml:"psk_file,omitempty"`
		CA           string   `toml:"ca,omitempty"`
		Cert         string   `toml:"cert,omitempty"`
		Key          string   `toml:"key,omitempty"`
		RemoteTS     []string `toml:"remote_ts,omitempty"`
		IKE          []string `toml:"ike_proposals,omitempty"`
		ESP          []string `toml:"esp_proposals,omitempty"`
	}{Server: s.Server, RemoteID: s.RemoteID, LocalID: s.LocalID, Auth: s.Auth, EAPIdentity: s.EAPIdentity,
		RemoteTS: s.RemoteTS, IKE: s.IKE, ESP: s.ESP}
	keys, _ := profile.IKEAuthKeys(s.Auth)
	for _, k := range keys {
		switch k {
		case "ca":
			f.CA = SSCAFile
		case "cert":
			f.Cert = SSCertFile
		case "key":
			f.Key = SSKeyFile
		case "psk_file":
			f.PSKFile = SSPSKFile
		case "password_file":
			if storedPassword {
				f.PasswordFile = SSPasswordFile
			} else {
				f.Login, f.ReusePW = profile.LoginInteractive, s.ReusePassword
			}
		}
	}
	var b bytes.Buffer
	b.WriteString("# Generated by vpncell from a NetworkManager connection.\n")
	if err := toml.NewEncoder(&b).Encode(f); err != nil {
		return "", err
	}
	return b.String(), nil
}

// NeedsKey reports whether the login uses this credential key of the
// import file ("ca", "cert", "psk_file", …).
func (s *StrongSwan) NeedsKey(key string) bool {
	keys, _ := profile.IKEAuthKeys(s.Auth)
	return slices.Contains(keys, key)
}
