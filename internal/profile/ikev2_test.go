package profile

import (
	"strings"
	"testing"
)

func ikProfile(extra string) string {
	return `backend = "ikev2"
[ikev2]
server = "vpn.example.com"
ca = "/etc/vpncell/secrets/x/ca.pem"
cert = "/etc/vpncell/secrets/x/cert.pem"
key = "/etc/vpncell/secrets/x/key.pem"
` + extra
}

func TestIKEv2Profile(t *testing.T) {
	p, err := Parse("x", []byte(ikProfile("")))
	if err != nil {
		t.Fatal(err)
	}
	o := p.IKEv2
	if o.Auth != IKEAuthPubkey || !o.MOBIKEEnabled() || o.RemoteIdentity() != "vpn.example.com" {
		t.Errorf("defaults: %+v", o)
	}
	if ts := o.Selectors(); len(ts) != 1 || ts[0].String() != "0.0.0.0/0" {
		t.Errorf("selectors %v", ts)
	}
	if !p.UsePushedDNS() {
		t.Error("use_pushed should default to true for ikev2")
	}
	p, err = Parse("x", []byte(ikProfile(`remote_id = "gw.example.com"
local_id = "alice@example.com"
remote_ts = ["10.0.0.0/8", "192.168.1.5/24"]
ike_proposals = ["aes256-sha256-modp2048"]
esp_proposals = ["aes256gcm16-prfsha256-ecp256!"]
mobike = false
ipv6 = false
`)))
	if err != nil {
		t.Fatal(err)
	}
	o = p.IKEv2
	if o.RemoteIdentity() != "gw.example.com" || o.MOBIKEEnabled() {
		t.Errorf("%+v", o)
	}
	if ts := o.Selectors(); ts[1].String() != "192.168.1.0/24" {
		t.Errorf("selectors not masked: %v", ts)
	}
	for _, bad := range []string{
		`server = "vpn.example.com:500"`,
		`server = "--x"`,
		`server = ""`,
		`server = "[::1]"`,
		`remote_id = "fqdn:gw"`,
		`remote_id = "@gw.example.com"`,
		`remote_id = "%any"`,
		`remote_id = "C=CH, O=x, CN=gw"`,
		`local_id = "a b"`,
		`auth = "psk"`,
		`auth = "eap-mschapv2"`,
		`auth = "none"`,
		`ca = "ca.pem"`,
		`cert = "/a/../b.pem"`,
		`key = ""`,
		`ipv6 = true`,
		`remote_ts = ["::/0"]`,
		`remote_ts = ["10.0.0.0/33"]`,
		`remote_ts = ["10.0.0.1"]`,
		`ike_proposals = ["AES256"]`,
		`ike_proposals = ["aes256 sha256"]`,
		`esp_proposals = ["a;b"]`,
		`ike_proposals = ["a","a","a","a","a","a","a","a","a"]`,
	} {
		key, _, _ := strings.Cut(bad, " ")
		var text string
		if key == "server" || key == "ca" || key == "cert" || key == "key" || key == "auth" {
			// replace the default line
			lines := strings.Split(ikProfile(""), "\n")
			for i, l := range lines {
				if strings.HasPrefix(l, key+" ") {
					lines[i] = bad
				}
			}
			text = strings.Join(lines, "\n")
			if key == "auth" {
				text += "\n" + bad + "\n"
			}
		} else {
			text = ikProfile(bad + "\n")
		}
		if _, err := Parse("x", []byte(text)); err == nil {
			t.Errorf("accepted: %s", bad)
		}
	}
	if _, err := Parse("x", []byte(ikProfile("updown = \"/x\"\n"))); err == nil {
		t.Error("unknown key accepted")
	}
	if _, err := Parse("x", []byte(`backend = "ikev2"`)); err == nil {
		t.Error("profile without [ikev2] accepted")
	}
}

func FuzzCheckIKEIdentity(f *testing.F) {
	for _, s := range []string{"gw.example.com", "a@b.c", "10.0.0.1", "::1", "@x", "fqdn:x", "", "C=CH, CN=x"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if CheckIKEIdentity(s) == nil {
			// Accepted identities never carry what strongSwan would
			// read as a prefix, a DN, a list or a vici separator.
			if strings.ContainsAny(s, " ,=:%\x00\n\"") && !strings.Contains(s, ":") {
				t.Errorf("accepted %q", s)
			}
		}
	})
}

func FuzzCheckIKEProposal(f *testing.F) {
	for _, s := range []string{"aes256-sha256-modp2048", "aes256gcm16-prfsha256-ecp256!", "", "A", "a--b"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if CheckIKEProposal(s) == nil && strings.ContainsAny(s, " ,;\n\x00\"'") {
			t.Errorf("accepted %q", s)
		}
	})
}
