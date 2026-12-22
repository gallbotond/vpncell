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
		`auth = "psk"`,          // with ca, cert and key, and no psk_file
		`auth = "eap-mschapv2"`, // with cert and key, and no user or password
		`auth = "none"`,
		`psk_file = "/etc/vpncell/secrets/x/psk"`, // not used with pubkey
		`password_file = "/etc/vpncell/secrets/x/password"`,
		`eap_identity = "bob"`,
		`ca = "ca.pem"`,
		`cert = "/a/../b.pem"`,
		`key = ""`,
		`remote_ts = ["::/0"]`, // needs ipv6 = true
		"ipv6 = true\nremote_ts = [\"::ffff:10.0.0.0/104\"]",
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

// Each login method with its own keys, and nothing else (DESIGN.md §4.6.7).
func TestIKEv2Auths(t *testing.T) {
	const dir = "/etc/vpncell/secrets/x/"
	keys := map[string]string{"ca": dir + "ca.pem", "cert": dir + "cert.pem", "key": dir + "key.pem",
		"psk_file": dir + "psk", "eap_identity": "bob", "password_file": dir + "password"}
	text := func(auth string, use []string) string {
		s := "backend = \"ikev2\"\n[ikev2]\nserver = \"vpn.example.com\"\nauth = \"" + auth + "\"\n"
		for _, k := range use {
			s += k + " = \"" + keys[k] + "\"\n"
		}
		return s
	}
	for _, auth := range strings.Split(IKEAuths, ", ") {
		need, ok := IKEAuthKeys(auth)
		if !ok {
			t.Fatalf("%s is listed but not supported", auth)
		}
		if _, err := Parse("x", []byte(text(auth, need))); err != nil {
			t.Errorf("%s: %v", auth, err)
		}
		for i, k := range need {
			less := append(append([]string{}, need[:i]...), need[i+1:]...)
			if _, err := Parse("x", []byte(text(auth, less))); err == nil || !strings.Contains(err.Error(), k) {
				t.Errorf("%s without %s: %v", auth, k, err)
			}
		}
		for k := range keys {
			if strings.Contains(" "+strings.Join(need, " ")+" ", " "+k+" ") {
				continue
			}
			if _, err := Parse("x", []byte(text(auth, append(append([]string{}, need...), k)))); err == nil || !strings.Contains(err.Error(), k) {
				t.Errorf("%s with %s: %v", auth, k, err)
			}
		}
	}
}

func TestIKEv2IPv6AndIdentity(t *testing.T) {
	p, err := Parse("x", []byte(ikProfile("ipv6 = true\n")))
	if err != nil {
		t.Fatal(err)
	}
	if ts := p.IKEv2.Selectors(); len(ts) != 2 || ts[1].String() != "::/0" {
		t.Errorf("default selectors with ipv6: %v", ts)
	}
	if len(DefaultRemoteTS) != 1 {
		t.Errorf("DefaultRemoteTS was changed: %v", DefaultRemoteTS)
	}
	p, err = Parse("x", []byte(ikProfile("ipv6 = true\nremote_ts = [\"10.0.0.0/8\", \"fd99::1/64\"]\n")))
	if err != nil {
		t.Fatal(err)
	}
	if ts := p.IKEv2.Selectors(); len(ts) != 2 || ts[1].String() != "fd99::/64" {
		t.Errorf("selectors: %v", ts)
	}
	o := IKEv2{Auth: IKEAuthEAPMSCHAPv2, EAPIdentity: "bob"}
	if o.LocalIdentity() != "bob" {
		t.Errorf("eap-mschapv2 without local_id: %q, want the user name", o.LocalIdentity())
	}
	if o.LocalID = "laptop"; o.LocalIdentity() != "laptop" {
		t.Errorf("local_id is not used: %q", o.LocalIdentity())
	}
	for _, ok := range []string{"bob", "bob@example.com", `CORP\bob`, "b.o-b_1+x"} {
		if err := CheckEAPIdentity(ok); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "@bob", "%any", "#0a", "a b", "a@b@c", `a\b\c`, `CORP\`, "CN=x", "keyid:x", "a\nb", strings.Repeat("a", 254)} {
		if CheckEAPIdentity(bad) == nil {
			t.Errorf("EAP identity accepted: %q", bad)
		}
	}
}
