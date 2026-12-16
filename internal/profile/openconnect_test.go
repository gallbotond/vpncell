package profile

import (
	"strings"
	"testing"
)

const pinA = "pin-sha256:puYCKX01vyyTlaQ9QtZelkAi5E2K/DR4GLVshhzb5l8="

func ocProfile(extra string) string {
	return `backend = "openconnect"
[openconnect]
gateway = "https://vpn.example.com/eng"
server_cert = ["` + pinA + `"]
login = "password-file"
user = "alice"
password_file = "/etc/vpncell/secrets/x/password"
` + extra
}

func TestOpenConnectProfile(t *testing.T) {
	p, err := Parse("x", []byte(ocProfile("")))
	if err != nil {
		t.Fatal(err)
	}
	o := p.OpenConnect
	if o.Protocol != ProtocolAnyConnect || !o.DTLSEnabled() || o.Timeout() != DefaultReconnectTimeout || o.GatewayHost() != "vpn.example.com" {
		t.Errorf("defaults: %+v", o)
	}
	if !p.UsePushedDNS() {
		t.Error("use_pushed should default to true for openconnect")
	}
	for _, bad := range []struct{ field, value string }{
		{"gateway", `"http://vpn.example.com/"`},
		{"gateway", `"https://user@vpn.example.com/"`},
		{"gateway", `"https://vpn.example.com/?a=b"`},
		{"gateway", `"https://vpn.example.com/#x"`},
		{"gateway", `"--script=/tmp/x"`},
		{"gateway", `"https://vpn.example.com:0/"`},
		{"gateway", `"https://vpn exa.com/"`},
		{"server_cert", `["pin-sha256:abc"]`},
		{"server_cert", `["sha256:00"]`},
		{"server_cert", `[]`},
		{"login", `"interactive"`},
		{"login", `"telepathy"`},
		{"user", `"-x"`},
		{"user", `"a\nb"`},
		{"password_file", `"relative/path"`},
		{"protocol", `"ipsec"`},
		{"protocol", `"GP"`},
		{"protocol", `"juniper"`},
		{"protocol", `"--script=x"`},
		{"reconnect_timeout", `5`},
		{"allowed_hosts", `["https://x"]`},
		{"cert", `"relative.pem"`},
		{"key", `"/k.pem"`},
	} {
		text := ocProfile("")
		lines := strings.Split(text, "\n")
		replaced := false
		for i, l := range lines {
			if strings.HasPrefix(l, bad.field+" =") {
				lines[i] = bad.field + " = " + bad.value
				replaced = true
			}
		}
		if !replaced {
			lines = append(lines, bad.field+" = "+bad.value)
		}
		if _, err := Parse("x", []byte(strings.Join(lines, "\n"))); err == nil {
			t.Errorf("%s = %s accepted", bad.field, bad.value)
		}
	}
	text := strings.Replace(ocProfile(""), `user = "alice"`, "", 1)
	if _, err := Parse("x", []byte(text)); err == nil {
		t.Error("password-file without user accepted")
	}
}

func TestOpenConnectSSOProfile(t *testing.T) {
	text := `backend = "openconnect"
[openconnect]
gateway = "https://vpn.example.com/"
server_cert = ["` + pinA + `"]
login = "sso"
`
	p, err := Parse("x", []byte(text))
	if err != nil || p.OpenConnect.Login != LoginSSO {
		t.Fatalf("sso profile: %v", err)
	}
	for _, extra := range []string{"password_file = \"/etc/vpncell/secrets/x/password\"\n", "cert = \"/c.pem\"\nkey = \"/k.pem\"\n"} {
		if _, err := Parse("x", []byte(text+extra)); err == nil {
			t.Errorf("sso with %q accepted", extra)
		}
	}
}

func TestCheckGatewayURL(t *testing.T) {
	for _, ok := range []string{"https://vpn.example.com", "https://vpn.example.com/", "https://vpn.example.com:8443/group",
		"https://127.0.99.21/", "https://[2001:db8::1]/", "https://[2001:db8::1]:443/x"} {
		if err := CheckGatewayURL(ok); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "https://", "https:///x", "https://-x.com/", "https://vpn.example.com:/",
		"https://vpn.example.com:99999/", "https://2001:db8::1/", "https://vpn.example.com/a b", "ftp://x",
		"https://x/\x00", "HTTPS://x/", "https://[fe80::1%25eth0]/", "https://1.2.3/"} {
		if err := CheckGatewayURL(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func FuzzCheckGatewayURL(f *testing.F) {
	f.Add("https://vpn.example.com/eng")
	f.Add("https://[2001:db8::1]:8443/")
	f.Fuzz(func(t *testing.T, s string) {
		if CheckGatewayURL(s) != nil {
			return
		}
		if !strings.HasPrefix(s, "https://") || strings.ContainsAny(s, "?# \n\r\t@") {
			t.Fatalf("accepted %q", s)
		}
		if (&OpenConnect{Gateway: s}).GatewayHost() == "" {
			t.Fatalf("accepted %q without a host", s)
		}
	})
}

// Every protocol is accepted (OC8), sso only with anyconnect.
func TestOpenConnectProtocols(t *testing.T) {
	for _, pr := range Protocols {
		p, err := Parse("x", []byte(ocProfile(`protocol = "`+pr+`"`)))
		if err != nil || p.OpenConnect.Protocol != pr {
			t.Errorf("%s: %v", pr, err)
			continue
		}
		sso := strings.Replace(ocProfile(`protocol = "`+pr+`"`), `login = "password-file"`, `login = "sso"`, 1)
		sso = strings.Replace(sso, `password_file = "/etc/vpncell/secrets/x/password"`, "", 1)
		_, err = Parse("x", []byte(sso))
		if (err == nil) != (pr == ProtocolAnyConnect) {
			t.Errorf("sso with %s: %v", pr, err)
		}
	}
	if got := ProtocolList(); got != "anyconnect, gp, pulse, nc, f5, fortinet, array" {
		t.Errorf("list: %s", got)
	}
}
