package importer

import (
	"crypto/rand"
	"encoding/hex"
	"strconv"
	"strings"
	"testing"

	"github.com/gallbotond/vpncell/internal/profile"
)

const ocPin = "pin-sha256:puYCKX01vyyTlaQ9QtZelkAi5E2K/DR4GLVshhzb5l8="

// testPW is a test password made at runtime (none in the repository).
var testPW = func() string {
	b := make([]byte, 9)
	rand.Read(b)
	return "t " + hex.EncodeToString(b)
}()

func goodOC() OCInput {
	return OCInput{URL: "https://vpn.example.com/eng", ServerCert: []string{ocPin}, User: "alice",
		Password: testPW + "\nignored\n", HasPasswordFile: true}
}

func TestParseOpenConnect(t *testing.T) {
	c, rep, err := ParseOpenConnect(goodOC())
	if err != nil {
		t.Fatal(err)
	}
	if c.Login != profile.LoginPasswordFile || c.Password != testPW || c.Protocol != "anyconnect" || !c.DTLS {
		t.Errorf("%+v", c)
	}
	for _, k := range rep.Kept {
		if strings.Contains(k, testPW) {
			t.Errorf("password in report: %q", k)
		}
	}
	bad := map[string]func(*OCInput){
		"http URL":       func(i *OCInput) { i.URL = "http://vpn.example.com/" },
		"no pin":         func(i *OCInput) { i.ServerCert = nil },
		"short pin":      func(i *OCInput) { i.ServerCert = []string{"pin-sha256:abcd"} },
		"no password":    func(i *OCInput) { i.HasPasswordFile = false; i.Password = "" },
		"empty password": func(i *OCInput) { i.Password = "\nx" },
		"ctl password":   func(i *OCInput) { i.Password = "a\x01b" },
		"no user":        func(i *OCInput) { i.User = "" },
		"option user":    func(i *OCInput) { i.User = "--script=x" },
		"protocol":       func(i *OCInput) { i.Protocol = "ipsec" },
		"sso+gp":         func(i *OCInput) { i.Protocol = "gp"; i.Login = "sso"; i.HasPasswordFile = false; i.Password = "" },
		"interactive+pw": func(i *OCInput) { i.Login = "interactive" },
		"sso+pw":         func(i *OCInput) { i.Login = "sso" },
		"allow-host URL": func(i *OCInput) { i.AllowHosts = []string{"https://other"} },
		"timeout":        func(i *OCInput) { i.ReconnectTimeout = 1 },
		"too many pins": func(i *OCInput) {
			i.ServerCert = []string{ocPin, ocPin, ocPin, ocPin, ocPin, ocPin, ocPin, ocPin, ocPin}
		},
		"usergroup ctl":    func(i *OCInput) { i.Usergroup = "a\nb" },
		"query in URL":     func(i *OCInput) { i.URL = "https://vpn.example.com/?x=1" },
		"user info in URL": func(i *OCInput) { i.URL = "https://a:b@vpn.example.com/" },
	}
	for name, mod := range bad {
		in := goodOC()
		mod(&in)
		_, _, err := ParseOpenConnect(in)
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		if strings.Contains(err.Error(), testPW) {
			t.Errorf("%s: password in error", name)
		}
	}
	// Every protocol openconnect speaks (OC8): accepted and kept as given,
	// with any login method but sso (anyconnect only).
	for _, pr := range profile.Protocols {
		in := goodOC()
		in.Protocol = pr
		c, rep, err := ParseOpenConnect(in)
		if err != nil || c.Protocol != pr || !strings.Contains(strings.Join(rep.Kept, "|"), "protocol "+pr) {
			t.Errorf("protocol %s: %+v %v", pr, c, err)
		}
		in = OCInput{URL: "https://vpn.example.com/", ServerCert: []string{ocPin}, Login: "sso", Protocol: pr}
		_, _, err = ParseOpenConnect(in)
		if (err == nil) != (pr == "anyconnect") {
			t.Errorf("sso with %s: %v", pr, err)
		}
		if err != nil && !strings.Contains(err.Error(), "--login interactive") {
			t.Errorf("sso with %s: the error does not say what to use: %v", pr, err)
		}
		in.Login = "interactive"
		if _, _, err := ParseOpenConnect(in); err != nil {
			t.Errorf("interactive with %s: %v", pr, err)
		}
	}
	// A protocol is never passed through unchecked.
	for _, pr := range []string{"GP", "juniper", "anyconnect ", "gp\n--script=x", "--protocol=gp", "ipsec"} {
		in := goodOC()
		in.Protocol = pr
		if _, _, err := ParseOpenConnect(in); err == nil || !strings.Contains(err.Error(), "anyconnect, gp, pulse, nc, f5, fortinet, array") {
			t.Errorf("protocol %q: %v", pr, err)
		}
	}
	// sso stores nothing and needs no gateway user.
	sso := OCInput{URL: "https://vpn.example.com/", ServerCert: []string{ocPin}, Login: "sso"}
	if c, _, err := ParseOpenConnect(sso); err != nil || c.Login != "sso" || c.Password != "" {
		t.Errorf("sso: %+v %v", c, err)
	}
	in := goodOC()
	in.AllowHosts = []string{"vpn.example.com", "vpn2.example.com"}
	in.ServerCert = []string{ocPin, ocPin}
	c, rep, err = ParseOpenConnect(in)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.AllowedHosts) != 1 || len(c.ServerCert) != 1 || len(rep.Warnings) != 1 {
		t.Errorf("dedup: %+v %v", c, rep.Warnings)
	}
}

// FuzzParseOpenConnect: whatever the importer accepts makes a valid
// profile section, and the password never shows up in a report or error.
func FuzzParseOpenConnect(f *testing.F) {
	f.Add("https://vpn.example.com/eng", ocPin, "alice", "grp", "host.example.com", "pw\n", 0)
	f.Add("https://[2001:db8::1]:8443/", ocPin, "a b", "", "", "x", 30)
	f.Fuzz(func(t *testing.T, u, pin, user, group, host, pw string, timeout int) {
		// The protocol comes from the input too: every one the importer
		// accepts must make a valid profile.
		in := OCInput{URL: u, ServerCert: []string{pin}, User: user, Usergroup: group, Password: pw,
			HasPasswordFile: true, ReconnectTimeout: timeout, Protocol: profile.Protocols[timeout&0xff%len(profile.Protocols)]}
		if host != "" {
			in.AllowHosts = []string{host}
		}
		c, rep, err := ParseOpenConnect(in)
		secret, _, _ := strings.Cut(pw, "\n")
		if len(secret) >= 8 {
			text := ""
			if err != nil {
				text = err.Error()
			}
			if rep != nil {
				text += strings.Join(rep.Kept, "|") + strings.Join(rep.Warnings, "|")
			}
			if strings.Contains(text, secret) && !strings.Contains(u+pin+user+group+host, secret) {
				t.Fatalf("password in output: %q", text)
			}
		}
		if err != nil {
			return
		}
		o := profile.OpenConnect{Gateway: c.Gateway, Protocol: c.Protocol, ServerCert: c.ServerCert,
			AllowedHosts: c.AllowedHosts, Login: c.Login, User: c.User, Usergroup: c.Usergroup,
			PasswordFile: "/etc/vpncell/secrets/x/password", ReconnectTimeout: c.ReconnectTimeout}
		p := &profile.Profile{Name: "x", Backend: profile.BackendOpenConnect, OpenConnect: o}
		if _, err := profile.Parse("x", []byte(render(p))); err != nil {
			t.Fatalf("accepted import makes an invalid profile: %v\n%s", err, render(p))
		}
		if strings.ContainsAny(c.Password, "\n\r") || c.Password == "" {
			t.Fatalf("bad stored password %q", c.Password)
		}
	})
}

func render(p *profile.Profile) string {
	o := p.OpenConnect
	q := strconv.Quote // as the daemon writes TOML strings
	var b strings.Builder
	b.WriteString("backend = \"openconnect\"\n[openconnect]\n")
	b.WriteString("gateway = " + q(o.Gateway) + "\nprotocol = " + q(o.Protocol) + "\nlogin = " + q(o.Login) + "\n")
	b.WriteString("user = " + q(o.User) + "\npassword_file = " + q(o.PasswordFile) + "\n")
	if o.Usergroup != "" {
		b.WriteString("usergroup = " + q(o.Usergroup) + "\n")
	}
	b.WriteString("server_cert = [")
	for i, s := range o.ServerCert {
		if i > 0 {
			b.WriteString(",")
		}
		b.WriteString(q(s))
	}
	b.WriteString("]\nallowed_hosts = [")
	for i, s := range o.AllowedHosts {
		if i > 0 {
			b.WriteString(",")
		}
		b.WriteString(q(s))
	}
	b.WriteString("]\n")
	if o.ReconnectTimeout != 0 {
		b.WriteString("reconnect_timeout = " + strconv.Itoa(o.ReconnectTimeout) + "\n")
	}
	return b.String()
}
