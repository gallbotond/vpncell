package nmimport

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"flag"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gallbotond/vpncell/internal/importer"
	"github.com/godbus/dbus/v5"
)

var update = flag.Bool("update", false, "rewrite the golden files in testdata")

// readVPNData reads a sanitized `nmcli connection show` line
// ("vpn.data: k = v, k = v") from testdata, the form a user would paste.
func readVPNData(t *testing.T, name string) map[string]string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	line := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(string(b)), "vpn.data:"))
	data := map[string]string{}
	for _, kv := range strings.Split(line, ", ") {
		k, v, ok := strings.Cut(kv, " = ")
		if !ok {
			t.Fatalf("%s: bad entry %q", name, kv)
		}
		data[strings.TrimSpace(k)] = strings.TrimSpace(v)
	}
	return data
}

// golden compares got with testdata/name (rewritten with -update).
func golden(t *testing.T, name, got string) {
	t.Helper()
	p := filepath.Join("testdata", name)
	if *update {
		if err := os.WriteFile(p, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if string(want) != got {
		t.Errorf("%s differs (run with -update to rewrite):\n--- got\n%s--- want\n%s", name, got, want)
	}
}

// A made-up pin: the importer needs a complete pin-sha256 of 32 bytes.
var testPin = "pin-sha256:" + base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))

// testCert makes a client certificate and key (PEM) with a fixed subject
// and expiry, so the importer's report is the same on every run.
func testCert(t *testing.T) (certPEM, keyPEM []byte) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test-client"},
		NotBefore: time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC), NotAfter: time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	kd, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd})
}

// ocReport maps a vpn.data and runs the result through the real importer,
// as `vpncell import --from-nm` does (the pin and files come from the CLI).
func ocReport(t *testing.T, data, form map[string]string, cert, key []byte) string {
	t.Helper()
	oc, err := OpenConnectFromNM(data, form)
	if err != nil {
		t.Fatal(err)
	}
	in := importer.OCInput{URL: oc.URL, Protocol: oc.Protocol, ServerCert: []string{testPin}, Usergroup: oc.Usergroup,
		User: oc.User, Login: oc.Login, NoDTLS: oc.NoDTLS, Cert: cert, Key: key}
	_, rep, err := importer.ParseOpenConnect(in)
	if err != nil {
		t.Fatalf("import: %v", err)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "login: %s\ncert: %q key: %q\nkept:\n", oc.Login, oc.Cert, oc.Key)
	for _, k := range rep.Kept {
		b.WriteString("  " + k + "\n")
	}
	b.WriteString("not carried over:\n")
	for _, k := range oc.NotCarried {
		b.WriteString("  " + k + "\n")
	}
	for _, w := range rep.Warnings {
		b.WriteString("warning: " + w + "\n")
	}
	return b.String()
}

// Golden tests (OC7): sanitized vpn.data of NetworkManager-openconnect
// connections (made-up host and paths) map to the profile the equivalent
// `--openconnect` import would give.
func TestOpenConnectGoldenPassword(t *testing.T) {
	data := readVPNData(t, "anyconnect-password.vpn.data")
	// The login form's remembered answers come from the connection's
	// secrets (not the cookie, which is also there).
	form := PickFormAnswers(map[string]string{"form:main:username": "alice", "form:main:group_list": "Employees", "cookie": "made-up-cookie", "gwcert": testPin})
	golden(t, "anyconnect-password.golden", ocReport(t, data, form, nil, nil))
}

func TestOpenConnectGoldenCertificate(t *testing.T) {
	data := readVPNData(t, "anyconnect-cert.vpn.data")
	cert, key := testCert(t)
	golden(t, "anyconnect-cert.golden", ocReport(t, data, nil, cert, key))
}

func TestOpenConnectRefuses(t *testing.T) {
	_, err := OpenConnectFromNM(readVPNData(t, "anyconnect-refused.vpn.data"), nil)
	if err == nil {
		t.Fatal("no error")
	}
	golden(t, "anyconnect-refused.golden", strings.ReplaceAll(err.Error(), "; ", ";\n")+"\n")
	for _, secret := range []string{"AAAA"} {
		if strings.Contains(err.Error(), secret) {
			t.Errorf("the error shows a secret value: %v", err)
		}
	}
}

func TestOpenConnectVariants(t *testing.T) {
	base := func() map[string]string {
		return map[string]string{"gateway": "vpn.example.com", "authtype": "password"}
	}
	with := func(kv ...string) map[string]string {
		m := base()
		for i := 0; i < len(kv); i += 2 {
			m[kv[i]] = kv[i+1]
		}
		return m
	}
	for _, c := range []struct {
		name   string
		data   map[string]string
		form   map[string]string
		check  func(*OpenConnect) string
		refuse string
	}{
		{name: "bare host", data: base(), check: func(o *OpenConnect) string {
			if o.URL != "https://vpn.example.com" || o.Login != "interactive" || o.Protocol != "" {
				return fmt.Sprintf("%+v", o)
			}
			return ""
		}},
		{name: "bare IPv6 gateway", data: with("gateway", "2001:db8::1"), check: func(o *OpenConnect) string {
			if o.URL != "https://[2001:db8::1]" {
				return o.URL
			}
			return ""
		}},
		{name: "host:port/path", data: with("gateway", "vpn.example.com:8443/staff"), check: func(o *OpenConnect) string {
			if o.URL != "https://vpn.example.com:8443/staff" {
				return o.URL
			}
			return ""
		}},
		{name: "https URL", data: with("gateway", "HTTPS://vpn.example.com/x"), check: func(o *OpenConnect) string {
			if o.URL != "https://vpn.example.com/x" {
				return o.URL
			}
			return ""
		}},
		{name: "protocol passed on", data: with("protocol", "gp"), check: func(o *OpenConnect) string {
			if o.Protocol != "gp" {
				return o.Protocol
			}
			return ""
		}},
		{name: "form answers: main wins", data: base(), form: map[string]string{"form:main:username": "alice", "form:other:username": "bob", "form:main:group_list": "G"},
			check: func(o *OpenConnect) string {
				if o.User != "alice" || o.Usergroup != "G" {
					return fmt.Sprintf("%q %q", o.User, o.Usergroup)
				}
				return ""
			}},
		{name: "form answers: one other form", data: with("form:login:username", "carol"), check: func(o *OpenConnect) string {
			if o.User != "carol" {
				return o.User
			}
			return ""
		}},
		{name: "form answers: ambiguous", data: base(), form: map[string]string{"form:a:username": "x", "form:b:username": "y"}, check: func(o *OpenConnect) string {
			if o.User != "" {
				return o.User
			}
			return ""
		}},
		{name: "token off", data: with("stoken_source", "disabled", "enable_csd_trojan", "no", "proxy", "", "csd_wrapper", ""), check: func(*OpenConnect) string { return "" }},
		{name: "certificate with file URLs", data: with("usercert", "file:///c/cert.pem", "userkey", "file:///c/key.pem", "authtype", "cert"), check: func(o *OpenConnect) string {
			if o.Login != "certificate" || o.Cert != "/c/cert.pem" || o.Key != "/c/key.pem" {
				return fmt.Sprintf("%+v", o)
			}
			return ""
		}},
		{name: "key passphrase is not copied", data: with("usercert", "/c/cert.pem", "key_pass", "made-up-passphrase"), check: func(o *OpenConnect) string {
			if strings.Contains(strings.Join(o.NotCarried, " "), "made-up-passphrase") || len(o.NotCarried) != 1 {
				return strings.Join(o.NotCarried, "|")
			}
			return ""
		}},
		{name: "flags are not unknown keys", data: with("xmlconfig-flags", "1", "password-flags", "1", "form:main:password-flags", "1"), check: func(*OpenConnect) string { return "" }},
		{name: "cookie in secrets only", data: base(), form: PickFormAnswers(map[string]string{"cookie": "c", "gwcert": "g", "resolve": "r", "gateway": "evil.example.net", "stoken_string": "s"}), check: func(o *OpenConnect) string {
			if o.URL != "https://vpn.example.com" || o.User != "" {
				return fmt.Sprintf("%+v", o)
			}
			return ""
		}},

		{name: "no gateway", data: map[string]string{"authtype": "password"}, refuse: "no gateway"},
		{name: "http gateway", data: with("gateway", "http://vpn.example.com"), refuse: "only https"},
		{name: "unknown key", data: with("frobnicate", "1", "zzz", "2"), refuse: "frobnicate, zzz"},
		{name: "CSD", data: with("enable_csd_trojan", "yes"), refuse: "Secure Desktop"},
		{name: "CSD wrapper alone", data: with("csd_wrapper", "/x"), refuse: "Secure Desktop"},
		{name: "proxy", data: with("proxy", "p.example.com:3128"), refuse: "proxy"},
		{name: "token", data: with("stoken_source", "totp"), refuse: "software token"},
		{name: "machine cert", data: with("mcacert", "/m"), refuse: "machine certificate"},
		{name: "pkcs11 cert", data: with("usercert", "pkcs11:id=%01"), refuse: "PKCS#11"},
		{name: "pkcs11 key", data: with("usercert", "/c/cert.pem", "userkey", "pkcs11:id=%01"), refuse: "PKCS#11"},
		{name: "cert authtype without cert", data: with("authtype", "cert"), refuse: "no usercert"},
	} {
		t.Run(c.name, func(t *testing.T) {
			o, err := OpenConnectFromNM(c.data, c.form)
			if c.refuse != "" {
				if err == nil || !strings.Contains(err.Error(), c.refuse) {
					t.Fatalf("want error with %q, got %v (%+v)", c.refuse, err, o)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if bad := c.check(o); bad != "" {
				t.Errorf("unexpected: %s", bad)
			}
		})
	}
}

func TestPickFormAnswers(t *testing.T) {
	got := PickFormAnswers(map[string]string{
		"cookie": "c", "gwcert": "g", "resolve": "r", "gateway": "x", "stoken_string": "s", "lasthost": "h",
		"form:main:username": "alice", "form:main:group_list": "G", "form:main:password": "never", "form:main:secondary_password": "never",
	})
	if len(got) != 2 || got["form:main:username"] != "alice" || got["form:main:group_list"] != "G" {
		t.Errorf("PickFormAnswers = %v", got)
	}
}

// Read against a fake NetworkManager whose connection secrets hold a live
// session: nothing of it may reach the result.
func TestReadOpenConnectFromFakeNM(t *testing.T) {
	addr := privateBus(t)
	srv := dial(t, addr)
	if r, err := srv.RequestName(nmDest, 0); err != nil || r != dbus.RequestNameReplyPrimaryOwner {
		t.Fatalf("request name: %v %v", r, err)
	}
	cookie := "made-up-session-cookie-" + rand.Text()
	conns := map[dbus.ObjectPath]fakeConn{
		settingsObj + "/1": {settings: Settings{
			"connection": {"id": v("corp"), "uuid": v("u-oc"), "type": v("vpn"), "permissions": v([]string{"user:alice:"})},
			"vpn": {"service-type": v(openconnectSvc), "data": v(map[string]string{
				"gateway": "vpn.example.com/staff", "authtype": "password", "protocol": "anyconnect", "disable_udp": "yes"})},
		}, secrets: map[string]Settings{"vpn": {"vpn": {"secrets": v(map[string]string{
			"cookie": cookie, "gwcert": testPin, "gateway": "10.9.9.9", "form:main:username": "alice", "form:main:group_list": "Staff"})}}}},
		settingsObj + "/2": {settings: Settings{
			"connection": {"id": v("csd"), "uuid": v("u-csd"), "type": v("vpn")},
			"vpn":        {"service-type": v(openconnectSvc), "data": v(map[string]string{"gateway": "vpn.example.com", "enable_csd_trojan": "yes"})},
		}},
	}
	var paths []dbus.ObjectPath
	for p, c := range conns {
		paths = append(paths, p)
		if err := srv.Export(c, p, connIface); err != nil {
			t.Fatal(err)
		}
	}
	if err := srv.Export(fakeSettings{paths}, settingsObj, nmDest+".Settings"); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cl := dial(t, addr)
	cs, err := List(ctx, cl)
	if err != nil {
		t.Fatal(err)
	}
	c, err := Find(cs, "corp")
	if err != nil || c.Kind != "openconnect" || !c.Importable() {
		t.Fatalf("Find: %+v %v", c, err)
	}
	r, err := Read(ctx, cl, c)
	if err != nil {
		t.Fatal(err)
	}
	o := r.OpenConnect
	if r.Kind != "openconnect" || o == nil || o.URL != "https://vpn.example.com/staff" || o.User != "alice" || o.Usergroup != "Staff" || !o.NoDTLS || o.Login != "interactive" {
		t.Fatalf("result: %+v %+v", r, o)
	}
	if !slices.Equal(r.Owners, []string{"alice"}) {
		t.Errorf("owners of a private connection: %q", r.Owners)
	}
	if dump := fmt.Sprintf("%+v %+v", r, o); strings.Contains(dump, cookie) || strings.Contains(dump, testPin) || strings.Contains(dump, "10.9.9.9") {
		t.Errorf("a live session value reached the result: %s", dump)
	}
	c, _ = Find(cs, "csd")
	if _, err := Read(ctx, cl, c); err == nil || !strings.Contains(err.Error(), "Secure Desktop") {
		t.Errorf("csd: %v", err)
	}
}
