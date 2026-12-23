package ikev2

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gallbotond/vpncell/internal/backend"
	"github.com/gallbotond/vpncell/internal/brand"
	"github.com/gallbotond/vpncell/internal/profile"
	"github.com/strongswan/govici/vici"
)

func randomSecret(t testing.TB) string {
	t.Helper()
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

func parse(t *testing.T, name, body string) *profile.Profile {
	t.Helper()
	p, err := profile.Parse(name, []byte("backend = \"ikev2\"\n[ikev2]\nserver = \"gw.example.com\"\n"+body))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

const (
	pskBody = "auth = \"psk\"\nlocal_id = \"alice\"\npsk_file = \"/e/psk\"\n"
	eapBody = "auth = \"eap-mschapv2\"\nca = \"/e/ca\"\neap_identity = \"bob\"\npassword_file = \"/e/pw\"\nipv6 = true\n"
)

// The gate of the password: only charon's own line about the gateway's
// certificate opens it, whole, for the profile's gateway.
func TestGatewayProved(t *testing.T) {
	const gw = "gw.example.com"
	for _, ok := range []string{
		"authentication of 'gw.example.com' with ECDSA_WITH_SHA256_DER successful",
		"authentication of 'gw.example.com' with RSA_EMSA_PKCS1_SHA2_256 successful",
		"authentication of 'gw.example.com' with RSA_EMSA_PSS_SHA2_256_SALT_32 successful",
		"authentication of 'gw.example.com' with RSA signature successful",
		"authentication of 'gw.example.com' with ECDSA-256 signature successful",
		"authentication of 'gw.example.com' with ED25519 successful",
		"authentication of 'GW.example.com' with ED448 successful",
	} {
		if !gatewayProved(ok, gw) {
			t.Errorf("not accepted: %s", ok)
		}
	}
	for _, bad := range []string{
		"",
		"authentication of 'gw.example.com' with EAP successful",
		"authentication of 'gw.example.com' with pre-shared key successful",
		"authentication of 'gw.example.com' with NULL authentication successful",
		"authentication of 'gw.example.com' (myself) with ECDSA_WITH_SHA256_DER successful",
		"authentication of 'gw.example.com' with ECDSA_WITH_SHA256_DER failed",
		"authentication of 'evil.example.com' with ECDSA_WITH_SHA256_DER successful",
		"authentication of 'gw.example.com.evil' with ECDSA_WITH_SHA256_DER successful",
		"authentication of 'gw.example.com",
		"authentication of 'gw.example.com'",
		// Text the gateway chose, inside another line.
		"received end entity cert \"CN=authentication of 'gw.example.com' with ED25519 successful\"",
		" authentication of 'gw.example.com' with ED25519 successful",
		"authentication of 'gw.example.com' with ED25519 successful\"",
		"authentication of 'gw.example.com' with x' with ED25519 successful",
	} {
		if gatewayProved(bad, gw) {
			t.Errorf("accepted: %q", bad)
		}
	}
	if !gatewayProved("authentication of '2001:db8::1' with ED25519 successful", "2001:DB8:0::1") {
		t.Error("an IPv6 identity in another spelling was not accepted")
	}
	if gatewayProved("authentication of '192.0.2.10' with ED25519 successful", "192.0.2.1") {
		t.Error("192.0.2.10 accepted for 192.0.2.1")
	}
}

func TestOwnersAndConflicts(t *testing.T) {
	psk, eap := parse(t, "a", pskBody), parse(t, "b", eapBody)
	if o := strings.Join(owners(psk), " "); o != "alice gw.example.com" {
		t.Errorf("psk owners %s", o)
	}
	if o := strings.Join(owners(eap), " "); o != "bob gw.example.com" {
		t.Errorf("eap owners %s", o)
	}
	secret := func(auth, s string, own ...string) login { return login{auth: auth, secret: s, owners: own} }
	cert := func(auth, cert, id string, names ...string) login {
		return login{auth: auth, cert: cert, id: id, names: names}
	}
	for _, tc := range []struct {
		name string
		a, b login
		want bool
	}{
		{"same identities, other secret", secret("psk", "1", "x", "gw"), secret("psk", "2", "x", "gw"), true},
		{"same identities, same secret", secret("psk", "1", "x", "gw"), secret("psk", "1", "x", "gw"), false},
		{"no local id against one", secret("psk", "1", "gw"), secret("psk", "2", "x", "gw"), true},
		{"other gateway", secret("psk", "1", "x", "gw1"), secret("psk", "2", "x", "gw2"), false},
		{"other user", secret("psk", "1", "x", "gw"), secret("psk", "2", "y", "gw"), false},
		{"PSK and password", secret("psk", "1", "x", "gw"), secret("eap-mschapv2", "2", "x", "gw"), false},
		{"eap-tls, same name, other cert", cert("eap-tls", "1", "x", "CN=x", "x"), cert("eap-tls", "2", "x", "CN=x", "x"), true},
		{"eap-tls, same cert", cert("eap-tls", "1", "x", "CN=x", "x"), cert("eap-tls", "1", "x", "CN=x", "x"), false},
		{"eap-tls against pubkey", cert("eap-tls", "1", "x", "CN=x", "x"), cert("pubkey", "2", "z", "CN=x", "x"), true},
		{"pubkey twice", cert("pubkey", "1", "x", "CN=x", "x"), cert("pubkey", "2", "x", "CN=x", "x"), false},
		{"eap-tls, other names", cert("eap-tls", "1", "x", "CN=x", "x"), cert("eap-tls", "2", "y", "CN=y", "y"), false},
	} {
		if got := conflict(tc.a, tc.b) != ""; got != tc.want {
			t.Errorf("%s: conflict %v, want %v", tc.name, got, tc.want)
		}
		if got := conflict(tc.b, tc.a) != ""; got != tc.want {
			t.Errorf("%s, other way round: conflict %v, want %v", tc.name, got, tc.want)
		}
	}
	b := New(nil, "")
	if err := b.claim("one", secret("psk", "1", "x", "gw")); err != nil {
		t.Fatal(err)
	}
	if err := b.claim("two", secret("psk", "2", "x", "gw")); err == nil || !strings.Contains(err.Error(), "profile one is up") {
		t.Errorf("claim: %v", err)
	}
	if err := b.claim("one", secret("psk", "3", "x", "gw")); err != nil {
		t.Errorf("a profile conflicts with itself: %v", err)
	}
}

// Two password logins that charon could mix up run one after the other;
// others run at the same time.
func TestEnterLogin(t *testing.T) {
	b := New(nil, "")
	ctx := context.Background()
	leave, err := b.enterLogin(ctx, "one", []string{"bob", "gw1"})
	if err != nil {
		t.Fatal(err)
	}
	if l, err := b.enterLogin(ctx, "other", []string{"eve", "gw3"}); err != nil {
		t.Errorf("unrelated login: %v", err)
	} else {
		l()
	}
	short, cancel := context.WithTimeout(ctx, 150*time.Millisecond)
	defer cancel()
	if _, err := b.enterLogin(short, "two", []string{"Bob", "gw2"}); err == nil || !strings.Contains(err.Error(), "one is logging in") {
		t.Errorf("the same user at another gateway got in: %v", err)
	}
	done := make(chan error, 1)
	go func() {
		l, err := b.enterLogin(ctx, "two", []string{"bob", "gw2"})
		if err == nil {
			l()
		}
		done <- err
	}()
	leave()
	select {
	case err := <-done:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(5 * time.Second):
		t.Error("still waiting after the first login ended")
	}
}

func TestBuildConnLogins(t *testing.T) {
	secret := randomSecret(t)
	creds := &Credentials{CAs: []string{"CA"}, PSK: secret, Password: secret}
	conn, err := BuildConn(parse(t, "a", pskBody), brand.IkIfIDBase+1, "/x", creds)
	if err != nil {
		t.Fatal(err)
	}
	local, remote := conn.Get("local").(*vici.Message), conn.Get("remote").(*vici.Message)
	if local.Get("auth") != "psk" || local.Get("id") != "alice" || remote.Get("auth") != "psk" || remote.Get("cacerts") != nil {
		t.Errorf("psk: %v", conn)
	}
	if strings.Contains(conn.String(), secret) {
		t.Error("the PSK is in load-conn")
	}
	conn, err = BuildConn(parse(t, "b", eapBody), brand.IkIfIDBase+1, "/x", creds)
	if err != nil {
		t.Fatal(err)
	}
	local, remote = conn.Get("local").(*vici.Message), conn.Get("remote").(*vici.Message)
	if local.Get("auth") != "eap-mschapv2" || local.Get("eap_id") != "bob" || local.Get("id") != "bob" {
		t.Errorf("eap-mschapv2 local: %v", local)
	}
	// The gateway always proves itself with its certificate.
	if remote.Get("auth") != "pubkey" || fmt.Sprint(remote.Get("cacerts")) != "[CA]" {
		t.Errorf("eap-mschapv2 remote: %v", remote)
	}
	if fmt.Sprint(conn.Get("vips")) != "[0.0.0.0 ::]" {
		t.Errorf("vips with ipv6: %v", conn.Get("vips"))
	}
	child := conn.Get("children").(*vici.Message).Get("vpncell-b").(*vici.Message)
	if fmt.Sprint(child.Get("remote_ts")) != "[0.0.0.0/0 ::/0]" || child.Get("dpd_action") != "clear" {
		t.Errorf("eap-mschapv2 child: %v", child)
	}
	if strings.Contains(conn.String(), secret) {
		t.Error("the password is in load-conn")
	}
}

func TestReadSecrets(t *testing.T) {
	dir, secret := t.TempDir(), randomSecret(t)
	p := parse(t, "a", pskBody)
	p.IKEv2.PSKFile = filepath.Join(dir, "psk")
	os.WriteFile(p.IKEv2.PSKFile, []byte(secret+"\r\nsecond line\n"), 0o600)
	if c, err := ReadCredentials(p); err != nil || c.PSK != secret || c.Password != "" || len(c.CAs) != 0 {
		t.Errorf("psk: %+v %v", c, err)
	}
	os.WriteFile(p.IKEv2.PSKFile, []byte("\n"+secret), 0o600)
	if _, err := ReadCredentials(p); err == nil || strings.Contains(err.Error(), secret) {
		t.Errorf("empty first line: %v", err)
	}
}

func TestCarried(t *testing.T) {
	pf := func(ss ...string) (out []netip.Prefix) {
		for _, s := range ss {
			out = append(out, netip.MustParsePrefix(s))
		}
		return out
	}
	v4, v6 := netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("fd97::1")
	for _, tc := range []struct {
		name string
		ts   []netip.Prefix
		vips []netip.Addr
		want string
		full bool
	}{
		{"both", pf("0.0.0.0/0", "::/0"), []netip.Addr{v4, v6}, "[0.0.0.0/0 ::/0]", true},
		{"no IPv6 address", pf("0.0.0.0/0", "::/0"), []netip.Addr{v4}, "[0.0.0.0/0]", true},
		{"IPv6 only", pf("0.0.0.0/0", "::/0"), []netip.Addr{v6}, "[::/0]", true},
		{"split", pf("10.98.0.0/16", "fd99::/64"), []netip.Addr{v4, v6}, "[10.98.0.0/16 fd99::/64]", false},
		{"split IPv4, all IPv6", pf("10.98.0.0/16", "::/0"), []netip.Addr{v4, v6}, "[10.98.0.0/16 ::/0]", false},
	} {
		if got, full := carried(tc.ts, tc.vips); fmt.Sprint(got) != tc.want || full != tc.full {
			t.Errorf("%s: %v full=%v", tc.name, got, full)
		}
	}
}

func TestMissingPlugins(t *testing.T) {
	old := pluginDir
	pluginDir = t.TempDir()
	defer func() { pluginDir = old }()
	if got := MissingPlugins(profile.IKEAuthPSK); len(got) != 0 {
		t.Errorf("psk needs %v", got)
	}
	if got := strings.Join(MissingPlugins(profile.IKEAuthEAPMSCHAPv2), " "); got != "libcharon-extra-plugins libcharon-extauth-plugins" {
		t.Errorf("eap-mschapv2 needs %q", got)
	}
	if got := strings.Join(MissingPlugins(profile.IKEAuthEAPTLS), " "); got != "libcharon-extra-plugins" {
		t.Errorf("eap-tls needs %q", got)
	}
	// vpncell's charon loads every plugin a login needs.
	for auth, ps := range eapPlugins {
		for _, p := range ps {
			if !strings.Contains(" "+wantPlugins+" ", " "+p.plugin+" ") {
				t.Errorf("%s: %s is not in strongswan.conf", auth, p.plugin)
			}
			os.WriteFile(filepath.Join(pluginDir, "libstrongswan-"+p.plugin+".so"), nil, 0o644)
		}
		if got := MissingPlugins(auth); len(got) != 0 {
			t.Errorf("%s: %v although installed", auth, got)
		}
	}
}

// A refused password is final until the next up; other failures are not.
func TestRefusedPasswordIsTerminal(t *testing.T) {
	b := New(nil, "")
	p := parse(t, "b", eapBody)
	b.fails["b"] = failure{reason: ReasonAuthFailure, text: "the login was refused", at: time.Now(), refused: true}
	st, err := b.Status(context.Background(), p, "vpnik9999")
	if err != nil || !st.Terminal || !st.Present || st.State != "failed: the login was refused" || st.Hint != refusedHint || st.Reason != ReasonAuthFailure {
		t.Errorf("%+v %v", st, err)
	}
	b.clearFailure("b")
	b.setFailure("b", ReasonAuthFailure, "x")
	if st, _ := b.Status(context.Background(), p, "vpnik9999"); st.Terminal || st.State != backend.StateConnecting {
		t.Errorf("not refused, but terminal: %+v", st)
	}
}

func TestSecretSent(t *testing.T) {
	for line, want := range map[string]bool{
		"generating IKE_AUTH request 3 [ EAP/RES/GTC ]":         true,
		"generating IKE_AUTH request 3 [ EAP/RES/MSCHAPV2 ]":    true,
		"generating IKE_AUTH request 2 [ EAP/RES/ID ]":          false,
		"generating IKE_AUTH request 3 [ EAP/RES/NAK ]":         false,
		"parsed IKE_AUTH request 3 [ EAP/RES/GTC ]":             false,
		"parsed IKE_AUTH response 2 [ EAP/REQ/GTC ]":            false,
		"x generating IKE_AUTH request 3 [ EAP/RES/GTC ]":       false,
		"generating INFORMATIONAL request 4 [ N(AUTH_FAILED) ]": false,
	} {
		if got := secretSent(line); got != want {
			t.Errorf("%q: %v", line, got)
		}
	}
}

// A typed password is neither read from a file nor kept by the backend, and
// without one nothing is tried.
func TestInteractiveLogin(t *testing.T) {
	body := strings.Replace(eapBody, "password_file = \"/e/pw\"\n", "login = \"interactive\"\n", 1)
	if body == eapBody {
		t.Fatalf("no password_file line in %q", eapBody)
	}
	p := parse(t, "b", body)
	if l := loginOf(p, &Credentials{Password: randomSecret(t)}); l.secret != "" || len(l.owners) != 0 {
		t.Errorf("the backend keeps the typed password: %v", l.owners)
	}
	b := New(nil, "")
	b.fails["b"] = failure{reason: ReasonMethod, text: "x", at: time.Now(), refused: true}
	st, _ := b.Status(context.Background(), p, "vpnik9999")
	if !st.Terminal || st.Reason != ReasonMethod || st.Hint != reasonTexts[ReasonMethod][1] {
		t.Errorf("another method: %+v", st)
	}
}
