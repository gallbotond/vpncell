//go:build integration

package integration

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gallbotond/vpncell/internal/backend/ikev2"
	"github.com/gallbotond/vpncell/test/lab"
	"github.com/strongswan/govici/vici"
)

// IKEv2 login methods and the full configuration (IK3, #94, DESIGN.md
// §4.6.7): one responder with one connection per variant.

const (
	ikGW3    = "ikgw3"
	ikGW3Idx = 47 // relay 127.0.99.47 and [::1], pools 10.203.47.0/24 and fd97:47::/112
)

// ikLoginsLab starts the responder with the variants and its relay; the
// test's cleanup removes it.
func ikLoginsLab(t *testing.T, variants ...lab.IKEVariant) (*lab.Server, map[string]*lab.IKELogin) {
	t.Helper()
	s, err := theLab.AddStrongSwan(ikGW3, ikGW3Idx)
	t.Cleanup(func() { theLab.Remove(ikGW3) })
	if err != nil {
		t.Fatal(err)
	}
	logins, err := s.AddIKELogins(variants...)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.RelayIKE(); err != nil {
		t.Fatal(err)
	}
	return s, logins
}

// importIKLogin imports a profile for a variant and removes it when the
// test ends. extra are more lines of the import file.
func importIKLogin(t *testing.T, name, server string, l *lab.IKELogin, extra ...string) {
	t.Helper()
	dir := t.TempDir()
	for _, f := range []string{"ca.pem", "client.pem", "client.key", "secret"} {
		b, err := os.ReadFile(filepath.Join(l.Dir, f))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, f), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	text := fmt.Sprintf("server = %q\nremote_id = %q\nauth = %q\n", server, l.ServerID, l.Auth)
	switch l.Auth {
	case "psk":
		text += fmt.Sprintf("local_id = %q\npsk_file = \"secret\"\n", l.User)
	case "eap-mschapv2", "eap-gtc":
		text += fmt.Sprintf("ca = \"ca.pem\"\neap_identity = %q\n", l.User)
		if !slices.Contains(extra, ikTyped) {
			text += "password_file = \"secret\"\n"
		}
	case "eap-tls", "pubkey":
		text += fmt.Sprintf("local_id = %q\nca = \"ca.pem\"\ncert = \"client.pem\"\nkey = \"client.key\"\n", l.ClientID)
	}
	f := filepath.Join(dir, "ikev2.toml")
	if err := os.WriteFile(f, []byte(text+strings.Join(extra, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := os.Stat("/etc/vpncell/profiles.d/" + name + ".toml"); err != nil {
			return // imported twice, removed already
		}
		ensureDown(t, name)
		os.Remove("/etc/vpncell/profiles.d/" + name + ".toml")
		os.RemoveAll("/etc/vpncell/secrets/" + name)
		root(t, "reload")
	})
	out, err := run("", cliPath, "import", "--replace", "--user", userAllowed, name, "--ikev2", f)
	if err != nil {
		t.Fatalf("import %s: %v: %s", name, err, out)
	}
	if strings.Contains(out, l.Secret) {
		t.Errorf("the import prints the secret:\n%s", out)
	}
}

// charonSecrets returns the ids of the shared secrets in vpncell's charon.
func charonSecrets(t *testing.T) []string {
	t.Helper()
	s := viciSession(t)
	defer s.Close()
	out, err := s.Call(context.Background(), "get-shared", vici.NewMessage())
	if err != nil {
		t.Fatalf("get-shared: %v", err)
	}
	ids, _ := out.Get("keys").([]string)
	return ids
}

// noSecretInLogs fails if a secret is in the journal of the daemon or of
// charon since start.
func noSecretInLogs(t *testing.T, start time.Time, secret string) {
	t.Helper()
	out, err := run("", "journalctl", "-u", "vpncelld", "-u", "vpncell-charon", "-o", "cat", "--no-pager", "--since", fmt.Sprintf("@%d", start.Unix()))
	if err != nil {
		t.Fatalf("journalctl: %v", err)
	}
	if strings.Contains(out, secret) {
		t.Error("the secret is in the journal")
	}
}

// TestIKEv2Logins: every login method connects and carries traffic, with
// IPv6 inside the tunnel, over an IPv6 network, with a gateway that has no
// IPv6, and with one that carries only some networks.
func TestIKEv2Logins(t *testing.T) {
	needIK(t)
	guardUserProfiles(t)
	split := []string{"10.99.0.0/24", "10.98.0.0/16", "fd99::/64"}
	s, logins := ikLoginsLab(t,
		lab.IKEVariant{Name: "psk", Auth: "psk"},
		lab.IKEVariant{Name: "pw", Auth: "eap-mschapv2"},
		lab.IKEVariant{Name: "gtc", Auth: "eap-gtc"},
		lab.IKEVariant{Name: "tls", Auth: "eap-tls"},
		lab.IKEVariant{Name: "only4", Auth: "psk", NoIPv6: true},
		lab.IKEVariant{Name: "split", Auth: "eap-mschapv2", LocalTS: split},
	)
	if err := s.RelayIKE6(); err != nil {
		t.Fatal(err)
	}
	const p = "t-ik3"
	ensureDown(t, "t-ik1", "t-ik2")
	for _, tc := range []ikLoginCase{
		{"psk", "psk", s.HostGateway, nil, true, "0.0.0.0/0 ::/0"},
		{"eap-mschapv2", "pw", s.HostGateway, nil, true, "0.0.0.0/0 ::/0"},
		{"eap-gtc", "gtc", s.HostGateway, nil, true, "0.0.0.0/0 ::/0"},
		{"eap-tls", "tls", s.HostGateway, nil, true, "0.0.0.0/0 ::/0"},
		{"over ipv6", "pw", lab.IKEHostGateway6, nil, true, "0.0.0.0/0 ::/0"},
		{"gateway without ipv6", "only4", s.HostGateway, nil, false, "0.0.0.0/0"},
		{"ipv6 not wanted", "psk", s.HostGateway, []string{"ipv6 = false"}, false, "0.0.0.0/0"},
		{"split", "split", s.HostGateway, nil, true, strings.Join(split, " ")},
		{"search domain", "psk", s.HostGateway, []string{`dns_search = ["lab.test"]`}, true, "0.0.0.0/0 ::/0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checkIKLogin(t, s, logins[tc.login], p, tc)
		})
	}
}

// ikLoginCase is one login of a lab responder and what must come out.
type ikLoginCase struct {
	name, login, server string
	extra               []string // more lines of the import file
	ipv6                bool     // inside the tunnel
	routes              string
}

// checkIKLogin imports p for the login, brings it up and checks its
// addresses, routes, traffic, DNS, the host's state, and that nothing leaks.
// The names "split" and "search domain" stand for those configurations.
func checkIKLogin(t *testing.T, s *lab.Server, l *lab.IKELogin, p string, tc ikLoginCase) {
	t.Helper()
	start := time.Now()
	importIKLogin(t, p, tc.server, l, tc.extra...)
	before := mustHostState(t)
	phys := startCapture(t)
	mk := marker()
	if r := root(t, "up", p); r.code != 0 {
		t.Fatalf("up: %v", r)
	}
	st := statusOf(t, p)
	if st.State != "up" {
		t.Fatalf("status: %+v", st)
	}
	var v4, v6 string
	for _, a := range st.Addresses {
		ad := netip.MustParsePrefix(a).Addr()
		switch {
		case s.Pool4.Contains(ad):
			v4 = ad.String()
		case s.Pool6.Contains(ad):
			v6 = ad.String()
		default:
			t.Errorf("address %s is from no pool", a)
		}
	}
	if v4 == "" || (v6 != "") != tc.ipv6 {
		t.Errorf("addresses %v, want IPv4 and IPv6 = %v", st.Addresses, tc.ipv6)
	}
	sameSet := func(a, b []string) bool {
		m := map[string]int{}
		for _, x := range a {
			m[x]++
		}
		for _, x := range b {
			m[x]--
		}
		for _, n := range m {
			if n != 0 {
				return false
			}
		}
		return true
	}
	if !sameSet(st.Routes, strings.Fields(tc.routes)) {
		t.Errorf("routes %v, want %s", st.Routes, tc.routes)
	}
	if isSplit := tc.name == "split"; st.SplitTunnel != isSplit || st.RedirectGateway == isSplit {
		t.Errorf("split %v, full %v", st.SplitTunnel, st.RedirectGateway)
	}
	if out := root(t, "status", p).stdout; tc.name == "split" && (!strings.Contains(out, "10.98.0.0/16") || !strings.Contains(out, "split tunnel")) {
		t.Errorf("status does not show the split routes:\n%s", out)
	}

	if r := inProfile(t, userAllowed, p, "curl", "-sS", "-m", "10", "http://10.99.0.10/"+mk); r.code != 0 || !strings.Contains(r.stdout, "lab-server "+s.Name) || !strings.Contains(r.stdout, "client "+v4) {
		t.Errorf("IPv4: %v", r)
	}
	r6 := inProfile(t, userAllowed, p, "curl", "-6", "-sS", "-m", "10", "http://[fd99::10]/"+mk)
	if ok := r6.code == 0 && strings.Contains(r6.stdout, "lab-server "+s.Name) && strings.Contains(r6.stdout, "client "+v6); ok != tc.ipv6 {
		t.Errorf("IPv6 works: %v, want %v: %v", ok, tc.ipv6, r6)
	}
	if r := inProfile(t, userAllowed, p, "getent", "ahostsv4", "web.lab.test"); r.code != 0 || !strings.HasPrefix(r.stdout, s.SvcIP.String()+" ") {
		t.Errorf("DNS: %v", r)
	}
	// The lab knows svc.lab.test, and not "svc" alone.
	if r := inProfile(t, userAllowed, p, "getent", "ahostsv4", "svc"); (r.code == 0) != (tc.name == "search domain") {
		t.Errorf("short name: %v", r)
	}

	// The host: no change but this profile's XFRM entries. The outer
	// packets are IPv6 only for the IPv6 gateway.
	sas, _, encap := assertHostXfrm(t, xfrmIfID(t, st.Interface))
	id := xfrmIfID(t, st.Interface)
	if sas[id] < 2 || encap[id] != sas[id] {
		t.Errorf("%d SAs, %d with ESP in UDP", sas[id], encap[id])
	}
	if d := lab.DiffState(withoutXfrm(before), withoutXfrm(mustHostState(t))); len(d) > 0 {
		t.Errorf("host namespace changed while up:\n%s", strings.Join(d, "\n"))
	}
	if vs := viciSAs(t, p); len(vs) != 1 || vs[0].RemoteHost != tc.server {
		t.Errorf("IKE_SAs %+v, want one with %s", vs, tc.server)
	}
	phys.stop()
	if n, smp := phys.count("net 10.99.0.0/24 or net 10.203.0.0/16 or net fd99::/64 or net fd97::/16"); n > 0 {
		t.Errorf("LEAK: %d packets on %s:\n%s", n, phys.iface, smp)
	}
	if phys.containsMarker(mk) {
		t.Errorf("LEAK: marker on %s", phys.iface)
	}
	os.RemoveAll(filepath.Dir(phys.file))

	// The secret: in charon only as long as it is needed, in no log.
	has := strings.Contains(strings.Join(charonSecrets(t), " "), ikev2.SecretID(p))
	if want := l.Auth == "psk"; has != want {
		t.Errorf("a secret of the profile is in charon while up: %v, want %v (auth %s)", has, want, l.Auth)
	}
	noSecretInLogs(t, start, l.Secret)
	ensureDown(t, p)
	if d := lab.DiffState(before, mustHostState(t)); len(d) > 0 {
		t.Errorf("host namespace changed:\n%s", strings.Join(d, "\n"))
	}
}

// TestIKEv2Reasons: what status says when a login or the negotiation
// fails; nothing of the tunnel is left, and the profile stays closed.
func TestIKEv2Reasons(t *testing.T) {
	needIK(t)
	guardUserProfiles(t)
	s, logins := ikLoginsLab(t,
		lab.IKEVariant{Name: "psk", Auth: "psk"},
		lab.IKEVariant{Name: "nopool", Auth: "psk", NoPool: true},
		lab.IKEVariant{Name: "esp", Auth: "psk", ESPProposals: []string{"aes256-sha512"}},
		lab.IKEVariant{Name: "ts", Auth: "psk", LocalTS: []string{"10.98.0.0/16"}},
	)
	const p = "t-ik3"
	wrong := *logins["psk"]
	wrong.Dir = t.TempDir()
	for _, f := range []string{"ca.pem", "client.pem", "client.key"} {
		b, _ := os.ReadFile(filepath.Join(logins["psk"].Dir, f))
		os.WriteFile(filepath.Join(wrong.Dir, f), b, 0o600)
	}
	os.WriteFile(filepath.Join(wrong.Dir, "secret"), []byte(logins["nopool"].Secret), 0o600)
	for _, tc := range []struct {
		name   string
		l      *lab.IKELogin
		server string
		extra  []string
		want   string
	}{
		{"wrong psk", &wrong, s.HostGateway, nil, "auth-failure"},
		{"no address", logins["nopool"], s.HostGateway, nil, "no-address"},
		// modp1536 is in no default proposal. (The responder picks the
		// algorithms before it knows which connection is meant, so all of
		// them must refuse.)
		{"ike proposal", logins["psk"], s.HostGateway, []string{`ike_proposals = ["aes256-sha256-modp1536"]`}, "no-proposal"},
		{"esp proposal", logins["esp"], s.HostGateway, []string{`esp_proposals = ["aes128gcm16"]`}, "no-proposal"},
		{"selectors", logins["ts"], s.HostGateway, []string{`remote_ts = ["10.99.0.0/24"]`}, "no-selectors"},
		{"name", logins["psk"], "gateway.vpncell-test.invalid", nil, "name-not-found"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			importIKLogin(t, p, tc.server, tc.l, tc.extra...)
			r := root(t, "up", p)
			if r.code == 0 {
				t.Fatalf("up succeeded: %v", r)
			}
			st := statusOf(t, p)
			if st.Reason != tc.want || st.ReasonText == "" || st.Hint == "" || st.State == "up" {
				t.Errorf("reason %q, want %s (%+v)", st.Reason, tc.want, st)
			}
			t.Logf("%s: %s", st.Reason, st.ReasonText)
			probeBlocked(t, p, marker())
		})
	}
}

// TestIKEv2PasswordSafety: a refused password is sent once and not again
// until the next up; a gateway that asks for it without proving its
// identity gets nothing; two profiles whose logins charon would mix up are
// not up together (DESIGN.md §4.6.7).
func TestIKEv2PasswordSafety(t *testing.T) {
	needIK(t)
	guardUserProfiles(t)
	s, logins := ikLoginsLab(t,
		lab.IKEVariant{Name: "pw", Auth: "eap-mschapv2"},
		lab.IKEVariant{Name: "rogue", Auth: "eap-mschapv2", EAPOnly: true},
		lab.IKEVariant{Name: "atonce", Auth: "eap-mschapv2", NoEAPIdentity: true},
		lab.IKEVariant{Name: "psk", Auth: "psk"},
	)
	// Responses the responder got, from its log.
	responses := func() int {
		b, err := os.ReadFile(s.Responder.LogPath())
		if err != nil {
			t.Fatal(err)
		}
		return strings.Count(string(b), "EAP/RES/MSCHAPV2")
	}
	const p = "t-ik3"
	withSecret := func(t *testing.T, l *lab.IKELogin, secret string) *lab.IKELogin {
		c := *l
		c.Dir = t.TempDir()
		for _, f := range []string{"ca.pem", "client.pem", "client.key"} {
			b, _ := os.ReadFile(filepath.Join(l.Dir, f))
			os.WriteFile(filepath.Join(c.Dir, f), b, 0o600)
		}
		os.WriteFile(filepath.Join(c.Dir, "secret"), []byte(secret), 0o600)
		return &c
	}
	t.Run("refused password", func(t *testing.T) {
		importIKLogin(t, p, s.HostGateway, withSecret(t, logins["pw"], logins["psk"].Secret))
		if r := root(t, "up", p); r.code == 0 {
			t.Fatalf("up with a wrong password succeeded: %v", r)
		}
		n := responses()
		if n == 0 {
			t.Fatal("the gateway got no login at all")
		}
		// Longer than two rounds of the supervisor and the first backoff.
		time.Sleep(15 * time.Second)
		if got := responses(); got != n {
			t.Errorf("the refused password was sent again: %d messages, then %d", n, got)
		}
		st := statusOf(t, p)
		if st.Reason != "auth-failure" || !strings.HasPrefix(st.State, "failed") || !strings.Contains(st.Hint, "does not retry") {
			t.Errorf("status: %+v", st)
		}
		probeBlocked(t, p, marker())
		// The right password and an explicit up.
		ensureDown(t, p)
		importIKLogin(t, p, s.HostGateway, logins["pw"])
		ensureUp(t, p)
		if st := statusOf(t, p); st.State != "up" || st.Reason != "" {
			t.Errorf("after the right password: %+v", st)
		}
	})
	for _, tc := range []struct{ name, login, reason string }{
		{"gateway without a certificate", "rogue", "server-cert"},
		{"certificate and challenge in one message", "atonce", "password-withheld"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			importIKLogin(t, p, s.HostGateway, logins[tc.login])
			n := responses()
			if r := root(t, "up", p); r.code == 0 {
				t.Fatalf("up succeeded: %v", r)
			}
			if got := responses(); got != n {
				t.Errorf("the gateway got %d MSCHAPv2 messages", got-n)
			}
			if st := statusOf(t, p); st.Reason != tc.reason {
				t.Errorf("reason %q, want %s (%+v)", st.Reason, tc.reason, st)
			}
		})
	}
	t.Run("reconnects", func(t *testing.T) {
		// The password is not in charon while up: the daemon logs in again.
		importIKLogin(t, p, s.HostGateway, logins["pw"])
		ensureUp(t, p)
		vs := viciSession(t)
		defer vs.Close()
		m := vici.NewMessage()
		m.Set("ike", "vpncell-"+p)
		m.Set("force", "yes")
		if _, err := vs.Call(context.Background(), "terminate", m); err != nil {
			t.Fatal(err)
		}
		waitFor(t, 60*time.Second, "tunnel up again", func() bool {
			return inProfile(t, userAllowed, p, "curl", "-sS", "-m", "3", "http://10.99.0.10/").code == 0
		})
	})
	t.Run("password left by a daemon that died", func(t *testing.T) {
		importIKLogin(t, p, s.HostGateway, logins["pw"])
		ensureUp(t, p)
		vs := viciSession(t)
		defer vs.Close()
		m := vici.NewMessage()
		m.Set("id", ikev2.SecretID(p))
		m.Set("type", "EAP")
		m.Set("data", logins["pw"].Secret)
		m.Set("owners", []string{logins["pw"].User})
		if _, err := vs.Call(context.Background(), "load-shared", m); err != nil {
			t.Fatal(err)
		}
		has := func() bool { return slices.Contains(charonSecrets(t), ikev2.SecretID(p)) }
		if !has() {
			t.Fatal("the secret was not loaded")
		}
		start := time.Now()
		if out, err := sh("systemctl restart vpncelld"); err != nil {
			t.Fatalf("restart: %v %s", err, out)
		}
		waitFor(t, 30*time.Second, "tunnel after the daemon restart", func() bool { return statusOf(t, p).State == "up" })
		if has() {
			t.Error("the password is still in charon")
		}
		// Adopted, not logged in again (which would unload it too).
		out, _ := run("", "journalctl", "-u", "vpncelld", "-o", "cat", "--no-pager", "--since", fmt.Sprintf("@%d", start.Unix()))
		if !strings.Contains(out, "adopted profile") || !strings.Contains(out, "profile="+p) {
			t.Errorf("the daemon did not adopt %s:\n%s", p, out)
		}
	})
	t.Run("same identity, other secret", func(t *testing.T) {
		const q = "t-ik3b"
		importIKLogin(t, p, s.HostGateway, logins["psk"])
		importIKLogin(t, q, s.HostGateway, withSecret(t, logins["psk"], logins["pw"].Secret))
		ensureUp(t, p)
		r := root(t, "up", q)
		if r.code == 0 || !strings.Contains(r.stderr+r.stdout, "profile "+p+" is up and has the same identities") {
			t.Errorf("up of the second profile: %v", r)
		}
		if st := statusOf(t, p); st.State != "up" {
			t.Errorf("the first profile: %+v", st)
		}
		ensureDown(t, p)
		if r := root(t, "up", q); r.code == 0 {
			t.Errorf("the second profile's PSK is wrong, but it is up: %v", r)
		} else if st := statusOf(t, q); st.Reason != "auth-failure" {
			t.Errorf("reason %q, want auth-failure", st.Reason)
		}
	})
}
