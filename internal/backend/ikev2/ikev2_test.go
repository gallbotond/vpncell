package ikev2

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gallbotond/vpncell/internal/brand"
	"github.com/gallbotond/vpncell/internal/profile"
	"github.com/strongswan/govici/vici"
)

func env(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func goodEnv() map[string]string {
	return map[string]string{
		"PLUTO_VERB": "up-client", "PLUTO_CONNECTION": "vpncell-corp",
		"PLUTO_IF_ID_IN": "1986199553", "PLUTO_IF_ID_OUT": "1986199553",
		"PLUTO_PEER": "198.51.100.1", "PLUTO_PEER_CLIENT": "0.0.0.0/0",
		"PLUTO_MY_SOURCEIP4_1": "10.203.1.1", "PLUTO_DNS4_1": "10.99.0.53",
	}
}

func TestIfID(t *testing.T) {
	id, err := IfID("vpnik5")
	if err != nil || id != brand.IkIfIDBase+5 {
		t.Errorf("IfID(vpnik5) = %#x, %v", id, err)
	}
	for _, bad := range []string{"vpnik", "vpnik12345", "vpnoc5", "vpnik5; rm", "", "vpnik-1", "xvpnik1"} {
		if _, err := IfID(bad); err == nil {
			t.Errorf("IfID(%q) accepted", bad)
		}
	}
	if id, _ := IfID("vpnik0"); id == 0 {
		t.Error("if_id 0 must never be used")
	}
}

func TestParseHookEnv(t *testing.T) {
	e, err := ParseHookEnv(env(goodEnv()))
	if err != nil {
		t.Fatal(err)
	}
	if e.Verb != "up-client" || e.Conn != "vpncell-corp" || len(e.VIPs) != 1 || e.VIPs[0].String() != "10.203.1.1" ||
		len(e.DNS) != 1 || e.DNS[0].String() != "10.99.0.53" || e.Peer.String() != "198.51.100.1" || e.PeerClient.String() != "0.0.0.0/0" {
		t.Errorf("%+v", e)
	}
	g := goodEnv()
	g["PLUTO_DNS6_1"], g["PLUTO_DNS4_2"], g["PLUTO_MY_SOURCEIP4_2"] = "fd99::53", "10.99.0.53", "10.203.1.2"
	e, err = ParseHookEnv(env(g))
	if err != nil || len(e.DNS) != 2 || len(e.VIPs) != 2 {
		t.Errorf("dns %v vips %v err %v", e.DNS, e.VIPs, err)
	}
	// Dual stack: both families in the call for either selector.
	g = goodEnv()
	g["PLUTO_VERB"], g["PLUTO_PEER_CLIENT"], g["PLUTO_MY_SOURCEIP6_1"] = "up-client-v6", "::/0", "fd97::1"
	e, err = ParseHookEnv(env(g))
	if err != nil || !e.up() || len(e.VIPs) != 2 || e.VIPs[1].String() != "fd97::1" {
		t.Errorf("up-client-v6: %+v %v", e, err)
	}
	// IPv6 only.
	delete(g, "PLUTO_MY_SOURCEIP4_1")
	if e, err = ParseHookEnv(env(g)); err != nil || len(e.VIPs) != 1 {
		t.Errorf("IPv6 only: %+v %v", e, err)
	}
	for _, bad := range []string{"10.0.0.1", "::", "::1", "ff02::1", "fe80::1", "fd97::1%eth0", "::ffff:10.0.0.1", "x"} {
		g["PLUTO_MY_SOURCEIP6_1"] = bad
		if _, err := ParseHookEnv(env(g)); err == nil {
			t.Errorf("accepted PLUTO_MY_SOURCEIP6_1=%q", bad)
		}
	}
	g = goodEnv()
	g["PLUTO_VERB"] = "down-client"
	delete(g, "PLUTO_MY_SOURCEIP4_1")
	if e, err = ParseHookEnv(env(g)); err != nil || e.Verb != "down-client" {
		t.Errorf("down-client: %v", err)
	}
	for _, tc := range []struct{ k, v string }{
		{"PLUTO_VERB", "route-client"}, {"PLUTO_VERB", "up-client\n"}, {"PLUTO_VERB", ""},
		{"PLUTO_CONNECTION", ""}, {"PLUTO_CONNECTION", strings.Repeat("a", 65)},
		{"PLUTO_IF_ID_IN", "0"}, {"PLUTO_IF_ID_IN", "x"}, {"PLUTO_IF_ID_OUT", ""}, {"PLUTO_IF_ID_OUT", "-1"},
		{"PLUTO_PEER", "not-an-ip"}, {"PLUTO_PEER_CLIENT", "10.0.0.1/99"},
		{"PLUTO_MY_SOURCEIP4_1", ""}, {"PLUTO_MY_SOURCEIP4_1", "0.0.0.0"}, {"PLUTO_MY_SOURCEIP4_1", "127.0.0.1"},
		{"PLUTO_MY_SOURCEIP4_1", "224.0.0.1"}, {"PLUTO_MY_SOURCEIP4_1", "fd00::1"}, {"PLUTO_MY_SOURCEIP4_1", "10.0.0.1 10.0.0.2"},
		{"PLUTO_DNS4_1", "dns.example.com"}, {"PLUTO_DNS4_1", "0.0.0.0"}, {"PLUTO_DNS4_1", "10.0.0.1\n"},
	} {
		g := goodEnv()
		g[tc.k] = tc.v
		if _, err := ParseHookEnv(env(g)); err == nil {
			t.Errorf("accepted %s=%q", tc.k, tc.v)
		}
	}
	g = goodEnv()
	for i := 1; i <= 9; i++ {
		g["PLUTO_DNS4_"+string(rune('0'+i))] = "10.99.0." + string(rune('0'+i))
	}
	if _, err := ParseHookEnv(env(g)); err == nil {
		t.Error("nine DNS servers accepted")
	}
}

func FuzzParseHookEnv(f *testing.F) {
	f.Add("up-client", "vpncell-x", "5", "5", "1.2.3.4", "10.0.0.2", "10.0.0.53", "0.0.0.0/0")
	f.Fuzz(func(t *testing.T, verb, conn, in, out, peer, vip, dns, client string) {
		g := map[string]string{"PLUTO_VERB": verb, "PLUTO_CONNECTION": conn, "PLUTO_IF_ID_IN": in, "PLUTO_IF_ID_OUT": out,
			"PLUTO_PEER": peer, "PLUTO_MY_SOURCEIP4_1": vip, "PLUTO_DNS4_1": dns, "PLUTO_PEER_CLIENT": client}
		e, err := ParseHookEnv(env(g))
		if err != nil {
			return
		}
		if e.IfIDIn == 0 || e.IfIDOut == 0 || hasCtl(e.Conn) {
			t.Fatalf("accepted: %+v", e)
		}
		for _, a := range e.VIPs {
			if !a.Is4() || a.IsUnspecified() || a.IsLoopback() || a.IsMulticast() {
				t.Fatalf("bad VIP %v", a)
			}
		}
	})
}

// RunHook refuses calls for another profile's connection or interface
// before it changes anything.
func TestRunHookRefusals(t *testing.T) {
	old := brand.RunDir
	brand.RunDir = t.TempDir()
	defer func() { brand.RunDir = old }()
	deps := HookDeps{Ifname: func(string) (string, error) { return "vpnik5", nil }}
	set := func(m map[string]string) {
		for k := range goodEnv() {
			t.Setenv(k, "")
		}
		for k, v := range m {
			t.Setenv(k, v)
		}
	}
	id := "1986199557" // 0x76630005
	for _, tc := range []struct {
		name string
		mod  func(map[string]string)
	}{
		{"another profile's connection", func(m map[string]string) { m["PLUTO_CONNECTION"] = "vpncell-other" }},
		{"another interface's if_id in", func(m map[string]string) { m["PLUTO_IF_ID_IN"] = "1986199558" }},
		{"another interface's if_id out", func(m map[string]string) { m["PLUTO_IF_ID_OUT"] = "7" }},
		{"bad verb", func(m map[string]string) { m["PLUTO_VERB"] = "x" }},
	} {
		m := goodEnv()
		m["PLUTO_IF_ID_IN"], m["PLUTO_IF_ID_OUT"] = id, id
		m["PLUTO_CONNECTION"] = "vpncell-corp"
		tc.mod(m)
		set(m)
		if rc := RunHook([]string{"corp"}, deps); rc == 0 {
			t.Errorf("%s: hook succeeded", tc.name)
		}
	}
	for _, bad := range [][]string{nil, {"a", "b"}, {"../x"}, {"UPPER"}} {
		if RunHook(bad, deps) == 0 {
			t.Errorf("RunHook(%v) succeeded", bad)
		}
	}
	// A down-client call for the right profile is only recorded.
	m := goodEnv()
	m["PLUTO_IF_ID_IN"], m["PLUTO_IF_ID_OUT"], m["PLUTO_VERB"] = id, id, "down-client"
	set(m)
	if rc := RunHook([]string{"corp"}, deps); rc != 0 {
		t.Errorf("down-client rc %d", rc)
	}
	if b, err := os.ReadFile(HookStatePath("corp")); err != nil || !strings.Contains(string(b), "down-client") {
		t.Errorf("hook state: %q %v", b, err)
	}
}

func testProfile(t *testing.T, extra string) *profile.Profile {
	t.Helper()
	p, err := profile.Parse("corp", []byte(`backend = "ikev2"
[ikev2]
server = "vpn.example.com"
ca = "/e/ca.pem"
cert = "/e/cert.pem"
key = "/e/key.pem"
`+extra))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestBuildConn(t *testing.T) {
	p := testProfile(t, `remote_id = "gw.example.com"
local_id = "alice@example.com"
remote_ts = ["10.0.0.0/8"]
ike_proposals = ["aes256-sha256-modp2048"]
esp_proposals = ["aes256gcm16-ecp256"]
mobike = false
`)
	creds := &Credentials{CAs: []string{"CA1", "CA2"}, Certs: []string{"CERT"}, Key: "KEY"}
	conn, err := BuildConn(p, brand.IkIfIDBase+7, "/usr/sbin/vpncelld", creds)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"version": "2", "mobike": "no", "dpd_delay": "30s",
		// charon would log in without a pause if this were longer than the
		// lifetime the gateway gives.
		"over_time": "90s",
	}
	for k, v := range want {
		if conn.Get(k) != v {
			t.Errorf("%s = %v, want %s", k, conn.Get(k), v)
		}
	}
	if r := conn.Get("remote_addrs").([]string); len(r) != 1 || r[0] != "vpn.example.com" {
		t.Errorf("remote_addrs %v", r)
	}
	if v := conn.Get("vips").([]string); len(v) != 1 || v[0] != "0.0.0.0" {
		t.Errorf("vips %v", v)
	}
	if pr := conn.Get("proposals").([]string); pr[0] != "aes256-sha256-modp2048" {
		t.Errorf("proposals %v", pr)
	}
	local := conn.Get("local").(*vici.Message)
	if local.Get("auth") != "pubkey" || local.Get("id") != "alice@example.com" || local.Get("certs").([]string)[0] != "CERT" {
		t.Errorf("local %v", local)
	}
	remote := conn.Get("remote").(*vici.Message)
	if remote.Get("id") != "gw.example.com" || len(remote.Get("cacerts").([]string)) != 2 {
		t.Errorf("remote %v", remote)
	}
	// The key never goes into the connection.
	if strings.Contains(conn.String(), "KEY") {
		t.Error("the private key is in load-conn")
	}
	child := conn.Get("children").(*vici.Message).Get("vpncell-corp").(*vici.Message)
	for k, v := range map[string]string{"if_id_in": "1986199559", "if_id_out": "1986199559", "start_action": "none",
		"dpd_action": "clear", "close_action": "none", "updown": "/usr/sbin/vpncelld ik-hook corp"} {
		if child.Get(k) != v {
			t.Errorf("child %s = %v, want %s", k, child.Get(k), v)
		}
	}
	if ts := child.Get("remote_ts").([]string); len(ts) != 1 || ts[0] != "10.0.0.0/8" {
		t.Errorf("remote_ts %v", ts)
	}
	if e := child.Get("esp_proposals").([]string); e[0] != "aes256gcm16-ecp256" {
		t.Errorf("esp_proposals %v", e)
	}
	// Defaults: no local id, MOBIKE on, full tunnel, no proposals.
	conn, err = BuildConn(testProfile(t, ""), brand.IkIfIDBase+1, "/x", creds)
	if err != nil {
		t.Fatal(err)
	}
	if conn.Get("mobike") != "yes" || conn.Get("proposals") != nil || conn.Get("local").(*vici.Message).Get("id") != nil {
		t.Errorf("defaults: %v", conn)
	}
	if ts := conn.Get("children").(*vici.Message).Get("vpncell-corp").(*vici.Message).Get("remote_ts").([]string); ts[0] != "0.0.0.0/0" {
		t.Errorf("default remote_ts %v", ts)
	}
	if rid := conn.Get("remote").(*vici.Message).Get("id"); rid != "vpn.example.com" {
		t.Errorf("default remote id %v", rid)
	}
}

func TestReadCredentials(t *testing.T) {
	dir := t.TempDir()
	cert := "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
	_ = cert
	p := testProfile(t, "")
	p.IKEv2.CA, p.IKEv2.Cert, p.IKEv2.Key = filepath.Join(dir, "ca.pem"), filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	if _, err := ReadCredentials(p); err == nil {
		t.Error("missing files accepted")
	}
	for _, f := range []string{p.IKEv2.CA, p.IKEv2.Cert} {
		os.WriteFile(f, []byte("no pem here"), 0o600)
	}
	os.WriteFile(p.IKEv2.Key, []byte("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"), 0o600)
	if _, err := ReadCredentials(p); err == nil || !strings.Contains(err.Error(), "ca:") {
		t.Errorf("garbage CA: %v", err)
	}
}

func TestSplitCerts(t *testing.T) {
	two := "junk\n-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n-----BEGIN PRIVATE KEY-----\nBBBB\n-----END PRIVATE KEY-----\n-----BEGIN CERTIFICATE-----\nCCCC\n-----END CERTIFICATE-----\n"
	got := splitCerts([]byte(two))
	if len(got) != 2 || strings.Contains(got[0]+got[1], "PRIVATE") {
		t.Errorf("%q", got)
	}
}

func TestParseSAs(t *testing.T) {
	child := vici.NewMessage()
	child.Set("name", "vpncell-corp")
	child.Set("uniqueid", "3")
	child.Set("state", "INSTALLED")
	child.Set("encap", "yes")
	child.Set("bytes-in", "1000")
	child.Set("bytes-out", "2000")
	child.Set("if-id-in", "76630001")
	child.Set("if-id-out", "0x76630001")
	child.Set("remote-ts", []string{"0.0.0.0/0"})
	child.Set("local-ts", []string{"10.203.1.1/32"})
	chs := vici.NewMessage()
	chs.Set("vpncell-corp-3", child)
	sa := vici.NewMessage()
	sa.Set("state", "ESTABLISHED")
	sa.Set("remote-host", "198.51.100.1")
	sa.Set("remote-port", "4500")
	sa.Set("uniqueid", "9")
	sa.Set("initiator-spi", "0123456789abcdef")
	sa.Set("tasks-active", []string{"IKE_REKEY"})
	sa.Set("established", "42")
	sa.Set("local-vips", []string{"10.203.1.1"})
	sa.Set("child-sas", chs)
	m := vici.NewMessage()
	m.Set("vpncell-corp", sa)
	m.Set("noise", "not a section")
	got := ParseSAs(m)
	if len(got) != 1 {
		t.Fatalf("%v", got)
	}
	s := got[0]
	if s.Name != "vpncell-corp" || !s.IsEstablished() || s.RemotePort != 4500 || s.Established != 42 ||
		len(s.LocalVIPs) != 1 || s.LocalVIPs[0] != netip.MustParseAddr("10.203.1.1") {
		t.Errorf("%+v", s)
	}
	if s.UniqueID != "9" || s.SPI != "0123456789abcdef" || len(s.Active) != 1 {
		t.Errorf("%+v", s)
	}
	c, ok := s.Installed()
	if !ok || !c.Encap || c.BytesIn != 1000 || c.BytesOut != 2000 || c.IfIDIn != 0x76630001 ||
		len(c.RemoteTS) != 1 || c.RemoteTS[0].String() != "0.0.0.0/0" {
		t.Errorf("%+v", c)
	}
	if got := ParseSAs(vici.NewMessage()); len(got) != 0 {
		t.Errorf("empty: %v", got)
	}
	if _, ok := (SA{State: "CONNECTING"}).Installed(); ok {
		t.Error("child installed in an empty SA")
	}
}

func TestClassify(t *testing.T) {
	for _, tc := range []struct {
		err   string
		lines []string
		want  string
	}{
		{"establishing CHILD_SA 'x' not finished after 30000 ms", nil, ReasonUnreachable},
		{"initiate failed", []string{"giving up after 5 retransmits"}, ReasonUnreachable},
		{"x", []string{"no trusted ECDSA public key found for 'gw'"}, ReasonServerCert},
		{"x", []string{"received AUTH_FAILED notify error"}, ReasonAuthFailure},
		{"x", []string{"constraint check failed: peer not authenticated by CA"}, ReasonServerCert},
		{"x", []string{"received NO_PROPOSAL_CHOSEN notify error"}, ReasonProposal},
		{"something else", []string{"hello"}, ReasonFailed},
		// The lines charon 6.0.4 wrote for each case (test/ikspike).
		{"establishing CHILD_SA 'x' failed", []string{"parsed IKE_AUTH response 1 [ N(AUTH_FAILED) ]", "received AUTHENTICATION_FAILED notify error"}, ReasonAuthFailure},
		{"establishing CHILD_SA 'x' failed", []string{"EAP-MS-CHAPv2 failed with error ERROR_AUTHENTICATION_FAILURE: '(null)'", "EAP_MSCHAPV2 method failed"}, ReasonAuthFailure},
		{"establishing CHILD_SA 'x' failed", []string{"received NO_PROPOSAL_CHOSEN notify, no CHILD_SA built", "failed to establish CHILD_SA, keeping IKE_SA"}, ReasonProposal},
		{"establishing CHILD_SA 'x' failed", []string{"received TS_UNACCEPTABLE notify, no CHILD_SA built", "failed to establish CHILD_SA, keeping IKE_SA"}, ReasonSelectors},
		{"establishing CHILD_SA 'x' failed", []string{"received INTERNAL_ADDRESS_FAILURE notify, no CHILD_SA built"}, ReasonNoAddress},
		{"establishing CHILD_SA 'x' failed", []string{"unable to resolve gw.example.com, initiate aborted"}, ReasonResolve},
		{"CHILD_SA 'x' not established after 30000ms", []string{"retransmit 1 of request with message ID 0"}, ReasonUnreachable},
		// libreswan 5.2 with an IPv6 DNS server (IK5).
		{"CHILD_SA 'x' not established after 30000ms", []string{"invalid attribute length 17 for INTERNAL_IP6_DNS", "CONFIGURATION verification failed", "could not decrypt payloads", "message verification failed", "IKE_AUTH response with message ID 1 processing failed", "retransmit 1 of request with message ID 1", "giving up after 3 retransmits"}, ReasonBadAnswer},
		// libreswan 5.2 answers with its own networks if it has none of the
		// requested ones.
		{"establishing CHILD_SA 'x' failed", []string{"selected proposal: ESP:AES_GCM_16_256/NO_EXT_SEQ", "no acceptable traffic selectors found", "failed to establish CHILD_SA, keeping IKE_SA"}, ReasonSelectors},
		// A stray bad packet does not hide the gateway's own answer.
		{"establishing CHILD_SA 'x' failed", []string{"could not decrypt payloads", "received AUTHENTICATION_FAILED notify error"}, ReasonAuthFailure},
		// The gateway asked for the password without a certificate.
		{"establishing CHILD_SA 'x' failed", []string{"allow mutual EAP-only authentication", "no EAP key found for hosts 'gw' - 'bob'", "EAP_MSCHAPV2 method failed"}, ReasonServerCert},
		// Certificate and challenge in one message.
		{"establishing CHILD_SA 'x' failed", []string{"parsed IKE_AUTH response 1 [ IDr CERT AUTH EAP/REQ/MSCHAPV2 ]", "authentication of 'gw' with RSA signature successful", "no EAP key found for hosts 'gw' - 'bob'", "EAP_MSCHAPV2 method failed"}, ReasonWithheld},
		// The password came too late: that is not a refused login.
		{"establishing CHILD_SA 'x' failed", []string{"authentication of 'gw' with RSA signature successful", "no EAP key found for hosts 'gw' - 'bob'", "EAP_MSCHAPV2 method failed"}, ReasonFailed},
		// Lines of charon 6.0.4 (test/ikspike, TestInteractive).
		{"x", []string{"parsed IKE_AUTH response 2 [ EAP/REQ/MSCHAPV2 ]", "server requested EAP_MSCHAPV2 authentication (id 0x93)", "requesting EAP_GTC authentication, sending EAP_NAK",
			"parsed IKE_AUTH response 3 [ EAP/FAIL ]", "received EAP_FAILURE, EAP authentication failed"}, ReasonMethod},
		{"x", []string{"parsed IKE_AUTH response 2 [ EAP/REQ/GTC ]", "server requested EAP_GTC authentication (id 0x5C)", "generating IKE_AUTH request 3 [ EAP/RES/GTC ]",
			"parsed IKE_AUTH response 3 [ EAP/FAIL ]", "received EAP_FAILURE, EAP authentication failed"}, ReasonAuthFailure},
		{"x", []string{"parsed IKE_AUTH response 1 [ IDr CERT AUTH EAP/REQ/GTC ]", "server requested EAP_GTC authentication (id 0x5C)", "no EAP key found for 'bob' - 'gw'", "EAP_GTC method failed"}, ReasonWithheld},
		// A gateway that asks twice (made up from the client's source: strongSwan's own responder never does).
		{"x", []string{"parsed IKE_AUTH response 2 [ EAP/REQ/GTC ]", "server requested EAP_GTC authentication (id 0x5C)", "generating IKE_AUTH request 3 [ EAP/RES/GTC ]",
			"parsed IKE_AUTH response 3 [ EAP/REQ/GTC ]", "no EAP key found for 'bob' - 'gw'", "EAP_GTC method failed"}, ReasonSecond},
	} {
		r, text := classify(tc.err, tc.lines)
		if r != tc.want || text == "" {
			t.Errorf("classify(%q, %q) = %s, %q; want %s", tc.err, tc.lines, r, text, tc.want)
		}
	}
	// Control characters from the network never reach the text.
	_, text := classify("x", []string{"id \x1b[31mred\nline"})
	if strings.ContainsAny(text, "\x1b\n") {
		t.Errorf("control characters in %q", text)
	}
}

func TestCheckAppArmor(t *testing.T) {
	dir := t.TempDir()
	on, prof, local := filepath.Join(dir, "enabled"), filepath.Join(dir, "profile"), filepath.Join(dir, "local")
	oldOn, oldProf, oldLocal := apparmorOn, apparmorProf, apparmorLocal
	apparmorOn, apparmorProf, apparmorLocal = on, prof, local
	defer func() { apparmorOn, apparmorProf, apparmorLocal = oldOn, oldProf, oldLocal }()
	// AppArmor off, or no profile for charon: nothing to include.
	if err := CheckAppArmor(); err != nil {
		t.Errorf("no AppArmor: %v", err)
	}
	os.WriteFile(on, []byte("Y\n"), 0o644)
	if err := CheckAppArmor(); err != nil {
		t.Errorf("no profile: %v", err)
	}
	os.WriteFile(prof, []byte("profile charon-systemd {}\n"), 0o644)
	if err := CheckAppArmor(); err == nil || !strings.Contains(err.Error(), "dpkg-reconfigure vpncell") {
		t.Errorf("missing local file: %v", err)
	}
	os.WriteFile(local, []byte("# admin's rules\n#include \"/other\"\n"), 0o644)
	if err := CheckAppArmor(); err == nil {
		t.Error("local file without the include accepted")
	}
	os.WriteFile(local, []byte("# admin's rules\n  #include \""+brand.CharonAppArmorInclude+"\"  \n"), 0o644)
	if err := CheckAppArmor(); err != nil {
		t.Errorf("include present: %v", err)
	}
	os.WriteFile(on, []byte("N\n"), 0o644)
	os.WriteFile(local, nil, 0o644)
	if err := CheckAppArmor(); err != nil {
		t.Errorf("AppArmor disabled: %v", err)
	}
}

func TestTunnelMTU(t *testing.T) {
	if got := TunnelMTU(netip.Addr{}, true); got != fallbackMTU {
		t.Errorf("no peer: %d", got)
	}
	if got := TunnelMTU(netip.MustParseAddr("127.0.0.1"), false); got != pathMTU-espOverhead {
		t.Errorf("loopback: %d", got)
	}
	if got := TunnelMTU(netip.MustParseAddr("::1"), true); got != max(pathMTU-espOverhead6, minMTU6) && got != fallbackMTU {
		t.Errorf("IPv6 loopback: %d", got)
	}
}

func TestHookStateRoundTrip(t *testing.T) {
	old := brand.RunDir
	brand.RunDir = t.TempDir()
	defer func() { brand.RunDir = old }()
	if _, ok := readHookState("corp"); ok {
		t.Error("state of a profile that never ran the hook")
	}
	writeHookState("corp", HookState{Verb: "failed", Err: "PLUTO_MY_SOURCEIP4_1: missing"})
	h, ok := readHookState("corp")
	if !ok || h.Verb != "failed" || !strings.Contains(h.Err, "SOURCEIP4") || h.At == 0 {
		t.Errorf("%+v %v", h, ok)
	}
}
