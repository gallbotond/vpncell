package openconnect

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/gallbotond/vpncell/internal/backend"
	"github.com/gallbotond/vpncell/internal/backend/openvpn"
	"github.com/gallbotond/vpncell/internal/brand"
	"github.com/gallbotond/vpncell/internal/ocauth"
	"github.com/gallbotond/vpncell/internal/profile"
)

// labEnv is a connect environment as ocserv 1.3 sends it (DESIGN.md
// §4.5.1).
func labEnv() map[string]string {
	return map[string]string{
		"reason": "connect", "TUNDEV": "vpnoc3", "VPNPID": "4242", "VPNGATEWAY": "127.0.99.21",
		"INTERNAL_IP4_ADDRESS": "10.202.21.2", "INTERNAL_IP4_NETMASK": "255.255.255.0", "INTERNAL_IP4_NETMASKLEN": "24",
		"INTERNAL_IP4_MTU": "1434", "INTERNAL_IP4_DNS": "10.99.0.53 fd99::53", "CISCO_DEF_DOMAIN": "lab.test corp.test",
		"CISCO_SPLIT_INC": "2", "CISCO_SPLIT_INC_0_ADDR": "10.99.0.0", "CISCO_SPLIT_INC_0_MASK": "255.255.255.0",
		"CISCO_SPLIT_INC_0_MASKLEN": "24", "CISCO_SPLIT_INC_1_ADDR": "172.16.0.0", "CISCO_SPLIT_INC_1_MASK": "255.240.0.0",
		"CISCO_IPV6_SPLIT_INC": "1", "CISCO_IPV6_SPLIT_INC_0_ADDR": "fd99::", "CISCO_IPV6_SPLIT_INC_0_MASKLEN": "64",
		// The headers come in one variable, a line each: the variables
		// named like them do not survive /bin/sh -c.
		"CISCO_CSTP_OPTIONS": "X-CSTP-Version=1\nX-CSTP-DPD=20\nX-CSTP-Session-Timeout=3600\nX-CSTP-Session-Timeout-Remaining=3600\nX-CSTP-Idle-Timeout=none",
	}
}

func getter(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func TestSessionTimeoutHeader(t *testing.T) {
	for _, c := range []struct {
		opts string
		want int64
	}{
		{"X-CSTP-Session-Timeout-Remaining=25", 25},
		{"X-CSTP-DPD=20\nX-CSTP-Session-Timeout=3600\nX-CSTP-Session-Timeout-Remaining=120\n", 120},
		{"X-CSTP-Session-Timeout-Remaining=none", -1},
		{"X-CSTP-Session-Timeout-Remaining=0", -1},
		{"X-CSTP-Session-Timeout=3600", -1}, // only the Remaining header counts
		{"", -1},
	} {
		m := labEnv()
		m["CISCO_CSTP_OPTIONS"] = c.opts
		e, err := ParseHookEnv(getter(m))
		if err != nil || e.SessionRemaining != c.want {
			t.Errorf("%q: %v %v, want %d", c.opts, e, err, c.want)
		}
	}
	// A dashed variable (a direct exec without a shell) still works.
	m := labEnv()
	m["CISCO_CSTP_OPTIONS"] = ""
	m["X-CSTP-Session-Timeout-Remaining"] = "77"
	if e, err := ParseHookEnv(getter(m)); err != nil || e.SessionRemaining != 77 {
		t.Errorf("dashed variable: %v %v", e, err)
	}
}

func TestParseHookEnv(t *testing.T) {
	e, err := ParseHookEnv(getter(labEnv()))
	if err != nil {
		t.Fatal(err)
	}
	if e.TunDev != "vpnoc3" || e.Addr4 != netip.MustParsePrefix("10.202.21.2/32") || e.MTU != 1434 || e.VPNPID != 4242 {
		t.Errorf("%+v", e)
	}
	if fmt.Sprint(e.DNS) != "[10.99.0.53 fd99::53]" || fmt.Sprint(e.Search) != "[lab.test corp.test]" {
		t.Errorf("dns %v search %v", e.DNS, e.Search)
	}
	if fmt.Sprint(e.SplitInc) != "[10.99.0.0/24 172.16.0.0/12 fd99::/64]" || e.SessionRemaining != 3600 {
		t.Errorf("split %v remaining %d", e.SplitInc, e.SessionRemaining)
	}
	bad := map[string]string{
		"TUNDEV":                      "eth0",
		"INTERNAL_IP4_ADDRESS":        "10.0.0.1/24",
		"INTERNAL_IP4_MTU":            "100",
		"INTERNAL_IP4_DNS":            "10.99.0.53 evil",
		"CISCO_DEF_DOMAIN":            "a..b",
		"CISCO_SPLIT_INC":             "1025",
		"CISCO_SPLIT_INC_1_MASK":      "255.0.255.0",
		"CISCO_SPLIT_INC_0_MASKLEN":   "33",
		"CISCO_IPV6_SPLIT_INC_0_ADDR": "10.0.0.0",
		"CISCO_CSTP_OPTIONS":          "X-CSTP-Session-Timeout-Remaining=-5",
		"CISCO_SPLIT_DNS":             "x\ny",
		"VPNPID":                      "1",
		"reason":                      "rm -rf",
		"INTERNAL_IP6_NETMASK":        "fe80::1%eth0/64",
	}
	for k, v := range bad {
		m := labEnv()
		m[k] = v
		if k == "CISCO_SPLIT_INC_0_MASKLEN" {
			delete(m, "CISCO_SPLIT_INC_0_MASK")
		}
		if k == "CISCO_SPLIT_INC_1_MASK" {
			delete(m, "CISCO_SPLIT_INC_1_MASKLEN")
		}
		_, err := ParseHookEnv(getter(m))
		if err == nil {
			t.Errorf("%s=%q accepted", k, v)
			continue
		}
		if !strings.Contains(err.Error(), "invalid") {
			t.Errorf("%s: error %q does not say invalid", k, err)
		}
	}
	// Nine DNS servers are too many; IPv6 needs an MTU of at least 1280.
	m := labEnv()
	m["INTERNAL_IP4_DNS"] = "10.0.0.1 10.0.0.2 10.0.0.3 10.0.0.4 10.0.0.5 10.0.0.6 10.0.0.7 10.0.0.8 10.0.0.9"
	if _, err := ParseHookEnv(getter(m)); err == nil {
		t.Error("9 DNS servers accepted")
	}
	m = labEnv()
	m["INTERNAL_IP6_NETMASK"] = "fd00::2/64"
	m["INTERNAL_IP4_MTU"] = "1200"
	if _, err := ParseHookEnv(getter(m)); err == nil {
		t.Error("MTU 1200 with IPv6 accepted")
	}
	// Other reasons need no tunnel variables.
	if e, err := ParseHookEnv(getter(map[string]string{"reason": "disconnect"})); err != nil || e.Reason != "disconnect" {
		t.Errorf("disconnect: %v", err)
	}
	if _, err := ParseHookEnv(getter(map[string]string{"reason": "connect", "TUNDEV": "vpnoc1"})); err == nil {
		t.Error("connect without an address accepted")
	}
}

// A gateway with a long route list still connects: the routes are only
// reported (a limit of 64 once failed such a connection).
func TestParseHookEnvManySplitRoutes(t *testing.T) {
	m := labEnv()
	n := maxSplitRoutes
	m["CISCO_SPLIT_INC"] = strconv.Itoa(n)
	m["CISCO_SPLIT_EXC"] = strconv.Itoa(n)
	doms := make([]string, n)
	for i := 0; i < n; i++ {
		for _, k := range []string{"CISCO_SPLIT_INC_", "CISCO_SPLIT_EXC_"} {
			m[fmt.Sprintf("%s%d_ADDR", k, i)] = fmt.Sprintf("10.%d.%d.0", 100+i/256, i%256)
			m[fmt.Sprintf("%s%d_MASKLEN", k, i)] = "24"
		}
		doms[i] = fmt.Sprintf("d%d.corp.test", i)
	}
	m["CISCO_SPLIT_DNS"] = strings.Join(doms, ",")
	e, err := ParseHookEnv(getter(m))
	if err != nil {
		t.Fatalf("%d routes: %v", n, err)
	}
	if len(e.SplitExc) != n || len(e.SplitDNS) != n || len(e.SplitInc) < n {
		t.Errorf("inc %d exc %d dns %d", len(e.SplitInc), len(e.SplitExc), len(e.SplitDNS))
	}
	m["CISCO_SPLIT_DNS"] += ",one.more.test"
	if _, err := ParseHookEnv(getter(m)); err == nil {
		t.Error("more split DNS domains than the limit accepted")
	}
}

func FuzzParseHookEnv(f *testing.F) {
	f.Add("10.202.21.2", "1434", "10.99.0.53 fd99::53", "lab.test", "1", "10.99.0.0", "24", "3600")
	f.Fuzz(func(t *testing.T, addr, mtu, dns, dom, n, saddr, smask, rem string) {
		m := map[string]string{"reason": "connect", "TUNDEV": "vpnoc1", "INTERNAL_IP4_ADDRESS": addr, "INTERNAL_IP4_MTU": mtu,
			"INTERNAL_IP4_DNS": dns, "CISCO_DEF_DOMAIN": dom, "CISCO_SPLIT_INC": n, "CISCO_SPLIT_INC_0_ADDR": saddr,
			"CISCO_SPLIT_INC_0_MASKLEN": smask, "X-CSTP-Session-Timeout-Remaining": rem}
		e, err := ParseHookEnv(getter(m))
		if err != nil {
			return
		}
		if e.MTU != 0 && (e.MTU < 576 || e.MTU > 9000) {
			t.Fatalf("MTU %d", e.MTU)
		}
		if len(e.DNS) > maxDNS || len(e.Search) > maxSearch || len(e.SplitInc) > maxSplitRoutes {
			t.Fatal("limits")
		}
		for _, s := range e.Search {
			if !profile.ValidDomain(s) || strings.ContainsAny(s, "\n\r ") {
				t.Fatalf("domain %q", s)
			}
		}
	})
}

func TestClassifyLogin(t *testing.T) {
	cases := []struct {
		lines  []string
		reason string
		code   int
	}{
		{[]string{"POST https://127.0.99.99/", "Failed to connect to 127.0.99.99:443: Connection refused", "Failed to open HTTPS connection to 127.0.99.99", "Failed to complete authentication"}, ReasonUnreachable, ExitRetry},
		{[]string{"SSL negotiation with x", "Connected to HTTPS on x", "XML POST enabled", "Login failed.", "User input required in non-interactive mode"}, ReasonAuthFailure, ExitLogin},
		{[]string{"SSL negotiation with x", "None of the 1 fingerprint(s) specified via --servercert match server's certificate"}, ReasonServerCert, ExitServerCert},
		{[]string{"SSL negotiation with x", "Connected to HTTPS on x", "Please enter your one-time password", "User input required in non-interactive mode"}, ReasonLoginFailed, ExitLogin},
		// A transport error after the server answered is not retried.
		{[]string{"Connected to HTTPS on x", "Connection timed out"}, ReasonLoginFailed, ExitLogin},
		{[]string{"something new and unknown"}, ReasonLoginFailed, ExitLogin},
		// Seen with openconnect 9.12 against a listener that drops the
		// connection, and for a name that does not resolve.
		{[]string{"POST https://127.0.99.251:8443/", "Connected to 127.0.99.251:8443", "SSL negotiation with 127.0.99.251",
			"SSL connection failure: The TLS connection was non-properly terminated.", "Failed to open HTTPS connection to 127.0.99.251",
			"Failed to complete authentication"}, ReasonUnreachable, ExitRetry},
		{[]string{"POST https://x.invalid/", "getaddrinfo failed for host 'x.invalid': Name or service not known",
			"Failed to open HTTPS connection to x.invalid", "Failed to complete authentication"}, ReasonUnreachable, ExitRetry},
		// A client certificate the gateway refuses: seen with openconnect
		// 9.12 against ocserv; the server certificate line comes first.
		{[]string{"POST https://127.0.99.39/", "Connected to 127.0.99.39:443", "Client certificate expires soon at: Mon, 07 Dec 2026 20:54:50 GMT",
			"Using client certificate 'vclab-414bec24'", "SSL negotiation with 127.0.99.39", "Server certificate verify failed: signer not found",
			"SSL connection failure: The TLS connection was non-properly terminated.", "Failed to open HTTPS connection to 127.0.99.39",
			"Failed to complete authentication"}, ReasonUnreachable, ExitRetry},
		// A second factor on a password-file profile.
		{[]string{"Connected to HTTPS on 127.0.99.21 with ciphersuite (TLS1.2)", "XML POST enabled", "Please enter your username.",
			"Please enter your password.", "Please enter your OTP password.", "Password:", "***", "User input required in non-interactive mode",
			"Failed to complete authentication"}, ReasonLoginFailed, ExitLogin},
		{nil, ReasonLoginFailed, ExitLogin},
		// Other vendors (OC8), lines seen against OpenConnect's fake
		// servers. Fortinet's refusal is positively known; GlobalProtect's
		// (HTTP 512, then a new prompt) and a 2FA challenge are not: both
		// are login-failed, which is not retried either.
		{[]string{"Connected to HTTPS on 127.0.0.1", "POST https://127.0.0.1/remote/logincheck", "Got HTTP response: HTTP/1.1 405 METHOD NOT ALLOWED",
			"Unexpected 405 result from server", "Invalid credentials; try again.", "Password:", "***", "User input required in non-interactive mode",
			"Failed to complete authentication"}, ReasonAuthFailure, ExitLogin},
		{[]string{"Connected to HTTPS on 127.0.0.1", "Please login to this fake GP VPN portal", "Got HTTP response: HTTP/1.1 512 UNKNOWN",
			"Unexpected 512 result from server", "Please login to this fake GP VPN portal", "Password:", "***", "User input required in non-interactive mode",
			"Failed to complete authentication"}, ReasonLoginFailed, ExitLogin},
		{[]string{"Connected to HTTPS on 127.0.0.1", "Please enter the second factor", "User input required in non-interactive mode"}, ReasonLoginFailed, ExitLogin},
	}
	for _, c := range cases {
		r, code := ClassifyLogin(c.lines)
		if r != c.reason || code != c.code {
			t.Errorf("%q: got %s/%d, want %s/%d", c.lines, r, code, c.reason, c.code)
		}
	}
}

func TestTunnelExit(t *testing.T) {
	for _, c := range []struct {
		code                 int
		reason               string
		connected, automatic bool
		want                 int
	}{
		{1, ReasonServerCert, true, true, ExitServerCert},
		{-1, "", true, true, ExitRetry},
		{2, ReasonLoginNeeded, true, true, ExitRetry},
		{2, ReasonLoginNeeded, false, true, ExitLogin},
		{2, ReasonLoginNeeded, false, false, ExitLoginNeeded},
		{1, ReasonLost, true, true, ExitRetry},
		{0, "", true, true, 0},
	} {
		if got := TunnelExit(c.code, c.reason, c.connected, c.automatic); got != c.want {
			t.Errorf("%+v: got %d", c, got)
		}
	}
	if r := ClassifyTunnel([]string{"Got CONNECT response: HTTP/1.1 401 Cookie is not acceptable", "Cookie was rejected by server; exiting."}); r != ReasonLoginNeeded {
		t.Errorf("cookie: %s", r)
	}
	if r := ClassifyTunnel([]string{"CSTP reconnect failed"}); r != ReasonLost {
		t.Errorf("lost: %s", r)
	}
	// A pin mismatch on a reconnect stays server-cert (not retried).
	mismatch := []string{"None of the 1 fingerprint(s) specified via --servercert match server's certificate: pin-sha256:x", "CSTP reconnect failed"}
	if r := ClassifyTunnel(mismatch); r != ReasonServerCert || TunnelExit(1, r, true, true) != ExitServerCert {
		t.Errorf("mismatch then reconnect failed: %s", r)
	}
	if TunnelExit(5, "", true, true) != ExitRetry {
		t.Error("unknown openconnect exit code not mapped to a retry")
	}
}

func TestArgs(t *testing.T) {
	o := &profile.OpenConnect{Gateway: "https://vpn.example.com/eng", Protocol: "anyconnect", ServerCert: []string{"pin-sha256:a", "pin-sha256:b"},
		Login: profile.LoginPasswordFile, User: "alice", Usergroup: "eng"}
	la := LoginArgs(o)
	want := []string{"--authenticate", "--non-inter", "--protocol=anyconnect", "--servercert=pin-sha256:a", "--servercert=pin-sha256:b",
		"--authgroup=eng", "--user=alice", "--passwd-on-stdin", "--", "https://vpn.example.com/eng"}
	if !slices.Equal(la, want) {
		t.Errorf("login args %q", la)
	}
	c := ocauth.Checked{Cookie: "SECRETCOOKIE", ConnectURL: "https://vpn.example.com/eng", Resolve: "vpn.example.com:192.0.2.1"}
	ta := TunnelArgs("work", o, "vpnoc2", "/usr/sbin/vpncelld", c)
	joined := strings.Join(ta, " ")
	if strings.Contains(joined, "SECRETCOOKIE") {
		t.Fatal("cookie in argv")
	}
	for _, w := range []string{"--interface=vpnoc2", "--script=/usr/sbin/vpncelld oc-hook work", "--cookie-on-stdin", "--non-inter",
		"--reconnect-timeout=300", "--resolve=vpn.example.com:192.0.2.1"} {
		if !slices.Contains(ta, w) {
			t.Errorf("tunnel args lack %q: %q", w, ta)
		}
	}
	if HookCommand("/tmp/a b;rm", "work") != "/usr/sbin/vpncelld oc-hook work" {
		t.Error("unsafe hook path used")
	}
	if ta[len(ta)-2] != "--" || ta[len(ta)-1] != c.ConnectURL || slices.Contains(ta, "--no-dtls") {
		t.Errorf("tunnel args %q", ta)
	}
	f := false
	o.DTLS = &f
	if !slices.Contains(TunnelArgs("work", o, "vpnoc2", "/x", c), "--no-dtls") {
		t.Error("no --no-dtls")
	}
}

func TestMaskBits(t *testing.T) {
	for m, want := range map[string]int{"255.255.255.0": 24, "255.240.0.0": 12, "0.0.0.0": 0, "255.255.255.255": 32, "255.0.255.0": -1} {
		if got := maskBits(netip.MustParseAddr(m)); got != want {
			t.Errorf("%s: %d", m, got)
		}
	}
}

// TestStatusTable checks status() and the terminal rule (DESIGN.md
// §4.5.5, §4.5.7) for unit states and oc-state.json phases.
func TestStatusTable(t *testing.T) {
	old := brand.RunDir
	brand.RunDir = t.TempDir()
	defer func() { brand.RunDir = old }()
	b := New(slog.New(slog.NewTextHandler(io.Discard, nil)))
	p := &profile.Profile{Name: "t-x"}
	cases := []struct {
		name              string
		u                 unitInfo
		st                *State
		state             string
		present, terminal bool
		reason            string
	}{
		{"starting", unitInfo{active: "active", sub: "running"}, &State{Phase: PhaseStarting}, "connecting", true, false, ""},
		{"connected, tun gone", unitInfo{active: "active", sub: "running"}, &State{Phase: PhaseConnected, ConnectedAt: 1}, "connecting", false, false, ""},
		{"auto-restart after a crash (phase still connected)", unitInfo{active: "activating", sub: "auto-restart", restarts: 1}, &State{Phase: PhaseConnected, ConnectedAt: 1}, "connecting", true, false, ""},
		{"auto-restart, unreachable", unitInfo{active: "activating", sub: "auto-restart", restarts: 2}, &State{Phase: PhaseDisconnected, Reason: ReasonUnreachable, Exit: 1}, "connecting", true, false, ReasonUnreachable},
		{"hook failure, unit stopping", unitInfo{active: "deactivating", sub: "stop-sigterm"}, &State{Phase: PhaseFailed, Reason: ReasonHook, Error: "hook: x"}, "failed: hook: x", true, true, ReasonHook},
		{"hook failure, unit inactive", unitInfo{active: "inactive", sub: "dead", exitCode: 1}, &State{Phase: PhaseFailed, Reason: ReasonHook, Error: "hook: x"}, "failed: hook: x", true, true, ReasonHook},
		{"wrong password", unitInfo{active: "failed", sub: "failed", exitCode: 1, exitStatus: 3}, &State{Phase: PhaseFailed, Reason: ReasonAuthFailure, Exit: 3}, "failed: auth-failure", true, true, ReasonAuthFailure},
		// systemctl reset-failed cleared systemd's state: still terminal.
		{"wrong password after reset-failed", unitInfo{active: "inactive", sub: "dead"}, &State{Phase: PhaseFailed, Reason: ReasonAuthFailure, Exit: 3}, "failed: auth-failure", true, true, ReasonAuthFailure},
		{"exit 4, no state", unitInfo{active: "failed", sub: "failed", exitCode: 1, exitStatus: 4}, nil, "failed: server-cert", true, true, ReasonServerCert},
		{"start failure", unitInfo{active: "failed", sub: "failed", exitCode: 1, exitStatus: 226}, nil, "failed: openconnect unit failed (see journalctl -u vpncell-openconnect@t-x.service)", true, true, ""},
		{"stopped", unitInfo{active: "inactive", sub: "dead"}, &State{Phase: PhaseDisconnected}, "down", false, false, ""},
	}
	for _, c := range cases {
		RemoveState(p.Name)
		if c.st != nil {
			if err := WriteState(p.Name, *c.st); err != nil {
				t.Fatal(err)
			}
		}
		st := b.status(c.u, p, "vpnoc1")
		if st.State != c.state || st.Present != c.present || st.Terminal != c.terminal || st.Reason != c.reason {
			t.Errorf("%s: got %q present=%v terminal=%v reason=%q", c.name, st.State, st.Present, st.Terminal, st.Reason)
		}
	}
}

func TestPushedStatus(t *testing.T) {
	routes := func(pu openvpn.Pushed) (string, backend.Status) {
		var st backend.Status
		pushedStatus(&st, pu)
		return fmt.Sprint(st.Routes), st
	}
	a4, a6 := "10.202.31.2/32", "fd00:202:31::2/128"
	// Dual stack, full tunnel in both families.
	got, st := routes(openvpn.Pushed{RoutesKnown: true, RedirectGateway: true, RedirectGateway6: true, Addresses: []string{a4, a6},
		DNS: []string{"10.99.0.53"}, Search: []string{"lab.test"}, Excluded: []string{"10.99.0.200/32"}})
	if got != "[10.202.31.2/32 fd00:202:31::2/128 0.0.0.0/0 ::/0]" || st.RoutesSource != "pushed" || !st.RedirectGateway ||
		fmt.Sprint(st.ExcludedRoutes) != "[10.99.0.200/32]" || fmt.Sprint(st.PushedSearch) != "[lab.test]" {
		t.Errorf("full: %s %+v", got, st)
	}
	// IPv4 split, IPv6 tunneled in full (the common setup).
	got, st = routes(openvpn.Pushed{RoutesKnown: true, RedirectGateway6: true, Addresses: []string{a4, a6}, Routes: []string{"10.99.0.0/24"}})
	if got != "[10.202.31.2/32 fd00:202:31::2/128 10.99.0.0/24 ::/0]" || st.RedirectGateway {
		t.Errorf("IPv4 split, IPv6 full: %s redirect=%v", got, st.RedirectGateway)
	}
	// IPv6-only split includes: IPv4 is still the default route.
	got, st = routes(openvpn.Pushed{RoutesKnown: true, RedirectGateway: true, Addresses: []string{a4, a6}, Routes: []string{"fd99::/64"}})
	if got != "[10.202.31.2/32 fd00:202:31::2/128 fd99::/64 0.0.0.0/0]" || st.RedirectGateway {
		t.Errorf("IPv6 split, IPv4 full: %s redirect=%v", got, st.RedirectGateway)
	}
	// IPv6 includes but no IPv6 address: vpncell installs no IPv6 route.
	got, _ = routes(openvpn.Pushed{RoutesKnown: true, RedirectGateway: true, Addresses: []string{a4}, Routes: []string{"fd99::/64"}})
	if got != "[10.202.31.2/32 0.0.0.0/0]" {
		t.Errorf("no IPv6 address: %s", got)
	}
	// An IPv6-only tunnel: no IPv4 default route.
	got, st = routes(openvpn.Pushed{RoutesKnown: true, RedirectGateway: false, RedirectGateway6: true, Addresses: []string{a6}})
	if got != "[fd00:202:31::2/128 ::/0]" || !st.RedirectGateway {
		t.Errorf("IPv6 only: %s redirect=%v", got, st.RedirectGateway)
	}
	// Split include routes only.
	got, st = routes(openvpn.Pushed{RoutesKnown: true, Addresses: []string{a4}, Routes: []string{"10.99.0.0/24"}})
	if got != "[10.202.31.2/32 10.99.0.0/24]" || st.RedirectGateway {
		t.Errorf("split: %s redirect=%v", got, st.RedirectGateway)
	}
}

func TestFullFamily(t *testing.T) {
	p := netip.MustParsePrefix
	for _, c := range []struct {
		inc  []netip.Prefix
		want bool
	}{
		{nil, true},
		{[]netip.Prefix{p("10.0.0.0/8")}, false},
		{[]netip.Prefix{p("10.0.0.0/8"), p("0.0.0.0/0")}, true},
		{[]netip.Prefix{p("::/0")}, true},
		// Two halves (F5 pushes ::/1 and 8000::/1, OpenVPN-style 0/1 and
		// 128/1): the whole family. One half, or a half twice, is not.
		{[]netip.Prefix{p("::/1"), p("8000::/1")}, true},
		{[]netip.Prefix{p("0.0.0.0/1"), p("10.0.0.0/8"), p("128.0.0.0/1")}, true},
		{[]netip.Prefix{p("0.0.0.0/1")}, false},
		{[]netip.Prefix{p("128.0.0.0/1"), p("200.0.0.0/1").Masked()}, false},
		{[]netip.Prefix{p("0.0.0.0/2"), p("64.0.0.0/2"), p("128.0.0.0/1")}, false}, // covered, not recognised: only reported
	} {
		if got := fullFamily(c.inc); got != c.want {
			t.Errorf("%v: %v", c.inc, got)
		}
	}
	// Full4/Full6 from the hook environment: an IPv4 split include with an
	// IPv6 address and no IPv6 split includes.
	m := labEnv()
	delete(m, "CISCO_IPV6_SPLIT_INC")
	m["INTERNAL_IP6_NETMASK"] = "fd00:202:31::2/112"
	e, err := ParseHookEnv(getter(m))
	if err != nil || e.Full4 || !e.Full6 {
		t.Errorf("IPv4 split, IPv6 full: %+v %v", e, err)
	}
	m = labEnv() // IPv4 and IPv6 split includes, no IPv6 address
	if e, err := ParseHookEnv(getter(m)); err != nil || e.Full4 || e.Full6 {
		t.Errorf("both split: %+v %v", e, err)
	}
}

func TestCertArgs(t *testing.T) {
	o := &profile.OpenConnect{Gateway: "https://g/", Protocol: "anyconnect", ServerCert: []string{"pin-sha256:a"},
		Login: profile.LoginCertificate, Cert: "/s/cert.pem", Key: "/s/key.pem"}
	la := LoginArgs(o)
	if !slices.Contains(la, "--certificate=/s/cert.pem") || !slices.Contains(la, "--sslkey=/s/key.pem") || slices.Contains(la, "--passwd-on-stdin") {
		t.Errorf("%q", la)
	}
	ta := TunnelArgs("p", o, "vpnoc1", "/h", ocauth.Checked{ConnectURL: "https://g/"})
	if !slices.Contains(ta, "--certificate=/s/cert.pem") {
		t.Errorf("%q", ta)
	}
}

// TestHostNetworkChangeSignal: SIGUSR2 goes to the unit's main process only
// while the hook reports connected (DESIGN.md §4.5.7).
func TestHostNetworkChangeSignal(t *testing.T) {
	old := brand.RunDir
	brand.RunDir = t.TempDir()
	defer func() { brand.RunDir = old }()
	oldKill := killMain
	defer func() { killMain = oldKill }()
	var sent []string
	killMain = func(ctx context.Context, unit string, sig syscall.Signal) error {
		sent = append(sent, fmt.Sprint(unit, " ", int(sig)))
		return nil
	}
	b := New(slog.New(slog.NewTextHandler(io.Discard, nil)))
	p := &profile.Profile{Name: "t-x"}
	for _, c := range []struct {
		name string
		st   *State
		want int
	}{
		{"no state", nil, 0},
		{"starting", &State{Phase: PhaseStarting}, 0},
		{"reconnecting", &State{Phase: PhaseReconnecting}, 0},
		{"failed", &State{Phase: PhaseFailed, Reason: ReasonAuthFailure}, 0},
		{"disconnected", &State{Phase: PhaseDisconnected}, 0},
		{"connected", &State{Phase: PhaseConnected}, 1},
	} {
		RemoveState(p.Name)
		if c.st != nil {
			WriteState(p.Name, *c.st)
		}
		sent = nil
		b.OnHostNetworkChange(context.Background(), p, "vpnoc1")
		if len(sent) != c.want || (c.want == 1 && sent[0] != "vpncell-openconnect@t-x.service 12") {
			t.Errorf("%s: sent %v, want %d (SIGUSR2 = 12 to the unit)", c.name, sent, c.want)
		}
	}
	// A failing signal is not fatal.
	killMain = func(context.Context, string, syscall.Signal) error { return fmt.Errorf("no main process") }
	WriteState(p.Name, State{Phase: PhaseConnected})
	b.OnHostNetworkChange(context.Background(), p, "vpnoc1")
}
