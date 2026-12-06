package openconnect

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/gallbotond/vpncell/internal/ocauth"
	"github.com/gallbotond/vpncell/internal/profile"
)

// Connect environments of the other protocols (OC8, DESIGN.md §4.5.4):
// openconnect sets the same vpnc-script variables for every protocol, but
// what a gateway sends differs. The "f5" and "fortinet" values are what
// OpenConnect's fake servers push (their "Got …" lines under openconnect
// 9.12), written in the variables vpnc-script documents. "gp" is only
// partly from the fake (an IPv4 address and an optional IPv6 one), "nc" has
// no configuration in its fake at all, and "pulse" and "array" have no fake:
// those four are made up from the variables' documentation. No tunnel was
// ever up with any of them.
//
// What differs from AnyConnect: no X-CSTP headers (no
// CISCO_CSTP_OPTIONS, so no session timeout), an MTU that is often unset, a
// netmask without a length, split DNS domains with commas, IPv6 split
// includes that are two /1 halves, split excludes, IPv6 DNS servers in their
// own variable and an IPv6 address with a prefix length.
func vendorEnvs() map[string]map[string]string {
	base := func(m map[string]string) map[string]string {
		m["reason"], m["TUNDEV"], m["VPNPID"] = "connect", "vpnoc3", "4242"
		return m
	}
	return map[string]map[string]string{
		// GlobalProtect: an IPv4 and an IPv6 address from the gateway's
		// getconfig, DNS and domains; usually a full tunnel.
		"gp": base(map[string]string{
			"VPNGATEWAY": "gw.example.com", "INTERNAL_IP4_ADDRESS": "192.168.135.60", "INTERNAL_IP4_NETMASK": "255.255.255.255",
			"INTERNAL_IP4_MTU": "1400", "INTERNAL_IP4_DNS": "10.0.0.2 10.0.0.3", "CISCO_DEF_DOMAIN": "corp.example",
			"INTERNAL_IP6_ADDRESS": "fd00::f5dd", "IDLE_TIMEOUT": "10800",
		}),
		// F5: DNS of both families, a search domain, split includes with
		// the IPv6 default as two halves, an idle timeout.
		"f5": base(map[string]string{
			"VPNGATEWAY": "127.0.0.1", "INTERNAL_IP4_ADDRESS": "10.11.1.2", "INTERNAL_IP6_ADDRESS": "2601::f00f:1234",
			"INTERNAL_IP4_DNS": "1.1.1.1 8.8.8.8", "INTERNAL_IP6_DNS": "2606:4700:4700::1111 2001:4860:4860::8888",
			"CISCO_DEF_DOMAIN": "foo.com", "IDLE_TIMEOUT": "900",
			"CISCO_SPLIT_INC": "2", "CISCO_SPLIT_INC_0_ADDR": "10.11.10.10", "CISCO_SPLIT_INC_0_MASK": "255.255.255.255", "CISCO_SPLIT_INC_0_MASKLEN": "32",
			"CISCO_SPLIT_INC_1_ADDR": "10.11.1.0", "CISCO_SPLIT_INC_1_MASK": "255.255.255.0", "CISCO_SPLIT_INC_1_MASKLEN": "24",
			"CISCO_IPV6_SPLIT_INC": "2", "CISCO_IPV6_SPLIT_INC_0_ADDR": "::", "CISCO_IPV6_SPLIT_INC_0_MASKLEN": "1",
			"CISCO_IPV6_SPLIT_INC_1_ADDR": "8000::", "CISCO_IPV6_SPLIT_INC_1_MASKLEN": "1",
		}),
		// Fortinet: routes with a netmask, excludes, comma-separated
		// split DNS domains, an IPv6 address with its prefix, IPv6 routes.
		"fortinet": base(map[string]string{
			"VPNGATEWAY": "127.0.0.1", "INTERNAL_IP4_ADDRESS": "10.11.1.123", "INTERNAL_IP4_DNS": "1.1.1.1 8.8.8.8",
			"INTERNAL_IP6_DNS": "cafe:1234::5678", "CISCO_DEF_DOMAIN": "foo.com", "CISCO_SPLIT_DNS": "mydomain1.local,mydomain2.local",
			"INTERNAL_IP6_ADDRESS": "faff:ffff::1", "INTERNAL_IP6_NETMASK": "faff:ffff::1/64", "IDLE_TIMEOUT": "3600",
			"CISCO_SPLIT_INC": "2", "CISCO_SPLIT_INC_0_ADDR": "10.11.10.10", "CISCO_SPLIT_INC_0_MASK": "255.255.255.255",
			"CISCO_SPLIT_INC_1_ADDR": "10.11.1.0", "CISCO_SPLIT_INC_1_MASK": "255.255.255.0",
			"CISCO_SPLIT_EXC": "1", "CISCO_SPLIT_EXC_0_ADDR": "9.9.9.9", "CISCO_SPLIT_EXC_0_MASK": "255.255.255.255",
			"CISCO_IPV6_SPLIT_INC": "1", "CISCO_IPV6_SPLIT_INC_0_ADDR": "fdff:ffff::", "CISCO_IPV6_SPLIT_INC_0_MASKLEN": "120",
			"CISCO_IPV6_SPLIT_EXC": "1", "CISCO_IPV6_SPLIT_EXC_0_ADDR": "2620:fe::fe", "CISCO_IPV6_SPLIT_EXC_0_MASKLEN": "128",
		}),
		// Juniper Network Connect and Pulse: an address, a netmask, DNS
		// and a domain; split routes with host bits set.
		"nc": base(map[string]string{
			"VPNGATEWAY": "nc.example.com", "INTERNAL_IP4_ADDRESS": "172.20.9.5", "INTERNAL_IP4_NETMASK": "255.255.255.0",
			"INTERNAL_IP4_NETMASKLEN": "24", "INTERNAL_IP4_DNS": "172.20.0.2", "INTERNAL_IP4_NBNS": "172.20.0.3",
			"CISCO_DEF_DOMAIN": "nc.example", "CISCO_BANNER": "Welcome\nto the lab",
			"CISCO_SPLIT_INC": "1", "CISCO_SPLIT_INC_0_ADDR": "172.20.0.7", "CISCO_SPLIT_INC_0_MASK": "255.255.0.0",
		}),
		"pulse": base(map[string]string{
			"VPNGATEWAY": "ive.example.com", "INTERNAL_IP4_ADDRESS": "10.8.0.9", "INTERNAL_IP4_NETMASK": "255.255.255.0",
			"INTERNAL_IP4_DNS": "10.8.0.1", "CISCO_DEF_DOMAIN": "ive.example", "INTERNAL_IP4_MTU": "",
			"CISCO_SPLIT_INC": "1", "CISCO_SPLIT_INC_0_ADDR": "0.0.0.0", "CISCO_SPLIT_INC_0_MASK": "0.0.0.0", "CISCO_SPLIT_INC_0_MASKLEN": "0",
		}),
		// Array Networks: an address only.
		"array": base(map[string]string{
			"VPNGATEWAY": "array.example.com", "INTERNAL_IP4_ADDRESS": "10.9.9.9", "INTERNAL_IP4_DNS": "10.9.9.1",
		}),
	}
}

func TestVendorHookEnv(t *testing.T) {
	type want struct {
		addr4, addr6 string
		mtu          int
		dns, search  string
		inc, exc     string
		split        string
		full4, full6 bool
	}
	cases := map[string]want{
		"gp": {addr4: "192.168.135.60/32", addr6: "fd00::f5dd/128", mtu: 1400, dns: "[10.0.0.2 10.0.0.3]", search: "[corp.example]",
			inc: "[]", exc: "[]", split: "[]", full4: true, full6: true},
		"f5": {addr4: "10.11.1.2/32", addr6: "2601::f00f:1234/128", dns: "[1.1.1.1 8.8.8.8 2606:4700:4700::1111 2001:4860:4860::8888]",
			search: "[foo.com]", inc: "[10.11.10.10/32 10.11.1.0/24 ::/1 8000::/1]", exc: "[]", split: "[]", full4: false, full6: true},
		"fortinet": {addr4: "10.11.1.123/32", addr6: "faff:ffff::1/64", dns: "[1.1.1.1 8.8.8.8 cafe:1234::5678]", search: "[foo.com]",
			inc: "[10.11.10.10/32 10.11.1.0/24 fdff:ffff::/120]", exc: "[9.9.9.9/32 2620:fe::fe/128]", split: "[mydomain1.local mydomain2.local]",
			full4: false, full6: false},
		// A route with host bits set is masked.
		"nc":    {addr4: "172.20.9.5/32", dns: "[172.20.0.2]", search: "[nc.example]", inc: "[172.20.0.0/16]", exc: "[]", split: "[]"},
		"pulse": {addr4: "10.8.0.9/32", dns: "[10.8.0.1]", search: "[ive.example]", inc: "[0.0.0.0/0]", exc: "[]", split: "[]", full4: true},
		"array": {addr4: "10.9.9.9/32", dns: "[10.9.9.1]", search: "[]", inc: "[]", exc: "[]", split: "[]", full4: true},
	}
	envs := vendorEnvs()
	if len(envs) != len(cases) {
		t.Fatalf("%d environments, %d expectations", len(envs), len(cases))
	}
	for name, m := range envs {
		e, err := ParseHookEnv(getter(m))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		w := cases[name]
		got := want{addr4: e.Addr4.String(), addr6: e.Addr6.String(), mtu: e.MTU, dns: fmt.Sprint(e.DNS), search: fmt.Sprint(e.Search),
			inc: fmt.Sprint(e.SplitInc), exc: fmt.Sprint(e.SplitExc), split: fmt.Sprint(e.SplitDNS), full4: e.Full4, full6: e.Full6}
		if w.addr6 == "" {
			w.addr6 = netip.Prefix{}.String()
		}
		if got != w {
			t.Errorf("%s:\n got  %+v\n want %+v", name, got, w)
		}
		// No X-CSTP headers: no login expiry (only AnyConnect sends one).
		if e.SessionRemaining != -1 {
			t.Errorf("%s: session remaining %d", name, e.SessionRemaining)
		}
	}
}

// A value another protocol's gateway sends that the hook must still refuse:
// the checks do not depend on the protocol.
func TestVendorHookEnvRefusals(t *testing.T) {
	for name, m := range vendorEnvs() {
		for k, v := range map[string]string{
			"INTERNAL_IP4_DNS":     "10.0.0.1\n10.0.0.2",
			"CISCO_DEF_DOMAIN":     "corp.example;rm",
			"INTERNAL_IP4_MTU":     "20",
			"INTERNAL_IP6_ADDRESS": "fe80::1%eth0",
		} {
			c := map[string]string{}
			for a, b := range m {
				c[a] = b
			}
			c[k] = v
			if k == "INTERNAL_IP6_ADDRESS" {
				delete(c, "INTERNAL_IP6_NETMASK")
			}
			if _, err := ParseHookEnv(getter(c)); err == nil || !strings.Contains(err.Error(), "invalid") {
				t.Errorf("%s: %s=%q: %v", name, k, v, err)
			}
		}
	}
}

// Every protocol goes to openconnect as its own --protocol value and
// nothing else changes in the command lines: the protocol name comes from
// the validated profile field only.
func TestVendorArgs(t *testing.T) {
	for _, pr := range profile.Protocols {
		o := &profile.OpenConnect{Gateway: "https://gw.example.com/", Protocol: pr, ServerCert: []string{"pin-sha256:a"},
			Login: profile.LoginPasswordFile, User: "alice", Usergroup: "Default gateway"}
		la := LoginArgs(o)
		want := []string{"--authenticate", "--non-inter", "--protocol=" + pr, "--servercert=pin-sha256:a", "--authgroup=Default gateway",
			"--user=alice", "--passwd-on-stdin", "--", "https://gw.example.com/"}
		if !slices.Equal(la, want) {
			t.Errorf("%s: login args %q", pr, la)
		}
		ta := TunnelArgs("work", o, "vpnoc2", "/usr/sbin/vpncelld", ocauth.Checked{Cookie: "C", ConnectURL: "https://gw.example.com/"})
		if ta[0] != "--protocol="+pr || !slices.Contains(ta, "--cookie-on-stdin") || slices.Contains(ta, "C") {
			t.Errorf("%s: tunnel args %q", pr, ta)
		}
	}
}
