package lab

import (
	"fmt"
	"os/exec"
	"regexp"
	"sort"
	"strings"
)

// volatile parts of the host state that change by themselves (route and
// address lifetimes, XFRM counters).
var volatile = regexp.MustCompile(`expires [0-9]+sec|packets [0-9]+ bytes [0-9]+|(valid|preferred)_lft [0-9]+sec`)

// linkLine keeps a link's name and flags from `ip -o link` (no MTU, qdisc,
// state or MAC address).
var linkLine = regexp.MustCompile(`(?m)^[0-9]+: ([^:]+): <([^>]*)>.*$`)

// hostStateCmds is what HostState reads in the host namespace: links and
// addresses, routing, rules, firewall (stateless, without counters), XFRM
// tables, forwarding, IKE listeners, DNS.
var hostStateCmds = map[string][]string{
	"ip -o link":                 {"ip", "-o", "link"},
	"ip -o addr":                 {"ip", "-o", "addr"},
	"ip rule":                    {"ip", "rule"},
	"ip -6 rule":                 {"ip", "-6", "rule"},
	"ip route show table all":    {"ip", "route", "show", "table", "all"},
	"ip -6 route show table all": {"ip", "-6", "route", "show", "table", "all"},
	"nft -s list ruleset":        {"nft", "-s", "list", "ruleset"},
	"ip xfrm state":              {"ip", "xfrm", "state"},
	"ip xfrm policy":             {"ip", "xfrm", "policy"},
	// charon's kernel-netlink writes it at start (per namespace,
	// DESIGN.md §4.6.5)
	"xfrm_acq_expires": {"cat", "/proc/sys/net/core/xfrm_acq_expires"},
	"forwarding":       {"sysctl", "net.ipv4.ip_forward", "net.ipv6.conf.all.forwarding"},
	// a charon in the host namespace binds these (the IK1 incident, #105)
	"UDP 500/4500 listeners": {"ss", "-Hlnu", "( sport = :500 or sport = :4500 )"},
	"/etc/resolv.conf":       {"cat", "/etc/resolv.conf"},
	"resolved resolv.conf":   {"cat", "/run/systemd/resolve/resolv.conf"},
	"resolvectl dns":         {"resolvectl", "dns"},
	"resolvectl domain":      {"resolvectl", "domain"},
}

// HostState reads the real host namespace's links and addresses, routes,
// rules, nftables, XFRM state and policies, forwarding sysctls, UDP 500 and
// 4500 listeners and DNS settings. Read-only. The commands run through PID
// 1's network namespace, so the result is the host's whichever thread
// forks them (a thread that entered a lab namespace never forks them by
// accident).
//
// Tailscale and systemd-resolved can change some of these (table 52,
// tailscale0's addresses, ts-* nft chains, resolvectl's servers) during a
// run for their own reasons; a test then fails as if the lab had leaked
// (test/lab/README.md).
func HostState() (map[string]string, error) {
	st := map[string]string{}
	for k, c := range hostStateCmds {
		out, err := exec.Command("nsenter", append([]string{"--net=/proc/1/ns/net", "--"}, c...)...).Output()
		if err != nil {
			return nil, fmt.Errorf("%s: %v", k, err)
		}
		s := volatile.ReplaceAllString(string(out), "")
		if k == "ip -o link" {
			s = linkLine.ReplaceAllString(s, "$1 <$2>")
		}
		st[k] = strings.TrimRight(s, " \n") + "\n"
	}
	return st, nil
}

// DiffState lists the entries of two HostState results that differ, with
// both versions.
func DiffState(a, b map[string]string) []string {
	var d []string
	for k := range a {
		if a[k] != b[k] {
			d = append(d, fmt.Sprintf("%s changed:\n--- before\n%s--- after\n%s", k, a[k], b[k]))
		}
	}
	sort.Strings(d)
	return d
}

// HostStateKeys names what HostState compares, for test logs.
func HostStateKeys() []string {
	var k []string
	for n := range hostStateCmds {
		k = append(k, n)
	}
	sort.Strings(k)
	return k
}
