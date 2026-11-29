package lab

import (
	"fmt"
	"os/exec"
	"regexp"
	"sort"
)

// volatile parts of the host state that change by themselves (IPv6 route
// lifetimes, XFRM counters).
var volatile = regexp.MustCompile(`expires [0-9]+sec|packets [0-9]+ bytes [0-9]+`)

// hostStateCmds is what HostState reads in the host namespace: routing,
// rules, firewall (stateless, without counters), XFRM tables, DNS.
var hostStateCmds = map[string][]string{
	"ip rule":                    {"ip", "rule"},
	"ip -6 rule":                 {"ip", "-6", "rule"},
	"ip route show table all":    {"ip", "route", "show", "table", "all"},
	"ip -6 route show table all": {"ip", "-6", "route", "show", "table", "all"},
	"nft -s list ruleset":        {"nft", "-s", "list", "ruleset"},
	"ip xfrm state":              {"ip", "xfrm", "state"},
	"ip xfrm policy":             {"ip", "xfrm", "policy"},
	// charon's kernel-netlink writes it at start (per namespace,
	// DESIGN.md §4.6.5)
	"xfrm_acq_expires":     {"cat", "/proc/sys/net/core/xfrm_acq_expires"},
	"/etc/resolv.conf":     {"cat", "/etc/resolv.conf"},
	"resolved resolv.conf": {"cat", "/run/systemd/resolve/resolv.conf"},
	"resolvectl dns":       {"resolvectl", "dns"},
	"resolvectl domain":    {"resolvectl", "domain"},
}

// HostState reads the real host namespace's routes, rules, nftables, XFRM
// state and policies and DNS settings. Read-only. The commands run through
// PID 1's network namespace, so the result is the host's whichever thread
// forks them (a thread that entered a lab namespace never forks them by
// accident).
func HostState() (map[string]string, error) {
	st := map[string]string{}
	for k, c := range hostStateCmds {
		out, err := exec.Command("nsenter", append([]string{"--net=/proc/1/ns/net", "--"}, c...)...).Output()
		if err != nil {
			return nil, fmt.Errorf("%s: %v", k, err)
		}
		st[k] = volatile.ReplaceAllString(string(out), "")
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
