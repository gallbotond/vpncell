package winbrowser

import (
	"net"
	"strings"
	"testing"
	"time"
)

// squat listens like a local process that took a port (nobody can stop it
// on Windows, which has no privileged ports) and counts the connections.
// failClosedHostWindows is the extension's fail-closed host on Windows
// (extension/src/constants.ts, FAIL_CLOSED_HOST_WINDOWS).
const failClosedHostWindows = "0.0.0.0"

func squat(t testing.TB, addr string) (func() int, bool) {
	hits, _, ok := squatStop(t, addr)
	return hits, ok
}

// squatWait takes a port as soon as Windows lets go of it: in mirrored mode
// the port stays reserved for a while after the distro stopped (measured:
// TestWinPortTakenAcrossRestart logs how long). It returns how long it took.
func squatWait(t testing.TB, addr string, timeout time.Duration) (hits func() int, stop func(), took time.Duration) {
	t.Helper()
	start := time.Now()
	for {
		h, s, ok := squatStop(t, addr)
		if ok {
			return h, s, time.Since(start)
		}
		if time.Since(start) > timeout {
			t.Fatalf("cannot take %s within %v although the distro is stopped", addr, timeout)
		}
		time.Sleep(250 * time.Millisecond)
	}
}

// squatStop is squat with a function that gives the port up again.
func squatStop(t testing.TB, addr string) (hits func() int, stop func(), ok bool) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return func() int { return 0 }, func() {}, false
	}
	t.Cleanup(func() { ln.Close() })
	var n counter
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			n.add()
			c.Close()
		}
	}()
	return n.get, func() { ln.Close() }, true
}

// DESIGN.md §17.8, §17.13: which target can the extension use as its
// fail-closed proxy on Windows? On Linux it is 127.0.0.1:1, a privileged
// port that nobody can listen on. Windows has none, so a local process can
// take it and would receive a container's requests (host names included).
// The target must fail at once, without reaching a listener on this machine
// and without a packet on the network. Firefox is driven with a failing
// SOCKS proxy (the same connect path as the extension's ProxyInfo), with
// squatters listening and the network adapters captured.
func TestFailClosedTargets(t *testing.T) {
	phases := []struct {
		name  string
		addrs []string
	}{
		{"specific loopback squatters", []string{"127.0.0.1:1", "[::1]:1"}},
		{"wildcard squatter", []string{"0.0.0.0:1"}},
		// Go's [::] listener takes both families: the strongest squatter.
		{"dual-stack wildcard squatter", []string{"[::]:1"}},
	}
	for _, ph := range phases {
		t.Run(ph.name, func(t *testing.T) {
			hits := map[string]func() int{}
			for _, a := range ph.addrs {
				h, ok := squat(t, a)
				t.Logf("squatter on %s: %v", a, ok)
				if ok {
					hits[a] = h
				}
			}
			if len(hits) == 0 {
				t.Fatal("no squatter could listen")
			}
			cap := startCapture(t)
			type result struct {
				host   string
				took   time.Duration
				uri    string
				hits   map[string]int
				mark   string
				failed bool
			}
			var results []result
			for _, host := range []string{"127.0.0.1", "0.0.0.0", "::", "::1"} {
				mark := marker()
				before := map[string]int{}
				for a, h := range hits {
					before[a] = h()
				}
				b := startFirefox(t, false, map[string]any{
					"network.proxy.type":                      1,
					"network.proxy.socks":                     host,
					"network.proxy.socks_port":                1,
					"network.proxy.socks_version":             5,
					"network.proxy.socks_remote_dns":          true,
					"network.proxy.no_proxies_on":             "",
					"network.proxy.allow_hijacking_localhost": false,
				})
				start := time.Now()
				r := b.load(0, false, "http://"+mark+".example.test/", 30*time.Second)
				res := result{host: host, took: time.Since(start), uri: r.text, hits: map[string]int{}, mark: mark, failed: !r.ok}
				for a, h := range hits {
					res.hits[a] = h() - before[a]
				}
				results = append(results, res)
				b.close()
			}
			pcap := cap.stop()
			for _, r := range results {
				uri := r.uri
				if i := strings.Index(uri, "&"); i > 0 {
					uri = uri[:i]
				}
				syn := synTo(pcap, net.ParseIP(r.host))
				total := 0
				for _, h := range r.hits {
					total += h
				}
				t.Logf("proxy %-10s failed=%v after %-6v squatter hits=%v  SYN to it on the wire=%d  name on the wire=%v  (%s)",
					r.host, r.failed, r.took.Round(10*time.Millisecond), r.hits, syn, has(pcap, r.mark), uri)
				switch r.host {
				case "127.0.0.1":
					// The control: the old target. It must be seen to reach a
					// squatter, or the test cannot show anything.
					if total == 0 && ph.name != "dual-stack wildcard squatter" {
						t.Errorf("control: 127.0.0.1:1 reached no squatter; the test cannot detect a leak")
					}
				case failClosedHostWindows:
					// The chosen target: fails at once and reaches nothing.
					if !r.failed || total != 0 || syn != 0 || has(pcap, r.mark) {
						t.Errorf("%s:1 is not a safe fail-closed target here: failed=%v hits=%d SYN=%d name on the wire=%v", r.host, r.failed, total, syn, has(pcap, r.mark))
					}
					if r.took > 10*time.Second {
						t.Errorf("%s:1 took %v to fail", r.host, r.took)
					}
				}
			}
		})
	}
}
