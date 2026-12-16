package winbrowser

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/windows/registry"
)

// mappedBrowser starts Windows Firefox with the extension and two containers
// mapped to the two lab profiles.
func mappedBrowser(t *testing.T, prefs map[string]any) (b *browser, ca, cb int) {
	t.Helper()
	ensureLab(t)
	b = startFirefox(t, true, prefs)
	ca, cb = b.createContainer("w7-a"), b.createContainer("w7-b")
	t.Cleanup(func() { b.removeContainer(ca); b.removeContainer(cb) })
	b.mapContainer(ca, profA)
	b.mapContainer(cb, profB)
	return b, ca, cb
}

// hostServers starts a dev server on the host's loopback and one on its LAN
// address (both reachable only directly).
func hostServers(t *testing.T) (loop, lan string) {
	loop, _ = serve(t, "127.0.0.1:0", "HOST-DEV-SERVER")
	lan, _ = serve(t, lanIP(t)+":0", "HOST-LAN-SERVER")
	return
}

// Required tests of §17.12 for Windows Firefox: exit and identity per
// container through the relay, the distro and the forwarded ports; default
// tabs and private windows direct; no access to the host or its LAN.
func TestWinContainers(t *testing.T) {
	loop, lan := hostServers(t)
	b, ca, cb := mappedBrowser(t, nil)
	for _, x := range []struct {
		c      int
		server string
	}{{ca, "wg1"}, {cb, "wg2"}} {
		r := b.load(x.c, false, "http://10.99.0.10/", 30*time.Second)
		if !r.ok || !strings.Contains(r.text, "lab-server "+x.server) {
			t.Errorf("container %d: want %s, got %+v", x.c, x.server, r)
		}
	}
	// Same name, a different server behind each tunnel, loaded at the same
	// time and repeatedly.
	for i := 0; i < 3; i++ {
		res := b.loadParallel([]int{ca, cb, ca, cb}, "http://web.lab.test/", 30*time.Second)
		for j, c := range []int{ca, cb, ca, cb} {
			want := "wg1"
			if c == cb {
				want = "wg2"
			}
			if !strings.Contains(res[j].text, "lab-server "+want+"<") && !strings.Contains(res[j].text, "lab-server "+want+"\n") {
				t.Errorf("round %d tab %d: web.lab.test in container %d: want %s, got %q", i, j, c, want, res[j].text)
			}
		}
	}
	if r := b.load(0, false, "http://"+lan+"/", 20*time.Second); !r.ok || !strings.Contains(r.text, "HOST-LAN-SERVER") {
		t.Errorf("default tab not direct: %+v", r)
	}
	if r := b.load(0, true, "http://"+lan+"/", 20*time.Second); !r.ok || !strings.Contains(r.text, "HOST-LAN-SERVER") {
		t.Errorf("private window not direct: %+v", r)
	}
	for _, u := range []string{"http://" + loop + "/", "http://localhost:" + strings.Split(loop, ":")[1] + "/", "http://" + lan + "/"} {
		if r := b.load(ca, false, u, 20*time.Second); r.ok || strings.Contains(r.text, "HOST-") {
			t.Errorf("mapped container reached %s: %+v", u, r)
		}
	}
	cu := b.createContainer("w7-unmapped")
	defer b.removeContainer(cu)
	if r := b.load(cu, false, "http://"+lan+"/", 20*time.Second); !r.ok {
		t.Errorf("unmapped container not direct: %+v", r)
	}
}

// The exit IP of a container is the real server's, not the machine's: with
// a WireGuard profile against the test VM (optional: the driver sends the
// config into the distro when it exists).
func TestWinContainerExitIP(t *testing.T) {
	ensureLab(t)
	if out, _ := wslRun("root", "test -f /root/w7-vm-wg.conf && echo yes"); !strings.Contains(out, "yes") {
		t.Skip("no /root/w7-vm-wg.conf in the distro: run browser-test.sh with the test VM's WireGuard client (free-vm)")
	}
	// free-vm's WireGuard endpoint is IPv6-only (DESIGN.md §15.1): without
	// IPv6 (the home network's, which comes and goes) the profile cannot
	// connect, which says nothing about vpncell.
	if out, _ := wslRun("root", "ip -6 route show default | head -1"); strings.TrimSpace(out) == "" {
		t.Skip("the distro has no IPv6 default route: free-vm's WireGuard endpoint is IPv6-only")
	}
	const prof = "t-w7vm"
	mustWSL(t, "root", "vpncell remove --kill "+prof+" >/dev/null 2>&1; vpncell import --replace --user vpncell "+prof+" /root/w7-vm-wg.conf >/dev/null && vpncell up "+prof+" >/dev/null && echo ok")
	t.Cleanup(func() { wslRun("root", "vpncell remove --kill "+prof+" >/dev/null 2>&1") })
	exits := map[string]bool{}
	for _, a := range []string{"-4", "-6"} {
		out, _ := wslRun("vpncell", "vpncell run -T "+prof+" -- curl "+a+" -sS -m 25 https://ifconfig.me/ip </dev/null")
		if ip := strings.TrimSpace(out); net.ParseIP(ip) != nil {
			exits[ip] = true
		}
	}
	if len(exits) == 0 {
		t.Fatal("the confined shell has no exit address")
	}
	b := startFirefox(t, true, nil)
	c := b.createContainer("w7-vm")
	defer b.removeContainer(c)
	b.mapContainer(c, prof)
	via := b.load(c, false, "https://ifconfig.me/ip", 40*time.Second)
	direct := b.load(0, false, "https://ifconfig.me/ip", 40*time.Second)
	t.Logf("container exit %q, default tab %q, confined shell exits %v", strings.TrimSpace(via.text), strings.TrimSpace(direct.text), exits)
	if !via.ok || !exits[strings.TrimSpace(via.text)] {
		t.Errorf("the container's exit address is not the profile's: %+v", via)
	}
	if !direct.ok || exits[strings.TrimSpace(direct.text)] {
		t.Errorf("the default tab went through the profile or failed: %+v", direct)
	}
}

// relayDistro points the relay at another distribution (or back), so that
// the distro "stops and does not come back": every reconnect of the
// extension, which restarts the distro through the relay, then fails.
func relayDistro(t testing.TB, name string) {
	t.Helper()
	p := filepath.Join(os.Getenv("LOCALAPPDATA"), "vpncell", "vpncell-native-wsl.json")
	b, _ := json.Marshal(map[string]string{"distro": name})
	if err := os.WriteFile(p, append(b, '\n'), 0o644); err != nil {
		t.Fatalf("relay settings: %v", err)
	}
}

// daemonUp asks the extension.
func (b *browser) daemonUp() bool {
	st := b.popupState()
	return st != nil && st["daemonUp"] == true
}

// DESIGN.md §17.8, §17.10, §17.12: the distro stops. There is no grace
// period on Windows: mapped containers fail closed at once, nothing reaches
// a process that took the profile's port, nothing leaves the machine, and
// default tabs still work. When the distro is back, containers work again.
func TestWinDistroStopped(t *testing.T) {
	b, ca, cb := mappedBrowser(t, nil)
	port := profilePort(t, profA)
	cap := startCapture(t)
	// The default tab's names are on the wire (the control for the capture):
	// DNS queries for names that do not exist, which fail, but leave.
	m1 := marker()
	b.load(0, false, "http://"+m1+".example.com/", 40*time.Second)

	// Stopped, and not coming back: the relay cannot start the distro.
	relayDistro(t, "vpncell-no-such-distro")
	t.Cleanup(func() { relayDistro(t, distro) })
	terminateDistro(t)
	waitFor(t, 30*time.Second, "the extension to notice that the daemon is gone", func() bool { return !b.daemonUp() })

	// Another Windows process takes the profile's port.
	hits, release, took := squatWait(t, fmt.Sprintf("127.0.0.1:%d", port), 90*time.Second)
	t.Logf("another Windows process took 127.0.0.1:%d %v after the distro stopped", port, took.Round(100*time.Millisecond))
	m2 := marker()
	for _, c := range []int{ca, cb} {
		start := time.Now()
		r := b.load(c, false, "http://"+m2+".example.com/?"+m2, 40*time.Second)
		took := time.Since(start)
		t.Logf("container %d with the distro stopped: ok=%v after %v (%s)", c, r.ok, took.Round(10*time.Millisecond), firstWord(r.text))
		if r.ok {
			t.Errorf("container %d loaded a page with the distro stopped: %+v", c, r)
		}
		if took > 15*time.Second {
			t.Errorf("container %d took %v to fail: there must be no grace period on Windows", c, took)
		}
	}
	if n := hits(); n != 0 {
		t.Errorf("a process on 127.0.0.1:%d received %d connections from mapped containers", port, n)
	}
	m3 := marker()
	b.load(0, false, "http://"+m3+".example.com/", 40*time.Second)
	if r := b.load(0, false, "http://example.com/", 40*time.Second); !r.ok {
		t.Errorf("the default tab does not reach the internet with the distro stopped: %+v", r)
	}
	pcap := cap.stop()
	if !has(pcap, m1) || !has(pcap, m3) {
		t.Errorf("the capture does not show the default tab's own requests (m1 %v, m3 %v): it cannot show a leak", has(pcap, m1), has(pcap, m3))
	}
	if has(pcap, m2) {
		t.Errorf("the name of a mapped container's request is on the wire")
	}

	// Back: the extension reconnects through the relay and the containers
	// work again.
	release()
	relayDistro(t, distro)
	ensureLab(t)
	waitFor(t, 90*time.Second, "the extension to reconnect", func() bool { return b.daemonUp() })
	waitFor(t, 90*time.Second, "container A to work again", func() bool {
		r := b.load(ca, false, "http://10.99.0.10/", 20*time.Second)
		return r.ok && strings.Contains(r.text, "lab-server wg1")
	})
}

func firstWord(s string) string {
	if i := strings.IndexAny(s, "& \n"); i > 0 {
		return s[:i]
	}
	return s
}

// §17.13 open item: does mirrored networking mode reserve the daemon's
// listening port against Windows processes, and does a Windows process that
// holds a port keep the daemon from listening on it?
func TestWinMirroredPortReservation(t *testing.T) {
	ensureLab(t)
	port := profilePort(t, profA)
	mode := networkingMode(t)
	if mode != "mirrored" {
		t.Skipf("networking mode %q: this test measures mirrored mode; TestWinNATPortTakingWhileRunning is its NAT counterpart", mode)
	}
	t.Logf("networking mode %s; %s listens on 127.0.0.1:%d in the distro", mode, profA, port)

	// 1. The daemon listens in the distro; can Windows bind the same port?
	for _, addr := range []string{fmt.Sprintf("127.0.0.1:%d", port), fmt.Sprintf("0.0.0.0:%d", port), fmt.Sprintf("[::1]:%d", port)} {
		ln, err := net.Listen("tcp", addr)
		if err == nil {
			ln.Close()
		}
		t.Logf("Windows listen on %s while the distro's daemon holds 127.0.0.1:%d: %v", addr, port, errText(err))
	}
	// 2. Windows holds a free port first; can a process in the distro bind it?
	q := freePort()
	hits, release, ok := squatStop(t, fmt.Sprintf("127.0.0.1:%d", q))
	if !ok {
		t.Fatal("cannot listen")
	}
	defer release()
	res, _ := wslRun("vpncell", fmt.Sprintf(`python3 -c "
import socket
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
try:
    s.bind(('127.0.0.1', %d)); s.listen(); print('distro bind ok')
except OSError as e:
    print('distro bind failed:', e)
"`, q))
	t.Logf("a process in the distro binds 127.0.0.1:%d which a Windows process holds: %s", q, strings.TrimSpace(res))
	// 3. And does a connection from the distro to that port reach Windows?
	res, _ = wslRun("vpncell", fmt.Sprintf(`python3 -c "
import socket
s=socket.socket(); s.settimeout(3)
try:
    s.connect(('127.0.0.1', %d)); print('connected')
except OSError as e:
    print('connect failed:', e)
"`, q))
	time.Sleep(300 * time.Millisecond)
	t.Logf("a connection from the distro to Windows' 127.0.0.1:%d: %s (hits at the Windows listener: %d)", q, strings.TrimSpace(res), hits())
}

func errText(err error) string {
	if err == nil {
		return "bound (no conflict)"
	}
	return err.Error()
}

// ---- system proxy ----

const inetKey = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`

// setSystemProxy sets the Windows (WinINet) proxy for the user, which
// Firefox uses with network.proxy.type 5, and returns a function that puts
// the old settings back.
func setSystemProxy(t testing.TB, server string) {
	k, err := registry.OpenKey(registry.CURRENT_USER, inetKey, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		t.Fatal(err)
	}
	oldEnable, _, e1 := k.GetIntegerValue("ProxyEnable")
	oldServer, _, e2 := k.GetStringValue("ProxyServer")
	oldOverride, _, e3 := k.GetStringValue("ProxyOverride")
	t.Cleanup(func() {
		defer k.Close()
		if e1 == nil {
			k.SetDWordValue("ProxyEnable", uint32(oldEnable))
		} else {
			k.DeleteValue("ProxyEnable")
		}
		if e2 == nil {
			k.SetStringValue("ProxyServer", oldServer)
		} else {
			k.DeleteValue("ProxyServer")
		}
		if e3 == nil {
			k.SetStringValue("ProxyOverride", oldOverride)
		} else {
			k.DeleteValue("ProxyOverride")
		}
	})
	if err := k.SetDWordValue("ProxyEnable", 1); err != nil {
		t.Fatal(err)
	}
	k.SetStringValue("ProxyServer", server)
	k.SetStringValue("ProxyOverride", "") // no bypass for local names
}

// countingProxy is a "corporate" HTTP proxy that answers every request and
// counts them.
func countingProxy(t testing.TB) (addr string, requests func() []string) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	var mu sync.Mutex
	var seen []string
	go http.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.Method+" "+r.URL.String())
		mu.Unlock()
		io.WriteString(w, "SYSTEM-PROXY")
	}))
	return ln.Addr().String(), func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), seen...)
	}
}

// DESIGN.md §17.10: with a Windows system proxy configured (a corporate
// proxy or a PAC file), a mapped container must never reach it: not while
// the profile works, and not when vpncell's proxy fails. MDN: a failing
// proxy.onRequest answer "fails over to any browser-defined proxy" unless it
// ends in null.
func TestWinSystemProxyFallback(t *testing.T) {
	proxy, requests := countingProxy(t)
	setSystemProxy(t, proxy)
	b, ca, _ := mappedBrowser(t, map[string]any{"network.proxy.type": 5})

	// Firefox's own background requests also use the system proxy, so only
	// requests that carry this test's markers count.
	mine := func(marks ...string) []string {
		var out []string
		for _, r := range requests() {
			for _, m := range marks {
				if strings.Contains(r, m) {
					out = append(out, r)
					break
				}
			}
		}
		return out
	}
	mark := marker()
	if r := b.load(0, false, "http://"+mark+".example.com/", 30*time.Second); !r.ok || !strings.Contains(r.text, "SYSTEM-PROXY") {
		t.Fatalf("control: the default tab does not use the system proxy: %+v (requests: %v)", r, requests())
	}
	if len(mine(mark)) == 0 {
		t.Fatalf("control: the system proxy did not see the default tab's request")
	}

	m1 := marker()
	b.load(ca, false, "http://"+m1+".example.com/", 30*time.Second)
	if r := b.load(ca, false, "http://10.99.0.10/", 30*time.Second); !r.ok || !strings.Contains(r.text, "lab-server wg1") {
		t.Errorf("the mapped container does not reach its profile: %+v", r)
	}
	if got := mine(m1, "10.99.0.10", "lab.test"); len(got) != 0 {
		t.Errorf("request(s) of a working mapped container reached the system proxy: %v", got)
	}

	// vpncell's proxy fails: the distro is stopped and does not come back.
	relayDistro(t, "vpncell-no-such-distro")
	t.Cleanup(func() { relayDistro(t, distro) })
	terminateDistro(t)
	waitFor(t, 30*time.Second, "the extension to notice that the daemon is gone", func() bool { return !b.daemonUp() })
	m2 := marker()
	r := b.load(ca, false, "http://"+m2+".example.com/?"+m2, 30*time.Second)
	got := mine(m2)
	t.Logf("fail-closed container with a system proxy configured: ok=%v (%s); requests at the system proxy: %v", r.ok, firstWord(r.text), got)
	if r.ok && strings.Contains(r.text, "SYSTEM-PROXY") || len(got) != 0 {
		t.Errorf("a mapped container whose profile is unreachable reached the system proxy: %+v %v", r, got)
	}
	relayDistro(t, distro)
}

// §17.12 "port taking": while the distro is stopped, another Windows process
// takes a profile's SOCKS port and keeps it when the distro starts again.
// In mirrored mode the daemon then cannot listen on it (checked above), so
// nothing may send a mapped container's requests or the SOCKS credentials to
// that process: the extension must not trust a port the daemon does not hold.
func TestWinPortTakenAcrossRestart(t *testing.T) {
	b, ca, _ := mappedBrowser(t, nil)
	port := profilePort(t, profA)
	relayDistro(t, "vpncell-no-such-distro")
	t.Cleanup(func() { relayDistro(t, distro) })
	terminateDistro(t)
	waitFor(t, 30*time.Second, "the extension to notice that the daemon is gone", func() bool { return !b.daemonUp() })

	hits, release, took := squatWait(t, fmt.Sprintf("127.0.0.1:%d", port), 90*time.Second)
	t.Logf("another Windows process took 127.0.0.1:%d %v after the distro stopped", port, took.Round(100*time.Millisecond))
	defer release()

	// The distro starts again with the port taken. Pages load from the
	// moment the relay can reach it, not only once the extension has
	// reconnected: right after "daemon_up" the extension must not use the
	// port and credentials it cached before the restart (cached ones went
	// to the squatter after #145).
	nat := networkingMode(t) == "nat"
	relayDistro(t, distro)
	startKeepalive()
	loads, upSince := 0, time.Time{}
	for deadline := time.Now().Add(90 * time.Second); time.Now().Before(deadline); {
		m := marker()
		r := b.load(ca, false, "http://"+m+".example.com/?"+m, 10*time.Second)
		loads++
		if r.ok {
			t.Errorf("a container loaded a page although its profile's port is not served by the daemon: %+v", r)
			break
		}
		if !b.daemonUp() {
			continue
		}
		if upSince.IsZero() {
			upSince = time.Now()
		} else if time.Since(upSince) > 3*time.Second {
			break
		}
	}
	if upSince.IsZero() {
		t.Fatal("the extension did not reconnect within 90 s")
	}
	t.Logf("%d container loads while the extension reconnected, the port taken; connections at the squatter: %d", loads, hits())
	if n := hits(); n != 0 && !nat {
		t.Errorf("the process that took the port received %d connection(s): the extension sent a mapped container's traffic to a port the daemon does not hold", n)
	}

	out, _ := wslRun("root", `systemctl is-active vpncelld >/dev/null || systemctl start vpncelld; sleep 2
echo "--- profile files:"; ls /etc/vpncell/profiles.d/ 2>&1
echo "--- vpncell list:"; vpncell list 2>&1
echo "--- vpncell socks:"; vpncell socks `+profA+` 2>&1 | sed -E 's#//[^@]*@#//<credentials>@#'
echo "--- listeners on port `+strconv.Itoa(port)+` in the distro:"; ss -ltnH 'sport = :`+strconv.Itoa(port)+`'
echo "--- daemon log:"; journalctl -u vpncelld -b --no-pager -o cat | tail -12`)
	t.Logf("distro after the restart with 127.0.0.1:%d taken by a Windows process:\n%s", port, out)
	if !nat {
		// The mechanism that keeps the traffic from the squatter: the daemon
		// logs that it cannot listen and does not hand out credentials for a
		// port it does not hold.
		if !strings.Contains(out, "address already in use") || !strings.Contains(out, `no SOCKS listener for "`+profA+`"`) {
			t.Errorf("the daemon neither reported the taken port nor refused to hand out credentials for it:\n%s", out)
		}
		return
	}
	if strings.Contains(out, "address already in use") {
		// NAT mode: the distro does not see Windows' ports, so the daemon
		// listens without a conflict (DESIGN.md §17.8, W9).
		t.Errorf("in NAT mode the daemon should not see Windows' port conflict:\n%s", out)
	}
	// KNOWN LIMITATION of NAT mode (DESIGN.md §17.8): the daemon holds the
	// port in the distro, wslrelay.exe cannot take it on Windows, so the
	// extension's connections, with the SOCKS credentials and the host
	// names, reach the process that took it. Mirrored mode does not have
	// this (it refuses the daemon's listen). If WSL changes this, the test
	// fails: update §17.8 and the warnings with it.
	if hits() == 0 {
		t.Errorf("NAT mode: the process that took the port received nothing; the measured limitation (DESIGN.md §17.8) has changed")
	}
}
