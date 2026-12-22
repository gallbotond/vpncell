//go:build integration

package integration

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gallbotond/vpncell/test/lab"
)

// OC4 (#85, DESIGN.md §4.5.10): reconnects, DTLS and the TLS-only
// fallback, crashes, restarts and the restart backoff. Overlap with
// WireGuard and OpenVPN, daemon restarts and kill -9 of vpncelld during
// traffic run in the shared scenarios (openConnectLabSets).

// tunIndex returns the ifindex of the profile's tun inside its namespace.
func tunIndex(t testing.TB, p string) string {
	out, err := netnsExec(p, "ip", "-o", "link", "show", tunnelIf(t, p))
	if err != nil {
		return ""
	}
	return strings.TrimSuffix(strings.Fields(out)[0], ":")
}

// journalSince returns a unit's journal since a time.
func journalSince(unit string, since time.Time) string {
	out, _ := run("", "journalctl", "-u", unit, "-o", "cat", "--no-pager", "--since", "@"+strconv.FormatInt(since.Unix()-1, 10))
	return out
}

// TestOpenConnectReconnect: SIGUSR2 to the unit's main process (oc-exec,
// what the daemon sends after a host network change) reaches openconnect;
// it reconnects with the same process and cookie, and the tun stays in the
// namespace with its address (hook reasons attempt-reconnect, reconnect).
func TestOpenConnectReconnect(t *testing.T) {
	needOC(t)
	const p = "t-oc1"
	ensureDown(t, p)
	ensureUp(t, p)
	s := theLab.Servers[ocGW1]
	start := time.Now()
	pid, idx, addrs := ocTunnelPID(t, p), tunIndex(t, p), statusOf(t, p).Addresses
	logins := ocservAttempts(t, s)
	if pid == 0 || idx == "" {
		t.Fatalf("no tunnel openconnect (%d) or tun (%q)", pid, idx)
	}
	if out, err := sh("systemctl kill -s USR2 --kill-whom=main " + ocUnit(p)); err != nil {
		t.Fatalf("kill: %v %s", err, out)
	}
	waitFor(t, 30*time.Second, "reconnect", func() bool {
		return strings.Contains(journalSince(ocUnit(p), start), "oc-hook: reconnect:")
	})
	if got := ocTunnelPID(t, p); got != pid {
		t.Errorf("openconnect pid %d → %d: not the same process", pid, got)
	}
	if got := tunIndex(t, p); got != idx {
		t.Errorf("tun ifindex %s → %s: not the same tun", idx, got)
	}
	st := statusOf(t, p)
	if st.State != "up" || strings.Join(st.Addresses, " ") != strings.Join(addrs, " ") {
		t.Errorf("after the reconnect: %s %v (before %v)", st.State, st.Addresses, addrs)
	}
	if r := inProfile(t, userAllowed, p, "curl", "-sS", "-m", "10", "http://10.99.0.10/"); r.code != 0 {
		t.Errorf("traffic after the reconnect: %v", r)
	}
	if n := unitProp(t, ocUnit(p), "NRestarts"); n != "0" {
		t.Errorf("NRestarts %s: the unit restarted instead of reconnecting", n)
	}
	if n := ocservAttempts(t, s); n != logins {
		t.Errorf("%d new logins at the gateway: the reconnect did not reuse the cookie", n-logins)
	}
	if l := hostOcLinks(t); l != "" {
		t.Errorf("tun in the host namespace: %s", l)
	}
}

// TestOpenConnectDTLSFallback: with UDP to the gateway dropped, the tunnel
// comes up over TLS only (DTLS fails); a tunnel that loses DTLS while up
// keeps working over TLS.
func TestOpenConnectDTLSFallback(t *testing.T) {
	needOC(t)
	const p = "t-oc2"
	s := theLab.Servers[ocGW2]
	t.Run("blocked at start", func(t *testing.T) {
		ensureDown(t, p)
		if err := s.BlockUDP(true); err != nil {
			t.Fatal(err)
		}
		defer s.BlockUDP(false)
		start := time.Now()
		ensureUp(t, p)
		waitFor(t, 40*time.Second, "up over TLS", func() bool { return statusOf(t, p).State == "up" })
		j := journalSince(ocUnit(p), start)
		if strings.Contains(j, "Established DTLS connection") {
			t.Error("DTLS was established although UDP is dropped")
		}
		if r := inProfile(t, userAllowed, p, "curl", "-sS", "-m", "10", "http://10.99.0.10/"); r.code != 0 || !strings.Contains(r.stdout, "lab-server "+ocGW2) {
			t.Errorf("traffic over TLS: %v", r)
		}
		t.Logf("up over TLS only after %s", time.Since(start).Round(time.Second))
	})
	t.Run("lost while up", func(t *testing.T) {
		ensureDown(t, p)
		start := time.Now()
		ensureUp(t, p)
		waitFor(t, 20*time.Second, "DTLS", func() bool {
			return strings.Contains(journalSince(ocUnit(p), start), "Established DTLS connection")
		})
		l := startLoop(t, p)
		defer l.stop()
		waitFor(t, 15*time.Second, "loop ok", func() bool { return l.okCount() > 0 })
		// Which transport carries the traffic: packets to the gateway on
		// the host loopback, per protocol, in a window of 3 s.
		window := func() (udp, tcp int) {
			c := startCaptureOn(t, "lo")
			time.Sleep(3 * time.Second)
			c.stop()
			udp, _ = c.count(fmt.Sprintf("host %s and udp port 443", s.Gateway))
			tcp, _ = c.count(fmt.Sprintf("host %s and tcp port 443", s.Gateway))
			os.RemoveAll(filepath.Dir(c.file))
			return
		}
		udp, tcp := window()
		t.Logf("before the block: %d UDP and %d TCP packets in 3 s", udp, tcp)
		if udp < 2*tcp || udp < 10 {
			t.Fatalf("the traffic does not use DTLS before the block (%d UDP, %d TCP packets)", udp, tcp)
		}
		if err := s.BlockUDP(true); err != nil {
			t.Fatal(err)
		}
		defer s.BlockUDP(false)
		// openconnect notices the dead DTLS channel (DPD, 20 s in the lab)
		// and carries the traffic over TLS: wait until the TCP packets
		// outnumber the UDP ones in a window.
		l.reset()
		since := time.Now()
		waitFor(t, 150*time.Second, "traffic over TLS after DTLS was lost", func() bool {
			u, c := window()
			return l.okCount() > 3 && c > 2*u && c >= 10
		})
		t.Logf("traffic over TLS %s after UDP was dropped", time.Since(since).Round(time.Second))
		if st := statusOf(t, p); st.State != "up" {
			t.Errorf("state %s", st.State)
		}
	})
	ensureDown(t, p)
}

// TestOpenConnectKeyChange: the gateway's key changes while connected
// (here: a new key and a restart of the gateway). The reconnect meets a
// certificate that matches no pin: "failed: server-cert", unit exit 4,
// not retried (DESIGN.md §4.5.6).
func TestOpenConnectKeyChange(t *testing.T) {
	needOC(t)
	const p, name, idx = "t-ockey", "ocgwkey", 36
	s := ocVariant(t, name, idx, lab.OcservOptions{})
	ocProfile(t, p, s, "--login-user", s.User, "--password-file", s.PasswordFile, "--reconnect-timeout", "15")
	begin := time.Now()
	ensureUp(t, p)
	if _, err := s.RotateKey(); err != nil {
		t.Fatal(err)
	}
	waitState(t, p, "failed: server-cert", 90*time.Second)
	if x := unitProp(t, ocUnit(p), "ExecMainStatus"); x != "4" {
		t.Errorf("unit exit %s, want 4", x)
	}
	if out, _ := netnsExec(p, "ip", "-4", "route", "show", "default"); strings.Contains(out, "vpnoc") {
		t.Errorf("a route into a tun after the failure: %s", out)
	}
	time.Sleep(12 * time.Second)
	if st := statusOf(t, p); st.State != "failed: server-cert" {
		t.Errorf("12 s later: %s", st.State)
	}
	if n := unitProp(t, ocUnit(p), "NRestarts"); n != "0" {
		t.Errorf("retried: NRestarts %s", n)
	}
	// The pin mismatch came on a reconnect of the running openconnect, not
	// on a fresh login: oc-exec logged in once, at the start.
	if n := strings.Count(journalSince(ocUnit(p), begin), "oc-exec: logging in"); n != 1 {
		t.Errorf("%d logins in the unit's journal, want 1 (the reconnect must not log in again)", n)
	}
}

// TestOpenConnectCrash: openconnect killed with SIGKILL during traffic: the
// tun goes with it (no route, fail closed), systemd starts the unit again,
// the hook moves the new tun, and traffic resumes; nothing leaks.
func TestOpenConnectCrash(t *testing.T) {
	needOC(t)
	const p = "t-oc1"
	ensureDown(t, p) // a fresh unit: no earlier restarts lengthen the waits
	ensureUp(t, p)
	l := startLoop(t, p)
	defer l.stop()
	waitFor(t, 15*time.Second, "loop ok", func() bool { return l.okCount() > 0 })
	cap := startCapture(t)
	mk := marker()
	pid := ocTunnelPID(t, p)
	if pid == 0 {
		t.Fatal("no openconnect")
	}
	n0, _ := strconv.Atoi(unitProp(t, ocUnit(p), "NRestarts"))
	if out, err := sh(fmt.Sprintf("kill -9 %d", pid)); err != nil {
		t.Fatalf("kill: %v %s", err, out)
	}
	time.Sleep(time.Second)
	probeBlocked(t, p, mk)
	waitFor(t, 60*time.Second, "restart", func() bool {
		n, _ := strconv.Atoi(unitProp(t, ocUnit(p), "NRestarts"))
		return n > n0 && statusOf(t, p).State == "up"
	})
	l.reset()
	waitFor(t, 20*time.Second, "traffic again", func() bool { return l.okCount() > 0 })
	if got := ocTunnelPID(t, p); got == pid || got == 0 {
		t.Errorf("openconnect pid %d after the crash (was %d)", got, pid)
	}
	cap.stop()
	if n, smp := cap.count("net 10.99.0.0/24 or net 10.202.0.0/16"); n > 0 {
		t.Errorf("LEAK: %d packets to test destinations:\n%s", n, smp)
	}
	if cap.containsMarker(mk) {
		t.Errorf("LEAK: marker on %s", cap.iface)
	}
	os.RemoveAll(strings.TrimSuffix(cap.file, "/cap.pcap"))
}

// TestOpenConnectRestartBackoff: an unreachable gateway is retried with
// growing waits (RestartSteps, DESIGN.md §4.5.3), not every 5 s forever.
func TestOpenConnectRestartBackoff(t *testing.T) {
	needOC(t)
	const p = "t-ocback"
	s := theLab.Servers[ocGW1]
	down := *s
	down.URL = "https://127.0.99.249/"
	ocProfile(t, p, &down, "--login-user", s.User, "--password-file", s.PasswordFile)
	start := time.Now()
	root(t, "up", p)
	var starts []time.Time
	waitFor(t, 120*time.Second, "5 starts", func() bool {
		out, _ := run("", "journalctl", "-u", ocUnit(p), "-o", "short-unix", "--no-pager", "--since", "@"+strconv.FormatInt(start.Unix()-1, 10))
		starts = starts[:0]
		for _, line := range strings.Split(out, "\n") {
			if f := strings.Fields(line); len(f) > 0 && strings.Contains(line, "Started "+ocUnit(p)) {
				if v, err := strconv.ParseFloat(f[0], 64); err == nil {
					starts = append(starts, time.Unix(0, int64(v*1e9)))
				}
			}
		}
		return len(starts) >= 5
	})
	var gaps []time.Duration
	for i := 1; i < len(starts); i++ {
		gaps = append(gaps, starts[i].Sub(starts[i-1]).Round(100*time.Millisecond))
	}
	t.Logf("gaps between starts: %v", gaps)
	if gaps[len(gaps)-1] < gaps[0]+2*time.Second {
		t.Errorf("waits do not grow: %v", gaps)
	}
	ensureDown(t, p)
}
