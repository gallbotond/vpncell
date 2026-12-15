package winbrowser

import (
	"fmt"
	"net"
	"strings"
	"syscall"
	"testing"
	"time"
)

// W9 (#119, DESIGN.md §17.4, §17.8): NAT networking mode. WSL scans the
// distro's listening sockets and `wslrelay.exe` binds the same port on
// Windows' 127.0.0.1, with SO_REUSEADDR (not exclusively), and relays the
// connections. These tests measure what a second Windows process can do
// with such a port. They skip in mirrored mode (TestWinMirroredPortReservation,
// TestWinPortTakenAcrossRestart cover that one).

// sockOpt says how a squatter binds.
type sockOpt int

const (
	optPlain sockOpt = iota // no option: Go's default on Windows
	optReuse                // SO_REUSEADDR
	optExcl                 // SO_EXCLUSIVEADDRUSE
)

func (o sockOpt) String() string {
	return [...]string{"plain", "SO_REUSEADDR", "SO_EXCLUSIVEADDRUSE"}[o]
}

// listenOpt listens on addr with a socket option, as a process that wants
// to take a port would. It returns the listener and how many connections it
// got; ok is false if the bind failed (err says why).
func listenOpt(t testing.TB, addr string, o sockOpt) (hits func() int, stop func(), err error) {
	lc := net.ListenConfig{Control: func(network, address string, c syscall.RawConn) error {
		var serr error
		if err := c.Control(func(fd uintptr) {
			h := syscall.Handle(fd)
			switch o {
			case optReuse:
				serr = syscall.SetsockoptInt(h, syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
			case optExcl:
				// SO_EXCLUSIVEADDRUSE is ^SO_REUSEADDR on Windows.
				serr = syscall.SetsockoptInt(h, syscall.SOL_SOCKET, ^syscall.SO_REUSEADDR, 1)
			}
		}); err != nil {
			return err
		}
		return serr
	}}
	ln, err := lc.Listen(t.Context(), "tcp", addr)
	if err != nil {
		return nil, nil, err
	}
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
	stopped := false
	stop = func() {
		if !stopped {
			stopped = true
			ln.Close()
		}
	}
	t.Cleanup(stop)
	return n.get, stop, nil
}

// socksHello sends a SOCKS5 greeting offering username/password
// authentication and returns what the server at addr answers: the daemon's
// listener says "05 02". Anything else (a closed connection, no answer)
// is not the daemon.
func socksHello(addr string) (string, error) {
	c, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		return "", err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Write([]byte{5, 1, 2}); err != nil {
		return "", err
	}
	buf := make([]byte, 2)
	n, err := c.Read(buf)
	if n == 2 && buf[0] == 5 && buf[1] == 2 {
		return "daemon (05 02)", nil
	}
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("% x", buf[:n]), nil
}

// whoAnswers connects n times and counts the answers.
func whoAnswers(addr string, n int) (daemon, other int) {
	for i := 0; i < n; i++ {
		r, err := socksHello(addr)
		if err == nil && strings.HasPrefix(r, "daemon") {
			daemon++
		} else {
			other++
		}
	}
	return
}

func networkingMode(t testing.TB) string {
	return strings.TrimSpace(mustWSL(t, "vpncell", "wslinfo --networking-mode"))
}

// waitDaemonReachable waits for the relay to forward the port to the daemon.
func waitDaemonReachable(t testing.TB, addr string) {
	waitFor(t, 30*time.Second, "WSL to forward "+addr+" to the daemon", func() bool {
		r, err := socksHello(addr)
		return err == nil && strings.HasPrefix(r, "daemon")
	})
}

// DESIGN.md §17.4, §17.8, §17.12 (W9): in NAT mode, while the distro runs,
// which Windows processes can bind the port that wslrelay.exe forwards to
// the daemon, and who then gets the connections? Measured; the findings are
// in §17.8 ("What is weaker than on Linux").
func TestWinNATPortTakingWhileRunning(t *testing.T) {
	ensureLab(t)
	if m := networkingMode(t); m != "nat" {
		t.Skipf("networking mode %q: this test measures NAT mode", m)
	}
	port := profilePort(t, profA)
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	waitDaemonReachable(t, addr)
	d, o := whoAnswers(addr, 10)
	t.Logf("control: 10 connections from Windows to %s: daemon %d, other %d", addr, d, o)
	if d != 10 {
		t.Fatalf("the daemon does not answer through WSL's forwarding (%d of 10)", d)
	}

	for _, a := range []string{
		fmt.Sprintf("127.0.0.1:%d", port),
		fmt.Sprintf("0.0.0.0:%d", port),
		fmt.Sprintf("[::1]:%d", port),
	} {
		for _, o := range []sockOpt{optPlain, optReuse, optExcl} {
			hits, stop, err := listenOpt(t, a, o)
			if err != nil {
				t.Logf("a second Windows process binds %-18s %-20s: refused (%v)", a, o, err)
				continue
			}
			d, other := whoAnswers(addr, 20)
			t.Logf("a second Windows process binds %-18s %-20s: BOUND; of 20 connections to %s the daemon answered %d, others %d, the squatter received %d",
				a, o, addr, d, other, hits())
			// Measured: the first listener keeps the connections (the relay's
			// 127.0.0.1 socket is more specific than a wildcard and was there
			// first). If a squatter ever receives one, §17.8 is out of date.
			if h := hits(); h != 0 || d != 20 {
				t.Errorf("a squatter bound %s (%s) while the daemon was forwarded and got %d of 20 connections (daemon %d)", a, o, h, d)
			}
			stop()
		}
	}
	// Whatever the squatters did, the daemon is reachable again afterwards.
	waitDaemonReachable(t, addr)
}

// DESIGN.md §17.4, §17.8 (W9): a Windows process takes the port while the
// distro is stopped. In mirrored mode the daemon then cannot listen
// (TestWinPortTakenAcrossRestart). In NAT mode it can, and WSL's forwarding
// may or may not get the port: who receives the connections from Windows?
func TestWinNATPortTakenAcrossRestart(t *testing.T) {
	ensureLab(t)
	if m := networkingMode(t); m != "nat" {
		t.Skipf("networking mode %q: this test measures NAT mode", m)
	}
	port := profilePort(t, profA)
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	waitDaemonReachable(t, addr)
	for _, o := range []sockOpt{optPlain, optReuse, optExcl} {
		t.Run(o.String(), func(t *testing.T) {
			terminateDistro(t)
			var hits func() int
			var stop func()
			waitFor(t, 90*time.Second, "Windows to let go of "+addr, func() bool {
				h, s, err := listenOpt(t, addr, o)
				if err != nil {
					return false
				}
				hits, stop = h, s
				return true
			})
			defer stop()

			ensureLab(t)
			// The profile's port is stable (the daemon persists it).
			if p := profilePort(t, profA); p != port {
				t.Fatalf("the profile's port changed: %d -> %d", port, p)
			}
			out := mustWSL(t, "root", fmt.Sprintf(`ss -ltnH 'sport = :%d'; journalctl -u vpncelld -b --no-pager -o cat | grep -i -E "SOCKS (listen|forward)|address already in use" | tail -3`, port))
			t.Logf("in the distro after the restart: %s", strings.TrimSpace(out))
			time.Sleep(3 * time.Second) // WSL scans every second
			d, other := whoAnswers(addr, 20)
			t.Logf("squatter bound %s %s while the distro was stopped; of 20 connections from Windows the daemon answered %d, others %d, the squatter received %d",
				addr, o, d, other, hits())
			// KNOWN LIMITATION of NAT mode (DESIGN.md §17.8): the daemon
			// listens in the distro (it cannot see Windows' ports), and
			// wslrelay.exe cannot take the port, so the squatter gets all of
			// it, whatever socket option it used. Mirrored mode refuses the
			// daemon's listen instead. If this changes, update §17.8.
			if h := hits(); h != 20 || d != 0 {
				t.Errorf("NAT mode, squatter first (%s): the squatter got %d of 20 connections and the daemon %d; the measured limitation (DESIGN.md §17.8) has changed", o, h, d)
			}
		})
	}
}
