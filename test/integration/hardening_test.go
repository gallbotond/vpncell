//go:build integration

package integration

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/gallbotond/vpncell/internal/control"
)

// holdConnsEnv makes the test binary open that many control connections and
// hold them until its stdin ends (helper mode, see TestMain).
const holdConnsEnv = "VPNCELL_TEST_HOLD_CONNS"

func holdConnsMain() int {
	n, _ := strconv.Atoi(os.Getenv(holdConnsEnv))
	var ok, refused int
	var held []*control.Conn
	for i := 0; i < n; i++ {
		c, err := control.Dial("/run/vpncell/control.sock")
		if err != nil {
			fmt.Println("dial:", err)
			return 1
		}
		held = append(held, c)
		c.Unix().SetDeadline(time.Now().Add(10 * time.Second))
		c.Send(control.Request{Type: "hello", Version: control.Version})
		var r control.Response
		if _, err := c.RecvInto(&r); err != nil {
			fmt.Println("reply:", err)
			return 1
		}
		if r.Type == "hello" {
			ok++
			// A frame that declares the largest size and never comes.
			c.Unix().Write([]byte{0, 0x10, 0, 0, '{'})
		} else if r.Error != nil && r.Error.Code == control.ErrDenied {
			refused++
		}
	}
	fmt.Println(ok, refused)
	bufio.NewReader(os.Stdin).ReadString(0)
	for _, c := range held {
		c.Close()
	}
	return 0
}

func daemonPID(t *testing.T) string {
	t.Helper()
	out, err := sh("systemctl show -p MainPID --value vpncelld.service")
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(out)
}

// Issue #136, item 3: one user cannot take all control connections. The
// user gets a clear message, everybody else is served, and the places are
// free again afterwards.
func TestControlConnectionsPerUser(t *testing.T) {
	pid := daemonPID(t)
	c := credsOf(userAllowed)
	cmd := exec.Command(helperPath(t))
	cmd.Env = []string{holdConnsEnv + "=300"}
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: c.uid, Gid: c.gid, Groups: c.groups}}
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { in.Close(); cmd.Wait() }()
	line, _ := bufio.NewReader(out).ReadString('\n')
	var ok, refused int
	if _, err := fmt.Sscan(line, &ok, &refused); err != nil {
		t.Fatalf("helper: %q", line)
	}
	if ok == 0 || ok > 256 || ok+refused != 300 {
		t.Errorf("%d connections accepted, %d refused; want at most 256 of 300", ok, refused)
	}
	if r := vc(t, userAllowed, "list"); r.code == 0 || !strings.Contains(r.stderr, "too many open connections") {
		t.Errorf("the same user: %v", r)
	}
	if r := root(t, "list"); r.code != 0 {
		t.Errorf("root is refused too: %v", r)
	}
	if r := vc(t, userDenied, "list"); r.code != 0 {
		t.Errorf("another user is refused too: %v", r)
	}
	in.Close()
	cmd.Wait()
	waitFor(t, 5*time.Second, "the user's connections to be accepted again", func() bool {
		return vc(t, userAllowed, "list").code == 0
	})
	if now := daemonPID(t); now != pid {
		t.Errorf("the daemon restarted (pid %s, was %s)", now, pid)
	}
}

// Issue #136, item 5: a local user who opens SOCKS connections as fast as
// possible, never logs in and never closes them does not keep clients from
// using the profile.
func TestSocksFloodWithoutLogin(t *testing.T) {
	s := labSets()[0]
	ensureUp(t, s.a)
	info, r := socksOf(t, userAllowed, s.a)
	if r.code != 0 {
		t.Fatal(r)
	}
	pid := daemonPID(t)
	stop := make(chan struct{})
	var opened, failed atomic.Int64
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var held []net.Conn
			defer func() {
				for _, c := range held {
					c.Close()
				}
			}()
			for {
				select {
				case <-stop:
					return
				default:
				}
				c, err := net.DialTimeout("tcp4", info.addr(), time.Second)
				if err != nil {
					failed.Add(1)
					continue
				}
				opened.Add(1)
				// Closed by the attacker only at the end; the oldest go
				// first when this process runs low on descriptors.
				if held = append(held, c); len(held) > 6000 {
					held[0].Close()
					held = held[1:]
				}
			}
		}()
	}
	// Longer than the login timeout, so that both ways to lose a
	// connection happen.
	var bad, good int
	var slowest time.Duration
	for end := time.Now().Add(8 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		t0 := time.Now()
		body, err := rawSocksHTTP(info, "10.99.0.10", 80, 10*time.Second)
		if d := time.Since(t0); d > slowest {
			slowest = d
		}
		if err != nil || !strings.Contains(body, "lab-server "+s.sa+"<") {
			if bad++; bad <= 3 {
				t.Errorf("request during the flood: %q %v", trim(body), err)
			}
			continue
		}
		good++
	}
	close(stop)
	wg.Wait()
	t.Logf("flood: %d connections opened, %d failed to connect; %d requests ok, %d failed, slowest %s", opened.Load(), failed.Load(), good, bad, slowest.Round(time.Millisecond))
	if opened.Load() < 5000 {
		t.Errorf("the flood opened only %d connections: too few to prove anything", opened.Load())
	}
	if now := daemonPID(t); now != pid {
		t.Errorf("the daemon restarted (pid %s, was %s)", now, pid)
	}
}
