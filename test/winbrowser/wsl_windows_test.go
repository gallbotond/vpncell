package winbrowser

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

// Where the files that browser-test.sh copies are (Windows and, from the
// distro, Linux paths).
const (
	w7Dir      = `C:\w7`
	w7DirLinux = "/mnt/c/w7"
	firefoxExe = `C:\Program Files\Mozilla Firefox\firefox.exe`
	profA      = "t-w7a"
	profB      = "t-w7b"
)

var distro = func() string {
	if d := os.Getenv("VPNCELL_WIN_DISTRO"); d != "" {
		return d
	}
	return "Ubuntu-26.04"
}()

// wslRun runs a bash script in the distro as user, script on stdin (no
// quoting problems), from a Windows working directory. It returns the
// combined output.
func wslRun(user, script string) (string, error) {
	cmd := exec.Command("wsl.exe", "-d", distro, "-u", user, "--exec", "/bin/bash", "-s")
	cmd.Dir = `C:\`
	cmd.Env = append(os.Environ(), "WSL_UTF8=1")
	cmd.Stdin = strings.NewReader(script)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	return strings.ReplaceAll(out.String(), "\x00", ""), err
}

func mustWSL(t testing.TB, user, script string) string {
	t.Helper()
	out, err := wslRun(user, script)
	if err != nil {
		t.Fatalf("wsl (%s): %v\n%s", user, err, out)
	}
	return out
}

func waitFor(t testing.TB, d time.Duration, what string, f func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if f() {
			return
		}
		time.Sleep(250 * time.Millisecond)
	}
	t.Fatalf("timeout (%v) waiting for %s", d, what)
}

// The lab and the profiles live in the distro and die with it. keepalive
// holds the distro up while no relay does (DESIGN.md §17.4 item 7).
var (
	labMu     sync.Mutex
	keepalive *exec.Cmd
	// labUsed says ensureLab ran, so that TestMain removes only what the
	// tests set up: TestWinReadmeSetup checks a setup that a person made by
	// following the README, and must leave it in place.
	labUsed bool
)

func startKeepalive() {
	if keepalive != nil && keepalive.ProcessState == nil {
		return
	}
	keepalive = exec.Command("wsl.exe", "-d", distro, "--exec", "/bin/sleep", "7200")
	keepalive.Dir = `C:\`
	keepalive.Start()
}

func stopKeepalive() {
	if keepalive != nil && keepalive.Process != nil {
		keepalive.Process.Kill()
		keepalive.Wait()
	}
	keepalive = nil
}

// The lab runs as a systemd transient service, not as a background job of
// this wsl.exe session: a process that a wsl.exe --exec session leaves
// running keeps WSL from stopping the distro when nothing else holds it
// (measured, W8; DESIGN.md §17.4 item 7), which would spoil every lifetime
// test, and real daemons are services anyway.
const labPrep = `
set -e
systemctl stop vpncell-lab-w7.service 2>/dev/null || true
pkill -x vpncell-lab 2>/dev/null || true
# Mirrored mode sends UDP to 127.0.0.1 to Windows, which answers only ports a
# Linux process bound; the lab's WireGuard sockets are kernel sockets (W1).
rule="to 127.0.0.1 ipproto udp dport 51901-52055 lookup local"
ip rule del pref 0 $rule 2>/dev/null || true
ip rule add pref 0 $rule
for p in ` + profA + ` ` + profB + `; do vpncell remove --kill $p >/dev/null 2>&1 || true; done
rm -f /run/vpncell-lab.log
systemd-run --quiet --no-block --unit=vpncell-lab-w7 -p StandardOutput=file:/run/vpncell-lab.log -p StandardError=file:/run/vpncell-lab.log \
  ` + w7DirLinux + `/vpncell-lab -dir /run/vpncell-lab -wg 2
for i in $(seq 1 60); do grep -q 'lab ready' /run/vpncell-lab.log 2>/dev/null && break; sleep 0.5; done
grep -q 'lab ready' /run/vpncell-lab.log || { cat /run/vpncell-lab.log; echo "lab did not start"; exit 1; }
n=0
for p in ` + profA + ` ` + profB + `; do
  n=$((n+1))
  conf=$(awk -v s=wg$n '$1=="wireguard" && $2==s {print $3}' /run/vpncell-lab.log)
  vpncell import --replace --user vpncell $p "$conf" >/dev/null
done
for p in ` + profA + ` ` + profB + `; do vpncell up $p >/dev/null; done
echo lab-ok
`

// ensureLab starts the lab and the two profiles in the distro, and sets up
// Windows Firefox's native messaging host (windows-setup), once per call
// after the distro was stopped.
func ensureLab(t testing.TB) {
	t.Helper()
	labMu.Lock()
	defer labMu.Unlock()
	labUsed = true
	startKeepalive()
	out, err := wslRun("root", `systemctl is-active vpncelld >/dev/null || systemctl start vpncelld; sleep 1; systemctl is-active vpncelld`)
	if err != nil || !strings.Contains(out, "active") {
		t.Fatalf("vpncelld is not running in the distro: %v %s", err, out)
	}
	if out, err := wslRun("root", labPrep); err != nil || !strings.Contains(out, "lab-ok") {
		t.Fatalf("lab setup: %v\n%s", err, out)
	}
	if out, err := wslRun("vpncell", "vpncell windows-setup </dev/null"); err != nil {
		t.Fatalf("windows-setup: %v\n%s", err, out)
	}
}

// teardownLab removes what ensureLab set up (not the distro's package).
func teardownLab() {
	if !labUsed {
		return
	}
	wslRun("vpncell", "vpncell windows-setup --remove </dev/null")
	wslRun("root", `for p in `+profA+` `+profB+`; do vpncell remove --kill $p >/dev/null 2>&1; done
systemctl stop vpncell-lab-w7.service 2>/dev/null; pkill -x vpncell-lab 2>/dev/null; ip rule del pref 0 to 127.0.0.1 ipproto udp dport 51901-52055 lookup local 2>/dev/null; true`)
	stopKeepalive()
}

func TestMain(m *testing.M) {
	code := m.Run()
	teardownLab()
	os.Exit(code)
}

// distroRunning reports whether the distro is running.
func distroRunning() bool {
	cmd := exec.Command("wsl.exe", "--list", "--running", "--quiet")
	cmd.Dir = `C:\`
	cmd.Env = append(os.Environ(), "WSL_UTF8=1")
	out, _ := cmd.Output()
	return regexp.MustCompile(`(?m)^\s*` + regexp.QuoteMeta(distro) + `\s*$`).Match(bytes.ReplaceAll(out, []byte{0}, nil))
}

// terminateDistro stops the distro, as `wsl --terminate`: the relay, the
// daemon and the lab go away.
func terminateDistro(t testing.TB) {
	t.Helper()
	stopKeepalive()
	cmd := exec.Command("wsl.exe", "--terminate", distro)
	cmd.Dir = `C:\`
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("wsl --terminate: %v %s", err, out)
	}
	waitFor(t, 30*time.Second, "the distro to stop", func() bool { return !distroRunning() })
}

// profilePort is the SOCKS port the daemon serves for a profile (what the
// extension caches and uses). The extension's popup state does not carry the
// SOCKS details.
func profilePort(t testing.TB, profile string) int {
	t.Helper()
	out := mustWSL(t, "vpncell", "vpncell socks "+profile)
	m := regexp.MustCompile(`:(\d+)\s*$`).FindStringSubmatch(strings.TrimSpace(out))
	if m == nil {
		t.Fatalf("no port in the output of vpncell socks: %q", out)
	}
	var n int
	fmt.Sscan(m[1], &n)
	return n
}
