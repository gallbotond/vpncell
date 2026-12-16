package winbrowser

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// W8 (#118, DESIGN.md §17.4 item 7): WSL stops a distribution a short time
// after the last Windows process that uses it ends, and with it the daemon,
// the profiles and their ports. What holds it, what releases it, what keeps
// it up.

// holdersGone is how long the tests allow for WSL to stop an idle distro
// (measured: about 18 s).
const idleLimit = 60 * time.Second

// waitStopped waits for the distro to stop and returns how long it took.
func waitStopped(t testing.TB, limit time.Duration) time.Duration {
	t.Helper()
	start := time.Now()
	deadline := start.Add(limit)
	for distroRunning() {
		if time.Now().After(deadline) {
			inside, _ := wslRun("root", `ps -eo pid,ppid,etimes,args --forest | grep -v -E 'ps -eo|grep -v' | head -60; echo "--- /run/WSL:"; ls -l /run/WSL 2>&1; echo "--- sessions:"; ps -eo pid,ppid,sid,etimes,comm | awk '$3==$1 && $2!=0' | head`)
			t.Fatalf("timeout (%v) waiting for the distro to stop; Windows processes that may hold it:\n%s\nin the distro:\n%s", limit, wslProcs(), inside)
		}
		time.Sleep(500 * time.Millisecond)
	}
	return time.Since(start)
}

// wslProcs lists the Windows processes that talk to WSL.
func wslProcs() string {
	out, _ := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
		`Get-CimInstance Win32_Process | Where-Object { $_.Name -match '^(wsl|wslhost|wslrelay|wslg|vpncell-native-wsl|conhost|geckodriver|firefox|bash|ssh)' -or $_.CommandLine -match 'wsl' } | `+
			`ForEach-Object { "$($_.Name) pid=$($_.ProcessId) parent=$($_.ParentProcessId) session=$($_.SessionId): $($_.CommandLine)" }`).CombinedOutput()
	return string(out)
}

// keepAliveProcs counts the relay processes in keep-alive mode.
func keepAliveProcs(t testing.TB) int {
	t.Helper()
	out, err := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
		`@(Get-CimInstance Win32_Process -Filter "Name='vpncell-native-wsl.exe'" | Where-Object { $_.CommandLine -match 'keep-alive' }).Count`).Output()
	if err != nil {
		t.Fatalf("counting keep-alive processes: %v", err)
	}
	var n int
	fmt.Sscan(strings.TrimSpace(string(out)), &n)
	return n
}

// runEntry reads the keep-alive logon entry ("" if there is none).
func runEntry(t testing.TB) string {
	t.Helper()
	out, _ := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
		`(Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -ErrorAction SilentlyContinue).'vpncell-keepalive'`).Output()
	return strings.TrimSpace(string(out))
}

// With nothing holding the distro, WSL stops it, and the profile's SOCKS
// port goes with it: a Windows process can bind it.
func TestWinLifetimeIdle(t *testing.T) {
	ensureLab(t)
	port := profilePort(t, profA)
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	if networkingMode(t) == "nat" {
		// WSL forwards a new listener within about a second.
		waitDaemonReachable(t, addr)
	}
	if ln, err := net.Listen("tcp", addr); err == nil {
		ln.Close()
		t.Fatalf("Windows could bind %s while the distro serves it", addr)
	}
	stopKeepalive() // the tests' own holder
	took := waitStopped(t, idleLimit)
	t.Logf("the idle distro stopped %v after its last holder ended", took.Round(100*time.Millisecond))
	hits, release, tookBind := squatWait(t, addr, 30*time.Second)
	defer release()
	_ = hits
	t.Logf("%s is free for Windows %v later: the profile's port is gone with the distro", addr, tookBind.Round(100*time.Millisecond))
}

// While Firefox runs with the extension, its relay holds the distro (a
// wsl.exe running vpncell-native); when Firefox ends, nothing does.
func TestWinLifetimeFirefox(t *testing.T) {
	b, _, _ := mappedBrowser(t, nil)
	stopKeepalive() // the relay is the only holder now
	time.Sleep(45 * time.Second)
	if !distroRunning() || !b.daemonUp() {
		t.Fatalf("the distro (running %v) or the extension's daemon (up %v) went away while Firefox runs", distroRunning(), b.daemonUp())
	}
	b.close()
	took := waitStopped(t, idleLimit)
	t.Logf("the distro stopped %v after Firefox ended", took.Round(100*time.Millisecond))
}

// windows-setup --keep-alive: one hidden wsl.exe holds the distro, WSL's own
// restarts are followed, and --no-keep-alive lets go.
func TestWinLifetimeKeepAlive(t *testing.T) {
	ensureLab(t)
	t.Cleanup(func() { wslRun("vpncell", "vpncell windows-setup --no-keep-alive </dev/null") })
	out := mustWSL(t, "vpncell", "vpncell windows-setup --keep-alive </dev/null")
	if !strings.Contains(out, "keep-alive:   on") {
		t.Fatalf("windows-setup --keep-alive:\n%s", out)
	}
	if e := runEntry(t); !strings.Contains(e, "conhost.exe --headless") || !strings.HasSuffix(e, "--keep-alive") {
		t.Errorf("the logon entry is %q", e)
	}
	waitFor(t, 30*time.Second, "the keep-alive process", func() bool { return keepAliveProcs(t) == 1 })
	stopKeepalive() // only the keep-alive holds now
	time.Sleep(45 * time.Second)
	if !distroRunning() {
		t.Fatal("the distro stopped although the keep-alive holds it")
	}

	// WSL shuts down (an update, `wsl --shutdown`): the keep-alive starts the
	// distro again.
	start := time.Now()
	exec.Command("wsl.exe", "--shutdown").Run()
	waitFor(t, 60*time.Second, "the keep-alive to start the distro again", distroRunning)
	t.Logf("after wsl --shutdown the distro was back %v later", time.Since(start).Round(time.Second))
	if n := keepAliveProcs(t); n != 1 {
		t.Errorf("%d keep-alive processes after the restart", n)
	}

	// A second keep-alive does not start: one holder is enough.
	exec.Command("conhost.exe", "--headless", filepath.Join(os.Getenv("LOCALAPPDATA"), "vpncell", "vpncell-native-wsl.exe"), "--keep-alive").Run()
	time.Sleep(2 * time.Second)
	if n := keepAliveProcs(t); n != 1 {
		t.Errorf("%d keep-alive processes after starting another", n)
	}

	out = mustWSL(t, "vpncell", "vpncell windows-setup --no-keep-alive </dev/null")
	if !strings.Contains(out, "removed the keep-alive logon entry") {
		t.Errorf("windows-setup --no-keep-alive:\n%s", out)
	}
	if e := runEntry(t); e != "" {
		t.Errorf("the logon entry is still there: %q", e)
	}
	if n := keepAliveProcs(t); n != 0 {
		t.Errorf("%d keep-alive processes after --no-keep-alive", n)
	}
	took := waitStopped(t, idleLimit)
	t.Logf("the distro stopped %v after --no-keep-alive", took.Round(100*time.Millisecond))
}

// §13 under WSL's systemd (§17.13 open item): the daemon's unit keeps the
// listening sockets in the file descriptor store, so a restart of the
// daemon keeps profiles up and sessions (their systemd scopes) running.
func TestWinSystemdFdStoreAndScopes(t *testing.T) {
	ensureLab(t)
	port := profilePort(t, profA)
	script := `
fds() { systemctl show vpncelld -p NFileDescriptorStore --value; }
echo "unit: FileDescriptorStoreMax=$(systemctl show vpncelld -p FileDescriptorStoreMax --value) preserve=$(systemctl show vpncelld -p FileDescriptorStorePreserve --value)"
echo "fds-before=$(fds)"
echo "pid-before=$(systemctl show vpncelld -p MainPID --value)"
# a session that outlives the daemon's restart
sudo -u vpncell setsid nohup vpncell run -T ` + profA + ` -- sleep 120 >/dev/null 2>&1 </dev/null &
for i in $(seq 1 30); do systemctl list-units 'vpncell-s-*.scope' --no-legend 2>/dev/null | grep -q . && break; sleep 0.5; done
echo "scopes-before=$(systemctl list-units 'vpncell-s-*.scope' --no-legend | awk '{print $1}' | sort | tr '\n' ' ')"
echo "sleeps-before=$(pgrep -cx sleep)"
echo "listener-before=$(ss -ltnH 'sport = :` + fmt.Sprint(port) + `' | wc -l)"
systemctl restart vpncelld; sleep 4
echo "pid-after=$(systemctl show vpncelld -p MainPID --value)"
echo "fds-after=$(fds)"
echo "scopes-after=$(systemctl list-units 'vpncell-s-*.scope' --no-legend | awk '{print $1}' | sort | tr '\n' ' ')"
echo "sleeps-after=$(pgrep -cx sleep)"
echo "listener-after=$(ss -ltnH 'sport = :` + fmt.Sprint(port) + `' | wc -l)"
echo "status-after=$(vpncell status ` + profA + ` 2>&1 | sed -n 's/^  state: *//p')"
journalctl -u vpncelld -b --no-pager -o cat | grep -E 'adopting|first start' | tail -2
pkill -x sleep; true`
	out := mustWSL(t, "root", script)
	t.Logf("\n%s", out)
	get := func(k string) string {
		m := regexp.MustCompile(`(?m)^` + k + `=(.*)$`).FindStringSubmatch(out)
		if m == nil {
			t.Fatalf("no %s in the output", k)
		}
		return strings.TrimSpace(m[1])
	}
	if !strings.Contains(out, "FileDescriptorStoreMax=256") || !strings.Contains(out, "preserve=yes") {
		t.Errorf("the unit's file descriptor store settings are not in effect")
	}
	if get("fds-before") == "0" || get("fds-after") == "0" {
		t.Errorf("the file descriptor store is empty (before %s, after %s)", get("fds-before"), get("fds-after"))
	}
	if get("pid-before") == get("pid-after") {
		t.Errorf("the daemon was not restarted")
	}
	if get("scopes-before") == "" || get("scopes-before") != get("scopes-after") {
		t.Errorf("the session's scope did not survive the restart: before %q, after %q", get("scopes-before"), get("scopes-after"))
	}
	if get("sleeps-before") != get("sleeps-after") || get("sleeps-after") == "0" {
		t.Errorf("the session's process did not survive the restart")
	}
	if get("listener-before") != "1" || get("listener-after") != "1" {
		t.Errorf("the SOCKS listener on %d: before %s, after %s", port, get("listener-before"), get("listener-after"))
	}
	if st := get("status-after"); !strings.HasPrefix(st, "up") && !strings.HasPrefix(st, "connecting") {
		t.Errorf("the profile after the restart is %q", st)
	}
	if !strings.Contains(out, "adopting") {
		t.Errorf("the daemon did not take the adopt path")
	}
}
