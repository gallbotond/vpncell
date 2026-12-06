//go:build integration

package integration

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/gallbotond/vpncell/internal/platform"
)

const (
	wslCmdExe = "/mnt/c/Windows/System32/cmd.exe"
	// Prints "vsock ok", or the errno name when socket(AF_VSOCK) fails.
	wslVsockProbe = `import errno, socket
try:
    socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM).close()
    print("vsock ok")
except OSError as e:
    print("vsock", errno.errorcode.get(e.errno, e.errno))`
)

func requireWSL(t *testing.T) {
	t.Helper()
	if !platform.WSL() {
		t.Skip("not a WSL2 distro: Windows interop and vsock exist only there (DESIGN.md §17.4 item 1)")
	}
}

// wslInterop is the interop socket of this test run (the run was started
// through wsl.exe, so it has one).
func wslInterop(t *testing.T) string {
	t.Helper()
	v := os.Getenv("WSL_INTEROP")
	if v == "" {
		t.Fatal("WSL_INTEROP is not set for the test run; start it through wsl.exe (test/lab/win11/itest.sh)")
	}
	return v
}

func asUserCtx(t *testing.T, name string, argv ...string) result {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	return asUser(ctx, name, "", argv...)
}

// W3 (#113, DESIGN.md §17.4 item 1): a profile session cannot start
// Windows programs, even when it is given WSL_INTEROP; a normal WSL shell
// can. Files under /mnt/c stay readable.
func TestWSLInteropBlocked(t *testing.T) {
	requireWSL(t)
	interop := wslInterop(t)
	const p = "t-wg1"
	ensureUp(t, p)
	marker := "vpncell-w3-" + time.Now().Format("150405")
	exe := []string{"env", "WSL_INTEROP=" + interop, wslCmdExe, "/c", "echo", marker}

	if r := asUserCtx(t, userAllowed, exe...); r.code != 0 || !strings.Contains(r.stdout, marker) {
		t.Fatalf("outside a session, cmd.exe should run: %v", r)
	}
	if r := inProfile(t, userAllowed, p, exe...); r.code == 0 || strings.Contains(r.stdout, marker) {
		t.Fatalf("in a session, cmd.exe ran on Windows: %v", r)
	}
	// The CLI's WSL_INTEROP does not reach the session.
	r := asUserCtx(t, userAllowed, "env", "WSL_INTEROP="+interop, cliPath, "run", "-T", p, "--", "printenv", "WSL_INTEROP")
	if r.code == 0 || strings.TrimSpace(r.stdout) != "" {
		t.Fatalf("WSL_INTEROP in the session: %v", r)
	}
	if r := inProfile(t, userAllowed, p, "sh", "-c", "ls -A /run/WSL | wc -l"); r.code != 0 || strings.TrimSpace(r.stdout) != "0" {
		t.Fatalf("/run/WSL in the session is not empty: %v", r)
	}
	if r := inProfile(t, userAllowed, p, "test", "-r", wslCmdExe); r.code != 0 {
		t.Fatalf("/mnt/c not readable in the session: %v", r)
	}
	// Outside any session /run/WSL is unchanged.
	if fi, err := os.Stat(strings.TrimSpace(interop)); err != nil || fi.Mode()&os.ModeSocket == 0 {
		t.Fatalf("host %s: %v %v", interop, fi, err)
	}
}

// W3: socket(AF_VSOCK) fails with EPERM in a session (seccomp), and works
// in a normal WSL shell.
func TestWSLVsockBlocked(t *testing.T) {
	requireWSL(t)
	const p = "t-wg1"
	ensureUp(t, p)
	if r := asUserCtx(t, userAllowed, "python3", "-c", wslVsockProbe); r.code != 0 || strings.TrimSpace(r.stdout) != "vsock ok" {
		t.Fatalf("outside a session: %v", r)
	}
	if r := inProfile(t, userAllowed, p, "python3", "-c", wslVsockProbe); r.code != 0 || strings.TrimSpace(r.stdout) != "vsock EPERM" {
		t.Fatalf("in a session: %v", r)
	}
}

// W3: nested sessions are blocked the same way.
func TestWSLNestedSessionBlocked(t *testing.T) {
	requireWSL(t)
	interop := wslInterop(t)
	ensureUp(t, "t-wg1", "t-wg2")
	nested := func(argv ...string) result {
		return inProfile(t, userAllowed, "t-wg1", append([]string{cliPath, "run", "-T", "t-wg2", "--"}, argv...)...)
	}
	if r := nested("python3", "-c", wslVsockProbe); r.code != 0 || strings.TrimSpace(r.stdout) != "vsock EPERM" {
		t.Fatalf("vsock in a nested session: %v", r)
	}
	if r := nested("env", "WSL_INTEROP="+interop, wslCmdExe, "/c", "echo", "nested-escape"); r.code == 0 || strings.Contains(r.stdout, "nested-escape") {
		t.Fatalf("cmd.exe in a nested session: %v", r)
	}
}

const wslSharedResolv = "/mnt/wsl/resolv.conf"

// otherWSLDistro returns a distro other than this one (WSL_DISTRO_NAME),
// or "". It asks Windows through interop, from outside any session.
func otherWSLDistro(t *testing.T) string {
	t.Helper()
	self := os.Getenv("WSL_DISTRO_NAME")
	cmd := exec.Command("wsl.exe", "--list", "--quiet")
	cmd.Env = append(os.Environ(), "WSL_UTF8=1")
	cmd.Dir = "/mnt/c" // wsl.exe cannot start from a Linux directory
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("wsl.exe --list --quiet: %v\n%s", err, out)
	}
	for _, l := range strings.Split(string(out), "\n") {
		l = strings.TrimSpace(strings.ReplaceAll(l, "\x00", ""))
		if l != "" && l != self && !strings.HasPrefix(l, "docker-desktop") {
			return l
		}
	}
	return ""
}

// W4 (#114, DESIGN.md §17.4 item 2): the profile's resolver files are
// private to the session. /etc/resolv.conf links to /mnt/wsl/resolv.conf,
// which all distros share; the session's bind mount over it must not
// reach the shared file, this distro outside the session, or another
// distro. The mount is read-only inside.
func TestWSLSessionDNSFilesPrivate(t *testing.T) {
	requireWSL(t)
	const p = "t-wg1"
	ensureUp(t, p)
	before, err := os.ReadFile(wslSharedResolv)
	if err != nil {
		t.Fatal(err)
	}
	other := otherWSLDistro(t)
	readOther := func() string {
		cmd := exec.Command("wsl.exe", "-d", other, "--exec", "cat", "/etc/resolv.conf")
		cmd.Env = append(os.Environ(), "WSL_UTF8=1")
		cmd.Dir = "/mnt/c" // wsl.exe cannot start from a Linux directory
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("read /etc/resolv.conf in %s: %v\n%s", other, err, out)
		}
		return string(out)
	}
	var otherBefore string
	if other != "" {
		otherBefore = readOther()
	} else {
		t.Log("no second WSL distro: the cross-distro check is not run (test/lab/README.md, lab-win11)")
	}

	// A session that stays open while the checks run outside it.
	// Under /tmp, reachable by the test user (t.TempDir's parents are 0700).
	dir, err := os.MkdirTemp("/tmp", "vpncell-w4-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	os.Chmod(dir, 0o777)
	ready, done := dir+"/ready", dir+"/done"
	script := `cat /mnt/wsl/resolv.conf > ` + dir + `/inside; ` +
		`(echo x >> /mnt/wsl/resolv.conf) 2> ` + dir + `/write-err && echo wrote > ` + dir + `/wrote; ` +
		`touch ` + ready + `; n=0; while [ ! -e ` + done + ` ] && [ $n -lt 300 ]; do sleep 0.1; n=$((n+1)); done`
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	resc := make(chan result, 1)
	go func() { resc <- asUser(ctx, userAllowed, "", cliPath, "run", "-T", p, "--", "sh", "-c", script) }()
	deadline := time.Now().Add(30 * time.Second)
	for {
		if _, err := os.Stat(ready); err == nil {
			break
		}
		select {
		case r := <-resc:
			t.Fatalf("the session ended before it was ready: %v", r)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("the session did not start")
		}
		time.Sleep(100 * time.Millisecond)
	}

	// While the session is open: nothing changed outside it.
	during, _ := os.ReadFile(wslSharedResolv)
	if string(during) != string(before) {
		t.Errorf("%s changed while a session was open:\nbefore:\n%s\nduring:\n%s", wslSharedResolv, before, during)
	}
	if other != "" {
		if got := readOther(); got != otherBefore {
			t.Errorf("/etc/resolv.conf in %s changed while a session was open:\nbefore:\n%s\nduring:\n%s", other, otherBefore, got)
		}
	}
	os.WriteFile(done, nil, 0o644)
	if r := <-resc; r.code != 0 {
		t.Fatalf("session: %v", r)
	}

	inside, _ := os.ReadFile(dir + "/inside")
	if !strings.Contains(string(inside), "nameserver 10.99.0.53") || strings.Contains(string(inside), "10.255.255.254") {
		t.Errorf("/mnt/wsl/resolv.conf inside the session is not the profile's:\n%s", inside)
	}
	if _, err := os.Stat(dir + "/wrote"); err == nil {
		t.Errorf("the session could write /mnt/wsl/resolv.conf")
	}
	if e, _ := os.ReadFile(dir + "/write-err"); !strings.Contains(string(e), "Read-only") && !strings.Contains(string(e), "denied") {
		t.Errorf("write attempt error: %q", e)
	}
	// After the session: still unchanged.
	if after, _ := os.ReadFile(wslSharedResolv); string(after) != string(before) {
		t.Errorf("%s changed after the session", wslSharedResolv)
	}
}
