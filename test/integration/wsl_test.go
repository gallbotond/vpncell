//go:build integration

package integration

import (
	"context"
	"os"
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
