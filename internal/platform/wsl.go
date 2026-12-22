package platform

// WSL2 (DESIGN.md §17.4): the Ubuntu package runs inside an Ubuntu 26.04
// WSL2 distribution. Everything here is a no-op question on plain Ubuntu:
// callers check WSL() first, so plain Ubuntu behaves as before.

import (
	"bufio"
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// WSL networking modes (`wslinfo --networking-mode`).
const (
	WSLModeMirrored = "mirrored"
	WSLModeNAT      = "nat"
)

// Seams for tests.
var (
	osReleaseFile   = "/proc/sys/kernel/osrelease"
	wslInteropFiles = []string{"/proc/sys/fs/binfmt_misc/WSLInterop", "/proc/sys/fs/binfmt_misc/WSLInterop-late"}
	sysModuleDir    = "/sys/module"
	libModulesDir   = "/lib/modules"
	runWSLInfo      = func(ctx context.Context) (string, error) {
		out, err := exec.CommandContext(ctx, "wslinfo", "--networking-mode").Output()
		return string(out), err
	}
	interfaceExists = func(name string) bool {
		_, err := net.InterfaceByName(name)
		return err == nil
	}
)

var (
	wslOnce sync.Once
	wslVal  bool
)

// WSL reports whether this system is a WSL2 distribution.
func WSL() bool {
	wslOnce.Do(func() { wslVal = detectWSL() })
	return wslVal
}

func detectWSL() bool {
	if b, err := os.ReadFile(osReleaseFile); err == nil {
		// Microsoft's kernels: "6.18.58.1-microsoft-standard-WSL2".
		if strings.Contains(strings.ToLower(string(b)), "microsoft") {
			return true
		}
	}
	// A custom kernel may have another name; WSL's interop entry remains.
	for _, f := range wslInteropFiles {
		if _, err := os.Stat(f); err == nil {
			return true
		}
	}
	return false
}

// WSLNetworkingMode returns WSL's networking mode ("mirrored", "nat",
// "virtioproxy", "none"), or "" when it cannot tell. Call it in the
// distro's own network namespace. Not meaningful outside WSL.
func WSLNetworkingMode() string {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	out, err := runWSLInfo(ctx)
	return networkingMode(out, err, interfaceExists("loopback0"))
}

func networkingMode(out string, err error, loopback0 bool) string {
	if err == nil {
		m := strings.ToLower(strings.TrimSpace(out))
		if m != "" && !strings.ContainsAny(m, " \t\n") {
			return m
		}
	}
	// Without wslinfo: mirrored mode adds the interface loopback0, which
	// carries Windows' loopback traffic.
	if loopback0 {
		return WSLModeMirrored
	}
	return ""
}

// UnavailableKernelModules returns the modules that are neither loaded,
// built into the kernel, nor shipped for it (modules.dep). It loads
// nothing: vpncelld has no CAP_SYS_MODULE, and the kernel loads a shipped
// module by itself when the daemon creates a WireGuard link or opens
// /dev/net/tun.
func UnavailableKernelModules(modules ...string) []string {
	var missing []string
	for _, m := range modules {
		if !moduleAvailable(m) {
			missing = append(missing, m)
		}
	}
	return missing
}

func moduleAvailable(m string) bool {
	if _, err := os.Stat(filepath.Join(sysModuleDir, m)); err == nil {
		return true
	}
	return listsModule("modules.builtin", m) || listsModule("modules.dep", m)
}

// listsModule reports whether the running kernel's modules.builtin or
// modules.dep names module m. Only each line's own module counts, not the
// dependencies after the colon in modules.dep.
func listsModule(file, m string) bool {
	rel, err := os.ReadFile(osReleaseFile)
	if err != nil {
		return false
	}
	f, err := os.Open(filepath.Join(libModulesDir, strings.TrimSpace(string(rel)), file))
	if err != nil {
		return false
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		path, _, _ := strings.Cut(sc.Text(), ":")
		base := filepath.Base(path)
		// Compressed modules: wireguard.ko.zst, .ko.xz, .ko.gz.
		if base == m+".ko" || strings.HasPrefix(base, m+".ko.") {
			return true
		}
	}
	return false
}
