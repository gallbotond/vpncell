package platform

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestDetectWSL(t *testing.T) {
	dir := t.TempDir()
	oldRel, oldInterop := osReleaseFile, wslInteropFiles
	t.Cleanup(func() { osReleaseFile, wslInteropFiles = oldRel, oldInterop })
	osReleaseFile = filepath.Join(dir, "osrelease")
	interop := filepath.Join(dir, "WSLInterop")
	wslInteropFiles = []string{interop}

	for _, c := range []struct {
		release string
		interop bool
		want    bool
	}{
		{"6.18.58.1-microsoft-standard-WSL2\n", false, true},
		{"7.0.0-44-generic\n", false, false},
		{"6.18.0-custom\n", true, true}, // custom WSL kernel: interop entry
	} {
		os.WriteFile(osReleaseFile, []byte(c.release), 0o644)
		os.Remove(interop)
		if c.interop {
			os.WriteFile(interop, []byte("enabled\n"), 0o644)
		}
		if got := detectWSL(); got != c.want {
			t.Errorf("detectWSL(%q, interop %v) = %v, want %v", c.release, c.interop, got, c.want)
		}
	}
}

func TestNetworkingMode(t *testing.T) {
	for _, c := range []struct {
		out       string
		err       error
		loopback0 bool
		want      string
	}{
		{"mirrored\n", nil, true, "mirrored"},
		{"nat\n", nil, false, "nat"},
		{"NAT\n", nil, false, "nat"},
		{"", errors.New("not found"), true, "mirrored"},
		{"", errors.New("not found"), false, ""},
		{"some error text\n", nil, false, ""},
	} {
		if got := networkingMode(c.out, c.err, c.loopback0); got != c.want {
			t.Errorf("networkingMode(%q, %v, %v) = %q, want %q", c.out, c.err, c.loopback0, got, c.want)
		}
	}
}

func TestWSLNetworkingModeUsesWSLInfo(t *testing.T) {
	oldRun, oldIf := runWSLInfo, interfaceExists
	t.Cleanup(func() { runWSLInfo, interfaceExists = oldRun, oldIf })
	runWSLInfo = func(context.Context) (string, error) { return "nat\n", nil }
	interfaceExists = func(string) bool { return true }
	if got := WSLNetworkingMode(); got != WSLModeNAT {
		t.Fatalf("got %q", got)
	}
}

func TestUnavailableKernelModules(t *testing.T) {
	dir := t.TempDir()
	oldSys, oldLib, oldRel := sysModuleDir, libModulesDir, osReleaseFile
	t.Cleanup(func() { sysModuleDir, libModulesDir, osReleaseFile = oldSys, oldLib, oldRel })
	sysModuleDir = filepath.Join(dir, "sys")
	libModulesDir = filepath.Join(dir, "lib")
	osReleaseFile = filepath.Join(dir, "osrelease")
	os.WriteFile(osReleaseFile, []byte("6.18.58.1-microsoft-standard-WSL2\n"), 0o644)
	os.MkdirAll(filepath.Join(sysModuleDir, "veth"), 0o755) // loaded
	rel := filepath.Join(libModulesDir, "6.18.58.1-microsoft-standard-WSL2")
	os.MkdirAll(rel, 0o755)
	os.WriteFile(filepath.Join(rel, "modules.builtin"), []byte("kernel/net/ipv4/udp_tunnel.ko\n"), 0o644)
	os.WriteFile(filepath.Join(rel, "modules.dep"), []byte(
		"kernel/drivers/net/wireguard/wireguard.ko.zst: kernel/net/ipv4/udp_tunnel.ko\n"+
			"kernel/drivers/vhost/vhost_net.ko: kernel/drivers/net/tap.ko kernel/drivers/net/tun.ko\n"), 0o644)
	got := UnavailableKernelModules("veth", "udp_tunnel", "wireguard", "tun", "xfrm_interface")
	// tun appears only as vhost_net's dependency, which does not count.
	if want := []string{"tun", "xfrm_interface"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("unavailable = %v, want %v", got, want)
	}
}
