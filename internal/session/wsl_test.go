package session

import (
	"encoding/binary"
	"fmt"
	"os"
	"os/exec"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"
)

// seccompData builds struct seccomp_data for x/net/bpf's VM. The VM loads
// words big-endian while seccomp loads them in host order, so each 32-bit
// field the filter reads is stored big-endian here.
func seccompData(arch, nr, arg0 uint32) []byte {
	b := make([]byte, 64)
	binary.BigEndian.PutUint32(b[offNr:], nr)
	binary.BigEndian.PutUint32(b[offArch:], arch)
	binary.BigEndian.PutUint32(b[offArg0:], arg0)
	return b
}

func TestVsockFilter(t *testing.T) {
	vm, err := bpf.NewVM(vsockFilter())
	if err != nil {
		t.Fatal(err)
	}
	deny := seccompRetErrno | uint32(unix.EPERM)
	for _, c := range []struct {
		name           string
		arch, nr, arg0 uint32
		want           uint32
	}{
		{"x86_64 socket(AF_VSOCK)", auditArchX86_64, 41, unix.AF_VSOCK, deny},
		{"x32 socket(AF_VSOCK)", auditArchX86_64, 41 | x32SyscallBit, unix.AF_VSOCK, deny},
		{"x86_64 socket(AF_INET)", auditArchX86_64, 41, unix.AF_INET, seccompRetAllow},
		{"x86_64 socket(AF_UNIX)", auditArchX86_64, 41, unix.AF_UNIX, seccompRetAllow},
		{"x86_64 connect, arg 40", auditArchX86_64, 42, unix.AF_VSOCK, seccompRetAllow},
		{"x86_64 read", auditArchX86_64, 0, 40, seccompRetAllow},
		{"i386 socket(AF_VSOCK)", auditArchI386, 359, unix.AF_VSOCK, deny},
		{"i386 nr 41 is not socket", auditArchI386, 41, unix.AF_VSOCK, seccompRetAllow},
		{"arm64 socket(AF_VSOCK)", auditArchAarch64, 198, unix.AF_VSOCK, deny},
		{"arm64 socket(AF_INET6)", auditArchAarch64, 198, unix.AF_INET6, seccompRetAllow},
		{"arm socket(AF_VSOCK)", auditArchARM, 281, unix.AF_VSOCK, deny},
		{"unknown arch", 0x12345678, 41, unix.AF_VSOCK, seccompRetAllow},
	} {
		got, err := vm.Run(seccompData(c.arch, c.nr, c.arg0))
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if uint32(got) != c.want {
			t.Errorf("%s: got %#x, want %#x", c.name, uint32(got), c.want)
		}
	}
	if _, err := bpf.Assemble(vsockFilter()); err != nil {
		t.Fatalf("assemble: %v", err)
	}
}

func TestWithoutWSLInterop(t *testing.T) {
	in := []string{"HOME=/home/u", "WSL_INTEROP=/run/WSL/450_interop", "WSL_DISTRO_NAME=Ubuntu-26.04", "WSL_INTEROPX=keep"}
	got := withoutWSLInterop(in)
	want := []string{"HOME=/home/u", "WSL_DISTRO_NAME=Ubuntu-26.04", "WSL_INTEROPX=keep"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	if in[1] != "WSL_INTEROP=/run/WSL/450_interop" {
		t.Fatal("input changed")
	}
}

// The real kernel accepts the filter and fails socket(AF_VSOCK) with
// EPERM, in a child process (a filter cannot be removed again).
func TestVsockFilterKernel(t *testing.T) {
	if os.Getenv("VPNCELL_VSOCK_FILTER_CHILD") == "1" {
		runtime.LockOSThread()
		if err := installVsockFilter(); err != nil {
			fmt.Println("install:", err)
			os.Exit(2)
		}
		_, err := unix.Socket(unix.AF_VSOCK, unix.SOCK_STREAM, 0)
		fmt.Println("vsock:", err)
		fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM, 0)
		if err == nil {
			unix.Close(fd)
		}
		fmt.Println("unix:", err)
		os.Exit(0)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestVsockFilterKernel$")
	cmd.Env = append(os.Environ(), "VPNCELL_VSOCK_FILTER_CHILD=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("child: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "vsock: operation not permitted") || !strings.Contains(string(out), "unix: <nil>") {
		t.Fatalf("child output:\n%s", out)
	}
}
