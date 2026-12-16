package session

// WSL2 sessions (DESIGN.md §17.4 item 1): Windows programs and vsock.

import (
	"fmt"
	"runtime"
	"strings"
	"unsafe"

	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"
)

// envWSLInterop names the interop socket for WSL's /init. Sessions do
// not get it (the socket is hidden too).
const envWSLInterop = "WSL_INTEROP"

// Audit architectures (linux/audit.h) and syscall numbers of socket(2).
const (
	auditArchX86_64  = 0xc000003e
	auditArchI386    = 0x40000003
	auditArchAarch64 = 0xc00000b7
	auditArchARM     = 0x40000028
	x32SyscallBit    = 0x40000000

	seccompRetAllow = 0x7fff0000
	seccompRetErrno = 0x00050000

	// struct seccomp_data offsets: nr, arch, instruction_pointer, args[6].
	// args[0] (the address family) is read as its low 32 bits; x86-64 and
	// arm64 are little-endian, as are their compat modes.
	offNr   = 0
	offArch = 4
	offArg0 = 16
	afVsock = unix.AF_VSOCK
)

// vsockSocketNrs: socket(2) for each architecture a session may run code
// for. i386's socketcall(2) passes the family through memory, which a
// filter cannot read; current glibc calls socket(2) directly.
var vsockSocketNrs = []struct {
	arch uint32
	nrs  []uint32
}{
	{auditArchX86_64, []uint32{41, 41 | x32SyscallBit}},
	{auditArchI386, []uint32{359}},
	{auditArchAarch64, []uint32{198}},
	{auditArchARM, []uint32{281}},
}

// vsockFilter returns a seccomp program that fails socket(AF_VSOCK, …)
// with EPERM and allows everything else. Network namespaces do not
// isolate vsock, and on WSL vsock reaches Windows (hvsockets): defence in
// depth next to MaskWSLInterop.
func vsockFilter() []bpf.Instruction {
	// Layout: [arch dispatch] [allow] [one block per arch] [check] [allow] [deny].
	type ref struct {
		at     int
		target string
		onTrue bool
	}
	var prog []bpf.Instruction
	var refs []ref
	labels := map[string]int{}
	jeq := func(val uint32, target string) {
		refs = append(refs, ref{len(prog), target, true})
		prog = append(prog, bpf.JumpIf{Cond: bpf.JumpEqual, Val: val})
	}
	prog = append(prog, bpf.LoadAbsolute{Off: offArch, Size: 4})
	for i, a := range vsockSocketNrs {
		jeq(a.arch, fmt.Sprintf("arch%d", i))
	}
	prog = append(prog, bpf.RetConstant{Val: seccompRetAllow})
	for i, a := range vsockSocketNrs {
		labels[fmt.Sprintf("arch%d", i)] = len(prog)
		prog = append(prog, bpf.LoadAbsolute{Off: offNr, Size: 4})
		for _, nr := range a.nrs {
			jeq(nr, "check")
		}
		prog = append(prog, bpf.RetConstant{Val: seccompRetAllow})
	}
	labels["check"] = len(prog)
	prog = append(prog, bpf.LoadAbsolute{Off: offArg0, Size: 4})
	jeq(afVsock, "deny")
	prog = append(prog, bpf.RetConstant{Val: seccompRetAllow})
	labels["deny"] = len(prog)
	prog = append(prog, bpf.RetConstant{Val: seccompRetErrno | uint32(unix.EPERM)})
	for _, r := range refs {
		skip := labels[r.target] - r.at - 1
		if skip < 0 || skip > 255 {
			panic("vsock filter: jump out of range")
		}
		j := prog[r.at].(bpf.JumpIf)
		j.SkipTrue = uint8(skip)
		prog[r.at] = j
	}
	return prog
}

// installVsockFilter applies vsockFilter to every thread of this process
// (TSYNC). no_new_privs must already be set (the helper sets it before
// starting session-exec, and children inherit it).
func installVsockFilter() error {
	raw, err := bpf.Assemble(vsockFilter())
	if err != nil {
		return err
	}
	f := make([]unix.SockFilter, len(raw))
	for i, r := range raw {
		f[i] = unix.SockFilter{Code: r.Op, Jt: r.Jt, Jf: r.Jf, K: r.K}
	}
	prog := unix.SockFprog{Len: uint16(len(f)), Filter: &f[0]}
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("no_new_privs: %w", err)
	}
	_, _, errno := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER,
		unix.SECCOMP_FILTER_FLAG_TSYNC, uintptr(unsafe.Pointer(&prog)))
	runtime.KeepAlive(f)
	if errno != 0 {
		return fmt.Errorf("seccomp: %w", errno)
	}
	return nil
}

// withoutWSLInterop drops WSL_INTEROP from an environment.
func withoutWSLInterop(env []string) []string {
	out := env[:0:0]
	for _, kv := range env {
		if !strings.HasPrefix(kv, envWSLInterop+"=") {
			out = append(out, kv)
		}
	}
	return out
}
