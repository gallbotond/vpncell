package wslrelay

import (
	"bufio"
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// childrenOf lists the processes whose parent process id is ppid. Windows
// does not re-parent orphans, so this also finds children of a process that
// has ended.
func childrenOf(t *testing.T, ppid uint32) []uint32 {
	t.Helper()
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(snap)
	var pe windows.ProcessEntry32
	pe.Size = uint32(unsafe.Sizeof(pe))
	var out []uint32
	for err := windows.Process32First(snap, &pe); err == nil; err = windows.Process32Next(snap, &pe) {
		if pe.ParentProcessID == ppid {
			out = append(out, pe.ProcessID)
		}
	}
	return out
}

func running(pid uint32) bool {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return false // gone
	}
	defer windows.CloseHandle(h)
	var code uint32
	if err := windows.GetExitCodeProcess(h, &code); err != nil {
		return false
	}
	return code == 259 // STILL_ACTIVE
}

// W5 (#115): when Firefox kills the relay hard (TerminateProcess), no wsl.exe
// is left behind, and with the real wsl.exe the host in the distro ends too
// (it sees its standard input close). The relay's own job object does this
// whether or not Firefox put the relay in a job.
func TestKilledRelayLeavesNoWSL(t *testing.T) {
	eachMode(t, func(t *testing.T, m mode) {
		o := m.opts(t, "ready-hang")
		ob, _ := json.Marshal(o)
		cmd := exec.Command(os.Args[0])
		cmd.Env = append(os.Environ(), "VPNCELL_WSLRELAY_CHILD="+string(ob))
		in, _ := cmd.StdinPipe()
		out, _ := cmd.StdoutPipe()
		cmd.Stderr = os.Stderr
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		defer cmd.Process.Kill()
		defer in.Close()

		ready := make(chan bool, 1)
		go func() {
			sc := bufio.NewScanner(out)
			for sc.Scan() {
				if strings.TrimSpace(sc.Text()) == "ready" {
					ready <- true
					return
				}
			}
			ready <- false
		}()
		select {
		case ok := <-ready:
			if !ok {
				t.Fatal("the host never said ready")
			}
		case <-time.After(60 * time.Second):
			t.Fatal("the host did not start in time")
		}

		pid := uint32(cmd.Process.Pid)
		kids := childrenOf(t, pid)
		if len(kids) == 0 {
			t.Fatalf("the relay (pid %d) has no child process", pid)
		}
		t.Logf("relay pid %d, children %v", pid, kids)
		if err := cmd.Process.Kill(); err != nil { // TerminateProcess
			t.Fatal(err)
		}
		cmd.Wait()

		deadline := time.Now().Add(20 * time.Second)
		for {
			var alive []uint32
			for _, k := range kids {
				if running(k) {
					alive = append(alive, k)
				}
			}
			if len(alive) == 0 {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("processes %v outlived the relay", alive)
			}
			time.Sleep(200 * time.Millisecond)
		}

		if m.name != "wsl" {
			return
		}
		// The host in the distro must end too.
		check := exec.Command("wsl.exe", "-d", o.Distro, "--exec", "/bin/sh", "-c", "pgrep -f '[s]leep "+killMarker+"' || echo none")
		for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(time.Second) {
			b, err := check.CombinedOutput()
			if err == nil && strings.TrimSpace(string(b)) == "none" {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("the host (sleep %s) is still running in the distro: %q %v", killMarker, b, err)
			}
			check = exec.Command("wsl.exe", "-d", o.Distro, "--exec", "/bin/sh", "-c", "pgrep -f '[s]leep "+killMarker+"' || echo none")
		}
	})
}
