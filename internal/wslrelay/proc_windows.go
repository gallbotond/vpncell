package wslrelay

import (
	"fmt"
	"io"
	"os/exec"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// configure keeps wsl.exe from opening a console window: Firefox starts the
// relay without one, and a child would get a new one.
func configure(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
}

// adopt puts wsl.exe in a job object that kills its processes when the
// job's last handle closes, which happens when the relay ends for any
// reason, including TerminateProcess from Firefox. So no wsl.exe (and no
// host in the distro, which sees its standard input close) outlives the
// relay. It is best effort; the job is nested in Firefox's own job.
func adopt(cmd *exec.Cmd, log io.Writer) {
	fail := func(what string, err error) { fmt.Fprintf(log, "vpncell-native-wsl: %s: %v\n", what, err) }
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		fail("create job", err)
		return
	}
	var info windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil {
		fail("set job limits", err)
		windows.CloseHandle(job)
		return
	}
	h, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(cmd.Process.Pid))
	if err != nil {
		fail("open wsl.exe", err)
		windows.CloseHandle(job)
		return
	}
	defer windows.CloseHandle(h)
	if err := windows.AssignProcessToJobObject(job, h); err != nil {
		fail("assign wsl.exe to the job", err)
		windows.CloseHandle(job)
		return
	}
	// The job handle stays open until the relay process ends.
}
