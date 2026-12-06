package ocauth

import (
	"os/exec"
	"syscall"
)

// dieWithParent: openconnect gets SIGTERM when the CLI dies (even by
// SIGKILL), so that an abandoned login does not hold its callback port.
func dieWithParent(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGTERM}
}
