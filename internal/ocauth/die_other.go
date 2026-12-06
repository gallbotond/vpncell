//go:build !linux

package ocauth

import "os/exec"

func dieWithParent(cmd *exec.Cmd) {}
