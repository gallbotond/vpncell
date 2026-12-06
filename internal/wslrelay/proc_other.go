//go:build !windows

package wslrelay

import (
	"io"
	"os/exec"
)

func configure(cmd *exec.Cmd)            {}
func adopt(cmd *exec.Cmd, log io.Writer) {}
