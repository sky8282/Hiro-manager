//go:build !windows

package main

import (
	"io"
	"os/exec"
	"syscall"

	"github.com/creack/pty"
)

func startProcessIO(cmd *exec.Cmd) (io.ReadWriteCloser, error) {
	return pty.Start(cmd)
}

func terminateProcessTree(pid int) {
	if pid <= 0 {
		return
	}
	if err := syscall.Kill(-pid, syscall.SIGTERM); err != nil {
		_ = syscall.Kill(pid, syscall.SIGTERM)
	}
}

func forceKillProcessTree(pid int) {
	if pid <= 0 {
		return
	}
	if err := syscall.Kill(-pid, syscall.SIGKILL); err != nil {
		_ = syscall.Kill(pid, syscall.SIGKILL)
	}
}