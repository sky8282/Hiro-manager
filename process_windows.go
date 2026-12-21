//go:build windows

package main

import (
	"io"
	"os"
	"os/exec"
	"strconv"
	"sync"
)

type pipeReadWriteCloser struct {
	stdin io.WriteCloser
	pr    *io.PipeReader
	pw    *io.PipeWriter
	once  sync.Once
}

func (p *pipeReadWriteCloser) Read(b []byte) (int, error) {
	return p.pr.Read(b)
}

func (p *pipeReadWriteCloser) Write(b []byte) (int, error) {
	return p.stdin.Write(b)
}

func (p *pipeReadWriteCloser) Close() error {
	p.once.Do(func() {
		_ = p.stdin.Close()
		_ = p.pr.Close()
		_ = p.pw.Close()
	})
	return nil
}

func startProcessIO(cmd *exec.Cmd) (io.ReadWriteCloser, error) {
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	pr, pw := io.Pipe()
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(pw, stdout)
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(pw, stderr)
	}()
	go func() {
		wg.Wait()
		_ = pw.Close()
	}()
	return &pipeReadWriteCloser{stdin: stdin, pr: pr, pw: pw}, nil
}

func terminateProcessTree(pid int) {
	forceKillProcessTree(pid)
}

func forceKillProcessTree(pid int) {
	if pid <= 0 {
		return
	}
	if err := exec.Command("taskkill", "/T", "/F", "/PID", strconv.Itoa(pid)).Run(); err != nil {
		if proc, findErr := os.FindProcess(pid); findErr == nil {
			_ = proc.Kill()
		}
	}
}