package main

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"syscall"
	"time"
)

const maxOutputBytes = 1 << 20

// commandRunner runs a program with exactly env and returns its output and exit code. It is replaced in tests.
type commandRunner func(ctx context.Context, dir string, env []string, name string, args ...string) ([]byte, int, error)

// capped keeps the first limit bytes and never blocks the child.
type capped struct {
	buf   []byte
	limit int
}

func (c *capped) Write(p []byte) (int, error) {
	c.buf = append(c.buf, p[:min(len(p), c.limit-len(c.buf))]...)
	return len(p), nil
}

// execRunner runs without a shell and kills the whole process group when ctx ends.
func execRunner(ctx context.Context, dir string, env []string, name string, args ...string) ([]byte, int, error) {
	out := &capped{limit: maxOutputBytes}
	cmd := exec.CommandContext(ctx, name, args...) // #nosec G204 -- built by zap.go, never from request data
	cmd.Dir, cmd.Env = dir, env
	cmd.Stdout, cmd.Stderr = out, out
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = 2 * time.Second
	err := cmd.Run()
	var exit *exec.ExitError
	switch {
	case ctx.Err() != nil:
		return out.buf, -1, ctx.Err()
	case errors.As(err, &exit):
		return out.buf, exit.ExitCode(), nil
	case err != nil:
		return out.buf, -1, fmt.Errorf("run %s: %w", name, err)
	}
	return out.buf, 0, nil
}
