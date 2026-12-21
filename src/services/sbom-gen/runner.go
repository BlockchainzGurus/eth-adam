package main

// TODO(track3): copia di analyzers/sast/runner.go, da unificare in pkg/ se il gruppo lo approva.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"syscall"
	"time"
)

const (
	maxStdoutBytes = 32 << 20
	maxStderrBytes = 4 << 10
)

// commandRunner runs a tool in dir and returns its stdout and exit code. It is replaced in tests.
type commandRunner func(ctx context.Context, dir, name string, args ...string) ([]byte, int, error)

// capped is a buffer that refuses to grow past limit.
type capped struct {
	buf      bytes.Buffer
	limit    int
	overflow bool
}

// Write never fails, so that the child is not blocked on a full pipe: the overflow is reported afterwards.
func (c *capped) Write(p []byte) (int, error) {
	room := c.limit - c.buf.Len()
	if len(p) > room {
		c.overflow = true
		_, _ = c.buf.Write(p[:room])
		return len(p), nil
	}
	_, _ = c.buf.Write(p)
	return len(p), nil
}

// execRunner runs a tool without a shell, with a minimal environment (no service secrets paths, no
// SYFT_* or TRIVY_* override) and kills its whole process group on timeout.
func execRunner(ctx context.Context, dir, name string, args ...string) ([]byte, int, error) {
	stdout := &capped{limit: maxStdoutBytes}
	stderr := &capped{limit: maxStderrBytes}
	// #nosec G204 -- name and args are constants of this service, never request data
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir = dir
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=/tmp", "SYFT_CACHE_DIR=/tmp/syft-cache"}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = 5 * time.Second

	err := cmd.Run()
	var exit *exec.ExitError
	switch {
	case ctx.Err() != nil:
		return nil, -1, fmt.Errorf("%s: %w", name, ctx.Err())
	case stdout.overflow:
		return nil, -1, fmt.Errorf("%s: output exceeds %d bytes", name, maxStdoutBytes)
	case errors.As(err, &exit):
		return stdout.buf.Bytes(), exit.ExitCode(), nil
	case err != nil:
		return nil, -1, fmt.Errorf("%s: %w (stderr: %q)", name, err, stderr.buf.String())
	}
	return stdout.buf.Bytes(), 0, nil
}
