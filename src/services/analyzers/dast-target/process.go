package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

const (
	maxHelperOutput = 256 << 10
	maxRoutes       = 100
	maxRouteLen     = 200
	maxReasonRunes  = 200
	pollInterval    = 200 * time.Millisecond
)

// pythonCommands are the helpers of the image; -I ignores the environment and the current directory, -B writes no .pyc.
type pythonCommands struct {
	checkDeps []string // + <source directory>
	launch    []string // + <source directory> <file> <object> <host:port>
}

var defaultPython = pythonCommands{
	checkDeps: []string{"/usr/local/bin/python3", "-I", "-B", "/opt/dast/check_deps.py"},
	launch:    []string{"/usr/local/bin/python3", "-I", "-B", "/opt/dast/launch.py"},
}

// appProcess is the running application.
type appProcess struct {
	cmd  *exec.Cmd
	done chan struct{}
}

func (p *appProcess) ended() bool {
	select {
	case <-p.done:
		return true
	default:
		return false
	}
}

func (p *appProcess) kill() { _ = syscall.Kill(-p.cmd.Process.Pid, syscall.SIGKILL) }

func (s *sandbox) sourceDir() string { return filepath.Join(s.workRoot, "src") }

// command runs a helper in the sources with an environment that carries nothing of this service.
func (s *sandbox) command(ctx context.Context, base []string, args ...string) (*exec.Cmd, error) {
	home, tmp := filepath.Join(s.workRoot, "home"), filepath.Join(s.workRoot, "tmp")
	for _, dir := range []string{home, tmp} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, err
		}
	}
	argv := append(append([]string{}, base...), args...)
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...) // #nosec G204 -- fixed helpers, no shell, validated arguments
	cmd.Dir = s.sourceDir()
	cmd.Env = []string{"PATH=/usr/local/bin:/usr/bin:/bin", "HOME=" + home, "TMPDIR=" + tmp, "LANG=C.UTF-8"}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.WaitDelay = time.Second
	return cmd, nil
}

// dependencyReport is the output of check_deps.py, which reads the manifests and runs no code of the repository.
type dependencyReport struct {
	Missing  []string `json:"missing"`
	Invalid  []string `json:"invalid"`
	Warnings []string `json:"warnings"`
	Runtime  []string `json:"runtime"`
}

func (s *sandbox) checkDependencies(ctx context.Context) (dependencyReport, error) {
	var report dependencyReport
	cmd, err := s.command(ctx, s.python.checkDeps, s.sourceDir())
	if err != nil {
		return report, err
	}
	out := &tail{limit: maxHelperOutput}
	cmd.Stdout = out
	if err := cmd.Run(); err != nil {
		return report, fmt.Errorf("check_deps: %w", err)
	}
	if err := json.Unmarshal(out.buf, &report); err != nil {
		return report, fmt.Errorf("check_deps output: %w", err)
	}
	switch {
	case len(report.Invalid) > 0:
		return report, notStartable("Dipendenze non leggibili o non supportate: " + brief(report.Invalid))
	case len(report.Missing) > 0:
		return report, notStartable("Dipendenze non presenti nella sandbox (nessun accesso alla rete): " + brief(report.Missing))
	}
	return report, nil
}

// launchReport is the line launch.py writes on descriptor 3 after importing the application.
type launchReport struct {
	Framework string   `json:"framework"`
	Routes    []string `json:"routes"`
	Error     string   `json:"error"`
}

// startApp discovers and starts the application and waits until it answers.
func (s *sandbox) startApp(ctx context.Context, req startRequest) (*targetInfo, error) {
	entry, err := discover(s.sourceDir(), req.Entrypoint)
	if err != nil {
		return nil, err
	}
	deps, err := s.checkDependencies(ctx)
	if err != nil {
		return nil, err
	}
	app, report, err := s.launch(ctx, entry)
	if err != nil {
		return nil, err
	}
	if err := s.waitReady(ctx, app); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.status != statusStarting {
		return nil, errSandboxState
	}
	s.nonce, s.status = req.Nonce, statusRunning
	return &targetInfo{
		Entrypoint: entry.String(), Framework: clean(report.Framework), Routes: cleanRoutes(report.Routes),
		Warnings: append([]string{}, deps.Warnings...), Runtime: append([]string{}, deps.Runtime...),
	}, nil
}

// launch starts the application, which outlives ctx, and reads its launch report.
func (s *sandbox) launch(ctx context.Context, entry entrypoint) (*appProcess, launchReport, error) {
	var report launchReport
	cmd, err := s.command(context.Background(), s.python.launch, s.sourceDir(), entry.file, entry.object, s.appAddr)
	if err != nil {
		return nil, report, err
	}
	r, w, err := os.Pipe()
	if err != nil {
		return nil, report, err
	}
	defer func() { _ = r.Close() }()
	cmd.ExtraFiles = []*os.File{w}
	err = cmd.Start()
	_ = w.Close()
	if err != nil {
		return nil, report, err
	}
	app := &appProcess{cmd: cmd, done: make(chan struct{})}
	go func() {
		_ = cmd.Wait()
		close(app.done)
	}()
	s.mu.Lock()
	s.app = app
	s.mu.Unlock()

	if deadline, ok := ctx.Deadline(); ok {
		_ = r.SetReadDeadline(deadline)
	}
	line, err := bufio.NewReader(io.LimitReader(r, maxHelperOutput)).ReadBytes('\n')
	switch {
	case errors.Is(err, os.ErrDeadlineExceeded):
		return nil, report, notStartable("L'applicazione non ha completato l'avvio nel tempo previsto.")
	case err != nil || json.Unmarshal(line, &report) != nil:
		return nil, report, notStartable("L'applicazione è terminata durante l'avvio.")
	case report.Error != "":
		return nil, report, notStartable("Avvio non riuscito: " + clean(report.Error))
	}
	return app, report, nil
}

// waitReady polls "/" until the application answers with a status below 500.
func (s *sandbox) waitReady(ctx context.Context, app *appProcess) error {
	client := &http.Client{
		Timeout:       5 * time.Second,
		Transport:     &http.Transport{DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	last := 0
	for {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+s.appAddr+"/", nil)
		if err != nil {
			return err
		}
		req.Host = "dast-target:8000"
		if resp, err := client.Do(req); err == nil {
			_ = resp.Body.Close()
			if last = resp.StatusCode; last < http.StatusInternalServerError {
				return nil
			}
		}
		select {
		case <-app.done:
			return notStartable("L'applicazione è terminata durante l'avvio.")
		case <-ctx.Done():
			if last != 0 {
				return notStartable(fmt.Sprintf("L'applicazione risponde %d alla richiesta di /.", last))
			}
			return notStartable("L'applicazione non risponde sulla porta assegnata nel tempo previsto.")
		case <-time.After(pollInterval):
		}
	}
}

// tail keeps the first limit bytes and never blocks the writer.
type tail struct {
	buf   []byte
	limit int
}

func (t *tail) Write(p []byte) (int, error) {
	t.buf = append(t.buf, p[:min(len(p), t.limit-len(t.buf))]...)
	return len(p), nil
}

// clean makes a text of the repository safe for logs, reports and messages.
func clean(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) || r == '\ufffd' || (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) {
			return ' '
		}
		return r
	}, s)
	if r := []rune(s); len(r) > maxReasonRunes {
		return string(r[:maxReasonRunes])
	}
	return s
}

func brief(items []string) string {
	const shown = 5
	text := strings.Join(items[:min(len(items), shown)], ", ")
	if len(items) > shown {
		text += fmt.Sprintf(" e altre %d", len(items)-shown)
	}
	return clean(text) + "."
}

// cleanRoutes keeps plain ASCII paths: they become URLs of the scan plan.
func cleanRoutes(routes []string) []string {
	out := []string{}
	for _, route := range routes {
		ok := len(route) <= maxRouteLen && strings.HasPrefix(route, "/") && !strings.HasPrefix(route, "//") &&
			bytes.IndexFunc([]byte(route), func(r rune) bool { return !strings.ContainsRune(routeChars, r) }) < 0
		if ok && len(out) < maxRoutes {
			out = append(out, route)
		}
	}
	return out
}

const routeChars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789/-_.~"
