package main

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"eth-adam/services/pkg/crypto"
)

var (
	// errBadSnapshot marks a snapshot that the request must not have asked to analyse (answered with 400).
	errBadSnapshot = errors.New("snapshot rejected")
	// errSandbox marks a failure of the infrastructure before any code of the repository ran (answered with 502).
	errSandbox = errors.New("sandbox unavailable")
)

const (
	statusIdle     = "idle"
	statusRunning  = "running"
	statusDraining = "draining"

	// resetTimeout covers the restart of the container after the previous job (minimum uptime of 10.5 s included).
	resetTimeout  = 20 * time.Second
	uploadTimeout = 15 * time.Second
	startTimeout  = 50 * time.Second // dast-target gives the application 45 s
	stopTimeout   = 5 * time.Second
	pollInterval  = 250 * time.Millisecond

	maxControlAnswer = 1 << 20
)

// limits bounds a snapshot, with the values of the other analyzers.
type limits struct {
	maxBytes   int64
	maxFiles   int
	maxDepth   int
	maxPathLen int
}

var defaultLimits = limits{maxBytes: 500 << 20, maxFiles: 100000, maxDepth: 64, maxPathLen: 1024}

// targetInfo describes the started application, as reported by dast-target.
type targetInfo struct {
	Entrypoint string   `json:"entrypoint"`
	Framework  string   `json:"framework"`
	Routes     []string `json:"routes"`
	Warnings   []string `json:"warnings"`
	Runtime    []string `json:"runtime"`
}

type sandboxStatus struct {
	Status        string      `json:"status"`
	BootID        string      `json:"bootId"`
	JobID         string      `json:"jobId"`
	ConnectErrors int         `json:"connectErrors"`
	Target        *targetInfo `json:"target"`
}

// notStartable is a failure caused by the repository: it becomes a signed ERROR with this reason.
type notStartable struct{ reason string }

func (e *notStartable) Error() string { return e.reason }

// targetClient drives dast-target. It is used by one job at a time.
type targetClient struct {
	base *url.URL
	http *http.Client
	used map[string]bool // boot IDs of the containers that already ran a job
	wait time.Duration
}

func newTargetClient(base *url.URL) *targetClient {
	return &targetClient{
		base: base, used: map[string]bool{}, wait: resetTimeout,
		// The container restarts after every job: a kept connection would be a dead one.
		http: &http.Client{Transport: &http.Transport{DisableKeepAlives: true}},
	}
}

func (c *targetClient) call(ctx context.Context, method, path string, body io.Reader, out any) (int, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.base.String()+path, body)
	if err != nil {
		return 0, err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxControlAnswer))
	if err != nil {
		return 0, err
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return 0, fmt.Errorf("answer %d of dast-target: %w", resp.StatusCode, err)
	}
	return resp.StatusCode, nil
}

func (c *targetClient) status(ctx context.Context) (sandboxStatus, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	var st sandboxStatus
	code, err := c.call(ctx, http.MethodGet, "/v1/sandbox/status", nil, &st)
	if err == nil && code != http.StatusOK {
		err = fmt.Errorf("status answered %d", code)
	}
	return st, err
}

// waitFresh waits for a container that never ran a job and returns its boot ID. The caller holds the only slot, so
// that a job still in the sandbox was abandoned (this service restarted, or its stop was lost): it is ended.
func (c *targetClient) waitFresh(ctx context.Context) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, c.wait)
	defer cancel()
	for {
		st, err := c.status(ctx)
		if err == nil && st.Status == statusIdle && st.BootID != "" && !c.used[st.BootID] {
			return st.BootID, nil
		}
		if err == nil && st.Status != statusIdle && st.Status != statusDraining && jobIDRe.MatchString(st.JobID) {
			if stopErr := c.stop(ctx, st.JobID); stopErr != nil {
				log.Printf("[%s] abandoned job %s: %v", serviceName, st.JobID, stopErr) // #nosec G706 -- matches jobIDRe
			}
		}
		select {
		case <-ctx.Done():
			return "", fmt.Errorf("%w: no fresh container (last status %q, error %v)", errSandbox, st.Status, err)
		case <-time.After(pollInterval):
		}
	}
}

// upload sends the snapshot, whose digest dast-target verifies again on what it wrote.
func (c *targetClient) upload(ctx context.Context, req analysisRequest, bootID string, lim limits) error {
	ctx, cancel := context.WithTimeout(ctx, uploadTimeout)
	defer cancel()
	c.used[bootID] = true
	r, w := io.Pipe()
	go func() { w.CloseWithError(writeTar(w, req.SnapshotPath, lim)) }()
	defer func() { _ = r.Close() }()
	var st sandboxStatus
	path := "/v1/sandbox/" + req.JobID + "/snapshot?sourceDigestSha256=" + req.SourceDigestSHA256
	code, err := c.call(ctx, http.MethodPut, path, r, &st)
	switch {
	case err != nil:
		return fmt.Errorf("%w: upload: %v", errSandbox, err)
	case code != http.StatusOK || st.BootID != bootID:
		return fmt.Errorf("%w: upload answered %d", errSandbox, code)
	}
	return nil
}

// start runs the application. From this call on, failures are attributed to the repository.
func (c *targetClient) start(ctx context.Context, req analysisRequest, bootID, nonce string) (*targetInfo, error) {
	ctx, cancel := context.WithTimeout(ctx, startTimeout)
	defer cancel()
	body, err := json.Marshal(map[string]string{
		"jobId": req.JobID, "sourceDigestSha256": req.SourceDigestSHA256, "nonce": nonce, "entrypoint": req.DASTEntrypoint,
	})
	if err != nil {
		return nil, err
	}
	var answer struct {
		sandboxStatus
		Reason string `json:"reason"`
	}
	code, err := c.call(ctx, http.MethodPost, "/v1/sandbox/start", bytes.NewReader(body), &answer)
	switch {
	case err != nil:
		return nil, &notStartable{"La sandbox è caduta durante l'avvio dell'applicazione."}
	case code == http.StatusUnprocessableEntity:
		return nil, &notStartable{cleanText(answer.Reason, maxTextRunes)}
	case code != http.StatusOK || answer.BootID != bootID || answer.Target == nil:
		return nil, fmt.Errorf("%w: start answered %d", errSandbox, code)
	}
	return answer.Target, nil
}

// stop ends the container, also when the job was cancelled. A failure is recovered by waitFresh or by the watchdog.
func (c *targetClient) stop(ctx context.Context, jobID string) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), stopTimeout)
	defer cancel()
	var st sandboxStatus
	code, err := c.call(ctx, http.MethodPost, "/v1/sandbox/stop", bytes.NewReader([]byte(`{"jobId":"`+jobID+`"}`)), &st)
	if err == nil && code != http.StatusOK {
		err = fmt.Errorf("stop answered %d", code)
	}
	return err
}

// verifySnapshot checks the sourceDigest of the shared snapshot (AC-INT-CODE-02).
func verifySnapshot(dir, wantDigest string) error {
	info, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("stat snapshot: %w", err)
	}
	if !info.IsDir() {
		return fmt.Errorf("%w: not a directory", errBadSnapshot)
	}
	digest, err := crypto.ComputeSourceDigest(dir)
	if err != nil {
		return fmt.Errorf("%w: %v", errBadSnapshot, err)
	}
	if digest != wantDigest {
		return fmt.Errorf("%w: sourceDigest mismatch", errBadSnapshot)
	}
	return nil
}

// checkLimits refuses a snapshot that dast-target would refuse.
func checkLimits(dir string, lim limits) error {
	return walkFiles(dir, func(_, rel string, info fs.FileInfo) error {
		if len(rel) > lim.maxPathLen || strings.Count(rel, "/") > lim.maxDepth {
			return fmt.Errorf("%w: path too long", errBadSnapshot)
		}
		lim.maxBytes -= info.Size()
		if lim.maxFiles--; lim.maxFiles < 0 || lim.maxBytes < 0 {
			return fmt.Errorf("%w: too large", errBadSnapshot)
		}
		return nil
	})
}

// walkFiles visits the files covered by the sourceDigest: everything but the root .git.
func walkFiles(root string, visit func(path, rel string, info fs.FileInfo) error) error {
	return filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		switch {
		case rel == ".git" && d.IsDir():
			return filepath.SkipDir
		case rel == ".git" || d.IsDir():
			return nil
		case !d.Type().IsRegular():
			return fmt.Errorf("%w: %q is not a regular file", errBadSnapshot, rel)
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		return visit(path, filepath.ToSlash(rel), info)
	})
}

func writeTar(w io.Writer, root string, lim limits) error {
	if err := checkLimits(root, lim); err != nil {
		return err
	}
	tw := tar.NewWriter(w)
	err := walkFiles(root, func(path, rel string, info fs.FileInfo) error {
		// #nosec G304 -- path comes from walking the validated snapshot; O_NOFOLLOW rejects symlinks
		f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
		if err != nil {
			return err
		}
		defer func() { _ = f.Close() }()
		if err := tw.WriteHeader(&tar.Header{Name: rel, Typeflag: tar.TypeReg, Mode: 0o600, Size: info.Size()}); err != nil {
			return err
		}
		_, err = io.CopyN(tw, f, info.Size())
		return err
	})
	if err != nil {
		return err
	}
	return tw.Close()
}
