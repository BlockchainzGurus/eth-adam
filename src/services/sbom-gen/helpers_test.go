package main

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"eth-adam/services/pkg/crypto"
)

const testCommit = "0123456789012345678901234567890123456789"

// testKey is a throwaway key.
var testKey = ed25519.NewKeyFromSeed([]byte(strings.Repeat("k", ed25519.SeedSize)))

// writeTestKey writes testKey as the PEM file that SIGNING_KEY_PATH names.
func writeTestKey(t *testing.T) string {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(testKey)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "sbom.key")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

var testNow = time.Date(2026, 12, 21, 20, 0, 0, 0, time.UTC)

func writeFiles(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for name, content := range files {
		path := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func readTool(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "tools", name+".json"))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// toolResult is what a fake tool prints.
type toolResult struct {
	out  []byte
	code int
	err  error
}

// fakeRunner answers for syft and trivy and records the calls.
type fakeRunner struct {
	mu      sync.Mutex
	results map[string]toolResult
	calls   [][]string
}

func (f *fakeRunner) run(_ context.Context, dir, tool string, args ...string) ([]byte, int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, append([]string{tool, dir}, args...))
	if len(args) > 0 && args[0] == "--version" {
		return []byte(map[string]string{"syft": "syft 1.58.0", "trivy": "Version: 0.77.0"}[tool]), 0, nil
	}
	r := f.results[tool]
	return r.out, r.code, r.err
}

func newFake(t *testing.T, fixture string) *fakeRunner {
	t.Helper()
	return &fakeRunner{results: map[string]toolResult{
		"syft":  {out: readTool(t, "syft-"+fixture)},
		"trivy": {out: readTool(t, "trivy-"+fixture)},
	}}
}

// newTestService builds a service without the files of the image.
func newTestService(t *testing.T, run commandRunner) *service {
	t.Helper()
	return &service{
		key:          testKey,
		snapshotRoot: t.TempDir(), workRoot: t.TempDir(), syftConfig: "/opt/sbom/syft.yaml",
		trivyConfig: "/opt/sbom/trivy.yaml", trivyIgnore: "/opt/sbom/trivyignore", trivyCache: "/var/cache/trivy",
		vendored: vendoredIndex{}, limits: defaultLimits, timeout: requestTimeout, minAnalysis: minAnalysisTime,
		tolerance: queueTolerance, run: run, now: func() time.Time { return testNow },
		dbUpdatedAt: testNow.Add(-3 * time.Hour), dbMaxAge: defaultDBMaxAge,
		engineVersion: "syft-1.58.0+trivy-0.77.0+db-20261221", rulesetHash: strings.Repeat("ab", 32),
		slot: make(chan struct{}, 1),
	}
}

// snapshot writes files under snapshotRoot/<jobID> and returns the request for them.
func snapshot(t *testing.T, s *service, files map[string]string) snapshotRequest {
	t.Helper()
	dir := filepath.Join(s.snapshotRoot, "job-12345678")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	writeFiles(t, dir, files)
	digest, err := crypto.ComputeSourceDigest(dir)
	if err != nil {
		t.Fatal(err)
	}
	return snapshotRequest{JobID: "job-12345678", SnapshotPath: dir, CommitSHA: testCommit, SourceDigestSHA256: digest}
}

func fixtureFiles(t *testing.T, name string) map[string]string {
	t.Helper()
	files := map[string]string{}
	root := filepath.Join("testdata", name)
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := os.ReadFile(path)
		rel, _ := filepath.Rel(root, path)
		files[filepath.ToSlash(rel)] = string(data)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return files
}
