package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"eth-adam/services/pkg/crypto"
)

const testJobID = "job_0123456789"

func writeTree(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for name, content := range files {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// newTestAnalyzer returns an analyzer over a snapshot holding files, and the matching request.
func newTestAnalyzer(t *testing.T, files map[string]string) (*analyzer, ed25519.PublicKey, snapshotRequest) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	a := &analyzer{
		snapshotRoot: t.TempDir(), workRoot: t.TempDir(), rulesDir: "/opt/semgrep-rules", banditINI: "/opt/bandit.ini",
		limits: defaultLimits, timeout: time.Minute, tolerance: queueTolerance, bashRules: true, key: key, engineVersion: "semgrep-1.0.0+bandit-1.0.0",
		rulesetHash: strings.Repeat("a", 64), slot: make(chan struct{}, 1),
	}
	snapshot := filepath.Join(a.snapshotRoot, testJobID)
	if err := os.Mkdir(snapshot, 0o700); err != nil {
		t.Fatal(err)
	}
	writeTree(t, snapshot, files)
	digest, err := crypto.ComputeSourceDigest(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	return a, pub, snapshotRequest{
		JobID: testJobID, SnapshotPath: snapshot,
		CommitSHA: strings.Repeat("1", 40), SourceDigestSHA256: digest,
	}
}
