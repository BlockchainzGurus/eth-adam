//go:build integration

package main

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"time"

	"eth-adam/services/pkg/schema"
)

// TestRealGitHub uses the real GitHub API (about 6 requests, no token) and a fake oracle. The expected digest was
// computed by scripts/compute-source-digest.sh on a clone (see NOTES-track3.md).
func TestRealGitHub(t *testing.T) {
	const (
		sha        = "672971d66a2ef9f85151e53283113f33d642dabd"
		wantDigest = "9363eabfe763a6572108e6f15b6dd37fcf10b66da71655183f6cdca614a19e0b"
		// Head of a pull request that was never merged: it exists only in a fork.
		forkSHA = "fb1004e411ddd4ea4bc84f5d8fef9e373d3afbad"
	)
	ctx := context.Background()
	e := newEnv(t, sampleFiles)
	if root := os.Getenv("SNAPSHOT_ROOT"); root != "" {
		e.v.snapshotRoot = root
	}
	e.v.github = newGitHubClient()

	repo, commit, err := e.v.lookup(ctx, "PALLETS", "ItsDangerous", sha, secret{})
	if err != nil || repo.canonicalURL != "https://github.com/pallets/itsdangerous" || commit.sha != sha || commit.message == "" {
		t.Fatalf("lookup: %+v %+v %v", repo, commit, err)
	}
	if err := e.v.github.checkOnDefaultBranch(ctx, repo, forkSHA, secret{}); !errors.Is(err, errNotOnDefault) {
		t.Errorf("fork commit: %v", err)
	}

	e.v.pipeline = func(_ context.Context, s snapshotJob) error {
		// SNAPSHOT_HOLD keeps the snapshot for a while, to read it from another container.
		if hold, err := time.ParseDuration(os.Getenv("SNAPSHOT_HOLD")); err == nil {
			defer time.Sleep(hold)
		}
		return filepath.WalkDir(s.snapshotPath, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			info, err := d.Info()
			if want := map[bool]fs.FileMode{true: 0o755, false: 0o644}[d.IsDir()]; err == nil && info.Mode().Perm() != want {
				t.Errorf("%s: mode %v", p, info.Mode())
			}
			return err
		})
	}
	job := schema.AnalysisJob{JobID: testJob, Owner: repo.owner, Repo: repo.name, CommitSHA: sha}
	if err := e.v.process(ctx, job, secret{}, "", time.Now()); err != nil {
		t.Fatal(err)
	}
	if got, _ := e.oracle.snapshot(); got.SourceDigestSHA256 != wantDigest {
		t.Errorf("sourceDigest %s, want %s", got.SourceDigestSHA256, wantDigest)
	}
}
