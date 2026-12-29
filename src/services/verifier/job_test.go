package main

import (
	"archive/tar"
	"context"
	"errors"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"eth-adam/services/pkg/crypto"
	"eth-adam/services/pkg/schema"
)

func TestConfirmBuildsVerifiedSnapshot(t *testing.T) {
	e := newEnv(t, sampleFiles)
	var got snapshotJob
	var digest string
	e.v.pipeline = func(_ context.Context, s snapshotJob) error {
		got = s
		digest, _ = crypto.ComputeSourceDigest(s.snapshotPath)
		return nil
	}
	rec := e.post("/v1/jobs/"+testJob+"/confirm", confirmBody())
	if rec.Code != 202 || !strings.Contains(rec.Body.String(), `"state":"FETCHING"`) {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	e.v.wg.Wait()
	job, states := e.oracle.snapshot()
	if !slices.Equal(states, []schema.JobState{schema.StateFetching, schema.StateAnalyzing}) {
		t.Errorf("states %v", states)
	}
	if digest == "" || job.SourceDigestSHA256 != digest || got.job.SourceDigestSHA256 != digest {
		t.Errorf("digest: oracle %q, pipeline %q, recomputed %q", job.SourceDigestSHA256, got.job.SourceDigestSHA256, digest)
	}
	if got.snapshotPath != filepath.Join(e.v.snapshotRoot, testJob) || got.dastEntrypoint != "app.py" {
		t.Errorf("pipeline input %+v", got)
	}
	e.assertClean(t)
	assertNoToken(t, e, rec.Body.String())
	for _, r := range e.gh.all() {
		if r.auth != "Bearer "+testToken {
			t.Errorf("missing token on %s", r.uri)
		}
	}
	for _, r := range e.oracle.all() {
		if r.requestID != otherUser {
			t.Errorf("X-Request-ID not propagated on %s %s", r.method, r.uri)
		}
	}
}

func TestDefaultPipelineCertifies(t *testing.T) {
	e := newEnv(t, sampleFiles)
	job := e.confirmAndWait(t)
	if job.State != schema.StateCertified || job.SourceDigestSHA256 == "" {
		t.Errorf("job %+v", job)
	}
	e.assertClean(t)
}

func TestRejectedRepositories(t *testing.T) {
	with := func(name, content string) map[string]string {
		m := maps.Clone(sampleFiles)
		m[name] = content
		return m
	}
	pointer := "version https://git-lfs.github.com/spec/v1\noid sha256:" + strings.Repeat("a", 64) + "\nsize 12345\n"
	treeWith := func(mode, typ string) func(*env) {
		return func(e *env) {
			e.gh.tree = append(e.gh.tree, map[string]any{"path": "secret-name", "mode": mode, "type": typ, "sha": strings.Repeat("b", 40)})
		}
	}
	cases := map[string]struct {
		files      map[string]string
		prepare    func(*env)
		reason     string
		downloaded bool
	}{
		"symlink":        {sampleFiles, treeWith("120000", "blob"), reasonLinks, false},
		"submodule":      {sampleFiles, treeWith("160000", "commit"), reasonLinks, false},
		"lfs":            {with("secret-name", pointer), nil, reasonLFS, true},
		"export-ignore":  {sampleFiles, func(e *env) { e.gh.tree = repoTree(with("secret-name", "hidden")) }, reasonMismatch, true},
		"export-subst":   {sampleFiles, func(e *env) { e.gh.tree = repoTree(with("app.py", "$Format:%H$")) }, reasonMismatch, true},
		"extra file":     {sampleFiles, func(e *env) { e.gh.archive = repoArchive(t, with("secret-name", "x")) }, reasonMismatch, true},
		"truncated":      {sampleFiles, func(e *env) { e.gh.truncated = true }, reasonTooLarge, false},
		"too many files": {sampleFiles, func(e *env) { e.v.limits.maxFiles = 2 }, reasonTooLarge, false},
		"too many bytes": {sampleFiles, func(e *env) { e.v.limits.maxBytes = 10 }, reasonTooLarge, false},
		"other tree": {sampleFiles, func(e *env) {
			e.gh.override["/git/trees/"] = func(w http.ResponseWriter, _ *http.Request) {
				writeJSON(w, 200, map[string]any{"sha": strings.Repeat("c", 40), "tree": e.gh.tree, "truncated": false})
			}
		}, reasonGitHub, false},
		"no truncated flag": {sampleFiles, func(e *env) {
			e.gh.override["/git/trees/"] = func(w http.ResponseWriter, _ *http.Request) {
				writeJSON(w, 200, map[string]any{"sha": testSHA, "tree": e.gh.tree})
			}
		}, reasonGitHub, false},
		"cut download": {sampleFiles, func(e *env) { e.gh.archive = e.gh.archive[:len(e.gh.archive)/2] }, reasonGitHub, true},
		"rate limit":   {sampleFiles, func(e *env) { e.gh.override["/tarball/"] = status(403, "Retry-After", "30") }, reasonRateLimited, false},
		"not found":    {sampleFiles, func(e *env) { e.gh.override["/git/trees/"] = status(404) }, reasonNotAccessible, false},
		"leftover":     {sampleFiles, func(e *env) { _ = os.WriteFile(filepath.Join(e.v.snapshotRoot, testJob), nil, 0o600) }, reasonInternal, false},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, tc.files)
			if tc.prepare != nil {
				tc.prepare(e)
			}
			e.v.pipeline = func(context.Context, snapshotJob) error { t.Error("pipeline reached"); return nil }
			job := e.confirmAndWait(t)
			if job.State != schema.StateRejected || job.RejectionReason != tc.reason || job.SourceDigestSHA256 != "" {
				t.Errorf("got %s %q", job.State, job.RejectionReason)
			}
			if got := len(e.gh.tarballReqs.all()) > 0; got != tc.downloaded {
				t.Errorf("downloaded: %v", got)
			}
			if name != "leftover" {
				e.assertClean(t)
			}
			assertNoToken(t, e, job.RejectionReason)
		})
	}
}

func TestCleanupAfterPipeline(t *testing.T) {
	for name, pipeline := range map[string]func(context.Context, snapshotJob) error{
		"error": func(context.Context, snapshotJob) error { return errors.New("boom /etc/secret") },
		"panic": func(context.Context, snapshotJob) error { panic("boom") },
	} {
		e := newEnv(t, sampleFiles)
		e.v.pipeline = pipeline
		if job := e.confirmAndWait(t); job.State != schema.StateRejected || job.RejectionReason != reasonInternal {
			t.Errorf("%s: %s %q", name, job.State, job.RejectionReason)
		}
		e.assertClean(t)
	}
}

func TestLogCannotBeForged(t *testing.T) {
	e := newEnv(t, sampleFiles)
	forged := "o-r/a\n[verifier] job=job-00000002 forged"
	file := entry{name: forged, typ: tar.TypeReg}
	e.gh.archive = makeTarGz(t, entry{name: "o-r/", typ: tar.TypeDir}, file, file)
	e.confirmAndWait(t)
	if logs := e.logs.String(); strings.Contains(logs, "\n[verifier] job=job-00000002") || !strings.Contains(logs, "forged") {
		t.Errorf("log: %s", logs)
	}
}

func TestFetchTimeoutAndShutdown(t *testing.T) {
	hang := func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() }
	t.Run("timeout", func(t *testing.T) {
		e := newEnv(t, sampleFiles)
		e.gh.override["/tarball/"] = hang
		e.v.fetchTimeout = 200 * time.Millisecond
		if job := e.confirmAndWait(t); job.RejectionReason != reasonGitHub {
			t.Errorf("%s %q", job.State, job.RejectionReason)
		}
		e.assertClean(t)
	})
	t.Run("shutdown", func(t *testing.T) {
		e := newEnv(t, sampleFiles)
		e.gh.override["/tarball/"] = hang
		if rec := e.post("/v1/jobs/"+testJob+"/confirm", confirmBody()); rec.Code != 202 {
			t.Fatal(rec.Code)
		}
		e.v.shutdown(5 * time.Second)
		if job, _ := e.oracle.snapshot(); job.State != schema.StateRejected {
			t.Errorf("state %s", job.State)
		}
		e.assertClean(t)
	})
}

func TestRejectionIsRetried(t *testing.T) {
	refuse := func(context.Context, snapshotJob) error { return errBadAttestation }
	e := newEnv(t, sampleFiles)
	e.v.pipeline = refuse
	e.oracle.fail["PATCH REJECTED"], e.oracle.failures = 503, 2
	if job := e.confirmAndWait(t); job.State != schema.StateRejected {
		t.Errorf("state %s", job.State)
	}
	e = newEnv(t, sampleFiles)
	e.v.pipeline = refuse
	e.oracle.fail["PATCH REJECTED"] = 500
	e.confirmAndWait(t)
	if n := strings.Count(e.logs.String(), "record REJECTED"); n != 3 {
		t.Errorf("%d attempts", n)
	}
	e.assertClean(t)
}

func TestConcurrentConfirm(t *testing.T) {
	e := newEnv(t, sampleFiles)
	release := make(chan struct{})
	e.v.pipeline = func(context.Context, snapshotJob) error { <-release; return nil }
	codes := make(chan int, 8)
	for range 8 {
		go func() { codes <- e.post("/v1/jobs/"+testJob+"/confirm", confirmBody()).Code }()
	}
	accepted := 0
	for range 8 {
		switch code := <-codes; code {
		case 202:
			accepted++
		case 409:
		default:
			t.Errorf("status %d", code)
		}
	}
	close(release)
	e.v.wg.Wait()
	if accepted != 1 {
		t.Errorf("%d confirmations accepted", accepted)
	}
	e.assertClean(t)
}

func TestRemoveLeftovers(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"job-00000001", "lost+found"} {
		if err := os.MkdirAll(filepath.Join(root, name, "sub"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := removeLeftovers(root); err != nil {
		t.Fatal(err)
	}
	left, _ := os.ReadDir(root)
	if len(left) != 1 || left[0].Name() != "lost+found" {
		t.Errorf("left %v", left)
	}
	if removeLeftovers(filepath.Join(root, "missing")) == nil {
		t.Error("missing volume accepted")
	}
}

func TestConfiguration(t *testing.T) {
	for raw, want := range map[string]int{"": 2, "1": 1, "16": 16, "0": 2, "17": 2, "-1": 2, "x": 2} {
		if got := parseMaxConcurrentJobs(raw); got != want {
			t.Errorf("MAX_CONCURRENT_JOBS=%q: %d", raw, got)
		}
	}
	for raw, want := range map[string]time.Duration{"": defaultTTL, "5m": 5 * time.Minute, "0": defaultTTL, "48h": defaultTTL, "x": defaultTTL} {
		if got := parseConfirmationTTL(raw); got != want {
			t.Errorf("CONFIRMATION_TTL=%q: %s", raw, got)
		}
	}
}
