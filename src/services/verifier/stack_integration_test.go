//go:build integration

package main

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"eth-adam/services/pkg/mtls"
	"eth-adam/services/pkg/schema"
)

// stackEnv is a verifier with a fake GitHub that serves a folder of IT_TESTDATA, and the real services of Compose.
func stackEnv(t *testing.T, repo string) *env {
	t.Helper()
	files := map[string]string{}
	dir := filepath.Join(os.Getenv("IT_TESTDATA"), repo)
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		data, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		files[entry.Name()] = string(data)
	}
	e := newEnv(t, files)
	if os.Getenv("IT_PUBLIC") != "" {
		public(e)
	}
	client, err := internalHTTPClient(true)
	if err != nil {
		t.Fatal(err)
	}
	e.v.oracle = &oracleClient{base: mtls.EnvOrDefault("ORACLE_URL", "https://oracle:8443"), http: client}
	e.v.analyzers = newAnalyzerClient(client, mtls.EnvOrDefault)
	e.v.snapshotRoot, e.v.retryDelay = snapshotRoot, time.Second
	e.v.analysisTimeout = parseAnalysisTimeout(os.Getenv("MONITOR_ANALYSIS_TIMEOUT"))
	return e
}

var verdictRe = regexp.MustCompile(`(SBOM|SAST|DAST|LLM) verdict=(PASS|FAIL|ERROR) in (\S+)`)

// certify runs a whole job, from resolve to the final state recorded by oracle, and logs verdicts and times.
func certify(t *testing.T, e *env, entrypoint string) (schema.AnalysisJob, map[string]string) {
	t.Helper()
	var job schema.AnalysisJob
	rec := e.post("/v1/jobs/resolve", strings.Replace(resolveBody(""), `"commitSha":"",`, "", 1))
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &job) != nil {
		t.Fatalf("resolve: %d %s", rec.Code, rec.Body)
	}
	start := time.Now()
	if rec = e.post("/v1/jobs/"+job.JobID+"/confirm", strings.Replace(confirmBody(), "app.py", entrypoint, 1)); rec.Code != http.StatusAccepted {
		t.Fatalf("confirm: %d %s", rec.Code, rec.Body)
	}
	e.v.wg.Wait()
	total := time.Since(start).Round(time.Second)
	if err := e.v.oracle.call(context.Background(), http.MethodGet, "/v1/jobs/"+job.JobID+"?userId="+testUser, nil, http.StatusOK, &job); err != nil {
		t.Fatal(err)
	}
	verdicts := map[string]string{}
	for _, m := range verdictRe.FindAllStringSubmatch(e.logs.String(), -1) {
		verdicts[m[1]] = m[2]
		t.Logf("%s %s in %s", m[1], m[2], m[3])
	}
	t.Logf("job %s %q in %s", job.State, job.RejectionReason, total)
	assertNoToken(t, e, "")
	return job, verdicts
}

// TestStack runs whole jobs on the real services: see integration/run.sh. IT_EXPECT is the state expected for the clean
// repository: REJECTED without a model (the LLM signs ERROR), CERTIFIED with a model and Shieldstral.
func TestStack(t *testing.T) {
	want := schema.JobState(mtls.EnvOrDefault("IT_EXPECT", string(schema.StateRejected)))
	e := stackEnv(t, "clean")
	deadline := time.Now().Add(3 * time.Minute)
	for err := e.v.syncVersions(context.Background()); err != nil; err = e.v.syncVersions(context.Background()) {
		if time.Now().After(deadline) {
			t.Fatalf("services not ready: %v", err)
		}
		time.Sleep(2 * time.Second)
	}
	checkClean := func(t *testing.T, job schema.AnalysisJob, verdicts map[string]string) {
		llm := map[bool]string{true: "PASS", false: "ERROR"}[want == schema.StateCertified]
		if job.State != want || verdicts["SBOM"] != "PASS" || verdicts["SAST"] != "PASS" || verdicts["DAST"] != "PASS" || verdicts["LLM"] != llm {
			t.Errorf("%s %q %v\n%s", job.State, job.RejectionReason, verdicts, e.logs)
		}
		if want == schema.StateRejected && !strings.Contains(job.RejectionReason, "LLM verdict is ERROR") {
			t.Errorf("reason %q", job.RejectionReason)
		}
	}
	t.Run("clean", func(t *testing.T) {
		job, verdicts := certify(t, e, "app.py")
		checkClean(t, job, verdicts)
	})
	t.Run("vulnerable", func(t *testing.T) {
		job, verdicts := certify(t, stackEnv(t, "vulnerable"), "app.py")
		if job.State != schema.StateRejected || verdicts["SAST"] != "FAIL" || verdicts["DAST"] != "FAIL" {
			t.Errorf("%s %q %v", job.State, job.RejectionReason, verdicts)
		}
	})
	// Two jobs together, as with MAX_CONCURRENT_JOBS=2: the log is shared, so only the final states are checked.
	t.Run("two jobs", func(t *testing.T) {
		envs := []*env{stackEnv(t, "clean"), stackEnv(t, "clean")}
		var wg sync.WaitGroup
		for _, e := range envs {
			wg.Go(func() {
				var job schema.AnalysisJob
				start := time.Now()
				rec := e.post("/v1/jobs/resolve", strings.Replace(resolveBody(""), `"commitSha":"",`, "", 1))
				if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &job) != nil {
					t.Errorf("resolve: %d", rec.Code)
					return
				}
				e.post("/v1/jobs/"+job.JobID+"/confirm", confirmBody())
				e.v.wg.Wait()
				if err := e.v.oracle.call(context.Background(), http.MethodGet, "/v1/jobs/"+job.JobID+"?userId="+testUser, nil, http.StatusOK, &job); err != nil || job.State != want {
					t.Errorf("%s %q %v", job.State, job.RejectionReason, err)
				}
				t.Logf("job %s %q in %s", job.State, job.RejectionReason, time.Since(start).Round(time.Second))
			})
		}
		wg.Wait()
	})
	left, err := os.ReadDir(snapshotRoot)
	if err != nil || len(left) != 0 {
		t.Errorf("snapshots left: %v %v", left, err)
	}
	if err := e.v.syncVersions(context.Background()); err != nil {
		t.Errorf("sync: %v", err)
	}
}
