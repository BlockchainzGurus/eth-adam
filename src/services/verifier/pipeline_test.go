package main

import (
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"eth-adam/services/pkg/schema"
)

func public(e *env) {
	e.gh.override["/repos/Owner/Repo"] = func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/repos/Owner/Repo" {
			writeJSON(w, 200, map[string]any{"full_name": "Owner/Repo", "default_branch": "main", "private": false})
			return
		}
		saved := e.gh.override
		e.gh.override = nil
		e.gh.serve(w, r)
		e.gh.override = saved
	}
}

func TestPipelineForwardsEverythingUnchanged(t *testing.T) {
	files := maps.Clone(sampleFiles)
	files["latin.py"] = "x = '\xe9'\n" // not UTF-8: left out
	files["html.py"] = "a = '<&>\u2028\\n'\r\n"
	e := newEnv(t, files)
	public(e)
	job := e.confirmAndWait(t)
	_, states := e.oracle.snapshot()
	if job.State != schema.StateCertified || !slices.Equal(states, []schema.JobState{schema.StateFetching, schema.StateAnalyzing, schema.StateAggregating}) {
		t.Fatalf("%s %q %v\n%s", job.State, job.RejectionReason, states, e.logs)
	}

	llm := e.an.body(t, pathLLM)
	got := map[string]string{}
	for _, f := range llm["codeFiles"].([]any) {
		file := f.(map[string]any)
		got[file["path"].(string)] = file["content"].(string)
	}
	want := map[string]string{"app.py": files["app.py"], "pkg/sub/mod.py": files["pkg/sub/mod.py"], "html.py": files["html.py"]}
	if !maps.Equal(got, want) {
		t.Errorf("code files %q", got)
	}
	if llm["repoVisibility"] != "public" || llm["vendoredCodeDetected"] != true || llm["sourceDigestSha256"] != job.SourceDigestSHA256 {
		t.Errorf("llm request %v", llm)
	}
	if !strings.Contains(b64(llm["sastRawReportJson"]), `"path":"README.md"`) || llm["sastAttestation"].(map[string]any)["issuedAt"] != rawIssuedAt {
		t.Error("SAST evidence altered")
	}
	dast := e.an.body(t, pathDAST)
	if dast["dastEntrypoint"] != "app.py" || dast["targetProfile"] != "python-webapp" {
		t.Errorf("dast request %v", dast)
	}
	for _, path := range []string{pathSBOM, pathSAST} {
		assertKeys(t, e.an.body(t, path), "jobId", "snapshotPath", "commitSha", "sourceDigestSha256")
	}

	var sent map[string]any
	if len(e.oracle.attested) != 1 || json.Unmarshal(e.oracle.attested[0], &sent) != nil {
		t.Fatalf("%d attestation requests", len(e.oracle.attested))
	}
	assertKeys(t, sent, "job", "sbom", "attestations", "vendoredMatches")
	if b64(sent["sbom"].(map[string]any)["rawJson"]) != `{"bomFormat":"CycloneDX", "note":"<a&b>"}` {
		t.Error("SBOM bytes altered")
	}
	var kinds []string
	for _, a := range sent["attestations"].([]any) {
		att := a.(map[string]any)
		kinds = append(kinds, att["kind"].(string))
		if att["issuedAt"] != rawIssuedAt || att["engineVersion"] != "e<&>1" || b64(att["signature"]) != strings.Repeat("\xfb", 64) {
			t.Errorf("attestation altered: %v", att)
		}
	}
	if !slices.Equal(kinds, []string{"SAST", "DAST", "LLM", "SBOM"}) {
		t.Errorf("kinds %v", kinds)
	}
	if e.oracle.details["injectionDetected"] != false {
		t.Errorf("details %v", e.oracle.details)
	}
	if _, ok := e.oracle.details["confirmedAt"]; ok {
		t.Error("confirmedAt belongs to oracle")
	}
	for _, r := range append(e.an.all(), e.oracle.all()...) {
		if r.auth != "" || strings.Contains(r.body, "SUPERSECRET") {
			t.Errorf("token sent to %s", r.uri)
		}
		if r.requestID != otherUser {
			t.Errorf("X-Request-ID missing on %s", r.uri)
		}
	}
	assertNoToken(t, e, "")
	e.assertClean(t)
}

// Every verdict reaches oracle, which records the refusal.
func TestVerdictsReachOracle(t *testing.T) {
	for _, path := range []string{pathSBOM, pathSAST, pathDAST, pathLLM} {
		for _, verdict := range []schema.Verdict{schema.VerdictFail, schema.VerdictError} {
			e := newEnv(t, sampleFiles)
			e.an.verdicts[path] = verdict
			job := e.confirmAndWait(t)
			if job.State != schema.StateRejected || !strings.Contains(strings.ToUpper(path), job.RejectionReason) || job.RejectionReason == "" {
				t.Errorf("%s %s: %s %q", path, verdict, job.State, job.RejectionReason)
			}
			for _, p := range []string{pathSBOM, pathSAST, pathDAST, pathLLM} {
				if e.an.count(p) != 1 {
					t.Errorf("%s %s: %d calls to %s", path, verdict, e.an.count(p), p)
				}
			}
			e.assertClean(t)
		}
	}
}

func TestRetriesAndMissingResults(t *testing.T) {
	reasons := map[string]string{pathSBOM: reasonSBOM, pathSAST: reasonSAST, pathDAST: reasonDAST, pathLLM: reasonLLM}
	for path, reason := range reasons {
		t.Run(path, func(t *testing.T) {
			e := newEnv(t, sampleFiles)
			e.an.codes[path] = []int{503, 502, 503}
			if job := e.confirmAndWait(t); job.State != schema.StateCertified || e.an.count(path) != 4 {
				t.Errorf("recovered: %s %q after %d calls", job.State, job.RejectionReason, e.an.count(path))
			}
			e = newEnv(t, sampleFiles)
			e.an.codes[path] = []int{503, 503, 503, 503, 503}
			if job := e.confirmAndWait(t); job.RejectionReason != reason || e.an.count(path) != maxAttempts || len(e.oracle.attested) != 0 {
				t.Errorf("busy: %q after %d calls", job.RejectionReason, e.an.count(path))
			}
			e.assertClean(t)
			e = newEnv(t, sampleFiles)
			e.an.codes[path] = []int{400}
			if job := e.confirmAndWait(t); job.RejectionReason != reason || e.an.count(path) != 1 {
				t.Errorf("400: %q after %d calls", job.RejectionReason, e.an.count(path))
			}
		})
	}
}

func TestInvalidResultsAreRefused(t *testing.T) {
	set := func(key string, value any) func(att, _ map[string]any) {
		return func(att, _ map[string]any) { att[key] = value }
	}
	setAtt := func(key string, value any) func(_, resp map[string]any) {
		return func(_, resp map[string]any) { resp["attestation"].(map[string]any)[key] = value }
	}
	digest := strings.Repeat("c", 64)
	signed := map[string]func(att, resp map[string]any){
		"job": set("jobId", "job-00000002"), "commit": set("commitSha", strings.Repeat("d", 40)), "digest": set("sourceDigest", digest),
		"kind": set("kind", "OTHER"), "verdict": set("verdict", "MAYBE"), "report hash": set("reportHashSha256", digest),
		"unknown member": set("extra", 1), "no attestation": func(_, resp map[string]any) { delete(resp, "attestation") },
		"no report": func(_, resp map[string]any) { delete(resp, "rawReportJson") },
	}
	cases := map[string]map[string]func(att, resp map[string]any){pathSAST: signed, pathDAST: signed, pathLLM: signed, pathSBOM: {
		"commit": set("commitSha", strings.Repeat("d", 40)), "hash": set("sbomHashSha256", digest), "verdict": set("sbomVerdict", ""),
		"no document": set("rawJson", ""), "no attestation": func(_, resp map[string]any) { delete(resp, "attestation") },
		"attested job": setAtt("jobId", "job-00000002"), "attested digest": setAtt("sourceDigest", digest), "attested kind": setAtt("kind", "SAST"),
		"attested verdict": setAtt("verdict", "FAIL"), "attested SBOM": setAtt("reportHashSha256", digest),
	}}
	for path, edits := range cases {
		for name, edit := range edits {
			e := newEnv(t, sampleFiles)
			e.an.edit[path] = edit
			job := e.confirmAndWait(t)
			if job.State != schema.StateRejected || job.RejectionReason != reasonAttestation || len(e.oracle.attested) != 0 || e.an.count(path) != 1 {
				t.Errorf("%s %s: %s %q", path, name, job.State, job.RejectionReason)
			}
			e.assertClean(t)
		}
	}
	e := newEnv(t, sampleFiles)
	e.an.before[pathDAST] = func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"attestation":{},"attestation":{}}`))
	}
	if job := e.confirmAndWait(t); job.RejectionReason != reasonAttestation {
		t.Errorf("repeated member: %q", job.RejectionReason)
	}
}

func TestOracleAnswers(t *testing.T) {
	cases := map[string]struct {
		codes  []int
		calls  int
		state  schema.JobState
		reason string
	}{
		"503 then 200": {[]int{503, 503}, 3, schema.StateCertified, ""},
		"503 repeated": {[]int{503, 503, 503, 503}, 3, schema.StateRejected, reasonCertification},
		"400":          {[]int{400}, 1, schema.StateRejected, reasonCertification},
		// After a 502 the proof may exist: no second call, and the refusal of the PATCH is accepted.
		"502": {[]int{502}, 1, schema.StateProving, ""},
		"409": {[]int{409}, 1, schema.StateAggregating, ""},
	}
	for name, tc := range cases {
		e := newEnv(t, sampleFiles)
		e.oracle.attests = tc.codes
		job := e.confirmAndWait(t)
		if job.State != tc.state || job.RejectionReason != tc.reason || len(e.oracle.attested) != tc.calls {
			t.Errorf("%s: %s %q after %d calls", name, job.State, job.RejectionReason, len(e.oracle.attested))
		}
		patches := 0
		for _, r := range e.oracle.all() {
			if r.method == http.MethodPatch && strings.Contains(r.body, "REJECTED") {
				patches++
			}
		}
		if want := map[bool]int{true: 1, false: 0}[tc.reason != "" || name == "502"]; patches != want {
			t.Errorf("%s: %d PATCH to REJECTED", name, patches)
		}
		e.assertClean(t)
	}
}

func hang(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() }

func TestDeadlineAndShutdown(t *testing.T) {
	t.Run("deadline", func(t *testing.T) {
		e := newEnv(t, sampleFiles)
		e.an.before[pathDAST] = hang
		e.v.analysisTimeout = watchdogMargin + watchdogMargin/3 + 2*time.Second // 2 s, a quarter for oracle excluded
		start := time.Now()
		if job := e.confirmAndWait(t); job.State != schema.StateRejected || job.RejectionReason != reasonDeadline {
			t.Errorf("%s %q", job.State, job.RejectionReason)
		}
		if d := time.Since(start); d > 10*time.Second {
			t.Errorf("took %s", d)
		}
		e.assertClean(t)
	})
	t.Run("shutdown", func(t *testing.T) {
		e := newEnv(t, sampleFiles)
		reached := make(chan struct{})
		e.an.before[pathDAST] = func(w http.ResponseWriter, r *http.Request) { close(reached); hang(w, r) }
		if rec := e.post("/v1/jobs/"+testJob+"/confirm", confirmBody()); rec.Code != 202 {
			t.Fatal(rec.Code)
		}
		<-reached
		e.v.shutdown(5 * time.Second)
		if job, _ := e.oracle.snapshot(); job.State != schema.StateRejected || job.RejectionReason != reasonStopping {
			t.Errorf("%s %q", job.State, job.RejectionReason)
		}
		e.assertClean(t)
	})
}

// A panic in one of the parallel calls must reject the job, not stop the service.
func TestPanicInAnAnalysis(t *testing.T) {
	e := newEnv(t, sampleFiles)
	e.v.analyzers = nil
	if job := e.confirmAndWait(t); job.State != schema.StateRejected || !slices.Contains([]string{reasonSBOM, reasonSAST, reasonDAST}, job.RejectionReason) {
		t.Errorf("%s %q", job.State, job.RejectionReason)
	}
	e.assertClean(t)
}

func TestDeadlines(t *testing.T) {
	now := time.Now()
	for timeout, want := range map[time.Duration][2]time.Duration{
		300 * time.Second: {210 * time.Second, 285 * time.Second}, 900 * time.Second: {695 * time.Second, 885 * time.Second},
	} {
		if a, total := deadlines(now, timeout); a.Sub(now) != want[0] || total.Sub(now) != want[1] {
			t.Errorf("%s: %s %s", timeout, a.Sub(now), total.Sub(now))
		}
	}
}

// The LLM does not wait for DAST, and a missing result stops the analyses still running.
func TestOrderOfTheAnalyses(t *testing.T) {
	e := newEnv(t, sampleFiles)
	llmDone := make(chan struct{})
	e.an.before[pathLLM] = func(http.ResponseWriter, *http.Request) { close(llmDone) }
	e.an.before[pathDAST] = func(http.ResponseWriter, *http.Request) {
		select {
		case <-llmDone:
		case <-time.After(5 * time.Second):
			t.Error("the LLM waited for DAST")
		}
	}
	if job := e.confirmAndWait(t); job.State != schema.StateCertified {
		t.Errorf("%s %q", job.State, job.RejectionReason)
	}
	e = newEnv(t, sampleFiles)
	e.an.before[pathDAST] = hang
	e.an.codes[pathSBOM] = []int{400}
	if job := e.confirmAndWait(t); job.RejectionReason != reasonSBOM || e.an.count(pathLLM) != 0 {
		t.Errorf("%q, %d calls to the LLM", job.RejectionReason, e.an.count(pathLLM))
	}
	e.assertClean(t)
}

func TestVisibilityDefaultsToPrivate(t *testing.T) {
	answer := func(body map[string]any) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) { writeJSON(w, 200, body) }
	}
	repo := func(extra map[string]any) map[string]any {
		out := map[string]any{"full_name": "Owner/Repo", "default_branch": "main"}
		maps.Copy(out, extra)
		return out
	}
	for name, tc := range map[string]struct {
		h    http.HandlerFunc
		want schema.RepoVisibility
	}{
		"public":  {answer(repo(map[string]any{"private": false})), schema.RepoPublic},
		"private": {answer(repo(map[string]any{"private": true})), schema.RepoPrivate},
		"absent":  {answer(repo(nil)), schema.RepoPrivate},
		"null":    {answer(repo(map[string]any{"private": nil})), schema.RepoPrivate},
		"other":   {answer(map[string]any{"full_name": "Owner/Other", "default_branch": "main", "private": false}), schema.RepoPrivate},
		"error":   {status(500), schema.RepoPrivate},
		"limit":   {status(429), schema.RepoPrivate},
	} {
		e := newEnv(t, sampleFiles)
		e.gh.override["/repos/"] = tc.h
		job := schema.AnalysisJob{JobID: testJob, Owner: "Owner", Repo: "Repo"}
		if got := e.v.visibility(context.Background(), job, secret{value: []byte(testToken)}); got != tc.want {
			t.Errorf("%s: %s", name, got)
		}
		assertNoToken(t, e, "")
	}
}

func TestCodeFiles(t *testing.T) {
	dir := t.TempDir()
	for name, size := range map[string]int{"a.py": maxLLMBytes/2 + 1, "b.py": maxLLMBytes/2 + 1} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(strings.Repeat("#", size)), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for report, want := range map[string]string{
		`{"files":[{"path":"a.py","source":true},{"path":"b.py","source":true}]}`: reasonCodeTooLarge,
		`{"files":[{"path":"../../etc/passwd","source":true}]}`:                   reasonInternal,
		`{}`: reasonAttestation,
	} {
		if _, err := codeFiles(dir, []byte(report)); err == nil || rejectionReason(err) != want {
			t.Errorf("%s: %v", report, err)
		}
	}
	files, err := codeFiles(dir, []byte(`{"files":[{"path":"a.py","source":true},{"path":"b.py","source":false}]}`))
	if err != nil || len(files) != 1 || files[0].Language != "python" {
		t.Errorf("%d files, %v", len(files), err)
	}
}

func TestSBOMBeyondTheLimitOfOracle(t *testing.T) {
	e := newEnv(t, sampleFiles)
	e.an.edit[pathSBOM] = func(_, resp map[string]any) { resp["vendoredMatches"] = strings.Repeat("x", maxAttestBytes) }
	if job := e.confirmAndWait(t); job.RejectionReason != reasonSBOMTooLarge || len(e.oracle.attested) != 0 {
		t.Errorf("%s %q", job.State, job.RejectionReason)
	}
}

func TestVersionSync(t *testing.T) {
	e := newEnv(t, sampleFiles)
	if err := e.v.syncVersions(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(e.oracle.synced) != 4 || e.oracle.synced[0]["kind"] != "SBOM" || e.oracle.synced[3]["engineVersion"] != "engine-1" {
		t.Errorf("synced %v", e.oracle.synced)
	}
	// Without a version yet (llm-analyzer before its first answer) there is nothing to send, and it is not a failure.
	delete(e.an.health, "engineVersion")
	e.oracle.synced = nil
	if err := e.v.syncVersions(context.Background()); err != nil || e.oracle.synced != nil {
		t.Errorf("%v %v", err, e.oracle.synced)
	}
	// A service that does not answer does not stop the others.
	e.an.health["engineVersion"] = "engine-2"
	e.v.analyzers.dast.base = "http://127.0.0.1:1"
	if err := e.v.syncVersions(context.Background()); err == nil || len(e.oracle.synced) != 3 {
		t.Errorf("%v %v", err, e.oracle.synced)
	}
	e.an.health["rulesetHash"] = "bad"
	if err := e.v.syncVersions(context.Background()); err == nil || !strings.Contains(err.Error(), "invalid version") {
		t.Error(err)
	}
	e.v.startSync()
	e.v.shutdown(5 * time.Second) // the loop ends with the service
	e.v.wg.Wait()
}

func TestAnalysisTimeoutConfiguration(t *testing.T) {
	if defaultAnalysisTimeout != 900*time.Second {
		t.Errorf("default analysis timeout: %s", defaultAnalysisTimeout)
	}
	for raw, want := range map[string]time.Duration{"": defaultAnalysisTimeout, "900s": 15 * time.Minute, "0": defaultAnalysisTimeout, "x": defaultAnalysisTimeout} {
		if got := parseAnalysisTimeout(raw); got != want {
			t.Errorf("MONITOR_ANALYSIS_TIMEOUT=%q: %s", raw, got)
		}
	}
}
