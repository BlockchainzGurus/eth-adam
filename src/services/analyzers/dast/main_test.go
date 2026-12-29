package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"eth-adam/services/pkg/schema"
)

func TestSignedPass(t *testing.T) {
	f := newFixture(t)
	resp, report := f.signed(t)
	att := resp.Attestation
	if att.Verdict != schema.VerdictPass || att.Kind != schema.AnalyzerDAST || att.JobID != testJobID ||
		att.CommitSHA != f.req.CommitSHA || att.SourceDigest != f.req.SourceDigestSHA256 {
		t.Fatalf("attestation %+v, problems %q", att, report.Problems)
	}
	raw, _ := json.Marshal(att)
	if !strings.Contains(string(raw), `Z","signature"`) {
		t.Fatalf("issuedAt is not UTC with Z: %s", raw)
	}
	if got := f.target.received["app.py"]; got != "app = 1\n" || len(f.target.received) != 3 {
		t.Fatalf("snapshot received: %v", f.target.received)
	}
	if report.Target.Warnings[0] != "flask: declared ==3.0.0, tested with 3.1.3" || report.Confinement != "landlock-abi7" {
		t.Fatalf("report %+v", report)
	}
	if got := strings.Join(report.Coverage.URLs, ","); got != "GET /,GET /items/1" {
		t.Fatalf("coverage %q", got)
	}
	if f.target.stops != 1 {
		t.Fatalf("sandbox stopped %d times", f.target.stops)
	}
}

func TestVerdicts(t *testing.T) {
	const logError = "2026-12-28 09:36:46,979 [main ] ERROR Rule - boom\n"
	const noInterfaces = "2026-12-28 09:36:40,100 [main ] ERROR NetworkUtils - No network interfaces configured\n"
	tests := []struct {
		name    string
		setup   func(*fixture)
		want    schema.Verdict
		problem string
	}{
		{"high", func(f *fixture) { f.zap.report = emptyReport(zapAlert("3", "2")) }, schema.VerdictFail, ""},
		{"high with low confidence", func(f *fixture) { f.zap.report = emptyReport(zapAlert("3", "1")) }, schema.VerdictFail, ""},
		{"high marked false positive", func(f *fixture) { f.zap.report = emptyReport(zapAlert("3", "0")) }, schema.VerdictPass, ""},
		{"undocumented risk", func(f *fixture) { f.zap.report = emptyReport(zapAlert("9", "2")) }, schema.VerdictFail, ""},
		{"medium and low", func(f *fixture) { f.zap.report = emptyReport(zapAlert("2", "3") + "," + zapAlert("1", "3")) }, schema.VerdictPass, ""},
		{"not startable", func(f *fixture) { f.target.failReason = "Dipendenze non presenti: numpy." }, schema.VerdictError, "numpy"},
		{"sandbox lost while starting", func(f *fixture) { f.target.dropStart = true }, schema.VerdictError, "caduta durante l'avvio"},
		{"application ended", func(f *fixture) { f.target.refused = 1 }, schema.VerdictError, "caduta durante la scansione"},
		{"zap exit code", func(f *fixture) { f.zap.code = 1 }, schema.VerdictError, "codice 1"},
		{"zap plan not finished", func(f *fixture) { f.zap.output = "" }, schema.VerdictError, "piano"},
		{"zap timeout", func(f *fixture) {
			f.zap.hang = true
			f.scanner.(*zapScanner).timeout = 50 * time.Millisecond
		}, schema.VerdictError, "tempo previsto"},
		{"no report", func(f *fixture) { f.zap.report = "" }, schema.VerdictError, "mancante"},
		{"broken report", func(f *fixture) { f.zap.report = `{"site":` }, schema.VerdictError, "non valido"},
		{"other json", func(f *fixture) { f.zap.report = `{}` }, schema.VerdictError, "non valido"},
		{"interfaces hidden by the confinement", func(f *fixture) { f.zap.log = noInterfaces }, schema.VerdictPass, ""},
		{"error logged after the hidden interfaces", func(f *fixture) { f.zap.log = noInterfaces + logError }, schema.VerdictError, "errore interno"},
		{"error logged with a high alert", func(f *fixture) { f.zap.log, f.zap.report = logError, emptyReport(zapAlert("3", "3")) }, schema.VerdictError, "errore interno"},
		{"answers of another job", func(f *fixture) { f.target.badNonce = true }, schema.VerdictError, "OpenAPI"},
		{"only errors from the application", func(f *fixture) {
			f.target.app = func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusUnauthorized) }
		}, schema.VerdictError, "nessuna risposta utile"},
		{"external openapi reference", func(f *fixture) {
			f.target.app = func(w http.ResponseWriter, _ *http.Request) {
				_, _ = io.WriteString(w, `{"openapi":"3.1.0","paths":{"/x":{"$ref":"file:///etc/eth-adam/keys/dast.key"}}}`)
			}
		}, schema.VerdictError, "riferimenti esterni"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			tc.setup(f)
			resp, report := f.signed(t)
			if resp.Attestation.Verdict != tc.want {
				t.Fatalf("verdict %s, want %s (problems %q)", resp.Attestation.Verdict, tc.want, report.Problems)
			}
			if (tc.problem == "") != (len(report.Problems) == 0) || !strings.Contains(strings.Join(report.Problems, " "), tc.problem) {
				t.Fatalf("problems %q, want %q", report.Problems, tc.problem)
			}
			if f.target.stops != 1 {
				t.Fatalf("sandbox stopped %d times", f.target.stops)
			}
		})
	}
}

func TestAlertsAreNormalised(t *testing.T) {
	f := newFixture(t)
	f.zap.report = emptyReport(zapAlert("3", "2"))
	resp, report := f.signed(t)
	a := resp.Alerts[0]
	if a.PluginID != "40018" || a.Risk != "High" || a.CWE != "89" || a.URL != "http://dast-target:8000/u?n=%27" || a.Count != 1 {
		t.Fatalf("alert %+v", a)
	}
	if a.Instances[0].Evidence != "a  b" {
		t.Fatalf("evidence not cleaned: %q", a.Instances[0].Evidence)
	}
	if len(report.Alerts) != 1 || report.ZAP == nil {
		t.Fatal("alerts and raw report must be covered by the signature")
	}
}

func TestInfrastructureFailuresAreNotSigned(t *testing.T) {
	t.Run("container not recreated", func(t *testing.T) {
		f := newFixture(t)
		f.target.noReset = true
		f.signed(t)
		f.target.status = "idle" // same boot ID, whatever it claims
		if rec := f.post(t, f.req); rec.Code != http.StatusBadGateway {
			t.Fatalf("got %d, want 502", rec.Code)
		}
		if f.target.starts != 1 {
			t.Fatal("second job ran in a used container")
		}
	})
	t.Run("unreachable", func(t *testing.T) {
		f := newFixture(t)
		f.target.control.Close()
		if rec := f.post(t, f.req); rec.Code != http.StatusBadGateway {
			t.Fatalf("got %d, want 502", rec.Code)
		}
	})
	t.Run("abandoned job is ended", func(t *testing.T) {
		f := newFixture(t)
		f.target.status, f.target.job = "running", "job_abandoned"
		f.signed(t)
		if f.target.stops != 2 {
			t.Fatalf("stops %d, want one for the abandoned job and one for this job", f.target.stops)
		}
	})
	t.Run("two jobs, two containers", func(t *testing.T) {
		f := newFixture(t)
		f.signed(t)
		f.signed(t)
		if len(f.analyzer.target.used) != 2 {
			t.Fatalf("boot IDs used: %v", f.analyzer.target.used)
		}
	})
}

func TestQueue(t *testing.T) {
	f := newFixture(t)
	f.timeout, f.minAnalysis = 100*time.Millisecond, 50*time.Millisecond
	f.slot <- struct{}{}
	if rec := f.post(t, f.req); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("got %d, want 503", rec.Code)
	}
	if f.target.starts != 0 {
		t.Fatal("job started without the slot")
	}
	// Slot obtained late, analysis cut by the request deadline: retry, not a signed ERROR.
	f.timeout, f.minAnalysis, f.tolerance = 900*time.Millisecond, 100*time.Millisecond, 100*time.Millisecond
	f.zap.hang = true
	time.AfterFunc(300*time.Millisecond, func() { <-f.slot })
	if rec := f.post(t, f.req); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("got %d, want 503", rec.Code)
	}
}

func TestRequestValidation(t *testing.T) {
	f := newFixture(t)
	change := func(edit func(*analysisRequest)) analysisRequest {
		req := f.req
		edit(&req)
		return req
	}
	tests := map[string]any{
		"not json":       "{",
		"unknown field":  `{"jobId":"job_0123456789","x":1}`,
		"other path":     change(func(r *analysisRequest) { r.SnapshotPath = "/work/shared-snapshots/other_job" }),
		"traversal":      change(func(r *analysisRequest) { r.JobID = "../../etc" }),
		"commit":         change(func(r *analysisRequest) { r.CommitSHA = "main" }),
		"digest format":  change(func(r *analysisRequest) { r.SourceDigestSHA256 = "x" }),
		"digest value":   change(func(r *analysisRequest) { r.SourceDigestSHA256 = strings.Repeat("0", 64) }),
		"profile":        change(func(r *analysisRequest) { r.TargetProfile = "node" }),
		"entrypoint len": change(func(r *analysisRequest) { r.DASTEntrypoint = strings.Repeat("a", 257) }),
		"entrypoint nul": change(func(r *analysisRequest) { r.DASTEntrypoint = "a\x00" }),
	}
	for name, req := range tests {
		if rec := f.post(t, req); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: got %d, want 400", name, rec.Code)
		}
	}
	if err := os.Symlink("/etc/passwd", filepath.Join(f.req.SnapshotPath, "link")); err != nil {
		t.Fatal(err)
	}
	if rec := f.post(t, f.req); rec.Code != http.StatusBadRequest {
		t.Errorf("symlink: got %d, want 400", rec.Code)
	}
	if f.target.starts != 0 {
		t.Fatal("a rejected request reached the sandbox")
	}
}

func TestSnapshotLimits(t *testing.T) {
	f := newFixture(t)
	f.limits = limits{maxBytes: 1 << 20, maxFiles: 2, maxDepth: 9, maxPathLen: 99}
	if rec := f.post(t, f.req); rec.Code != http.StatusBadRequest {
		t.Fatalf("too many files: %d", rec.Code)
	}
	f.limits = limits{maxBytes: 5, maxFiles: 10, maxDepth: 9, maxPathLen: 99}
	if rec := f.post(t, f.req); rec.Code != http.StatusBadRequest {
		t.Fatalf("too many bytes: %d", rec.Code)
	}
	f.limits = limits{maxBytes: 1 << 20, maxFiles: 10, maxDepth: 0, maxPathLen: 99}
	if rec := f.post(t, f.req); rec.Code != http.StatusBadRequest {
		t.Fatalf("too deep: %d", rec.Code)
	}
	f.limits = limits{maxBytes: 1 << 20, maxFiles: 10, maxDepth: 9, maxPathLen: 5}
	if rec := f.post(t, f.req); rec.Code != http.StatusBadRequest {
		t.Fatalf("path too long: %d", rec.Code)
	}
	if f.target.starts != 0 {
		t.Fatal("a rejected snapshot reached the sandbox")
	}
}

func TestCallerMustBeTheVerifier(t *testing.T) {
	f := newFixture(t)
	rec := httptest.NewRecorder()
	f.routes(true).ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/analyze/dast", nil))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("got %d, want 403", rec.Code)
	}
}

func TestHealthz(t *testing.T) {
	f := newFixture(t)
	rec := httptest.NewRecorder()
	f.routes(true).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	var got map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got["engineVersion"] != "zap-2.17.1" || got["rulesetHash"] != f.rulesetHash || got["service"] != "dast-analyzer" {
		t.Fatalf("healthz %v", got)
	}
}

func TestRelayReachesOnlyTheApplication(t *testing.T) {
	internal := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("request reached another host") }))
	defer internal.Close()
	f := newFixture(t)
	f.target.app = func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/items/1" {
			http.Redirect(w, r, internal.URL, http.StatusFound)
		}
	}
	f.zap.extra = []string{internal.URL + "/x"}
	resp, report := f.signed(t)
	if report.Coverage.Blocked != 2 || resp.Attestation.Verdict != schema.VerdictPass {
		t.Fatalf("blocked %d, verdict %s, problems %q", report.Coverage.Blocked, resp.Attestation.Verdict, report.Problems)
	}
	if f.zap.crawled[0] != http.StatusForbidden {
		t.Fatalf("status %d for another host", f.zap.crawled[0])
	}
}

func TestZAPEnvironmentAndOptions(t *testing.T) {
	t.Setenv("SIGNING_KEY_PATH", "/etc/eth-adam/keys/dast.key")
	f := newFixture(t)
	f.signed(t)
	if env := strings.Join(f.zap.env, " "); strings.Contains(env, "eth-adam") || len(f.zap.env) != 3 {
		t.Fatalf("environment of ZAP: %q", env)
	}
	for _, want := range []string{
		"-silent", "start.checkForUpdates=false", "start.checkAddonUpdates=false", "start.installAddonUpdates=false",
		"callhome.tel.enabled=false", "api.disablekey=false", "oast.callback.localaddr=127.0.0.1", "network.connection.httpProxy.enabled=true",
	} {
		if !slices.Contains(f.zap.args, want) {
			t.Errorf("missing option %s", want)
		}
	}
}

func TestPlanCannotBeInjected(t *testing.T) {
	app := &url.URL{Scheme: "http", Host: "dast-target:8000"}
	plan, err := buildPlan(scanTask{app: app, routes: []string{"/a\"\n  - type: script"}}, "/tmp/h")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct{ Jobs []struct{ Type string } }
	if err := json.Unmarshal(plan, &doc); err != nil {
		t.Fatal(err)
	}
	for _, job := range doc.Jobs {
		if job.Type == "script" {
			t.Fatal("job injected")
		}
	}
	if strings.Contains(string(plan), "\n") {
		t.Fatal("plan must stay on one line")
	}
}

func TestSanitiseOpenAPI(t *testing.T) {
	app := &url.URL{Scheme: "http", Host: "dast-target:8000"}
	out, err := sanitiseOpenAPI([]byte(`{"openapi":"3.1.0","servers":[{"url":"https://verifier:8443"}],"paths":{"/x":{"$ref":"#/components/x"},
		"/y":{"servers":[{"url":"http://verifier:1"}],"get":{"servers":[{"url":"http://verifier:2"}],"responses":{}}}}}`), app)
	if err != nil || strings.Contains(string(out), "verifier") || !strings.Contains(string(out), "http://dast-target:8000") {
		t.Fatalf("%s %v", out, err)
	}
	for _, raw := range []string{`<html>`, `[]`, `{"swagger":"2.0"}`, `{"openapi":3}`} {
		if out, err := sanitiseOpenAPI([]byte(raw), app); out != nil || err != nil {
			t.Errorf("%s: %s %v", raw, out, err)
		}
	}
	if _, err := sanitiseOpenAPI([]byte(`{"openapi":"3.0.0","a":[{"$ref":"http://verifier:8443/x"}]}`), app); err == nil {
		t.Error("external reference accepted")
	}
}

func TestConfinementMode(t *testing.T) {
	if mode, err := confinementMode(7, ""); err != nil || mode != "landlock-abi7" {
		t.Errorf("abi 7: %q %v", mode, err)
	}
	if _, err := confinementMode(3, ""); err == nil {
		t.Error("starts without Landlock and without override")
	}
	if _, err := confinementMode(0, "1"); err == nil {
		t.Error("override must be exactly true")
	}
	if mode, err := confinementMode(0, "true"); err != nil || mode != unconfined {
		t.Errorf("override: %q %v", mode, err)
	}
}

func TestRulesetHashCoversAddons(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "ascanrules.zap")
	if err := os.WriteFile(path, []byte("1"), 0o600); err != nil {
		t.Fatal(err)
	}
	first, err := rulesetHash(dir)
	if err != nil {
		t.Fatal(err)
	}
	if again, _ := rulesetHash(dir); again != first {
		t.Fatal("not deterministic")
	}
	if err := os.WriteFile(path, []byte("2"), 0o600); err != nil {
		t.Fatal(err)
	}
	if changed, _ := rulesetHash(dir); changed == first {
		t.Fatal("add-ons not covered")
	}
}
