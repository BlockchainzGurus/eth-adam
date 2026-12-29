package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"eth-adam/services/pkg/crypto"
	"eth-adam/services/pkg/mtls"
	"eth-adam/services/pkg/schema"
)

const cleanSemgrep = `{"results":[],"errors":[],"paths":{"scanned":["app.py"]}}`
const cleanBandit = `{"results":[],"errors":[],"metrics":{"./app.py":{},"_totals":{}}}`

func fakeRunner(semgrep, bandit string) commandRunner {
	return func(_ context.Context, _, name string, _ ...string) ([]byte, int, error) {
		if name == "semgrep" {
			return []byte(semgrep), 0, nil
		}
		return []byte(bandit), 0, nil
	}
}

func post(a *analyzer, body string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	a.routes(false).ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/analyze/sast", strings.NewReader(body)))
	return rec
}

func encode(t *testing.T, v any) string {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestAnalyzeVerdictsAndSignature(t *testing.T) {
	semgrepSQLi := `{"results":[{"check_id":"opt.semgrep-rules.python.sqli","path":"app.py","start":{"line":2},
		"extra":{"severity":"WARNING","message":"sqli","metadata":{"category":"security","impact":"HIGH",
		"cwe":["CWE-89: SQL Injection"]}}}],"errors":[],"paths":{"scanned":["app.py"]}}`
	banditBroken := `{"results":[],"errors":[{"filename":"./app.py","reason":"syntax error"}],"metrics":{"./app.py":{}}}`

	tests := []struct {
		name            string
		semgrep, bandit string
		want            schema.Verdict
		findings        int
	}{
		{"clean", cleanSemgrep, cleanBandit, schema.VerdictPass, 0},
		{"high finding", semgrepSQLi, cleanBandit, schema.VerdictFail, 1},
		{"error wins over fail", semgrepSQLi, banditBroken, schema.VerdictError, 1},
		{"unreadable report", "boom", cleanBandit, schema.VerdictError, 0},
		{"unanalysed file", `{"paths":{"scanned":[]}}`, `{"metrics":{}}`, schema.VerdictError, 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			a, pub, req := newTestAnalyzer(t, map[string]string{"app.py": "import db\ndb.query(x)\n"})
			a.run = fakeRunner(tc.semgrep, tc.bandit)
			rec := post(a, encode(t, req))
			if rec.Code != http.StatusOK {
				t.Fatalf("status %d: %s", rec.Code, rec.Body)
			}
			var resp analysisResponse
			if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
				t.Fatal(err)
			}
			att := resp.Attestation
			if att.Verdict != tc.want || len(resp.Findings) != tc.findings || resp.Findings == nil {
				t.Fatalf("verdict %s with %d findings, want %s with %d", att.Verdict, len(resp.Findings), tc.want, tc.findings)
			}
			if !crypto.VerifyAttestation(att, pub) {
				t.Fatal("invalid signature")
			}
			if att.ReportHashSHA256 != crypto.SHA256Hex(resp.RawReportJSON) {
				t.Fatal("reportHashSha256 does not match rawReportJson")
			}
			if !bytes.Contains(rec.Body.Bytes(), []byte(`"issuedAt":"`+att.IssuedAt.Format(time.RFC3339)+`"`)) ||
				!strings.HasSuffix(att.IssuedAt.Format(time.RFC3339), "Z") {
				t.Fatal("issuedAt must be UTC with a trailing Z")
			}
			if left, err := os.ReadDir(a.workRoot); err != nil || len(left) != 0 {
				t.Fatalf("working copy not removed: %v %v", left, err)
			}
		})
	}
}

func TestScannerFailureIsSignedError(t *testing.T) {
	a, pub, req := newTestAnalyzer(t, map[string]string{"app.py": "x = 1\n"})
	a.run = func(context.Context, string, string, ...string) ([]byte, int, error) {
		return nil, -1, errors.New("killed")
	}
	rec := post(a, encode(t, req))
	var resp analysisResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if rec.Code != http.StatusOK || resp.Attestation.Verdict != schema.VerdictError ||
		!crypto.VerifyAttestation(resp.Attestation, pub) {
		t.Fatalf("status %d verdict %s", rec.Code, resp.Attestation.Verdict)
	}
}

func TestRequestValidation(t *testing.T) {
	a, _, req := newTestAnalyzer(t, map[string]string{"app.py": "x = 1\n"})
	a.run = fakeRunner(cleanSemgrep, cleanBandit)
	with := func(change func(*snapshotRequest)) string {
		r := req
		change(&r)
		return encode(t, r)
	}
	tests := []struct{ name, body, code string }{
		{"not json", "{", "INVALID_JSON"},
		{"unknown field", `{"x":1}`, "INVALID_JSON"},
		{"trailing data", encode(t, req) + "{}", "INVALID_JSON"},
		{"too large", `{"jobId":"` + strings.Repeat("a", maxBodyBytes) + `"}`, "INVALID_JSON"},
		{"null byte", with(func(r *snapshotRequest) { r.JobID = "job_0123\x00456" }), "UNSAFE_INPUT"},
		{"job id", with(func(r *snapshotRequest) { r.JobID = "../x" }), "BAD_REQUEST"},
		{"other path", with(func(r *snapshotRequest) { r.SnapshotPath = "/etc" }), "BAD_REQUEST"},
		{"traversal", with(func(r *snapshotRequest) { r.SnapshotPath += "/../x" }), "BAD_REQUEST"},
		{"commit", with(func(r *snapshotRequest) { r.CommitSHA = "main" }), "INVALID_COMMIT_SHA"},
		{"digest format", with(func(r *snapshotRequest) { r.SourceDigestSHA256 = "ab" }), "BAD_REQUEST"},
		{"digest mismatch", with(func(r *snapshotRequest) { r.SourceDigestSHA256 = strings.Repeat("0", 64) }), "BAD_REQUEST"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rec := post(a, tc.body)
			if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), `"`+tc.code+`"`) {
				t.Fatalf("got %d %s, want 400 %s", rec.Code, rec.Body, tc.code)
			}
		})
	}
}

func TestRejectedSnapshots(t *testing.T) {
	tests := map[string]func(t *testing.T, a *analyzer, snapshot string){
		"symlink": func(t *testing.T, _ *analyzer, snapshot string) {
			if err := os.Symlink("/etc/passwd", filepath.Join(snapshot, "link.py")); err != nil {
				t.Fatal(err)
			}
		},
		"too many files": func(_ *testing.T, a *analyzer, _ string) { a.limits.maxFiles = 0 },
		"too large":      func(_ *testing.T, a *analyzer, _ string) { a.limits.maxBytes = 3 },
		"ignore file is a directory": func(t *testing.T, _ *analyzer, snapshot string) {
			writeTree(t, snapshot, map[string]string{".semgrepignore/evil.py": "x = 1\n"})
		},
	}
	for name, setup := range tests {
		t.Run(name, func(t *testing.T) {
			a, _, req := newTestAnalyzer(t, map[string]string{"app.py": "x = 1\n"})
			a.run = fakeRunner(cleanSemgrep, cleanBandit)
			setup(t, a, req.SnapshotPath)
			if rec := post(a, encode(t, req)); rec.Code != http.StatusBadRequest {
				t.Fatalf("got %d %s, want 400", rec.Code, rec.Body)
			}
		})
	}
}

func TestUnreadableSnapshotIsUpstreamError(t *testing.T) {
	a, _, req := newTestAnalyzer(t, map[string]string{"app.py": "x = 1\n"})
	a.run = fakeRunner(cleanSemgrep, cleanBandit)
	if err := os.RemoveAll(req.SnapshotPath); err != nil {
		t.Fatal(err)
	}
	if rec := post(a, encode(t, req)); rec.Code != http.StatusBadGateway {
		t.Fatalf("got %d, want 502", rec.Code)
	}
}

func TestQueueTimeoutIsServiceUnavailable(t *testing.T) {
	a, _, req := newTestAnalyzer(t, map[string]string{"app.py": "x = 1\n"})
	a.timeout = 10 * time.Millisecond
	a.slot <- struct{}{}
	rec := post(a, encode(t, req))
	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "SERVICE_UNAVAILABLE") {
		t.Fatalf("got %d %s", rec.Code, rec.Body)
	}
}

func TestRoutesRequireVerifierCertificate(t *testing.T) {
	a, _, req := newTestAnalyzer(t, map[string]string{"app.py": "x = 1\n"})
	rec := httptest.NewRecorder()
	a.routes(true).ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/analyze/sast", strings.NewReader(encode(t, req))))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("got %d, want 403", rec.Code)
	}
	rec = httptest.NewRecorder()
	mtls.HealthMux(serviceName, a.health, a.routes(true)).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if !strings.Contains(rec.Body.String(), a.rulesetHash) || !strings.Contains(rec.Body.String(), a.engineVersion) {
		t.Fatalf("healthz without versions: %s", rec.Body)
	}
}
