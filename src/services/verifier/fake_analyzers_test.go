package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"eth-adam/services/pkg/crypto"
	"eth-adam/services/pkg/schema"
)

const (
	pathSBOM = "/v1/sbom/generate"
	pathSAST = "/v1/analyze/sast"
	pathDAST = "/v1/analyze/dast"
	pathLLM  = "/v1/analyze/llm"
	// Not the format of Go: it must reach oracle and llm-analyzer as it is.
	rawIssuedAt = "2026-12-29T10:00:00.120Z"
)

// fakeAnalyzers answers for the four services. The maps are keyed by path and must be set before a job starts.
type fakeAnalyzers struct {
	recorder
	srv      *httptest.Server
	verdicts map[string]schema.Verdict
	before   map[string]http.HandlerFunc // may answer in the place of the service by returning after a write
	edit     map[string]func(att, resp map[string]any)
	health   map[string]string
	mu       sync.Mutex
	calls    map[string]int
	codes    map[string][]int // statuses of the first calls
}

func newFakeAnalyzers(t *testing.T) *fakeAnalyzers {
	a := &fakeAnalyzers{verdicts: map[string]schema.Verdict{}, before: map[string]http.HandlerFunc{},
		edit: map[string]func(att, resp map[string]any){}, calls: map[string]int{}, codes: map[string][]int{},
		health: map[string]string{"engineVersion": "engine-1", "rulesetHash": strings.Repeat("a", 64)}}
	a.srv = httptest.NewServer(http.HandlerFunc(a.serve))
	t.Cleanup(a.srv.Close)
	return a
}

func (a *fakeAnalyzers) count(path string) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.calls[path]
}

func (a *fakeAnalyzers) nextCode(path string) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.calls[path]++
	if len(a.codes[path]) == 0 {
		return 0
	}
	code := a.codes[path][0]
	a.codes[path] = a.codes[path][1:]
	return code
}

func (a *fakeAnalyzers) serve(w http.ResponseWriter, r *http.Request) {
	body := a.add(r)
	path := r.URL.Path
	if path == "/healthz" {
		writeJSON(w, 200, a.health)
		return
	}
	if code := a.nextCode(path); code != 0 {
		w.Header().Set("Retry-After", "0")
		w.WriteHeader(code)
		return
	}
	if f := a.before[path]; f != nil {
		f(w, r)
	}
	if r.Context().Err() != nil {
		return
	}
	var req struct{ JobID, CommitSHA, SourceDigestSHA256, SnapshotPath string }
	_ = json.Unmarshal([]byte(body), &req)
	verdict := a.verdicts[path]
	if verdict == "" {
		verdict = schema.VerdictPass
	}
	if path == pathSBOM {
		doc := []byte(`{"bomFormat":"CycloneDX", "note":"<a&b>"}`)
		sbom := map[string]any{"sbomHashSha256": crypto.SHA256Hex(doc), "formatCycloneDx": "1.6", "commitSha": req.CommitSHA,
			"sbomVerdict": verdict, "vendoredCodeDetected": true, "rawJson": doc}
		att := map[string]any{"jobId": req.JobID, "kind": "SBOM", "engineVersion": "e<&>1", "rulesetHash": strings.Repeat("a", 64),
			"commitSha": req.CommitSHA, "sourceDigest": req.SourceDigestSHA256, "verdict": verdict,
			"reportHashSha256": crypto.SHA256Hex(doc), "issuedAt": rawIssuedAt, "signature": []byte(strings.Repeat("\xfb", 64))}
		resp := map[string]any{"sbom": sbom, "attestation": att, "vendoredMatches": []any{map[string]string{"filePath": "a.py", "matchedLibrary": "six", "fileSha256": strings.Repeat("b", 64)}}}
		if f := a.edit[path]; f != nil {
			f(sbom, resp)
		}
		writeJSON(w, 200, resp)
		return
	}
	kind := map[string]string{pathSAST: "SAST", pathDAST: "DAST", pathLLM: "LLM"}[path]
	report := []byte(`{"kind":"` + kind + `"}`)
	if path == pathSAST {
		report = sastReport(req.SnapshotPath)
	}
	att := map[string]any{"jobId": req.JobID, "kind": kind, "engineVersion": "e<&>1", "rulesetHash": strings.Repeat("a", 64),
		"commitSha": req.CommitSHA, "sourceDigest": req.SourceDigestSHA256, "verdict": verdict,
		"reportHashSha256": crypto.SHA256Hex(report), "issuedAt": rawIssuedAt, "signature": []byte(strings.Repeat("\xfb", 64))}
	resp := map[string]any{"attestation": att, "rawReportJson": report, "findings": []any{}}
	if f := a.edit[path]; f != nil {
		f(att, resp)
	}
	writeJSON(w, 200, resp)
}

// sastReport lists every file of the snapshot; .py files are sources.
func sastReport(dir string) []byte {
	var files []map[string]any
	_ = filepath.Walk(dir, func(p string, info os.FileInfo, err error) error {
		if err == nil && info.Mode().IsRegular() {
			rel, _ := filepath.Rel(dir, p)
			data, _ := os.ReadFile(p)
			files = append(files, map[string]any{"path": filepath.ToSlash(rel), "sha256": crypto.SHA256Hex(data), "source": filepath.Ext(p) == ".py"})
		}
		return err
	})
	out, _ := json.Marshal(map[string]any{"files": files, "findings": []any{}})
	return out
}

// body returns the only request received on path, decoded.
func (a *fakeAnalyzers) body(t *testing.T, path string) map[string]any {
	t.Helper()
	for _, r := range a.all() {
		if r.uri == path {
			var out map[string]any
			if err := json.Unmarshal([]byte(r.body), &out); err != nil {
				t.Fatal(err)
			}
			return out
		}
	}
	t.Fatalf("no request on %s", path)
	return nil
}

func b64(s any) string {
	raw, err := base64.StdEncoding.DecodeString(fmt.Sprint(s))
	if err != nil {
		return "invalid base64"
	}
	return string(raw)
}
