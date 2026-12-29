package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"eth-adam/services/pkg/mtls"
	"eth-adam/services/pkg/schema"
)

func post(t *testing.T, s *service, body string) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	s.routes(false).ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/sbom/generate", strings.NewReader(body)))
	return rec
}

func body(req snapshotRequest) string {
	raw, _ := json.Marshal(req)
	return string(raw)
}

func TestHandlerHappyPath(t *testing.T) {
	s := newTestService(t, newFake(t, "vulnerable").run)
	rec := post(t, s, body(snapshot(t, s, fixtureFiles(t, "vulnerable"))))
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	dec := json.NewDecoder(bytes.NewReader(rec.Body.Bytes()))
	dec.DisallowUnknownFields()
	var resp generateResponse
	if err := dec.Decode(&resp); err != nil {
		t.Fatal(err)
	}
	if resp.SBOM.SBOMVerdict != schema.VerdictFail || len(resp.SBOM.RawJSON) == 0 {
		t.Errorf("%+v", resp.SBOM)
	}
	// rawJson is base64 on the wire, as the OpenAPI contract says.
	var wire struct{ SBOM struct{ RawJSON string } }
	_ = json.Unmarshal(rec.Body.Bytes(), &wire)
	if strings.HasPrefix(wire.SBOM.RawJSON, "{") || wire.SBOM.RawJSON == "" {
		t.Errorf("rawJson is not base64: %.20s", wire.SBOM.RawJSON)
	}
}

func TestHandlerRejectsBadRequests(t *testing.T) {
	s := newTestService(t, newFake(t, "clean").run)
	good := snapshot(t, s, fixtureFiles(t, "clean"))
	with := func(edit func(*snapshotRequest)) string { r := good; edit(&r); return body(r) }
	tests := map[string]string{
		"not json":          "{",
		"unknown field":     `{"jobId":"job-12345678","extra":1}`,
		"trailing data":     body(good) + "{}",
		"bad job id":        with(func(r *snapshotRequest) { r.JobID = "../x" }),
		"other path":        with(func(r *snapshotRequest) { r.SnapshotPath = "/etc" }),
		"path traversal":    with(func(r *snapshotRequest) { r.SnapshotPath = s.snapshotRoot + "/job-12345678/../x" }),
		"bad commit":        with(func(r *snapshotRequest) { r.CommitSHA = "main" }),
		"bad digest":        with(func(r *snapshotRequest) { r.SourceDigestSHA256 = "xyz" }),
		"wrong digest":      with(func(r *snapshotRequest) { r.SourceDigestSHA256 = strings.Repeat("0", 64) }),
		"control character": with(func(r *snapshotRequest) { r.JobID = "job-1234\n5678" }),
	}
	for name, payload := range tests {
		t.Run(name, func(t *testing.T) {
			if rec := post(t, s, payload); rec.Code != http.StatusBadRequest {
				t.Errorf("%d %s", rec.Code, rec.Body)
			}
		})
	}
	big := `{"jobId":"` + strings.Repeat("a", maxBodyBytes) + `"}`
	if rec := post(t, s, big); rec.Code != http.StatusBadRequest {
		t.Errorf("oversized body: %d", rec.Code)
	}
}

func TestHandlerBusyWhenTheQueueIsExhausted(t *testing.T) {
	s := newTestService(t, newFake(t, "clean").run)
	s.timeout, s.minAnalysis = 50*time.Millisecond, 10*time.Millisecond
	s.slot <- struct{}{} // another analysis is running
	if rec := post(t, s, body(snapshot(t, s, fixtureFiles(t, "clean")))); rec.Code != http.StatusServiceUnavailable {
		t.Errorf("%d %s", rec.Code, rec.Body)
	}
}

func TestHandlerOnlyPost(t *testing.T) {
	s := newTestService(t, nil)
	rec := httptest.NewRecorder()
	s.routes(false).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/sbom/generate", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("%d", rec.Code)
	}
}

// Without a client certificate of the verifier the route must not answer, even if mTLS is on.
func TestHandlerRequiresTheVerifier(t *testing.T) {
	s := newTestService(t, nil)
	rec := httptest.NewRecorder()
	s.routes(true).ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/sbom/generate", strings.NewReader("{}")))
	if rec.Code != http.StatusForbidden {
		t.Errorf("%d", rec.Code)
	}
}

// The version sync of the verifier reads the versions here.
func TestHealthzReportsTheVersions(t *testing.T) {
	s := newTestService(t, nil)
	s.engineVersion, s.rulesetHash = "syft-1+trivy-2", strings.Repeat("a", 64)
	rec := httptest.NewRecorder()
	mtls.HealthMux(serviceName, s.health, s.routes(true)).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	want := `{"engineVersion":"syft-1+trivy-2","rulesetHash":"` + s.rulesetHash + `","service":"sbom-gen","status":"ok"}`
	if rec.Code != http.StatusOK || rec.Body.String() != want {
		t.Errorf("%d %s", rec.Code, rec.Body)
	}
}
