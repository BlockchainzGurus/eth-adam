package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"eth-adam/services/pkg/crypto"
	"eth-adam/services/pkg/schema"
)

func issueCertifiedJob(
	t *testing.T,
	mux *http.ServeMux,
	ks testKeySet,
	jobID string,
	base time.Time,
	now *time.Time,
) (oracleAttestResponse, schema.SBOMDocument) {
	t.Helper()
	prepareJobForAttest(t, mux, jobID, base, now)
	sbom := makeTestSBOM(schema.VerdictPass)
	ts := now.UTC().Format(time.RFC3339Nano)
	atts := []rawAnalyzerAttestation{
		makeSignedRawAtt(t, ks, jobID, schema.AnalyzerSAST, schema.VerdictPass, "semgrep-1.100", ts),
		makeSignedRawAtt(t, ks, jobID, schema.AnalyzerDAST, schema.VerdictPass, "zap-2.16.0", ts),
		makeSignedRawAtt(t, ks, jobID, schema.AnalyzerLLM, schema.VerdictPass, "gemini-3.5-flash-lite", ts),
		makeSBOMAtt(t, ks, jobID, sbom, ts),
	}
	rec := doJSON(t, mux, http.MethodPost, "/v1/oracle/attest", makeTestAttestPayload(jobID, ks, sbom, atts))
	if rec.Code != http.StatusOK {
		t.Fatalf("issue cert %s failed: %d %s", jobID, rec.Code, rec.Body.String())
	}
	var resp oracleAttestResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode attest resp: %v", err)
	}
	if resp.State != "CERTIFIED" {
		t.Fatalf("expected CERTIFIED, got %+v", resp)
	}
	return resp, sbom
}

func TestOracleAnalyzersSyncAndNotifications(t *testing.T) {
	base := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)
	now := base
	ks := newTestKeySet(t)
	prover, monitor := &fakeProver{}, &fakeMonitor{}
	_, mux, store := newAttestTestEnv(t, ks, prover, monitor, func() time.Time { return now })

	certResp, sbom := issueCertifiedJob(t, mux, ks, "job_sync_001", base, &now)
	origRaw, _ := store.GetCertificateRaw(context.Background(), certResp.CertHashSHA256)

	baseline := []schema.AnalyzerVersionInfo{
		{Kind: schema.AnalyzerSBOM, EngineVersion: sbom.EngineVersion, RulesetHash: sbom.RulesetHash},
		{Kind: schema.AnalyzerSAST, EngineVersion: "semgrep-1.100", RulesetHash: crypto.SHA256Hex([]byte("ruleset-SAST"))},
		{Kind: schema.AnalyzerDAST, EngineVersion: "zap-2.16.0", RulesetHash: crypto.SHA256Hex([]byte("ruleset-DAST"))},
		{Kind: schema.AnalyzerLLM, EngineVersion: "gemini-3.5-flash-lite", RulesetHash: crypto.SHA256Hex([]byte("ruleset-LLM"))},
	}

	// 1) Initial bootstrap -> updated=4, notifications=0
	rec1 := doJSON(t, mux, http.MethodPost, "/v1/oracle/analyzers/sync", map[string]any{"analyzers": baseline})
	if rec1.Code != http.StatusOK {
		t.Fatalf("bootstrap sync got %d: %s", rec1.Code, rec1.Body.String())
	}
	var out1 map[string]int
	_ = json.Unmarshal(rec1.Body.Bytes(), &out1)
	if out1["updated"] != 4 || out1["notificationsCreated"] != 0 {
		t.Fatalf("bootstrap expected updated=4 notifications=0, got %+v", out1)
	}

	// 2) Identical sync -> idempotent no-op
	rec2 := doJSON(t, mux, http.MethodPost, "/v1/oracle/analyzers/sync", map[string]any{"analyzers": baseline})
	var out2 map[string]int
	_ = json.Unmarshal(rec2.Body.Bytes(), &out2)
	if out2["updated"] != 0 || out2["notificationsCreated"] != 0 {
		t.Fatalf("identical sync must be no-op, got %+v", out2)
	}

	// 3) SAST ruleset update -> marks needsReverification without touching raw_json or revoking on-chain
	updatedSAST := append([]schema.AnalyzerVersionInfo(nil), baseline...)
	updatedSAST[1].RulesetHash = crypto.SHA256Hex([]byte("ruleset-SAST-v2"))
	rec3 := doJSON(t, mux, http.MethodPost, "/v1/oracle/analyzers/sync", map[string]any{"analyzers": updatedSAST})
	var out3 map[string]int
	_ = json.Unmarshal(rec3.Body.Bytes(), &out3)
	if out3["updated"] != 1 || out3["notificationsCreated"] != 1 {
		t.Fatalf("SAST update expected updated=1 notifications=1, got %+v", out3)
	}
	if monitor.revokeCalls != 0 {
		t.Fatalf("analyzer sync must NEVER revoke on-chain, got %d revoke calls", monitor.revokeCalls)
	}
	afterRaw, _ := store.GetCertificateRaw(context.Background(), certResp.CertHashSHA256)
	if string(afterRaw) != string(origRaw) {
		t.Fatal("analyzer sync must never mutate certificates.raw_json")
	}
	meta, _ := store.GetCertificateMetadata(context.Background(), certResp.CertHashSHA256)
	if !meta.NeedsReverification || meta.Revoked {
		t.Fatalf("expected needsReverification=true and revoked=false, got %+v", meta)
	}

	// 4) SBOM update -> emits notification for SBOM as well
	updatedSBOM := append([]schema.AnalyzerVersionInfo(nil), updatedSAST...)
	updatedSBOM[0].RulesetHash = crypto.SHA256Hex([]byte("trivy-db-v2"))
	rec4 := doJSON(t, mux, http.MethodPost, "/v1/oracle/analyzers/sync", map[string]any{"analyzers": updatedSBOM})
	var out4 map[string]int
	_ = json.Unmarshal(rec4.Body.Bytes(), &out4)
	if out4["updated"] != 1 || out4["notificationsCreated"] != 1 {
		t.Fatalf("SBOM update expected updated=1 notifications=1, got %+v", out4)
	}

	// 5) Repeat same SBOM sync -> no duplicate notifications
	rec5 := doJSON(t, mux, http.MethodPost, "/v1/oracle/analyzers/sync", map[string]any{"analyzers": updatedSBOM})
	var out5 map[string]int
	_ = json.Unmarshal(rec5.Body.Bytes(), &out5)
	if out5["notificationsCreated"] != 0 {
		t.Fatalf("duplicate notification created: %+v", out5)
	}

	// 6) List unread notifications for userA, then test anti-IDOR and mark read
	listRec := doJSON(t, mux, http.MethodGet, "/v1/notifications?userId="+testUserA+"&onlyUnread=true", nil)
	if listRec.Code != http.StatusOK {
		t.Fatalf("list notifications got %d: %s", listRec.Code, listRec.Body.String())
	}
	var listResp notificationListResponse
	_ = json.Unmarshal(listRec.Body.Bytes(), &listResp)
	if len(listResp.Items) != 2 {
		t.Fatalf("expected 2 unread notifications, got %d", len(listResp.Items))
	}

	notifID := listResp.Items[0].ID
	idorRec := doJSON(t, mux, http.MethodPost, "/v1/notifications/"+notifID+"/read", map[string]string{"userId": testUserB})
	if idorRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 IDOR on mark read, got %d", idorRec.Code)
	}

	readRec := doJSON(t, mux, http.MethodPost, "/v1/notifications/"+notifID+"/read", map[string]string{"userId": testUserA})
	if readRec.Code != http.StatusOK {
		t.Fatalf("mark read got %d: %s", readRec.Code, readRec.Body.String())
	}
	var marked schema.DeveloperNotification
	_ = json.Unmarshal(readRec.Body.Bytes(), &marked)
	if !marked.Read || marked.ReadAt == nil {
		t.Fatalf("expected read=true and readAt!=nil, got %+v", marked)
	}
}

func TestOracleCertificatesListLookupAndRawDownload(t *testing.T) {
	base := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)
	now := base
	ks := newTestKeySet(t)
	prover, monitor := &fakeProver{}, &fakeMonitor{}
	_, mux, _ := newAttestTestEnv(t, ks, prover, monitor, func() time.Time { return now })

	cert1, sbom1 := issueCertifiedJob(t, mux, ks, "job_cert_001", base, &now)
	now = base.Add(20 * time.Minute)
	cert2, _ := issueCertifiedJob(t, mux, ks, "job_cert_002", now, &now)

	// Paginate certificates with limit=1
	page1Rec := doJSON(t, mux, http.MethodGet, "/v1/certificates?userId="+testUserA+"&limit=1&owner=univpm&repo=demo-app", nil)
	if page1Rec.Code != http.StatusOK {
		t.Fatalf("list certs page 1 got %d: %s", page1Rec.Code, page1Rec.Body.String())
	}
	var page1 certificateListResponse
	_ = json.Unmarshal(page1Rec.Body.Bytes(), &page1)
	if len(page1.Items) != 1 || page1.Items[0].CertHashSHA256 != cert2.CertHashSHA256 || page1.NextCursor == "" {
		t.Fatalf("unexpected page 1: %+v", page1)
	}
	page2Rec := doJSON(t, mux, http.MethodGet, "/v1/certificates?userId="+testUserA+"&limit=1&cursor="+page1.NextCursor, nil)
	var page2 certificateListResponse
	_ = json.Unmarshal(page2Rec.Body.Bytes(), &page2)
	if len(page2.Items) != 1 || page2.Items[0].CertHashSHA256 != cert1.CertHashSHA256 {
		t.Fatalf("unexpected page 2: %+v", page2)
	}

	// Isolation: userB sees empty array []
	emptyRec := doJSON(t, mux, http.MethodGet, "/v1/certificates?userId="+testUserB, nil)
	if emptyRec.Code != http.StatusOK || !strings.Contains(emptyRec.Body.String(), `"items":[]`) {
		t.Fatalf("expected items:[] for userB, got %d %s", emptyRec.Code, emptyRec.Body.String())
	}

	// Lookup canonicalizes .git suffix
	lookupRec := doJSON(t, mux, http.MethodGet, "/v1/certificates/lookup?repoUrl="+testRepoURL+".git&commitSha="+testCommitSHA, nil)
	if lookupRec.Code != http.StatusOK {
		t.Fatalf("lookup got %d: %s", lookupRec.Code, lookupRec.Body.String())
	}
	var lookupSum schema.CertificateSummary
	_ = json.Unmarshal(lookupRec.Body.Bytes(), &lookupSum)
	if lookupSum.CertHashSHA256 != cert2.CertHashSHA256 {
		t.Fatalf("lookup returned %s, want latest %s", lookupSum.CertHashSHA256, cert2.CertHashSHA256)
	}

	// Lookup rejects SSRF and returns 404 on unknown commit
	if rec := doJSON(t, mux, http.MethodGet, "/v1/certificates/lookup?repoUrl=https://evil.com/a/b&commitSha="+testCommitSHA, nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 SSRF lookup, got %d", rec.Code)
	}
	if rec := doJSON(t, mux, http.MethodGet, "/v1/certificates/lookup?repoUrl="+testRepoURL+"&commitSha="+strings.Repeat("f", 40), nil); rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 unknown commit lookup, got %d", rec.Code)
	}

	// Raw certificate download preserves exact bytes and X-Content-SHA256
	rawCertRec := doJSON(t, mux, http.MethodGet, "/v1/certificates/"+cert1.CertHashSHA256, nil)
	if rawCertRec.Code != http.StatusOK {
		t.Fatalf("download raw cert got %d", rawCertRec.Code)
	}
	if hdr := rawCertRec.Header().Get("X-Content-SHA256"); hdr != cert1.CertHashSHA256 {
		t.Fatalf("X-Content-SHA256 mismatch: got %q want %q", hdr, cert1.CertHashSHA256)
	}
	if crypto.SHA256Hex(rawCertRec.Body.Bytes()) != cert1.CertHashSHA256 {
		t.Fatal("downloaded certificate bytes digest mismatch")
	}

	// Raw SBOM download preserves exact bytes and X-Content-SHA256
	rawSBOMRec := doJSON(t, mux, http.MethodGet, "/v1/certificates/"+cert1.CertHashSHA256+"/sbom", nil)
	if rawSBOMRec.Code != http.StatusOK {
		t.Fatalf("download raw sbom got %d", rawSBOMRec.Code)
	}
	if hdr := rawSBOMRec.Header().Get("X-Content-SHA256"); hdr != sbom1.SBOMHashSHA256 {
		t.Fatalf("SBOM X-Content-SHA256 mismatch: got %q want %q", hdr, sbom1.SBOMHashSHA256)
	}
	if crypto.SHA256Hex(rawSBOMRec.Body.Bytes()) != sbom1.SBOMHashSHA256 {
		t.Fatal("downloaded SBOM bytes digest mismatch")
	}

	// Metadata endpoint
	metaRec := doJSON(t, mux, http.MethodGet, "/v1/certificates/"+cert1.CertHashSHA256+"/metadata", nil)
	if metaRec.Code != http.StatusOK {
		t.Fatalf("metadata got %d", metaRec.Code)
	}
}

func TestOracleRevokeCertificateAndSecurity(t *testing.T) {
	base := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)
	now := base
	ks := newTestKeySet(t)
	wantRevTx := "0x" + strings.Repeat("99", 32)
	var failMonitor atomic.Bool
	prover := &fakeProver{}
	monitor := &fakeMonitor{
		revokeFn: func(_ context.Context, _, _, _ string) (string, error) {
			if failMonitor.Load() {
				return "", errors.New("besu unreachable")
			}
			return wantRevTx, nil
		},
	}
	_, mux, store := newAttestTestEnv(t, ks, prover, monitor, func() time.Time { return now })

	certResp, _ := issueCertifiedJob(t, mux, ks, "job_rev_0001", base, &now)
	path := "/v1/certificates/" + certResp.CertHashSHA256 + "/revoke"

	// 1) IDOR: userB cannot revoke userA's certificate
	if rec := doJSON(t, mux, http.MethodPost, path, map[string]string{"userId": testUserB, "reason": "unauthorized"}); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 IDOR revoke, got %d", rec.Code)
	}
	if monitor.revokeCalls != 0 {
		t.Fatal("IDOR must never call monitor.Revoke")
	}

	// 2) Bad reasons rejected
	if rec := doJSON(t, mux, http.MethodPost, path, map[string]string{"userId": testUserA, "reason": "ab"}); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 short reason, got %d", rec.Code)
	}
	if rec := doJSON(t, mux, http.MethodPost, path, map[string]string{"userId": testUserA, "reason": "bad\x00reason"}); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 null-byte reason, got %d", rec.Code)
	}

	for _, reason := range []string{"èè", strings.Repeat("è", 201)} {
		if rec := doJSON(t, mux, http.MethodPost, path, map[string]string{"userId": testUserA, "reason": reason}); rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for %d characters, got %d", len([]rune(reason)), rec.Code)
		}
	}

	// 3) Upstream monitor failure -> 502, certificate remains unrevoked
	failMonitor.Store(true)
	// 200 accented letters are 400 bytes: the limit counts characters, so the request reaches the monitor.
	longReason := strings.Repeat("è", 200)
	if rec := doJSON(t, mux, http.MethodPost, path, map[string]string{"userId": testUserA, "reason": longReason}); rec.Code != http.StatusBadGateway {
		t.Fatalf("expected a 200 character reason to reach the monitor, got %d: %s", rec.Code, rec.Body)
	}
	if rec := doJSON(t, mux, http.MethodPost, path, map[string]string{"userId": testUserA, "reason": "CVE critica rilevata"}); rec.Code != http.StatusBadGateway {
		t.Fatalf("expected 502 on monitor failure, got %d", rec.Code)
	}
	if meta, _ := store.GetCertificateMetadata(context.Background(), certResp.CertHashSHA256); meta.Revoked {
		t.Fatal("certificate must remain unrevoked after monitor 502")
	}

	// 4) Valid revocation by owner -> 200
	failMonitor.Store(false)
	okRec := doJSON(t, mux, http.MethodPost, path, map[string]string{"userId": testUserA, "reason": "CVE critica rilevata"})
	if okRec.Code != http.StatusOK {
		t.Fatalf("revoke got %d: %s", okRec.Code, okRec.Body.String())
	}
	var revResp revokeCertResponse
	_ = json.Unmarshal(okRec.Body.Bytes(), &revResp)
	if !revResp.Revoked || revResp.RevocationTxHash != wantRevTx || revResp.TxHash != certResp.TxHash {
		t.Fatalf("unexpected revoke resp: %+v", revResp)
	}
	if detail, _ := store.GetJobDetail(context.Background(), "job_rev_0001", testUserA); detail.State != schema.StateRevoked {
		t.Fatalf("expected job state REVOKED, got %s", detail.State)
	}
	validOnlyRec := doJSON(t, mux, http.MethodGet, "/v1/certificates?userId="+testUserA+"&onlyValid=true", nil)
	if !strings.Contains(validOnlyRec.Body.String(), `"items":[]`) {
		t.Fatalf("revoked certificate must be excluded from onlyValid=true: %s", validOnlyRec.Body.String())
	}

	// 5) Second revocation -> 409 CONFLICT
	callsBefore := monitor.revokeCalls
	if rec := doJSON(t, mux, http.MethodPost, path, map[string]string{"userId": testUserA, "reason": "second attempt"}); rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 on double revoke, got %d", rec.Code)
	}
	if monitor.revokeCalls != callsBefore {
		t.Fatal("double revoke must not call monitor.Revoke again")
	}
}

func TestHTTPMonitorClientRevoke(t *testing.T) {
	wantTx := "0x" + strings.Repeat("55", 32)
	var mode atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch mode.Load() {
		case 0:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"revoked":true,"txHash":"` + wantTx + `"}`))
		case 1:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"revoked":false,"txHash":"` + wantTx + `"}`))
		default:
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte(`{"error":"down","code":"UPSTREAM_ERROR"}`))
		}
	}))
	defer srv.Close()

	client := newHTTPMonitorClient(srv.URL, srv.Client())

	mode.Store(0)
	tx, err := client.Revoke(context.Background(), strings.Repeat("a", 64), "CVE", testUserA)
	if err != nil || tx != wantTx {
		t.Fatalf("mode 0 got tx=%q err=%v", tx, err)
	}

	mode.Store(1)
	if _, err := client.Revoke(context.Background(), strings.Repeat("a", 64), "CVE", testUserA); err == nil {
		t.Fatal("expected error when revoked=false")
	}

	mode.Store(2)
	if _, err := client.Revoke(context.Background(), strings.Repeat("a", 64), "CVE", testUserA); err == nil {
		t.Fatal("expected error on HTTP 502")
	}
}

func TestOracleRevokeOnChainButNotRecorded(t *testing.T) {
	base := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)
	now := base
	ks := newTestKeySet(t)
	revocationTx := "0x" + strings.Repeat("99", 32)
	var revokedOnChain bool
	monitor := &fakeMonitor{}
	monitor.revokeFn = func(context.Context, string, string, string) (string, error) {
		if revokedOnChain {
			return "", errors.New("already revoked")
		}
		revokedOnChain = true
		return revocationTx, nil
	}
	monitor.statusFn = func(context.Context, string) (schema.MonitorCertificateStatus, error) {
		return schema.MonitorCertificateStatus{Revoked: true, RevocationTxHash: revocationTx, RevocationReason: "CVE critica"}, nil
	}
	_, mux, store := newAttestTestEnv(t, ks, &fakeProver{}, monitor, func() time.Time { return now })
	certResp, _ := issueCertifiedJob(t, mux, ks, "job_rev_lost", base, &now)
	path := "/v1/certificates/" + certResp.CertHashSHA256 + "/revoke"
	body := map[string]string{"userId": testUserA, "reason": "CVE critica"}

	store.writeHook = func(context.Context, string) error { return errors.New("connection reset") }
	rec := doJSON(t, mux, http.MethodPost, path, body)
	if rec.Code != http.StatusBadGateway || !strings.Contains(rec.Body.String(), "UPSTREAM_ERROR") {
		t.Fatalf("got %d %s, want 502 UPSTREAM_ERROR", rec.Code, rec.Body)
	}

	store.writeHook = nil
	rec = doJSON(t, mux, http.MethodPost, path, body)
	var resp revokeCertResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil || rec.Code != http.StatusOK {
		t.Fatalf("repetition: got %d %s (%v), want 200", rec.Code, rec.Body, err)
	}
	if !resp.Revoked || resp.RevocationTxHash != revocationTx {
		t.Fatalf("unexpected revocation: %+v", resp)
	}
}
