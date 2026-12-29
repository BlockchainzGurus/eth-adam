package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"eth-adam/services/pkg/crypto"
	"eth-adam/services/pkg/schema"
)

type testKeySet struct {
	pub  map[schema.AnalyzerKind]ed25519.PublicKey
	priv map[schema.AnalyzerKind]ed25519.PrivateKey
}

func newTestKeySet(t *testing.T) testKeySet {
	t.Helper()
	ks := testKeySet{
		pub:  make(map[schema.AnalyzerKind]ed25519.PublicKey, 4),
		priv: make(map[schema.AnalyzerKind]ed25519.PrivateKey, 4),
	}
	for _, kind := range requiredAttestationKinds {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("keygen %s: %v", kind, err)
		}
		ks.pub[kind] = pub
		ks.priv[kind] = priv
	}
	return ks
}

func writeTestPubPEM(t *testing.T, dir, filename string, pub any) {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatalf("marshal public key %s: %v", filename, err)
	}
	data := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	if err := os.WriteFile(filepath.Join(dir, filename), data, 0o600); err != nil {
		t.Fatalf("write %s: %v", filename, err)
	}
}

func makeSignedRawAtt(
	t *testing.T,
	ks testKeySet,
	jobID string,
	kind schema.AnalyzerKind,
	verdict schema.Verdict,
	engineVersion string,
	issuedAtStr string,
) rawAnalyzerAttestation {
	t.Helper()
	ts, err := time.Parse(time.RFC3339Nano, issuedAtStr)
	if err != nil {
		t.Fatalf("parse issuedAt %q: %v", issuedAtStr, err)
	}
	signed, err := crypto.SignAttestation(schema.AnalyzerAttestation{
		JobID:            jobID,
		Kind:             kind,
		EngineVersion:    engineVersion,
		RulesetHash:      crypto.SHA256Hex([]byte("ruleset-" + string(kind))),
		CommitSHA:        testCommitSHA,
		SourceDigest:     testSourceHash,
		Verdict:          verdict,
		ReportHashSHA256: crypto.SHA256Hex([]byte("report-" + string(kind))),
		IssuedAt:         ts.UTC(),
	}, ks.priv[kind])
	if err != nil {
		t.Fatalf("sign %s: %v", kind, err)
	}
	return rawAnalyzerAttestation{
		JobID:            signed.JobID,
		Kind:             signed.Kind,
		EngineVersion:    signed.EngineVersion,
		RulesetHash:      signed.RulesetHash,
		CommitSHA:        signed.CommitSHA,
		SourceDigest:     signed.SourceDigest,
		Verdict:          signed.Verdict,
		ReportHashSHA256: signed.ReportHashSHA256,
		IssuedAt:         issuedAtStr,
		Signature:        signed.Signature,
	}
}

func makeTestSBOM(verdict schema.Verdict) schema.SBOMDocument {
	raw := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"commitSha":"` + testCommitSHA + `"}}`)
	return schema.SBOMDocument{
		SBOMHashSHA256:  crypto.SHA256Hex(raw),
		FormatCycloneDX: "1.6",
		CommitSHA:       testCommitSHA,
		SBOMVerdict:     verdict,
		EngineVersion:   "syft-1.20.0+trivy-0.60.0",
		RulesetHash:     crypto.SHA256Hex([]byte("trivy-db")),
		RawJSON:         raw,
	}
}

// makeSBOMAtt signs the attestation of sbom-gen for sbom.
func makeSBOMAtt(t *testing.T, ks testKeySet, jobID string, sbom schema.SBOMDocument, issuedAtStr string) rawAnalyzerAttestation {
	t.Helper()
	ts, err := time.Parse(time.RFC3339Nano, issuedAtStr)
	if err != nil {
		t.Fatalf("parse issuedAt %q: %v", issuedAtStr, err)
	}
	signed, err := crypto.SignAttestation(schema.AnalyzerAttestation{
		JobID:            jobID,
		Kind:             schema.AnalyzerSBOM,
		EngineVersion:    sbom.EngineVersion,
		RulesetHash:      sbom.RulesetHash,
		CommitSHA:        testCommitSHA,
		SourceDigest:     testSourceHash,
		Verdict:          sbom.SBOMVerdict,
		ReportHashSHA256: sbom.SBOMHashSHA256,
		IssuedAt:         ts.UTC(),
	}, ks.priv[schema.AnalyzerSBOM])
	if err != nil {
		t.Fatalf("sign SBOM: %v", err)
	}
	raw := rawAnalyzerAttestation{
		JobID:            signed.JobID,
		Kind:             signed.Kind,
		EngineVersion:    signed.EngineVersion,
		RulesetHash:      signed.RulesetHash,
		CommitSHA:        signed.CommitSHA,
		SourceDigest:     signed.SourceDigest,
		Verdict:          signed.Verdict,
		ReportHashSHA256: signed.ReportHashSHA256,
		IssuedAt:         issuedAtStr,
		Signature:        signed.Signature,
	}
	return raw
}

func makeTestAttestPayload(jobID string, _ testKeySet, sbom schema.SBOMDocument, atts []rawAnalyzerAttestation) oracleAttestRequest {
	return oracleAttestRequest{
		Job: schema.AnalysisJob{
			JobID:              jobID,
			CanonicalRepoURL:   testRepoURL,
			Owner:              "univpm",
			Repo:               "demo-app",
			CommitSHA:          testCommitSHA,
			SourceDigestSHA256: testSourceHash,
			State:              schema.StateAggregating,
		},
		SBOM:         sbom,
		Attestations: atts,
	}
}

type fakeProver struct {
	fn    func(ctx context.Context, req schema.ProofRequest) (schema.ProofArtifact, error)
	calls int
}

func (f *fakeProver) Prove(ctx context.Context, req schema.ProofRequest) (schema.ProofArtifact, error) {
	f.calls++
	if f.fn != nil {
		return f.fn(ctx, req)
	}
	return schema.ProofArtifact{
		Mode:         "noir",
		ProofBytes:   []byte{0xde, 0xad, 0xbe, 0xef},
		PublicInputs: []byte{0x01, 0x02, 0x03, 0x04},
		ValidLocally: true,
	}, nil
}

type fakeMonitor struct {
	fn          func(ctx context.Context, req schema.MonitorEnforceRequest) (string, error)
	revokeFn    func(ctx context.Context, certHash, reason, revokedBy string) (string, error)
	statusFn    func(ctx context.Context, certHash string) (schema.MonitorCertificateStatus, error)
	calls       int
	revokeCalls int
	statusCalls atomic.Int32
}

func (f *fakeMonitor) CertificateStatus(ctx context.Context, certHash string) (schema.MonitorCertificateStatus, error) {
	f.statusCalls.Add(1)
	if f.statusFn != nil {
		return f.statusFn(ctx, certHash)
	}
	return schema.MonitorCertificateStatus{}, errors.New("no Besu node answered")
}

func (f *fakeMonitor) Enforce(ctx context.Context, req schema.MonitorEnforceRequest) (string, error) {
	f.calls++
	if f.fn != nil {
		return f.fn(ctx, req)
	}
	return "0x" + strings.Repeat("ab", 32), nil
}

func (f *fakeMonitor) Revoke(ctx context.Context, certHash, reason, revokedBy string) (string, error) {
	f.revokeCalls++
	if f.revokeFn != nil {
		return f.revokeFn(ctx, certHash, reason, revokedBy)
	}
	return "0x" + strings.Repeat("cd", 32), nil
}

func newAttestTestEnv(
	t *testing.T,
	ks testKeySet,
	prover zkProverClient,
	monitor monitorClient,
	nowFn func() time.Time,
) (*oracleServer, *http.ServeMux, *memoryStore) {
	t.Helper()
	store := newMemoryStore()
	store.nowFn = nowFn
	srv := &oracleServer{
		cfg: oracleConfig{
			CertValidity:    90 * 24 * time.Hour,
			ConfirmationTTL: 15 * time.Minute,
			AnalysisTimeout: 5 * time.Minute,
		},
		store:   store,
		pubKeys: ks.pub,
		bundles: newBundleCache(),
		prover:  prover,
		monitor: monitor,
		nowFn:   nowFn,
	}
	return srv, newOracleMux(false, srv), store
}

func prepareJobForAttest(t *testing.T, mux *http.ServeMux, jobID string, base time.Time, now *time.Time) {
	t.Helper()
	*now = base
	if rec := doJSON(t, mux, http.MethodPost, "/v1/jobs", makeCreatePayload(jobID, testUserA, base.Add(15*time.Minute))); rec.Code != http.StatusCreated {
		t.Fatalf("create job: %d %s", rec.Code, rec.Body.String())
	}
	*now = base.Add(6 * time.Minute)
	if rec := doJSON(t, mux, http.MethodPatch, "/v1/jobs/"+jobID, map[string]any{"state": "FETCHING"}); rec.Code != http.StatusOK {
		t.Fatalf("patch FETCHING: %d %s", rec.Code, rec.Body.String())
	}
	*now = base.Add(7 * time.Minute)
	if rec := doJSON(t, mux, http.MethodPatch, "/v1/jobs/"+jobID, map[string]any{
		"state":              "ANALYZING",
		"sourceDigestSha256": testSourceHash,
	}); rec.Code != http.StatusOK {
		t.Fatalf("patch ANALYZING: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doJSON(t, mux, http.MethodPatch, "/v1/jobs/"+jobID, map[string]any{"state": "AGGREGATING"}); rec.Code != http.StatusOK {
		t.Fatalf("patch AGGREGATING: %d %s", rec.Code, rec.Body.String())
	}
}

func TestLoadOracleAnalyzerPublicKeys(t *testing.T) {
	ks := newTestKeySet(t)

	t.Run("valid keys", func(t *testing.T) {
		dir := t.TempDir()
		for _, kind := range requiredAttestationKinds {
			writeTestPubPEM(t, dir, analyzerPublicKeyFiles[kind], ks.pub[kind])
		}
		got, err := loadAnalyzerPublicKeys(dir)
		if err != nil {
			t.Fatalf("expected keys to load, got: %v", err)
		}
		for _, kind := range requiredAttestationKinds {
			if !got[kind].Equal(ks.pub[kind]) {
				t.Fatalf("key mismatch for %s", kind)
			}
		}
	})

	t.Run("empty dir", func(t *testing.T) {
		if _, err := loadAnalyzerPublicKeys("  "); err == nil {
			t.Fatal("expected error for empty KEYS_DIR")
		}
	})

	t.Run("missing file", func(t *testing.T) {
		dir := t.TempDir()
		writeTestPubPEM(t, dir, "sast.pub", ks.pub[schema.AnalyzerSAST])
		if _, err := loadAnalyzerPublicKeys(dir); err == nil {
			t.Fatal("expected error when dast.pub/llm.pub are missing")
		}
	})

	t.Run("invalid PEM", func(t *testing.T) {
		dir := t.TempDir()
		for _, kind := range requiredAttestationKinds {
			_ = os.WriteFile(filepath.Join(dir, analyzerPublicKeyFiles[kind]), []byte("bad"), 0o600)
		}
		if _, err := loadAnalyzerPublicKeys(dir); err == nil {
			t.Fatal("expected error for invalid PEM")
		}
	})

	t.Run("non-ed25519 rejected", func(t *testing.T) {
		dir := t.TempDir()
		ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("ecdsa keygen: %v", err)
		}
		for _, kind := range requiredAttestationKinds {
			writeTestPubPEM(t, dir, analyzerPublicKeyFiles[kind], &ecKey.PublicKey)
		}
		if _, err := loadAnalyzerPublicKeys(dir); err == nil {
			t.Fatal("expected error for ECDSA key")
		}
	})
}

func TestOracleAttestHappyPathAndBundleNanoseconds(t *testing.T) {
	base := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)
	now := base
	ks := newTestKeySet(t)

	expectedIssued := map[schema.AnalyzerKind]string{
		schema.AnalyzerSAST: "2026-12-26T10:06:30.123456789Z",
		schema.AnalyzerDAST: "2026-12-26T10:06:45.5Z",
		schema.AnalyzerLLM:  "2026-12-26T10:07:00Z",
		schema.AnalyzerSBOM: "2026-12-26T10:06:15Z",
	}
	wantTxHash := "0x" + strings.Repeat("ef", 32)
	wantConfirmedAt := base.Add(6 * time.Minute)

	var srvRef *oracleServer
	prover := &fakeProver{
		fn: func(_ context.Context, req schema.ProofRequest) (schema.ProofArtifact, error) {
			// Simulate zk-prover fetching GET /v1/oracle/jobs/{jobId}/verification-bundle on :8444.
			bundleMux := http.NewServeMux()
			bundleMux.HandleFunc(bundleRoute, srvRef.handleGetVerificationBundle)
			bRec := doJSON(t, bundleMux, http.MethodGet, "/v1/oracle/jobs/"+req.JobID+"/verification-bundle", nil)
			if bRec.Code != http.StatusOK {
				t.Fatalf("bundle fetch got %d: %s", bRec.Code, bRec.Body.String())
			}

			var rawMap map[string]any
			if err := json.Unmarshal(bRec.Body.Bytes(), &rawMap); err != nil {
				t.Fatalf("decode raw bundle: %v", err)
			}
			if len(rawMap) != 11 {
				t.Fatalf("bundle must contain exactly 11 fields, got %d: %v", len(rawMap), rawMap)
			}

			rawAtts := rawMap["attestations"].([]any)
			if len(rawAtts) != 4 {
				t.Fatalf("expected 4 attestations, got %d", len(rawAtts))
			}
			for _, item := range rawAtts {
				m := item.(map[string]any)
				if len(m) != 10 {
					t.Fatalf("attestation must contain exactly 10 fields, got %d: %v", len(m), m)
				}
				kind := schema.AnalyzerKind(m["kind"].(string))
				gotIssued := m["issuedAt"].(string)
				if gotIssued != expectedIssued[kind] {
					t.Fatalf("issuedAt drift for %s: got %q, want %q", kind, gotIssued, expectedIssued[kind])
				}
				// Re-verify Ed25519 signature directly from the wire strings (same payload as Rust).
				sigBytes, err := base64.StdEncoding.DecodeString(m["signature"].(string))
				if err != nil {
					t.Fatalf("decode base64 sig: %v", err)
				}
				payload := strings.Join([]string{
					m["jobId"].(string),
					m["kind"].(string),
					m["engineVersion"].(string),
					m["rulesetHash"].(string),
					m["commitSha"].(string),
					m["sourceDigest"].(string),
					m["verdict"].(string),
					m["reportHashSha256"].(string),
					gotIssued,
				}, "\n")
				if !ed25519.Verify(ks.pub[kind], []byte(payload), sigBytes) {
					t.Fatalf("Ed25519 verification failed on served bundle for %s", kind)
				}
			}
			return schema.ProofArtifact{
				Mode:         "noir",
				ProofBytes:   []byte("ultraproof"),
				PublicInputs: []byte("inputs"),
				ValidLocally: true,
			}, nil
		},
	}

	monitor := &fakeMonitor{
		fn: func(_ context.Context, req schema.MonitorEnforceRequest) (string, error) {
			if !req.Job.CreatedAt.Equal(wantConfirmedAt) {
				t.Fatalf("monitor must receive confirmedAt (%s) as Job.CreatedAt, got %s", wantConfirmedAt, req.Job.CreatedAt)
			}
			if crypto.SHA256Hex(req.CertRawJSON) != req.CertHashSHA256 {
				t.Fatal("certRawJson SHA-256 mismatch sent to monitor")
			}
			maxAllowed := now.Truncate(time.Second).Add(90*24*time.Hour - certExpirationSafetyMargin)
			if req.Job.ExpiresAt.After(maxAllowed) {
				t.Fatalf("expiresAt %s lacks safety margin (max %s)", req.Job.ExpiresAt, maxAllowed)
			}
			return wantTxHash, nil
		},
	}

	srv, mux, store := newAttestTestEnv(t, ks, prover, monitor, func() time.Time { return now })
	srvRef = srv

	prepareJobForAttest(t, mux, "job_att_0001", base, &now)
	sbom := makeTestSBOM(schema.VerdictPass)
	atts := []rawAnalyzerAttestation{
		makeSignedRawAtt(t, ks, "job_att_0001", schema.AnalyzerLLM, schema.VerdictPass, "gemini-3.5-flash-lite", expectedIssued[schema.AnalyzerLLM]),
		makeSignedRawAtt(t, ks, "job_att_0001", schema.AnalyzerSAST, schema.VerdictPass, "semgrep-1.100+bandit-1.8", expectedIssued[schema.AnalyzerSAST]),
		makeSignedRawAtt(t, ks, "job_att_0001", schema.AnalyzerDAST, schema.VerdictPass, "zap-2.16.0", expectedIssued[schema.AnalyzerDAST]),
		makeSBOMAtt(t, ks, "job_att_0001", sbom, expectedIssued[schema.AnalyzerSBOM]),
	}

	rec := doJSON(t, mux, http.MethodPost, "/v1/oracle/attest", makeTestAttestPayload("job_att_0001", ks, sbom, atts))
	if rec.Code != http.StatusOK {
		t.Fatalf("attest got %d: %s", rec.Code, rec.Body.String())
	}
	var resp oracleAttestResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode attest resp: %v", err)
	}
	if resp.State != "CERTIFIED" || resp.TxHash != wantTxHash || resp.CertHashSHA256 == "" {
		t.Fatalf("unexpected response: %+v", resp)
	}
	if prover.calls != 1 || monitor.calls != 1 {
		t.Fatalf("expected prover=1 monitor=1, got prover=%d monitor=%d", prover.calls, monitor.calls)
	}
	if cert, ok := store.certs[resp.CertHashSHA256]; !ok || crypto.SHA256Hex(cert.CertRawJSON) != resp.CertHashSHA256 {
		t.Fatal("certificate raw_json not persisted intact")
	}

	// Bundle cache must be cleaned up after /attest returns.
	bundleMux := http.NewServeMux()
	bundleMux.HandleFunc(bundleRoute, srv.handleGetVerificationBundle)
	afterRec := doJSON(t, bundleMux, http.MethodGet, "/v1/oracle/jobs/job_att_0001/verification-bundle", nil)
	if afterRec.Code != http.StatusNotFound {
		t.Fatalf("expected bundle cache cleanup (404), got %d", afterRec.Code)
	}
}

func TestOracleAttestLegitimateFailReturns200Rejected(t *testing.T) {
	base := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)
	now := base
	ks := newTestKeySet(t)

	t.Run("SAST FAIL cannot be overridden by LLM PASS", func(t *testing.T) {
		prover, monitor := &fakeProver{}, &fakeMonitor{}
		_, mux, store := newAttestTestEnv(t, ks, prover, monitor, func() time.Time { return now })
		prepareJobForAttest(t, mux, "job_fail_sast", base, &now)

		atts := []rawAnalyzerAttestation{
			makeSignedRawAtt(t, ks, "job_fail_sast", schema.AnalyzerSAST, schema.VerdictFail, "semgrep-1.100", "2026-12-26T10:07:00Z"),
			makeSignedRawAtt(t, ks, "job_fail_sast", schema.AnalyzerDAST, schema.VerdictPass, "zap-2.16.0", "2026-12-26T10:07:00Z"),
			makeSignedRawAtt(t, ks, "job_fail_sast", schema.AnalyzerLLM, schema.VerdictPass, "gemini-3.5-flash-lite", "2026-12-26T10:07:00Z"),
			makeSBOMAtt(t, ks, "job_fail_sast", makeTestSBOM(schema.VerdictPass), "2026-12-26T10:07:00Z"),
		}
		rec := doJSON(t, mux, http.MethodPost, "/v1/oracle/attest", makeTestAttestPayload("job_fail_sast", ks, makeTestSBOM(schema.VerdictPass), atts))
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 REJECTED, got %d: %s", rec.Code, rec.Body.String())
		}
		var resp oracleAttestResponse
		_ = json.Unmarshal(rec.Body.Bytes(), &resp)
		if resp.State != "REJECTED" || resp.RejectionReason == "" {
			t.Fatalf("unexpected resp: %+v", resp)
		}
		if prover.calls != 0 || monitor.calls != 0 || len(store.certs) != 0 {
			t.Fatalf("prover/monitor/certs must stay empty: prover=%d monitor=%d certs=%d", prover.calls, monitor.calls, len(store.certs))
		}
		if len(store.attestations["job_fail_sast"]) != 4 {
			t.Fatal("expected rejected attestations to be persisted")
		}
	})

	t.Run("SBOM FAIL rejects without calling prover or monitor", func(t *testing.T) {
		prover, monitor := &fakeProver{}, &fakeMonitor{}
		_, mux, store := newAttestTestEnv(t, ks, prover, monitor, func() time.Time { return now })
		prepareJobForAttest(t, mux, "job_fail_sbom", base, &now)

		atts := []rawAnalyzerAttestation{
			makeSignedRawAtt(t, ks, "job_fail_sbom", schema.AnalyzerSAST, schema.VerdictPass, "semgrep-1.100", "2026-12-26T10:07:00Z"),
			makeSignedRawAtt(t, ks, "job_fail_sbom", schema.AnalyzerDAST, schema.VerdictPass, "zap-2.16.0", "2026-12-26T10:07:00Z"),
			makeSignedRawAtt(t, ks, "job_fail_sbom", schema.AnalyzerLLM, schema.VerdictPass, "gemini-3.5-flash-lite", "2026-12-26T10:07:00Z"),
			makeSBOMAtt(t, ks, "job_fail_sbom", makeTestSBOM(schema.VerdictFail), "2026-12-26T10:07:00Z"),
		}
		rec := doJSON(t, mux, http.MethodPost, "/v1/oracle/attest", makeTestAttestPayload("job_fail_sbom", ks, makeTestSBOM(schema.VerdictFail), atts))
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 REJECTED, got %d", rec.Code)
		}
		if prover.calls != 0 || monitor.calls != 0 || len(store.certs) != 0 {
			t.Fatal("prover/monitor/certs must remain unused on SBOM FAIL")
		}
	})
}

func TestOracleAttestMonitorSafetyViolationLeavesNoOrphanCert(t *testing.T) {
	base := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)
	now := base
	ks := newTestKeySet(t)
	prover := &fakeProver{}
	monitor := &fakeMonitor{
		fn: func(_ context.Context, _ schema.MonitorEnforceRequest) (string, error) {
			return "", &monitorSafetyError{reason: "noir freshness expired"}
		},
	}
	_, mux, store := newAttestTestEnv(t, ks, prover, monitor, func() time.Time { return now })
	prepareJobForAttest(t, mux, "job_mon_412", base, &now)

	atts := []rawAnalyzerAttestation{
		makeSignedRawAtt(t, ks, "job_mon_412", schema.AnalyzerSAST, schema.VerdictPass, "semgrep-1.100", "2026-12-26T10:07:00Z"),
		makeSignedRawAtt(t, ks, "job_mon_412", schema.AnalyzerDAST, schema.VerdictPass, "zap-2.16.0", "2026-12-26T10:07:00Z"),
		makeSignedRawAtt(t, ks, "job_mon_412", schema.AnalyzerLLM, schema.VerdictPass, "gemini-3.5-flash-lite", "2026-12-26T10:07:00Z"),
		makeSBOMAtt(t, ks, "job_mon_412", makeTestSBOM(schema.VerdictPass), "2026-12-26T10:07:00Z"),
	}
	rec := doJSON(t, mux, http.MethodPost, "/v1/oracle/attest", makeTestAttestPayload("job_mon_412", ks, makeTestSBOM(schema.VerdictPass), atts))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 REJECTED, got %d: %s", rec.Code, rec.Body.String())
	}
	var resp oracleAttestResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &resp)
	// La riga scritta prima dell'ancoraggio resta senza tx_hash e nessuna lettura la espone.
	if resp.State != "REJECTED" || len(store.certRecords) != 0 {
		t.Fatalf("expected REJECTED with no visible cert, got state=%s certs=%d", resp.State, len(store.certRecords))
	}
}

func TestOracleAttestStoresCertificateBeforeAnchoring(t *testing.T) {
	base := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)
	now := base
	ks := newTestKeySet(t)
	monitor := &fakeMonitor{}
	_, mux, store := newAttestTestEnv(t, ks, &fakeProver{}, monitor, func() time.Time { return now })
	calls := 0
	monitor.fn = func(ctx context.Context, req schema.MonitorEnforceRequest) (string, error) {
		calls++
		pending, ok := store.certs[req.CertHashSHA256]
		if !ok {
			t.Fatal("certificate not stored before anchoring")
		}
		if string(pending.CertRawJSON) != string(req.CertRawJSON) || string(pending.ZKProofPayload) != string(req.Proof.ProofBytes) {
			t.Fatal("stored certificate differs from the one sent to the monitor")
		}
		if pending.Doc.JobID != "job_pending_1" || pending.Doc.SBOMHashSHA256 != req.SBOMHashSHA256 {
			t.Fatalf("incomplete certificate document: %+v", pending.Doc)
		}
		if _, err := store.GetCertificateMetadata(ctx, req.CertHashSHA256); !errors.Is(err, errNotFound) {
			t.Fatalf("pending certificate must be invisible, got %v", err)
		}
		return "0x" + strings.Repeat("ab", 32), nil
	}

	issueCertifiedJob(t, mux, ks, "job_pending_1", base, &now)
	if calls != 1 {
		t.Fatalf("monitor calls = %d", calls)
	}
}

func TestOracleAttestSecurityAttacks(t *testing.T) {
	base := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)
	now := base
	ks := newTestKeySet(t)
	prover, monitor := &fakeProver{}, &fakeMonitor{}
	_, mux, store := newAttestTestEnv(t, ks, prover, monitor, func() time.Time { return now })
	prepareJobForAttest(t, mux, "job_sec_att", base, &now)

	validAtts := func(jobID string) []rawAnalyzerAttestation {
		return []rawAnalyzerAttestation{
			makeSignedRawAtt(t, ks, jobID, schema.AnalyzerSAST, schema.VerdictPass, "semgrep-1.100", "2026-12-26T10:07:00Z"),
			makeSignedRawAtt(t, ks, jobID, schema.AnalyzerDAST, schema.VerdictPass, "zap-2.16.0", "2026-12-26T10:07:00Z"),
			makeSignedRawAtt(t, ks, jobID, schema.AnalyzerLLM, schema.VerdictPass, "gemini-3.5-flash-lite", "2026-12-26T10:07:00Z"),
			makeSBOMAtt(t, ks, jobID, makeTestSBOM(schema.VerdictPass), "2026-12-26T10:07:00Z"),
		}
	}

	t.Run("forged Ed25519 signature rejected", func(t *testing.T) {
		atts := validAtts("job_sec_att")
		atts[0].Signature = append([]byte(nil), atts[0].Signature...)
		atts[0].Signature[0] ^= 0xff
		rec := doJSON(t, mux, http.MethodPost, "/v1/oracle/attest", makeTestAttestPayload("job_sec_att", ks, makeTestSBOM(schema.VerdictPass), atts))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 on forged sig, got %d", rec.Code)
		}
	})

	t.Run("cross-job replay rejected", func(t *testing.T) {
		atts := validAtts("job_other_99")
		rec := doJSON(t, mux, http.MethodPost, "/v1/oracle/attest", makeTestAttestPayload("job_sec_att", ks, makeTestSBOM(schema.VerdictPass), atts))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 on cross-job replay, got %d", rec.Code)
		}
	})

	t.Run("non-UTC offset rejected", func(t *testing.T) {
		atts := validAtts("job_sec_att")
		atts[0] = makeSignedRawAtt(t, ks, "job_sec_att", schema.AnalyzerSAST, schema.VerdictPass, "semgrep-1.100", "2026-12-26T11:07:00+01:00")
		rec := doJSON(t, mux, http.MethodPost, "/v1/oracle/attest", makeTestAttestPayload("job_sec_att", ks, makeTestSBOM(schema.VerdictPass), atts))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 on +01:00 offset, got %d", rec.Code)
		}
	})

	t.Run("engineVersion over 64 bytes rejected", func(t *testing.T) {
		atts := validAtts("job_sec_att")
		atts[0] = makeSignedRawAtt(t, ks, "job_sec_att", schema.AnalyzerSAST, schema.VerdictPass, strings.Repeat("v", 65), "2026-12-26T10:07:00Z")
		rec := doJSON(t, mux, http.MethodPost, "/v1/oracle/attest", makeTestAttestPayload("job_sec_att", ks, makeTestSBOM(schema.VerdictPass), atts))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 on engineVersion > 64 bytes, got %d", rec.Code)
		}
	})

	t.Run("tampered sbom rawJson rejected", func(t *testing.T) {
		sbom := makeTestSBOM(schema.VerdictPass)
		sbom.RawJSON = append(sbom.RawJSON, ' ')
		rec := doJSON(t, mux, http.MethodPost, "/v1/oracle/attest", makeTestAttestPayload("job_sec_att", ks, sbom, validAtts("job_sec_att")))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 on tampered sbom rawJson, got %d", rec.Code)
		}
	})

	t.Run("sbom replaced after the signature rejected", func(t *testing.T) {
		sbom := makeTestSBOM(schema.VerdictPass)
		sbom.RawJSON = append(sbom.RawJSON, ' ')
		sbom.SBOMHashSHA256 = crypto.SHA256Hex(sbom.RawJSON)
		rec := doJSON(t, mux, http.MethodPost, "/v1/oracle/attest", makeTestAttestPayload("job_sec_att", ks, sbom, validAtts("job_sec_att")))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 on an SBOM that sbom-gen did not sign, got %d", rec.Code)
		}
	})

	t.Run("sbom verdict, engine or ruleset other than the signed ones rejected", func(t *testing.T) {
		for name, change := range map[string]func(*schema.SBOMDocument){
			"verdict": func(d *schema.SBOMDocument) { d.SBOMVerdict = schema.VerdictPass },
			"engine":  func(d *schema.SBOMDocument) { d.EngineVersion = "syft-9.9.9" },
			"ruleset": func(d *schema.SBOMDocument) { d.RulesetHash = crypto.SHA256Hex([]byte("other")) },
		} {
			signed := makeTestSBOM(schema.VerdictFail)
			atts := validAtts("job_sec_att")
			atts[3] = makeSBOMAtt(t, ks, "job_sec_att", signed, "2026-12-26T10:07:00Z")
			sent := signed
			change(&sent)
			rec := doJSON(t, mux, http.MethodPost, "/v1/oracle/attest", makeTestAttestPayload("job_sec_att", ks, sent, atts))
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("%s: got %d, want 400", name, rec.Code)
			}
		}
	})

	t.Run("missing sbom attestation rejected", func(t *testing.T) {
		rec := doJSON(t, mux, http.MethodPost, "/v1/oracle/attest", makeTestAttestPayload("job_sec_att", ks, makeTestSBOM(schema.VerdictPass), validAtts("job_sec_att")[:3]))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 without the SBOM attestation, got %d", rec.Code)
		}
	})

	t.Run("missing job returns 404", func(t *testing.T) {
		rec := doJSON(t, mux, http.MethodPost, "/v1/oracle/attest", makeTestAttestPayload("job_missing_1", ks, makeTestSBOM(schema.VerdictPass), validAtts("job_missing_1")))
		if rec.Code != http.StatusNotFound {
			t.Fatalf("expected 404 on missing job, got %d", rec.Code)
		}
	})

	t.Run("terminal job returns 409", func(t *testing.T) {
		_ = store.TransitionJobInternal(context.Background(), "job_sec_att", []schema.JobState{schema.StateAggregating}, schema.StateRejected, "done")
		rec := doJSON(t, mux, http.MethodPost, "/v1/oracle/attest", makeTestAttestPayload("job_sec_att", ks, makeTestSBOM(schema.VerdictPass), validAtts("job_sec_att")))
		if rec.Code != http.StatusConflict {
			t.Fatalf("expected 409 on terminal job, got %d", rec.Code)
		}
	})

	if prover.calls != 0 || monitor.calls != 0 {
		t.Fatalf("no attack may reach prover or monitor: prover=%d monitor=%d", prover.calls, monitor.calls)
	}
}

func TestHTTPZKProverClientFIFOSemaphoreAnd503Retry(t *testing.T) {
	req := schema.ProofRequest{
		JobID:        "job_prover_01",
		Owner:        "univpm",
		Repo:         "demo-app",
		CommitSHA:    testCommitSHA,
		SourceDigest: testSourceHash,
		CertHash:     testSourceHash,
		SBOMHash:     testSourceHash,
	}
	okResp := `{"mode":"noir","attestation":{},"proof_hex":"0xdeadbeef","public_inputs_hex":"0x0102","data_hash_hex":"0x0304","valid_locally":true}`

	t.Run("FIFO semaphore serializes concurrent requests", func(t *testing.T) {
		var inFlight atomic.Int32
		var sawOverlap atomic.Bool
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if inFlight.Add(1) > 1 {
				sawOverlap.Store(true)
				inFlight.Add(-1)
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			time.Sleep(30 * time.Millisecond)
			inFlight.Add(-1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(okResp))
		}))
		defer srv.Close()

		client := newHTTPZKProverClient(srv.URL, srv.Client())
		client.retryDelay = 10 * time.Millisecond

		var wg sync.WaitGroup
		wg.Add(2)
		errs := make(chan error, 2)
		for range 2 {
			go func() {
				defer wg.Done()
				_, err := client.Prove(context.Background(), req)
				errs <- err
			}()
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			if err != nil {
				t.Fatalf("unexpected prover error: %v", err)
			}
		}
		if sawOverlap.Load() {
			t.Fatal("FIFO semaphore allowed concurrent requests to zk-prover")
		}
	})

	t.Run("single retry recovers from transient 503", func(t *testing.T) {
		var attempts atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if attempts.Add(1) == 1 {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(okResp))
		}))
		defer srv.Close()

		client := newHTTPZKProverClient(srv.URL, srv.Client())
		client.retryDelay = 10 * time.Millisecond
		art, err := client.Prove(context.Background(), req)
		if err != nil || !art.ValidLocally || attempts.Load() != 2 {
			t.Fatalf("expected 503 retry recovery, got err=%v attempts=%d", err, attempts.Load())
		}
	})
}

func TestHTTPMonitorClientEnforceResponses(t *testing.T) {
	wantTx := "0x" + strings.Repeat("12", 32)
	var status atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		code := int(status.Load())
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		switch code {
		case http.StatusOK:
			_, _ = w.Write([]byte(`{"decision":"ALLOW_ANCHOR","txHash":"` + wantTx + `"}`))
		case http.StatusPreconditionFailed:
			_, _ = w.Write([]byte(`{"error":"expired attestation","code":"SAFETY_VIOLATION"}`))
		default:
			_, _ = w.Write([]byte(`{"error":"upstream failed","code":"UPSTREAM_ERROR"}`))
		}
	}))
	defer srv.Close()

	client := newHTTPMonitorClient(srv.URL, srv.Client())

	status.Store(http.StatusOK)
	tx, err := client.Enforce(context.Background(), schema.MonitorEnforceRequest{})
	if err != nil || tx != wantTx {
		t.Fatalf("200 got tx=%q err=%v", tx, err)
	}

	status.Store(http.StatusPreconditionFailed)
	_, err = client.Enforce(context.Background(), schema.MonitorEnforceRequest{})
	if !errors.Is(err, errMonitorSafetyViolation) {
		t.Fatalf("412 expected errMonitorSafetyViolation, got %v", err)
	}

	status.Store(http.StatusBadGateway)
	if _, err := client.Enforce(context.Background(), schema.MonitorEnforceRequest{}); err == nil || errors.Is(err, errMonitorSafetyViolation) {
		t.Fatalf("502 expected generic upstream error, got %v", err)
	}
}
