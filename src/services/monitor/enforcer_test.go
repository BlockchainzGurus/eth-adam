package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"

	"eth-adam/services/pkg/crypto"
	"eth-adam/services/pkg/schema"
)

func setupMonitorFixture(t *testing.T) (schema.AnalysisJob, []schema.AnalyzerAttestation, schema.ProofArtifact, map[schema.AnalyzerKind]ed25519.PublicKey, time.Time) {
	t.Helper()
	now := time.Now().UTC()
	digest := crypto.SHA256Hex([]byte("canonical-repo-tar"))
	commit := "0123456789abcdef0123456789abcdef01234567"

	job := schema.AnalysisJob{
		JobID:              "job-001",
		CanonicalRepoURL:   "https://github.com/univpm/demo",
		Owner:              "univpm",
		Repo:               "demo",
		CommitSHA:          commit,
		SourceDigestSHA256: digest,
		State:              schema.StateMonitorCheck,
		CreatedAt:          now.Add(-30 * time.Second),
		ExpiresAt:          now.Add(24 * time.Hour),
	}

	pubKeys := make(map[schema.AnalyzerKind]ed25519.PublicKey, 3)
	atts := make([]schema.AnalyzerAttestation, 0, 3)

	for _, kind := range []schema.AnalyzerKind{schema.AnalyzerSAST, schema.AnalyzerDAST, schema.AnalyzerLLM} {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("keygen %s: %v", kind, err)
		}
		pubKeys[kind] = pub
		signed, err := crypto.SignAttestation(schema.AnalyzerAttestation{
			JobID:            job.JobID,
			Kind:             kind,
			CommitSHA:        commit,
			SourceDigest:     digest,
			Verdict:          schema.VerdictPass,
			ReportHashSHA256: crypto.SHA256Hex([]byte(kind)),
			IssuedAt:         now,
		}, priv)
		if err != nil {
			t.Fatalf("sign %s: %v", kind, err)
		}
		atts = append(atts, signed)
	}

	proof := schema.ProofArtifact{
		Mode:         "mock",
		ProofBytes:   []byte("proof"),
		PublicInputs: []byte("inputs"),
		ValidLocally: true,
	}
	return job, atts, proof, pubKeys, now
}

func TestEnforceSafetyAcceptsValidBundle(t *testing.T) {
	job, atts, proof, pubKeys, now := setupMonitorFixture(t)
	if err := EnforceSafety(job, atts, proof, pubKeys, now); err != nil {
		t.Fatalf("expected safety check to pass, got: %v", err)
	}
}

func TestEnforceSafetyBlocksViolations(t *testing.T) {
	t.Run("missing analyzer", func(t *testing.T) {
		job, atts, proof, pubKeys, now := setupMonitorFixture(t)
		if err := EnforceSafety(job, atts[:2], proof, pubKeys, now); err == nil {
			t.Fatal("expected safety violation on missing analyzer")
		}
	})

	t.Run("fail verdict", func(t *testing.T) {
		job, atts, proof, pubKeys, now := setupMonitorFixture(t)
		atts[1].Verdict = schema.VerdictFail
		if err := EnforceSafety(job, atts, proof, pubKeys, now); err == nil {
			t.Fatal("expected safety violation on FAIL verdict")
		}
	})

	t.Run("sast fail cannot be overridden by llm pass", func(t *testing.T) {
		job, atts, proof, pubKeys, now := setupMonitorFixture(t)
		sastPub, sastPriv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("keygen sast override: %v", err)
		}
		pubKeys[schema.AnalyzerSAST] = sastPub
		signedFail, err := crypto.SignAttestation(schema.AnalyzerAttestation{
			JobID:            job.JobID,
			Kind:             schema.AnalyzerSAST,
			CommitSHA:        job.CommitSHA,
			SourceDigest:     job.SourceDigestSHA256,
			Verdict:          schema.VerdictFail,
			ReportHashSHA256: crypto.SHA256Hex([]byte("sast-fail-report")),
			IssuedAt:         now,
		}, sastPriv)
		if err != nil {
			t.Fatalf("sign sast fail: %v", err)
		}
		atts[0] = signedFail
		if err := EnforceSafety(job, atts, proof, pubKeys, now); err == nil {
			t.Fatal("expected safety violation when SAST fails even if DAST and LLM are signed PASS")
		}
	})

	t.Run("invalid zk proof", func(t *testing.T) {
		job, atts, proof, pubKeys, now := setupMonitorFixture(t)
		proof.ValidLocally = false
		if err := EnforceSafety(job, atts, proof, pubKeys, now); err == nil {
			t.Fatal("expected safety violation on invalid ZK proof")
		}
	})
}

func TestEnforceGuaranteeRejectsOnTimeout(t *testing.T) {
	job, _, _, _, now := setupMonitorFixture(t)
	job.State = schema.StateAnalyzing
	job.CreatedAt = now.Add(-10 * time.Minute)

	next := EnforceGuarantee(job, now, 5*time.Minute)
	if next != schema.StateRejected {
		t.Fatalf("expected REJECTED on timeout, got %s", next)
	}
}
