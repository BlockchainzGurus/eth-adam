package main

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"time"

	"eth-adam/services/pkg/crypto"
	"eth-adam/services/pkg/mongoutil"
	"eth-adam/services/pkg/schema"
)

var requiredAnalyzers = []schema.AnalyzerKind{
	schema.AnalyzerSAST,
	schema.AnalyzerDAST,
	schema.AnalyzerLLM,
}

func validateAttestations(
	job schema.AnalysisJob,
	attestations []schema.AnalyzerAttestation,
	pubKeys map[schema.AnalyzerKind]ed25519.PublicKey,
) error {
	seen := make(map[schema.AnalyzerKind]bool, len(requiredAnalyzers))
	for _, att := range attestations {
		if seen[att.Kind] {
			return fmt.Errorf("duplicate analyzer attestation: %s", att.Kind)
		}
		if att.JobID != job.JobID || att.CommitSHA != job.CommitSHA || att.SourceDigest != job.SourceDigestSHA256 {
			return fmt.Errorf("attestation binding mismatch for %s", att.Kind)
		}
		if att.Verdict != schema.VerdictPass {
			return fmt.Errorf("analyzer %s verdict is %s (PASS required)", att.Kind, att.Verdict)
		}
		pub, ok := pubKeys[att.Kind]
		if !ok || !crypto.VerifyAttestation(att, pub) {
			return fmt.Errorf("invalid cryptographic signature for %s", att.Kind)
		}
		seen[att.Kind] = true
	}

	for _, req := range requiredAnalyzers {
		if !seen[req] {
			return fmt.Errorf("missing required analyzer attestation: %s", req)
		}
	}
	return nil
}

// EnforceSafety applica la proprietà formale di Safety prima di qualunque ancoraggio su Besu:
// nessuna certificazione può avvenire senza 3 attestazioni firmate PASS (SAST+DAST+LLM),
// digest coerenti, prova ZK valida e finestra temporale non scaduta.
// Invariante non-override (AC-INT-CERT-01): un verdetto PASS dell'LLM non può mai
// sovrascrivere un FAIL deterministico della SAST o di qualsiasi altro analizzatore.
func EnforceSafety(
	job schema.AnalysisJob,
	attestations []schema.AnalyzerAttestation,
	proof schema.ProofArtifact,
	pubKeys map[schema.AnalyzerKind]ed25519.PublicKey,
	now time.Time,
) error {
	if job.State != schema.StateMonitorCheck {
		return fmt.Errorf("invalid state for anchoring: %s", job.State)
	}
	if err := mongoutil.ValidateCommitSHA(job.CommitSHA); err != nil {
		return fmt.Errorf("invalid job commit SHA: %w", err)
	}
	if job.SourceDigestSHA256 == "" {
		return errors.New("missing source digest")
	}
	if !now.Before(job.ExpiresAt) {
		return errors.New("certificate expiration timestamp already elapsed")
	}
	if err := validateAttestations(job, attestations, pubKeys); err != nil {
		return err
	}
	if !proof.ValidLocally || len(proof.ProofBytes) == 0 || len(proof.PublicInputs) == 0 {
		return errors.New("invalid or missing ZK proof artifact")
	}

	return nil
}

// EnforceGuarantee applica la proprietà di Guarantee/Response:
// un job confermato non può restare bloccato indefinitamente e deve terminare in CERTIFIED o REJECTED entro maxDuration.
func EnforceGuarantee(job schema.AnalysisJob, now time.Time, maxDuration time.Duration) schema.JobState {
	if job.State == schema.StateCertified || job.State == schema.StateRejected ||
		job.State == schema.StateExpired || job.State == schema.StateRevoked {
		return job.State
	}
	if now.Sub(job.CreatedAt) > maxDuration {
		return schema.StateRejected
	}
	return job.State
}
