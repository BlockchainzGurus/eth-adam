package main

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"eth-adam/services/pkg/crypto"
	"eth-adam/services/pkg/schema"
	"eth-adam/services/pkg/validate"
)

// maxCertificateValidity enforces the 90-day (3-month) maximum certificate lifetime.
const maxCertificateValidity = 90 * 24 * time.Hour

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

func validateCertificateHashes(req schema.MonitorEnforceRequest) error {
	if err := validate.SHA256Hex(req.CertHashSHA256); err != nil {
		return fmt.Errorf("invalid certHashSha256: %w", err)
	}
	if err := validate.SHA256Hex(req.SBOMHashSHA256); err != nil {
		return fmt.Errorf("invalid sbomHashSha256: %w", err)
	}
	if len(req.CertRawJSON) == 0 {
		return errors.New("missing canonical certRawJson")
	}
	if computed := crypto.SHA256Hex(req.CertRawJSON); computed != req.CertHashSHA256 {
		return fmt.Errorf("certRawJson digest mismatch: expected %s, computed %s", req.CertHashSHA256, computed)
	}
	return validateCertificatePayload(req)
}

func validateCertificatePayload(req schema.MonitorEnforceRequest) error {
	var doc schema.CertificateDocument
	if err := json.Unmarshal(req.CertRawJSON, &doc); err != nil {
		return fmt.Errorf("malformed CertificateDocument JSON: %w", err)
	}
	if doc.JobID != req.Job.JobID || doc.CommitSHA != req.Job.CommitSHA {
		return errors.New("certificate jobId or commitSha mismatch")
	}
	if doc.SourceDigestSHA256 != req.Job.SourceDigestSHA256 || doc.SBOMHashSHA256 != req.SBOMHashSHA256 {
		return errors.New("certificate sourceDigest or sbomHash mismatch")
	}
	if doc.SBOMVerdict != schema.VerdictPass {
		return fmt.Errorf("certificate sbomVerdict is %s (PASS required)", doc.SBOMVerdict)
	}
	if doc.OverallVerdict != schema.VerdictPass {
		return fmt.Errorf("certificate overallVerdict is %s (PASS required)", doc.OverallVerdict)
	}
	if !doc.ExpiresAt.After(doc.IssuedAt) {
		return errors.New("certificate expiresAt must be after issuedAt")
	}
	if doc.ExpiresAt.Sub(doc.IssuedAt) > maxCertificateValidity {
		return errors.New("certificate validity exceeds 90 days maximum")
	}
	return nil
}

// EnforceSafety applica la proprietà formale di Safety prima di qualunque ancoraggio su Besu:
// nessuna certificazione può avvenire senza sbomVerdict PASS, 3 attestazioni firmate PASS (SAST+DAST+LLM),
// certRawJson/certHash e sbomHash coerenti con i digest del job, prova ZK valida e finestra temporale <= 90 giorni.
// Invariante non-override (AC-INT-CERT-01): un verdetto PASS dell'LLM non può mai
// sovrascrivere un FAIL deterministico della SAST o di qualsiasi altro analizzatore.
func EnforceSafety(
	req schema.MonitorEnforceRequest,
	pubKeys map[schema.AnalyzerKind]ed25519.PublicKey,
	now time.Time,
) error {
	job := req.Job
	if job.State != schema.StateMonitorCheck {
		return fmt.Errorf("invalid state for anchoring: %s", job.State)
	}
	if err := validate.CommitSHA(job.CommitSHA); err != nil {
		return fmt.Errorf("invalid job commit SHA: %w", err)
	}
	if err := validate.SHA256Hex(job.SourceDigestSHA256); err != nil {
		return fmt.Errorf("invalid job source digest: %w", err)
	}
	if req.SBOMVerdict != schema.VerdictPass {
		return fmt.Errorf("sbomVerdict is %s (PASS required)", req.SBOMVerdict)
	}
	if !now.Before(job.ExpiresAt) {
		return errors.New("certificate expiration timestamp already elapsed")
	}
	if err := validateCertificateHashes(req); err != nil {
		return err
	}
	if err := validateAttestations(job, req.Attestations, pubKeys); err != nil {
		return err
	}
	if !req.Proof.ValidLocally || len(req.Proof.ProofBytes) == 0 || len(req.Proof.PublicInputs) == 0 {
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
