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
const (
	maxCertificateValidity = 90 * 24 * time.Hour
	noirMaxAttestationAge  = 24 * time.Hour
	noirMaxClockSkew       = 5 * time.Minute
)

var requiredAnalyzers = []schema.AnalyzerKind{
	schema.AnalyzerSAST,
	schema.AnalyzerDAST,
	schema.AnalyzerLLM,
	schema.AnalyzerSBOM,
}

func validateAttestations(
	job schema.AnalysisJob,
	sbomHash string,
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
		if att.Kind == schema.AnalyzerSBOM && att.ReportHashSHA256 != sbomHash {
			return errors.New("sbomHash is not the one signed by sbom-gen")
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

func validateCertificateHashes(req schema.MonitorEnforceRequest, now time.Time) error {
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
	return validateCertificatePayload(req, now)
}

func validateCertificateRepo(doc schema.CertificateDocument, job schema.AnalysisJob) error {
	canonical, owner, repo, err := validate.CanonicalizeGitHubRepoURL(job.CanonicalRepoURL)
	if err != nil {
		return fmt.Errorf("invalid job canonicalRepoUrl: %w", err)
	}
	if canonical != job.CanonicalRepoURL || owner != job.Owner || repo != job.Repo {
		return errors.New("job repository metadata is not canonical")
	}
	if doc.CanonicalRepoURL != job.CanonicalRepoURL || doc.Owner != job.Owner || doc.Repo != job.Repo {
		return errors.New("certificate repository metadata mismatch")
	}
	return nil
}

func validateCertificateTimestamps(doc schema.CertificateDocument, job schema.AnalysisJob, now time.Time) error {
	if !doc.ExpiresAt.After(doc.IssuedAt) {
		return errors.New("certificate expiresAt must be after issuedAt")
	}
	if doc.ExpiresAt.Sub(doc.IssuedAt) > maxCertificateValidity {
		return errors.New("certificate validity exceeds 90 days maximum")
	}
	if doc.ExpiresAt.UTC().Unix() != job.ExpiresAt.UTC().Unix() {
		return errors.New("certificate expiresAt does not match job expiresAt")
	}
	if job.ExpiresAt.Sub(now) > maxCertificateValidity {
		return errors.New("job expiresAt exceeds 90 days from current time")
	}
	return nil
}

func analyzerSummaryMatches(s schema.AnalyzerSummary, att schema.AnalyzerAttestation) bool {
	return s.Kind == att.Kind &&
		s.EngineVersion == att.EngineVersion &&
		s.RulesetHash == att.RulesetHash &&
		s.Verdict == att.Verdict &&
		s.ReportHashSHA256 == att.ReportHashSHA256 &&
		s.IssuedAt.Equal(att.IssuedAt)
}

func validateCertificateAnalyzers(
	summaries []schema.AnalyzerSummary,
	attestations []schema.AnalyzerAttestation,
) error {
	if len(summaries) != len(requiredAnalyzers) {
		return fmt.Errorf("certificate must include exactly %d analyzer summaries", len(requiredAnalyzers))
	}
	attByKind := make(map[schema.AnalyzerKind]schema.AnalyzerAttestation, len(attestations))
	for _, att := range attestations {
		attByKind[att.Kind] = att
	}
	seen := make(map[schema.AnalyzerKind]bool, len(requiredAnalyzers))
	for _, s := range summaries {
		if seen[s.Kind] {
			return fmt.Errorf("duplicate analyzer summary in certificate: %s", s.Kind)
		}
		att, ok := attByKind[s.Kind]
		if !ok {
			return fmt.Errorf("unexpected analyzer summary in certificate: %s", s.Kind)
		}
		if !analyzerSummaryMatches(s, att) {
			return fmt.Errorf("certificate analyzer summary mismatch for %s", s.Kind)
		}
		seen[s.Kind] = true
	}
	for _, req := range requiredAnalyzers {
		if !seen[req] {
			return fmt.Errorf("missing analyzer summary in certificate: %s", req)
		}
	}
	return nil
}

func validateNoirFreshness(attestations []schema.AnalyzerAttestation, now time.Time) error {
	for _, att := range attestations {
		if att.IssuedAt.IsZero() {
			return fmt.Errorf("missing issuedAt timestamp for %s", att.Kind)
		}
		if att.IssuedAt.Add(noirMaxAttestationAge).Before(now) {
			return fmt.Errorf("analyzer %s attestation exceeds 24h Noir freshness window", att.Kind)
		}
		if att.IssuedAt.After(now.Add(noirMaxClockSkew)) {
			return fmt.Errorf("analyzer %s attestation exceeds 5m Noir clock skew", att.Kind)
		}
	}
	return nil
}

func validateProof(proof schema.ProofArtifact, attestations []schema.AnalyzerAttestation, now time.Time) error {
	if !proof.ValidLocally || len(proof.ProofBytes) == 0 || len(proof.PublicInputs) == 0 {
		return errors.New("invalid or missing ZK proof artifact")
	}
	if proof.Mode == "noir" {
		return validateNoirFreshness(attestations, now)
	}
	return nil
}

func validateCertificatePayload(req schema.MonitorEnforceRequest, now time.Time) error {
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
	if err := validateCertificateRepo(doc, req.Job); err != nil {
		return err
	}
	if err := validateCertificateTimestamps(doc, req.Job, now); err != nil {
		return err
	}
	return validateCertificateAnalyzers(doc.Analyzers, req.Attestations)
}

// EnforceSafety applica la proprietà formale di Safety prima di qualunque ancoraggio su Besu:
// nessuna certificazione può avvenire senza sbomVerdict PASS, 4 attestazioni firmate PASS (SAST+DAST+LLM+SBOM),
// sbomHash uguale a quello firmato da sbom-gen, certRawJson/certHash coerenti con i digest del job, metadati repo e
// summary allineati,
// prova ZK valida (con finestra di freschezza 24h/5m in modalità noir) e finestra temporale <= 90 giorni.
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
	if err := validateAttestations(job, req.SBOMHashSHA256, req.Attestations, pubKeys); err != nil {
		return err
	}
	if err := validateCertificateHashes(req, now); err != nil {
		return err
	}
	return validateProof(req.Proof, req.Attestations, now)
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
