package main

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"eth-adam/services/pkg/crypto"
	"eth-adam/services/pkg/schema"
)

const (
	maxEvidenceAge  = 24 * time.Hour  // MAX_AGE of the Noir verifier
	maxEvidenceSkew = 5 * time.Minute // MAX_CLOCK_SKEW
)

// errBadEvidence marks a request whose SAST evidence or code is not the one signed by sast-analyzer (400).
var errBadEvidence = errors.New("evidence rejected")

// signedFile is an element of "files" in the report of sast-analyzer.
type signedFile struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Source bool   `json:"source"`
}

// sastReport holds the parts of the signed SAST report used here.
type sastReport struct {
	Findings []schema.SASTFinding `json:"findings"`
	Files    []signedFile         `json:"files"`
}

// evidence is what the SAST signature proves about the job.
type evidence struct {
	verdict     schema.Verdict
	reportHash  string
	findings    []schema.SASTFinding
	missing     []string // sources of the snapshot not received: the review would be incomplete
	notReviewed []string // data and documentation, never sent to the model
}

// verifyEvidence checks the signature of the SAST attestation, its binding to this job and the digest of the report, and
// then compares the received files with the signed list (AC-EXT-CERT-02, AC-INT-CODE-02).
func verifyEvidence(req *schema.LLMAnalysisRequest, pub ed25519.PublicKey, now time.Time) (evidence, error) {
	att := req.SASTAttestation
	age := now.Sub(att.IssuedAt)
	switch {
	case !crypto.VerifyAttestation(att, pub):
		return evidence{}, fmt.Errorf("%w: SAST signature", errBadEvidence)
	case att.Kind != schema.AnalyzerSAST:
		return evidence{}, fmt.Errorf("%w: attestation kind", errBadEvidence)
	case att.JobID != req.JobID, att.CommitSHA != req.CommitSHA, att.SourceDigest != req.SourceDigestSHA256:
		return evidence{}, fmt.Errorf("%w: SAST attestation of another job", errBadEvidence)
	case age > maxEvidenceAge, age < -maxEvidenceSkew:
		return evidence{}, fmt.Errorf("%w: SAST attestation date", errBadEvidence)
	case att.ReportHashSHA256 != crypto.SHA256Hex(req.SASTRawReportJSON):
		return evidence{}, fmt.Errorf("%w: SAST report digest", errBadEvidence)
	}
	switch att.Verdict {
	case schema.VerdictPass, schema.VerdictFail, schema.VerdictError:
	default:
		return evidence{}, fmt.Errorf("%w: SAST verdict", errBadEvidence)
	}
	var report sastReport
	if err := json.Unmarshal(req.SASTRawReportJSON, &report); err != nil || report.Findings == nil || report.Files == nil {
		return evidence{}, fmt.Errorf("%w: SAST report without findings or files", errBadEvidence)
	}
	out := evidence{verdict: att.Verdict, reportHash: att.ReportHashSHA256, findings: report.Findings}
	return out, out.matchFiles(req.CodeFiles, report.Files)
}

// matchFiles requires every received file to be, byte for byte, one of the signed files.
func (e *evidence) matchFiles(received []schema.CodeFile, signed []signedFile) error {
	digests := make(map[string]string, len(signed))
	for _, f := range signed {
		digests[f.Path] = f.SHA256
	}
	seen := make(map[string]bool, len(received))
	for _, f := range received {
		digest, ok := digests[f.Path]
		if !ok || seen[f.Path] || digest != crypto.SHA256Hex([]byte(f.Content)) {
			return fmt.Errorf("%w: code file %q unknown, repeated or altered", errBadEvidence, f.Path)
		}
		seen[f.Path] = true
	}
	for _, f := range signed {
		switch {
		case seen[f.Path]:
		case f.Source:
			e.missing = append(e.missing, f.Path)
		default:
			e.notReviewed = append(e.notReviewed, f.Path)
		}
	}
	return nil
}
