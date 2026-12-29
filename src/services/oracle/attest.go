package main

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"eth-adam/services/pkg/crypto"
	apierr "eth-adam/services/pkg/errors"
	"eth-adam/services/pkg/schema"
	"eth-adam/services/pkg/validate"
)

const (
	maxAttestBodyBytes         = 10 << 20
	maxNoirFieldLen            = 64
	maxIssuedAtLen             = 30
	certExpirationSafetyMargin = 1 * time.Minute
	certificateSchemaVersion   = "1.0.0"
)

// rawAnalyzerAttestation decodes issuedAt as its original JSON string so we can verify
// UTC trailing "Z" format and forward byte-identical timestamps to zk-prover (:8444).
type rawAnalyzerAttestation struct {
	JobID            string              `json:"jobId"`
	Kind             schema.AnalyzerKind `json:"kind"`
	EngineVersion    string              `json:"engineVersion"`
	RulesetHash      string              `json:"rulesetHash"`
	CommitSHA        string              `json:"commitSha"`
	SourceDigest     string              `json:"sourceDigest"`
	Verdict          schema.Verdict      `json:"verdict"`
	ReportHashSHA256 string              `json:"reportHashSha256"`
	IssuedAt         string              `json:"issuedAt"`
	Signature        []byte              `json:"signature"`
}

type oracleAttestRequest struct {
	Job             schema.AnalysisJob       `json:"job"`
	SBOM            schema.SBOMDocument      `json:"sbom"`
	Attestations    []rawAnalyzerAttestation `json:"attestations"`
	VendoredMatches []schema.VendoredMatch   `json:"vendoredMatches,omitempty"`
}

type oracleAttestResponse struct {
	JobID           string `json:"jobId"`
	State           string `json:"state"`
	CertHashSHA256  string `json:"certHashSha256,omitempty"`
	SBOMHashSHA256  string `json:"sbomHashSha256,omitempty"`
	TxHash          string `json:"txHash,omitempty"`
	RejectionReason string `json:"rejectionReason,omitempty"`
}

type verifiedAttestSet struct {
	attestations []schema.AnalyzerAttestation
	bundleAtts   []bundleAttestation
	issuedAtStrs map[schema.AnalyzerKind]string
	summaries    []schema.AnalyzerSummary
}

func isValidVerdict(v schema.Verdict) bool {
	return v == schema.VerdictPass || v == schema.VerdictFail || v == schema.VerdictError
}

func validateIssuedAtUTC(raw string) (time.Time, error) {
	if !strings.HasSuffix(raw, "Z") {
		return time.Time{}, errors.New("issuedAt must be UTC ending with Z")
	}
	if len(raw) != 20 && (len(raw) < 22 || len(raw) > maxIssuedAtLen) {
		return time.Time{}, errors.New("issuedAt length is invalid for RFC3339 UTC")
	}
	parsed, err := time.Parse(time.RFC3339Nano, raw)
	if err != nil {
		return time.Time{}, fmt.Errorf("invalid issuedAt timestamp: %w", err)
	}
	utc := parsed.UTC()
	if utc.Format(time.RFC3339Nano) != raw {
		return time.Time{}, errors.New("issuedAt is not canonically formatted RFC3339Nano UTC")
	}
	return utc, nil
}

func validateAttestJobAndSBOM(req oracleAttestRequest) error {
	job := req.Job
	if err := validateJobID(job.JobID); err != nil {
		return err
	}
	canonical, owner, repo, err := validate.CanonicalizeGitHubRepoURL(job.CanonicalRepoURL)
	if err != nil || canonical != job.CanonicalRepoURL || owner != job.Owner || repo != job.Repo {
		return errors.New("invalid or non-canonical job repository metadata")
	}
	if err := validate.CommitSHA(job.CommitSHA); err != nil {
		return err
	}
	if err := validate.SHA256Hex(job.SourceDigestSHA256); err != nil {
		return err
	}

	sbom := req.SBOM
	if err := validate.SHA256Hex(sbom.SBOMHashSHA256); err != nil {
		return fmt.Errorf("invalid sbomHashSha256: %w", err)
	}
	if sbom.CommitSHA != job.CommitSHA {
		return errors.New("sbom commitSha mismatch")
	}
	if !isValidVerdict(sbom.SBOMVerdict) {
		return errors.New("invalid sbomVerdict")
	}
	if len(sbom.RawJSON) == 0 {
		return errors.New("missing sbom rawJson")
	}
	if crypto.SHA256Hex(sbom.RawJSON) != sbom.SBOMHashSHA256 {
		return errors.New("sbom rawJson digest mismatch")
	}
	return nil
}

func validateRawAttestation(
	raw rawAnalyzerAttestation,
	job schema.AnalysisJob,
	pubKeys map[schema.AnalyzerKind]ed25519.PublicKey,
) (schema.AnalyzerAttestation, time.Time, error) {
	if raw.JobID != job.JobID || raw.CommitSHA != job.CommitSHA || raw.SourceDigest != job.SourceDigestSHA256 {
		return schema.AnalyzerAttestation{}, time.Time{}, fmt.Errorf("attestation binding mismatch for %s", raw.Kind)
	}
	if len(raw.EngineVersion) == 0 || len(raw.EngineVersion) > maxNoirFieldLen {
		return schema.AnalyzerAttestation{}, time.Time{}, fmt.Errorf("invalid engineVersion length for %s", raw.Kind)
	}
	if err := validate.SafeString(raw.EngineVersion); err != nil {
		return schema.AnalyzerAttestation{}, time.Time{}, err
	}
	if err := validate.SHA256Hex(raw.RulesetHash); err != nil {
		return schema.AnalyzerAttestation{}, time.Time{}, fmt.Errorf("invalid rulesetHash for %s: %w", raw.Kind, err)
	}
	if err := validate.SHA256Hex(raw.ReportHashSHA256); err != nil {
		return schema.AnalyzerAttestation{}, time.Time{}, fmt.Errorf("invalid reportHashSha256 for %s: %w", raw.Kind, err)
	}
	if !isValidVerdict(raw.Verdict) {
		return schema.AnalyzerAttestation{}, time.Time{}, fmt.Errorf("invalid verdict for %s", raw.Kind)
	}
	ts, err := validateIssuedAtUTC(raw.IssuedAt)
	if err != nil {
		return schema.AnalyzerAttestation{}, time.Time{}, fmt.Errorf("%s: %w", raw.Kind, err)
	}

	att := schema.AnalyzerAttestation{
		JobID:            raw.JobID,
		Kind:             raw.Kind,
		EngineVersion:    raw.EngineVersion,
		RulesetHash:      raw.RulesetHash,
		CommitSHA:        raw.CommitSHA,
		SourceDigest:     raw.SourceDigest,
		Verdict:          raw.Verdict,
		ReportHashSHA256: raw.ReportHashSHA256,
		IssuedAt:         ts,
		Signature:        raw.Signature,
	}
	pub, ok := pubKeys[raw.Kind]
	if !ok || !crypto.VerifyAttestation(att, pub) {
		return schema.AnalyzerAttestation{}, time.Time{}, fmt.Errorf("invalid Ed25519 signature for %s", raw.Kind)
	}
	return att, ts, nil
}

func verifyAttestationsBundle(
	raws []rawAnalyzerAttestation,
	job schema.AnalysisJob,
	pubKeys map[schema.AnalyzerKind]ed25519.PublicKey,
) (verifiedAttestSet, error) {
	if len(raws) != len(requiredAttestationKinds) {
		return verifiedAttestSet{}, fmt.Errorf("exactly %d attestations are required", len(requiredAttestationKinds))
	}
	byKind := make(map[schema.AnalyzerKind]rawAnalyzerAttestation, len(raws))
	for _, raw := range raws {
		if _, dup := byKind[raw.Kind]; dup {
			return verifiedAttestSet{}, fmt.Errorf("duplicate attestation for %s", raw.Kind)
		}
		byKind[raw.Kind] = raw
	}

	out := verifiedAttestSet{
		attestations: make([]schema.AnalyzerAttestation, 0, len(requiredAttestationKinds)),
		bundleAtts:   make([]bundleAttestation, 0, len(requiredAttestationKinds)),
		issuedAtStrs: make(map[schema.AnalyzerKind]string, len(requiredAttestationKinds)),
		summaries:    make([]schema.AnalyzerSummary, 0, len(requiredAttestationKinds)),
	}
	for _, kind := range requiredAttestationKinds {
		raw, ok := byKind[kind]
		if !ok {
			return verifiedAttestSet{}, fmt.Errorf("missing required attestation: %s", kind)
		}
		att, ts, err := validateRawAttestation(raw, job, pubKeys)
		if err != nil {
			return verifiedAttestSet{}, err
		}
		out.attestations = append(out.attestations, att)
		out.issuedAtStrs[kind] = raw.IssuedAt
		out.bundleAtts = append(out.bundleAtts, bundleAttestation(raw))
		out.summaries = append(out.summaries, schema.AnalyzerSummary{
			Kind:             att.Kind,
			EngineVersion:    att.EngineVersion,
			RulesetHash:      att.RulesetHash,
			Verdict:          att.Verdict,
			ReportHashSHA256: att.ReportHashSHA256,
			IssuedAt:         ts,
		})
	}
	return out, nil
}

func checkOverallVerdict(sbomVerdict schema.Verdict, atts []schema.AnalyzerAttestation) string {
	if sbomVerdict != schema.VerdictPass {
		return fmt.Sprintf("SBOM verdict is %s (PASS required)", sbomVerdict)
	}
	for _, att := range atts {
		if att.Verdict != schema.VerdictPass {
			return fmt.Sprintf("Analyzer %s verdict is %s (PASS required)", att.Kind, att.Verdict)
		}
	}
	return ""
}

func computeCertExpiresAt(issuedAt time.Time, validity time.Duration) time.Time {
	if validity > 2*certExpirationSafetyMargin {
		return issuedAt.Add(validity - certExpirationSafetyMargin)
	}
	return issuedAt.Add(validity)
}

func jobMatchesStored(reqJob, storedJob schema.AnalysisJob) bool {
	return reqJob.CanonicalRepoURL == storedJob.CanonicalRepoURL &&
		reqJob.Owner == storedJob.Owner &&
		reqJob.Repo == storedJob.Repo &&
		reqJob.CommitSHA == storedJob.CommitSHA
}

func (s *oracleServer) handleAttestFailure(
	w http.ResponseWriter,
	r *http.Request,
	req oracleAttestRequest,
	verified verifiedAttestSet,
	reason string,
) {
	err := s.store.PersistRejectedAttestation(r.Context(), rejectAttestParams{
		JobID:           req.Job.JobID,
		SourceDigest:    req.Job.SourceDigestSHA256,
		RejectionReason: reason,
		SBOM:            req.SBOM,
		Attestations:    verified.attestations,
		VendoredMatches: req.VendoredMatches,
	})
	if err != nil {
		writeStoreError(w, err, "Impossibile registrare lo stato REJECTED su Certificate DB.")
		return
	}
	writeJSON(w, http.StatusOK, oracleAttestResponse{
		JobID:           req.Job.JobID,
		State:           string(schema.StateRejected),
		SBOMHashSHA256:  req.SBOM.SBOMHashSHA256,
		RejectionReason: reason,
	})
}

func (s *oracleServer) anchorAndFinalize(
	w http.ResponseWriter,
	r *http.Request,
	req oracleAttestRequest,
	stored storedJobMeta,
	verified verifiedAttestSet,
) {
	issuedAt := s.now().Truncate(time.Second)
	expiresAt := computeCertExpiresAt(issuedAt, s.cfg.CertValidity)
	certDoc := schema.CertificateDocument{
		SchemaVersion:        certificateSchemaVersion,
		JobID:                req.Job.JobID,
		CanonicalRepoURL:     stored.Job.CanonicalRepoURL,
		Owner:                stored.Job.Owner,
		Repo:                 stored.Job.Repo,
		CommitSHA:            stored.Job.CommitSHA,
		SourceDigestSHA256:   req.Job.SourceDigestSHA256,
		SBOMHashSHA256:       req.SBOM.SBOMHashSHA256,
		SBOMVerdict:          req.SBOM.SBOMVerdict,
		VendoredCodeDetected: req.SBOM.VendoredCodeDetected,
		OverallVerdict:       schema.VerdictPass,
		Analyzers:            verified.summaries,
		IssuedAt:             issuedAt,
		ExpiresAt:            expiresAt,
	}
	certRawBytes, err := json.Marshal(certDoc)
	if err != nil {
		apierr.WritePublic(w, http.StatusInternalServerError, "INTERNAL_ERROR", "Impossibile serializzare il certificato.", err)
		return
	}
	certHash := crypto.SHA256Hex(certRawBytes)

	s.bundles.Put(req.Job.JobID, verificationBundleResponse{
		JobID:              req.Job.JobID,
		CanonicalRepoURL:   stored.Job.CanonicalRepoURL,
		Owner:              stored.Job.Owner,
		Repo:               stored.Job.Repo,
		CommitSHA:          stored.Job.CommitSHA,
		SourceDigestSHA256: req.Job.SourceDigestSHA256,
		CertHashSHA256:     certHash,
		SBOMHashSHA256:     req.SBOM.SBOMHashSHA256,
		SBOMVerdict:        req.SBOM.SBOMVerdict,
		OverallVerdict:     schema.VerdictPass,
		Attestations:       verified.bundleAtts,
	})
	defer s.bundles.Delete(req.Job.JobID)

	allowedBeforeProving := []schema.JobState{
		schema.StateSubmitted, schema.StateAwaitingConfirmation,
		schema.StateFetching, schema.StateAnalyzing,
		schema.StateAggregating, schema.StateProving,
	}
	if err := s.store.TransitionJobInternal(r.Context(), req.Job.JobID, allowedBeforeProving, schema.StateProving, ""); err != nil {
		writeStoreError(w, err, "Impossibile aggiornare lo stato a PROVING.")
		return
	}

	proofArtifact, err := s.prover.Prove(r.Context(), schema.ProofRequest{
		JobID:        req.Job.JobID,
		Owner:        stored.Job.Owner,
		Repo:         stored.Job.Repo,
		CommitSHA:    stored.Job.CommitSHA,
		SourceDigest: req.Job.SourceDigestSHA256,
		CertHash:     certHash,
		SBOMHash:     req.SBOM.SBOMHashSHA256,
	})
	if err != nil {
		if errors.Is(err, errProverBusy) {
			apierr.WritePublic(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Servizio di proving ZK temporaneamente occupato.", err)
			return
		}
		apierr.WritePublic(w, http.StatusBadGateway, "UPSTREAM_ERROR", "Generazione della prova ZK fallita.", err)
		return
	}

	if err := s.store.SaveAttestationArtifacts(r.Context(), attestArtifactsParams{
		JobID:           req.Job.JobID,
		SourceDigest:    req.Job.SourceDigestSHA256,
		ExpiresAt:       expiresAt,
		SBOM:            req.SBOM,
		Attestations:    verified.attestations,
		VendoredMatches: req.VendoredMatches,
		IssuedAtStrings: verified.issuedAtStrs,
		CertHash:        certHash,
		Doc:             certDoc,
		CertRawJSON:     certRawBytes,
		ZKProofPayload:  proofArtifact.ProofBytes,
	}); err != nil {
		writeStoreError(w, err, "Impossibile salvare gli artefatti di attestazione.")
		return
	}

	monitorJob := stored.Job
	monitorJob.SourceDigestSHA256 = req.Job.SourceDigestSHA256
	monitorJob.State = schema.StateMonitorCheck
	monitorJob.ExpiresAt = expiresAt
	monitorJob = jobForMonitorGuarantee(monitorJob, stored.ConfirmedAt)

	txHash, err := s.monitor.Enforce(r.Context(), schema.MonitorEnforceRequest{
		Job:            monitorJob,
		CertHashSHA256: certHash,
		SBOMHashSHA256: req.SBOM.SBOMHashSHA256,
		SBOMVerdict:    req.SBOM.SBOMVerdict,
		CertRawJSON:    certRawBytes,
		Attestations:   verified.attestations,
		Proof:          proofArtifact,
	})
	if err != nil {
		if errors.Is(err, errMonitorSafetyViolation) {
			reason := err.Error()
			_ = s.store.TransitionJobInternal(r.Context(), req.Job.JobID, []schema.JobState{schema.StateMonitorCheck}, schema.StateRejected, reason)
			writeJSON(w, http.StatusOK, oracleAttestResponse{
				JobID:           req.Job.JobID,
				State:           string(schema.StateRejected),
				RejectionReason: reason,
			})
			return
		}
		apierr.WritePublic(w, http.StatusBadGateway, "UPSTREAM_ERROR", "Ancoraggio tramite Runtime Monitor fallito.", err)
		return
	}

	if err := s.store.FinalizeCertification(r.Context(), finalizeCertParams{
		JobID:    req.Job.JobID,
		CertHash: certHash,
		TxHash:   txHash,
	}); err != nil {
		writeStoreError(w, err, "Impossibile finalizzare il certificato su Certificate DB.")
		return
	}

	writeJSON(w, http.StatusOK, oracleAttestResponse{
		JobID:          req.Job.JobID,
		State:          string(schema.StateCertified),
		CertHashSHA256: certHash,
		SBOMHashSHA256: req.SBOM.SBOMHashSHA256,
		TxHash:         txHash,
	})
}

func (s *oracleServer) handleAttest(w http.ResponseWriter, r *http.Request) {
	if s.bundles == nil || s.prover == nil || s.monitor == nil || len(s.pubKeys) != len(requiredAttestationKinds) {
		apierr.WritePublic(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Servizio di attestazione non configurato.", nil)
		return
	}
	var req oracleAttestRequest
	if err := decodeStrictJSON(w, r, maxAttestBodyBytes, &req); err != nil {
		apierr.WritePublic(w, http.StatusBadRequest, "BAD_REQUEST", "Payload attestazione non valido.", err)
		return
	}
	if err := validateAttestJobAndSBOM(req); err != nil {
		apierr.WritePublic(w, http.StatusBadRequest, "BAD_REQUEST", "Dati job o SBOM non validi.", err)
		return
	}
	verified, err := verifyAttestationsBundle(req.Attestations, req.Job, s.pubKeys)
	if err != nil {
		apierr.WritePublic(w, http.StatusBadRequest, "BAD_REQUEST", "Verifica attestazioni Ed25519 fallita.", err)
		return
	}

	stored, err := s.store.GetJobForAttest(r.Context(), req.Job.JobID)
	if err != nil {
		writeStoreError(w, err, "Impossibile recuperare il job da Certificate DB.")
		return
	}
	if isTerminalJobState(stored.Job.State) {
		apierr.WritePublic(w, http.StatusConflict, "JOB_STATE_CONFLICT", "Il job è già in stato terminale.", errStateConflict)
		return
	}
	if !jobMatchesStored(req.Job, stored.Job) {
		apierr.WritePublic(w, http.StatusBadRequest, "BAD_REQUEST", "Metadati job non coerenti con il record salvato.", nil)
		return
	}

	if reason := checkOverallVerdict(req.SBOM.SBOMVerdict, verified.attestations); reason != "" {
		s.handleAttestFailure(w, r, req, verified, reason)
		return
	}
	s.anchorAndFinalize(w, r, req, stored, verified)
}
