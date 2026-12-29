package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"time"

	"eth-adam/services/pkg/schema"
)

const (
	maxAttestBytes    = 10 << 20 // body limit of oracle
	maxAttestAttempts = 3
	attestTimeout     = 190 * time.Second // write timeout of oracle (180 s) plus a margin
)

var (
	errSBOMTooLarge  = errors.New("attestation request beyond the limit of oracle")
	errCertification = errors.New("oracle did not complete the certification")
)

// attestRequest is OracleAttestRequest of openapi-internal.yaml. SBOM and attestations are forwarded as received.
type attestRequest struct {
	Job             schema.AnalysisJob `json:"job"`
	SBOM            json.RawMessage    `json:"sbom"`
	Attestations    []json.RawMessage  `json:"attestations"`
	VendoredMatches json.RawMessage    `json:"vendoredMatches,omitempty"`
}

// attestResponse is OracleAttestResponse of openapi-internal.yaml, only the fields used here.
type attestResponse struct {
	JobID           string          `json:"jobId"`
	State           schema.JobState `json:"state"`
	RejectionReason string          `json:"rejectionReason"`
}

// attest hands the results to oracle, which records the final state, refusals included (a failed proof too: 200 with
// REJECTED). Only a 503 is repeated: with a 502 the job waits in MONITOR_CHECK, and a lost answer may come after a proof
// or an anchoring. In those cases the caller tries to reject the job, and oracle refuses (409) if the job has gone too far
// to be closed from here.
func (v *verifier) attest(ctx context.Context, s snapshotJob, res results) error {
	body, err := encodeJSON(attestRequest{Job: s.job, SBOM: res.sbom.raw, VendoredMatches: res.sbom.vendored,
		Attestations: []json.RawMessage{res.sast.raw, res.dast.raw, res.llm.raw, res.sbom.attRaw}})
	if err != nil {
		return err
	}
	if len(body) > maxAttestBytes {
		return fmt.Errorf("%w: %d bytes", errSBOMTooLarge, len(body))
	}
	aggregating := updateJobRequest{State: schema.StateAggregating, Details: map[string]any{"injectionDetected": res.llm.injection}}
	if err := v.updateWithRetry(ctx, s.job.JobID, aggregating); err != nil {
		return fmt.Errorf("%w: %w", errCertification, err)
	}
	start := time.Now()
	resp, err := v.sendAttestation(ctx, s.job.JobID, body)
	switch {
	case errors.Is(err, errJobConflict):
		log.Printf("[verifier] job=%s oracle refused the attestation: the job is already closed", s.job.JobID)
		return nil
	case err != nil:
		return fmt.Errorf("%w: %w", errCertification, err)
	case resp.JobID != s.job.JobID, resp.State != schema.StateCertified && resp.State != schema.StateRejected:
		return fmt.Errorf("%w: unexpected answer", errCertification)
	}
	log.Printf("[verifier] job=%s oracle state=%s reason=%q in %s", s.job.JobID, resp.State, resp.RejectionReason,
		time.Since(start).Round(100*time.Millisecond))
	return nil
}

func (v *verifier) sendAttestation(ctx context.Context, jobID string, body []byte) (attestResponse, error) {
	for attempt := 1; ; attempt++ {
		var resp attestResponse
		callCtx, cancel := context.WithTimeout(ctx, attestTimeout)
		err := v.oracle.call(callCtx, http.MethodPost, "/v1/oracle/attest", body, http.StatusOK, &resp)
		cancel()
		var busy *busyError
		if err == nil || !errors.As(err, &busy) || attempt == maxAttestAttempts {
			return resp, err
		}
		log.Printf("[verifier] job=%s attest attempt %d: %v", jobID, attempt, err)
		if err := waitBefore(ctx, attempt, busy.after, v.analyzers.pause); err != nil {
			return resp, err
		}
	}
}
