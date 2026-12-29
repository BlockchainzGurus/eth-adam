package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"path/filepath"
	"regexp"
	"time"

	apierr "eth-adam/services/pkg/errors"
	"eth-adam/services/pkg/schema"
	"eth-adam/services/pkg/validate"
)

const (
	maxBodyBytes = 64 << 10
	// requestTimeout bounds a whole request and stays below HTTP_WRITE_TIMEOUT (150s).
	requestTimeout = 140 * time.Second
	// minAnalysisTime is what must be left after the queue to start an analysis.
	minAnalysisTime = 60 * time.Second
	// queueTolerance is the wait that does not count as having taken time away from an analysis.
	queueTolerance = 5 * time.Second
)

var jobIDRe = regexp.MustCompile(`^[A-Za-z0-9_-]{8,64}$`)

// snapshotRequest is SnapshotTaskRequest of openapi-internal.yaml.
type snapshotRequest struct {
	JobID              string `json:"jobId"`
	SnapshotPath       string `json:"snapshotPath"`
	CommitSHA          string `json:"commitSha"`
	SourceDigestSHA256 string `json:"sourceDigestSha256"`
}

// generateResponse is SBOMGenerateResponse of openapi-internal.yaml.
type generateResponse struct {
	SBOM            schema.SBOMDocument        `json:"sbom"`
	Attestation     schema.AnalyzerAttestation `json:"attestation"`
	VendoredMatches []schema.VendoredMatch     `json:"vendoredMatches,omitempty"`
}

type requestError struct{ code, message string }

func (s *service) decode(w http.ResponseWriter, r *http.Request) (snapshotRequest, *requestError) {
	var req snapshotRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBodyBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		return req, &requestError{"INVALID_JSON", "Payload JSON non valido."}
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return req, &requestError{"INVALID_JSON", "Dati inattesi dopo il payload JSON."}
	}
	return req, s.validate(req)
}

func (s *service) validate(req snapshotRequest) *requestError {
	for _, v := range []string{req.JobID, req.SnapshotPath, req.CommitSHA, req.SourceDigestSHA256} {
		if validate.SafeString(v) != nil {
			return &requestError{"UNSAFE_INPUT", "Caratteri non ammessi nella richiesta."}
		}
	}
	switch {
	case !jobIDRe.MatchString(req.JobID):
		return &requestError{"BAD_REQUEST", "jobId non valido."}
	case req.SnapshotPath != filepath.Join(s.snapshotRoot, req.JobID):
		return &requestError{"BAD_REQUEST", "snapshotPath non corrisponde al job."}
	case validate.CommitSHA(req.CommitSHA) != nil:
		return &requestError{"INVALID_COMMIT_SHA", "commitSha non valido."}
	case validate.SHA256Hex(req.SourceDigestSHA256) != nil:
		return &requestError{"BAD_REQUEST", "sourceDigestSha256 non valido."}
	}
	return nil
}

// acquire waits for the analysis slot, but only while enough of the request budget would be left.
func (s *service) acquire(ctx context.Context) bool {
	select {
	case s.slot <- struct{}{}:
		return true
	default:
	}
	wait, cancel := context.WithTimeout(ctx, s.timeout-s.minAnalysis)
	defer cancel()
	select {
	case s.slot <- struct{}{}:
		return true
	case <-wait.Done():
		return false
	}
}

func writeBusy(w http.ResponseWriter, err error) {
	apierr.WritePublic(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Generatore SBOM occupato, riprovare.", err)
}

func (s *service) handleGenerate(w http.ResponseWriter, r *http.Request) {
	req, reqErr := s.decode(w, r)
	if reqErr != nil {
		apierr.WritePublic(w, http.StatusBadRequest, reqErr.code, reqErr.message, nil)
		return
	}
	start := time.Now()
	ctx, cancel := context.WithTimeout(r.Context(), s.timeout)
	defer cancel()
	if !s.acquire(ctx) {
		writeBusy(w, errors.New("queue wait exhausted"))
		return
	}
	defer func() { <-s.slot }()
	queued := time.Since(start)
	resp, err := s.generate(ctx, req)
	switch {
	case errors.Is(err, errBadSnapshot):
		log.Printf("[sbom-gen] job=%s rejected: %v", req.JobID, err)
		apierr.WritePublic(w, http.StatusBadRequest, "BAD_REQUEST", "Snapshot non ammesso o non corrispondente al sourceDigest.", nil)
	case err != nil:
		apierr.WritePublic(w, http.StatusBadGateway, "UPSTREAM_ERROR", "Generazione SBOM non completata.", err)
	case resp.SBOM.SBOMVerdict == schema.VerdictError && ctx.Err() != nil && queued > s.tolerance:
		// The queue took the time the analysis needed: retry later instead of answering ERROR.
		writeBusy(w, ctx.Err())
	default:
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(resp); err != nil {
			log.Printf("[sbom-gen] job=%s write response: %v", req.JobID, err)
		}
	}
}
