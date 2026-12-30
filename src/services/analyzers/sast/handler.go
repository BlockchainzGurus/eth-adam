package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sync"
	"time"

	apierr "eth-adam/services/pkg/errors"
	"eth-adam/services/pkg/schema"
	"eth-adam/services/pkg/validate"
)

const (
	maxBodyBytes = 64 << 10
	// analysisTimeout bounds a whole request and stays below HTTP_WRITE_TIMEOUT (330s), with the margin to write the
	// answer. Raised from 200s with the snapshot limits (500 MiB): the verifier waits 335s for one attempt.
	analysisTimeout = 320 * time.Second
	// minAnalysisTime is what must be left after the queue to start an analysis (measured: 30-45s).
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

type analyzer struct {
	snapshotRoot  string
	workRoot      string
	rulesDir      string
	banditINI     string
	limits        limits
	timeout       time.Duration
	minAnalysis   time.Duration
	tolerance     time.Duration
	bashRules     bool
	run           commandRunner
	key           ed25519.PrivateKey
	engineVersion string
	rulesetHash   string
	// slot serialises the analyses: rules and working copy are held in memory.
	slot chan struct{}
}

type requestError struct{ code, message string }

func (a *analyzer) decode(w http.ResponseWriter, r *http.Request) (snapshotRequest, *requestError) {
	var req snapshotRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBodyBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		return req, &requestError{"INVALID_JSON", "Payload JSON non valido."}
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return req, &requestError{"INVALID_JSON", "Dati inattesi dopo il payload JSON."}
	}
	return req, a.validate(req)
}

func (a *analyzer) validate(req snapshotRequest) *requestError {
	for _, s := range []string{req.JobID, req.SnapshotPath, req.CommitSHA, req.SourceDigestSHA256} {
		if validate.SafeString(s) != nil {
			return &requestError{"UNSAFE_INPUT", "Caratteri non ammessi nella richiesta."}
		}
	}
	switch {
	case !jobIDRe.MatchString(req.JobID):
		return &requestError{"BAD_REQUEST", "jobId non valido."}
	case req.SnapshotPath != filepath.Join(a.snapshotRoot, req.JobID):
		return &requestError{"BAD_REQUEST", "snapshotPath non corrisponde al job."}
	case validate.CommitSHA(req.CommitSHA) != nil:
		return &requestError{"INVALID_COMMIT_SHA", "commitSha non valido."}
	case validate.SHA256Hex(req.SourceDigestSHA256) != nil:
		return &requestError{"BAD_REQUEST", "sourceDigestSha256 non valido."}
	}
	return nil
}

// acquire waits for the analysis slot, but only while enough of the request budget would be left.
func (a *analyzer) acquire(ctx context.Context) bool {
	select {
	case a.slot <- struct{}{}:
		return true
	default:
	}
	wait, cancel := context.WithTimeout(ctx, a.timeout-a.minAnalysis)
	defer cancel()
	select {
	case a.slot <- struct{}{}:
		return true
	case <-wait.Done():
		return false
	}
}

func writeBusy(w http.ResponseWriter, err error) {
	apierr.WritePublic(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Analizzatore SAST occupato, riprovare.", err)
}

func (a *analyzer) handleAnalyze(w http.ResponseWriter, r *http.Request) {
	req, reqErr := a.decode(w, r)
	if reqErr != nil {
		apierr.WritePublic(w, http.StatusBadRequest, reqErr.code, reqErr.message, nil)
		return
	}
	start := time.Now()
	ctx, cancel := context.WithTimeout(r.Context(), a.timeout)
	defer cancel()
	if !a.acquire(ctx) {
		writeBusy(w, errors.New("queue wait exhausted"))
		return
	}
	defer func() { <-a.slot }()
	queued := time.Since(start)
	resp, err := a.analyze(ctx, req)
	switch {
	case errors.Is(err, errBadSnapshot):
		log.Printf("[sast-analyzer] job=%s rejected: %v", req.JobID, err)
		apierr.WritePublic(w, http.StatusBadRequest, "BAD_REQUEST", "Snapshot non ammesso o non corrispondente al sourceDigest.", nil)
	case err != nil:
		apierr.WritePublic(w, http.StatusBadGateway, "UPSTREAM_ERROR", "Analisi SAST non completata.", err)
	case resp.Attestation.Verdict == schema.VerdictError && ctx.Err() != nil && queued > a.tolerance:
		// The queue took the time the analysis needed: retry later instead of signing an ERROR.
		writeBusy(w, ctx.Err())
	default:
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(resp); err != nil {
			log.Printf("[sast-analyzer] job=%s write response: %v", req.JobID, err)
		}
	}
}

// analyze runs both scanners on a verified private copy of the snapshot, always removed afterwards.
func (a *analyzer) analyze(ctx context.Context, req snapshotRequest) (analysisResponse, error) {
	work, err := os.MkdirTemp(a.workRoot, "sast-*")
	if err != nil {
		return analysisResponse{}, err
	}
	defer func() {
		if err := os.RemoveAll(work); err != nil {
			log.Printf("[sast-analyzer] job=%s cleanup: %v", req.JobID, err)
		}
	}()
	files, err := prepareSnapshot(req.SnapshotPath, work, req.SourceDigestSHA256, a.limits)
	if err != nil {
		return analysisResponse{}, err
	}
	sources, err := normaliseSources(work, a.bashRules)
	if err != nil {
		return analysisResponse{}, err
	}

	var semgrep, bandit scanResult
	var wg sync.WaitGroup
	wg.Go(func() { semgrep = runSemgrep(ctx, a.run, work, a.rulesDir) })
	wg.Go(func() { bandit = runBandit(ctx, a.run, work, a.banditINI) })
	wg.Wait()

	analysed := make(map[string]bool)
	for _, p := range append(semgrep.analysed, bandit.analysed...) {
		analysed[p] = true
	}
	uncovered, err := coverageProblems(work, analysed, sources)
	if err != nil {
		return analysisResponse{}, err
	}
	problems := append([]string{}, slices.Concat(sources.problems, semgrep.problems, bandit.problems, uncovered.problems)...)
	if len(problems) > 0 {
		log.Printf("[sast-analyzer] job=%s incomplete analysis: %d problems, first: %q", req.JobID, len(problems), problems[0])
	}
	findings := finalise(work, append(semgrep.findings, bandit.findings...), sources.origins)
	return a.attest(req, rawReport{Semgrep: semgrep.raw, Bandit: bandit.raw, Findings: findings, Problems: problems,
		RejectedFiles: uncovered.rejected, Files: markSources(files, sources)})
}
