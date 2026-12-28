package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"time"

	apierr "eth-adam/services/pkg/errors"
	"eth-adam/services/pkg/schema"
	"eth-adam/services/pkg/validate"
)

const (
	maxBodyBytes     = 64 << 10
	maxEntrypointLen = 256
	targetProfile    = "python-webapp"

	// analysisTimeout bounds a whole request and stays below HTTP_WRITE_TIMEOUT (330s).
	analysisTimeout = 320 * time.Second
	// minAnalysisTime is what must be left after the queue: reset 20s, upload 15s, start 45s, ZAP 140-150s, closing.
	minAnalysisTime = 230 * time.Second
	// zapTimeout includes the start of the JVM (measured: 20s on small applications, 92s on 50 pages).
	zapTimeout = 150 * time.Second
	// queueTolerance is the wait that does not count as having taken time away from an analysis.
	queueTolerance = 5 * time.Second
)

var jobIDRe = regexp.MustCompile(`^[A-Za-z0-9_-]{8,64}$`)

// analysisRequest is DASTAnalysisRequest of openapi-internal.yaml.
type analysisRequest struct {
	JobID              string `json:"jobId"`
	SnapshotPath       string `json:"snapshotPath"`
	CommitSHA          string `json:"commitSha"`
	SourceDigestSHA256 string `json:"sourceDigestSha256"`
	TargetProfile      string `json:"targetProfile"`
	DASTEntrypoint     string `json:"dastEntrypoint"`
}

type analyzer struct {
	snapshotRoot  string
	limits        limits
	timeout       time.Duration
	minAnalysis   time.Duration
	tolerance     time.Duration
	target        *targetClient
	appURL        *url.URL
	scanner       scanner
	key           ed25519.PrivateKey
	engineVersion string
	rulesetHash   string
	confinement   string
	// slot serialises the jobs: there is one dast-target.
	slot chan struct{}
}

type requestError struct{ code, message string }

func (a *analyzer) decode(w http.ResponseWriter, r *http.Request) (analysisRequest, *requestError) {
	var req analysisRequest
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

func (a *analyzer) validate(req analysisRequest) *requestError {
	for _, s := range []string{req.JobID, req.SnapshotPath, req.CommitSHA, req.SourceDigestSHA256, req.TargetProfile, req.DASTEntrypoint} {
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
	case req.TargetProfile != targetProfile:
		return &requestError{"BAD_REQUEST", "targetProfile non supportato."}
	case len([]rune(req.DASTEntrypoint)) > maxEntrypointLen:
		return &requestError{"BAD_REQUEST", "dastEntrypoint troppo lungo."}
	}
	return nil
}

// acquire waits for the sandbox, but only while enough of the request budget would be left.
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
	apierr.WritePublic(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Analizzatore DAST occupato, riprovare.", err)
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
		log.Printf("[%s] job=%s rejected: %q", serviceName, req.JobID, err)
		apierr.WritePublic(w, http.StatusBadRequest, "BAD_REQUEST", "Snapshot non ammesso o non corrispondente al sourceDigest.", nil)
	case err != nil:
		apierr.WritePublic(w, http.StatusBadGateway, "UPSTREAM_ERROR", "Analisi DAST non completata.", err)
	case resp.Attestation.Verdict == schema.VerdictError && ctx.Err() != nil && queued > a.tolerance:
		// The queue took the time the analysis needed: retry later instead of signing an ERROR.
		writeBusy(w, ctx.Err())
	default:
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(resp); err != nil {
			log.Printf("[%s] job=%s write response: %v", serviceName, req.JobID, err)
		}
	}
}

// analyze runs one job in a sandbox that never ran another one. An error means that nothing can be signed.
func (a *analyzer) analyze(ctx context.Context, req analysisRequest) (analysisResponse, error) {
	if err := verifySnapshot(req.SnapshotPath, req.SourceDigestSHA256); err != nil {
		return analysisResponse{}, err
	}
	if err := checkLimits(req.SnapshotPath, a.limits); err != nil {
		return analysisResponse{}, err
	}
	bootID, err := a.target.waitFresh(ctx)
	if err != nil {
		return analysisResponse{}, err
	}
	defer func() {
		if err := a.target.stop(ctx, req.JobID); err != nil {
			log.Printf("[%s] job=%s stop: %v", serviceName, req.JobID, err)
		}
	}()
	if err := a.target.upload(ctx, req, bootID, a.limits); err != nil {
		return analysisResponse{}, err
	}
	nonce := rand.Text()
	info, err := a.target.start(ctx, req, bootID, nonce)
	if public := (*notStartable)(nil); errors.As(err, &public) {
		return a.report(req, rawReport{Problems: []string{public.reason}})
	}
	if err != nil {
		return analysisResponse{}, err
	}
	report, err := a.scan(ctx, req, info, bootID, nonce)
	if err != nil {
		return analysisResponse{}, err
	}
	return a.report(req, report)
}

func (a *analyzer) report(req analysisRequest, report rawReport) (analysisResponse, error) {
	if len(report.Problems) > 0 {
		log.Printf("[%s] job=%s incomplete analysis: %d problems, first: %q", serviceName, req.JobID, len(report.Problems), report.Problems[0])
	}
	return a.attest(req, report)
}

// scan runs ZAP against the started application and checks afterwards that it was there until the end.
func (a *analyzer) scan(ctx context.Context, req analysisRequest, info *targetInfo, bootID, nonce string) (rawReport, error) {
	report := rawReport{Target: info}
	document, err := fetchOpenAPI(ctx, a.appURL, nonce)
	if err != nil {
		report.Problems = []string{"Documento OpenAPI non utilizzabile: " + err.Error() + "."}
		return report, nil
	}
	relay, err := startRelay(a.appURL, nonce)
	if err != nil {
		return report, err
	}
	defer relay.close()
	result := a.scanner.scan(ctx, req.JobID, scanTask{app: a.appURL, routes: info.Routes, openAPI: document, relay: relay.port()})
	cov := relay.transport.coverage()
	report.ZAP, report.Alerts, report.Coverage = result.raw, result.alerts, &cov
	report.Problems = slices.Concat(result.problems, coverageProblems(cov))
	st, err := a.target.status(ctx)
	if err != nil || st.BootID != bootID || st.JobID != req.JobID || st.Status != statusRunning || st.ConnectErrors > 0 {
		report.Problems = append(report.Problems, "L'applicazione è caduta durante la scansione.")
	}
	return report, nil
}
