package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"log"
	"net/http"
	"regexp"
	"sync/atomic"
	"time"

	"eth-adam/services/pkg/crypto"
	apierr "eth-adam/services/pkg/errors"
	"eth-adam/services/pkg/schema"
	"eth-adam/services/pkg/validate"
)

// maxBodyBytes covers the sources and the raw SAST report, which holds the whole output of Semgrep.
const maxBodyBytes = 64 << 20

// budget divides the time of a request, below HTTP_WRITE_TIMEOUT (375s).
type budget struct {
	total     time.Duration // whole request
	analysis  time.Duration // what must be left after the queue to start
	guardrail time.Duration // all the windows
	model     time.Duration
	tolerance time.Duration // wait that does not count as having taken time away from an analysis
}

var defaultBudget = budget{
	total: 360 * time.Second, analysis: 300 * time.Second, guardrail: 200 * time.Second, model: 120 * time.Second,
	tolerance: 5 * time.Second,
}

var jobIDRe = regexp.MustCompile(`^[A-Za-z0-9_-]{8,64}$`)

type analyzer struct {
	key            ed25519.PrivateKey
	sastKey        ed25519.PublicKey
	guardrail      GuardrailClient
	guardrailModel string
	threshold      float64
	backends       backends
	localLimit     int // payload limit of the local backend, at most maxPayloadBytes
	rulesetHash    string
	budget         budget
	now            func() time.Time
	// slot serialises the analyses: guardrail and local model share one GPU.
	slot chan struct{}
	// reported is the last model name reported by the backend shown in /healthz.
	reported atomic.Pointer[string]
}

// healthBackend is the backend whose model is the engineVersion of /healthz: always the same one, so that oracle does
// not see a new version whenever a private repository follows a public one.
func (a *analyzer) healthBackend() modelBackend {
	if a.backends.gemini != nil {
		return a.backends.gemini
	}
	return a.backends.local
}

// engineVersion is the last model name reported by the healthBackend, empty until its first answer.
func (a *analyzer) engineVersion() string {
	if v := a.reported.Load(); v != nil {
		return *v
	}
	return ""
}

type requestError struct{ code, message string }

func decode(w http.ResponseWriter, r *http.Request) (*schema.LLMAnalysisRequest, *requestError) {
	var req schema.LLMAnalysisRequest
	// The error is not logged: it could quote the code.
	err := jsonv2.UnmarshalRead(http.MaxBytesReader(w, r.Body, maxBodyBytes), &req, jsonv2.RejectUnknownMembers(true))
	if err != nil {
		return nil, &requestError{"INVALID_JSON", "Payload JSON non valido o troppo grande."}
	}
	return &req, validateRequest(&req)
}

func validateRequest(req *schema.LLMAnalysisRequest) *requestError {
	switch {
	case !jobIDRe.MatchString(req.JobID):
		return &requestError{"BAD_REQUEST", "jobId non valido."}
	case validate.CommitSHA(req.CommitSHA) != nil:
		return &requestError{"INVALID_COMMIT_SHA", "commitSha non valido."}
	case validate.SHA256Hex(req.SourceDigestSHA256) != nil:
		return &requestError{"BAD_REQUEST", "sourceDigestSha256 non valido."}
	case req.RepoVisibility != schema.RepoPublic && req.RepoVisibility != schema.RepoPrivate:
		return &requestError{"BAD_REQUEST", "repoVisibility deve essere public o private."}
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
	wait, cancel := context.WithTimeout(ctx, a.budget.total-a.budget.analysis)
	defer cancel()
	select {
	case a.slot <- struct{}{}:
		return true
	case <-wait.Done():
		return false
	}
}

func writeBusy(w http.ResponseWriter, err error) {
	apierr.WritePublic(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Analizzatore LLM occupato, riprovare.", err)
}

func (a *analyzer) handleAnalyze(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	req, reqErr := decode(w, r)
	if reqErr != nil {
		apierr.WritePublic(w, http.StatusBadRequest, reqErr.code, reqErr.message, nil)
		return
	}
	ev, err := verifyEvidence(req, a.sastKey, a.now())
	if err != nil {
		log.Printf("[llm-analyzer] job=%s rejected: %q", req.JobID, err.Error())
		apierr.WritePublic(w, http.StatusBadRequest, "BAD_REQUEST", "Evidenze SAST o codice non corrispondenti all'attestazione firmata.", nil)
		return
	}
	ctx, cancel := context.WithDeadline(r.Context(), start.Add(a.budget.total))
	defer cancel()
	if !a.acquire(ctx) {
		writeBusy(w, errors.New("queue wait exhausted"))
		return
	}
	defer func() { <-a.slot }()
	queued := time.Since(start)
	result, err := a.analyze(ctx, req, ev)
	if err == nil && result.verdict == schema.VerdictError && ctx.Err() != nil && queued > a.budget.tolerance {
		err = ctx.Err() // the queue took the time the analysis needed: retry later instead of signing an ERROR
	}
	if err != nil {
		writeBusy(w, err)
		return
	}
	if len(result.report.Problems) > 0 {
		log.Printf("[llm-analyzer] job=%s incomplete analysis: %d problems, first: %q", req.JobID, len(result.report.Problems), result.report.Problems[0])
	}
	resp, err := a.attest(req, result)
	if err != nil {
		apierr.WritePublic(w, http.StatusBadGateway, "UPSTREAM_ERROR", "Analisi LLM non completata.", err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(resp); err != nil {
		log.Printf("[llm-analyzer] job=%s write response: %v", req.JobID, err)
	}
}

// analyze runs the pipeline. Every failure is an outcome with verdict ERROR; the only error returned is a busy backend,
// to be retried. The model is called only after the guardrail has screened the whole payload.
func (a *analyzer) analyze(ctx context.Context, req *schema.LLMAnalysisRequest, ev evidence) (outcome, error) {
	o := outcome{verdict: schema.VerdictError, engine: engineNone, report: llmReport{
		RepoVisibility: string(req.RepoVisibility), SASTVerdict: ev.verdict, SASTReportHash: ev.reportHash,
		Guardrail: guardrailReport{Model: a.guardrailModel, Threshold: a.threshold}, NotReviewed: ev.notReviewed,
	}}
	fail := func(problems ...string) (outcome, error) {
		o.report.Problems = append(o.report.Problems, problems...)
		return o, nil
	}
	if ev.verdict == schema.VerdictError {
		return fail("SAST verdict is ERROR")
	}
	for _, p := range ev.missing {
		o.report.Problems = append(o.report.Problems, "source not received: "+p)
	}
	if len(o.report.Problems) > 0 {
		return o, nil
	}
	backend := a.backends.choose(req.RepoVisibility)
	if backend == nil {
		return fail("no model configured for a " + string(req.RepoVisibility) + " repository")
	}
	o.report.Backend = backend.kind()
	limit := maxPayloadBytes
	if backend.kind() == backendLocal {
		limit = a.localLimit
	}
	rv, problems, err := buildReview(ctx, req.CodeFiles, ev.findings, limit)
	o.report.Files, o.report.SASTFindings = rv.files, rv.findings
	if err != nil {
		return fail("review not assembled: " + err.Error())
	}
	if len(problems) > 0 {
		return fail(problems...)
	}
	o.report.PayloadSHA256 = crypto.SHA256Hex([]byte(rv.payload))

	if injection, err := a.screen(ctx, rv.payload, &o.report.Guardrail); err != nil {
		log.Printf("[llm-analyzer] job=%s guardrail: %q", req.JobID, err.Error())
		return fail("guardrail not available")
	} else if injection {
		o.verdict, o.engine, o.injection = schema.VerdictFail, engineGuardrailPrefix+a.guardrailModel, true
		return o, nil
	}
	return a.askModel(ctx, req, backend, rv, o)
}

// screen runs the guardrail on the whole payload and records the score.
func (a *analyzer) screen(ctx context.Context, payload string, report *guardrailReport) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, a.budget.guardrail)
	defer cancel()
	score, err := a.guardrail.EvaluatePromptInjection(ctx, payload)
	if err != nil {
		return false, err
	}
	report.Score = &score
	return !(score < a.threshold), nil // NaN counts as an injection
}

func (a *analyzer) askModel(ctx context.Context, req *schema.LLMAnalysisRequest, backend modelBackend, rv review, o outcome) (outcome, error) {
	ctx, cancel := context.WithTimeout(ctx, a.budget.model)
	defer cancel()
	n := newNonces()
	got, err := backend.ask(ctx, systemPrompt, userPrompt(rv.payload, n, req.VendoredCodeDetected))
	if errors.Is(err, errBackendBusy) {
		return o, err
	}
	var parsed answer
	if err == nil {
		o.engine = got.model
		if backend == a.healthBackend() {
			a.reported.Store(&got.model)
		}
		parsed, err = parseAnswer(got.text, n, rv)
	}
	if err != nil {
		o.report.Problems = append(o.report.Problems, err.Error())
		return o, nil
	}
	o.report.ModelVerdict, o.report.Findings, o.report.SASTReview = parsed.Verdict, parsed.Findings, parsed.SASTReview
	o.verdict = combine(o.report.SASTVerdict, parsed)
	return o, nil
}
