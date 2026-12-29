package main

import (
	"context"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"io"
	"log"
	"net/http"
	"regexp"
	"strconv"
	"time"
	"uuid"

	apierr "eth-adam/services/pkg/errors"
	"eth-adam/services/pkg/mtls"
	"eth-adam/services/pkg/schema"
	"eth-adam/services/pkg/validate"
)

const (
	maxBodyBytes      = 64 << 10
	maxRepoURLLen     = 512
	maxEntrypointLen  = 256
	busyRetryAfter    = 30 * time.Second
	codeNotAccessible = "REPO_NOT_ACCESSIBLE"
	codeNotOnDefault  = "COMMIT_NOT_ON_DEFAULT_BRANCH"
)

var (
	jobIDRe = regexp.MustCompile(`^[A-Za-z0-9_-]{8,64}$`)
	uuidRe  = regexp.MustCompile(`^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$`)
)

// resolveRequest is ResolveJobRequest of openapi-internal.yaml.
type resolveRequest struct {
	UserID      string `json:"userId"`
	RepoURL     string `json:"repoUrl"`
	CommitSHA   string `json:"commitSha"`
	GitHubToken secret `json:"githubToken"`
}

// confirmRequest is InternalConfirmJobRequest of openapi-internal.yaml.
type confirmRequest struct {
	UserID             string `json:"userId"`
	ConfirmedCommitSHA string `json:"confirmedCommitSha"`
	GitHubToken        secret `json:"githubToken"`
	DASTEntrypoint     string `json:"dastEntrypoint"`
}

// cancelRequest is InternalCancelJobRequest of openapi-internal.yaml.
type cancelRequest struct {
	UserID string `json:"userId"`
}

// prepareResponse is PrepareJobResponse of openapi-internal.yaml.
type prepareResponse struct {
	JobID                 string          `json:"jobId"`
	CanonicalRepoURL      string          `json:"canonicalRepoUrl"`
	Owner                 string          `json:"owner"`
	Repo                  string          `json:"repo"`
	CommitSHA             string          `json:"commitSha"`
	CommitMessage         string          `json:"commitMessage"`
	CommittedAt           time.Time       `json:"committedAt"`
	ConfirmationExpiresAt time.Time       `json:"confirmationExpiresAt"`
	State                 schema.JobState `json:"state"`
}

// jobSummary is JobSummary of openapi-internal.yaml, for a job that has no certificate yet.
type jobSummary struct {
	JobID            string          `json:"jobId"`
	CanonicalRepoURL string          `json:"canonicalRepoUrl"`
	Owner            string          `json:"owner"`
	Repo             string          `json:"repo"`
	CommitSHA        string          `json:"commitSha"`
	State            schema.JobState `json:"state"`
	CreatedAt        time.Time       `json:"createdAt"`
	ExpiresAt        time.Time       `json:"expiresAt,omitzero"`
}

func summarise(job schema.AnalysisJob, state schema.JobState) jobSummary {
	return jobSummary{JobID: job.JobID, CanonicalRepoURL: job.CanonicalRepoURL, Owner: job.Owner, Repo: job.Repo,
		CommitSHA: job.CommitSHA, State: state, CreatedAt: job.CreatedAt, ExpiresAt: job.ExpiresAt}
}

// badRequest is an invalid request, answered with 400.
type badRequest struct{ code, message string }

func (e *badRequest) Error() string { return e.code }

// readJSON decodes the body strictly and wipes it: it may contain the PAT.
func readJSON(w http.ResponseWriter, r *http.Request, out any) error {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBodyBytes))
	defer func() { clear(body) }()
	if err != nil {
		return &badRequest{"BAD_REQUEST", "Payload illeggibile o troppo grande."}
	}
	// The error is not logged: it could quote the body.
	err = jsonv2.Unmarshal(body, out, jsonv2.RejectUnknownMembers(true))
	switch {
	case errors.Is(err, errUnsafeToken):
		return &badRequest{"UNSAFE_INPUT", "Token GitHub non valido."}
	case err != nil:
		return &badRequest{"INVALID_JSON", "Payload JSON non valido."}
	}
	return nil
}

func checkUserID(id string) error {
	if !uuidRe.MatchString(id) {
		return &badRequest{"BAD_REQUEST", "userId non valido."}
	}
	return nil
}

func checkCommitSHA(sha string) error {
	if validate.CommitSHA(sha) != nil {
		return &badRequest{"INVALID_COMMIT_SHA", "commitSha deve essere di 40 caratteri esadecimali minuscoli."}
	}
	return nil
}

func pathJobID(r *http.Request) (string, error) {
	id := r.PathValue("jobId")
	if !jobIDRe.MatchString(id) {
		return "", &badRequest{"BAD_REQUEST", "jobId non valido."}
	}
	return id, nil
}

// apiHandler returns the status and payload of a success, or an error translated by writeError.
type apiHandler func(w http.ResponseWriter, r *http.Request) (int, any, error)

// handle applies the request timeout, the X-Request-ID correlation and the error masking.
func (v *verifier) handle(next apiHandler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), v.requestTimeout)
		defer cancel()
		if id := r.Header.Get("X-Request-ID"); uuidRe.MatchString(id) {
			ctx = context.WithValue(ctx, requestIDKey{}, id)
		}
		status, payload, err := next(w, r.WithContext(ctx))
		if err != nil {
			writeError(w, err)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		if err := json.NewEncoder(w).Encode(payload); err != nil {
			log.Printf("[verifier] write response: %v", err)
		}
	})
}

func writeError(w http.ResponseWriter, err error) {
	var bad *badRequest
	var limited *rateLimitError
	switch {
	case errors.As(err, &bad):
		apierr.WritePublic(w, http.StatusBadRequest, bad.code, bad.message, nil)
	case errors.As(err, &limited):
		setRetryAfter(w, limited.retryAfter)
		apierr.WritePublic(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", reasonRateLimited, err)
	case errors.Is(err, errNoSlot):
		setRetryAfter(w, busyRetryAfter)
		apierr.WritePublic(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Troppi job in corso: riprovare più tardi.", nil)
	case errors.Is(err, errOracleBusy):
		apierr.WritePublic(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Servizio temporaneamente non disponibile.", err)
	case errors.Is(err, errNotOnDefault):
		apierr.WritePublic(w, http.StatusUnprocessableEntity, codeNotOnDefault, "Commit non presente nel branch di default.", err)
	case errors.Is(err, errNotAccessible):
		apierr.WritePublic(w, http.StatusUnprocessableEntity, codeNotAccessible, reasonNotAccessible, err)
	case errors.Is(err, errJobForbidden):
		apierr.WritePublic(w, http.StatusForbidden, "FORBIDDEN", "Job non accessibile.", err)
	case errors.Is(err, errJobNotFound):
		apierr.WritePublic(w, http.StatusNotFound, "NOT_FOUND", "Job inesistente.", nil)
	case errors.Is(err, errJobConflict):
		apierr.WritePublic(w, http.StatusConflict, "JOB_STATE_CONFLICT", "Il job non è in attesa di conferma o la conferma è scaduta.", err)
	case errors.Is(err, errCommitChanged):
		apierr.WritePublic(w, http.StatusConflict, "CONFLICT", "Il commit confermato non è quello del job.", nil)
	default:
		apierr.WritePublic(w, http.StatusBadGateway, "UPSTREAM_ERROR", "Servizio esterno non disponibile.", err)
	}
}

func setRetryAfter(w http.ResponseWriter, d time.Duration) {
	w.Header().Set("Retry-After", strconv.Itoa(int((d+time.Second-1)/time.Second)))
}

var errCommitChanged = errors.New("confirmed commit differs from the job")

func (v *verifier) resolve(w http.ResponseWriter, r *http.Request) (int, any, error) {
	var req resolveRequest
	defer func() { req.GitHubToken.wipe() }()
	if err := readJSON(w, r, &req); err != nil {
		return 0, nil, err
	}
	if err := checkUserID(req.UserID); err != nil {
		return 0, nil, err
	}
	if req.CommitSHA != "" {
		if err := checkCommitSHA(req.CommitSHA); err != nil {
			return 0, nil, err
		}
	}
	_, owner, name, err := validate.CanonicalizeGitHubRepoURL(req.RepoURL)
	if err != nil || len(req.RepoURL) > maxRepoURLLen {
		return 0, nil, &badRequest{"INVALID_REPO_URL", "URL atteso: https://github.com/<owner>/<repo>."}
	}

	repo, commit, err := v.lookup(r.Context(), owner, name, req.CommitSHA, req.GitHubToken)
	if err != nil {
		return 0, nil, err
	}
	resp := prepareResponse{
		JobID:            uuid.NewV4().String(),
		CanonicalRepoURL: repo.canonicalURL, Owner: repo.owner, Repo: repo.name,
		CommitSHA: commit.sha, CommitMessage: commit.message, CommittedAt: commit.committedAt,
		ConfirmationExpiresAt: v.now().UTC().Add(v.confirmationTTL).Truncate(time.Second),
		State:                 schema.StateAwaitingConfirmation,
	}
	err = v.oracle.createJob(r.Context(), createJobRequest{
		JobID: resp.JobID, UserID: req.UserID, CanonicalRepoURL: resp.CanonicalRepoURL, Owner: resp.Owner, Repo: resp.Repo,
		CommitSHA: resp.CommitSHA, CommitMessage: resp.CommitMessage, CommittedAt: &resp.CommittedAt,
		ConfirmationExpiresAt: resp.ConfirmationExpiresAt,
	})
	if err != nil {
		// On this route a 403, 404 or 409 of oracle is an internal problem, not something the user can fix.
		if !errors.Is(err, errOracleBusy) && !errors.Is(err, errOracle) {
			err = errors.Join(errOracle, errors.New("create job: "+err.Error()))
		}
		return 0, nil, err
	}
	return http.StatusOK, resp, nil
}

// lookup resolves repository and commit on GitHub, keeping only commits of the default branch.
func (v *verifier) lookup(ctx context.Context, owner, name, sha string, token secret) (repoInfo, commitInfo, error) {
	repo, err := v.github.repository(ctx, owner, name, token)
	if err != nil {
		return repo, commitInfo{}, err
	}
	commit, err := v.github.commit(ctx, repo, sha, token)
	if err != nil {
		return repo, commit, err
	}
	if sha != "" {
		err = v.github.checkOnDefaultBranch(ctx, repo, sha, token)
	}
	return repo, commit, err
}

func (v *verifier) confirm(w http.ResponseWriter, r *http.Request) (int, any, error) {
	var req confirmRequest
	started := false
	defer func() {
		if !started { // otherwise the background job owns the token
			req.GitHubToken.wipe()
		}
	}()
	jobID, err := pathJobID(r)
	if err != nil {
		return 0, nil, err
	}
	if err := readJSON(w, r, &req); err != nil {
		return 0, nil, err
	}
	if err := req.check(); err != nil {
		return 0, nil, err
	}

	job, err := v.pendingJob(r.Context(), jobID, req.UserID)
	if err != nil {
		return 0, nil, err
	}
	if job.CommitSHA != req.ConfirmedCommitSHA {
		return 0, nil, errCommitChanged
	}
	if job.ConfirmationExpiresAt == nil || !v.now().Before(*job.ConfirmationExpiresAt) {
		return 0, nil, errJobConflict
	}
	if err := v.reserve(jobID); err != nil {
		return 0, nil, err
	}
	confirmedAt := v.now() // just before the time that oracle records for its watchdog
	if err := v.update(r.Context(), jobID, updateJobRequest{State: schema.StateFetching}); err != nil {
		v.release(jobID)
		return 0, nil, err
	}
	job.State = schema.StateFetching
	requestID, _ := r.Context().Value(requestIDKey{}).(string)
	started = true
	v.start(job, req.GitHubToken, req.DASTEntrypoint, requestID, confirmedAt)
	return http.StatusAccepted, summarise(job, schema.StateFetching), nil
}

func (req *confirmRequest) check() error {
	if err := checkUserID(req.UserID); err != nil {
		return err
	}
	if err := checkCommitSHA(req.ConfirmedCommitSHA); err != nil {
		return err
	}
	if len(req.DASTEntrypoint) > maxEntrypointLen || validate.SafeString(req.DASTEntrypoint) != nil {
		return &badRequest{"UNSAFE_INPUT", "dastEntrypoint non valido."}
	}
	return nil
}

// pendingJob reads a job of userID that is still waiting for the confirmation.
func (v *verifier) pendingJob(ctx context.Context, jobID, userID string) (schema.AnalysisJob, error) {
	job, err := v.oracle.getJob(ctx, jobID, userID)
	if err == nil && job.State != schema.StateAwaitingConfirmation {
		err = errJobConflict
	}
	return job, err
}

func (v *verifier) cancel(w http.ResponseWriter, r *http.Request) (int, any, error) {
	jobID, err := pathJobID(r)
	if err != nil {
		return 0, nil, err
	}
	var req cancelRequest
	if err := readJSON(w, r, &req); err != nil {
		return 0, nil, err
	}
	if err := checkUserID(req.UserID); err != nil {
		return 0, nil, err
	}
	job, err := v.pendingJob(r.Context(), jobID, req.UserID)
	if err != nil {
		return 0, nil, err
	}
	update := updateJobRequest{State: schema.StateRejected, RejectionReason: reasonCancelled}
	if err := v.update(r.Context(), jobID, update); err != nil {
		return 0, nil, err
	}
	return http.StatusOK, summarise(job, schema.StateRejected), nil
}

// routes exposes the API to the gateway only. /healthz is added by pkg/mtls.
func (v *verifier) routes(useMTLS bool) *http.ServeMux {
	mux := http.NewServeMux()
	for pattern, h := range map[string]apiHandler{
		"POST /v1/jobs/resolve":         v.resolve,
		"POST /v1/jobs/{jobId}/confirm": v.confirm,
		"POST /v1/jobs/{jobId}/cancel":  v.cancel,
	} {
		handler := v.handle(h)
		if useMTLS {
			handler = mtls.RequireClientCN([]string{"gateway"}, handler)
		}
		mux.Handle(pattern, handler)
	}
	return mux
}
