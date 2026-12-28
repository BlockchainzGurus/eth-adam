package main

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	apierr "eth-adam/services/pkg/errors"
	"eth-adam/services/pkg/schema"
	"eth-adam/services/pkg/validate"
)

const (
	maxCreateJobBodyBytes = 64 << 10
	maxUpdateJobBodyBytes = 256 << 10
	defaultListLimit      = 20
	maxListLimit          = 100
)

var (
	jobIDRe = regexp.MustCompile(`^[A-Za-z0-9_-]{8,64}$`)
	uuidRe  = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
)

var validJobStates = map[schema.JobState]bool{
	schema.StateSubmitted:            true,
	schema.StateAwaitingConfirmation: true,
	schema.StateFetching:             true,
	schema.StateAnalyzing:            true,
	schema.StateAggregating:          true,
	schema.StateProving:              true,
	schema.StateMonitorCheck:         true,
	schema.StateCertified:            true,
	schema.StateRejected:             true,
	schema.StateExpired:              true,
	schema.StateRevoked:              true,
}

func validateJobID(jobID string) error {
	if !jobIDRe.MatchString(jobID) {
		return errors.New("jobId must match ^[A-Za-z0-9_-]{8,64}$")
	}
	return nil
}

func normalizeUUID(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if !uuidRe.MatchString(trimmed) {
		return "", errors.New("invalid UUID format")
	}
	return strings.ToLower(trimmed), nil
}

func validateJobState(state schema.JobState) error {
	if !validJobStates[state] {
		return errors.New("unknown job state")
	}
	return nil
}

func decodeStrictJSON(w http.ResponseWriter, r *http.Request, maxBytes int64, dst any) error {
	limited := http.MaxBytesReader(w, r.Body, maxBytes)
	dec := json.NewDecoder(limited)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return errors.New("unexpected trailing content in JSON body")
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeStoreError(w http.ResponseWriter, err error, defaultMsg string) {
	switch {
	case errors.Is(err, errNotFound):
		apierr.WritePublic(w, http.StatusNotFound, "NOT_FOUND", "Job non trovato.", err)
	case errors.Is(err, errForbidden):
		apierr.WritePublic(w, http.StatusForbidden, "FORBIDDEN", "Accesso negato alla risorsa richiesta.", err)
	case errors.Is(err, errStateConflict):
		apierr.WritePublic(w, http.StatusConflict, "JOB_STATE_CONFLICT", "Transizione di stato non consentita.", err)
	case errors.Is(err, errConflict):
		apierr.WritePublic(w, http.StatusConflict, "CONFLICT", "Job già esistente.", err)
	default:
		apierr.WritePublic(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", defaultMsg, err)
	}
}

func validateCreateJobRequest(req *createJobRequest, now time.Time) error {
	if err := validateJobID(req.JobID); err != nil {
		return err
	}
	uid, err := normalizeUUID(req.UserID)
	if err != nil {
		return errors.New("userId non valido")
	}
	req.UserID = uid

	canonical, owner, repo, err := validate.CanonicalizeGitHubRepoURL(req.CanonicalRepoURL)
	if err != nil {
		return err
	}
	if canonical != req.CanonicalRepoURL || owner != req.Owner || repo != req.Repo {
		return errors.New("canonicalRepoUrl, owner e repo devono essere canonici e coerenti")
	}
	if err := validate.CommitSHA(req.CommitSHA); err != nil {
		return err
	}
	if err := validate.SafeString(req.CommitMessage); err != nil {
		return err
	}
	if req.ConfirmationExpiresAt.IsZero() || !req.ConfirmationExpiresAt.After(now) {
		return errors.New("confirmationExpiresAt deve essere nel futuro")
	}
	return nil
}

func validateUpdateJobRequest(req updateJobRequest) error {
	if req.State != nil {
		if err := validateJobState(*req.State); err != nil {
			return err
		}
	}
	if req.SourceDigestSHA256 != nil {
		if err := validate.SHA256Hex(*req.SourceDigestSHA256); err != nil {
			return err
		}
	}
	if req.RejectionReason != nil {
		if err := validate.SafeString(*req.RejectionReason); err != nil {
			return err
		}
	}
	if req.Details != nil {
		if err := validate.SafeFieldMap(req.Details); err != nil {
			return err
		}
	}
	return nil
}

func parseListJobsFilter(r *http.Request) (jobListFilter, error) {
	q := r.URL.Query()
	uid, err := normalizeUUID(q.Get("userId"))
	if err != nil {
		return jobListFilter{}, errors.New("userId obbligatorio e deve essere un UUID valido")
	}

	limit := defaultListLimit
	if rawLimit := strings.TrimSpace(q.Get("limit")); rawLimit != "" {
		parsed, err := strconv.Atoi(rawLimit)
		if err != nil || parsed < 1 || parsed > maxListLimit {
			return jobListFilter{}, errors.New("limit deve essere compreso tra 1 e 100")
		}
		limit = parsed
	}

	filter := jobListFilter{UserID: uid, Limit: limit}
	if rawState := strings.TrimSpace(q.Get("state")); rawState != "" {
		st := schema.JobState(rawState)
		if err := validateJobState(st); err != nil {
			return jobListFilter{}, errors.New("state non valido")
		}
		filter.State = st
	}
	if rawCursor := strings.TrimSpace(q.Get("cursor")); rawCursor != "" {
		ts, id, err := decodeJobCursor(rawCursor)
		if err != nil {
			return jobListFilter{}, errors.New("cursor non valido")
		}
		filter.CursorTime = &ts
		filter.CursorID = id
	}
	return filter, nil
}

func (s *oracleServer) handleCreateJob(w http.ResponseWriter, r *http.Request) {
	var req createJobRequest
	if err := decodeStrictJSON(w, r, maxCreateJobBodyBytes, &req); err != nil {
		apierr.WritePublic(w, http.StatusBadRequest, "BAD_REQUEST", "Payload job non valido.", err)
		return
	}
	now := s.now()
	if err := validateCreateJobRequest(&req, now); err != nil {
		apierr.WritePublic(w, http.StatusBadRequest, "BAD_REQUEST", "Parametri job non validi.", err)
		return
	}

	expiresAt := now.Add(s.cfg.CertValidity)
	job, err := s.store.CreateJob(r.Context(), req, expiresAt, now)
	if err != nil {
		writeStoreError(w, err, "Impossibile creare il job su Certificate DB.")
		return
	}
	writeJSON(w, http.StatusCreated, job)
}

func (s *oracleServer) handleUpdateJob(w http.ResponseWriter, r *http.Request) {
	jobID := r.PathValue("jobId")
	if err := validateJobID(jobID); err != nil {
		apierr.WritePublic(w, http.StatusBadRequest, "BAD_REQUEST", "jobId non valido.", err)
		return
	}
	var req updateJobRequest
	if err := decodeStrictJSON(w, r, maxUpdateJobBodyBytes, &req); err != nil {
		apierr.WritePublic(w, http.StatusBadRequest, "BAD_REQUEST", "Payload aggiornamento job non valido.", err)
		return
	}
	if err := validateUpdateJobRequest(req); err != nil {
		apierr.WritePublic(w, http.StatusBadRequest, "BAD_REQUEST", "Campi aggiornamento job non validi.", err)
		return
	}

	job, err := s.store.UpdateJob(r.Context(), jobID, req, s.now())
	if err != nil {
		writeStoreError(w, err, "Impossibile aggiornare il job su Certificate DB.")
		return
	}
	writeJSON(w, http.StatusOK, job)
}

func (s *oracleServer) handleListJobs(w http.ResponseWriter, r *http.Request) {
	filter, err := parseListJobsFilter(r)
	if err != nil {
		apierr.WritePublic(w, http.StatusBadRequest, "BAD_REQUEST", "Parametri di ricerca job non validi.", err)
		return
	}
	page, err := s.store.ListJobs(r.Context(), filter)
	if err != nil {
		writeStoreError(w, err, "Impossibile leggere la lista dei job.")
		return
	}
	if page.Items == nil {
		page.Items = []jobSummary{}
	}
	writeJSON(w, http.StatusOK, jobListResponse(page))
}

func (s *oracleServer) handleGetJob(w http.ResponseWriter, r *http.Request) {
	jobID := r.PathValue("jobId")
	if err := validateJobID(jobID); err != nil {
		apierr.WritePublic(w, http.StatusBadRequest, "BAD_REQUEST", "jobId non valido.", err)
		return
	}

	ownerUserID := ""
	if rawUID := strings.TrimSpace(r.URL.Query().Get("userId")); rawUID != "" {
		uid, err := normalizeUUID(rawUID)
		if err != nil {
			apierr.WritePublic(w, http.StatusBadRequest, "BAD_REQUEST", "userId non valido.", err)
			return
		}
		ownerUserID = uid
	}

	detail, err := s.store.GetJobDetail(r.Context(), jobID, ownerUserID)
	if err != nil {
		writeStoreError(w, err, "Impossibile leggere il dettaglio del job.")
		return
	}
	writeJSON(w, http.StatusOK, detail)
}
