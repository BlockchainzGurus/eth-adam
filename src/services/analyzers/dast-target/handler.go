package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"regexp"

	apierr "eth-adam/services/pkg/errors"
	"eth-adam/services/pkg/validate"
)

const maxControlBody = 16 << 10

var (
	jobIDRe = regexp.MustCompile(`^[A-Za-z0-9_-]{8,64}$`)
	nonceRe = regexp.MustCompile(`^[A-Za-z0-9_-]{16,64}$`)
)

type startRequest struct {
	JobID              string `json:"jobId"`
	SourceDigestSHA256 string `json:"sourceDigestSha256"`
	Nonce              string `json:"nonce"`
	Entrypoint         string `json:"entrypoint,omitempty"`
}

type stopRequest struct {
	JobID string `json:"jobId"`
}

type statusResponse struct {
	Status        string      `json:"status"`
	BootID        string      `json:"bootId"`
	JobID         string      `json:"jobId,omitempty"`
	ConnectErrors int         `json:"connectErrors"`
	Target        *targetInfo `json:"target,omitempty"`
}

// targetInfo describes what was started. Framework and Routes come from the process of the application: they are hints.
type targetInfo struct {
	Entrypoint string   `json:"entrypoint"`
	Framework  string   `json:"framework"`
	Routes     []string `json:"routes"`
	Warnings   []string `json:"warnings"`
	Runtime    []string `json:"runtime"`
}

// startFailure is the answer to an application that cannot be started (code TARGET_NOT_STARTABLE).
type startFailure struct {
	Error  string `json:"error"`
	Code   string `json:"code"`
	Reason string `json:"reason"`
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		log.Printf("[%s] write response: %v", serviceName, err)
	}
}

func decodeControl(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxControlBody))
	dec.DisallowUnknownFields()
	err := dec.Decode(v)
	if err == nil {
		if _, err = dec.Token(); errors.Is(err, io.EOF) {
			return true
		}
	}
	apierr.WritePublic(w, http.StatusBadRequest, "INVALID_JSON", "Payload JSON non valido.", nil)
	return false
}

func writeConflict(w http.ResponseWriter, err error) {
	apierr.WritePublic(w, http.StatusConflict, "SANDBOX_BUSY", "Sandbox DAST occupata o in uno stato non compatibile.", err)
}

func badRequest(w http.ResponseWriter, message string) {
	apierr.WritePublic(w, http.StatusBadRequest, "BAD_REQUEST", message, nil)
}

func (s *sandbox) response(target *targetInfo) statusResponse {
	status, jobID, connectErrors := s.currentStatus()
	return statusResponse{Status: status, BootID: s.bootID, JobID: jobID, ConnectErrors: connectErrors, Target: target}
}

func (s *sandbox) handleStatus(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.response(nil))
}

// handleSnapshot writes the tar in the body below the work directory and checks its sourceDigest (AC-INT-CODE-02).
func (s *sandbox) handleSnapshot(w http.ResponseWriter, r *http.Request) {
	jobID, digest := r.PathValue("jobId"), r.URL.Query().Get("sourceDigestSha256")
	if !jobIDRe.MatchString(jobID) || validate.SHA256Hex(digest) != nil {
		badRequest(w, "jobId o sourceDigestSha256 non valido.")
		return
	}
	if err := s.acquire(jobID, digest); err != nil {
		writeConflict(w, err)
		return
	}
	body := http.MaxBytesReader(w, r.Body, s.limits.maxStream())
	if err := receiveSnapshot(body, s.sourceDir(), digest, s.limits); err != nil {
		log.Printf("[%s] job=%s snapshot rejected: %q", serviceName, jobID, err) // #nosec G706 -- jobID matches jobIDRe, err is quoted
		badRequest(w, "Snapshot non ammesso o non corrispondente al sourceDigest.")
		return
	}
	if err := s.advance(jobID, statusLoading, statusLoaded); err != nil {
		writeConflict(w, err)
		return
	}
	writeJSON(w, http.StatusOK, s.response(nil))
}

func (s *sandbox) handleStart(w http.ResponseWriter, r *http.Request) {
	var req startRequest
	if !decodeControl(w, r, &req) {
		return
	}
	if !jobIDRe.MatchString(req.JobID) || !nonceRe.MatchString(req.Nonce) || validate.SHA256Hex(req.SourceDigestSHA256) != nil {
		badRequest(w, "jobId, nonce o sourceDigestSha256 non valido.")
		return
	}
	s.mu.Lock()
	sameDigest := s.digest == req.SourceDigestSHA256
	s.mu.Unlock()
	if !sameDigest {
		writeConflict(w, errors.New("sourceDigest differs from the loaded snapshot"))
		return
	}
	if err := s.advance(req.JobID, statusLoaded, statusStarting); err != nil {
		writeConflict(w, err)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), s.startMax)
	defer cancel()
	info, err := s.startApp(ctx, req)
	if err != nil {
		_ = s.advance(req.JobID, statusStarting, statusExited)
		reason := "Errore interno della sandbox."
		if public := (*startError)(nil); errors.As(err, &public) {
			reason = public.reason
		}
		log.Printf("[%s] job=%s not startable: %q", serviceName, req.JobID, err)
		writeJSON(w, http.StatusUnprocessableEntity, startFailure{
			Error: "Applicazione non avviabile nella sandbox.", Code: "TARGET_NOT_STARTABLE", Reason: reason,
		})
		return
	}
	writeJSON(w, http.StatusOK, s.response(info))
}

func (s *sandbox) handleStop(w http.ResponseWriter, r *http.Request) {
	var req stopRequest
	if !decodeControl(w, r, &req) {
		return
	}
	if !jobIDRe.MatchString(req.JobID) {
		badRequest(w, "jobId non valido.")
		return
	}
	if !s.owns(req.JobID) {
		writeConflict(w, errSandboxOwnerDenied)
		return
	}
	s.drain()
	writeJSON(w, http.StatusOK, s.response(nil))
}
