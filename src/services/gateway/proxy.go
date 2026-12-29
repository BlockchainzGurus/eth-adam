package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"unicode/utf8"

	apierr "eth-adam/services/pkg/errors"
	"eth-adam/services/pkg/schema"
	"eth-adam/services/pkg/validate"
)

const maxGatewayResourceBodyBytes = 64 << 10

var (
	jobIDRe    = regexp.MustCompile(`^[A-Za-z0-9_-]{8,64}$`)
	certHashRe = regexp.MustCompile(`^[0-9a-f]{64}$`)
	uuidRe     = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
)

type publicPrepareJobRequest struct {
	RepoURL     string `json:"repoUrl"`
	CommitSHA   string `json:"commitSha,omitempty"`
	GitHubToken string `json:"githubToken,omitempty"`
}

type publicConfirmJobRequest struct {
	ConfirmedCommitSHA string `json:"confirmedCommitSha"`
	GitHubToken        string `json:"githubToken,omitempty"`
	DASTEntrypoint     string `json:"dastEntrypoint,omitempty"`
}

type publicRevokeCertificateRequest struct {
	Reason string `json:"reason"`
}

func (s *gatewayServer) handlePrepare(w http.ResponseWriter, r *http.Request, sess verifiedSession) {
	var req publicPrepareJobRequest
	if !decodeRequiredGatewayJSON(w, r, &req, true, maxGatewayResourceBodyBytes) {
		return
	}
	canonical, _, _, err := validate.CanonicalizeGitHubRepoURL(req.RepoURL)
	if err != nil {
		apierr.WritePublic(w, http.StatusBadRequest, "INVALID_REPO_URL", "URL repository non valido.", err)
		return
	}
	if req.CommitSHA != "" {
		if err := validate.CommitSHA(req.CommitSHA); err != nil {
			apierr.WritePublic(w, http.StatusBadRequest, "INVALID_COMMIT_SHA", "Commit SHA non valido.", err)
			return
		}
	}
	if len(req.GitHubToken) > 256 || validate.SafeString(req.GitHubToken) != nil {
		apierr.WritePublic(w, http.StatusBadRequest, "UNSAFE_INPUT", "Token GitHub non valido.", nil)
		return
	}
	internalRequest := struct {
		UserID      string `json:"userId"`
		RepoURL     string `json:"repoUrl"`
		CommitSHA   string `json:"commitSha,omitempty"`
		GitHubToken string `json:"githubToken,omitempty"`
	}{
		UserID:      sess.User.UserID,
		RepoURL:     canonical,
		CommitSHA:   req.CommitSHA,
		GitHubToken: req.GitHubToken,
	}
	body, _ := json.Marshal(internalRequest)
	s.proxy(w, r, s.verifierBase, "/v1/jobs/resolve", nil, body)
}

func (s *gatewayServer) handleConfirm(w http.ResponseWriter, r *http.Request, sess verifiedSession) {
	jobID := r.PathValue("jobId")
	if !jobIDRe.MatchString(jobID) {
		apierr.WritePublic(w, http.StatusBadRequest, "BAD_REQUEST", "Job ID non valido.", nil)
		return
	}
	var req publicConfirmJobRequest
	if !decodeRequiredGatewayJSON(w, r, &req, true, maxGatewayResourceBodyBytes) {
		return
	}
	if err := validate.CommitSHA(req.ConfirmedCommitSHA); err != nil {
		apierr.WritePublic(w, http.StatusBadRequest, "INVALID_COMMIT_SHA", "Commit SHA non valido.", err)
		return
	}
	if len(req.GitHubToken) > 256 || validate.SafeString(req.GitHubToken) != nil ||
		len(req.DASTEntrypoint) > 256 || validate.SafeString(req.DASTEntrypoint) != nil {
		apierr.WritePublic(w, http.StatusBadRequest, "UNSAFE_INPUT", "Campo non valido.", nil)
		return
	}
	internalRequest := struct {
		UserID             string `json:"userId"`
		ConfirmedCommitSHA string `json:"confirmedCommitSha"`
		GitHubToken        string `json:"githubToken,omitempty"`
		DASTEntrypoint     string `json:"dastEntrypoint,omitempty"`
	}{
		UserID:             sess.User.UserID,
		ConfirmedCommitSHA: req.ConfirmedCommitSHA,
		GitHubToken:        req.GitHubToken,
		DASTEntrypoint:     req.DASTEntrypoint,
	}
	body, _ := json.Marshal(internalRequest)
	s.proxy(w, r, s.verifierBase, "/v1/jobs/"+jobID+"/confirm", nil, body)
}

func (s *gatewayServer) handleCancel(w http.ResponseWriter, r *http.Request, sess verifiedSession) {
	jobID := r.PathValue("jobId")
	if !jobIDRe.MatchString(jobID) {
		apierr.WritePublic(w, http.StatusBadRequest, "BAD_REQUEST", "Job ID non valido.", nil)
		return
	}
	if !emptyPublicObject(w, r) {
		return
	}
	body, _ := json.Marshal(map[string]string{"userId": sess.User.UserID})
	s.proxy(w, r, s.verifierBase, "/v1/jobs/"+jobID+"/cancel", nil, body)
}

func (s *gatewayServer) handleListJobs(w http.ResponseWriter, r *http.Request, sess verifiedSession) {
	query := allowedQuery(r, "limit", "cursor", "state")
	query.Set("userId", sess.User.UserID)
	s.proxy(w, r, s.oracleBase, "/v1/jobs", query, nil)
}

func (s *gatewayServer) handleGetJob(w http.ResponseWriter, r *http.Request, sess verifiedSession) {
	jobID := r.PathValue("jobId")
	if !jobIDRe.MatchString(jobID) {
		apierr.WritePublic(w, http.StatusBadRequest, "BAD_REQUEST", "Job ID non valido.", nil)
		return
	}
	query := url.Values{}
	query.Set("userId", sess.User.UserID)
	s.proxyJobDetail(w, r, "/v1/jobs/"+jobID, query)
}

func (s *gatewayServer) proxyJobDetail(w http.ResponseWriter, r *http.Request, path string, query url.Values) {
	ctx, cancel := context.WithTimeout(r.Context(), s.upstreamTimeout)
	defer cancel()
	resp, err := s.doUpstream(r.WithContext(ctx), s.oracleBase, http.MethodGet, path, query, nil)
	if err != nil {
		apierr.WritePublic(w, http.StatusBadGateway, "UPSTREAM_ERROR", "Servizio upstream non disponibile.", nil)
		return
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= http.StatusBadRequest {
		s.writeProxyResponse(w, resp)
		return
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxUpstreamJSONBytes+1))
	if err != nil || len(body) > maxUpstreamJSONBytes {
		apierr.WritePublic(w, http.StatusBadGateway, "UPSTREAM_ERROR", "Risposta upstream non valida.", nil)
		return
	}
	var detail struct {
		State schema.JobState `json:"state"`
	}
	if err := json.Unmarshal(body, &detail); err != nil {
		apierr.WritePublic(w, http.StatusBadGateway, "UPSTREAM_ERROR", "Risposta upstream non valida.", nil)
		return
	}
	copyUpstreamHeaders(w.Header(), resp.Header)
	if !terminalJobState(detail.State) {
		w.Header().Set("Retry-After", "3")
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(body)
}

func terminalJobState(state schema.JobState) bool {
	switch state {
	case schema.StateCertified, schema.StateRejected, schema.StateExpired, schema.StateRevoked:
		return true
	default:
		return false
	}
}

func (s *gatewayServer) handleListNotifications(w http.ResponseWriter, r *http.Request, sess verifiedSession) {
	query := allowedQuery(r, "onlyUnread", "limit")
	query.Set("userId", sess.User.UserID)
	s.proxy(w, r, s.oracleBase, "/v1/notifications", query, nil)
}

func (s *gatewayServer) handleMarkNotificationRead(w http.ResponseWriter, r *http.Request, sess verifiedSession) {
	notificationID := r.PathValue("notificationId")
	if !uuidRe.MatchString(notificationID) {
		apierr.WritePublic(w, http.StatusBadRequest, "BAD_REQUEST", "Notification ID non valido.", nil)
		return
	}
	if !emptyPublicObject(w, r) {
		return
	}
	body, _ := json.Marshal(map[string]string{"userId": sess.User.UserID})
	s.proxy(w, r, s.oracleBase, "/v1/notifications/"+notificationID+"/read", nil, body)
}

func (s *gatewayServer) handleLookupCertificate(w http.ResponseWriter, r *http.Request, _ verifiedSession) {
	repoValues := r.URL.Query()["repoUrl"]
	commitValues := r.URL.Query()["commitSha"]
	if len(repoValues) != 1 || len(commitValues) != 1 || repoValues[0] == "" || commitValues[0] == "" {
		apierr.WritePublic(w, http.StatusBadRequest, "BAD_REQUEST", "repoUrl e commitSha sono obbligatori e non ripetuti.", nil)
		return
	}
	repoURL := repoValues[0]
	commitSHA := commitValues[0]
	canonical, _, _, err := validate.CanonicalizeGitHubRepoURL(repoURL)
	if err != nil {
		apierr.WritePublic(w, http.StatusBadRequest, "INVALID_REPO_URL", "URL repository non valido.", err)
		return
	}
	if err := validate.CommitSHA(commitSHA); err != nil {
		apierr.WritePublic(w, http.StatusBadRequest, "INVALID_COMMIT_SHA", "Commit SHA non valido.", err)
		return
	}
	query := url.Values{}
	query.Set("repoUrl", canonical)
	query.Set("commitSha", commitSHA)
	s.proxy(w, r, s.oracleBase, "/v1/certificates/lookup", query, nil)
}

func (s *gatewayServer) handleListCertificates(w http.ResponseWriter, r *http.Request, sess verifiedSession) {
	query := allowedQuery(r, "owner", "repo", "onlyValid", "limit", "cursor")
	query.Set("userId", sess.User.UserID)
	s.proxy(w, r, s.oracleBase, "/v1/certificates", query, nil)
}

func (s *gatewayServer) handleGetCertificate(w http.ResponseWriter, r *http.Request, _ verifiedSession) {
	s.proxyCertificate(w, r, "")
}

func (s *gatewayServer) handleGetCertificateMetadata(w http.ResponseWriter, r *http.Request, _ verifiedSession) {
	s.proxyCertificate(w, r, "/metadata")
}

func (s *gatewayServer) handleGetCertificateSBOM(w http.ResponseWriter, r *http.Request, _ verifiedSession) {
	s.proxyCertificate(w, r, "/sbom")
}

func (s *gatewayServer) proxyCertificate(w http.ResponseWriter, r *http.Request, suffix string) {
	certHash := r.PathValue("certHash")
	if !certHashRe.MatchString(certHash) {
		apierr.WritePublic(w, http.StatusBadRequest, "BAD_REQUEST", "Certificate hash non valido.", nil)
		return
	}
	s.proxy(w, r, s.oracleBase, "/v1/certificates/"+certHash+suffix, nil, nil)
}

func (s *gatewayServer) handleRevokeCertificate(w http.ResponseWriter, r *http.Request, sess verifiedSession) {
	certHash := r.PathValue("certHash")
	if !certHashRe.MatchString(certHash) {
		apierr.WritePublic(w, http.StatusBadRequest, "BAD_REQUEST", "Certificate hash non valido.", nil)
		return
	}
	var req publicRevokeCertificateRequest
	if !decodeRequiredGatewayJSON(w, r, &req, true, maxGatewayResourceBodyBytes) {
		return
	}
	req.Reason = strings.TrimSpace(req.Reason)
	if n := utf8.RuneCountInString(req.Reason); n < 3 || n > 200 || validate.SafeString(req.Reason) != nil {
		apierr.WritePublic(w, http.StatusBadRequest, "BAD_REQUEST", "Motivo di revoca non valido.", nil)
		return
	}
	body, _ := json.Marshal(struct {
		UserID string `json:"userId"`
		Reason string `json:"reason"`
	}{UserID: sess.User.UserID, Reason: req.Reason})
	s.proxyWithin(s.revokeTimeout, w, r, s.oracleBase, "/v1/certificates/"+certHash+"/revoke", nil, body)
}

func allowedQuery(r *http.Request, keys ...string) url.Values {
	query := make(url.Values)
	for _, key := range keys {
		if values, ok := r.URL.Query()[key]; ok {
			query[key] = append([]string(nil), values...)
		}
	}
	return query
}

func emptyPublicObject(w http.ResponseWriter, r *http.Request) bool {
	body, ok := readGatewayBody(w, r, maxGatewayResourceBodyBytes)
	if !ok {
		return false
	}
	if len(bytes.TrimSpace(body)) == 0 {
		return true
	}
	var object map[string]json.RawMessage
	if err := decodeGatewayJSON(body, &object, true); err != nil || len(object) != 0 {
		apierr.WritePublic(w, http.StatusBadRequest, "BAD_REQUEST", "Questo endpoint non accetta campi nel body.", nil)
		return false
	}
	return true
}
