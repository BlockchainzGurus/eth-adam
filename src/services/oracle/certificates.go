package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	apierr "eth-adam/services/pkg/errors"
	"eth-adam/services/pkg/schema"
	"eth-adam/services/pkg/validate"
)

const (
	maxRevokeBodyBytes = 32 << 10
	maxLookupURLLen    = 512
	maxRepoSegmentLen  = 100
	minRevokeReasonLen = 3
	maxRevokeReasonLen = 200
)

type certificateListResponse struct {
	Items      []schema.CertificateSummary `json:"items"`
	NextCursor string                      `json:"nextCursor,omitempty"`
}

type internalRevokeRequest struct {
	UserID string `json:"userId"`
	Reason string `json:"reason"`
}

func parseListCertsFilter(r *http.Request, now time.Time) (certListFilter, error) {
	q := r.URL.Query()
	uid, err := normalizeUUID(q.Get("userId"))
	if err != nil {
		return certListFilter{}, errors.New("userId obbligatorio e deve essere un UUID valido")
	}

	limit := defaultListLimit
	if rawLimit := strings.TrimSpace(q.Get("limit")); rawLimit != "" {
		parsed, err := strconv.Atoi(rawLimit)
		if err != nil || parsed < 1 || parsed > maxListLimit {
			return certListFilter{}, errors.New("limit deve essere compreso tra 1 e 100")
		}
		limit = parsed
	}

	owner := strings.TrimSpace(q.Get("owner"))
	if len(owner) > maxRepoSegmentLen || validate.SafeString(owner) != nil {
		return certListFilter{}, errors.New("owner non valido")
	}
	repo := strings.TrimSpace(q.Get("repo"))
	if len(repo) > maxRepoSegmentLen || validate.SafeString(repo) != nil {
		return certListFilter{}, errors.New("repo non valido")
	}

	onlyValid := false
	if rawValid := strings.TrimSpace(q.Get("onlyValid")); rawValid != "" {
		parsed, err := strconv.ParseBool(rawValid)
		if err != nil {
			return certListFilter{}, errors.New("onlyValid non valido")
		}
		onlyValid = parsed
	}

	filter := certListFilter{
		UserID:    uid,
		Owner:     owner,
		Repo:      repo,
		OnlyValid: onlyValid,
		Limit:     limit,
		Now:       now.UTC(),
	}
	if rawCursor := strings.TrimSpace(q.Get("cursor")); rawCursor != "" {
		ts, id, err := decodeJobCursor(rawCursor)
		if err != nil {
			return certListFilter{}, errors.New("cursor non valido")
		}
		filter.CursorTime = &ts
		filter.CursorID = id
	}
	return filter, nil
}

func writeRawJSONWithDigest(w http.ResponseWriter, digest string, raw []byte) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Content-SHA256", digest)
	w.WriteHeader(http.StatusOK)
	//nolint:gosec // G705: serves verbatim JSON BYTEA with application/json Content-Type and nosniff.
	_, _ = w.Write(raw)
}

func (s *oracleServer) handleListCertificates(w http.ResponseWriter, r *http.Request) {
	filter, err := parseListCertsFilter(r, s.now())
	if err != nil {
		apierr.WritePublic(w, http.StatusBadRequest, "BAD_REQUEST", "Parametri di ricerca certificati non validi.", err)
		return
	}
	page, err := s.store.ListCertificates(r.Context(), filter)
	if err != nil {
		writeStoreError(w, err, "Impossibile leggere la lista dei certificati.")
		return
	}
	if page.Items == nil {
		page.Items = []schema.CertificateSummary{}
	}
	writeJSON(w, http.StatusOK, certificateListResponse(page))
}

func (s *oracleServer) handleLookupCertificate(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	rawURL := strings.TrimSpace(q.Get("repoUrl"))
	if rawURL == "" || len(rawURL) > maxLookupURLLen {
		apierr.WritePublic(w, http.StatusBadRequest, "BAD_REQUEST", "repoUrl non valido.", nil)
		return
	}
	canonicalURL, _, _, err := validate.CanonicalizeGitHubRepoURL(rawURL)
	if err != nil {
		apierr.WritePublic(w, http.StatusBadRequest, "BAD_REQUEST", "repoUrl non valido.", err)
		return
	}
	commitSHA := strings.TrimSpace(q.Get("commitSha"))
	if err := validate.CommitSHA(commitSHA); err != nil {
		apierr.WritePublic(w, http.StatusBadRequest, "BAD_REQUEST", "commitSha non valido.", err)
		return
	}

	summary, err := s.store.LookupCertificate(r.Context(), canonicalURL, commitSHA)
	if err != nil {
		writeStoreError(w, err, "Impossibile cercare il certificato.")
		return
	}
	writeJSON(w, http.StatusOK, summary)
}

func (s *oracleServer) handleDownloadCertificateRaw(w http.ResponseWriter, r *http.Request) {
	certHash := r.PathValue("certHash")
	if err := validate.SHA256Hex(certHash); err != nil {
		apierr.WritePublic(w, http.StatusBadRequest, "BAD_REQUEST", "certHash non valido.", err)
		return
	}
	raw, err := s.store.GetCertificateRaw(r.Context(), certHash)
	if err != nil {
		writeStoreError(w, err, "Impossibile recuperare il certificato.")
		return
	}
	writeRawJSONWithDigest(w, certHash, raw)
}

func (s *oracleServer) handleGetCertificateMetadata(w http.ResponseWriter, r *http.Request) {
	certHash := r.PathValue("certHash")
	if err := validate.SHA256Hex(certHash); err != nil {
		apierr.WritePublic(w, http.StatusBadRequest, "BAD_REQUEST", "certHash non valido.", err)
		return
	}
	summary, err := s.store.GetCertificateMetadata(r.Context(), certHash)
	if err != nil {
		writeStoreError(w, err, "Impossibile leggere i metadati del certificato.")
		return
	}
	writeJSON(w, http.StatusOK, summary)
}

func (s *oracleServer) handleDownloadCertificateSBOM(w http.ResponseWriter, r *http.Request) {
	certHash := r.PathValue("certHash")
	if err := validate.SHA256Hex(certHash); err != nil {
		apierr.WritePublic(w, http.StatusBadRequest, "BAD_REQUEST", "certHash non valido.", err)
		return
	}
	sbomHash, raw, err := s.store.GetCertificateSBOMRaw(r.Context(), certHash)
	if err != nil {
		writeStoreError(w, err, "Impossibile recuperare la SBOM del certificato.")
		return
	}
	writeRawJSONWithDigest(w, sbomHash, raw)
}

func (s *oracleServer) handleRevokeCertificate(w http.ResponseWriter, r *http.Request) {
	certHash := r.PathValue("certHash")
	if err := validate.SHA256Hex(certHash); err != nil {
		apierr.WritePublic(w, http.StatusBadRequest, "BAD_REQUEST", "certHash non valido.", err)
		return
	}
	var req internalRevokeRequest
	if err := decodeStrictJSON(w, r, maxRevokeBodyBytes, &req); err != nil {
		apierr.WritePublic(w, http.StatusBadRequest, "BAD_REQUEST", "Payload revoca non valido.", err)
		return
	}
	uid, err := normalizeUUID(req.UserID)
	if err != nil {
		apierr.WritePublic(w, http.StatusBadRequest, "BAD_REQUEST", "userId non valido.", err)
		return
	}
	reasonLen := utf8.RuneCountInString(req.Reason)
	if err := validate.SafeString(req.Reason); err != nil || reasonLen < minRevokeReasonLen || reasonLen > maxRevokeReasonLen {
		apierr.WritePublic(w, http.StatusBadRequest, "BAD_REQUEST", "Motivo di revoca non valido.", err)
		return
	}
	if s.monitor == nil {
		apierr.WritePublic(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Monitor non configurato.", nil)
		return
	}

	target, err := s.store.GetCertificateForRevoke(r.Context(), certHash)
	if err != nil {
		writeStoreError(w, err, "Impossibile verificare il certificato.")
		return
	}
	if !strings.EqualFold(target.UserID, uid) {
		apierr.WritePublic(w, http.StatusForbidden, "FORBIDDEN", "Solo il proprietario può revocare il certificato.", errForbidden)
		return
	}
	if target.Revoked {
		apierr.WritePublic(w, http.StatusConflict, "CONFLICT", "Certificato già revocato.", errConflict)
		return
	}

	// From here on the outcome must reach the database even if the caller is gone.
	ctx := context.WithoutCancel(r.Context())
	revocation, err := s.revokeOnChain(ctx, target.JobID, certHash, req.Reason, uid)
	if err != nil {
		apierr.WritePublic(w, http.StatusBadGateway, "UPSTREAM_ERROR", "Impossibile revocare il certificato su blockchain.", err)
		return
	}
	writeCtx, cancel := context.WithTimeout(ctx, dbWriteTimeout)
	defer cancel()
	resp, err := s.store.MarkCertificateRevoked(writeCtx, markRevokedParams{
		CertHash:         certHash,
		JobID:            target.JobID,
		UserID:           uid,
		Reason:           revocation.RevocationReason,
		RevocationTxHash: revocation.RevocationTxHash,
		Now:              s.now(),
	})
	if errors.Is(err, errConflict) {
		apierr.WritePublic(w, http.StatusConflict, "CONFLICT", "Certificato già revocato.", err)
		return
	}
	if err != nil {
		// The chain already has it: not a failure the caller may read as "nothing happened".
		apierr.WritePublic(
			w, http.StatusBadGateway, "UPSTREAM_ERROR", "Revoca inviata alla blockchain ma esito non registrato: ripetere la richiesta.",
			fmt.Errorf("job=%s record the revocation: %w", target.JobID, err),
		)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

// revokeOnChain returns the revocation as it is on chain. The contract refuses to revoke twice, so an error may also
// mean that an earlier request went through: only the chain can tell.
func (s *oracleServer) revokeOnChain(ctx context.Context, jobID, certHash, reason, userID string) (schema.MonitorCertificateStatus, error) {
	revokeCtx, cancel := context.WithTimeout(ctx, submitTimeout)
	txHash, revokeErr := s.monitor.Revoke(revokeCtx, certHash, reason, userID)
	cancel()
	if revokeErr == nil {
		return schema.MonitorCertificateStatus{Revoked: true, RevocationTxHash: txHash, RevocationReason: reason}, nil
	}
	revokeErr = fmt.Errorf("job=%s revoke: %w", jobID, revokeErr)

	readCtx, cancel := context.WithTimeout(ctx, chainReadTimeout)
	defer cancel()
	status, err := s.monitor.CertificateStatus(readCtx, certHash)
	if err != nil {
		return schema.MonitorCertificateStatus{}, errors.Join(revokeErr, err)
	}
	if !status.Revoked {
		return schema.MonitorCertificateStatus{}, revokeErr
	}
	log.Printf("[oracle] %v; already revoked on chain (tx %s)", revokeErr, status.RevocationTxHash)
	return status, nil
}
