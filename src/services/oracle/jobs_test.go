package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"eth-adam/services/pkg/schema"
)

const (
	testUserA      = "00000000-0000-4000-8000-0000000000a1"
	testUserB      = "00000000-0000-4000-8000-0000000000b2"
	testCommitSHA  = "0123456789abcdef0123456789abcdef01234567"
	testSourceHash = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	testRepoURL    = "https://github.com/univpm/demo-app"
)

type memoryJobRecord struct {
	rowID   string
	job     schema.AnalysisJob
	details map[string]any
}

type memoryCertRecord struct {
	rowID   string
	params  attestArtifactsParams
	summary schema.CertificateSummary
}

type memoryStore struct {
	mu           sync.Mutex
	seq          int
	records      map[string]*memoryJobRecord
	attestations map[string][]schema.AnalyzerAttestation
	sboms        map[string]schema.SBOMDocument
	// certs sono le righe di certificates, anche quelle senza tx_hash; certRecords solo quelle leggibili.
	certs            map[string]attestArtifactsParams
	certCreatedAt    map[string]time.Time
	certRecords      map[string]*memoryCertRecord
	analyzerVersions map[schema.AnalyzerKind]schema.AnalyzerVersionInfo
	notifications    []schema.DeveloperNotification
	// nowFn sta al posto di NOW() del database.
	nowFn func() time.Time
	// writeHook gira prima di ogni scrittura dell'attestazione o della revoca: può farla fallire.
	writeHook func(ctx context.Context, op string) error
}

func newMemoryStore() *memoryStore {
	return &memoryStore{
		records:          make(map[string]*memoryJobRecord),
		attestations:     make(map[string][]schema.AnalyzerAttestation),
		sboms:            make(map[string]schema.SBOMDocument),
		certs:            make(map[string]attestArtifactsParams),
		certCreatedAt:    make(map[string]time.Time),
		certRecords:      make(map[string]*memoryCertRecord),
		analyzerVersions: make(map[schema.AnalyzerKind]schema.AnalyzerVersionInfo),
		nowFn:            time.Now,
	}
}

// touch rispecchia il trigger che aggiorna jobs.updated_at a ogni UPDATE.
func (m *memoryStore) touch(rec *memoryJobRecord) {
	now := m.nowFn().UTC()
	rec.job.UpdatedAt = &now
}

func (m *memoryStore) Close() {}

// begin rispecchia PostgreSQL, dove un contesto già chiuso fa fallire l'operazione.
func (m *memoryStore) begin(ctx context.Context, op string) error {
	if m.writeHook != nil {
		if err := m.writeHook(ctx, op); err != nil {
			return err
		}
	}
	return ctx.Err()
}

func (m *memoryStore) CreateJob(_ context.Context, req createJobRequest, expiresAt, now time.Time) (schema.AnalysisJob, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.records[req.JobID]; exists {
		return schema.AnalysisJob{}, errConflict
	}
	m.seq++
	rowID := fmt.Sprintf("00000000-0000-7000-8000-%012d", m.seq)
	confirmExp := req.ConfirmationExpiresAt.UTC()
	job := schema.AnalysisJob{
		JobID:                 req.JobID,
		UserID:                req.UserID,
		CanonicalRepoURL:      req.CanonicalRepoURL,
		Owner:                 req.Owner,
		Repo:                  req.Repo,
		CommitSHA:             req.CommitSHA,
		CommitMessage:         req.CommitMessage,
		CommittedAt:           req.CommittedAt,
		State:                 schema.StateAwaitingConfirmation,
		ConfirmationExpiresAt: &confirmExp,
		CreatedAt:             now.UTC(),
		ExpiresAt:             expiresAt.UTC(),
	}
	createdAt := now.UTC()
	job.UpdatedAt = &createdAt
	m.records[req.JobID] = &memoryJobRecord{
		rowID:   rowID,
		job:     job,
		details: make(map[string]any),
	}
	return job, nil
}

func (m *memoryStore) UpdateJob(_ context.Context, jobID string, req updateJobRequest, now time.Time) (schema.AnalysisJob, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, ok := m.records[jobID]
	if !ok {
		return schema.AnalysisJob{}, errNotFound
	}
	rawDetails, err := json.Marshal(rec.details)
	if err != nil {
		return schema.AnalysisJob{}, err
	}
	var sourcePtr, rejPtr *string
	if rec.job.SourceDigestSHA256 != "" {
		v := rec.job.SourceDigestSHA256
		sourcePtr = &v
	}
	if rec.job.RejectionReason != "" {
		v := rec.job.RejectionReason
		rejPtr = &v
	}
	nextState, nextDig, nextRej, nextDetailsBytes, err := computeUpdatedJobFields(
		rec.job.State, rec.job.ConfirmationExpiresAt, sourcePtr, rejPtr, rawDetails, req, now,
	)
	if err != nil {
		return schema.AnalysisJob{}, err
	}
	nextDetails, err := decodeDetailsMap(nextDetailsBytes)
	if err != nil {
		return schema.AnalysisJob{}, err
	}
	rec.job.State = nextState
	if nextDig != nil {
		rec.job.SourceDigestSHA256 = *nextDig
	}
	if nextRej != nil {
		rec.job.RejectionReason = *nextRej
	}
	m.touch(rec)
	rec.details = nextDetails
	return rec.job, nil
}

func (m *memoryStore) ListJobs(_ context.Context, filter jobListFilter) (jobListPage, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	matched := make([]*memoryJobRecord, 0, len(m.records))
	for _, rec := range m.records {
		if !strings.EqualFold(rec.job.UserID, filter.UserID) {
			continue
		}
		if filter.State != "" && rec.job.State != filter.State {
			continue
		}
		if filter.CursorTime != nil && filter.CursorID != "" {
			if rec.job.CreatedAt.After(*filter.CursorTime) {
				continue
			}
			if rec.job.CreatedAt.Equal(*filter.CursorTime) && rec.rowID >= filter.CursorID {
				continue
			}
		}
		matched = append(matched, rec)
	}
	slices.SortFunc(matched, func(a, b *memoryJobRecord) int {
		if a.job.CreatedAt.After(b.job.CreatedAt) {
			return -1
		}
		if a.job.CreatedAt.Before(b.job.CreatedAt) {
			return 1
		}
		return strings.Compare(b.rowID, a.rowID)
	})
	hasMore := len(matched) > filter.Limit
	if hasMore {
		matched = matched[:filter.Limit]
	}
	items := make([]jobSummary, 0, len(matched))
	for _, rec := range matched {
		exp := rec.job.ExpiresAt
		items = append(items, jobSummary{
			JobID:              rec.job.JobID,
			CanonicalRepoURL:   rec.job.CanonicalRepoURL,
			Owner:              rec.job.Owner,
			Repo:               rec.job.Repo,
			CommitSHA:          rec.job.CommitSHA,
			SourceDigestSHA256: rec.job.SourceDigestSHA256,
			State:              rec.job.State,
			CreatedAt:          rec.job.CreatedAt,
			ExpiresAt:          &exp,
		})
	}
	page := jobListPage{Items: items}
	if hasMore && len(matched) > 0 {
		last := matched[len(matched)-1]
		page.NextCursor = encodeJobCursor(last.job.CreatedAt, last.rowID)
	}
	return page, nil
}

func (m *memoryStore) GetJobDetail(_ context.Context, jobID, ownerUserID string) (jobDetail, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, ok := m.records[jobID]
	if !ok {
		return jobDetail{}, errNotFound
	}
	if ownerUserID != "" && !strings.EqualFold(rec.job.UserID, ownerUserID) {
		return jobDetail{}, errForbidden
	}
	exp := rec.job.ExpiresAt
	detail := jobDetail{
		jobSummary: jobSummary{
			JobID:              rec.job.JobID,
			CanonicalRepoURL:   rec.job.CanonicalRepoURL,
			Owner:              rec.job.Owner,
			Repo:               rec.job.Repo,
			CommitSHA:          rec.job.CommitSHA,
			SourceDigestSHA256: rec.job.SourceDigestSHA256,
			State:              rec.job.State,
			CreatedAt:          rec.job.CreatedAt,
			ExpiresAt:          &exp,
		},
		CommitMessage:         rec.job.CommitMessage,
		CommittedAt:           rec.job.CommittedAt,
		ConfirmationExpiresAt: rec.job.ConfirmationExpiresAt,
		UpdatedAt:             rec.job.UpdatedAt,
		RejectionReason:       rec.job.RejectionReason,
	}
	raw, err := json.Marshal(rec.details)
	if err == nil {
		applyDetailsToJobDetail(&detail, raw)
	}
	return detail, nil
}

func (m *memoryStore) GetJobConfirmedAt(_ context.Context, jobID string) (*time.Time, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, ok := m.records[jobID]
	if !ok {
		return nil, errNotFound
	}
	return extractConfirmedAt(rec.details), nil
}

func (m *memoryStore) GetJobForAttest(ctx context.Context, jobID string) (storedJobMeta, error) {
	if err := ctx.Err(); err != nil {
		return storedJobMeta{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, ok := m.records[jobID]
	if !ok {
		return storedJobMeta{}, errNotFound
	}
	return storedJobMeta{Job: rec.job, ConfirmedAt: extractConfirmedAt(rec.details)}, nil
}

func (m *memoryStore) TransitionJobInternal(
	ctx context.Context,
	jobID string,
	allowedFrom []schema.JobState,
	next schema.JobState,
	rejectionReason string,
) error {
	if err := m.begin(ctx, "TransitionJobInternal"); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, ok := m.records[jobID]
	if !ok {
		return errNotFound
	}
	if !containsState(allowedFrom, rec.job.State) {
		return errStateConflict
	}
	rec.job.State = next
	if rejectionReason != "" {
		rec.job.RejectionReason = rejectionReason
	}
	m.touch(rec)
	return nil
}

func (m *memoryStore) PersistRejectedAttestation(ctx context.Context, params rejectAttestParams) error {
	if err := m.begin(ctx, "PersistRejectedAttestation"); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, ok := m.records[params.JobID]
	if !ok {
		return errNotFound
	}
	if isTerminalJobState(rec.job.State) || isBeingCertified(rec.job.State) {
		return errStateConflict
	}
	rawExisting, err := json.Marshal(rec.details)
	if err != nil {
		return err
	}
	existing, err := decodeDetailsMap(rawExisting)
	if err != nil {
		return err
	}
	nextBytes, err := buildAttestDetails(existing, params.SBOM, params.Attestations, params.VendoredMatches, nil)
	if err != nil {
		return err
	}
	nextDetails, err := decodeDetailsMap(nextBytes)
	if err != nil {
		return err
	}
	m.attestations[params.JobID] = slices.Clone(params.Attestations)
	m.insertSBOM(params.SBOM)
	rec.job.State = schema.StateRejected
	rec.job.SourceDigestSHA256 = params.SourceDigest
	rec.job.RejectionReason = params.RejectionReason
	m.touch(rec)
	rec.details = nextDetails
	return nil
}

func (m *memoryStore) SaveAttestationArtifacts(ctx context.Context, params attestArtifactsParams) error {
	if err := m.begin(ctx, "SaveAttestationArtifacts"); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, ok := m.records[params.JobID]
	if !ok {
		return errNotFound
	}
	if rec.job.State != schema.StateProving {
		return errStateConflict
	}
	rawExisting, err := json.Marshal(rec.details)
	if err != nil {
		return err
	}
	existing, err := decodeDetailsMap(rawExisting)
	if err != nil {
		return err
	}
	nextBytes, err := buildAttestDetails(existing, params.SBOM, params.Attestations, params.VendoredMatches, params.IssuedAtStrings)
	if err != nil {
		return err
	}
	nextDetails, err := decodeDetailsMap(nextBytes)
	if err != nil {
		return err
	}
	for _, row := range m.certs {
		if row.JobID == params.JobID {
			return errConflict
		}
	}
	m.certs[params.CertHash] = params
	m.certCreatedAt[params.CertHash] = m.nowFn().UTC()
	m.attestations[params.JobID] = slices.Clone(params.Attestations)
	m.insertSBOM(params.SBOM)
	m.touch(rec)
	rec.job.State = schema.StateMonitorCheck
	rec.job.SourceDigestSHA256 = params.SourceDigest
	rec.job.ExpiresAt = params.ExpiresAt.UTC()
	rec.details = nextDetails
	return nil
}

// insertSBOM rispecchia ON CONFLICT DO NOTHING: la prima riga per un hash resta.
func (m *memoryStore) insertSBOM(sbom schema.SBOMDocument) {
	if _, exists := m.sboms[sbom.SBOMHashSHA256]; !exists {
		m.sboms[sbom.SBOMHashSHA256] = sbom
	}
}

func (m *memoryStore) FinalizeCertification(ctx context.Context, params finalizeCertParams) error {
	if err := m.begin(ctx, "FinalizeCertification"); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, ok := m.records[params.JobID]
	if !ok {
		return errNotFound
	}
	if rec.job.State != schema.StateMonitorCheck {
		return errStateConflict
	}
	row, ok := m.certs[params.CertHash]
	if _, anchored := m.certRecords[params.CertHash]; !ok || anchored || row.JobID != params.JobID {
		return errConflict
	}
	m.seq++
	m.certRecords[params.CertHash] = &memoryCertRecord{
		rowID:  fmt.Sprintf("00000000-0000-7000-9000-%012d", m.seq),
		params: row,
		summary: schema.CertificateSummary{
			CertHashSHA256:       params.CertHash,
			SBOMHashSHA256:       row.Doc.SBOMHashSHA256,
			CanonicalRepoURL:     row.Doc.CanonicalRepoURL,
			Owner:                row.Doc.Owner,
			Repo:                 row.Doc.Repo,
			CommitSHA:            row.Doc.CommitSHA,
			SourceDigestSHA256:   row.Doc.SourceDigestSHA256,
			VendoredCodeDetected: row.Doc.VendoredCodeDetected,
			OverallVerdict:       row.Doc.OverallVerdict,
			IssuedAt:             row.Doc.IssuedAt.UTC(),
			ExpiresAt:            row.Doc.ExpiresAt.UTC(),
			TxHash:               params.TxHash,
		},
	}
	rec.job.State = schema.StateCertified
	rec.job.RejectionReason = ""
	rec.job.ExpiresAt = row.Doc.ExpiresAt.UTC()
	m.touch(rec)
	for _, v := range m.analyzerVersions {
		if v.UpdatedAt.After(m.certCreatedAt[params.CertHash]) {
			m.flagForReverification(m.certRecords[params.CertHash], v, params.Now)
		}
	}
	return nil
}

func (m *memoryStore) ListStaleAnchors(ctx context.Context, staleBefore time.Time) ([]pendingAnchor, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	var stale []*memoryJobRecord
	for _, rec := range m.records {
		if rec.job.State == schema.StateMonitorCheck && !rec.job.UpdatedAt.After(staleBefore) {
			stale = append(stale, rec)
		}
	}
	slices.SortFunc(stale, func(a, b *memoryJobRecord) int { return a.job.UpdatedAt.Compare(*b.job.UpdatedAt) })
	var out []pendingAnchor
	for _, rec := range stale {
		jobID := rec.job.JobID
		anchor := pendingAnchor{JobID: jobID}
		for certHash, row := range m.certs {
			if row.JobID == jobID {
				anchor.CertHash = certHash
			}
		}
		out = append(out, anchor)
	}
	return out, nil
}

func (m *memoryStore) certMatchesAnalyzerUpdate(cr *memoryCertRecord, v schema.AnalyzerVersionInfo) bool {
	if v.Kind == schema.AnalyzerSBOM {
		sbom := cr.params.SBOM
		return sbom.EngineVersion != v.EngineVersion || sbom.RulesetHash != v.RulesetHash
	}
	for _, att := range m.attestations[cr.params.JobID] {
		if att.Kind == v.Kind {
			return att.EngineVersion != v.EngineVersion || att.RulesetHash != v.RulesetHash
		}
	}
	return false
}

// flagForReverification dice se ha creato una nuova notifica.
func (m *memoryStore) flagForReverification(cr *memoryCertRecord, v schema.AnalyzerVersionInfo, now time.Time) bool {
	if cr.summary.Revoked || !cr.summary.ExpiresAt.After(now) || !m.certMatchesAnalyzerUpdate(cr, v) {
		return false
	}
	reason := formatReverificationReason(v)
	cr.summary.NeedsReverification = true
	cr.summary.ReverificationReason = reason
	userID := m.records[cr.params.JobID].job.UserID
	for _, n := range m.notifications {
		if !n.Read && n.UserID == userID && n.CertHashSHA256 == cr.summary.CertHashSHA256 && n.Reason == reason {
			return false
		}
	}
	m.seq++
	m.notifications = append(m.notifications, schema.DeveloperNotification{
		ID:             fmt.Sprintf("00000000-0000-7000-a000-%012d", m.seq),
		UserID:         userID,
		CertHashSHA256: cr.summary.CertHashSHA256,
		Owner:          cr.summary.Owner,
		Repo:           cr.summary.Repo,
		CommitSHA:      cr.summary.CommitSHA,
		Reason:         reason,
		CreatedAt:      now.UTC(),
	})
	return true
}

func (m *memoryStore) SyncAnalyzerVersions(_ context.Context, versions []schema.AnalyzerVersionInfo, now time.Time) (int, int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	updated := 0
	created := 0
	for _, v := range versions {
		prev, exists := m.analyzerVersions[v.Kind]
		if !exists {
			v.UpdatedAt = now.UTC()
			m.analyzerVersions[v.Kind] = v
			updated++
			continue
		}
		if prev.EngineVersion == v.EngineVersion && prev.RulesetHash == v.RulesetHash {
			continue
		}
		v.UpdatedAt = now.UTC()
		m.analyzerVersions[v.Kind] = v
		updated++
		for _, cr := range m.certRecords {
			if m.flagForReverification(cr, v, now) {
				created++
			}
		}
	}
	return updated, created, nil
}

func (m *memoryStore) ListNotifications(_ context.Context, userID string, onlyUnread bool, limit int) ([]schema.DeveloperNotification, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]schema.DeveloperNotification, 0)
	for i := len(m.notifications) - 1; i >= 0 && len(out) < limit; i-- {
		n := m.notifications[i]
		if !strings.EqualFold(n.UserID, userID) {
			continue
		}
		if onlyUnread && n.Read {
			continue
		}
		out = append(out, n)
	}
	return out, nil
}

func (m *memoryStore) MarkNotificationRead(_ context.Context, notificationID, ownerUserID string, now time.Time) (schema.DeveloperNotification, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.notifications {
		if !strings.EqualFold(m.notifications[i].ID, notificationID) {
			continue
		}
		if !strings.EqualFold(m.notifications[i].UserID, ownerUserID) {
			return schema.DeveloperNotification{}, errForbidden
		}
		m.notifications[i].Read = true
		if m.notifications[i].ReadAt == nil {
			t := now.UTC()
			m.notifications[i].ReadAt = &t
		}
		return m.notifications[i], nil
	}
	return schema.DeveloperNotification{}, errNotFound
}

func (m *memoryStore) ListCertificates(_ context.Context, filter certListFilter) (certListPage, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	matched := make([]*memoryCertRecord, 0, len(m.certRecords))
	for _, cr := range m.certRecords {
		jobRec := m.records[cr.params.JobID]
		if !strings.EqualFold(jobRec.job.UserID, filter.UserID) {
			continue
		}
		if filter.Owner != "" && cr.summary.Owner != filter.Owner {
			continue
		}
		if filter.Repo != "" && cr.summary.Repo != filter.Repo {
			continue
		}
		if filter.OnlyValid && (cr.summary.Revoked || !cr.summary.ExpiresAt.After(filter.Now)) {
			continue
		}
		if filter.CursorTime != nil && filter.CursorID != "" {
			if cr.summary.IssuedAt.After(*filter.CursorTime) {
				continue
			}
			if cr.summary.IssuedAt.Equal(*filter.CursorTime) && cr.rowID >= filter.CursorID {
				continue
			}
		}
		matched = append(matched, cr)
	}
	slices.SortFunc(matched, func(a, b *memoryCertRecord) int {
		if a.summary.IssuedAt.After(b.summary.IssuedAt) {
			return -1
		}
		if a.summary.IssuedAt.Before(b.summary.IssuedAt) {
			return 1
		}
		return strings.Compare(b.rowID, a.rowID)
	})
	hasMore := len(matched) > filter.Limit
	if hasMore {
		matched = matched[:filter.Limit]
	}
	items := make([]schema.CertificateSummary, 0, len(matched))
	for _, cr := range matched {
		items = append(items, cr.summary)
	}
	page := certListPage{Items: items}
	if hasMore && len(matched) > 0 {
		last := matched[len(matched)-1]
		page.NextCursor = encodeJobCursor(last.summary.IssuedAt, last.rowID)
	}
	return page, nil
}

func (m *memoryStore) LookupCertificate(_ context.Context, canonicalRepoURL, commitSHA string) (schema.CertificateSummary, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var best *memoryCertRecord
	for _, cr := range m.certRecords {
		if cr.summary.CanonicalRepoURL != canonicalRepoURL || cr.summary.CommitSHA != commitSHA {
			continue
		}
		if best == nil || cr.summary.IssuedAt.After(best.summary.IssuedAt) ||
			(cr.summary.IssuedAt.Equal(best.summary.IssuedAt) && cr.rowID > best.rowID) {
			best = cr
		}
	}
	if best == nil {
		return schema.CertificateSummary{}, errNotFound
	}
	return best.summary, nil
}

func (m *memoryStore) GetCertificateRaw(_ context.Context, certHash string) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	cr, ok := m.certRecords[certHash]
	if !ok {
		return nil, errNotFound
	}
	return slices.Clone(cr.params.CertRawJSON), nil
}

func (m *memoryStore) GetCertificateMetadata(ctx context.Context, certHash string) (schema.CertificateSummary, error) {
	if err := ctx.Err(); err != nil {
		return schema.CertificateSummary{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	cr, ok := m.certRecords[certHash]
	if !ok {
		return schema.CertificateSummary{}, errNotFound
	}
	return cr.summary, nil
}

func (m *memoryStore) GetCertificateSBOMRaw(_ context.Context, certHash string) (string, []byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	cr, ok := m.certRecords[certHash]
	if !ok {
		return "", nil, errNotFound
	}
	sbom, ok := m.sboms[cr.summary.SBOMHashSHA256]
	if !ok {
		return "", nil, errNotFound
	}
	return sbom.SBOMHashSHA256, slices.Clone(sbom.RawJSON), nil
}

func (m *memoryStore) GetCertificateForRevoke(ctx context.Context, certHash string) (revokeTarget, error) {
	if err := ctx.Err(); err != nil {
		return revokeTarget{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	cr, ok := m.certRecords[certHash]
	if !ok {
		return revokeTarget{}, errNotFound
	}
	return revokeTarget{
		CertHash: certHash,
		JobID:    cr.params.JobID,
		UserID:   m.records[cr.params.JobID].job.UserID,
		TxHash:   cr.summary.TxHash,
		Revoked:  cr.summary.Revoked,
	}, nil
}

func (m *memoryStore) MarkCertificateRevoked(ctx context.Context, params markRevokedParams) (revokeCertResponse, error) {
	if err := m.begin(ctx, "MarkCertificateRevoked"); err != nil {
		return revokeCertResponse{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	cr, ok := m.certRecords[params.CertHash]
	if !ok || cr.summary.Revoked {
		return revokeCertResponse{}, errConflict
	}
	now := params.Now.UTC()
	cr.summary.Revoked = true
	cr.summary.RevokedAt = &now
	cr.summary.RevocationReason = params.Reason
	cr.summary.RevocationTxHash = params.RevocationTxHash
	rec := m.records[params.JobID]
	rec.job.State = schema.StateRevoked
	m.touch(rec)
	return revokeCertResponse{
		CertHashSHA256:   params.CertHash,
		Revoked:          true,
		RevokedAt:        now,
		RevocationReason: params.Reason,
		TxHash:           cr.summary.TxHash,
		RevocationTxHash: params.RevocationTxHash,
	}, nil
}

func isInFlightAnalysisState(state schema.JobState) bool {
	return state == schema.StateFetching ||
		state == schema.StateAnalyzing ||
		state == schema.StateAggregating ||
		state == schema.StateProving
}

func (m *memoryStore) SweepExpiredJobs(_ context.Context, now time.Time, analysisTimeout time.Duration) (watchdogSweepResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	nowUTC := now.UTC()
	deadline := nowUTC.Add(-analysisTimeout)
	var res watchdogSweepResult

	for _, rec := range m.records {
		switch {
		case rec.job.State == schema.StateAwaitingConfirmation &&
			rec.job.ConfirmationExpiresAt != nil &&
			!nowUTC.Before(rec.job.ConfirmationExpiresAt.UTC()):
			rec.job.State = schema.StateRejected
			rec.job.RejectionReason = reasonConfirmationTTLExpired
			m.touch(rec)
			res.ExpiredConfirmations++

		case rec.job.State == schema.StateProving &&
			!rec.job.UpdatedAt.After(nowUTC.Add(-proofOrphanedAfter)):
			rec.job.State = schema.StateRejected
			rec.job.RejectionReason = reasonProofFailed
			m.touch(rec)
			res.OrphanedProofs++

		case isInFlightAnalysisState(rec.job.State) &&
			!analysisStartTime(rec.job, extractConfirmedAt(rec.details)).After(deadline):
			rec.job.State = schema.StateRejected
			rec.job.RejectionReason = reasonAnalysisTimeoutExceeded
			m.touch(rec)
			res.TimedOutAnalyses++

		case rec.job.State == schema.StateCertified &&
			!rec.job.ExpiresAt.IsZero() &&
			!nowUTC.Before(rec.job.ExpiresAt.UTC()):
			rec.job.State = schema.StateExpired
			m.touch(rec)
			res.ExpiredCertificates++
		}
	}
	return res, nil
}

// TestMemoryStoreMatchesPostgres fissa le regole che i test del server danno per scontate; le stesse valgono su
// PostgreSQL nei test TestPG.
func TestMemoryStoreMatchesPostgres(t *testing.T) {
	ctx := t.Context()
	now := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)
	store := newMemoryStore()
	store.nowFn = func() time.Time { return now }
	mux := newTestOracleServer(store, store.nowFn)
	jobs := []string{"job_mem_0001", "job_mem_0002", "job_mem_0003", "job_mem_0004", "job_mem_0005"}
	for _, id := range jobs {
		if rec := doJSON(t, mux, http.MethodPost, "/v1/jobs", makeCreatePayload(id, testUserA, now.Add(15*time.Minute))); rec.Code != http.StatusCreated {
			t.Fatalf("create %s: %d", id, rec.Code)
		}
	}
	// L'ordine di aggiornamento è l'inverso di quello di creazione.
	for i := len(jobs) - 1; i >= 0; i-- {
		now = now.Add(time.Second)
		if err := store.TransitionJobInternal(ctx, jobs[i], []schema.JobState{schema.StateAwaitingConfirmation}, schema.StateMonitorCheck, ""); err != nil {
			t.Fatalf("transition %s: %v", jobs[i], err)
		}
	}
	anchors, err := store.ListStaleAnchors(ctx, now.Add(-time.Second))
	if err != nil {
		t.Fatalf("list stale anchors: %v", err)
	}
	want := []pendingAnchor{{JobID: jobs[4]}, {JobID: jobs[3]}, {JobID: jobs[2]}, {JobID: jobs[1]}}
	if !slices.Equal(anchors, want) {
		t.Errorf("stale anchors = %v, want %v", anchors, want)
	}

	pending := attestArtifactsParams{JobID: jobs[0], CertHash: strings.Repeat("a", 64)}
	if err := store.TransitionJobInternal(ctx, jobs[0], []schema.JobState{schema.StateMonitorCheck}, schema.StateProving, ""); err != nil {
		t.Fatalf("back to PROVING: %v", err)
	}
	if err := store.SaveAttestationArtifacts(ctx, pending); err != nil {
		t.Fatalf("save: %v", err)
	}
	if _, err := store.MarkCertificateRevoked(ctx, markRevokedParams{CertHash: pending.CertHash, JobID: jobs[0], Now: now}); !errors.Is(err, errConflict) {
		t.Errorf("revoke of a pending certificate: expected errConflict, got %v", err)
	}
}

func newTestOracleServer(store certStore, nowFn func() time.Time) *http.ServeMux {
	srv := &oracleServer{
		cfg: oracleConfig{
			CertValidity:    90 * 24 * time.Hour,
			ConfirmationTTL: 15 * time.Minute,
			AnalysisTimeout: 5 * time.Minute,
		},
		store: store,
		nowFn: nowFn,
	}
	return newOracleMux(false, srv)
}

func doJSON(t *testing.T, handler http.Handler, method, target string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		switch typed := body.(type) {
		case string:
			buf.WriteString(typed)
		default:
			if err := json.NewEncoder(&buf).Encode(body); err != nil {
				t.Fatalf("encode request body: %v", err)
			}
		}
	}
	req := httptest.NewRequest(method, target, &buf)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func makeCreatePayload(jobID, userID string, confirmExp time.Time) map[string]any {
	return map[string]any{
		"jobId":                 jobID,
		"userId":                userID,
		"canonicalRepoUrl":      testRepoURL,
		"owner":                 "univpm",
		"repo":                  "demo-app",
		"commitSha":             testCommitSHA,
		"commitMessage":         "fix: patch handler",
		"confirmationExpiresAt": confirmExp.UTC().Format(time.RFC3339Nano),
	}
}

func TestLoadOracleConfig(t *testing.T) {
	validEnv := map[string]string{
		"DATABASE_URL": "postgres://oracle_app:secret@certificate-db:5432/eth_adam_certs?sslmode=verify-full",
		"KEYS_DIR":     "/etc/eth-adam/keys",
	}
	getenvFrom := func(m map[string]string) func(string) string {
		return func(k string) string { return m[k] }
	}

	t.Run("valid defaults with mTLS", func(t *testing.T) {
		cfg, err := loadOracleConfigFrom(true, getenvFrom(validEnv))
		if err != nil {
			t.Fatalf("expected valid config, got: %v", err)
		}
		if cfg.CertValidity != 90*24*time.Hour || cfg.ConfirmationTTL != 15*time.Minute || cfg.AnalysisTimeout != 900*time.Second {
			t.Fatalf("unexpected defaults: %+v", cfg)
		}
	})

	cases := []struct {
		name    string
		useMTLS bool
		patch   map[string]string
	}{
		{"missing database url", true, map[string]string{"DATABASE_URL": ""}},
		{"non-postgres database url", true, map[string]string{"DATABASE_URL": "mysql://user:pw@host/db"}},
		{"cert validity 0", true, map[string]string{"CERT_VALIDITY_DAYS": "0"}},
		{"cert validity 91", true, map[string]string{"CERT_VALIDITY_DAYS": "91"}},
		{"invalid confirmation ttl", true, map[string]string{"CONFIRMATION_TTL": "-5m"}},
		{"invalid analysis timeout", true, map[string]string{"MONITOR_ANALYSIS_TIMEOUT": "abc"}},
		{"http zk prover under mTLS", true, map[string]string{"ZK_PROVER_URL": "http://zk-prover:8443"}},
		{"http monitor under mTLS", true, map[string]string{"MONITOR_URL": "http://monitor:8443"}},
		{"missing keys dir under mTLS", true, map[string]string{"KEYS_DIR": ""}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := make(map[string]string, len(validEnv)+len(tc.patch))
			for k, v := range validEnv {
				env[k] = v
			}
			for k, v := range tc.patch {
				env[k] = v
			}
			if _, err := loadOracleConfigFrom(tc.useMTLS, getenvFrom(env)); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}
}

func TestOracleJobsLifecycleAndConfirmedAt(t *testing.T) {
	base := time.Date(2026, 12, 26, 10, 0, 0, 123456789, time.UTC)
	now := base
	store := newMemoryStore()
	mux := newTestOracleServer(store, func() time.Time { return now })

	// 1) Create job -> 201
	createRec := doJSON(t, mux, http.MethodPost, "/v1/jobs", makeCreatePayload("job_00000001", testUserA, base.Add(15*time.Minute)))
	if createRec.Code != http.StatusCreated {
		t.Fatalf("create got %d: %s", createRec.Code, createRec.Body.String())
	}
	var created schema.AnalysisJob
	if err := json.Unmarshal(createRec.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode created job: %v", err)
	}
	if created.State != schema.StateAwaitingConfirmation {
		t.Fatalf("expected AWAITING_CONFIRMATION, got %s", created.State)
	}

	// Duplicate create -> 409 CONFLICT
	dupRec := doJSON(t, mux, http.MethodPost, "/v1/jobs", makeCreatePayload("job_00000001", testUserA, base.Add(15*time.Minute)))
	if dupRec.Code != http.StatusConflict {
		t.Fatalf("duplicate create got %d, want 409", dupRec.Code)
	}

	// 2) User waits 6 minutes (> 5m analysis timeout) before confirming
	now = base.Add(6 * time.Minute)
	patchFetch := doJSON(t, mux, http.MethodPatch, "/v1/jobs/job_00000001", map[string]any{
		"state": "FETCHING",
	})
	if patchFetch.Code != http.StatusOK {
		t.Fatalf("patch FETCHING got %d: %s", patchFetch.Code, patchFetch.Body.String())
	}

	confirmedAt, err := store.GetJobConfirmedAt(context.Background(), "job_00000001")
	if err != nil || confirmedAt == nil || !confirmedAt.Equal(now) {
		t.Fatalf("expected confirmedAt=%s, got %v (err=%v)", now, confirmedAt, err)
	}

	// 3) Advance 2 minutes -> ANALYZING with sourceDigest & partial details
	now = base.Add(8 * time.Minute)
	patchAnalyze := doJSON(t, mux, http.MethodPatch, "/v1/jobs/job_00000001", map[string]any{
		"state":              "ANALYZING",
		"sourceDigestSha256": testSourceHash,
		"details": map[string]any{
			"sbomVerdict":          "PASS",
			"vendoredCodeDetected": false,
		},
	})
	if patchAnalyze.Code != http.StatusOK {
		t.Fatalf("patch ANALYZING got %d: %s", patchAnalyze.Code, patchAnalyze.Body.String())
	}
	var updated schema.AnalysisJob
	if err := json.Unmarshal(patchAnalyze.Body.Bytes(), &updated); err != nil {
		t.Fatalf("decode updated job: %v", err)
	}

	// Guarantee copy uses confirmedAt (2m elapsed, within 5m timeout) instead of CreatedAt (8m elapsed).
	guaranteeJob := jobForMonitorGuarantee(updated, confirmedAt)
	if !guaranteeJob.CreatedAt.Equal(*confirmedAt) {
		t.Fatalf("expected guaranteeJob.CreatedAt=%s, got %s", *confirmedAt, guaranteeJob.CreatedAt)
	}
	if now.Sub(guaranteeJob.CreatedAt) > 5*time.Minute {
		t.Fatalf("expected elapsed since confirmation <= 5m, got %s", now.Sub(guaranteeJob.CreatedAt))
	}

	// 4) Advance to AGGREGATING and verify GET /v1/jobs/{jobId} preserves real createdAt
	// and never exposes confirmedAt as a top-level field (unevaluatedProperties: false).
	patchAgg := doJSON(t, mux, http.MethodPatch, "/v1/jobs/job_00000001", map[string]any{
		"state": "AGGREGATING",
	})
	if patchAgg.Code != http.StatusOK {
		t.Fatalf("patch AGGREGATING got %d: %s", patchAgg.Code, patchAgg.Body.String())
	}

	getRec := doJSON(t, mux, http.MethodGet, "/v1/jobs/job_00000001?userId="+testUserA, nil)
	if getRec.Code != http.StatusOK {
		t.Fatalf("get detail got %d: %s", getRec.Code, getRec.Body.String())
	}
	var rawDetail map[string]any
	if err := json.Unmarshal(getRec.Body.Bytes(), &rawDetail); err != nil {
		t.Fatalf("decode raw detail: %v", err)
	}
	if _, leaked := rawDetail["confirmedAt"]; leaked {
		t.Fatal("confirmedAt must not be exposed as a top-level JobDetail field")
	}
	var detail jobDetail
	if err := json.Unmarshal(getRec.Body.Bytes(), &detail); err != nil {
		t.Fatalf("decode jobDetail: %v", err)
	}
	if !detail.CreatedAt.Equal(base) || detail.State != schema.StateAggregating || detail.SBOMVerdict != schema.VerdictPass {
		t.Fatalf("unexpected job detail: %+v", detail)
	}
}

func TestOracleConfirmedAtSecurity(t *testing.T) {
	base := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)
	now := base
	store := newMemoryStore()
	mux := newTestOracleServer(store, func() time.Time { return now })

	t.Run("client cannot spoof details.confirmedAt", func(t *testing.T) {
		doJSON(t, mux, http.MethodPost, "/v1/jobs", makeCreatePayload("job_spoof_01", testUserA, base.Add(15*time.Minute)))
		now = base.Add(2 * time.Minute)
		rec := doJSON(t, mux, http.MethodPatch, "/v1/jobs/job_spoof_01", map[string]any{
			"state":   "FETCHING",
			"details": map[string]any{"confirmedAt": "2099-01-01T00:00:00Z"},
		})
		if rec.Code != http.StatusOK {
			t.Fatalf("got %d: %s", rec.Code, rec.Body.String())
		}
		got, err := store.GetJobConfirmedAt(context.Background(), "job_spoof_01")
		if err != nil || got == nil || !got.Equal(now) {
			t.Fatalf("client spoofed confirmedAt: got %v, want %s", got, now)
		}
		// Subsequent patch attempting to reset confirmedAt must also fail to overwrite it.
		now = base.Add(10 * time.Minute)
		rec2 := doJSON(t, mux, http.MethodPatch, "/v1/jobs/job_spoof_01", map[string]any{
			"details": map[string]any{"confirmedAt": now.Format(time.RFC3339Nano)},
		})
		if rec2.Code != http.StatusOK {
			t.Fatalf("second patch got %d", rec2.Code)
		}
		got2, _ := store.GetJobConfirmedAt(context.Background(), "job_spoof_01")
		if got2 == nil || !got2.Equal(base.Add(2*time.Minute)) {
			t.Fatalf("confirmedAt was overwritten: got %v", got2)
		}
	})

	t.Run("confirm after confirmationExpiresAt returns 409", func(t *testing.T) {
		now = base
		doJSON(t, mux, http.MethodPost, "/v1/jobs", makeCreatePayload("job_expired_01", testUserA, base.Add(15*time.Minute)))
		now = base.Add(16 * time.Minute)
		rec := doJSON(t, mux, http.MethodPatch, "/v1/jobs/job_expired_01", map[string]any{
			"state": "FETCHING",
		})
		if rec.Code != http.StatusConflict {
			t.Fatalf("expected 409 on expired confirmation TTL, got %d: %s", rec.Code, rec.Body.String())
		}
	})
}

func TestOracleJobStateMachineViolations(t *testing.T) {
	base := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)
	store := newMemoryStore()
	mux := newTestOracleServer(store, func() time.Time { return base })

	doJSON(t, mux, http.MethodPost, "/v1/jobs", makeCreatePayload("job_fsm_0001", testUserA, base.Add(15*time.Minute)))

	for _, target := range []string{"ANALYZING", "CERTIFIED", "EXPIRED", "REVOKED", "PROVING", "MONITOR_CHECK"} {
		rec := doJSON(t, mux, http.MethodPatch, "/v1/jobs/job_fsm_0001", map[string]any{"state": target})
		if rec.Code != http.StatusConflict {
			t.Fatalf("transition AWAITING_CONFIRMATION -> %s: got %d, want 409", target, rec.Code)
		}
	}

	// Reject job, then ensure rollback is forbidden.
	rej := doJSON(t, mux, http.MethodPatch, "/v1/jobs/job_fsm_0001", map[string]any{
		"state":           "REJECTED",
		"rejectionReason": "cancelled by user",
	})
	if rej.Code != http.StatusOK {
		t.Fatalf("reject got %d: %s", rej.Code, rej.Body.String())
	}
	rollback := doJSON(t, mux, http.MethodPatch, "/v1/jobs/job_fsm_0001", map[string]any{
		"state": "ANALYZING",
	})
	if rollback.Code != http.StatusConflict {
		t.Fatalf("rollback from REJECTED got %d, want 409", rollback.Code)
	}
}

func TestOracleListJobsCursorPagination(t *testing.T) {
	base := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)
	now := base
	store := newMemoryStore()
	mux := newTestOracleServer(store, func() time.Time { return now })

	timestamps := []time.Duration{
		0,
		time.Minute,
		time.Minute, // tie-breaker on row UUID
		2 * time.Minute,
		3 * time.Minute,
	}
	for i, d := range timestamps {
		now = base.Add(d)
		jobID := fmt.Sprintf("job_page_00%d", i)
		rec := doJSON(t, mux, http.MethodPost, "/v1/jobs", makeCreatePayload(jobID, testUserA, now.Add(15*time.Minute)))
		if rec.Code != http.StatusCreated {
			t.Fatalf("create %s got %d", jobID, rec.Code)
		}
	}

	seen := make([]string, 0, 5)
	cursor := ""
	for {
		url := "/v1/jobs?userId=" + testUserA + "&limit=2"
		if cursor != "" {
			url += "&cursor=" + cursor
		}
		rec := doJSON(t, mux, http.MethodGet, url, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("list got %d: %s", rec.Code, rec.Body.String())
		}
		var resp jobListResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode list: %v", err)
		}
		for _, item := range resp.Items {
			seen = append(seen, item.JobID)
		}
		if resp.NextCursor == "" {
			break
		}
		cursor = resp.NextCursor
	}

	wantOrder := []string{"job_page_004", "job_page_003", "job_page_002", "job_page_001", "job_page_000"}
	if !slices.Equal(seen, wantOrder) {
		t.Fatalf("pagination order mismatch: got %v, want %v", seen, wantOrder)
	}

	// Empty result for userB must serialize items as [] (never null).
	emptyRec := doJSON(t, mux, http.MethodGet, "/v1/jobs?userId="+testUserB, nil)
	if emptyRec.Code != http.StatusOK || !strings.Contains(emptyRec.Body.String(), `"items":[]`) {
		t.Fatalf("expected empty JSON array items:[], got status=%d body=%s", emptyRec.Code, emptyRec.Body.String())
	}

	// Corrupted cursor -> 400.
	badCursor := doJSON(t, mux, http.MethodGet, "/v1/jobs?userId="+testUserA+"&cursor=not-a-valid-cursor", nil)
	if badCursor.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on bad cursor, got %d", badCursor.Code)
	}
}

func TestOracleJobsSecurityAttacks(t *testing.T) {
	base := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)
	store := newMemoryStore()
	mux := newTestOracleServer(store, func() time.Time { return base })

	doJSON(t, mux, http.MethodPost, "/v1/jobs", makeCreatePayload("job_sec_0001", testUserA, base.Add(15*time.Minute)))

	t.Run("IDOR blocked with userId query", func(t *testing.T) {
		rec := doJSON(t, mux, http.MethodGet, "/v1/jobs/job_sec_0001?userId="+testUserB, nil)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 on IDOR, got %d", rec.Code)
		}
		okRec := doJSON(t, mux, http.MethodGet, "/v1/jobs/job_sec_0001", nil)
		if okRec.Code != http.StatusOK {
			t.Fatalf("expected 200 without userId (verifier caller), got %d", okRec.Code)
		}
	})

	t.Run("SSRF repo URL rejected", func(t *testing.T) {
		for _, badURL := range []string{"http://169.254.169.254/latest/meta-data", "https://evil.com/univpm/demo-app"} {
			p := makeCreatePayload("job_ssrf_001", testUserA, base.Add(15*time.Minute))
			p["canonicalRepoUrl"] = badURL
			rec := doJSON(t, mux, http.MethodPost, "/v1/jobs", p)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("expected 400 for SSRF URL %s, got %d", badURL, rec.Code)
			}
		}
	})

	t.Run("null byte injection rejected", func(t *testing.T) {
		p := makeCreatePayload("job_null_001", testUserA, base.Add(15*time.Minute))
		p["commitMessage"] = "hello\x00world"
		if rec := doJSON(t, mux, http.MethodPost, "/v1/jobs", p); rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for null byte in commitMessage, got %d", rec.Code)
		}
		if rec := doJSON(t, mux, http.MethodPatch, "/v1/jobs/job_sec_0001", map[string]any{
			"rejectionReason": "bad\x00reason",
		}); rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for null byte in rejectionReason, got %d", rec.Code)
		}
		if rec := doJSON(t, mux, http.MethodPatch, "/v1/jobs/job_sec_0001", map[string]any{
			"details": map[string]any{"nested": "val\x00ue"},
		}); rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for null byte in details, got %d", rec.Code)
		}
	})

	t.Run("unknown JSON fields rejected", func(t *testing.T) {
		p := makeCreatePayload("job_unk_0001", testUserA, base.Add(15*time.Minute))
		p["extraField"] = "nope"
		if rec := doJSON(t, mux, http.MethodPost, "/v1/jobs", p); rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for unknown field, got %d", rec.Code)
		}
	})

	t.Run("malformed jobId and userId rejected", func(t *testing.T) {
		if rec := doJSON(t, mux, http.MethodGet, "/v1/jobs/bad", nil); rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for malformed jobId, got %d", rec.Code)
		}
		if rec := doJSON(t, mux, http.MethodGet, "/v1/jobs?userId=not-a-uuid", nil); rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for malformed userId, got %d", rec.Code)
		}
	})
}

func TestOracleJobsConcurrentPatchRace(t *testing.T) {
	base := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)
	store := newMemoryStore()
	mux := newTestOracleServer(store, func() time.Time { return base })

	doJSON(t, mux, http.MethodPost, "/v1/jobs", makeCreatePayload("job_race_001", testUserA, base.Add(15*time.Minute)))

	const workers = 10
	var wg sync.WaitGroup
	wg.Add(workers)
	codes := make(chan int, workers)
	for range workers {
		go func() {
			defer wg.Done()
			rec := doJSON(t, mux, http.MethodPatch, "/v1/jobs/job_race_001", map[string]any{
				"state": "FETCHING",
			})
			codes <- rec.Code
		}()
	}
	wg.Wait()
	close(codes)

	for code := range codes {
		if code != http.StatusOK {
			t.Fatalf("expected idempotent 200 on concurrent FETCHING patches, got %d", code)
		}
	}
	got, err := store.GetJobConfirmedAt(context.Background(), "job_race_001")
	if err != nil || got == nil || !got.Equal(base) {
		t.Fatalf("expected single consistent confirmedAt=%s, got %v (err=%v)", base, got, err)
	}
}
