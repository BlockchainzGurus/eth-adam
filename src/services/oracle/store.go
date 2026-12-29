package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"eth-adam/services/pkg/schema"
)

const (
	confirmedAtDetailKey = "confirmedAt"
	maxCursorLen         = 128
	pgUniqueViolation    = "23505"
	pgIdleCheckAfter     = 30 * time.Second
	pgPingTimeout        = 2 * time.Second
)

var (
	errNotFound      = errors.New("resource not found")
	errConflict      = errors.New("resource already exists")
	errStateConflict = errors.New("invalid job state transition")
	errForbidden     = errors.New("forbidden")
)

type createJobRequest struct {
	JobID                 string     `json:"jobId"`
	UserID                string     `json:"userId"`
	CanonicalRepoURL      string     `json:"canonicalRepoUrl"`
	Owner                 string     `json:"owner"`
	Repo                  string     `json:"repo"`
	CommitSHA             string     `json:"commitSha"`
	CommitMessage         string     `json:"commitMessage,omitempty"`
	CommittedAt           *time.Time `json:"committedAt,omitempty"`
	ConfirmationExpiresAt time.Time  `json:"confirmationExpiresAt"`
}

type updateJobRequest struct {
	State              *schema.JobState `json:"state,omitempty"`
	SourceDigestSHA256 *string          `json:"sourceDigestSha256,omitempty"`
	RejectionReason    *string          `json:"rejectionReason,omitempty"`
	Details            map[string]any   `json:"details,omitempty"`
}

type jobSummary struct {
	JobID              string          `json:"jobId"`
	CanonicalRepoURL   string          `json:"canonicalRepoUrl"`
	Owner              string          `json:"owner"`
	Repo               string          `json:"repo"`
	CommitSHA          string          `json:"commitSha"`
	SourceDigestSHA256 string          `json:"sourceDigestSha256,omitempty"`
	State              schema.JobState `json:"state"`
	CertHashSHA256     string          `json:"certHashSha256,omitempty"`
	SBOMHashSHA256     string          `json:"sbomHashSha256,omitempty"`
	CreatedAt          time.Time       `json:"createdAt"`
	ExpiresAt          *time.Time      `json:"expiresAt,omitempty"`
}

type jobDetail struct {
	jobSummary
	CommitMessage         string                      `json:"commitMessage,omitempty"`
	CommittedAt           *time.Time                  `json:"committedAt,omitempty"`
	ConfirmationExpiresAt *time.Time                  `json:"confirmationExpiresAt,omitempty"`
	UpdatedAt             *time.Time                  `json:"updatedAt,omitempty"`
	TxHash                string                      `json:"txHash,omitempty"`
	VendoredCodeDetected  *bool                       `json:"vendoredCodeDetected,omitempty"`
	VendoredMatches       []schema.VendoredMatch      `json:"vendoredMatches,omitempty"`
	SBOMVerdict           schema.Verdict              `json:"sbomVerdict,omitempty"`
	UnpinnedDependencies  []schema.UnpinnedDependency `json:"unpinnedDependencies,omitempty"`
	CVEFindings           []schema.CVEFinding         `json:"cveFindings,omitempty"`
	InjectionDetected     *bool                       `json:"injectionDetected,omitempty"`
	Analyzers             []schema.AnalyzerSummary    `json:"analyzers,omitempty"`
	RejectionReason       string                      `json:"rejectionReason,omitempty"`
}

type jobListResponse struct {
	Items      []jobSummary `json:"items"`
	NextCursor string       `json:"nextCursor,omitempty"`
}

type jobListFilter struct {
	UserID     string
	State      schema.JobState
	Limit      int
	CursorTime *time.Time
	CursorID   string
}

type jobListPage struct {
	Items      []jobSummary
	NextCursor string
}

type certStore interface {
	CreateJob(ctx context.Context, req createJobRequest, expiresAt, now time.Time) (schema.AnalysisJob, error)
	UpdateJob(ctx context.Context, jobID string, req updateJobRequest, now time.Time) (schema.AnalysisJob, error)
	ListJobs(ctx context.Context, filter jobListFilter) (jobListPage, error)
	GetJobDetail(ctx context.Context, jobID, ownerUserID string) (jobDetail, error)
	GetJobConfirmedAt(ctx context.Context, jobID string) (*time.Time, error)
	GetJobForAttest(ctx context.Context, jobID string) (storedJobMeta, error)
	TransitionJobInternal(ctx context.Context, jobID string, allowedFrom []schema.JobState, next schema.JobState, rejectionReason string) error
	PersistRejectedAttestation(ctx context.Context, params rejectAttestParams) error
	SaveAttestationArtifacts(ctx context.Context, params attestArtifactsParams) error
	FinalizeCertification(ctx context.Context, params finalizeCertParams) error
	ListStaleAnchors(ctx context.Context, staleBefore time.Time) ([]pendingAnchor, error)
	SyncAnalyzerVersions(ctx context.Context, versions []schema.AnalyzerVersionInfo, now time.Time) (updated int, notificationsCreated int, err error)
	ListNotifications(ctx context.Context, userID string, onlyUnread bool, limit int) ([]schema.DeveloperNotification, error)
	MarkNotificationRead(ctx context.Context, notificationID, ownerUserID string, now time.Time) (schema.DeveloperNotification, error)
	ListCertificates(ctx context.Context, filter certListFilter) (certListPage, error)
	LookupCertificate(ctx context.Context, canonicalRepoURL, commitSHA string) (schema.CertificateSummary, error)
	GetCertificateRaw(ctx context.Context, certHash string) ([]byte, error)
	GetCertificateMetadata(ctx context.Context, certHash string) (schema.CertificateSummary, error)
	GetCertificateSBOMRaw(ctx context.Context, certHash string) (sbomHash string, raw []byte, err error)
	GetCertificateForRevoke(ctx context.Context, certHash string) (revokeTarget, error)
	MarkCertificateRevoked(ctx context.Context, params markRevokedParams) (revokeCertResponse, error)
	SweepExpiredJobs(ctx context.Context, now time.Time, analysisTimeout time.Duration) (watchdogSweepResult, error)
	Close()
}

type watchdogSweepResult struct {
	ExpiredConfirmations int64
	OrphanedProofs       int64
	TimedOutAnalyses     int64
	ExpiredCertificates  int64
}

type certListFilter struct {
	UserID     string
	Owner      string
	Repo       string
	OnlyValid  bool
	Limit      int
	CursorTime *time.Time
	CursorID   string
	Now        time.Time
}

type certListPage struct {
	Items      []schema.CertificateSummary
	NextCursor string
}

type revokeTarget struct {
	CertHash string
	JobID    string
	UserID   string
	TxHash   string
	Revoked  bool
}

type markRevokedParams struct {
	CertHash         string
	JobID            string
	UserID           string
	Reason           string
	RevocationTxHash string
	Now              time.Time
}

type revokeCertResponse struct {
	CertHashSHA256   string    `json:"certHashSha256"`
	Revoked          bool      `json:"revoked"`
	RevokedAt        time.Time `json:"revokedAt"`
	RevocationReason string    `json:"revocationReason"`
	TxHash           string    `json:"txHash"`
	RevocationTxHash string    `json:"revocationTxHash"`
}

type storedJobMeta struct {
	Job         schema.AnalysisJob
	ConfirmedAt *time.Time
}

type attestArtifactsParams struct {
	JobID           string
	SourceDigest    string
	ExpiresAt       time.Time
	SBOM            schema.SBOMDocument
	Attestations    []schema.AnalyzerAttestation
	VendoredMatches []schema.VendoredMatch
	IssuedAtStrings map[schema.AnalyzerKind]string
	CertHash        string
	Doc             schema.CertificateDocument
	CertRawJSON     []byte
	ZKProofPayload  []byte
}

type rejectAttestParams struct {
	JobID           string
	SourceDigest    string
	RejectionReason string
	SBOM            schema.SBOMDocument
	Attestations    []schema.AnalyzerAttestation
	VendoredMatches []schema.VendoredMatch
}

type finalizeCertParams struct {
	JobID    string
	CertHash string
	TxHash   string
	Now      time.Time
}

// pendingAnchor is a job whose on-chain outcome is still to be read. CertHash is empty when there is no certificate row.
type pendingAnchor struct{ JobID, CertHash string }

func isTerminalJobState(state schema.JobState) bool {
	return state == schema.StateCertified ||
		state == schema.StateRejected ||
		state == schema.StateExpired ||
		state == schema.StateRevoked
}

// isBeingCertified tells whether the job belongs to an attestation that is running.
func isBeingCertified(state schema.JobState) bool {
	return state == schema.StateProving || state == schema.StateMonitorCheck
}

var allowedPatchTransitions = map[schema.JobState]map[schema.JobState]bool{
	schema.StateSubmitted: {
		schema.StateAwaitingConfirmation: true,
		schema.StateRejected:             true,
	},
	schema.StateAwaitingConfirmation: {
		schema.StateFetching: true,
		schema.StateRejected: true,
	},
	schema.StateFetching: {
		schema.StateAnalyzing: true,
		schema.StateRejected:  true,
	},
	schema.StateAnalyzing: {
		schema.StateAggregating: true,
		schema.StateRejected:    true,
	},
	schema.StateAggregating: {
		schema.StateRejected: true,
	},
}

func isPatchMutableState(state schema.JobState) bool {
	_, ok := allowedPatchTransitions[state]
	return ok
}

func canTransitionJobState(current, next schema.JobState) bool {
	if !isPatchMutableState(current) {
		return false
	}
	if next == current {
		return true
	}
	return allowedPatchTransitions[current][next]
}

// mergeJobDetails merges client-supplied partial details into existing details while
// stripping any client-provided confirmedAt key so the server remains authoritative.
func mergeJobDetails(existing, incoming map[string]any, setConfirmedAt *time.Time) map[string]any {
	merged := make(map[string]any, len(existing)+len(incoming)+1)
	maps.Copy(merged, existing)
	for k, v := range incoming {
		if k == confirmedAtDetailKey {
			continue
		}
		merged[k] = v
	}
	if setConfirmedAt != nil {
		if _, alreadySet := merged[confirmedAtDetailKey]; !alreadySet {
			merged[confirmedAtDetailKey] = setConfirmedAt.UTC().Format(time.RFC3339Nano)
		}
	}
	return merged
}

func extractConfirmedAt(details map[string]any) *time.Time {
	if details == nil {
		return nil
	}
	raw, ok := details[confirmedAtDetailKey]
	if !ok {
		return nil
	}
	str, ok := raw.(string)
	if !ok || strings.TrimSpace(str) == "" {
		return nil
	}
	parsed, err := time.Parse(time.RFC3339Nano, str)
	if err != nil {
		return nil
	}
	utc := parsed.UTC()
	return &utc
}

func analysisStartTime(job schema.AnalysisJob, confirmedAt *time.Time) time.Time {
	if confirmedAt != nil && !confirmedAt.IsZero() {
		return confirmedAt.UTC()
	}
	return job.CreatedAt.UTC()
}

// jobForMonitorGuarantee returns a shallow copy of job whose CreatedAt reflects
// confirmedAt when available, matching the Guarantee timer (FETCHING -> CERTIFIED|REJECTED)
// without altering AnalysisJob, MonitorEnforceRequest, or jobs.created_at.
func jobForMonitorGuarantee(job schema.AnalysisJob, confirmedAt *time.Time) schema.AnalysisJob {
	out := job
	out.CreatedAt = analysisStartTime(job, confirmedAt)
	return out
}

func encodeJobCursor(createdAt time.Time, rowID string) string {
	payload := createdAt.UTC().Format(time.RFC3339Nano) + "|" + strings.ToLower(rowID)
	return base64.RawURLEncoding.EncodeToString([]byte(payload))
}

func decodeJobCursor(raw string) (time.Time, string, error) {
	if raw == "" || len(raw) > maxCursorLen {
		return time.Time{}, "", errors.New("invalid cursor length")
	}
	decoded, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		return time.Time{}, "", errors.New("invalid cursor encoding")
	}
	parts := strings.SplitN(string(decoded), "|", 2)
	if len(parts) != 2 {
		return time.Time{}, "", errors.New("invalid cursor format")
	}
	ts, err := time.Parse(time.RFC3339Nano, parts[0])
	if err != nil {
		return time.Time{}, "", errors.New("invalid cursor timestamp")
	}
	if !uuidRe.MatchString(parts[1]) {
		return time.Time{}, "", errors.New("invalid cursor identifier")
	}
	return ts.UTC(), strings.ToLower(parts[1]), nil
}

type parsedJobDetails struct {
	VendoredCodeDetected *bool                       `json:"vendoredCodeDetected"`
	VendoredMatches      []schema.VendoredMatch      `json:"vendoredMatches"`
	SBOMVerdict          schema.Verdict              `json:"sbomVerdict"`
	UnpinnedDependencies []schema.UnpinnedDependency `json:"unpinnedDependencies"`
	CVEFindings          []schema.CVEFinding         `json:"cveFindings"`
	InjectionDetected    *bool                       `json:"injectionDetected"`
	Analyzers            []schema.AnalyzerSummary    `json:"analyzers"`
}

func applyDetailsToJobDetail(d *jobDetail, rawDetails []byte) {
	if len(rawDetails) == 0 {
		return
	}
	var parsed parsedJobDetails
	if err := json.Unmarshal(rawDetails, &parsed); err != nil {
		return
	}
	mergeJobSBOMDetails(d, parsed)
	mergeJobSecurityDetails(d, parsed)
}

func mergeJobSBOMDetails(d *jobDetail, parsed parsedJobDetails) {
	if d.VendoredCodeDetected == nil && parsed.VendoredCodeDetected != nil {
		d.VendoredCodeDetected = parsed.VendoredCodeDetected
	}
	if len(d.VendoredMatches) == 0 && len(parsed.VendoredMatches) > 0 {
		d.VendoredMatches = parsed.VendoredMatches
	}
	if d.SBOMVerdict == "" && parsed.SBOMVerdict != "" {
		d.SBOMVerdict = parsed.SBOMVerdict
	}
	if len(d.UnpinnedDependencies) == 0 && len(parsed.UnpinnedDependencies) > 0 {
		d.UnpinnedDependencies = parsed.UnpinnedDependencies
	}
}

func mergeJobSecurityDetails(d *jobDetail, parsed parsedJobDetails) {
	if len(d.CVEFindings) == 0 && len(parsed.CVEFindings) > 0 {
		d.CVEFindings = parsed.CVEFindings
	}
	if d.InjectionDetected == nil && parsed.InjectionDetected != nil {
		d.InjectionDetected = parsed.InjectionDetected
	}
	if len(d.Analyzers) == 0 && len(parsed.Analyzers) > 0 {
		d.Analyzers = parsed.Analyzers
	}
}

// pgConnPool is a small bounded connection pool built directly on github.com/jackc/pgx/v5
// so oracle requires no changes to the frozen go.mod/go.sum (puddle is not pinned in go.sum).
type pgConnPool struct {
	cfg    *pgx.ConnConfig
	sem    chan struct{}
	idle   chan pgIdleConn
	mu     sync.Mutex
	closed bool
}

type pgIdleConn struct {
	conn  *pgx.Conn
	since time.Time
}

func (c pgIdleConn) stale() bool {
	return time.Since(c.since) > pgIdleCheckAfter
}

// usable pings a connection that has been idle for long: the server or the network may have closed it silently.
func (c pgIdleConn) usable(ctx context.Context) bool {
	if c.conn.IsClosed() {
		return false
	}
	if !c.stale() {
		return true
	}
	pingCtx, cancel := context.WithTimeout(ctx, pgPingTimeout)
	defer cancel()
	return c.conn.Ping(pingCtx) == nil
}

func newPGConnPool(ctx context.Context, databaseURL string, maxConns int) (*pgConnPool, error) {
	if maxConns <= 0 {
		maxConns = defaultDBMaxConns
	}
	cfg, err := pgx.ParseConfig(databaseURL)
	if err != nil {
		return nil, fmt.Errorf("parse database config: %w", err)
	}
	pool := &pgConnPool{
		cfg:  cfg,
		sem:  make(chan struct{}, maxConns),
		idle: make(chan pgIdleConn, maxConns),
	}
	conn, err := pool.acquire(ctx)
	if err != nil {
		return nil, err
	}
	pingErr := conn.Ping(ctx)
	pool.release(conn, pingErr != nil)
	if pingErr != nil {
		pool.Close()
		return nil, fmt.Errorf("ping certificate-db: %w", pingErr)
	}
	return pool, nil
}

func (p *pgConnPool) acquire(ctx context.Context) (*pgx.Conn, error) {
	// The select below picks at random when both cases are ready.
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	select {
	case p.sem <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	conn, err := p.take(ctx)
	if err != nil {
		<-p.sem
		return nil, err
	}
	return conn, nil
}

// take returns an idle connection or opens a new one. The caller holds a slot of p.sem.
func (p *pgConnPool) take(ctx context.Context) (*pgx.Conn, error) {
	p.mu.Lock()
	closed := p.closed
	p.mu.Unlock()
	if closed {
		return nil, errors.New("database pool is closed")
	}

	select {
	case item := <-p.idle:
		if item.usable(ctx) {
			return item.conn, nil
		}
		_ = item.conn.Close(context.Background())
		// A ping cut short by the caller says nothing about the other connections.
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		p.dropStale()
	default:
	}
	return pgx.ConnectConfig(ctx, p.cfg)
}

// dropStale closes the connections that would need a ping: after a failed one the others are most likely dead too, and
// each check could cost the caller the whole ping timeout.
func (p *pgConnPool) dropStale() {
	for range len(p.idle) {
		select {
		case item := <-p.idle:
			if item.stale() {
				_ = item.conn.Close(context.Background())
				continue
			}
			p.putIdle(item)
		default:
			return
		}
	}
}

func (p *pgConnPool) putIdle(item pgIdleConn) {
	p.mu.Lock()
	if !p.closed {
		select {
		case p.idle <- item:
			p.mu.Unlock()
			return
		default:
		}
	}
	p.mu.Unlock()
	_ = item.conn.Close(context.Background())
}

func (p *pgConnPool) release(conn *pgx.Conn, broken bool) {
	defer func() { <-p.sem }()
	if conn == nil {
		return
	}
	if broken || conn.IsClosed() {
		_ = conn.Close(context.Background())
		return
	}
	p.putIdle(pgIdleConn{conn: conn, since: time.Now()})
}

func (p *pgConnPool) Close() {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	p.closed = true
	p.mu.Unlock()

	for {
		select {
		case item := <-p.idle:
			_ = item.conn.Close(context.Background())
		default:
			return
		}
	}
}

type pgStore struct {
	pool *pgConnPool
}

func newPGStore(ctx context.Context, databaseURL string, maxConns int) (*pgStore, error) {
	pool, err := newPGConnPool(ctx, databaseURL, maxConns)
	if err != nil {
		return nil, err
	}
	return &pgStore{pool: pool}, nil
}

func (s *pgStore) Close() {
	if s.pool != nil {
		s.pool.Close()
	}
}

func isUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == pgUniqueViolation
}

func scanAnalysisJob(row pgx.Row) (schema.AnalysisJob, error) {
	var (
		job       schema.AnalysisJob
		sourceDig *string
		rejReason *string
		expiresAt *time.Time
		updatedAt *time.Time
	)
	err := row.Scan(
		&job.JobID,
		&job.UserID,
		&job.CanonicalRepoURL,
		&job.Owner,
		&job.Repo,
		&job.CommitSHA,
		&job.CommitMessage,
		&job.CommittedAt,
		&sourceDig,
		&job.State,
		&job.ConfirmationExpiresAt,
		&rejReason,
		&job.CreatedAt,
		&updatedAt,
		&expiresAt,
	)
	if err != nil {
		return schema.AnalysisJob{}, err
	}
	if sourceDig != nil {
		job.SourceDigestSHA256 = *sourceDig
	}
	if rejReason != nil {
		job.RejectionReason = *rejReason
	}
	job.UpdatedAt = updatedAt
	if expiresAt != nil {
		job.ExpiresAt = expiresAt.UTC()
	}
	job.CreatedAt = job.CreatedAt.UTC()
	return job, nil
}

func (s *pgStore) CreateJob(ctx context.Context, req createJobRequest, expiresAt, now time.Time) (schema.AnalysisJob, error) {
	conn, err := s.pool.acquire(ctx)
	if err != nil {
		return schema.AnalysisJob{}, err
	}
	broken := false
	defer func() { s.pool.release(conn, broken) }()

	const q = `
INSERT INTO jobs (
	job_id, user_id, canonical_repo_url, owner, repo, commit_sha,
	commit_message, committed_at, state, confirmation_expires_at,
	expires_at, details, created_at, updated_at
) VALUES (
	$1, $2, $3, $4, $5, $6,
	$7, $8, $9, $10,
	$11, '{}'::jsonb, $12, $12
)
RETURNING
	job_id, user_id::text, canonical_repo_url, owner, repo, commit_sha,
	commit_message, committed_at, source_digest_sha256, state,
	confirmation_expires_at, rejection_reason, created_at, updated_at, expires_at`

	job, err := scanAnalysisJob(conn.QueryRow(
		ctx, q,
		req.JobID,
		req.UserID,
		req.CanonicalRepoURL,
		req.Owner,
		req.Repo,
		req.CommitSHA,
		req.CommitMessage,
		req.CommittedAt,
		schema.StateAwaitingConfirmation,
		req.ConfirmationExpiresAt.UTC(),
		expiresAt.UTC(),
		now.UTC(),
	))
	if err != nil {
		if isUniqueViolation(err) {
			return schema.AnalysisJob{}, errConflict
		}
		broken = !errors.Is(err, pgx.ErrNoRows) && conn.IsClosed()
		return schema.AnalysisJob{}, err
	}
	return job, nil
}

func decodeDetailsMap(raw []byte) (map[string]any, error) {
	out := make(map[string]any)
	if len(raw) == 0 {
		return out, nil
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func computeUpdatedJobFields(
	currentState schema.JobState,
	confirmExpiresAt *time.Time,
	sourceDig, rejReason *string,
	rawDetails []byte,
	req updateJobRequest,
	now time.Time,
) (nextState schema.JobState, nextDig, nextRej *string, nextDetails []byte, err error) {
	// The certificate may already be on chain: only its status there decides, and a write would postpone the reconciler.
	if currentState == schema.StateMonitorCheck {
		return "", nil, nil, nil, errStateConflict
	}
	nextState = currentState
	if req.State != nil {
		if !canTransitionJobState(currentState, *req.State) {
			return "", nil, nil, nil, errStateConflict
		}
		nextState = *req.State
	}

	var setConfirmedAt *time.Time
	if currentState == schema.StateAwaitingConfirmation && nextState == schema.StateFetching {
		if confirmExpiresAt != nil && !now.Before(confirmExpiresAt.UTC()) {
			return "", nil, nil, nil, errStateConflict
		}
		ts := now.UTC()
		setConfirmedAt = &ts
	}

	nextDig = sourceDig
	if req.SourceDigestSHA256 != nil {
		nextDig = req.SourceDigestSHA256
	}
	nextRej = rejReason
	if req.RejectionReason != nil {
		nextRej = req.RejectionReason
	}

	existingDetails, err := decodeDetailsMap(rawDetails)
	if err != nil {
		return "", nil, nil, nil, fmt.Errorf("decode job details: %w", err)
	}
	merged := mergeJobDetails(existingDetails, req.Details, setConfirmedAt)
	nextDetails, err = json.Marshal(merged)
	if err != nil {
		return "", nil, nil, nil, fmt.Errorf("encode job details: %w", err)
	}
	return nextState, nextDig, nextRej, nextDetails, nil
}

func (s *pgStore) UpdateJob(ctx context.Context, jobID string, req updateJobRequest, now time.Time) (schema.AnalysisJob, error) {
	conn, err := s.pool.acquire(ctx)
	if err != nil {
		return schema.AnalysisJob{}, err
	}
	broken := false
	defer func() { s.pool.release(conn, broken) }()

	tx, err := conn.Begin(ctx)
	if err != nil {
		broken = conn.IsClosed()
		return schema.AnalysisJob{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	const selectQ = `
SELECT state, confirmation_expires_at, source_digest_sha256, rejection_reason, details
FROM jobs
WHERE job_id = $1
FOR UPDATE`

	var (
		currentState     schema.JobState
		confirmExpiresAt *time.Time
		sourceDig        *string
		rejReason        *string
		rawDetails       []byte
	)
	err = tx.QueryRow(ctx, selectQ, jobID).Scan(&currentState, &confirmExpiresAt, &sourceDig, &rejReason, &rawDetails)
	if errors.Is(err, pgx.ErrNoRows) {
		return schema.AnalysisJob{}, errNotFound
	}
	if err != nil {
		broken = conn.IsClosed()
		return schema.AnalysisJob{}, err
	}

	nextState, nextDig, nextRej, nextDetails, err := computeUpdatedJobFields(
		currentState, confirmExpiresAt, sourceDig, rejReason, rawDetails, req, now,
	)
	if err != nil {
		return schema.AnalysisJob{}, err
	}

	const updateQ = `
UPDATE jobs
SET state = $1,
	source_digest_sha256 = $2,
	rejection_reason = $3,
	details = $4::jsonb
WHERE job_id = $5
RETURNING
	job_id, user_id::text, canonical_repo_url, owner, repo, commit_sha,
	commit_message, committed_at, source_digest_sha256, state,
	confirmation_expires_at, rejection_reason, created_at, updated_at, expires_at`

	updated, err := scanAnalysisJob(tx.QueryRow(ctx, updateQ, nextState, nextDig, nextRej, nextDetails, jobID))
	if err != nil {
		broken = conn.IsClosed()
		return schema.AnalysisJob{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		broken = conn.IsClosed()
		return schema.AnalysisJob{}, err
	}
	return updated, nil
}

func buildListJobsQuery(filter jobListFilter) (string, []any) {
	args := []any{filter.UserID}
	clauses := []string{"j.user_id = $1"}

	if filter.State != "" {
		args = append(args, filter.State)
		clauses = append(clauses, fmt.Sprintf("j.state = $%d", len(args)))
	}
	if filter.CursorTime != nil && filter.CursorID != "" {
		args = append(args, filter.CursorTime.UTC(), filter.CursorID)
		clauses = append(clauses, fmt.Sprintf("(j.created_at, j.id) < ($%d, $%d::uuid)", len(args)-1, len(args)))
	}

	args = append(args, filter.Limit+1)
	query := fmt.Sprintf(`
SELECT
	j.id::text, j.job_id, j.canonical_repo_url, j.owner, j.repo, j.commit_sha,
	j.source_digest_sha256, j.state, c.cert_hash_sha256, c.sbom_hash_sha256,
	j.created_at, j.expires_at
FROM jobs j
LEFT JOIN certificates c ON c.job_id = j.job_id AND c.tx_hash IS NOT NULL
WHERE %s
ORDER BY j.created_at DESC, j.id DESC
LIMIT $%d`, strings.Join(clauses, " AND "), len(args))
	return query, args
}

func (s *pgStore) ListJobs(ctx context.Context, filter jobListFilter) (jobListPage, error) {
	conn, err := s.pool.acquire(ctx)
	if err != nil {
		return jobListPage{}, err
	}
	broken := false
	defer func() { s.pool.release(conn, broken) }()

	query, args := buildListJobsQuery(filter)
	rows, err := conn.Query(ctx, query, args...)
	if err != nil {
		broken = conn.IsClosed()
		return jobListPage{}, err
	}
	defer rows.Close()

	type rowEntry struct {
		id      string
		summary jobSummary
	}
	entries := make([]rowEntry, 0, filter.Limit+1)
	for rows.Next() {
		var (
			rowID     string
			item      jobSummary
			sourceDig *string
			certHash  *string
			sbomHash  *string
			expiresAt *time.Time
		)
		if err := rows.Scan(
			&rowID, &item.JobID, &item.CanonicalRepoURL, &item.Owner, &item.Repo, &item.CommitSHA,
			&sourceDig, &item.State, &certHash, &sbomHash, &item.CreatedAt, &expiresAt,
		); err != nil {
			return jobListPage{}, err
		}
		item.CreatedAt = item.CreatedAt.UTC()
		if sourceDig != nil {
			item.SourceDigestSHA256 = *sourceDig
		}
		if certHash != nil {
			item.CertHashSHA256 = *certHash
		}
		if sbomHash != nil {
			item.SBOMHashSHA256 = *sbomHash
		}
		if expiresAt != nil {
			utc := expiresAt.UTC()
			item.ExpiresAt = &utc
		}
		entries = append(entries, rowEntry{id: rowID, summary: item})
	}
	if err := rows.Err(); err != nil {
		broken = conn.IsClosed()
		return jobListPage{}, err
	}

	page := jobListPage{Items: make([]jobSummary, 0, filter.Limit)}
	hasMore := len(entries) > filter.Limit
	if hasMore {
		entries = entries[:filter.Limit]
	}
	for _, e := range entries {
		page.Items = append(page.Items, e.summary)
	}
	if hasMore && len(entries) > 0 {
		last := entries[len(entries)-1]
		page.NextCursor = encodeJobCursor(last.summary.CreatedAt, last.id)
	}
	return page, nil
}

func (s *pgStore) loadJobAttestations(ctx context.Context, conn *pgx.Conn, jobID string) ([]schema.AnalyzerSummary, error) {
	const attQ = `
SELECT kind, engine_version, ruleset_hash, verdict, report_hash_sha256, issued_at
FROM analyzer_attestations
WHERE job_id = $1
ORDER BY kind ASC`
	rows, err := conn.Query(ctx, attQ, jobID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []schema.AnalyzerSummary
	for rows.Next() {
		var item schema.AnalyzerSummary
		if err := rows.Scan(
			&item.Kind, &item.EngineVersion, &item.RulesetHash,
			&item.Verdict, &item.ReportHashSHA256, &item.IssuedAt,
		); err != nil {
			return nil, err
		}
		item.IssuedAt = item.IssuedAt.UTC()
		out = append(out, item)
	}
	return out, rows.Err()
}

func (s *pgStore) GetJobDetail(ctx context.Context, jobID, ownerUserID string) (jobDetail, error) {
	conn, err := s.pool.acquire(ctx)
	if err != nil {
		return jobDetail{}, err
	}
	broken := false
	defer func() { s.pool.release(conn, broken) }()

	const q = `
SELECT
	j.job_id, j.user_id::text, j.canonical_repo_url, j.owner, j.repo, j.commit_sha,
	j.commit_message, j.committed_at, j.source_digest_sha256, j.state,
	j.confirmation_expires_at, j.rejection_reason, j.created_at, j.updated_at, j.expires_at,
	j.details,
	c.cert_hash_sha256, c.sbom_hash_sha256, c.tx_hash, c.vendored_code_detected,
	sb.sbom_verdict
FROM jobs j
LEFT JOIN certificates c ON c.job_id = j.job_id AND c.tx_hash IS NOT NULL
LEFT JOIN sboms sb ON sb.sbom_hash_sha256 = c.sbom_hash_sha256
WHERE j.job_id = $1`

	var (
		detail      jobDetail
		rowUserID   string
		sourceDig   *string
		rejReason   *string
		rawDetails  []byte
		certHash    *string
		sbomHash    *string
		txHash      *string
		vendored    *bool
		sbomVerdict *schema.Verdict
	)
	err = conn.QueryRow(ctx, q, jobID).Scan(
		&detail.JobID, &rowUserID, &detail.CanonicalRepoURL, &detail.Owner, &detail.Repo, &detail.CommitSHA,
		&detail.CommitMessage, &detail.CommittedAt, &sourceDig, &detail.State,
		&detail.ConfirmationExpiresAt, &rejReason, &detail.CreatedAt, &detail.UpdatedAt, &detail.ExpiresAt,
		&rawDetails, &certHash, &sbomHash, &txHash, &vendored, &sbomVerdict,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return jobDetail{}, errNotFound
	}
	if err != nil {
		broken = conn.IsClosed()
		return jobDetail{}, err
	}
	if ownerUserID != "" && !strings.EqualFold(rowUserID, ownerUserID) {
		return jobDetail{}, errForbidden
	}

	detail.CreatedAt = detail.CreatedAt.UTC()
	if sourceDig != nil {
		detail.SourceDigestSHA256 = *sourceDig
	}
	if rejReason != nil {
		detail.RejectionReason = *rejReason
	}
	if certHash != nil {
		detail.CertHashSHA256 = *certHash
	}
	if sbomHash != nil {
		detail.SBOMHashSHA256 = *sbomHash
	}
	if txHash != nil {
		detail.TxHash = *txHash
	}
	detail.VendoredCodeDetected = vendored

	attestations, err := s.loadJobAttestations(ctx, conn, jobID)
	if err != nil {
		broken = conn.IsClosed()
		return jobDetail{}, err
	}
	detail.Analyzers = attestations
	applyDetailsToJobDetail(&detail, rawDetails)
	// The sboms row is shared by the jobs with the same bytes: it only counts when the job has no verdict of its own.
	if detail.SBOMVerdict == "" && sbomVerdict != nil {
		detail.SBOMVerdict = *sbomVerdict
	}
	return detail, nil
}

func (s *pgStore) GetJobConfirmedAt(ctx context.Context, jobID string) (*time.Time, error) {
	conn, err := s.pool.acquire(ctx)
	if err != nil {
		return nil, err
	}
	broken := false
	defer func() { s.pool.release(conn, broken) }()

	var rawDetails []byte
	err = conn.QueryRow(ctx, `SELECT details FROM jobs WHERE job_id = $1`, jobID).Scan(&rawDetails)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, errNotFound
	}
	if err != nil {
		broken = conn.IsClosed()
		return nil, err
	}
	details, err := decodeDetailsMap(rawDetails)
	if err != nil {
		return nil, err
	}
	return extractConfirmedAt(details), nil
}

func buildSBOMMetadataJSON(sbom schema.SBOMDocument, vendored []schema.VendoredMatch) ([]byte, error) {
	meta := map[string]any{
		"engineVersion":        sbom.EngineVersion,
		"rulesetHash":          sbom.RulesetHash,
		"vendoredMatches":      vendored,
		"unpinnedDependencies": sbom.UnpinnedDependencies,
		"cveFindings":          sbom.CVEFindings,
	}
	return json.Marshal(meta)
}

func buildAttestDetails(
	existing map[string]any,
	sbom schema.SBOMDocument,
	attestations []schema.AnalyzerAttestation,
	vendored []schema.VendoredMatch,
	issuedAtStrings map[schema.AnalyzerKind]string,
) ([]byte, error) {
	summaries := make([]schema.AnalyzerSummary, 0, len(attestations))
	for _, att := range attestations {
		summaries = append(summaries, schema.AnalyzerSummary{
			Kind:             att.Kind,
			EngineVersion:    att.EngineVersion,
			RulesetHash:      att.RulesetHash,
			Verdict:          att.Verdict,
			ReportHashSHA256: att.ReportHashSHA256,
			IssuedAt:         att.IssuedAt,
		})
	}
	incoming := map[string]any{
		"sbomVerdict":          sbom.SBOMVerdict,
		"vendoredCodeDetected": sbom.VendoredCodeDetected,
		"vendoredMatches":      vendored,
		"unpinnedDependencies": sbom.UnpinnedDependencies,
		"cveFindings":          sbom.CVEFindings,
		"analyzers":            summaries,
	}
	if len(issuedAtStrings) > 0 {
		rawStrings := make(map[string]string, len(issuedAtStrings))
		for k, v := range issuedAtStrings {
			rawStrings[string(k)] = v
		}
		incoming["issuedAtStrings"] = rawStrings
	}
	return json.Marshal(mergeJobDetails(existing, incoming, nil))
}

func insertAttestationsAndSBOM(
	ctx context.Context,
	tx pgx.Tx,
	jobID string,
	sbom schema.SBOMDocument,
	attestations []schema.AnalyzerAttestation,
	vendored []schema.VendoredMatch,
) error {
	const attInsertQ = `
INSERT INTO analyzer_attestations (
	job_id, kind, engine_version, ruleset_hash, commit_sha,
	source_digest_sha256, verdict, report_hash_sha256, issued_at, signature
) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
ON CONFLICT (job_id, kind) DO NOTHING`
	for _, att := range attestations {
		if _, err := tx.Exec(
			ctx, attInsertQ,
			jobID, att.Kind, att.EngineVersion, att.RulesetHash, att.CommitSHA,
			att.SourceDigest, att.Verdict, att.ReportHashSHA256, att.IssuedAt.UTC(), att.Signature,
		); err != nil {
			return err
		}
	}

	format := sbom.FormatCycloneDX
	if strings.TrimSpace(format) == "" {
		format = "1.6"
	}
	sbomMeta, err := buildSBOMMetadataJSON(sbom, vendored)
	if err != nil {
		return err
	}
	const sbomInsertQ = `
INSERT INTO sboms (
	sbom_hash_sha256, format_cyclonedx, commit_sha, sbom_verdict,
	vendored_code_detected, metadata, raw_json
) VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7)
ON CONFLICT (sbom_hash_sha256) DO NOTHING`
	_, err = tx.Exec(
		ctx, sbomInsertQ,
		sbom.SBOMHashSHA256, format, sbom.CommitSHA, sbom.SBOMVerdict,
		sbom.VendoredCodeDetected, sbomMeta, sbom.RawJSON,
	)
	return err
}

func (s *pgStore) GetJobForAttest(ctx context.Context, jobID string) (storedJobMeta, error) {
	conn, err := s.pool.acquire(ctx)
	if err != nil {
		return storedJobMeta{}, err
	}
	broken := false
	defer func() { s.pool.release(conn, broken) }()

	const q = `
SELECT
	job_id, user_id::text, canonical_repo_url, owner, repo, commit_sha,
	commit_message, committed_at, source_digest_sha256, state,
	confirmation_expires_at, rejection_reason, created_at, updated_at, expires_at,
	details
FROM jobs
WHERE job_id = $1`

	var (
		job        schema.AnalysisJob
		sourceDig  *string
		rejReason  *string
		expiresAt  *time.Time
		updatedAt  *time.Time
		rawDetails []byte
	)
	err = conn.QueryRow(ctx, q, jobID).Scan(
		&job.JobID, &job.UserID, &job.CanonicalRepoURL, &job.Owner, &job.Repo, &job.CommitSHA,
		&job.CommitMessage, &job.CommittedAt, &sourceDig, &job.State,
		&job.ConfirmationExpiresAt, &rejReason, &job.CreatedAt, &updatedAt, &expiresAt,
		&rawDetails,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return storedJobMeta{}, errNotFound
	}
	if err != nil {
		broken = conn.IsClosed()
		return storedJobMeta{}, err
	}
	if sourceDig != nil {
		job.SourceDigestSHA256 = *sourceDig
	}
	if rejReason != nil {
		job.RejectionReason = *rejReason
	}
	job.UpdatedAt = updatedAt
	if expiresAt != nil {
		job.ExpiresAt = expiresAt.UTC()
	}
	job.CreatedAt = job.CreatedAt.UTC()
	details, err := decodeDetailsMap(rawDetails)
	if err != nil {
		return storedJobMeta{}, err
	}
	return storedJobMeta{Job: job, ConfirmedAt: extractConfirmedAt(details)}, nil
}

func containsState(states []schema.JobState, target schema.JobState) bool {
	for _, st := range states {
		if st == target {
			return true
		}
	}
	return false
}

func (s *pgStore) TransitionJobInternal(
	ctx context.Context,
	jobID string,
	allowedFrom []schema.JobState,
	next schema.JobState,
	rejectionReason string,
) error {
	conn, err := s.pool.acquire(ctx)
	if err != nil {
		return err
	}
	broken := false
	defer func() { s.pool.release(conn, broken) }()

	tx, err := conn.Begin(ctx)
	if err != nil {
		broken = conn.IsClosed()
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var currentState schema.JobState
	err = tx.QueryRow(ctx, `SELECT state FROM jobs WHERE job_id = $1 FOR UPDATE`, jobID).Scan(&currentState)
	if errors.Is(err, pgx.ErrNoRows) {
		return errNotFound
	}
	if err != nil {
		broken = conn.IsClosed()
		return err
	}
	if !containsState(allowedFrom, currentState) {
		return errStateConflict
	}

	var rejPtr *string
	if rejectionReason != "" {
		rejPtr = &rejectionReason
	}
	if _, err := tx.Exec(
		ctx,
		`UPDATE jobs SET state = $1, rejection_reason = COALESCE($2, rejection_reason) WHERE job_id = $3`,
		next, rejPtr, jobID,
	); err != nil {
		broken = conn.IsClosed()
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		broken = conn.IsClosed()
		return err
	}
	return nil
}

func (s *pgStore) PersistRejectedAttestation(ctx context.Context, params rejectAttestParams) error {
	conn, err := s.pool.acquire(ctx)
	if err != nil {
		return err
	}
	broken := false
	defer func() { s.pool.release(conn, broken) }()

	tx, err := conn.Begin(ctx)
	if err != nil {
		broken = conn.IsClosed()
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var (
		currentState schema.JobState
		rawDetails   []byte
	)
	err = tx.QueryRow(ctx, `SELECT state, details FROM jobs WHERE job_id = $1 FOR UPDATE`, params.JobID).Scan(&currentState, &rawDetails)
	if errors.Is(err, pgx.ErrNoRows) {
		return errNotFound
	}
	if err != nil {
		broken = conn.IsClosed()
		return err
	}
	if isTerminalJobState(currentState) || isBeingCertified(currentState) {
		return errStateConflict
	}
	if err := insertAttestationsAndSBOM(ctx, tx, params.JobID, params.SBOM, params.Attestations, params.VendoredMatches); err != nil {
		broken = conn.IsClosed()
		return err
	}
	existing, err := decodeDetailsMap(rawDetails)
	if err != nil {
		return err
	}
	nextDetails, err := buildAttestDetails(existing, params.SBOM, params.Attestations, params.VendoredMatches, nil)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(
		ctx,
		`UPDATE jobs SET state = $1, source_digest_sha256 = $2, rejection_reason = $3, details = $4::jsonb WHERE job_id = $5`,
		schema.StateRejected, params.SourceDigest, params.RejectionReason, nextDetails, params.JobID,
	); err != nil {
		broken = conn.IsClosed()
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		broken = conn.IsClosed()
		return err
	}
	return nil
}

// insertPendingCertificate writes the certificate without tx_hash: every read ignores it until it is anchored.
func insertPendingCertificate(ctx context.Context, tx pgx.Tx, params attestArtifactsParams) error {
	doc := params.Doc
	certMeta, err := json.Marshal(map[string]any{
		"schemaVersion":        doc.SchemaVersion,
		"jobId":                doc.JobID,
		"sbomVerdict":          doc.SBOMVerdict,
		"vendoredCodeDetected": doc.VendoredCodeDetected,
		"analyzers":            doc.Analyzers,
		// The sboms row may come from an earlier issue with the same bytes: versions belong to the certificate.
		"sbomEngineVersion": params.SBOM.EngineVersion,
		"sbomRulesetHash":   params.SBOM.RulesetHash,
	})
	if err != nil {
		return err
	}

	const insertCertQ = `
INSERT INTO certificates (
	cert_hash_sha256, sbom_hash_sha256, job_id, canonical_repo_url,
	owner, repo, commit_sha, source_digest_sha256, vendored_code_detected,
	overall_verdict, issued_at, expires_at, zk_proof_payload,
	metadata, raw_json
) VALUES (
	$1, $2, $3, $4,
	$5, $6, $7, $8, $9,
	$10, $11, $12, $13,
	$14::jsonb, $15
)`
	_, err = tx.Exec(
		ctx, insertCertQ,
		params.CertHash, doc.SBOMHashSHA256, params.JobID, doc.CanonicalRepoURL,
		doc.Owner, doc.Repo, doc.CommitSHA, doc.SourceDigestSHA256, doc.VendoredCodeDetected,
		doc.OverallVerdict, doc.IssuedAt.UTC(), doc.ExpiresAt.UTC(), params.ZKProofPayload,
		certMeta, params.CertRawJSON,
	)
	if isUniqueViolation(err) {
		return errConflict
	}
	return err
}

func (s *pgStore) SaveAttestationArtifacts(ctx context.Context, params attestArtifactsParams) error {
	conn, err := s.pool.acquire(ctx)
	if err != nil {
		return err
	}
	broken := false
	defer func() { s.pool.release(conn, broken) }()

	tx, err := conn.Begin(ctx)
	if err != nil {
		broken = conn.IsClosed()
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var (
		currentState schema.JobState
		rawDetails   []byte
	)
	err = tx.QueryRow(ctx, `SELECT state, details FROM jobs WHERE job_id = $1 FOR UPDATE`, params.JobID).Scan(&currentState, &rawDetails)
	if errors.Is(err, pgx.ErrNoRows) {
		return errNotFound
	}
	if err != nil {
		broken = conn.IsClosed()
		return err
	}
	if currentState != schema.StateProving {
		return errStateConflict
	}
	if err := insertAttestationsAndSBOM(ctx, tx, params.JobID, params.SBOM, params.Attestations, params.VendoredMatches); err != nil {
		broken = conn.IsClosed()
		return err
	}
	existing, err := decodeDetailsMap(rawDetails)
	if err != nil {
		return err
	}
	nextDetails, err := buildAttestDetails(existing, params.SBOM, params.Attestations, params.VendoredMatches, params.IssuedAtStrings)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(
		ctx,
		`UPDATE jobs SET state = $1, source_digest_sha256 = $2, expires_at = $3, details = $4::jsonb WHERE job_id = $5`,
		schema.StateMonitorCheck, params.SourceDigest, params.ExpiresAt.UTC(), nextDetails, params.JobID,
	); err != nil {
		broken = conn.IsClosed()
		return err
	}
	if err := insertPendingCertificate(ctx, tx, params); err != nil {
		broken = conn.IsClosed()
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		broken = conn.IsClosed()
		return err
	}
	return nil
}

func (s *pgStore) FinalizeCertification(ctx context.Context, params finalizeCertParams) error {
	conn, err := s.pool.acquire(ctx)
	if err != nil {
		return err
	}
	broken := false
	defer func() { s.pool.release(conn, broken) }()

	tx, err := conn.Begin(ctx)
	if err != nil {
		broken = conn.IsClosed()
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var currentState schema.JobState
	err = tx.QueryRow(ctx, `SELECT state FROM jobs WHERE job_id = $1 FOR UPDATE`, params.JobID).Scan(&currentState)
	if errors.Is(err, pgx.ErrNoRows) {
		return errNotFound
	}
	if err != nil {
		broken = conn.IsClosed()
		return err
	}
	if currentState != schema.StateMonitorCheck {
		return errStateConflict
	}
	var createdAt, expiresAt time.Time
	err = tx.QueryRow(
		ctx,
		`UPDATE certificates SET tx_hash = $1
WHERE cert_hash_sha256 = $2 AND job_id = $3 AND tx_hash IS NULL
RETURNING created_at, expires_at`,
		params.TxHash, params.CertHash, params.JobID,
	).Scan(&createdAt, &expiresAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return errConflict
	}
	if err != nil {
		broken = conn.IsClosed()
		return err
	}
	if _, err := tx.Exec(
		ctx,
		`UPDATE jobs SET state = $1, expires_at = $2, rejection_reason = NULL WHERE job_id = $3`,
		schema.StateCertified, expiresAt, params.JobID,
	); err != nil {
		broken = conn.IsClosed()
		return err
	}
	if err := applyMissedSyncs(ctx, tx, params.CertHash, createdAt, params.Now); err != nil {
		broken = conn.IsClosed()
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		broken = conn.IsClosed()
		return err
	}
	return nil
}
