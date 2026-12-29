package main

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"eth-adam/services/pkg/schema"
)

type affectedCertificate struct {
	certHash  string
	userID    string
	owner     string
	repo      string
	commitSHA string
}

func formatReverificationReason(v schema.AnalyzerVersionInfo) string {
	return fmt.Sprintf("Analyzer %s updated to %s (ruleset %.12s)", v.Kind, v.EngineVersion, v.RulesetHash)
}

// findAffectedCertificates looks at every anchored certificate, or only at onlyCert when it is not nil.
func findAffectedCertificates(
	ctx context.Context,
	tx pgx.Tx,
	v schema.AnalyzerVersionInfo,
	onlyCert *string,
	now time.Time,
) ([]affectedCertificate, error) {
	var (
		rows pgx.Rows
		err  error
	)
	if v.Kind == schema.AnalyzerSBOM {
		const sbomQuery = `
SELECT c.cert_hash_sha256, j.user_id::text, c.owner, c.repo, c.commit_sha
FROM certificates c
JOIN jobs j ON j.job_id = c.job_id
JOIN sboms s ON s.sbom_hash_sha256 = c.sbom_hash_sha256
WHERE c.revoked = FALSE
	AND c.expires_at > $1
	AND c.tx_hash IS NOT NULL
	AND (COALESCE(c.metadata->>'sbomEngineVersion', s.metadata->>'engineVersion', '') <> $2
		OR COALESCE(c.metadata->>'sbomRulesetHash', s.metadata->>'rulesetHash', '') <> $3)
	AND c.cert_hash_sha256 = COALESCE($4, c.cert_hash_sha256)`
		rows, err = tx.Query(ctx, sbomQuery, now.UTC(), v.EngineVersion, v.RulesetHash, onlyCert)
	} else {
		const attQuery = `
SELECT c.cert_hash_sha256, j.user_id::text, c.owner, c.repo, c.commit_sha
FROM certificates c
JOIN jobs j ON j.job_id = c.job_id
JOIN analyzer_attestations a ON a.job_id = c.job_id AND a.kind = $2
WHERE c.revoked = FALSE
	AND c.expires_at > $1
	AND c.tx_hash IS NOT NULL
	AND (a.engine_version <> $3 OR a.ruleset_hash <> $4)
	AND c.cert_hash_sha256 = COALESCE($5, c.cert_hash_sha256)`
		rows, err = tx.Query(ctx, attQuery, now.UTC(), v.Kind, v.EngineVersion, v.RulesetHash, onlyCert)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []affectedCertificate
	for rows.Next() {
		var item affectedCertificate
		if err := rows.Scan(&item.certHash, &item.userID, &item.owner, &item.repo, &item.commitSHA); err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func markCertsAndNotify(
	ctx context.Context,
	tx pgx.Tx,
	affected []affectedCertificate,
	reason string,
	now time.Time,
) (int, error) {
	const markCertQ = `
UPDATE certificates
SET needs_reverification = TRUE,
	reverification_reason = $1
WHERE cert_hash_sha256 = $2`
	const insertNotifQ = `
INSERT INTO developer_notifications (
	user_id, cert_hash_sha256, owner, repo, commit_sha, reason, read, created_at
)
SELECT $1, $2, $3, $4, $5, $6, FALSE, $7
WHERE NOT EXISTS (
	SELECT 1 FROM developer_notifications
	WHERE user_id = $1 AND cert_hash_sha256 = $2 AND reason = $6 AND read = FALSE
)`
	created := 0
	for _, c := range affected {
		if _, err := tx.Exec(ctx, markCertQ, reason, c.certHash); err != nil {
			return created, err
		}
		tag, err := tx.Exec(ctx, insertNotifQ, c.userID, c.certHash, c.owner, c.repo, c.commitSHA, reason, now.UTC())
		if err != nil {
			return created, err
		}
		if tag.RowsAffected() > 0 {
			created++
		}
	}
	return created, nil
}

func syncSingleAnalyzerVersion(
	ctx context.Context,
	tx pgx.Tx,
	v schema.AnalyzerVersionInfo,
	now time.Time,
) (bool, int, error) {
	var oldVersion, oldRuleset string
	err := tx.QueryRow(
		ctx,
		`SELECT engine_version, ruleset_hash FROM analyzer_versions WHERE analyzer_kind = $1 FOR UPDATE`,
		v.Kind,
	).Scan(&oldVersion, &oldRuleset)

	if errors.Is(err, pgx.ErrNoRows) {
		// First-ever registration of this analyzer: record baseline without emitting alerts.
		_, err = tx.Exec(
			ctx,
			`INSERT INTO analyzer_versions (analyzer_kind, engine_version, ruleset_hash, updated_at) VALUES ($1, $2, $3, $4)`,
			v.Kind, v.EngineVersion, v.RulesetHash, now.UTC(),
		)
		return err == nil, 0, err
	}
	if err != nil {
		return false, 0, err
	}
	if oldVersion == v.EngineVersion && oldRuleset == v.RulesetHash {
		return false, 0, nil
	}

	if _, err := tx.Exec(
		ctx,
		`UPDATE analyzer_versions SET engine_version = $1, ruleset_hash = $2, updated_at = $3 WHERE analyzer_kind = $4`,
		v.EngineVersion, v.RulesetHash, now.UTC(), v.Kind,
	); err != nil {
		return false, 0, err
	}
	created, err := flagAffectedCertificates(ctx, tx, v, nil, now)
	return true, created, err
}

func flagAffectedCertificates(
	ctx context.Context,
	tx pgx.Tx,
	v schema.AnalyzerVersionInfo,
	onlyCert *string,
	now time.Time,
) (int, error) {
	affected, err := findAffectedCertificates(ctx, tx, v, onlyCert, now)
	if err != nil {
		return 0, err
	}
	return markCertsAndNotify(ctx, tx, affected, formatReverificationReason(v), now)
}

// applyMissedSyncs does for a certificate that has just been anchored what the syncs since createdAt did for the
// others: they skip the certificates without tx_hash.
func applyMissedSyncs(ctx context.Context, tx pgx.Tx, certHash string, createdAt, now time.Time) error {
	// The lock makes a running sync and this transaction wait for each other, otherwise neither would see the other's
	// change. All the rows are locked, because the one being updated still shows its old date.
	rows, err := tx.Query(ctx, `
SELECT analyzer_kind, engine_version, ruleset_hash, updated_at
FROM analyzer_versions
ORDER BY analyzer_kind
FOR SHARE`)
	if err != nil {
		return err
	}
	versions, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (schema.AnalyzerVersionInfo, error) {
		var v schema.AnalyzerVersionInfo
		err := row.Scan(&v.Kind, &v.EngineVersion, &v.RulesetHash, &v.UpdatedAt)
		return v, err
	})
	if err != nil {
		return err
	}
	for _, v := range versions {
		if !v.UpdatedAt.After(createdAt) {
			continue
		}
		if _, err := flagAffectedCertificates(ctx, tx, v, &certHash, now); err != nil {
			return err
		}
	}
	return nil
}

func (s *pgStore) SyncAnalyzerVersions(
	ctx context.Context,
	versions []schema.AnalyzerVersionInfo,
	now time.Time,
) (int, int, error) {
	conn, err := s.pool.acquire(ctx)
	if err != nil {
		return 0, 0, err
	}
	broken := false
	defer func() { s.pool.release(conn, broken) }()

	tx, err := conn.Begin(ctx)
	if err != nil {
		broken = conn.IsClosed()
		return 0, 0, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// Same order as applyMissedSyncs, so that the two never deadlock on the version rows.
	versions = slices.Clone(versions)
	slices.SortFunc(versions, func(a, b schema.AnalyzerVersionInfo) int { return cmp.Compare(a.Kind, b.Kind) })
	updated := 0
	notifications := 0
	for _, v := range versions {
		changed, created, err := syncSingleAnalyzerVersion(ctx, tx, v, now)
		if err != nil {
			broken = conn.IsClosed()
			return 0, 0, err
		}
		if changed {
			updated++
		}
		notifications += created
	}
	if err := tx.Commit(ctx); err != nil {
		broken = conn.IsClosed()
		return 0, 0, err
	}
	return updated, notifications, nil
}

func (s *pgStore) ListNotifications(
	ctx context.Context,
	userID string,
	onlyUnread bool,
	limit int,
) ([]schema.DeveloperNotification, error) {
	conn, err := s.pool.acquire(ctx)
	if err != nil {
		return nil, err
	}
	broken := false
	defer func() { s.pool.release(conn, broken) }()

	var (
		rows pgx.Rows
	)
	if onlyUnread {
		const q = `
SELECT id::text, user_id::text, cert_hash_sha256, owner, repo, commit_sha, reason, read, created_at, read_at
FROM developer_notifications
WHERE user_id = $1 AND read = FALSE
ORDER BY created_at DESC
LIMIT $2`
		rows, err = conn.Query(ctx, q, userID, limit)
	} else {
		const q = `
SELECT id::text, user_id::text, cert_hash_sha256, owner, repo, commit_sha, reason, read, created_at, read_at
FROM developer_notifications
WHERE user_id = $1
ORDER BY created_at DESC
LIMIT $2`
		rows, err = conn.Query(ctx, q, userID, limit)
	}
	if err != nil {
		broken = conn.IsClosed()
		return nil, err
	}
	defer rows.Close()

	items := make([]schema.DeveloperNotification, 0)
	for rows.Next() {
		var n schema.DeveloperNotification
		if err := rows.Scan(
			&n.ID, &n.UserID, &n.CertHashSHA256, &n.Owner, &n.Repo,
			&n.CommitSHA, &n.Reason, &n.Read, &n.CreatedAt, &n.ReadAt,
		); err != nil {
			return nil, err
		}
		n.CreatedAt = n.CreatedAt.UTC()
		items = append(items, n)
	}
	if err := rows.Err(); err != nil {
		broken = conn.IsClosed()
		return nil, err
	}
	return items, nil
}

func (s *pgStore) MarkNotificationRead(
	ctx context.Context,
	notificationID, ownerUserID string,
	now time.Time,
) (schema.DeveloperNotification, error) {
	conn, err := s.pool.acquire(ctx)
	if err != nil {
		return schema.DeveloperNotification{}, err
	}
	broken := false
	defer func() { s.pool.release(conn, broken) }()

	tx, err := conn.Begin(ctx)
	if err != nil {
		broken = conn.IsClosed()
		return schema.DeveloperNotification{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var rowUserID string
	err = tx.QueryRow(ctx, `SELECT user_id::text FROM developer_notifications WHERE id = $1 FOR UPDATE`, notificationID).Scan(&rowUserID)
	if errors.Is(err, pgx.ErrNoRows) {
		return schema.DeveloperNotification{}, errNotFound
	}
	if err != nil {
		broken = conn.IsClosed()
		return schema.DeveloperNotification{}, err
	}
	if !strings.EqualFold(rowUserID, ownerUserID) {
		return schema.DeveloperNotification{}, errForbidden
	}

	const updateQ = `
UPDATE developer_notifications
SET read = TRUE,
	read_at = COALESCE(read_at, $1)
WHERE id = $2
RETURNING id::text, user_id::text, cert_hash_sha256, owner, repo, commit_sha, reason, read, created_at, read_at`

	var n schema.DeveloperNotification
	err = tx.QueryRow(ctx, updateQ, now.UTC(), notificationID).Scan(
		&n.ID, &n.UserID, &n.CertHashSHA256, &n.Owner, &n.Repo,
		&n.CommitSHA, &n.Reason, &n.Read, &n.CreatedAt, &n.ReadAt,
	)
	if err != nil {
		broken = conn.IsClosed()
		return schema.DeveloperNotification{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		broken = conn.IsClosed()
		return schema.DeveloperNotification{}, err
	}
	n.CreatedAt = n.CreatedAt.UTC()
	return n, nil
}

const certificateSummaryCols = `
	c.cert_hash_sha256, c.sbom_hash_sha256, c.canonical_repo_url, c.owner, c.repo,
	c.commit_sha, c.source_digest_sha256, c.vendored_code_detected, c.overall_verdict,
	c.issued_at, c.expires_at, c.revoked, c.revoked_at, c.revocation_reason,
	c.tx_hash, c.revocation_tx_hash, c.needs_reverification, c.reverification_reason`

func scanCertificateSummary(row pgx.Row, scanPrefix ...any) (schema.CertificateSummary, error) {
	var (
		sum       schema.CertificateSummary
		revReason *string
		txHash    *string
		revTxHash *string
		reverifR  *string
	)
	dest := make([]any, 0, len(scanPrefix)+18)
	dest = append(dest, scanPrefix...)
	dest = append(dest,
		&sum.CertHashSHA256, &sum.SBOMHashSHA256, &sum.CanonicalRepoURL, &sum.Owner, &sum.Repo,
		&sum.CommitSHA, &sum.SourceDigestSHA256, &sum.VendoredCodeDetected, &sum.OverallVerdict,
		&sum.IssuedAt, &sum.ExpiresAt, &sum.Revoked, &sum.RevokedAt, &revReason,
		&txHash, &revTxHash, &sum.NeedsReverification, &reverifR,
	)
	if err := row.Scan(dest...); err != nil {
		return schema.CertificateSummary{}, err
	}
	sum.IssuedAt = sum.IssuedAt.UTC()
	sum.ExpiresAt = sum.ExpiresAt.UTC()
	if revReason != nil {
		sum.RevocationReason = *revReason
	}
	if txHash != nil {
		sum.TxHash = *txHash
	}
	if revTxHash != nil {
		sum.RevocationTxHash = *revTxHash
	}
	if reverifR != nil {
		sum.ReverificationReason = *reverifR
	}
	return sum, nil
}

func buildListCertsQuery(filter certListFilter) (string, []any) {
	args := []any{filter.UserID}
	clauses := []string{"j.user_id = $1", "c.tx_hash IS NOT NULL"}

	if filter.Owner != "" {
		args = append(args, filter.Owner)
		clauses = append(clauses, fmt.Sprintf("c.owner = $%d", len(args)))
	}
	if filter.Repo != "" {
		args = append(args, filter.Repo)
		clauses = append(clauses, fmt.Sprintf("c.repo = $%d", len(args)))
	}
	if filter.OnlyValid {
		args = append(args, filter.Now.UTC())
		clauses = append(clauses, fmt.Sprintf("c.revoked = FALSE AND c.expires_at > $%d", len(args)))
	}
	if filter.CursorTime != nil && filter.CursorID != "" {
		args = append(args, filter.CursorTime.UTC(), filter.CursorID)
		clauses = append(clauses, fmt.Sprintf("(c.issued_at, c.id) < ($%d, $%d::uuid)", len(args)-1, len(args)))
	}

	args = append(args, filter.Limit+1)
	query := fmt.Sprintf(`
SELECT c.id::text, %s
FROM certificates c
JOIN jobs j ON j.job_id = c.job_id
WHERE %s
ORDER BY c.issued_at DESC, c.id DESC
LIMIT $%d`, certificateSummaryCols, strings.Join(clauses, " AND "), len(args))
	return query, args
}

func (s *pgStore) ListCertificates(ctx context.Context, filter certListFilter) (certListPage, error) {
	conn, err := s.pool.acquire(ctx)
	if err != nil {
		return certListPage{}, err
	}
	broken := false
	defer func() { s.pool.release(conn, broken) }()

	query, args := buildListCertsQuery(filter)
	rows, err := conn.Query(ctx, query, args...)
	if err != nil {
		broken = conn.IsClosed()
		return certListPage{}, err
	}
	defer rows.Close()

	type rowEntry struct {
		id      string
		summary schema.CertificateSummary
	}
	entries := make([]rowEntry, 0, filter.Limit+1)
	for rows.Next() {
		var rowID string
		sum, err := scanCertificateSummary(rows, &rowID)
		if err != nil {
			return certListPage{}, err
		}
		entries = append(entries, rowEntry{id: rowID, summary: sum})
	}
	if err := rows.Err(); err != nil {
		broken = conn.IsClosed()
		return certListPage{}, err
	}

	page := certListPage{Items: make([]schema.CertificateSummary, 0, filter.Limit)}
	hasMore := len(entries) > filter.Limit
	if hasMore {
		entries = entries[:filter.Limit]
	}
	for _, e := range entries {
		page.Items = append(page.Items, e.summary)
	}
	if hasMore && len(entries) > 0 {
		last := entries[len(entries)-1]
		page.NextCursor = encodeJobCursor(last.summary.IssuedAt, last.id)
	}
	return page, nil
}

func (s *pgStore) LookupCertificate(ctx context.Context, canonicalRepoURL, commitSHA string) (schema.CertificateSummary, error) {
	conn, err := s.pool.acquire(ctx)
	if err != nil {
		return schema.CertificateSummary{}, err
	}
	broken := false
	defer func() { s.pool.release(conn, broken) }()

	const q = `
SELECT` + certificateSummaryCols + `
FROM certificates c
WHERE c.canonical_repo_url = $1 AND c.commit_sha = $2 AND c.tx_hash IS NOT NULL
ORDER BY c.issued_at DESC, c.id DESC
LIMIT 1`
	sum, err := scanCertificateSummary(conn.QueryRow(ctx, q, canonicalRepoURL, commitSHA))
	if errors.Is(err, pgx.ErrNoRows) {
		return schema.CertificateSummary{}, errNotFound
	}
	if err != nil {
		broken = conn.IsClosed()
		return schema.CertificateSummary{}, err
	}
	return sum, nil
}

func (s *pgStore) GetCertificateRaw(ctx context.Context, certHash string) ([]byte, error) {
	conn, err := s.pool.acquire(ctx)
	if err != nil {
		return nil, err
	}
	broken := false
	defer func() { s.pool.release(conn, broken) }()

	var raw []byte
	err = conn.QueryRow(
		ctx,
		`SELECT raw_json FROM certificates WHERE cert_hash_sha256 = $1 AND tx_hash IS NOT NULL`,
		certHash,
	).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, errNotFound
	}
	if err != nil {
		broken = conn.IsClosed()
		return nil, err
	}
	return raw, nil
}

func (s *pgStore) GetCertificateMetadata(ctx context.Context, certHash string) (schema.CertificateSummary, error) {
	conn, err := s.pool.acquire(ctx)
	if err != nil {
		return schema.CertificateSummary{}, err
	}
	broken := false
	defer func() { s.pool.release(conn, broken) }()

	const q = `
SELECT` + certificateSummaryCols + `
FROM certificates c
WHERE c.cert_hash_sha256 = $1 AND c.tx_hash IS NOT NULL`
	sum, err := scanCertificateSummary(conn.QueryRow(ctx, q, certHash))
	if errors.Is(err, pgx.ErrNoRows) {
		return schema.CertificateSummary{}, errNotFound
	}
	if err != nil {
		broken = conn.IsClosed()
		return schema.CertificateSummary{}, err
	}
	return sum, nil
}

func (s *pgStore) GetCertificateSBOMRaw(ctx context.Context, certHash string) (string, []byte, error) {
	conn, err := s.pool.acquire(ctx)
	if err != nil {
		return "", nil, err
	}
	broken := false
	defer func() { s.pool.release(conn, broken) }()

	const q = `
SELECT s.sbom_hash_sha256, s.raw_json
FROM certificates c
JOIN sboms s ON s.sbom_hash_sha256 = c.sbom_hash_sha256
WHERE c.cert_hash_sha256 = $1 AND c.tx_hash IS NOT NULL`
	var (
		sbomHash string
		raw      []byte
	)
	err = conn.QueryRow(ctx, q, certHash).Scan(&sbomHash, &raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil, errNotFound
	}
	if err != nil {
		broken = conn.IsClosed()
		return "", nil, err
	}
	return sbomHash, raw, nil
}

func (s *pgStore) GetCertificateForRevoke(ctx context.Context, certHash string) (revokeTarget, error) {
	conn, err := s.pool.acquire(ctx)
	if err != nil {
		return revokeTarget{}, err
	}
	broken := false
	defer func() { s.pool.release(conn, broken) }()

	const q = `
SELECT c.cert_hash_sha256, c.job_id, j.user_id::text, COALESCE(c.tx_hash, ''), c.revoked
FROM certificates c
JOIN jobs j ON j.job_id = c.job_id
WHERE c.cert_hash_sha256 = $1 AND c.tx_hash IS NOT NULL`
	var target revokeTarget
	err = conn.QueryRow(ctx, q, certHash).Scan(&target.CertHash, &target.JobID, &target.UserID, &target.TxHash, &target.Revoked)
	if errors.Is(err, pgx.ErrNoRows) {
		return revokeTarget{}, errNotFound
	}
	if err != nil {
		broken = conn.IsClosed()
		return revokeTarget{}, err
	}
	return target, nil
}

func (s *pgStore) MarkCertificateRevoked(ctx context.Context, params markRevokedParams) (revokeCertResponse, error) {
	conn, err := s.pool.acquire(ctx)
	if err != nil {
		return revokeCertResponse{}, err
	}
	broken := false
	defer func() { s.pool.release(conn, broken) }()

	tx, err := conn.Begin(ctx)
	if err != nil {
		broken = conn.IsClosed()
		return revokeCertResponse{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	const updateCertQ = `
UPDATE certificates
SET revoked = TRUE,
	revoked_at = $1,
	revocation_reason = $2,
	revocation_tx_hash = $3,
	revoked_by = $4
WHERE cert_hash_sha256 = $5 AND revoked = FALSE AND tx_hash IS NOT NULL
RETURNING cert_hash_sha256, revoked, revoked_at, revocation_reason, COALESCE(tx_hash, ''), revocation_tx_hash`

	var resp revokeCertResponse
	err = tx.QueryRow(
		ctx, updateCertQ,
		params.Now.UTC(), params.Reason, params.RevocationTxHash, params.UserID, params.CertHash,
	).Scan(&resp.CertHashSHA256, &resp.Revoked, &resp.RevokedAt, &resp.RevocationReason, &resp.TxHash, &resp.RevocationTxHash)
	if errors.Is(err, pgx.ErrNoRows) {
		return revokeCertResponse{}, errConflict
	}
	if err != nil {
		broken = conn.IsClosed()
		return revokeCertResponse{}, err
	}
	if _, err := tx.Exec(ctx, `UPDATE jobs SET state = $1 WHERE job_id = $2`, schema.StateRevoked, params.JobID); err != nil {
		broken = conn.IsClosed()
		return revokeCertResponse{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		broken = conn.IsClosed()
		return revokeCertResponse{}, err
	}
	resp.RevokedAt = resp.RevokedAt.UTC()
	return resp, nil
}
