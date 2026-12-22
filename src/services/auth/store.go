/**
* Questo file incapsula l'accesso a identity-db (PostgreSQL 19) tramite pgx/v5 con:
*  • Interfaccia authStore: permette di testare tutti gli handler in Step 2.4 con un mock in memoria, senza dover avviare Postgres.
*  • Query 100% parametrizzate ($1, $2, ..., anti-SQLi CWE-89) allineate allo schema di deploy/postgres/init-identity.sh.
*  • Mappatura errori sicura: il codice Postgres 23505 (unique_violation) diventa errUserExists (→409 CONFLICT senza esporre dettagli interni).
*  • Audit log append-only su auth_audit_log (in linea con il solo GRANT SELECT, INSERT).
 */

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"eth-adam/services/pkg/schema"
)

var (
	errUserExists = errors.New("user already exists")
	errNotFound   = errors.New("record not found")
)

type userProfile struct {
	UserID     string                    `json:"userId"`
	Username   string                    `json:"username"`
	Email      string                    `json:"email"`
	Role       schema.UserRole           `json:"role"`
	AAL        schema.AuthAssuranceLevel `json:"aal"`
	HasPasskey bool                      `json:"hasPasskey"`
	Active     bool                      `json:"active"`
	CreatedAt  time.Time                 `json:"createdAt"`
}

type authUserRecord struct {
	Profile      userProfile
	PasswordHash string
}

type sessionRecord struct {
	User       userProfile
	AAL        schema.AuthAssuranceLevel
	HasPasskey bool
	ExpiresAt  time.Time
}

type auditEvent struct {
	UserID    string
	EventType string
	IPHash    string
	Success   bool
	Metadata  map[string]any
}

type authStore interface {
	CreateUser(ctx context.Context, username, email, passwordHash string, role schema.UserRole) (userProfile, error)
	FindUserByIdentifier(ctx context.Context, identifier string) (authUserRecord, error)
	// FindUserByID and WebAuthn credential/AAL methods added for Step 3 (AAL2 passkeys) - AleStella01
	FindUserByID(ctx context.Context, userID string) (userProfile, error)
	CreateSession(ctx context.Context, tokenHash, userID string, role schema.UserRole, aal schema.AuthAssuranceLevel, expiresAt time.Time) error
	ElevateSessionAAL(ctx context.Context, tokenHash, userID string, aal schema.AuthAssuranceLevel) error
	DeleteSession(ctx context.Context, tokenHash string) (userID string, deleted bool, err error)
	VerifySession(ctx context.Context, tokenHash string) (sessionRecord, error)
	ListWebAuthnCredentials(ctx context.Context, userID string) ([]webauthn.Credential, error)
	SaveWebAuthnCredential(ctx context.Context, userID, label string, cred webauthn.Credential) error
	FindUserByCredentialID(ctx context.Context, credID []byte) (userProfile, error)
	UpdateWebAuthnCredentialUsage(ctx context.Context, credID []byte, signCount uint32, backupState bool) error
	WriteAuditLog(ctx context.Context, ev auditEvent) error
}

type pgStore struct {
	pool *pgxpool.Pool
}

func newPGStore(ctx context.Context, dsn string) (*pgStore, error) {
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		return nil, fmt.Errorf("create pgx pool: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("ping identity-db: %w", err)
	}
	return &pgStore{pool: pool}, nil
}

func (s *pgStore) Close() {
	s.pool.Close()
}

func (s *pgStore) CreateUser(ctx context.Context, username, email, passwordHash string, role schema.UserRole) (userProfile, error) {
	const q = `INSERT INTO users (username, email, password_hash_argon2id, role) VALUES ($1, $2, $3, $4) RETURNING id::text, username, email, role, active, created_at`

	var u userProfile
	err := s.pool.QueryRow(ctx, q, username, email, passwordHash, string(role)).Scan(
		&u.UserID, &u.Username, &u.Email, &u.Role, &u.Active, &u.CreatedAt,
	)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return userProfile{}, errUserExists
		}
		return userProfile{}, fmt.Errorf("insert user: %w", err)
	}
	u.AAL = schema.AAL1
	u.HasPasskey = false
	u.CreatedAt = u.CreatedAt.UTC()
	return u, nil
}

func (s *pgStore) FindUserByIdentifier(ctx context.Context, identifier string) (authUserRecord, error) {
	const q = `
            SELECT u.id::text, u.username, u.email, u.role, u.active, u.created_at,
                   u.password_hash_argon2id,
                   EXISTS (SELECT 1 FROM webauthn_credentials c WHERE c.user_id = u.id) AS
                   has_passkey
            FROM users u
            WHERE lower(u.username) = lower($1) OR lower(u.email) = lower($1)
            LIMIT 1`

	var rec authUserRecord
	err := s.pool.QueryRow(ctx, q, identifier).Scan(
		&rec.Profile.UserID,
		&rec.Profile.Username,
		&rec.Profile.Email,
		&rec.Profile.Role,
		&rec.Profile.Active,
		&rec.Profile.CreatedAt,
		&rec.PasswordHash,
		&rec.Profile.HasPasskey,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return authUserRecord{}, errNotFound
		}
		return authUserRecord{}, fmt.Errorf("find user: %w", err)
	}
	rec.Profile.AAL = schema.AAL1
	rec.Profile.CreatedAt = rec.Profile.CreatedAt.UTC()
	return rec, nil
}

func (s *pgStore) CreateSession(ctx context.Context, tokenHash, userID string, role schema.UserRole, aal schema.AuthAssuranceLevel, expiresAt time.Time) error {
	const q = `
            INSERT INTO sessions (token_hash, user_id, role, aal, expires_at)
            VALUES ($1, $2::uuid, $3, $4, $5)`

	if _, err := s.pool.Exec(ctx, q, tokenHash, userID, string(role), string(aal),
		expiresAt.UTC()); err != nil {
		return fmt.Errorf("insert session: %w", err)
	}
	return nil
}

func (s *pgStore) DeleteSession(ctx context.Context, tokenHash string) (string, bool, error) {
	const q = `DELETE FROM sessions WHERE token_hash = $1 RETURNING user_id::text`

	var userID string
	err := s.pool.QueryRow(ctx, q, tokenHash).Scan(&userID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return "", false, nil
		}
		return "", false, fmt.Errorf("delete session: %w", err)
	}
	return userID, true, nil
}

func (s *pgStore) VerifySession(ctx context.Context, tokenHash string) (sessionRecord, error) {
	const q = `
            SELECT u.id::text, u.username, u.email, u.role, u.active, u.created_at,
                   s.aal, s.expires_at,
                   EXISTS (SELECT 1 FROM webauthn_credentials c WHERE c.user_id = u.id) AS
                   has_passkey
            FROM sessions s
            JOIN users u ON u.id = s.user_id
            WHERE s.token_hash = $1 AND s.expires_at > NOW() AND u.active = TRUE
            LIMIT 1`

	var rec sessionRecord
	err := s.pool.QueryRow(ctx, q, tokenHash).Scan(
		&rec.User.UserID,
		&rec.User.Username,
		&rec.User.Email,
		&rec.User.Role,
		&rec.User.Active,
		&rec.User.CreatedAt,
		&rec.AAL,
		&rec.ExpiresAt,
		&rec.HasPasskey,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return sessionRecord{}, errNotFound
		}
		return sessionRecord{}, fmt.Errorf("verify session: %w", err)
	}
	rec.User.AAL = rec.AAL
	rec.User.HasPasskey = rec.HasPasskey
	rec.User.CreatedAt = rec.User.CreatedAt.UTC()
	rec.ExpiresAt = rec.ExpiresAt.UTC()
	return rec, nil
}

func (s *pgStore) WriteAuditLog(ctx context.Context, ev auditEvent) error {
	meta := ev.Metadata
	if meta == nil {
		meta = map[string]any{}
	}
	metaJSON, err := json.Marshal(meta)
	if err != nil {
		return fmt.Errorf("marshal audit metadata: %w", err)
	}

	var userID any
	if ev.UserID != "" {
		userID = ev.UserID
	}

	const q = `
            INSERT INTO auth_audit_log (user_id, event_type, ip_hash, success, metadata)
            VALUES ($1::uuid, $2, $3, $4, $5::jsonb)`

	if _, err := s.pool.Exec(ctx, q, userID, ev.EventType, ev.IPHash, ev.Success, metaJSON); err != nil {
		return fmt.Errorf("insert audit log: %w", err)
	}
	return nil
}

// WebAuthn credential storage and in-place AAL elevation added for Step 3 (AAL2 passkeys) - AleStella01

func (s *pgStore) FindUserByID(ctx context.Context, userID string) (userProfile, error) {
	const q = `
		SELECT u.id::text, u.username, u.email, u.role, u.active, u.created_at,
		       EXISTS (SELECT 1 FROM webauthn_credentials c WHERE c.user_id = u.id) AS has_passkey
		FROM users u
		WHERE u.id = $1::uuid
		LIMIT 1`

	var u userProfile
	err := s.pool.QueryRow(ctx, q, userID).Scan(
		&u.UserID, &u.Username, &u.Email, &u.Role, &u.Active, &u.CreatedAt, &u.HasPasskey,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return userProfile{}, errNotFound
		}
		return userProfile{}, fmt.Errorf("find user by id: %w", err)
	}
	u.AAL = schema.AAL1
	u.CreatedAt = u.CreatedAt.UTC()
	return u, nil
}

func (s *pgStore) ElevateSessionAAL(ctx context.Context, tokenHash, userID string, aal schema.AuthAssuranceLevel) error {
	const q = `
		UPDATE sessions
		SET aal = $3
		WHERE token_hash = $1 AND user_id = $2::uuid AND expires_at > NOW()`

	tag, err := s.pool.Exec(ctx, q, tokenHash, userID, string(aal))
	if err != nil {
		return fmt.Errorf("elevate session aal: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return errNotFound
	}
	return nil
}

func (s *pgStore) ListWebAuthnCredentials(ctx context.Context, userID string) ([]webauthn.Credential, error) {
	const q = `
		SELECT credential_id, public_key, attestation_type, aaguid, sign_count, transports, backup_eligible, backup_state
		FROM webauthn_credentials
		WHERE user_id = $1::uuid
		ORDER BY created_at ASC`

	rows, err := s.pool.Query(ctx, q, userID)
	if err != nil {
		return nil, fmt.Errorf("list webauthn credentials: %w", err)
	}
	defer rows.Close()

	var creds []webauthn.Credential
	for rows.Next() {
		var (
			credID, pubKey, aaguid      []byte
			attType                     string
			signCount                   int64
			rawTransports               []string
			backupEligible, backupState bool
		)
		if err := rows.Scan(&credID, &pubKey, &attType, &aaguid, &signCount, &rawTransports, &backupEligible, &backupState); err != nil {
			return nil, fmt.Errorf("scan webauthn credential: %w", err)
		}
		// Bound sign_count before converting BIGINT -> uint32 (gosec G115) - AleStella01
		if signCount < 0 || signCount > math.MaxUint32 {
			return nil, errors.New("stored webauthn sign_count out of range")
		}
		transports := make([]protocol.AuthenticatorTransport, 0, len(rawTransports))
		for _, tr := range rawTransports {
			transports = append(transports, protocol.AuthenticatorTransport(tr))
		}
		creds = append(creds, webauthn.Credential{
			ID:              credID,
			PublicKey:       pubKey,
			AttestationType: attType,
			Transport:       transports,
			Flags: webauthn.CredentialFlags{
				BackupEligible: backupEligible,
				BackupState:    backupState,
			},
			Authenticator: webauthn.Authenticator{
				AAGUID:    aaguid,
				SignCount: uint32(signCount),
			},
		})
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate webauthn credentials: %w", err)
	}
	return creds, nil
}

func (s *pgStore) SaveWebAuthnCredential(ctx context.Context, userID, label string, cred webauthn.Credential) error {
	if label == "" {
		label = "Passkey"
	}
	transports := make([]string, 0, len(cred.Transport))
	for _, tr := range cred.Transport {
		transports = append(transports, string(tr))
	}
	const q = `
		INSERT INTO webauthn_credentials
			(user_id, credential_id, public_key, attestation_type, aaguid, sign_count, transports, backup_eligible, backup_state, label)
		VALUES ($1::uuid, $2, $3, $4, $5, $6, $7, $8, $9, $10)`

	_, err := s.pool.Exec(
		ctx, q,
		userID,
		cred.ID,
		cred.PublicKey,
		cred.AttestationType,
		cred.Authenticator.AAGUID,
		int64(cred.Authenticator.SignCount),
		transports,
		cred.Flags.BackupEligible,
		cred.Flags.BackupState,
		label,
	)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return errUserExists
		}
		return fmt.Errorf("insert webauthn credential: %w", err)
	}
	return nil
}

func (s *pgStore) FindUserByCredentialID(ctx context.Context, credID []byte) (userProfile, error) {
	const q = `
		SELECT u.id::text, u.username, u.email, u.role, u.active, u.created_at
		FROM webauthn_credentials c
		JOIN users u ON u.id = c.user_id
		WHERE c.credential_id = $1
		LIMIT 1`

	var u userProfile
	err := s.pool.QueryRow(ctx, q, credID).Scan(
		&u.UserID, &u.Username, &u.Email, &u.Role, &u.Active, &u.CreatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return userProfile{}, errNotFound
		}
		return userProfile{}, fmt.Errorf("find user by credential id: %w", err)
	}
	u.AAL = schema.AAL1
	u.HasPasskey = true
	u.CreatedAt = u.CreatedAt.UTC()
	return u, nil
}

func (s *pgStore) UpdateWebAuthnCredentialUsage(ctx context.Context, credID []byte, signCount uint32, backupState bool) error {
	const q = `
		UPDATE webauthn_credentials
		SET sign_count = $2, backup_state = $3, last_used_at = NOW()
		WHERE credential_id = $1`

	tag, err := s.pool.Exec(ctx, q, credID, int64(signCount), backupState)
	if err != nil {
		return fmt.Errorf("update webauthn credential usage: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return errNotFound
	}
	return nil
}
