#!/bin/sh
set -eu

APP_USER="${IDENTITY_DB_APP_USER:-auth_app}"
APP_PASS="${IDENTITY_DB_APP_PASS:-CHANGE_ME_IDENTITY_APP}"

psql -v ON_ERROR_STOP=1 \
  --username "${POSTGRES_USER}" \
  --dbname "${POSTGRES_DB}" \
  -v app_user="${APP_USER}" \
  -v app_pass="${APP_PASS}" <<'EOSQL'
REVOKE ALL ON SCHEMA public FROM PUBLIC;

CREATE TABLE users (
    id UUID PRIMARY KEY DEFAULT uuidv7(),
    username VARCHAR(64) NOT NULL UNIQUE CHECK (char_length(username) >= 3),
    email VARCHAR(254) NOT NULL UNIQUE CHECK (char_length(email) >= 5),
    password_hash_argon2id TEXT NOT NULL CHECK (char_length(password_hash_argon2id) >= 32),
    role TEXT NOT NULL CHECK (role IN ('DEVELOPER', 'REQUESTER')),
    active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE UNIQUE INDEX idx_users_lower_username ON users (lower(username));
CREATE UNIQUE INDEX idx_users_lower_email ON users (lower(email));

CREATE TABLE sessions (
    id UUID PRIMARY KEY DEFAULT uuidv7(),
    token_hash CHAR(64) NOT NULL UNIQUE CHECK (token_hash ~ '^[0-9a-f]{64}$'),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role TEXT NOT NULL CHECK (role IN ('DEVELOPER', 'REQUESTER')),
    aal TEXT NOT NULL DEFAULT 'AAL1' CHECK (aal IN ('AAL1', 'AAL2')),
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CHECK (expires_at > created_at)
);

CREATE INDEX idx_sessions_user_id ON sessions (user_id);
CREATE INDEX idx_sessions_expires_at ON sessions (expires_at);

-- Credenziali hardware-backed WebAuthn / FIDO2 Passkey (AAL2 - AC-EXT-LOGIN-01 C1 / AC-INT-LOGIN-01)
CREATE TABLE webauthn_credentials (
    id UUID PRIMARY KEY DEFAULT uuidv7(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    credential_id BYTEA NOT NULL UNIQUE,
    public_key BYTEA NOT NULL,
    attestation_type VARCHAR(64) NOT NULL DEFAULT 'none',
    aaguid BYTEA,
    sign_count BIGINT NOT NULL DEFAULT 0 CHECK (sign_count >= 0),
    transports TEXT[] NOT NULL DEFAULT '{}',
    backup_eligible BOOLEAN NOT NULL DEFAULT FALSE,
    backup_state BOOLEAN NOT NULL DEFAULT FALSE,
    label VARCHAR(100) NOT NULL DEFAULT 'Passkey',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_used_at TIMESTAMPTZ
);

CREATE INDEX idx_webauthn_credentials_user_id ON webauthn_credentials (user_id);

-- Audit log strettamente append-only (AC-INT-LOGIN-01)
CREATE TABLE auth_audit_log (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    user_id UUID REFERENCES users(id) ON DELETE SET NULL,
    event_type VARCHAR(64) NOT NULL CHECK (char_length(event_type) >= 2),
    ip_hash CHAR(64) NOT NULL CHECK (ip_hash ~ '^[0-9a-f]{64}$'),
    success BOOLEAN NOT NULL,
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_auth_audit_log_created_at ON auth_audit_log (created_at DESC);
CREATE INDEX idx_auth_audit_log_user_created ON auth_audit_log (user_id, created_at DESC);
CREATE INDEX idx_auth_audit_log_ip_created ON auth_audit_log (ip_hash, created_at DESC);

CREATE ROLE :"app_user" LOGIN PASSWORD :'app_pass';
GRANT CONNECT ON DATABASE eth_adam_identity TO :"app_user";
GRANT USAGE ON SCHEMA public TO :"app_user";

GRANT SELECT, INSERT, UPDATE ON TABLE users TO :"app_user";
GRANT SELECT, INSERT, UPDATE (aal), DELETE ON TABLE sessions TO :"app_user";
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE webauthn_credentials TO :"app_user";
GRANT SELECT, INSERT ON TABLE auth_audit_log TO :"app_user";
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO :"app_user";
EOSQL
