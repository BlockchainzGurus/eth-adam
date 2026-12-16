#!/bin/sh
set -eu

APP_USER="${CERT_DB_APP_USER:-oracle_app}"
APP_PASS="${CERT_DB_APP_PASS:-CHANGE_ME_CERT_APP}"

psql -v ON_ERROR_STOP=1 \
  --username "${POSTGRES_USER}" \
  --dbname "${POSTGRES_DB}" \
  -v app_user="${APP_USER}" \
  -v app_pass="${APP_PASS}" <<'EOSQL'
REVOKE ALL ON SCHEMA public FROM PUBLIC;

CREATE TABLE jobs (
    id UUID PRIMARY KEY DEFAULT uuidv7(),
    job_id VARCHAR(64) NOT NULL UNIQUE CHECK (char_length(job_id) >= 8),
    user_id UUID,
    canonical_repo_url TEXT NOT NULL,
    owner VARCHAR(100) NOT NULL,
    repo VARCHAR(100) NOT NULL,
    commit_sha CHAR(40) NOT NULL CHECK (commit_sha ~ '^[0-9a-f]{40}$'),
    source_digest_sha256 CHAR(64) CHECK (source_digest_sha256 IS NULL OR source_digest_sha256 ~ '^[0-9a-f]{64}$'),
    state TEXT NOT NULL CHECK (state IN (
        'SUBMITTED',
        'AWAITING_CONFIRMATION',
        'FETCHING',
        'ANALYZING',
        'AGGREGATING',
        'PROVING',
        'MONITOR_CHECK',
        'CERTIFIED',
        'REJECTED',
        'EXPIRED',
        'REVOKED'
    )),
    details JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_jobs_user_created ON jobs (user_id, created_at DESC);
CREATE INDEX idx_jobs_commit_sha ON jobs (commit_sha);
CREATE INDEX idx_jobs_state ON jobs (state);

CREATE TABLE sboms (
    id UUID PRIMARY KEY DEFAULT uuidv7(),
    sbom_hash_sha256 CHAR(64) NOT NULL UNIQUE CHECK (sbom_hash_sha256 ~ '^[0-9a-f]{64}$'),
    format_cyclonedx VARCHAR(16) NOT NULL DEFAULT '1.6',
    commit_sha CHAR(40) NOT NULL CHECK (commit_sha ~ '^[0-9a-f]{40}$'),
    vendored_code_detected BOOLEAN NOT NULL DEFAULT FALSE,
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    raw_json BYTEA NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_sboms_commit_sha ON sboms (commit_sha);

CREATE TABLE certificates (
    id UUID PRIMARY KEY DEFAULT uuidv7(),
    cert_hash_sha256 CHAR(64) NOT NULL UNIQUE CHECK (cert_hash_sha256 ~ '^[0-9a-f]{64}$'),
    sbom_hash_sha256 CHAR(64) NOT NULL REFERENCES sboms(sbom_hash_sha256) ON DELETE RESTRICT,
    job_id VARCHAR(64) REFERENCES jobs(job_id) ON DELETE RESTRICT,
    commit_sha CHAR(40) NOT NULL CHECK (commit_sha ~ '^[0-9a-f]{40}$'),
    source_digest_sha256 CHAR(64) NOT NULL CHECK (source_digest_sha256 ~ '^[0-9a-f]{64}$'),
    overall_verdict TEXT NOT NULL CHECK (overall_verdict IN ('PASS', 'FAIL', 'ERROR')),
    issued_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL CHECK (expires_at > issued_at),
    revoked BOOLEAN NOT NULL DEFAULT FALSE,
    revoked_at TIMESTAMPTZ,
    revocation_reason TEXT,
    tx_hash VARCHAR(66),
    zk_proof_payload BYTEA,
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    raw_json BYTEA NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_certificates_commit_sha ON certificates (commit_sha);
CREATE INDEX idx_certificates_sbom_hash ON certificates (sbom_hash_sha256);
CREATE INDEX idx_certificates_expires_at ON certificates (expires_at);

CREATE ROLE :"app_user" LOGIN PASSWORD :'app_pass';
GRANT CONNECT ON DATABASE eth_adam_certs TO :"app_user";
GRANT USAGE ON SCHEMA public TO :"app_user";

GRANT SELECT, INSERT, UPDATE ON TABLE jobs TO :"app_user";
GRANT SELECT, INSERT ON TABLE sboms TO :"app_user";
GRANT SELECT, INSERT, UPDATE ON TABLE certificates TO :"app_user";
EOSQL
