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

CREATE OR REPLACE FUNCTION set_updated_at()
RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at = NOW();
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TABLE jobs (
    id UUID PRIMARY KEY DEFAULT uuidv7(),
    job_id VARCHAR(64) NOT NULL UNIQUE CHECK (job_id ~ '^[A-Za-z0-9_-]{8,64}$'),
    user_id UUID NOT NULL,
    canonical_repo_url TEXT NOT NULL CHECK (
        canonical_repo_url ~ '^https://github\.com/[A-Za-z0-9][A-Za-z0-9._-]*/[A-Za-z0-9][A-Za-z0-9._-]*$'
    ),
    owner VARCHAR(100) NOT NULL,
    repo VARCHAR(100) NOT NULL,
    commit_sha CHAR(40) NOT NULL CHECK (commit_sha ~ '^[0-9a-f]{40}$'),
    commit_message TEXT NOT NULL DEFAULT '',
    committed_at TIMESTAMPTZ,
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
    confirmation_expires_at TIMESTAMPTZ,
    expires_at TIMESTAMPTZ,
    rejection_reason TEXT,
    details JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TRIGGER trg_jobs_set_updated_at
    BEFORE UPDATE ON jobs
    FOR EACH ROW
    EXECUTE FUNCTION set_updated_at();

CREATE INDEX idx_jobs_user_created_id ON jobs (user_id, created_at DESC, id DESC);
CREATE INDEX idx_jobs_user_state_created ON jobs (user_id, state, created_at DESC, id DESC);
CREATE INDEX idx_jobs_commit_sha ON jobs (commit_sha);
CREATE INDEX idx_jobs_state ON jobs (state);

-- Attestazioni Ed25519 degli analizzatori (strettamente append-only)
CREATE TABLE analyzer_attestations (
    id UUID PRIMARY KEY DEFAULT uuidv7(),
    job_id VARCHAR(64) NOT NULL REFERENCES jobs(job_id) ON DELETE RESTRICT,
    kind TEXT NOT NULL CHECK (kind IN ('SAST', 'DAST', 'LLM')),
    commit_sha CHAR(40) NOT NULL CHECK (commit_sha ~ '^[0-9a-f]{40}$'),
    source_digest_sha256 CHAR(64) NOT NULL CHECK (source_digest_sha256 ~ '^[0-9a-f]{64}$'),
    verdict TEXT NOT NULL CHECK (verdict IN ('PASS', 'FAIL', 'ERROR')),
    report_hash_sha256 CHAR(64) NOT NULL CHECK (report_hash_sha256 ~ '^[0-9a-f]{64}$'),
    issued_at TIMESTAMPTZ NOT NULL,
    signature BYTEA NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (job_id, kind)
);

-- SBOM CycloneDX immutabile: l'applicazione usa ON CONFLICT (sbom_hash_sha256) DO NOTHING
-- e include sempre commitSha nei metadati CycloneDX per garantire univocita' per commit (MC-CLU-SBOM-02).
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
    job_id VARCHAR(64) NOT NULL UNIQUE REFERENCES jobs(job_id) ON DELETE RESTRICT,
    canonical_repo_url TEXT NOT NULL CHECK (
        canonical_repo_url ~ '^https://github\.com/[A-Za-z0-9][A-Za-z0-9._-]*/[A-Za-z0-9][A-Za-z0-9._-]*$'
    ),
    owner VARCHAR(100) NOT NULL,
    repo VARCHAR(100) NOT NULL,
    commit_sha CHAR(40) NOT NULL CHECK (commit_sha ~ '^[0-9a-f]{40}$'),
    source_digest_sha256 CHAR(64) NOT NULL CHECK (source_digest_sha256 ~ '^[0-9a-f]{64}$'),
    vendored_code_detected BOOLEAN NOT NULL DEFAULT FALSE,
    overall_verdict TEXT NOT NULL CHECK (overall_verdict IN ('PASS', 'FAIL', 'ERROR')),
    issued_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL CHECK (expires_at > issued_at),
    revoked BOOLEAN NOT NULL DEFAULT FALSE,
    revoked_at TIMESTAMPTZ,
    revocation_reason TEXT,
    revoked_by UUID,
    tx_hash VARCHAR(66) CHECK (tx_hash IS NULL OR tx_hash ~ '^0x[0-9a-f]{64}$'),
    revocation_tx_hash VARCHAR(66) CHECK (revocation_tx_hash IS NULL OR revocation_tx_hash ~ '^0x[0-9a-f]{64}$'),
    zk_proof_payload BYTEA,
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    raw_json BYTEA NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CHECK (
        (revoked = FALSE AND revoked_at IS NULL AND revocation_reason IS NULL AND revocation_tx_hash IS NULL)
        OR (revoked = TRUE AND revoked_at IS NOT NULL)
    )
);

CREATE INDEX idx_certificates_commit_sha ON certificates (commit_sha);
CREATE INDEX idx_certificates_sbom_hash ON certificates (sbom_hash_sha256);
CREATE INDEX idx_certificates_expires_at ON certificates (expires_at);
CREATE INDEX idx_certificates_owner_repo ON certificates (owner, repo, issued_at DESC);

CREATE ROLE :"app_user" LOGIN PASSWORD :'app_pass';
GRANT CONNECT ON DATABASE eth_adam_certs TO :"app_user";
GRANT USAGE ON SCHEMA public TO :"app_user";

GRANT SELECT, INSERT, UPDATE ON TABLE jobs TO :"app_user";
GRANT SELECT, INSERT ON TABLE analyzer_attestations TO :"app_user";
GRANT SELECT, INSERT ON TABLE sboms TO :"app_user";
GRANT SELECT, INSERT ON TABLE certificates TO :"app_user";
GRANT UPDATE (
    tx_hash,
    revoked,
    revoked_at,
    revocation_reason,
    revocation_tx_hash,
    revoked_by
) ON TABLE certificates TO :"app_user";
EOSQL
