# Documentazione Database & Hardening PostgreSQL 19 — `eth-adam`

Specifica degli schemi relazionali ibridi (**colonne fisse + `BYTEA` + `JSONB`**), dei vincoli `CHECK`, degli indici, della configurazione TLS/SCRAM e dei ruoli *least-privilege* (anche a livello di colonna) delle due istanze **PostgreSQL 19** (`postgres:19`) fisicamente separate (`identity-db` e `certificate-db`).

- Script di inizializzazione: [init-identity.sh](../../../deploy/postgres/init-identity.sh), [init-cert.sh](../../../deploy/postgres/init-cert.sh)
- Policy HBA e wrapper TLS: [pg_hba.conf](../../../deploy/postgres/pg_hba.conf), [docker-entrypoint-tls.sh](../../../deploy/postgres/docker-entrypoint-tls.sh)
- Helper validazione Go (`CWE-89` / SSRF / SHA): [validate.go](../../../src/services/pkg/validate/validate.go)

---

## 1. Segregazione Fisica, Hardening & Architettura Ibrida

Le due istanze non condividono rete Docker, volumi, chiavi TLS né credenziali:

| Parametro | `identity-db` (`eth_adam_identity`) | `certificate-db` (`eth_adam_certs`) |
| :--- | :--- | :--- |
| **Rete Docker isolata** | `auth-net` (`internal: true`) | `cert-net` (`internal: true`) |
| **Microservizi ammessi** | Solo `auth` | Solo `oracle` (`verifier` e `gateway` leggono/scrivono tramite `oracle`) |
| **Trasporto (`pg_hba.conf` + flags)** | `ssl=on`, `ssl_min_protocol_version=TLSv1.3`, `hostnossl ... reject`, client `sslmode=verify-full` | `ssl=on`, `ssl_min_protocol_version=TLSv1.3`, `hostnossl ... reject`, client `sslmode=verify-full` |
| **Autenticazione** | `password_encryption=scram-sha-256` + `hostssl ... scram-sha-256` | `password_encryption=scram-sha-256` + `hostssl ... scram-sha-256` |
| **Storage & Integrità dischi** | `--data-checksums`, volume montato su `/var/lib/postgresql` (layout PG 18+/19) | `--data-checksums`, volume montato su `/var/lib/postgresql` (layout PG 18+/19) |
| **Protezione SQLi (`CWE-89`)** | Query parametrizzate `pgx/v5` (`$1, $2`) + [validate.go](../../../src/services/pkg/validate/validate.go) + `REVOKE ALL ON SCHEMA public FROM PUBLIC` | Query parametrizzate `pgx/v5` (`$1, $2`) + vincoli `CHECK` su SHA/state/URL + transazioni ACID |

---

## 2. Entity-Relationship Diagram (Logico)

```mermaid
erDiagram
    USERS ||--o{ SESSIONS : "owns"
    USERS ||--o{ WEBAUTHN_CREDENTIALS : "registers passkeys"
    USERS ||--o{ AUTH_AUDIT_LOG : "generates"
    JOBS ||--|{ ANALYZER_ATTESTATIONS : "collects"
    JOBS ||--o| CERTIFICATES : "anchors (1:0..1)"
    SBOMS ||--o{ CERTIFICATES : "referenced by sbom_hash_sha256"
    CERTIFICATES ||--o{ DEVELOPER_NOTIFICATIONS : "triggers re-verification"

    USERS {
        uuid id PK
        varchar64 username UK
        varchar254 email UK
        text password_hash_argon2id
        text role
        boolean active
        timestamptz created_at
    }

    SESSIONS {
        uuid id PK
        char64 token_hash UK
        uuid user_id FK
        text role
        text aal
        timestamptz expires_at
        timestamptz created_at
    }

    WEBAUTHN_CREDENTIALS {
        uuid id PK
        uuid user_id FK
        bytea credential_id UK
        bytea public_key
        varchar64 attestation_type
        bytea aaguid
        bigint sign_count
        text_array transports
        boolean backup_eligible
        boolean backup_state
        varchar100 label
        timestamptz created_at
        timestamptz last_used_at
    }

    AUTH_AUDIT_LOG {
        bigint id PK
        uuid user_id FK
        varchar64 event_type
        char64 ip_hash
        boolean success
        jsonb metadata
        timestamptz created_at
    }

    JOBS {
        uuid id PK
        varchar64 job_id UK
        uuid user_id
        text canonical_repo_url
        varchar100 owner
        varchar100 repo
        char40 commit_sha
        text commit_message
        timestamptz committed_at
        char64 source_digest_sha256
        text state
        timestamptz confirmation_expires_at
        timestamptz expires_at
        text rejection_reason
        jsonb details
        timestamptz created_at
        timestamptz updated_at
    }

    ANALYZER_ATTESTATIONS {
        uuid id PK
        varchar64 job_id FK
        text kind
        varchar128 engine_version
        char64 ruleset_hash
        char40 commit_sha
        char64 source_digest_sha256
        text verdict
        char64 report_hash_sha256
        timestamptz issued_at
        bytea signature
        timestamptz created_at
    }

    ANALYZER_VERSIONS {
        text analyzer_kind PK
        varchar128 engine_version
        char64 ruleset_hash
        timestamptz updated_at
    }

    SBOMS {
        uuid id PK
        char64 sbom_hash_sha256 UK
        varchar16 format_cyclonedx
        char40 commit_sha
        text sbom_verdict
        boolean vendored_code_detected
        jsonb metadata
        bytea raw_json
        timestamptz created_at
    }

    CERTIFICATES {
        uuid id PK
        char64 cert_hash_sha256 UK
        char64 sbom_hash_sha256 FK
        varchar64 job_id UK
        text canonical_repo_url
        varchar100 owner
        varchar100 repo
        char40 commit_sha
        char64 source_digest_sha256
        boolean vendored_code_detected
        text overall_verdict
        timestamptz issued_at
        timestamptz expires_at
        boolean revoked
        timestamptz revoked_at
        text revocation_reason
        uuid revoked_by
        varchar66 tx_hash
        varchar66 revocation_tx_hash
        boolean needs_reverification
        text reverification_reason
        bytea zk_proof_payload
        jsonb metadata
        bytea raw_json
        timestamptz created_at
    }

    DEVELOPER_NOTIFICATIONS {
        uuid id PK
        uuid user_id
        char64 cert_hash_sha256 FK
        varchar100 owner
        varchar100 repo
        char40 commit_sha
        text reason
        boolean read
        timestamptz created_at
        timestamptz read_at
    }
```

---

## 3. Istanza 1 — Identity DB (`eth_adam_identity`)

Definita in [init-identity.sh](../../../deploy/postgres/init-identity.sh). Gli identificatori primari utilizzano `uuidv7()` nativo di PostgreSQL 18+/19.

### 3.1 Tabella `users`
- `id`: `UUID PRIMARY KEY DEFAULT uuidv7()`
- `username`: `VARCHAR(64) NOT NULL UNIQUE`, `CHECK (char_length(username) >= 3)` + indice univoco case-insensitive `idx_users_lower_username`
- `email`: `VARCHAR(254) NOT NULL UNIQUE`, `CHECK (char_length(email) >= 5)` + indice univoco case-insensitive `idx_users_lower_email`
- `password_hash_argon2id`: `TEXT NOT NULL`, `CHECK (char_length(password_hash_argon2id) >= 32)`
- `role`: `TEXT NOT NULL`, `CHECK (role IN ('DEVELOPER', 'REQUESTER'))`
- `active`: `BOOLEAN NOT NULL DEFAULT TRUE`
- `created_at`: `TIMESTAMPTZ NOT NULL DEFAULT NOW()`

### 3.2 Tabella `sessions`
- `id`: `UUID PRIMARY KEY DEFAULT uuidv7()`
- `token_hash`: `CHAR(64) NOT NULL UNIQUE`, `CHECK (token_hash ~ '^[0-9a-f]{64}$')`
- `user_id`: `UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE`
- `role`: `TEXT NOT NULL`, `CHECK (role IN ('DEVELOPER', 'REQUESTER'))`
- **`aal`**: `TEXT NOT NULL DEFAULT 'AAL1'`, `CHECK (aal IN ('AAL1', 'AAL2'))` *(distingue sessioni password `AAL1` da sessioni hardware-backed WebAuthn `AAL2` per enforcement step-up su `/revoke`)*
- `expires_at`: `TIMESTAMPTZ NOT NULL`, `CHECK (expires_at > created_at)`
- `created_at`: `TIMESTAMPTZ NOT NULL DEFAULT NOW()`
- Indici: `idx_sessions_user_id (user_id)`, `idx_sessions_expires_at (expires_at)`

### 3.3 Tabella `webauthn_credentials` *(AAL2 — TPM / Secure Enclave Passkey)*
- `id`: `UUID PRIMARY KEY DEFAULT uuidv7()`
- `user_id`: `UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE`
- `credential_id`: `BYTEA NOT NULL UNIQUE`
- `public_key`: `BYTEA NOT NULL`
- `attestation_type`: `VARCHAR(64) NOT NULL DEFAULT 'none'`
- `aaguid`: `BYTEA`
- `sign_count`: `BIGINT NOT NULL DEFAULT 0`, `CHECK (sign_count >= 0)`
- `transports`: `TEXT[] NOT NULL DEFAULT '{}'`
- `backup_eligible`: `BOOLEAN NOT NULL DEFAULT FALSE`
- `backup_state`: `BOOLEAN NOT NULL DEFAULT FALSE`
- `label`: `VARCHAR(100) NOT NULL DEFAULT 'Passkey'`
- `created_at`: `TIMESTAMPTZ NOT NULL DEFAULT NOW()`
- `last_used_at`: `TIMESTAMPTZ`
- Indice: `idx_webauthn_credentials_user_id (user_id)`

### 3.4 Tabella `auth_audit_log` *(Append-Only — `AC-INT-LOGIN-01`)*
- `id`: `BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY`
- `user_id`: `UUID REFERENCES users(id) ON DELETE SET NULL`
- `event_type`: `VARCHAR(64) NOT NULL`, `CHECK (char_length(event_type) >= 2)`
- `ip_hash`: `CHAR(64) NOT NULL`, `CHECK (ip_hash ~ '^[0-9a-f]{64}$')`
- `success`: `BOOLEAN NOT NULL`
- `metadata`: `JSONB NOT NULL DEFAULT '{}'::jsonb`
- `created_at`: `TIMESTAMPTZ NOT NULL DEFAULT NOW()`
- Indici: `idx_auth_audit_log_created_at`, `idx_auth_audit_log_user_created`, `idx_auth_audit_log_ip_created`

### 3.5 Ruolo Applicativo (`IDENTITY_DB_APP_USER`, default `auth_app`)
Dopo `REVOKE ALL ON SCHEMA public FROM PUBLIC`:
- `users`: `SELECT, INSERT, UPDATE`
- `sessions`: `SELECT, INSERT, UPDATE (aal), DELETE` *(aggiornamento in-place consentito esclusivamente sulla colonna `aal` per step-up WebAuthn, oppure rotazione sessione)*
- `webauthn_credentials`: `SELECT, INSERT, UPDATE, DELETE`
- `auth_audit_log`: **`SELECT, INSERT`** *(strettamente append-only)*
- Sequenze: `USAGE, SELECT`

---

## 4. Istanza 2 — Certificate & SBOM DB (`eth_adam_certs`)

Definita in [init-cert.sh](../../../deploy/postgres/init-cert.sh).

### 4.1 Tabella `jobs`
Invariata rispetto al contratto base: `id`, `job_id`, `user_id`, `canonical_repo_url`, `owner`, `repo`, `commit_sha`, `commit_message`, `committed_at`, `source_digest_sha256`, `state` (11 stati PRISM), `confirmation_expires_at`, `expires_at` (`issued_at + 90 days`), `rejection_reason`, `details JSONB`, `created_at`, `updated_at` (trigger `trg_jobs_set_updated_at`).

### 4.2 Tabella `analyzer_attestations` *(Append-Only — Firme Ed25519)*
- `id`, `job_id` FK, `kind` (`SAST`|`DAST`|`LLM`)
- **`engine_version`**: `VARCHAR(128) NOT NULL`, `CHECK (char_length(engine_version) >= 1)`
- **`ruleset_hash`**: `CHAR(64) NOT NULL`, `CHECK (ruleset_hash ~ '^[0-9a-f]{64}$')`
- `commit_sha`, `source_digest_sha256`, `verdict`, `report_hash_sha256`, `issued_at`, `signature BYTEA`, `created_at`, `UNIQUE (job_id, kind)`
- `engine_version` e `ruleset_hash` sono obbligatori per riverificare in modo deterministico la firma Ed25519 di `canonicalAttestationPayload` ([attestation.go](../../../src/services/pkg/crypto/attestation.go)) e per individuare i certificati emessi con versioni/regole superate.

### 4.3 Tabella `analyzer_versions` *(Notifiche aggiornamento analizzatori i\*)*
- `analyzer_kind`: `TEXT PRIMARY KEY`, `CHECK (analyzer_kind IN ('SBOM', 'SAST', 'DAST', 'LLM'))`
- `engine_version`: `VARCHAR(128) NOT NULL`, `CHECK (char_length(engine_version) >= 1)`
- `ruleset_hash`: `CHAR(64) NOT NULL`, `CHECK (ruleset_hash ~ '^[0-9a-f]{64}$')`
- `updated_at`: `TIMESTAMPTZ NOT NULL DEFAULT NOW()`

### 4.4 Tabella `sboms` *(Immutabile — Digest + `BYTEA` canonico + esito lockfile/CVE)*
- `id`, `sbom_hash_sha256` UK, `format_cyclonedx` (`1.6`), `commit_sha`
- **`sbom_verdict`**: `TEXT NOT NULL DEFAULT 'PASS'`, `CHECK (sbom_verdict IN ('PASS', 'FAIL', 'ERROR'))` *(esito combinato pre-flight lockfile `MC-CLU-SBOM-01` + scansione Trivy CVE offline)*
- `vendored_code_detected`: `BOOLEAN NOT NULL DEFAULT FALSE` (`AC-INT-SBOM-01`)
- `metadata`: `JSONB NOT NULL DEFAULT '{}'::jsonb` *(es. `vendoredMatches`, `unpinnedDependencies`, `cveFindings`, `engineVersion`, `rulesetHash`)*
- `raw_json`: `BYTEA NOT NULL` *(byte canonici CycloneDX JSON; `INSERT ... ON CONFLICT (sbom_hash_sha256) DO NOTHING`)*
- `created_at`: `TIMESTAMPTZ NOT NULL DEFAULT NOW()`

### 4.5 Tabella `certificates` *(Ancorato a Besu — Digest + `BYTEA` canonico immutabile)*
- Colonne immutabili (`raw_json`, `cert_hash_sha256`, `sbom_hash_sha256`, `source_digest_sha256`, `issued_at`, `expires_at` con durata massima 90 giorni, ecc.).
- Colonne mutabili consentite via `GRANT UPDATE` column-level:
  - `tx_hash`, `revoked`, `revoked_at`, `revocation_reason`, `revocation_tx_hash`, `revoked_by`
  - **`needs_reverification`**: `BOOLEAN NOT NULL DEFAULT FALSE`
  - **`reverification_reason`**: `TEXT`
- Indice parziale aggiuntivo: `idx_certificates_needs_reverification ON certificates (needs_reverification) WHERE needs_reverification = TRUE`.

### 4.6 Tabella `developer_notifications` *(Notifiche in-app ri-verifica)*
- `id`: `UUID PRIMARY KEY DEFAULT uuidv7()`
- `user_id`: `UUID NOT NULL`
- `cert_hash_sha256`: `CHAR(64) NOT NULL REFERENCES certificates(cert_hash_sha256) ON DELETE RESTRICT`
- `owner`: `VARCHAR(100) NOT NULL`
- `repo`: `VARCHAR(100) NOT NULL`
- `commit_sha`: `CHAR(40) NOT NULL`, `CHECK (commit_sha ~ '^[0-9a-f]{40}$')`
- `reason`: `TEXT NOT NULL`, `CHECK (char_length(reason) >= 3)`
- `read`: `BOOLEAN NOT NULL DEFAULT FALSE`
- `created_at`: `TIMESTAMPTZ NOT NULL DEFAULT NOW()`
- `read_at`: `TIMESTAMPTZ`
- Vincolo: `CHECK ((read = FALSE AND read_at IS NULL) OR (read = TRUE AND read_at IS NOT NULL))`
- Indici: `idx_dev_notifications_user_created (user_id, read, created_at DESC)`, `idx_dev_notifications_cert_hash (cert_hash_sha256)`

### 4.7 Ruolo Applicativo (`CERT_DB_APP_USER`, default `oracle_app`)
Dopo `REVOKE ALL ON SCHEMA public FROM PUBLIC`:
- `jobs`: `SELECT, INSERT, UPDATE`
- `analyzer_attestations`: **`SELECT, INSERT`** *(append-only)*
- `analyzer_versions`: `SELECT, INSERT, UPDATE`
- `sboms`: **`SELECT, INSERT`** *(immutabile)*
- `certificates`: `SELECT, INSERT` + **`UPDATE` limitato esclusivamente a `(tx_hash, revoked, revoked_at, revocation_reason, revocation_tx_hash, revoked_by, needs_reverification, reverification_reason)`**
- `developer_notifications`: `SELECT, INSERT, UPDATE`

---

## 5. Dati Esplicitamente Esclusi dalla Persistenza

1. **GitHub Personal Access Token (`githubToken` / PAT)**: solo in RAM durante `resolve`/`clone`.
2. **Password in chiaro** o cookie di sessione grezzi (solo hash Argon2id in `users` e SHA-256 `token_hash` in `sessions`).
3. **Dati biometrici grezzi**: gestiti esclusivamente dal TPM / Secure Enclave client-side via WebAuthn (il server salva solo la chiave pubblica e il `credential_id`).
4. **Codice sorgente clonato, `.git` o snippet di codice nei certificati/SBOM**.
