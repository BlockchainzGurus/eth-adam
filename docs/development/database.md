# Documentazione Database & Hardening PostgreSQL 19 — `eth-adam`

Specifica degli schemi relazionali ibridi (**colonne fisse + `BYTEA` + `JSONB`**), dei vincoli `CHECK`, degli indici, della configurazione TLS/SCRAM e dei ruoli *least-privilege* delle due istanze **PostgreSQL 19** (`postgres:19`) fisicamente separate (`identity-db` e `certificate-db`).

- Script di inizializzazione: [init-identity.sh](../../deploy/postgres/init-identity.sh), [init-cert.sh](../../deploy/postgres/init-cert.sh)
- Policy HBA e wrapper TLS: [pg_hba.conf](../../deploy/postgres/pg_hba.conf), [docker-entrypoint-tls.sh](../../deploy/postgres/docker-entrypoint-tls.sh)
- Helper validazione Go (`CWE-89` / SSRF / SHA): [validate.go](../../src/services/pkg/validate/validate.go)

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
| **Protezione SQLi (`CWE-89`)** | Query parametrizzate `pgx/v5` (`$1, $2`) + [validate.go](../../src/services/pkg/validate/validate.go) + `REVOKE ALL ON SCHEMA public FROM PUBLIC` | Query parametrizzate `pgx/v5` (`$1, $2`) + vincoli `CHECK` su SHA/state/URL + transazioni ACID |

### Scelta progettuale: Schema Ibrido Relazionale + `BYTEA` + `JSONB` (senza CAS esterno)

1. **Niente CAS esterno (IPFS/MinIO)**: riduce la complessità operativa (*Economy of Mechanism*), elimina componenti e superfici d'attacco extra e mantiene tutta la persistenza su PostgreSQL 19.
2. **Colonne relazionali indicizzate per i campi core**: query veloci e `CHECK` strict su `commit_sha`, `sbom_hash_sha256`, `cert_hash_sha256`, `source_digest_sha256`, `state`, `expires_at`, `revoked`, `owner`, `repo`.
3. **`raw_json BYTEA NOT NULL` immutabile per verifica on-chain (`AC-EXT-SBOM-01`, `MC-CLU-CERT-01`)**: i byte canonici esatti di CycloneDX SBOM e `CertificateDocument` (payload immutabile privo di campi dinamici o circolari) su cui `oracle` ha calcolato lo `SHA-256` ancorato su Besu vengono salvati in `BYTEA` senza ri-serializzazione (evitando differenze di ordine chiavi, whitespace o troncamento timestamp tra DB e `viem` lato browser, ed evitando conflitti con chiavi CycloneDX come `"$schema"`).
4. **`details` / `metadata JSONB` per evoluzione senza migrazioni**: dati semi-strutturati (`sastSummary`, `dastSummary`, `llmSummary`, `vendoredMatches`, `injectionDetected`, metadati audit) restano estendibili senza alterare le tabelle.

---

## 2. Entity-Relationship Diagram (Logico)

```mermaid
erDiagram
    USERS ||--o{ SESSIONS : "owns"
    USERS ||--o{ AUTH_AUDIT_LOG : "generates"
    JOBS ||--|{ ANALYZER_ATTESTATIONS : "collects"
    JOBS ||--o| CERTIFICATES : "anchors (1:0..1)"
    SBOMS ||--o{ CERTIFICATES : "referenced by sbom_hash_sha256"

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
        timestamptz expires_at
        timestamptz created_at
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
        char40 commit_sha
        char64 source_digest_sha256
        text verdict
        char64 report_hash_sha256
        timestamptz issued_at
        bytea signature
        timestamptz created_at
    }

    SBOMS {
        uuid id PK
        char64 sbom_hash_sha256 UK
        varchar16 format_cyclonedx
        char40 commit_sha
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
        bytea zk_proof_payload
        jsonb metadata
        bytea raw_json
        timestamptz created_at
    }
```

---

## 3. Istanza 1 — Identity DB (`eth_adam_identity`)

Definita in [init-identity.sh](../../deploy/postgres/init-identity.sh). Gli identificatori primari utilizzano `uuidv7()` nativo di PostgreSQL 18+/19.

### 3.1 Tabella `users`
- **`id`**: `UUID PRIMARY KEY DEFAULT uuidv7()`
- **`username`**: `VARCHAR(64) NOT NULL UNIQUE`, `CHECK (char_length(username) >= 3)` + indice univoco case-insensitive `idx_users_lower_username ON users (lower(username))`
- **`email`**: `VARCHAR(254) NOT NULL UNIQUE`, `CHECK (char_length(email) >= 5)` + indice univoco case-insensitive `idx_users_lower_email ON users (lower(email))` *(il servizio `auth` normalizza l'email in lowercase prima di `INSERT`/`SELECT`)*
- **`password_hash_argon2id`**: `TEXT NOT NULL`, `CHECK (char_length(password_hash_argon2id) >= 32)`
- **`role`**: `TEXT NOT NULL`, `CHECK (role IN ('DEVELOPER', 'REQUESTER'))`
- **`active`**: `BOOLEAN NOT NULL DEFAULT TRUE`
- **`created_at`**: `TIMESTAMPTZ NOT NULL DEFAULT NOW()`

### 3.2 Tabella `sessions`
- **`id`**: `UUID PRIMARY KEY DEFAULT uuidv7()`
- **`token_hash`**: `CHAR(64) NOT NULL UNIQUE`, `CHECK (token_hash ~ '^[0-9a-f]{64}$')` (SHA-256 del token opaco)
- **`user_id`**: `UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE`
- **`role`**: `TEXT NOT NULL`, `CHECK (role IN ('DEVELOPER', 'REQUESTER'))`
- **`expires_at`**: `TIMESTAMPTZ NOT NULL`, `CHECK (expires_at > created_at)`
- **`created_at`**: `TIMESTAMPTZ NOT NULL DEFAULT NOW()`
- **Indici**: `idx_sessions_user_id (user_id)`, `idx_sessions_expires_at (expires_at)`
- **Verifica stato utente e scadenza**: poiché `role` è denormalizzato su `sessions`, `POST /v1/auth/verify-session` esegue obbligatoriamente `JOIN users ON users.id = sessions.user_id` filtrando `WHERE sessions.expires_at > NOW() AND users.active = TRUE`. Le sessioni scadute vengono ripulite (`DELETE FROM sessions WHERE expires_at <= NOW()`) al login/logout.

### 3.3 Tabella `auth_audit_log` *(Append-Only — `AC-INT-LOGIN-01`)*
- **`id`**: `BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY`
- **`user_id`**: `UUID REFERENCES users(id) ON DELETE SET NULL` *(nullable sui login falliti per utente sconosciuto)*
- **`event_type`**: `VARCHAR(64) NOT NULL`, `CHECK (char_length(event_type) >= 2)` (es. `REGISTER_OK`, `LOGIN_OK`, `LOGIN_FAIL`, `LOGOUT`)
- **`ip_hash`**: `CHAR(64) NOT NULL`, `CHECK (ip_hash ~ '^[0-9a-f]{64}$')` (HMAC-SHA256 / SHA-256 salato dell'IP client con `AUDIT_IP_SALT`)
- **`success`**: `BOOLEAN NOT NULL`
- **`metadata`**: `JSONB NOT NULL DEFAULT '{}'::jsonb`
- **`created_at`**: `TIMESTAMPTZ NOT NULL DEFAULT NOW()`
- **Indici**: `idx_auth_audit_log_created_at (created_at DESC)`, `idx_auth_audit_log_user_created (user_id, created_at DESC)`, `idx_auth_audit_log_ip_created (ip_hash, created_at DESC)`

### 3.4 Ruolo Applicativo (`IDENTITY_DB_APP_USER`, default `auth_app`)
Dopo `REVOKE ALL ON SCHEMA public FROM PUBLIC`, il ruolo applicativo possiede esclusivamente:
- `users`: `SELECT, INSERT, UPDATE` *(nessun `DELETE`)*
- `sessions`: `SELECT, INSERT, DELETE`
- `auth_audit_log`: **`SELECT, INSERT`** *(strettamente append-only: nessun `UPDATE`, `DELETE` o `TRUNCATE`)*
- Sequenze (`auth_audit_log.id`): `USAGE, SELECT`

---

## 4. Istanza 2 — Certificate & SBOM DB (`eth_adam_certs`)

Definita in [init-cert.sh](../../deploy/postgres/init-cert.sh).

### 4.1 Tabella `jobs`
- **`id`**: `UUID PRIMARY KEY DEFAULT uuidv7()`
- **`job_id`**: `VARCHAR(64) NOT NULL UNIQUE`, `CHECK (job_id ~ '^[A-Za-z0-9_-]{8,64}$')`
- **`user_id`**: `UUID NOT NULL` *(riferimento logico a `users.id` del `DEVELOPER` su `identity-db`, nessuna FK cross-istanza)*
- **`canonical_repo_url`**: `TEXT NOT NULL`, `CHECK (canonical_repo_url ~ '^https://github\.com/[A-Za-z0-9][A-Za-z0-9._-]*/[A-Za-z0-9][A-Za-z0-9._-]*$')`
- **`owner`**: `VARCHAR(100) NOT NULL`
- **`repo`**: `VARCHAR(100) NOT NULL`
- **`commit_sha`**: `CHAR(40) NOT NULL`, `CHECK (commit_sha ~ '^[0-9a-f]{40}$')`
- **`commit_message`**: `TEXT NOT NULL DEFAULT ''`
- **`committed_at`**: `TIMESTAMPTZ`
- **`source_digest_sha256`**: `CHAR(64)`, `CHECK (source_digest_sha256 IS NULL OR source_digest_sha256 ~ '^[0-9a-f]{64}$')`
- **`state`**: `TEXT NOT NULL`, `CHECK (state IN ('SUBMITTED', 'AWAITING_CONFIRMATION', 'FETCHING', 'ANALYZING', 'AGGREGATING', 'PROVING', 'MONITOR_CHECK', 'CERTIFIED', 'REJECTED', 'EXPIRED', 'REVOKED'))`
- **`confirmation_expires_at`**: `TIMESTAMPTZ` *(scadenza di `AWAITING_CONFIRMATION` oltre `CONFIRMATION_TTL`)*
- **`expires_at`**: `TIMESTAMPTZ` *(popolato a certificazione emessa)*
- **`rejection_reason`**: `TEXT`
- **`details`**: `JSONB NOT NULL DEFAULT '{}'::jsonb` *(riepilogo finding SAST/DAST/LLM, `vendoredMatches`, `injectionDetected`, `dastEntrypoint`)*
- **`created_at`**: `TIMESTAMPTZ NOT NULL DEFAULT NOW()`
- **`updated_at`**: `TIMESTAMPTZ NOT NULL DEFAULT NOW()` *(aggiornato automaticamente da trigger `trg_jobs_set_updated_at` ad ogni `UPDATE`)*
- **Indici**: `idx_jobs_user_created_id (user_id, created_at DESC, id DESC)`, `idx_jobs_user_state_created (user_id, state, created_at DESC, id DESC)`, `idx_jobs_commit_sha (commit_sha)`, `idx_jobs_state (state)`

### 4.2 Tabella `analyzer_attestations` *(Append-Only — Tracciabilità Firme Ed25519)*
- **`id`**: `UUID PRIMARY KEY DEFAULT uuidv7()`
- **`job_id`**: `VARCHAR(64) NOT NULL REFERENCES jobs(job_id) ON DELETE RESTRICT`
- **`kind`**: `TEXT NOT NULL`, `CHECK (kind IN ('SAST', 'DAST', 'LLM'))`
- **`commit_sha`**: `CHAR(40) NOT NULL`, `CHECK (commit_sha ~ '^[0-9a-f]{40}$')`
- **`source_digest_sha256`**: `CHAR(64) NOT NULL`, `CHECK (source_digest_sha256 ~ '^[0-9a-f]{64}$')`
- **`verdict`**: `TEXT NOT NULL`, `CHECK (verdict IN ('PASS', 'FAIL', 'ERROR'))`
- **`report_hash_sha256`**: `CHAR(64) NOT NULL`, `CHECK (report_hash_sha256 ~ '^[0-9a-f]{64}$')`
- **`issued_at`**: `TIMESTAMPTZ NOT NULL`
- **`signature`**: `BYTEA NOT NULL`
- **`created_at`**: `TIMESTAMPTZ NOT NULL DEFAULT NOW()`
- **Vincolo**: `UNIQUE (job_id, kind)`

### 4.3 Tabella `sboms` *(Immutabile — Digest + `BYTEA` canonico)*
- **`id`**: `UUID PRIMARY KEY DEFAULT uuidv7()`
- **`sbom_hash_sha256`**: `CHAR(64) NOT NULL UNIQUE`, `CHECK (sbom_hash_sha256 ~ '^[0-9a-f]{64}$')`
- **`format_cyclonedx`**: `VARCHAR(16) NOT NULL DEFAULT '1.6'`
- **`commit_sha`**: `CHAR(40) NOT NULL`, `CHECK (commit_sha ~ '^[0-9a-f]{40}$')`
- **`vendored_code_detected`**: `BOOLEAN NOT NULL DEFAULT FALSE` (`AC-INT-SBOM-01`, flag informativo non bloccante se SAST/DAST/LLM danno `PASS`)
- **`metadata`**: `JSONB NOT NULL DEFAULT '{}'::jsonb` *(es. `vendoredMatches`, riepilogo componenti)*
- **`raw_json`**: `BYTEA NOT NULL` *(byte canonici CycloneDX JSON esatti di cui `viem` verifica lo `SHA-256`; il payload include sempre `commitSha` per `MC-CLU-SBOM-02` e usa `INSERT ... ON CONFLICT (sbom_hash_sha256) DO NOTHING`)*
- **`created_at`**: `TIMESTAMPTZ NOT NULL DEFAULT NOW()`
- **Indice**: `idx_sboms_commit_sha (commit_sha)`

### 4.4 Tabella `certificates` *(Ancorato a Besu — Digest + `BYTEA` canonico immutabile)*
- **`id`**: `UUID PRIMARY KEY DEFAULT uuidv7()`
- **`cert_hash_sha256`**: `CHAR(64) NOT NULL UNIQUE`, `CHECK (cert_hash_sha256 ~ '^[0-9a-f]{64}$')`
- **`sbom_hash_sha256`**: `CHAR(64) NOT NULL REFERENCES sboms(sbom_hash_sha256) ON DELETE RESTRICT`
- **`job_id`**: `VARCHAR(64) NOT NULL UNIQUE REFERENCES jobs(job_id) ON DELETE RESTRICT` *(cardinalità `1 -> 0..1` tra `jobs` e `certificates`)*
- **`canonical_repo_url`**: `TEXT NOT NULL`, `CHECK (canonical_repo_url ~ '^https://github\.com/[A-Za-z0-9][A-Za-z0-9._-]*/[A-Za-z0-9][A-Za-z0-9._-]*$')`
- **`owner`**: `VARCHAR(100) NOT NULL`
- **`repo`**: `VARCHAR(100) NOT NULL`
- **`commit_sha`**: `CHAR(40) NOT NULL`, `CHECK (commit_sha ~ '^[0-9a-f]{40}$')`
- **`source_digest_sha256`**: `CHAR(64) NOT NULL`, `CHECK (source_digest_sha256 ~ '^[0-9a-f]{64}$')`
- **`vendored_code_detected`**: `BOOLEAN NOT NULL DEFAULT FALSE`
- **`overall_verdict`**: `TEXT NOT NULL`, `CHECK (overall_verdict IN ('PASS', 'FAIL', 'ERROR'))`
- **`issued_at`**: `TIMESTAMPTZ NOT NULL`
- **`expires_at`**: `TIMESTAMPTZ NOT NULL`, `CHECK (expires_at > issued_at)`
- **`revoked`**: `BOOLEAN NOT NULL DEFAULT FALSE`
- **`revoked_at`**: `TIMESTAMPTZ`
- **`revocation_reason`**: `TEXT`
- **`revoked_by`**: `UUID`
- **`tx_hash`**: `VARCHAR(66)`, `CHECK (tx_hash IS NULL OR tx_hash ~ '^0x[0-9a-f]{64}$')` *(transazione di registrazione su Besu)*
- **`revocation_tx_hash`**: `VARCHAR(66)`, `CHECK (revocation_tx_hash IS NULL OR revocation_tx_hash ~ '^0x[0-9a-f]{64}$')` *(transazione separata di revoca su Besu)*
- **`zk_proof_payload`**: `BYTEA`
- **`metadata`**: `JSONB NOT NULL DEFAULT '{}'::jsonb` *(solo riepiloghi sanitizzati senza snippet di codice)*
- **`raw_json`**: `BYTEA NOT NULL` *(byte canonici del `CertificateDocument` immutabile di cui `viem` verifica lo `SHA-256`; NON contiene `certHashSha256`, `revoked` o `zkProofPayload`)*
- **`created_at`**: `TIMESTAMPTZ NOT NULL DEFAULT NOW()`
- **Vincolo consistenza revoca**: `CHECK ((revoked = FALSE AND revoked_at IS NULL AND revocation_reason IS NULL AND revocation_tx_hash IS NULL) OR (revoked = TRUE AND revoked_at IS NOT NULL))`
- **Indici**: `idx_certificates_commit_sha (commit_sha)`, `idx_certificates_sbom_hash (sbom_hash_sha256)`, `idx_certificates_expires_at (expires_at)`, `idx_certificates_owner_repo (owner, repo, issued_at DESC)`

### 4.5 Ruolo Applicativo (`CERT_DB_APP_USER`, default `oracle_app`)
Dopo `REVOKE ALL ON SCHEMA public FROM PUBLIC`, il ruolo applicativo dispone esclusivamente di:
- `jobs`: `SELECT, INSERT, UPDATE` *(nessun `DELETE`)*
- `analyzer_attestations`: **`SELECT, INSERT`** *(append-only)*
- `sboms`: **`SELECT, INSERT`** *(immutabile: nessun `UPDATE` né `DELETE`)*
- `certificates`: `SELECT, INSERT` + **`UPDATE` limitato alle sole colonne `(tx_hash, revoked, revoked_at, revocation_reason, revocation_tx_hash, revoked_by)`** *(impedisce a `oracle_app` qualsiasi modifica su `raw_json`, `cert_hash_sha256`, `sbom_hash_sha256` o `source_digest_sha256`; nessun `DELETE`)*

---

## 5. Convenzioni `JSONB`, Visibilità & Migrazioni

1. **Struttura `JSONB` (sanitizzata lato `REQUESTER`)**:
   - `jobs.details` (visibile solo al `DEVELOPER` proprietario): `{ "dastEntrypoint": "...", "injectionDetected": false, "vendoredMatches": [...], "analyzers": { "SAST": {...}, "DAST": {...}, "LLM": {...} } }`.
   - `certificates.metadata` (sanitizzato, privo di snippet sorgente): `{ "schemaVersion": "1.0.0", "vendoredMatchesCount": 0, "analyzers": [...] }`.
2. **Visibilità certificati e SBOM**: qualunque utente autenticato (`DEVELOPER` o `REQUESTER`) può leggere certificati e SBOM (anche per repository privati) perché `raw_json` e `metadata` non contengono mai codice sorgente, snippet o credenziali.
3. **Evoluzione schema**: `init-identity.sh` e `init-cert.sh` inizializzano il database a volume vuoto; eventuali evoluzioni post-bootstrap vanno applicate tramite migrazioni SQL idempotenti e versionate (es. `golang-migrate` / `goose` eseguite con utente amministrativo, mai con `auth_app`/`oracle_app`).

---

## 6. Dati Esplicitamente Esclusi dalla Persistenza

Per *Least Privilege* e minimizzazione della superficie di attacco, **non devono mai essere salvati su nessuna delle due istanze PostgreSQL**:
1. **GitHub Personal Access Token (`githubToken` / PAT)**: trattenuto esclusivamente in RAM durante `resolve` / `clone` e azzerato subito dopo.
2. **Password in chiaro** o cookie di sessione grezzi (solo hash Argon2id in `users` e SHA-256 `token_hash` in `sessions`).
3. **Codice sorgente clonato, `.git` o snippet di codice nei certificati/SBOM**: elaborati in snapshot effimeri read-only e rimossi al termine del job (`source_digest_sha256` ne traccia l'impronta).
