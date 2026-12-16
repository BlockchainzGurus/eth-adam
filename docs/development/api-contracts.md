# Contratti delle API Pubbliche, Interne (mTLS) & RPC Blockchain — `eth-adam`

Documento contrattuale di riferimento per lo sviluppo in parallelo dei microservizi Go, del prover Python/Node, degli smart contract Solidity e del frontend Svelte 5.

- Specifica formale delle API pubbliche: [openapi.yaml](./openapi.yaml)
- Schemi database PostgreSQL 19: [database.md](./database.md)
- Architettura, UML e threat traceability: [architecture.md](./architecture.md)

---

## 1. Convenzioni Trasversali di Sicurezza & Trasporto

### 1.1 Canale Esterno (`Browser -> Caddy -> Gateway`)
- **Trasporto & Proxy**: Caddy ([Caddyfile](../../deploy/proxy/Caddyfile)) termina HTTPS su `:443`, applica `HSTS`, `CSP` stretta, `X-Frame-Options: DENY` e instrada `/api/*` verso `gateway:8080`, `/rpc` verso `besu-node-1:8545`, tutto il resto verso `web:3000`.
- **Sessioni (`AC-INT-LOGIN-01`)**: cookie firmato `__Host-session` con attributi `Path=/; HttpOnly; Secure; SameSite=Strict`. Nessun JWT in `localStorage` o `sessionStorage`.
- **Protezione CSRF / Fetch Metadata**: tutte le richieste mutanti (`POST`, `PUT`, `PATCH`, `DELETE`) su `/api/v1/*` (eccetto `/api/v1/auth/login` e `/api/v1/auth/register`) devono verificare l'header `Sec-Fetch-Site` (`same-origin` oppure `none` solo per test CLI non-browser) oltre alla validità della sessione.
- **Gestione PAT GitHub**: il token `githubToken` opzionale viaggia **solo via HTTPS/mTLS in RAM**, non viene mai salvato su PostgreSQL né stampato nei log (`access log` o `internal-error`), e viene azzerato prima del dispatch ai worker di analisi.
- **Error Masking (`AC-EXT-LOGIN-02`)**: tutte le risposte di errore JSON usano esclusivamente [errors.go](../../src/services/pkg/errors/errors.go):
  ```json
  {
    "error": "Messaggio generico sicuro per l'utente",
    "code": "MACHINE_ERROR_CODE"
  }
  ```

### 1.2 Canale Interno (`mTLS` su reti `internal: true`)
- **TLS 1.3 Mutuo Obbligatorio**: tutti i servizi Go interni espongono `:8443` tramite [mtls.go](../../src/services/pkg/mtls/mtls.go) con `MinVersion: tls.VersionTLS13` e `ClientAuth: tls.RequireAndVerifyClientCert` contro `ca.crt` generata da [setup.sh](../../deploy/scripts/setup.sh).
- **Verifica identità chiamante (Least Privilege)**: ogni servizio verifica che il `CommonName` (CN) del certificato client rientri tra i soli chiamanti autorizzati in matrice.
- **Correlazione**: `gateway` genera o propaga `X-Request-ID` (UUIDv4) verso tutti i microservizi.
- **Sanitizzazione Input & Anti-SQLi (`CWE-89`)**: ogni body JSON viene decodificato con `http.MaxBytesReader`, validato tramite [validate.go](../../src/services/pkg/validate/validate.go) rifiutando byte nulli `\x00` e caratteri di controllo non ammessi, e salvato esclusivamente tramite query SQL parametrizzate (`pgx/v5`).

### 1.3 Tabella Codici Errore Standard

| HTTP Status | `code` | Significato e comportamento |
| :--- | :--- | :--- |
| `400` | `BAD_REQUEST` / `INVALID_JSON` | Payload malformato, superato `MaxBytesReader` o campo mancante. |
| `400` | `INVALID_REPO_URL` | URL non conforme a `https://github.com/<owner>/<repo>` o blocco SSRF. |
| `400` | `INVALID_COMMIT_SHA` | `commitSha` non esattamente 40 caratteri esadecimali lowercase. |
| `400` | `UNSAFE_INPUT` | Rilevati byte nulli (`\x00`) o caratteri di controllo non ammessi. |
| `401` | `UNAUTHORIZED` | Credenziali errate o cookie `__Host-session` assente/scaduto. |
| `403` | `FORBIDDEN` | Ruolo/proprietà insufficiente sul job o controllo CSRF fallito. |
| `404` | `NOT_FOUND` | Job, certificato o SBOM inesistente. |
| `409` | `CONFLICT` / `JOB_STATE_CONFLICT` | Utente già esistente oppure transizione di stato non valida. |
| `412` | `SAFETY_VIOLATION` | Il Runtime Enforcement Monitor ha bloccato l'ancoraggio su Besu. |
| `422` | `BREACHED_PASSWORD` | Password presente nel dataset HIBP (`AC-EXT-LOGIN-01`) o policy non rispettata. |
| `422` | `PROMPT_INJECTION_DETECTED` | Shieldstral ha rilevato un tentativo di *prompt injection* (`score >= threshold`). |
| `429` | `RATE_LIMITED` | Superata la soglia di richieste per IP/sessione. |
| `502` | `GUARDRAIL_ERROR` | Shieldstral non raggiungibile o risposta ambigua (*fail-closed*). |
| `502` | `UPSTREAM_ERROR` | Errore su GitHub API, Besu o microservizio a valle. |
| `503` | `SERVICE_UNAVAILABLE` | Dipendenza critica non pronta (DB, `zk-prover` senza credenziali in modalità `primus`). |

---

## 2. Indice API Pubbliche (`Browser -> Gateway`, `/api/v1/*`)

Lo schema esatto dei request/response body è definito in [openapi.yaml](./openapi.yaml).

| Metodo & Path | Auth | Scopo & Note principali | Status |
| :--- | :--- | :--- | :--- |
| `GET /api/v1/healthz` | Pubblica | Stato del Gateway (`Edge -> Gateway`). | `200`, `503` |
| `POST /api/v1/auth/register` | Pubblica | Registra `DEVELOPER` o `REQUESTER`; verifica HIBP k-anonymity + Argon2id. | `201`, `400`, `409`, `422`, `429` |
| `POST /api/v1/auth/login` | Pubblica | Verifica password, scrive `auth_audit_log`, imposta `__Host-session`. | `200`, `400`, `401`, `429` |
| `POST /api/v1/auth/logout` | Cookie + CSRF | Invalida sessione su Identity DB e azzera `__Host-session`. | `204`, `401`, `403` |
| `GET /api/v1/auth/me` | Cookie | Profilo e ruolo dell'utente autenticato. | `200`, `401` |
| `POST /api/v1/jobs/prepare` | Cookie + CSRF | Canonizza `repoUrl`, risolve `commitSha` su GitHub (`githubToken` in RAM), crea job `AWAITING_CONFIRMATION` (`MC-CLU-CODE-01`). | `200`, `400`, `401`, `429`, `502` |
| `POST /api/v1/jobs/{jobId}/confirm` | Cookie + CSRF | Conferma `confirmedCommitSha` e avvia pipeline asincrona (ripassare `githubToken` se repo privata). | `202`, `400`, `401`, `403`, `404`, `409` |
| `POST /api/v1/jobs/{jobId}/cancel` | Cookie + CSRF | Annulla job in `AWAITING_CONFIRMATION` -> `REJECTED`. | `200`, `401`, `403`, `404`, `409` |
| `GET /api/v1/jobs` | Cookie | Elenco paginato a cursore dei job dell'utente (`limit`, `cursor`, `state`). | `200`, `400`, `401` |
| `GET /api/v1/jobs/{jobId}` | Cookie | Stato corrente (`JobState`), verdetti analizzatori, hash e `txHash`. | `200`, `401`, `403`, `404` |
| `GET /api/v1/certificates/{certHash}` | Cookie | Scarica byte JSON canonici del `SecurityCertificate` + header `X-Content-SHA256`. | `200`, `400`, `401`, `404` |
| `GET /api/v1/certificates/{certHash}/sbom` | Cookie | Scarica byte JSON CycloneDX canonici della SBOM + header `X-Content-SHA256`. | `200`, `400`, `401`, `404` |
| `GET /api/v1/certificates/by-commit/{commitSha}` | Cookie | Ricerca certificati associati a un commit SHA immutabile. | `200`, `400`, `401` |
| `POST /api/v1/certificates/{certHash}/revoke` | Cookie + CSRF | Revoca certificato su DB + `revokeCertificate()` on-chain. | `200`, `400`, `401`, `403`, `404`, `409`, `502` |

---

## 3. Contratti Interni mTLS tra Microservizi

### 3.1 `auth` (`:8443`, rete `auth-net`, caller ammessi: `gateway`)
- **Timeout**: `5s` | **Max Body**: `32 KiB`
- **`POST /v1/auth/register`**
  - Request: `{ "username": "alice", "email": "alice@example.org", "password": "...", "role": "DEVELOPER" }`
  - Response `201`: `{ "userId": "...", "username": "alice", "email": "alice@example.org", "role": "DEVELOPER", "active": true, "createdAt": "2026-12-16T18:00:00Z" }`
  - Errori: `400 UNSAFE_INPUT`, `409 CONFLICT`, `422 BREACHED_PASSWORD`.
- **`POST /v1/auth/login`**
  - Request: `{ "identifier": "alice", "password": "...", "clientIpHash": "<64-hex>" }`
  - Response `200`: `{ "sessionToken": "<opaque-token>", "expiresAt": "...", "user": { ... } }`
  - Effetto collaterale obbligatorio: insert append-only in `auth_audit_log` su successo e fallimento.
- **`POST /v1/auth/logout`**
  - Request: `{ "sessionToken": "<opaque-token>" }` -> Response `204`.
- **`POST /v1/auth/verify-session`**
  - Request: `{ "sessionToken": "<opaque-token>" }` -> Response `200`: `{ "valid": true, "user": { ... } }` oppure `401 UNAUTHORIZED`.

### 3.2 `verifier` (`:8443`, rete `verifier-net`, caller ammessi: `gateway`)
- **Timeout sync API**: `15s` (risoluzione GitHub) | **Max Body**: `64 KiB`
- **`POST /v1/jobs/resolve`**
  - Request: `{ "userId": "...", "repoUrl": "https://github.com/owner/repo", "commitSha": "<opzionale 40-hex>", "githubToken": "<opzionale, solo RAM>" }`
  - Response `200`: `{ "jobId": "...", "canonicalRepoUrl": "https://github.com/owner/repo", "owner": "...", "repo": "...", "commitSha": "<40-hex>", "commitMessage": "...", "committedAt": "...", "state": "AWAITING_CONFIRMATION" }`
- **`POST /v1/jobs/{jobId}/confirm`**
  - Request: `{ "userId": "...", "confirmedCommitSha": "<40-hex>", "githubToken": "<opzionale, solo RAM>" }`
  - Verifica che `job.state == AWAITING_CONFIRMATION`, `job.commitSha == confirmedCommitSha` e ownership `userId`.
  - Avvia in background: clone pinnato (`-c core.hooksPath=/dev/null -c core.symlinks=false -c protocol.file.allow=never --no-recurse-submodules`), rimozione `.git` e token dalla RAM, calcolo `sourceDigestSHA256`, esecuzione parallela `sbom-gen` + `sast-analyzer` + `dast-analyzer`, quindi esecuzione sequenziale `llm-analyzer` con `SASTFindings`, infine inoltro a `oracle`.
  - Response `202`: `{ "jobId": "...", "state": "FETCHING", ... }`
- **`POST /v1/jobs/{jobId}/cancel`**
  - Request: `{ "userId": "..." }` -> Response `200`: `{ "jobId": "...", "state": "REJECTED" }`.
- **`GET /v1/jobs/{jobId}`**
  - Header/Query: `userId` -> Response `200` (`JobDetail`).

### 3.3 `sbom-gen` (`:8443`, rete `verifier-net`, caller ammessi: `verifier`)
- **Timeout**: `120s` | **Max Body**: `64 KiB` | **Snapshot**: montato `RO`
- **`POST /v1/sbom/generate`**
  - Request: `{ "jobId": "...", "snapshotPath": "/work/jobs/<jobId>", "commitSha": "<40-hex>", "sourceDigestSha256": "<64-hex>" }`
  - Response `200`:
    ```json
    {
      "sbom": {
        "sbomHashSha256": "<64-hex>",
        "formatCycloneDx": "1.6",
        "commitSha": "<40-hex>",
        "vendoredCodeDetected": false,
        "rawJson": "<base64 canonical CycloneDX JSON>"
      },
      "vendoredMatches": [
        { "filePath": "vendor/crypto_lib.py", "matchedLibrary": "cryptography", "fileSha256": "<64-hex>" }
      ]
    }
    ```
  - Regola sicurezza (`AC-INT-SBOM-01`): se `vendoredCodeDetected == true`, segnala le librerie vendored/rinominate per l'inclusione nei metadati SBOM e nel report di rischio.

### 3.4 `sast-analyzer` (`:8443`, rete `verifier-net`, container analisi `--network=none`, caller ammessi: `verifier`)
- **Timeout**: `180s` | **Max Body**: `64 KiB` | **Flag imposti (`AC-INT-CERT-02`)**: `semgrep --disable-nosem --json` e `bandit -r --ignore-nosec -f json`
- **`POST /v1/analyze/sast`**
  - Request: `{ "jobId": "...", "snapshotPath": "/work/jobs/<jobId>", "commitSha": "<40-hex>", "sourceDigestSha256": "<64-hex>" }`
  - Response `200`:
    ```json
    {
      "attestation": {
        "jobId": "...",
        "kind": "SAST",
        "commitSha": "<40-hex>",
        "sourceDigest": "<64-hex>",
        "verdict": "PASS",
        "reportHashSha256": "<64-hex>",
        "issuedAt": "2026-12-16T18:05:00Z",
        "signature": "<base64 Ed25519 signature>"
      },
      "findings": [
        {
          "tool": "semgrep",
          "ruleId": "python.flask.security.audit.debug-enabled",
          "severity": "HIGH",
          "filePath": "app.py",
          "line": 42,
          "cwe": "CWE-489",
          "message": "Flask debug mode enabled",
          "snippet": "app.run(debug=True)"
        }
      ],
      "rawReportJson": "<base64>"
    }
    ```
  - Regola fail-closed: presenza di finding `HIGH`/`CRITICAL` -> `verdict: "FAIL"`; errore esecuzione scanner -> `verdict: "ERROR"`.

### 3.5 `dast-analyzer` (`:8443`, reti `verifier-net` + `dast-sandbox-net`, caller ammessi: `verifier`)
- **Perimetro v1**: esclusivamente **webapp Python** (Flask, FastAPI, Django/ASGI/WSGI in container non-root effimero su `dast-sandbox-net` con `internal: true`).
- **Timeout**: `300s` | **Max Body**: `64 KiB`
- **`POST /v1/analyze/dast`**
  - Request: `{ "jobId": "...", "snapshotPath": "/work/jobs/<jobId>", "commitSha": "<40-hex>", "sourceDigestSha256": "<64-hex>", "targetProfile": "python-webapp" }`
  - Response `200`:
    ```json
    {
      "attestation": {
        "jobId": "...",
        "kind": "DAST",
        "commitSha": "<40-hex>",
        "sourceDigest": "<64-hex>",
        "verdict": "PASS",
        "reportHashSha256": "<64-hex>",
        "issuedAt": "2026-12-16T18:07:00Z",
        "signature": "<base64 Ed25519 signature>"
      },
      "alerts": [
        { "pluginId": "10038", "risk": "Low", "name": "Content Security Policy Header Not Set", "url": "http://sandbox:8000/" }
      ],
      "rawReportJson": "<base64>"
    }
    ```
  - Regola fail-closed: se il target Python non è avviabile o fallisce healthcheck in sandbox -> `verdict: "ERROR"` (blocca la certificazione nel Runtime Monitor).

### 3.6 `llm-analyzer` (`:8443`, rete `verifier-net`, caller ammessi: `verifier`)
- **Timeout**: `120s` | **Max Body**: `512 KiB`
- **`POST /v1/analyze/llm`**
  - Request ([LLMAnalysisRequest](../../src/services/pkg/schema/types.go)):
    ```json
    {
      "jobId": "...",
      "codeSlice": "<codice dopo Tree-sitter AST strip>",
      "sastVerdict": "FAIL",
      "sastFindings": [
        {
          "tool": "semgrep",
          "ruleId": "...",
          "severity": "HIGH",
          "filePath": "app.py",
          "line": 42,
          "cwe": "CWE-489",
          "message": "...",
          "snippet": "..."
        }
      ]
    }
    ```
    *(Nota: il servizio riceve inoltre `commitSha` e `sourceDigestSha256` o li associa al `jobId` per costruire e firmare `AnalyzerAttestation` Ed25519.)*
  - Flusso obbligatorio *fail-closed*:
    1. Tree-sitter AST stripping su `codeSlice` e `sastFindings[].snippet`.
    2. `BuildGuardedPayload` assembla `<UNTRUSTED_CODE>` + `<UNTRUSTED_SAST_EVIDENCE>`.
    3. **Shieldstral-1.0-3B locale** (`GUARDRAIL_BASE_URL`) valuta l'intero payload combinato: se errore -> HTTP `502 GUARDRAIL_ERROR`; se `score >= GUARDRAIL_INJECTION_THRESHOLD` -> HTTP `200` con `verdict: "FAIL"`, `injectionDetected: true` (o `422` verso gateway) e attestazione firmata `FAIL`.
    4. Solo se Shieldstral dà semaforo verde, invoca **Gemini API** in structured JSON mode e firma l'`AnalyzerAttestation` (`kind: "LLM"`).
  - **Invariante non-override (`AC-INT-CERT-01`)**: `LLM` può confermare o aggravare il rischio (`PASS -> FAIL`), ma un `PASS` dell'LLM non può mai annullare un `FAIL` della SAST.

### 3.7 `zk-prover` (`:8090`, rete `oracle-net`, caller ammessi: `oracle`)
- **Implementazione corrente**: [app/main.py](../../src/services/zk-prover/app/main.py) (dietro astrazione `ZKProver`).
- **Timeout**: `60s` (`primus`) / `5s` (`mock`)
- **`POST /prove`** *(nota: payload snake_case Python/Pydantic)*
  - Request (`ProofRequest`):
    ```json
    {
      "job_id": "job-001",
      "owner": "univpm",
      "repo": "demo",
      "commit_sha": "0123456789abcdef0123456789abcdef01234567",
      "cert_hash": "<64-hex>",
      "sbom_hash": "<64-hex>"
    }
    ```
  - Response `200` (`ProofResponse`):
    ```json
    {
      "mode": "mock",
      "attestation": { "...": "..." },
      "public_inputs_hex": "0x<64-hex>",
      "valid_locally": true
    }
    ```
  - Errori: `500` se `ZKTLS_MODE` non valido, `503` se `ZKTLS_MODE=primus` senza `PRIMUS_APP_ID`/`PRIMUS_APP_SECRET`, `502` se `verify_attestation` locale fallisce.

### 3.8 `oracle` (`:8443`, reti `oracle-net` + `cert-net`, caller ammessi: `verifier`, `gateway`)
- **Timeout**: `90s` | **Max Body**: `10 MiB` (contiene SBOM CycloneDX)
- **`POST /v1/oracle/attest`**
  - Request: `{ "job": AnalysisJob, "sbom": SBOMDocument, "attestations": [SAST, DAST, LLM] }`
  - Responsabilità:
    1. Verifica firme Ed25519 delle 3 attestazioni contro le chiavi pubbliche in `KEYS_DIR` e coerenza `jobId`, `commitSha`, `sourceDigest`.
    2. Calcola i byte canonici del `SecurityCertificate` e il relativo `certHashSha256`.
    3. Invoca `zk-prover /prove`.
    4. Persiste `sboms`, `certificates` (`raw_json BYTEA` + `metadata JSONB`) e aggiornamento `jobs` su `certificate-db` (PostgreSQL 19) in una singola transazione ACID.
    5. Invia bundle completo a `monitor /v1/monitor/enforce`.
  - Response `200`: `{ "jobId": "...", "state": "CERTIFIED", "certHashSha256": "...", "sbomHashSha256": "...", "txHash": "0x..." }` oppure stato `REJECTED` se bloccato dal Monitor.
- **Endpoint lettura & revoca** (usati da `gateway`):
  - `GET /v1/certificates/{certHash}` -> byte JSON canonici del certificato
  - `GET /v1/certificates/{certHash}/sbom` -> byte JSON CycloneDX della SBOM
  - `GET /v1/certificates/by-commit/{commitSha}` -> lista certificati
  - `POST /v1/certificates/{certHash}/revoke` -> `{ "reason": "..." }` -> chiama `revokeCertificate` su Besu e aggiorna `revoked: true` in `certificate-db`.

### 3.9 `monitor` (`:8443`, reti `oracle-net` + `chain-net`, caller ammessi: `oracle`)
- **Timeout**: `30s` (include invio tx QBFT) | **Max Body**: `512 KiB`
- **`POST /v1/monitor/enforce`**
  - Request: `{ "job": AnalysisJob, "attestations": AnalyzerAttestation[3], "proof": ProofArtifact }`
  - Esegue `EnforceSafety(...)` e `EnforceGuarantee(...)` ([enforcer.go](../../src/services/monitor/enforcer.go)):
    - `job.State == MONITOR_CHECK`
    - `commitSha` valido (40 hex), `sourceDigestSha256` presente, `now < expiresAt`
    - esattamente 3 attestazioni distinte (`SAST`, `DAST`, `LLM`) con firme Ed25519 valide e **tutte `verdict == PASS`** (SAST `FAIL` non scavalcabile da LLM `PASS`)
    - `proof.validLocally == true` e payload non vuoti
  - Se valido: invia tx `registerCertificate(...)` a Besu usando il signer con `ORACLE_ROLE`.
  - Response `200`: `{ "decision": "ALLOW_ANCHOR", "txHash": "0x..." }`
  - Response `412`: `{ "error": "...", "code": "SAFETY_VIOLATION" }` (transazione bloccata).

---

## 4. Contratto Blockchain & Verifica Client-Side (`viem` -> `/rpc` Besu)

Smart contract: [CertificateRegistry.sol](../../src/contracts/src/CertificateRegistry.sol) dietro interfaccia ZK [IZKVerifier.sol](../../src/contracts/src/interfaces/IZKVerifier.sol).

### 4.1 Metodi On-Chain
- `registerCertificate(bytes32 certHash, bytes32 sbomHash, bytes32 commitHash, uint64 expiresAt, bytes proof, bytes publicInputs)` — solo `ORACLE_ROLE`, `whenNotPaused`.
- `revokeCertificate(bytes32 certHash, string reason)` — solo `REVOKER_ROLE`.
- `setZKVerifier(address newVerifier)` — solo `DEFAULT_ADMIN_ROLE` (migrazione `PrimusZKTLSAdapter` -> `ZKVMVerifierAdapter`).
- `pause()` / `unpause()` — solo `PAUSER_ROLE`.
- `isValid(bytes32 certHash) view returns (bool)` — verifica `exists && !revoked && block.timestamp < expiresAt` (`MC-CLU-CERT-02`).
- `getCertificate(bytes32 certHash) view returns (CertificateRecord)` — restituisce `{ certHash, sbomHash, commitHash, issuer, issuedAt, expiresAt, revoked, exists }`.

### 4.2 Custom Errors & Eventi
- **Eventi**: `CertificateRegistered`, `CertificateRevoked`, `ZKVerifierUpdated`.
- **Custom Errors**: `ZeroAddress()`, `ZeroHash()`, `InvalidExpiration(uint64,uint256)`, `CertificateAlreadyExists(bytes32)`, `CertificateNotFound(bytes32)`, `CertificateAlreadyRevoked(bytes32)`, `InvalidZKProof()`.

### 4.3 Protocollo di Verifica Client-Side (`AC-EXT-SBOM-01`, `MC-CLU-CERT-01/02`)
Implementato in [verify.ts](../../src/web/src/lib/blockchain/verify.ts):
1. La Web App scarica i byte grezzi canonici da `GET /api/v1/certificates/{certHash}` e `GET /api/v1/certificates/{certHash}/sbom`.
2. Il browser calcola localmente tramite WebCrypto (`crypto.subtle.digest('SHA-256', ...)`) `localCertHash` e `localSbomHash` (formato `0x<64-hex>`).
3. Il browser interroga **direttamente** `/rpc` via `viem` chiamando `isValid(localCertHash)` e `getCertificate(localCertHash)`.
4. Lo stato "Certificato Valido" viene mostrato **solo se** `isValid === true` **e** `record.sbomHash.toLowerCase() === localSbomHash.toLowerCase()`.

---

## 5. Matrice di Coordinamento Lavoro in Parallelo (4 Membri)

| Area / Membro | Produce (Server / Contratto) | Consuma (Client / Dipendenza) | Stub locale consigliato durante lo sviluppo |
| :--- | :--- | :--- | :--- |
| **1. Blockchain & ZK** | `CertificateRegistry.sol`, `IZKVerifier`, `zk-prover` (`POST /prove`) | Besu QBFT (`:8545`), `ZKTLS_MODE=mock \| primus` | `MockZKVerifier` + `ZKTLS_MODE=mock` |
| **2. Auth, Gateway & Web** | `auth` (`:8443`), `gateway` (`/api/v1/*`), UI Svelte 5 + `viem` | `identity-db`, `verifier`, `oracle`, `/rpc` Besu | Mock HTTP su `verifier/oracle` per provare UI login e submit |
| **3. Verifier, SBOM & Analizzatori** | `verifier`, `sbom-gen`, `sast`, `dast` (Python webapps), `llm` (+ Shieldstral) | GitHub HTTPS, Gemini API, `oracle` (`POST /v1/oracle/attest`) | Mock HTTP OpenAI per Shieldstral (come in [guardrail_test.go](../../src/services/analyzers/llm/guardrail_test.go)) |
| **4. Oracle, Monitor & PRISM** | `oracle`, `monitor` (`POST /v1/monitor/enforce`), `docs/formal/*.pm` | `certificate-db`, `zk-prover`, `CertificateRegistry.sol` | Fixture firmate Ed25519 in Go (come in [enforcer_test.go](../../src/services/monitor/enforcer_test.go)) |
