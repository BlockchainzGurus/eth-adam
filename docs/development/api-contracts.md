# Contratti delle API Pubbliche, Interne (mTLS) & RPC Blockchain — `eth-adam`

Documento contrattuale di riferimento per lo sviluppo in parallelo dei 12 microservizi Go (incluso `zk-prover`), del container ufficiale TLSNotary `notary-server`, degli smart contract Solidity e del frontend Svelte 5.

- Specifica formale delle API pubbliche (OpenAPI 3.1.0): [openapi.yaml](./openapi.yaml)
- Specifica formale delle API interne mTLS, sandbox & RPC (OpenAPI 3.1.0): [openapi-internal.yaml](./openapi-internal.yaml)
- Schemi database PostgreSQL 19: [database.md](./database.md)
- Architettura, UML e threat traceability: [architecture.md](./architecture.md)
- Piano di suddivisione del lavoro e milestone (4 membri): [work-division.md](./work-division.md)

---

## 1. Convenzioni Trasversali di Sicurezza, RBAC & Trasporto

### 1.1 Canale Esterno (`Browser -> Caddy -> Gateway`)
- **Trasporto & Proxy**: Caddy ([Caddyfile](../../deploy/proxy/Caddyfile)) termina HTTPS su `:8443`, applica `HSTS`, `CSP` stretta, `X-Frame-Options: DENY`, limita i payload (`1MB` su `/api/*`, `16KB` su `/rpc`) e instrada `/api/*` verso `gateway:8080`, `/rpc` verso `rpc-proxy:8546` (read-only su `besu-node-1:8545`), tutto il resto verso `web:3000`.
- **Sessioni (`AC-INT-LOGIN-01`)**: cookie firmato `__Host-session` con attributi `Path=/; HttpOnly; Secure; SameSite=Strict`. Nessun JWT in `localStorage` o `sessionStorage`.
- **Matrice RBAC Pubblica**:
  - **`DEVELOPER`**: registrazione/login (`AAL1` password o `AAL2` WebAuthn Passkey), gestione esclusiva dei propri job (`/api/v1/jobs*`), notifiche in-app di ri-verifica (`/api/v1/notifications*`), revoca dei propri certificati (`POST /api/v1/certificates/{certHash}/revoke` — richiede obbligatoriamente **`AAL2`**, altrimenti `403 STEP_UP_REQUIRED`), ricerca ed elenco certificati.
  - **`REQUESTER`**: può **esclusivamente** consultare e scaricare certificati e SBOM sanitizzati fornendo **URL canonico + commit SHA** (`GET /api/v1/certificates/lookup?repoUrl=...&commitSha=...`) oppure il `certHash` esatto (`/{certHash}`, `/{certHash}/metadata`, `/{certHash}/sbom`). Non può enumerare l'intero database (`GET /api/v1/certificates` riservato a `DEVELOPER`). Riceve **`403 FORBIDDEN`** su `/api/v1/jobs*`, `/api/v1/notifications*` e `/revoke`.
- **Rate Limiting (`AC-EXT-CERT-04`)**: applicato nel `gateway` per-IP e per-sessione sugli endpoint esposti (`register`, `login`, `prepare`, `confirm`), restituendo HTTP `429 RATE_LIMITED`. Caddy applica i limiti di dimensione del body.
- **Protezione CSRF / Fetch Metadata**: tutte le richieste mutanti (`POST`, `PUT`, `PATCH`, `DELETE`) su `/api/v1/*` (eccetto `/api/v1/auth/login` e `/api/v1/auth/register`) devono verificare l'header `Sec-Fetch-Site` (`same-origin` oppure `none` solo per test CLI non-browser) oltre alla validità della sessione.
- **Gestione PAT GitHub**: il token `githubToken` opzionale viaggia **solo via HTTPS/mTLS in RAM**, non viene mai salvato su PostgreSQL né stampato nei log (`access log` o `internal-error`), e viene azzerato prima del dispatch ai worker di analisi.
- **Polling asincrono**: su `GET /api/v1/jobs/{jobId}` finché `state` non è terminale (`CERTIFIED`, `REJECTED`, `EXPIRED`, `REVOKED`), `gateway` imposta l'header `Retry-After` (es. `3` secondi).
- **Error Masking (`AC-EXT-LOGIN-02`)**: tutte le risposte di errore JSON usano esclusivamente [errors.go](../../src/services/pkg/errors/errors.go):
  ```json
  {
    "error": "Messaggio generico sicuro per l'utente",
    "code": "MACHINE_ERROR_CODE"
  }
  ```

### 1.2 Canale Interno (`mTLS` su reti `internal: true`)
- **TLS 1.3 Mutuo Obbligatorio**: tutti i servizi Go interni espongono `:8443` tramite [mtls.go](../../src/services/pkg/mtls/mtls.go) con `MinVersion: tls.VersionTLS13` e `ClientAuth: tls.RequireAndVerifyClientCert` contro `ca.crt` generata da [setup.sh](../../deploy/scripts/setup.sh) (ogni container monta solo la propria coppia `<svc>.crt`/`.key` in `./certs/<svc>/`, mai `ca.key`).
- **Verifica identità chiamante (Least Privilege)**: ogni servizio applica `mtls.RequireClientCN(allowedCNs, ...)` verificando che il `CommonName` del certificato client rientri tra i soli chiamanti autorizzati in matrice (fail-closed `403 FORBIDDEN`).
- **Timeout HTTP configurabili**: [mtls.go](../../src/services/pkg/mtls/mtls.go) legge `HTTP_WRITE_TIMEOUT` (default `60s`) per supportare analisi lunghe (`sbom-gen`: `150s`, `sast-analyzer`: `210s`, `dast-analyzer`: `330s`, `llm-analyzer`: `150s`, `oracle`: `120s`).
- **Correlazione**: `gateway` genera o propaga `X-Request-ID` (UUIDv4) verso tutti i microservizi.
- **Healthcheck condiviso (`GET /healthz`)**: tutti i 12 microservizi Go (incluso `zk-prover`) espongono automaticamente `GET /healthz` tramite `mtls.ServeService` (`{ "status": "ok", "service": "<serviceName>" }`, con `engineVersion` e `rulesetHash` sui 4 motori di analisi); il container ufficiale `zk-notary` (`notary-server:v0.1.0-alpha.12`) espone `GET /healthcheck`.
- **Sanitizzazione Input & Anti-SQLi (`CWE-89`)**: ogni body JSON viene decodificato con `http.MaxBytesReader`, validato tramite [validate.go](../../src/services/pkg/validate/validate.go) rifiutando byte nulli `\x00` e caratteri di controllo non ammessi, e salvato esclusivamente tramite query SQL parametrizzate (`pgx/v5`).

### 1.3 Tabella Codici Errore Standard

| HTTP Status | `code` | Significato e comportamento |
| :--- | :--- | :--- |
| `400` | `BAD_REQUEST` / `INVALID_JSON` | Payload malformato, superato `MaxBytesReader` o campo mancante. |
| `400` | `INVALID_REPO_URL` | URL non conforme a `https://github.com/<owner>/<repo>` o blocco SSRF. |
| `400` | `INVALID_COMMIT_SHA` | `commitSha` non esattamente 40 caratteri esadecimali lowercase. |
| `400` | `UNSAFE_INPUT` | Rilevati byte nulli (`\x00`) o caratteri di controllo non ammessi. |
| `401` | `UNAUTHORIZED` | Credenziali errate o cookie `__Host-session` assente/scaduto. |
| `403` | `FORBIDDEN` / `STEP_UP_REQUIRED` | Ruolo insufficiente, ownership violata, CN mTLS errato, CSRF fallito oppure operazione critica (`/revoke`) tentata in `AAL1` (richiede step-up WebAuthn `AAL2`). |
| `404` | `NOT_FOUND` | Job, certificato o SBOM inesistente. |
| `409` | `CONFLICT` / `JOB_STATE_CONFLICT` / `SANDBOX_BUSY` | Utente già esistente, certificato già revocato, transizione di stato non valida o sandbox `dast-target` occupata. |
| `412` | `SAFETY_VIOLATION` | Il Runtime Enforcement Monitor ha bloccato l'ancoraggio su Besu (solo interno `monitor <-> oracle`). |
| `422` | `BREACHED_PASSWORD` | Password presente nel dataset HIBP (`AC-EXT-LOGIN-01`) o repo privato senza PAT / commit inesistente. |
| `422` | `PROMPT_INJECTION_DETECTED` | Shieldstral ha rilevato un tentativo di *prompt injection* (`score >= threshold`). |
| `429` | `RATE_LIMITED` | Superata la soglia di richieste per IP/sessione. |
| `502` | `GUARDRAIL_ERROR` | Shieldstral non raggiungibile o risposta ambigua (*fail-closed*). |
| `502` | `UPSTREAM_ERROR` | Errore su GitHub API, Besu o microservizio a valle. |
| `503` | `SERVICE_UNAVAILABLE` | Dipendenza critica non pronta (DB, `zk-prover` senza `ZK_NOTARY_URL`/`ZK_NOTARY_ADDRESS` in modalità `tlsnotary`). |

---

## 2. Indice API Pubbliche (`Browser -> Gateway`, `/api/v1/*`)

Lo schema esatto dei request/response body è definito in [openapi.yaml](./openapi.yaml).

| Metodo & Path | Auth & Ruolo | Scopo & Note principali | Status |
| :--- | :--- | :--- | :--- |
| `GET /api/v1/healthz` | Pubblica | Stato del Gateway (`Edge -> Gateway`). | `200`, `503` |
| `POST /api/v1/auth/register` | Pubblica | Registra `DEVELOPER` o `REQUESTER`; verifica HIBP k-anonymity + Argon2id. | `201`, `400`, `409`, `422`, `429`, `503` |
| `POST /api/v1/auth/login` | Pubblica | Verifica password, scrive `auth_audit_log`, imposta `__Host-session`. | `200`, `400`, `401`, `429`, `503` |
| `POST /api/v1/auth/logout` | Cookie + CSRF (`ALL`) | Invalida sessione su Identity DB e azzera `__Host-session`. | `204`, `401`, `403` |
| `GET /api/v1/auth/me` | Cookie (`ALL`) | Profilo, ruolo, `aal` (`AAL1\|AAL2`) e `hasPasskey` dell'utente autenticato. | `200`, `401` |
| `POST /api/v1/auth/webauthn/register/begin` | Cookie + CSRF (`ALL`) | Inizia registrazione Passkey WebAuthn/FIDO2 (TPM/Secure Enclave). | `200`, `401`, `403`, `503` |
| `POST /api/v1/auth/webauthn/register/finish` | Cookie + CSRF (`ALL`) | Completa registrazione Passkey, eleva la sessione a `AAL2` e imposta/aggiorna `__Host-session`. | `200`, `400`, `401`, `403`, `503` |
| `POST /api/v1/auth/webauthn/login/begin` | Pubblica / Cookie (`ALL`) | Inizia login passwordless o step-up WebAuthn da sessione `AAL1` (`userVerification: required`). | `200`, `400`, `404`, `429`, `503` |
| `POST /api/v1/auth/webauthn/login/finish` | Pubblica / Cookie (`ALL`) | Verifica asserzione TPM/Secure Enclave, emette/eleva sessione `AAL2` e imposta `__Host-session`. | `200`, `400`, `401`, `429`, `503` |
| `GET /api/v1/notifications` | Cookie (`DEVELOPER`) | Elenca notifiche in-app di ri-verifica su aggiornamento analizzatori. | `200`, `401`, `403` |
| `POST /api/v1/notifications/{notificationId}/read` | Cookie + CSRF (`DEVELOPER` owner) | Marca una notifica in-app come letta. | `200`, `401`, `403`, `404` |
| `POST /api/v1/jobs/prepare` | Cookie + CSRF (`DEVELOPER`) | Canonizza `repoUrl`, risolve `commitSha` su GitHub (`githubToken` in RAM), crea job `AWAITING_CONFIRMATION` (`MC-CLU-CODE-01`). | `200`, `400`, `401`, `403`, `422`, `429`, `502`, `503` |
| `POST /api/v1/jobs/{jobId}/confirm` | Cookie + CSRF (`DEVELOPER` owner) | Conferma `confirmedCommitSha` (+ `dastEntrypoint` opzionale) e avvia pipeline asincrona. | `202`, `400`, `401`, `403`, `404`, `409`, `429`, `502`, `503` |
| `POST /api/v1/jobs/{jobId}/cancel` | Cookie + CSRF (`DEVELOPER` owner) | Annulla job in `AWAITING_CONFIRMATION` -> `REJECTED`. | `200`, `401`, `403`, `404`, `409` |
| `GET /api/v1/jobs` | Cookie (`DEVELOPER`) | Elenco paginato a cursore dei job del `DEVELOPER` (`limit`, `cursor`, `state`). | `200`, `400`, `401`, `403` |
| `GET /api/v1/jobs/{jobId}` | Cookie (`DEVELOPER` owner) | Stato corrente (`JobDetail`), verdetti analizzatori, `sbomVerdict`, `unpinnedDependencies`, `cveFindings`, `vendoredMatches`, `txHash`, `Retry-After`. | `200`, `401`, `403`, `404` |
| `GET /api/v1/certificates/lookup` | Cookie (`DEVELOPER \| REQUESTER`) | Lookup fuori banda ristretto tramite query obbligatorie `repoUrl` + `commitSha`. | `200`, `400`, `401`, `404` |
| `GET /api/v1/certificates` | Cookie (`DEVELOPER`) | Elenco paginato certificati del Developer (enumerazione chiusa per `REQUESTER`). | `200`, `400`, `401`, `403` |
| `GET /api/v1/certificates/{certHash}` | Cookie (`DEVELOPER \| REQUESTER`) | Scarica byte JSON canonici immutabili del `CertificateDocument` + header `X-Content-SHA256`. | `200`, `400`, `401`, `404` |
| `GET /api/v1/certificates/{certHash}/metadata` | Cookie (`DEVELOPER \| REQUESTER`) | Restituisce `CertificateSummary` con stato dinamico (`revoked`, `txHash`, `revocationTxHash`, `expiresAt`). | `200`, `400`, `401`, `404` |
| `GET /api/v1/certificates/{certHash}/sbom` | Cookie (`DEVELOPER \| REQUESTER`) | Scarica byte JSON CycloneDX canonici della SBOM + header `X-Content-SHA256`. | `200`, `400`, `401`, `404` |
| `POST /api/v1/certificates/{certHash}/revoke` | Cookie + CSRF (`DEVELOPER` owner + **`AAL2`**) | Revoca certificato su DB + `revokeCertificate()` on-chain via `oracle -> monitor`; `403 STEP_UP_REQUIRED` se sessione solo `AAL1`. | `200`, `400`, `401`, `403`, `404`, `409`, `502` |

---

## 3. Contratti Interni mTLS tra Microservizi

### 3.1 `auth` (`:8443`, rete `auth-net`, caller ammessi: `gateway`)
- **Timeout**: `5s` | **Max Body**: `32 KiB`
- **`POST /v1/auth/register`**
  - Request: `{ "username": "alice", "email": "alice@example.org", "password": "...", "role": "DEVELOPER" }`
  - Response `201`: `{ "userId": "...", "username": "alice", "email": "alice@example.org", "role": "DEVELOPER", "active": true, "createdAt": "2026-12-16T18:00:00Z" }`
  - Errori: `400 UNSAFE_INPUT`, `409 CONFLICT`, `422 BREACHED_PASSWORD`.
- **`POST /v1/auth/login`**
  - Request: `{ "identifier": "alice", "password": "...", "clientIpHash": "<64-hex>" }` (HMAC-SHA256 lato auth con `AUDIT_IP_SALT`)
  - Response `200`: `{ "sessionToken": "<opaque-token>", "expiresAt": "...", "user": { ... } }` (firmato HMAC con `SESSION_SIGNING_KEY` per `__Host-session`).
  - Effetto collaterale obbligatorio: insert append-only in `auth_audit_log` su successo e fallimento.
- **`POST /v1/auth/logout`**
  - Request: `{ "sessionToken": "<opaque-token>" }` -> Response `204`.
- **`POST /v1/auth/verify-session`**
  - Request: `{ "sessionToken": "<opaque-token>" }` -> esegue `JOIN users` verificando `sessions.expires_at > NOW() AND users.active = TRUE` -> Response `200`: `{ "valid": true, "user": { ... }, "aal": "AAL1|AAL2", "hasPasskey": true }` oppure `401 UNAUTHORIZED`.
- **WebAuthn (`AAL2`)**: `POST /v1/auth/webauthn/register/{begin,finish}`, `POST /v1/auth/webauthn/login/{begin,finish}` (caller: `gateway`).

### 3.2 `verifier` (`:8443`, rete `verifier-net`, caller ammessi: `gateway`)
- **Timeout sync API**: `15s` (risoluzione GitHub) | **Max Body**: `64 KiB`
- **`POST /v1/jobs/resolve`**
  - Request: `{ "userId": "...", "repoUrl": "https://github.com/owner/repo", "commitSha": "<opzionale 40-hex>", "githubToken": "<opzionale, solo RAM>" }`
  - Chiama GitHub API (in RAM), quindi persiste il job tramite `oracle POST /v1/jobs`.
  - Response `200`: `{ "jobId": "...", "canonicalRepoUrl": "https://github.com/owner/repo", "owner": "...", "repo": "...", "commitSha": "<40-hex>", "commitMessage": "...", "committedAt": "...", "confirmationExpiresAt": "...", "state": "AWAITING_CONFIRMATION" }`
- **`POST /v1/jobs/{jobId}/confirm`**
  - Request: `{ "userId": "...", "confirmedCommitSha": "<40-hex>", "githubToken": "<opzionale, solo RAM>", "dastEntrypoint": "<opzionale>" }`
  - Legge il job da `oracle GET /v1/jobs/{jobId}`, verifica `state == AWAITING_CONFIRMATION`, `commitSha == confirmedCommitSha`, `now < confirmationExpiresAt` e ownership `userId`.
  - Aggiorna stato via `oracle PATCH /v1/jobs/{jobId}` (`FETCHING` -> `ANALYZING` -> `AGGREGATING` -> ...).
  - Avvia in background: clone pinnato in `/work/shared-snapshots/<jobId>` (`-c core.hooksPath=/dev/null -c core.symlinks=false -c protocol.file.allow=never --no-recurse-submodules`), rimozione `.git` e token dalla RAM, calcolo `sourceDigestSHA256`, esecuzione parallela `sbom-gen` + `sast-analyzer` + `dast-analyzer`, quindi esecuzione sequenziale `llm-analyzer` con `SASTFindings` + `CodeFiles`, inoltro a `oracle POST /v1/oracle/attest`, e rimozione finale garantita di `/work/shared-snapshots/<jobId>` (oltre a cleanup allo startup dei residui orfani).
  - Response `202`: `JobSummary` con `state: "FETCHING"`.
- **`POST /v1/jobs/{jobId}/cancel`**
  - Request: `{ "userId": "..." }` -> verifica ownership e aggiorna `oracle PATCH /v1/jobs/{jobId}` -> Response `200`: `JobSummary` (`state: "REJECTED"`).

### 3.3 `sbom-gen` (`:8443`, rete `verifier-net`, caller ammessi: `verifier`)
- **Timeout**: `150s` (`HTTP_WRITE_TIMEOUT=150s`) | **Max Body**: `64 KiB` | **Snapshot**: `/work/shared-snapshots/<jobId>` (`RO`)
- **Pipeline a 3 passaggi**: (1) validazione pre-flight manifest/lockfile (`MC-CLU-SBOM-01` -> `unpinnedDependencies`); (2) generazione CycloneDX 1.6 canonico + rilevamento hash vendored code (`AC-INT-SBOM-01`); (3) scansione offline CVE con Trivy (`--skip-db-update --offline-scan` -> `cveFindings`).
- **`POST /v1/sbom/generate`**
  - Request: `{ "jobId": "...", "snapshotPath": "/work/shared-snapshots/<jobId>", "commitSha": "<40-hex>", "sourceDigestSha256": "<64-hex>" }`
  - Response `200`:
    ```json
    {
      "sbom": {
        "sbomHashSha256": "<64-hex>",
        "formatCycloneDx": "1.6",
        "commitSha": "<40-hex>",
        "sbomVerdict": "PASS",
        "vendoredCodeDetected": false,
        "unpinnedDependencies": [],
        "cveFindings": [],
        "engineVersion": "syft-1.x+trivy-0.x",
        "rulesetHash": "<64-hex>",
        "rawJson": "<base64 canonical CycloneDX JSON>"
      },
      "vendoredMatches": [
        { "filePath": "vendor/crypto_lib.py", "matchedLibrary": "cryptography", "fileSha256": "<64-hex>" }
      ]
    }
    ```
  - Regola sicurezza (`AC-INT-SBOM-01`, `MC-CLU-SBOM-01`): `vendoredCodeDetected == true` viene registrato nella SBOM, nel `CertificateDocument` e nei metadati/contesto LLM come avviso esplicito senza bloccare da solo la certificazione; dipendenze non pinnate prive di lockfile o CVE `HIGH`/`CRITICAL` producono invece `sbomVerdict: "FAIL"` (bloccante sia in `oracle` sia in `monitor`).

### 3.4 `sast-analyzer` (`:8443`, rete `verifier-net`, container analisi `--network=none`, caller ammessi: `verifier`)
- **Timeout**: `210s` (`HTTP_WRITE_TIMEOUT=210s`) | **Max Body**: `64 KiB` | **Flag imposti (`AC-INT-CERT-02`)**: `semgrep --disable-nosem --json` e `bandit -r --ignore-nosec -f json`
- **`POST /v1/analyze/sast`**
  - Request: `{ "jobId": "...", "snapshotPath": "/work/shared-snapshots/<jobId>", "commitSha": "<40-hex>", "sourceDigestSha256": "<64-hex>" }`
  - Response `200`:
    ```json
    {
      "attestation": {
        "jobId": "...",
        "kind": "SAST",
        "engineVersion": "semgrep-1.x+bandit-1.x",
        "rulesetHash": "<64-hex>",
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
  - *(Anche `dast-analyzer` e `llm-analyzer` includono `engineVersion` e `rulesetHash` nel payload canonico firmato Ed25519.)*
  - Regola fail-closed: presenza di finding `HIGH`/`CRITICAL` -> `verdict: "FAIL"`; errore esecuzione scanner -> `verdict: "ERROR"`.

### 3.5 `dast-analyzer` (`:8443`, reti `verifier-net` + `dast-sandbox-net`, caller ammessi: `verifier`)
- **Perimetro v1**: **webapp Python** eseguita dal sidecar dedicato `dast-target` su `dast-sandbox-net` (`internal: true`).
- **Timeout**: `330s` (`HTTP_WRITE_TIMEOUT=330s`) | **Max Body**: `64 KiB`
- **Serializzazione concorrenza**: `dast-analyzer` applica un semaforo FIFO a singolo slot (`serializeDAST`, `chan struct{}, 1`) oltre a `mtls.RequireClientCN(["verifier"])`, accodando eventuali job simultanei entro la scadenza del contesto HTTP (`503 SERVICE_UNAVAILABLE` se scade l'attesa).
- **`POST /v1/analyze/dast`**
  - Request: `{ "jobId": "...", "snapshotPath": "/work/shared-snapshots/<jobId>", "commitSha": "<40-hex>", "sourceDigestSha256": "<64-hex>", "targetProfile": "python-webapp", "dastEntrypoint": "<opzionale>" }`
  - Sequenza: acquisisce lo slot singolo -> chiama `dast-target POST /v1/sandbox/start`, attende `/healthz` su `http://dast-target:8000`, esegue scan OWASP ZAP, chiama sempre in `defer` `dast-target POST /v1/sandbox/stop` e firma `AnalyzerAttestation` Ed25519.
  - Response `200`: `{ "attestation": ..., "alerts": [...], "rawReportJson": "<base64>" }`.
  - Regola fail-closed: se il target Python non è avviabile o fallisce healthcheck in sandbox -> `verdict: "ERROR"` (blocca l'ancoraggio nel Runtime Enforcement Monitor).

### 3.5.1 `dast-target` (`:8081`, rete `dast-sandbox-net`, caller ammessi: `dast-analyzer`, zero `docker.sock`)
- Container fisso non-root (`read_only: true`, `cap_drop: [ALL]`, `internal: true`) che monta `job-snapshots` in sola lettura (`/work/shared-snapshots:ro`).
- **Esclusione mutua defense-in-depth (`sandboxSlot`)**: `dast-target` mantiene un `sync.Mutex` interno sull'`activeJobID`; qualsiasi tentativo concorrente di avviare o fermare la sandbox da un `jobId` diverso riceve HTTP **`409 SANDBOX_BUSY`**.
- **`POST /v1/sandbox/start`**: `{ "jobId": "...", "snapshotPath": "/work/shared-snapshots/<jobId>", "entrypoint": "<opzionale>", "port": 8000 }`. Ordine discovery target Python: `entrypoint` esplicito -> file `.eth-adam.json` nel repo -> `app.py`/`main.py`/`wsgi.py`/`asgi.py` (con `requirements.txt` o `pyproject.toml`).
- **`POST /v1/sandbox/stop`**: `{ "jobId": "..." }` -> verifica ownership `jobId`, termina il processo Python target, pulisce `/tmp` e rilascia il lock.

### 3.6 `llm-analyzer` (`:8443`, rete `verifier-net`, caller ammessi: `verifier`)
- **Timeout**: `150s` (`HTTP_WRITE_TIMEOUT=150s`) | **Max Body**: `512 KiB`
- **`POST /v1/analyze/llm`**
  - Request ([LLMAnalysisRequest](../../src/services/pkg/schema/types.go)):
    ```json
    {
      "jobId": "...",
      "commitSha": "<40-hex>",
      "sourceDigestSha256": "<64-hex>",
      "vendoredCodeDetected": false,
      "codeFiles": [
        { "path": "app.py", "language": "python", "content": "<codice dopo Tree-sitter AST strip>" }
      ],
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
    *(Mantiene inoltre il campo opzionale `codeSlice` per compatibilità con test/fixture unitarie.)*
  - Flusso obbligatorio *fail-closed*:
    1. Tree-sitter AST stripping per linguaggio (`codeFiles[].language` / `codeSlice`) e su `sastFindings[].snippet`.
    2. `BuildGuardedPayload` assembla `<UNTRUSTED_CODE>` + `<UNTRUSTED_SAST_EVIDENCE>`.
    3. **Shieldstral-1.0-3B locale** (`GUARDRAIL_BASE_URL`) valuta l'intero payload combinato: se errore -> HTTP `502 GUARDRAIL_ERROR`; se `score >= GUARDRAIL_INJECTION_THRESHOLD` -> attestazione firmata Ed25519 con `verdict: "FAIL"` e `injectionDetected: true`.
    4. Solo se Shieldstral dà semaforo verde, invoca **Gemini API** in structured JSON mode e firma `AnalyzerAttestation` (`kind: "LLM"`).
  - Response `200`: `{ "attestation": AnalyzerAttestation, "injectionDetected": false, "guardrailScore": 0.04, "findings": [...], "rawReportJson": "<base64>" }`.
  - **Invariante non-override (`AC-INT-CERT-01`)**: `LLM` può confermare o aggravare il rischio (`PASS -> FAIL`), ma un `PASS` dell'LLM non può mai annullare un `FAIL` della SAST.

### 3.7 `zk-prover` (Go 1.27) & `zk-notary` (ufficiale `notary-server:v0.1.0-alpha.12`) (`:8443`, rete `oracle-net`, zero `egress-net`)
- **`zk-prover` (`https://zk-prover:8443`, caller: `oracle`)**: microservizio **Go 1.27 `distroless`** ([main.go](../../src/services/zk-prover/main.go), [prover.go](../../src/services/zk-prover/prover.go)) protetto da doppia difesa in profondità: **`mTLS TLS 1.3`** con **`mtls.RequireClientCN(["oracle"])`** e header **`X-Internal-Token`** verificato in tempo costante (`subtle.ConstantTimeCompare` contro `ZK_PROVER_AUTH_KEY`; `503` se `REQUIRE_INTERNAL_AUTH=true` con chiave mancante/placeholder, `403` se assente/errato).
  - **Validazione input**: limite `32 KiB` (`413 PAYLOAD_TOO_LARGE`), `DisallowUnknownFields`, rifiuto trailing garbage, `job_id`/`owner`/`repo` strict charset (senza `..`, `/`, `\`), `commit_sha` (40 hex) e digest SHA-256 (64 hex).
  - **Strategy Pattern `Prover`**: `MockProver` (`ZKTLS_MODE=mock`, default dev con `MockZKVerifier.sol`) oppure `TLSNotaryProver` (`ZKTLS_MODE=tlsnotary`, valida `ZK_NOTARY_URL`/`ZK_NOTARY_ADDRESS` -> `503` se assenti/zero, `501` fino al completamento client MPC-TLS 2PC in Track 1).
  - **`POST /prove`** — `ProofResponse` (tipizzato in [types.go](../../src/services/pkg/schema/types.go)):
    ```json
    {
      "mode": "mock",
      "attestation": {
        "mock": true,
        "job_id": "job_01j8x2k9...",
        "commit_sha": "<40-hex>",
        "source_digest": "<64-hex>",
        "binding_digest": "<64-hex>"
      },
      "proof_hex": "0x<hex-bytes>",
      "public_inputs_hex": "0x<64-hex>",
      "data_hash_hex": "0x<64-hex>",
      "valid_locally": true
    }
    ```
    Tutti i 6 campi (`mode`, `attestation`, **`proof_hex`**, `public_inputs_hex`, `data_hash_hex`, `valid_locally`) sono obbligatori.
- **`zk-notary` (`https://zk-notary:8443`, container ufficiale `ghcr.io/tlsnotary/tlsn/notary-server:v0.1.0-alpha.12`)**: immagine Rust PSE (~35 MB) eseguita come `user: "65532:65532"`, `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, isolata esclusivamente su `oracle-net` (`internal: true`). Configurata tramite [notary-config.yaml](../../deploy/tlsnotary/notary-config.yaml) con TLS abilitato (`zk-notary.{crt,key}`), firma `secp256k1` (`deploy/keys/zk-notary/notary.key` PKCS#8 PEM), `max_sent_data: 16384`, `max_recv_data: 65536`, `timeout: 120`, `auth.enabled: false`.
  - **`GET /healthcheck`**: liveness probe nativa del server TLSNotary (`200 OK`).
  - **`GET /info`**: metadati ufficiali del server (versione, `gitCommitHash`, chiave pubblica `secp256k1` del Notary).
  - **`POST /session`**: API nativa **MPC-TLS 2PC `tlsn`** per l'inizializzazione di una sessione di notarizzazione (richiede `clientType`, `maxRecvData`, `maxSentData`; restituisce `sessionId` per il protocollo MPC-TLS verso `GET /v1/oracle/jobs/{jobId}/verification-bundle` su `oracle-net`).

### 3.8 `oracle` (`:8443`, reti `oracle-net` + `cert-net`, caller ammessi: `verifier`, `gateway`, `zk-prover`)
- **Timeout**: `120s` (`HTTP_WRITE_TIMEOUT=120s`) | **Max Body**: `10 MiB` (contiene SBOM CycloneDX)
- **Gestione ciclo di vita `jobs` su `certificate-db`** (unico servizio con accesso a `certificate-db`):
  - `POST /v1/jobs` (caller: `verifier`) -> inserisce job in `AWAITING_CONFIRMATION` con `confirmation_expires_at`.
  - `PATCH /v1/jobs/{jobId}` (caller: `verifier`) -> aggiorna `state`, `source_digest_sha256`, `rejection_reason`, `details` (riepiloghi parziali).
  - `GET /v1/jobs` (caller: `gateway`) -> lista paginata a cursore per `userId` (`limit`, `cursor`, `state`).
  - `GET /v1/jobs/{jobId}` (caller: `gateway`, `verifier`) -> restituisce `JobDetail` (inclusi `sbomVerdict`, `unpinnedDependencies`, `cveFindings`).
- **`POST /v1/oracle/attest`** (caller: `verifier`)
  - Request: `{ "job": AnalysisJob, "sbom": SBOMDocument, "attestations": [SAST, DAST, LLM], "vendoredMatches": [...] }`
  - Responsabilità:
    1. Verifica firme Ed25519 delle 3 attestazioni (inclusi `engineVersion` e `rulesetHash` in `canonicalAttestationPayload`) contro le chiavi pubbliche in `KEYS_DIR` (`./keys/pub`), `sbom.sbomVerdict == PASS` e coerenza `jobId`, `commitSha`, `sourceDigest`.
    2. Costruisce il `CertificateDocument` canonico **immutabile** (incluso `sbomVerdict`, `expiresAt = issuedAt + 90 giorni`, zero campi circolari o mutabili, zero snippet) e calcola `certHashSha256`.
    3. Invoca `zk-prover /prove`.
    4. Persiste `analyzer_attestations` (append-only, con `engine_version` e `ruleset_hash`), `sboms` (`sbom_verdict`, `ON CONFLICT DO NOTHING`), `certificates` (`raw_json BYTEA` del `CertificateDocument` + `metadata JSONB` sanitizzato) e aggiornamento `jobs` su `certificate-db` in una singola transazione ACID.
    5. Invia bundle completo a `monitor /v1/monitor/enforce` e salva `tx_hash` + `state = 'CERTIFIED'` (oppure `REJECTED`).
  - Response `200`: `{ "jobId": "...", "state": "CERTIFIED", "certHashSha256": "...", "sbomHashSha256": "...", "txHash": "0x..." }`.
- **Endpoint lettura & revoca** (caller: `gateway`):
  - `GET /v1/certificates` -> lista paginata `CertificateSummary` del `DEVELOPER` autenticato (query `userId` **obbligatoria**, filtrabile per `owner`, `repo`, `onlyValid`).
  - `GET /v1/certificates/lookup?repoUrl=...&commitSha=...` -> lookup ristretto fuori banda.
  - `GET /v1/certificates/{certHash}` -> byte JSON canonici di `CertificateDocument` (`certificates.raw_json`).
  - `GET /v1/certificates/{certHash}/metadata` -> `CertificateSummary` (stato corrente DB/chain, inclusi `needsReverification` e `reverificationReason`).
  - `GET /v1/certificates/{certHash}/sbom` -> byte JSON CycloneDX canonici (`sboms.raw_json`).
  - `POST /v1/certificates/{certHash}/revoke` -> verifica ownership `userId` sul job associato -> chiama `monitor /v1/monitor/revoke` -> aggiorna su `certificate-db` `certificates` (`revoked = true`, `revoked_at`, `revocation_reason`, `revocation_tx_hash`, `revoked_by`) e `jobs.state = 'REVOKED'`.
- **Background Watchdog / Reaper**: `oracle` esegue un ticker periodico su `certificate-db` per transizionare in `REJECTED` i job rimasti in `AWAITING_CONFIRMATION` oltre `CONFIRMATION_TTL`, applicare `EnforceGuarantee` (`MONITOR_ANALYSIS_TIMEOUT`) sui job non terminali scaduti e marcare `CERTIFIED -> EXPIRED` quando `NOW() >= expires_at` (durata massima **90 giorni**).
- **Endpoint aggiuntivi `oracle` (Fase 0)**:
  - `POST /v1/oracle/analyzers/sync` (caller: `verifier`): riceve `[{ kind, engineVersion, rulesetHash }]` raccolti dai 4 analizzatori su `verifier-net`, aggiorna `analyzer_versions`, marca off-chain `certificates.needs_reverification = TRUE` + `reverification_reason` sui certificati attivi senza alterare `raw_json` né revocare on-chain, e inserisce righe in `developer_notifications`.
  - `GET /v1/oracle/jobs/{jobId}/verification-bundle` (caller: `zk-prover`): endpoint read-only (`VerificationBundleResponse`: `jobId`, `canonicalRepoUrl`, `owner`, `repo`, `commitSha`, `sourceDigestSha256`, `certHashSha256`, `sbomHashSha256`, `sbomVerdict`, `overallVerdict`, `attestations[3]`) usato in Track 1 come target HTTPS interno MPC-TLS 2PC su `oracle-net`.
  - `GET /v1/notifications` e `POST /v1/notifications/{notificationId}/read` (caller: `gateway`): lettura e acknowledgement notifiche in-app del Developer.

### 3.9 `monitor` (`:8443`, reti `oracle-net` + `chain-net`, caller ammessi: `oracle`)
- **Timeout**: `60s` (`HTTP_WRITE_TIMEOUT=60s`) | **Max Body**: `512 KiB`
- **Indirizzo contratto**: risolto automaticamente da `CERTIFICATE_REGISTRY_ADDRESS` (pre-calcolato deterministicamente a `nonce=1` da `setup.sh`) o dal file `/work/contracts/registry.address` scritto dal container one-shot `contract-deployer` su `chain-net`.
- **`POST /v1/monitor/enforce`**
  - Request ([MonitorEnforceRequest](../../src/services/pkg/schema/types.go)):
    `{ "job": AnalysisJob, "certHashSha256": "<64-hex>", "sbomHashSha256": "<64-hex>", "sbomVerdict": "PASS", "certRawJson": "<base64 canonical CertificateDocument>", "attestations": AnalyzerAttestation[3], "proof": ProofArtifact }`
  - Esegue `EnforceSafety(...)` e `EnforceGuarantee(...)` ([enforcer.go](../../src/services/monitor/enforcer.go)):
    - `job.State == MONITOR_CHECK`, `commitSha` e `sourceDigestSha256` validi, `now < expiresAt`, `doc.ExpiresAt.After(doc.IssuedAt)` e durata **`doc.ExpiresAt.Sub(doc.IssuedAt) <= 90 giorni`**
    - **`sbomVerdict == PASS`** sia sul bundle `MonitorEnforceRequest` sia nel `CertificateDocument`
    - ricalcolo indipendente `SHA-256(certRawJson) == certHashSha256` e verifica di coerenza dei campi del `CertificateDocument` (`jobId`, `commitSha`, `sourceDigestSha256`, `sbomHashSha256`, `sbomVerdict == PASS`, `overallVerdict == PASS`)
    - esattamente 3 attestazioni distinte (`SAST`, `DAST`, `LLM`) con firme Ed25519 valide (inclusi `engineVersion` e `rulesetHash`) e **tutte `verdict == PASS`** (SAST `FAIL` non scavalcabile da LLM `PASS`)
    - `proof.validLocally == true` e payload non vuoti (`vendoredCodeDetected` non blocca se `sbomVerdict` e le 3 attestazioni sono `PASS`).
  - Se valido: invia tx `registerCertificate(certHash, sbomHash, commitHash, sourceDigest, expiresAt, proof, publicInputs)` su Besu usando `ORACLE_SIGNER_PRIVATE_KEY` (`ORACLE_ROLE`).
  - Response `200`: `{ "decision": "ALLOW_ANCHOR", "certHashSha256": "<64-hex>", "sbomHashSha256": "<64-hex>", "txHash": "0x..." }`
  - Response `412`: `{ "error": "...", "code": "SAFETY_VIOLATION" }`.
- **`POST /v1/monitor/revoke`**
  - Request: `{ "certHash": "<64-hex>", "reason": "...", "revokedBy": "<uuid>" }`
  - Invia tx `revokeCertificate(certHash, reason)` su Besu usando `REVOKER_SIGNER_PRIVATE_KEY` (`REVOKER_ROLE`).
  - Response `200`: `{ "revoked": true, "txHash": "0x..." }`.

### 3.10 `rpc-proxy` (`:8546`, reti `edge-net` + `chain-net`, caller: `caddy`)
- Sidecar Go distroless indipendente da `gateway` e `oracle`, dedicato al solo traffico `/rpc` verso `besu-node-1:8545`.
- Accetta esclusivamente richieste `POST` singole JSON-RPC 2.0 (niente batch array, max `16 KiB`) e applica whitelist stretta ai soli metodi in sola lettura:
  - `eth_call`, `eth_chainId`, `eth_blockNumber`, `eth_getBlockByNumber`, `eth_getCode`, `net_version`, `web3_clientVersion`.
- Qualsiasi altro metodo (`eth_sendRawTransaction`, `qbft_*`, `admin_*`) viene respinto con HTTP `403` (`-32601`).

---

## 4. Contratto Blockchain & Verifica Client-Side (`viem` -> `/rpc` -> `rpc-proxy` -> Besu)

Smart contract: [CertificateRegistry.sol](../../src/contracts/src/CertificateRegistry.sol) dietro interfaccia ZK [IZKVerifier.sol](../../src/contracts/src/interfaces/IZKVerifier.sol).

### 4.1 Convenzione Hash & Tipi `bytes32`
- **`certHash`**: `0x` + SHA-256 esadecimale dei byte esatti di `CertificateDocument` (`certificates.raw_json`).
- **`sbomHash`**: `0x` + SHA-256 esadecimale dei byte esatti CycloneDX (`sboms.raw_json`).
- **`commitHash`**: `commitSha` (40 hex / 20 byte) convertito in `bytes32` tramite **big-endian zero-left-padding**: `0x000000000000000000000000<commitSha>` (`crypto.CommitSHAToBytes32Hex`).
- **`sourceDigest`**: `0x` + `sourceDigestSha256` (64 hex).

### 4.2 Metodi On-Chain
- `registerCertificate(bytes32 certHash, bytes32 sbomHash, bytes32 commitHash, bytes32 sourceDigest, uint64 expiresAt, bytes proof, bytes publicInputs)` — solo `ORACLE_ROLE`, `whenNotPaused`; lega `(certHash, sbomHash, commitHash, sourceDigest, publicInputs)` prima di chiamare `zkVerifier.verify(...)`.
  - **ABI proof di `TLSNotaryZKTLSAdapter.sol`** (`tlsnotary/tlsn` v0.1.0-alpha.12):
    - `proof = abi.encode(bytes headerBytes, bytes signature, bytes32[] merkleProof, uint256 leafIndex)`
    - `headerBytes`: `Header` BCS canonico da esattamente **54 byte** (`Uid[16] || Version(u32=0) || HashAlgId(u8) || 0x20 || merkleRoot[32]`), con `HashAlgId` ristretto a `0x01` (SHA-256) o `0x03` (Keccak-256).
    - `signature`: firma `secp256k1` da 65 byte (`r || s || v`, low-S EIP-2) verificata con `ECDSA.tryRecover(sha256(headerBytes), signature) == NOTARY_SIGNER` (precompile `0x02`).
    - `merkleProof` (`length <= 32`, `leafIndex < 2^depth`): prova di inclusione verso `merkleRoot` della commitment leaf domain-bound `keccak256(abi.encode(DOMAIN_TAG, block.chainid, certHash, sbomHash, commitHash, sourceDigest, transcriptCommitment))`.
    - `verifierInputs` (dentro l'envelope `publicInputs` di `CertificateRegistry.sol`): `abi.encode(bytes32 transcriptCommitment)` (32 byte, non nullo).
- `revokeCertificate(bytes32 certHash, string reason)` — solo `REVOKER_ROLE`.
- `setZKVerifier(address newVerifier)` — solo `DEFAULT_ADMIN_ROLE` (migrazione `TLSNotaryZKTLSAdapter` -> eventuale `ZKVMVerifierAdapter`).
- `pause()` / `unpause()` — solo `PAUSER_ROLE`.
- `isValid(bytes32 certHash) view returns (bool)` — verifica `exists && !revoked && block.timestamp < expiresAt` (`MC-CLU-CERT-02`).
- `getCertificate(bytes32 certHash) view returns (CertificateRecord)` — restituisce `{ certHash, sbomHash, commitHash, sourceDigest, issuer, issuedAt, expiresAt, revoked, exists }` (`CertificateNotFound` se assente).

### 4.3 Custom Errors & Eventi
- **Eventi**: `CertificateRegistered`, `CertificateRevoked`, `ZKVerifierUpdated`.
- **Custom Errors**: `ZeroAddress()`, `ZeroHash()`, `InvalidExpiration(uint64,uint256)`, `CertificateAlreadyExists(bytes32)`, `CertificateNotFound(bytes32)`, `CertificateAlreadyRevoked(bytes32)`, `InvalidZKProof()`.

### 4.4 Protocollo di Verifica Client-Side (`AC-EXT-SBOM-01`, `AC-INT-CODE-02`, `MC-CLU-CERT-01/02`)
Implementato in [verify.ts](../../src/web/src/lib/blockchain/verify.ts):
1. La Web App scarica i byte grezzi canonici da `GET /api/v1/certificates/{certHash}` (`CertificateDocument`) e `GET /api/v1/certificates/{certHash}/sbom`.
2. Il browser calcola localmente tramite WebCrypto (`crypto.subtle.digest('SHA-256', ...)`) `localCertHash` e `localSbomHash`, e ricava dal JSON del certificato `localCommitHash` (zero-left-padded) e `localSourceDigest`.
3. Il browser interroga **direttamente** `/rpc` (tramite `rpc-proxy` read-only) via `viem` chiamando `isValid(localCertHash)` e `getCertificate(localCertHash)` (gestendo in modo sicuro l'assenza on-chain senza eccezioni non catturate).
4. Lo stato "Certificato Valido" viene mostrato **solo se** `exists === true`, `isValid === true`, `onChainSbomMatches === true`, `onChainCommitMatches === true` **e** `onChainSourceDigestMatches === true`.

---

## 5. Matrice di Coordinamento Lavoro in Parallelo (4 Membri)

| Area / Membro | Produce (Server / Contratto) | Consuma (Client / Dipendenza) | Stub locale consigliato durante lo sviluppo |
| :--- | :--- | :--- | :--- |
| **1. Blockchain & ZK** | `CertificateRegistry.sol` (90gg), `TLSNotaryZKTLSAdapter.sol` (BCS 54B + Merkle proof), `zk-prover` (Go 1.27), `zk-notary` (`tlsn/notary-server:v0.1.0-alpha.12`) | Besu QBFT (`:8545`), `ZKTLS_MODE=mock \| tlsnotary` | `MockZKVerifier` + `ZKTLS_MODE=mock` |
| **2. Auth, Gateway, RPC Proxy & Web** | `auth` (`:8443`), `gateway` (`/api/v1/*`), `rpc-proxy` (`:8546`), UI Svelte 5 + `viem` | `identity-db`, `verifier`, `oracle`, `/rpc` (`rpc-proxy`) | Mock HTTP su `verifier/oracle` per provare UI login, submit e verifica |
| **3. Verifier, SBOM & Analizzatori** | `verifier`, `sbom-gen`, `sast`, `dast`, `dast-target`, `llm` (+ Shieldstral) | GitHub HTTPS, Gemini API, `oracle` (`POST /v1/jobs`, `PATCH /v1/jobs/{id}`, `POST /v1/oracle/attest`) | Mock HTTP OpenAI per Shieldstral (come in [guardrail_test.go](../../src/services/analyzers/llm/guardrail_test.go)) |
| **4. Oracle, Monitor & PRISM** | `oracle` (incl. watchdog/reaper), `monitor` (`enforce` + `revoke`), `docs/formal/*.pm` | `certificate-db`, `zk-prover`, `CertificateRegistry.sol` | Fixture firmate Ed25519 in Go (come in [enforcer_test.go](../../src/services/monitor/enforcer_test.go)) |
