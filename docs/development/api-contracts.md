# Contratti delle API Pubbliche, Interne (mTLS) & RPC Blockchain — `eth-adam`

Documento contrattuale di riferimento per lo sviluppo in parallelo degli **11 microservizi Go**, dei **2 servizi Rust** `zk-prover` e `zk-notary` (crate `tlsn` `v0.1.0-beta.1`), degli smart contract Solidity e del frontend Svelte 5.

- Specifica formale delle API pubbliche (OpenAPI 3.1.0): [openapi.yaml](./openapi.yaml)
- Specifica formale delle API interne mTLS, sandbox & RPC (OpenAPI 3.1.0): [openapi-internal.yaml](./openapi-internal.yaml)
- Schemi database PostgreSQL 19: [old/database.md](./old/database.md) (documento superato; lo schema in uso è in [init-identity.sh](../../deploy/postgres/init-identity.sh) e [init-cert.sh](../../deploy/postgres/init-cert.sh))
- Architettura, UML e threat traceability: [architecture.md](./architecture.md)
- Piano di suddivisione del lavoro e milestone (4 membri): [old/work-division.md](./old/work-division.md) (documento superato)

---

## 1. Convenzioni Trasversali di Sicurezza, RBAC & Trasporto

### 1.1 Canale Esterno (`Browser -> Caddy -> Gateway`)
- **Trasporto & Proxy**: Caddy ([Caddyfile](../../deploy/proxy/Caddyfile)) termina HTTPS su `:8443`, applica a **tutte** le risposte i security header globali (`HSTS`, `X-Content-Type-Options`, `X-Frame-Options: DENY`, `Referrer-Policy`, `COOP`, `CORP`, `Permissions-Policy`), limita i payload (`1MB` su `/api/*`, `16KB` su `/rpc`) e instrada `/api/*` verso `gateway:8080`, `/rpc` verso `rpc-proxy:8546` (read-only su `besu-node-1:8545`, con failover su `besu-node-2:8545`), tutto il resto verso `web:3000`. La `Content-Security-Policy` è `default-src 'none'; frame-ancestors 'none'` sulle sole rotte `/api/*` e `/rpc`; quella dell'HTML la emette SvelteKit con un nonce per richiesta (opzione `csp` in `vite.config.ts`) e Caddy non la sovrascrive.
- **Sessioni (`AC-INT-LOGIN-01`)**: cookie firmato `__Host-session` con attributi `Path=/; HttpOnly; Secure; SameSite=Strict`. Nessun JWT in `localStorage` o `sessionStorage`.
- **Matrice RBAC Pubblica**:
  - **`DEVELOPER`**: registrazione/login (`AAL1` password o `AAL2` WebAuthn Passkey), gestione esclusiva dei propri job (`/api/v1/jobs*`), notifiche in-app di ri-verifica (`/api/v1/notifications*`), revoca dei propri certificati (`POST /api/v1/certificates/{certHash}/revoke` — richiede obbligatoriamente **`AAL2`**, altrimenti `403 STEP_UP_REQUIRED`), ricerca ed elenco certificati.
  - **`REQUESTER`**: può **esclusivamente** consultare e scaricare certificati e SBOM sanitizzati fornendo **URL canonico + commit SHA** (`GET /api/v1/certificates/lookup?repoUrl=...&commitSha=...`) oppure il `certHash` esatto (`/{certHash}`, `/{certHash}/metadata`, `/{certHash}/sbom`). Non può enumerare l'intero database (`GET /api/v1/certificates` riservato a `DEVELOPER`). Riceve **`403 FORBIDDEN`** su `/api/v1/jobs*`, `/api/v1/notifications*` e `/revoke`.
- **Rate Limiting (`AC-EXT-CERT-04`)**: applicato nel `gateway` per-IP e per-sessione sugli endpoint esposti (`register`, `login`, WebAuthn, `prepare`, `confirm`, `revoke`; per IP e per sessione in due contatori distinti, così un'ondata di IP non blocca chi è autenticato), restituendo HTTP `429 RATE_LIMITED` con `Retry-After`. Caddy applica i limiti di dimensione del body.
- **Protezione CSRF / Fetch Metadata**: ogni richiesta mutante (`POST`, `PUT`, `PATCH`, `DELETE`) su `/api/v1/*`, **`login` e `register` compresi** (un login cross-site è login CSRF), deve avere `Sec-Fetch-Site` `same-origin` oppure `none`, altrimenti `403 FORBIDDEN`. Il cookie di sessione è inoltre `SameSite=Strict`; non esiste un token double-submit. I client a riga di comando devono mandare l'header da sé (`Sec-Fetch-Site: none`).
- **Gestione PAT GitHub**: il token `githubToken` opzionale viaggia **solo via HTTPS/mTLS in RAM**, non viene mai salvato su PostgreSQL né stampato nei log (`access log` o `internal-error`), e viene azzerato prima del dispatch ai worker di analisi.
- **Polling asincrono e `Retry-After`**: su `GET /api/v1/jobs/{jobId}` finché `state` non è terminale (`CERTIFIED`, `REJECTED`, `EXPIRED`, `REVOKED`), `gateway` imposta l'header `Retry-After` (`3` secondi). Sulle risposte `429` e `503` di un servizio interno `gateway` inoltra `Retry-After` solo se è un intero tra `1` e `3600`.
- **Error Masking (`AC-EXT-LOGIN-02`)**: tutte le risposte di errore JSON usano esclusivamente [errors.go](../../src/services/pkg/errors/errors.go):
  ```json
  {
    "error": "Messaggio generico sicuro per l'utente",
    "code": "MACHINE_ERROR_CODE"
  }
  ```

### 1.2 Canale Interno (`mTLS` su reti `internal: true`)
- **TLS 1.3 Mutuo Obbligatorio e fail-closed**: tutti i servizi interni espongono `:8443` con TLS 1.3 e `ClientAuth: RequireAndVerifyClientCert` contro `ca.crt` generata da [setup.sh](../../deploy/scripts/setup.sh) (ogni container monta solo la propria coppia `<svc>.crt`/`.key` in `./certs/<svc>/`, mai `ca.key`). I servizi Go usano [mtls.go](../../src/services/pkg/mtls/mtls.go): senza `TLS_CERT_DIR` `RequireMTLSOrDevOverride()` fa terminare il processo, salvo `ALLOW_INSECURE_DEV_HTTP=true`, che esiste **solo per i test unitari** e non va mai impostata in Compose. I servizi Rust (`zk-prover`, `zk-notary`) implementano lo stesso contratto con `rustls`.
- **Eccezione unica, TLS 1.2**: `oracle` apre un secondo listener `:8444` (`ORACLE_BUNDLE_TLS12_ADDR`, rete `oracle-net`) con `MinVersion = MaxVersion = TLS 1.2`, cipher suite `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256`, certificato client obbligatorio con `CN=zk-prover`; serve **solo** `GET /v1/oracle/jobs/{jobId}/verification-bundle`, perché il motore MPC-TLS di `tlsn` non parla TLS 1.3. La rotta non esiste su `:8443`.
- **Verifica identità chiamante (Least Privilege)**: ogni servizio applica `mtls.RequireClientCN(allowedCNs, ...)` verificando che il `CommonName` del certificato client rientri tra i soli chiamanti autorizzati in matrice (fail-closed `403 FORBIDDEN`).
- **Timeout HTTP configurabili**: [mtls.go](../../src/services/pkg/mtls/mtls.go) legge `HTTP_WRITE_TIMEOUT` (default `60s`) per supportare analisi lunghe (`sbom-gen`: `150s`, `sast-analyzer`: `210s`, `dast-analyzer`: `330s`, `llm-analyzer`: `150s`, `oracle`: `180s`; anche `gateway`, sul lato esterno, con `110s`). Le chiamate di `gateway` ai servizi interni durano al massimo `30s`, la revoca `100s`.
- **Correlazione**: `gateway` genera o propaga `X-Request-ID` (UUIDv4) verso tutti i microservizi.
- **Healthcheck condiviso (`GET /healthz`)**: gli 11 microservizi Go espongono automaticamente `GET /healthz` tramite `mtls.ServeService` (`{ "status": "ok", "service": "<serviceName>" }`, con `engineVersion` e `rulesetHash` sui 4 motori di analisi); i 2 servizi Rust espongono `GET /healthz` con `mode` (`zk-prover`: `mock|tlsnotary|noir`; `zk-notary`: `tlsnotary` e `notary_address`).
- **Sanitizzazione Input & Anti-SQLi (`CWE-89`)**: ogni body JSON viene decodificato con `http.MaxBytesReader`, validato tramite [validate.go](../../src/services/pkg/validate/validate.go) rifiutando byte nulli `\x00` e caratteri di controllo non ammessi, e salvato esclusivamente tramite query SQL parametrizzate (`pgx/v5`).

### 1.3 Tabella Codici Errore Standard

| HTTP Status | `code` | Significato e comportamento |
| :--- | :--- | :--- |
| `400` | `BAD_REQUEST` / `INVALID_JSON` | Payload malformato, superato `MaxBytesReader` o campo mancante. |
| `400` | `INVALID_REPO_URL` | URL non conforme a `https://github.com/<owner>/<repo>` o blocco SSRF. |
| `400` | `INVALID_COMMIT_SHA` | `commitSha` non esattamente 40 caratteri esadecimali lowercase. |
| `400` | `UNSAFE_INPUT` | Rilevati byte nulli (`\x00`) o caratteri di controllo non ammessi. |
| `401` | `UNAUTHORIZED` | Credenziali errate o cookie `__Host-session` assente/scaduto. |
| `403` | `FORBIDDEN` / `STEP_UP_REQUIRED` | Ruolo insufficiente, ownership violata, CN mTLS errato, controllo Fetch Metadata fallito oppure operazione critica (`/revoke`) tentata in `AAL1` (richiede step-up WebAuthn `AAL2`). |
| `404` | `NOT_FOUND` | Job, certificato o SBOM inesistente. |
| `409` | `CONFLICT` / `JOB_STATE_CONFLICT` / `SANDBOX_BUSY` | Utente già esistente, certificato già revocato, transizione di stato non valida o sandbox `dast-target` occupata. |
| `412` | `SAFETY_VIOLATION` | Il Runtime Enforcement Monitor ha bloccato l'ancoraggio su Besu (solo interno `monitor <-> oracle`). |
| `422` | `BREACHED_PASSWORD` | Password presente nel dataset HIBP (`AC-EXT-LOGIN-01`). |
| `422` | `REPO_NOT_ACCESSIBLE` | Repository o commit non accessibile su GitHub: assente, privato senza PAT valido, vuoto o commit inesistente. |
| `422` | `COMMIT_NOT_ON_DEFAULT_BRANCH` | Il commit non è raggiungibile dal branch di default. |
| `422` | `TARGET_NOT_STARTABLE` | L'applicazione non si avvia nella sandbox DAST (solo interno `dast-target` -> `dast-analyzer`, con `reason`). |
| `422` | `PROMPT_INJECTION_DETECTED` | Shieldstral ha rilevato un tentativo di *prompt injection* (`score >= threshold`). Non usato da `llm-analyzer`, che firma un `FAIL` (§3.6). |
| `429` | `RATE_LIMITED` | Superata la soglia di richieste per IP/sessione. |
| `502` | `GUARDRAIL_ERROR` | Shieldstral non raggiungibile o risposta ambigua (*fail-closed*). Non usato da `llm-analyzer`, che firma un `ERROR` (§3.6). |
| `502` | `UPSTREAM_ERROR` | Errore su GitHub API, Besu o microservizio a valle. |
| `503` | `SERVICE_UNAVAILABLE` | Dipendenza critica non pronta (DB, `zk-prover` con configurazione/file mancanti in `tlsnotary` o `noir`, o con una prova `noir` già in corso) oppure servizio occupato. |

---

## 2. Indice API Pubbliche (`Browser -> Gateway`, `/api/v1/*`)

Lo schema esatto dei request/response body è definito in [openapi.yaml](./openapi.yaml).

| Metodo & Path | Auth & Ruolo | Scopo & Note principali | Status |
| :--- | :--- | :--- | :--- |
| `GET /api/v1/healthz` | Pubblica | Stato del Gateway (`Edge -> Gateway`). | `200`, `503` |
| `POST /api/v1/auth/register` | Pubblica + CSRF | Registra `DEVELOPER` o `REQUESTER`; verifica HIBP k-anonymity + Argon2id. | `201`, `400`, `403`, `409`, `422`, `429`, `503` |
| `POST /api/v1/auth/login` | Pubblica + CSRF | Verifica password, scrive `auth_audit_log`, imposta `__Host-session`. | `200`, `400`, `401`, `403`, `429`, `503` |
| `POST /api/v1/auth/logout` | Cookie + CSRF (`ALL`) | Invalida sessione su Identity DB e azzera `__Host-session`. | `204`, `401`, `403` |
| `GET /api/v1/auth/me` | Cookie (`ALL`) | Profilo, ruolo, `aal` (`AAL1\|AAL2`) e `hasPasskey` dell'utente autenticato. | `200`, `401` |
| `POST /api/v1/auth/webauthn/register/begin` | Cookie + CSRF (`ALL`) | Inizia registrazione Passkey WebAuthn/FIDO2 (TPM/Secure Enclave). | `200`, `401`, `403`, `429`, `503` |
| `POST /api/v1/auth/webauthn/register/finish` | Cookie + CSRF (`ALL`) | Completa registrazione Passkey, eleva la sessione a `AAL2` e imposta/aggiorna `__Host-session`. | `200`, `400`, `401`, `403`, `429`, `503` |
| `POST /api/v1/auth/webauthn/login/begin` | Pubblica / Cookie + CSRF (`ALL`) | Inizia login passwordless o step-up WebAuthn da sessione `AAL1` (`userVerification: required`). | `200`, `400`, `403`, `404`, `429`, `503` |
| `POST /api/v1/auth/webauthn/login/finish` | Pubblica / Cookie + CSRF (`ALL`) | Verifica asserzione TPM/Secure Enclave, emette/eleva sessione `AAL2` e imposta `__Host-session`. | `200`, `400`, `401`, `403`, `429`, `503` |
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
| `POST /api/v1/certificates/{certHash}/revoke` | Cookie + CSRF (`DEVELOPER` owner + **`AAL2`**) | Revoca certificato su DB + `revokeCertificate()` on-chain via `oracle -> monitor`; `403 STEP_UP_REQUIRED` se sessione solo `AAL1`. | `200`, `400`, `401`, `403`, `404`, `409`, `429`, `502`, `503` |

---

## 3. Contratti Interni mTLS tra Microservizi

### 3.1 `auth` (`:8443`, rete `auth-net`, caller ammessi: `gateway`)
- **Timeout**: `5s` | **Max Body**: `32 KiB`
- **`POST /v1/auth/register`**
  - Request: `{ "username": "alice", "email": "alice@example.org", "password": "...", "role": "DEVELOPER", "clientIpHash": "<64-hex, opzionale>" }`
  - Response `201`: `{ "userId": "...", "username": "alice", "email": "alice@example.org", "role": "DEVELOPER", "active": true, "createdAt": "2026-12-16T18:00:00Z" }`
  - Errori: `400 UNSAFE_INPUT`, `409 CONFLICT`, `422 BREACHED_PASSWORD`.
- **`POST /v1/auth/login`**
  - Request: `{ "identifier": "alice", "password": "...", "clientIpHash": "<64-hex>" }`
  - Response `200`: `{ "sessionToken": "<opaque-token>", "expiresAt": "...", "user": { ... } }` (firmato HMAC con `SESSION_SIGNING_KEY` per `__Host-session`).
  - Effetto collaterale obbligatorio: insert append-only in `auth_audit_log` su successo e fallimento.
- **`POST /v1/auth/logout`**
  - Request: `{ "sessionToken": "<opaque-token>", "clientIpHash": "<64-hex, opzionale>" }` -> Response `204`.
- **`POST /v1/auth/verify-session`**
  - Request: `{ "sessionToken": "<opaque-token>" }` -> esegue `JOIN users` verificando `sessions.expires_at > NOW() AND users.active = TRUE` -> Response `200`: `{ "valid": true, "user": { ... }, "aal": "AAL1|AAL2", "hasPasskey": true }` oppure `401 UNAUTHORIZED`.
- **WebAuthn (`AAL2`)**: `POST /v1/auth/webauthn/register/{begin,finish}`, `POST /v1/auth/webauthn/login/{begin,finish}` (caller: `gateway`).
- **IP nell'audit**: `clientIpHash` è lo SHA-256 dell'IP del client, calcolato da `gateway` (anche per `register` e `logout`). `auth` applica a ogni hash ricevuto l'HMAC-SHA256 con `AUDIT_IP_SALT` prima di scriverlo in `auth_audit_log`.
- **Origine web**: `auth` legge `WEB_ORIGIN` per le verifiche WebAuthn (RP ID e origini ammesse).

### 3.2 `verifier` (`:8443`, rete `verifier-net`, caller ammessi: `gateway`)
- **Timeout sync API**: `15s` (risoluzione GitHub) | **Max Body**: `64 KiB`
- **`POST /v1/jobs/resolve`**
  - Request: `{ "userId": "...", "repoUrl": "https://github.com/owner/repo", "commitSha": "<opzionale 40-hex>", "githubToken": "<opzionale, solo RAM>" }`
  - Chiama GitHub API (in RAM), quindi persiste il job tramite `oracle POST /v1/jobs`. Si accettano solo commit raggiungibili dal branch di default.
  - Errori: `422 REPO_NOT_ACCESSIBLE`, `422 COMMIT_NOT_ON_DEFAULT_BRANCH`; `503 SERVICE_UNAVAILABLE` con `Retry-After` se GitHub limita le richieste.
  - Response `200`: `{ "jobId": "...", "canonicalRepoUrl": "https://github.com/owner/repo", "owner": "...", "repo": "...", "commitSha": "<40-hex>", "commitMessage": "...", "committedAt": "...", "confirmationExpiresAt": "...", "state": "AWAITING_CONFIRMATION" }`
- **`POST /v1/jobs/{jobId}/confirm`**
  - Request: `{ "userId": "...", "confirmedCommitSha": "<40-hex>", "githubToken": "<opzionale, solo RAM>", "dastEntrypoint": "<opzionale>" }`
  - Legge il job da `oracle GET /v1/jobs/{jobId}`, verifica `state == AWAITING_CONFIRMATION`, `commitSha == confirmedCommitSha`, `now < confirmationExpiresAt` e ownership `userId`.
  - Aggiorna stato via `oracle PATCH /v1/jobs/{jobId}` (`FETCHING` -> `ANALYZING` -> `AGGREGATING`, oppure `REJECTED`; da `PROVING` in poi lo stato lo cambia `oracle`). Con `AGGREGATING` manda `details.injectionDetected`. L'istante della conferma (`details.confirmedAt`) lo scrive `oracle`, non il `verifier`.
  - Avvia in background: lettura della visibilità del repository (`GET /repos/{owner}/{repo}`; campo assente o errore -> `private`), download dello snapshot (vedi *Snapshot e `sourceDigest`* sotto), token azzerato dalla RAM, calcolo `sourceDigestSHA256`, esecuzione parallela `sbom-gen` + `sast-analyzer` + `dast-analyzer`; `llm-analyzer` parte appena finiscono SBOM e SAST, senza attendere la DAST, con `sastAttestation`, `sastRawReportJson` e tutti i file `source: true` del report SAST. Un `FAIL` o un `ERROR` non ferma le altre analisi. Se tutte le attestazioni arrivano, il `verifier` ne controlla `jobId`, `commitSha`, `sourceDigest`, `kind` e hash del report e le inoltra senza modifiche a `oracle POST /v1/oracle/attest` (anche con `FAIL`/`ERROR`: il rifiuto lo registra `oracle`); se ne manca una, il job va in `REJECTED`. Segue la rimozione finale garantita di `/work/shared-snapshots/<jobId>` (oltre a cleanup allo startup dei residui orfani).
  - Tutto si chiude 15 s prima di `MONITOR_ANALYSIS_TIMEOUT` (stesso valore di `oracle` e `monitor`, default `1020s`), contato dalla conferma; a `attest` sono riservati gli ultimi 190 s (al massimo un quarto del totale), quindi con 900 s download e analisi ne hanno 695. L'attesa di una risposta di `attest` è di 190 s. Gli analizzatori si ritentano su `502`/`503` (al massimo 4 tentativi, rispettando `Retry-After`); `attest` solo su `503` (prover occupato o artefatti non salvati: il job è tornato in `AGGREGATING`, salvo errore del database, §3.8), mai su `502`, che arriva quando l'esito dell'ancoraggio è ancora incerto o non si riesce a registrarlo: il job resta in `MONITOR_CHECK` e lo chiude il riconciliatore di `oracle` (§3.8).
  - Response `202`: `JobSummary` con `state: "FETCHING"`.
  - **Snapshot e `sourceDigest` (`AC-INT-CODE-02`)** — requisito della Track del `verifier`; l'immagine è `distroless` (niente `git`) e il volume `/work/shared-snapshots` è reso scrivibile all'utente `65532` dal job one-shot `snapshots-init`:
    1. **Download in Go puro** del tarball HTTPS del commit (`GET /repos/{owner}/{repo}/tarball/{commitSha}`, stesse credenziali del PAT per i repo privati) con `archive/tar` + `compress/gzip`, limiti anti zip-bomb (byte, numero di file, profondità) e anti path-traversal, in `/work/shared-snapshots/<jobId>`. Nessun hook, submodule o LFS: non c'è `git`.
    2. **`VerifyGitTree(root, entries)`** ([gittree.go](../../src/services/pkg/crypto/gittree.go)): il tarball GitHub **omette i file marcati `export-ignore`** (e riscrive quelli `export-subst`), quindi da solo permetterebbe di nascondere codice all'analisi. Il `verifier` scarica l'albero Git del commit (`GET /repos/{owner}/{repo}/git/trees/{commitSha}?recursive=1`; `"truncated": true` -> `ERROR`) e lo confronta con la cartella estratta: l'insieme dei path deve essere identico, i soli modi ammessi per i file sono `100644` e `100755` (symlink `120000` e submodule `160000` -> errore) e per ogni file lo SHA-1 `blob <size>\0<contenuto>` deve coincidere con quello dichiarato (SHA-1 qui è l'identificatore degli oggetti Git, non una scelta crittografica nostra). **Nessun analizzatore parte prima che il controllo passi**; qualunque differenza -> `ERROR` fail-closed. Limite noto: i repository con conversioni di fine riga in `.gitattributes` possono essere rifiutati.
    3. **`ComputeSourceDigest(root)`** ([sourcedigest.go](../../src/services/pkg/crypto/sourcedigest.go)): visita ricorsivamente `root` ignorando la sola voce `.git` alla radice, **rifiuta con errore** symlink, submodule/gitlink e file non regolari, ordina i path relativi POSIX (`/`) byte per byte e calcola `SHA-256` sullo stream canonico `relPath + "\x00" + decimalSize + "\x00" + fileBytes + "\n"`. Il risultato è `sourceDigestSha256` (64 hex minuscoli). Lo ricalcolano indipendentemente `verifier` e gli analizzatori su `verifier-net` (`oracle` non vede i sorgenti: l'isolamento di `oracle-net` non viene rotto).
    4. **Verifica autonoma del `REQUESTER`**: [scripts/compute-source-digest.sh](../../scripts/compute-source-digest.sh) calcola lo stesso identico valore su una cartella (`scripts/compute-source-digest.sh <directory>`) o su un tarball locale (`--tarball <file.tar.gz>`; il tarball GitHub omette i file `export-ignore`, quindi in caso di differenza va usato un clone). Il clone va fatto con `git -c core.autocrlf=false clone ...` e checkout del `commitSha`, altrimenti i byte dei file (e il digest) cambiano. Richiede solo `python3`.
- **`POST /v1/jobs/{jobId}/cancel`**
  - Request: `{ "userId": "..." }` -> verifica ownership e aggiorna `oracle PATCH /v1/jobs/{jobId}` -> Response `200`: `JobSummary` (`state: "REJECTED"`).

### 3.3 `sbom-gen` (`:8443`, rete `verifier-net`, caller ammessi: `verifier`)
- **Timeout**: `150s` (`HTTP_WRITE_TIMEOUT=150s`) | **Max Body**: `64 KiB` | **Snapshot**: `/work/shared-snapshots/<jobId>` (`RO`)
- **Limiti del container**: `mem_limit: 2g`, `pids_limit: 512`, `/tmp` di 512 MiB
- **Pipeline a 3 passaggi**: (1) validazione pre-flight manifest/lockfile (`MC-CLU-SBOM-01` -> `unpinnedDependencies`); (2) generazione CycloneDX 1.6 canonico + rilevamento hash vendored code (`AC-INT-SBOM-01`); (3) scansione offline CVE con Trivy (`--skip-db-update --offline-scan` -> `cveFindings`).
- **`GET /healthz`**: riporta anche `engineVersion` e `rulesetHash`, letti dal `verifier` per il sync delle versioni (§3.8).
- **Firma**: `sbom-gen` firma con `SIGNING_KEY_PATH` (`sbom.key`) un'attestazione `kind=SBOM` con `reportHashSha256 = sbomHashSha256` e `verdict = sbomVerdict`, per ogni verdetto. Senza chiave il servizio non parte. Il `verifier` controlla che corrisponda al job e alla SBOM ricevuta, poi la inoltra a `oracle`.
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
      "attestation": { "kind": "SBOM", "verdict": "PASS", "reportHashSha256": "<sbomHashSha256>", "signature": "<base64 Ed25519>", "...": "come le altre AnalyzerAttestation" },
      "vendoredMatches": [
        { "filePath": "vendor/crypto_lib.py", "matchedLibrary": "cryptography", "fileSha256": "<64-hex>" }
      ]
    }
    ```
  - Una generazione alla volta: con la coda esaurita risponde `503`, da ritentare.
  - Regola sicurezza (`AC-INT-SBOM-01`, `MC-CLU-SBOM-01`): `vendoredCodeDetected == true` viene registrato nella SBOM, nel `CertificateDocument` e nei metadati/contesto LLM come avviso esplicito senza bloccare da solo la certificazione; dipendenze non pinnate prive di lockfile o CVE `HIGH`/`CRITICAL` producono invece `sbomVerdict: "FAIL"` (bloccante sia in `oracle` sia in `monitor`).

### 3.4 `sast-analyzer` (`:8443`, rete `verifier-net`, container analisi `--network=none`, caller ammessi: `verifier`)
- **Timeout**: `210s` (`HTTP_WRITE_TIMEOUT=210s`) | **Max Body**: `64 KiB` | **Flag imposti (`AC-INT-CERT-02`)**: `semgrep --disable-nosem --json` e `bandit -r --ignore-nosec -f json`
- **Limiti del container**: `mem_limit: 2g`, `pids_limit: 512`, `/tmp` di 512 MiB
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
  - `rawReportJson` contiene anche `files`: `[{ "path", "sha256", "source" }]` per ogni file dello snapshot. `sha256` è quello dei
    byte originali, `source` è `true` per il codice nei linguaggi coperti. `llm-analyzer` lo usa per verificare i `codeFiles`.

### 3.5 `dast-analyzer` (`:8443`, reti `verifier-net` + `dast-sandbox-net`, caller ammessi: `verifier`)
- **Perimetro v1**: **webapp Python** eseguita dal sidecar dedicato `dast-target` su `dast-sandbox-net` (`internal: true`).
- **Timeout**: `330s` (`HTTP_WRITE_TIMEOUT=330s`) | **Max Body**: `64 KiB`
- **Serializzazione concorrenza**: `dast-analyzer` applica un semaforo FIFO a singolo slot (`serializeDAST`, `chan struct{}, 1`) oltre a `mtls.RequireClientCN(["verifier"])`, accodando eventuali job simultanei entro la scadenza del contesto HTTP (`503 SERVICE_UNAVAILABLE` se scade l'attesa).
- **`POST /v1/analyze/dast`**
  - Request: `{ "jobId": "...", "snapshotPath": "/work/shared-snapshots/<jobId>", "commitSha": "<40-hex>", "sourceDigestSha256": "<64-hex>", "targetProfile": "python-webapp", "dastEntrypoint": "<opzionale>" }`
  - Sequenza: acquisisce lo slot singolo, verifica il `sourceDigest` dello snapshot, attende un container `dast-target` nuovo (`status: "idle"` con un `bootId` mai usato), gli invia lo snapshot come tar, avvia l'applicazione, esegue OWASP ZAP (Automation Framework, senza demone) contro `http://dast-target:8000`, chiama sempre in `defer` `POST /v1/sandbox/stop` e firma `AnalyzerAttestation` Ed25519.
  - Response `200`: `{ "attestation": ..., "alerts": [...], "rawReportJson": "<base64>" }`. `reportHashSha256` copre `rawReportJson`: JSON canonico con report di ZAP, `alerts` normalizzati, `problems`, `target`, `coverage` e `confinement`.
  - **Verdetto** (precedenza `ERROR` > `FAIL` > `PASS`):

    | Esito | Condizione |
    | :--- | :--- |
    | `ERROR` | target Python non avviabile (motivo in `problems`), caduto durante la scansione o senza risposte utili; ZAP fallito, con errori interni o non finito in 150 s; risposta senza il nonce del job; OpenAPI con riferimenti esterni |
    | `FAIL` | almeno un alert ZAP con rischio `High` (o non riconosciuto), qualunque confidenza tranne `False Positive` |
    | `PASS` | tutto il resto; `Medium`, `Low` e `Informational` restano nel report, non bloccanti |

  - `502 UPSTREAM_ERROR`, senza attestazione: guasto dell'infrastruttura prima di eseguire codice del repository (sandbox irraggiungibile o non riavviata). `503`: coda scaduta, ritentare.
  - ZAP gira confinato con Landlock e seccomp (niente chiavi né snapshot, nessun socket di rete oltre al TCP, e solo verso un proxy locale che ammette solo `dast-target:8000`). Senza Landlock il servizio non parte, salvo `ALLOW_UNCONFINED_ZAP=true`.

### 3.5.1 `dast-target` (`:8081`, rete `dast-sandbox-net`, caller ammessi: `dast-analyzer`, zero `docker.sock`)
- Container fisso non-root (`read_only: true`, `cap_drop: [ALL]`, `internal: true`) **senza volumi**: riceve solo lo snapshot del job corrente e lo scrive nel proprio `tmpfs` (`/tmp`, 256 MiB).
- **Un container, un job (`sandboxSlot`)**: dopo `stop` il processo principale esce e Docker riavvia il container (`restart: unless-stopped`), con processi e `tmpfs` nuovi. `bootId` identifica l'istanza; un secondo job sulla stessa istanza riceve **`409 SANDBOX_BUSY`**. Il container vive almeno 10,5 s (backoff di Docker) e un job al massimo 300 s.
- **`GET /v1/sandbox/status`** -> `{ "status": "idle|loading|loaded|starting|running|exited|draining", "bootId": "...", "jobId": "...", "connectErrors": 0 }`.
- **`PUT /v1/sandbox/{jobId}/snapshot?sourceDigestSha256=<64-hex>`** (`application/x-tar`, solo file regolari, max 100 MiB e 20.000 file): estrae, ricalcola il `sourceDigest` e risponde `400` se non coincide.
- **`POST /v1/sandbox/start`**: `{ "jobId": "...", "sourceDigestSha256": "<64-hex>", "nonce": "...", "entrypoint": "<opzionale>" }`. Ordine discovery target Python: `entrypoint` esplicito -> `.eth-adam.json` (`{ "entrypoint": "percorso.py:oggetto" }`) -> `app.py`/`main.py`/`wsgi.py`/`asgi.py` nella radice, sempre con `requirements.txt` o `pyproject.toml`. L'applicazione è pronta quando `/` risponde con stato < 500 entro 45 s. Risponde `200` con `target` (entrypoint, framework, rotte, avvisi, versioni installate) oppure `422 TARGET_NOT_STARTABLE` con `reason`.
- **`:8000`** è del servizio di controllo, che inoltra all'applicazione su loopback e aggiunge a ogni risposta `X-Eth-Adam-Nonce` con il nonce del job.
- **`POST /v1/sandbox/stop`**: `{ "jobId": "..." }` -> verifica ownership `jobId`, termina tutti i processi, risponde `200` e fa ripartire il container.

### 3.6 `llm-analyzer` (`:8443`, reti `verifier-net` + `egress-net`, caller ammessi: `verifier`)
- **Timeout**: `150s` (`HTTP_WRITE_TIMEOUT=150s`) | **Max Body**: `16 MiB` | **Payload per il modello**: al massimo `512 KiB`
- **`POST /v1/analyze/llm`**
  - Request ([LLMAnalysisRequest](../../src/services/pkg/schema/types.go)):
    ```json
    {
      "jobId": "...",
      "commitSha": "<40-hex>",
      "sourceDigestSha256": "<64-hex>",
      "repoVisibility": "private",
      "vendoredCodeDetected": false,
      "codeFiles": [
        { "path": "app.py", "language": "python", "content": "<file originale, byte per byte>" }
      ],
      "sastAttestation": { "...": "AnalyzerAttestation ricevuta da sast-analyzer" },
      "sastRawReportJson": "<base64, gli stessi byte ricevuti da sast-analyzer>"
    }
    ```
    `codeFiles` contiene **tutti** i file con `source: true` nell'elenco `files` del report SAST, senza stripping. `repoVisibility` è il
    campo `private` di GitHub, senza valore predefinito. Verdetto e finding SAST si leggono solo dal report firmato.
  - Flusso obbligatorio *fail-closed*:
    1. Verifica di firma, job, commit, `sourceDigest`, età (24 h) e hash del report SAST, poi dello SHA-256 di ogni `codeFile`.
    2. Scelta del modello: `private` solo al modello locale (`LOCAL_LLM_BASE_URL`), a Gemini soltanto se il locale non è configurato e
       `ALLOW_GEMINI_PRIVATE_REPOS=true` (valore predefinito in Compose); `public` a Gemini, o al locale se Gemini non è configurato. Mai un ripiego dopo un guasto.
    3. Commenti e stringhe tolti con Tree-sitter (Python, JavaScript, TypeScript, TSX, Bash), percorsi sostituiti da alias, `message` e
       `snippet` dei finding esclusi.
    4. `BuildGuardedPayload` serializza codice e finding con `json.Marshal` (che escapa `<`, `>` e `&`) dentro
       `<UNTRUSTED_CODE_JSON>` e `<UNTRUSTED_SAST_EVIDENCE_JSON>`: un file non può chiudere il blocco.
    5. **Shieldstral-1.0-3B locale** (`GUARDRAIL_BASE_URL`) valuta tutto il payload, a finestre sovrapposte.
    6. Solo dopo il via libera di Shieldstral, chiamata al modello con output JSON a schema stretto e firma dell'attestazione.
  - Esiti:

    | Caso | Risposta |
    |---|---|
    | richiesta non valida; evidenze SAST o file alterati, sconosciuti o ripetuti | `400` |
    | servizio occupato o limite di richieste del modello (`429`) | `503`, da ritentare |
    | prompt injection (`score >= GUARDRAIL_INJECTION_THRESHOLD`) | `200`, `FAIL` firmato, `injectionDetected: true` |
    | SAST `FAIL`, modello `FAIL` o finding `HIGH`/`CRITICAL` del modello | `200`, `FAIL` firmato |
    | SAST `ERROR`, sorgente mancante o in un linguaggio non supportato, payload oltre il limite, nessun modello ammesso, Shieldstral non raggiungibile, modello in errore, rifiuto o risposta non conforme | `200`, `ERROR` firmato |
    | tutto superato | `200`, `PASS` firmato |

  - Response `200`: `{ "attestation": AnalyzerAttestation, "injectionDetected": false, "guardrailScore": 0.04, "findings": [...], "rawReportJson": "<base64>" }`.
    Senza screening `guardrailScore` vale `1`. `engineVersion` è il modello riportato dall'API; senza risposta del modello è
    `guardrail:<modello>` (injection) o `none`. `/healthz` riporta sempre il modello dello stesso backend: il sync va fatto da lì.
  - **Invariante non-override (`AC-INT-CERT-01`)**: `LLM` può confermare o aggravare il rischio (`PASS -> FAIL`), ma un `PASS` dell'LLM non può mai annullare un `FAIL` della SAST.

### 3.7 `zk-prover` & `zk-notary` (Rust, `tlsn` `v0.1.0-beta.1`) (`:8443`, rete `oracle-net`, zero `egress-net`)
Workspace Rust `src/services/{zk-common,zk-prover,zk-notary}` (edition 2024, Rust `1.95`, `Cargo.lock` committato), immagine `src/services/zk.Dockerfile` (`rust:1.95-bookworm` -> `gcr.io/distroless/cc-debian12:nonroot`, `ARG SERVICE`). Entrambi i servizi: mTLS TLS 1.3 con `RequireAndVerifyClientCert`, `CN` del certificato client verificato contro `ca.crt` (fail-closed, `403 FORBIDDEN`), `/healthz` accessibile per l'healthcheck, nessun header o segreto condiviso: l'autenticazione tra servizi è solo mTLS con verifica del `CN`.

- **`zk-prover` (`https://zk-prover:8443`, caller: solo `oracle`)**
  - **Variabili**: `SERVICE_ADDR`, `SERVICE_NAME`, `TLS_CERT_DIR`, `KEYS_DIR` (`./keys/pub` in modalità `noir`), `ZKTLS_MODE` (`mock` | `tlsnotary` | `noir`, altro valore -> il servizio non parte), `ZK_NOTARY_URL`, `ZK_NOTARY_ADDRESS`, `ORACLE_BUNDLE_URL` (`https://oracle:8444`), `CHAIN_ID` (`BESU_CHAIN_ID`).
  - **`GET /healthz`** -> `{"status":"ok","service":"zk-prover","mode":"mock|tlsnotary|noir"}`.
  - **`POST /prove`** — body max `32 KiB` (`413`), validazione strict: `commit_sha` 40 hex, `source_digest`/`cert_hash`/`sbom_hash` 64 hex, anti-traversal su `owner`/`repo`, ASCII su `job_id` (`400`).
    - `ZKTLS_MODE=mock`: `200` con `ProofResponse` deterministico (`proof_hex = public_inputs_hex = data_hash_hex = "0x" + sha256(binding)`, `valid_locally = true`), compatibile con `MockZKVerifier.sol`.
    - `ZKTLS_MODE=tlsnotary`: se manca `ZK_NOTARY_URL`, `ZK_NOTARY_ADDRESS`, `ORACLE_BUNDLE_URL` o `CHAIN_ID` (o `ZK_NOTARY_ADDRESS` è l'indirizzo zero) risponde `503 SERVICE_UNAVAILABLE`. Altrimenti apre una sessione MPC-TLS (`tlsn::Prover`) verso `zk-notary` e, tramite essa, verso `oracle:8444` presentando il certificato client `CN=zk-prover` e `Connection: close`; rivela `server_identity` e tutto il transcript; `proof_hex = abi.encode(bytes32 transcriptCommitment, bytes signature)` e `public_inputs_hex = abi.encode(bytes32 transcriptCommitment)` (32 byte), `data_hash_hex` = digest firmato.
    - `ZKTLS_MODE=noir`: se manca `ORACLE_BUNDLE_URL`, `CHAIN_ID`, `KEYS_DIR`, una delle chiavi `{sast,dast,llm,sbom}.pub` o uno dei file `/opt/noir/{noir-execute,bb,attestation.json,vk,vk_hash,crs/bn254_g1.dat}` risponde `503 SERVICE_UNAVAILABLE` (nessun ripiego su `mock`). Semaforo a **1 solo slot** (seconda richiesta contemporanea -> `503 SERVICE_UNAVAILABLE`). Scarica il bundle da `oracle:8444` via mTLS **TLS 1.2** (`ServerName::Dns("oracle")`, max `30 KiB`, `HTTP/1.1 200`, un solo `Content-Length` esatto, nessun `Transfer-Encoding`), controlla la corrispondenza con `ProofRequest` (`job_id`, `owner`, `repo`, `commit_sha`, `source_digest`, `cert_hash`, `sbom_hash`), le regole del bundle (compreso `reportHashSha256` dell'attestazione `SBOM` uguale a `sbomHashSha256`) e le 4 firme Ed25519 prima di avviare qualsiasi processo figlio (`502` generico se qualcosa fallisce). Esegue poi `noir-execute` e `bb prove --verify` offline (`env_clear`, `kill_on_drop`, timeout `60s`) in una directory temporanea `0700` sotto `/tmp` (sempre rimossa al `Drop`), e confronta byte-per-byte i 576 byte di `public_inputs` prima di rispondere:
      - `mode`: `"noir"`;
      - `proof_hex`: prova binaria UltraHonk generata da `bb` (`0x...`);
      - `public_inputs_hex`: `abi.encode(uint64 oldest, uint64 newest)` (64 byte; on-chain `NoirVerifierAdapter.sol` richiede `oldest + 24h >= block.timestamp`: **oltre 24 ore va rifatta l'analisi**);
      - `data_hash_hex`: `keccak256` dei 576 byte di `public_inputs` (18 valori pubblici big-endian);
      - `attestation`: `circuit_vk_hash`, `oldest`, `newest`, `job_id`, `commit_sha`, `source_digest`, `chain_id`.
  - `ProofResponse` (tipizzato in [types.go](../../src/services/pkg/schema/types.go)):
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
- **`zk-notary` (`https://zk-notary:8443`, caller: solo `zk-prover`)**
  - **Variabili**: `SERVICE_ADDR`, `SERVICE_NAME`, `TLS_CERT_DIR`, `KEYS_DIR` (`./keys/pub` montato in sola lettura), `ZK_NOTARY_PRIVATE_KEY` (hex secp256k1, **solo questo servizio la riceve**), `ZK_NOTARY_ADDRESS`, `CHAIN_ID`.
  - **Avvio fail-closed**: deriva l'indirizzo Ethereum da `ZK_NOTARY_PRIVATE_KEY` e, se `ZK_NOTARY_ADDRESS` è impostato e non zero, deve coincidere; carica `sast.pub`, `dast.pub`, `llm.pub` e `sbom.pub` (PEM) da `KEYS_DIR`: se ne manca una, non parte.
  - **`GET /healthz`** -> `{"status":"ok","service":"zk-notary","mode":"tlsnotary","notary_address":"0x..."}`.
  - **`GET /session`** con `Connection: Upgrade` e `Upgrade: tlsn` (altrimenti `400`): risponde `101 Switching Protocols` e sulla connessione ceduta esegue la sessione MPC-TLS 2PC come **Verifier** (`tlsn::Verifier`) con `RootCertStore` da `ca.crt`, `ServerName::Dns("oracle")`, limiti `MAX_SENT_DATA = 4096` e `MAX_RECV_DATA = 32768`. Concorrenza massima limitata (`503` oltre il limite) e timeout di sessione.
  - **Esito della sessione** (protocollo prover <-> notary): a sessione chiusa e controlli superati, il notary scrive sulla **stessa connessione** un messaggio JSON `{"transcript_commitment":"0x..","signature":"0x.."}` preceduto dalla lunghezza (`u32` big-endian, max `4 KiB`). Se un controllo fallisce non scrive nulla (nessuna firma).
  - **Firma**: `keccak256(abi.encode(DOMAIN_TAG, chainId, certHash, sbomHash, commitHash, sourceDigest, transcriptCommitment))` con prefisso EIP-191 a 32 byte, 65 byte `r || s || v` (`v` in {27, 28}, `s` basso); i quattro hash si leggono dal transcript verificato. Controlli e contratti di codifica: [ADR-01](./architecture.md#5-adr-01-zktls-mpc-tls-locale-tlsn-v010-beta1--adapter-ecdsa-on-chain--predisposizione-zkvm).

### 3.8 `oracle` (`:8443` + `:8444` solo bundle, reti `oracle-net` + `cert-net`, caller ammessi su `:8443`: `verifier`, `gateway`)
- **Timeout**: `180s` (`HTTP_WRITE_TIMEOUT=180s`) | **Max Body**: `10 MiB` (contiene SBOM CycloneDX) | **`MONITOR_ANALYSIS_TIMEOUT`**: default `1020s`
- **Gestione ciclo di vita `jobs` su `certificate-db`** (unico servizio con accesso a `certificate-db`):
  - `POST /v1/jobs` (caller: `verifier`) -> inserisce job in `AWAITING_CONFIRMATION` con `confirmation_expires_at`.
  - `PATCH /v1/jobs/{jobId}` (caller: `verifier`) -> aggiorna `state`, `source_digest_sha256`, `rejection_reason`, `details` (riepiloghi parziali). `details.confirmedAt` lo scrive `oracle` alla transizione verso `FETCHING`: un valore mandato dal client è ignorato. In `MONITOR_CHECK` ogni `PATCH` riceve `409`, anche senza `state`.
  - `GET /v1/jobs` (caller: `gateway`) -> lista paginata a cursore per `userId` (`limit`, `cursor`, `state`).
  - `GET /v1/jobs/{jobId}` (caller: `gateway`, `verifier`) -> restituisce `JobDetail` (inclusi `sbomVerdict`, `unpinnedDependencies`, `cveFindings`). `sbomVerdict` è quello registrato nel job (`jobs.details`); la riga `sboms` è solo il ripiego.
- **`POST /v1/oracle/attest`** (caller: `verifier`)
  - Request: `{ "job": AnalysisJob, "sbom": SBOMDocument, "attestations": [SAST, DAST, LLM, SBOM], "vendoredMatches": [...] }`
  - Responsabilità:
    1. Verifica firme Ed25519 delle 4 attestazioni (inclusi `engineVersion` e `rulesetHash` in `canonicalAttestationPayload`) contro le chiavi pubbliche in `KEYS_DIR` (`./keys/pub`), `sbom.sbomVerdict == PASS` e coerenza `jobId`, `commitSha`, `sourceDigest`. I metadati del job devono coincidere con quelli salvati, `sourceDigest` compreso se già registrato (`400`). L'attestazione `SBOM` deve riportare hash, verdetto, `engineVersion` e `rulesetHash` del documento `sbom` ricevuto (`400`).
    2. Costruisce il `CertificateDocument` canonico **immutabile** (incluso `sbomVerdict`, `expiresAt = issuedAt + 90 giorni`, zero campi circolari o mutabili, zero snippet) e calcola `certHashSha256`.
    3. Porta il job a `PROVING` e invoca `zk-prover /prove`. Se il prover fallisce il job va in `REJECTED` (`Prova ZK non completata: riprovare più tardi.`); se è occupato il job torna in `AGGREGATING` e la risposta è `503`, così il `verifier` può ritentare; se il ritorno in `AGGREGATING` non si riesce a registrare, il job resta in `PROVING` finché non lo chiude il watchdog.
    4. **Prima di chiedere l'ancoraggio** persiste, in una singola transazione ACID e solo da `PROVING`, `analyzer_attestations` (append-only, con `engine_version` e `ruleset_hash`), `sboms` (`sbom_verdict`, `ON CONFLICT DO NOTHING`), la riga `certificates` con `tx_hash` nullo (`raw_json BYTEA` del `CertificateDocument` + `metadata JSONB` sanitizzato, con `sbomEngineVersion` e `sbomRulesetHash`) e il passaggio del job a `MONITOR_CHECK`. Finché `tx_hash` è nullo il certificato non compare in nessuna lettura. Se la transazione fallisce, il job torna da `PROVING` ad `AGGREGATING` e la risposta è `503`; se il rilascio è rifiutato perché il job non è più in `PROVING` (per esempio il salvataggio era riuscito e se n'è persa solo la conferma) la risposta è `409`. Se invece il rilascio non si riesce a registrare, il job resta in `PROVING` finché non lo chiude il watchdog.
    5. Invia il bundle completo a `monitor /v1/monitor/enforce` e, in base alla risposta:
       - successo: scrive `tx_hash` e porta il job a `CERTIFIED` (solo da `MONITOR_CHECK`, azzerando `rejection_reason`);
       - `412`: `REJECTED` con il motivo del monitor, non è stato inviato nulla;
       - ogni altro errore: legge lo stato on-chain (`GET /v1/monitor/certificates/{certHash}`). `REGISTERED` finalizza; `ABSENT` porta a `REJECTED` (`Ancoraggio su blockchain non completato: riprovare più tardi.`); `PENDING` o una lettura fallita lasciano il job in `MONITOR_CHECK` e la risposta è `502`.
       Anche un errore del database nel registrare l'ancoraggio riuscito dà `502`: il job resta in `MONITOR_CHECK` e lo chiude il riconciliatore.
  - Da `PROVING` in poi il lavoro non dipende dalla connessione del chiamante e ogni fase ha il proprio limite: prova 80 s, ancoraggio 65 s, lettura on-chain 10 s, ogni scrittura 5 s.
  - Un job in `PROVING` o `MONITOR_CHECK` appartiene all'attestazione in corso: un'altra richiesta, con qualunque verdetto, riceve `409` e non cambia nulla. `409` anche se il job è già in uno stato terminale.
  - Response `200`: `{ "jobId": "...", "state": "CERTIFIED", "certHashSha256": "...", "sbomHashSha256": "...", "txHash": "0x..." }` oppure `{ "jobId": "...", "state": "REJECTED", "rejectionReason": "..." }`.
- **Endpoint lettura & revoca** (caller: `gateway`):
  - `GET /v1/certificates` -> lista paginata `CertificateSummary` del `DEVELOPER` autenticato (query `userId` **obbligatoria**, filtrabile per `owner`, `repo`, `onlyValid`).
  - `GET /v1/certificates/lookup?repoUrl=...&commitSha=...` -> lookup ristretto fuori banda.
  - `GET /v1/certificates/{certHash}` -> byte JSON canonici di `CertificateDocument` (`certificates.raw_json`).
  - `GET /v1/certificates/{certHash}/metadata` -> `CertificateSummary` (stato corrente DB/chain, inclusi `needsReverification` e `reverificationReason`).
  - `GET /v1/certificates/{certHash}/sbom` -> byte JSON CycloneDX canonici (`sboms.raw_json`).
  - `POST /v1/certificates/{certHash}/revoke` -> verifica ownership `userId` sul job associato -> chiama `monitor /v1/monitor/revoke` (motivo di 3-200 caratteri) -> aggiorna su `certificate-db` `certificates` (`revoked = true`, `revoked_at`, `revocation_reason`, `revocation_tx_hash`, `revoked_by`) e `jobs.state = 'REVOKED'`. La revoca prosegue anche se il chiamante si disconnette. Se `monitor` risponde con un errore, `oracle` legge lo stato on-chain: se il certificato risulta revocato allinea il DB con hash e motivo presi dall'evento e risponde `200` (ripetere una revoca interrotta quindi funziona), altrimenti `502`. Se la revoca è avvenuta on-chain ma il DB non riesce a registrarla, la risposta è `502 UPSTREAM_ERROR` e la richiesta va ripetuta.
- **Background Watchdog / Reaper**: `oracle` esegue un ticker periodico su `certificate-db` per transizionare in `REJECTED` i job rimasti in `AWAITING_CONFIRMATION` oltre `CONFIRMATION_TTL`, applicare `EnforceGuarantee` (`MONITOR_ANALYSIS_TIMEOUT`) ai job scaduti in `FETCHING`, `ANALYZING`, `AGGREGATING` o `PROVING`, chiudere con `Prova ZK non completata: riprovare più tardi.` i job in `PROVING` non aggiornati da 120 s (più di quanto l'attestazione possa restarvi: restano da un riavvio o da un rilascio non registrato) e marcare `CERTIFIED -> EXPIRED` quando `NOW() >= expires_at` (durata massima **90 giorni**). Non tocca `MONITOR_CHECK`, perché il certificato può già essere on-chain.
- **Riconciliatore**: con lo stesso intervallo, riprende i job fermi in `MONITOR_CHECK` da oltre 90 s (più dei 65 s concessi al monitor) e applica la regola del punto 5; senza certificato salvato non è stato inviato nulla e il job va in `REJECTED`. Copre anche il riavvio di `oracle` a metà ancoraggio. Se la blockchain non risponde riprova al giro successivo, senza mai decidere alla cieca: con la catena ferma un job può quindi superare `MONITOR_ANALYSIS_TIMEOUT` (oltre quel limite `monitor` rifiuta comunque nuovi ancoraggi).
- **Connessioni PostgreSQL**: una connessione inattiva da oltre 30 s viene controllata con `Ping` prima dell'uso; se è caduta se ne apre un'altra.
- **Endpoint aggiuntivi `oracle` (Fase 0)**:
  - `POST /v1/oracle/analyzers/sync` (caller: `verifier`): riceve `[{ kind, engineVersion, rulesetHash }]` raccolti da `/healthz` dei 4 analizzatori su `verifier-net` (all'avvio e ogni 10 minuti; `llm-analyzer` omette `engineVersion` finché il modello non ha risposto una volta, e fino ad allora la sua voce non viene inviata), aggiorna `analyzer_versions`, marca off-chain `certificates.needs_reverification = TRUE` + `reverification_reason` sui certificati attivi senza alterare `raw_json` né revocare on-chain, e inserisce righe in `developer_notifications`. Le versioni SBOM di un certificato sono in `certificates.metadata` (ripiego su `sboms.metadata`). Il sync ignora i certificati in attesa di ancoraggio: alla finalizzazione, se una versione è cambiata dopo la creazione del certificato, questo viene marcato da riverificare allo stesso modo.
  - `GET /v1/oracle/jobs/{jobId}/verification-bundle` (caller: `zk-prover`, **solo su `https://oracle:8444`**, mTLS TLS 1.2, cipher `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256`, `RequireAndVerifyClientCert` + `RequireClientCN(["zk-prover"])`): endpoint read-only che restituisce `VerificationBundleResponse` (`jobId`, `canonicalRepoUrl`, `owner`, `repo`, `commitSha`, `sourceDigestSha256`, `certHashSha256`, `sbomHashSha256`, `sbomVerdict`, `overallVerdict`, `attestations[4]` con `signature` in base64 standard e `issuedAt` in UTC terminante con `Z`). È il target HTTPS della sessione MPC-TLS di `zk-prover`/`zk-notary`. Regole: la risposta è serializzata in un buffer e inviata con `Content-Length` esplicito (mai `Transfer-Encoding: chunked`, che il notary rifiuta); la rotta è rimossa da `:8443`; se uno dei due listener termina, il processo termina; senza `TLS_CERT_DIR` (solo test con `ALLOW_INSECURE_DEV_HTTP=true`) il listener `:8444` non parte e il bundle non è mai servito in chiaro. Il bundle esiste solo mentre è in corso la prova ZK di quel job: altrimenti `404`.
  - `GET /v1/notifications` e `POST /v1/notifications/{notificationId}/read` (caller: `gateway`): lettura e acknowledgement notifiche in-app del Developer.

### 3.9 `monitor` (`:8443`, reti `oracle-net` + `chain-net`, caller ammessi: `oracle`)
- **Timeout**: `60s` (`HTTP_WRITE_TIMEOUT=60s`) | **Max Body**: `512 KiB` | **JSON**: decodifica rigorosa, campi sconosciuti o dati in coda -> `400`
- **Invio delle transazioni**: ottenuto il lock del firmatario, l'invio non dipende più dal chiamante e termina entro il proprio limite di 45 s; se il chiamante se n'è andato mentre l'invio era in coda, non si invia nulla.
- **Indirizzo contratto**: risolto automaticamente da `CERTIFICATE_REGISTRY_ADDRESS` (pre-calcolato deterministicamente a `nonce=1` da `setup.sh`) o dal file `/work/contracts/registry.address` scritto dal container one-shot `contract-deployer` su `chain-net`.
- **`POST /v1/monitor/enforce`**
  - Request ([MonitorEnforceRequest](../../src/services/pkg/schema/types.go)):
    `{ "job": AnalysisJob, "certHashSha256": "<64-hex>", "sbomHashSha256": "<64-hex>", "sbomVerdict": "PASS", "certRawJson": "<base64 canonical CertificateDocument>", "attestations": AnalyzerAttestation[4], "proof": ProofArtifact }`
  - Esegue `EnforceSafety(...)` e `EnforceGuarantee(...)` ([enforcer.go](../../src/services/monitor/enforcer.go)):
    - `job.State == MONITOR_CHECK`, `commitSha` e `sourceDigestSha256` validi, `now < expiresAt`, `doc.ExpiresAt.After(doc.IssuedAt)` e durata **`doc.ExpiresAt.Sub(doc.IssuedAt) <= 90 giorni`**
    - **`sbomVerdict == PASS`** sia sul bundle `MonitorEnforceRequest` sia nel `CertificateDocument`
    - ricalcolo indipendente `SHA-256(certRawJson) == certHashSha256` e verifica di coerenza dei campi del `CertificateDocument` (`jobId`, `commitSha`, `sourceDigestSha256`, `sbomHashSha256`, `sbomVerdict == PASS`, `overallVerdict == PASS`)
    - esattamente 4 attestazioni distinte (`SAST`, `DAST`, `LLM`, `SBOM`) con firme Ed25519 valide (inclusi `engineVersion` e `rulesetHash`), quella `SBOM` con `reportHashSha256 == sbomHashSha256`, e **tutte `verdict == PASS`** (SAST `FAIL` non scavalcabile da LLM `PASS`)
    - `proof.validLocally == true` e payload non vuoti (`vendoredCodeDetected` non blocca se `sbomVerdict` e le 4 attestazioni sono `PASS`).
  - Se valido: invia tx `registerCertificate(certHash, sbomHash, commitHash, sourceDigest, expiresAt, proof, publicInputs)` su Besu usando `ORACLE_SIGNER_PRIVATE_KEY` (`ORACLE_ROLE`). `monitor` **non riceve mai** `ADMIN_SIGNER_PRIVATE_KEY`: non può cambiare `zkVerifier` né i ruoli del registro.
  - **Failover RPC**: `BESU_RPC_FALLBACK_URL` (`http://besu-node-2:8545`). Su errore di rete o timeout del nodo primario `monitor` reinvia sul secondario **la stessa transazione già firmata (stesso nonce)**, mai una nuova firma.
  - Response `200`: `{ "decision": "ALLOW_ANCHOR", "certHashSha256": "<64-hex>", "sbomHashSha256": "<64-hex>", "txHash": "0x..." }`
  - Response `412`: `{ "error": "...", "code": "SAFETY_VIOLATION" }`. Response `502`: errore su Besu, l'esito va letto con la rotta di stato.
- **`POST /v1/monitor/revoke`**
  - Request: `{ "certHash": "<64-hex>", "reason": "...", "revokedBy": "<uuid>" }`
  - Invia tx `revokeCertificate(certHash, reason)` su Besu usando `REVOKER_SIGNER_PRIVATE_KEY` (`REVOKER_ROLE`).
  - Response `200`: `{ "revoked": true, "txHash": "0x..." }`. Ripetere la richiesta è sicuro: il contratto rifiuta una seconda revoca.
- **`GET /v1/monitor/certificates/{certHash}`** (sola lettura)
  - Response `200` ([MonitorCertificateStatus](../../src/services/pkg/schema/types.go)):
    `{ "status": "REGISTERED|ABSENT|PENDING", "txHash": "0x...", "revoked": false, "revocationTxHash": "0x...", "revocationReason": "..." }`
    (`txHash` solo con `REGISTERED`; `revocationTxHash` e `revocationReason` solo se `revoked`).
  - `REGISTERED`: `getCertificate` trova il certificato su almeno un nodo. Hash delle transazioni e motivo della revoca vengono dagli eventi `CertificateRegistered` e `CertificateRevoked` filtrati per `certHash`, cercati a ritroso a blocchi di 5000 (limite di Besu su `eth_getLogs`).
  - `PENDING`: il certificato non c'è ma un esito è ancora possibile: un invio è in coda o in corso, un invio dell'account oracle fallito dal broadcast in poi risale a meno di 90 s fa (all'avvio `monitor` non sa cosa ha inviato prima, quindi per i primi 90 s vale come un invio fallito), il nonce pendente dell'account oracle supera quello confermato su un nodo raggiungibile, oppure un nodo configurato non risponde.
  - `ABSENT`: tutti i nodi configurati rispondono e nessuna delle condizioni precedenti vale. I nonce si leggono prima del certificato, così una transazione confermata tra le due letture non sembra assente.
  - `502 UPSTREAM_ERROR` se nessun nodo risponde (mai `ABSENT`) o se gli eventi non si leggono; `400` se `certHash` non è di 64 hex. La lettura dura al massimo 10 s.

### 3.10 `rpc-proxy` (`:8546`, reti `edge-net` + `chain-net`, caller: `caddy`)
- Sidecar Go distroless indipendente da `gateway` e `oracle`, dedicato al solo traffico `/rpc` verso `besu-node-1:8545` (`BESU_RPC_URL`), con **failover** su `besu-node-2:8545` (`BESU_RPC_FALLBACK_URL`, HTTP JSON-RPC `ETH,NET,WEB3` abilitato anche su quel nodo): il ritentativo scatta solo su errore di rete, timeout o risposta troncata del primario, mai su una risposta JSON-RPC valida (compreso un oggetto `error`). È sicuro perché la whitelist contiene solo metodi in sola lettura.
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
  - **ABI proof di `TLSNotaryZKTLSAdapter.sol`** (`tlsn` `v0.1.0-beta.1`; firma di attestazione del notary, non verifica ZK on-chain):
    - `proof = abi.encode(bytes32 transcriptCommitment, bytes signature)` con `signature` di esattamente 65 byte (`r || s || v`, `v` in {27, 28}, `s` basso, richiesto da OpenZeppelin `ECDSA`).
    - `verifierInputs` (dentro l'envelope `publicInputs` di `CertificateRegistry.sol`): `abi.encode(bytes32 transcriptCommitment)` (32 byte, non nullo).
    - `transcriptCommitment = keccak256(keccak256(sent) || keccak256(recv))` sul transcript completo (calcolato dal notary, non dal prover).
    - Verifica: `digest = keccak256(abi.encode(DOMAIN_TAG, block.chainid, certHash, sbomHash, commitHash, sourceDigest, transcriptCommitment))` con `DOMAIN_TAG = keccak256("eth-adam:tlsnotary:v1")`, poi prefisso EIP-191 a 32 byte (`"\x19Ethereum Signed Message:\n32"`) e `ECDSA.tryRecover(...) == NOTARY_SIGNER`. Il prefisso si calcola a mano: `MessageHashUtils` di OZ 5.7 richiede `solc ^0.8.31`, mentre il progetto usa `0.8.28`.
  - **Modalità `noir`**: `NoirVerifierAdapter.sol` verifica on-chain prove UltraHonk (`HonkVerifier`) generate dal circuito Noir locale di aggregazione delle 4 attestazioni Ed25519 di analizzatori e `sbom-gen`:
    - Costruttore: `NoirVerifierAdapter(bytes32 sastKey, bytes32 dastKey, bytes32 llmKey, bytes32 sbomKey)` (rifiuta chiavi nulle con `ZeroAnalyzerKey()`), deploya `HonkVerifier` internamente per preservare il registro a `nonce=1`.
    - Costanti e immutabili: `CIRCUIT_VK_HASH = bytes32(VK_HASH)`, `MAX_AGE = 24 hours`, `MAX_CLOCK_SKEW = 5 minutes`, `HONK`, `SAST_KEY`, `DAST_KEY`, `LLM_KEY`, `SBOM_KEY`.
    - `verifierInputs` (dentro `publicInputs` di `CertificateRegistry.sol`): `abi.encode(uint64 oldest, uint64 newest)` (esattamente 64 byte); verifica `oldest + MAX_AGE >= block.timestamp` e `newest <= block.timestamp + MAX_CLOCK_SKEW`.
    - Input pubblici passati a `HONK.verify(proof, inputs)`: array di 18 `bytes32` nell'ordine `[chainid, certHi, certLo, sbomHi, sbomLo, commit, sourceHi, sourceLo, sastHi, sastLo, dastHi, dastLo, llmHi, llmLo, sbomKeyHi, sbomKeyLo, oldest, newest]`. Qualsiasi errore/revert di `HONK.verify` o lunghezza errata restituisce `false`.
  - **Modalità `mock`**: `MockZKVerifier.sol` accetta il digest deterministico prodotto da `zk-prover` con `ZKTLS_MODE=mock`.
- `revokeCertificate(bytes32 certHash, string reason)` — solo `REVOKER_ROLE`.
- `setZKVerifier(address newVerifier)` — solo `DEFAULT_ADMIN_ROLE` (migrazione tra `mock`, `TLSNotaryZKTLSAdapter` e `NoirVerifierAdapter`). `DEFAULT_ADMIN_ROLE` e `PAUSER_ROLE` appartengono a `ADMIN_ADDRESS` (chiave `ADMIN_SIGNER_PRIVATE_KEY`, presente solo nel job `contract-deployer`); `ORACLE_ROLE` a `ORACLE_ADDRESS` e `REVOKER_ROLE` a `REVOKER_ADDRESS` (chiave `REVOKER_SIGNER_PRIVATE_KEY`, presente solo in `monitor`); le tre identità devono essere distinte.
- `pause()` / `unpause()` — solo `PAUSER_ROLE`.
- `isValid(bytes32 certHash) view returns (bool)` — verifica `exists && !revoked && block.timestamp < expiresAt` (`MC-CLU-CERT-02`).
- `getCertificate(bytes32 certHash) view returns (CertificateRecord)` — restituisce `{ certHash, sbomHash, commitHash, sourceDigest, issuer, issuedAt, expiresAt, revoked, exists }` (`CertificateNotFound` se assente).

### 4.2.1 Deploy e indirizzo del registro
- `ZKTLS_MODE` ammette **solo** `mock`, `tlsnotary` o `noir`: qualsiasi altro valore fa fallire il deploy (`UnsupportedZKTLSMode`), `tlsnotary` senza `ZK_NOTARY_ADDRESS` fallisce con `ZeroNotaryAddress` e `noir` senza tutte e quattro le chiavi `ZK_SAST_PUBLIC_KEY`, `ZK_DAST_PUBLIC_KEY`, `ZK_LLM_PUBLIC_KEY`, `ZK_SBOM_PUBLIC_KEY` (32 byte hex non nulli) fallisce con `ZeroAnalyzerKey()`. Non esiste alcun fallback silenzioso a `MockZKVerifier`.
- Il verifier è deployato a `nonce=0` (`HonkVerifier` in modalità `noir` viene creato nel costruttore di `NoirVerifierAdapter`) e il registro a `nonce=1` della chiave admin: `CERTIFICATE_REGISTRY_ADDRESS = CREATE(ADMIN_ADDRESS, 1)`. `setup.sh` lo calcola e lo riscrive anche nei `.env` creati con il vecchio schema (dove il deployer era `oracle`); se il `.env` contiene un altro valore lo lascia invariato e stampa un avviso. Dopo un `git pull` va rilanciato `./deploy/scripts/setup.sh` per popolare/aggiornare `REVOKER_ADDRESS` e `ZK_{SAST,DAST,LLM,SBOM}_PUBLIC_KEY`.
- `contract-deployer` riceve `ADMIN_SIGNER_PRIVATE_KEY`, `ADMIN_ADDRESS`, `ORACLE_ADDRESS` (solo l'indirizzo), `REVOKER_ADDRESS` (solo l'indirizzo, mai `REVOKER_SIGNER_PRIVATE_KEY`), `ZKTLS_MODE`, `ZK_NOTARY_ADDRESS`, `ZK_SAST_PUBLIC_KEY`, `ZK_DAST_PUBLIC_KEY`, `ZK_LLM_PUBLIC_KEY`, `ZK_SBOM_PUBLIC_KEY`, `CERTIFICATE_REGISTRY_ADDRESS`, `BESU_RPC_URL` e `REGISTRY_ADDRESS_FILE`. Deriva `ADMIN_ADDR` tramite `DeployScript.adminAddress()` (env, mai su riga di comando) e, in modalità `noir`, verifica la coerenza di `CIRCUIT_VK_HASH()` con `DeployScript.expectedCircuitVkHash()` e delle 4 chiavi con l'ambiente. Se il registro esiste già ma la modalità o i parametri attivi sono cambiati, deploya il nuovo verifier e chiama `setZKVerifier`. Se l'admin on-chain non è `ADMIN_ADDRESS` (chain creata con il vecchio schema) esce con errore: la chain di sviluppo va ricreata con `docker compose ... down -v`.

### 4.3 Custom Errors & Eventi
- **Eventi**: `CertificateRegistered`, `CertificateRevoked`, `ZKVerifierUpdated`.
- **Custom Errors**: `ZeroAddress()`, `ZeroHash()`, `InvalidExpiration(uint64,uint256)`, `CertificateAlreadyExists(bytes32)`, `CertificateNotFound(bytes32)`, `CertificateAlreadyRevoked(bytes32)`, `InvalidZKProof()`, `InvalidVerifierContract(address)`, `InvalidCommitHash(bytes32)`, `EmptyRevocationReason()`.

### 4.4 Protocollo di Verifica Client-Side (`AC-EXT-SBOM-01`, `AC-INT-CODE-02`, `MC-CLU-CERT-01/02`)
Implementato in [verify.ts](../../src/web/src/lib/blockchain/verify.ts):
1. La Web App scarica i byte grezzi canonici da `GET /api/v1/certificates/{certHash}` (`CertificateDocument`) e `GET /api/v1/certificates/{certHash}/sbom`.
2. Il browser calcola localmente tramite WebCrypto (`crypto.subtle.digest('SHA-256', ...)`) `localCertHash` e `localSbomHash`, e ricava dal JSON del certificato `localCommitHash` (zero-left-padded) e `localSourceDigest`.
3. Il browser interroga **direttamente** `/rpc` (tramite `rpc-proxy` read-only) via `viem` chiamando `isValid(localCertHash)` e `getCertificate(localCertHash)` (gestendo in modo sicuro l'assenza on-chain senza eccezioni non catturate).
4. Lo stato "Certificato Valido" viene mostrato **solo se** `exists === true`, `isValid === true`, `onChainSbomMatches === true`, `onChainCommitMatches === true` **e** `onChainSourceDigestMatches === true`.
5. Nella ricerca per repository e commit il `lookup` riesce e mostra i metadati; se il certificato risulta di un altro repository o di un altro commit, è il controllo del certificato fatto dalla pagina a scartarlo, confrontando i suoi campi con la ricerca (la lettura on-chain da sola non può accorgersene). Dopo una verifica riuscita il download di certificato e SBOM usa i byte già verificati, senza riscaricarli.

---

## 5. Matrice di Coordinamento Lavoro in Parallelo (4 Membri)

| Area / Membro | Produce (Server / Contratto) | Consuma (Client / Dipendenza) | Stub locale consigliato durante lo sviluppo |
| :--- | :--- | :--- | :--- |
| **1. Blockchain & ZK** | `CertificateRegistry.sol` (90gg), `TLSNotaryZKTLSAdapter.sol` (firma ECDSA EIP-191 del notary), `zk-prover` e `zk-notary` (Rust, `tlsn v0.1.0-beta.1`) | Besu QBFT (`:8545`), `ZKTLS_MODE=mock \| tlsnotary`, fixture `src/services/testdata/zktls/` | `MockZKVerifier` + `ZKTLS_MODE=mock` |
| **2. Auth, Gateway, RPC Proxy & Web** | `auth` (`:8443`), `gateway` (`/api/v1/*`), `rpc-proxy` (`:8546`), UI Svelte 5 + `viem` | `identity-db`, `verifier`, `oracle`, `/rpc` (`rpc-proxy`) | Mock HTTP su `verifier/oracle` per provare UI login, submit e verifica |
| **3. Verifier, SBOM & Analizzatori** | `verifier`, `sbom-gen`, `sast`, `dast`, `dast-target`, `llm` (+ Shieldstral) | GitHub HTTPS, Gemini API, `oracle` (`POST /v1/jobs`, `PATCH /v1/jobs/{id}`, `POST /v1/oracle/attest`) | Mock HTTP OpenAI per Shieldstral (come in [guardrail_test.go](../../src/services/analyzers/llm/guardrail_test.go)) |
| **4. Oracle, Monitor & PRISM** | `oracle` (incl. watchdog/reaper), `monitor` (`enforce` + `revoke`), `docs/formal/*.pm` | `certificate-db`, `zk-prover`, `CertificateRegistry.sol` | Fixture firmate Ed25519 in Go (come in [enforcer_test.go](../../src/services/monitor/enforcer_test.go)) |
