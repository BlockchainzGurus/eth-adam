# Piano di Suddivisione del Lavoro e Integrazione in Parallelo — `eth-adam`

Documento operativo per la ripartizione equa e disaccoppiata delle attività di implementazione, testing, verifica statica/formale e stesura della relazione tra i **4 componenti del gruppo**:
- **Nicola Giorgio De Cinque** (matr. `1140630`)
- **Serena Stefano** (matr. `1140776`)
- **Alessandro Stella** (matr. `1137420`)
- **Gabriele Vianello** (matr. `1126993`)

Tutti i confini tra le 4 aree sono già congelati nei contratti formali:
- API pubbliche (`/api/v1/*`): [openapi.yaml](./openapi.yaml)
- API interne mTLS, sandbox & RPC: [openapi-internal.yaml](./openapi-internal.yaml) e [api-contracts.md](./api-contracts.md)
- Schemi PostgreSQL 19 e privilegi RBAC: [database.md](./database.md)
- Tipi Go condivisi: [src/services/pkg/schema/types.go](../../src/services/pkg/schema/types.go)
- Criteri obbligatori d'esame: [eval_criteria.md](./eval_criteria.md)

---

## 1. Matrice di Assegnazione delle 4 Track

Le 4 track sono bilanciate per complessità tecnica, mole di codice rimanente, attività di verifica e sezioni della relazione LaTeX (da riportare a fine progetto in [A_ripartizione_lavoro.tex](../latex/capitoli/A_ripartizione_lavoro.tex)).

| Track | Ambito Tecnico | Directory / Servizi di Proprietà | Assegnatario *(da compilare)* |
| :--- | :--- | :--- | :--- |
| **Track 1** | **Blockchain, Smart Contracts & Layer ZK** | `deploy/besu/`, `src/contracts/`, `src/services/zk-prover/` | `TBD` |
| **Track 2** | **Edge, Auth, API Gateway, RPC Proxy & Web UI** | `deploy/proxy/`, `deploy/postgres/init-identity.sh`, `src/services/{auth,gateway,rpc-proxy}`, `src/web/` | `TBD` |
| **Track 3** | **Verifier, SBOM & Analizzatori (SAST, DAST, LLM)** | `src/services/{verifier,sbom-gen}`, `src/services/analyzers/{sast,dast,dast-target,llm}`, `deploy/docker-compose.{cuda,macos}.yml`, `run-shieldstral-macos.sh` | `TBD` |
| **Track 4** | **Off-Chain Oracle, Runtime Monitor, CertDB & PRISM** | `deploy/postgres/init-cert.sh`, `src/services/{oracle,monitor,pkg}`, `docs/formal/`, `deploy/scripts/setup.sh` | `TBD` |

> **Regola sui file condivisi (`src/services/pkg/*`, `deploy/docker-compose.yml`, `docs/development/*.yaml`)**: ogni modifica a struct condivisi o contratti OpenAPI va concordata via Pull Request rapida prima del merge per non rompere le build degli altri membri.

---

## 2. Dettaglio Task per Track (Cosa c'è già vs Cosa resta da fare)

### Track 1 — Blockchain, Smart Contracts & Layer Zero-Knowledge

#### Già presente nel repository
- Rete **Hyperledger Besu QBFT a 4 validatori** (`deploy/besu/genesis.json`, `docker-compose.yml`, generazione chiavi in `setup.sh`) e container one-shot `contract-deployer`.
- Smart contract [CertificateRegistry.sol](../../src/contracts/src/CertificateRegistry.sol) (OpenZeppelin v5 `AccessControl` + `Pausable`, 4 digest `bytes32`, `isValid()`, `getCertificate()`), interfaccia [IZKVerifier.sol](../../src/contracts/src/interfaces/IZKVerifier.sol), [MockZKVerifier.sol](../../src/contracts/src/verifiers/MockZKVerifier.sol), [PrimusZKTLSAdapter.sol](../../src/contracts/src/verifiers/PrimusZKTLSAdapter.sol), script [Deploy.s.sol](../../src/contracts/script/Deploy.s.sol) e unit/fuzz test base [CertificateRegistry.t.sol](../../src/contracts/test/CertificateRegistry.t.sol).
- Microservizio FastAPI [zk-prover/app/main.py](../../src/services/zk-prover/app/main.py) con mTLS + autenticazione `X-Internal-Token` (`hmac.compare_digest`).

#### Task di sviluppo rimanenti
1. **Allineamento crittografico `zk-prover` $\leftrightarrow$ `PrimusZKTLSAdapter.sol`**:
   - In [zk-prover/app/main.py](../../src/services/zk-prover/app/main.py#L134-L143) (modalità `primus`), codificare `proof` come ABI struct `IPrimusZKTLS.Attestation` e calcolare `data_hash_hex` con `keccak256(bytes(attestation["data"]))` in modo che coincida esattamente con [PrimusZKTLSAdapter.sol](../../src/contracts/src/verifiers/PrimusZKTLSAdapter.sol#L75-L80).
   - Verificare in `Deploy.s.sol` / `entrypoint-deploy.sh` la selezione pulita tra `MockZKVerifier` (sviluppo locale offline / repo privati v1) e `PrimusZKTLSAdapter` (demo `primus` su repo pubblici).
2. **Test, Copertura & Analisi Statica Solidity (obbligatori per [eval_criteria.md](./eval_criteria.md#L39-L46))**:
   - Espandere i test Foundry (`CertificateRegistry.t.sol` + test dedicati su `PrimusZKTLSAdapter` e `MockZKVerifier`) fino a copertura completa (`forge coverage`).
   - Eseguire e salvare evidenze/report di **Solhint** e di **Remix Solidity Analyzer** su tutti i file `.sol`, verificando la conformità a **EthTrust Security Levels v2**.
   - Scrivere unit test Python (`pytest`) per `zk-prover` (`/healthz`, `/prove` in `mock`, check `403` su `X-Internal-Token`, fail-closed `503`/`502` in `primus`).
3. **Verifica deploy Besu QBFT**:
   - Testare bootstrap completo a 4 nodi Besu, consenso QBFT (tolleranza allo spegnimento di 1 nodo su 4), deploy automatico di `CertificateRegistry` e persistenza di `/work/contracts/registry.address`.
4. **Contributo Relazione LaTeX**:
   - [05_implementazione.tex](../latex/capitoli/05_implementazione.tex): sostituire il listato placeholder `RegistroCertificati` con `CertificateRegistry.sol` / `IZKVerifier.sol`, descrivere configurazione Besu QBFT e `zk-prover`.
   - [06_valutazione.tex](../latex/capitoli/06_valutazione.tex): riportare output di Solhint, Remix Solidity Analyzer, `forge coverage`, consumo di gas delle transazioni `registerCertificate`/`revokeCertificate` e tempi di proving ZK.

---

### Track 2 — Edge, Auth, API Gateway, RPC Proxy & Frontend Svelte 5

#### Già presente nel repository
- Reverse proxy [Caddyfile](../../deploy/proxy/Caddyfile) e [Caddyfile.dev](../../deploy/proxy/Caddyfile.dev) (TLS, HSTS, CSP stretta, body limits `/api/*` 1MB e `/rpc` 16KB).
- Schema SQL completo e privilegi *least-privilege* di `identity-db` in [init-identity.sh](../../deploy/postgres/init-identity.sh).
- Sidecar read-only [rpc-proxy/main.go](../../src/services/rpc-proxy/main.go) + test [rpc-proxy/main_test.go](../../src/services/rpc-proxy/main_test.go) **già completi**.
- Verifica on-chain browser a 4 hash via `viem` in [verify.ts](../../src/web/src/lib/blockchain/verify.ts) **già implementata**; scheletro Svelte 5 in [+page.svelte](../../src/web/src/routes/+page.svelte) e stub `prepare` in [gateway/main.go](../../src/services/gateway/main.go).

#### Task di sviluppo rimanenti
1. **Implementazione completa `auth` ([src/services/auth/](../../src/services/auth/main.go))**:
   - Connessione `pgx/v5` TLS 1.3 (`sslmode=verify-full`) verso `identity-db` con sole query parametrizzate (`AC-EXT-LOGIN-02`).
   - Implementare le 4 rotte di [openapi-internal.yaml](./openapi-internal.yaml) (`POST /v1/auth/register`, `login`, `logout`, `verify-session`) protette da `mtls.RequireClientCN([]string{"gateway"})`:
     - Check password compromesse tramite API HIBP k-anonymity (`GET https://api.pwnedpasswords.com/range/{prefix5}` con header `Add-Padding: true`, fail-open o configurabile via `HIBP_ENABLED`, `AC-EXT-LOGIN-01`) + hashing **Argon2id**.
     - Emissione token sessione, salvataggio `SHA-256(token)` in `sessions`, pulizia sessioni scadute e scrittura append-only su `auth_audit_log` con IP hashato tramite `AUDIT_IP_SALT` (`AC-INT-LOGIN-01`).
2. **Implementazione completa `gateway` ([src/services/gateway/](../../src/services/gateway/main.go))**:
   - Implementare tutte le **16 rotte pubbliche** di [openapi.yaml](./openapi.yaml) inoltrandole in mTLS verso `auth`, `verifier` e `oracle` con propagazione di `X-Request-ID`.
   - Middleware cookie `__Host-session` (`HttpOnly; Secure; SameSite=Strict`), controllo CSRF Fetch Metadata (`Sec-Fetch-Site: same-origin` sulle richieste mutanti), **matrice RBAC rigorosa** (`REQUESTER` bloccato con `403 FORBIDDEN` su `/api/v1/jobs*` e `/revoke`), rate limiting per-IP/sessione (`429 RATE_LIMITED`, `AC-EXT-CERT-04`), header `Retry-After` e `X-Content-SHA256`, error masking tramite `pkg/errors`.
3. **Completamento Web App Svelte 5 ([src/web/](../../src/web/))**:
   - Estendere [api/client.ts](../../src/web/src/lib/api/client.ts) a tutti gli endpoint del Gateway (auth, prepare/confirm/cancel/list/detail job, ricerca/download certificati e SBOM come `Uint8Array` + JSON, revoca).
   - Completare la UI distinguendo la vista **`DEVELOPER`** (form repo + PAT opzionale in RAM, box conferma pre-analisi `MC-CLU-CODE-01`, polling stato job, pulsante revoca) e la vista **`REQUESTER` / Verifica Pubblica** (ricerca per repo o commit SHA, download byte grezzi Certificato + SBOM ed esecuzione automatica obbligatoria di `verifyArtifactsOnChain` da [verify.ts](../../src/web/src/lib/blockchain/verify.ts) bloccando file non verificati, `MC-CLU-CERT-01` / `MC-CLU-CERT-02`).
4. **Test & Contributo Relazione LaTeX**:
   - Unit/integration test Go per `auth` (mock HIBP + DB/mock store) e `gateway` (test RBAC `DEVELOPER` vs `REQUESTER`, CSRF, rate limit), più test TypeScript su `verify.ts` / `svelte-check`.
   - Sezioni in [05_implementazione.tex](../latex/capitoli/05_implementazione.tex) e [06_valutazione.tex](../latex/capitoli/06_valutazione.tex) su autenticazione, RBAC, protezione perimetrale e workflow di verifica client-side `viem`.

---

### Track 3 — Verifier, SBOM & Pipeline Analizzatori (SAST, DAST, Shieldstral+LLM)

#### Già presente nel repository
- Guardrail client OpenAI-compatibile per **Shieldstral-1.0-3B** tramite `logprobs` (`yes`/`no`) e `BuildGuardedPayload` in [analyzers/llm/guardrail.go](../../src/services/analyzers/llm/guardrail.go) + test [guardrail_test.go](../../src/services/analyzers/llm/guardrail_test.go) **già completi**.
- Semaforo FIFO a singolo slot in [analyzers/dast/main.go](../../src/services/analyzers/dast/main.go) (+ [main_test.go](../../src/services/analyzers/dast/main_test.go)) e mutua esclusione `sandboxSlot` in [analyzers/dast-target/main.go](../../src/services/analyzers/dast-target/main.go) (+ [main_test.go](../../src/services/analyzers/dast-target/main_test.go)).
- Helper di firma/verifica Ed25519 in [pkg/crypto/attestation.go](../../src/services/pkg/crypto/attestation.go) e validazione URL GitHub anti-SSRF in [pkg/validate/validate.go](../../src/services/pkg/validate/validate.go).
- Profili cross-platform GPU/Metal (`docker-compose.cuda.yml`, `docker-compose.macos.yml`, `run-shieldstral-macos.sh`).

#### Task di sviluppo rimanenti
1. **Orchestrazione & Repo Fetcher in `verifier` ([src/services/verifier/](../../src/services/verifier/main.go))**:
   - Applicare `mtls.RequireClientCN([]string{"gateway"})` e implementare `POST /v1/jobs/resolve`, `POST /v1/jobs/{jobId}/confirm` e `POST /v1/jobs/{jobId}/cancel` secondo [openapi-internal.yaml](./openapi-internal.yaml).
   - Interazione con GitHub REST API (risoluzione SHA e metadati commit con `githubToken` solo in RAM, mai loggato né persistito) e sincronizzazione stato con `oracle` (`POST /v1/jobs`, `GET /v1/jobs/{id}`, `PATCH /v1/jobs/{id}`).
   - Clone sicuro pinnato al commit SHA in `/work/shared-snapshots/<jobId>` (`-c core.hooksPath=/dev/null -c core.symlinks=false -c protocol.file.allow=never --no-recurse-submodules`, limite dimensione anti repo-bomb), rimozione `.git`, calcolo deterministico `sourceDigestSha256`, esecuzione parallela (`errgroup`) di `sbom-gen` + `sast-analyzer` + `dast-analyzer`, esecuzione sequenziale di `llm-analyzer` con `SASTFindings` + `CodeFiles`, invio finale a `oracle POST /v1/oracle/attest` e cleanup garantito dello snapshot (anche all'avvio per eventuali residui orfani).
2. **Generatore SBOM & Vendored Detector (`sbom-gen`, [src/services/sbom-gen/](../../src/services/sbom-gen/main.go))**:
   - Wrapper Go attorno a **Syft** (o Trivy) per produrre CycloneDX `1.6` JSON canonico includendo `commitSha` e timestamp nei metadati (`MC-CLU-SBOM-02`).
   - Scanner SHA-256 sui file sorgente dello snapshot confrontato con un catalogo JSON embedded di hash di librerie note per popolare `vendoredCodeDetected` e `vendoredMatches` (`AC-INT-SBOM-01`).
3. **Analizzatori SAST, DAST+Target e LLM**:
   - **`sast-analyzer`** ([analyzers/sast/](../../src/services/analyzers/sast/main.go)): esecuzione di `semgrep --disable-nosem --json` e `bandit -r --ignore-nosec -f json` (`AC-INT-CERT-02`), normalizzazione in `[]schema.SASTFinding`, calcolo `verdict` (*fail-closed*: finding `HIGH`/`CRITICAL` $\to$ `FAIL`, errore tool $\to$ `ERROR`) e firma Ed25519 con `sast.key`.
   - **`dast-target` + `dast-analyzer`** ([analyzers/dast-target/](../../src/services/analyzers/dast-target/main.go), [analyzers/dast/](../../src/services/analyzers/dast/main.go)): discovery/avvio non-root della webapp Python su `:8000` in `dast-sandbox-net` (rilascio lock su errore, stop processo e pulizia `/tmp` a fine scan), esecuzione scan OWASP ZAP da `dast-analyzer`, stop garantito in `defer` e firma Ed25519 con `dast.key`.
   - **`llm-analyzer`** ([analyzers/llm/](../../src/services/analyzers/llm/main.go)): stripping deterministico di commenti/docstring via **Tree-sitter** (o parser AST per linguaggio) su `CodeFiles` e `SASTFindings[].Snippet` (`AC-INT-CODE-01`), screening Shieldstral (*fail-closed*: se `score >= threshold` firma attestazione `FAIL` con `injectionDetected: true`), chiamata a **Google Gemini API** (`google.golang.org/genai`) con output JSON strutturato e firma Ed25519 con `llm.key`.
4. **Repository Demo & Contributo Relazione LaTeX**:
   - Preparare 2 piccoli repository/commit Python Flask o FastAPI di test per la demo end-to-end: uno **pulito** (che supera SAST+DAST+LLM $\to$ `CERTIFIED`) e uno **vulnerabile / con prompt injection** (che viene bloccato $\to$ `REJECTED`).
   - Aggiornare in [05_implementazione.tex](../latex/capitoli/05_implementazione.tex) la sezione *Generazione della SBOM* e descrivere la pipeline SAST/DAST/Shieldstral+LLM; in [06_valutazione.tex](../latex/capitoli/06_valutazione.tex) riportare tempi di analisi ed efficacia contro *nosem/nosec*, *vendored code* e *prompt injection*.

---

### Track 4 — Off-Chain Oracle, Runtime Enforcement Monitor, CertDB & PRISM

#### Già presente nel repository
- Logica pura del **Runtime Enforcement Monitor** (`EnforceSafety` + `EnforceGuarantee`) in [monitor/enforcer.go](../../src/services/monitor/enforcer.go) e suite di unit test in [monitor/enforcer_test.go](../../src/services/monitor/enforcer_test.go) **già complete**.
- Modello formale DTMC a 11 stati [eth_adam_monitor.pm](../../docs/formal/eth_adam_monitor.pm) e proprietà PCTL [properties.pctl](../../docs/formal/properties.pctl) per **PRISM**.
- Schema SQL ibrido (`BYTEA` + `JSONB` + `UPDATE` a livello di colonna) di `certificate-db` in [init-cert.sh](../../deploy/postgres/init-cert.sh), script di bootstrap PKI/chiavi/Besu [setup.sh](../../deploy/scripts/setup.sh) e librerie condivise `src/services/pkg/*`.

#### Task di sviluppo rimanenti
1. **Completamento transazioni Besu in `monitor` ([src/services/monitor/main.go](../../src/services/monitor/main.go))**:
   - Caricare all'avvio le 3 chiavi pubbliche Ed25519 (`sast.pub`, `dast.pub`, `llm.pub`) da `KEYS_DIR` (`/etc/eth-adam/keys`).
   - Integrare `go-ethereum` (binding `abigen` o packing ABI di `CertificateRegistry.sol`) per:
     - `POST /v1/monitor/enforce`: se `EnforceSafety` ha successo, firmare e attendere receipt di `registerCertificate(certHash, sbomHash, commitHash, sourceDigest, expiresAt, proof, publicInputs)` con `ORACLE_SIGNER_PRIVATE_KEY` (`ORACLE_ROLE`), restituendo `txHash`.
     - `POST /v1/monitor/revoke`: firmare e attendere receipt di `revokeCertificate(certHash, reason)` con `REVOKER_SIGNER_PRIVATE_KEY` (`REVOKER_ROLE`), restituendo `txHash`.
2. **Implementazione completa `oracle` ([src/services/oracle/main.go](../../src/services/oracle/main.go))**:
   - Pool `pgx/v5` TLS 1.3 (`sslmode=verify-full`) verso `certificate-db`.
   - Implementare tutte le **11 rotte interne** di [openapi-internal.yaml](./openapi-internal.yaml):
     - CRUD & paginazione a cursore su `jobs` (`POST /v1/jobs`, `PATCH /v1/jobs/{jobId}`, `GET /v1/jobs`, `GET /v1/jobs/{jobId}`).
     - `POST /v1/oracle/attest`: verifica firme Ed25519 e coerenza digest; costruzione deterministica dei byte JSON canonici di `CertificateDocument` (`certHashSha256`); chiamata mTLS + `X-Internal-Token` a `zk-prover POST /prove` e conversione in `schema.ProofArtifact`; transazione ACID su `analyzer_attestations` + `sboms` (`ON CONFLICT DO NOTHING`) + `certificates` (`raw_json BYTEA`) + `jobs`; chiamata mTLS a `monitor POST /v1/monitor/enforce` e salvataggio di `tx_hash` + `state = CERTIFIED` (o `REJECTED` se `412 SAFETY_VIOLATION` o `verdict != PASS`).
     - Query pubbliche sanitizzate (`GET /v1/certificates*`, restituzione diretta dei byte `raw_json` con header `X-Content-SHA256`) e `POST /v1/certificates/{certHash}/revoke` (verifica ownership `userId` sul job $\to$ `monitor /v1/monitor/revoke` $\to$ update colonne revoca su `certificates` e `jobs.state = REVOKED`).
   - **Background Watchdog / Reaper**: goroutine con `time.Ticker` che applica `CONFIRMATION_TTL` (`AWAITING_CONFIRMATION -> REJECTED`), `EnforceGuarantee` oltre `MONITOR_ANALYSIS_TIMEOUT` (`-> REJECTED`) e scadenza certificati (`CERTIFIED -> EXPIRED` quando `NOW() >= expires_at`).
3. **Esecuzione Verifica Formale PRISM & Raccolta Coverage Globale**:
   - Eseguire `prism docs/formal/eth_adam_monitor.pm docs/formal/properties.pctl`, archiviando i log di verifica delle proprietà PCTL di *Safety* e *Guarantee/Response* e il valore numerico di `P=? [ F "certified" ]`.
   - Coordinare il report di copertura complessivo dei servizi Go (`go test -race -coverprofile=coverage.out ./...`).
4. **Contributo Relazione LaTeX**:
   - [05_implementazione.tex](../latex/capitoli/05_implementazione.tex): descrivere l'implementazione dell'Off-Chain Oracle, della persistenza `BYTEA`+`JSONB` su PostgreSQL 19 e della sintesi in Go del Runtime Enforcement Monitor.
   - [06_valutazione.tex](../latex/capitoli/06_valutazione.tex): riportare i risultati sperimentali di PRISM, la copertura dei test Go e la validazione delle contromisure `AC-EXT-CERT-02`, `AC-INT-CERT-01` e `MC-CLU-CERT-02`.

---

## 3. Dipendenze tra Track e Mock per Lavorare Senza Blocchi

Ogni membro può sviluppare e testare i propri servizi **fin dal giorno 1** senza attendere il completamento delle altre track usando `httptest.NewServer` / mock conformi a [openapi-internal.yaml](./openapi-internal.yaml):

| Track | Espone (Server) | Chiama (Client) | Come testare in isolamento |
| :--- | :--- | :--- | :--- |
| **Track 1** | `besu-node-1..4:8545`, `CertificateRegistry.sol`, `zk-prover:8443` | Attestor Primus (solo se `ZKTLS_MODE=primus`) | `forge test` / Anvil locale per i contratti; `pytest` + `ZKTLS_MODE=mock` per `zk-prover`. |
| **Track 2** | `caddy:8443`, `web:3000`, `gateway:8080`, `auth:8443`, `rpc-proxy:8546` | `identity-db`, HIBP API, `verifier:8443`, `oracle:8443`, `besu-node-1:8545` | `identity-db` gira già in Docker; simulare `verifier` e `oracle` con `httptest.NewServer` in Go (o fixture JSON statiche per la UI Svelte). |
| **Track 3** | `verifier:8443`, `sbom-gen:8443`, `sast:8443`, `dast:8443`, `dast-target:8081`, `llm:8443` | GitHub API, Shieldstral, Gemini API, `oracle:8443` | Mock HTTP OpenAI per Shieldstral (vedi [guardrail_test.go](../../src/services/analyzers/llm/guardrail_test.go)), client Gemini dietro interfaccia mockabile e `httptest.NewServer` per `oracle`. |
| **Track 4** | `oracle:8443`, `monitor:8443` | `certificate-db`, `zk-prover:8443`, `besu-node-1:8545` | `certificate-db` e `zk-prover` (`ZKTLS_MODE=mock`) funzionano già subito in Docker; per i test unitari di `monitor`/`oracle` usare fixture Ed25519 (vedi [enforcer_test.go](../../src/services/monitor/enforcer_test.go)) e `simulated.Backend` / Anvil. |

---

## 4. Roadmap di Integrazione Incrementale (3 Milestone)

```mermaid
flowchart LR
    M1["Milestone 1\nSviluppo Isolato & Unit Test\n(4 Track in parallelo con mock)"]
    M2A["Milestone 2A\nEdge + Auth + Gateway <-> Oracle\n(Track 2 + Track 4)"]
    M2B["Milestone 2B\nVerifier + Analizzatori <-> Oracle\n(Track 3 + Track 4)"]
    M2C["Milestone 2C\nOracle + Monitor <->ZK + Besu\n(Track 4 + Track 1)"]
    M3["Milestone 3\nDemo E2E, Coverage, Static Analysis\n& Chiusura Relazione LaTeX"]

    M1 --> M2A
    M1 --> M2B
    M1 --> M2C
    M2A --> M3
    M2B --> M3
    M2C --> M3
```

1. **Milestone 1 — Sviluppo isolato dei singoli servizi**:
   - Ogni membro implementa i propri endpoint rispettando alla lettera path, status code e campi JSON di [openapi.yaml](./openapi.yaml) e [openapi-internal.yaml](./openapi-internal.yaml), con unit test verdi in CI.
2. **Milestone 2 — Integrazione a coppie su Docker Compose**:
   - **2A (`Track 2 + Track 4`)**: registrazione/login utente, verifica RBAC `DEVELOPER` vs `REQUESTER`, lettura lista job e download certificati/SBOM da `certificate-db`.
   - **2B (`Track 3 + Track 4`)**: `prepare -> confirm -> clone -> SBOM+SAST+DAST+LLM -> POST /v1/oracle/attest` con verifica reale delle 3 firme Ed25519 generate da `setup.sh`.
   - **2C (`Track 4 + Track 1`)**: prova `zk-prover` + `monitor /v1/monitor/enforce` $\to$ transazione `registerCertificate` e `revokeCertificate` su Besu QBFT + verifica `viem` tramite `rpc-proxy` (`Track 2`).
3. **Milestone 3 — Validazione End-to-End, Metriche & Consegna Relazione**:
   - Esecuzione dei 2 scenari demo completi (webapp Python valida $\to$ `CERTIFIED` + verifica `viem` OK; webapp vulnerabile o con injection/revoca $\to$ `REJECTED` / `REVOKED` + blocco UI).
   - Raccolta di tutti gli artefatti per il Capitolo 6 (`forge coverage`, `go test -cover`, Solhint, Remix Analyzer, PRISM) e compilazione finale di [05_implementazione.tex](../latex/capitoli/05_implementazione.tex), [06_valutazione.tex](../latex/capitoli/06_valutazione.tex), [07_conclusioni.tex](../latex/capitoli/07_conclusioni.tex) e [A_ripartizione_lavoro.tex](../latex/capitoli/A_ripartizione_lavoro.tex).

---

## 5. Regole di Lavoro su Git, Quality Gate & Definition of Done (DoD)

1. **Setup iniziale obbligatorio per ogni membro**:
   - Con Docker attivo, eseguire una volta `./deploy/scripts/setup.sh` (attiva automaticamente gli hook Git `.githooks`, genera `.env`, CA/certificati mTLS, chiavi Ed25519 e chiavi validatori Besu).
2. **Branching & Commit**:
   - Usare branch dedicati per feature/track (es. `feat/track1-zktls-adapter`, `feat/track2-auth-service`, `feat/track3-sast-worker`, `feat/track4-oracle-db`) aprendo Pull Request verso `main` / `develop`.
   - Rispettare **Conventional Commits** (`feat:`, `fix:`, `sec:`, `test:`, `docs:`, `refactor:`, `ci:`): l'hook `commit-msg` e la CI rifiutano messaggi non conformi.
3. **Definition of Done (DoD) per ogni Pull Request**:
   - [ ] Nessun segreto hardcoded (`gitleaks` verde).
   - [ ] Linter di sicurezza e complessità verdi (`golangci-lint` con `gosec` e `gocyclo <= 15`, `solhint`, `ruff` + `bandit`, `svelte-check`, `hadolint`).
   - [ ] Nessuna vulnerabilità nota nelle dipendenze (`govulncheck`, `pip-audit`, `npm audit`).
   - [ ] Unit test con race detector attivi (`go test -race ./...`, `forge test`, `pytest`) e copertura documentabile per il Capitolo 6.
   - [ ] Piena conformità degli endpoint a [openapi.yaml](./openapi.yaml) e [openapi-internal.yaml](./openapi-internal.yaml).
