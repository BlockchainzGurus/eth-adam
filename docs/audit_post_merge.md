# Audit Tecnico Post-Merge — `eth-adam`

Revisione completa dell'architettura, dell'integrazione post-merge tra le **4 Track**, dei **design pattern SWE / principi SOLID** e dei **code smells** sul branch `main` (`HEAD = f495408`).

---

## 1. Esito Esecutivo & Quality Gate Automatici

Tutti i controlli statici, di sicurezza e le test suite eseguite sullo stato attuale di `main` risultano **verdi**:

| Area | Verifica Eseguita | Esito |
| :--- | :--- | :--- |
| **Go (`11` microservizi + `pkg/`)** | `go build ./...`, `go vet ./...`, `go test -race ./...` (`14` package), `gofmt` + `golangci-lint v2.16.0` (`gosec`, `gocyclo <= 15`, `revive`, `gocritic`, `bodyclose`, `nilerr`) | **PASS** (`0` issue) |
| **Rust (`zk-common`, `zk-prover`, `zk-notary`)** | `cargo fmt --check`, `cargo clippy --locked --workspace --all-targets -- -D warnings`, `cargo test --locked --release --workspace` (`41` test, inclusa sessione MPC-TLS reale `tlsn v0.1.0-beta.1`) | **PASS** (`0` warning) |
| **Solidity (`src/contracts/`)** | `forge test` (`62/62` test, fuzzing 256 run + `128.000` call invarianti stateful su `CertificateRegistry`) | **PASS** (`0` fail) |
| **Frontend (`src/web/`)** | `npm ci`, `npm audit` (`0` vulnerabilità), `svelte-check` (`0` errori, `0` warning), `vitest run` (`12/12` test) | **PASS** |
| **Infra, Script & Secrets** | `shellcheck v0.12.0`, `hadolint v2.17.0`, `gitleaks v8.30.1` (`195` commit), `docker compose config` sulle **6 combinazioni** (`base`, `cuda`, `macos`, `dev`, `macos+dev`, `cuda+dev`) | **PASS** (`0` leak, `0` errori) |

> [!IMPORTANT]
> **Giudizio sintetico**: l'architettura di sicurezza è **molto solida e ben allineata** ai criteri d'esame ([eval_criteria.md](../docs/development/evaluation/eval_criteria.md)) e alla matrice DUAL-STRIDE ([architecture.md](../docs/development/architecture.md)). Tuttavia, poiché le 4 Track sono state sviluppate in parallelo, il merge ha lasciato **alcuni bug critici di confine/concorrenza** (tra `oracle`, `monitor`, Besu, `gateway`, `auth` e `web`) e una **duplicazione orizzontale** tra gli analizzatori che vale la pena correggere prima della demo e della consegna.

---

## 2. Conformità Architetturale rispetto alle Specifiche

### 2.1 Copertura Criteri Ufficiali (`eval_criteria.md` & Principi Saltzer & Schroeder)

| Requisito di Specifica | Stato Implementativo su `main` | Valutazione |
| :--- | :--- | :--- |
| **Distributed & Redundant** | Besu QBFT a 4 validatori ($3f+1$), JSON-RPC attivo su `besu-node-1` e `besu-node-2` con failover in [rpc-proxy/main.go](../src/services/rpc-proxy/main.go#L118-L144) e re-broadcast della **stessa tx firmata (stesso nonce)** in [monitor/chain.go](../src/services/monitor/chain.go#L308-L324). | **Pienamente conforme** |
| **Diverse (Analizzatori & Stack)** | Stack poliglotta (Go 1.27, Rust 1.95, Noir 1.0/UltraHonk, Solidity 0.8.28, TypeScript/Svelte 5) + tripla analisi eterogenea (`SAST` Semgrep+Bandit, `DAST` ZAP su sandbox effimera, `LLM` Tree-sitter + Shieldstral + modello con invariante *non-override* in [llm/verdict.go](../src/services/analyzers/llm/verdict.go#L120-L135)). | **Pienamente conforme** |
| **Isolation** | 6 reti Docker `internal: true` + `edge-net` + `egress-net` ([docker-compose.yml](../deploy/docker-compose.yml#L695-L720)); 2 istanze PostgreSQL 19 separate con TLS 1.3 + SCRAM-SHA-256; container non-root `read_only: true`, `cap_drop: ALL`; ZAP confinato con **Landlock ABI 4 + seccomp cBPF** ([confine.go](../src/services/analyzers/dast/confine.go#L129-L176), [seccomp.go](../src/services/analyzers/dast/seccomp.go#L41-L111)); `dast-target` monouso per singolo job via `bootId`. | **Eccellente** |
| **Separation of Privilege** | 4 chiavi secp256k1 distinte (`ADMIN` solo in `contract-deployer`, `ORACLE` e `REVOKER` solo in `monitor` e verificate distinte sia in [Deploy.s.sol](../src/contracts/script/Deploy.s.sol#L124-L126) sia in [chain.go](../src/services/monitor/chain.go#L154-L156), `ZK_NOTARY` solo in `zk-notary`); `GRANT UPDATE` column-level su PostgreSQL ([init-cert.sh](../deploy/postgres/init-cert.sh#L169-L184), [init-identity.sh](../deploy/postgres/init-identity.sh#L77-L82)). | **Eccellente** |
| **Monitoring & PRISM** | `RuntimeEnforcementMonitor` ([enforcer.go](../src/services/monitor/enforcer.go)) + modello DTMC PRISM a 11 stati verificato su 13 proprietà PCTL ([eth_adam_monitor.pm](../docs/formal/eth_adam_monitor.pm), [properties.pctl](../docs/formal/properties.pctl)). | **Conforme, ma con 2 race nel DB `oracle` che violano `P9`** *(vedi §3.1)* |
| **Verifica ZK / `oracle:8444`** | **Novità post-merge**: `GET /v1/oracle/jobs/{jobId}/verification-bundle` su `:8444` **è ora implementata** ([oracle/bundle.go](../src/services/oracle/bundle.go#L14-L90)) e rispetta al 100% il contratto binario/JSON di `zk-prover` (`noir.rs` e `prover.rs`) e `zk-notary` (`verifier.rs`): TLS 1.2 mTLS `CN=zk-prover`, `Content-Length` esplicito, campi camelCase 1:1 e `issuedAt` UTC `...Z` preservata byte-per-byte in `bundleCache`. | **Pronta per il test E2E reale** *(docs da aggiornare: dicono ancora `501`)* |
| **Web UI & Ruoli (`AAL1`/`AAL2`)** | Backend `auth` + `gateway` completi su tutte le 22 rotte OpenAPI; verifica client-side trustless `viem` a 4 hash implementata in [verify.ts](../src/web/src/lib/blockchain/verify.ts). Nella UI Svelte mancano però 3 flussi chiave (polling job, lista job e pulsante revoca `AAL2`). | **Parziale lato Frontend** *(vedi §3.2)* |

---

## 3. Bug Post-Merge & Criticità Architetturali / di Sicurezza

```mermaid
flowchart LR
    subgraph Bug_Critici_Post_Merge ["Punti di Attrito Post-Merge tra le 4 Track"]
        UI["Web UI (Track 2)\n- Manca polling /jobs e /revoke\n- Placeholder DAST errato"] -->|"422 / Retry-After persi"| GW["Gateway (Track 2)\n- SHA-256 IP senza salt\n- Timeout 30s < Revoke"]
        GW --> AU["Auth (Track 2)\n- Manca WEB_ORIGIN in Compose\n- AUDIT_IP_SALT inattivo su login"]
        GW --> VF["Verifier (Track 3)\n- Budget 210s < DAST 330s"]
        VF -->|"HTTP_WRITE_TIMEOUT 120s < 140s"| OR["Oracle (Track 4)\n- Race Watchdog vs Finalize\n- Split-brain Besu/DB su r.Context()\n- Stallo PROVING su 502\n- sboms ON CONFLICT DO NOTHING"]
        OR --> MN["Monitor & Besu (Track 4 + Track 1)"]
    end
```

### 3.1 Criticità P0 — Integrità Stato, Split-Brain On-Chain/DB, Auth & Deploy

1. **Race `FinalizeCertification` vs Watchdog (violazione proprietà PRISM `P9`) e corruzione `rejection_reason`**
   - **Dove**: [oracle/store.go](../src/services/oracle/store.go#L1338-L1345) e [oracle/watchdog.go](../src/services/oracle/watchdog.go#L50-L63).
   - **Problema**: `FinalizeCertification` esegue `UPDATE jobs SET state = 'CERTIFIED', expires_at = $2 WHERE job_id = $3` senza `AND state = 'MONITOR_CHECK'` (né `FOR UPDATE`) e senza azzerare `rejection_reason = NULL`. Se il watchdog scatta mentre `monitor.Enforce` sta minando la tx su Besu, il job passa da `REJECTED` a `CERTIFIED` (violando l'assorbimento della BSCC `REJECTED` dimostrata in PRISM `P9`) mantenendo `rejection_reason = "Analysis timeout exceeded"` nel `JobDetail`.
   - **Attenzione allo Split-Brain**: aggiungere solo `AND state = 'MONITOR_CHECK'` farebbe fallire la scrittura su PostgreSQL *dopo* che Besu ha già registrato il certificato on-chain, lasciando un certificato valido per 90 giorni su Besu ma **assente dal DB e quindi impossibile da revocare** (`404` su `/revoke`). Conviene escludere `MONITOR_CHECK` dallo sweep automatico del watchdog (lasciando che sia `oracle` a chiudere `MONITOR_CHECK` con `context.WithoutCancel`).

2. **Split-Brain permanente Besu vs PostgreSQL per uso di `r.Context()` dopo transazione minata (`attest` e `revoke`)**
   - **Dove**: [oracle/attest.go](../src/services/oracle/attest.go#L320-L345) e [oracle/certificates.go](../src/services/oracle/certificates.go#L223-L236).
   - **Problema**: dopo che `s.monitor.Enforce` o `s.monitor.Revoke` ha già confermato la transazione irreversibile su Besu, `oracle` chiama `FinalizeCertification(r.Context(), ...)` e `MarkCertificateRevoked(r.Context(), ...)`. Se il chiamante (`verifier` a `130s` o `gateway` a **`30s`**!) chiude la connessione un istante prima del commit SQL:
     - in `attest`: certificato valido on-chain ma inesistente su DB;
     - in `revoke`: certificato revocato on-chain ma `revoked = FALSE` su DB; ogni tentativo successivo dell'utente riceverà `502 UPSTREAM_ERROR` all'infinito perché `CertificateRegistry.sol` reverte con `CertificateAlreadyRevoked`!
   - **Soluzione**: usare `context.WithoutCancel(r.Context())` con timeout dedicato (`15s`) per la persistenza post-tx e rendere idempotente la revoca se il certificato risulta già revocato on-chain.

3. **Stallo del job in `PROVING` o `MONITOR_CHECK` su errore `502`/`503` in `POST /v1/oracle/attest`**
   - **Dove**: [oracle/attest.go](../src/services/oracle/attest.go#L280-L340) e [oracle/store.go](../src/services/oracle/store.go#L216-L243).
   - **Problema**: una volta portato il job a `PROVING` o `MONITOR_CHECK`, se `zk-prover` o `monitor` fallisce con `502`, `oracle` restituisce `502` senza transizionare il job a `REJECTED`. Il `verifier` tenta allora `PATCH /v1/jobs/{jobId}` a `REJECTED` ([verifier/job.go](../src/services/verifier/job.go#L177)), ma `oracle` risponde `409` perché `allowedPatchTransitions` blocca `PATCH` da `PROVING` in poi. Il job rimane bloccato fino al watchdog, perdendo la causa reale dell'errore.

4. **Tabella `sboms` con `ON CONFLICT (sbom_hash_sha256) DO NOTHING`: loop infinito di ri-verifica e verdetto stantio**
   - **Dove**: [oracle/store.go](../src/services/oracle/store.go#L1045-L1060) e [oracle/store_certificates.go](../src/services/oracle/store_certificates.go#L38-L46).
   - **Problema**: la SBOM CycloneDX normalizzata sullo stesso commit è deterministica (`sbom_hash_sha256` invariato), ma `sbom_verdict` e `metadata->>'rulesetHash'` dipendono dal DB CVE di Trivy:
     - se il DB Trivy viene aggiornato (`rulesetHash` cambia) e lo sviluppatore ri-certifica lo stesso commit, `ON CONFLICT DO NOTHING` mantiene il vecchio `rulesetHash` in `sboms`: al sync successivo **anche il nuovo certificato appena emesso viene subito rimarcato `needs_reverification = TRUE`** (loop infinito);
     - se una prima analisi era fallita con `sbom_verdict = 'ERROR'` (es. DB Trivy > 7 giorni) e dopo il rebuild di `sbom-gen` il commit viene certificato con successo, `GetJobDetail` ([oracle/store.go](../src/services/oracle/store.go#L929-L931)) legge ancora `'ERROR'` dalla `LEFT JOIN sboms` su un job `CERTIFIED`!

5. **`WEB_ORIGIN` cablata su `gateway` invece che su `auth` in Docker Compose**
   - **Dove**: [deploy/docker-compose.yml](../deploy/docker-compose.yml#L63) vs [deploy/docker-compose.yml](../deploy/docker-compose.yml#L120-L128) e [auth/main.go](../src/services/auth/main.go#L404-L408).
   - **Problema**: `gateway` riceve `WEB_ORIGIN` ma non la legge mai; `auth` la usa per WebAuthn (`RPID` e `RPOrigins`), ma non la riceve nel Compose! Qualsiasi cambio di porta/host in `.env` (o l'accesso via `https://127.0.0.1:8443`, esposto da [Caddyfile](../deploy/proxy/Caddyfile#L5)) rompe la registrazione e il login Passkey `AAL2`.

6. **`AUDIT_IP_SALT` inattivo sugli IP reali dei client (`SHA-256` non salato in `auth_audit_log`)**
   - **Dove**: [gateway/security.go](../src/services/gateway/security.go#L200-L203) e [auth/main.go](../src/services/auth/main.go#L165-L167).
   - **Problema**: `gateway` calcola `sha256.Sum256([]byte(clientIP(r)))` **senza salt** (invertibile in pochi secondi sull'intero spazio IPv4 $2^{32}$), e `auth` usa `AUDIT_IP_SALT` solo quando `ev.IPHash == ""` (`HMAC("gateway", auditSalt)`, che accade sempre su `register` e `logout` perché `gateway` non propaga l'IP su quelle rotte). Basta applicare `HashSessionToken(ev.IPHash, s.auditSalt)` su ogni `ev.IPHash != ""` in `auth` e passare `clientIpHash` anche su `register`/`logout`/WebAuthn.

---

### 3.2 Criticità P1 — Disallineamenti Cross-Track Frontend, Gateway e Timeout

7. **Contratto `dastEntrypoint` rotto nel placeholder UI + 3 rotte mancanti nel Frontend (`src/web/`)**
   - **Placeholder errato (`Track 2` vs `Track 3`)**: [+page.svelte](../src/web/src/routes/+page.svelte#L303) suggerisce `placeholder="es. uvicorn app:app --port 8000"`, ma [dast-target/discover.go](../src/services/analyzers/dast-target/discover.go#L97-L99) accetta **esclusivamente** `percorso.py` o `percorso.py:oggetto` (mai un comando shell!): seguire il suggerimento della UI manda sempre il job in `ERROR -> REJECTED`.
   - **Rotte mancanti in [client.ts](../src/web/src/lib/api/client.ts) e nei componenti Svelte**:
     1. `GET /api/v1/jobs` e `GET /api/v1/jobs/{jobId}`: dopo `Conferma e avvia analisi`, la UI non fa polling con `Retry-After` e non mostra mai lo stato di avanzamento della pipeline né `rejectionReason`/finding/CVE.
     2. `POST /api/v1/certificates/{certHash}/revoke`: [DeveloperDashboard.svelte](../src/web/src/lib/components/DeveloperDashboard.svelte) non ha alcun pulsante di revoca né il trigger automatico di step-up Passkey su `403 STEP_UP_REQUIRED` (`ApiError` scarta anche `payload.code`).
     3. Box di conferma pre-analisi (`MC-CLU-CODE-01` in [+page.svelte](../src/web/src/routes/+page.svelte#L292-L296)): non mostra `commitMessage`, `committedAt` e `confirmationExpiresAt`.
     4. In [RequesterView.svelte](../src/web/src/lib/components/RequesterView.svelte#L54): `isAddress('0x0000000000000000000000000000000000000000')` in `viem` vale `true`, e dopo la verifica on-chain mancano i pulsanti per scaricare su disco `CertificateDocument` e SBOM CycloneDX verificati (oltre alla ricerca diretta per `certHash`).

8. **Budget dei Timeout Incompatibili lungo la Catena**
   - **`MONITOR_ANALYSIS_TIMEOUT=300s`** ([deploy/.env.example](../deploy/.env.example#L94)): in [verifier/pipeline.go](../src/services/verifier/pipeline.go#L26-L30) lascia solo **`210s`** per fetch + analisi (`300s - 15s - 75s`), meno del singolo timeout di `dast-analyzer` (`330s`) o della sequenza `SAST (210s) + LLM (150s)`, specie con `MAX_CONCURRENT_JOBS=2` su analizzatori single-slot. Va portato a **`900s`** (`15m`).
   - **`oracle` `HTTP_WRITE_TIMEOUT=120s`** ([deploy/docker-compose.yml](../deploy/docker-compose.yml#L555)) è minore di `defaultProverTimeout (75s) + defaultMonitorTimeout (65s) = 140s` ([oracle/clients.go](../src/services/oracle/clients.go#L21-L22)): `oracle` può chiudere la connessione TCP verso `verifier` mentre sta completando `FinalizeCertification`.
   - **`gateway` client timeout `30s`** ([gateway/main.go](../src/services/gateway/main.go#L19)) è minore del timeout di submit transazione su Besu (`txSubmitTimeout = 45s` in `monitor/chain.go:31`, `65s` in `oracle`) durante `/revoke`.

9. **Gateway cancella codici errore `422` del `verifier`, header `Retry-After` ed è esposto a Login CSRF**
   - `isPublicUpstreamCode` ([gateway/server.go](../src/services/gateway/server.go#L381-L392)) non include `COMMIT_NOT_ON_DEFAULT_BRANCH` e `REPO_NOT_ACCESSIBLE` emessi da [verifier/handler.go](../src/services/verifier/handler.go#L28-L29), appiattendoli in `"Dati non validi."`.
   - `writeProxyResponse` ([gateway/server.go](../src/services/gateway/server.go#L361-L374)) non propaga `Retry-After` sugli status `>= 400` (`503` analizzatori/GitHub) né lo imposta sui `429` locali.
   - `csrfAllowed` ([gateway/security.go](../src/services/gateway/security.go#L134-L139)) esenta `/api/v1/auth/login` e `/register` dal controllo `Sec-Fetch-Site` senza verificare `Content-Type: application/json`, permettendo *Login CSRF* tramite form HTML `enctype="text/plain"`.

10. **Micro-disallineamenti di Validazione Cross-Track (`oracle` ↔ `zk-prover` / `monitor`)**
    - `engineVersion`: ammesso fino a `128` byte in `/analyzers/sync` ([oracle/sync.go](../src/services/oracle/sync.go#L18)), ma limitato a **`64` byte** in `/attest` ([oracle/attest.go](../src/services/oracle/attest.go#L20)) e nel circuito Noir ([lib.nr](../src/services/zk-circuit/rules/src/lib.nr#L7)); inoltre `validate.SafeString` ammette `\n`, che è il separatore dei 9 campi di `canonicalAttestationPayload`.
    - `jobMatchesStored` ([oracle/attest.go](../src/services/oracle/attest.go#L238-L243)) non verifica l'uguaglianza con `storedJob.SourceDigestSHA256` già registrato in `ANALYZING`.
    - `s.bundles.Put(jobId, ...)` ([oracle/attest.go](../src/services/oracle/attest.go#L258-L272)) non ha lock per-`jobId` in caso di retry sovrapposti.
    - `validateProof` in [monitor/enforcer.go](../src/services/monitor/enforcer.go#L168-L176) controlla la finestra 24h/5m solo se `proof.Mode == "noir"` senza verificare i 64 byte `proof.PublicInputs` `(oldest, newest)` e senza un margine di `~60s` rispetto a `block.timestamp` di Besu.

---

## 4. Valutazione Design Pattern SWE & Principi SOLID

### 4.1 Design Pattern Applicati con Eccellenza

- **Strategy & Adapter Pattern (`IZKVerifier` + `Prover` + `modelBackend`)**: disaccoppiamento esemplare on-chain ([IZKVerifier.sol](../src/contracts/src/interfaces/IZKVerifier.sol) con `NoirVerifierAdapter`, `TLSNotaryZKTLSAdapter`, `MockZKVerifier` e `BootstrapVerifier` per preservare il deploy deterministico a `nonce=1`) e off-chain (`enum Prover` in Rust e interfaccia `modelBackend` per routing `private -> local` vs `public -> Gemini` senza fallback insicuri).
- **Reference Monitor / Complete Mediation**: `monitor` ([enforcer.go](../src/services/monitor/enforcer.go)) ri-verifica autonomamente firme Ed25519, SHA-256 del documento canonico, verdetti e bound temporali prima di firmare transazioni EVM; `gateway` e `mtls.RequireClientCN` mediano ogni chiamata esterna e interna in modalità *fail-closed*.
- **DAG Scatter-Gather & Two-Tier Bulkhead**: [verifier/pipeline.go](../src/services/verifier/pipeline.go#L50-L98) massimizza il parallelismo (`DAST || (SBOM + SAST -> LLM)`) e combina il controllo di ammissione non-blocking del `verifier` con semafori single-slot *budget-aware* negli analizzatori (restituendo `503` anziché falsi `ERROR` firmati sotto carico).
- **Disposable Sandbox Sidecar + Self-Re-Exec Confinement**: combinazione avanzatissima in `dast` / `dast-target` (container effimero per singolo job via `bootId`, `PR_SET_DUMPABLE=0`, ri-esecuzione `confined-exec` con Landlock + seccomp su ZAP, doppio proxy loopback con verifica header `X-Eth-Adam-Nonce`).
- **Two-Pass AST Sanitizer + Sliding-Window Guardrail + Monotonic Verdict Combinator**: in `llm-analyzer` ([strip.go](../src/services/analyzers/llm/strip.go), [guardrail.go](../src/services/analyzers/llm/guardrail.go), [verdict.go](../src/services/analyzers/llm/verdict.go)), l'escaping JSON dentro tag XML rende strutturalmente impossibile la *delimiter injection* e `combine()` garantisce per costruzione `AC-INT-CERT-01`.
- **API Gateway (BFF), Read-Only Proxy con Transport Failover & Client-Side Trustless Verification**: netta separazione tra sessioni cookie `__Host-session` (`SameSite=Strict`), mTLS interno stateless e verifica diretta browser $\to$ `/rpc` (`rpc-proxy`) via `viem`.
- **Dependency Inversion (DIP) & Testabilità**: l'uso sistematico di interfacce (`authStore`, `certStore`, `zkProverClient`, `monitorClient`, `chainSubmitter`, `GuardrailClient`) e dell'orologio iniettabile `now func() time.Time` permette test unitari deterministici e veloci senza dipendenze esterne.

### 4.2 Violazioni SOLID Rilevate

- **Single Responsibility Principle (SRP)**: tutti i microservizi Go concentrano l'intero codice in un unico `package main` piatto; in particolare [oracle/store.go](../src/services/oracle/store.go) (`1.356` righe) e [zk-prover/src/noir.rs](../src/services/zk-prover/src/noir.rs) (`1.529` righe) accorpano trasporto, pooling di rete, algebra crittografica, regole di dominio e persistenza.
- **Open/Closed Principle (OCP)**: lo `switch` hardcoded `isPublicUpstreamCode` in [gateway/server.go](../src/services/gateway/server.go#L381-L409) richiede modifiche al Gateway per ogni nuovo errore semantico dei servizi interni; analogamente le costanti manuali `policyVersion` negli analizzatori richiedono bump manuali per far ruotare `rulesetHash`.

---

## 5. Catalogo Code Smells & Debito Tecnico

1. **Duplicazione Orizzontale Massiva (Violazione DRY — 9 `TODO(track3)` già aperti nel codice)**:
   - **Loader chiavi Ed25519 PEM (6 copie)**: `loadEd25519PrivateKey` copiata identica in `sast/key.go`, `dast/key.go`, `llm/key.go`; `loadEd25519PublicKey` triplicata in `llm/key.go`, `oracle/keys.go` e `monitor/keys.go` $\to$ da unificare in `src/services/pkg/crypto/`.
   - **Server mTLS + `/healthz` con versioni (4 copie)**: `sbom-gen/server.go`, `sast/server.go`, `dast/server.go`, `llm/server.go` duplicano `pkg/mtls` (ignorando peraltro `HTTP_READ_TIMEOUT`).
   - **Semaforo single-slot `acquire()` / `writeBusy()` (4 copie)**, **`canonicalJSON` a doppio marshal (3 copie in `sast`/`dast`/`llm`)**, **`execRunner` + buffer `capped` (3 copie)**, **`decodeStrictJSON` / `writeJSON` (4+ copie)** e **regex `jobIDRe` / `uuidRe` (ridefinite in 7 file)** $\to$ candidati naturali per `pkg/mtls`, `pkg/validate` e un piccolo `pkg/httpx`.
   - **Rust**: parser HTTP/1.1 del bundle (`parse_bundle_response` in `noir.rs:463-506` vs `response_body` in `verifier.rs:265-308`) e `load_ed25519_pubkey` duplicati tra `zk-prover` e `zk-notary` invece di stare in `zk-common`.
   - **Frontend Svelte**: `errorText()` triplicata e ~90 righe di CSS form duplicate tra `+page.svelte` (`401` righe) e `RequesterView.svelte`; path param `${notificationId}` e `${certHash}` non passati a `encodeURIComponent` in [client.ts](../src/web/src/lib/api/client.ts#L281-L324).
2. **Bug da Copy-Paste sulla Sanitizzazione Unicode Bidi**:
   - `verifier/github.go:336` e `llm/verdict.go:108` usano correttamente `unicode.Is(unicode.Bidi_Control, r)`, mentre `dast/verdict.go:164` e `dast-target/process.go:232` usano range hex manuali che **omettono `U+061C` (ARABIC LETTER MARK)**.
3. **Asimmetria nel Hardening dei Decoder JSON**:
   - `verifier` e `llm` usano `encoding/json/v2` (`RejectUnknownMembers`, rifiuta anche chiavi duplicate); `auth`, `gateway`, `oracle`, `sbom-gen`, `sast`, `dast` usano `encoding/json` v1 con `DisallowUnknownFields()`; **`monitor`** ([monitor/main.go](../src/services/monitor/main.go#L117)) usa `Decode` standard **senza** `DisallowUnknownFields()` né controllo di trailing data.
4. **Connection Pool PostgreSQL Scritto a Mano senza Health-Check (`oracle`)**:
   - `pgConnPool` in [oracle/store.go](../src/services/oracle/store.go#L363-L478) controlla solo `!conn.IsClosed()` (flag locale) senza `Ping` né `maxConnIdleTime`: dopo un restart di `certificate-db` può servire connessioni TCP morte facendo fallire la prima richiesta reale.
5. **Strutture In-Memory & Pulizia**:
   - `rateLimiter` in [gateway/security.go](../src/services/gateway/security.go#L60-L97) condivide una sola mappa (`10.000` chiavi, `10 req/min` totali su tutte le 9 rotte protette, sweep lineare $O(N)$ sotto mutex) tra `ip:` e `session:`, per cui uno flood di IP può mandare in `429` anche sessioni già autenticate; in `dast/sandbox.go:83` la mappa `used[bootID]` cresce senza bound; in `auth` manca un reaper periodico delle righe scadute in `sessions`.
6. **Risorse Morte e Disallineamenti Documentali / LaTeX**:
   - Config/codice morto: `tmpfs: /work/snapshots` su `verifier` ([docker-compose.yml](../deploy/docker-compose.yml#L198)), `PUBLIC_API_BASE` su `web`, `WEB_ORIGIN` su `gateway`, campo `issuedAtStrings` salvato in `jobs.details` e mai riletto, `getCertificateMetadata` in `client.ts` mai chiamata.
   - Limiti container mancanti: `sbom-gen` e `sast-analyzer` in `docker-compose.yml` non hanno `mem_limit` / `pids_limit` né `size=` su `/tmp` (a differenza di `dast*`, `llm-analyzer` e `zk-prover`).
   - Documentazione: `README.md`, `architecture.md`, `api-contracts.md` e `openapi-internal.yaml` dichiarano ancora che `oracle:8444` risponde `501` e che PRISM è *"da realizzare in Track 4"*; lo spostamento non ancora committato di `database.md`, `work-division.md` e `shieldstral_test.md` in `docs/development/old/` rompe **11 link** nei documenti principali; in [metadati.tex](../docs/latex/metadati.tex#L6) `\newcommand{\corso}{Software Security & Blockchain}` contiene una `&` non escapata (`\&`) che fa fallire la compilazione LaTeX.

---

## 6. Roadmap di Miglioramento Consigliata

> [!TIP]
> **Ordine di intervento suggerito prima della demo finale**:
> 1. **Fix P0 Backend & Compose (veloci, ~1-2 ore, zero impatto sui contratti congelati)**:
>    - Spostare `WEB_ORIGIN` (e aggiungere `WEBAUTHN_RP_ORIGINS` se usate anche `127.0.0.1`) su `auth` in `docker-compose.yml`; applicare `HMAC(ip, AUDIT_IP_SALT)` in `auth`.
>    - In `oracle`: usare `context.WithoutCancel` su `FinalizeCertification` e `MarkCertificateRevoked`; chiudere a `REJECTED` i job su errore `502` di prover/monitor; coordinare `FinalizeCertification` col watchdog; risolvere `ON CONFLICT (sbom_hash_sha256)` su `sboms` (o leggendo `sbomVerdict`/`rulesetHash` da `certificates.metadata` e `jobs.details` invece che dalla riga storica `sboms`!).
>    - Allineare i timeout: `MONITOR_ANALYSIS_TIMEOUT=900s`, `oracle` `HTTP_WRITE_TIMEOUT=180s`, `gateway` upstream timeout `75s`.
>    - In `gateway`: aggiungere `COMMIT_NOT_ON_DEFAULT_BRANCH` e `REPO_NOT_ACCESSIBLE` all'allowlist `422`, propagare `Retry-After` su `503`/`429` ed estendere `Sec-Fetch-Site` + `Content-Type: application/json` a `/login` e `/register`.
> 2. **Completamento Flussi UI (`src/web/`)**:
>    - Correggere il placeholder `dastEntrypoint` (`es. app.py:app`), mostrare `commitMessage` / `committedAt` / `confirmationExpiresAt` nel box di conferma, aggiungere il polling di `GET /api/v1/jobs/{jobId}` post-conferma, il pulsante di **Revoca** con step-up `AAL2` in `DeveloperDashboard.svelte`, il check anti-zero-address + download JSON/SBOM in `RequesterView.svelte`.
> 3. **Refactoring DRY mirato (`pkg/`)**:
>    - Estrarre `LoadEd25519PrivateKey`/`LoadEd25519PublicKey` in `pkg/crypto`, `ServeServiceWithHealth` in `pkg/mtls` e `JobID`/`UUID` + sanitizzazione Bidi Unicode in `pkg/validate` (risolvendo tutti i `TODO(track3)`).
> 4. **Test E2E Reale Stack Completo + Pulizia Docs/LaTeX**:
>    - Eseguire il giro completo `CERTIFIED` + `REVOKED` con l'`oracle:8444` reale e prova Noir su Besu QBFT, aggiornare i riferimenti `501`/PRISM/link `old/` nei Markdown e correggere `\&` in `metadati.tex`.
