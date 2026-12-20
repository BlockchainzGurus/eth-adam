# Piano di Suddivisione del Lavoro e Integrazione in Parallelo — `eth-adam`

Documento operativo post-**Fase 0 (Foundation Freeze)** per lo sviluppo indipendente e senza conflitti delle **4 Track** tra i 4 componenti del gruppo:
- **Nicola Giorgio De Cinque** (matr. `1140630`)
- **Serena Stefano** (matr. `1140776`)
- **Alessandro Stella** (matr. `1137420`)
- **Gabriele Vianello** (matr. `1126993`)

Contratti congelati in Fase 0:
- API pubbliche (`/api/v1/*`): [openapi.yaml](./openapi.yaml)
- API interne mTLS, sandbox, `zk-prover` / `zk-notary` (Rust, `tlsn v0.1.0-beta.1`) & RPC: [openapi-internal.yaml](./openapi-internal.yaml) e [api-contracts.md](./api-contracts.md)
- Fixture condivisa Go/Rust/Solidity per il formato del digest e delle firme zkTLS: [src/services/testdata/zktls/](../../src/services/testdata/zktls/) (contratto in [architecture.md](./architecture.md#5-adr-01-zktls-mpc-tls-locale-tlsn-v010-beta1--adapter-ecdsa-on-chain--predisposizione-zkvm))
- Schemi PostgreSQL 19 e privilegi column-level: [database.md](./database.md)
- Tipi Go e `go.mod`/`go.sum` congelati: [types.go](../../src/services/pkg/schema/types.go), [go.mod](../../src/services/go.mod)
- Criteri obbligatori d'esame: [eval_criteria.md](./evaluation/eval_criteria.md)

---

## 1. Matrice di Assegnazione e Confini di Proprietà (Zero Sovrapposizioni)

| Track | Ambito Tecnico | Directory / Servizi di Proprietà | Assegnatario |
| :--- | :--- | :--- | :--- |
| **Track 1** | **Blockchain, Smart Contracts & zkTLS MPC-TLS locale (opzionale zkVM)** | `deploy/besu/`, `src/contracts/`, workspace Rust `src/services/{Cargo.toml,Cargo.lock,rust-toolchain.toml,zk.Dockerfile,zk-common,zk-prover,zk-notary}` | **Gabriele Vianello** |
| **Track 2** | **Edge, Auth (`AAL1`+`AAL2` WebAuthn), API Gateway, RPC Proxy & Web UI** | `deploy/proxy/`, `deploy/postgres/init-identity.sh`, `src/services/{auth,gateway,rpc-proxy}`, `src/web/` | `TBD` |
| **Track 3** | **Verifier, SBOM (Lockfile+Syft+Trivy) & Analizzatori (SAST, DAST, LLM)** | `src/services/{verifier,sbom-gen}`, `src/services/analyzers/{sast,dast,dast-target,llm}`, `deploy/docker-compose.{cuda,macos}.yml`, `run-shieldstral-macos.sh` | `TBD` |
| **Track 4** | **Off-Chain Oracle (Notifiche+DB), Runtime Monitor & PRISM** | `deploy/postgres/init-cert.sh`, `src/services/{oracle,monitor}`, `docs/formal/` | `TBD` |

---

## 2. Dettaglio Task per Track

### Track 1 — Blockchain, Smart Contracts & Layer ZK (`Noir` + `zkTLS` MPC-TLS)

#### Completato e verificato (`feat/track1`)
- **Rete Hyperledger Besu QBFT** deterministica a 4 validatori (`deploy/besu/genesis.json`), failover 3/4 e recovery 4/4 verificati end-to-end.
- **[CertificateRegistry.sol](../../src/contracts/src/CertificateRegistry.sol)**: `MAX_VALIDITY_DURATION = 90 days`, tre controlli difensivi aggiuntivi (`InvalidVerifierContract`, `InvalidCommitHash`, `EmptyRevocationReason`), test unitari/fuzz (`62/62` test complessivi) e 3 invarianti (`CertificateRegistry.invariant.t.sol`, 256 run / 128 000 chiamate, 0 revert).
- **Circuito Noir (`src/services/zk-circuit/`) + [`HonkVerifier.sol`](../../src/contracts/src/verifiers/HonkVerifier.sol)**: Noir `1.0.0` / `bb 6.0.0`, `circuit_size = 732.169` gate (`< 1.048.576`), verifica delle 3 firme Ed25519 con SHA-512 calcolato **nel circuito**, validazione calendario RFC 3339 UTC e `noir-edwards-bignum v0.1.0-alpha.4`; verifica negativa `cheating-prover.sh` (`75/75` mutanti SHA-512 rifiutati + controprova `alpha.2`) e job CI `noir-circuit` (confronto bit-a-bit di `HonkVerifier.sol` e `vk_hash`).
- **[NoirVerifierAdapter.sol](../../src/contracts/src/verifiers/NoirVerifierAdapter.sol) + Deploy deterministico**: verifica UltraHonk fail-closed (`try/catch`), `MAX_AGE = 24 hours`, `MAX_CLOCK_SKEW = 5 minutes`, separazione `Deploy.s.sol` (`BootstrapVerifier`) + `DeployNoir.s.sol` per preservare `CertificateRegistry` a `nonce=1`, derivazione `ADMIN_ADDR` senza chiave in argv (`SEC-08`), `contract-deployer` con solo `REVOKER_ADDRESS` (`SEC-11`), `verifier_status()` esplicito per `mock`/`tlsnotary`/`noir` (`SEC-07`), immagine Foundry pinnata per digest e commit SHA (`SEC-10`).
- **`zk-prover` modalità `noir` (`src/services/zk-prover/src/noir.rs`)**: generazione offline delle prove (`noir-execute` + `bb prove --verify`), bundle verificato rispetto a `ProofRequest` (`owner`/`repo` inclusi, `SEC-09`), semaforo a 1 slot (`503` se occupato), timeout `60s`, `mem_limit: 2g`, immagine `distroless/cc` pinnata per digest con `bn254_g1.dat` verificato. Modalità `mock` e `tlsnotary` preservate invariate.
- **Dipendenze Rust & `cargo audit`**: upgrade del nostro codice (`zk-common`) a `k256 0.14` (rimuove `crypto-bigint 0.5.5` dal codice diretto, fixture identica), eccezioni motivate in `src/services/.cargo/audit.toml` (`RUSTSEC-2026-0387` da `tlsn` beta e `RUSTSEC-2026-0620` solo AVX-512/nightly) e gate `cargo-audit 0.23.0` in CI (`0` vulnerabilità non eccepite, 2 avvisi `unmaintained`).
- **Copertura & Analisi Statica Contratti**: gate CI [`scripts/check-lcov-coverage.sh`](../../scripts/check-lcov-coverage.sh) al **100%** su righe, statement, branch e funzioni per tutti i contratti scritti dal team (`src/`, escluso `HonkVerifier.sol`) e per `script/Deploy.s.sol` / `script/DeployNoir.s.sol`; Solhint `6.2.5 --max-warnings 0` (`0 errori, 0 avvisi`); report `forge-test-gas.txt`, `forge-coverage.txt`, `solhint.txt` e `remix-analyzer.md` (tutte le 10 segnalazioni motivate in [`src/contracts/reports/README.md`](../../src/contracts/reports/README.md)); autovalutazione manuale [`ethtrust-sl-v2.md`](../../src/contracts/reports/ethtrust-sl-v2.md).
- **Dimostrazione E2E su Besu a 4 nodi con finto oracle confinato (`src/services/test/e2e/`)**: `run.sh` completa 8/8 scenari (`PASS`) con CA/chiavi/validatori effimeri, prova reale `noir` registrata (~`3,054M` gas, ~`8s` per prova su 24 core / ~`11s` su 4 core con `2 GB` RAM), rifiuto prova alterata e `stale` (`25h`), failover 3/4, revoca e recovery 4/4. Report versionato in [`e2e-report.md`](../../src/services/test/e2e/reports/e2e-report.md).
- **Nota aperta**: listener `oracle:8444` dell'oracle vero (Track 4) risponde ancora `501`, quindi l'integrazione con l'oracle reale resta da provare.

#### Task rimanenti (Track 1)
1. **Relazione LaTeX**: sezioni Blockchain/ZK in [05_implementazione.tex](../latex/capitoli/05_implementazione.tex) e gas/coverage/tempi proving in [06_valutazione.tex](../latex/capitoli/06_valutazione.tex).
2. *(Dopo Track 4)* Rieseguire il flusso E2E `noir` contro l'oracle vero quando `GET /v1/oracle/jobs/{jobId}/verification-bundle` su `:8444` sarà implementata.
3. *(Opzionale a fine progetto)* Valutare migrazione a **zkVM** (`ZKVMVerifierAdapter.sol` dietro `IZKVerifier.sol`).

---

### Track 2 — Edge, Auth (`AAL1`/`AAL2`), API Gateway, RPC Proxy & Web UI

#### Pronto da Fase 0
- `Caddyfile` / `Caddyfile.dev` (CSP `default-src 'none'` solo su `/api/*` e `/rpc`; quella dell'HTML la emette SvelteKit con nonce), `rpc-proxy` (+ test, failover su `BESU_RPC_FALLBACK_URL`), `verify.ts` (`viem` a 4 hash), schema `identity-db` con `webauthn_credentials` e `sessions.aal` (`init-identity.sh`), tipi `AuthAssuranceLevel` e `SessionInfo` in `types.go`, dipendenze `pgx/v5`, `golang.org/x/crypto` e `go-webauthn/webauthn` in `go.mod`.

#### Task rimanenti (Track 2)
1. **`auth`**: implementare `register`, `login` (Argon2id + HIBP k-anonymity `AAL1`), `logout`, `verify-session` (restituisce `aal` e `hasPasskey`), flussi WebAuthn/FIDO2 Passkey (`register/{begin,finish}`, `login/{begin,finish}` per `AAL2`, `userVerification: required`) e audit log append-only.
2. **`gateway`**: implementare tutte le rotte di [openapi.yaml](./openapi.yaml), enforcement `AAL2` obbligatorio su `POST /api/v1/certificates/{certHash}/revoke` (`403 STEP_UP_REQUIRED`), lookup ristretto per `REQUESTER` (`GET /api/v1/certificates/lookup?repoUrl=...&commitSha=...`), proxy notifiche `DEVELOPER` (`/api/v1/notifications*`), CSRF Fetch Metadata e rate limiting.
3. **`src/web/`**: UI Svelte 5 per login password + registrazione/step-up Passkey (testabile con Virtual Authenticator WebAuthn in Playwright/DevTools), dashboard Developer con badge/banner ri-verifica, vista Requester di ricerca fuori banda + verifica obbligatoria `viem`.
4. Unit test Go + test UI + sezioni LaTeX su auth/RBAC/UI.

---

### Track 3 — Verifier, SBOM (Lockfile + Syft + Trivy) & Analizzatori

#### Pronto da Fase 0
- `sbom-gen/Dockerfile` air-gapped con **Syft** + **Trivy** + DB CVE pre-scaricato (`--skip-db-update --offline-scan`).
- `guardrail.go` (+ test) per Shieldstral, semaforo FIFO in `dast`, `sandboxSlot` in `dast-target`, `EngineVersion` / `RulesetHash` in `AnalyzerAttestation` e `attestation.go`.

#### Task rimanenti (Track 3)
> **Vincoli operativi da `ZKTLS_MODE=noir` (Track 1)**:
> - Le date `issuedAt` emesse dagli analizzatori **devono essere in UTC** (stringa RFC 3339 terminante con `Z`, senza offset numerici).
> - La registrazione on-chain accetta solo analisi con età massima di **24 ore** (`MAX_AGE = 24 hours`) e tolleranza nel futuro di **5 minuti** (`MAX_CLOCK_SKEW = 5 minutes`): oltre le 24 ore l'analisi va rieseguita.

1. **`verifier`**: orchestrazione GitHub API (`PAT` solo in RAM), **download del tarball HTTPS del commit pinnato in Go puro (l'immagine è `distroless`, senza `git`) e `crypto.VerifyGitTree` contro l'albero Git del commit prima di lanciare gli analizzatori** (il tarball omette i file `export-ignore`; `truncated: true` -> `ERROR`), calcolo di `sourceDigestSha256` con `crypto.ComputeSourceDigest`, raccolta `engineVersion`/`rulesetHash` dai 4 motori e sync verso `oracle` (`POST /v1/oracle/analyzers/sync`), pipeline parallela `sbom+sast+dast` -> sequenziale `llm`, invio a `oracle POST /v1/oracle/attest` e cleanup snapshot.
2. **`sbom-gen`**: pre-flight pinning/lockfile (`MC-CLU-SBOM-01`, `unpinnedDependencies`), generazione CycloneDX 1.6 (`Syft`), vendored-code SHA-256 (`AC-INT-SBOM-01`), scan CVE offline (`Trivy`, `sbomVerdict = FAIL` su `HIGH`/`CRITICAL` o unpinned).
3. **`sast-analyzer`, `dast-target`, `dast-analyzer`, `llm-analyzer`**: esecuzione reale scanner, esposizione `engineVersion` e `rulesetHash` in `/healthz` e nelle attestazioni firmate Ed25519 (nota `llm-analyzer`: usare parsing pure-Go compatibile con `CGO_ENABLED=0` oppure Dockerfile dedicato). In `llm-analyzer` l'`engineVersion` dell'attestazione deve essere il **modello realmente riportato dalla risposta dell'API** (non solo `GEMINI_MODEL`, la cui impostazione predefinita è `gemini-3.5-flash-lite`), e il codice passa solo in `codeFiles` (il vecchio campo duplicato è stato rimosso dallo schema).
4. Repository Python demo (pulito + vulnerabile/injection) e sezioni LaTeX.

---

### Track 4 — Off-Chain Oracle, Runtime Monitor, CertDB & PRISM

#### Pronto da Fase 0
- Logica `EnforceSafety` (inclusi `sbomVerdict == PASS` e durata `<= 90 giorni`) e `EnforceGuarantee` in [enforcer.go](../../src/services/monitor/enforcer.go) + test.
- Schema `certificate-db` (`init-cert.sh`) con `analyzer_versions`, `developer_notifications`, `sboms.sbom_verdict` e `GRANT UPDATE` column-level su `certificates` (incluse `needs_reverification` e `reverification_reason`).
- **Nota stato `docs/formal/`**: i file PRISM (`eth_adam_monitor.pm`, `properties.pctl`) **non** sono ancora presenti nel repository e vanno realizzati in questa Track.

#### Task rimanenti (Track 4)
> **Vincoli operativi da `ZKTLS_MODE=noir` (Track 1)**:
> - **Limite di 24 ore alla registrazione**: `NoirVerifierAdapter.sol` rifiuta prove la cui attestazione più vecchia supera `MAX_AGE = 24 hours` (o con `newest > block.timestamp + 5 minutes`); oltre le 24 ore va rieseguita l'analisi.
> - **Date `issuedAt` in UTC**: nel bundle JSON su `:8444` ogni `issuedAt` deve terminare con `Z` (stringa originale preservata byte-per-byte).
> - **Generazione della prova Noir**: circa **`8–11 secondi`** per prova (`~8s` su 24 core / `~11s` su 4 core), **una sola prova alla volta** (`POST /prove` restituisce `503` se un'altra prova è già in corso, limite memoria `2 GB`, timeout `60s`). Dimensionare i timeout e la coda di `oracle` di conseguenza.
> - **Costo gas registrazione Noir**: ~**`3,05M` gas** per `registerCertificate` su Besu QBFT (`gasPrice = 0` nella rete privata di progetto; tenere conto del gas limit di blocco in caso di batching).

1. **`monitor`**: caricare le 3 chiavi pubbliche Ed25519 (`keys/pub/`), integrare `go-ethereum` su Besu QBFT per `POST /v1/monitor/enforce` (`ORACLE_ROLE`) e `POST /v1/monitor/revoke` (`REVOKER_ROLE`), **con reinvio della stessa transazione già firmata (stesso nonce) sul nodo `BESU_RPC_FALLBACK_URL` se il nodo primario non risponde** (mai una nuova firma). `monitor` non riceve mai `ADMIN_SIGNER_PRIVATE_KEY`.
2. **`oracle`**: CRUD `jobs`, `POST /v1/oracle/attest` (ACID + `zk-prover /prove` con `ProofResponse` inclusivo di `proof_hex` già tipizzato in `src/services/pkg/schema/types.go` + `monitor /enforce`), **risposta reale di `GET /v1/oracle/jobs/{jobId}/verification-bundle` sul listener `:8444` (oggi `501`), con `issuedAt` delle attestazioni in UTC (stringa che termina con `Z`, conservata come stringa JSON originale)**, `POST /v1/oracle/analyzers/sync` (rileva nuova `engineVersion`/`rulesetHash`, marca `needs_reverification = TRUE` sui certificati attivi senza toccare `raw_json` né revocare on-chain, e crea righe in `developer_notifications`), endpoint lookup ristretto + notifiche + revoca, e watchdog/reaper (`CONFIRMATION_TTL`, timeout analisi, `CERTIFIED -> EXPIRED` dopo 90 giorni).
3. **`docs/formal/`**: creare `eth_adam_monitor.pm` (DTMC 11 stati) e `properties.pctl` (Safety + Guarantee/Response), eseguire **PRISM** e archiviare i risultati per [06_valutazione.tex](../latex/capitoli/06_valutazione.tex).

---

## 3. Definition of Done (DoD) per ogni Pull Request

- [ ] Nessun segreto hardcoded (`gitleaks` verde).
- [ ] Linter di sicurezza e complessità verdi (`golangci-lint`, `cargo clippy -D warnings` + `cargo fmt --check`, `solhint`, `svelte-check`, `hadolint`, `shellcheck`).
- [ ] Nessuna vulnerabilità nota nelle dipendenze (`govulncheck`, `npm audit`).
- [ ] Unit test verdi (`go test -race ./...`, `cargo test --release --workspace`, `forge test -vvv`).
- [ ] Piena conformità a [openapi.yaml](./openapi.yaml) e [openapi-internal.yaml](./openapi-internal.yaml).
- [ ] Conventional Commits rispettati (`./scripts/check-commit-msg.sh`).
