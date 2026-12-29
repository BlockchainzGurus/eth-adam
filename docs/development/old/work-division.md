# Piano di Suddivisione del Lavoro e Integrazione in Parallelo — `eth-adam`

Documento operativo post-**Fase 0 (Foundation Freeze)** per lo sviluppo indipendente e senza conflitti delle **4 Track** tra i 4 componenti del gruppo:
- **Nicola Giorgio De Cinque** (matr. `1140630`)
- **Serena Stefano** (matr. `1140776`)
- **Alessandro Stella** (matr. `1137420`)
- **Gabriele Vianello** (matr. `1126993`)

Contratti congelati in Fase 0:
- API pubbliche (`/api/v1/*`): [openapi.yaml](../openapi.yaml)
- API interne mTLS, sandbox, `zk-prover` / `zk-notary` (Rust, `tlsn v0.1.0-beta.1`) & RPC: [openapi-internal.yaml](../openapi-internal.yaml) e [api-contracts.md](../api-contracts.md)
- Fixture condivisa Go/Rust/Solidity per il formato del digest e delle firme zkTLS: [src/services/testdata/zktls/](../../../src/services/testdata/zktls/) (contratto in [architecture.md](../architecture.md#5-adr-01-zktls-mpc-tls-locale-tlsn-v010-beta1--adapter-ecdsa-on-chain--predisposizione-zkvm))
- Schemi PostgreSQL 19 e privilegi column-level: [database.md](./database.md)
- Tipi Go e `go.mod`/`go.sum` congelati: [types.go](../../../src/services/pkg/schema/types.go), [go.mod](../../../src/services/go.mod)
- Criteri obbligatori d'esame: [eval_criteria.md](../evaluation/eval_criteria.md)

---

## 1. Matrice di Assegnazione e Confini di Proprietà (Zero Sovrapposizioni)

| Track | Ambito Tecnico | Directory / Servizi di Proprietà | Assegnatario |
| :--- | :--- | :--- | :--- |
| **Track 1** | **Blockchain, Smart Contracts & zkTLS MPC-TLS locale (opzionale zkVM)** | `deploy/besu/`, `src/contracts/`, workspace Rust `src/services/{Cargo.toml,Cargo.lock,rust-toolchain.toml,zk.Dockerfile,zk-common,zk-prover,zk-notary}` | **Gabriele Vianello** |
| **Track 2** | **Edge, Auth (`AAL1`+`AAL2` WebAuthn), API Gateway, RPC Proxy & Web UI** | `deploy/proxy/`, `deploy/postgres/init-identity.sh`, `src/services/{auth,gateway,rpc-proxy}`, `src/web/` | Alessandro Stella |
| **Track 3** | **Verifier, SBOM (Lockfile+Syft+Trivy) & Analizzatori (SAST, DAST, LLM)** | `src/services/{verifier,sbom-gen}`, `src/services/analyzers/{sast,dast,dast-target,llm}`, `deploy/docker-compose.{cuda,macos}.yml`, `run-shieldstral-macos.sh` | Nicola De Cinque |
| **Track 4** | **Off-Chain Oracle (Notifiche+DB), Runtime Monitor & PRISM** | `deploy/postgres/init-cert.sh`, `src/services/{oracle,monitor}`, `docs/formal/` | Serena Stefano |

---

## 2. Dettaglio Task per Track

### Track 1 — Blockchain, Smart Contracts & Layer ZK (`Noir` + `zkTLS` MPC-TLS)

#### Completato e verificato (`feat/track1`)
- **Rete Besu QBFT a 4 validatori**: la rete continua a funzionare con un nodo spento e il nodo riparte allineato.
- **[CertificateRegistry.sol](../../../src/contracts/src/CertificateRegistry.sol)**: tre controlli in più (verifier senza codice, `commitHash` non canonico, motivo di revoca vuoto) e test a invarianti.
- **Circuito Noir** (`src/services/zk-circuit/`): verifica le 3 firme Ed25519 degli analizzatori, SHA-512 compreso, e le date. La CI lo ricompila e controlla che `HonkVerifier.sol` sia identico a quello nel repository.
- **[NoirVerifierAdapter.sol](../../../src/contracts/src/verifiers/NoirVerifierAdapter.sol)**: verifica la prova on-chain e rifiuta analisi con più di 24 ore. Il deploy avviene in due passi ([Deploy.s.sol](../../../src/contracts/script/Deploy.s.sol) e [DeployNoir.s.sol](../../../src/contracts/script/DeployNoir.s.sol)), così l'indirizzo del registro non cambia.
- **`zk-prover` in modalità `noir`**: genera la prova senza accesso a Internet, una alla volta (`503` se occupato). Le modalità `mock` e `tlsnotary` sono invariate.
- **Qualità**: copertura 100% dei contratti scritti da noi, Solhint senza avvisi, segnalazioni di Remix motivate, autovalutazione EthTrust SL v2 e `cargo audit` in CI. I report sono in [`src/contracts/reports/`](../../../src/contracts/reports/).
- **Dimostrazione end-to-end** (`src/services/test/e2e/run.sh`): 8 scenari su 8 superati, con un finto oracle confinato nei test ([report](../../../src/services/test/e2e/reports/e2e-report.md)).
- **Da provare**: l'integrazione con l'oracle vero (Track 4), perché `oracle:8444` risponde ancora `501`.

#### Task rimanenti (Track 1)
1. **Relazione LaTeX**: sezioni Blockchain/ZK in [05_implementazione.tex](../../latex/capitoli/05_implementazione.tex) e gas/coverage/tempi proving in [06_valutazione.tex](../../latex/capitoli/06_valutazione.tex).
2. *(Dopo Track 4)* Rieseguire il flusso E2E `noir` contro l'oracle vero quando `GET /v1/oracle/jobs/{jobId}/verification-bundle` su `:8444` sarà implementata.
3. *(Opzionale a fine progetto)* Valutare migrazione a **zkVM** (`ZKVMVerifierAdapter.sol` dietro `IZKVerifier.sol`).

---

### Track 2 — Edge, Auth (`AAL1`/`AAL2`), API Gateway, RPC Proxy & Web UI

#### Pronto da Fase 0
- `Caddyfile` / `Caddyfile.dev` (CSP `default-src 'none'` solo su `/api/*` e `/rpc`; quella dell'HTML la emette SvelteKit con nonce), `rpc-proxy` (+ test, failover su `BESU_RPC_FALLBACK_URL`), `verify.ts` (`viem` a 4 hash), schema `identity-db` con `webauthn_credentials` e `sessions.aal` (`init-identity.sh`), tipi `AuthAssuranceLevel` e `SessionInfo` in `types.go`, dipendenze `pgx/v5`, `golang.org/x/crypto` e `go-webauthn/webauthn` in `go.mod`.

#### Completato (`feat/track2`)
- **`auth`** (`src/services/auth/`): implementati `register`, `login` (Argon2id + HIBP k-anonymity `AAL1`), `logout`, `verify-session` (`aal` e `hasPasskey`), flussi WebAuthn/FIDO2 Passkey (`register/{begin,finish}`, `login/{begin,finish}` per `AAL2`, `userVerification: required`) e audit log append-only.
- **`gateway`** (`src/services/gateway/`): implementate tutte le 22 rotte di [openapi.yaml](../openapi.yaml), enforcement `AAL2` obbligatorio su `POST /api/v1/certificates/{certHash}/revoke` (`403 STEP_UP_REQUIRED`), lookup ristretto per `REQUESTER` (`GET /api/v1/certificates/lookup?repoUrl=...&commitSha=...`), proxy notifiche `DEVELOPER` (`/api/v1/notifications*`), CSRF Fetch Metadata e rate limiting.
- **`src/web/`**: UI Svelte 5 per login password, registrazione e step-up Passkey, dashboard Developer con badge/banner di ri-verifica e vista Requester di ricerca fuori banda con verifica obbligatoria `viem`.
- **Test**: unit test Go per `auth`, `gateway` e `rpc-proxy`; test unitari Vitest (12/12 superati) e `svelte-check` (0 errori, 0 warning); test browser Playwright (`developer.spec.ts`, `requester.spec.ts`, `webauthn.spec.ts` con Virtual Authenticator e RPC mockato).
- **Da provare**: l'integrazione end-to-end reale con `verifier` (Track 3), `oracle` (Track 4) e Hyperledger Besu; in locale non erano inoltre presenti `go`, `golangci-lint`, `govulncheck` e `gitleaks` per rieseguire i controlli Go/sicurezza della DoD.

> **Nota:** Track 2 completata sul piano implementativo e di test sul branch `feat/track2`; restano da finalizzare le sezioni LaTeX e la verifica end-to-end con gli altri servizi. — **AleStella01**

#### Task rimanenti (Track 2)
1. **Relazione LaTeX**: completare e allineare le sezioni auth/RBAC/UI in [05_implementazione.tex](../../latex/capitoli/05_implementazione.tex) e [06_valutazione.tex](../../latex/capitoli/06_valutazione.tex) (bozze già presenti) con i risultati finali di integrazione.
2. *(Dopo Track 3/4)* Rieseguire la verifica end-to-end contro `verifier`, `oracle` e Besu reali.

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
- Logica `EnforceSafety` (inclusi `sbomVerdict == PASS` e durata `<= 90 giorni`) e `EnforceGuarantee` in [enforcer.go](../../../src/services/monitor/enforcer.go) + test.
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
3. **`docs/formal/`**: creare `eth_adam_monitor.pm` (DTMC 11 stati) e `properties.pctl` (Safety + Guarantee/Response), eseguire **PRISM** e archiviare i risultati per [06_valutazione.tex](../../latex/capitoli/06_valutazione.tex).

---

## 3. Definition of Done (DoD) per ogni Pull Request

- [ ] Nessun segreto hardcoded (`gitleaks` verde).
- [ ] Linter di sicurezza e complessità verdi (`golangci-lint`, `cargo clippy -D warnings` + `cargo fmt --check`, `solhint`, `svelte-check`, `hadolint`, `shellcheck`).
- [ ] Nessuna vulnerabilità nota nelle dipendenze (`govulncheck`, `npm audit`).
- [ ] Unit test verdi (`go test -race ./...`, `cargo test --release --workspace`, `forge test -vvv`).
- [ ] Piena conformità a [openapi.yaml](../openapi.yaml) e [openapi-internal.yaml](../openapi-internal.yaml).
- [ ] Conventional Commits rispettati (`./scripts/check-commit-msg.sh`).
