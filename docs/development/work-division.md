# Piano di Suddivisione del Lavoro e Integrazione in Parallelo — `eth-adam`

Documento operativo post-**Fase 0 (Foundation Freeze)** per lo sviluppo indipendente e senza conflitti delle **4 Track** tra i 4 componenti del gruppo:
- **Nicola Giorgio De Cinque** (matr. `1140630`)
- **Serena Stefano** (matr. `1140776`)
- **Alessandro Stella** (matr. `1137420`)
- **Gabriele Vianello** (matr. `1126993`)

Contratti congelati in Fase 0:
- API pubbliche (`/api/v1/*`): [openapi.yaml](./openapi.yaml)
- API interne mTLS, sandbox, `zk-notary` & RPC: [openapi-internal.yaml](./openapi-internal.yaml) e [api-contracts.md](./api-contracts.md)
- Schemi PostgreSQL 19 e privilegi column-level: [database.md](./database.md)
- Tipi Go e `go.mod`/`go.sum` congelati: [types.go](../../src/services/pkg/schema/types.go), [go.mod](../../src/services/go.mod)
- Criteri obbligatori d'esame: [eval_criteria.md](./evaluation/eval_criteria.md)

---

## 1. Matrice di Assegnazione e Confini di Proprietà (Zero Sovrapposizioni)

| Track | Ambito Tecnico | Directory / Servizi di Proprietà | Assegnatario |
| :--- | :--- | :--- | :--- |
| **Track 1** | **Blockchain, Smart Contracts & zkTLS MPC-TLS locale (opzionale zkVM)** | `deploy/besu/`, `src/contracts/`, `src/services/zk-prover/`, `src/services/zk-notary/` | **Gabriele Vianello** |
| **Track 2** | **Edge, Auth (`AAL1`+`AAL2` WebAuthn), API Gateway, RPC Proxy & Web UI** | `deploy/proxy/`, `deploy/postgres/init-identity.sh`, `src/services/{auth,gateway,rpc-proxy}`, `src/web/` | `TBD` |
| **Track 3** | **Verifier, SBOM (Lockfile+Syft+Trivy) & Analizzatori (SAST, DAST, LLM)** | `src/services/{verifier,sbom-gen}`, `src/services/analyzers/{sast,dast,dast-target,llm}`, `deploy/docker-compose.{cuda,macos}.yml`, `run-shieldstral-macos.sh` | `TBD` |
| **Track 4** | **Off-Chain Oracle (Notifiche+DB), Runtime Monitor & PRISM** | `deploy/postgres/init-cert.sh`, `src/services/{oracle,monitor}`, `docs/formal/` | `TBD` |

---

## 2. Dettaglio Task per Track

### Track 1 — Blockchain, Smart Contracts & Layer zkTLS (`zk-prover` + `zk-notary`)

#### Pronto da Fase 0
- Rete **Hyperledger Besu QBFT deterministica** a 4 validatori (`deploy/besu/genesis.json` + `setup.sh` che non sovrascrive mai `genesis.json`).
- [CertificateRegistry.sol](../../src/contracts/src/CertificateRegistry.sol) con `MAX_VALIDITY_DURATION = 90 days`, [TLSNotaryZKTLSAdapter.sol](../../src/contracts/src/verifiers/TLSNotaryZKTLSAdapter.sol) (verifica ECDSA `NOTARY_SIGNER` su `(DOMAIN_TAG, chainid, certHash, sbomHash, commitHash, sourceDigest, transcriptCommitment)`), [MockZKVerifier.sol](../../src/contracts/src/verifiers/MockZKVerifier.sol), [Deploy.s.sol](../../src/contracts/script/Deploy.s.sol) con invariante `nonce=0` (1 verifier) e `nonce=1` (`CertificateRegistry`), e unit/fuzz test Foundry.
- Stub `zk-prover` (`ZKTLS_MODE=mock|tlsnotary`, senza `egress-net` e senza residui Primus) e stub `zk-notary` su `oracle-net`.

#### Task rimanenti (Track 1)
1. Implementare handshake **MPC-TLS 2PC** tra `zk-prover` e `zk-notary` sui risultati di verifica cachati su `oracle-net`, generando la firma secp256k1 compatibile con `TLSNotaryZKTLSAdapter.sol`.
2. Espandere test `pytest` su `zk-prover` + `zk-notary` e report `forge coverage`, **Solhint** e **Remix Solidity Analyzer** (conformità **EthTrust SL v2**).
3. Validare bootstrap a 4 nodi Besu QBFT, tolleranza a 1 nodo spento e deploy offline automatico con `contract-deployer`.
4. *(Opzionale a fine progetto)* Valutare migrazione a **zkVM** (`ZKVMVerifierAdapter.sol` dietro `IZKVerifier.sol`).
5. Relazione LaTeX: sezioni Blockchain/ZK in [05_implementazione.tex](../latex/capitoli/05_implementazione.tex) e gas/coverage/tempi proving in [06_valutazione.tex](../latex/capitoli/06_valutazione.tex).

---

### Track 2 — Edge, Auth (`AAL1`/`AAL2`), API Gateway, RPC Proxy & Web UI

#### Pronto da Fase 0
- `Caddyfile` / `Caddyfile.dev`, `rpc-proxy` (+ test), `verify.ts` (`viem` a 4 hash), schema `identity-db` con `webauthn_credentials` e `sessions.aal` (`init-identity.sh`), tipi `AuthAssuranceLevel` e `SessionInfo` in `types.go`, dipendenze `pgx/v5`, `golang.org/x/crypto` e `go-webauthn/webauthn` in `go.mod`.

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
1. **`verifier`**: orchestrazione GitHub API (`PAT` solo in RAM), clone hardened pinnato a commit SHA, raccolta `engineVersion`/`rulesetHash` dai 4 motori e sync verso `oracle` (`POST /v1/oracle/analyzers/sync`), pipeline parallela `sbom+sast+dast` -> sequenziale `llm`, invio a `oracle POST /v1/oracle/attest` e cleanup snapshot.
2. **`sbom-gen`**: pre-flight pinning/lockfile (`MC-CLU-SBOM-01`, `unpinnedDependencies`), generazione CycloneDX 1.6 (`Syft`), vendored-code SHA-256 (`AC-INT-SBOM-01`), scan CVE offline (`Trivy`, `sbomVerdict = FAIL` su `HIGH`/`CRITICAL` o unpinned).
3. **`sast-analyzer`, `dast-target`, `dast-analyzer`, `llm-analyzer`**: esecuzione reale scanner, esposizione `engineVersion` e `rulesetHash` in `/healthz` e nelle attestazioni firmate Ed25519 (nota `llm-analyzer`: usare parsing pure-Go compatibile con `CGO_ENABLED=0` oppure Dockerfile dedicato).
4. Repository Python demo (pulito + vulnerabile/injection) e sezioni LaTeX.

---

### Track 4 — Off-Chain Oracle, Runtime Monitor, CertDB & PRISM

#### Pronto da Fase 0
- Logica `EnforceSafety` (inclusi `sbomVerdict == PASS` e durata `<= 90 giorni`) e `EnforceGuarantee` in [enforcer.go](../../src/services/monitor/enforcer.go) + test.
- Schema `certificate-db` (`init-cert.sh`) con `analyzer_versions`, `developer_notifications`, `sboms.sbom_verdict` e `GRANT UPDATE` column-level su `certificates` (incluse `needs_reverification` e `reverification_reason`).
- **Nota stato `docs/formal/`**: i file PRISM (`eth_adam_monitor.pm`, `properties.pctl`) **non** sono ancora presenti nel repository e vanno realizzati in questa Track.

#### Task rimanenti (Track 4)
1. **`monitor`**: caricare le 3 chiavi pubbliche Ed25519 (`keys/pub/`), integrare `go-ethereum` su Besu QBFT per `POST /v1/monitor/enforce` (`ORACLE_ROLE`) e `POST /v1/monitor/revoke` (`REVOKER_ROLE`).
2. **`oracle`**: CRUD `jobs`, `POST /v1/oracle/attest` (ACID + `zk-prover /prove` + `monitor /enforce`), `POST /v1/oracle/analyzers/sync` (rileva nuova `engineVersion`/`rulesetHash`, marca `needs_reverification = TRUE` sui certificati attivi senza toccare `raw_json` né revocare on-chain, e crea righe in `developer_notifications`), endpoint lookup ristretto + notifiche + revoca, e watchdog/reaper (`CONFIRMATION_TTL`, timeout analisi, `CERTIFIED -> EXPIRED` dopo 90 giorni).
3. **`docs/formal/`**: creare `eth_adam_monitor.pm` (DTMC 11 stati) e `properties.pctl` (Safety + Guarantee/Response), eseguire **PRISM** e archiviare i risultati per [06_valutazione.tex](../latex/capitoli/06_valutazione.tex).

---

## 3. Definition of Done (DoD) per ogni Pull Request

- [ ] Nessun segreto hardcoded (`gitleaks` verde).
- [ ] Linter di sicurezza e complessità verdi (`golangci-lint`, `solhint`, `ruff` + `bandit`, `svelte-check`, `hadolint`, `shellcheck`).
- [ ] Nessuna vulnerabilità nota nelle dipendenze (`govulncheck`, `pip-audit`, `npm audit`).
- [ ] Unit test verdi (`go test -race ./...`, `forge test -vvv`, `pytest`).
- [ ] Piena conformità a [openapi.yaml](./openapi.yaml) e [openapi-internal.yaml](./openapi-internal.yaml).
- [ ] Conventional Commits rispettati (`./scripts/check-commit-msg.sh`).
