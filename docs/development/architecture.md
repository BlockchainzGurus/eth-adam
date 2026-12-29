# Architettura Sicura, Struttura del Repository e Specifiche UML — `eth-adam`

Documento di riferimento per la progettazione sicura e l'implementazione del sistema **eth-adam** (*Oracles for Software Bill of Materials on DLT*).
Allinea i modelli i\* ([system-decomposition.lonestar.json](../iStar%20model/system-decomposition.lonestar.json)), i controlli selezionati nell'analisi DUAL-STRIDE ([03_requisiti_threat_model.tex](../latex/capitoli/03_requisiti_threat_model.tex), [DUAl-STRIDE_version3.xlsx](../threat%20model/DUAl-STRIDE_version3.xlsx)) e i criteri di valutazione del corso ([eval_criteria.md](./evaluation/eval_criteria.md)).
I contratti operativi per lo sviluppo in parallelo sono definiti in [api-contracts.md](./api-contracts.md), [openapi.yaml](./openapi.yaml) e [openapi-internal.yaml](./openapi-internal.yaml). Schema del database e ripartizione originale del lavoro sono nei documenti superati [old/database.md](./old/database.md) e [old/work-division.md](./old/work-division.md).

---

## 1. Panoramica & Obiettivi di Secure Design

**eth-adam** separa nettamente i due ruoli previsti dal dominio: un **`DEVELOPER`** autenticato può sottomettere un repository GitHub (pubblico o privato tramite token fine-grained fornito *on-demand* e trattenuto esclusivamente in RAM) fissato a un commit SHA immutabile, monitorare i propri job e revocare i propri certificati; un **`REQUESTER`** autenticato può **solo** consultare e scaricare certificati e SBOM sanitizzati (inclusi quelli relativi a repository privati, strettamente privi di codice sorgente, snippet o PAT) e verificarli in autonomia on-chain. Il sistema genera la SBOM in formato CycloneDX rilevando eventuale *vendored code* (tracciato come avviso esplicito non bloccante), esegue tre analisi di sicurezza eterogenee secondo un'architettura ibrida **SAST-first → Shieldstral-guarded LLM** (**SAST** e **LLM** agnostici rispetto al linguaggio; **DAST v1** mirato a webapp Python Flask/FastAPI/ecc. tramite il sidecar isolato `dast-target`), raccoglie attestazioni crittografiche firmate, produce, tramite una sessione MPC-TLS locale, una firma di attestazione del notary verificabile on-chain (non una verifica ZK on-chain: vedi [ADR-01](#5-adr-01-zktls-mpc-tls-locale-tlsn-v010-beta1--adapter-ecdsa-on-chain--predisposizione-zkvm)), applica un **Runtime Enforcement Monitor** e ancora su **Hyperledger Besu** gli hash di `CertificateDocument`, SBOM, commit (`bytes32` zero-left-padded) e `sourceDigest` insieme allo stato di validità (`expiresAt`, `revoked`). Il client web verifica in autonomia tutti e quattro gli hash scaricati direttamente contro la blockchain via `/rpc` (`rpc-proxy` read-only).

Nella fase di analisi, `SBOM`, `DAST` e `SAST` partono in parallelo sullo snapshot *read-only* (`/work/shared-snapshots/<jobId>`); al termine della `SAST` deterministica (`Semgrep` + `Bandit`), il modulo `LLM Analyzer` riceve sia i file di codice privati di commenti/stringhe (AST stripping) sia le evidenze strutturate `SASTFindings` e l'eventuale flag `vendoredCodeDetected` per correlarli ed effettuare un audit semantico indipendente (logica applicativa, access control, backdoor multi-file). L'intero payload combinato (`UNTRUSTED_CODE` + `UNTRUSTED_SAST_EVIDENCE`) viene obbligatoriamente verificato dal guardrail locale **Shieldstral-1.0-3B** (*fail-closed*) prima di qualunque chiamata verso Gemini; inoltre l'attestazione firmata dell'LLM può confermare o aggravare il rischio (`PASS -> FAIL`), ma **non può mai sovrascrivere né declassare un `FAIL` deterministico della SAST**.

### Mappatura rispetto a `docs/development/evaluation/eval_criteria.md`

| Criterio | Scelta progettuale in `eth-adam` |
| :--- | :--- |
| **Distributed & Redundant** | Rete privata **Hyperledger Besu QBFT a 4 nodi validatori** ($3f+1$, tollera fino a 1 nodo guasto o bizantino); worker di analisi e gateway containerizzati e replicabili senza stato locale persistente tra job. |
| **Diverse** | **Diversity degli analizzatori** (SAST deterministico Semgrep + Bandit, DAST black-box OWASP ZAP su webapp Python in `dast-target`, analisi semantica ibrida SAST-guided + audit indipendente LLM con Gemini + guardrail Shieldstral senza potere di override sulla SAST) e **diversity tecnologica** (*polyglot stack*: **11 microservizi Go 1.27** + **2 servizi Rust** `zk-prover` e `zk-notary` (crate `tlsn` `v0.1.0-beta.1`), Solidity per on-chain, TypeScript/Svelte 5 per frontend; zero Python nel control plane). |
| **Isolation** | Segmentazione in **8 reti Docker**: **6 reti `internal: true`** (`auth-net`, `verifier-net`, `dast-sandbox-net`, `oracle-net`, `cert-net`, `chain-net`), più `edge-net` e `egress-net`; **2 istanze PostgreSQL 19 fisicamente separate** (accessibili solo ad `auth` e `oracle`); chiavi e certificati mTLS montati per singolo servizio (`./certs/<svc>/`, mai `ca.key`; `./keys/{sast,dast,llm,sbom}` separati da `./keys/pub`; `ADMIN_SIGNER_PRIVATE_KEY` solo nel job one-shot `contract-deployer`, `ZK_NOTARY_PRIVATE_KEY` solo in `zk-notary`); `oracle` isolato da `verifier-net`; container non-root `--read-only`, `--cap-drop=ALL`, `--security-opt=no-new-privileges`. |
| **Monitoring** | **Runtime Enforcement Monitor** in Go interposto come checkpoint obbligatorio tra Off-Chain Oracle e Besu (`registerCertificate` con `ORACLE_ROLE` e `revokeCertificate` con `REVOKER_ROLE`); **watchdog/reaper** periodico in `oracle` per timeout e scadenze e **riconciliatore** che chiude i job in `MONITOR_CHECK` leggendo la blockchain; **audit log append-only** su Identity DB e `analyzer_attestations` append-only + `UPDATE` a livello di colonna su `certificates` in Certificate DB. |
| **Obfuscation / Information Hiding** | Error masking custom senza stacktrace o dettagli DB verso il client; AST stripping di commenti e stringhe letterali prima dell'invio all'LLM; rimozione di `.git` e credenziali prima della distribuzione ai worker; certificati e SBOM sanitizzati (privi di snippet e sorgenti, anche per repo privati); nessun sorgente, PAT o SBOM in chiaro su blockchain (solo digest crittografici). |
| **Standard & Linee Guida** | Principi **Saltzer & Schroeder** (*Least Privilege*, *Complete Mediation*, *Separation of Privilege*, *Fail-Safe Defaults*), **OWASP**, linee guida **Sommerville**, **OpenZeppelin v5.7.0**, **EthTrust SL v2**, **Solhint** + **Remix Solidity Analyzer**, modellazione a catene di Markov e verifica formale in **PRISM**. |

---

## 2. Tech Stack Definitivo & Strategia Cross-Platform

Il sistema è progettato per funzionare in modo uniforme su **macOS (Apple Silicon)**, **Linux (con e senza NVIDIA CUDA)** e **Windows 11 Pro (WSL2 + Docker Desktop / NVIDIA)**.

| Layer | Tecnologia scelta | Versione target | Ruolo e note di sicurezza |
| :--- | :--- | :--- | :--- |
| **Blockchain privata** | **Hyperledger Besu** | `26.12.0` (`hyperledger/besu:26.12.0`) | Rete QBFT privata a 4 validatori in Docker; `genesis.json` allineato a `evm_version` di Foundry (`cancun`). |
| **Smart Contract** | **Solidity + Foundry** | `Solidity 0.8.28`, `Foundry v1.11.0` | Compilazione, unit/fuzz test (`forge test`), conformità **EthTrust SL v2**, check statici con **Solhint** e **Remix Solidity Analyzer**. |
| **Librerie Solidity** | **OpenZeppelin + Verifier ZK** | `OZ v5.7.0`, `forge-std v1.18.0`, `IZKVerifier` | `AccessControl` (`ORACLE_ROLE` / `REVOKER_ROLE` / `PAUSER_ROLE` / `DEFAULT_ADMIN_ROLE`), `Pausable`, `isValid()`, `sourceDigest`, scadenza e revoca on-chain. |
| **Backend Microservizi** | **Go (Golang)** | `Go 1.27` | **11 microservizi Go 1.27** (`gateway`, `auth`, `verifier`, `sbom-gen`, `sast-analyzer`, `dast-analyzer`, `dast-target`, `llm-analyzer`, `oracle`, `monitor`, `rpc-proxy`); `CGO_ENABLED=0`, immagini `gcr.io/distroless/static-debian12:nonroot`, mTLS nativo (`pkg/mtls` + `RequireClientCN`). Zero Python nel control plane. |
| **Librerie Go chiave** | `go-ethereum`, `jackc/pgx/v5`, `google.golang.org/genai`, `golang.org/x/crypto` | `pgx/v5`, latest | Binding `abigen` per Besu, query SQL parametrizzate e transazioni ACID, client Gemini SDK ufficiale, hashing password **Argon2id**. |
| **Layer ZK (astratto)** | **zkTLS** (`zk-prover` + `zk-notary`, workspace Rust in `src/services/`) / **Noir UltraHonk** (`NoirVerifierAdapter` + `HonkVerifier`) | `Rust 1.95`, `tlsn v0.1.0-beta.1` (tag Git, non su crates.io), Noir `v1.0.0` / `bb 6.0.0` | Isolato su `oracle-net` (`internal: true`, zero `egress-net`), mTLS TLS 1.3 con `CN` obbligatorio (`oracle` -> `zk-prover` -> `zk-notary`), immagine `distroless/cc-debian12:nonroot` da `src/services/zk.Dockerfile`; on-chain `TLSNotaryZKTLSAdapter.sol` (firma ECDSA EIP-191 del notary), `NoirVerifierAdapter.sol` (prova UltraHonk con `CIRCUIT_VK_HASH`, `ZK_{SAST,DAST,LLM,SBOM}_PUBLIC_KEY`, `MAX_AGE = 24h`, `MAX_CLOCK_SKEW = 5m`) o `MockZKVerifier.sol` dietro `IZKVerifier`; dettagli in [ADR-01](#5-adr-01-zktls-mpc-tls-locale-tlsn-v010-beta1--adapter-ecdsa-on-chain--predisposizione-zkvm). |
| **Web App Frontend** | **TypeScript + Svelte 5 / SvelteKit** | `TypeScript 6`, `Svelte 5.61.x`, `SvelteKit 3`, `Vite 8`, `viem` | Containerizzata dietro Caddy HTTPS; CSP stretta; cookie `HttpOnly; Secure; SameSite=Strict`; verifica hash indipendente lato client via `/rpc` (`rpc-proxy`). |
| **Reverse Proxy & Reti** | **Caddy 2 + `rpc-proxy`** | `caddy:2.11.9-alpine` + Go distroless | Caddy termina HTTPS su `edge-net` (security header globali, `CSP` `default-src 'none'` solo su `/api/*` e `/rpc`, payload max_size, routing `/api/*` -> `gateway`, `/rpc` -> `rpc-proxy`, `/` -> `web`); la CSP dell'HTML con nonce la emette SvelteKit. `rpc-proxy` (`edge-net` + `chain-net`) filtra Besu in sola lettura con failover su `besu-node-2` (`BESU_RPC_FALLBACK_URL`). |
| **Database (x2 separati)** | **PostgreSQL** (`identity-db` + `certificate-db`) | `PostgreSQL 19` (`postgres:19.0`) | Due istanze isolate su `auth-net` e `cert-net` con schema ibrido (colonne relazionali + `BYTEA` `raw_json` + `JSONB`), `uuidv7()`, `UPDATE` a livello di colonna su `certificates`, senza CAS esterno ([ADR-02](#6-adr-02-persistenza-ibrida-postgresql-19-bytea--jsonb-vs-nosql--cas-esterno)). |
| **SBOM & Vendored Check** | **Syft + Trivy (offline DB) + Go Hasher** | `syft:v1.26.1`, `trivy:0.63.0` | Container air-gapped dedicato (`sbom-gen/Dockerfile`): pre-flight lockfile/pinning (`MC-CLU-SBOM-01`), CycloneDX 1.6, vendored-code SHA-256 (`AC-INT-SBOM-01`) e scan CVE offline (`sbomVerdict = FAIL` su unpinned o CVE `HIGH`/`CRITICAL`). |
| **SAST** | **Semgrep + Bandit** | Versioni esatte (`==`) nel Dockerfile | Esecuzione *language-agnostic* con `--disable-nosem` e `--ignore-nosec`, container senza egress, firma crittografica del report + esportazione evidenze `SASTFinding`. |
| **DAST** | **OWASP ZAP + `dast-target`** | Tag ZAP esatto; framework Python di `dast-target` con `==` | Perimetro v1: **webapp Python** avviata dal container fisso non-root `dast-target` su `dast-sandbox-net` (`internal: true`, zero `docker.sock`) + baseline/API scan + firma Ed25519 del report (poiché DAST è *fail-closed*, in v1 solo webapp Python possono raggiungere `CERTIFIED`). |
| **LLM + Guardrail** | **Tree-sitter + Shieldstral-1.0-3B + Gemini API** | `Shieldstral 1.0 3B` | Audit *language-agnostic* **SAST-guided + audit semantico indipendente**: strip AST deterministico -> screening completo dell'intero payload (`codeFiles` + `SASTFindings`/snippet, serializzati con `json.Marshal` che escapa `<` e `>`) via Shieldstral (*fail-closed*) -> Gemini structured JSON + firma Ed25519 (senza potere di override su SAST `FAIL`). |
| **Verifica Formale** | **PRISM** | `4.12` | Catena di Markov ([eth_adam_monitor.pm](../formal/eth_adam_monitor.pm), [properties.pctl](../formal/properties.pctl)) sugli stati del `RuntimeEnforcementMonitor` per verificare Safety e Guarantee/Response. |

### 2.1 Pattern Cross-Platform per Shieldstral-1.0-3B

Shieldstral-1.0-3B calcola uno score di sicurezza continuo leggendo i **`logprobs`** dei token binari `yes`/`no` (`max_tokens=1`, `logprobs=true`). Il servizio `llm-analyzer` in Go dialoga con il guardrail esclusivamente tramite un contratto HTTP OpenAI-compatibile (`GUARDRAIL_BASE_URL` / `/v1/chat/completions`), senza dipendere dalla piattaforma sottostante:

- **Linux (CUDA) e Windows 11 Pro (WSL2 + NVIDIA Container Toolkit)** — profilo `deploy/docker-compose.cuda.yml`:
  - Avvia il container dedicato `shieldstral-vllm` (`vllm/vllm-openai`, `--tokenizer-mode mistral`) con prenotazione GPU NVIDIA (`deploy.resources.reservations.devices`), esponendo nativamente i `logprobs` sulla rete `verifier-net`.
- **macOS (Apple Silicon)** — profilo `deploy/docker-compose.macos.yml`:
  - Poiché i container Linux in Docker Desktop su macOS non hanno passthrough diretto verso Metal, `Shieldstral-1.0-3B` viene eseguito **nativamente sull'host macOS** tramite `deploy/scripts/run-shieldstral-macos.sh` (`llama-server` compilato con Metal o `mlx`), e `llm-analyzer` si collega via `GUARDRAIL_BASE_URL=http://host.docker.internal:11435/v1`.
- **Modalità fallback CPU** (per CI o ambienti privi di GPU): attivabile puntando `GUARDRAIL_BASE_URL` a un container `llama.cpp` CPU-only.

### 2.2 Hardening delle Due Istanze PostgreSQL 19 e Allineamento Threat Model

Le due istanze (`identity-db` su `auth-net` e `certificate-db` su `cert-net`) non condividono rete, credenziali né volumi:

1. **Trasporto ed autenticazione (`pg_hba.conf`)**: `ssl=on` con `ssl_min_protocol_version=TLSv1.3`, `hostnossl ... reject` per bloccare ogni connessione TCP in chiaro, `password_encryption=scram-sha-256` (`hostssl ... scram-sha-256`), verifica certificato CA lato client (`sslmode=verify-full`) e `--data-checksums` sui volumi `/var/lib/postgresql`.
2. **Least Privilege & Immutabilità**: `REVOKE ALL ON SCHEMA public FROM PUBLIC` e ruoli applicativi dedicati (`auth_app` su `auth_audit_log` ha solo `SELECT, INSERT` append-only; `oracle_app` su `sboms` ha solo `SELECT, INSERT` senza `UPDATE`/`DELETE`).
3. **Prevenzione SQL Injection (`CWE-89`)**: uso esclusivo di query parametrizzate (`$1, $2`) con `github.com/jackc/pgx/v5`, validazione rigorosa degli input in `src/services/pkg/validate/validate.go` (rifiuto byte nulli `\x00` e caratteri di controllo, canonicalizzazione URL, regex SHA) e vincoli `CHECK` su ogni tabella.
4. **Password, WebAuthn (`AAL1`/`AAL2`), Sessioni & Integrità Hash**: hashing con **Argon2id**, controllo password violate alla registrazione (`AC-EXT-LOGIN-01 C2`), credenziali hardware-backed WebAuthn/FIDO2 Passkey (`webauthn_credentials` per `AAL2`, `AC-EXT-LOGIN-01 C1` / `AC-INT-LOGIN-01`), colonna `sessions.aal`, durata certificati fissata a **90 giorni** (`MAX_VALIDITY_DURATION = 90 days`), tabelle `analyzer_versions` e `developer_notifications` con `GRANT UPDATE` column-level su `certificates` (`needs_reverification`, `reverification_reason`), e salvataggio in `BYTEA` (`raw_json`) dei byte canonici di certificato e SBOM.
5. **Allineamento diretto con `AC-EXT-LOGIN-02`**: in [03_requisiti_threat_model.tex](../latex/capitoli/03_requisiti_threat_model.tex) e [DUAl-STRIDE_version3.xlsx](../threat%20model/DUAl-STRIDE_version3.xlsx) l'abuse case `AC-EXT-LOGIN-02` è formulato come *SQL Injection (CWE-89)* con *parameterized queries*, *input validation* e *custom error pages*: l'adozione di PostgreSQL 19 + `pgx/v5` è allineata 1:1 con il threat model.

---

## 3. Struttura Completa del Repository

```text
eth-adam/
├── README.md
├── .githooks/                              # Git hooks nativi via Docker (commit-msg, pre-commit 8 controlli, pre-push)
├── .gitleaksignore                         # Eccezioni documentate per falsi positivi gitleaks
├── .hadolint.yaml                          # Regole linting/security per i Dockerfile
├── .github/
│   └── workflows/
│       └── ci.yml                          # Pipeline CI/CD bloccante (8 job: Go, Rust+audit, forge+LCOV, noir-circuit, web, infra, gitleaks, commit)
├── scripts/
│   ├── check-commit-msg.sh                 # Validatore locale/CI Conventional Commits
│   └── compute-source-digest.sh            # Ricalcolo lato REQUESTER di sourceDigestSha256 (stesso algoritmo di ComputeSourceDigest)
├── docs/
│   ├── development/
│   │   ├── architecture.md                 # Questo documento (architettura, struttura, UML, ADR)
│   │   ├── api-contracts.md                # Contratti API pubbliche, mTLS interni e RPC Besu
│   │   ├── openapi.yaml                    # Specifica OpenAPI 3.1.0 delle API pubbliche (/api/v1/*)
│   │   ├── openapi-internal.yaml           # Specifica OpenAPI 3.1.0 delle API interne mTLS, sandbox e rpc-proxy
│   │   ├── old/                            # Documenti superati (database, work-division, prova di Shieldstral, note iniziali)
│   │   └── evaluation/eval_criteria.md     # Criteri di valutazione ufficiali
│   ├── formal/
│   │   ├── README.md                       # Verifica formale PRISM
│   │   ├── eth_adam_monitor.pm             # Modello DTMC
│   │   └── properties.pctl                 # Proprietà PCTL
│   ├── iStar model/
│   ├── latex/
│   ├── risk_assessment/
│   └── threat model/
├── deploy/                                 # Orchestrazione e configurazioni di deploy alla root
│   ├── .env.example                        # Template variabili d'ambiente (placeholder CHANGE_ME_*, riempiti da setup.sh)
│   ├── docker-compose.yml                  # Stack base (Besu QBFT x4, 2x PostgreSQL 19, 11 servizi Go, 2 servizi Rust zk-*, snapshots-init, contract-deployer, Web)
│   ├── docker-compose.cuda.yml             # Override Linux/Windows CUDA (container vLLM + Shieldstral)
│   ├── docker-compose.macos.yml            # Override macOS Apple Silicon (host.docker.internal -> Metal)
│   ├── docker-compose.dev.yml              # Override dev con hot-reload ibrido (Docker Compose Watch)
│   ├── besu/
│   │   ├── genesis.json                    # Configurazione catena QBFT privata
│   │   └── nodes/                          # Chiavi e configurazioni node-1 .. node-4
│   ├── postgres/
│   │   ├── docker-entrypoint-tls.sh        # Wrapper cross-platform permessi chiavi TLS per utente postgres
│   │   ├── pg_hba.conf                     # Rifiuto TCP in chiaro (hostnossl reject) + hostssl scram-sha-256
│   │   ├── init-identity.sh                # Schema users/sessions/auth_audit_log + ruolo append-only
│   │   └── init-cert.sh                    # Schema jobs/analyzer_attestations/sboms/certificates + least-privilege
│   ├── proxy/
│   │   ├── Caddyfile                       # TLS termination, security header globali, CSP default-src 'none' su /api e /rpc, body limits
│   │   └── Caddyfile.dev                   # Override dev per Vite HMR (stessa struttura: la CSP dell'HTML resta quella di SvelteKit)
│   └── scripts/
│       ├── setup.sh                        # Setup cross-platform idempotente (CA isolata, certs/<svc>/ 65532-safe, keys/, chiavi dev admin/oracle/revoker/notary, migrazione .env, pulizia orfani)
│       └── run-shieldstral-macos.sh        # Avvio nativo Shieldstral con accelerazione Metal su macOS
└── src/
    ├── contracts/                          # Progetto Foundry (Solidity 0.8.28, OZ v5, Solhint)
    │   ├── README.md
    │   ├── foundry.toml
    │   ├── .solhint.json
    │   ├── src/
    │   │   ├── interfaces/
    │   │   │   └── IZKVerifier.sol         # Astrazione comune per TLSNotaryZKTLSAdapter (zkTLS) o futura zkVM
    │   │   ├── CertificateRegistry.sol     # Registro 90gg, onlyOracle, REVOKER_ROLE, isValid()
    │   │   └── verifiers/
    │   │       ├── HonkVerifier.sol        # Verifier UltraHonk generato da Barretenberg (non modificare manualmente)
    │   │       ├── NoirVerifierAdapter.sol # Verifica prove UltraHonk Noir con chiavi Ed25519 e finestra temporale (24h / 5m)
    │   │       ├── TLSNotaryZKTLSAdapter.sol # Verifica ECDSA EIP-191 della firma del notary sul digest vincolato al dominio (~60 righe)
    │   │       └── MockZKVerifier.sol      # Adapter mock per test/sviluppo locale (ZKTLS_MODE=mock)
    │   ├── script/
    │   │   ├── Deploy.s.sol                # Deploy su Besu QBFT con ADMIN_SIGNER_PRIVATE_KEY (verifier senza librerie / BootstrapVerifier a nonce=0, registro a nonce=1)
    │   │   └── DeployNoir.s.sol            # Deploy e collegamento di NoirVerifierAdapter + librerie di HonkVerifier via setZKVerifier
    │   └── test/
    │       ├── CertificateRegistry.t.sol   # Unit + fuzz test Foundry
    │       ├── CertificateRegistry.invariant.t.sol # Invarianti stateful (revoca, immutabilità, <= 90 gg)
    │       ├── Deploy.t.sol                # Test dello script di deploy (ruoli, modalità ZKTLS, indirizzi)
    │       ├── NoirVerifierAdapter.t.sol   # Unit test con prova reale UltraHonk (src/services/testdata/noir/proof.json)
    │       └── TLSNotaryZKTLSAdapter.t.sol # Unit + fuzz test del digest, della firma EIP-191 e dei vettori della fixture condivisa
    ├── services/
    │   ├── go.mod                          # Modulo Go 1.27 congelato (pgx/v5, x/crypto, go-webauthn, go-ethereum, genai)
    │   ├── go.sum                          # Checksum dipendenze condivise
    │   ├── go.Dockerfile                   # Dockerfile multi-stage distroless condiviso per i servizi Go
    │   ├── Cargo.toml / Cargo.lock         # Workspace Rust (edition 2024, membri zk-common, zk-prover, zk-notary); Cargo.lock committato
    │   ├── rust-toolchain.toml             # Rust 1.95.0 con clippy e rustfmt
    │   ├── zk.Dockerfile                   # Multi-stage rust:1.95-bookworm -> distroless/cc-debian12:nonroot (ARG SERVICE=zk-prover|zk-notary)
    │   ├── .dockerignore                   # Esclude target/ dal contesto di build
    │   ├── testdata/zktls/                 # Fixture condivisa Go/Rust/Solidity (bundle.json, chiavi pubbliche, expected.json)
    │   ├── .golangci.yml                   # Linter SWE & sicurezza (gosec, gocyclo, revive, bodyclose)
    │   ├── pkg/                            # Librerie Go condivise
    │   │   ├── mtls/                       # Caricamento certificati CA, client/server mTLS e RequireClientCN
    │   │   ├── crypto/                     # Firme attestazioni, SHA-256 canonico, CommitSHAToBytes32Hex, ComputeSourceDigest (sourcedigest.go), VerifyGitTree (gittree.go)
    │   │   ├── validate/                   # Sanitizzazione input, URL canonicalizer SSRF e validazione SHA
    │   │   ├── schema/                     # Tipi condivisi (Job, CertificateDocument, ProofResponse, SBOM)
    │   │   └── errors/                     # Errori sicuri senza leak verso il client
    │   ├── gateway/                        # API Gateway / BFF (Go): routing, RBAC, CSRF, rate limit, error masking
    │   ├── rpc-proxy/                      # Sidecar JSON-RPC read-only su Besu (Go distroless, whitelist eth_call ecc.)
    │   ├── auth/                           # Auth Service (Go): Argon2id, HIBP check, sessioni, audit log
    │   ├── verifier/                       # Verifier Interface + Repo Fetcher hardened (PAT solo in RAM, pin SHA)
    │   ├── sbom-gen/                       # Dockerfile air-gapped (Syft + Trivy DB offline) + pre-flight lockfile + vendored detector
    │   ├── analyzers/
    │   │   ├── sast/                       # Dockerfile + Go wrapper Semgrep (--disable-nosem) & Bandit (--ignore-nosec) + signer
    │   │   ├── dast/                       # Dockerfile + Go runner OWASP ZAP contro dast-target + signer
    │   │   ├── dast-target/                # Dockerfile + runner sandbox fisso non-root per webapp Python su dast-sandbox-net
    │   │   └── llm/                        # Go: AST strip -> Shieldstral guardrail -> Gemini + signer
    │   ├── zk-common/                      # Crate Rust: mTLS TLS 1.3 con verifica del CN, tipi JSON condivisi, Keccak-256 e firma EIP-191 (k256)
    │   ├── zk-prover/                      # Servizio Rust (oracle-net, zero egress): ZKTLS_MODE=noir | tlsnotary | mock; accetta solo CN=oracle su /prove
    │   │   └── src/{main.rs,prover.rs}     # POST /prove (mock deterministico o sessione MPC-TLS verso zk-notary e oracle:8444)
    │   ├── zk-notary/                      # Servizio Rust (oracle-net, zero egress): Verifier MPC-TLS 2PC; accetta solo CN=zk-prover su GET /session
    │   │   └── src/{main.rs,verifier.rs}   # Verifica transcript, 4 firme Ed25519 e match degli hash; firma EIP-191 con ZK_NOTARY_PRIVATE_KEY
    │   ├── oracle/                         # Off-Chain Oracle (Go): verifica firme/digest, storage CertDB, watchdog/reaper, riconciliatore, client ZK/Monitor; listener :8444 mTLS TLS 1.2 per il solo bundle
    │   └── monitor/                        # Runtime Enforcement Monitor (Go): Safety, Guarantee & tx Besu (register + revoke)
    └── web/                                # Svelte 5 / SvelteKit 3 / Vite 8 + TypeScript 6 + viem
        ├── Dockerfile
        ├── package.json
        ├── package-lock.json               # Versioni esatte (npm ci in Dockerfile, CI e hook)
        ├── tsconfig.json
        ├── vite.config.ts                  # Opzione csp di SvelteKit (nonce) passata a sveltekit(...); niente svelte.config.js (SvelteKit 3)
        └── src/
            ├── app.html
            ├── lib/
            │   ├── blockchain/verify.ts    # Client viem diretto su /rpc (rpc-proxy) per verifica 4 hash & isValid()
            │   └── api/client.ts           # Client tipizzato verso Gateway (cookie sessione)
            └── routes/                     # +layout.svelte, +page.svelte (Dashboard, Submit & Verifier)
```

### Ripartizione suggerita del lavoro (4 membri)

La ripartizione originale (task, mock per sviluppo isolato, milestone di integrazione e *Definition of Done*) è in [old/work-division.md](./old/work-division.md), documento superato:

1. **Blockchain & ZK**: `deploy/besu/`, `src/contracts/` (Foundry, OpenZeppelin, Solhint/Remix, EthTrust SL v2) e il workspace Rust `src/services/{zk-common,zk-prover,zk-notary}`.
2. **Auth, Gateway, RPC Proxy & Frontend**: `deploy/proxy/`, `deploy/postgres/init-identity.sh`, `src/services/{auth,gateway,rpc-proxy}` e `src/web/` (Svelte 5 + verifica `viem`).
3. **Verifier, SBOM & Analizzatori**: `src/services/{verifier,sbom-gen,analyzers/{sast,dast,dast-target,llm}}`, `deploy/docker-compose.{cuda,macos}.yml` e script Shieldstral.
4. **Oracle, Runtime Monitor & Verifica Formale**: `deploy/postgres/init-cert.sh`, `src/services/{oracle,monitor,pkg}`, `docs/formal/` (PRISM) e `deploy/scripts/setup.sh`.

---

## 4. Diagrammi UML

### 4.1 UML Deployment & Network Topology

Il diagramma mostra la segregazione fisica e logica tra i container su **8 reti Docker** (**6 `internal: true`** + `edge-net` + `egress-net`) e il canale `/rpc` read-only tramite `rpc-proxy` per la verifica indipendente `viem` del browser sulla blockchain senza attraversare Gateway, Oracle o Database.

```mermaid
flowchart TB
    Browser["Browser Utente\n(Developer / Requester + viem)"]

    subgraph edge_net ["edge-net (esposta su HTTPS)"]
        Proxy["Caddy 2\n(TLS, CSP, Body Limits, /api & /rpc)"]
        WebApp["Web App\n(Svelte 5 / SvelteKit)"]
        Gateway["API Gateway / BFF\n(Go 1.27, RBAC & Rate Limit)"]
        RPCProxy["RPC Read-Only Proxy\n(Go distroless, whitelist eth_call)"]
    end

    subgraph auth_net ["auth-net (internal: true)"]
        AuthSvc["Auth Service\n(Go + Argon2id + HIBP)"]
        IdentityDB[("Identity DB\nPostgreSQL 19")]
    end

    subgraph verifier_net ["verifier-net (internal: true)"]
        Verifier["Verifier Interface\n(Go Orchestrator)"]
        Fetcher["Repo Fetcher\n(PAT in RAM, egress github.com:443)"]
        SBOMGen["SBOM Generator\n(Syft + Vendored Check)"]
        SAST["SAST Worker\n(Semgrep + Bandit)"]
        DAST["DAST Worker\n(OWASP ZAP / Webapp Python)"]
        LLM["LLM Analyzer\n(Go + Tree-sitter Strip)"]
    end

    subgraph dast_net ["dast-sandbox-net (internal: true)"]
        DASTTarget["DAST Target Sandbox (dast-target)\n(Container Fisso Non-Root, RO, Zero docker.sock)"]
    end

    subgraph llm_backends ["Guardrail Locali"]
        ShieldCUDA["Shieldstral vLLM\n(Container CUDA Linux/Win)"]
        ShieldMac["Shieldstral Host Metal\n(macOS host.docker.internal)"]
    end

    subgraph egress_net ["egress-net (traffico HTTPS controllato in uscita)"]
        HIBP["HIBP API\n(k-anonymity SHA-1)"]
        GitHub["github.com:443\n(Clone & Metadata)"]
        Gemini["Google Gemini API\n(HTTPS Egress)"]
    end

    subgraph oracle_net ["oracle-net (internal: true)"]
        Oracle["Off-Chain Oracle\n(Go + Notifiche + Watchdog/Reaper + Riconciliatore)\n:8443 mTLS 1.3 / :8444 mTLS 1.2 (solo bundle)"]
        ZKProver["ZK Prover\n(Rust tlsn v0.1.0-beta.1, distroless/cc)\naccetta solo CN=oracle"]
        ZKNotary["Local ZK Notary\n(Rust tlsn v0.1.0-beta.1, distroless/cc)\naccetta solo CN=zk-prover"]
        Monitor["Runtime Enforcement Monitor\n(Go Sidecar)"]
    end

    subgraph cert_net ["cert-net (internal: true)"]
        CertDB[("Certificate & SBOM DB\nPostgreSQL 19")]
    end

    subgraph chain_net ["chain-net (internal: true)"]
        Besu["Hyperledger Besu QBFT\n(4 Validatori + CertificateRegistry.sol)"]
        Deployer["contract-deployer (one-shot)\nunico a ricevere ADMIN_SIGNER_PRIVATE_KEY"]
    end

    Browser -->|"HTTPS /api & UI (Cookie HttpOnly/Secure)"| Proxy
    Browser -.->|"HTTPS /rpc (viem verifica 4 hash)"| Proxy
    Proxy --> WebApp
    Proxy --> Gateway
    Proxy -.->|"POST /rpc (HTTP interno)"| RPCProxy
    RPCProxy -.->|"JSON-RPC read-only (whitelist)"| Besu

    Gateway -->|"mTLS (CN allowlist)"| AuthSvc
    Gateway -->|"mTLS (solo DEVELOPER)"| Verifier
    Gateway -->|"mTLS (jobs, cert/SBOM, revoke)"| Oracle
    AuthSvc -->|"TLS 1.3 + SCRAM-SHA-256"| IdentityDB
    AuthSvc -->|"HTTPS (egress-net)"| HIBP

    Verifier --> Fetcher
    Fetcher -->|"HTTPS (egress-net)"| GitHub
    Verifier -->|"Snapshot RO"| SBOMGen
    Verifier -->|"Snapshot RO"| SAST
    Verifier -->|"Snapshot RO"| DAST
    SAST -.->|"SASTFindings (evidenze JSON)"| Verifier
    Verifier -->|"Snapshot RO + SASTFindings"| LLM

    DAST -->|"Start/Scan/Stop HTTP isolato"| DASTTarget
    LLM -->|"HTTP interno (verifier-net)"| ShieldCUDA
    LLM -->|"host.docker.internal"| ShieldMac
    LLM -->|"HTTPS codice AST-stripped (egress-net)"| Gemini

    Verifier -->|"mTLS su oracle-net (Job CRUD & Attestazioni)"| Oracle
    Oracle -->|"POST /prove, mTLS 1.3 (CN=oracle)"| ZKProver
    ZKProver -->|"GET /session (Upgrade: tlsn), mTLS 1.3 (CN=zk-prover)"| ZKNotary
    ZKProver -->|"MPC-TLS 1.2 verso :8444, client cert CN=zk-prover"| Oracle
    Oracle -->|"mTLS (enforce, stato & revoke)"| Monitor
    Oracle -->|"TLS 1.3 + SCRAM-SHA-256"| CertDB
    Monitor -->|"JSON-RPC (ORACLE_ROLE / REVOKER_ROLE)"| Besu
    Deployer -->|"deploy/aggiornamento registro (DEFAULT_ADMIN_ROLE)"| Besu
```

> **Nota sulla rete `egress-net`**: solo i container con uscita esterna necessaria (`auth` → HIBP, `verifier` → GitHub, `llm-analyzer` → Gemini, `shieldstral-vllm` → pesi Hugging Face) transitano su `egress-net`; **`zk-prover` e `zk-notary` risiedono esclusivamente su `oracle-net` (`internal: true`)**, garantendo esecuzione 100% locale e offline.
>
> **Nota sulle porte di `oracle`**: `:8443` resta 100% mTLS TLS 1.3 (`RequireAndVerifyClientCert`) per tutte le API interne. Il motore MPC-TLS di `tlsn` parla solo TLS 1.2, quindi `oracle` apre un secondo listener `:8444` (`ORACLE_BUNDLE_TLS12_ADDR`) su `oracle-net`, TLS 1.2 con il solo cipher `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256`, certificato client obbligatorio con `CN=zk-prover`, che serve **unicamente** `GET /v1/oracle/jobs/{jobId}/verification-bundle` con `Content-Length` esplicito. La rotta non esiste su `:8443`.
>
> **Nota sui segreti on-chain**: `ADMIN_SIGNER_PRIVATE_KEY` (`DEFAULT_ADMIN_ROLE`) è montata solo nel job `contract-deployer` (derivata via `DeployScript.adminAddress()` senza passarla su riga di comando); `monitor` riceve `ORACLE_SIGNER_PRIVATE_KEY` e `REVOKER_SIGNER_PRIVATE_KEY`, mai la chiave admin; `contract-deployer` riceve solo `ORACLE_ADDRESS` e `REVOKER_ADDRESS` (dopo un `git pull` va rilanciato `./deploy/scripts/setup.sh`); `ZK_NOTARY_PRIVATE_KEY` arriva solo a `zk-notary`. Un `monitor` compromesso non può quindi cambiare `zkVerifier` né i ruoli del registro, e un `contract-deployer` compromesso non espone la chiave di revoca.

### 4.2 UML Class Diagram — Modello di Dominio, Interfacce & Smart Contract

```mermaid
classDiagram
    class User {
        +UUID id
        +string username
        +string email
        +string passwordHashArgon2id
        +UserRole role
        +bool active
        +time createdAt
    }

    class UserRole {
        <<enumeration>>
        DEVELOPER
        REQUESTER
    }

    class Session {
        +UUID id
        +string tokenHash
        +UUID userId
        +UserRole role
        +time expiresAt
        +time createdAt
    }

    class AuthAuditEvent {
        +int64 id
        +UUID userId
        +string eventType
        +string ipHash
        +time timestamp
        +bool success
    }

    class AnalysisJob {
        +string jobId
        +UUID userId
        +string canonicalRepoURL
        +string owner
        +string repo
        +string commitSHA
        +string commitMessage
        +string sourceDigestSHA256
        +JobState state
        +time confirmationExpiresAt
        +time createdAt
        +time expiresAt
    }

    class JobState {
        <<enumeration>>
        SUBMITTED
        AWAITING_CONFIRMATION
        FETCHING
        ANALYZING
        AGGREGATING
        PROVING
        MONITOR_CHECK
        CERTIFIED
        REJECTED
        EXPIRED
        REVOKED
    }

    class AnalyzerAttestation {
        +string jobId
        +AnalyzerKind kind
        +string commitSHA
        +string sourceDigest
        +Verdict verdict
        +string reportHashSHA256
        +time issuedAt
        +bytes signature
    }

    class AnalyzerSummary {
        +AnalyzerKind kind
        +Verdict verdict
        +string reportHashSHA256
        +time issuedAt
    }

    class SASTFinding {
        +string tool
        +string ruleId
        +string severity
        +string filePath
        +int line
        +string cwe
        +string message
        +string snippet
    }

    class AnalyzerKind {
        <<enumeration>>
        SAST
        DAST
        LLM
    }

    class Verdict {
        <<enumeration>>
        PASS
        FAIL
        ERROR
    }

    class SBOMDocument {
        +string sbomHashSHA256
        +string formatCycloneDX
        +string commitSHA
        +bool vendoredCodeDetected
        +bytes rawJSON
    }

    class CertificateDocument {
        +string schemaVersion
        +string jobId
        +string canonicalRepoURL
        +string owner
        +string repo
        +string commitSHA
        +string sourceDigestSHA256
        +string sbomHashSHA256
        +bool vendoredCodeDetected
        +Verdict overallVerdict
        +AnalyzerSummary[3] analyzers
        +time issuedAt
        +time expiresAt
    }

    class CertificateSummary {
        +string certHashSHA256
        +string sbomHashSHA256
        +string commitSHA
        +string sourceDigestSHA256
        +bool vendoredCodeDetected
        +Verdict overallVerdict
        +time issuedAt
        +time expiresAt
        +bool revoked
        +string txHash
        +string revocationTxHash
    }

    class GuardrailClient {
        <<interface>>
        +EvaluatePromptInjection(assembledPayload string) float64
    }

    class ZKProver {
        <<service Rust, mTLS CN=oracle>>
        +Prove(req ProofRequest) ProofResponse
    }

    class RuntimeEnforcementMonitor {
        +EnforceSafety(req MonitorEnforceRequest) bool
        +EnforceGuarantee(job AnalysisJob, timeout Duration) JobState
        +RevokeOnChain(certHash string, reason string) string
    }

    class CertificateRegistry {
        <<Solidity Contract>>
        +bytes32 ORACLE_ROLE
        +bytes32 REVOKER_ROLE
        +mapping certificates
        +IZKVerifier zkVerifier
        +registerCertificate(bytes32 certHash, bytes32 sbomHash, bytes32 commitHash, bytes32 sourceDigest, uint64 expiresAt, bytes proof, bytes publicInputs)
        +revokeCertificate(bytes32 certHash, string reason)
        +isValid(bytes32 certHash) bool
    }

    class IZKVerifier {
        <<Solidity Interface>>
        +verify(bytes proof, bytes publicInputs) bool
    }

    User --> UserRole
    User "1" --> "*" Session : owns
    Session --> UserRole
    User "1" --> "*" AuthAuditEvent
    User "1" --> "*" AnalysisJob : submits (DEVELOPER only)
    AnalysisJob --> JobState
    AnalysisJob "1" *-- "3" AnalyzerAttestation
    AnalyzerAttestation "1" o-- "*" SASTFinding : SAST evidence
    AnalyzerAttestation --> AnalyzerKind
    AnalyzerAttestation --> Verdict
    AnalysisJob "1" *-- "1" SBOMDocument
    AnalysisJob "1" --> "0..1" CertificateDocument
    CertificateDocument "1" *-- "3" AnalyzerSummary
    CertificateDocument "1" o-- "1" SBOMDocument
    CertificateSummary ..> CertificateDocument : summarizes
    RuntimeEnforcementMonitor ..> AnalysisJob : monitors
    RuntimeEnforcementMonitor ..> AnalyzerAttestation : validates
    RuntimeEnforcementMonitor ..> CertificateRegistry : anchors & revokes
    CertificateRegistry ..> IZKVerifier : delegates attestation check
```

### 4.3 UML Sequence Diagram — Flusso di Certificazione e Verifica Indipendente

```mermaid
sequenceDiagram
    autonumber
    actor D as Developer (Browser)
    actor R as Requester / Developer (Browser + viem)
    participant GW as Gateway & Auth (Go + IdentityDB)
    participant VF as Verifier & Repo Fetcher (Go)
    participant AN as SBOM / SAST / DAST+Target / LLM+Shieldstral
    participant OR as Off-Chain Oracle & ZK Prover
    participant MN as Runtime Enforcement Monitor (Go)
    participant DB as Certificate DB (PostgreSQL 19)
    participant RP as RPC Proxy (Read-Only)
    participant BC as Besu (CertificateRegistry.sol)

    D->>GW: Login DEVELOPER (Argon2id + Session Cookie HttpOnly/Secure)
    GW-->>D: Sessione attiva + audit log append-only

    D->>GW: POST /api/v1/jobs/prepare (GitHub URL + PAT opzionale in RAM)
    GW->>VF: Canonizza URL e risolvi commit SHA (solo DEVELOPER)
    VF->>OR: POST /v1/jobs (crea job AWAITING_CONFIRMATION su CertDB)
    VF-->>D: Metadati canonici (owner, repo, commitSHA, confirmationExpiresAt)
    D->>GW: POST /api/v1/jobs/{jobId}/confirm (MC-CLU-CODE-01)

    VF->>VF: Tarball HTTPS del commit estratto in Go in /work/shared-snapshots/<jobId> + VerifyGitTree contro l'albero Git, sourceDigest, PAT azzerato
    par Analisi iniziali su snapshot Read-Only
        VF->>AN: SBOM Gen (Syft + vendored-code check non bloccante)
        VF->>AN: SAST language-agnostic (Semgrep --disable-nosem + Bandit --ignore-nosec)
        VF->>AN: DAST v1 (dast-analyzer -> dast-target Python su dast-sandbox-net + OWASP ZAP)
    end
    AN-->>VF: SBOM CycloneDX + SBOM/SAST/DAST Attestations firmate + SASTFindings

    VF->>AN: LLM Analyzer (CodeFiles AST-stripped + SASTFindings + vendoredCodeDetected)
    AN->>AN: Shieldstral verifica l'intero payload combinato (fail-closed)
    AN->>AN: Se guardrail OK -> Gemini JSON audit semantico (non puo' declassare SAST FAIL)
    AN-->>VF: Attestazione LLM firmata Ed25519

    VF->>OR: POST /v1/oracle/attest (job, SBOM, 4 attestazioni)
    OR->>OR: Verifica firme Ed25519 e costruisce CertificateDocument immutabile -> certHash
    OR->>OR: Genera prova (zk-prover /prove: mock oppure sessione MPC-TLS con zk-notary che firma l'attestazione)
    OR->>DB: Transazione ACID: analyzer_attestations + sboms + certificates (raw_json, tx_hash nullo) + jobs = MONITOR_CHECK

    OR->>MN: POST /v1/monitor/enforce (Safety + Guarantee check)
    alt Invarianti soddisfatti (4 PASS, firme OK, ZK OK, entro timeout T)
        MN->>BC: registerCertificate(certHash, sbomHash, commitHash, sourceDigest, expiresAt, proof, publicInputs)
        BC->>BC: onlyRole(ORACLE_ROLE) + IZKVerifier.verify() + emit CertificateRegistered
        BC-->>MN: Tx Receipt (ancorato)
        MN-->>OR: ALLOW_ANCHOR + txHash
        OR->>DB: Aggiorna certificates.tx_hash e jobs.state = CERTIFIED
    else Violazione invariante o timeout T scaduto
        MN-->>OR: 412 SAFETY_VIOLATION -> stato REJECTED
    else Esito incerto (errore o risposta persa)
        OR->>MN: GET /v1/monitor/certificates/{certHash}
        MN->>BC: getCertificate, eventi e nonce (sola lettura)
        MN-->>OR: REGISTERED -> CERTIFIED / ABSENT -> REJECTED / PENDING -> resta MONITOR_CHECK (riconciliatore)
    end

    Note over R,BC: Verifica indipendente lato Requester / Developer (AC-EXT-SBOM-01, AC-INT-CODE-02, MC-CLU-CERT-01/02)
    R->>GW: GET /api/v1/certificates/{certHash} + /sbom (sanitizzati, senza codice sorgente)
    GW->>OR: Legge raw_json canonici da Certificate DB
    R->>R: Ricalcola SHA-256 (certHash, sbomHash) e estrae commitHash/sourceDigest
    R->>RP: POST /rpc (eth_call isValid & getCertificate via viem)
    RP->>BC: JSON-RPC read-only whitelist
    BC-->>R: valid=true/false, sbomHash, commitHash, sourceDigest, expiresAt, revoked
```

### 4.4 UML State Machine Diagram & Proprietà Formali PRISM

Questo diagramma definisce esattamente la macchina a stati governata dal **Runtime Enforcement Monitor**, dal **watchdog/reaper** periodico e dal **riconciliatore** di `oracle`, ed è modellata nel file PRISM [docs/formal/eth_adam_monitor.pm](../formal/eth_adam_monitor.pm), che però non comprende il ritorno da `PROVING` ad `AGGREGATING` né l'attesa con la blockchain non raggiungibile.

```mermaid
stateDiagram-v2
    [*] --> SUBMITTED : Richiesta ricevuta
    SUBMITTED --> AWAITING_CONFIRMATION : URL canonizzato & SHA risolto
    SUBMITTED --> REJECTED : URL invalido o SSRF bloccato

    AWAITING_CONFIRMATION --> FETCHING : Conferma utente (MC-CLU-CODE-01)
    AWAITING_CONFIRMATION --> REJECTED : Annullato o timeout CONFIRMATION_TTL

    FETCHING --> ANALYZING : Snapshot pinnato & PAT rimosso dalla RAM
    FETCHING --> REJECTED : Errore fetch / repo-bomb / timeout

    ANALYZING --> AGGREGATING : SBOM + SAST + DAST + LLM completati
    ANALYZING --> REJECTED : Timeout T_analysis (MONITOR_ANALYSIS_TIMEOUT) o crash worker

    AGGREGATING --> PROVING : 4 firme valide & digest allineati & tutti PASS
    AGGREGATING --> REJECTED : Almeno 1 FAIL/ERROR, injection rilevata o firma invalida

    PROVING --> MONITOR_CHECK : Prova generata (firma di attestazione del notary o mock)
    PROVING --> REJECTED : Errore prover, timeout o PROVING fermo da 120 s
    PROVING --> AGGREGATING : Prover occupato o artefatti non salvati (503, si può ritentare)

    MONITOR_CHECK --> CERTIFIED : Safety OK -> Tx Besu confermata (anche letta dalla catena)
    MONITOR_CHECK --> REJECTED : Safety violata o certificato assente on-chain

    CERTIFIED --> EXPIRED : block.timestamp >= expiresAt (on-chain + watchdog oracle)
    CERTIFIED --> REVOKED : revokeCertificate() on-chain (REVOKER_ROLE)
    EXPIRED --> [*]
    REVOKED --> [*]
    REJECTED --> [*]
```

Un job in `MONITOR_CHECK` non viene mai chiuso per timeout: il certificato può già essere on-chain, quindi decide solo la blockchain. Il certificato è salvato con `tx_hash` nullo prima dell'invio e, se la risposta del monitor va persa, l'esito si legge dalla catena ([api-contracts.md](./api-contracts.md) §3.8). Con la blockchain ferma il job può quindi superare $T$; il monitor rifiuta comunque nuovi ancoraggi oltre quel limite.

#### Proprietà formali per Runtime Enforcement Monitor e PRISM ([docs/formal/properties.pctl](../formal/properties.pctl))

1. **Safety** (*nessun certificato viene mai registrato on-chain senza tutte le garanzie crittografiche e di analisi*):
   - Invariante temporale: `G !(state = CERTIFIED & (!sast_pass | !dast_pass | !llm_pass | !sigs_valid | !zk_valid | !digest_match | injection_detected))`
   - Equivalente in PRISM (PCTL): `P<=0 [ F (state=CERTIFIED & (!all_pass | !sigs_valid | !zk_valid | !digest_match)) ]`
2. **Guarantee / Response** (*ogni richiesta confermata raggiunge obbligatoriamente uno stato terminale certo `CERTIFIED` o `REJECTED` entro il bound temporale $T$, salvo finché la blockchain non è raggiungibile*):
   - Invariante temporale: `G (state = FETCHING -> F<=T (state = CERTIFIED | state = REJECTED))`
   - Equivalente in PRISM (PCTL): `P>=1 [ F<=T (state=CERTIFIED | state=REJECTED) ]` (a partire da `state=FETCHING`)

---

## 5. ADR-01: `zkTLS` MPC-TLS Locale (`tlsn` v0.1.0-beta.1) + Adapter ECDSA On-Chain + Predisposizione `zkVM`

### 5.1 Contesto e decisione

La prima formulazione di questo ADR (server di notarizzazione TLSNotary standalone della serie `alpha`, più ricostruzione di foglie Merkle custom in Solidity) è stata abbandonata per quattro incompatibilità strutturali:

1. `tlsn-core` inserisce nell'albero Merkle solo i propri campi interni di protocollo, mai foglie applicative custom.
2. Il motore MPC-TLS di `tlsn` opera su **TLS 1.2** (AES-128-GCM, autenticazione client opzionale), mentre il control plane interno Go ([mtls.go](../../src/services/pkg/mtls/mtls.go)) impone **mTLS TLS 1.3**.
3. Non esiste un client MPC-TLS a garbled circuits in Go: la libreria ufficiale è il crate Rust unificato **`tlsn` `0.1.0-beta.1`**, distribuito **solo come tag Git** (non è su crates.io) e compilabile con **Rust >= 1.95**.
4. Il server di notarizzazione standalone è stato dismesso a monte dopo la serie `alpha` a favore delle primitive dirette `Prover` e `Verifier` del crate `tlsn`.

**Decisione (KISS e verificabilità reale)**: workspace Rust unico in `src/services/` (`Cargo.lock` committato, immagine `src/services/zk.Dockerfile`: `rust:1.95-bookworm` -> `gcr.io/distroless/cc-debian12:nonroot`, entrambi pinnati per digest) con supporto esplicito alle modalità `mock`, `tlsnotary` (attestazione ECDSA del notary, congelata per confronto) e **`noir`** (prova ZK **UltraHonk** reale offline verificata on-chain da `NoirVerifierAdapter.sol` + `HonkVerifier.sol`).

| Componente | Ruolo | Chi può chiamarlo |
| :--- | :--- | :--- |
| **`zk-prover`** (`https://zk-prover:8443`) | `GET /healthz`; `POST /prove`. Con `ZKTLS_MODE=mock` restituisce una prova deterministica per `MockZKVerifier.sol`; con `ZKTLS_MODE=tlsnotary` apre una sessione MPC-TLS (`tlsn::Prover`) verso `oracle:8444`; con **`ZKTLS_MODE=noir`** scarica il bundle da `oracle:8444` (mTLS TLS 1.2), verifica la corrispondenza con `ProofRequest` (`job_id`, `owner`, `repo`, 4 hash, regole e 4 firme Ed25519) ed esegue `noir-execute` + `bb prove --verify` offline (`env_clear`, `kill_on_drop`, timeout `60s`, 1 prova alla volta -> `503` se occupato, `mem_limit: 2g`, senza `zk-notary`). Configurazione/file mancanti -> `503` senza fallback a `mock`. | Solo `CN=oracle` (mTLS TLS 1.3, `/healthz` escluso) |
| **`zk-notary`** (`https://zk-notary:8443`) | Usato solo in `ZKTLS_MODE=tlsnotary`. `GET /healthz`; `GET /session` (`Upgrade: tlsn`). Fa da **Verifier** MPC-TLS 2PC (`tlsn::Verifier`), verifica il transcript e firma con `ZK_NOTARY_PRIVATE_KEY` (secp256k1, EIP-191). All'avvio verifica che la chiave derivi `ZK_NOTARY_ADDRESS` e carica da `KEYS_DIR` le chiavi pubbliche `sast.pub`, `dast.pub`, `llm.pub`, `sbom.pub`: se ne manca una non parte. | Solo `CN=zk-prover` (mTLS TLS 1.3, `/healthz` escluso) |
| **`oracle:8444`** | Listener dedicato mTLS **TLS 1.2** (`ORACLE_BUNDLE_TLS12_ADDR`, rete `oracle-net` `internal: true`) per la sola rotta `GET /v1/oracle/jobs/{jobId}/verification-bundle`, sempre con `Content-Length` (mai `Transfer-Encoding: chunked`). | Solo `CN=zk-prover` |
| **`NoirVerifierAdapter.sol` + `HonkVerifier.sol`** | Modalità **`noir`**: verifica on-chain una prova **UltraHonk** (`HonkVerifier.sol` generato da `bb 6.0.0`, mai modificato a mano) su **18 valori pubblici** (`chainId`, 4 hash con gli hash da 32 byte divisi in due metà da 128 bit, 4 chiavi pubbliche Ed25519 immutabili, `oldest`, `newest`), imponendo `MAX_AGE = 24 hours` e `MAX_CLOCK_SKEW = 5 minutes` rispetto a `block.timestamp`. `try/catch` *fail-closed*. | `CertificateRegistry.registerCertificate` |
| **`TLSNotaryZKTLSAdapter.sol`** | Modalità `tlsnotary`: `ECDSA.tryRecover` della firma EIP-191 su `keccak256(abi.encode(DOMAIN_TAG, block.chainid, certHash, sbomHash, commitHash, sourceDigest, transcriptCommitment))`: deve coincidere con `NOTARY_SIGNER`. Nessun parsing BCS, nessuna Merkle proof. | `CertificateRegistry.registerCertificate` |

Contratti di codifica `tlsnotary` (identici in Go, Rust e Solidity, verificati con la fixture comune [`src/services/testdata/zktls/`](../../src/services/testdata/zktls/)): `DOMAIN_TAG = keccak256("eth-adam:tlsnotary:v1")`; `commitHash` = SHA a 40 hex con zero-padding a sinistra; `transcriptCommitment = keccak256(keccak256(sent) || keccak256(recv))` sul transcript **completo e interamente rivelato**, calcolato dal notary; firma di 65 byte `r || s || v` con `v` in {27, 28} e `s` basso; `proof_hex = abi.encode(bytes32 transcriptCommitment, bytes signature)`, `public_inputs_hex = abi.encode(bytes32 transcriptCommitment)`; limiti `MAX_SENT_DATA = 4096` e `MAX_RECV_DATA = 32768`.

### 5.2 Cosa verifica la prova (`zk-notary` in `tlsnotary`, circuito Noir in `noir`)

In modalità **`tlsnotary`**, `zk-notary` firma **solo se** tutti i controlli passano, altrimenti non emette alcuna firma. I quattro hash firmati (`certHash`, `sbomHash`, `commitHash`, `sourceDigest`) si leggono **dal transcript verificato**, mai da valori dichiarati dal prover:

- catena X.509 del server verificata contro `ca.crt` e `ServerName::Dns("oracle")`; transcript rivelato per intero, senza byte oscurati;
- richiesta esattamente `GET /v1/oracle/jobs/{jobId}/verification-bundle`; risposta `200` con `Content-Length` coerente (`Transfer-Encoding` rifiutato); JSON senza campi sconosciuti; `jobId` uguale a quello del path;
- `sbomVerdict`, `overallVerdict` e le 4 attestazioni a `PASS`, con esattamente una `SAST`, una `DAST`, una `LLM` e una `SBOM`, quest'ultima con `reportHashSha256` uguale a `sbomHash`;
- **le 4 firme Ed25519 valide** con le chiavi pubbliche di analizzatori e `sbom-gen` (`KEYS_DIR`, payload canonico a 9 campi come in [attestation.go](../../src/services/pkg/crypto/attestation.go)): un `oracle` compromesso non può inventare un `PASS`;
- `jobId`, `commitSha` e `sourceDigest` di ogni attestazione uguali a quelli del bundle.

In modalità **`noir`** (`src/services/zk-circuit/`), prima di avviare `noir-execute` + `bb` il prover controlla anche `owner` e `repo` rispetto a `ProofRequest` (`SEC-09`), quindi il circuito dimostra in zero-knowledge (senza esporre `jobId`, `engineVersion`, `rulesetHash`, `reportHashSha256`, firme né date singole) che su **18 valori pubblici** (`[chainId, certHi, certLo, sbomHi, sbomLo, commit, sourceHi, sourceLo, sastHi, sastLo, dastHi, dastLo, llmHi, llmLo, sbomKeyHi, sbomKeyLo, oldest, newest]`):
- le 4 firme Ed25519 sono valide sul payload canonico a 9 campi con **SHA-512 calcolato dentro il circuito** (evita la falsificazione della firma a partire dall'hash);
- le chiavi pubbliche usate corrispondono alle 4 chiavi fissate in `NoirVerifierAdapter.sol` (`SAST_KEY`, `DAST_KEY`, `LLM_KEY`, `SBOM_KEY`);
- l'attestazione `SBOM` ha `reportHashSha256` uguale allo `sbomHash` pubblico: la SBOM ancorata è quella firmata da `sbom-gen`;
- tutti e 4 i verdetti sono `PASS`, nei ruoli corretti (`SAST`, `DAST`, `LLM`, `SBOM`), sullo stesso `jobId`, `commitSha` e `sourceDigest`, senza caratteri di controllo e con hash esadecimali minuscoli;
- ogni `issuedAt` è una data RFC 3339 UTC valida e soddisfa `oldest <= issuedAt <= newest`; `NoirVerifierAdapter.sol` impone poi on-chain `oldest + 24 hours >= block.timestamp` e `newest <= block.timestamp + 5 minutes`.

### 5.3 Trust model e fiducie residue (da riportare nella relazione)

- **Cosa dimostra la prova Noir e cosa NON dimostra**: la prova UltraHonk verificata da `NoirVerifierAdapter.sol` dimostra crittograficamente on-chain che le 4 attestazioni sono firmate dalle chiavi Ed25519 di analizzatori e `sbom-gen` registrate nell'adapter, hanno verdetto `PASS` (quindi anche `sbomVerdict`), riguardano lo stesso `jobId`/`commitSha`/`sourceDigest`, usano date UTC valide in `[oldest, newest]` e hanno meno di `24 ore` (tolleranza futuro `5 minuti`), e che `sbomHash` è quello firmato da `sbom-gen`: nemmeno un `oracle` o un `monitor` compromesso può ancorare un'altra SBOM. **Non dimostra** la bontà dell'analisi di Semgrep/ZAP/LLM né di Syft/Trivy e **non copre `certHash`**, che non è firmato da alcun analizzatore e resta dipendente da `oracle`.
- **Chiavi Ed25519 di analizzatori e `sbom-gen`**: la prova vale quanto le chiavi Ed25519 (`deploy/keys/{sast,dast,llm,sbom}`): chi ne sottrae una può firmare un falso `PASS`.
- **Noir, Barretenberg e librerie del circuito**: Noir `1.0.0`, `bb 6.0.0`, `zkpassport/sha512 v0.2.0` e `noir-edwards-bignum v0.1.0-alpha.4` non sono coperti da una verifica formale esterna; gli autori di Noir ne sconsigliano l'uso in produzione.
- **Possibile vincolo dimenticato nel circuito**: un vincolo mancante potrebbe far accettare prove false. Mitigazione adottata: revisione manuale vincolo per vincolo, 21 casi test (`test-cases.py`), controllo negativo `cheating-prover.sh` (75/75 mutazioni SHA-512 rifiutate e controprova `alpha.2`) e confronto bit-a-bit di `HonkVerifier.sol` in CI.
- **Admin singolo EOA**: `DEFAULT_ADMIN_ROLE` è detenuto da una singola chiave (`ADMIN_SIGNER_PRIVATE_KEY`, isolata in `contract-deployer`) che può sostituire il verificatore con `setZKVerifier` o concedere ruoli (in produzione va sostituita con multisig/timelock senza modificare il contratto).
- **Notary locale (solo `tlsnotary`)**: nella topologia v1 `zk-notary` usa una chiave separata (`ZK_NOTARY_PRIVATE_KEY`) ma è gestito dallo stesso operatore della piattaforma; inoltre la prova `tlsnotary` è una **firma di attestazione ECDSA EIP-191**, **non** una verifica ZK on-chain.
- **Età delle analisi (solo `tlsnotary`)**: la validità di 90 giorni decorre dalla registrazione on-chain. In modalità **`noir`** il problema è mitigato on-chain da `NoirVerifierAdapter.sol` (`MAX_AGE = 24 hours`, `MAX_CLOCK_SKEW = 5 minutes`, valutati a `block.timestamp`). In modalità **`tlsnotary`** (congelata per confronto senza modificare `DOMAIN_TAG` né formato prova) nulla controlla l'età delle analisi: se rilevato, resta la revoca (`REVOKER_ROLE`).
- **Dipendenza `crypto-bigint 0.5.5` (`RUSTSEC-2026-0387`) in `tlsn` beta**: il nostro codice (`zk-common`) è stato aggiornato a **`k256 0.14`** (rimuovendo l'uso diretto di `crypto-bigint 0.5.5`), ma `tlsn v0.1.0-beta.1` è in versione beta e porta ancora transitivamente `crypto-bigint 0.5.5` non aggiornabile da noi. L'advisory (`RUSTSEC-2026-0387`) e `RUSTSEC-2026-0620` (`curve25519-dalek 4.1.3`, backend AVX-512 non attivo su Rust 1.95 stabile) sono gestiti come eccezioni motivate in [`src/services/.cargo/audit.toml`](../../src/services/.cargo/audit.toml) e controllati in CI da `cargo-audit 0.23.0`.
- **Limite `SEC-09` su `owner`/`repo` in `tlsnotary`**: `zk-prover` confronta `owner` e `repo` del bundle JSON con `ProofRequest` **solo in modalità `noir`**; in modalità `tlsnotary` (congelata) il confronto non viene effettuato (vengono verificati i 4 hash e `jobId`).
- **Oracle vero ancora da provare**: la dimostrazione E2E completa (`src/services/test/e2e/run.sh`) copre il formato bundle e i pacchetti Go condivisi (`mtls.NewBundleServer`, `crypto.SignAttestation`) tramite un finto oracle confinato, ma non il codice del Track 4.
- **Chiavi di sviluppo**: `setup.sh` deriva admin, oracle, revoker, notary e validatori Besu da un seed pubblico nel repository (`chainId 13370`). Valgono solo per lo sviluppo locale; per ogni altro ambiente vanno sostituite.
- **Perimetro DAST**: resta limitato alle webapp Python, così l'invariante formale `verdict == PASS` su tutti i motori non cambia.

### 5.4 Stato su `feat/track1` / `main` e limiti noti

- Il flusso E2E completo in modalità **`noir`** su **Hyperledger Besu QBFT a 4 nodi** è provato da [`src/services/test/e2e/run.sh`](../../src/services/test/e2e/run.sh) (8/8 scenari `PASS`: bootstrap + verifica chiavi/`vk_hash`, rifiuto `stale` 25h, rifiuto `tampered` `502`, rifiuto prova alterata, registrazione valida + 4 hash, failover 3/4, revoca e recovery 4/4), usando però un **finto oracle confinato** (`//go:build e2e`) con credenziali e nodi effimeri.
- La rotta `GET /v1/oracle/jobs/{jobId}/verification-bundle` dell'**oracle vero (Track 4)** è implementata su `oracle:8444`, ma il giro completo con l'oracle reale fino a `CERTIFIED` in modalità `noir` resta da provare.
- `ZKTLS_MODE=noir` è il default (`deploy/.env.example` e `docker-compose.yml`): è l'unica modalità che verifica on-chain una prova ZK dell'analisi. `ZKTLS_MODE=tlsnotary` resta disponibile come alternativa e `ZKTLS_MODE=mock` solo per sviluppo e test; vanno scelti esplicitamente (nessun fallback silenzioso a `mock`). Se il registro esiste già su Besu e la modalità o le chiavi cambiano, `contract-deployer` (`verifier_status()`, `SEC-07`) deploya il nuovo verifier e chiama `setZKVerifier` (solo `DEFAULT_ADMIN_ROLE`, cioè `ADMIN_ADDRESS`).

### 5.5 Confronto: `tlsnotary` vs `noir` (UltraHonk) vs `zkVM`

| Criterio | **`tlsnotary` (MPC-TLS locale, v1 congelata)** | **`noir` (UltraHonk, `ZKTLS_MODE=noir`, attiva per Track 1)** | **`zkVM` (SP1 / RISC Zero, opzionale futura)** |
| :--- | :--- | :--- | :--- |
| **Architettura runtime** | Due servizi Rust `distroless/cc` (`zk-prover` + `zk-notary`) su `oracle-net`, mTLS TLS 1.3; `zk-notary` firma con `ZK_NOTARY_PRIVATE_KEY`. | Solo `zk-prover` (`distroless/cc`, `mem_limit: 2g`, `read_only: true`, solo `oracle-net` interna senza uscita verso Internet, `noir-execute` + `bb 6.0.0`, senza `zk-notary`); 1 prova alla volta (`503` se occupato). | Verifiable computation off-chain in Rust che verifica firme Ed25519/ECDSA e digest SHA-256 esportando `Groth16Verifier.sol`. |
| **Verifica ZK reale on-chain** | **No** (firma di attestazione ECDSA EIP-191 del notary). | **Sì** (`NoirVerifierAdapter.sol` + `HonkVerifier.sol` UltraHonk, `circuit_size = 972.927` gate; il limite della dimensione attuale è 1.048.576, quindi una quinta firma richiede di raddoppiarla). | **Sì** (prova Groth16 / STARK-to-SNARK). |
| **Controllo età analisi** | Nessuno (rischio residuo accettato su `tlsnotary`). | **Sì**, on-chain: `MAX_AGE = 24 hours`, `MAX_CLOCK_SKEW = 5 minutes` su `oldest`/`newest` verificati nel circuito. | Implementabile nel guest program e nel contratto. |
| **Tempo generazione prova (CPU)** | n/d (sessione MPC-TLS locale). | ~**`8s`** (24 core) / ~**`11s`** (4 core, `2 GB` RAM). | Misurato (RISC Zero 3.2.0, stesso PC): **`303s`**. |
| **Memoria picco prover** | Contenuta (`MAX_RECV_DATA = 32 KiB`). | ~**`1,15 GB`** (`mem_limit: 2g`). | Misurata (RISC Zero 3.2.0): **`9,6 GB`**. |
| **Gas verifica / registrazione** | `TLSNotaryZKTLSAdapter.verify` ~**`4,3k`** gas (`avg 4 278`). | `NoirVerifierAdapter.verify` ~**`954k`** gas (`avg 953 965`); `registerCertificate` ~**`3,054M`** gas (`3 053 877` in E2E). | Misurato (RISC Zero 3.2.0): **`404 675`** gas. |
| **Rete & repo privati** | **100% locale e offline** su `oracle-net`. | **100% locale e offline** su `oracle-net` (CRS `bn254_g1.dat` pinnata nell'immagine). | **100% self-hosted e offline**. |

---

## 6. ADR-02: Persistenza Ibrida PostgreSQL 19 (`BYTEA` + `JSONB`) vs NoSQL / CAS Esterno

La strategia di persistenza off-chain di `eth-adam` rifiuta sia un Content-Addressable Storage esterno (IPFS / MinIO) sia uno storage puramente documentale NoSQL (MongoDB), adottando due istanze **PostgreSQL 19** (`identity-db` e `certificate-db`) con **schema ibrido relazionale + `BYTEA` + `JSONB`** (schema in [init-identity.sh](../../deploy/postgres/init-identity.sh) e [init-cert.sh](../../deploy/postgres/init-cert.sh); la specifica originale, superata, è in [old/database.md](./old/database.md)).

### Motivazioni architetturali e di sicurezza

1. **Assenza di CAS esterno (IPFS / MinIO)**:
   - Applica il principio *Economy of Mechanism* (Saltzer & Schroeder): evita componenti e daemon dedicati aggiuntivi riducendo la superficie d'attacco e la complessità di deploy.
   - Evita la pubblicazione o replica non intenzionale di SBOM o metadati di repository privati su nodi IPFS e centralizza controllo accessi e integrità sullo stesso livello di fiducia dell'Oracle (`cert-net`).
2. **PostgreSQL 19 vs NoSQL (MongoDB)**:
   - **Allineamento diretto con il Threat Model (`AC-EXT-LOGIN-02`)**: l'abuse case in [03_requisiti_threat_model.tex](../latex/capitoli/03_requisiti_threat_model.tex) e [DUAl-STRIDE_version3.xlsx](../threat%20model/DUAl-STRIDE_version3.xlsx) modella la minaccia come *SQL Injection (`CWE-89`)* mitigata tramite query parametrizzate (`$1, $2` in `github.com/jackc/pgx/v5`), input validation ([validate.go](../../src/services/pkg/validate/validate.go)) e custom error masking su `Gateway`.
   - **Transazioni ACID su singola istanza**: `oracle` persiste in un'unica transazione atomica `jobs`, `sboms` e `certificates` senza richiedere la configurazione di replica set né gestione eventual-consistency tra documenti correlati.
   - **Privilegi SQL granulari e immutabilità nativa**: dopo `REVOKE ALL ON SCHEMA public FROM PUBLIC`, il ruolo `auth_app` su `auth_audit_log` e `oracle_app` su `sboms` dispongono esclusivamente di `SELECT` e `INSERT` (`audit log` strettamente append-only e SBOM immutabili a livello di database), uniti a `uuidv7()` nativo (PG 18+/19), vincoli `CHECK` su digest SHA/stati/timestamp, TLS 1.3 obbligatorio, `scram-sha-256` e `--data-checksums`.
3. **Schema ibrido (`colonne fisse` + `BYTEA raw_json` + `JSONB`)**:
   - **`raw_json BYTEA NOT NULL`**: preserva i byte JSON canonici esatti su cui `oracle` ha calcolato `cert_hash_sha256` e `sbom_hash_sha256` ancorati su Besu. In questo modo il browser (`viem`) ricalcola lo `SHA-256` sugli stessi byte senza rischi di ri-serializzazione (ordine chiavi, whitespace o precisione timestamp) né conflitti con chiavi CycloneDX prefissate con `$` come `"$schema"`.
   - **`details` / `metadata JSONB`**: consente di estendere dati semi-strutturati (`SASTFindings`, attestazioni, match vendored, dettagli errore e audit) mantenendo la flessibilità evolutiva di un database documentale senza dover riscrivere migrazioni DDL ad ogni modifica dei payload applicativi.

---

## 7. Matrice di Tracciabilità Controlli DUAL-STRIDE -> Architettura

| ID Controllo | Controllo scelto nel Threat Model | Implementazione concreta nell'architettura |
| :--- | :--- | :--- |
| `AC-EXT-LOGIN-01` | Breached-password check (`C2`) + hardware-backed WebAuthn Passkey (`C1`) | `AAL1` (Argon2id + HIBP k-anonymity) per accesso base/fallback; `AAL2` (WebAuthn/FIDO2 TPM/Secure Enclave, `webauthn_credentials`) obbligatorio per `/revoke` (`403 STEP_UP_REQUIRED`). |
| `AC-EXT-LOGIN-02` | Parameterized queries, input validation, custom error pages *(SQLi `CWE-89` su PostgreSQL 19)* | `pgx/v5` con query parametrizzate (`$1, $2`), [validate.go](../../src/services/pkg/validate/validate.go), `CHECK` constraint e error masking su `Gateway`. |
| `AC-INT-LOGIN-01` | Short-lived signed tokens (`HttpOnly`/`Secure`) + immutable auth audit logging + chiave protetta | Cookie `HttpOnly; Secure; SameSite=Strict` a breve scadenza, chiave di firma `SESSION_SIGNING_KEY` confinata nel solo container `auth` su `auth-net` (in luogo di TPM/enclave hardware host-specifico, per portabilità Docker cross-platform), `auth_audit_log` con permessi PostgreSQL solo `SELECT` e `INSERT` (append-only, senza `UPDATE`/`DELETE`). |
| `AC-INT-CODE-01` | Strip comments/strings e passaggio del codice come untrusted data | Pipeline `LLM Analyzer`: parsing AST (**Tree-sitter**) per rimuovere commenti/docstring (`C1` selezionato per R.o.C.) -> assemblaggio payload (`codeFiles` + `SASTFindings`, serializzati con `json.Marshal` dentro `<UNTRUSTED_CODE_JSON>` e `<UNTRUSTED_SAST_EVIDENCE_JSON>`: `<` e `>` diventano `\u003c` e `\u003e`, quindi un file non può chiudere il blocco con `</UNTRUSTED_CODE>`; il vecchio campo di codice duplicato è stato rimosso dallo schema) -> guardrail locale **Shieldstral-1.0-3B** sull'intero input combinato (*fail-closed*, integrato come *defense-in-depth* locale `C2`) -> prompt strutturato Gemini con delimitatori rigidi. |
| `AC-INT-CODE-02` | Commit SHA immutabile + `sourceDigest` ricalcolato indipendentemente e ancorato on-chain; verifica client-side | Analisi pinnata a commit SHA esadecimale (zero branch refs); `sourceDigest` = `crypto.ComputeSourceDigest` (walk POSIX deterministico, rifiuto di symlink, submodule e file speciali, SHA-256 canonico) ricalcolato da `verifier` e dagli analizzatori su `verifier-net` (senza rompere l'isolamento di `oracle-net`) e dal `REQUESTER` con [scripts/compute-source-digest.sh](../../scripts/compute-source-digest.sh); il tarball GitHub omette i file `export-ignore`, quindi `verifier` lo confronta con l'albero Git del commit (`crypto.VerifyGitTree`, `truncated: true` -> `ERROR`) prima di lanciare gli analizzatori; ancorato su `CertificateRegistry.sol` e verificato lato client da `verify.ts` via `/rpc`. Dettagli in [api-contracts.md](./api-contracts.md#32-verifier-8443-rete-verifier-net-caller-ammessi-gateway). |
| `AC-EXT-SBOM-01` | Client-side hash verification contro SBOM e attestazioni on-chain | Modulo `viem` nella web app **Svelte 5** ricalcola SHA-256 di `CertificateDocument` e `SBOM` scaricati e li confronta con `certHash`, `sbomHash`, `commitHash` e `sourceDigest` su Besu. |
| `AC-INT-SBOM-01` | Hash-based vendored-code detection + pre-flight lockfile (`MC-CLU-SBOM-01`) + scan CVE offline | `sbom-gen` (container air-gapped con Syft + Trivy DB pre-scaricato) verifica pinning/lockfile, genera CycloneDX 1.6, rileva vendored code SHA-256 ed esegue scan CVE offline (`sbomVerdict = FAIL` se unpinned o CVE `HIGH`/`CRITICAL`). |
| `AC-EXT-CERT-01` | `(SMART CONTRACT)` `onlyAttestor` role enforcement via OpenZeppelin `AccessControl` | `CertificateRegistry.sol` eredita `AccessControl` di OpenZeppelin v5.7.x imponendo `onlyRole(ORACLE_ROLE)` su `registerCertificate` e `onlyRole(REVOKER_ROLE)` su `revokeCertificate`. |
| `AC-EXT-CERT-02` | mTLS + firme crittografiche analizzatori verificate da Off-Chain Oracle + `onlyOracle` | Certificati mTLS per-servizio con `RequireClientCN` (CA isolata in `certs-ca/`; `mtls.ServeService` rifiuta di avviarsi senza `TLS_CERT_DIR`, salvo `ALLOW_INSECURE_DEV_HTTP=true` nei soli test unitari), chiavi Ed25519 isolate (`./keys/{sast,dast,llm,sbom}` vs `./keys/pub`), verifica firme nel circuito Noir (`ZKTLS_MODE=noir`, provato E2E con finto oracle confinato in `src/services/test/e2e/`; oracle vero Track 4 ancora da provare) / in `zk-notary` (`ZKTLS_MODE=tlsnotary`) + `ORACLE_ROLE` su `CertificateRegistry.sol`; `DEFAULT_ADMIN_ROLE` su una chiave distinta (`ADMIN_SIGNER_PRIVATE_KEY`) montata solo in `contract-deployer`. |
| `AC-EXT-CERT-04` | Anti-DDoS / protezione perimetrale | Rate limiting per-IP e per-sessione nel `gateway` (`429`), limiti `request_body { max_size }` e security headers su `Caddyfile`, e code/timeout controllati sul `Verifier` (controllo perimetrale riproducibile on-premise in Docker, affiancabile in produzione al risk transfer su CDN/WAF gestito selezionato in `C2`). |
| `AC-INT-CERT-01` | Multi-analyzer diversity policy (SAST + DAST + LLM firmati) | `Off-Chain Oracle` e `Runtime Enforcement Monitor` impongono 4 attestazioni distinte (le tre degli analizzatori più la SBOM) con firma valida e `verdict == PASS` (approccio ibrido SAST-first -> LLM, ma l'LLM non può mai declassare un `FAIL` della SAST). |
| `AC-INT-CERT-02` | Enforce `--disable-nosem` / `--ignore-nosec` nel profilo SAST | Flag hardcoded nell'entrypoint del container `SAST Worker` per impedire soppressioni inline nel codice sorgente. |
| `MC-CLU-CODE-01` | Pre-analysis confirmation con URL canonico, owner, commit SHA e metadati | Schermata di conferma obbligatoria in Svelte 5 per il solo `DEVELOPER` prima dell'avvio dei worker; i worker accettano solo il job pinnato e confermato con `confirmation_expires_at` valido. |
| `MC-CLU-CERT-01` | Workflow automatico obbligatorio di verifica hash on-chain in UI | La UI blocca la visualizzazione/esportazione come "verificato" di qualsiasi certificato o SBOM i cui 4 hash non corrispondono ai dati on-chain su Besu (`verify.ts`). |
| `MC-CLU-CERT-02` | Controllo `expiresAt` (max 90 gg) e `revoked` in `isValid()` e Runtime Monitor | `CertificateRegistry.sol` impone `MAX_VALIDITY_DURATION = 90 days` e `isValid()` verifica `!revoked && block.timestamp < expiresAt`; `EnforceSafety` in Go verifica finestra `<= 90 giorni` e `sbomVerdict == PASS`. |

---

## 8. Quality Gate SWE, Commit Checker & CI/CD

Per garantire aderenza continua agli standard SWE (*Sommerville*, complessità controllata, sicurezza statica) e impedire l'introduzione di segreti o regressioni nel repository, sono attivi due livelli di controllo. Le versioni degli strumenti sono **fissate e identiche** in hook, CI e `src/contracts/Dockerfile` (`MC-CLU-SBOM-01` vale anche per la toolchain del repository):

| Strumento | Versione fissata |
| :--- | :--- |
| Rust | `1.95.0` (`src/services/rust-toolchain.toml`, `rust:1.95-bookworm@sha256:6258907a...`, `dtolnay/rust-toolchain`) |
| `cargo-audit` | `0.23.0` (eccezioni motivate in `src/services/.cargo/audit.toml`) |
| Foundry | `v1.11.0` (`foundry-toolchain` con `version: v1.11.0`, `ghcr.io/foundry-rs/foundry:v1.11.0@sha256:73cea6c0...`) |
| Solidity (`solc`) | `0.8.28` |
| `openzeppelin-contracts` / `forge-std` | `v5.7.0` (`cab19933c33c2ad1d4c7a84864a3601dddfd16f3`) / `v1.18.0` (`429be6ed31a005436cf769b5919680a53d3cefac`) (`forge install --no-git`, `SEC-10`) |
| Noir / Barretenberg (`bb`) | `1.0.0` / `6.0.0` (checksum verificati in `zk.Dockerfile` e `install-tools.sh`) |
| `solhint` / `remix-analyzer` | `6.2.5` (`--max-warnings 0`) / `0.5.100` (`run-static-analysis.sh`) |
| `golangci-lint` | `v2.16.0` |
| `govulncheck` | `v1.11.0` |
| `gitleaks` | `v8.30.1` |
| `shellcheck` / `hadolint` | `v0.12.0` / `v2.17.0` |
| Immagini runtime | `caddy:2.11.9-alpine`, `postgres:19.0`, `hyperledger/besu:26.12.0`, `alpine:3.21.10` (`snapshots-init`) |

1. **Hook Git nativi via Docker ([.githooks/](../../.githooks/) — zero installazioni locali)**:
   - L'unico prerequisito è **Docker** in esecuzione (nessun `brew install`, `apt`, `npm` o `go install` manuale richiesto ai membri del team).
   - **Attivazione automatica**: già abilitato su questo repository locale tramite `git config core.hooksPath .githooks` e configurato automaticamente da [setup.sh](../../deploy/scripts/setup.sh) per tutti i colleghi.
   - Se Docker è spento durante un `git commit` o `git push`, gli hook bloccano l'operazione stampando `"Please mate, launch docker"`.
   - **`commit-msg`**: impone *Conventional Commits* tramite [scripts/check-commit-msg.sh](../../scripts/check-commit-msg.sh) (`feat`, `fix`, `sec`, `docs`, `style`, `refactor`, `perf`, `test`, `build`, `ci`, `chore`, `revert`).
   - **`pre-commit`** (in container Docker usa-e-getta sui file staged, **8 controlli**): `gitleaks` (ricerca segreti), `gofmt` + `golangci-lint` (`src/services/.golangci.yml`: `gosec`, `gocyclo <= 15`, `revive`, `gocritic`, `bodyclose`, `nilerr`), `cargo fmt --check` + `cargo clippy --workspace --all-targets -- -D warnings` (container `rust:1.95-bookworm`, quando cambiano `.rs`, `Cargo.toml`, `Cargo.lock` o `rust-toolchain.toml`), `forge fmt --check` + `solhint`, `shellcheck`, `hadolint`, `docker compose config --quiet` sulle 6 combinazioni e `npm ci` + `svelte-check` su `src/web` (fallisce senza `package-lock.json`).
   - **`pre-push`** (in container Docker `golang:1.27`, `rust:1.95-bookworm` e Foundry): `go build`, `go vet`, `go test -race ./...`, `govulncheck ./...`, `cargo test --release --workspace` (solo se il push contiene modifiche Rust o se non si riesce a escluderle) e `forge test`.

2. **Pipeline CI/CD bloccante ([.github/workflows/ci.yml](../../.github/workflows/ci.yml))**:
   - Eseguita automaticamente su `push` e `pull_request` verso `main`, `dev` e `develop`, con **8 job paralleli** indipendenti:
     - `commit-standards` (verifica commit PR)
     - `secrets-scan` (`gitleaks detect`, binario con checksum verificato)
     - `go-services` (`go build`, `go vet`, `go test -race`, `golangci-lint` v2, `govulncheck`)
     - `rust-zk-services` (`cargo fmt --check`, `cargo clippy --locked --workspace --all-targets -- -D warnings`, `cargo test --locked --release --workspace` con la sessione MPC-TLS reale, `cargo-audit 0.23.0`)
     - `solidity-contracts` (`forge install --no-git` con commit SHA pinnati, `forge fmt --check`, `forge build`, `forge test -vvv`, copertura LCOV 100% via `scripts/check-lcov-coverage.sh`, `solhint@6.2.5 --max-warnings 0`)
     - `web-frontend` (`npm ci`, `svelte-check`, `vite build`, `npm audit --audit-level=high`)
     - `noir-circuit` (`nargo fmt --check`, `nargo test`, `test-cases.py`, `build.sh` e confronto bit-a-bit `cmp` di `HonkVerifier.sol` e `vk_hash`)
     - `infra-and-scripts` (`shellcheck v0.12.0` su `deploy/scripts/*.sh`, `deploy/postgres/*.sh`, `scripts/*.sh`, `src/contracts/*.sh`, `src/contracts/scripts/*.sh`, `src/services/zk-circuit/scripts/*.sh`, `src/services/test/e2e/*.sh` e `.githooks/*`; `hadolint v2.17.0` su tutti i Dockerfile incluso `zk.Dockerfile`; `docker compose config` sulle 6 combinazioni)
   - **Enforcement su GitHub**: su *Settings → Rules → Rulesets* per il branch `main`, abilitare **Require a pull request before merging** e **Require status checks to pass** selezionando i job della CI affinché GitHub rifiuti automaticamente merge o commit non conformi.

### 8.1 Workflow di Sviluppo con Hot-Reload (`Docker Compose Watch`)

Per sviluppare in parallelo senza installare toolchain locali e senza indebolire i container di produzione (`distroless`, `read_only: true`, CSP stretta in `Caddyfile`), l'override [deploy/docker-compose.dev.yml](../../deploy/docker-compose.dev.yml) abilita `docker compose watch` con modalità ibrida:

- **Frontend Svelte 5 (`web`)**: target BuildKit `dev` con `vite dev` e `action: sync` (`HMR < 200 ms`) dietro [deploy/proxy/Caddyfile.dev](../../deploy/proxy/Caddyfile.dev); rebuild automatico solo su modifica di `package.json`.
- **11 microservizi Go**: mantengono `distroless` e `read_only: true` (eccetto `sast`/`dast`/`dast-target` su base dedicata); su salvataggio del sorgente del servizio (o di `pkg/` / `go.mod`), `compose watch` esegue un `rebuild` incrementale sfruttando la cache BuildKit (`/go/pkg/mod`, `/root/.cache/go-build`) senza riavviare Besu, PostgreSQL o Caddy.
- **`zk-prover` e `zk-notary` (Rust)**: `action: rebuild` mirato su `src/services/zk-prover` / `zk-notary`, `zk-common`, `Cargo.toml` e `Cargo.lock` (`zk.Dockerfile` usa cache BuildKit per registry, git e `target/`; il primo build compila `tlsn` e richiede alcuni minuti).

```bash
# macOS (Apple Silicon, dopo ./deploy/scripts/run-shieldstral-macos.sh)
docker compose --env-file deploy/.env -f deploy/docker-compose.yml -f deploy/docker-compose.macos.yml -f deploy/docker-compose.dev.yml up --watch

# Linux / Windows 11 Pro (WSL2 + NVIDIA CUDA)
docker compose --env-file deploy/.env -f deploy/docker-compose.yml -f deploy/docker-compose.cuda.yml -f deploy/docker-compose.dev.yml up --watch

# Smart Contracts (watch test Foundry in Docker senza installazioni locali)
docker run --rm --entrypoint forge -v "$(pwd)/src/contracts:/app" -w /app ghcr.io/foundry-rs/foundry:v1.11.0 test --watch
```
