# Architettura Sicura, Struttura del Repository e Specifiche UML — `eth-adam`

Documento di riferimento per la progettazione sicura e l'implementazione del sistema **eth-adam** (*Oracles for Software Bill of Materials on DLT*).
Allinea i modelli i\* ([system-decomposition.lonestar.json](../iStar%20model/system-decomposition.lonestar.json)), i controlli selezionati nell'analisi DUAL-STRIDE ([03a_abuse_cases.tex](../latex/capitoli/03a_abuse_cases.tex), [03b_misuse_cases.tex](../latex/capitoli/03b_misuse_cases.tex)) e i criteri di valutazione del corso ([eval_criteria.md](./eval_criteria.md)).
I contratti operativi e la ripartizione delle attività per lo sviluppo in parallelo sono definiti in [api-contracts.md](./api-contracts.md), [openapi.yaml](./openapi.yaml), [openapi-internal.yaml](./openapi-internal.yaml), [database.md](./database.md) e [work-division.md](./work-division.md).

---

## 1. Panoramica & Obiettivi di Secure Design

**eth-adam** separa nettamente i due ruoli previsti dal dominio: un **`DEVELOPER`** autenticato può sottomettere un repository GitHub (pubblico o privato tramite token fine-grained fornito *on-demand* e trattenuto esclusivamente in RAM) fissato a un commit SHA immutabile, monitorare i propri job e revocare i propri certificati; un **`REQUESTER`** autenticato può **solo** consultare e scaricare certificati e SBOM sanitizzati (inclusi quelli relativi a repository privati, strettamente privi di codice sorgente, snippet o PAT) e verificarli in autonomia on-chain. Il sistema genera la SBOM in formato CycloneDX rilevando eventuale *vendored code* (tracciato come avviso esplicito non bloccante), esegue tre analisi di sicurezza eterogenee secondo un'architettura ibrida **SAST-first → Shieldstral-guarded LLM** (**SAST** e **LLM** agnostici rispetto al linguaggio; **DAST v1** mirato a webapp Python Flask/FastAPI/ecc. tramite il sidecar isolato `dast-target`), raccoglie attestazioni crittografiche firmate, produce una prova Zero-Knowledge verificabile on-chain, applica un **Runtime Enforcement Monitor** e ancora su **Hyperledger Besu** gli hash di `CertificateDocument`, SBOM, commit (`bytes32` zero-left-padded) e `sourceDigest` insieme allo stato di validità (`expiresAt`, `revoked`). Il client web verifica in autonomia tutti e quattro gli hash scaricati direttamente contro la blockchain via `/rpc` (`rpc-proxy` read-only).

Nella fase di analisi, `SBOM`, `DAST` e `SAST` partono in parallelo sullo snapshot *read-only* (`/work/shared-snapshots/<jobId>`); al termine della `SAST` deterministica (`Semgrep` + `Bandit`), il modulo `LLM Analyzer` riceve sia i file di codice privati di commenti/stringhe (AST stripping) sia le evidenze strutturate `SASTFindings` e l'eventuale flag `vendoredCodeDetected` per correlarli ed effettuare un audit semantico indipendente (logica applicativa, access control, backdoor multi-file). L'intero payload combinato (`UNTRUSTED_CODE` + `UNTRUSTED_SAST_EVIDENCE`) viene obbligatoriamente verificato dal guardrail locale **Shieldstral-1.0-3B** (*fail-closed*) prima di qualunque chiamata verso Gemini; inoltre l'attestazione firmata dell'LLM può confermare o aggravare il rischio (`PASS -> FAIL`), ma **non può mai sovrascrivere né declassare un `FAIL` deterministico della SAST**.

### Mappatura rispetto a `docs/development/eval_criteria.md`

| Criterio | Scelta progettuale in `eth-adam` |
| :--- | :--- |
| **Distributed & Redundant** | Rete privata **Hyperledger Besu QBFT a 4 nodi validatori** ($3f+1$, tollera fino a 1 nodo guasto o bizantino); worker di analisi e gateway containerizzati e replicabili senza stato locale persistente tra job. |
| **Diverse** | **Diversity degli analizzatori** (SAST deterministico Semgrep + Bandit, DAST black-box OWASP ZAP su webapp Python in `dast-target`, analisi semantica ibrida SAST-guided + audit indipendente LLM con Gemini + guardrail Shieldstral senza potere di override sulla SAST) e **diversity tecnologica** (*polyglot stack*: Go per servizi core/monitor/proxy, Solidity per on-chain, TypeScript/Svelte 5 per frontend, Python+Node o Rust per il prover ZK). |
| **Isolation** | Segmentazione in **8 reti Docker**: **6 reti `internal: true`** (`auth-net`, `verifier-net`, `dast-sandbox-net`, `oracle-net`, `cert-net`, `chain-net`), più `edge-net` e `egress-net`; **2 istanze PostgreSQL 19 fisicamente separate** (accessibili solo ad `auth` e `oracle`); chiavi e certificati mTLS montati per singolo servizio (`./certs/<svc>/`, mai `ca.key`; `./keys/{sast,dast,llm}` separati da `./keys/pub`); `oracle` isolato da `verifier-net`; container non-root `--read-only`, `--cap-drop=ALL`, `--security-opt=no-new-privileges`. |
| **Monitoring** | **Runtime Enforcement Monitor** in Go interposto come checkpoint obbligatorio tra Off-Chain Oracle e Besu (`registerCertificate` con `ORACLE_ROLE` e `revokeCertificate` con `REVOKER_ROLE`); **watchdog/reaper** periodico in `oracle` per timeout e scadenze; **audit log append-only** su Identity DB e `analyzer_attestations` append-only + `UPDATE` a livello di colonna su `certificates` in Certificate DB. |
| **Obfuscation / Information Hiding** | Error masking custom senza stacktrace o dettagli DB verso il client; AST stripping di commenti e stringhe letterali prima dell'invio all'LLM; rimozione di `.git` e credenziali prima della distribuzione ai worker; certificati e SBOM sanitizzati (privi di snippet e sorgenti, anche per repo privati); nessun sorgente, PAT o SBOM in chiaro su blockchain (solo digest crittografici). |
| **Standard & Linee Guida** | Principi **Saltzer & Schroeder** (*Least Privilege*, *Complete Mediation*, *Separation of Privilege*, *Fail-Safe Defaults*), **OWASP**, linee guida **Sommerville**, **OpenZeppelin v5.7.x**, **EthTrust SL v2**, **Solhint** + **Remix Solidity Analyzer**, modellazione a catene di Markov e verifica formale in **PRISM**. |

---

## 2. Tech Stack Definitivo & Strategia Cross-Platform

Il sistema è progettato per funzionare in modo uniforme su **macOS (Apple Silicon)**, **Linux (con e senza NVIDIA CUDA)** e **Windows 11 Pro (WSL2 + Docker Desktop / NVIDIA)**.

| Layer | Tecnologia scelta | Versione target | Ruolo e note di sicurezza |
| :--- | :--- | :--- | :--- |
| **Blockchain privata** | **Hyperledger Besu** | `26.12.0` (`hyperledger/besu:26.12.0`) | Rete QBFT privata a 4 validatori in Docker; `genesis.json` allineato a `evm_version` di Foundry (`cancun`). |
| **Smart Contract** | **Solidity + Foundry** | `Solidity 0.8.28`, `Foundry` | Compilazione, unit/fuzz test (`forge test`), conformità **EthTrust SL v2**, check statici con **Solhint** e **Remix Solidity Analyzer**. |
| **Librerie Solidity** | **OpenZeppelin + Verifier ZK** | `OZ v5.7.x`, `IZKVerifier` | `AccessControl` (`ORACLE_ROLE` / `REVOKER_ROLE` / `PAUSER_ROLE` / `DEFAULT_ADMIN_ROLE`), `Pausable`, `isValid()`, `sourceDigest`, scadenza e revoca on-chain. |
| **Backend Microservizi** | **Go (Golang)** | `Go 1.27` | 11 microservizi (`gateway`, `auth`, `verifier`, `sbom-gen`, `sast-analyzer`, `dast-analyzer`, `dast-target`, `llm-analyzer`, `oracle`, `monitor`, `rpc-proxy`); immagini `gcr.io/distroless/static-debian12:nonroot`, mTLS nativo (`crypto/tls` + CN allowlist). |
| **Librerie Go chiave** | `go-ethereum`, `jackc/pgx/v5`, `google.golang.org/genai`, `golang.org/x/crypto` | `pgx/v5`, latest | Binding `abigen` per Besu, query SQL parametrizzate e transazioni ACID, client Gemini SDK ufficiale, hashing password **Argon2id**. |
| **Layer ZK (astratto)** | **zkTLS** (`zktls-py-sdk` + `@primuslabs/zktls-contracts`, v1) / **zkVM** (estensione futura) | `Python 3.12+` + `Node 22/24 LTS` | Isolato in `zk-prover` dietro interfaccia comune `ZKProver` / `IZKVerifier` per futura migrazione a zkVM (dettagli in [ADR-01](#5-adr-01-confronto-zkvm-vs-zktls-e-astrazione-zkprover--izkverifier)). |
| **Web App Frontend** | **TypeScript + Svelte 5 / SvelteKit** | `TypeScript 6`, `Svelte 5.61.x`, `SvelteKit 3`, `Vite 8`, `viem` | Containerizzata dietro Caddy HTTPS; CSP stretta; cookie `HttpOnly; Secure; SameSite=Strict`; verifica hash indipendente lato client via `/rpc` (`rpc-proxy`). |
| **Reverse Proxy & Reti** | **Caddy 2 + `rpc-proxy`** | `caddy:2-alpine` + Go distroless | Caddy termina HTTPS su `edge-net` (CSP, payload max_size, routing `/api/*` -> `gateway`, `/rpc` -> `rpc-proxy`, `/` -> `web`); `rpc-proxy` (`edge-net` + `chain-net`) filtra Besu in sola lettura. |
| **Database (x2 separati)** | **PostgreSQL** (`identity-db` + `certificate-db`) | `PostgreSQL 19` (`postgres:19`) | Due istanze isolate su `auth-net` e `cert-net` con schema ibrido (colonne relazionali + `BYTEA` `raw_json` + `JSONB`), `uuidv7()`, `UPDATE` a livello di colonna su `certificates`, senza CAS esterno ([ADR-02](#6-adr-02-persistenza-ibrida-postgresql-19-bytea--jsonb-vs-nosql--cas-esterno)). |
| **SBOM & Vendored Check** | **Syft / Trivy + Go Hasher** | Latest pinned (digest) | Generazione CycloneDX JSON + confronto hash file sorgente contro catalogo librerie note (`vendoredCodeDetected` come avviso esplicito non bloccante se SAST/DAST/LLM danno `PASS`). |
| **SAST** | **Semgrep + Bandit** | Latest pinned (digest) | Esecuzione *language-agnostic* con `--disable-nosem` e `--ignore-nosec`, container senza egress, firma crittografica del report + esportazione evidenze `SASTFinding`. |
| **DAST** | **OWASP ZAP + `dast-target`** | Latest pinned (digest) | Perimetro v1: **webapp Python** avviata dal container fisso non-root `dast-target` su `dast-sandbox-net` (`internal: true`, zero `docker.sock`) + baseline/API scan + firma Ed25519 del report (poiché DAST è *fail-closed*, in v1 solo webapp Python possono raggiungere `CERTIFIED`). |
| **LLM + Guardrail** | **Tree-sitter + Shieldstral-1.0-3B + Gemini API** | `Shieldstral 1.0 3B` | Audit *language-agnostic* **SAST-guided + audit semantico indipendente**: strip AST deterministico -> screening completo dell'intero payload (`codeSlice` + `SASTFindings`/snippet) via Shieldstral (*fail-closed*) -> Gemini structured JSON + firma Ed25519 (senza potere di override su SAST `FAIL`). |
| **Verifica Formale** | **PRISM** | Latest | Catena di Markov (`.pm`, `.pctl`) allineata 1:1 agli stati del `RuntimeEnforcementMonitor` per verificare Safety e Guarantee/Response. |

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
4. **Password, Sessioni & Integrità Hash**: hashing con **Argon2id**, controllo password violate alla registrazione (`AC-EXT-LOGIN-01`), token di sessione a vita breve firmati con cookie `HttpOnly; Secure; SameSite=Strict`, e salvataggio in `BYTEA` (`raw_json`) dei byte canonici di certificato e SBOM per garantire corrispondenza deterministica con gli `SHA-256` ancorati su Besu.
5. **Allineamento diretto con `AC-EXT-LOGIN-02`**: in [03a_abuse_cases.tex](../latex/capitoli/03a_abuse_cases.tex) e nella tabella DUAL-STRIDE l'abuse case `AC-EXT-LOGIN-02` è formulato come *SQL Injection (CWE-89)* con *parameterized queries*, *input validation* e *custom error pages*: l'adozione di PostgreSQL 19 + `pgx/v5` è allineata 1:1 con il threat model senza necessità di riscrivere la classe di minaccia.

---

## 3. Struttura Completa del Repository

```text
eth-adam/
├── README.md
├── .githooks/                              # Git hooks nativi via Docker (commit-msg, pre-commit, pre-push)
├── .gitleaksignore                         # Eccezioni documentate per falsi positivi gitleaks
├── .hadolint.yaml                          # Regole linting/security per i Dockerfile
├── .github/
│   └── workflows/
│       └── ci.yml                          # Pipeline CI/CD bloccante (build, lint, govulncheck, forge, web)
├── scripts/
│   └── check-commit-msg.sh                 # Validatore locale/CI Conventional Commits
├── docs/
│   ├── development/
│   │   ├── architecture.md                 # Questo documento (architettura, struttura, UML, ADR)
│   │   ├── api-contracts.md                # Contratti API pubbliche, mTLS interni e RPC Besu
│   │   ├── openapi.yaml                    # Specifica OpenAPI 3.1.0 delle API pubbliche (/api/v1/*)
│   │   ├── openapi-internal.yaml           # Specifica OpenAPI 3.1.0 delle API interne mTLS, sandbox e rpc-proxy
│   │   ├── database.md                     # Schemi PostgreSQL 19 (relazionale + BYTEA + JSONB), indici e RBAC
│   │   ├── work-division.md                # Piano dettagliato di suddivisione del lavoro (4 track) e milestone
│   │   ├── eval_criteria.md
│   │   └── steps.md
│   ├── formal/
│   │   ├── README.md                       # Istruzioni verifica formale PRISM
│   │   ├── eth_adam_monitor.pm             # Modello Markov Chain (DTMC) per PRISM
│   │   └── properties.pctl                 # Proprietà Safety e Guarantee/Response verificate in PRISM
│   ├── iStar model/
│   ├── latex/
│   ├── questions/
│   ├── risk_assessment/
│   └── threat model/
├── deploy/                                 # Orchestrazione e configurazioni di deploy alla root
│   ├── .env.example                        # Template variabili d'ambiente
│   ├── docker-compose.yml                  # Stack base (Besu QBFT x4, 2x PostgreSQL 19, Go services, rpc-proxy, dast-target, Web, ZK)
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
│   │   ├── Caddyfile                       # TLS termination, CSP stretta, body limits, routing /api e /rpc (-> rpc-proxy)
│   │   └── Caddyfile.dev                   # Override dev per Vite HMR (script unsafe-inline + ws:/wss:)
│   └── scripts/
│       ├── setup.sh                        # Setup cross-platform (CA isolata in certs-ca/, certs/<svc>/, keys/{sast,dast,llm,pub}/, Besu bootnode)
│       └── run-shieldstral-macos.sh        # Avvio nativo Shieldstral con accelerazione Metal su macOS
└── src/
    ├── contracts/                          # Progetto Foundry (Solidity 0.8.28, OZ v5, Solhint)
    │   ├── README.md
    │   ├── foundry.toml
    │   ├── .solhint.json
    │   ├── src/
    │   │   ├── interfaces/
    │   │   │   └── IZKVerifier.sol         # Astrazione comune per Groth16Verifier (zkVM) o IPrimusZKTLS (zkTLS)
    │   │   ├── CertificateRegistry.sol     # Registro certificati/SBOM/sourceDigest, onlyOracle, REVOKER_ROLE, isValid()
    │   │   └── verifiers/
    │   │       ├── PrimusZKTLSAdapter.sol  # Adapter zkTLS attivo in v1 (con envelope bound inputs)
    │   │       └── MockZKVerifier.sol      # Adapter mock per test/sviluppo locale
    │   ├── script/
    │   │   └── Deploy.s.sol                # Script deploy su Besu QBFT
    │   └── test/
    │       └── CertificateRegistry.t.sol   # Unit + fuzz test Foundry
    ├── services/
    │   ├── go.mod                          # Modulo Go 1.27 (target: pgx/v5, go-ethereum, genai)
    │   ├── go.Dockerfile                   # Dockerfile multi-stage distroless condiviso per i servizi Go
    │   ├── .golangci.yml                   # Linter SWE & sicurezza (gosec, gocyclo, revive, bodyclose)
    │   ├── pkg/                            # Librerie Go condivise
    │   │   ├── mtls/                       # Caricamento certificati CA, client/server mTLS e RequireClientCN
    │   │   ├── crypto/                     # Firme attestazioni, SHA-256 canonico, CommitSHAToBytes32Hex
    │   │   ├── validate/                   # Sanitizzazione input, URL canonicalizer SSRF e validazione SHA
    │   │   ├── schema/                     # Tipi condivisi (Job, CertificateDocument, CertificateSummary, SBOM)
    │   │   └── errors/                     # Errori sicuri senza leak verso il client
    │   ├── gateway/                        # API Gateway / BFF (Go): routing, RBAC, CSRF, rate limit, error masking
    │   ├── rpc-proxy/                      # Sidecar JSON-RPC read-only su Besu (Go distroless, whitelist eth_call ecc.)
    │   ├── auth/                           # Auth Service (Go): Argon2id, HIBP check, sessioni, audit log
    │   ├── verifier/                       # Verifier Interface + Repo Fetcher hardened (PAT solo in RAM, pin SHA)
    │   ├── sbom-gen/                       # Wrapper Syft/Trivy + vendored-code hash detector (Go)
    │   ├── analyzers/
    │   │   ├── sast/                       # Dockerfile + Go wrapper Semgrep (--disable-nosem) & Bandit (--ignore-nosec) + signer
    │   │   ├── dast/                       # Dockerfile + Go runner OWASP ZAP contro dast-target + signer
    │   │   ├── dast-target/                # Dockerfile + runner sandbox fisso non-root per webapp Python su dast-sandbox-net
    │   │   └── llm/                        # Go: Tree-sitter AST strip -> Shieldstral guardrail -> Gemini + signer
    │   ├── zk-prover/                      # Microservizio isolato dietro interfaccia ZKProver (v1: zktls-py-sdk Python+Node)
    │   │   ├── pyproject.toml              # Configurazione ruff & bandit
    │   │   ├── Dockerfile
    │   │   ├── requirements.txt
    │   │   └── app/main.py
    │   ├── oracle/                         # Off-Chain Oracle (Go): verifica firme/digest, storage CertDB, watchdog/reaper, client ZK/Monitor
    │   └── monitor/                        # Runtime Enforcement Monitor (Go): Safety, Guarantee & tx Besu (register + revoke)
    └── web/                                # Svelte 5 / SvelteKit 3 / Vite 8 + TypeScript 6 + viem
        ├── Dockerfile
        ├── package.json
        ├── tsconfig.json
        ├── vite.config.ts
        └── src/
            ├── app.html
            ├── lib/
            │   ├── blockchain/verify.ts    # Client viem diretto su /rpc (rpc-proxy) per verifica 4 hash & isValid()
            │   └── api/client.ts           # Client tipizzato verso Gateway (cookie sessione)
            └── routes/                     # +layout.svelte, +page.svelte (Dashboard, Submit & Verifier)
```

### Ripartizione suggerita del lavoro (4 membri)

La specifica operativa completa (stato attuale, task rimanenti, mock per sviluppo isolato, milestone di integrazione e *Definition of Done*) è in [work-division.md](./work-division.md):

1. **Blockchain & ZK**: `deploy/besu/`, `src/contracts/` (Foundry, OpenZeppelin, Solhint/Remix, EthTrust SL v2) e `src/services/zk-prover/`.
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
        Primus["Primus Attestors\n(zkTLS v1)"]
    end

    subgraph oracle_net ["oracle-net (internal: true)"]
        Oracle["Off-Chain Oracle\n(Go + Watchdog/Reaper)"]
        ZKProver["ZK Prover Service\n(zktls-py-sdk, estendibile a zkVM)"]
        Monitor["Runtime Enforcement Monitor\n(Go Sidecar)"]
    end

    subgraph cert_net ["cert-net (internal: true)"]
        CertDB[("Certificate & SBOM DB\nPostgreSQL 19")]
    end

    subgraph chain_net ["chain-net (internal: true)"]
        Besu["Hyperledger Besu QBFT\n(4 Validatori + CertificateRegistry.sol)"]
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
    Oracle -->|"mTLS + X-Internal-Token (oracle-net)"| ZKProver
    ZKProver -->|"HTTPS (egress-net)"| Primus
    Oracle -->|"mTLS (enforce & revoke)"| Monitor
    Oracle -->|"TLS 1.3 + SCRAM-SHA-256"| CertDB
    Monitor -->|"JSON-RPC (ORACLE_ROLE / REVOKER_ROLE)"| Besu
```

> **Nota sulla rete `egress-net`**: tutti i container con necessità di uscita verso Internet (`auth` → HIBP, `verifier` → GitHub, `llm-analyzer` → Gemini, `zk-prover` → Primus, `shieldstral-vllm` → download pesi Hugging Face) transitano su `egress-net`, lasciando completamente privi di uscita esterna i container su reti `internal: true` (`identity-db`, `certificate-db`, `besu-node-1..4`, `rpc-proxy`, `sbom-gen`, `sast-analyzer`, `dast-analyzer`, `dast-target`, `oracle`, `monitor`).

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
        <<interface>>
        +GenerateProof(req ProofRequest) ProofArtifact
        +VerifyLocal(proof ProofArtifact) bool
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
    CertificateRegistry ..> IZKVerifier : delegates ZK check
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

    VF->>VF: Clone pinnato in /work/shared-snapshots/<jobId>, strip .git & PAT, sourceDigest
    par Analisi iniziali su snapshot Read-Only
        VF->>AN: SBOM Gen (Syft + vendored-code check non bloccante)
        VF->>AN: SAST language-agnostic (Semgrep --disable-nosem + Bandit --ignore-nosec)
        VF->>AN: DAST v1 (dast-analyzer -> dast-target Python su dast-sandbox-net + OWASP ZAP)
    end
    AN-->>VF: SBOM CycloneDX + SAST/DAST Attestations firmate + SASTFindings

    VF->>AN: LLM Analyzer (CodeFiles AST-stripped + SASTFindings + vendoredCodeDetected)
    AN->>AN: Shieldstral verifica l'intero payload combinato (fail-closed)
    AN->>AN: Se guardrail OK -> Gemini JSON audit semantico (non puo' declassare SAST FAIL)
    AN-->>VF: Attestazione LLM firmata Ed25519

    VF->>OR: POST /v1/oracle/attest (job, SBOM, 3 attestazioni)
    OR->>OR: Verifica firme Ed25519 e costruisce CertificateDocument immutabile -> certHash
    OR->>OR: Genera prova ZK (zk-prover /prove)
    OR->>DB: Transazione ACID: analyzer_attestations + sboms + certificates (raw_json) + jobs

    OR->>MN: POST /v1/monitor/enforce (Safety + Guarantee check)
    alt Invarianti soddisfatti (3 PASS, firme OK, ZK OK, entro timeout T)
        MN->>BC: registerCertificate(certHash, sbomHash, commitHash, sourceDigest, expiresAt, proof, publicInputs)
        BC->>BC: onlyRole(ORACLE_ROLE) + IZKVerifier.verify() + emit CertificateRegistered
        BC-->>MN: Tx Receipt (ancorato)
        MN-->>OR: ALLOW_ANCHOR + txHash
        OR->>DB: Aggiorna certificates.tx_hash e jobs.state = CERTIFIED
    else Violazione invariante o timeout T scaduto
        MN-->>OR: 412 SAFETY_VIOLATION -> stato REJECTED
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

Questo diagramma definisce esattamente la macchina a stati governata dal **Runtime Enforcement Monitor** e dal **watchdog/reaper** periodico di `oracle`, ed è modellata nel file PRISM [docs/formal/eth_adam_monitor.pm](../formal/eth_adam_monitor.pm).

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

    AGGREGATING --> PROVING : 3 firme valide & digest allineati & tutti PASS
    AGGREGATING --> REJECTED : Almeno 1 FAIL/ERROR, injection rilevata o firma invalida

    PROVING --> MONITOR_CHECK : Proof ZK generata
    PROVING --> REJECTED : Errore prover o timeout

    MONITOR_CHECK --> CERTIFIED : Safety OK -> Tx Besu confermata
    MONITOR_CHECK --> REJECTED : Safety violata -> Tx bloccata dal Monitor

    CERTIFIED --> EXPIRED : block.timestamp >= expiresAt (on-chain + watchdog oracle)
    CERTIFIED --> REVOKED : revokeCertificate() on-chain (REVOKER_ROLE)
    EXPIRED --> [*]
    REVOKED --> [*]
    REJECTED --> [*]
```

#### Proprietà formali per Runtime Enforcement Monitor e PRISM ([docs/formal/properties.pctl](../formal/properties.pctl))

1. **Safety** (*nessun certificato viene mai registrato on-chain senza tutte le garanzie crittografiche e di analisi*):
   - Invariante temporale: `G !(state = CERTIFIED & (!sast_pass | !dast_pass | !llm_pass | !sigs_valid | !zk_valid | !digest_match | injection_detected))`
   - Equivalente in PRISM (PCTL): `P<=0 [ F (state=CERTIFIED & (!all_pass | !sigs_valid | !zk_valid | !digest_match)) ]`
2. **Guarantee / Response** (*ogni richiesta confermata raggiunge obbligatoriamente uno stato terminale certo `CERTIFIED` o `REJECTED` entro il bound temporale $T$*):
   - Invariante temporale: `G (state = FETCHING -> F<=T (state = CERTIFIED | state = REJECTED))`
   - Equivalente in PRISM (PCTL): `P>=1 [ F<=T (state=CERTIFIED | state=REJECTED) ]` (a partire da `state=FETCHING`)

---

## 5. ADR-01: Confronto `zkVM` vs `zkTLS` (e Astrazione `ZKProver` / `IZKVerifier`)

Poiché il professore ha proposto **zkVM** come alternativa a **zkTLS (`zktls-py-sdk`)**, il sistema incapsula la scelta dietro due interfacce stabili — **`ZKProver`** (microservizio `src/services/zk-prover`) e **`IZKVerifier`** (`src/contracts/src/interfaces/IZKVerifier.sol`) — rendendo i due approcci intercambiabili senza toccare Gateway, Auth, Analizzatori o UI.

### Confronto tecnico diretto

| Criterio | **zkTLS** (`zktls-py-sdk` / Primus Labs) | **zkVM** (Succinct **SP1** o **RISC Zero**) |
| :--- | :--- | :--- |
| **Cosa dimostra crittograficamente** | **Provenienza dati Web2 -> On-chain**: prova che una risposta HTTPS (es. metadati commit/tree-hash da `api.github.com`) è autentica senza esporre token/PAT on-chain. | **Verifiable Computation off-chain**: prova che un programma Rust deterministico ha eseguito correttamente tutte le verifiche dell'Off-Chain Oracle (3 firme SAST/DAST/LLM, `verdict == PASS`, corrispondenza `commitSHA` e `sourceDigest`, calcolo `certHash`). |
| **Cosa NON copre da solo** | Non verifica in ZK che l'Off-Chain Oracle abbia controllato correttamente tutte le firme degli analizzatori e i verdetti `PASS` (la logica di aggregazione resta fidata off-chain o va ridotta in Solidity). | Non prova l'autenticità TLS della chiamata iniziale verso `api.github.com` (che resta affidata all'attestazione del `Repo Fetcher`). |
| **Allineamento con il modello i\*** | Parziale: `zkTLS` copre l'integrità del fetch GitHub (`Repository URL & commit`), meno il task `Proof of work` / `Verify analyzer signatures` dell'Off-Chain Oracle. | **Massimo**: in `system-decomposition.lonestar.json`, l'`Off-Chain Oracle` esegue `Comparing source digest`, `Verify analyzer signatures` e `Generate ZK proof` verificata dall'`On-Chain Oracle`. |
| **Dipendenze esterne e rete** | Richiede `appId`/`appSecret` e connessione verso gli **attestor Primus esterni** (assunto di fiducia su soggetto terzo; se manca internet alla demo il prover non attesta). | **100% self-hosted e offline**: nessuna dipendenza da servizi esterni né durante la generazione della prova né durante la verifica su Besu. |
| **Hardware e portabilità (macOS vs CUDA)** | Leggerissimo (gira in secondi su CPU sia su macOS, Linux che Windows). | Esecuzione leggera, ma il **wrapping finale STARK -> Groth16** richiede RAM (>=16 GB) e beneficia fortemente di **Linux CUDA**; su macOS Apple Silicon il Groth16 locale può risultare lento o critico per memoria (mitigabile con `SP1_PROVER=mock` in sviluppo e prover reale su Linux CUDA). |
| **Linguaggi e complessità stack** | Richiede container misto **Python 3.12 + Node.js** per wrappare l'SDK JS di Primus. | Richiede **Rust** per un piccolo *guest program* (~80-150 righe) che verifica firme Ed25519/ECDSA e digest SHA-256, esportando direttamente `Groth16Verifier.sol`. |
| **Verifica on-chain su Besu** | `IPrimusZKTLS.verifyAttestation(attestation)` deployato su Besu (verificando allineamento delle chiavi attestor). | `Groth16Verifier.verifyProof(vkey, publicValues, proofBytes)` generato da SP1/RISC Zero, verificabile tramite precompile BN254 (`ecAdd`/`ecMul`/`ecPairing`) nativi su Besu. |

### Raccomandazione operativa

- **Scegliere `zkVM` (es. Succinct SP1) se** avete a disposizione una macchina **Linux con GPU NVIDIA CUDA** (o >=16 GB di RAM per i test finali) e volete:
  1. eliminare la fiducia nell'Off-Chain Oracle dimostrando in ZK tutte le verifiche delle firme e dei `PASS`;
  2. una demo **100% locale e deterministica su Besu**, immune da indisponibilità di internet o servizi terzi;
  3. coerenza completa con i task dell'Off-Chain Oracle nel modello i\*.
- **Scegliere `zkTLS` (`zktls-py-sdk`) se** volete minimizzare i requisiti hardware per generare prove su qualsiasi laptop (inclusi Mac con poca RAM), accettando la dipendenza runtime dagli attestor Primus esterni e lasciando alla verifica in Go + Monitor il controllo delle firme degli analizzatori.

### Stato decisione

- **Scelta v1 (attiva)**: **`zkTLS`** tramite `zktls-py-sdk` (off-chain in `src/services/zk-prover/`) e `@primuslabs/zktls-contracts` (`PrimusZKTLSAdapter.sol` dietro `IZKVerifier.sol` su Hyperledger Besu). Poiché `CertificateRegistry.sol` mantiene un singolo `zkVerifier` attivo alla volta, l'ambiente deve allineare `ZKTLS_MODE` e l'adapter on-chain (`PrimusZKTLSAdapter` con `ZKTLS_MODE=primus` per repository pubblici; `MockZKVerifier` con `ZKTLS_MODE=mock` per sviluppo locale offline e repository privati in v1).
- **Evoluzione futura**: **`zkVM`** (Succinct SP1 / RISC Zero) implementabile sostituendo il solo modulo dietro `ZKProver` e deployando un nuovo adapter `IZKVerifier` (`ZKVMVerifierAdapter.sol`), senza impatti su Gateway, Auth, Analizzatori, Monitor o UI.
- **Nota per il Threat Model**: poiché la v1 usa gli attestor esterni di Primus Labs, documentare esplicitamente nella sezione *Assunzioni di fiducia / Dipendenze esterne* (e nei relativi casi di abuso/sopravvivenza) la fiducia nell'attestor Primus e il comportamento *fail-closed* in caso di assenza di rete verso l'attestor.

---

## 6. ADR-02: Persistenza Ibrida PostgreSQL 19 (`BYTEA` + `JSONB`) vs NoSQL / CAS Esterno

La strategia di persistenza off-chain di `eth-adam` rifiuta sia un Content-Addressable Storage esterno (IPFS / MinIO) sia uno storage puramente documentale NoSQL (MongoDB), adottando due istanze **PostgreSQL 19** (`identity-db` e `certificate-db`) con **schema ibrido relazionale + `BYTEA` + `JSONB`** (specifica dettagliata in [database.md](./database.md)).

### Motivazioni architetturali e di sicurezza

1. **Assenza di CAS esterno (IPFS / MinIO)**:
   - Applica il principio *Economy of Mechanism* (Saltzer & Schroeder): evita componenti e daemon dedicati aggiuntivi riducendo la superficie d'attacco e la complessità di deploy.
   - Evita la pubblicazione o replica non intenzionale di SBOM o metadati di repository privati su nodi IPFS e centralizza controllo accessi e integrità sullo stesso livello di fiducia dell'Oracle (`cert-net`).
2. **PostgreSQL 19 vs NoSQL (MongoDB)**:
   - **Allineamento diretto con il Threat Model (`AC-EXT-LOGIN-02`)**: l'abuse case in [03a_abuse_cases.tex](../latex/capitoli/03a_abuse_cases.tex) modella la minaccia come *SQL Injection (`CWE-89`)* mitigata tramite query parametrizzate (`$1, $2` in `github.com/jackc/pgx/v5`), input validation ([validate.go](../../src/services/pkg/validate/validate.go)) e custom error masking su `Gateway`.
   - **Transazioni ACID su singola istanza**: `oracle` persiste in un'unica transazione atomica `jobs`, `sboms` e `certificates` senza richiedere la configurazione di replica set né gestione eventual-consistency tra documenti correlati.
   - **Privilegi SQL granulari e immutabilità nativa**: dopo `REVOKE ALL ON SCHEMA public FROM PUBLIC`, il ruolo `auth_app` su `auth_audit_log` e `oracle_app` su `sboms` dispongono esclusivamente di `SELECT` e `INSERT` (`audit log` strettamente append-only e SBOM immutabili a livello di database), uniti a `uuidv7()` nativo (PG 18+/19), vincoli `CHECK` su digest SHA/stati/timestamp, TLS 1.3 obbligatorio, `scram-sha-256` e `--data-checksums`.
3. **Schema ibrido (`colonne fisse` + `BYTEA raw_json` + `JSONB`)**:
   - **`raw_json BYTEA NOT NULL`**: preserva i byte JSON canonici esatti su cui `oracle` ha calcolato `cert_hash_sha256` e `sbom_hash_sha256` ancorati su Besu. In questo modo il browser (`viem`) ricalcola lo `SHA-256` sugli stessi byte senza rischi di ri-serializzazione (ordine chiavi, whitespace o precisione timestamp) né conflitti con chiavi CycloneDX prefissate con `$` come `"$schema"`.
   - **`details` / `metadata JSONB`**: consente di estendere dati semi-strutturati (`SASTFindings`, attestazioni, match vendored, dettagli errore e audit) mantenendo la flessibilità evolutiva di un database documentale senza dover riscrivere migrazioni DDL ad ogni modifica dei payload applicativi.

---

## 7. Matrice di Tracciabilità Controlli DUAL-STRIDE -> Architettura

| ID Controllo | Controllo scelto nel Threat Model | Implementazione concreta nell'architettura |
| :--- | :--- | :--- |
| `AC-EXT-LOGIN-01` | Breached-password check at signup | `Auth Service` interroga API HIBP (k-anonymity su prefisso SHA-1 a 5 char) alla registrazione + policy lunghezza minima e hashing **Argon2id**. |
| `AC-EXT-LOGIN-02` | Parameterized queries, input validation, custom error pages *(SQLi `CWE-89` su PostgreSQL 19)* | `pgx/v5` con query parametrizzate (`$1, $2`), [validate.go](../../src/services/pkg/validate/validate.go), `CHECK` constraint e error masking su `Gateway`. |
| `AC-INT-LOGIN-01` | Short-lived signed tokens (`HttpOnly`/`Secure`) + immutable auth audit logging + chiave protetta | Cookie `HttpOnly; Secure; SameSite=Strict` a breve scadenza, chiave di firma `SESSION_SIGNING_KEY` confinata nel solo container `auth` su `auth-net` (in luogo di TPM/enclave hardware host-specifico, per portabilità Docker cross-platform), `auth_audit_log` con permessi PostgreSQL solo `SELECT` e `INSERT` (append-only, senza `UPDATE`/`DELETE`). |
| `AC-INT-CODE-01` | Strip comments/strings e passaggio code slice come untrusted data | Pipeline `LLM Analyzer`: parsing AST (**Tree-sitter**) per rimuovere commenti/docstring (`C1` selezionato per R.o.C.) -> assemblaggio payload (`codeSlice` / `codeFiles` + `SASTFindings`) -> guardrail locale **Shieldstral-1.0-3B** sull'intero input combinato (*fail-closed*, integrato come *defense-in-depth* locale `C2`) -> prompt strutturato Gemini con delimitatori rigidi. |
| `AC-INT-CODE-02` | Commit SHA immutabile + `sourceDigest` ricalcolato dall'Oracle e ancorato on-chain; verifica client-side | Analisi pinnata a commit SHA esadecimale (zero branch refs), `sourceDigest` ancorato su `CertificateRegistry.sol` e verificato lato client da `verify.ts` via `/rpc` (`rpc-proxy` read-only). |
| `AC-EXT-SBOM-01` | Client-side hash verification contro SBOM e attestazioni on-chain | Modulo `viem` nella web app **Svelte 5** ricalcola SHA-256 di `CertificateDocument` e `SBOM` scaricati e li confronta con `certHash`, `sbomHash`, `commitHash` e `sourceDigest` su Besu. |
| `AC-INT-SBOM-01` | Hash-based vendored-code detection durante generazione SBOM | `sbom-gen` abbina Syft/Trivy a uno scanner SHA-256 sui file sorgente confrontato contro firme di librerie note; `vendoredCodeDetected` è tracciato nella SBOM, in `CertificateDocument` e nel contesto LLM (warning esplicito, non bloccante se SAST/DAST/LLM danno `PASS`). |
| `AC-EXT-CERT-01` | `(SMART CONTRACT)` `onlyAttestor` role enforcement via OpenZeppelin `AccessControl` | `CertificateRegistry.sol` eredita `AccessControl` di OpenZeppelin v5.7.x imponendo `onlyRole(ORACLE_ROLE)` su `registerCertificate` e `onlyRole(REVOKER_ROLE)` su `revokeCertificate`. |
| `AC-EXT-CERT-02` | mTLS + firme crittografiche analizzatori verificate da Off-Chain Oracle + `onlyOracle` | Certificati mTLS per-servizio con `RequireClientCN` (CA isolata in `certs-ca/`), chiavi Ed25519 isolate (`./keys/{sast,dast,llm}` vs `./keys/pub`), verifica firme in `oracle` + `monitor` e `ORACLE_ROLE` su `CertificateRegistry.sol`. |
| `AC-EXT-CERT-04` | Anti-DDoS / protezione perimetrale | Rate limiting per-IP e per-sessione nel `gateway` (`429`), limiti `request_body { max_size }` e security headers su `Caddyfile`, e code/timeout controllati sul `Verifier` (controllo perimetrale riproducibile on-premise in Docker, affiancabile in produzione al risk transfer su CDN/WAF gestito selezionato in `C2`). |
| `AC-INT-CERT-01` | Multi-analyzer diversity policy (SAST + DAST + LLM firmati) | `Off-Chain Oracle` e `Runtime Enforcement Monitor` impongono 3 attestazioni distinte con firma valida e `verdict == PASS` (approccio ibrido SAST-first -> LLM, ma l'LLM non può mai declassare un `FAIL` della SAST). |
| `AC-INT-CERT-02` | Enforce `--disable-nosem` / `--ignore-nosec` nel profilo SAST | Flag hardcoded nell'entrypoint del container `SAST Worker` per impedire soppressioni inline nel codice sorgente. |
| `MC-CLU-CODE-01` | Pre-analysis confirmation con URL canonico, owner, commit SHA e metadati | Schermata di conferma obbligatoria in Svelte 5 per il solo `DEVELOPER` prima dell'avvio dei worker; i worker accettano solo il job pinnato e confermato con `confirmation_expires_at` valido. |
| `MC-CLU-CERT-01` | Workflow automatico obbligatorio di verifica hash on-chain in UI | La UI blocca la visualizzazione/esportazione come "verificato" di qualsiasi certificato o SBOM i cui 4 hash non corrispondono ai dati on-chain su Besu (`verify.ts`). |
| `MC-CLU-CERT-02` | Controllo `expiresAt` e `revoked` in `isValid()` e Runtime Monitor | `CertificateRegistry.isValid(certHash)` verifica `!revoked && block.timestamp < expiresAt`; `monitor` gestisce revoca (`REVOKER_ROLE`) e `oracle` aggiorna le scadenze tramite watchdog periodico. |

---

## 8. Quality Gate SWE, Commit Checker & CI/CD

Per garantire aderenza continua agli standard SWE (*Sommerville*, complessità controllata, sicurezza statica) e impedire l'introduzione di segreti o regressioni nel repository, sono attivi due livelli di controllo:

1. **Hook Git nativi via Docker ([.githooks/](../../.githooks/) — zero installazioni locali)**:
   - L'unico prerequisito è **Docker** in esecuzione (nessun `brew install`, `apt`, `npm` o `go install` manuale richiesto ai membri del team).
   - **Attivazione automatica**: già abilitato su questo repository locale tramite `git config core.hooksPath .githooks` e configurato automaticamente da [setup.sh](../../deploy/scripts/setup.sh) per tutti i colleghi.
   - Se Docker è spento durante un `git commit` o `git push`, gli hook bloccano l'operazione stampando `"Please mate, launch docker"`.
   - **`commit-msg`**: impone *Conventional Commits* tramite [scripts/check-commit-msg.sh](../../scripts/check-commit-msg.sh) (`feat`, `fix`, `sec`, `docs`, `style`, `refactor`, `perf`, `test`, `build`, `ci`, `chore`, `revert`).
   - **`pre-commit`** (in container Docker usa-e-getta sui file staged): `gitleaks` (ricerca segreti), `gofmt` + `golangci-lint` (`src/services/.golangci.yml`: `gosec`, `gocyclo <= 15`, `revive`, `gocritic`, `bodyclose`, `nilerr`), `forge fmt --check` + `solhint`, `ruff` + `bandit` su `zk-prover`, `shellcheck`, `hadolint`, `docker compose config --quiet` e `svelte-check` su `src/web`.
   - **`pre-push`** (in container Docker `golang:1.27` / Foundry): `go build`, `go vet`, `go test -race ./...`, `govulncheck ./...` e `forge test`.

2. **Pipeline CI/CD bloccante ([.github/workflows/ci.yml](../../.github/workflows/ci.yml))**:
   - Eseguita automaticamente su `push` e `pull_request` verso `main`, `dev` e `develop`, con job paralleli indipendenti:
     - `commit-standards` (verifica commit PR)
     - `secrets-scan` (`gitleaks detect`)
     - `go-services` (`go build`, `go vet`, `go test -race`, `golangci-lint` v2, `govulncheck`)
     - `solidity-contracts` (`forge fmt --check`, `forge build`, `forge test -vvv`, `solhint`)
     - `python-zk-prover` (`ruff`, `bandit`, `pip-audit`)
     - `web-frontend` (`svelte-check`, `vite build`, `npm audit --audit-level=high`)
     - `infra-and-scripts` (`shellcheck`, `hadolint`, `docker compose config`)
   - **Enforcement su GitHub**: su *Settings → Rules → Rulesets* per il branch `main`, abilitare **Require a pull request before merging** e **Require status checks to pass** selezionando i job della CI affinché GitHub rifiuti automaticamente merge o commit non conformi.

### 8.1 Workflow di Sviluppo con Hot-Reload (`Docker Compose Watch`)

Per sviluppare in parallelo senza installare toolchain locali e senza indebolire i container di produzione (`distroless`, `read_only: true`, CSP stretta in `Caddyfile`), l'override [deploy/docker-compose.dev.yml](../../deploy/docker-compose.dev.yml) abilita `docker compose watch` con modalità ibrida:

- **Frontend Svelte 5 (`web`)**: target BuildKit `dev` con `vite dev` e `action: sync` (`HMR < 200 ms`) dietro [deploy/proxy/Caddyfile.dev](../../deploy/proxy/Caddyfile.dev); rebuild automatico solo su modifica di `package.json`.
- **`zk-prover` (Python)**: `uvicorn --reload` su `/app/app` con `action: sync` (`< 1 s`); rebuild automatico solo su modifica di `requirements.txt`.
- **11 microservizi Go**: mantengono `distroless` e `read_only: true` (eccetto `sast`/`dast`/`dast-target` su base dedicata); su salvataggio del sorgente del servizio (o di `pkg/` / `go.mod`), `compose watch` esegue un `rebuild` incrementale sfruttando la cache BuildKit (`/go/pkg/mod`, `/root/.cache/go-build`) senza riavviare Besu, PostgreSQL o Caddy.

```bash
# macOS (Apple Silicon, dopo ./deploy/scripts/run-shieldstral-macos.sh)
docker compose --env-file deploy/.env -f deploy/docker-compose.yml -f deploy/docker-compose.macos.yml -f deploy/docker-compose.dev.yml up --watch

# Linux / Windows 11 Pro (WSL2 + NVIDIA CUDA)
docker compose --env-file deploy/.env -f deploy/docker-compose.yml -f deploy/docker-compose.cuda.yml -f deploy/docker-compose.dev.yml up --watch

# Smart Contracts (watch test Foundry in Docker senza installazioni locali)
docker run --rm --entrypoint forge -v "$(pwd)/src/contracts:/app" -w /app ghcr.io/foundry-rs/foundry:latest test --watch
```
