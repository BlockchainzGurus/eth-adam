# eth-adam — Oracles for Software Bill of Materials on DLT

Repository di progetto per il corso di **Software Security & Blockchain (SSBC)** presso **UnivPM**, realizzato da **Nicola De Cinque, Serena Stefano, Alessandro Stella e Gabriele Vianello**.

<div align="center">

[![Go](https://img.shields.io/badge/Go-1.27-00ADD8?style=for-the-badge&logo=go&logoColor=white)](https://go.dev/)
[![TypeScript](https://img.shields.io/badge/TypeScript-3178C6?style=for-the-badge&logo=typescript&logoColor=white)](https://www.typescriptlang.org/)
[![Svelte](https://img.shields.io/badge/Svelte-5-FF3E00?style=for-the-badge&logo=svelte&logoColor=white)](https://svelte.dev/)
[![Vite](https://img.shields.io/badge/Vite-646CFF?style=for-the-badge&logo=vite&logoColor=white)](https://vite.dev/)
[![Solidity](https://img.shields.io/badge/Solidity-0.8.28-363636?style=for-the-badge&logo=solidity&logoColor=white)](https://soliditylang.org/)
[![Foundry](https://img.shields.io/badge/Foundry-1E1E1E?style=for-the-badge&logo=foundry&logoColor=white)](https://getfoundry.sh/)
[![OpenZeppelin](https://img.shields.io/badge/OpenZeppelin-v5-4E5EE4?style=for-the-badge&logo=openzeppelin&logoColor=white)](https://openzeppelin.com/)
[![Hyperledger Besu](https://img.shields.io/badge/Hyperledger_Besu-26-2F55D4?style=for-the-badge&logo=hyperledger&logoColor=white)](https://besu.hyperledger.org/)
[![PostgreSQL](https://img.shields.io/badge/PostgreSQL-19-4169E1?style=for-the-badge&logo=postgresql&logoColor=white)](https://www.postgresql.org/)
[![Docker](https://img.shields.io/badge/Docker-2496ED?style=for-the-badge&logo=docker&logoColor=white)](https://www.docker.com/)
[![Caddy](https://img.shields.io/badge/Caddy-1F88C0?style=for-the-badge&logo=caddy&logoColor=white)](https://caddyserver.com/)
[![PRISM](https://img.shields.io/badge/PRISM-Formal_Verification-7B1FA2?style=for-the-badge)](https://www.prismmodelchecker.org/)

</div>

---

## 1. Panoramica

**eth-adam** adotta un modello di autenticazione a due livelli di assurance (**`AAL1`** password Argon2id + check HIBP k-anonymity; **`AAL2`** WebAuthn/FIDO2 Passkey hardware-backed su TPM/Secure Enclave, obbligatorio per revoche on-chain) e separa nettamente due ruoli:
- **`DEVELOPER`**: sottomette repository GitHub (pubblici o privati tramite Personal Access Token fine-grained trattenuto solo in RAM) fissati a un commit SHA immutabile, monitora i propri job, riceve notifiche in-app quando vengono aggiornate versioni/regole degli analizzatori e revoca i propri certificati (con step-up **`AAL2`**).
- **`REQUESTER`**: consulta e scarica **esclusivamente** certificati e SBOM sanitizzati fornendo **URL canonico + commit SHA** (ricevuti fuori banda) oppure il `certHash` esatto (`GET /api/v1/certificates/lookup`), verificandoli poi autonomamente on-chain via `viem`.

Dopo la **conferma pre-analisi** obbligatoria (`MC-CLU-CODE-01`) sui metadati canonici risolti, il sistema esegue:

1. **Snapshot Read-Only & SBOM air-gapped (`sbom-gen`)**: clone *hardened* (niente hook/symlink/submodules, rimozione immediata di `.git` e PAT, calcolo `sourceDigestSHA256`), pre-flight lockfile/pinning (`MC-CLU-SBOM-01`), generazione **CycloneDX 1.6** con rilevamento *vendored code* (`AC-INT-SBOM-01`) e scansione vulnerabilità **CVE offline** con **Trivy** (`--skip-db-update --offline-scan`). Se il pre-flight lockfile fallisce o emergono CVE `HIGH`/`CRITICAL`, `sbomVerdict = FAIL` blocca deterministicamente la certificazione.
2. **Pipeline di analisi ibrida `SAST-first → Shieldstral-guarded LLM` + DAST**:
   - **SAST** (*language-agnostic*, Semgrep `--disable-nosem` + Bandit `--ignore-nosec`), **DAST** (**perimetro v1: webapp Python** nel sidecar isolato `dast-target` su `dast-sandbox-net` + OWASP ZAP) e **SBOM** partono in parallelo sullo snapshot *read-only*.
   - Al termine della SAST, **LLM Analyzer** (*language-agnostic*) riceve file di codice sottoposti ad AST stripping insieme alle evidenze strutturate `SASTFindings`.
   - L'intero payload combinato (`UNTRUSTED_CODE` + `UNTRUSTED_SAST_EVIDENCE`) viene validato obbligatoriamente dal guardrail locale **Shieldstral-1.0-3B** (*fail-closed*) prima di interrogare Google Gemini API. L'LLM non può mai declassare un `FAIL` deterministico della SAST.
3. **ZK Proof locale (`zkTLS` MPC-TLS) & Off-Chain Oracle**: i report firmati Ed25519 (con `engineVersion` e `rulesetHash` inclusi nella firma) vengono verificati dall'Off-Chain Oracle. In `ZKTLS_MODE=tlsnotary`, `zk-prover` (Go 1.27 `distroless`) esegue una sessione TLS 1.3 MPC locale co-firmata dal container ufficiale **`ghcr.io/tlsnotary/tlsn/notary-server:v0.1.0-alpha.12`** (~35 MB, Rust PSE) per `zk-notary` su `oracle-net` (100% offline, senza `egress-net`, valida per repository pubblici e privati); in sviluppo locale è disponibile `ZKTLS_MODE=mock` con `MockZKVerifier.sol`. SBOM, `CertificateDocument` immutabile (**durata massima 90 giorni**), versioni analizzatori e notifiche in-app vengono salvati su PostgreSQL 19.
4. **Runtime Enforcement Monitor & Hyperledger Besu**: il Monitor applica gli invarianti di *Safety* (incluso `sbomVerdict == PASS` e finestra `<= 90 giorni`) e *Guarantee/Response* prima di autorizzare `CertificateRegistry.registerCertificate(...)` (ancorando `certHash`, `sbomHash`, `commitHash` e `sourceDigest`) sulla blockchain privata Besu QBFT.
5. **Verifica indipendente lato client**: la web app scarica `CertificateDocument` e SBOM, ricalcola localmente i digest SHA-256 e li confronta via **viem** direttamente contro Besu tramite `/rpc` (`rpc-proxy` read-only: `isValid()`, `sbomHash`, `commitHash`, `sourceDigest`).

---

## 2. Tech Stack

| Layer | Tecnologia | Dettagli principali |
| :--- | :--- | :--- |
| **Blockchain** | **Hyperledger Besu 26.12** | Rete privata **QBFT a 4 nodi validatori** ($3f+1$), `genesis.json` e chiavi dev deterministici |
| **Smart Contract** | **Foundry + Solidity `0.8.28` + OpenZeppelin v5** | `CertificateRegistry.sol` (`MAX_VALIDITY_DURATION = 90 days`, `AccessControl`, `Pausable`, `isValid()`), `IZKVerifier`, `TLSNotaryZKTLSAdapter.sol`, `MockZKVerifier.sol`, Solhint |
| **Backend Microservizi** | **Go `1.27`** | **12 microservizi Go 1.27 `distroless`** (`gateway`, `rpc-proxy`, `auth`, `verifier`, `sbom-gen`, `sast-analyzer`, `dast-analyzer`, `dast-target`, `llm-analyzer`, `zk-prover`, `oracle`, `monitor`) con mTLS interno (`CN` allowlist) e `go.mod`/`go.sum` condiviso |
| **Frontend Web** | **TypeScript 6 + Svelte 5 + SvelteKit 3 + Vite 8 + `viem`** | Containerizzato dietro Caddy HTTPS, cookie `HttpOnly; Secure; SameSite=Strict`, WebAuthn Passkeys, banner notifiche ri-verifica, verifica hash on-chain client-side |
| **Reverse Proxy & Reti** | **Caddy 2 + `rpc-proxy`** | Terminazione HTTPS, CSP stretta, body limits, `/api/*` (`gateway`) e `/rpc` (`rpc-proxy` JSON-RPC read-only); **6 reti Docker `internal: true`** + `edge-net` + `egress-net` |
| **Database (x2 separati)** | **PostgreSQL `19`** | Due istanze fisicamente isolate (`identity-db` su `auth-net`, `certificate-db` su `cert-net`), `webauthn_credentials`, `sessions.aal`, `analyzer_versions`, `developer_notifications`, `BYTEA` + `JSONB`, TLS 1.3 + SCRAM-SHA-256, privilegi column-level |
| **Layer ZK** | **Go `1.27` (`zk-prover`) + `tlsn/notary-server:v0.1.0-alpha.12` (Rust PSE)** | `zk-prover` Go `distroless` (Strategy Pattern `MockProver` / `TLSNotaryProver`, mTLS + `X-Internal-Token`) + container ufficiale **`ghcr.io/tlsnotary/tlsn/notary-server:v0.1.0-alpha.12`** (~35 MB) per `zk-notary` su `oracle-net` (zero egress), dietro astrazione `ZKProver` / `IZKVerifier` (`ZKTLS_MODE=mock\|tlsnotary`, estensibile a **zkVM**) |
| **Analizzatori & AI** | **Syft, Trivy (offline DB), Semgrep, Bandit, OWASP ZAP, Shieldstral-1.0-3B, Gemini API** | `sbom-gen` container air-gapped dedicato, SAST `--disable-nosem`/`--ignore-nosec`, DAST su `dast-sandbox-net`, Shieldstral Metal (macOS) o vLLM CUDA (Linux/WSL2) |
| **Verifica Formale** | **PRISM** | Modello DTMC e proprietà PCTL del Runtime Enforcement Monitor (da realizzare in Track 4 in [docs/formal/](docs/formal/)) |

---

## 3. Struttura del Repository

```text
eth-adam/
├── .githooks/                       # Git hooks via Docker (commit-msg, pre-commit, pre-push)
├── .gitleaksignore                  # Eccezioni documentate per falsi positivi gitleaks
├── .hadolint.yaml                   # Regole linting/security per i Dockerfile
├── .github/workflows/ci.yml         # Pipeline CI/CD bloccante (6 job paralleli)
├── scripts/check-commit-msg.sh      # Validatore Conventional Commits
├── deploy/
│   ├── docker-compose.yml           # Stack di produzione hardened
│   ├── docker-compose.dev.yml       # Override dev con hot-reload (docker compose watch)
│   ├── docker-compose.macos.yml     # Override macOS Apple Silicon (Shieldstral su Metal host)
│   ├── docker-compose.cuda.yml      # Override Linux / Windows 11 Pro WSL2 (vLLM CUDA)
│   ├── .env.example                 # Template variabili d'ambiente
│   ├── besu/genesis.json            # Genesi QBFT deterministica (4 validatori in besu/nodes/)
│   ├── tlsnotary/notary-config.yaml # Configurazione container ufficiale TLSNotary notary-server:v0.1.0-alpha.12
│   ├── postgres/                    # Policy pg_hba TLS/SCRAM, entrypoint TLS e schemi SQL init-identity/cert
│   ├── proxy/
│   │   ├── Caddyfile                # Reverse proxy HTTPS produzione (CSP stretta)
│   │   └── Caddyfile.dev            # Reverse proxy dev per Vite HMR (unsafe-inline + ws:/wss:)
│   └── scripts/
│       ├── setup.sh                 # Bootstrap deterministico chiavi Besu/Oracle/Notary (notary.key PKCS#8 PEM), cert mTLS, .env e hook
│       └── run-shieldstral-macos.sh # Avvio nativo Shieldstral-1.0-3B con accelerazione Metal
├── src/
│   ├── contracts/                   # Progetto Foundry (Solidity 0.8.28 + test + deploy script nonce=1)
│   ├── services/                    # Modulo Go 1.27 (12 microservizi incluso zk-prover + sbom-gen/Dockerfile)
│   └── web/                         # Frontend Svelte 5 / SvelteKit 3 / Vite 8 + TypeScript 6 + viem
└── docs/
    ├── development/                 # Architettura (ADR-01/02), OpenAPI 3.1.0, contratti API, DB schema, work-division
    ├── formal/                      # Verifica formale PRISM (da realizzare in Track 4)
    ├── iStar model/                 # Modelli i* / piStar
    ├── risk_assessment/             # Analisi rischi (Jacobson)
    ├── threat model/                # DUAL-STRIDE e generatore LaTeX/i*
    └── latex/                       # Documentazione di progetto LaTeX
```

---

## 4. Prerequisiti (Zero-Install)

Per sviluppare, compilare, eseguire i test e far girare tutti i linter/hook **non è necessario installare manualmente Go, Foundry, Node.js, Solhint o `golangci-lint` sull'host**:

- **Obbligatori per tutti**: **Git** e **Docker** (con **Docker Compose v2+** attivo).
- **Per il bootstrap iniziale ([setup.sh](deploy/scripts/setup.sh))**: `openssl` e `python3` (helper stdlib-only già preinstallato su macOS e nella maggior parte delle distribuzioni Linux).
- **Solo su macOS (Apple Silicon)** per l'accelerazione GPU Metal di Shieldstral-1.0-3B: `llama-server` installabile con `brew install llama.cpp` (su Linux / Windows 11 Pro WSL2 con GPU NVIDIA gira direttamente nel container `vllm/vllm-openai`).

---

## 5. Setup Iniziale (una tantum)

Dalla root del repository:

```bash
./deploy/scripts/setup.sh
```

Lo script esegue in modo deterministico e idempotente:
1. Attivazione automatica degli hook Git locali (`git config core.hooksPath .githooks`).
2. Creazione di `deploy/.env` da [deploy/.env.example](deploy/.env.example) con segreti casuali per PostgreSQL/sessioni e chiavi Ethereum dev **deterministiche** per `ORACLE`, `REVOKER`, `ZK_NOTARY` e `CERTIFICATE_REGISTRY_ADDRESS` (`CREATE nonce=1`).
3. Generazione della CA interna (`deploy/certs-ca/`) e dei certificati mTLS per-servizio incluso `zk-notary` (`deploy/certs/`).
4. Generazione delle chiavi Ed25519 per `sast`, `dast` e `llm` (`deploy/keys/`) e generazione deterministica della chiave `secp256k1` **`deploy/keys/zk-notary/notary.key`** (PKCS#8 PEM) per il container ufficiale `notary-server`, con permessi compatibili Linux/macOS per l'utente non-root `65532:65532` (`0755`/`0644` sulle sole directory e chiavi montate; `deploy/certs-ca/` resta a `0700`/`0600` e `deploy/.env` a `0600`).
5. Allineamento deterministico delle chiavi dei 4 validatori Hyperledger Besu QBFT (`deploy/besu/nodes/node-1..4`, ignorate da Git) **senza mai sovrascrivere** [deploy/besu/genesis.json](deploy/besu/genesis.json).

Dopo il setup, apri `deploy/.env` e imposta la tua `GEMINI_API_KEY`. In sviluppo locale usa `ZKTLS_MODE=mock` (`MockZKVerifier.sol`); imposta `ZKTLS_MODE=tlsnotary` per abilitare `zk-notary` + `TLSNotaryZKTLSAdapter.sol` (implementazione completa in Track 1).

---

## 6. Sviluppo con Hot-Reload (`Docker Compose Watch`)

L'override [deploy/docker-compose.dev.yml](deploy/docker-compose.dev.yml) insieme a [deploy/proxy/Caddyfile.dev](deploy/proxy/Caddyfile.dev) abilita `docker compose watch` senza indebolire i file di produzione:

| Servizio | Modalità di ricaricamento in `dev` | Note |
| :--- | :--- | :--- |
| **`web`** (Svelte 5 / SvelteKit) | **HMR nativo (< 200 ms)** (`action: sync` + `vite dev`) | Rebuild automatico solo se cambia `src/web/package.json` |
| **12 microservizi Go `distroless`** (incluso **`zk-prover`**) | **`action: rebuild` mirato per singolo servizio** | Immagini `distroless` / dedicate (`sbom-gen` include Syft + Trivy DB offline); ricompilazione rapida tramite cache BuildKit su modifica di `src/services/<svc>`, `pkg/` o `go.mod` |
| **`zk-notary`** (`tlsn/notary-server:v0.1.0-alpha.12`) | **Immagine ufficiale pre-built (nessun watch/sync)** | Container Rust PSE (`user: "65532:65532"`, configurato via `deploy/tlsnotary/notary-config.yaml`) |
| **Infra pesante** (`besu-node-1..4`, PostgreSQL x2, Caddy, Shieldstral) | **Sempre attivi (nessun restart)** | Non vengono ricompilati mentre lavori su backend o UI |

### Comandi di avvio in sviluppo

- **macOS (Apple Silicon)**:
  ```bash
  # Terminale 1: avvia Shieldstral su Metal (porta 11435)
  ./deploy/scripts/run-shieldstral-macos.sh

  # Terminale 2: avvia lo stack con watch attivo
  docker compose --env-file deploy/.env -f deploy/docker-compose.yml -f deploy/docker-compose.macos.yml -f deploy/docker-compose.dev.yml up --watch
  ```

- **Linux / Windows 11 Pro (WSL2 + GPU NVIDIA CUDA)**:
  ```bash
  docker compose --env-file deploy/.env -f deploy/docker-compose.yml -f deploy/docker-compose.cuda.yml -f deploy/docker-compose.dev.yml up --watch
  ```

- **Smart Contracts (`src/contracts/`) — dipendenze & watch test in Docker**:
  ```bash
  # Prima installazione dipendenze Foundry (forge-std, OpenZeppelin)
  docker run --rm --entrypoint forge -v "$(pwd)/src/contracts:/app" -w /app \
    ghcr.io/foundry-rs/foundry:latest install --no-git foundry-rs/forge-std OpenZeppelin/openzeppelin-contracts

  # Watch automatico dei test ad ogni salvataggio dei file .sol
  docker run --rm --entrypoint forge -v "$(pwd)/src/contracts:/app" -w /app \
    ghcr.io/foundry-rs/foundry:latest test --watch
  ```

Una volta avviato lo stack, l'applicazione è raggiungibile dietro Caddy HTTPS su `https://localhost:8443` (`/api/v1/*` per il Gateway REST, `/rpc` per JSON-RPC Besu usato da `viem`).

---

## 7. Avvio in Modalità Produzione / Demo (Hardened)

Per la demo o l'esecuzione *hardened* completa (`read_only: true`, `distroless`, `cap_drop: ALL` e CSP stretta di [Caddyfile](deploy/proxy/Caddyfile)), avvia Compose **senza** `docker-compose.dev.yml`:

- **macOS (Apple Silicon)** (dopo `./deploy/scripts/run-shieldstral-macos.sh`):
  ```bash
  docker compose --env-file deploy/.env -f deploy/docker-compose.yml -f deploy/docker-compose.macos.yml up --build
  ```
- **Linux / Windows 11 Pro (WSL2 + GPU NVIDIA CUDA)**:
  ```bash
  docker compose --env-file deploy/.env -f deploy/docker-compose.yml -f deploy/docker-compose.cuda.yml up --build
  ```

---

## 8. Quality Gate, Git Hooks (Docker) & CI/CD

Gli hook in [.githooks/](.githooks/) vengono attivati da `setup.sh` (oppure manualmente con `git config core.hooksPath .githooks`). Tutte le verifiche girano in container Docker usa-e-getta con volumi di cache persistenti:

> Se il daemon Docker è spento durante un `git commit` o `git push`, gli hook bloccano l'operazione stampando `"Please mate, launch docker"`.

- **[`commit-msg`](.githooks/commit-msg)**: impone **Conventional Commits** (`feat`, `fix`, `sec`, `docs`, `style`, `refactor`, `perf`, `test`, `build`, `ci`, `chore`, `revert`) tramite [scripts/check-commit-msg.sh](scripts/check-commit-msg.sh).
- **[`pre-commit`](.githooks/pre-commit)**: esegue **7 controlli** sui file *staged*:
  1. `ghcr.io/gitleaks/gitleaks:latest protect --staged` (ricerca segreti)
  2. `gofmt` + `golangci-lint` (`gosec`, `gocyclo <= 15`, `revive`, `gocritic`, `bodyclose`, `nilerr`)
  3. `forge fmt --check` + `solhint` sui contratti Solidity
  4. `shellcheck` sugli script `.sh` e `.githooks/*`
  5. `hadolint` su tutti i Dockerfile (`.hadolint.yaml`)
  6. `docker compose config --quiet` sulle 6 combinazioni (`base`, `cuda`, `macos`, `dev`, `macos+dev`, `cuda+dev`)
  7. `svelte-check` su `src/web`
- **[`pre-push`](.githooks/pre-push)**: esegue `go build ./...`, `go vet ./...`, `go test -race ./...`, `govulncheck ./...` (`--pull=missing` per lavorare anche offline) e `forge test` se `src/contracts/lib/forge-std` è presente.
- **CI/CD ([.github/workflows/ci.yml](.github/workflows/ci.yml))**: **6 job paralleli bloccanti** (`commit-standards`, `secrets-scan`, `go-services`, `solidity-contracts`, `web-frontend`, `infra-and-scripts`) su `push` e `pull_request` verso `main`, `dev` e `develop`.

---

## 9. Documentazione di Sviluppo e Materiale del Corso

### Specifiche tecniche & contratti per lo sviluppo parallelo
- [Architettura Sicura, UML, ADR-01 (zkTLS MPC-TLS locale / zkVM) e ADR-02 (PostgreSQL 19)](docs/development/architecture.md)
- [Contratti API (Pubbliche, mTLS interne e RPC Besu)](docs/development/api-contracts.md)
- [Specifica OpenAPI 3.1.0 (`/api/v1/*`)](docs/development/openapi.yaml)
- [Specifica OpenAPI 3.1.0 Interna (mTLS, Sandbox, ZK Notary & RPC)](docs/development/openapi-internal.yaml)
- [Schemi PostgreSQL 19, Indici, `BYTEA`/`JSONB` e Privilegi Column-Level](docs/development/database.md)
- [Piano di Ripartizione del Lavoro (4 Track)](docs/development/work-division.md)
- [Criteri di Valutazione](docs/development/evaluation/eval_criteria.md)
- [Verifica Formale PRISM](docs/formal/README.md) *(file `.pm` e `.pctl` da realizzare in Track 4)*

### Note organizzative del progetto SSBC
- **Modelli i\* ([`docs/iStar model/`](docs/iStar%20model/))**: contiene i file da importare nel tool **piStar** per lavorare sui modelli da analizzare.
- **Threat Model & Risk Assessment**: [DUAL-STRIDE (`docs/threat model/`)](docs/threat%20model/) e [Risk Assessment (`docs/risk_assessment/`)](docs/risk_assessment/).
- **Documentazione LaTeX ([`docs/latex/`](docs/latex/))**: template ufficiale da utilizzare per la documentazione di progetto. **Consegnare la documentazione del progetto in formato Word comporterà l'espulsione immediata dall'Ordine degli Ingegneri.**
