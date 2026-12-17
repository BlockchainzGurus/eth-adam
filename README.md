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
[![Python](https://img.shields.io/badge/Python-3.12-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![Node.js](https://img.shields.io/badge/Node.js-22-5FA04E?style=for-the-badge&logo=nodedotjs&logoColor=white)](https://nodejs.org/)
[![PRISM](https://img.shields.io/badge/PRISM-Formal_Verification-7B1FA2?style=for-the-badge)](https://www.prismmodelchecker.org/)

</div>

---

## 1. Panoramica

**eth-adam** consente a un **`DEVELOPER`** autenticato di sottoporre un repository GitHub (pubblico o privato tramite Personal Access Token fine-grained trattenuto esclusivamente in RAM) fissato a un commit SHA immutabile, monitorare i propri job e revocare certificati; un **`REQUESTER`** autenticato può consultare certificati e SBOM sanitizzati (inclusi quelli di repository privati, privi di snippet o credenziali) e verificarli on-chain. Dopo una schermata obbligatoria di **conferma pre-analisi** sui metadati canonici risolti, il sistema esegue:

1. **Snapshot Read-Only & SBOM**: clone *hardened* (niente hook/symlink/submodules, rimozione immediata di `.git` e PAT, calcolo `sourceDigestSHA256`) e generazione della **SBOM CycloneDX** con rilevamento *vendored code* basato su hash (warning informativo non bloccante se SAST/DAST/LLM danno `PASS`).
2. **Pipeline di analisi ibrida `SAST-first → Shieldstral-guarded LLM` + DAST**:
   - **SAST** (*language-agnostic*, Semgrep `--disable-nosem` + Bandit `--ignore-nosec`), **DAST** (**perimetro v1: webapp Python** Flask/FastAPI/ecc. nel sidecar isolato `dast-target` su `dast-sandbox-net` + OWASP ZAP) e **SBOM** partono in parallelo sullo snapshot *read-only*.
   - Al termine della SAST, **LLM Analyzer** (*language-agnostic*) riceve file di codice sottoposti ad AST stripping (Tree-sitter, senza commenti/stringhe) insieme alle evidenze strutturate `SASTFindings`.
   - L'intero payload combinato (`UNTRUSTED_CODE` + `UNTRUSTED_SAST_EVIDENCE`) viene validato obbligatoriamente dal guardrail locale **Shieldstral-1.0-3B** (*fail-closed*) prima di interrogare Google Gemini API. L'attestazione dell'LLM può confermare o aggravare un rischio (`PASS -> FAIL`), ma **non può mai declassare né sovrascrivere un `FAIL` deterministico della SAST**.
3. **ZK Proof & Off-Chain Oracle**: i report firmati (Ed25519) vengono verificati dall'Off-Chain Oracle e incapsulati in una prova **zkTLS** (`zktls-py-sdk`, astratta dietro `ZKProver` / `IZKVerifier` per futura migrazione a **zkVM**). SBOM e `CertificateDocument` immutabile vengono salvati con schema ibrido relazionale + `BYTEA` (`raw_json`) + `JSONB` su PostgreSQL 19.
4. **Runtime Enforcement Monitor & Hyperledger Besu**: il Monitor applica gli invarianti di *Safety* e *Guarantee/Response* (verificati formalmente in **PRISM**) prima di autorizzare `CertificateRegistry.registerCertificate(...)` (ancorando `certHash`, `sbomHash`, `commitHash` e `sourceDigest`) sulla blockchain privata Besu QBFT.
5. **Verifica indipendente lato client**: la web app scarica `CertificateDocument` e SBOM, ricalcola localmente i digest SHA-256 e li confronta via **viem** direttamente contro Besu tramite `/rpc` (`rpc-proxy` read-only: `isValid()`, `sbomHash`, `commitHash`, `sourceDigest`).

---

## 2. Tech Stack

| Layer | Tecnologia | Dettagli principali |
| :--- | :--- | :--- |
| **Blockchain** | **Hyperledger Besu 26.12** | Rete privata **QBFT a 4 nodi validatori** ($3f+1$) in Docker |
| **Smart Contract** | **Foundry + Solidity `0.8.28` + OpenZeppelin v5** | `CertificateRegistry.sol` (`AccessControl`, `Pausable`, `isValid()`), `IZKVerifier`, `PrimusZKTLSAdapter.sol`, Solhint |
| **Backend Microservizi** | **Go `1.27`** | 11 microservizi (`gateway`, `rpc-proxy`, `auth`, `verifier`, `sbom-gen`, `sast-analyzer`, `dast-analyzer`, `dast-target`, `llm-analyzer`, `oracle`, `monitor`) con mTLS interno (`CN` allowlist) |
| **Frontend Web** | **TypeScript 6 + Svelte 5 + SvelteKit 3 + Vite 8 + `viem`** | Containerizzato dietro Caddy HTTPS, cookie `HttpOnly; Secure; SameSite=Strict`, verifica hash on-chain client-side |
| **Reverse Proxy & Reti** | **Caddy 2 + `rpc-proxy`** | Terminazione HTTPS, CSP stretta, body limits, `/api/*` (`gateway`) e `/rpc` (`rpc-proxy` JSON-RPC read-only); **6 reti Docker `internal: true`** + `edge-net` + `egress-net` |
| **Database (x2 separati)** | **PostgreSQL `19`** | Due istanze fisicamente isolate (`identity-db` su `auth-net`, `certificate-db` su `cert-net`), schema ibrido relazionale + `BYTEA` + `JSONB` senza CAS esterno, `uuidv7()`, transazioni ACID, TLS 1.3 + SCRAM-SHA-256, ruoli least-privilege |
| **Layer ZK** | **`zktls-py-sdk`** (Python `3.12` + Node `22`) | Servizio `zk-prover` dietro astrazione `ZKProver` / `IZKVerifier` (v1 `mock`/`primus`, estensibile a zkVM) |
| **Analizzatori & AI** | **Syft/Trivy, Semgrep, Bandit, OWASP ZAP, Tree-sitter, Shieldstral-1.0-3B, Gemini API** | SAST/SBOM `--network=none`, DAST su `dast-sandbox-net`, Shieldstral nativo Metal (macOS) o container vLLM CUDA (Linux/WSL2) |
| **Verifica Formale** | **PRISM** | Modello a stati e proprietà PCTL del Runtime Enforcement Monitor ([docs/formal/](docs/formal/)) |

---

## 3. Struttura del Repository

```text
eth-adam/
├── .githooks/                       # Git hooks via Docker (commit-msg, pre-commit, pre-push)
├── .gitleaksignore                  # Eccezioni documentate per falsi positivi gitleaks
├── .hadolint.yaml                   # Regole linting/security per i Dockerfile
├── .github/workflows/ci.yml         # Pipeline CI/CD bloccante (7 job paralleli)
├── scripts/check-commit-msg.sh      # Validatore Conventional Commits
├── deploy/
│   ├── docker-compose.yml           # Stack di produzione hardened
│   ├── docker-compose.dev.yml       # Override dev con hot-reload (docker compose watch)
│   ├── docker-compose.macos.yml     # Override macOS Apple Silicon (Shieldstral su Metal host)
│   ├── docker-compose.cuda.yml      # Override Linux / Windows 11 Pro WSL2 (vLLM CUDA)
│   ├── .env.example                 # Template variabili d'ambiente
│   ├── besu/genesis.json            # Genesi QBFT privata (4 validatori in besu/nodes/)
│   ├── postgres/                    # Policy pg_hba TLS/SCRAM, entrypoint TLS e schemi SQL init-identity/cert
│   ├── proxy/
│   │   ├── Caddyfile                # Reverse proxy HTTPS produzione (CSP stretta)
│   │   └── Caddyfile.dev            # Reverse proxy dev per Vite HMR (unsafe-inline + ws:/wss:)
│   └── scripts/
│       ├── setup.sh                 # Bootstrap chiavi, certificati mTLS, .env, validatori Besu e hook
│       └── run-shieldstral-macos.sh # Avvio nativo Shieldstral-1.0-3B con accelerazione Metal
├── src/
│   ├── contracts/                   # Progetto Foundry (Solidity 0.8.28 + test + deploy script)
│   ├── services/                    # Modulo Go 1.27 (11 microservizi + go.Dockerfile + pkg + zk-prover)
│   └── web/                         # Frontend Svelte 5 / SvelteKit 3 / Vite 8 + TypeScript 6 + viem
└── docs/
    ├── development/                 # Architettura (ADR-01/02), OpenAPI 3.1.0, contratti API, DB schema
    ├── formal/                      # Modello PRISM (.pm / .pctl)
    ├── iStar model/                 # Modelli i* / piStar
    ├── risk_assessment/             # Analisi rischi
    ├── threat model/                # DUAL-STRIDE e generatore LaTeX/i*
    └── latex/                       # Documentazione di progetto LaTeX
```

---

## 4. Prerequisiti (Zero-Install)

Per sviluppare, compilare, eseguire i test e far girare tutti i linter/hook **non è necessario installare manualmente Go, Foundry, Node.js, Solhint, Ruff o `golangci-lint` sull'host**:

- **Obbligatori per tutti**: **Git** e **Docker** (con **Docker Compose v2+** attivo).
- **Per il bootstrap iniziale ([setup.sh](deploy/scripts/setup.sh))**: `openssl` e `python3` (già preinstallati su macOS e nella maggior parte delle distribuzioni Linux).
- **Solo su macOS (Apple Silicon)** per l'accelerazione GPU Metal di Shieldstral-1.0-3B: `llama-server` installabile con `brew install llama.cpp` (su Linux / Windows 11 Pro WSL2 con GPU NVIDIA gira direttamente nel container `vllm/vllm-openai`).

---

## 5. Setup Iniziale (una tantum)

Dalla root del repository:

```bash
./deploy/scripts/setup.sh
```

Lo script esegue in sicurezza:
1. Attivazione automatica degli hook Git locali (`git config core.hooksPath .githooks`).
2. Creazione di `deploy/.env` da [deploy/.env.example](deploy/.env.example) con segreti randomizzati per PostgreSQL e chiave Oracle.
3. Generazione della CA interna e dei certificati mTLS/TLS (`deploy/certs/`).
4. Generazione delle chiavi Ed25519 per `sast`, `dast` e `llm` (`deploy/keys/`).
5. Generazione delle chiavi dei 4 validatori Hyperledger Besu QBFT (`deploy/besu/nodes/node-1..4`).

Dopo il setup, apri `deploy/.env` e imposta la tua `GEMINI_API_KEY`. In sviluppo locale lascia `ZKTLS_MODE=mock` finché non sono configurati `PRIMUS_APP_ID` e `PRIMUS_APP_SECRET`.

---

## 6. Sviluppo con Hot-Reload (`Docker Compose Watch`)

L'override [deploy/docker-compose.dev.yml](deploy/docker-compose.dev.yml) insieme a [deploy/proxy/Caddyfile.dev](deploy/proxy/Caddyfile.dev) abilita `docker compose watch` senza indebolire i file di produzione:

| Servizio | Modalità di ricaricamento in `dev` | Note |
| :--- | :--- | :--- |
| **`web`** (Svelte 5 / SvelteKit) | **HMR nativo (< 200 ms)** (`action: sync` + `vite dev`) | Rebuild automatico solo se cambia `src/web/package.json` |
| **`zk-prover`** (Python FastAPI) | **Hot-reload nativo (< 1 s)** (`action: sync` + `uvicorn --reload`) | Rebuild automatico solo se cambia `requirements.txt` |
| **11 microservizi Go** | **`action: rebuild` mirato per singolo servizio** | Immagini `distroless` / dedicate; ricompilazione rapida tramite cache BuildKit (`/go/pkg/mod`, `/root/.cache/go-build`) |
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
  # Prima installazione dipendenze Foundry (forge-std, OpenZeppelin, Primus zkTLS)
  docker run --rm --entrypoint forge -v "$(pwd)/src/contracts:/app" -w /app \
    ghcr.io/foundry-rs/foundry:latest install --no-git foundry-rs/forge-std OpenZeppelin/openzeppelin-contracts primus-labs/zktls-contracts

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
- **[`pre-commit`](.githooks/pre-commit)**: esegue 8 controlli sui file *staged*:
  1. `ghcr.io/gitleaks/gitleaks:latest protect --staged` (ricerca segreti)
  2. `gofmt` + `golangci-lint` (`gosec`, `gocyclo <= 15`, `revive`, `gocritic`, `bodyclose`, `nilerr`)
  3. `forge fmt --check` + `solhint` sui contratti Solidity
  4. `ruff` (`check` + `format --check`) + `bandit` su `zk-prover`
  5. `shellcheck` sugli script `.sh` e `.githooks/*`
  6. `hadolint` sui 6 Dockerfile (`.hadolint.yaml`)
  7. `docker compose config --quiet` sulle 6 combinazioni (`base`, `cuda`, `macos`, `dev`, `macos+dev`, `cuda+dev`)
  8. `svelte-check` su `src/web`
- **[`pre-push`](.githooks/pre-push)**: esegue `go build ./...`, `go vet ./...`, `go test -race ./...`, `govulncheck ./...` (e `forge test` se `src/contracts/lib/forge-std` è presente).
- **CI/CD ([.github/workflows/ci.yml](.github/workflows/ci.yml))**: 7 job paralleli bloccanti (`commit-standards`, `secrets-scan`, `go-services`, `solidity-contracts`, `python-zk-prover`, `web-frontend`, `infra-and-scripts`) su `push` e `pull_request` verso `main`, `dev` e `develop`.

---

## 9. Documentazione di Sviluppo e Materiale del Corso

### Specifiche tecniche & contratti per lo sviluppo parallelo
- [Architettura Sicura, UML, ADR-01 (ZK) e ADR-02 (PostgreSQL 19)](docs/development/architecture.md)
- [Contratti API (Pubbliche, mTLS interne e RPC Besu)](docs/development/api-contracts.md)
- [Specifica OpenAPI 3.1.0 (`/api/v1/*`)](docs/development/openapi.yaml)
- [Schemi PostgreSQL 19, Indici, `BYTEA`/`JSONB` e RBAC](docs/development/database.md)
- [Verifica Formale PRISM](docs/formal/README.md) ([modello `.pm`](docs/formal/eth_adam_monitor.pm), [proprietà `.pctl`](docs/formal/properties.pctl))

### Note organizzative del progetto SSBC
- **Modelli i\* ([`docs/iStar model/`](docs/iStar%20model/))**: contiene i file da importare nel tool **piStar** per lavorare sui modelli da analizzare. Si raccomanda di rinominare ciascun file indicando il tipo di modello e il nome dell'autore per facilitare il merge finale.
- **Threat Model & Risk Assessment**: [DUAL-STRIDE (`docs/threat model/`)](docs/threat%20model/) e [Risk Assessment (`docs/risk_assessment/`)](docs/risk_assessment/).
- **Documentazione LaTeX ([`docs/latex/`](docs/latex/))**: contiene il template ufficiale da utilizzare per la documentazione di progetto (non è una versione bloccata: sentitevi liberi di modificarlo e adattarlo secondo necessità). **Consegnare la documentazione del progetto in formato Word comporterà l'espulsione immediata dall'Ordine degli Ingegneri.**
