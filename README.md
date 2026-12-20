# eth-adam — Oracles for Software Bill of Materials on DLT

Repository di progetto per il corso di **Software Security & Blockchain (SSBC)** presso **UnivPM**, realizzato da **Nicola De Cinque, Serena Stefano, Alessandro Stella e Gabriele Vianello**.

<div align="center">

[![Go](https://img.shields.io/badge/Go-1.27-00ADD8?style=for-the-badge&logo=go&logoColor=white)](https://go.dev/)
[![Rust](https://img.shields.io/badge/Rust-1.95-000000?style=for-the-badge&logo=rust&logoColor=white)](https://www.rust-lang.org/)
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

1. **Snapshot Read-Only & SBOM air-gapped (`sbom-gen`)**: snapshot *hardened* (download del tarball del commit pinnato in Go puro, confronto con l'albero Git del commit per intercettare i file `export-ignore`, niente symlink/submodules, PAT azzerato, calcolo `sourceDigestSHA256` ricalcolabile anche dal `REQUESTER` con [scripts/compute-source-digest.sh](scripts/compute-source-digest.sh)), pre-flight lockfile/pinning (`MC-CLU-SBOM-01`), generazione **CycloneDX 1.6** con rilevamento *vendored code* (`AC-INT-SBOM-01`) e scansione vulnerabilità **CVE offline** con **Trivy** (`--skip-db-update --offline-scan`). Se il pre-flight lockfile fallisce o emergono CVE `HIGH`/`CRITICAL`, `sbomVerdict = FAIL` blocca deterministicamente la certificazione.
2. **Pipeline di analisi ibrida `SAST-first → Shieldstral-guarded LLM` + DAST**:
   - **SAST** (*language-agnostic*, Semgrep `--disable-nosem` + Bandit `--ignore-nosec`), **DAST** (**perimetro v1: webapp Python** nel sidecar isolato `dast-target` su `dast-sandbox-net` + OWASP ZAP) e **SBOM** partono in parallelo sullo snapshot *read-only*.
   - Al termine della SAST, **LLM Analyzer** (*language-agnostic*) riceve file di codice sottoposti ad AST stripping insieme alle evidenze strutturate `SASTFindings`.
   - L'intero payload combinato (`UNTRUSTED_CODE` + `UNTRUSTED_SAST_EVIDENCE`) viene validato obbligatoriamente dal guardrail locale **Shieldstral-1.0-3B** (*fail-closed*) prima di interrogare Google Gemini API. L'LLM non può mai declassare un `FAIL` deterministico della SAST.
3. **Verifica ZK locale (`ZKTLS_MODE=noir`) / `zkTLS` MPC-TLS & Off-Chain Oracle**: i report firmati Ed25519 (con `engineVersion` e `rulesetHash` inclusi nella firma) vengono verificati dall'Off-Chain Oracle. Il layer di prova dietro `IZKVerifier` supporta tre modalità esplicite (nessun fallback silenzioso):
   - **`ZKTLS_MODE=noir` (prova ZK reale offline)**: `zk-prover` (Rust + binari pinnati **Noir `1.0.0`** e **Barretenberg `bb 6.0.0`**) scarica il bundle da `oracle:8444` (mTLS TLS 1.2) ed esegue `noir-execute` + `bb prove --verify` interamente offline (solo rete interna `oracle-net`, senza uscita verso Internet; limite memoria `2 GB`, una prova alla volta, senza `zk-notary`). On-chain `NoirVerifierAdapter.sol` delega a `HonkVerifier.sol` (generato da `bb 6.0.0`, verificato bit-a-bit in CI) e impone `MAX_AGE = 24 hours` / tolleranza futuro `MAX_CLOCK_SKEW = 5 minutes` rispetto a `block.timestamp`.
   - **`ZKTLS_MODE=tlsnotary` (attestazione MPC-TLS locale)**: `zk-prover` (`tlsn v0.1.0-beta.1`, `distroless/cc`) apre una sessione MPC-TLS locale con `zk-notary` verso `oracle:8444`; il notary verifica nel transcript le 3 firme Ed25519 e firma con `ZK_NOTARY_PRIVATE_KEY` (secp256k1). **`TLSNotaryZKTLSAdapter.sol` verifica on-chain una firma di attestazione (ECDSA EIP-191), non una prova ZK.**
   - **`ZKTLS_MODE=mock` (sviluppo locale)**: `MockZKVerifier.sol` per sbloccare le Track 2–4.
   Tutto gira su `oracle-net` (100% offline, senza `egress-net`, valido per repository pubblici e privati). Stato su `main` / `feat/track1`: la rotta bundle dell'oracle vero (`oracle:8444`) risponde ancora `501`; il flusso E2E completo in modalità `noir` su Besu QBFT a 4 nodi è dimostrato con il finto oracle confinato in [`src/services/test/e2e/`](src/services/test/e2e/). SBOM, `CertificateDocument` immutabile (**durata massima 90 giorni**), versioni analizzatori e notifiche in-app vengono salvati su PostgreSQL 19.
4. **Runtime Enforcement Monitor & Hyperledger Besu**: il Monitor applica gli invarianti di *Safety* (incluso `sbomVerdict == PASS` e finestra `<= 90 giorni`) e *Guarantee/Response* prima di autorizzare `CertificateRegistry.registerCertificate(...)` (ancorando `certHash`, `sbomHash`, `commitHash` e `sourceDigest`) sulla blockchain privata Besu QBFT.
5. **Verifica indipendente lato client**: la web app scarica `CertificateDocument` e SBOM, ricalcola localmente i digest SHA-256 e li confronta via **viem** direttamente contro Besu tramite `/rpc` (`rpc-proxy` read-only: `isValid()`, `sbomHash`, `commitHash`, `sourceDigest`).

---

## 2. Tech Stack

| Layer | Tecnologia | Dettagli principali |
| :--- | :--- | :--- |
| **Blockchain** | **Hyperledger Besu 26.12** | Rete privata **QBFT a 4 nodi validatori** ($3f+1$), `genesis.json` e chiavi dev deterministici |
| **Smart Contract** | **Foundry `v1.11.0` + Solidity `0.8.28` + OpenZeppelin `v5.7.0`** | `CertificateRegistry.sol` (`MAX_VALIDITY_DURATION = 90 days`, `AccessControl`, `Pausable`, `isValid()`), `IZKVerifier`, `NoirVerifierAdapter.sol` + `HonkVerifier.sol`, `TLSNotaryZKTLSAdapter.sol`, `MockZKVerifier.sol`, Solhint `6.2.5`, Remix Analyzer `0.5.100` |
| **Backend Microservizi** | **Go `1.27`** | **11 microservizi Go 1.27 `distroless`** (`gateway`, `rpc-proxy`, `auth`, `verifier`, `sbom-gen`, `sast-analyzer`, `dast-analyzer`, `dast-target`, `llm-analyzer`, `oracle`, `monitor`) con mTLS interno (`CN` allowlist) e `go.mod`/`go.sum` condiviso |
| **Frontend Web** | **TypeScript 6 + Svelte 5 + SvelteKit 3 + Vite 8 + `viem`** | Containerizzato dietro Caddy HTTPS, cookie `HttpOnly; Secure; SameSite=Strict`, WebAuthn Passkeys, banner notifiche ri-verifica, verifica hash on-chain client-side |
| **Reverse Proxy & Reti** | **Caddy `2.11.9` + `rpc-proxy`** | Terminazione HTTPS, security header globali, CSP `default-src 'none'` su `/api/*` e `/rpc` (quella dell'HTML la emette SvelteKit con nonce), body limits, `/api/*` (`gateway`) e `/rpc` (`rpc-proxy` JSON-RPC read-only con failover su `besu-node-2`); **6 reti Docker `internal: true`** + `edge-net` + `egress-net` |
| **Database (x2 separati)** | **PostgreSQL `19.0`** | Due istanze fisicamente isolate (`identity-db` su `auth-net`, `certificate-db` su `cert-net`), `webauthn_credentials`, `sessions.aal`, `analyzer_versions`, `developer_notifications`, `BYTEA` + `JSONB`, TLS 1.3 + SCRAM-SHA-256, privilegi column-level |
| **Layer ZK** | **Noir `1.0.0` + `bb 6.0.0` & Rust `1.95` + `tlsn v0.1.0-beta.1` (`zk-prover`, `zk-notary`)** | Workspace Rust in `src/services/` (`Cargo.lock` committato, immagine `zk.Dockerfile` `distroless/cc`): `zk-prover` (mTLS TLS 1.3, solo `CN=oracle`, `mem_limit: 2g`, offline) supporta `ZKTLS_MODE=mock\|tlsnotary\|noir`. In `noir` genera prove **UltraHonk** reali (circuito `src/services/zk-circuit/`, limiti `24 ore` / `5 minuti`) verificate da `NoirVerifierAdapter.sol` + `HonkVerifier.sol`; in `tlsnotary` dialoga con `zk-notary` (`CN=zk-prover`, firma di attestazione ECDSA EIP-191). Tutto su `oracle-net` (zero egress), dietro `IZKVerifier` (estensibile a **zkVM**) |
| **Analizzatori & AI** | **Syft, Trivy (offline DB), Semgrep, Bandit, OWASP ZAP, Shieldstral-1.0-3B, Gemini API** | `sbom-gen` container air-gapped dedicato, SAST `--disable-nosem`/`--ignore-nosec`, DAST su `dast-sandbox-net`, Shieldstral Metal (macOS) o vLLM CUDA (Linux/WSL2) |
| **Verifica Formale** | **PRISM** | Modello DTMC e proprietà PCTL del Runtime Enforcement Monitor (da realizzare in Track 4 in [docs/formal/](docs/formal/)) |

---

## 3. Struttura del Repository

```text
eth-adam/
├── .githooks/                       # Git hooks via Docker (commit-msg, pre-commit, pre-push)
├── .gitleaksignore                  # Eccezioni documentate per falsi positivi gitleaks
├── .hadolint.yaml                   # Regole linting/security per i Dockerfile
├── .github/workflows/ci.yml         # Pipeline CI/CD bloccante (8 job paralleli, incluso noir-circuit)
├── scripts/
│   ├── check-commit-msg.sh          # Validatore Conventional Commits
│   ├── check-lcov-coverage.sh       # Gate CI copertura LCOV 100% sui contratti Solidity
│   └── compute-source-digest.sh     # Ricalcolo di `sourceDigestSha256` (cartella o tarball) per il REQUESTER
├── deploy/
│   ├── docker-compose.yml           # Stack di produzione hardened
│   ├── docker-compose.dev.yml       # Override dev con hot-reload (docker compose watch)
│   ├── docker-compose.macos.yml     # Override macOS Apple Silicon (Shieldstral su Metal host)
│   ├── docker-compose.cuda.yml      # Override Linux / Windows 11 Pro WSL2 (vLLM CUDA)
│   ├── .env.example                 # Template variabili d'ambiente
│   ├── besu/genesis.json            # Genesi QBFT deterministica (4 validatori in besu/nodes/)
│   ├── postgres/                    # Policy pg_hba TLS/SCRAM, entrypoint TLS e schemi SQL init-identity/cert
│   ├── proxy/
│   │   ├── Caddyfile                # Reverse proxy HTTPS produzione (header globali, CSP `none` su /api e /rpc)
│   │   └── Caddyfile.dev            # Reverse proxy dev per Vite HMR (stessa struttura; CSP dell'HTML = SvelteKit)
│   └── scripts/
│       ├── setup.sh                 # Bootstrap idempotente: chiavi dev Besu/admin/oracle/revoker/notary, cert mTLS, chiavi Ed25519, .env (con migrazione) e hook
│       └── run-shieldstral-macos.sh # Avvio nativo Shieldstral-1.0-3B con accelerazione Metal
├── src/
│   ├── contracts/                   # Progetto Foundry (Solidity 0.8.28, NoirVerifierAdapter/HonkVerifier, report statici in reports/)
│   ├── services/                    # Modulo Go 1.27 (11 microservizi), circuito Noir (zk-circuit/), workspace Rust e test E2E (test/e2e/)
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

Lo script esegue in modo deterministico e idempotente (una seconda esecuzione non modifica nessun file):
1. Attivazione automatica degli hook Git locali (`git config core.hooksPath .githooks`).
2. Creazione di `deploy/.env` da [deploy/.env.example](deploy/.env.example) (permessi `0600`) con segreti casuali per PostgreSQL/sessioni e chiavi Ethereum di sviluppo **deterministiche e distinte** per `ADMIN` (`ADMIN_SIGNER_PRIVATE_KEY`, `DEFAULT_ADMIN_ROLE`, montata solo nel job `contract-deployer`), `ORACLE`, `REVOKER` e `ZK_NOTARY` (`ZK_NOTARY_PRIVATE_KEY`, montata solo in `zk-notary`), più `CERTIFICATE_REGISTRY_ADDRESS` (`CREATE nonce=1` dell'indirizzo admin). Le chiavi derivano da un seed pubblico nel repository: **valgono solo per lo sviluppo locale**. Lo script non stampa mai le chiavi private.
3. **Migrazione di un `.env` esistente**: aggiunge le variabili nuove, riallinea `CERTIFICATE_REGISTRY_ADDRESS` se derivava dalla vecchia chiave oracle (con la nota che la chain di sviluppo va ricreata con `docker compose ... down -v`), aggiorna `GEMINI_MODEL` e `POSTGRES_IMAGE` solo se valgono ancora il vecchio default, e non tocca nessun altro segreto o valore personalizzato (gli avvisi `[!]` indicano cosa è stato lasciato com'era). Le variabili obsolete del vecchio schema (il token condiviso di `zk-prover` e l'immagine del vecchio container notary) restano nel file, segnalate dallo script, ma non sono più usate.
4. Generazione della CA interna (`deploy/certs-ca/`) e dei certificati mTLS per-servizio incluso `zk-notary` (`deploy/certs/<svc>/`).
5. Generazione delle chiavi Ed25519 per `sast`, `dast` e `llm` (`deploy/keys/`), con chiave pubblica sempre derivata dalla privata in `deploy/keys/pub/`, e permessi compatibili Linux/macOS per l'utente non-root `65532:65532` (`0755`/`0644` sulle sole directory e chiavi montate; `deploy/certs-ca/` resta a `0700`/`0600`). La chiave PKCS#8 del vecchio container notary (cartella `deploy/keys/zk-notary/`) non esiste più: il notary Rust riceve `ZK_NOTARY_PRIVATE_KEY` dall'ambiente. **Pulizia degli orfani**: vengono cancellati solo i file `*.key|*.crt|*.pub|*.srl` rimasti direttamente in `deploy/certs/`, `deploy/keys/` e `deploy/keys/zk-notary/` dallo schema precedente (e la cartella `zk-notary` se vuota); `certs-ca/` e le sottocartelle per servizio non vengono mai toccate.
6. Allineamento deterministico delle chiavi dei 4 validatori Hyperledger Besu QBFT (`deploy/besu/nodes/node-1..4`, ignorate da Git) **senza mai sovrascrivere** [deploy/besu/genesis.json](deploy/besu/genesis.json).

Dopo il setup, apri `deploy/.env` e imposta la tua `GEMINI_API_KEY`. In sviluppo locale usa `ZKTLS_MODE=mock` (`MockZKVerifier.sol`); imposta `ZKTLS_MODE=noir` per prove ZK UltraHonk reali offline (`NoirVerifierAdapter.sol` + `HonkVerifier.sol`, limite `24 ore` / tolleranza futuro `5 minuti`, chiavi `ZK_{SAST,DAST,LLM}_PUBLIC_KEY` popolate da `setup.sh`), oppure `ZKTLS_MODE=tlsnotary` per usare `zk-notary` + `TLSNotaryZKTLSAdapter.sol`. Valori diversi da `mock`, `tlsnotary` e `noir` fanno fallire il deploy: non esiste alcun fallback silenzioso al mock. Non impostare mai `ALLOW_INSECURE_DEV_HTTP`: esiste solo per i test unitari.

> [!IMPORTANT]
> **Aggiornamento dopo un `git pull` (`SEC-11`)**: rilancia `./deploy/scripts/setup.sh` per popolare/aggiornare `REVOKER_ADDRESS` e le tre chiavi pubbliche Ed25519 `ZK_{SAST,DAST,LLM}_PUBLIC_KEY` in `deploy/.env` senza sovrascrivere segreti o chiavi personalizzate (`contract-deployer` riceve solo `REVOKER_ADDRESS`, mentre la chiave privata resta confinata in `monitor`).

> [!WARNING]
> **Chain di sviluppo preesistente**: un `CertificateRegistry` già distribuito mantiene il vecchio bytecode (perché `contract-deployer` non sostituisce un registro esistente). Per ottenere i nuovi controlli di `CertificateRegistry.sol` o rigenerare la chain con il nuovo deployer admin occorre eseguire `docker compose ... down -v`: **attenzione, questo comando cancella anche i database locali (`identity-db` e `certificate-db`)**.

---

## 6. Sviluppo con Hot-Reload (`Docker Compose Watch`)

L'override [deploy/docker-compose.dev.yml](deploy/docker-compose.dev.yml) insieme a [deploy/proxy/Caddyfile.dev](deploy/proxy/Caddyfile.dev) abilita `docker compose watch` senza indebolire i file di produzione:

| Servizio | Modalità di ricaricamento in `dev` | Note |
| :--- | :--- | :--- |
| **`web`** (Svelte 5 / SvelteKit) | **HMR nativo (< 200 ms)** (`action: sync` + `vite dev`) | Rebuild automatico solo se cambia `src/web/package.json` |
| **11 microservizi Go `distroless`** | **`action: rebuild` mirato per singolo servizio** | Immagini `distroless` / dedicate (`sbom-gen` include Syft + Trivy DB offline); ricompilazione rapida tramite cache BuildKit su modifica di `src/services/<svc>`, `pkg/` o `go.mod` |
| **`zk-prover`** e **`zk-notary`** (Rust, `tlsn v0.1.0-beta.1`) | **`action: rebuild` mirato** su `src/services/<svc>`, `zk-common`, `Cargo.toml`, `Cargo.lock` | `zk.Dockerfile` usa cache BuildKit (registry, git, `target/`); il primo build compila `tlsn` e richiede alcuni minuti |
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
  # Prima installazione dipendenze Foundry (commit SHA fissati, SEC-10, come in src/contracts/Dockerfile e in CI)
  docker run --rm --entrypoint forge -v "$(pwd)/src/contracts:/app" -w /app \
    ghcr.io/foundry-rs/foundry:v1.11.0@sha256:73cea6c040a2389ba81024b192450226be495638e390d3aa1a943c69b4d94610 \
    install --no-git \
    foundry-rs/forge-std@429be6ed31a005436cf769b5919680a53d3cefac \
    OpenZeppelin/openzeppelin-contracts@cab19933c33c2ad1d4c7a84864a3601dddfd16f3

  # Watch automatico dei test (monta src/ per leggere src/services/testdata/noir/proof.json)
  docker run --rm --entrypoint forge -v "$(pwd)/src:/w/src:ro" -w /w/src/contracts \
    -e FOUNDRY_OUT=/tmp/out -e FOUNDRY_CACHE_PATH=/tmp/cache \
    ghcr.io/foundry-rs/foundry:v1.11.0@sha256:73cea6c040a2389ba81024b192450226be495638e390d3aa1a943c69b4d94610 \
    test --watch
  ```

- **Verifica end-to-end Noir + Besu QBFT 4 nodi & analisi statica contratti**:
  ```bash
  # Dimostrazione E2E completa (8 scenari, finto oracle effimero confinato; report in src/services/test/e2e/reports/e2e-report.md)
  ./src/services/test/e2e/run.sh

  # Test gas, copertura, Solhint e Remix Solidity Analyzer (report in src/contracts/reports/)
  ./src/contracts/scripts/run-static-analysis.sh
  ```

Una volta avviato lo stack, l'applicazione è raggiungibile dietro Caddy HTTPS su `https://localhost:8443` (`/api/v1/*` per il Gateway REST, `/rpc` per JSON-RPC Besu usato da `viem`).

---

## 7. Avvio in Modalità Produzione / Demo (Hardened)

Per la demo o l'esecuzione *hardened* completa (`read_only: true`, `distroless`, `cap_drop: ALL` e security header di [Caddyfile](deploy/proxy/Caddyfile)), avvia Compose **senza** `docker-compose.dev.yml`:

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
- **[`pre-commit`](.githooks/pre-commit)**: esegue **8 controlli** sui file *staged* (strumenti a versione fissata, identica a quella della CI):
  1. `ghcr.io/gitleaks/gitleaks:v8.30.1 protect --staged --redact` (ricerca segreti)
  2. `gofmt` + `golangci-lint` `v2.16.0` (`gosec`, `gocyclo <= 15`, `revive`, `gocritic`, `bodyclose`, `nilerr`)
  3. `cargo fmt --check` + `cargo clippy --locked --workspace --all-targets -- -D warnings` (`rust:1.95-bookworm`, solo se cambiano `.rs`, `Cargo.toml`, `Cargo.lock` o `rust-toolchain.toml`)
  4. `forge fmt --check` (`foundry:v1.11.0`) + `solhint@6.2.5` sui contratti Solidity
  5. `shellcheck` `v0.12.0` sugli script `.sh` e `.githooks/*`
  6. `hadolint` `v2.17.0` su tutti i Dockerfile (`.hadolint.yaml`, incluso `zk.Dockerfile`)
  7. `docker compose config --quiet` sulle 6 combinazioni (`base`, `cuda`, `macos`, `dev`, `macos+dev`, `cuda+dev`)
  8. `npm ci` + `svelte-check` su `src/web` (richiede `package-lock.json`)
- **[`pre-push`](.githooks/pre-push)**: esegue `go build ./...`, `go vet ./...`, `go test -race ./...`, `govulncheck ./...` (`v1.11.0`, `--pull=missing` per lavorare anche offline), `cargo test --locked --release --workspace` (solo se il push contiene modifiche Rust, oppure se non è possibile escluderle) e `forge test` se `src/contracts/lib/forge-std` è presente (altrimenti stampa un avviso con il comando di installazione).
- **CI/CD ([.github/workflows/ci.yml](.github/workflows/ci.yml))**: **8 job paralleli bloccanti** (`commit-standards`, `secrets-scan`, `go-services`, `rust-zk-services`, `solidity-contracts`, `web-frontend`, `noir-circuit`, `infra-and-scripts`) su `push` e `pull_request` verso `main`, `dev` e `develop`:
  - `noir-circuit`: verifica `nargo fmt --check`, `nargo test`, `test-cases.py`, rigenerazione deterministica di `HonkVerifier.sol` (confronto `cmp` bit-a-bit) e `vk_hash`;
  - `solidity-contracts`: include copertura **LCOV 100%** verificata da [`scripts/check-lcov-coverage.sh`](scripts/check-lcov-coverage.sh) su `src/` (escluso `HonkVerifier.sol` auto-generato) e `solhint@6.2.5 --max-warnings 0`;
  - `rust-zk-services`: include `cargo-audit 0.23.0` (eccezioni motivate in `src/services/.cargo/audit.toml`);
  - `infra-and-scripts`: `shellcheck v0.12.0` esteso a `deploy/scripts/*.sh`, `deploy/postgres/*.sh`, `scripts/*.sh`, `src/contracts/*.sh`, `src/contracts/scripts/*.sh`, `src/services/zk-circuit/scripts/*.sh`, `src/services/test/e2e/*.sh` e `.githooks/*`, più `hadolint v2.17.0` e validazione delle 6 combinazioni Compose.
  Versioni e commit SHA fissati (`SEC-10`): Rust `1.95.0` (`rust:1.95-bookworm@sha256:6258907a...`), Foundry `v1.11.0` (`@sha256:73cea6c0...`), `forge-std` `v1.18.0` (`429be6ed31a005436cf769b5919680a53d3cefac`), OpenZeppelin `v5.7.0` (`cab19933c33c2ad1d4c7a84864a3601dddfd16f3`), Noir `1.0.0`, `bb 6.0.0`, `cargo-audit 0.23.0`, `solhint` `6.2.5`, `golangci-lint` `v2.16.0`, `govulncheck` `v1.11.0`, `gitleaks` `v8.30.1` (con checksum verificato), `shellcheck` `v0.12.0`, `hadolint` `v2.17.0`.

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
