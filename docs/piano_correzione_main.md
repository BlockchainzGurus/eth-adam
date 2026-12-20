# Piano Correttivo `main` — Remediation Code Review, zkTLS Rust (`tlsn v0.1.0-beta.1`) & Hardening Cross-Track

Questo documento sostituisce il precedente piano di revisione e definisce gli interventi correttivi da applicare su **`main`** (prima dello sviluppo indipendente delle 4 Track) per risolvere tutte le criticità emerse dall'audit architetturale e di sicurezza, mantenendo rigorosamente i principi di **Economy of Mechanism (KISS)**, **Fail-Closed Defaults**, **Separation of Privilege**, **Complete Mediation** (Saltzer & Schroeder) e **OWASP ASVS / LLM Top 10**.

---

## 1. Sintesi delle Decisioni Architetturali Correttive

### 1.1 Sottosistema `zkTLS` Reale in Rust (`tlsn v0.1.0-beta.1`) + Adapter On-Chain Semplice
L'approccio basato sul vecchio `notary-server` (`v0.1.0-alpha.12`, rimosso a monte nelle release successive di `tlsnotary/tlsn`) e sulla ricostruzione di foglie Merkle custom in Solidity presentava 4 incompatibilità strutturali:
1. `tlsn-core` inserisce nell'albero Merkle solo i propri campi interni di protocollo, mai foglie applicative custom.
2. Il motore MPC-TLS di `tlsn` opera su **TLS 1.2** (AES-128-GCM, con autenticazione client opzionale), mentre il control-plane interno Go ([mtls.go](../src/services/pkg/mtls/mtls.go)) impone **mTLS TLS 1.3**.
3. Non esiste un client MPC-TLS garbled-circuits in Go: la libreria ufficiale è il crate unificato Rust **`tlsn` (`0.1.0-beta.1`)**, distribuito **solo via tag Git** (non esiste su crates.io) e compilabile con **Rust >= 1.95**.
4. `notary-server` standalone è stato dismesso da PSE dopo `alpha.12` in favore delle primitive dirette `Prover` e `Verifier` del crate `tlsn`.

**Architettura adottata (KISS & Verificabilità Reale)**:
- **Workspace Rust unificato in `src/services/`** (`Cargo.toml` + `Cargo.lock` committato, compilato con `src/services/zk.Dockerfile` multi-stage `rust:1.95-bookworm` $\to$ `gcr.io/distroless/cc-debian12:nonroot`):
  - **`zk-prover`** (`https://zk-prover:8443`, mTLS TLS 1.3 con verifica obbligatoria del certificato client `CN=oracle`): espone `GET /healthz` e `POST /prove`. Supporta lo *Strategy Pattern* (`ZKTLS_MODE=mock` operativo subito su `main` per sbloccare Track 4; `ZKTLS_MODE=tlsnotary` collegato a `zk-notary` via `tlsn v0.1.0-beta.1`).
  - **`zk-notary`** (`https://zk-notary:8443`, mTLS TLS 1.3 con verifica obbligatoria del certificato client `CN=zk-prover`): agisce da **Verifier MPC-TLS 2PC** tramite `tlsn::verifier`, verifica la catena X.509 della CA interna (`ca.crt`) e il `ServerName::Dns("oracle")`, legge direttamente dal transcript TLS 1.2 co-computato in MPC il JSON di `VerificationBundleResponse`, controlla che `sbomVerdict == "PASS"`, `overallVerdict == "PASS"` e tutte e 3 le attestazioni siano `"PASS"`, **verifica le 3 firme Ed25519 degli analizzatori** con le chiavi pubbliche in `deploy/keys/pub/` (un `oracle` compromesso non può inventare un `PASS`), controlla che `(certHash, sbomHash, commitSha, sourceDigest)` coincidano, e firma con `ZK_NOTARY_PRIVATE_KEY` (`secp256k1` EIP-191) il digest vincolato al dominio.
- **Endpoint TLS 1.2 dedicato al solo bundle su `oracle` (`:8444` su `oracle-net`)**:
  - `:8443` resta **100% mTLS TLS 1.3 (`RequireAndVerifyClientCert`)** per tutte le API interne.
  - `oracle` espone su `:8444` (`ORACLE_BUNDLE_TLS12_ADDR=:8444`, rete isolata `oracle-net` `internal: true`) un listener dedicato **mTLS TLS 1.2** (`MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12`, cipher suite `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256`, cert `oracle.{crt,key}` firmato da `ca.crt`, **`RequireAndVerifyClientCert` + `RequireClientCN(["zk-prover"])`**) che serve **unicamente** la rotta read-only `GET /v1/oracle/jobs/{jobId}/verification-bundle`, sempre con `Content-Length` esplicito (mai `Transfer-Encoding: chunked`).
- **Verifica On-Chain (`TLSNotaryZKTLSAdapter.sol`)**:
  - Ripristino dell'adapter ECDSA semplice e minimale (~60 righe): verifica con `OpenZeppelin ECDSA.tryRecover` la firma EIP-191 di `NOTARY_SIGNER` su `keccak256(abi.encode(DOMAIN_TAG, block.chainid, certHash, sbomHash, commitHash, sourceDigest, transcriptCommitment))`. Zero parsing BCS fragile, zero Merkle custom.
- **Onestà progettuale nella relazione LaTeX (Trust Model)**:
  - Esplicitare in `architecture.md` (ADR-01) e nella futura relazione che nella topologia v1 `zk-notary` gira in un container/dominio di chiavi isolato (`ZK_NOTARY_PRIVATE_KEY` distinta da `ORACLE_SIGNER_PRIVATE_KEY`) gestito dall'operatore della piattaforma, e che in produzione può essere esternalizzato a un operatore terzo indipendente o a un enclave TEE senza modificare `CertificateRegistry.sol` né `TLSNotaryZKTLSAdapter.sol`.
  - Esplicitare anche le **fiducie residue**: `sbomVerdict` e `sbomHash` non sono firmati da `sbom-gen` e `certHash` è calcolato da `oracle`, quindi per questi valori il notary attesta ciò che `oracle` ha servito, non la loro correttezza. Va descritta come *firma di attestazione verificata on-chain*, non come verifica ZK on-chain.

```mermaid
sequenceDiagram
    autonumber
    participant OR as "Off-Chain Oracle (:8443 mTLS 1.3 / :8444 mTLS 1.2)"
    participant ZP as "zk-prover (Rust tlsn Prover, :8443 mTLS 1.3)"
    participant ZN as "zk-notary (Rust tlsn Verifier, :8443 mTLS 1.3)"
    participant MN as "Runtime Monitor"
    participant BC as "Besu QBFT (CertificateRegistry + TLSNotaryZKTLSAdapter)"

    OR->>ZP: POST https://zk-prover:8443/prove (mTLS 1.3, CN=oracle)
    ZP->>ZN: Apertura sessione MPC-TLS 2PC (mTLS 1.3, CN=zk-prover)
    ZP->>OR: GET https://oracle:8444/v1/oracle/jobs/{id}/verification-bundle (MPC-TLS 1.2 co-computato, client cert CN=zk-prover)
    OR-->>ZP: VerificationBundleResponse JSON (cifrato sotto chiavi MPC 2PC)
    ZP->>ZN: ProveConfig (server_identity="oracle" + transcript completo)
    ZN->>ZN: Verifica CA interna + PASS verdetti + 3 firme Ed25519 + match (certHash, sbomHash, commitSha, sourceDigest)
    ZN-->>ZP: Firma secp256k1 EIP-191 su (DOMAIN_TAG, chainId, 4 hash, transcriptCommitment)
    ZP-->>OR: ProofResponse (proof_hex, public_inputs_hex, valid_locally=true)
    OR->>MN: POST /v1/monitor/enforce
    MN->>BC: registerCertificate(..., proof, publicInputs)
    BC->>BC: TLSNotaryZKTLSAdapter.verify() -> ECDSA.tryRecover == NOTARY_SIGNER
```

**Verifiche già eseguite (20/12/2026, su copie temporanee fuori dal repo)**:

| Prova | Esito |
| :--- | :--- |
| Sessione MPC-TLS reale `tlsn v0.1.0-beta.1` $\leftrightarrow$ server Go TLS 1.2 con certificati generati come in `setup.sh` | OK in ~0,15 s in loopback, sia in server-auth sia **con certificato client** |
| Stessa sessione con CA sbagliata nel verifier | Rifiutata |
| Compilazione con `rust:1.88` / `rust:1.95` | **Fallisce** (`mpz-fields requires rustc 1.95`) / OK |
| `svelte.config.js` con SvelteKit 3 | **Build fallita** (`config_file_unsupported`); con `csp` in `vite.config.ts` il nonce viene generato |
| Tarball GitHub di un repo con `export-ignore` (`laravel/framework` v11.0.0) | **0 file** di `tests/` su 953 presenti nell'albero Git |
| Adapter ECDSA di `c870b96` con OZ 5.2.0 / forge-std 1.9.6 / Foundry 1.0.0 | 15/15 test OK, ma è un downgrade rispetto a `lib/` (5.7.0 / 1.18.0) |

Non provati: stack Compose completo, immagine `distroless/cc` finale, UI in un browser reale.

---

### 1.2 Correzione delle Criticità Trasversali emerse dall'Audit

| # | Problema rilevato | Soluzione applicata su `main` | Principio SWE / OWASP |
| :- | :--- | :--- | :--- |
| **1** | Fallback silenzioso a `MockZKVerifier` e mancato aggiornamento su chain Besu esistente ([Deploy.s.sol](../src/contracts/script/Deploy.s.sol), [entrypoint-deploy.sh](../src/contracts/entrypoint-deploy.sh)) | `Deploy.s.sol` accetta **solo** `ZKTLS_MODE="mock"` o `"tlsnotary"` (`revert UnsupportedZKTLSMode` altrimenti, `revert ZeroNotaryAddress` se `tlsnotary` senza `ZK_NOTARY_ADDRESS`). Se il registro esiste già su Besu ma `ZKTLS_MODE` è cambiato, `entrypoint-deploy.sh` deploya il nuovo verifier e aggiorna il registro via `setZKVerifier`. Se l'admin on-chain non è `ADMIN_ADDRESS` (chain creata prima di questo piano) esce con errore e istruzioni. | *Fail-Closed Defaults* |
| **2** | `ORACLE_SIGNER_PRIVATE_KEY` possiede anche `DEFAULT_ADMIN_ROLE` (`monitor` compromesso può cambiare `zkVerifier`) | Introduzione di `ADMIN_SIGNER_PRIVATE_KEY` / `ADMIN_ADDRESS` separata in [setup.sh](../deploy/scripts/setup.sh), montata **solo** nel job one-shot `contract-deployer` e **mai** in `monitor`. Cambiando il deployer cambia anche `CERTIFICATE_REGISTRY_ADDRESS`: `setup.sh` deve **riscrivere il vecchio valore** nei `.env` già esistenti. | *Separation of Privilege* & *Least Privilege* |
| **3** | `AC-INT-CODE-02`: algoritmo `sourceDigest` non formalizzato; `oracle` non vede i sorgenti | Creazione di `pkg/crypto/sourcedigest.go` (`ComputeSourceDigest`: walk POSIX deterministico, rifiuto symlink/submodule/file speciali, SHA-256 canonico) ricalcolato indipendentemente da `verifier` e dagli analizzatori su `verifier-net` (senza rompere l'isolamento di `oracle-net`), più script CLI `scripts/compute-source-digest.sh` per la verifica autonoma del `REQUESTER`. | *Defense in Depth* & *Network Segmentation* |
| **4** | `verifier` in `distroless` non ha `git` e non può scrivere sul volume `job-snapshots` (`root:root`); il tarball GitHub **omette i file marcati `export-ignore`**, quindi da solo permetterebbe di nascondere codice all'analisi | `verifier` scarica ed estrae in Go puro il tarball HTTPS del commit (niente `git`, hook, submodule, LFS) e poi **confronta file e blob SHA-1 con l'albero Git del commit** (`GET /repos/{owner}/{repo}/git/trees/{commitSha}?recursive=1`): file mancanti, in più, diversi, symlink (`120000`), submodule (`160000`) o `truncated: true` $\to$ `ERROR` fail-closed. Container one-shot `snapshots-init` in Compose per `/work/shared-snapshots` a `65532:65532`. | *Attack Surface Reduction* & *Complete Mediation* |
| **5** | `dast-target` su rete `internal: true` non ha Flask/FastAPI né Internet per installarli | Pre-installazione nel [Dockerfile di dast-target](../src/services/analyzers/dast-target/Dockerfile) dei framework webapp Python standard con versioni pinnate (`==`). | *Air-Gapped Execution* |
| **6** | La CSP statica di Caddy (`script-src 'self'`) blocca lo script inline di bootstrap di SvelteKit in prod | CSP generata da SvelteKit con l'opzione `csp` (`mode: 'auto'`) passata al plugin `sveltekit(...)` in [vite.config.ts](../src/web/vite.config.ts). **Non creare `svelte.config.js`**: SvelteKit 3 lo rifiuta e la build fallisce. In [Caddyfile](../deploy/proxy/Caddyfile) CSP `default-src 'none'` applicata alle sole rotte `/api/*` e `/rpc`, mentre gli altri security header (`HSTS`, `X-Frame-Options`, `nosniff`, `CORP`, `COOP`) restano globali su Caddy. | *OWASP Secure Headers* |
| **7** | Senza `TLS_CERT_DIR` i microservizi interni partono in HTTP in chiaro | `mtls.ServeService` fallisce immediatamente (`fail-closed`) per i servizi interni se `TLS_CERT_DIR == ""` a meno che non sia impostato esplicitamente `ALLOW_INSECURE_DEV_HTTP=true` (solo unit test). | *Fail-Closed* & *Complete Mediation* |
| **8** | Delimiter Injection `</UNTRUSTED_CODE>` in [guardrail.go](../src/services/analyzers/llm/guardrail.go) e campo duplicato `CodeSlice` | Rimozione completa di `CodeSlice` da `LLMAnalysisRequest`; `BuildGuardedPayload` riceve `[]schema.CodeFile` e li serializza con `json.Marshal` (che in Go escapa `<` e `>` in `\u003c` e `\u003e`), rendendo impossibile l'evasione dei tag XML. | *OWASP LLM01 (Prompt Injection)* |
| **9** | Single Point of Failure RPC su `besu-node-1` | Abilitazione HTTP JSON-RPC (`ETH,NET,WEB3`) anche su `besu-node-2:8545` e failover `BESU_RPC_FALLBACK_URL` implementato in `rpc-proxy`. In `monitor`, che su `main` non invia ancora transazioni, la variabile viene letta e validata; il reinvio (stessa tx firmata, stesso nonce) è un requisito della Track che implementa l'invio. | *Fault Tolerance & Redundancy* |
| **10** | Dipendenze non pinnate (`MC-CLU-SBOM-01` violata dal repo stesso) | Commit di `src/web/package-lock.json` e `src/services/Cargo.lock`; versioni esatte **uguali in Dockerfile, CI, hook e README**: Foundry `v1.11.0`, `openzeppelin-contracts` `v5.7.0`, `forge-std` `v1.18.0` (quelle già in uso, nessun downgrade), più `semgrep`, `bandit`, ZAP e pacchetti Python di `dast-target`. | *Supply Chain Integrity (`MC-CLU-SBOM-01`)* |
| **11** | Ridondanze e file residui (`X-Internal-Token`, `ZK_PROVER_AUTH_KEY`, `deploy/tlsnotary/`, `.key` locali sparsi) | Rimozione di `X-Internal-Token` / `ZK_PROVER_AUTH_KEY` (sostituiti da mTLS `CN=oracle`/`CN=zk-prover`), rimozione `deploy/tlsnotary/`, pulizia automatica in `setup.sh` di vecchi `.key`/`.crt`/`.pub` orfani fuori dalle sottocartelle per-servizio. | *Clean Architecture* |
| **12** | `gemini-2.5-flash` (default attuale) è deprecato: dal 01/12/2026 Google lo [reindirizza a `gemini-3.5-flash-lite`](https://ai.google.dev/gemini-api/docs/deprecations), quindi `engineVersion` dell'attestazione LLM dichiarerebbe un modello diverso da quello usato | `GEMINI_MODEL=gemini-3.5-flash-lite` come default in Compose e `.env.example` (stesso modello che risponde già oggi). `engineVersion` deve derivare dal modello riportato nella risposta API, non dalla sola configurazione (requisito per la Track LLM). | *Integrità dell'attestazione* |
| **13** | `src/services/target/` (build Rust) finirebbe in Git e nel contesto di `go.Dockerfile`, che fa `COPY . .` | `src/services/target/` in `.gitignore` e nuovo `src/services/.dockerignore`. | *Clean Architecture* |

> **Decisioni architetturali confermate (NON modificate)**:
> - **WebAuthn (`AAL1` + `AAL2`) confermato**: copre `AC-EXT-LOGIN-01 (C1)`, `AC-INT-LOGIN-01 (TPM/Secure Enclave)` e `LOGIN-01` di Jacobson (*dati biometrici*) ed è già integrato negli schemi DB e OpenAPI.
> - **3 attestazioni firmate Ed25519 (`SAST`, `DAST`, `LLM`) + `sbomHash` on-chain confermate**: non si introduce una quarta firma Ed25519 su `sbom-gen` né un verdetto `N/A` su DAST (il perimetro certificabile v1 resta esplicitamente limitato alle **applicazioni web Python**, preservando l'invariante formale PRISM `verdict == PASS` su tutti i motori).

---

### 1.3 Contratti Condivisi tra i Work Package (congelati prima di iniziare)

I 4 WP lavorano in parallelo e non vedono il lavoro degli altri: questi valori sono **vincolanti** e nessun worker può cambiarli da solo. Chi trova un'incongruenza si ferma e la segnala al coordinator.

| Contratto | Valore |
| :--- | :--- |
| `DOMAIN_TAG` | `keccak256("eth-adam:tlsnotary:v1")` |
| `commitHash` (`bytes32`) | commit SHA a 40 hex con zero-padding a sinistra (`0x` + 24 zeri + sha), come `CommitSHAToBytes32Hex` |
| `certHash`, `sbomHash`, `sourceDigest` | 32 byte grezzi dei SHA-256 esadecimali |
| `transcriptCommitment` | `keccak256(keccak256(sent) \|\| keccak256(recv))`, dove `sent` e `recv` sono i byte in chiaro **completi** del transcript, tutti rivelati. Lo calcola il notary, non il prover |
| Digest firmato | `keccak256(abi.encode(DOMAIN_TAG, chainId, certHash, sbomHash, commitHash, sourceDigest, transcriptCommitment))`, poi prefisso EIP-191 a 32 byte |
| Firma | 65 byte `r \|\| s \|\| v`, `v` in {27, 28}, `s` basso (richiesto da OpenZeppelin `ECDSA`) |
| `proof_hex` / `public_inputs_hex` | `abi.encode(bytes32 transcriptCommitment, bytes signature)` / `abi.encode(bytes32 transcriptCommitment)` |
| Payload Ed25519 di un'attestazione | identico a `canonicalAttestationPayload` in [attestation.go](../src/services/pkg/crypto/attestation.go): 9 campi separati da `\n` (`jobId`, `kind`, `engineVersion`, `rulesetHash`, `commitSha`, `sourceDigest`, `verdict`, `reportHashSha256`, `issuedAt`). In Rust `issuedAt` si usa **come stringa JSON originale**, senza riformattarla, e deve terminare con `Z` |
| JSON del bundle | `VerificationBundleResponse` in `openapi-internal.yaml`, con `signature` in base64 standard (default Go per `[]byte`) |
| Sessione prover $\leftrightarrow$ notary | `GET /session` con `Upgrade: tlsn` su mTLS 1.3; a sessione chiusa il notary scrive sulla stessa connessione un messaggio JSON `{"transcript_commitment":"0x..","signature":"0x.."}` preceduto dalla lunghezza (`u32` big-endian, max 4 KiB) |
| Limiti | `MAX_SENT_DATA = 4096`, `MAX_RECV_DATA = 32768` |
| Variabili nuove | `ADMIN_SIGNER_PRIVATE_KEY`, `ADMIN_ADDRESS`, `ZK_NOTARY_PRIVATE_KEY`, `ORACLE_BUNDLE_URL`, `ORACLE_BUNDLE_TLS12_ADDR`, `CHAIN_ID`, `BESU_RPC_FALLBACK_URL`, `ALLOW_INSECURE_DEV_HTTP` |
| Versioni | Rust `1.95`, Foundry `v1.11.0`, OpenZeppelin `v5.7.0`, forge-std `v1.18.0` |

**Fixture comune**: prima di lanciare i worker il coordinator crea `src/services/testdata/zktls/` con `bundle.json` (3 attestazioni firmate dal codice Go esistente con chiavi usa e getta), le 3 sole chiavi **pubbliche**, e `expected.json` con payload canonici, hash e digest attesi. WP1 e WP2 la usano nei test per dimostrare che Go, Rust e Solidity producono gli stessi byte. Nessuna chiave privata va committata.

---

## 2. Topologia di Esecuzione in Claude Code (Coordinator **Claude Opus 5.5** + 4 subagent)

Il lavoro è partizionato in **4 Work Package completamente disgiunti per file**, eseguiti da 4 subagent lanciati in parallelo con il tool `Agent`.

| Ruolo | Modello | Motivo |
| :--- | :--- | :--- |
| Coordinator (sessione principale) | `claude-opus-5-5` | Fixture, revisione dei diff, integrazione, quality gate |
| `wp1-rust-zk` | `opus` | Parte più difficile: MPC-TLS, crittografia, interoperabilità |
| `wp2-contracts`, `wp3-go-web-sec`, `wp4-infra-docs` | `sonnet` | Specifiche dettagliate, modifiche circoscritte |

**Regole di convivenza**:
- I subagent lavorano sullo **stesso albero di lavoro** (niente `isolation: "worktree"`): `src/contracts/lib/` e `node_modules/` sono ignorati da Git e in un worktree mancherebbero.
- I subagent **non eseguono comandi Git che modificano lo stato** (`add`, `commit`, `checkout`, `stash`, `reset`): i commit li fa solo il coordinator, uno per WP.
- Ogni subagent parte senza contesto: il suo prompt deve dirgli di leggere questo file, la sua sezione e la 1.3.

```mermaid
flowchart TD
    COORD["Coordinator (Claude Opus 5.5)\n1. Verifica branch main\n2. Crea la fixture condivisa (1.3)\n3. Lancia 4 subagent in parallelo\n4. Rivede i diff ed esegue il Quality Gate"]

    WP1["WP1: wp1-rust-zk (opus)\n- Workspace Cargo Rust 1.95 (tlsn v0.1.0-beta.1 via tag Git)\n- zk-common, zk-prover, zk-notary (mTLS 1.3)\n- Verifica 3 firme Ed25519 nel notary\n- zk.Dockerfile + .dockerignore + delete deploy/tlsnotary"]
    WP2["WP2: wp2-contracts (sonnet)\n- TLSNotaryZKTLSAdapter.sol (ECDSA EIP-191 semplice)\n- Deploy.s.sol fail-closed + ADMIN_ADDRESS separato\n- entrypoint-deploy.sh hot-update setZKVerifier\n- Pinning Foundry v1.11.0 + OpenZeppelin v5.7.0"]
    WP3["WP3: wp3-go-web-sec (sonnet)\n- mtls.go fail-closed + mTLS 1.2 :8444 per oracle\n- sourcedigest.go + gittree.go + script Requester\n- guardrail.go JSON escape + rimozione CodeSlice\n- pinning analizzatori + CSP in vite.config.ts + package-lock.json"]
    WP4["WP4: wp4-infra-docs (sonnet)\n- setup.sh (ADMIN + notary key, migrazione .env)\n- docker-compose*.yml, Caddyfile, .gitignore\n- CI (job rust-zk-services) e Git hooks\n- README.md + docs/development/* + openapi-internal.yaml"]

    QG["Quality Gate Finale (Coordinator)\n- Rust / Go / Solidity / Web / Infra\n- Smoke test dello stack Compose\n- Test MPC-TLS reale con server TLS 1.2"]

    COORD --> WP1
    COORD --> WP2
    COORD --> WP3
    COORD --> WP4
    WP1 --> QG
    WP2 --> QG
    WP3 --> QG
    WP4 --> QG
```

---

## 3. Specifica Operativa dei 4 Work Package (Zero Sovrapposizioni di File)

### WP1 — `wp1-rust-zk` (Workspace Rust `zk-prover` & `zk-notary` con `tlsn 0.1.0-beta.1`)

**Confine esclusivo dei file**:
- `DELETE`: `src/services/zk-prover/*.go`, `deploy/tlsnotary/**`
- `CREATE`:
  - `src/services/Cargo.toml` e `src/services/Cargo.lock` (workspace Rust `edition = "2024"`, `resolver = "2"`, membri `["zk-common", "zk-prover", "zk-notary"]`)
  - `src/services/zk-common/{Cargo.toml,src/lib.rs}` (config mTLS TLS 1.3 `rustls` con verifica obbligatoria del `CommonName` del certificato client contro `ca.crt`, tipi condivisi JSON `ProofRequest`, `ProofResponse`, `VerificationBundle`, hashing Keccak-256 / firma EIP-191 `k256`)
  - `src/services/zk-prover/{Cargo.toml,src/main.rs,src/prover.rs}`
  - `src/services/zk-notary/{Cargo.toml,src/main.rs,src/verifier.rs}`
  - `src/services/zk.Dockerfile` (multi-stage `rust:1.95-bookworm` con BuildKit cache cargo $\to$ `gcr.io/distroless/cc-debian12:nonroot`, `ARG SERVICE` = `zk-prover` | `zk-notary`)
  - `src/services/rust-toolchain.toml` (`channel = "1.95.0"`, componenti `clippy` e `rustfmt`)
  - `src/services/.dockerignore` (esclude `target/`)

**Dettagli implementativi**:
1. **Dipendenze Cargo pinnate (`Cargo.lock` committato)**: `tlsn = { git = "https://github.com/tlsnotary/tlsn", tag = "v0.1.0-beta.1" }` (il crate **non è pubblicato su crates.io**), `axum` / `hyper` + `tokio-rustls` (`TLS 1.3` server & client mTLS), `x509-parser` (estrazione e verifica fail-closed del `CN` dal certificato client: `zk-prover` accetta **solo** `CN=oracle` su `/prove`; `zk-notary` accetta **solo** `CN=zk-prover`; `/healthz` resta accessibile per healthcheck), `k256` + `sha3` (Keccak-256 + ECDSA recoverable EIP-191), `ed25519-dalek`, `serde`, `serde_json`. **Nessun header `X-Internal-Token`**.
2. **`zk-prover` (`:8443`)**:
   - `GET /healthz` $\to$ `{"status":"ok","service":"zk-prover","mode":"mock|tlsnotary"}`.
   - `POST /prove` (body limit `32 KiB`, validazione strict regex di `commit_sha` 40-hex, `source_digest`/`cert_hash`/`sbom_hash` 64-hex, anti-traversal su `owner`/`repo` e controllo ASCII su `job_id`):
     - `ZKTLS_MODE=mock`: restituisce `200 OK` con `ProofResponse` deterministico (`proof_hex = "0x" + sha256(binding)`, `public_inputs_hex = "0x" + sha256(binding)`, `data_hash_hex = "0x" + sha256(binding)`, `valid_locally = true`) compatibile con `MockZKVerifier.sol`.
     - `ZKTLS_MODE=tlsnotary`: valida configurazione (`ZK_NOTARY_URL`, `ZK_NOTARY_ADDRESS != 0x0`, `ORACLE_BUNDLE_URL`, `CHAIN_ID`, altrimenti `503 SERVICE_UNAVAILABLE`); implementa la pipeline MPC-TLS reale con `tlsn::Session`, presentando a `oracle:8444` il certificato client `CN=zk-prover` (`TlsClientConfig::builder().client_auth(...)`) e inviando `Connection: close`; rivela `server_identity` e tutto il transcript e produce `proof_hex = abi.encode(bytes32 transcriptCommitment, bytes signature65)` e `public_inputs_hex = abi.encode(bytes32 transcriptCommitment)` (32 byte).
3. **`zk-notary` (`:8443`)**:
   - All'avvio carica `ZK_NOTARY_PRIVATE_KEY`, deriva l'indirizzo Ethereum secp256k1 e verifica *fail-closed* che coincida con `ZK_NOTARY_ADDRESS` (se impostato e non zero). Carica da `KEYS_DIR` le 3 chiavi pubbliche `sast.pub`, `dast.pub`, `llm.pub` (PEM): se ne manca una, **non si avvia**.
   - `GET /healthz` $\to$ `{"status":"ok","service":"zk-notary","mode":"tlsnotary","notary_address":"0x..."}`.
   - Endpoint sessione MPC-TLS `GET /session` (`CN=zk-prover`, protocollo in 1.3) basato su `tlsn::Session` + `VerifierConfig` con `RootCertStore` caricato da `ca.crt`, limiti anti-DoS `MAX_SENT_DATA = 4096`, `MAX_RECV_DATA = 32768`, verifica `ServerName::Dns("oracle")`, parsing del body JSON HTTP ricevuto da `oracle:8444` e firma EIP-191 su `keccak256(abi.encode(DOMAIN_TAG, chain_id, cert_hash, sbom_hash, commit_hash, source_digest, transcript_commitment))` **solo se** passano tutti i controlli seguenti, altrimenti nessuna firma:
     - `server_identity` rivelata e uguale a `oracle`; transcript rivelato per intero, senza byte oscurati;
     - richiesta esattamente `GET /v1/oracle/jobs/{jobId}/verification-bundle`, risposta `200` con `Content-Length` coerente (`Transfer-Encoding` rifiutato), JSON senza campi sconosciuti, `jobId` uguale a quello del path;
     - `sbomVerdict`, `overallVerdict` e le 3 attestazioni `PASS`, con esattamente un `SAST`, un `DAST` e un `LLM`;
     - **le 3 firme Ed25519 valide** con la chiave pubblica del rispettivo analizzatore (payload in 1.3);
     - `jobId`, `commitSha` e `sourceDigest` di ogni attestazione uguali a quelli del bundle.
   - I 4 hash firmati si leggono **dal transcript verificato**, mai da valori dichiarati dal prover.
4. **Test**: unit test Rust su validazione input, firma EIP-191 / ABI encoding e payload Ed25519 confrontati al byte con la fixture di 1.3, e test end-to-end di una sessione reale `tlsn v0.1.0-beta.1` `prover <-> verifier` (`tokio::io::duplex`) contro un server TLS 1.2 locale **con autenticazione client** firmato da una test CA. Casi negativi obbligatori: CA sbagliata, firma Ed25519 alterata, un verdetto `FAIL`, attestazione mancante o duplicata, `sourceDigest` diverso, risposta chunked. Usare `cargo test --release`: in debug la parte MPC è molto più lenta.

---

### WP2 — `wp2-contracts` (Contratti Fail-Closed, `ADMIN_ADDRESS` Separato & Pinning Foundry)

**Confine esclusivo dei file**:
- `MODIFY`:
  - [src/contracts/src/verifiers/TLSNotaryZKTLSAdapter.sol](../src/contracts/src/verifiers/TLSNotaryZKTLSAdapter.sol)
  - [src/contracts/test/TLSNotaryZKTLSAdapter.t.sol](../src/contracts/test/TLSNotaryZKTLSAdapter.t.sol)
  - [src/contracts/script/Deploy.s.sol](../src/contracts/script/Deploy.s.sol)
  - [src/contracts/entrypoint-deploy.sh](../src/contracts/entrypoint-deploy.sh)
  - [src/contracts/Dockerfile](../src/contracts/Dockerfile)
  - [src/contracts/foundry.toml](../src/contracts/foundry.toml)
  - [src/contracts/README.md](../src/contracts/README.md) (deployer = `ADMIN_SIGNER_PRIVATE_KEY`, niente fallback a mock, versioni pinnate)
- `CREATE`: `src/contracts/test/Deploy.t.sol`

**Dettagli implementativi**:
1. **`TLSNotaryZKTLSAdapter.sol` (KISS ECDSA EIP-191, ~60 righe)**:
   - Parti dalla versione del commit `c870b96` (`git show c870b96:src/contracts/src/verifiers/TLSNotaryZKTLSAdapter.sol`). Ripristina la verifica pulita: `proof = abi.encode(bytes32 transcriptCommitment, bytes signature)` (65 byte), `verifierInputs = abi.encode(bytes32 expectedTranscriptCommitment)` (32 byte), `digest = keccak256(abi.encode(DOMAIN_TAG, block.chainid, certHash, sbomHash, commitHash, sourceDigest, transcriptCommitment))`, `ethSignedHash = keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", digest))`, `ECDSA.tryRecover(ethSignedHash, signature) == NOTARY_SIGNER`.
   - Espone anche una funzione/costante identificativa `NOTARY_SIGNER()` (già `public immutable`) usata da `entrypoint-deploy.sh` per verificare la coerenza del verifier attivo su chain persistenti.
   - NatSpec completa, zero warning `solhint` e conformità **EthTrust SL v2**.
2. **`Deploy.s.sol` (Fail-Closed + Separation of Privilege)**:
   - Usa `ADMIN_SIGNER_PRIVATE_KEY` come chiave di broadcast del deploy (`admin = vm.addr(adminKey)` riceve `DEFAULT_ADMIN_ROLE` e `PAUSER_ROLE` su `CertificateRegistry` a `nonce=1`, mentre `ORACLE_ADDRESS` riceve solo `ORACLE_ROLE` e `REVOKER_ADDRESS` riceve solo `REVOKER_ROLE`, rifiutando con custom error `AdminCannotBeOracle()` se `admin == oracle` in produzione/config standard o garantendo chiavi distinte).
   - **Validazione Fail-Closed di `ZKTLS_MODE`**:
     - Se `ZKTLS_MODE == "mock"` $\to$ deploya `MockZKVerifier` a `nonce=0`.
     - Se `ZKTLS_MODE == "tlsnotary"` $\to$ se `ZK_NOTARY_ADDRESS == address(0)` fa **`revert ZeroNotaryAddress()`**; altrimenti deploya `TLSNotaryZKTLSAdapter(notaryAddress)` a `nonce=0`.
     - Per qualsiasi altro valore di `ZKTLS_MODE` $\to$ fa **`revert UnsupportedZKTLSMode(zktlsMode)`** (mai più fallback silenzioso a `MockZKVerifier`!).
   - Aggiungere uno script/metodo helper in `Deploy.s.sol` (es. `UpgradeVerifierScript` o funzione `syncVerifier(address registryAddr)`) invocabile da `entrypoint-deploy.sh` quando `CertificateRegistry` esiste già su Besu ma il verifier attivo non corrisponde a `ZKTLS_MODE` / `ZK_NOTARY_ADDRESS` corrente!
3. **`entrypoint-deploy.sh`**:
   - Valida `ADMIN_SIGNER_PRIVATE_KEY` e `ZKTLS_MODE` (`mock` | `tlsnotary`, `exit 1` altrimenti; se `tlsnotary` verifica `ZK_NOTARY_ADDRESS != 0x0`).
   - Calcola `COMPUTED_ADDR` da `ADMIN_ADDR` a `--nonce 1`.
   - Se `CERTIFICATE_REGISTRY_ADDRESS` è impostato, non ha bytecode e **differisce da `COMPUTED_ADDR`**, esce con errore (`.env` obsoleto: rilanciare `setup.sh`) invece di deployare altrove: UI e `monitor` leggono quel valore dall'ambiente.
   - Se il registro esiste ma `hasRole(DEFAULT_ADMIN_ROLE, ADMIN_ADDR)` è falso (chain creata con il vecchio deployer), esce con errore spiegando che la chain di sviluppo va ricreata (`docker compose down -v`). Non cancella nulla da solo.
   - Se `CertificateRegistry` è già deployato a `TARGET_ADDR`, legge `zkVerifier()` con `cast call` e controlla se corrisponde alla modalità richiesta (`NOTARY_SIGNER()` == `ZK_NOTARY_ADDRESS` in `tlsnotary`, oppure assenza di `NOTARY_SIGNER()` in `mock`); se non coincide, deploya il nuovo verifier e invoca `setZKVerifier(newVerifier)` con `ADMIN_SIGNER_PRIVATE_KEY`!
4. **Test di interoperabilità**: un test verifica che digest e ABI encoding coincidano con `expected.json` della fixture di 1.3. I valori vanno **copiati come costanti nel test**, citando il file di origine: CI e hook montano solo `src/contracts`, quindi `forge` non può leggere `src/services/testdata/`.
5. **Pinning dipendenze in `src/contracts/Dockerfile`**:
   - Sostituire `ghcr.io/foundry-rs/foundry:latest` con `ghcr.io/foundry-rs/foundry:v1.11.0` e pinnare `forge install --no-git foundry-rs/forge-std@v1.18.0 OpenZeppelin/openzeppelin-contracts@v5.7.0`, cioè le versioni già presenti in `lib/`. Non importare `MessageHashUtils`: in OZ 5.7 richiede `solc ^0.8.31`, mentre il progetto usa `0.8.28` (il prefisso EIP-191 si calcola a mano come in `c870b96`).

---

### WP3 — `wp3-go-web-sec` (Hardening Servizi Go, `sourceDigest`, Escape LLM, `dast-target`, CSP SvelteKit & Lockfile)

**Confine esclusivo dei file**:
- `CREATE`:
  - `src/services/pkg/crypto/sourcedigest.go` e `src/services/pkg/crypto/sourcedigest_test.go`
  - `src/services/pkg/crypto/gittree.go` e `src/services/pkg/crypto/gittree_test.go`
  - `src/services/pkg/mtls/mtls_test.go`
  - `scripts/compute-source-digest.sh` (eseguibile `+x`, calcola lo stesso identico `sourceDigestSHA256` lato Requester su una cartella o commit/tarball locale)
  - `src/services/analyzers/dast-target/requirements.txt`
  - `src/web/package-lock.json`
- `MODIFY`:
  - [src/services/pkg/mtls/mtls.go](../src/services/pkg/mtls/mtls.go)
  - [src/services/pkg/schema/types.go](../src/services/pkg/schema/types.go)
  - [src/services/oracle/main.go](../src/services/oracle/main.go)
  - [src/services/verifier/main.go](../src/services/verifier/main.go)
  - [src/services/rpc-proxy/main.go](../src/services/rpc-proxy/main.go) e [src/services/rpc-proxy/main_test.go](../src/services/rpc-proxy/main_test.go)
  - `src/services/{auth,monitor,sbom-gen}/main.go` e `src/services/analyzers/{sast,dast,llm}/main.go`
  - [src/services/analyzers/llm/guardrail.go](../src/services/analyzers/llm/guardrail.go) e [src/services/analyzers/llm/guardrail_test.go](../src/services/analyzers/llm/guardrail_test.go)
  - [src/services/analyzers/dast-target/Dockerfile](../src/services/analyzers/dast-target/Dockerfile), [src/services/analyzers/sast/Dockerfile](../src/services/analyzers/sast/Dockerfile), [src/services/analyzers/dast/Dockerfile](../src/services/analyzers/dast/Dockerfile), [src/services/sbom-gen/Dockerfile](../src/services/sbom-gen/Dockerfile)
  - [src/web/vite.config.ts](../src/web/vite.config.ts), [src/web/package.json](../src/web/package.json) e [src/web/Dockerfile](../src/web/Dockerfile)

**Dettagli implementativi**:
1. **`mtls.go` Fail-Closed + Helper mTLS 1.2 per il solo bundle di `oracle`**:
   - Aggiungere `RequireMTLSOrDevOverride() (bool, error)`: se `TLS_CERT_DIR != ""` ritorna `(true, nil)`; se `TLS_CERT_DIR == ""` ritorna `(false, nil)` **solo se** `os.Getenv("ALLOW_INSECURE_DEV_HTTP") == "true"`, altrimenti ritorna errore bloccante! Aggiornare tutti i `main.go` dei servizi mTLS interni (`auth`, `verifier`, `sbom-gen`, `sast`, `dast`, `llm`, `oracle`, `monitor`) per usare `RequireMTLSOrDevOverride()` (`log.Fatal` se errore).
   - Aggiungere in `mtls.go` `LoadTLS12BundleServerConfig(certDir, serviceName string) (*tls.Config, error)` (`MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12`, `CipherSuites: []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256}`, `ClientCAs: ca.crt`, `ClientAuth: tls.RequireAndVerifyClientCert`).
   - In `oracle/main.go`: avviare in parallelo a `:8443` (mTLS TLS 1.3 completo) un secondo `http.Server` su `ORACLE_BUNDLE_TLS12_ADDR` (default `:8444`) con un `ServeMux` dedicato che espone **esclusivamente** `GET /v1/oracle/jobs/{jobId}/verification-bundle`, protetta da `RequireClientCN(["zk-prover"])`, e **rimuovere la stessa rotta da `:8443`**. La risposta va serializzata in un buffer e inviata con `Content-Length` esplicito. Se uno dei due listener fallisce, il processo termina.
2. **`ComputeSourceDigest` (`AC-INT-CODE-02`) & Nota Tarball in `verifier`**:
   - `ComputeSourceDigest(root string) (string, error)` in `pkg/crypto/sourcedigest.go`: visita ricorsivamente `root` ignorando `.git` (se presente), **rifiuta con errore fail-closed qualsiasi symlink, submodule/gitlink o file non regolare** (`AC-INT-CODE-02`), ordina i path relativi normalizzati POSIX (`filepath.ToSlash`) in ordine lessicografico byte-wise, e calcola `SHA-256` sullo stream canonico `relPath + "\x00" + decimalSize + "\x00" + fileBytes + "\n"`.
   - Creare `scripts/compute-source-digest.sh` (usa `python3` stdlib già presente sui client Linux/macOS) e un test in `sourcedigest_test.go` che verifica l'identità bit-a-bit tra l'output Go e lo script CLI!
   - `VerifyGitTree(root string, entries []GitTreeEntry) error` in `pkg/crypto/gittree.go`: confronta la cartella estratta con le voci dell'albero Git. L'insieme dei path deve essere identico, i soli modi ammessi per i file sono `100644` e `100755`, e per ogni file lo SHA-1 di `"blob " + size + "\x00" + contenuto` deve coincidere con quello dichiarato. Qui SHA-1 è l'identificatore di Git, non una scelta nostra: motivarlo nel `#nosec` per `gosec`. Test con file mancante (`export-ignore`), alterato (`export-subst`), in più, symlink e submodule.
   - Aggiornare i commenti/costanti in `verifier/main.go` specificando il download tramite tarball HTTPS GitHub API in Go puro (`archive/tar` + `compress/gzip` con limiti anti-zip-bomb e anti-path-traversal) su `/work/shared-snapshots/<jobId>` senza dipendere dal binario `git`, seguito da `VerifyGitTree` con l'albero ottenuto da `GET /repos/{owner}/{repo}/git/trees/{commitSha}?recursive=1` (stesse credenziali per i repo privati; `truncated: true` $\to$ `ERROR`). Nessun analizzatore parte prima di questo controllo. I repo che usano conversioni di fine riga in `.gitattributes` possono essere rifiutati: è un limite noto da documentare.
   - Nello script per il `REQUESTER` indicare di clonare con `git -c core.autocrlf=false clone`, altrimenti il digest può cambiare.
3. **Fix Delimiter Injection in `guardrail.go` + Rimozione `CodeSlice`**:
   - Rimuovere `CodeSlice` da `schema.LLMAnalysisRequest` in `types.go`.
   - Aggiornare `BuildGuardedPayload(codeFiles []schema.CodeFile, sastFindings []schema.SASTFinding) string`: serializzare `codeFiles` tramite `json.Marshal(codeFiles)` (in Go `encoding/json` escapa di default `<`, `>`, `&` in `\u003c`, `\u003e`, `\u0026`!) dentro `<UNTRUSTED_CODE_JSON>...</UNTRUSTED_CODE_JSON>` e `sastFindings` dentro `<UNTRUSTED_SAST_EVIDENCE_JSON>...</UNTRUSTED_SAST_EVIDENCE_JSON>`. Aggiungere in `guardrail_test.go` un test esplicito di regressione con codice malevolo contenente `</UNTRUSTED_CODE>` e `</UNTRUSTED_CODE_JSON>` verificando che nessuna sequenza `</` non escapata compaia mai all'interno dei blocchi!
4. **Failover RPC in `rpc-proxy`**:
   - Aggiornare `rpc-proxy/main.go` (+ test) per leggere `BESU_RPC_FALLBACK_URL` (es. `http://besu-node-2:8545`) e ritentare automaticamente sul nodo secondario in caso di errore di rete/timeout sul primario `besu-node-1:8545` (non in caso di errore JSON-RPC valido).
   - In `monitor/main.go` leggere e validare la stessa variabile, con un TODO per la Track che invia le transazioni: il reinvio deve usare la stessa tx già firmata.
5. **Pinning Dipendenze & `dast-target` + `package-lock.json` + CSP SvelteKit**:
   - In `analyzers/dast-target/requirements.txt` + `Dockerfile`: installare con versioni esatte `==` (verificate senza CVE note) `flask`, `fastapi`, `uvicorn`, `gunicorn`, `werkzeug`, `jinja2`, `requests`, `httpx`, `pydantic`.
   - Fissare versioni esatte (`==` / tag) in `analyzers/sast/Dockerfile` (`semgrep==...`, `bandit==...`) e `analyzers/dast/Dockerfile` (tag ZAP esatto al posto di `stable`); in `sbom-gen/Dockerfile` Syft e Trivy sono già pinnati, va solo verificato che i tag esistano.
   - In `src/web/vite.config.ts`: aggiungere a `sveltekit({ ... })`, accanto a `preprocess` e `adapter`, l'opzione `csp: { mode: 'auto', directives: { 'default-src': ['self'], 'script-src': ['self'], 'style-src': ['self', 'unsafe-inline'], 'connect-src': ['self'], 'img-src': ['self', 'data:'], 'object-src': ['none'], 'frame-ancestors': ['none'], 'base-uri': ['none'], 'form-action': ['self'] } }`. **Non creare `svelte.config.js`** (SvelteKit 3 fa fallire la build). Verificare sul server di produzione che l'header contenga un nonce uguale a quello dello `<script>` inline. Fissare le versioni in `package.json`, generare `src/web/package-lock.json` (via container `node:22-alpine`) e usare `npm ci` in `src/web/Dockerfile`.

---

### WP4 — `wp4-infra-docs` (Setup, Compose, Caddy, CI Rust, Rimozione `X-Internal-Token` & Documentazione)

**Confine esclusivo dei file**:
- `MODIFY`:
  - [deploy/scripts/setup.sh](../deploy/scripts/setup.sh)
  - [deploy/.env.example](../deploy/.env.example)
  - [deploy/docker-compose.yml](../deploy/docker-compose.yml) e [deploy/docker-compose.dev.yml](../deploy/docker-compose.dev.yml)
  - [deploy/proxy/Caddyfile](../deploy/proxy/Caddyfile) e [deploy/proxy/Caddyfile.dev](../deploy/proxy/Caddyfile.dev)
  - [.github/workflows/ci.yml](../.github/workflows/ci.yml), [.githooks/pre-commit](../.githooks/pre-commit), [.githooks/pre-push](../.githooks/pre-push)
  - [.gitignore](../.gitignore) (aggiungere `src/services/target/`)
  - [README.md](../README.md)
  - `docs/development/{architecture.md,api-contracts.md,openapi-internal.yaml,work-division.md}`

**Dettagli implementativi**:
1. **`deploy/scripts/setup.sh` & `deploy/.env.example`**:
   - Derivare da `DEV_SEED` anche la coppia deterministica `admin = derive_keypair("admin-signer")` (`ADMIN_SIGNER_PRIVATE_KEY`, `ADMIN_ADDRESS`), distinta da `oracle`, `revoker` e `zk_notary`, e calcolare `CERTIFICATE_REGISTRY_ADDRESS = compute_create_address(admin["addr_bytes_hex"], 1)`.
   - **Migrazione dei `.env` esistenti**: oggi `ensure_kv` non tocca i valori già compilati, quindi resterebbe il vecchio indirizzo derivato da `oracle`. Se `CERTIFICATE_REGISTRY_ADDRESS` è vuoto, zero o uguale a `compute_create_address(oracle["addr_bytes_hex"], 1)`, va riscritto con quello nuovo; se è un altro valore, lasciarlo e stampare un avviso. Stessa logica per `GEMINI_MODEL=gemini-2.5-flash`. Gli altri segreti non si toccano.
   - Scrivere in `.env` anche `ZK_NOTARY_PRIVATE_KEY` (da `zk_notary`, coerente con `ZK_NOTARY_ADDRESS`) e aggiungere i placeholder `CHANGE_ME_*` in `.env.example`, con `GEMINI_MODEL=gemini-3.5-flash-lite`. Nessuna chiave privata va stampata a video.
   - Rimuovere la generazione di `ZK_PROVER_AUTH_KEY` e della chiave PEM `deploy/keys/zk-notary/notary.key` (`zk-notary` in Rust legge direttamente `ZK_NOTARY_PRIVATE_KEY` esadecimale dall'ambiente).
   - Pulire automaticamente eventuali vecchi file `.key`, `.crt`, `.pub`, `.srl` rimasti direttamente in `deploy/certs/*.*` e `deploy/keys/*.*` (fuori dalle sottocartelle isolate per-servizio) e `deploy/keys/zk-notary/`.
2. **`deploy/docker-compose.yml` & `deploy/docker-compose.dev.yml`**:
   - Aggiungere `snapshots-init` (`image: alpine:3.21`, one-shot `restart: "no"`, `command: ["chown", "65532:65532", "/work/shared-snapshots"]` con `cap_drop: [ALL]`, `cap_add: [CHOWN]`, volume `job-snapshots:/work/shared-snapshots`), mettendo `verifier` in `depends_on: snapshots-init: { condition: service_completed_successfully }`.
   - Aggiornare `zk-notary` e `zk-prover` per buildare da `context: ../src/services`, `dockerfile: zk.Dockerfile` (`args: { SERVICE: zk-notary }` e `{ SERVICE: zk-prover }`), rimuovendo `ZK_PROVER_AUTH_KEY` / `REQUIRE_INTERNAL_AUTH` da `zk-notary`, `zk-prover` e `oracle`, e aggiungendo `CHAIN_ID=13370` e `ORACLE_BUNDLE_URL=https://oracle:8444` su `zk-prover`/`zk-notary` e `ORACLE_BUNDLE_TLS12_ADDR=:8444` su `oracle` (più watch `action: rebuild` in `docker-compose.dev.yml`).
   - In `zk-notary`: passare `ZK_NOTARY_PRIVATE_KEY` (**solo** a questo servizio), `ZK_NOTARY_ADDRESS`, `KEYS_DIR=/etc/eth-adam/keys` e montare `./keys/pub:/etc/eth-adam/keys:ro` per verificare le firme Ed25519. In `llm-analyzer`: default `GEMINI_MODEL` a `gemini-3.5-flash-lite`.
   - In `contract-deployer`: passare `ADMIN_SIGNER_PRIVATE_KEY`, `ORACLE_ADDRESS` (o derivato) e `REVOKER_SIGNER_PRIVATE_KEY`; in `monitor`: **non** passare mai `ADMIN_SIGNER_PRIVATE_KEY`, aggiungere `BESU_RPC_FALLBACK_URL=http://besu-node-2:8545`.
   - In `besu-node-2`: abilitare `--rpc-http-enabled`, `--rpc-http-host=0.0.0.0`, `--rpc-http-port=8545`, `--rpc-http-cors-origins=none`, `--rpc-http-api=ETH,NET,WEB3`, `--host-allowlist=*`; aggiungere `BESU_RPC_FALLBACK_URL=http://besu-node-2:8545` a `rpc-proxy`.
   - Pinnare `POSTGRES_IMAGE` e `BESU_IMAGE` / `caddy` a versioni esatte.
3. **`deploy/proxy/Caddyfile`**:
   - Rimuovere l'header `Content-Security-Policy` globale dal blocco root (ora emesso dinamicamente da SvelteKit con hash/nonce per l'HTML) e applicare `header Content-Security-Policy "default-src 'none'; frame-ancestors 'none'"` dentro `handle /api/*` e `handle /rpc`, lasciando tutti gli altri security header (`HSTS`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `COOP`, `CORP`, `Permissions-Policy`) globali su `:443`.
4. **CI/CD & Git Hooks (`.github/workflows/ci.yml`, `.githooks/pre-commit`, `.githooks/pre-push`)**:
   - Aggiungere il job bloccante `rust-zk-services` in `ci.yml` (`dtolnay/rust-toolchain@stable` con toolchain `1.95.0`, `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --release --workspace`) + lint `hadolint` su `src/services/zk.Dockerfile`; usare `npm ci` nel job `web-frontend`.
   - Aggiornare `.githooks/pre-commit` (check `cargo fmt --check` + `cargo clippy` in container `rust:1.95-bookworm` quando cambiano file `src/services/*.rs` o `Cargo.toml`, e `npm ci` quando esiste `package-lock.json`) e `.githooks/pre-push` (`cargo test --release --workspace` quando presenti modifiche Rust).
   - Fissare **in CI e in entrambi gli hook** le stesse versioni di `src/contracts/Dockerfile`: `foundry-rs/foundry-toolchain` con `version: v1.11.0`, immagine `foundry:v1.11.0` al posto di `latest`, `forge install` con `forge-std@v1.18.0` e `openzeppelin-contracts@v5.7.0`. Fissare anche `solhint`, `golangci-lint`, `govulncheck` e `gitleaks`.
5. **Documentazione Contrattuale (`README.md`, `docs/development/*`, `openapi-internal.yaml`)**:
   - Documentare lo stack aggiornato: **11 microservizi Go 1.27 `distroless`** + **2 microservizi Rust `tlsn v0.1.0-beta.1` `distroless/cc` (`zk-prover` e `zk-notary`)**.
   - In `openapi-internal.yaml` e `api-contracts.md`: rimuovere `internalToken` (`X-Internal-Token`), rimuovere `codeSlice` da `LLMAnalysisRequest`, documentare la sessione `GET /session` del notary (1.3), l'endpoint mTLS 1.2 dedicato `https://oracle:8444/v1/oracle/jobs/{jobId}/verification-bundle` e il *trust assumption* del Notary locale in `architecture.md` (ADR-01), più l'algoritmo `ComputeSourceDigest`, il controllo `VerifyGitTree` e `scripts/compute-source-digest.sh`.
   - In `work-division.md` riportare i requisiti lasciati alle Track: download del tarball + `VerifyGitTree` in `verifier`, reinvio della tx in `monitor`, `engineVersion` dal modello effettivo in `llm-analyzer`, risposta reale del bundle in `oracle` con `issuedAt` in UTC.

---

## 4. Quality Gate

| Area | Comandi |
| :--- | :--- |
| Rust | `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --release --workspace` (include la sessione MPC-TLS reale) |
| Go | `go build ./...`, `go vet ./...`, `go test -race ./...`, `golangci-lint run ./...` |
| Solidity | `forge fmt --check`, `forge test -vvv`, `solhint 'src/**/*.sol'` |
| Web | `npm ci`, `npm run check`, `npm run build`, poi header CSP con nonce sul server avviato |
| Infra | `shellcheck`, `hadolint` su tutti i Dockerfile (incluso `zk.Dockerfile`), le 6 combinazioni `docker compose --env-file deploy/.env.example ... config --quiet`, `gitleaks detect --source . --redact` |
| Stack reale (`mock`) | Build e `docker compose up` con nome progetto separato (`-p eth-adam-qg`) e porte diverse: `contract-deployer` esce con 0, i servizi restano attivi, all'indirizzo `CERTIFICATE_REGISTRY_ADDRESS` c'è bytecode, `zkVerifier()` è il Mock, `DEFAULT_ADMIN_ROLE` è di `ADMIN_ADDRESS` e non di `oracle` |
| Stack reale (`tlsnotary`) | Riavvio con `ZKTLS_MODE=tlsnotary`: il registro passa all'adapter con `NOTARY_SIGNER == ZK_NOTARY_ADDRESS`; `zk-prover` e `zk-notary` sono attivi; `oracle:8444` accetta solo TLS 1.2 con certificato `CN=zk-prover` |

**Limite noto**: su `main` la rotta del bundle in `oracle` risponde ancora `501`, quindi il flusso completo `oracle` $\to$ prova $\to$ registrazione on-chain si potrà provare solo quando la Track dell'Oracle l'avrà implementata. Fino ad allora la prova MPC-TLS reale è quella di `cargo test`.

