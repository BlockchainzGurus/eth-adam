# Piano di Revisione Specifiche, Progettazione & Lavoro in Parallelo — `eth-adam`

Questo piano consolida tutte le decisioni architetturali concordate per riallineare codice, infrastruttura Docker/Besu e documentazione in `docs/development/` ai modelli ufficiali del gruppo ([use-cases.lonestar.json](./iStar%20model/cases/use-cases.lonestar.json), [system-decomposition.lonestar.json](./iStar%20model/system-decomposition.lonestar.json), [DUAl-STRIDE_version3.xlsx](./threat%20model/DUAl-STRIDE_version3.xlsx), [Jacobson_scheme.xlsx](./risk_assessment/Jacobson_scheme.xlsx), [Jacobson_scheme-code.xlsx](./risk_assessment/Jacobson_scheme-code.xlsx) ed [eval_criteria.md](./development/evaluation/eval_criteria.md)), sbloccando il lavoro realmente indipendente delle **4 Track**.

---

## 1. Sintesi delle 8 Decisioni Architetturali & Infrastrutturali

### 1.1 `zkTLS` per certificare il lavoro di verifica (Track 1) + predisposizione `zkVM`
L'implementazione precedente in [main.py](../src/services/zk-prover/app/main.py) interrogava `api.github.com` tramite cloud esterno Primus: attestava solo un collegamento web (fallendo sui repository privati) e non il lavoro di verifica.

- **Nuovo flusso v1 (`zkTLS` MPC-TLS locale sul lavoro di verifica)**:
  - Introduciamo un **Notary MPC-TLS locale containerizzato** (`zk-notary` / TLSNotary su `oracle-net`, dichiarato come stub già in Fase 0 dentro [docker-compose.yml](../deploy/docker-compose.yml) e [docker-compose.dev.yml](../deploy/docker-compose.dev.yml)) accoppiato a `zk-prover` (dal quale rimuoviamo `egress-net`).
  - **Rispetto dell'isolamento di rete (`verifier-net` vs `oracle-net`) e mTLS**: poiché `sast-analyzer`, `dast-analyzer`, `llm-analyzer` e `sbom-gen` risiedono solo su `verifier-net` con `RequireAndVerifyClientCert` ([mtls.go](../src/services/pkg/mtls/mtls.go)), `zk-prover` **non** riesegue da capo le analisi né buca `verifier-net`; esegue invece una sessione TLS 1.3 MPC co-firmata da `zk-notary` sull'endpoint interno read-only/idempotente dei risultati di verifica cachati del job esposto su `oracle-net` (es. da `verifier` o `oracle` con le attestazioni firmate Ed25519 e i verdetti `PASS`), producendo una presentazione crittografica firmata che certifica `verdict=PASS`, `commitSha`, `sourceDigest`, `certHash` e `sbomHash`.
  - **Vantaggi**: 100% locale e offline (nessuna dipendenza da cloud terzi durante la demo), nessuna doppia esecuzione degli analizzatori, funziona identicamente su **repository pubblici e privati**, ed è coerente con il goal `Proof of work -> Generate ZK proof` dell'`Off-Chain Oracle` in [system-decomposition.lonestar.json](./iStar%20model/system-decomposition.lonestar.json).
  - **Verifica on-chain**: sostituiamo `PrimusZKTLSAdapter.sol` con `TLSNotaryZKTLSAdapter.sol` (implementazione di [IZKVerifier.sol](../src/contracts/src/interfaces/IZKVerifier.sol)) che verifica on-chain su Besu la firma ECDSA/secp256k1 del `zk-notary` (`ZK_NOTARY_ADDRESS` deterministico) sul transcript commitment legato a `(certHash, sbomHash, commitHash, sourceDigest)`. `MockZKVerifier.sol` resta disponibile esclusivamente per gli unit test isolati e lo sviluppo con `ZKTLS_MODE=mock`.
- **Estensione opzionale a fine progetto (`zkVM`)**:
  - Poiché [CertificateRegistry.sol](../src/contracts/src/CertificateRegistry.sol) espone `setZKVerifier(address)` dietro `IZKVerifier`, l'eventuale passaggio finale a una **zkVM** (es. Succinct SP1 / RISC Zero in Rust con verifier Groth16) richiederà di sostituire **solo** l'interno di `zk-prover` e deployare `ZKVMVerifierAdapter.sol`, con **impatto zero** sulle Track 2, 3 e 4.

```mermaid
sequenceDiagram
    autonumber
    participant AN as "Analizzatori (SAST/DAST/LLM/SBOM)"
    participant OR as "Off-Chain Oracle"
    participant ZP as "ZK Prover (MPC-TLS Client)"
    participant ZN as "Local ZK Notary (MPC-TLS 2PC)"
    participant MN as "Runtime Monitor"
    participant BC as "Besu (CertificateRegistry + IZKVerifier)"

    AN-->>OR: Report firmati Ed25519 + verdetti PASS + SBOM
    OR->>ZP: POST /prove (job, certHash, sbomHash, commitSha, sourceDigest)
    ZP->>ZN: Handshake MPC-TLS 2PC sulle sessioni HTTPS di verifica
    ZN-->>ZP: Presentazione zkTLS firmata (transcript commitment)
    ZP-->>OR: ProofArtifact (proofBytes + publicInputs)
    OR->>MN: POST /v1/monitor/enforce
    MN->>BC: registerCertificate(..., proof, publicInputs)
    BC->>BC: IZKVerifier.verify(proof, boundInputs)
```

---

### 1.2 Login a due livelli di Assurance (`AAL1` Password + `AAL2` Biometria/TPM WebAuthn)
Avere biometria/TPM insieme a una password di fallback ha pieno senso ingegneristico associandolo a **livelli di privilegio distinti** (*Authenticator Assurance Levels*, standard NIST SP 800-63B), evitando che la password diventi una scorciatoia (*downgrade attack*) per le operazioni più critiche:

| Livello | Meccanismo | Controlli DUAL-STRIDE / Jacobson coperti | Operazioni consentite |
| :--- | :--- | :--- | :--- |
| **`AAL1` (Base / Fallback)** | Username/Email + Password (**Argon2id** + controllo anonimo k-anonymity **HIBP** contro password già violate + rate-limit morbido per IP senza lockout aggressivo) | `AC-EXT-LOGIN-01 (C2)`, `AC-EXT-LOGIN-02`, `AC-EXT-LOGIN-03`, `MC-CLU-LOGIN-01` | Tutto il flusso `REQUESTER` (ricerca e verifica certificati/SBOM), consultazione dashboard/job/notifiche `DEVELOPER`, primo accesso per registrare la Passkey e fallback su dispositivi privi di sensore biometrico (inclusa sottomissione analisi standard). |
| **`AAL2` (Hardware-Backed)** | **WebAuthn / FIDO2 Passkey** (`navigator.credentials` nel browser + chiave privata nel **TPM / Secure Enclave** sbloccata con Touch ID / Windows Hello, `userVerification: required`) | `AC-EXT-LOGIN-01 (C1)`, `AC-INT-LOGIN-01 (TPM/Secure Enclave)`, `LOGIN-01` Jacobson (*dati biometrici*) | Login diretto passwordless a massimo livello oppure *Step-Up Authentication*; **sempre obbligatorio per operazioni distruttive/critiche on-chain** (`POST /api/v1/certificates/{certHash}/revoke`: se un Developer è autenticato solo in `AAL1` o non ha ancora registrato una Passkey, il Gateway risponde `403 STEP_UP_REQUIRED` e la UI guida alla registrazione/verifica WebAuthn, eliminando qualsiasi *downgrade attack* a sola password). |

- **Confine pulito tra servizi**: `POST /v1/auth/verify-session` su `auth` restituisce `aal` (`AAL1` | `AAL2`) e `hasPasskey: bool` al `gateway`, così l'enforcement `AAL2` avviene interamente nel `gateway` (`Track 2`) senza mai accoppiare `oracle` (`Track 4`) a `identity-db`.

> [!TIP]
> I browser moderni includono un **Virtual Authenticator WebAuthn** nativo nei DevTools/Playwright: questo permette a Track 2 e alla CI di testare `AAL2` automaticamente anche su PC o container privi di lettore biometrico fisico.

---

### 1.3 Ruoli `DEVELOPER` vs `REQUESTER` e ricerca fuori banda
- **`DEVELOPER`**: unico ruolo autorizzato a lanciare, confermare o annullare analisi (`/api/v1/jobs*`), ricevere notifiche di ri-verifica (`/api/v1/notifications*`) e revocare i propri certificati (`/revoke`).
- **`REQUESTER`**: può **esclusivamente** consultare e scaricare certificati e SBOM sanitizzati fornendo **URL canonico del repository + commit SHA** (ricevuti fuori banda dal Developer) oppure il `certHash` esatto (`GET /api/v1/certificates/lookup?repoUrl=...&commitSha=...`), verificandoli poi via `viem` contro Besu (`/rpc`). Rimossa la possibilità per un `REQUESTER` di elencare l'intero database dei certificati altrui senza conoscere `(repoUrl, commitSha)`.

> [!NOTE]
> Promemoria per la relazione LaTeX: in [DUAl-STRIDE_version3.xlsx](./threat%20model/DUAl-STRIDE_version3.xlsx) (`MC-CLU-CODE-01`, `AC-INT-CERT-04`) e [Jacobson_scheme-code.xlsx](./risk_assessment/Jacobson_scheme-code.xlsx) (`UC-CODE-01`) compaiono alcuni riferimenti testuali a `Requester` che sottomette un URL all'analisi; nella stesura del Capitolo 3 basterà uniformare la dicitura a `Developer` per l'invio analisi (e a `Requester` per l'inserimento di URL/commit in fase di ricerca e verifica).

---

### 1.4 SBOM Completo: Pinning/Lockfile (`MC-CLU-SBOM-01`) + Scan CVE Dipendenze (i\*)
Per soddisfare l'obiettivo **Safety dello SBOM** indicato dal docente ([risposte_prof.md](./development/old/risposte_prof.md)), la scheda `MC-CLU-SBOM-01` e il task `Analyze SBOM vulnerabilities` di [use-cases.lonestar.json](./iStar%20model/cases/use-cases.lonestar.json), il microservizio `sbom-gen` (Track 3) eseguirà 3 passaggi:
1. **Validazione Pre-Flight Manifest & Lockfile (`MC-CLU-SBOM-01`)**: controlla che le dipendenze dichiarate usino versioni esatte/lockfile (rifiutando range aperti `>=`, `^`, `~`, `*` in manifest privi di lockfile e restituendo l'elenco preciso dei pacchetti da fissare in `unpinnedDependencies`).
2. **Generazione CycloneDX 1.6 JSON + Vendored-Code Check (`AC-INT-SBOM-01`)**: genera lo SBOM canonico con commit SHA e timestamp (`MC-CLU-SBOM-02`) e rileva file di terze parti copiati tramite hash SHA-256.
3. **Scansione Vulnerabilità Note (CVE) con Trivy (`Analyze SBOM vulnerabilities`)**: verifica le componenti dello SBOM contro il DB CVE; se il pre-flight lockfile fallisce o emergono CVE `HIGH`/`CRITICAL` nelle dipendenze, `sbomVerdict` risulta `FAIL` (bloccando deterministicamente la certificazione sia in `oracle` sia in `EnforceSafety` dentro [monitor/enforcer.go](../src/services/monitor/enforcer.go) tramite il campo `sbomVerdict` in `SBOMDocument`, `CertificateDocument` e `MonitorEnforceRequest`).
4. **Container air-gapped dedicato (`src/services/sbom-gen/Dockerfile`)**: poiché `sbom-gen` gira su `verifier-net` (`internal: true`, senza Internet e `read_only: true`) e l'attuale `go.Dockerfile` usa `distroless/static` (priva di `syft` e `trivy`), in Fase 0 creiamo un `Dockerfile` dedicato per `sbom-gen` (registrato in `hadolint` su [.github/workflows/ci.yml](../.github/workflows/ci.yml)) che include `syft`, `trivy` e il DB vulnerabilità Trivy pre-scaricato in fase di build (`trivy sbom --skip-db-update --offline-scan`).

---

### 1.5 Notifiche GUI su Aggiornamento Analizzatori (allineato a i\*)
Implementiamo il flusso previsto in [use-cases.lonestar.json](./iStar%20model/cases/use-cases.lonestar.json) (`Notify security update` $\to$ `Mark existing Certificates to re-verify` $\to$ `Send in-app re-verification notification`):
1. **Tracciamento versione/regole firmato**: ogni analizzatore (`sbom-gen`, `sast-analyzer`, `dast-analyzer`, `llm-analyzer`) espone in `/healthz` e nelle proprie risposte `engineVersion` e `rulesetHash`. In Fase 0 aggiungiamo `EngineVersion` e `RulesetHash` a `AnalyzerAttestation` e `AnalyzerSummary` in [types.go](../src/services/pkg/schema/types.go), includendoli nel payload canonico firmato Ed25519 in [attestation.go](../src/services/pkg/crypto/attestation.go).
2. **Propagazione attraverso `verifier` (senza bucare `verifier-net`) e rilevamento in `oracle`**: poiché `oracle` non è connesso a `verifier-net`, è `verifier` (ponte tra `verifier-net` e `oracle-net`) a raccogliere `engineVersion` e `rulesetHash` dai 4 motori su `verifier-net` e a inviarli a `oracle` (all'avvio/periodicamente via `POST /v1/oracle/analyzers/sync` e dentro `POST /v1/oracle/attest`). `certificate-db` mantiene la tabella `analyzer_versions`; quando `oracle` rileva una nuova `engineVersion` o `rulesetHash` per almeno un analizzatore:
   - Marca off-chain i certificati attivi (`revoked = FALSE AND expires_at > NOW()`) generati con regole precedenti impostando `needs_reverification = TRUE` e `reverification_reason` (**senza toccare `raw_json` e senza revocarli on-chain**). **Nota SQL**: in [init-cert.sh](../deploy/postgres/init-cert.sh) `needs_reverification` e `reverification_reason` vanno aggiunte esplicitamente al `GRANT UPDATE (...) ON TABLE certificates TO :"app_user"`.
   - Inserisce una riga in `developer_notifications` per ogni `DEVELOPER` proprietario dei repository coinvolti.
3. **Notifica in-app nella Web UI (`Track 2`)**: il Gateway espone `GET /api/v1/notifications` e `POST /api/v1/notifications/{notificationId}/read`; la dashboard Developer mostra il badge/banner con i repository da ri-verificare e un bottone rapido per rilanciare `prepare` sul repository aggiornato.

---

### 1.6 Durata Certificati Fissata a 90 Giorni (3 Mesi)
- **On-Chain ([CertificateRegistry.sol](../src/contracts/src/CertificateRegistry.sol))**: introduzione di `uint64 public constant MAX_VALIDITY_DURATION = 90 days;` e validazione in `registerCertificate` (`expiresAt > block.timestamp && expiresAt <= block.timestamp + MAX_VALIDITY_DURATION`).
- **Off-Chain (`oracle` + `monitor`)**: `CERT_VALIDITY_DAYS=90` (`expiresAt = issuedAt + 90 days`), verificato esplicitamente anche in `EnforceSafety` ([monitor/enforcer.go](../src/services/monitor/enforcer.go): `doc.ExpiresAt.After(doc.IssuedAt)` e `doc.ExpiresAt.Sub(doc.IssuedAt) <= 90*24*time.Hour`) e dal reaper periodico (`CERTIFIED -> EXPIRED` al superamento dei 90 giorni).

---

### 1.7 Besu QBFT Deterministico & Invariante `nonce=1` (Zero Rigenerazioni tra `push` / `pull` / `test`)
- **Causa risolta**: finora [setup.sh](../deploy/scripts/setup.sh) generava 4 chiavi casuali in `deploy/besu/nodes/` (ignorata da Git) e **sovrascriveva** [genesis.json](../deploy/besu/genesis.json) (tracciato da Git), disallineando validatori e volumi Docker a ogni pull/push tra colleghi.
- **Nuova strategia deterministica**:
  1. In `setup.sh` le 4 coppie di chiavi dev dei validatori (`deploy/besu/nodes/node-1..4/{key,key.pub}`) e le 3 chiavi secp256k1 di sviluppo `ORACLE_SIGNER_PRIVATE_KEY`, `REVOKER_SIGNER_PRIVATE_KEY` e `ZK_NOTARY_PRIVATE_KEY` ( più il corrispondente `ZK_NOTARY_ADDRESS`) vengono derivate **deterministicamente** tramite Python/OpenSSL da un seed fisso di sviluppo locale della rete privata (`chainId: 13370`).
  2. `deploy/besu/genesis.json` viene committato **una sola volta** con l'`extraData` QBFT esatto di quei 4 validatori deterministici, e `setup.sh` **non sovrascrive mai più `genesis.json`**.
  3. **Invariante `nonce=1` per `CERTIFICATE_REGISTRY_ADDRESS`**: sia [setup.sh](../deploy/scripts/setup.sh) sia [entrypoint-deploy.sh](../src/contracts/entrypoint-deploy.sh) pre-calcolano l'indirizzo di `CertificateRegistry` con `cast compute-address <ORACLE_ADDR> --nonce 1`. Pertanto [Deploy.s.sol](../src/contracts/script/Deploy.s.sol) deve deployare **sempre e solo 1 contratto verifier** a `nonce = 0` (`MockZKVerifier` se `ZKTLS_MODE=mock`, oppure `TLSNotaryZKTLSAdapter(zkNotaryAddress)` se `ZKTLS_MODE=tlsnotary`) seguito da `CertificateRegistry` a `nonce = 1`.
  4. `deploy/besu/nodes/` resta in [.gitignore](../.gitignore) (nessuna chiave privata committata, `gitleaks` sempre verde), ma tutti e 4 i componenti del team ottengono gli stessi identici validatori, lo stesso `BESU_BOOTNODE_ENODE`, lo stesso `ZK_NOTARY_ADDRESS` e lo stesso `CERTIFICATE_REGISTRY_ADDRESS`.
  5. In [.githooks/pre-push](../.githooks/pre-push) sostituiamo `--pull=always` con `--pull=missing` per velocizzare i push e consentire il lavoro anche offline, e assicuriamo in `setup.sh` la creazione dei certificati mTLS anche per `zk-prover` e `zk-notary`.

---

### 1.8 Congelamento `go.mod` / `go.sum` (`CGO_ENABLED=0`) e Pulizia Globale Residui Primus
- **Unico modulo Go condiviso ([src/services/go.mod](../src/services/go.mod))**: oggi `go.mod` non ha dipendenze esterne (`go.sum` è assente) e [go.Dockerfile](../src/services/go.Dockerfile) compila con `CGO_ENABLED=0` copiando solo `go.mod`. Per evitare merge conflict continui tra Track 2, 3 e 4 durante lo sviluppo parallelo:
  1. In Fase 0 si installano e fissano subito in `go.mod` + `go.sum` tutte le dipendenze condivise delle Track: `github.com/jackc/pgx/v5`, `golang.org/x/crypto`, `github.com/go-webauthn/webauthn`, `github.com/ethereum/go-ethereum`, `google.golang.org/genai` (usando per lo stripping commenti/AST in `llm-analyzer` una libreria/scanner pure-Go compatibile con `CGO_ENABLED=0`, oppure un `Dockerfile` dedicato con CGO abilitato solo per `llm-analyzer`).
  2. Si aggiornano [go.Dockerfile](../src/services/go.Dockerfile) e [analyzers/sast/Dockerfile](../src/services/analyzers/sast/Dockerfile) con `COPY go.mod go.sum ./`.
- **Rimozione completa dipendenze/variabili Primus**: oltre a `docs/development/*` e `src/contracts/src/verifiers/PrimusZKTLSAdapter.sol`, in Fase 0 vanno rimossi `primus-labs/zktls-contracts` e `PRIMUS_APP_*` da [.github/workflows/ci.yml](../.github/workflows/ci.yml), [src/contracts/Dockerfile](../src/contracts/Dockerfile), [src/contracts/foundry.toml](../src/contracts/foundry.toml), [deploy/.env.example](../deploy/.env.example) e dal [README.md](../README.md) di root.

---

## 2. Pulizia e Correzioni in `docs/development/` (e File Correlati)

Tutti i file in `docs/development/` vanno ripuliti dai riferimenti errati introdotti dall'IA e riallineati alle nuove specifiche:

1. **Rimozione/correzione riferimenti a file inesistenti o spostati**:
   - `./eval_criteria.md` $\to$ [evaluation/eval_criteria.md](./development/evaluation/eval_criteria.md)
   - `./steps.md` / `docs/questions/` $\to$ rimossi dall'albero attivo o puntati a `old/` e `development/questions/`
   - `../latex/capitoli/03a_abuse_cases.tex` e `03b_misuse_cases.tex` $\to$ sostituiti con [03_requisiti_threat_model.tex](./latex/capitoli/03_requisiti_threat_model.tex) e [DUAl-STRIDE_version3.xlsx](./threat%20model/DUAl-STRIDE_version3.xlsx)
   - Creazione dei placeholder mancanti richiamati da [main.tex](./latex/main.tex) (`02_stato_arte.tex` e `A_ripartizione_lavoro.tex`) oppure riallineamento degli `\input` per non rompere la compilazione LaTeX.
   - Correzione stato di [docs/formal/README.md](./formal/README.md) in [work-division.md](./development/work-division.md): i file PRISM (`eth_adam_monitor.pm`, `properties.pctl`) vanno segnati chiaramente **da realizzare in Track 4** (non già presenti).
2. **Aggiornamento sincronizzato dei 6 documenti contrattuali in `docs/development/`**:
   - [architecture.md](./development/architecture.md): ADR-01 aggiornato a `zkTLS` MPC-TLS locale sul lavoro di verifica (`zk-notary` + `TLSNotaryZKTLSAdapter.sol`) con roadmap `zkVM`; login `AAL1`/`AAL2` (WebAuthn TPM + Password/HIBP); SBOM lockfile + Trivy CVE; notifiche aggiornamento analizzatori.
   - [database.md](./development/database.md): aggiunta tabella `webauthn_credentials` e colonna `sessions.aal` su `identity-db`; aggiunta tabelle `analyzer_versions` e `developer_notifications`, colonne `needs_reverification` / `reverification_reason` su `certificates` e metadati CVE/lockfile su `sboms` in `certificate-db`.
   - [api-contracts.md](./development/api-contracts.md), [openapi.yaml](./development/openapi.yaml), [openapi-internal.yaml](./development/openapi-internal.yaml):
     - Rotte WebAuthn (`/api/v1/auth/webauthn/register/{begin,finish}`, `/api/v1/auth/webauthn/login/{begin,finish}`) e campo `aal` in `UserProfile`/sessione.
     - Lookup ristretto per `REQUESTER` (`GET /api/v1/certificates/lookup?repoUrl=...&commitSha=...`).
     - Rotte notifiche `DEVELOPER` (`GET /api/v1/notifications`, `POST /api/v1/notifications/{id}/read`).
     - Campi `engineVersion`, `rulesetHash` e `sbomVerdict` / `cveFindings` / `unpinnedDependencies` nei contratti interni tra `verifier`, `sbom-gen`, analizzatori e `oracle`.
     - Contratto aggiornato `zk-prover <-> zk-notary` per attestare i risultati di verifica.
   - [work-division.md](./development/work-division.md): task aggiornati, realistici e bilanciati sulle 4 Track.

---

## 3. Strategia per Lavorare Davvero in Parallelo senza Conflitti

> [!IMPORTANT]
> Per evitare che i 4 membri si blocchino a vicenda o generino merge conflict su file condivisi, si esegue prima una **Fase 0 (Foundation Freeze)** in un'unica PR condivisa; subito dopo ogni membro lavora esclusivamente nelle proprie cartelle.

```mermaid
flowchart TD
    F0["Fase 0: Foundation Freeze (Condivisa)\n1. Fix docs/development/* + OpenAPI\n2. Aggiornamento types.go + SQL init-*.sh\n3. Besu setup.sh + genesis.json deterministici"]
    T1["Track 1 (Gabriele): Blockchain, Besu & zkTLS/zkVM\nsrc/contracts/ + src/services/zk-prover/ + deploy/besu/"]
    T2["Track 2: Auth (WebAuthn+Pwd), Gateway & UI\nsrc/services/{auth,gateway,rpc-proxy} + src/web/"]
    T3["Track 3: Verifier, SBOM (Lockfile+Trivy) & Analyzers\nsrc/services/{verifier,sbom-gen,analyzers/*}"]
    T4["Track 4: Oracle (Notifiche+DB), Monitor & PRISM\nsrc/services/{oracle,monitor} + docs/formal/"]
    INT["Integrazione End-to-End & Metriche Capitolo 6"]

    F0 --> T1
    F0 --> T2
    F0 --> T3
    F0 --> T4
    T1 --> INT
    T2 --> INT
    T3 --> INT
    T4 --> INT
```

### Confini di proprietà post-Fase 0 (zero sovrapposizioni di file)

| Track | Proprietario | File toccati in autonomia | Dipendenze mockate durante lo sviluppo |
| :--- | :--- | :--- | :--- |
| **Track 1** | **Gabriele Vianello** | `src/contracts/**` (`CertificateRegistry.sol` con `MAX_VALIDITY_DURATION = 90 days`, `TLSNotaryZKTLSAdapter.sol`, test Foundry, Solhint/Remix), `src/services/zk-prover/**` (+ sidecar `zk-notary` MPC-TLS locale; eventuale `zkVM` finale) | Testabile 100% in autonomia con `forge test`, Besu locale deterministico e `pytest` su `zk-prover` + `zk-notary`. |
| **Track 2** | Collega 2 | `src/services/auth/**` (Argon2id + HIBP `AAL1` + WebAuthn TPM `AAL2`), `src/services/gateway/**` (RBAC, lookup `repoUrl+commitSha`, notifiche), `src/web/**` (Svelte 5, Passkeys UI, banner ri-verifica, verifica `viem`) | `identity-db` gira già in Docker; `verifier` e `oracle` simulati con `httptest.NewServer` / fixture OpenAPI. |
| **Track 3** | Collega 3 | `src/services/verifier/**`, `src/services/sbom-gen/**` (lockfile check + Syft + vendored + Trivy CVE), `src/services/analyzers/{sast,dast,dast-target,llm}/**` (`engineVersion` + `rulesetHash`) | Mock HTTP per `oracle` e per Shieldstral/Gemini nei test Go. |
| **Track 4** | Collega 4 | `src/services/oracle/**` (ACID DB, sync `analyzer_versions` + `developer_notifications`, reaper 90gg), `src/services/monitor/**` (binding `go-ethereum` Besu + check 90gg + `sbomVerdict`), `docs/formal/**` (modello `.pm` e `.pctl` PRISM) | `certificate-db`, Besu deterministico e `MockZKVerifier` / `zk-prover` in modalità mock già pronti in Docker. |

---

## 4. Checklist Esecutiva della Fase 0 (Specifica Operativa per Agente Esecutore)

> [!IMPORTANT]
> La Fase 0 va eseguita in **un'unica PR atomica** prima dell'avvio in parallelo delle 4 Track. Ogni task qui sotto elenca esattamente i file da toccare e i vincoli da rispettare per superare tutti i check di [.github/workflows/ci.yml](../.github/workflows/ci.yml) e [.githooks/pre-commit](../.githooks/pre-commit).

- [x] **0.1 — Besu Deterministico, PKI mTLS & Git Hooks**:
  - In [deploy/scripts/setup.sh](../deploy/scripts/setup.sh):
    - Derivare deterministicamente (tramite seed fisso dev per `chainId: 13370`) le 4 chiavi validatori `deploy/besu/nodes/node-1..4/{key,key.pub}`, `ORACLE_SIGNER_PRIVATE_KEY`, `REVOKER_SIGNER_PRIVATE_KEY`, `ZK_NOTARY_PRIVATE_KEY` e `ZK_NOTARY_ADDRESS`.
    - Rimuovere la sovrascrittura di [deploy/besu/genesis.json](../deploy/besu/genesis.json) in `setup.sh` e committare `genesis.json` allineato all'`extraData` QBFT dei 4 validatori deterministici.
    - Aggiungere `zk-notary` all'array `SERVICES` dei certificati mTLS.
  - In [deploy/.env.example](../deploy/.env.example): sostituire `PRIMUS_APP_ID` / `PRIMUS_APP_SECRET` con `ZKTLS_MODE=mock` (`mock` | `tlsnotary`), `ZK_NOTARY_URL=https://zk-notary:8443` e `ZK_NOTARY_ADDRESS=...`.
  - In [.githooks/pre-push](../.githooks/pre-push): sostituire `--pull=always` con `--pull=missing`.
- [x] **0.2 — Docker Compose, Stub `zk-notary` & Container Air-Gapped `sbom-gen`**:
  - In [deploy/docker-compose.yml](../deploy/docker-compose.yml) e [deploy/docker-compose.dev.yml](../deploy/docker-compose.dev.yml):
    - Aggiungere il servizio stub `zk-notary` su `oracle-net` (con certificati mTLS `./certs/zk-notary:/etc/eth-adam/certs:ro`) e rimuovere `egress-net` da `zk-prover`.
    - Passare `ZK_NOTARY_ADDRESS` a `contract-deployer`.
    - Cambiare il build di `sbom-gen` da `go.Dockerfile` al nuovo `src/services/sbom-gen/Dockerfile`.
  - Creare `src/services/sbom-gen/Dockerfile` multi-stage non-root (`CGO_ENABLED=0` Go binary + `syft` + `trivy` con DB vulnerabilità pre-scaricato per `--skip-db-update --offline-scan`) e aggiungerlo allo step `hadolint` in [.github/workflows/ci.yml](../.github/workflows/ci.yml) (aggiungendo anche `src/services/zk-notary/Dockerfile` se separato).
- [x] **0.3 — Contratti Condivisi Go (`go.mod`, `types.go`, `attestation.go`, `enforcer.go`)**:
  - In [src/services/go.mod](../src/services/go.mod) (+ generazione `src/services/go.sum`): pre-installare e fissare `github.com/jackc/pgx/v5`, `golang.org/x/crypto`, `github.com/go-webauthn/webauthn`, `github.com/ethereum/go-ethereum`, `google.golang.org/genai`, e aggiornare `COPY go.mod go.sum ./` in [src/services/go.Dockerfile](../src/services/go.Dockerfile) e [src/services/analyzers/sast/Dockerfile](../src/services/analyzers/sast/Dockerfile).
  - In [src/services/pkg/schema/types.go](../src/services/pkg/schema/types.go):
    - Aggiungere `AuthAssuranceLevel` (`AAL1`, `AAL2`), struct sessione/notifiche (`DeveloperNotification`, `AnalyzerVersionInfo`).
    - Aggiungere `EngineVersion` e `RulesetHash` a `AnalyzerAttestation` e `AnalyzerSummary`.
    - Aggiungere `SBOMVerdict`, `UnpinnedDependencies` e `CVEFindings` a `SBOMDocument`, e `SBOMVerdict` a `CertificateDocument` / `MonitorEnforceRequest`; aggiungere `NeedsReverification` e `ReverificationReason` a `CertificateSummary`.
  - In [src/services/pkg/crypto/attestation.go](../src/services/pkg/crypto/attestation.go) (+ aggiornamento `attestation_test.go`): includere `EngineVersion` e `RulesetHash` in `canonicalAttestationPayload`.
  - In [src/services/monitor/enforcer.go](../src/services/monitor/enforcer.go) (+ aggiornamento `enforcer_test.go`): validare in `EnforceSafety` che `SBOMVerdict == VerdictPass` e che `doc.ExpiresAt.After(doc.IssuedAt)` con `doc.ExpiresAt.Sub(doc.IssuedAt) <= 90*24*time.Hour`.
- [x] **0.4 — Schemi SQL & Privilegi Column-Level (`identity-db` e `certificate-db`)**:
  - In [deploy/postgres/init-identity.sh](../deploy/postgres/init-identity.sh): aggiungere tabella `webauthn_credentials` (con `GRANT SELECT, INSERT, UPDATE, DELETE` ad `app_user`) e colonna `aal TEXT NOT NULL DEFAULT 'AAL1' CHECK (aal IN ('AAL1', 'AAL2'))` su `sessions` (con `GRANT UPDATE (aal)` se usato per step-up in-place o rotazione sessione).
  - In [deploy/postgres/init-cert.sh](../deploy/postgres/init-cert.sh):
    - Aggiungere tabelle `analyzer_versions` e `developer_notifications` con relativi `GRANT SELECT, INSERT, UPDATE` per `app_user`.
    - Aggiungere su `sboms` la colonna `sbom_verdict TEXT NOT NULL DEFAULT 'PASS' CHECK (sbom_verdict IN ('PASS', 'FAIL', 'ERROR'))`.
    - Aggiungere su `certificates` le colonne `needs_reverification BOOLEAN NOT NULL DEFAULT FALSE` e `reverification_reason TEXT`, **includendo entrambe** nella lista `GRANT UPDATE (tx_hash, revoked, revoked_at, revocation_reason, revocation_tx_hash, revoked_by, needs_reverification, reverification_reason) ON TABLE certificates TO :"app_user"`.
- [x] **0.5 — Smart Contract Base, `Deploy.s.sol` (`nonce=1`) & Rimozione Primus**:
  - In [src/contracts/src/CertificateRegistry.sol](../src/contracts/src/CertificateRegistry.sol) (+ `CertificateRegistry.t.sol`): aggiungere `uint64 public constant MAX_VALIDITY_DURATION = 90 days;` e verificare `expiresAt <= block.timestamp + MAX_VALIDITY_DURATION` in `registerCertificate`.
  - Sostituire `PrimusZKTLSAdapter.sol` (e relativo test) con lo scheletro funzionante e testato di `TLSNotaryZKTLSAdapter.sol` (verifica ECDSA `notarySigner` su `(certHash, sbomHash, commitHash, sourceDigest, publicInputs)`).
  - Aggiornare [src/contracts/script/Deploy.s.sol](../src/contracts/script/Deploy.s.sol) mantenendo **esattamente 1 deploy di verifier a `nonce=0`** (`MockZKVerifier` se `ZK_NOTARY_ADDRESS == address(0)` o `ZKTLS_MODE=mock`, altrimenti `TLSNotaryZKTLSAdapter(zkNotaryAddress)`) seguito da `CertificateRegistry` a `nonce=1`.
  - Rimuovere `primus-labs/zktls-contracts` da [src/contracts/Dockerfile](../src/contracts/Dockerfile), [src/contracts/foundry.toml](../src/contracts/foundry.toml) e [.github/workflows/ci.yml](../.github/workflows/ci.yml).
- [x] **0.6 — Documentazione, OpenAPI, LaTeX Placeholder & `README.md`**:
  - Correggere tutti i link rotti e riallineare [README.md](../README.md), [architecture.md](./development/architecture.md), [database.md](./development/database.md), [api-contracts.md](./development/api-contracts.md), [openapi.yaml](./development/openapi.yaml), [openapi-internal.yaml](./development/openapi-internal.yaml) (inclusi `/v1/oracle/analyzers/sync`, endpoint WebAuthn, `AAL2` obbligatorio su `/revoke`, lookup ristretto `REQUESTER`, notifiche `DEVELOPER`, contratto `zk-prover <-> zk-notary`) e [work-division.md](./development/work-division.md) (segnando anche i file PRISM in `docs/formal/` come da realizzare in Track 4).
  - Creare i placeholder compilabili mancanti in `docs/latex/capitoli/` richiamati da [main.tex](./latex/main.tex) (`02_stato_arte.tex` e `A_ripartizione_lavoro.tex`).
- [x] **0.7 — Quality Gate Finale di Fase 0 (Tutti obbligatoriamente verdi prima del merge)**:
  - `cd src/services && go build ./... && go vet ./... && go test -race ./...` + `golangci-lint run ./...`
  - `cd src/contracts && forge fmt --check && forge test -vvv && npx --yes solhint 'src/**/*.sol'`
  - `shellcheck deploy/scripts/*.sh deploy/postgres/*.sh scripts/*.sh src/contracts/*.sh src/services/zk-prover/*.sh .githooks/*`
  - Validazione `docker compose --env-file deploy/.env.example ... config --quiet` su tutte e 6 le combinazioni di override (`yml`, `cuda`, `macos`, `dev`) come in [.github/workflows/ci.yml](../.github/workflows/ci.yml).
