# Piano di Revisione Specifiche, Progettazione & Lavoro in Parallelo — `eth-adam`

Questo piano consolida tutte le decisioni architetturali concordate per riallineare codice, infrastruttura Docker/Besu e documentazione in `docs/development/` ai modelli ufficiali del gruppo ([use-cases.lonestar.json](./iStar%20model/cases/use-cases.lonestar.json), [system-decomposition.lonestar.json](./iStar%20model/system-decomposition.lonestar.json), [DUAl-STRIDE_version3.xlsx](./threat%20model/DUAl-STRIDE_version3.xlsx), [Jacobson_scheme.xlsx](./risk_assessment/Jacobson_scheme.xlsx), [Jacobson_scheme-code.xlsx](./risk_assessment/Jacobson_scheme-code.xlsx) ed [eval_criteria.md](./development/evaluation/eval_criteria.md)), sbloccando il lavoro realmente indipendente delle **4 Track**.

---

## 1. Sintesi delle 7 Decisioni Architetturali

### 1.1 `zkTLS` per certificare il lavoro di verifica (Track 1) + predisposizione `zkVM`
L'implementazione precedente in [main.py](../src/services/zk-prover/app/main.py) interrogava `api.github.com` tramite cloud esterno Primus: attestava solo un collegamento web (fallendo sui repository privati) e non il lavoro di verifica.

- **Nuovo flusso v1 (`zkTLS` MPC-TLS locale sul lavoro di verifica)**:
  - Introduciamo un **Notary MPC-TLS locale containerizzato** (`zk-notary` / TLSNotary su `oracle-net`) accoppiato a `zk-prover`.
  - Durante la raccolta/verifica dei risultati, `zk-prover` esegue una sessione TLS 1.3 MPC co-firmata dal Notary sulle risposte HTTPS degli endpoint di verifica (`sast-analyzer`, `dast-analyzer`, `llm-analyzer`, `sbom-gen`), producendo un'attestazione crittografica firmata che certifica che i verdetti `PASS`, il `commitSha`, il `sourceDigest` e lo `sbomHash` provengono effettivamente dalle sessioni TLS degli analizzatori.
  - **Vantaggi**: 100% locale e offline (nessuna dipendenza da cloud terzi durante la demo), funziona identicamente su **repository pubblici e privati**, ed è coerente con il goal `Proof of work -> Generate ZK proof` dell'`Off-Chain Oracle` in [system-decomposition.lonestar.json](./iStar%20model/system-decomposition.lonestar.json).
  - **Verifica on-chain**: sostituiamo `PrimusZKTLSAdapter.sol` con `TLSNotaryZKTLSAdapter.sol` (implementazione di [IZKVerifier.sol](../src/contracts/src/interfaces/IZKVerifier.sol)) che verifica on-chain su Besu la firma ECDSA/secp256k1 del Notary sul transcript commitment legato a `(certHash, sbomHash, commitHash, sourceDigest)`. `MockZKVerifier.sol` resta disponibile esclusivamente per gli unit test isolati.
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
| **`AAL2` (Hardware-Backed)** | **WebAuthn / FIDO2 Passkey** (`navigator.credentials` nel browser + chiave privata nel **TPM / Secure Enclave** sbloccata con Touch ID / Windows Hello, `userVerification: required`) | `AC-EXT-LOGIN-01 (C1)`, `AC-INT-LOGIN-01 (TPM/Secure Enclave)`, `LOGIN-01` Jacobson (*dati biometrici*) | Login diretto passwordless a massimo livello oppure *Step-Up Authentication*; **obbligatorio per operazioni distruttive/critiche on-chain** (es. revoca certificato `POST /api/v1/certificates/{certHash}/revoke` quando l'account ha una Passkey attiva, ed estendibile a policy future più restrittive). |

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
1. **Validazione Pre-Flight Manifest & Lockfile (`MC-CLU-SBOM-01`)**: controlla che le dipendenze dichiarate usino versioni esatte/lockfile (rifiutando range aperti `>=`, `^`, `~`, `*` in manifest privi di lockfile e restituendo l'elenco preciso dei pacchetti da fissare).
2. **Generazione CycloneDX 1.6 JSON + Vendored-Code Check (`AC-INT-SBOM-01`)**: genera lo SBOM canonico con commit SHA e timestamp (`MC-CLU-SBOM-02`) e rileva file di terze parti copiati tramite hash SHA-256.
3. **Scansione Vulnerabilità Note (CVE) con Trivy (`Analyze SBOM vulnerabilities`)**: verifica le componenti dello SBOM contro il DB CVE; se il pre-flight lockfile fallisce o emergono CVE `HIGH`/`CRITICAL` nelle dipendenze, `sbomVerdict` risulta `FAIL` (bloccando la certificazione nel Monitor/Oracle con motivazione dettagliata al Developer).

---

### 1.5 Notifiche GUI su Aggiornamento Analizzatori (allineato a i\*)
Implementiamo il flusso previsto in [use-cases.lonestar.json](./iStar%20model/cases/use-cases.lonestar.json) (`Notify security update` $\to$ `Mark existing Certificates to re-verify` $\to$ `Send in-app re-verification notification`):
1. **Tracciamento versione/regole**: ogni analizzatore (`sbom-gen`, `sast-analyzer`, `dast-analyzer`, `llm-analyzer`) espone in `/healthz` e nelle proprie attestazioni `engineVersion` e `rulesetHash` (registrati anche in `AnalyzerSummary` dentro `CertificateDocument`).
2. **Rilevamento aggiornamenti in `oracle`**: `certificate-db` mantiene la tabella `analyzer_versions`. All'avvio e periodicamente nel watchdog (o tramite endpoint interno di sync), se `oracle` rileva una nuova `engineVersion` o `rulesetHash` per almeno un analizzatore:
   - Marca off-chain i certificati attivi (`revoked = FALSE AND expires_at > NOW()`) generati con regole precedenti impostando `needs_reverification = TRUE` e `reverification_reason` (**senza toccare `raw_json` e senza revocarli on-chain**).
   - Inserisce una riga in `developer_notifications` per ogni `DEVELOPER` proprietario dei repository coinvolti.
3. **Notifica in-app nella Web UI (`Track 2`)**: il Gateway espone `GET /api/v1/notifications` e `POST /api/v1/notifications/{notificationId}/read`; la dashboard Developer mostra il badge/banner con i repository da ri-verificare e un bottone rapido per rilanciare `prepare` sul repository aggiornato.

---

### 1.6 Durata Certificati Fissata a 90 Giorni (3 Mesi)
- **On-Chain ([CertificateRegistry.sol](../src/contracts/src/CertificateRegistry.sol))**: introduzione di `uint64 public constant MAX_VALIDITY_DURATION = 90 days;` e validazione in `registerCertificate` (`expiresAt > block.timestamp && expiresAt <= block.timestamp + MAX_VALIDITY_DURATION`).
- **Off-Chain (`oracle` + `monitor`)**: `CERT_VALIDITY_DAYS=90` (`expiresAt = issuedAt + 90 days`), verificato in `EnforceSafety` e dal reaper periodico (`CERTIFIED -> EXPIRED` al superamento dei 90 giorni).

---

### 1.7 Besu QBFT Deterministico (Zero Rigenerazioni tra `push` / `pull` / `test`)
- **Causa risolta**: finora [setup.sh](../deploy/scripts/setup.sh) generava 4 chiavi casuali in `deploy/besu/nodes/` (ignorata da Git) e **sovrascriveva** [genesis.json](../deploy/besu/genesis.json) (tracciato da Git), disallineando validatori e volumi Docker a ogni pull/push tra colleghi.
- **Nuova strategia deterministica**:
  1. In `setup.sh` le 4 coppie di chiavi dev dei validatori (`deploy/besu/nodes/node-1..4/{key,key.pub}`) e le chiavi dev `ORACLE_SIGNER_PRIVATE_KEY` / `REVOKER_SIGNER_PRIVATE_KEY` vengono derivate **deterministicamente** tramite Python/OpenSSL da un seed fisso di sviluppo locale della rete privata (`chainId: 13370`).
  2. `deploy/besu/genesis.json` viene committato **una sola volta** con l'`extraData` QBFT esatto di quei 4 validatori deterministici, e `setup.sh` **non sovrascrive mai più `genesis.json`**.
  3. `deploy/besu/nodes/` resta in [.gitignore](../.gitignore) (nessuna chiave privata committata, `gitleaks` sempre verde), ma tutti e 4 i componenti del team ottengono gli stessi identici validatori, lo stesso `BESU_BOOTNODE_ENODE` e lo stesso `CERTIFICATE_REGISTRY_ADDRESS`.
  4. In [.githooks/pre-push](../.githooks/pre-push) sostituiamo `--pull=always` con `--pull=missing` per velocizzare i push e consentire il lavoro anche offline, e assicuriamo in `setup.sh` la creazione dei certificati mTLS anche per `zk-prover` e `zk-notary`.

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

## 4. Checklist Esecutiva della Fase 0 (Sblocco del Team)

- [ ] **Besu & Git Hooks**: aggiornare [setup.sh](../deploy/scripts/setup.sh) per derivazione deterministica delle chiavi dev Besu, fissare [genesis.json](../deploy/besu/genesis.json) definitivo e sostituire `--pull=always` in [.githooks/pre-push](../.githooks/pre-push).
- [ ] **Schemi condivisi & SQL**: aggiornare [types.go](../src/services/pkg/schema/types.go), [init-identity.sh](../deploy/postgres/init-identity.sh) e [init-cert.sh](../deploy/postgres/init-cert.sh) con WebAuthn (`AAL1`/`AAL2`), campi SBOM CVE/lockfile e tabelle `analyzer_versions` / `developer_notifications`.
- [ ] **Documentazione & Contratti API**: correggere tutti i link rotti e riallineare [architecture.md](./development/architecture.md), [database.md](./development/database.md), [api-contracts.md](./development/api-contracts.md), [openapi.yaml](./development/openapi.yaml), [openapi-internal.yaml](./development/openapi-internal.yaml) e [work-division.md](./development/work-division.md).
- [ ] **Smart Contract Base (Track 1)**: aggiungere `MAX_VALIDITY_DURATION = 90 days` in [CertificateRegistry.sol](../src/contracts/src/CertificateRegistry.sol) e preparare lo scheletro di `TLSNotaryZKTLSAdapter.sol`.
