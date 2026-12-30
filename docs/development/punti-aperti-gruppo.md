# Punti aperti da decidere insieme (aggiornato al 28/12/2026)

## 1. Serena (Track 4: oracle, monitor, PRISM)

- [x] **Fatto (29/12):** `FinalizeCertification` passa a `CERTIFIED` solo da `MONITOR_CHECK` e il watchdog non tocca più quello stato. Problema originale: **⚠ PRIMO PUNTO: un job rifiutato dal watchdog può diventare `CERTIFIED`.** `FinalizeCertification` (`oracle/store.go`) fa
      `UPDATE jobs SET state = 'CERTIFIED' … WHERE job_id = $3` senza ricontrollare lo stato. Se il watchdog porta il job a `REJECTED`
      mentre `attest` è fermo su prova o ancoraggio, la finalizzazione lo riporta a `CERTIFIED`: la garanzia del monitor
      (`EnforceGuarantee`) si aggira. Serve `AND state = 'MONITOR_CHECK'` (o lo stato atteso) con controllo delle righe aggiornate, e una
      decisione su cosa fare del certificato già ancorato on-chain. Trovato leggendo il codice, non riprodotto.
- [ ] **Ancoraggio del primo job dopo l'avvio (29/12, Serena e Gabriele):** in un giro di `verifier/integration/run.sh` il primo job
      con tutte le analisi `PASS` è finito con `502` del monitor, `wait transaction receipt: context deadline exceeded`; i due job
      successivi sono stati certificati. Probabile prima transazione lenta su una catena appena avviata (o nonce): da verificare con i log di
      monitor e Besu (`IT_KEEP=1` lascia lo stack acceso). Il job era rimasto aperto: ora lo chiude il riconciliatore
      (punto seguente), la causa del ritardo resta da trovare.
- [x] **Fatto (29/12):** i rifiuti li registra l'oracle con il loro motivo, e un job con esito incerto resta in `MONITOR_CHECK` finché non lo chiude il riconciliatore. Problema originale: **Job fermo dopo un `502` di `attest`.** Da `PROVING` in poi la `PATCH` a `REJECTED` del verifier riceve `409`: se prova o
      ancoraggio falliscono, il job resta aperto fino al watchdog, che scrive "timeout" invece del motivo vero. Dovrebbe chiuderlo l'oracle.
- [x] **Fatto (29/12):** portato a 180 s. Problema originale: **`HTTP_WRITE_TIMEOUT` dell'oracle (120 s) è minore di prover (75 s) + monitor (65 s):** la risposta di `attest` può perdersi anche
      se il certificato è stato emesso. Il verifier non ripete la chiamata.
- [x] **Fatto (29/12):** il `sourceDigest` si confronta quando il job ne ha già uno salvato. Problema originale: **`jobMatchesStored` non confronta il `sourceDigest`** della richiesta con quello salvato nel job (il verifier manda sempre quello
      salvato, ma il controllo sarebbe di difesa in profondità).
- [ ] **Motivi di rifiuto dell'oracle in inglese** (per esempio `Analyzer LLM verdict is ERROR (PASS required)`), quelli del verifier in
      italiano: scegliere una lingua per la UI.
- [x] **Timeout dalla conferma (29/12, `feat/track4`):** il watchdog dell'oracle conta `MONITOR_ANALYSIS_TIMEOUT` da
      `details.confirmedAt` (fallback `created_at`). **Lo scrive l'oracle** alla transizione verso `FETCHING` e ignora un valore del client
      (`mergeJobDetails`): il verifier quindi non lo manda. Contratti corretti.
- [x] **Fatto (29/12):** 900 s in Compose e `.env.example` (il `deploy/.env` locale va aggiornato a mano); il commento "5m" nel modello PRISM è rimasto. Problema originale: **`MONITOR_ANALYSIS_TIMEOUT` è ancora 300 s** (Compose e `.env.example`): la pipeline completa può superarlo (SAST fino a
      200 s, DAST fino a circa 330 s, LLM fino a 150 s, più download, prova ZK e ancoraggio). **Proposta: 900 s.** Nel giro
      completo (29/12, repository di un file, senza GPU) un job dura da 22 a 46 s, quindi i 300 s bastano per i repository piccoli; nel
      caso peggiore i limiti dei servizi sommano circa 560 s, e di più con un secondo job in coda. Vanno cambiati insieme Compose,
      `.env.example` e il commento "5m" nel modello PRISM. Finché resta 300 s conviene `MAX_CONCURRENT_JOBS=1`.
- [x] **`feat/track4` è su `main`** (29/12, `0726eb3`).
- [x] **Proprietà dei job (29/12):** `GET /v1/jobs/{jobId}` controlla `?userId=` e `PATCH` risponde `409` alle transizioni non
      valide. Testo originale: `JobDetail` non contiene `userId`, quindi il verifier non può controllare il proprietario.
      L'oracle deve applicare il filtro quando riceve `?userId=`, altrimenti un utente può confermare o annullare i job
      altrui. Anche `PATCH /v1/jobs/{jobId}` deve rifiutare con 409 le transizioni di stato non valide.
- [x] **`CONFIRMATION_TTL` (29/12):** ora arriva anche al verifier nel Compose, insieme a `MONITOR_ANALYSIS_TIMEOUT` (stessi default).
- [ ] **`reportHashSha256`:** nella SAST ora copre anche i finding normalizzati (JSON canonico). Oracle e monitor lo
      verificano? Va allineato il testo dei contratti.
- [x] **Fatto (29/12):** la tabella resta immutabile; le versioni del motore SBOM sono in `certificates.metadata` e il verdetto mostrato per un job viene da `jobs.details`. Problema originale: **Tabella `sboms`:** `ON CONFLICT (sbom_hash_sha256) DO NOTHING` conserva l'esito della prima verifica; poiché la
      SBOM è deterministica, una riverifica con un database CVE più recente non aggiorna verdetto e metadati.

- [x] **Versione del modello LLM (29/12):** il verifier legge `/healthz` (all'avvio e ogni 10 minuti); `llm-analyzer` omette
      `engineVersion` finché il modello non ha risposto, così un riavvio non segna i certificati. Testo originale: Gemini e il modello
      locale riportano `engineVersion` diversi. Il sync deve leggere `/healthz` di
      `llm-analyzer` (sempre lo stesso backend), non le attestazioni, altrimenti a ogni job i certificati risultano da riverificare.

## 2. Gabriele (Track 1) e parti condivise

- [x] **Correzioni di Gabriele a SAST e DAST (29/12, su `main`), riviste da Nicola:** la SAST chiama `semgrep --version` con
      `--disable-version-check` (all'avvio cercava la rete); il DAST aggiunge un filtro seccomp che lascia a ZAP solo socket TCP e
      UNIX (prima UDP, MPTCP e SCTP sfuggivano a Landlock), con `dast-policy/2`. Corrette e coerenti con il progetto.

- [x] **Fatto (29/12, `feat/sbom-attestation`): SBOM firmata e coperta da Noir.** `sbom-gen` firma una quarta attestazione
      `kind=SBOM`; circuito e contratto accettano solo lo `sbomHash` firmato, con verdetto `PASS`. Dopo il merge: rilanciare
      `setup.sh`, ricostruire le immagini e ricreare `certificate-db` (nuovo valore ammesso in `analyzer_attestations.kind`).
- [ ] **Chiavi di firma leggibili dagli scanner:** in SAST, DAST, LLM e `sbom-gen` gli strumenti girano con lo stesso utente che
      possiede la chiave Ed25519. Un exploit in un parser permetterebbe di firmare falsi PASS (attaccante
      *Compromised Security Analyzer*). Opzioni: container firmatario separato (tocca il Compose) o confinamento con
      Landlock. Altrimenti: rischio residuo dichiarato in relazione.
- [x] **Fatto (29/12):** `ServeServiceWithHealth` è in `pkg/mtls` (usata da SAST, LLM e `sbom-gen`) e
      `LoadEd25519PrivateKey` in `pkg/crypto` (usata dai tre analizzatori); le copie sono state tolte. **Funzioni in `pkg/`.**
- [ ] **`go.mod`:** aggiunte `github.com/BurntSushi/toml v1.6.0` (per `pyproject.toml`) e `github.com/odvcencio/gotreesitter v0.59.0`
      (stripping per l'LLM; un solo manutentore, controlli in `analyzers/llm/NOTES-track3.md`). Fare pull prima di toccarlo.

## 3. Alessandro (Track 2: auth, gateway, UI)

- [x] **Fatto (29/12):** la UI, su `503`, dice di riprovare e tra quanto. **Tempi:** un'analisi SAST dura circa 40 s, una alla volta; la DAST fino a 330 s. Con più job arrivano `503`:
      la UI deve mostrarlo e far riprovare.
- [x] **Fatto (29/12):** mostrato come testo semplice. **Messaggio del commit:** arriva da GitHub ed è testo non fidato; la UI lo deve mostrare come testo semplice.
- [x] **Fatto (29/12):** la UI mostra il motivo; i due codici 422 hanno un messaggio proprio nel gateway. **Motivi di rifiuto:** i job possono finire in `REJECTED` con motivi mostrabili (repository con symlink o
      submodule, commit non nel branch di default, limite di GitHub); nuovi codici 422 `REPO_NOT_ACCESSIBLE` e
      `COMMIT_NOT_ON_DEFAULT_BRANCH`.

## 4. Contratti e documenti (`docs/development/`)

- [ ] `api-contracts.md` §3.3/§3.4: `--network=none` non è esatto, SAST e SBOM stanno su `verifier-net` (interna).
- [x] `openapi-internal.yaml` (29/12): aggiunta la risposta `503` per `/v1/analyze/sast` e `/v1/sbom/generate`.
- [x] `api-contracts.md` §3.2, §3.3, §3.8 (29/12): ordine della pipeline, ritentativi, `confirmedAt` scritto dall'oracle, `/healthz` di
      `sbom-gen` con le versioni.
- [ ] **Dopo il pull rilanciare `./deploy/scripts/setup.sh`:** un `deploy/.env` senza `ORACLE_ADDRESS` ferma `contract-deployer`, e con
      lui oracle e monitor.
- [x] **Fatto (29/12):** aggiunti in §3.2 e nella tabella dei codici. `api-contracts.md` §3.2: aggiungere la regola "solo commit raggiungibili dal branch di default" e i due codici 422.
- [x] `LLMAnalysisRequest` (`pkg/schema`, 28/12): porta `repoVisibility`, l'attestazione SAST e `rawReportJson`; tolti `sastFindings` e
      `sastVerdict`. Body fino a 16 MiB, guardrail assente → `ERROR` firmato (via `502 GUARDRAIL_ERROR` e `422`). Il report SAST elenca i
      file con il loro SHA-256 (`sast-policy/5`). Aggiornati `api-contracts.md` §3.4/§3.6 e `openapi-internal.yaml`.
- [ ] **Compose, `llm-analyzer` (28/12):** tolto il volume `job-snapshots`, aggiunti `keys/pub/sast.pub`, le variabili `LOCAL_LLM_*` e
      `ALLOW_GEMINI_PRIVATE_REPOS`, `mem_limit`. Dopo il pull aggiornare il proprio `deploy/.env` da `.env.example`.
- [ ] `architecture.md` e LLM: client Gemini in `net/http` invece dell'SDK `genai`; Tree-sitter in Go puro per Python, JavaScript,
      TypeScript e Bash (non "language-agnostic"); backend locale; `llm-analyzer` non legge più gli snapshot (§5.3).
- [ ] `architecture.md`: versioni di Syft (`v1.58.0`) e Trivy (`0.77.0`); riga `AC-INT-SBOM-01` (il codice vendored è
      solo un avviso); `AC-EXT-CERT-04` (la tabella sceglie C2, l'architettura implementa C1); `AC-INT-LOGIN-01` (TPM
      sostituito da chiave confinata nel container).
- [ ] **Gabriele, `architecture.md` e DAST:** `dast-target` non ha più il volume `job-snapshots` (lo snapshot arriva via
      tar da `dast-analyzer`) e si riavvia a ogni job. Aggiornare la §5.3 (trust model) e lo schema delle reti (la
      freccia `DAST -> DASTTarget` ora porta anche lo snapshot). File non toccato dalla Track 3.
- [ ] Frontespizio LaTeX: il nome del corso contiene una `&` non protetta (va scritta `\&`).
- [ ] **Immagini della relazione** (28/12): vanno in `docs/latex/immagini/`, una sottocartella per argomento (per PRISM
      `docs/latex/immagini/prism/`), PNG con nomi senza spazi. La cartella oggi non è nel repo: manca anche
      `immagini/logo-univpm.png`, usato dal frontespizio. Modello e proprietà PRISM (`.pm`, `.pctl`, cancellati da `fd90bc1`)
      ed eventuali risultati esportati vanno in `docs/formal/`.

## 5. Tabella DUAL-STRIDE v3

- [ ] Strategia "Tolerate" anche per gli altri rischi tollerati: `AC-EXT-LOGIN-03` (due righe), `MC-CLU-LOGIN-01`,
      `AC-INT-CERT-04` (per SBOM fatto il 27/12).
- [ ] `AC-INT-SBOM-01`: probabilità residua portata a 0,08–0,15 (il rilevamento del vendored code trova solo copie
      esatte). Oltre 0,23 il controllo non conviene più e il rischio diventa tollerato: confermare il valore.
- [ ] Allineare `AC-EXT-CERT-04` e `AC-INT-LOGIN-01` con l'architettura (vedi §5).
- [ ] **Decisioni del 29/12 da riportare in tabella:** (a) Gemini riceve anche i repository privati se non c'è un modello locale
      (`ALLOW_GEMINI_PRIVATE_REPOS=true` predefinito): l'obiettivo di riservatezza di *Code* va corretto o la fuga verso Google va
      aggiunta come rischio accettato/trasferito; (b) la SBOM ora è firmata e verificata nella prova Noir: aggiornare
      `AC-EXT-SBOM-01`/`AC-EXT-CERT-02` se ne citano i limiti.
- [ ] Controllare lo stato delle schede Jacobson del Login (flow nelle tre fasi CAPEC, ID della tabella).

## 6. Limiti di perimetro da dichiarare (relazione e demo)

- Fail-safe: binari, estensioni non ammesse, codifiche diverse da UTF-8 ed ecosistemi non coperti danno `ERROR`;
  molti repository non Python non sono certificabili. DAST solo per webapp Python.
- Repository con symlink, submodule, file `export-subst` o Git LFS finiscono in `REJECTED`.
- Il database CVE di Trivy si scarica quando si costruisce l'immagine: oltre 7 giorni ogni SBOM dà `ERROR`.
  Ricostruire `sbom-gen` prima della demo e scriverlo nella guida d'installazione.
- Per la demo serve un PAT GitHub: senza, GitHub concede 60 richieste l'ora per IP (circa 10 job).

## 7. Prossimi passi della Track 3 (Nicola)

- [x] **DAST: isolamento risolto (28/12).** `dast-target` non monta più il volume degli snapshot: `dast-analyzer`
      verifica il `sourceDigest` e gli invia solo lo snapshot del job. Dopo ogni job il container esce e Docker lo
      riavvia pulito: `restart: unless-stopped` nel Compose fa parte della protezione e non va tolto.
      Nuovi endpoint interni: `GET /v1/sandbox/status`, `PUT /v1/sandbox/{jobId}/snapshot`; `start` non riceve più
      `snapshotPath`. L'API verso il verifier non cambia. Dettagli in `src/services/analyzers/dast/NOTES-track3.md`.
      Limiti: solo Python 3.12 e i framework dell'immagine; database o variabili proprie danno `ERROR`; niente pagine
      dietro login; un job alla volta, fino a circa 4 minuti.
- [ ] **DAST, per tutti:** `dast-analyzer` parte solo se il kernel di Docker offre Landlock (ABI 4, Linux 6.7). Provato
      solo su WSL2: chi usa macOS o Linux controlli il log; `ALLOW_UNCONFINED_ZAP=true` lo fa partire senza protezione.
- [x] **DAST, tempi (29/12: il verifier attende 335 s e ritenta su `502` e `503`; il timeout del monitor è a 900 s, §2):** una DAST può durare fino a circa 330 s (coda compresa); il client
      deve attendere almeno 330 s e ritentare su `502` e `503`. Il timeout del monitor va alzato di conseguenza (§2).
- [x] **DAST, contratti (28/12):** `api-contracts.md` §3.5/§3.5.1 e `openapi-internal.yaml` aggiornati con i nuovi
      endpoint di `dast-target` e la tabella del verdetto (High → `FAIL`; app non avviabile, dipendenza assente o
      scansione incompleta → `ERROR` firmato). Nel Compose: limiti `mem_limit`/`pids_limit`/`cpus` su `dast-target` e
      `dast-analyzer`, `/tmp` più grandi.
- [x] **LLM (28/12):** `llm-analyzer` completo e provato con modelli locali su CPU. Supporta Python, JavaScript, TypeScript e Bash; ogni
      altro sorgente dà `ERROR`.
- [x] **LLM con Gemini vero (29/12):** funziona dopo due correzioni (schema accettato da Gemini, `503` del modello come errore temporaneo).
- [x] **Verifier parte 2 (29/12):** pipeline completa fino a `POST /v1/oracle/attest`, sync delle versioni, visibilità del repo letta da
      GitHub. Provata in Compose con i servizi veri (`src/services/verifier/integration/run.sh`): senza GPU il job finisce in
      `REJECTED` perché l'LLM dà `ERROR`, come previsto.
- [x] **Giro `CERTIFIED` provato (29/12):** con Gemini e Shieldstral sulla RTX, `verifier/integration/run.sh` con `IT_GPU=1` ha emesso
      i primi certificati (prova Noir e ancoraggio su Besu, circa 55 s per job). Comandi in `src/services/verifier/NOTES-track3.md`.
- [x] **Secondo giro `CERTIFIED` (29/12), su un'altra GPU:** analizzatori, `oracle`, prover Noir, `monitor` e Besu a 4 nodi veri, Shieldstral e
      un modello di giudizio locale e un GitHub finto (`src/services/verifier/integration`): due job `CERTIFIED` in 35 s e
      43 s, poi un certificato revocato on-chain tramite l'oracle. Comandi in `src/services/verifier/NOTES-track3.md`.
- [x] **Relazione (30/12):** sezioni di analizzatori e verifier allineate al push di Gabriele del 29/12 (limiti 500 MiB/100.000 file,
      LLM a 2 MiB e 360 s, SBOM firmata, Gemini anche per i privati senza modello locale, timeout 900 s).
- [ ] **Repository demo** su GitHub ancora da creare.
- [ ] **Revisione del push del 29/12 sulla Track 3 (Nicola, 30/12): corretto e coerente, tre dettagli.**
      (1) SAST: `HTTP_WRITE_TIMEOUT` è salito a 330 s ma `analysisTimeout` in `sast/handler.go` è rimasto 200 s (e il commento cita
      ancora 210 s): con i nuovi limiti di 500 MiB i repository grandi danno `ERROR` dopo 200 s. Se si vuole sfruttare il nuovo tempo,
      portarlo a circa 320 s. (2) Caso peggiore del verifier: SAST 335 s + LLM 380 s + 190 s riservati ad `attest` = 905 s, oltre i
      885 s utili con `MONITOR_ANALYSIS_TIMEOUT=900s`: un job lentissimo viene rifiutato per tempo (fail-closed). Volendo, 960 s.
      (3) Guardrail a 2 MiB con 200 s: dalla misura a 500 KiB (40,5 s) servono circa 165 s sulla RTX da 8 GB, da misurare con
      `PAYLOAD_KIB=2000` (comandi in `docs/development/old/shieldstral_test.md`).
