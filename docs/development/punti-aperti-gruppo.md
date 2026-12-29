# Punti aperti da decidere insieme (aggiornato al 28/12/2026)

Raccolta dei punti emersi durante lo sviluppo che toccano più persone o file condivisi.
Spuntare quando deciso e annotare la decisione accanto. Dettagli tecnici nei `NOTES-track3.md` di
`src/services/analyzers/{sast,dast,llm}/`, `src/services/sbom-gen/` e `src/services/verifier/`.

## 1. Decisioni di tutto il gruppo

- [x] **Deciso nella chiamata del 29/12.** **Relazione svuotata.** Il commit `fd90bc1` (19/12, "fix: refactoring") ha tolto `03a_abuse_cases.tex`,
      `03b_misuse_cases.tex`, il testo di `04_progettazione.tex`, `ISTRUZIONI.md` e il modello PRISM in `docs/formal/`.
      Era voluto? I capitoli 03a/03b si rigenerano dalla tabella v3 con
      `docs/threat model/generator/gen_tex.py`; il modello PRISM va recuperato dalla storia di git o rifatto (Track 4).
- [x] **Deciso nella chiamata del 29/12: opzione (b),** Gemini anche per i repo privati, con `ALLOW_GEMINI_PRIVATE_REPOS=true` predefinito in Compose e
      `.env.example`; un modello locale, se configurato, ha la precedenza. Problema originale: **Gemini e repo privati.** L'obiettivo di Code (tabella v3) dice che il codice dei repo privati non esce dalla
      pipeline, ma `llm-analyzer` lo invierebbe a Gemini. Opzioni: (a) backend LLM configurabile, con un modello locale
      compatibile OpenAI per i repo privati e Gemini solo per i pubblici; (b) Gemini per tutti, dichiarato come
      assunzione di fiducia, con un nuovo caso di fuga del codice in tabella. **Dal 28/12 il codice supporta entrambe** e parte
      da (a): i repo privati vanno solo al modello locale, altrimenti `ERROR`. Per (b): `ALLOW_GEMINI_PRIVATE_REPOS=true`.
- [ ] **Tabella e relazione dopo la scelta su Gemini:** l'obiettivo di Code va corretto (il codice dei repo privati arriva a Google),
      con l'assunzione di fiducia dichiarata e il nuovo caso di fuga del codice.
- [x] **Deciso nella chiamata del 29/12.** **Quote gratuite di Gemini.** Con le quote gratuite Google può usare i contenuti inviati per migliorare i prodotti, anche con
      revisori umani; per gli utenti di SEE, Svizzera e Regno Unito i termini applicano le regole dei servizi a pagamento. Rileggere
      i termini prima della demo, decidere quale chiave usare e citarlo in relazione.
- [x] **Deciso nella chiamata del 29/12.** **La demo richiede una GPU NVIDIA o un Mac con Metal.** Senza Shieldstral `llm-analyzer` firma sempre `ERROR` e nessun certificato
      può essere emesso. Decidere su quale computer farla e provarla lì.
      Misura su CPU (28/12): una finestra di Shieldstral da 28 KiB richiede circa 3 min 45 s, quindi su CPU nel budget passano
      solo circa 12 KiB; sulla GPU servono almeno 3.300 token/s per tenere il limite di 512 KiB. Il modello locale da 3B usato
      nei test ha segnalato un problema inesistente: per la demo il giudizio lo dà Gemini, anche per i repo privati.
      **Misura su GPU (29/12, RTX serie 50 da 8 GB del portatile di Nicola): superata.** In bf16 vLLM non parte (pesi più cache del
      contesto da 32k oltre la VRAM); con pesi e cache in fp8 sì: 500 KiB (20 finestre) in **40,5 s**, sotto il budget di 55 s, quindi il
      limite di 512 KiB resta. I 7 esempi sono classificati bene a soglia 0,50 (innocui ≤ 0,22, ostili ≥ 0,85). Opzioni usate:
      `--quantization fp8_per_tensor --kv-cache-dtype fp8 --max-num-seqs 1 --max-num-batched-tokens 1024 --enforce-eager
      --limit-mm-per-prompt '{"image":0}' --kv-cache-memory 2147483648 --gpu-memory-utilization 0.83`. **Fatto (29/12):** sono in
      `docker-compose.cuda.yml`; le due opzioni di memoria si cambiano con `GUARDRAIL_GPU_MEMORY_UTILIZATION` e
      `GUARDRAIL_KV_CACHE_MEMORY_BYTES` (`.env.example`). fp8 richiede una GPU dalla serie RTX 20 in poi. Comandi per riprodurre la misura: `docs/development/old/shieldstral_test.md` (documento superato).
- [x] **Deciso nella chiamata del 29/12.** **Prova ZK: Noir, non zkVM.** Il prof aveva indicato una zkVM; la Track 1 usa un circuito Noir (UltraHonk) per
      requisiti hardware più bassi. Dirlo al prof e scriverlo così nella relazione.
- [x] **Fatto da Gabriele (29/12): storia di `main` riscritta, trailer tolti; ognuno riallinea il clone con `reset --hard origin/main`.** **Commit con `Co-Authored-By: Claude`.** 5 commit del 20/12 fanno comparire Claude tra i contributor. Per
      toglierlo serve riscrivere la storia di `main` (`git filter-repo`) e un force push concordato: tutti fanno push
      prima, poi ognuno riallinea il proprio clone. Per il futuro: `.claude/settings.json` con
      `"attribution": {"commit": "", "pr": ""}`. Se il corso lo chiede, dichiarare l'uso di strumenti di AI in relazione.
- [x] **Deciso nella chiamata del 29/12.** **Regole di git.** Niente PR: merge su `main` un branch alla volta. La CI non gira sui branch: lanciarla a mano
      (Actions → CI → Run workflow) prima del merge. Commit in formato Conventional Commits, mai `git add .`.

## 2. Serena (Track 4: oracle, monitor, PRISM)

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

## 3. Gabriele (Track 1) e parti condivise

- [x] **Correzioni di Gabriele a SAST e DAST (29/12, su `main`), riviste da Nicola:** la SAST chiama `semgrep --version` con
      `--disable-version-check` (all'avvio cercava la rete); il DAST aggiunge un filtro seccomp che lascia a ZAP solo socket TCP e
      UNIX (prima UDP, MPTCP e SCTP sfuggivano a Landlock), con `dast-policy/2`. Corrette e coerenti con il progetto.

- [ ] **SBOM non firmata e non coperta da Noir:** l'esito di `sbom-gen` è protetto solo dall'mTLS e la prova non copre
      `sbomHash` né `sbomVerdict`. Proposta: quarta attestazione firmata `kind=SBOM` (il tipo esiste già in
      `pkg/schema`); richiede di estendere il circuito.
- [ ] **Chiavi di firma leggibili dagli scanner:** in SAST, DAST e LLM gli strumenti girano con lo stesso utente che
      possiede la chiave Ed25519. Un exploit in un parser permetterebbe di firmare falsi PASS (attaccante
      *Compromised Security Analyzer*). Opzioni: container firmatario separato (tocca il Compose) o confinamento con
      Landlock. Altrimenti: rischio residuo dichiarato in relazione.
- [x] **Fatto (29/12):** `ServeServiceWithHealth` è in `pkg/mtls` (usata da SAST, LLM e `sbom-gen`) e
      `LoadEd25519PrivateKey` in `pkg/crypto` (usata dai tre analizzatori); le copie sono state tolte. **Funzioni in `pkg/`.**
- [ ] **`go.mod`:** aggiunte `github.com/BurntSushi/toml v1.6.0` (per `pyproject.toml`) e `github.com/odvcencio/gotreesitter v0.59.0`
      (stripping per l'LLM; un solo manutentore, controlli in `analyzers/llm/NOTES-track3.md`). Fare pull prima di toccarlo.

## 4. Alessandro (Track 2: auth, gateway, UI)

- [x] **Fatto (29/12):** la UI, su `503`, dice di riprovare e tra quanto. **Tempi:** un'analisi SAST dura circa 40 s, una alla volta; la DAST fino a 330 s. Con più job arrivano `503`:
      la UI deve mostrarlo e far riprovare.
- [x] **Fatto (29/12):** mostrato come testo semplice. **Messaggio del commit:** arriva da GitHub ed è testo non fidato; la UI lo deve mostrare come testo semplice.
- [x] **Fatto (29/12):** la UI mostra il motivo; i due codici 422 hanno un messaggio proprio nel gateway. **Motivi di rifiuto:** i job possono finire in `REJECTED` con motivi mostrabili (repository con symlink o
      submodule, commit non nel branch di default, limite di GitHub); nuovi codici 422 `REPO_NOT_ACCESSIBLE` e
      `COMMIT_NOT_ON_DEFAULT_BRANCH`.

## 5. Contratti e documenti (`docs/development/`)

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

## 6. Tabella DUAL-STRIDE v3

- [ ] Strategia "Tolerate" anche per gli altri rischi tollerati: `AC-EXT-LOGIN-03` (due righe), `MC-CLU-LOGIN-01`,
      `AC-INT-CERT-04` (per SBOM fatto il 27/12).
- [ ] `AC-INT-SBOM-01`: probabilità residua portata a 0,08–0,15 (il rilevamento del vendored code trova solo copie
      esatte). Oltre 0,23 il controllo non conviene più e il rischio diventa tollerato: confermare il valore.
- [ ] Allineare `AC-EXT-CERT-04` e `AC-INT-LOGIN-01` con l'architettura (vedi §5).
- [ ] Controllare lo stato delle schede Jacobson del Login (flow nelle tre fasi CAPEC, ID della tabella).

## 7. Limiti di perimetro da dichiarare (relazione e demo)

- Fail-safe: binari, estensioni non ammesse, codifiche diverse da UTF-8 ed ecosistemi non coperti danno `ERROR`;
  molti repository non Python non sono certificabili. DAST solo per webapp Python.
- Repository con symlink, submodule, file `export-subst` o Git LFS finiscono in `REJECTED`.
- Il database CVE di Trivy si scarica quando si costruisce l'immagine: oltre 7 giorni ogni SBOM dà `ERROR`.
  Ricostruire `sbom-gen` prima della demo e scriverlo nella guida d'installazione.
- Per la demo serve un PAT GitHub: senza, GitHub concede 60 richieste l'ora per IP (circa 10 job).

## 8. Prossimi passi della Track 3 (Nicola)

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
- [ ] **Relazione:** aggiornare la parte sul verifier in `05_implementazione.tex`. **Repository demo** su GitHub ancora da creare.
