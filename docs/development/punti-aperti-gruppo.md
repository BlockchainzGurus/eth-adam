# Punti aperti da decidere insieme (aggiornato al 28/12/2026)

Raccolta dei punti emersi durante lo sviluppo che toccano più persone o file condivisi.
Spuntare quando deciso e annotare la decisione accanto. Dettagli tecnici nei `NOTES-track3.md` di
`src/services/analyzers/{sast,dast,llm}/`, `src/services/sbom-gen/` e `src/services/verifier/`.

## 1. Decisioni di tutto il gruppo

- [ ] **Relazione svuotata.** Il commit `fd90bc1` (19/12, "fix: refactoring") ha tolto `03a_abuse_cases.tex`,
      `03b_misuse_cases.tex`, il testo di `04_progettazione.tex`, `ISTRUZIONI.md` e il modello PRISM in `docs/formal/`.
      Era voluto? I capitoli 03a/03b si rigenerano dalla tabella v3 con
      `docs/threat model/generator/gen_tex.py`; il modello PRISM va recuperato dalla storia di git o rifatto (Track 4).
- [ ] **Gemini e repo privati.** L'obiettivo di Code (tabella v3) dice che il codice dei repo privati non esce dalla
      pipeline, ma `llm-analyzer` lo invierebbe a Gemini. Opzioni: (a) backend LLM configurabile, con un modello locale
      compatibile OpenAI per i repo privati e Gemini solo per i pubblici; (b) Gemini per tutti, dichiarato come
      assunzione di fiducia, con un nuovo caso di fuga del codice in tabella. **Dal 28/12 il codice supporta entrambe** e parte
      da (a): i repo privati vanno solo al modello locale, altrimenti `ERROR`. Per (b): `ALLOW_GEMINI_PRIVATE_REPOS=true`.
- [ ] **Quote gratuite di Gemini.** Con le quote gratuite Google può usare i contenuti inviati per migliorare i prodotti, anche con
      revisori umani; per gli utenti di SEE, Svizzera e Regno Unito i termini applicano le regole dei servizi a pagamento. Rileggere
      i termini prima della demo, decidere quale chiave usare e citarlo in relazione.
- [ ] **La demo richiede una GPU NVIDIA o un Mac con Metal.** Senza Shieldstral `llm-analyzer` firma sempre `ERROR` e nessun certificato
      può essere emesso. Decidere su quale computer farla e provarla lì; per i repo privati serve anche un modello locale.
      Misura su CPU (28/12): una finestra di Shieldstral da 28 KiB richiede circa 3 min 45 s, quindi su CPU nel budget passano
      solo circa 12 KiB; sulla GPU servono almeno 3.300 token/s per tenere il limite di 512 KiB. Il modello locale da 3B usato
      nei test ha segnalato un problema inesistente: per la demo con repo privati serve un modello più capace.
- [ ] **Prova ZK: Noir, non zkVM.** Il prof aveva indicato una zkVM; la Track 1 usa un circuito Noir (UltraHonk) per
      requisiti hardware più bassi. Dirlo al prof e scriverlo così nella relazione.
- [ ] **Commit con `Co-Authored-By: Claude`.** 5 commit del 20/12 fanno comparire Claude tra i contributor. Per
      toglierlo serve riscrivere la storia di `main` (`git filter-repo`) e un force push concordato: tutti fanno push
      prima, poi ognuno riallinea il proprio clone. Per il futuro: `.claude/settings.json` con
      `"attribution": {"commit": "", "pr": ""}`. Se il corso lo chiede, dichiarare l'uso di strumenti di AI in relazione.
- [ ] **Regole di git.** Niente PR: merge su `main` un branch alla volta. La CI non gira sui branch: lanciarla a mano
      (Actions → CI → Run workflow) prima del merge. Commit in formato Conventional Commits, mai `git add .`.

## 2. Serena (Track 4: oracle, monitor, PRISM)

- [ ] **Bloccante per la parte 2 del verifier:** `MONITOR_ANALYSIS_TIMEOUT` è 300 s e `EnforceGuarantee` lo conta da
      `CreatedAt`, quindi include fino a 15 minuti di attesa della conferma. La sola DAST può durare 330 s: va contato
      dalla conferma e alzato.
- [ ] **Proprietà dei job:** `JobDetail` non contiene `userId`, quindi il verifier non può controllare il proprietario.
      L'oracle deve applicare il filtro quando riceve `?userId=`, altrimenti un utente può confermare o annullare i job
      altrui. Anche `PATCH /v1/jobs/{jobId}` deve rifiutare con 409 le transizioni di stato non valide.
- [ ] **`CONFIRMATION_TTL`:** oggi arriva solo all'oracle, ma la scadenza la calcola il verifier (default 15 min).
      Aggiungere la variabile anche al verifier nel Compose.
- [ ] **`reportHashSha256`:** nella SAST ora copre anche i finding normalizzati (JSON canonico). Oracle e monitor lo
      verificano? Va allineato il testo dei contratti.
- [ ] **Tabella `sboms`:** `ON CONFLICT (sbom_hash_sha256) DO NOTHING` conserva l'esito della prima verifica; poiché la
      SBOM è deterministica, una riverifica con un database CVE più recente non aggiorna verdetto e metadati.

- [ ] **Versione del modello LLM:** Gemini e il modello locale riportano `engineVersion` diversi. Il sync deve leggere `/healthz` di
      `llm-analyzer` (sempre lo stesso backend), non le attestazioni, altrimenti a ogni job i certificati risultano da riverificare.

## 3. Gabriele (Track 1) e parti condivise

- [ ] **SBOM non firmata e non coperta da Noir:** l'esito di `sbom-gen` è protetto solo dall'mTLS e la prova non copre
      `sbomHash` né `sbomVerdict`. Proposta: quarta attestazione firmata `kind=SBOM` (il tipo esiste già in
      `pkg/schema`); richiede di estendere il circuito.
- [ ] **Chiavi di firma leggibili dagli scanner:** in SAST, DAST e LLM gli strumenti girano con lo stesso utente che
      possiede la chiave Ed25519. Un exploit in un parser permetterebbe di firmare falsi PASS (attaccante
      *Compromised Security Analyzer*). Opzioni: container firmatario separato (tocca il Compose) o confinamento con
      Landlock. Altrimenti: rischio residuo dichiarato in relazione.
- [ ] **Funzioni in `pkg/`:** `/healthz` con `engineVersion` e `rulesetHash` (`ServeServiceWithHealth` in `pkg/mtls`)
      e `LoadEd25519PrivateKey` (`pkg/crypto`). Oggi sono duplicate nella SAST con un TODO; servono anche a DAST e LLM.
- [ ] **`go.mod`:** aggiunte `github.com/BurntSushi/toml v1.6.0` (per `pyproject.toml`) e `github.com/odvcencio/gotreesitter v0.59.0`
      (stripping per l'LLM; un solo manutentore, controlli in `analyzers/llm/NOTES-track3.md`). Fare pull prima di toccarlo.

## 4. Alessandro (Track 2: auth, gateway, UI)

- [ ] **Tempi:** un'analisi SAST dura circa 40 s, una alla volta; la DAST fino a 330 s. Con più job arrivano `503`:
      la UI deve mostrarlo e far riprovare.
- [ ] **Messaggio del commit:** arriva da GitHub ed è testo non fidato; la UI lo deve mostrare come testo semplice.
- [ ] **Motivi di rifiuto:** i job possono finire in `REJECTED` con motivi mostrabili (repository con symlink o
      submodule, commit non nel branch di default, limite di GitHub); nuovi codici 422 `REPO_NOT_ACCESSIBLE` e
      `COMMIT_NOT_ON_DEFAULT_BRANCH`.

## 5. Contratti e documenti (`docs/development/`)

- [ ] `api-contracts.md` §3.3/§3.4: `--network=none` non è esatto, SAST e SBOM stanno su `verifier-net` (interna).
- [ ] `openapi-internal.yaml`: manca la risposta `503` per `/v1/analyze/sast` e `/v1/sbom/generate`.
- [ ] `api-contracts.md` §3.2: aggiungere la regola "solo commit raggiungibili dal branch di default" e i due codici 422.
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
- Per la demo serve un PAT GitHub: senza, GitHub concede 60 richieste l'ora per IP (circa 12 job).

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
- [ ] **DAST, per Serena e per la parte 2 del verifier:** una DAST può durare fino a circa 330 s (coda compresa); il client
      deve attendere almeno 330 s e ritentare su `502` e `503`. Il timeout del monitor va alzato di conseguenza (§2).
- [x] **DAST, contratti (28/12):** `api-contracts.md` §3.5/§3.5.1 e `openapi-internal.yaml` aggiornati con i nuovi
      endpoint di `dast-target` e la tabella del verdetto (High → `FAIL`; app non avviabile, dipendenza assente o
      scansione incompleta → `ERROR` firmato). Nel Compose: limiti `mem_limit`/`pids_limit`/`cpus` su `dast-target` e
      `dast-analyzer`, `/tmp` più grandi.
- [x] **LLM (28/12):** `llm-analyzer` completo e provato con modelli locali su CPU. Supporta Python, JavaScript, TypeScript e Bash; ogni
      altro sorgente dà `ERROR`.
- [ ] **LLM, da provare:** tempi di Shieldstral su GPU con un payload vicino a 512 KiB (se superano 55 s si abbassa il limite) e
      una chiamata vera a Gemini.
- [ ] **Verifier parte 2** (chiamate agli analizzatori, `POST /v1/oracle/attest`): dopo l'oracle di Serena. A
      `llm-analyzer` vanno mandati tutti i file con `source: true` nel report SAST e la visibilità del repo letta da GitHub.
