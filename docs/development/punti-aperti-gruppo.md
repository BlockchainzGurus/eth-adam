# Punti aperti del gruppo (aggiornato al 30/12/2026)

Solo le voci ancora aperte. Quelle chiuse sono nella storia del file (`git log -p docs/development/punti-aperti-gruppo.md`).

## 0. Per tutti, dopo ogni pull

- Allineare il proprio `deploy/.env` a `deploy/.env.example`: rilanciare `./deploy/scripts/setup.sh` e controllare le note `[!]`.
  Chiavi mancanti: `comm -23 <(grep -o '^[A-Z_][A-Z0-9_]*' deploy/.env.example | sort -u) <(grep -o '^[A-Z_][A-Z0-9_]*' deploy/.env | sort -u)`.
  Se `setup.sh` segnala chiavi "personalizzate ma incomplete" (succede con un `.env` molto vecchio, per esempio senza
  `ORACLE_ADDRESS`), conviene rigenerarlo: spostare il vecchio fuori dal repo, rilanciare `setup.sh`, ricopiare solo i propri
  segreti (per esempio `GEMINI_API_KEY`) e azzerare la chain di sviluppo con `docker compose ... down -v`.
- `ZKTLS_MODE` ora vale `noir`: un `.env` vecchio può avere ancora `mock`.
- `MONITOR_ANALYSIS_TIMEOUT` vale `1020s` (30/12): download 90 s + SAST 335 s + LLM 380 s + attest 190 s + 15 s di margine.
- `dast-analyzer` parte solo se il kernel di Docker offre Landlock (ABI 4, Linux ≥ 6.7). Provato solo su WSL2: su macOS o Linux
  controllare il log; `ALLOW_UNCONFINED_ZAP=true` lo fa partire senza confinamento (dichiarato nel report firmato).
- Regole di git: niente PR, merge su `main` un branch alla volta, CI lanciata a mano sul branch prima del merge
  (Actions → CI → Run workflow), Conventional Commits, mai `git add .`.

## 1. Serena (Track 4: oracle, monitor, PRISM)

- [ ] **Ancoraggio del primo job dopo l'avvio** (con Gabriele): in un giro di `verifier/integration/run.sh` il primo job con tutte
      le analisi `PASS` è finito con `502` del monitor (`wait transaction receipt: context deadline exceeded`); i job successivi sono
      stati certificati. Probabile prima transazione lenta su una catena appena avviata, o nonce. Il job ora lo chiude il
      riconciliatore; la causa resta da trovare con i log di monitor e Besu (`IT_KEEP=1` lascia lo stack acceso).
- [ ] **Modello PRISM:** il commento di `p_within_timeout` in `docs/formal/eth_adam_monitor.pm` dice ancora "5m": il timeout ora è
      1020 s (17 min). Aggiornare modello, risultati se cambiano e testo in relazione.
- [ ] **Lingua dei motivi di rifiuto** (con Alessandro): quelli dell'oracle sono in inglese (`Analyzer LLM verdict is ERROR (PASS
      required)`), quelli del verifier in italiano. Sceglierne una per la UI.
- [ ] **`reportHashSha256`:** nella SAST copre anche i finding normalizzati (JSON canonico). Verificare che il testo dei contratti
      lo dica e che oracle e monitor non ne presuppongano un altro formato.

## 2. Gabriele (Track 1) e documenti condivisi

- [ ] **`architecture.md` da allineare al codice:**
      - LLM: client Gemini in `net/http` (non l'SDK `genai`, che compare anche nell'elenco delle librerie e in `go.mod`); Tree-sitter
        in Go puro solo per Python, JavaScript/TypeScript e Bash (non "language-agnostic"); backend locale facoltativo; Gemini anche
        per i repository privati se manca il modello locale; `llm-analyzer` non legge gli snapshot;
      - SBOM: Syft `v1.58.0` e Trivy `0.77.0` (oggi `v1.26.1`/`0.63.0`); attestazione `SBOM` firmata e coperta da Noir; riga
        `AC-INT-SBOM-01` (il codice vendored è solo un avviso);
      - DAST: `dast-target` senza volume `job-snapshots` (snapshot via tar da `dast-analyzer`), riavviato a ogni job; §5.3 e schema
        delle reti;
      - `AC-EXT-CERT-04` (la tabella sceglie C2, l'architettura implementa C1) e `AC-INT-LOGIN-01` (TPM sostituito da chiave
        confinata nel container).
- [ ] `api-contracts.md` §3.3/§3.4: "container analisi `--network=none`" non è esatto: SAST e SBOM stanno su `verifier-net`
      (interna, senza Internet).
- [ ] **Chiavi di firma nello stesso processo degli strumenti** (SAST, DAST, LLM, `sbom-gen`): un exploit in un parser potrebbe
      firmare falsi `PASS`. Oggi è dichiarato come rischio residuo in relazione (mitigato da diversità degli analizzatori, Landlock e
      seccomp per ZAP). Decidere se basta o se serve un firmatario separato.

## 3. Tabella DUAL-STRIDE v3

- [ ] **Decisioni del 29/12 da riportare:** (a) Gemini riceve anche i repository privati se non c'è un modello locale
      (`ALLOW_GEMINI_PRIVATE_REPOS=true` predefinito): correggere l'obiettivo di riservatezza di *Code* o aggiungere la fuga verso
      Google come rischio accettato/trasferito; (b) SBOM firmata e verificata nella prova Noir: aggiornare `AC-EXT-SBOM-01` e
      `AC-EXT-CERT-02` se ne citano i limiti.
- [ ] Strategia "Tolerate" anche per gli altri rischi tollerati: `AC-EXT-LOGIN-03` (due righe), `MC-CLU-LOGIN-01`, `AC-INT-CERT-04`.
- [ ] `AC-INT-SBOM-01`: confermare la probabilità residua 0,08–0,15 (oltre 0,23 il controllo non conviene più).
- [ ] Allineare `AC-EXT-CERT-04` e `AC-INT-LOGIN-01` con l'architettura (vedi §2).
- [ ] Controllare le schede Jacobson del Login (flow nelle tre fasi CAPEC, ID della tabella).

## 4. Relazione (tutti)

- [ ] Capitoli 0–4 e 6–7 sono ancora bozze con `\todo`; nel capitolo 5 mancano "Ambiente e strumenti" e "Smart contract".
      I casi d'abuso e d'uso impropri (`03a`/`03b`, cancellati da `fd90bc1`) si rigenerano dalla tabella con
      `docs/threat model/generator/gen_tex.py`.
- [ ] Manca `docs/latex/immagini/logo-univpm.png`, usato dal frontespizio. Le immagini vanno in `docs/latex/immagini/<argomento>/`.
- [ ] Dichiarare in relazione l'uso di strumenti di AI, se il corso lo chiede.

## 5. Track 3 (Nicola)

- [ ] **Repository demo** su GitHub: uno pulito (deve arrivare a `CERTIFIED`) e uno vulnerabile (`REJECTED`).
- [ ] **Guardrail a 2 MiB:** misurare Shieldstral con `PAYLOAD_KIB=2000` sulla RTX da 8 GB (stima circa 165 s sui 200 s del budget).
      Comandi in `docs/development/old/shieldstral_test.md`.

## 6. Limiti di perimetro da dichiarare (relazione e demo)

- Fail-safe: binari, estensioni non ammesse, codifiche diverse da UTF-8 ed ecosistemi non coperti danno `ERROR`; molti repository
  non Python non sono certificabili. DAST solo per webapp Python 3.12 con i framework dell'immagine; LLM solo per Python,
  JavaScript/TypeScript e Bash.
- Repository con symlink, submodule, file `export-subst` o Git LFS finiscono in `REJECTED`; limiti di 500 MiB e 100.000 file.
- Il database CVE di Trivy si scarica quando si costruisce l'immagine: oltre 7 giorni ogni SBOM dà `ERROR`. Ricostruire `sbom-gen`
  prima della demo e scriverlo nella guida d'installazione.
- Per la demo serve un PAT GitHub: senza, GitHub concede 60 richieste l'ora per IP (circa 10 job).
- Senza GPU NVIDIA (o Mac con Metal) il guardrail non risponde e ogni analisi LLM dà `ERROR`: nessun certificato può essere emesso.
