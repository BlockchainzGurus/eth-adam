# Note Track 3: `verifier`

## Come funziona
`resolve`, `confirm`, `cancel`; poi, in background, visibilità del repository, download del commit, confronto con l'albero
Git, `sourceDigest`, analisi, inoltro a `oracle` e pulizia dello snapshot in ogni caso (errore, panic, scadenza, arresto).

```
SBOM ─┬─> LLM ─┐
SAST ─┘        ├─> PATCH AGGREGATING ─> POST /v1/oracle/attest
DAST ──────────┘
```
L'LLM aspetta la SAST (evidenze firmate) e la SBOM (`vendoredCodeDetected`), non la DAST. `FAIL` ed `ERROR` non fermano
nessuno e arrivano all'oracle, che registra il rifiuto. Un risultato **mancante** annulla le analisi ancora in corso: il job
non è più certificabile e si libera la coda degli analizzatori. File: `pipeline.go`, `analyzers.go`, `attest.go`, `sync.go`.

### Attese e ritentativi
| Servizio | Attesa per tentativo | Si ritenta su | Tentativi |
|---|---|---|---|
| `sbom-gen` | 155 s | `502`, `503`, connessione caduta | 4 |
| `sast-analyzer` | 215 s | come sopra | 4 |
| `dast-analyzer` | 335 s | come sopra | 4 |
| `llm-analyzer` | 155 s | come sopra | 4 |
| `oracle` attest | 190 s | **solo `503`** | 3 |

Pausa: `Retry-After` se presente, altrimenti 5, 10 e 15 s; al massimo 30 s. `400` e risultati non validi non si ritentano.

| Risposta di attest | Azione |
|---|---|
| `200` | fine: `CERTIFIED` o `REJECTED`, già scritto da `oracle` |
| `503` | si ritenta |
| `409` | fine, solo log: decide `oracle` |
| `502`, `400`, risposta persa, tentativi finiti | una `PATCH` a `REJECTED`, mai un secondo `attest`: prova o ancoraggio possono essere già stati tentati. Un `409` alla `PATCH` è accettato |

### Scadenza
`MONITOR_ANALYSIS_TIMEOUT` (T, stesso valore di `oracle` e `monitor`) si conta da subito prima della `PATCH` a `FETCHING`; `oracle`
scrive da sé `details.confirmedAt` in quel momento e ignora un valore del client, quindi il `verifier` non lo manda. Tutto
finisce entro T − 15 s; download e analisi lasciano ad attest `min(190 s, T/4)`. Con 1020 s restano 815 s per download e
analisi, con 300 s ne restano 210.

**Misure del 29/12** (giro in Compose, esempi di un solo file, LLM senza modello, quindi subito `ERROR`): `clean` 22 s, `vulnerable`
46 s, due job insieme 24 e 45 s. SBOM 0,6 s, SAST 22 s, DAST da 12 a 47 s. Un repository piccolo sta quindi nei 300 s; il valore
serve per i casi lunghi. Somma dei limiti nel caso peggiore, senza code, con i tempi per tentativo del 30/12: DAST 335 s, oppure
SAST 335 + LLM 380 = 715 s, più download (fino a 90 s), attest (fino a 190 s) e 15 s di margine: circa 1010 s. Il default in Compose
è quindi 1020 s. Con Shieldstral e un modello di
giudizio locale su GPU, prova Noir e ancoraggio (stesso giorno), due job sono arrivati a `CERTIFIED` in 35 s e 43 s.

### Controlli prima dell'inoltro
- JSON letto con `encoding/json/v2`, che rifiuta le chiavi doppie; risposta al massimo 32 MiB.
- `jobId`, commit, `sourceDigest`, `kind`, verdetto noto, `reportHashSha256` uguale all'hash di `rawReportJson` (per DAST e LLM
  nessun altro lo controlla). Per la SBOM: commit e hash di `rawJson`.
- Attestazioni, report SAST e SBOM viaggiano con i byte ricevuti: `issuedAt` e firma non vengono ricodificati.
- **La firma Ed25519 non è verificata qui**: lo fanno già `oracle`, `monitor`, `zk-prover` e, per la SAST, `llm-analyzer`. Farlo qui
  metterebbe le chiavi in un altro container e una terza copia dello stesso codice, senza un esito diverso: una firma errata dà
  `400` da `oracle` e quindi `REJECTED`.
- `codeFiles`: solo i `source: true` del report SAST. Un file non UTF-8 si omette e l'LLM firma `ERROR`.

### Visibilità del repository
`private` di `GET /repos/{owner}/{repo}`, letto dopo la conferma e prima di azzerare il PAT, attesa 10 s. Campo assente, errore o
nome diverso → `private`: il job continua, ma il codice va solo al modello locale.

### Sync delle versioni
`/healthz` dei quattro analizzatori → `POST /v1/oracle/analyzers/sync` all'avvio e ogni 10 minuti, ogni 30 s finché un servizio non
risponde. Non prima di ogni job: aggiungerebbe attesa senza cambiare l'esito. `llm-analyzer` omette `engineVersion` finché il
modello non ha risposto una volta (altrimenti ogni riavvio sembrerebbe un cambio di versione) e la sua voce viene saltata.

## Punti non chiari del contratto
- **`jobId`**: `CreateJobRequest` lo richiede al chiamante, con pattern `^[A-Za-z0-9_-]{8,64}$`, ma non dice in che
  formato. Il `verifier` genera un UUIDv4. Nel DB `uuidv7()` è il default della colonna `id`; `job_id` è un'altra
  colonna, `NOT NULL` e senza default. Se il gruppo vuole che lo assegni il DB, va cambiato il contratto.
- **`CreateJobRequest` non ha `state`**: si assume che `oracle` imposti `AWAITING_CONFIRMATION` e il `verifier` lo
  verifica nella risposta. Verifica anche che la risposta a `PATCH` riporti lo stato richiesto.
- **Transizioni di stato**: `PATCH` prevede `409`, ma non dice quando. Serve che `oracle` rifiuti in modo atomico le
  transizioni non valide (per esempio due `FETCHING` sullo stesso job): il `verifier` blocca i doppioni solo nel
  proprio processo.
- **`422` senza codice**: la tabella §1.3 non ne assegna uno a repository e commit inaccessibili. Usati
  `REPO_NOT_ACCESSIBLE` e `COMMIT_NOT_ON_DEFAULT_BRANCH`, da aggiungere alla tabella.
- **`ERROR`**: il contratto lo cita per `truncated: true` e per le differenze con l'albero, ma `JobState` non lo
  prevede. Il job va in `REJECTED`, come nel diagramma di stato.
- **`dastEntrypoint`**: il contratto fissa solo la lunghezza. Qui si rifiutano i caratteri di controllo; `dast-target`
  deve trattarlo come percorso relativo e mai passarlo a una shell.

## Per la UI (Alessandro)
- **`commitMessage` è testo non fidato**, scritto da chiunque possa fare commit: va mostrato come testo semplice (mai
  `{@html}`, Markdown o link automatici). Il `verifier` toglie solo i caratteri di controllo e quelli bidirezionali e
  tronca a 2000 caratteri: **non** toglie l'HTML.
- `rejectionReason`, per i job rifiutati dal `verifier`, viene da un elenco chiuso di frasi (`job.go`) senza dati del
  repository.
- Su `503` il `verifier` può mandare `Retry-After` in secondi: il `gateway` dovrebbe inoltrarlo.

## Repository accettati
- **Solo commit raggiungibili dal branch di default** (decisione di Nicola): GitHub serve sotto l'URL di un repository
  anche i commit che esistono solo nei suoi fork. Non si certificano quindi commit presenti solo su branch di feature o
  di release. Da aggiungere alla §3.2 di `api-contracts.md` e alla relazione (`AC-INT-CODE-02`). Il controllo è in
  `resolve`: se poi il branch viene riscritto, il job già creato resta valido.
- **Non supportati, `REJECTED`**: symlink, submodule, file Git LFS, `export-ignore`, `export-subst`, conversioni di fine
  riga, più di 20.000 file o 100 MiB (gli stessi limiti di `sast-analyzer` e `sbom-gen`), oltre 64 livelli di cartelle
  o percorsi oltre 1024 byte. Nel log c'è il dettaglio tecnico, all'utente arriva solo il motivo.
- Un file di testo che riproduce un puntatore LFS (per esempio in una documentazione) dà un falso rifiuto.
- Un repository rinominato dà `422`: va indicato il nome attuale. La grafia salvata è quella di GitHub.

## Configurazione
| Variabile | Default | Significato |
|---|---|---|
| `MAX_CONCURRENT_JOBS` | `2` | job scaricati e analizzati insieme, da 1 a 16 (`AC-EXT-CERT-04`). Un valore non valido usa il default e lo scrive nel log. Oltre il limite `confirm` risponde `503` e il job resta in attesa di conferma |
| `CONFIRMATION_TTL` | `15m` | validità della conferma, da `1m` a `24h` |
| `MONITOR_ANALYSIS_TIMEOUT` | `1020s` | durata massima del job dalla conferma: stesso valore di `oracle` e `monitor` |
| `ORACLE_URL`, `SBOM_URL`, `SAST_URL`, `DAST_URL`, `LLM_URL` | `https://<servizio>:8443` | indirizzi dei servizi interni |

`MAX_CONCURRENT_JOBS=2` ha senso anche se ogni analizzatore esegue un job alla volta: mentre un job è nella DAST, l'altro usa SAST
e LLM. Oltre 2 si allunga solo la coda a spese della scadenza (avviso nel log). Se la scadenza si abbassa a 300 s conviene 1.

Gli host di GitHub sono costanti nel codice (anti-SSRF) e i proxy d'ambiente sono ignorati.

## Limite di richieste GitHub
`429`, oppure `403` con `Retry-After` o `X-RateLimit-Remaining: 0`, diventano `503` con `Retry-After` (da 1 s a 1 ora).
Dopo il `202` di `confirm` il client non può più ricevere `503`: il job va in `REJECTED` con il motivo dedicato. Un `403`
senza questi header è trattato come repository non accessibile.

**Senza PAT il limite è di 60 richieste l'ora per indirizzo IP**, condiviso da tutti gli utenti: un job ne usa fino a 6
(3 in `resolve`, 3 in `confirm`: visibilità, albero, tarball), quindi circa 10 job l'ora. Per una demo conviene usare un PAT.

## Revisione di sicurezza (una sola, mirata)
Corretto durante la revisione, con un test: gli errori del filesystem riportavano nel log i nomi dei file dell'archivio
senza virgolette, e un nome con un "a capo" poteva creare righe di log false (`TestLogCannotBeForged`).

### Rischi residui (accettati, non corretti)
- **Copie del PAT**: il body e il token sono azzerati dopo il download, ma `net/http` vuole l'header `Authorization`
  come `string` e conserva buffer propri. Quelle copie restano in memoria fino al garbage collector.
- **Limite GitHub esauribile**: un utente autenticato può consumare le richieste anonime di tutti. Lo mitiga il rate
  limiting del `gateway` (Track 2), non ancora presente.
- **`resolve` non ha un limite di concorrenza** proprio, solo 15 s di durata: dipende anch'esso dal `gateway`.
- **Fiducia in GitHub**: albero e tarball vengono entrambi da GitHub via TLS. Il confronto scopre un archivio incompleto
  o riscritto, non un GitHub che mente su entrambi; l'hash dell'albero non viene ricalcolato fino al commit SHA. Il
  `REQUESTER` può ricontrollare il `sourceDigest` da un clone.
- **Stato incerto se `oracle` cade**: se la `PATCH` a `FETCHING` scade dopo essere stata applicata, o se il `verifier`
  viene ucciso, il job resta in uno stato non terminale. Lo chiude il watchdog di `oracle` (Track 4). Gli snapshot
  rimasti si cancellano al riavvio.
- **Due istanze del `verifier`** sullo stesso volume non sono supportate: all'avvio si cancellano tutti gli snapshot.

## Test
- **Unitari** (GitHub e `oracle` finti, senza rete): comando di `CLAUDE.local.md` con `go test -race ./verifier/...`.
- **GitHub reale** (circa 6 richieste, senza token): lo stesso comando con
  `go test -tags=integration -run TestRealGitHub -v ./verifier/`. Il digest atteso viene da
  `git -c core.autocrlf=false clone https://github.com/pallets/itsdangerous`, checkout di `672971d6…` e
  `scripts/compute-source-digest.sh <cartella>`.
- **Permessi tra container**: con il binario di test (`go test -c`), `SNAPSHOT_ROOT` indica il volume e `SNAPSHOT_HOLD`
  (durata Go) tiene lo snapshot, così lo si legge da un secondo container con UID 10001.
- **Giro completo in Compose**: `src/services/verifier/integration/run.sh`. Servizi veri (analizzatori, `oracle`, DB, `zk-prover`,
  `monitor`, Besu) in un progetto Compose separato, con chiavi e certificati usa e getta: `deploy/.env` non viene letto. Un
  binario di test prende il posto del `verifier` e serve gli esempi di `../analyzers/dast/testdata` da un GitHub finto.
  Usa 1020 s per `MONITOR_ANALYSIS_TIMEOUT`, come il Compose.

  Esito del 29/12, senza GPU, `ZKTLS_MODE=noir`: `clean` → SBOM, SAST e DAST `PASS`, LLM `ERROR`, job `REJECTED` con
  `Analyzer LLM verdict is ERROR (PASS required)`; `vulnerable` → SAST e DAST `FAIL`, `REJECTED` per la SAST. Snapshot rimossi,
  `analyzer_versions` con SBOM, SAST e DAST (l'LLM non aveva ancora risposto). Un `REJECTED` si ferma prima di prova e ancoraggio.
- **`verifier` vero con GitHub vero** (29/12): `pallets/itsdangerous` chiamato con il certificato del `gateway`, `sourceDigest` uguale a
  quello calcolato da un clone, `REJECTED` per la SBOM in 22 s.


### Provare il caso `CERTIFIED` (GPU accesa) — **provato il 29/12**
Esito con Gemini e Shieldstral in fp8 sulla RTX da 8 GB: SBOM, SAST, DAST e LLM `PASS`, job **`CERTIFIED`** con prova Noir e ancoraggio
su Besu in circa 55 s e 1 min 20 s (due job insieme); `vulnerable` → `REJECTED` (SAST, DAST e LLM `FAIL`). Il primo job dopo l'avvio
della catena è finito una volta con `502` del monitor (`wait transaction receipt: context deadline exceeded`): vedi punti aperti §2.
Correzioni nate dal giro: schema della risposta accettato da Gemini, `503` del modello trattato come temporaneo, `run.sh` che non
riusa volumi di un giro precedente (password diverse a ogni giro).

Secondo giro, con un modello di giudizio locale al posto di Gemini: due job `CERTIFIED` in 35 s e 43 s, poi un certificato revocato
on-chain tramite `oracle`.

Shieldstral occupa quasi tutta una GPU da 8 GB: chiudere prima gli altri programmi che la usano (`nvidia-smi`). Il modello che
rivede il codice va quindi altrove. Il primo avvio scarica i pesi (circa 7 GB).

Variante (a), **Gemini** su un repository demo pubblico (il codice degli esempi esce verso Google):
```bash
read -rs IT_GEMINI_API_KEY && export IT_GEMINI_API_KEY   # la chiave non resta nella cronologia
IT_GPU=1 IT_PUBLIC=1 IT_EXPECT=CERTIFIED src/services/verifier/integration/run.sh
```
Variante (b), **modello locale su CPU** con llama.cpp (vale anche per i repository privati). In un altro terminale:
```bash
docker run --rm --name llm-cpu -p 11434:8080 -v llama-cache:/root/.cache ghcr.io/ggml-org/llama.cpp:server \
  -hf Qwen/Qwen2.5-Coder-7B-Instruct-GGUF:Q4_K_M -c 16384 --host 0.0.0.0
```
```bash
IT_GPU=1 IT_EXPECT=CERTIFIED IT_LOCAL_LLM_BASE_URL=http://host.docker.internal:11434/v1 IT_LOCAL_LLM_MODEL=qwen2.5-coder \
  src/services/verifier/integration/run.sh
```
Su CPU il modello deve rispondere entro il budget dell'LLM (75 s al massimo): vale solo per repository piccoli. Un modello da 3B ha
segnalato problemi inesistenti: se `clean` finisce in `REJECTED` con LLM `FAIL`, serve un modello più capace.

Con lo stack normale e un repository vero, la stessa cosa si ottiene con `deploy/.env` (`GEMINI_API_KEY`, oppure
`LOCAL_LLM_BASE_URL` e `LOCAL_LLM_MODEL`) e `docker compose --env-file deploy/.env -f deploy/docker-compose.yml
-f deploy/docker-compose.cuda.yml up --build`. Prima rilanciare `deploy/scripts/setup.sh`: un `.env` vecchio ferma `contract-deployer`.
