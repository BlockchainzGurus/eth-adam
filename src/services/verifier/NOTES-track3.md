# Note Track 3: `verifier` (parte 1)

## Cosa c'è e cosa manca
Fatto: `resolve`, `confirm`, `cancel`, download del commit, confronto con l'albero Git, `sourceDigest`, pulizia dello
snapshot. **Manca la parte 2**: chiamate a SBOM, SAST, DAST e LLM, sync delle versioni, `POST /v1/oracle/attest`. Cosa mandare a `llm-analyzer`: `../analyzers/llm/NOTES-track3.md`. Il
punto di aggancio è `verifier.pipeline` (`job.go`): oggi è `noPipeline`, quindi ogni job confermato arriva ad
`ANALYZING` e poi passa a `REJECTED` con il motivo "Pipeline di analisi non ancora disponibile.".

## Punti bloccanti da concordare con il gruppo
- **DAST: `dast-target` non deve montare tutto il volume degli snapshot (bloccante prima di attivare la DAST).** Oggi
  in Compose monta l'intero `job-snapshots` in lettura, esegue il codice non fidato del repository e gli snapshot sono
  leggibili da tutti (`0755`/`0644`, necessario per gli analizzatori con UID 10001). Con due job in corso, il codice di
  un repository può leggere i sorgenti di un altro, anche privato: viola la confidenzialità di Code. Ogni job deve
  vedere solo la propria cartella.
- **Timeout del job (Serena, bloccante per la parte 2).** `MONITOR_ANALYSIS_TIMEOUT` vale 300 s ed `EnforceGuarantee`
  lo misura da `CreatedAt`, cioè da prima della conferma, che può arrivare dopo 15 minuti. La sola DAST può durare
  330 s. Così job validi vengono rifiutati: il tempo va contato dalla conferma e il valore va alzato.
- **Ownership del job (Serena).** `JobDetail` non contiene `userId`, quindi il `verifier` non può confrontarlo: manda
  `GET /v1/jobs/{jobId}?userId=…` e il controllo lo deve fare `oracle` (`403`). Se `oracle` ignora il parametro, un
  utente può confermare o annullare i job altrui. Il contratto descrive il parametro solo per il `gateway`: va
  esteso al `verifier`.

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
- **`CONFIRMATION_TTL`**: la scadenza la calcola il `verifier`, ma in Compose la variabile arriva solo a `oracle`. Il
  default è 15 minuti da entrambe le parti: se si cambia, va passata anche al `verifier`.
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
| `ORACLE_URL` | `https://oracle:8443` | indirizzo di `oracle` |

Gli host di GitHub sono costanti nel codice (anti-SSRF) e i proxy d'ambiente sono ignorati.

## Limite di richieste GitHub
`429`, oppure `403` con `Retry-After` o `X-RateLimit-Remaining: 0`, diventano `503` con `Retry-After` (da 1 s a 1 ora).
Dopo il `202` di `confirm` il client non può più ricevere `503`: il job va in `REJECTED` con il motivo dedicato. Un `403`
senza questi header è trattato come repository non accessibile.

**Senza PAT il limite è di 60 richieste l'ora per indirizzo IP**, condiviso da tutti gli utenti: un job ne usa fino a 5
(3 in `resolve`, 2 in `confirm`), quindi circa 12 job l'ora. Per una demo conviene usare un PAT.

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
- **Non provato**: il giro completo in Compose, perché `oracle` risponde ancora `501` (`resolve` dà `502`).
