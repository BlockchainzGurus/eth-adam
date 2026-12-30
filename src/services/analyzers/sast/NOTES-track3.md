# Note Track 3: `sast-analyzer`

## Da fare fuori da questa cartella
- **`verifier`, permessi dello snapshot**: gli analizzatori girano con UID 10001, il `verifier` con UID 65532. Lo
  snapshot va scritto leggibile da tutti (directory `0755`, file `0644`), altrimenti `sast-analyzer` risponde `502`.
- **`verifier`, timeout**: una analisi dura almeno 40 s (caricamento delle regole) e ne viene eseguita una alla
  volta. Il client deve attendere fino a 210 s e gestire `503` (coda scaduta) ritentando più tardi.
- **Documenti, `--network=none`**: `api-contracts.md` §3.4 e le note di progetto chiedono `--network=none`, ma il
  servizio riceve HTTP dal `verifier`: in Compose è su `verifier-net` (`internal: true`, senza egress). Va corretto
  il testo.
- **`openapi-internal.yaml`**: per `POST /v1/analyze/sast` mancano la risposta `503` (già usata da
  `dast-analyzer`); `502` usa il codice `UPSTREAM_ERROR`.
- **PR condivisa su `pkg/`** (da proporre al gruppo): `loadEd25519PrivateKey` (`key.go`) in `pkg/crypto` e
  `engineVersion`/`rulesetHash` in `/healthz` in `pkg/mtls`; poi `server.go` si elimina.
- **Relazione e tabella del threat model**: la neutralizzazione di `.semgrepignore`, `.bandit` ed esclusioni di
  default va oltre `AC-INT-CERT-02` (che cita solo `nosem`/`nosec`) e conviene descriverla.
- **Repo demo vulnerabile**: deve contenere almeno un finding `HIGH` (per esempio `shell=True` o SQL injection).

## Severità e regole bloccanti (`sast-policy/5`)
La severità è la più alta tra quella nativa (`ERROR`→`HIGH`, `WARNING`→`MEDIUM`, `INFO`→`LOW`) e, per le regole
`category: security`, `metadata.impact`. Sul set fissato (commit `bcee624f…`, 1501 regole):

| Politica | Regole bloccanti (`HIGH`/`CRITICAL`) |
|---|---|
| solo severità nativa | 349 |
| `sast-policy/1` (impact sostituisce la nativa) | 300 |
| **da `sast-policy/4` (la più alta)** | **520** |

## Report firmato
`rawReportJson` è JSON canonico (chiavi ordinate, senza spazi, come `encoding/json` di Go) con `semgrep`, `bandit`,
`findings`, `problems`, `rejectedFiles` e `files`; `reportHashSha256` è il suo SHA-256. Chi riceve i finding verifica la firma
dell'attestazione e ricalcola l'hash su quei byte: `llm-analyzer` legge i finding solo da qui.

`files` (da `sast-policy/5`) elenca **tutti** i file dello snapshot: `path`, `sha256` dei byte originali (prima di rinomine e
celle estratte, durante la copia verificata contro il `sourceDigest`) e `source`. `source: true` vale per le estensioni
coperte, gli script riconosciuti dallo shebang, i `.pth` e i notebook; `false` per Markdown, JSON e gli altri dati.
`llm-analyzer` lo usa per controllare i `codeFiles` ricevuti dal `verifier`.

I report grezzi citano i sorgenti generati (`x.ipynb.cell-2.py`, `gradlew.sh`); `findings` cita i file del repo.

## Sorgenti normalizzati nella copia di lavoro
- Script senza estensione: shebang `python*` → `.py`, `node`/`nodejs` → `.js`, `sh`/`bash` → `.sh` (solo se l'immagine
  ha regole bash).
- Estensioni coperte scritte in maiuscolo (`.PY`, `.Js`) → minuscolo, tranne `.C` (C++). Nessuna rinomina sovrascrive
  un altro file (`a.PY` accanto ad `a.py` diventa `a_.py`); nei finding compare sempre il percorso originale.
- Notebook `.ipynb` (nbformat 4, Python): ogni cella di codice diventa un file; nei finding `filePath` è il notebook,
  `line` è la riga nella cella e `message` inizia con `cell N:`.

## Chiave di firma leggibile dagli scanner (rischio aperto, non corretto)
`semgrep` e `bandit` girano con lo stesso UID del servizio: una vulnerabilità di esecuzione di codice in un parser,
attivata dal repository analizzato, permetterebbe di leggere `sast.key` (o la memoria del processo) e firmare falsi
`PASS`. Oggi il codice del repository non viene eseguito e i suoi moduli Python non vengono importati. Opzioni:
1. **Container firmatario separato**: tiene lui la chiave, riceve via mTLS il payload canonico da firmare; il
   container degli scanner non la monta. Isolamento più forte, ma un servizio e certificati in più, e il firmatario
   si fida comunque del verdetto ricevuto (protegge la chiave, non il singolo risultato).
2. **Landlock** (`golang.org/x/sys/unix`): il processo figlio si auto-limita ai soli percorsi necessari (copia di
   lavoro, regole, runtime Python) prima di eseguire lo scanner. Nessun servizio in più; richiede un kernel con
   Landlock (verificare sull'host Docker) e va abbinato a UID o `PR_SET_DUMPABLE` per proteggere `/proc`.

## File ammessi: fail-safe defaults (`sast-policy/5`)
Lo snapshot può contenere solo sorgenti dei linguaggi coperti dalle regole (`coveredExtensions`) e dati,
documentazione e nomi noti (`admitted.go`). Tutto il resto dà `ERROR`, con i file in `rawReportJson.rejectedFiles`.
Scelta motivata dal principio di **fail-safe defaults** (Saltzer e Schroeder): con un elenco di estensioni vietate,
ogni linguaggio dimenticato (`.pyx`, `.php5`, `.gradle`, `Rakefile`) diventava un `PASS` silenzioso; con un elenco
ammesso, l'errore possibile è un falso `ERROR`, visibile e correggibile. I `.pth` sono analizzati come Python. Per lo
stesso principio un sorgente che dichiara una codifica diversa da UTF-8/ASCII (o ha BOM UTF-16/32) dà `ERROR`.

## Rischi residui (accettati, non corretti)
- **Codice caricato da file di dati** (`exec(open("payload.txt").read())`): il file non è analizzato; blocca solo se
  una regola riconosce il caricatore. **Filtri `paths` nelle regole**: 24 regole bloccanti escludono o includono
  percorsi propri (per esempio `*bundle.js`). Limiti di un singolo analizzatore statico, mitigati dalla diversità
  degli analizzatori richiesta da `AC-INT-CERT-01` (DAST e LLM firmano attestazioni indipendenti).
- **Formati ammessi che possono contenere codice**: script in `.html`, `.htm`, `.svg` e `.pdf`, comandi in
  `package.json`, workflow `.yml`, `Dockerfile`, `Pipfile`, `.sql`. Le regole coprono solo parte di questi casi.
- **Intestazioni binarie**: sono riconosciute ELF, WASM, classi Java e Mach-O; un altro contenuto binario con nome
  ammesso (per esempio un archivio chiamato `x.png`) passa.
- **Codifiche di altri linguaggi**: è controllata solo la forma `# …coding:` di Python/Ruby nelle prime due righe e
  il BOM; `declare(encoding=…)` di PHP o `-encoding` del compilatore Java non sono controllati.

## Falsi `ERROR` attesi
`Makefile`, `Gemfile`, `Rakefile`, `*.gradle` (i `.gradle.kts` sono coperti), template `.j2`/`.jinja`/`.erb`,
`.vue`/`.svelte`, file di dati non elencati (`.xlsx`, `.parquet`, `.pkl`, `.cff`, `.DS_Store`…) e archivi. Un commento
come `# decoding: base64` nelle prime due righe è letto come dichiarazione di codifica. Per ammettere un formato
si aggiunge a `admitted.go` (il `rulesetHash` cambia).

## Limiti noti (scelte fail-closed)
- Un sorgente coperto che non si riesce a parsare dà `ERROR`, anche se è un file volutamente rotto o un template
  (per esempio JavaScript con tag Jinja). Lo stesso per i timeout di regola, **su qualsiasi file**, anche non
  sorgente (tipico: `.js` minificati e lockfile grandi).
- **Il `gradlew` reale di Gradle dà `ERROR`**: il parser bash di Semgrep non legge `for arg do` (riga 178).
- **Shell: copertura debole.** Il registro ha solo 3 regole bash (`curl-pipe-bash`, `curl-eval`, `ifs-tampering`),
  tutte `MEDIUM`: nessuna blocca, nemmeno `curl … | bash`.
- Notebook con magic IPython (`!pip install`, `%matplotlib`) danno `ERROR`: `!` e `%run` eseguono codice e non
  vanno nascosti agli scanner. Stesso esito per kernel non Python e nbformat diverso da 4.
- `ERROR` anche per binari eseguibili e script con shebang non riconosciuto (perl, ruby, zsh, deno…).
- Coda: l'intera richiesta ha 320 s. Se restano meno di 60 s, o se l'attesa ha tolto il tempo a un'analisi poi
  interrotta, la risposta è `503`, mai un `ERROR` firmato. Gli `ERROR` per altre cause restano firmati.
- Limiti dello snapshot: 500 MiB e 100.000 file (`400` se superati). Picco di memoria misurato su un file: ~510 MB.
- Le regole del registro sono sotto *Semgrep Rules License*: scaricate al build, non copiate nel repository.

## Aggiornare le regole
Cambiare in `Dockerfile` il commit `SEMGREP_RULES_COMMIT` e il `--checksum` del tarball. `rulesetHash` cambia e
`oracle` segnala i certificati da ri-verificare. Se cambia la logica di `verdict.go`, `semgrep.go`, `bandit.go`,
`normalise.go`,
`admitted.go` o `coverage.go`, aggiornare `policyVersion` in `attest.go`.

## Test di integrazione (scanner reali, senza rete, circa 15 minuti)
Dalla radice del repo:

```bash
mkdir -p /tmp/sast-it && openssl genpkey -algorithm ed25519 -out /tmp/sast-it/test.key && chmod 644 /tmp/sast-it/test.key
docker build -t sast-analyzer:test -f src/services/analyzers/sast/Dockerfile src/services
docker run --rm -v "$PWD/src:/app/src:ro" -v /tmp/sast-it:/out -e CGO_ENABLED=0 -w /app/src/services golang:1.27 \
  go test -c -tags=integration -o /out/sast.test ./analyzers/sast
docker run --rm --network none --read-only --cap-drop ALL --tmpfs /tmp:exec -e TEST_SIGNING_KEY=/it/test.key \
  -v /tmp/sast-it:/it:ro -w /tmp --entrypoint /it/sast.test sast-analyzer:test -test.v -test.timeout 40m \
  -test.run 'TestRealScanners|TestReviewCases|TestRealQueue'
```
