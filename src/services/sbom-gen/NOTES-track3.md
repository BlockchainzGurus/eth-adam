# Note Track 3: `sbom-gen`

## Da fare fuori da questa cartella
- **`go.mod` / `go.sum` (file condivisi)**: aggiunta `github.com/BurntSushi/toml v1.6.0` per leggere
  `pyproject.toml`, `Pipfile` e i lockfile Poetry/uv/PDM. Prima c'era come indiretta alla `v0.3.1`; ora è
  diretta. Serve una PR rapida concordata con il gruppo. YAML non serve (`pnpm-lock.yaml` dà `ERROR`); se un
  giorno servisse, usare `go.yaml.in/yaml/v3` (`gopkg.in/yaml.v3` è archiviato).
- **La risposta di `sbom-gen` non è firmata e la prova Noir non copre `sbomHash` né `sbomVerdict`**
  (`architecture.md`, sezione sulla prova Noir): `verifier` e `oracle` si fidano di questi campi, protetti solo
  dall'mTLS del canale. Proposta per il gruppo: una quarta attestazione firmata `kind=SBOM`
  (`AnalyzerSBOM` esiste già in `pkg/schema`), con `engineVersion`/`rulesetHash` già prodotti qui. Il contratto
  non è stato toccato.
- **Righe `sboms` e SBOM deterministica**: la SBOM è identica a parità di snapshot e immagine, quindi
  `ON CONFLICT (sbom_hash_sha256) DO NOTHING` conserva la riga della prima verifica (verdetto e metadati
  compresi) anche se una ri-verifica con un DB più recente dà un esito diverso. Nessuna modifica fatta; solo da
  sapere.
- **`openapi-internal.yaml`**: per `POST /v1/sbom/generate` manca la risposta `503` (coda scaduta), già usata da
  `dast-analyzer` e `sast-analyzer`. `502` usa il codice `UPSTREAM_ERROR`.
- **`api-contracts.md` §3.3**: parla di `--network=none`, ma il servizio riceve HTTP dal `verifier`: in Compose è
  su `verifier-net` (`internal: true`, senza egress). Va corretto il testo.
- **`architecture.md` e `api-contracts.md`**: citano ancora `syft:v1.26.1` e `trivy:0.63.0`. Ora sono
  `v1.58.0` e `0.77.0`, fissate per digest. La riga `AC-INT-SBOM-01` della tabella dei controlli deve dire che
  il rilevamento del vendored code è un avviso su copie esatte di un elenco fisso (vedi sotto).
- **`verifier`**: lo snapshot deve essere leggibile da UID 10001 (directory `0755`, file `0644`); la richiesta
  può durare fino a 150 s; va gestito `503` (ritentare) e `sbomVerdict` `ERROR` oltre a `FAIL`.
- **Compose**: nessuna variabile nuova obbligatoria. `TRIVY_DB_MAX_AGE` (durata Go, default `168h`) è
  facoltativa. `/tmp` è un `tmpfs` senza limite: lo snapshot (fino a 100 MiB) e la cache di Syft stanno lì;
  conviene un `mem_limit` per il container.
- **Relazione e tabella del threat model**: `MC-CLU-SBOM-01` è implementato più largo del controllo (controllo
  degli import, ecosistemi non coperti → `ERROR`); `AC-INT-SBOM-01` è solo hash di copie esatte. Vanno
  descritti entrambi.

## Verdetto
Precedenza `ERROR` > `FAIL` > `PASS`.

| Esito | Condizione |
|---|---|
| `ERROR` | Syft o Trivy falliscono, escono con codice diverso da 0 o stampano output non valido; DB CVE più vecchio di `TRIVY_DB_MAX_AGE`; manifest o lockfile illeggibile, non valido o troppo annidato; ecosistema non coperto o artefatto impacchettato (vedi sotto); un componente della SBOM che Trivy non ha riconosciuto (le sue CVE non sono state cercate) |
| `FAIL` | almeno una dipendenza non pinnata (`unpinnedDependencies`) o una CVE con severità diversa da `LOW` e `MEDIUM` |
| `PASS` | tutto il resto |

- **`UNKNOWN` conta come `HIGH`** (e così una severità vuota o inattesa): scelta fail-closed come nella SAST. Può
  dare dei `FAIL` per CVE senza punteggio ancora assegnato.
- Il vendored code non cambia mai il verdetto: compare in `vendoredMatches`, in `vendoredCodeDetected` e come
  proprietà della SBOM.
- Coda scaduta → `503`, mai un `ERROR` prodotto per mancanza di tempo.
- Le liste nella risposta sono limitate (1000 `unpinnedDependencies`, con una voce finale che dice che è
  tagliata; 1000 `cveFindings`, le più gravi per prime). Il verdetto è calcolato sull'elenco completo.

## Pre-flight (`MC-CLU-SBOM-01`)
Nessun file del repository viene eseguito: `setup.py` non si esegue, i sorgenti Python si leggono con un
analizzatore lessicale.

- **Pinnata** vuol dire: versione esatta (`==X`, `===X`; in Poetry/Pipfile una versione nuda), commit di 40 hex
  per le dipendenze VCS, URL con hash, percorso dentro lo snapshot, oppure presenza nel lockfile della stessa
  directory (npm: anche in quello della radice di un workspace). Contano anche le dipendenze opzionali, dev e
  dei gruppi.
- **Coperti**: `requirements*.txt` (con `-r`, `-c`, `-e`; `requirements.in` è "bloccato" dal `.txt` accanto),
  `pyproject.toml` (PEP 621, PEP 735, Poetry, uv), `Pipfile`, `setup.py`/`setup.cfg` (serve un lockfile o un
  requirements accanto), `poetry.lock`, `uv.lock`, `pdm.lock`, `Pipfile.lock`, `package.json`,
  `package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock` (classico e Berry), `go.mod`. Un `package.json` dentro
  `node_modules` conta solo come pacchetto installato.
- **Non coperti → `ERROR`**: `Cargo.*`, `pom.xml`, `*.gradle`, `Gemfile*`, `composer.*`, `*.csproj`,
  `environment.yml`, `pnpm-lock.yaml`, `bun.lock*`, `deno.lock` e altri; anche gli artefatti impacchettati
  (`.jar`, `.war`, `.whl`, `.egg`, `.gem`, `.nupkg`, `.deb`, `.rpm`, `.apk`), che contengono librerie che nessun
  manifest nomina.
- **Import Python**: ogni import non relativo viene confrontato con `sys.stdlib_module_names` di Python 3.12
  (elenco in `pymodules.go`), con i moduli dello snapshot (come li troverebbe `sys.path`: cartella del file, suoi
  antenati e `src/`) e con tutti i nomi dichiarati in un manifest o lockfile. Un import esterno non dichiarato è
  una `unpinnedDependencies` con `specifier: "import not declared in any manifest"`. Il controllo vale **sempre**,
  non solo senza manifest (altrimenti basterebbe un `requirements.txt` vuoto). I nomi di import diversi dalla
  distribuzione (`yaml`, `PIL`, `bs4`…) sono in `importAliases`: se ne manca uno, dà un falso `FAIL`.
- **Dipendenze pinnate che Syft non legge** (`requirements/base.txt`, `npm-shrinkwrap.json` v1, `pyproject.toml`,
  `Pipfile`, `go.mod`, pacchetti in `node_modules`) sono aggiunte alla SBOM dal pre-flight, con la proprietà
  `eth-adam:location`: così Trivy le controlla. Senza questo la SBOM sarebbe incompleta e il `PASS` falso.
- **SBOM deterministica**: niente `serialNumber`, niente `timestamp`, niente percorsi temporanei, componenti
  ordinati, grafo delle dipendenze non incluso. Le radici (`metadata.component`) portano commit e `sourceDigest`
  (`MC-CLU-SBOM-02`). Motivo: stessa SBOM → stesso `sbomHash`, verificabile da chiunque con la stessa immagine.

## Database Trivy e immagini
- Il DB si scarica al build (l'ultimo disponibile, non fissato per digest). Nell'immagine restano
  `/opt/sbom/trivy-db.sha256` (SHA-256 di `trivy.db`, che qui fa da "digest") e `db/metadata.json`
  (`UpdatedAt`). `engineVersion` è `syft-1.58.0+trivy-0.77.0+db-AAAAMMGG`; `rulesetHash` include digest e data
  del DB, indice vendored, configurazione e argomenti di Syft e Trivy e la versione della politica
  (`policyVersion` in `service.go`: va cambiata insieme alla logica).
- **Ricostruire l'immagine aggiorna il DB**: `docker compose build --no-cache sbom-gen`, oppure
  `--build-arg DB_REFRESH=$(date +%F)` (altrimenti la cache di Docker riusa il DB vecchio). Oltre
  `TRIVY_DB_MAX_AGE` (7 giorni) ogni verdetto è `ERROR` e all'avvio compare un avviso nel log: prima di una
  demo conviene ricostruire.
- `/healthz` riporta `engineVersion` e `rulesetHash` (`server.go`, come la SAST): li legge il sync del `verifier`.
- Un DB nuovo cambia `rulesetHash`: `oracle` segnala i certificati da ri-verificare. È voluto, ma con un DB
  aggiornato ogni giorno i certificati si marcano spesso.
- **Immagini fissate per digest**: Syft `v1.58.0` (`sha256:1be4f32a…`), Trivy `0.77.0` (`sha256:6c905f47…`),
  Alpine `3.21.10`. Le Trivy `0.69.4`–`0.69.6` sono state compromesse a marzo 2026 (GHSA-69fq-xp46-6x23):
  mai un tag senza digest. La firma della Trivy fissata è stata verificata con `cosign` (identità
  `github.com/aquasecurity/`); per Syft non ho trovato firme verificabili con l'identità `github.com/anchore/`.
- **Vendored code**: l'indice si costruisce al build da `vendored-libs.txt` (circa 80 artefatti PyPI e npm con
  checksum, generato dai registri), ignorando i file sotto 512 byte. Per aggiornarlo si rigenera l'elenco e si
  ricostruisce l'immagine.

## Revisione di sicurezza (una sola, mirata)
Corretti durante la revisione, ognuno con un test:
1. **Crash del servizio con un TOML molto annidato**: il decoder è ricorsivo e uno stack overflow di Go è un
   errore fatale non recuperabile. Un `pyproject.toml` di pochi MB uccideva il processo. Ora si rifiuta
   l'annidamento oltre 64 livelli (`ERROR`) prima di decodificare.
2. **Costo quadratico con `-c` ripetuto** in un requirements: ogni riga rileggeva il file dei vincoli. Ora ogni
   file si legge una volta.
3. **Nomi e versioni dei lockfile finivano nei package URL senza controlli**: un nome come `requests@99?x=y`
   poteva far cercare a Trivy un altro pacchetto da quello controllato. Ora nomi e versioni devono essere
   plausibili, altrimenti `ERROR`.
4. **Credenziali nelle URL dei requirements** (`git+https://utente:token@…`) finivano in `specifier` e nel log:
   ora sono oscurate.
5. **Risposta troppo grande** con migliaia di dipendenze non pinnate o CVE: liste limitate (vedi sopra).
6. **Superficie di Syft**: ora gira solo con i cataloghi `python-package-cataloger`,
   `javascript-lock-cataloger` e `go-module-file-cataloger` (meno parser su file ostili); gli ecosistemi non
   coperti e gli artefatti sono rifiutati dal pre-flight invece di essere ignorati in silenzio.

Già coerente: lo snapshot si copia con `O_NOFOLLOW` e solo file regolari, il digest si ricalcola sulla copia e
Syft/Trivy leggono la copia; configurazioni del repository (`.syft.yaml`, `trivy.yaml`, `.trivyignore`) non
hanno effetto (cartella di lavoro fuori dalla copia, `--config` e `--ignorefile` dell'immagine, ambiente
minimo senza `SYFT_*`/`TRIVY_*`; verificato dal test `TestRealHiding`); il servizio non ha chiavi di firma.

### Rischi residui (accettati, non corretti)
- **Syft e Trivy leggono file ostili con lo stesso UID del servizio**, senza limite di memoria nel Compose.
  Un bug in un parser può far cadere il container (il verifier ritenta) ma qui non ci sono chiavi da rubare.
- **Provenienza di DB e indice**: il DB si scarica da `mirror.gcr.io` senza verificarne la firma (solo TLS); i
  checksum di `vendored-libs.txt` sono stati presi dai registri alla generazione dell'elenco (fiducia alla
  prima volta); l'immagine di Syft è fissata per digest ma non verificata con una firma.
- **Dipendenze non cercate nel DB**: git/URL (anche se fissate a un commit), dipendenze npm con versione non da
  registro, pacchetti di sistema e binari. Il DB è offline: le vulnerabilità pubblicate dopo il suo
  `UpdatedAt` (fino a 7 giorni) non si vedono. Solo `--scanners vuln`: niente segreti, licenze o
  configurazioni.
- **Dipendenze transitive**: un `requirements.txt` con soli pin diretti non le fissa e non le vede nessuno
  (serve un freeze completo o un lockfile). `--index-url`/`--extra-index-url` sono ignorati: la
  *dependency confusion* non è rilevata.
- **Import non rilevati**: `__import__`, `importlib`, `exec`, file Python senza estensione `.py`/`.ipynb`,
  sorgenti con codifica diversa da UTF-8 (la SAST li dà `ERROR`) e stringhe f-string con lo stesso tipo di
  virgolette annidato in modo insolito. Un import dentro un `try/except ImportError` (dipendenza opzionale)
  conta come dichiarato solo se è in un manifest.
- **Falsi `FAIL`/`ERROR` attesi**: import con nome diverso dalla distribuzione non in `importAliases`; moduli
  locali importati da una cartella che non è in `sys.path` come lo calcola il controllo (per esempio `app/`
  non antenata del file); workspace uv/pnpm; `.whl`, `.jar` e simili usati come dati di test; `UNKNOWN` = `HIGH`.
- **Vendored code**: solo copie esatte di file di librerie dell'elenco (basta cambiare un carattere per
  evaderlo); un repository che è esso stesso una libreria dell'elenco segnala se stesso. È un avviso, non un
  controllo di sicurezza. I file riconosciuti come copie non entrano nel controllo degli import.
- **Log**: la prima causa di un `ERROR` (con percorsi o righe del repository, credenziali oscurate) compare nel
  log del servizio.

## Test
- **Unitari**: `docker run … golang:1.27 sh -c 'go test -race ./sbom-gen/...'` (comando completo in
  `CLAUDE.local.md`). Usano output reali di Syft e Trivy salvati in `testdata/tools/` (la risposta di Trivy per
  `vulnerable` è ridotta ai campi usati) e i repository di `testdata/`.
- **Integrazione** (strumenti e DB reali, senza rete, circa 1 s per repository). Dalla radice del repo:

```bash
IT=/tmp/sbom-it && mkdir -p $IT/rec && chmod 777 $IT/rec
cp -r src/services/sbom-gen/testdata $IT/testdata
# six.py serve a TestRealVendored: il file di six 1.16.0 (stesso hash dell'indice)
url=$(grep -E '^pypi six 1.16.0 ' src/services/sbom-gen/vendored-libs.txt | cut -d' ' -f4)
docker run --rm -v $IT:/it -w /it alpine:3.21.10 sh -c "wget -q -O /tmp/w.whl '$url' && unzip -q -o -j /tmp/w.whl six.py -d /it"
docker build -t sbom-gen:test --build-arg DB_REFRESH=$(date +%F) -f src/services/sbom-gen/Dockerfile src/services
docker run --rm -v "$PWD/src:/app/src:ro" -v $IT:/out -e CGO_ENABLED=0 -w /app/src/services golang:1.27 \
  go test -c -tags=integration -o /out/sbom.test ./sbom-gen
docker run --rm --network none --read-only --cap-drop ALL --tmpfs /tmp:exec -e RECORD_DIR=/it/rec \
  -v $IT:/it -w /tmp --entrypoint /it/sbom.test sbom-gen:test -test.run TestReal -test.v
```

  `RECORD_DIR` salva gli output reali (`syft-*.out.json`, `trivy-*.out.json`, `sbom-*.cdx.json`) per aggiornare
  `testdata/tools/`. Il binario contiene anche i test unitari, che nell'immagine non trovano `testdata/tools`:
  per questo `-test.run TestReal`.
- Verificato a mano: le SBOM prodotte superano la validazione di `cyclonedx-cli` contro lo schema 1.6.
