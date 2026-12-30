# Note Track 3: `dast-analyzer` e `dast-target`

## Flusso
`dast-analyzer` verifica il `sourceDigest`, aspetta un container `dast-target` mai usato (`bootId` nuovo), gli invia lo
snapshot come tar, avvia l'applicazione, esegue ZAP e ferma la sandbox. `dast-target` esce e Docker lo riavvia: processi
(anche con `setsid`), `/tmp` e `/dev/shm` ripartono da zero. **`restart: unless-stopped` fa parte della protezione.**

- La porta `:8000` è del servizio di controllo, che inoltra all'applicazione su loopback e aggiunge un nonce del job a
  ogni risposta. Il nonce prova da quale container e job arriva la risposta, non che l'applicazione sia onesta.
- ZAP esce solo da un proxy locale che ammette solo `dast-target:8000`: link, redirect e OpenAPI non lo portano sui
  servizi di `verifier-net`. `:8443` non ascolta sulla rete della sandbox.
- ZAP non cerca aggiornamenti e non scarica add-on (opzioni in `zapArgs`); nell'immagine restano solo 12 add-on.
  Anche con `-cmd` apre un proxy con API su `127.0.0.1:8080`: è solo su loopback e chiede una chiave casuale.

## Verdetto (`dast-policy/2`)
`ERROR` > `FAIL` > `PASS`. High (qualunque confidenza tranne "False Positive") → `FAIL`; Medium e Low restano nel report.
Scansione incompleta, errore interno di ZAP o applicazione caduta → `ERROR`. Versione di una dipendenza diversa da
quella dell'immagine → avviso in `target.warnings`, firmato. Guasto della sandbox prima dell'avvio → `502` non firmato.

## Chiave di firma e snapshot: rischio se ZAP viene compromesso
**Il rischio è maggiore che nella SAST**: ZAP elabora le risposte di un'applicazione ostile in esecuzione, con lo stesso
UID del servizio. Senza confinamento un exploit in ZAP leggerebbe `dast.key` e **gli snapshot degli altri job**, perché
`dast-analyzer` monta tutto il volume `job-snapshots`.

- **Mitigazione: Landlock** (`confine.go`). Il processo di ZAP legge solo JVM, librerie, `/zap` e pochi file di sistema,
  scrive solo nella sua home e apre connessioni TCP solo verso il proxy locale. Chiave, certificati e snapshot sono
  negati; `PR_SET_DUMPABLE=0` protegge la memoria del servizio.
- **Filtro seccomp** (`seccomp.go`): Landlock limita solo il TCP normale, quindi ZAP può creare solo socket TCP e UNIX.
  UDP, MPTCP, SCTP, netlink, TCP Fast Open e io_uring sono negati. Scritto per amd64 e arm64; altrove la scansione dà `ERROR`.
  Senza UDP la JVM non può elencare le interfacce di rete: ZAP lo segnala all'avvio con un solo errore nel log, l'unico
  che il verdetto ignora (`noInterfacesRe` in `zap.go`).
- **Kernel senza Landlock** (serve ABI 4, Linux 6.7): il servizio non parte. `ALLOW_UNCONFINED_ZAP=true` lo fa partire
  senza protezione, con avviso nel log e `confinement: "none"` nel report firmato. Provato solo su WSL2 (ABI 7).
- **Resta possibile** con un exploit in ZAP: falsare il report del job in corso, aprire porte TCP effimere in ascolto
  (Landlock non le limita), sfruttare un difetto del kernel. Contro il primo punto nemmeno un
  firmatario separato aiuta: si fiderebbe dello stesso report.

## Limiti
- Solo Python 3.12 e i framework dell'immagine. Dipendenza assente → `ERROR`. **Le applicazioni che richiedono un
  database o variabili d'ambiente proprie danno `ERROR`.**
- Il blocco `if __name__ == "__main__"` non viene eseguito: un `debug=True` lì dentro lo vede solo la SAST.
- Niente pagine dietro login, niente JavaScript (spider AJAX). Parametri non raggiungibili da link, form, rotte o
  OpenAPI non sono provati. Lo spider si ferma a profondità 5 e 50 figli per nodo; risposte lette fino a 4 MiB.
- Un'applicazione può riconoscere ZAP e comportarsi bene: limite di ogni DAST, mitigato da SAST e LLM.
- Un job alla volta, fino a circa 4 minuti; in coda oltre 90 s la risposta è `503`.
- Un redirect che riflette il parametro può dare anche un alert "Path Traversal" (6-5) a bassa confidenza: blocca comunque.

## Tempi misurati
ZAP: circa 20 s su applicazioni piccole, 92 s su una da 50 pagine (limite 150 s). Memoria di picco circa 360 MB su 2 GB.

## Da fare fuori da queste cartelle
- **`verifier`**: timeout del client di almeno 330 s; ritentare su `502` e `503`. Snapshot leggibile da tutti (`0755`/`0644`):
  `dast-analyzer` gira con UID 1000.
- **`pkg/`** (da proporre al gruppo): `key.go` e `server.go` sono copie della SAST. In più qui il server deve poter
  escludere un'interfaccia di rete.
- **`MONITOR_ANALYSIS_TIMEOUT`**: fatto, ora 1020 s (300 s erano troppo pochi per la pipeline completa).
- **`architecture.md`**: Gabriele, vedi `punti-aperti-gruppo.md` §5.

## Aggiornare ZAP
Cambiare tag e digest in `Dockerfile` e i nomi degli add-on. `rulesetHash` ed `engineVersion` cambiano e `oracle`
segnala i certificati da ri-verificare. Se cambia la logica del verdetto, aggiornare `policyVersion` in `attest.go`.

## Test di integrazione (ZAP reale, circa 2 minuti)
```bash
src/services/analyzers/dast/integration/run.sh                 # tutti, quattro progetti Compose in parallelo
src/services/analyzers/dast/integration/run.sh TestRealHostile # un solo gruppo
```
Lo script usa le voci reali di `docker-compose.yml` con chiavi e certificati temporanei, e alla fine rimuove container,
reti e volumi creati. Il giro completo dal `verifier` non è ancora provato: manca la sua parte 2.
