# Verifica Formale con PRISM — `eth-adam` (Track 4)

Questa directory contiene il modello **DTMC** (*Discrete-Time Markov Chain*) e le proprietà **PCTL** usate per verificare formalmente il ciclo di vita dei job e il **Runtime Enforcement Monitor** di `eth-adam` con **PRISM 4.12**.

## File presenti

| File | Descrizione |
| :--- | :--- |
| [eth_adam_monitor.pm](./eth_adam_monitor.pm) | Modello DTMC allineato 1:1 agli 11 stati di `schema.JobState` (`types.go`) e alle transizioni di `architecture.md` §4.4 |
| [properties.pctl](./properties.pctl) | 13 proprietà PCTL (Safety, non-override `AC-INT-CERT-01`, Guarantee/Bounded Response, BSCC e metriche quantitative) |
| [prism_results.txt](./prism_results.txt) | Output completo archiviato della verifica e dell'esperimento di sensibilità eseguiti con PRISM 4.12 |

## Origine delle proprietà verificate

1. **Criterio obbligatorio d'esame** ([eval_criteria.md](../development/evaluation/eval_criteria.md)): richiede la modellazione mediante Markov Chain di un'unità e la verifica di proprietà di **Safety / Guarantee / Response** con PRISM.
2. **Specifica architetturale** ([architecture.md](../development/architecture.md) §4.4): definisce gli 11 stati di `JobState` e le due proprietà canoniche (`Safety` e `Guarantee/Response`).
3. **Modello delle minacce `DUAl-STRIDE`**: traduce in invarianti verificabili i requisiti critici `AC-INT-CERT-01` (un `LLM PASS` non può mai scavalcare un `SAST FAIL`), `MC-CLU-SBOM-01` (integrità SBOM/Trivy), protezione da prompt injection (`Shieldstral`), integrità crittografica (Ed25519 + digest SHA-256 + prova ZK) e `MC-CLU-CERT-02` (scadenza a 90 giorni).

Il parametro `p_oracle_fault = 0.01` modella esplicitamente un `oracle` buggato o compromesso che tenta di saltare i propri controlli e inoltrare direttamente il job a `MONITOR_CHECK` senza passare da `PROVING`: gli stati illegali raggiungono davvero il monitor, dimostrando che è proprio il **Runtime Enforcement Monitor** (`EnforceSafety` + `EnforceGuarantee`) a bloccarli (`halt -> REJECTED`).

## Significato degli operatori PCTL (`P<=0`, `P>=1`, `P=?`)

In PCTL (*Probabilistic Computation Tree Logic*) le proprietà booleane si esprimono tramite soglie di probabilità. Poiché ogni probabilità appartiene all'intervallo `[0, 1]`:

| Operatore | Significato esatto | Impiego in `properties.pctl` |
| :--- | :--- | :--- |
| **`P<=0 [ F bad ]`** | Probabilità **esattamente `0`** (*"prima o poi lo stato vietato non si raggiunge mai"*). Equivale logicamente a `P>=1 [ G !bad ]` (*"sempre sicuro al 100%"*). | **Safety (`P1..P5`)**: `Result: true` significa che su tutti gli stati raggiungibili nessun percorso viola la proprietà. |
| **`P>=1 [ F<=T ok ]`** / **`P>=1 [ G cond ]`** | Probabilità **esattamente `1`** (*certezza assoluta*). | **Guarantee / Bounded Response (`P6..P7`)** entro `11`/`13` step e **BSCC (`P8..P9`)**: raggiungimento certo e irreversibilità degli stati terminali. |
| **`P=? [ F target ]`** | Non è un controllo booleano, ma richiede il **valore numerico esatto** della probabilità. | **Analisi quantitativa (`P10..P12b`)**: stima parametrica di certificazione, rigetto, scadenza e revoca dato il profilo configurato. |

## Scelta e calibrazione dei parametri di probabilità

Il modello definisce 14 costanti (`const double p_...`) in [eth_adam_monitor.pm](./eth_adam_monitor.pm). Trattandosi di un prototipo privo di telemetria storica di produzione, questi valori sono **stime ingegneristiche di uno scenario operativo plausibile** (non misure empiriche), suddivise in quattro famiglie:

| Famiglia | Parametri (default) | Criterio di scelta |
| :--- | :--- | :--- |
| **Comportamento utente** | `p_url_valid = 0.95`, `p_confirm = 0.90`, `p_revoke = 0.15` | La maggioranza delle richieste ha URL valido e viene confermata entro `CONFIRMATION_TTL` (15 min); si assume che il 15% dei certificati venga revocato manualmente (`AAL2`) prima dei 90 giorni e l'85% scada naturalmente. |
| **Affidabilità infrastruttura** | `p_fetch_ok = 0.95`, `p_analyze_ok = 0.92`, `p_within_timeout = 0.97`, `p_zk_ok = 0.98` | Valori elevati ma strettamente `< 1.0`, così PRISM esplora effettivamente i rami di errore rete, crash worker, timeout e fallimento prover. |
| **Pass rate analizzatori** | `p_sbom_pass = 0.88`, `p_sast_pass = 0.85`, `p_dast_pass = 0.90`, `p_llm_pass = 0.92` | `SAST` e `SBOM/Trivy` sono modellati leggermente più selettivi rispetto a `DAST` e `LLM`. Sui fallimenti LLM è fissata una ripartizione `0.3` prompt injection (`Shieldstral`) / `0.7` altri finding. |
| **Integrità crittografica & fault injection** | `p_sigs_ok = 0.99`, `p_digest_ok = 0.99`, `p_oracle_fault = 0.01` | Firme Ed25519 e digest sono quasi sempre validi (`99%`), ma viene introdotto un `1%` intenzionale di bypass Oracle per testare formalmente le guardie del Monitor. |

> **Nota metodologica fondamentale:** le proprietà qualitative di sicurezza (`P1..P9 = true`) **non dipendono dai valori numerici scelti**: restano valide per qualunque assegnazione delle probabilità in `(0, 1)`, poiché derivano esclusivamente dalla struttura logica delle guardie del Monitor. I valori quantitativi (`P10..P12b`) sono invece parametrici (verificati tramite *sensitivity sweep*) e, in produzione, possono essere sostituiti direttamente con le frequenze osservate in `certificate-db` senza modificare il modello.

## Come sono state verificate le proprietà (PRISM 4.12)

L'output integrale della verifica è archiviato in [prism_results.txt](./prism_results.txt). I passaggi eseguiti da PRISM sono:

1. **Costruzione del modello (`symbolic` engine / MTBDD)**: raggiungibilità BFS completata in `15` iterazioni e **`0.018 s`**, producendo **`433` stati raggiungibili (`1` iniziale)**, **`653` transizioni** e **`0` deadlock** (grazie ai self-loop `1.0` sugli stati assorbenti `REJECTED`, `EXPIRED`, `REVOKED`).
2. **Verifica qualitativa `P1..P5` (`P<=0`)**: per soglie `0/1` PRISM esegue analisi strutturale su grafo senza calcolo floating-point (`Probability bound in formula is 0/1`). Tutti i 5 invarianti restituiscono `yes = 0, no = 433, maybe = 0` → **`true`**.
3. **Bounded Response `P6..P7` (`P>=1 [ F<=T ... ]`)**: precomputazione `Prob0` (`yes = 123, no = 2, maybe = 308`) seguita dal calcolo iterativo limitato sul motore **Hybrid** (`11` e `13` iterazioni) → **`true`** su tutti gli stati target/iniziali.
4. **BSCC `P8..P9` (`P>=1`)**: analisi qualitativa `Prob0`/`Prob1` (`0/1` bound): `P8` vale su tutti i `433` stati (`yes = 433, no = 0`); `P9` è soddisfatta su tutte le **`124` di `124`** istanze degli stati assorbenti (`filter(forall, ...)`).
5. **Verifica quantitativa `P10..P12b` (`P=?`)**: precomputazione `Prob0`/`Prob1` seguita dal motore **Hybrid** (matrice MTBDD + esplicita sparsa) risolto con metodo iterativo di **Jacobi** (`13–15` iterazioni in `0.001 s`), ottenendo risultati in virgola mobile esatta coerenti con il prodotto chiuso delle probabilità lungo il cammino valido.
6. **Esperimento di sensibilità**: sweep parametrico `-const 'p_sast_pass=0.2:0.2:1.0'` eseguito separatamente su `P10` e `P2`.

## Risultati PRISM 4.12 (parametri di default)

- **Tipo modello**: `DTMC` (`433` stati raggiungibili, `1` iniziale, `653` transizioni, `0` deadlock)
- **Tempo di costruzione**: `0.018 s` (BFS `15` iterazioni, matrice `820` nodi MTBDD)

| ID | Proprietà PCTL | Metodo PRISM | Esito |
| :--- | :--- | :--- | :--- |
| P1 | `P<=0 [ F ("certified" & !("safety_ok" & within_timeout)) ]` | Bound `0/1` (`0/433`) | **`true`** |
| P2 | `P<=0 [ F ("certified" & !sast_pass & llm_pass) ]` (`AC-INT-CERT-01`) | Bound `0/1` (`0/433`) | **`true`** |
| P3 | `P<=0 [ F ("certified" & !sbom_pass) ]` (`MC-CLU-SBOM-01`) | Bound `0/1` (`0/433`) | **`true`** |
| P4 | `P<=0 [ F ("certified" & injection_detected) ]` (Shieldstral) | Bound `0/1` (`0/433`) | **`true`** |
| P5 | `P<=0 [ F ("certified" & (!sigs_valid \| !digest_match \| !zk_valid)) ]` | Bound `0/1` (`0/433`) | **`true`** |
| P6 | `filter(forall, P>=1 [ F<=11 ("certified" \| "rejected") ], "fetching")` | Hybrid (`11` iter., `1/1`) | **`true`** |
| P7 | `P>=1 [ F<=13 ("certified" \| "rejected") ]` | Hybrid (`13` iter., `1/1`) | **`true`** |
| P8 | `P>=1 [ F "absorbing" ]` | Bound `0/1` (`433/433`) | **`true`** |
| P9 | `filter(forall, P>=1 [ G "absorbing" ], "absorbing")` | Bound `0/1` (`124/124`) | **`true`** |
| P10 | `P=? [ F "certified" ]` | Hybrid + Jacobi (`13` iter.) | **`0.431199`** (`43.12%`) |
| P11 | `P=? [ F "rejected" ]` | Hybrid + Jacobi (`13` iter.) | **`0.568801`** (`56.88%`) |
| P12a | `P=? [ F "expired" ]` (`MC-CLU-CERT-02`) | Hybrid + Jacobi (`15` iter.) | **`0.366519`** (`36.65%`) |
| P12b | `P=? [ F "revoked" ]` (`REVOKER_ROLE` AAL2) | Hybrid + Jacobi (`15` iter.) | **`0.064680`** (`6.47%`) |

Controlli di coerenza:
- `P10 + P11 = 0.431199 + 0.568801 = 1.000000`
- `P12a + P12b = 0.366519 + 0.064680 = 0.431199 = P10`
- `P12a = P10 * (1 - 0.15)` e `P12b = P10 * 0.15`
- `P10` coincide con il prodotto chiuso dei pass rate lungo il cammino valido (tutti i tentativi di bypass `p_oracle_fault` vengono fermati in `MONITOR_CHECK`).

### Esperimento di sensibilità (`p_sast_pass = 0.2 : 0.2 : 1.0`)

| `p_sast_pass` | Stati | P10 (`P=? [ F "certified" ]`) | P2 (`AC-INT-CERT-01`) |
| :---: | :---: | :---: | :---: |
| `0.2` | 433 | `0.101459` (`10.15%`) | **`true`** |
| `0.4` | 433 | `0.202917` (`20.29%`) | **`true`** |
| `0.6` | 433 | `0.304376` (`30.44%`) | **`true`** |
| `0.8` | 433 | `0.405834` (`40.58%`) | **`true`** |
| `1.0` | 223 | `0.507293` (`50.73%`) | **`true`** |

All'aumentare di `p_sast_pass`, la probabilità di certificazione `P10` cresce linearmente; con `p_sast_pass = 1.0` i rami di fallimento SAST non sono più raggiungibili (stati ridotti da `433` a `223`). La proprietà di non-override `P2` resta **`true`** in ogni configurazione.

## Evidenze grafiche (`docs/latex/immagini/prism_result/`)

Le 5 immagini prodotte a supporto della verifica sono archiviate in `docs/latex/immagini/prism_result/` per l'inclusione nel capitolo di valutazione della relazione LaTeX:

| Immagine | Contenuto e significato tecnico |
| :--- | :--- |
| [prism_dtmc_11stati.png](../latex/immagini/prism_result/prism_dtmc_11stati.png) | Diagramma della catena di Markov discreta (DTMC) a 11 stati: illustra la pipeline `SUBMITTED → AWAITING CONFIRM. → FETCHING → ANALYZING (stage 0..4) → AGGREGAT. (step 0..2) → PROVING (ZK/Noir) → MONITOR CHECK → CERTIFIED → EXPIRED / REVOKED`, lo stato assorbente `REJECTED`, i self-loop `1.0` sulle tre BSCC, l'arco tratteggiato `fault 0.01` di bypass Oracle e le decisioni deterministiche `dump`/`halt` del Reference Monitor. |
| [prism_log.png](../latex/immagini/prism_result/prism_log.png) | Output della scheda **Log** di PRISM 4.12 (`xprism`) alla costruzione del modello (`engine: symbolic`): conferma modulo `eth_adam_monitor`, 12 variabili, 8 label, BFS completata in `15` iterazioni, `433` stati raggiungibili (`1` iniziale), `653` transizioni, matrice MTBDD da `820` nodi (`19` terminali, `653` minterm) e assenza di deadlock. |
| [prism_properties.png](../latex/immagini/prism_result/prism_properties.png) | Schermata **Properties** di `xprism` con l'esito delle 13 proprietà PCTL: 9 spunte verdi (`true`) per Safety (`P1..P5`), Guarantee/Bounded Response (`P6..P7`) e BSCC (`P8..P9`), accompagnate dai 4 riquadri *Property Details* delle metriche quantitative nello stato iniziale (`certified = 0.431199`, `rejected = 0.568801`, `expired = 0.366519`, `revoked = 0.064680`). |
| [prism_simulator_halt.png](../latex/immagini/prism_result/prism_simulator_halt.png) | Traccia passo-passo nel **Simulator** di `xprism` dello scenario di fault injection `AC-INT-CERT-01`: il job supera `SBOM`, `DAST` e `LLM` (`llm_pass = true`) ma fallisce `SAST` (`sast_pass = false`); allo step `11` il guasto Oracle (`p_oracle_fault = 0.01`) salta `PROVING` e porta il job in `MONITOR_CHECK` (`state = 6`, `zk_valid = false`), dove allo step `12` il Reference Monitor esegue deterministicamente `halt` verso `REJECTED` (`state = 8`, label `rejected` e `absorbing` attive, `deadlock` disattivo, self-loop `state' = 8` con probabilità `1`). |
| [prism_sweep_p10.png](../latex/immagini/prism_result/prism_sweep_p10.png) | Grafico dell'esperimento di sensibilità (*New experiment* in `xprism`) per `P10 = P=? [ F "certified" ]` al variare di `p_sast_pass` in `[0.2, 1.0]` con passo `0.2`: mostra la crescita lineare della probabilità di certificazione dal `10.15%` al `50.73%`, mentre l'invariante di non-override `P2` resta `true` in ogni configurazione. |

## Riproduzione (CLI e GUI `xprism`)

### Da riga di comando (CLI)

```bash
# Verifica completa delle 13 proprieta'
prism docs/formal/eth_adam_monitor.pm docs/formal/properties.pctl

# Esperimento di sensibilita' (esempio su P10)
prism docs/formal/eth_adam_monitor.pm docs/formal/properties.pctl -prop 10 -const 'p_sast_pass=0.2:0.2:1.0'
```

### Nella GUI `xprism`

```bash
xprism docs/formal/eth_adam_monitor.pm
```

1. Nella scheda **Model** è visibile il codice `eth_adam_monitor.pm` (`Model -> Build model` o `F2` per costruire i 433 stati).
2. Nella scheda **Simulator** è possibile cliccare **New path** e avanzare passo-passo osservando le variabili `state`, `stage`, `sast_pass`, `zk_valid`, ecc.
3. Nella scheda **Properties** aprire `docs/formal/properties.pctl` tramite **Properties -> Open properties list**.
4. Selezionare una o più proprietà e cliccare **Verify** (tasto destro -> `Verify`).
5. Per replicare l'esperimento di sensibilità nella GUI: rimuovere temporaneamente `= 0.85` da `const double p_sast_pass`, quindi su `P10` scegliere **New experiment** (`0.2`, `1.0`, `0.2`) e visualizzare il grafico con **Plot**.
