# eth-adam — Cosa fare da qui in avanti

**Ultimo aggiornamento: 10/12/2026** (repo al commit `a2a85e9` di Alessandro + diagramma abuse rifatto dalla tabella v2) · Gruppo BlockchainzGurus · Prof. Spalazzi

> File vivo: va aggiornato a ogni avanzamento. Dice **a che punto siamo** (guardando i file del repo) e **cosa resta**.
> Per capire il progetto nel suo insieme: `Progetto/01_Panoramica_progetto.md`. Guida ufficiale: `docs/development/steps.md`. Criteri: `docs/development/eval_criteria.md`.

---

## 0. Registro degli aggiornamenti

| Data | Chi | Cosa è cambiato |
|---|---|---|
| 05/12 | Nicola (+Claude) | Prima versione del file |
| 07–08/12 | Alessandro | AD con 20 dipendenze (`system-decomposition.lonestar.json`), identificazione degli asset (`assets_identification.png`) |
| 08/12 | Gabriele, Serena | Use case in lonestar, tabella `threat model/DUAl-STRIDE_version2.xlsx` (asset dell'AD, nuovi attacchi sul Login) |
| 08/12 | Nicola (+Claude) | Revisione tabella → `DUAl-STRIDE_version3.xlsx`; abuse e misuse rigenerati **sull'AD** e allineati alla tabella; misuse aggiunti alla relazione; generatore in `docs/threat model/generator/` |
| 10/12 | Alessandro | Template Jacobson (`docs/risk_assessment/Jacobson_scheme-template.xlsx`); diagrammi abuse/misuse del 08/12 spostati in `cases/old/` |
| 10/12 | Nicola (+Claude) | **Diagramma abuse rifatto sull'AD a partire dalla tabella v2** (`cases/abuse_cases_AD_attackers.lonestar.json`): 13 casi, 5 attaccanti, dipendenze da e verso gli attaccanti in rosso. Script `generator/gen_istar_v2.py` |

---

## 1. Lavagna del 08/12 (cosa resta, in ordine)

| # | Voce | Stato | Note |
|---|---|---|---|
| 1 | ~~STRIDE asset~~ | ✅ | Asset dall'AD: Manage Users Authentication, Code, SBOM, Certificate |
| 2 | ~~Rivedere abuse/misuse e allineare~~ | ✅ con sospesi | Vedi §3: decisioni da prendere nel gruppo |
| 3 | **Meccanismi di dependability** | 🔴 | Quali meccanismi realizzano i controlli scelti (ridondanza, diversità, monitoraggio, isolamento…): ponte tra requisiti e design |
| 4 | **Secure design** | 🔴 | Architettura motivata, linee guida OWASP / Saltzer & Schroeder / Sommerville |
| 5 | **PRISM per le proprietà** | 🔴 | Catena di Markov di **un'unità** + 1 proprietà Safety + 1 Guarantee/Response |
| 6 | **Scelte tecnologiche** | 🔴 | Tabella "tecnologia → rischio mitigato → riferimento", motivata dalle 4 analisi |
| 7 | **Programmazione sicura** | 🔴 | Contratti con OpenZeppelin + EthTrust SL v2, runtime enforcement monitor, Remix Analyzer + Solhint, test su Besu |

Mancano ancora dalla Fase 1: **specifica dei requisiti** (passo 7) e **AD+Control** (vedi §4).

---

## 2. Stato degli artefatti

Legenda: ✅ fatto · 🟡 in parte / da sistemare · 🔴 non iniziato

### 2.1 Fase 1 — Analisi del rischio

| Passo | Artefatto | Stato | Dove / note |
|---|---|---|---|
| 1 | ER | 🟡 | `iStar model/new_model-no_system-boundary.txt` |
| 1 | LR | 🟡 | `cases/use-cases.lonestar.json` (Gabriele, 08/12) + `use_cases_only_asset_v3.txt`: dichiarare quale è l'ufficiale e archiviare le altre |
| 1 | AD | ✅ | `system-decomposition.lonestar.json`: 9 sotto-attori, 20 dipendenze. Refusi rimasti: "Autentication", "Autenticate", "analizer" |
| 2 | AD+Asset | 🟡 | `assets_identification.png` evidenzia i 4 asset; mancano i **softgoal di dependability** collegati agli asset (passo 2.1 della guida) |
| 2–6 | Tabella DUAL-STRIDE | ✅ | **`threat model/DUAl-STRIDE_version3.xlsx`** (fonte unica). Celle cambiate in giallo, motivo nel commento. `version2` resta come riferimento |
| 4 | Abuse case | ✅ | 14 casi in tabella = 14 schede in `latex/capitoli/03a_abuse_cases.tex` = 14 alberi in `cases/abuse_cases_AD_attackers.lonestar.json` (+5 solo nel diagramma, §3) |
| 4 | Misuse case | ✅ | 5 casi in tabella = 5 schede in `03b_misuse_cases.tex` (nuovo) = alberi in `cases/misuse_cases_AD.lonestar.json` (+3 solo nel diagramma, §3) |
| 4 | Attack tree (AD+Attackers) | 🟡 | **Abuse**: `cases/abuse_cases_AD_attackers.lonestar.json`, costruito sull'AD dalla **tabella v2** (10/12). Da aprire in lonestar: layout, is-a, export SVG. **Misuse**: la versione sull'AD (dalla v3) è in `cases/old/misuse_cases_AD.lonestar.json`, oggi non c'è un diagramma misuse attivo |
| 5–6 | Probabilità, rischio, strategie, controlli, R.o.C. | 🟡 | Nella tabella; regola di selezione con **R.o.C. min** e soglie di priorità scritte nella nota in fondo. 6 casi risultano tollerati (§3) |
| — | Riferimenti ai cataloghi | 🟡 | Presenti; **da controllare sui siti ufficiali** annotando la versione |
| 7 | Specifica dei requisiti | 🔴 | §4 |
| 7 | AD+Control | 🔴 | §4 |

### 2.2 Fasi 2–5

| Fase | Stato | Note |
|---|---|---|
| 2 Progettazione | 🔴 | `04_progettazione.tex` è uno schema generico + `\todo` |
| 3 Implementazione | 🔴 | `src/` vuoto. LLM: Tunatron o Gemma 4 E4B, decisione rimandata |
| 4 Test / Besu / installer | 🔴 | Nessuna rete Besu, nessun test, nessuna CI (`.github/` vuota) |
| 5 Relazione | 🟡 | Cap. 3 ha abuse + misuse; resto `\todo`. `metadati.tex` con titolo vecchio e matricole segnaposto |
| Git | 🟡 | Tutti contribuiscono; sempre su `main`, nessuna PR/tag/CI. Da rimuovere dal repo il file temporaneo `docs/threat model/~$DUAl-STRIDE_template.xlsx` (`git rm` — ora è nel `.gitignore`) |

---

## 3. Decisioni in sospeso (da prendere insieme)

0. **Quale tabella è quella ufficiale, v2 o v3?** Dal 10/12 il diagramma abuse viene dalla **v2**, mentre la relazione (`03a_abuse_cases.tex`, `03b_misuse_cases.tex`) è ancora generata dalla **v3**. Differenze che oggi rendono diagramma e relazione diversi:
   - v2: `AC-EXT-LOGIN-03` copre due attacchi (flooding e DoS); v3: separati in `AC-EXT-LOGIN-03` e `AC-EXT-LOGIN-04`
   - v2: `AC-INT-LOGIN-01` è di un "Internal Attacker" generico; v3: Malicious Requester
   - v3 ha anche le correzioni numeriche (probabilità di `AC-EXT-CERT-01`, impatto della prompt injection), le priorità calcolate e la colonna di selezione
   - nel diagramma v2 non ci sono i casi "solo diagramma" (punto 1) né l'albero *Evade all security analyzers*
   Scelta la tabella, si rigenerano dalla stessa sia il diagramma sia la relazione.

1. **Casi presenti solo nei diagrammi** (né in tabella né nella relazione). Per ognuno: o si aggiunge in tabella (con numeri e controlli), o si toglie dal diagramma.
   - `AC-EXT-CODE-01` repository malevolo che attacca il client git
   - `AC-INT-CODE-02` codice fuori dal digest (submodule / Git LFS)
   - `AC-INT-CODE-03` swap del commit dopo l'analisi (TOCTOU) — *rinumerato: prima era AC-INT-CODE-01, ID ora usato dalla prompt injection*
   - `AC-EXT-CERT-03` portale di verifica falso
   - `AC-INT-CERT-03` backdoor nascosta al DAST — *rinumerato: prima era AC-INT-CERT-04, ID ora usato dal flooding*
   - `MC-CLU-CODE-01` branch al posto del commit · `MC-CLU-CODE-02` URL sbagliato · `MC-CLU-CODE-03` report ignorato

   Attenzione: **senza questi, l'asset Code in tabella ha un solo attacco** (prompt injection, interno) e **nessun caso esterno né maldestro**. I criteri chiedono casi *per ogni asset e per ogni tipo di attore*.

2. **6 casi tollerati dalla regola del R.o.C. min**: AC-EXT-LOGIN-03, AC-EXT-LOGIN-04, MC-CLU-LOGIN-01, MC-CLU-SBOM-01, MC-CLU-SBOM-02, AC-INT-CERT-04. Problemi:
   - in tabella hanno strategia "Mitigate" ma l'esito è "tolleriamo": strategia o numeri vanno resi coerenti;
   - **AC-EXT-LOGIN-03 e MC-CLU-LOGIN-01 hanno priorità High** (sopra la soglia di tolleranza): o si rivedono le stime o si cerca un controllo migliore.

3. **Nome dell'asset "Manage Users Authentication"**: nell'AD è un *goal*, non una risorsa. Un asset dovrebbe essere una risorsa (es. "User data" dell'Identity DB, o "User credentials"). Se si cambia, va cambiato in AD+Asset, tabella e `texts.py`.

4. **Attore di AC-INT-LOGIN-01**: in tabella era "Internal Attacker" generico; l'ho assegnato a **Malicious Requester**. Confermare.

5. **Prompt injection sotto Code**: resta su Code come da tabella (goal *Violation of Assurance [Code]*). Nel diagramma il nodo compare anche nel ramo *Evade LLM* dell'albero "Evade all security analyzers", così l'AND tra SAST, LLM e DAST resta completo.

6. **Minacce con un solo controllo** (8 abuse case e tutti i 5 misuse): la guida chiede di scegliere tra controlli; con uno solo non c'è scelta. Aggiungere almeno un'alternativa dove possibile.

7. **Soglie di priorità** introdotte nella tabella (Low < 4,5 ≤ Medium < 9 ≤ High): prima ogni riga aveva una priorità scritta a mano e non coerente. Confermare le soglie.

8. **Is-a tra attaccanti** (Malicious Developer/Requester/Compromised Analyzer *is-a* Internal Attacker, Compromised Analyzer *is-a* Security Analyzer; Clumsy Developer/Requester *is-a* Clumsy User): il formato lonestar dei nostri file non ha link tra attori, quindi **vanno aggiunti a mano nell'editor**.

---

## 4. Prossimi passi (proposta)

| Ordine | Cosa | Chi (proposta) | Note |
|---|---|---|---|
| 1 | Decisioni §3 (30 min insieme) | tutti | poi rigenerare con il generatore |
| 2 | Aprire i nuovi diagrammi in lonestar, sistemare il layout, aggiungere is-a, esportare SVG/PDF | Nicola | `cases/abuse_cases_AD_attackers.lonestar.json`, `misuse_cases_AD.lonestar.json` |
| 3 | Softgoal di dependability nell'AD (completare AD+Asset) | Alessandro | testi del foglio *Policy Objectives* |
| 4 | **Specifica dei requisiti** `docs/requirements/security_requirements.md`: un `SR-xx` per ogni controllo SELECTED | Gabriele | input di AD+Control, design e test |
| 5 | **AD+Control**: un attore per ogni controllo scelto | Alessandro | dopo il punto 4 |
| 6 | **Meccanismi di dependability** + **secure design** (cap. 4) | Serena + Nicola | dai requisiti |
| 7 | **PRISM**: unità scelta (proposta: pipeline di attestazione), proprietà Safety + Response | da assegnare | le stesse proprietà servono al runtime monitor |
| 8 | **Scelte tecnologiche** motivate | da assegnare | tabella con riferimenti ai cataloghi |
| 9 | Repo: struttura `src/`, branch protetto, CI; rete **Besu** QBFT 4 validatori | da assegnare | sblocca la programmazione sicura |
| 10 | Controllo ID dei cataloghi sui siti ufficiali | Serena | annotare la versione consultata |
| 11 | Domande al prof (rete bayesiana vs ZK, target DAST, scheda 2026/27, bonus gennaio, percorsi alternativi negli use case) | Gabriele | `docs/questions/` |

**Calendario indicativo** (consegna entro fine gennaio, se il bonus è confermato):

| Periodo | Obiettivo |
|---|---|
| 8–14 dic | Decisioni §3, requisiti, AD+Asset, AD+Control, inizio design e PRISM |
| 15–21 dic | Design, scelte tecnologiche, interfacce, contratti v0 su Besu |
| 22 dic–6 gen | Orchestratore end-to-end con un analizzatore, SBOM (pausa festività) |
| 7–16 gen | Altri analizzatori, runtime monitor, test e copertura |
| 17–24 gen | Installer, demo, relazione completa |
| 25–31 gen | Presentazione, revisione incrociata, consegna |

---

## 5. Regole di lavoro

1. **La tabella è la fonte unica dei numeri.** Si cambia `DUAl-STRIDE_version3.xlsx`, la si salva in Excel/LibreOffice, poi si rigenera con `docs/threat model/generator/` (istruzioni nel suo README). Mai cambiare a mano i numeri nel `.tex` o nei diagrammi.
2. **Un ID = un attacco**, uguale in tabella, diagrammi e relazione. Non riusare un ID per un attacco diverso.
3. **Nomi uguali ovunque** (nodi dell'AD, asset, attori).
4. **Un file di diagramma alla volta, un autore alla volta**: i `.json` non si uniscono bene con git.
5. **Ogni scelta ha un perché scritto**: all'orale ogni controllo va giustificato con la minaccia che mitiga.
6. **Questo file si aggiorna** a ogni avanzamento (registro al §0).
