# eth-adam — Cosa fare da qui in avanti

**Ultimo aggiornamento: 12/12/2026** (repo al commit `835dce2`) · Gruppo BlockchainzGurus · Prof. Spalazzi

> File vivo: va aggiornato a ogni avanzamento. Dice **a che punto siamo** (guardando i file del repo) e **cosa resta**.
> **Guida completa (dove siamo, cosa manca, come farlo, calendario, divisione del lavoro): `Progetto/guida_completamento.md` (fuori dal repo).**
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
| 10/12 | Nicola (+Claude) | **Rollback alla tabella v2, ufficiale.** Tolta la v3 (in `threat model/old/DUAl-STRIDE_version3_rollback.xlsx`). Rigenerati dalla v2: relazione abuse (13 casi) e misuse (5 casi), diagramma misuse sull'AD (`cases/misuse_cases_AD.json`). Il diagramma abuse sistemato in lonestar è `cases/abuse_cases_AD.json` |
| 10/12 | Gabriele | Diagramma misuse sull'AD `cases/misuse_case-ad.json` (+ PNG) |
| 10/12 | Serena | Attack tree `iStar model/attack_tree.json` (piStar: External/Internal Attacker, ID CAPEC nei nodi) |
| 10/12 | Alessandro | Schede Jacobson `risk_assessment/Jacobson_scheme.xlsx`: LOGIN-01 e LOGIN-02 compilate |
| 12/12 | Nicola (+Claude) | Analisi del progetto d'esempio (`Progetto/ESEMPIO`) e **guida completa** `Progetto/guida_completamento.md` (fuori dal repo) |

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
| 2–6 | Tabella DUAL-STRIDE | ✅ | **`threat model/DUAl-STRIDE_version2.xlsx`** (ufficiale, fonte unica). La v3 è stata scartata (rollback del 10/12) |
| 4 | Abuse case | 🟡 | 13 casi in tabella v2 = 13 schede in `latex/capitoli/03a_abuse_cases.tex`. **Schede Jacobson** (formato del prof): 2 su 18 in `risk_assessment/Jacobson_scheme.xlsx` |
| 4 | Misuse case | ✅ | 5 casi in tabella v2 = 5 schede in `03b_misuse_cases.tex`; diagramma `cases/misuse_case-ad.json` (Gabriele) |
| 4 | Attack tree (AD+Attackers) | 🟡 | **Due versioni da unificare**: `cases/abuse_cases_AD.json` (5 attaccanti, goal come la tabella) e `attack_tree.json` di Serena (2 attaccanti, ID CAPEC nei nodi, nomi dei goal diversi). Poi is-a ed export SVG |
| 5–6 | Probabilità, rischio, strategie, controlli, R.o.C. | 🟡 | Nella tabella v2. La scelta del controllo (R.o.C. min) è calcolata dal generatore e riportata nella relazione: 7 voci risultano tollerate (§3) |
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

> Elenco completo e aggiornato al §12 della guida (`Progetto/guida_completamento.md`). Nuove dal 10/12: quale attack tree tenere; Jacobson come formato unico delle schede.

Con la tabella v2 ufficiale restano aperti questi punti (erano stati corretti nella v3, poi scartata):

1. **Casi tollerati dalla regola del R.o.C. min** (nessun controllo con R.o.C. min > 0): AC-EXT-LOGIN-03 (entrambe le varianti), **AC-EXT-CERT-01**, AC-INT-CERT-04, MC-CLU-LOGIN-01, MC-CLU-SBOM-01, MC-CLU-SBOM-02. In tabella hanno tutti strategia "Mitigate": strategia e risultato non sono coerenti.
   - **AC-EXT-CERT-01** (registrazione diretta di un certificato falso) è il più delicato: risulta tollerato perché la probabilità inerente è 0,05–0,3. Va stimata *senza* controlli, e senza `onlyAttestor` chiunque può chiamare la funzione. Con 0,6–0,9 il controllo verrebbe scelto.
2. **`AC-EXT-LOGIN-03` copre due attacchi diversi** (flooding e DoS), con probabilità diverse. Nella relazione e nel diagramma è trattato come un caso con due varianti; in alternativa si separano in due ID.
3. **Impatto della prompt injection (`AC-INT-CODE-01`) 10–14 su Code che vale 5–10**: impatto maggiore del valore dell'asset.
4. **`AC-INT-LOGIN-01` ha un "Internal Attacker" generico**: nel diagramma c'è l'attore Internal Attacker solo per questo caso. Assegnarlo a un attaccante concreto (es. Malicious Requester)?
5. **Priorità scritte a mano e non coerenti** (es. AC-EXT-CERT-04 High con rischio 6, MC-CLU-LOGIN-01 Medium con rischio 9). Fissare delle soglie.
6. **Riferimenti mancanti** in MC-CLU-LOGIN-01 (nella relazione compare "da completare").
7. **Asset "Manage Users Authentication"**: nell'AD è un *goal*, non una risorsa.
8. **Copertura dei criteri** (casi per ogni asset e tipo di attore): Code ha solo un attacco interno, nessun esterno né maldestro. I casi TOCTOU, submodule, git client, portale falso, backdoor DAST e MC-CLU-CODE-01/02/03 non sono nella v2 (restano in `cases/old/`).
9. **Righe con un solo controllo**: 8 abuse case e tutti i misuse, quindi non c'è una vera scelta tra controlli.
10. **Is-a tra attaccanti** e tra utenti maldestri: da aggiungere a mano in lonestar.

## 4. Prossimi passi (proposta)

| Ordine | Cosa | Chi (proposta) | Note |
|---|---|---|---|
| 1 | Decisioni §3 (30 min insieme) | tutti | poi rigenerare con il generatore |
| 2 | Diagrammi in lonestar: layout del misuse, is-a, export SVG/PDF | Nicola | `cases/abuse_cases_AD.json`, `cases/misuse_cases_AD.json` |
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

1. **La tabella è la fonte unica dei numeri.** Si cambia `DUAl-STRIDE_version2.xlsx`, la si salva in Excel/LibreOffice, poi si rigenera con `docs/threat model/generator/` (istruzioni nel suo README). Mai cambiare a mano i numeri nel `.tex` o nei diagrammi.
2. **Un ID = un attacco**, uguale in tabella, diagrammi e relazione. Non riusare un ID per un attacco diverso.
3. **Nomi uguali ovunque** (nodi dell'AD, asset, attori).
4. **Un file di diagramma alla volta, un autore alla volta**: i `.json` non si uniscono bene con git.
5. **Ogni scelta ha un perché scritto**: all'orale ogni controllo va giustificato con la minaccia che mitiga.
6. **Questo file si aggiorna** a ogni avanzamento (registro al §0).
