# Analisi dei requisiti guidata dal rischio (Risk-driven Requirement Analysis)

Guida operativa ai 7 passi metodologici per lo svolgimento del progetto, basata sulla modellazione **i\*** e sulla metodologia **DUAI-STRIDE**.

---

## Riepilogo delle fasi

| Fase | Nome | Output / Artefatti principali |
| :--- | :--- | :--- |
| **1** | Definizione del modello i\* | Modelli `ER`, `LR`, `AD` |
| **2** | Identificazione del Rischio (DUAI-STRIDE) | Modello `AD+Asset`, `Tabella DUAI-STRIDE` (asset e minacce) |
| **3** | Analisi del Rischio (DUAI-STRIDE) | `Tabella DUAI-STRIDE` (valori min/max degli asset e impatti min/max) |
| **4** | Decomposizione del Rischio (DUAI-STRIDE) | Casi di Abuso / Uso Improprio, Alberi di attacco in `AD+Asset` |
| **5** | Valutazione del Rischio (DUAI-STRIDE) | Probabilità e rischio min/max, strategie di gestione |
| **6** | Riduzione del Rischio (DUAI-STRIDE) | Misure di controllo, fattibilità, costi, rischio residuo, calcolo `R.o.C.` |
| **7** | Specifica dei Requisiti | Controlli selezionati, modello `AD+Control` |

---

## 1. Definizione del modello i\*

1. **Early Requirement (ER)**: partendo dai requisiti, sviluppare il modello i\* nello scenario **senza** il Sistema.
2. **Late Requirement (LR)**: sviluppare il modello i\* nello scenario **con** il Sistema, al quale vengono delegati alcuni degli elementi intenzionali degli attori presenti nel modello `ER`.
3. **Design dell'Architettura (AD)**: decomporre l'attore Sistema in sotto-attori, ciascuno specializzato nella gestione di un *hardgoal* o di un *task*.

---

## 2. Identificazione del Rischio mediante il metodo DUAI-STRIDE

1. **Identificazione degli asset**: selezionare gli asset dal modello `AD` e definirne gli obiettivi di *dependability*; inserire nel modello `AD` i *softgoal* corrispondenti a tali obiettivi e metterli in relazione con i rispettivi asset (modello **`AD+Asset`**).
2. **Identificazione delle minacce**: inserire gli asset nella **Tabella DUAI-STRIDE** e, per ciascun asset, individuare le minacce intese come violazioni degli obiettivi di *dependability* definiti al passo precedente.

---

## 3. Analisi del Rischio mediante il metodo DUAI-STRIDE

1. **Valutazione dei valori degli asset**: per ogni asset, inserire nella **Tabella DUAI-STRIDE** un valore minimo e un valore massimo.
2. **Valutazione degli impatti**: per ogni minaccia di ogni asset, inserire nella **Tabella DUAI-STRIDE** un valore minimo e un valore massimo di impatto.

---

## 4. Decomposizione del Rischio mediante il metodo DUAI-STRIDE

1. **Analisi di resistenza**: per ogni minaccia di ogni asset, cercare possibili attacchi nei cataloghi **CAPEC**, **MITRE ATT&CK** e **MITRE ATLAS**; compilare un **Caso di Abuso** o di **Uso Improprio** (utilizzando il *Flow* di CAPEC per strutturare il *Flow* del Caso di Abuso o di Uso Improprio).
2. **Analisi di ambiguità**: per ogni minaccia di ogni asset, individuare in base alla propria esperienza eventuali ambiguità che possono introdurre vulnerabilità; compilare un **Caso di Abuso** o di **Uso Improprio**.
3. **Analisi delle debolezze**: per ogni minaccia di ogni asset, ricercare debolezze e vulnerabilità nei cataloghi **CWE** e **CVE**; compilare un **Caso di Abuso** o di **Uso Improprio**.
4. **Analisi di sopravvivenza**: per ogni minaccia di ogni asset, stabilire sotto quali condizioni il sistema non è in grado di continuare a operare anche in presenza di un attacco o di riprendere a funzionare in breve tempo; compilare un **Caso di Abuso** o di **Uso Improprio**.
5. **Definizione degli alberi di attacco**: per ogni Caso di Abuso o di Uso Improprio, aggiungere al modello `AD+Asset` un attore attaccante o maldestro; all'interno del *boundary* di tale attore riportare il relativo albero di attacco.

---

## 5. Valutazione del Rischio mediante il metodo DUAI-STRIDE

1. **Stima della probabilità di attacco**: supportati dalle stime contenute nei vari cataloghi, assegnare una probabilità di attacco minima e massima per ogni attacco di ogni asset.
2. **Calcolo del rischio**: calcolare il rischio minimo e il rischio massimo per ogni attacco di ogni asset.
3. **Prioritizzazione del rischio**: stabilire l'attitudine al rischio e la tolleranza al rischio, quindi definire per ogni asset e per ogni minaccia la strategia più opportuna tra:
   - **Evitare**
   - **Trasferire**
   - **Mitigare**
   - **Monitorare**
   - **Accettare**

---

## 6. Riduzione del Rischio mediante il metodo DUAI-STRIDE

1. **Identificazione delle misure di controllo**: per ogni attacco di ogni asset per il quale è stata scelta la strategia di mitigazione, individuare le misure di controllo (anche con il supporto dei suggerimenti presenti nei cataloghi).
2. **Valutazione di fattibilità e costi**: per ciascuna misura di controllo valutare la fattibilità (tecnica, legale, accettazione da parte degli utenti, ecc.) e i relativi costi.
3. **Valutazione del rischio residuo**: per ciascuna misura di controllo stimare la probabilità residua (minima e massima) e l'impatto residuo (minimo e massimo).
4. **Calcolo del R.o.C.**: per ciascuna misura di controllo calcolare il **R.o.C.** (*Return on Control*).

---

## 7. Specifica dei Requisiti

1. **Scelta del controllo**: per ogni attacco di ogni asset selezionare, tra le misure di controllo classificate come fattibili, quella con il **R.o.C.** più elevato:
   - se il controllo ha un **R.o.C. positivo** e un **costo globale inferiore al valore**, tale misura viene selezionata;
   - altrimenti si sceglie di **tollerare** il rischio.
2. **Modello di specifica**: per ogni controllo selezionato, introdurre nel diagramma i\* `AD` un attore dedicato a cui delegare la misura di controllo selezionata (modello **`AD+Control`**).

---

## Checklist operativa

- [ ] Modello i\* **Early Requirement (ER)**
- [ ] Modello i\* **Late Requirement (LR)**
- [ ] Modello i\* **Architectural Design (AD)**
- [ ] Modello **`AD+Asset`** con softgoal di dependability
- [ ] **Tabella DUAI-STRIDE** popolata con asset, minacce, valori e impatti (min/max)
- [ ] **Casi di Abuso / Uso Improprio** (resistenza, ambiguità, debolezze, sopravvivenza)
- [ ] **Alberi di attacco** per attori attaccanti/maldestri in `AD+Asset`
- [ ] Stima probabilità, calcolo rischio (min/max) e scelta strategia di gestione
- [ ] Misure di controllo, valutazione fattibilità/costi, rischio residuo e calcolo **R.o.C.**
- [ ] Selezione dei controlli ottimali e modello finale **`AD+Control`**
