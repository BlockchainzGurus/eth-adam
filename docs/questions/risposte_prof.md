# Risposte del prof e revisione del 16/12/2026

## Risposte alle domande inviate il 12/12

| # | Domanda | Risposta |
|---|---|---|
| 1 | Prova ZK, rete bayesiana on-chain o policy semplice? | **Solo la prova ZK.** Niente rete bayesiana né esperimenti della slide 15 |
| 2 | Cosa analizza il DAST? | L'applicazione costruita e avviata dal repository **in un ambiente isolato** |
| 3 | Analizzatore LLM: modello già disponibile o addestrato? | **A scelta** |
| 4a | Dependum nel diagramma degli attaccanti: asset o goal di violazione? | **A scelta** |
| 4b | Un diagramma unico o uno per attaccante/asset? | **Un unico diagramma** |
| 5 | Schede di Jacobson per tutti i casi o rappresentative? | **Per tutti**, come abbiamo fatto |
| 6 | Use case con percorsi alternativi ed eccezioni? | **A scelta** |
| 7 | Excel 2026/27 e bonus | Risolto: scheda ricevuta il 14/12, bonus di gennaio confermato |

## Osservazioni della revisione

**Sistema decomposto e blockchain.** L'AD dà già per scontato l'uso della blockchain; la necessità della blockchain dovrebbe invece emergere dall'analisi del rischio (dove si gestiscono le prove). Decisione finale: **i diagrammi restano invariati** (non si cambiano gli attori); nella relazione si scrive che un'**analisi preliminare** dei rischi ci ha portato a scegliere la blockchain.

**DUAL-STRIDE: obiettivi degli asset (Policy Objectives)**
- *Manage Users Authentication*: più importante la **resilienza**; togliere **safety** e **reliability**.
- *Safety*: non per l'autenticazione, ma per lo **SBOM** (la "distinta base").
- *SBOM* e *Certificate*: togliere la **confidenzialità**.
- *Code*: può essere **confidenziale** (riservatezza) e serve l'**integrità** (il codice analizzato deve essere venduto e non deve essere manomesso).
- Aggiornare il threat model di conseguenza.

**Threat model, controllo C2 del login (password già trapelate).** Dubbio sul servizio a pagamento. Verificato su haveibeenpwned.com/API/v3: l'API **Pwned Passwords è gratuita**, senza chiave e senza limite di richieste. Usa la k-anonimity: si inviano solo i primi 5 caratteri dell'hash SHA-1 della password (`GET https://api.pwnedpasswords.com/range/{prefix}`), il servizio restituisce i suffissi noti con il numero di occorrenze e il confronto si fa in locale; con l'header `Add-Padding: true` la risposta è riempita per non rivelare il prefisso. A pagamento è solo la ricerca per indirizzo email (breached account), che a noi non serve.

**Prova ZK (indicazioni del prof)**
- **zkVM**: macchina virtuale che genera una prova dell'esecuzione di un programma; lo smart contract verifica la prova ed è così sicuro che l'oracolo off-chain ha fatto il suo lavoro. Alcune zkVM accettano programmi in Rust.
- **zkTLS**: genera una prova di aver fatto una certa richiesta TLS (ad es. il download del repository).

**Attack tree.** Nel diagramma unico chiudere (collassare) gli attori, in modo che restino visibili solo le dipendenze; poi nella relazione fare uno zoom su ogni attore attaccante per mostrare il suo attack tree.
