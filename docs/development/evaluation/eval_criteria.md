# Scheda di valutazione dei Progetti 2026/2027.
## Valutazione del rischio
### Diagrammi i*
- modello ER - SD/SR ruoli scenariio senza sistema
- modello LR - SD/SR ruoli scenario più sistema
- modello AD - SD/SR ruoli scenario più sistema decomposto in sotto-attori
- modello AD+attaccanti - SD/SR sistema e attaccanti per ogni caso di abuso o di uso improprio (attaccante interno, attaccante esterno, utente maldestro) con alberi di attacco
- modello AD+controllo - SD/SR sistema e attori a cui delegare le misure di controllo
### Tabella DUAl-STRIDE
- solo asset dell'attore sistema
- riferimenti a CAPEC e/o ATT&CK e/o ATLAS e/o CWE e/o CVE
- misure di controllo
- stima (min. e max.) del rischio inerente e residuo
- stima (min. e max.) dei costi e valori dell'asset
- calcolo R.o.C. (min. e max.)
### Abuse/misuse case 
- per ogni minaccia di ogni asset in STRIDE e per ogni tipo di attore attaccante/maldestro inserire un abuse/misuse case
- riferimenti a CAPEC e/o ATT&CK e/o ATLAS e/o CWE e/o CVE
### Specifica dei requisiti
Scegliere le misure di controllo da implementare e giustificare la loro scelta

## Design Sicuro
### Architettura
- utilizzare architetture distribuite, ridondanti e diversificate e motivare il loro utilizzo
- utilizzare architetture basate su monitoraggio, isolamento e offuscamento e motivare il loro utilizzo

### Design degli asset
- utilizzare linee guida OWASP e/o Saltzer & Schroeder e/o Sommerville
- modellazione mediante Markov Chain di una unità e verificare una proprietà di Safety/Guarantee/Response utilizzando PRISM 

### Scelte tecnologiche
- motivare le scelte tecnologiche alla luce dell'analisi di resistenza, di ambiguità, delle debolezze e di sopravvivenza
- riferimenti a CAPEC e/o ATT&CK e/o ATLAS e/o CWE e/o CVE

## Programmazione Sicura
- sintetizzare un monitor di runtime enforcement di una proprietà di Safety /Guarantee/Response
- utilizzare le linee guida di Sommerville
- utilizzare la libreria OpenZeppelin o altre librerie/tecnologie richieste per il progetto
- utilizzare uno dei seguenti standard di codifica per Solidity
  - https://swcregistry.io/  (anche se non è più aggiornato)
  - https://entethalliance.org/specs/ethtrust-sl/v2/  (CONSIGLIATO - nuovo portale di riferimento per la sicurezza in Solidity)
  - https://github.com/ComposableSecurity/SCSVS  -  https://scsfg.io/  -  https://docs.soliditylang.org/en/latest/style-guide.html  (altri siti di riferimento)
  
- utilizzare strumenti di analisi statica di Remix: Solidity Analyzer e Solhint
- testare tutto il codice e riportare i risultati e i gradi di copertura del codice

## Deployment e management
- fare il deployment del codice utilizzando Hyperledger BESU come blockchain privata
- utilizzare GitHub o GitLab
- nella documentazione indicare come installare e utilizzare il codice e realizzare eventuali script di installazione (per MacOS o Lunix)