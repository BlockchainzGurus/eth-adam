# Report di test, copertura e analisi statica (`src/contracts`)

Tutti i report in questa directory sono generati in modo riproducibile da [`../scripts/run-static-analysis.sh`](../scripts/run-static-analysis.sh) (Docker, sorgenti montati `:ro`, versioni e digest pinnati), ad eccezione di [`ethtrust-sl-v2.md`](./ethtrust-sl-v2.md) che è un'autovalutazione tecnica manuale.

## Indice dei report

| File | Strumento / versione | Esito sintetico |
| :--- | :--- | :--- |
| [`forge-test-gas.txt`](./forge-test-gas.txt) | Foundry `v1.11.0`, `forge test -vvv --gas-report` | 62/62 test passati (incluse 3 invarianti con 256 run / 128 000 chiamate, 0 revert). Costo medio: `registerCertificate` 167 717 gas (max 3 053 865 con Noir), `revokeCertificate` 33 083 gas, `TLSNotaryZKTLSAdapter.verify` 4 278 gas, `NoirVerifierAdapter.verify` 953 965 gas. |
| [`forge-coverage.txt`](./forge-coverage.txt) | Foundry `v1.11.0`, `forge coverage --report summary` | **100%** su righe, statement, branch e funzioni per tutti i contratti scritti dal team (`CertificateRegistry.sol`, `MockZKVerifier.sol`, `NoirVerifierAdapter.sol`, `TLSNotaryZKTLSAdapter.sol`) e per gli script (`script/Deploy.s.sol`, `script/DeployNoir.s.sol`). Verificato con gate CI [`scripts/check-lcov-coverage.sh`](../../../scripts/check-lcov-coverage.sh). `src/verifiers/HonkVerifier.sol` è escluso (auto-generato da Barretenberg `bb 6.0.0`, 91.63% righe / 55.32% branch). |
| [`solhint.txt`](./solhint.txt) | `solhint@6.2.5 --max-warnings 0` | `0 errors, 0 warnings across src/**/*.sol` (regole disabilitate motivate in [`../README.md`](../README.md); `HonkVerifier.sol` in [`.solhintignore`](../.solhintignore)). |
| [`remix-analyzer.md`](./remix-analyzer.md) | `@remix-project/remix-analyzer@0.5.100` (AST Solc `0.8.28`, 21 moduli) | 2 errori interni dello strumento su `NoirVerifierAdapter.sol`, 7 warning `block.timestamp`, 1 warning `No return` su `IZKVerifier.sol` (escluso `HonkVerifier.sol`). Tutte le segnalazioni sono motivate nella sezione seguente. |
| [`ethtrust-sl-v2.md`](./ethtrust-sl-v2.md) | Specifica ufficiale EEA EthTrust SL v2 (13 dic 2023) | **Autovalutazione tecnica (NON certificazione EEA)**: copertura riga per riga di tutti i 34 `[S]`, 27 `[M]` e 21 `[Q]`. |

---

## Motivazione / valutazione di ogni segnalazione di Remix Solidity Analyzer

Elenco esaustivo delle **10 segnalazioni** presenti in [`remix-analyzer.md`](./remix-analyzer.md) (nessuna segnalazione ignorata):

### 1. Errori interni dell'analizzatore (2)

Entrambi gli errori interni derivano dallo stesso limite del parser AST di `@remix-project/remix-analyzer@0.5.100` (`staticAnalysisCommon.js:251`, funzione `getEffectedVariableName`), che presuppone un figlio `Identifier` diretto su ogni nodo `Assignment` e solleva `TypeError: Cannot read properties of undefined (reading 'name')` sulle 6 assegnazioni a tupla valide di `src/verifiers/NoirVerifierAdapter.sol` (righe 77–83, es. `(inputs[1], inputs[2]) = _split(cert);`):

| # | Modulo | Esito e motivazione |
| :--- | :--- | :--- |
| 1 | `Check-effects-interaction` (`INTERNAL ERROR`) | **Limite di `remix-analyzer@0.5.100`, non un bug Solidity.** Eseguendo isolatamente gli altri 4 file target senza `NoirVerifierAdapter.sol`, il modulo termina senza errori interni e riporta **1 solo warning**: `CertificateRegistry.registerCertificate` (offset `5213:1668:32`, chiama `zkVerifier.verify(proof, boundInputs)` prima di scrivere `_certificates[certHash]`). Poiché `IZKVerifier.verify` è `external view` (compilato in `STATICCALL` da Solc `0.8.28`), non può modificare stato né rientrare con side-effect; inoltre la funzione è protetta da `onlyRole(ORACLE_ROLE)` e `whenNotPaused`, e `setZKVerifier` richiede `DEFAULT_ADMIN_ROLE` più bytecode presente. Verifica manuale di `NoirVerifierAdapter.verify`: è `external view`, non scrive stato e chiama solo `HONK.verify` (`public view`). |
| 2 | `Constant/View/Pure functions` (`INTERNAL ERROR`) | **Limite di `remix-analyzer@0.5.100`, non un bug Solidity.** Eseguendo gli altri 4 file target senza `NoirVerifierAdapter.sol`, il modulo termina senza errori interni e riporta **2 falsi positivi**: `CertificateRegistry.getCertificate(bytes32)` (offset `9049:278:32`, marcata erroneamente non-constant a causa del `revert CertificateNotFound`) e `TLSNotaryZKTLSAdapter.verify(bytes,bytes)` (offset `2786:1519:37`, marcata per `abi.decode`/`ECDSA.tryRecover`). Entrambe sono strettamente `external view` e non modificano stato. Verifica manuale di `NoirVerifierAdapter.sol`: `verify` è `external view` (legge `block.chainid`, `block.timestamp`, immutabili e chiama `HONK.verify` `view`), `_split` è `private pure`. |

> **Nota operativa:** `run-static-analysis.sh` mantiene `if (internalErrorCount > 0) process.exit(1);` dentro Node, ma la subshell `sh -c` non usa `set -e` così da restituire comunque il file `remix-analyzer.md` completo. `NoirVerifierAdapter.sol` non è stato modificato in questo task; se in futuro si riscriveranno le 6 assegnazioni a tupla con variabili temporanee, entrambi i moduli potranno completare senza errori interni e si potrà abilitare `set -e` nella subshell.

### 2. `Block timestamp` (7 segnalazioni)

| # | File e posizione (`remix-analyzer.md`) | Riga e codice | Motivazione |
| :--- | :--- | :--- | :--- |
| 3 | `src/CertificateRegistry.sol` (`5774:15:33`) | Riga 114: `expiresAt <= block.timestamp` | **Accettato by design.** Controllo di validità temporale su rete privata **Hyperledger Besu QBFT** (validatori permissioned). La deriva massima nell'ordine dei secondi è trascurabile rispetto alla durata dei certificati (fino a `90 days`). |
| 4 | `src/CertificateRegistry.sol` (`5805:15:33`) | Riga 114: `expiresAt > block.timestamp + MAX_VALIDITY_DURATION` | **Accettato by design.** Limite massimo di 90 giorni (`MAX_VALIDITY_DURATION`), testato al secondo limite (`testAcceptsExactMaxValidityDuration`, `testRejectsExpirationBeyond90Days`). |
| 5 | `src/CertificateRegistry.sol` (`5896:15:33`) | Riga 115: `revert InvalidExpiration(expiresAt, block.timestamp)` | **Informativo.** Il timestamp è passato solo come dato diagnostico nel custom error, senza impatto decisionale ulteriore. |
| 6 | `src/CertificateRegistry.sol` (`6385:15:33`) | Riga 128: `uint64 issuedAt = uint64(block.timestamp);` | **Accettato by design.** Registra il timestamp di emissione del certificato on-chain; `uint64` è sufficiente fino all'anno 584 miliardi d.C. |
| 7 | `src/CertificateRegistry.sol` (`8846:15:33`) | Riga 187: `block.timestamp < record.expiresAt` | **Accettato by design.** Verifica di non scadenza in `isValid(bytes32)`, coerente con `registerCertificate` e testata al bordo (`testValidityBoundary`). |
| 8 | `src/verifiers/NoirVerifierAdapter.sol` (`4103:15:37`) | Riga 71: `uint256(oldest) + MAX_AGE < block.timestamp` | **Accettato by design.** Verifica che l'attestazione più vecchia non superi `MAX_AGE = 24 hours` rispetto al blocco corrente; la deriva di pochi secondi di QBFT è trascurabile rispetto a 24 ore (testato al bordo in `testAgeBoundary`). |
| 9 | `src/verifiers/NoirVerifierAdapter.sol` (`4131:15:37`) | Riga 71: `newest > block.timestamp + MAX_CLOCK_SKEW` | **Accettato by design.** Tolleranza `MAX_CLOCK_SKEW = 5 minutes` per l'orologio dei nodi analizzatori/validatori QBFT (testato al bordo in `testFutureBoundary`). |

### 3. `No return` (1 segnalazione)

| # | File e posizione (`remix-analyzer.md`) | Riga e codice | Motivazione |
| :--- | :--- | :--- | :--- |
| 10 | `src/interfaces/IZKVerifier.sol` (`581:102:34`) | Riga 13: `function verify(bytes calldata proof, bytes calldata publicInputs) external view returns (bool valid);` | **Falso positivo.** Dichiarazione di `interface`: in Solidity non può avere corpo né istruzione `return`. Tutte le implementazioni (`MockZKVerifier`, `TLSNotaryZKTLSAdapter`, `NoirVerifierAdapter`, `HonkVerifier`) restituiscono esplicitamente un `bool`. |
