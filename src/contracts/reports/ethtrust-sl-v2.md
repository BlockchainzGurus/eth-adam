# Autovalutazione EEA EthTrust Security Levels v2 (`src/contracts`)

> **Avvertenza:** questo documento è un'**autovalutazione tecnica interna** basata sul testo ufficiale della specifica **EEA EthTrust Security Levels Specification v2** (pubblicata il 13 dicembre 2023, scaricata da `https://entethalliance.org/specs/ethtrust-sl/v2/`) e **NON costituisce una certificazione EEA** né sostituisce un audit esterno indipendente.

- **Data valutazione:** 2026-12-20
- **Branch / base commit:** `feat/track1` (`42097d7`)
- **Compilatore e toolchain:** Solc `0.8.28` (`evm_version = "cancun"`, `optimizer = true`, `optimizer_runs = 200`, `via_ir = false`), Foundry `v1.11.0`, OpenZeppelin `v5.7.0`, Solhint `6.2.5`, Remix Analyzer `0.5.100`.
- **Contratti esaminati:**
  - scritti dal team: `src/CertificateRegistry.sol`, `src/interfaces/IZKVerifier.sol`, `src/verifiers/MockZKVerifier.sol`, `src/verifiers/TLSNotaryZKTLSAdapter.sol`, `src/verifiers/NoirVerifierAdapter.sol`;
  - auto-generato da Barretenberg `bb 6.0.0` (verificato bit-a-bit in CI): `src/verifiers/HonkVerifier.sol` (esplicitamente considerato nelle righe applicabili).
- **Legenda esiti (vocabolario fisso):** `soddisfatto` | `non applicabile` | `non soddisfatto`.

---

## Security Level `[S]` (34 requisiti)

| # | Requisito | Esito | Evidenza / Motivazione |
| :--- | :--- | :--- | :--- |
| S01 | `[S] Encode Hashes with chainid` | `soddisfatto` | `TLSNotaryZKTLSAdapter.sol:62` include `block.chainid` in `keccak256(abi.encode(DOMAIN_TAG, block.chainid, ...))`; `NoirVerifierAdapter.sol:76` passa `bytes32(block.chainid)` come `inputs[0]` alla prova UltraHonk; testati `testRejectsSignatureForOtherChain` e `testOtherChainOrKeyIsRejected`. |
| S02 | `[S] No CREATE2` | `soddisfatto` | Nessuna occorrenza di `create2` / `CREATE2` nei contratti in `src/` (incluso `HonkVerifier.sol`); deploy eseguito con `CREATE` standard in `script/Deploy.s.sol`. |
| S03 | `[S] No tx.origin` | `soddisfatto` | Nessuna occorrenza di `tx.origin` in tutto `src/`; controllo accessi via `msg.sender` (`AccessControl`). |
| S04 | `[S] No Exact Balance Check` | `soddisfatto` | Nessun uso di `.balance` nei contratti in `src/`; i contratti non gestiscono Ether. |
| S05 | `[S] No Conflicting Names` | `soddisfatto` | Nessuna variabile o funzione con nomi in conflitto per ereditarietà o shadowing nei 5 contratti scritti dal team (`solc 0.8.28` e `solhint@6.2.5 --max-warnings 0` senza warning). |
| S06 | `[S] No Hashing Consecutive Variable Length Arguments` | `soddisfatto` | Unico `abi.encodePacked` nei contratti del team in `TLSNotaryZKTLSAdapter.sol:65` (`"\x19Ethereum Signed Message:\n32"` di lunghezza fissa + `bytes32`). In `HonkVerifier.sol` le 14 occorrenze (`590–1912`) usano array statici o `uint256`/`Fr` a dimensione fissa. |
| S07 | `[S] No selfdestruct()` | `soddisfatto` | Nessuna occorrenza di `selfdestruct` o `suicide` in tutto `src/`. |
| S08 | `[S] No assembly {}` | `non soddisfatto` | I 5 contratti scritti dal team hanno **0** blocchi `assembly`. Tuttavia il verifier deployabile `src/verifiers/HonkVerifier.sol` (auto-generato da `bb 6.0.0`) contiene **5** blocchi `assembly` (righe `198, 225, 1812, 1858, 2459`) per i precompilati `modexp`/`ecMul`/`ecAdd`; i requisiti overriding `[M] Document Special Code Use` e `[M] Avoid Common assembly {} Attack Vectors` non sono stati documentati/auditati manualmente blocco per blocco su `HonkVerifier.sol`. |
| S09 | `[S] No Unicode Direction Control Characters` | `soddisfatto` | Scansione automatica di tutti i file `src/**/*.sol` (incluso `HonkVerifier.sol`): 0 caratteri in `U+2066–U+2068`, `U+2029–U+202E`. |
| S10 | `[S] Check External Calls Return` | `soddisfatto` | Nessuna chiamata low-level nei 5 contratti scritti dal team. Tutti i 7 `staticcall` in `HonkVerifier.sol` (righe `206, 233, 1829, 1878, 1929, 2473, 2475`) verificano `success` (`if iszero(success) { revert... }`, `require(success, ...)` o `success && abi.decode(...)`). |
| S11 | `[S] Use Check-Effects-Interaction` | `soddisfatto` | L'unica chiamata esterna in funzione non-`view` è `zkVerifier.verify(proof, boundInputs)` in `CertificateRegistry.sol:124`, dichiarata `external view` (EVM `STATICCALL`, non può modificare stato né eseguire call esterne mutanti). Nessun contratto trasferisce Ether né modifica stato dopo chiamate mutanti. |
| S12 | `[S] No delegatecall()` | `soddisfatto` | Nessuna occorrenza di `delegatecall` in tutto `src/` (incluso `HonkVerifier.sol`). |
| S13 | `[S] No Overflow/Underflow` | `soddisfatto` | Tutti i contratti usano `pragma solidity ^0.8.28` (`foundry.toml:7`, aritmetica checked di default). Nessun blocco `unchecked` nei 5 contratti del team; in `HonkVerifier.sol` gli `unchecked` (righe `246–317`) sono limitati al codice auto-generato del campo finito. |
| S14 | `[S] Compiler Bug SOL-2023-3` | `non applicabile` | Compilatore Solc `0.8.28` (> `0.8.22`) e nessuna istruzione `verbatim`. |
| S15 | `[S] Compiler Bug SOL-2022-6` | `non applicabile` | Compilatore Solc `0.8.28` (bug riguarda `0.5.8–0.8.15`). |
| S16 | `[S] Compiler Bug SOL-2022-5 with .push()` | `non applicabile` | Compilatore Solc `0.8.28` (bug riguarda `< 0.8.15`). |
| S17 | `[S] Compiler Bug SOL-2022-3` | `non applicabile` | Compilatore Solc `0.8.28` (bug riguarda `0.6.9–0.8.13`). |
| S18 | `[S] Compiler Bug SOL-2022-2` | `non applicabile` | Compilatore Solc `0.8.28` (bug riguarda `0.6.9–0.8.13`). |
| S19 | `[S] Compiler Bug SOL-2022-1` | `non applicabile` | Compilatore Solc `0.8.28` (bug riguarda `0.8.11–0.8.12`). |
| S20 | `[S] Compiler Bug SOL-2021-4` | `non applicabile` | Compilatore Solc `0.8.28` (bug riguarda `0.8.8`). |
| S21 | `[S] Compiler Bug SOL-2021-2` | `non applicabile` | Compilatore Solc `0.8.28` (bug riguarda `0.4.16–0.8.3`). |
| S22 | `[S] Compiler Bug SOL-2021-1` | `non applicabile` | Compilatore Solc `0.8.28` (bug riguarda `< 0.8.3`). |
| S23 | `[S] Compiler Bug SOL-2020-11-push` | `non applicabile` | Compilatore Solc `0.8.28` (bug riguarda `< 0.7.4`). |
| S24 | `[S] Compiler Bug SOL-2020-10` | `non applicabile` | Compilatore Solc `0.8.28` (bug riguarda `< 0.7.3`). |
| S25 | `[S] Compiler Bug SOL-2020-9` | `non applicabile` | Compilatore Solc `0.8.28` (bug riguarda `0.7.1`). |
| S26 | `[S] Compiler Bug SOL-2020-8` | `non applicabile` | Compilatore Solc `0.8.28` (bug riguarda `0.6.9`). |
| S27 | `[S] Compiler Bug SOL-2020-6` | `non applicabile` | Compilatore Solc `0.8.28` (bug riguarda `0.6.0–0.6.7`). |
| S28 | `[S] Compiler Bug SOL-2020-7` | `non applicabile` | Compilatore Solc `0.8.28` (bug riguarda `0.5.14–0.6.7`). |
| S29 | `[S] Compiler Bug SOL-2020-5` | `non applicabile` | Compilatore Solc `0.8.28` (bug riguarda `0.4.5–0.6.7`). |
| S30 | `[S] Compiler Bug SOL-2020-4` | `non applicabile` | Compilatore Solc `0.8.28` (bug riguarda `< 0.6.5`). |
| S31 | `[S] Compiler Bug SOL-2020-3` | `non applicabile` | Compilatore Solc `0.8.28` (bug riguarda `< 0.6.5`). |
| S32 | `[S] Compiler Bug SOL-2020-1` | `non applicabile` | Compilatore Solc `0.8.28` (bug riguarda `0.5.8–0.5.15` e `0.6.0`). |
| S33 | `[S] Use a Modern Compiler` | `soddisfatto` | `foundry.toml:7` fissa `solc = "0.8.28"` (`auto_detect_solc = false`), ampiamente >= `0.6.0`. |
| S34 | `[S] No Ancient Compilers` | `soddisfatto` | `solc = "0.8.28"` (ampiamente >= `0.3`). |

---

## Security Level `[M]` (27 requisiti)

| # | Requisito | Esito | Evidenza / Motivazione |
| :--- | :--- | :--- | :--- |
| M01 | `[M] Pass Security Level [S]` | `non soddisfatto` | Dipende da tutti i requisiti `[S]`: `S08` (`No assembly {}`) non è soddisfatto sull'intero perimetro deployabile a causa di `HonkVerifier.sol` privo di documentazione overriding per ogni blocco `assembly`. |
| M02 | `[M] Explicitly Disambiguate Evaluation Order` | `soddisfatto` | Nessuna espressione con side-effect multipli e ordine di valutazione ambiguo nei 5 contratti del team (`CertificateRegistry.sol`, `TLSNotaryZKTLSAdapter.sol`, `NoirVerifierAdapter.sol`, `MockZKVerifier.sol`, `IZKVerifier.sol`). |
| M03 | `[M] No Failing assert() Statements` | `soddisfatto` | Nessun `assert()` in tutto `src/`; validazione eseguita tramite custom error / `require` (in `HonkVerifier.sol`). |
| M04 | `[M] Verify Exact Balance Checks` | `non applicabile` | Nessun controllo di `.balance` in tutto `src/` (requisito overriding per `S04`, già soddisfatto). |
| M05 | `[M] No Unnecessary Unicode Controls` | `non applicabile` | Nessun carattere di controllo direzionale Unicode presente (`S09` già soddisfatto). |
| M06 | `[M] No Homoglyph-style Attack` | `soddisfatto` | Nei 5 contratti del team gli unici caratteri non-ASCII sono accenti italiani e `—`/`§` dentro commenti NatSpec (verificato via script Unicode su `src/**/*.sol`). In `HonkVerifier.sol` simboli greci (`γ`, `β`, `²`) compaiono solo nei commenti matematici. |
| M07 | `[M] Protect External Calls` | `soddisfatto` | Unica chiamata esterna in `CertificateRegistry.sol:124` (`zkVerifier.verify`) e `NoirVerifierAdapter.sol:87` (`HONK.verify`): entrambe `view` (`STATICCALL`), nessuna chiamata mutante né ricezione/invio Ether; `NoirVerifierAdapter.sol:87-91` usa `try/catch` fail-closed (`return false`). |
| M08 | `[M] Avoid Read-only Re-entrancy Attacks` | `soddisfatto` | In `CertificateRegistry.registerCertificate` (`102-142`) l'unico call esterno è `zkVerifier.verify` (`view`), e non esistono trasferimenti di token/ETH né callback verso chiamanti esterni durante la mutazione dello storage. |
| M09 | `[M] Handle External Call Returns` | `soddisfatto` | `CertificateRegistry.sol:124-126` reverte con `InvalidZKProof()` se `verify` restituisce `false`; `NoirVerifierAdapter.sol:87-91` cattura i revert di `HONK.verify` e restituisce `false`; tutti i `staticcall` di `HonkVerifier.sol` controllano `success`. |
| M10 | `[M] Document Special Code Use` | `non soddisfatto` | I 5 contratti del team non usano `assembly`/`CREATE2`/`selfdestruct`/`delegatecall`. `HonkVerifier.sol` (auto-generato da `bb 6.0.0`) usa 5 blocchi `assembly` (`198, 225, 1812, 1858, 2459`) senza documentazione formale EthTrust blocco per blocco. |
| M11 | `[M] Ensure Proper Rounding of Computations Affecting Value` | `non applicabile` | I contratti non gestiscono valore economico, Ether, token né divisioni finanziarie. |
| M12 | `[M] Protect Self-destruction` | `non applicabile` | Nessun `selfdestruct`/`suicide` presente (`S07` soddisfatto). |
| M13 | `[M] Avoid Common assembly {} Attack Vectors` | `non soddisfatto` | Non applicabile ai 5 contratti scritti dal team (0 `assembly`); `HonkVerifier.sol` usa 5 blocchi `assembly` generati da Barretenberg `bb 6.0.0` (solo `staticcall` a precompilati `0x05–0x07` e copia memoria da `mload(0x40)`), non sottoposti ad audit manuale/formale EthTrust dedicato. |
| M14 | `[M] Protect CREATE2 Calls` | `non applicabile` | Nessun uso di `CREATE2` (`S02` soddisfatto). |
| M15 | `[M] No Overflow/Underflow` | `soddisfatto` | `pragma solidity ^0.8.28` con aritmetica checked attiva su tutte le operazioni dei contratti del team (`CertificateRegistry.sol:114` usa `block.timestamp + MAX_VALIDITY_DURATION`, `NoirVerifierAdapter.sol:71` usa `uint256(oldest) + MAX_AGE` evitando overflow su `uint64`). |
| M16 | `[M] Document Name Conflicts` | `non applicabile` | Nessun conflitto di nomi (`S05` soddisfatto). |
| M17 | `[M] Sources of Randomness` | `non applicabile` | Nessuna generazione di casualità on-chain (`blockhash`/`prevrandao`/`difficulty` assenti in `src/`). |
| M18 | `[M] Don't Misuse Block Data` | `soddisfatto` | `block.timestamp` è usato solo per finestre ampie (`MAX_VALIDITY_DURATION = 90 days` in `CertificateRegistry.sol:20,114,187`; `MAX_AGE = 24 hours` e `MAX_CLOCK_SKEW = 5 minutes` in `NoirVerifierAdapter.sol:20-22,71`) su rete privata Besu QBFT. Nessun uso di `block.number` o dati blocco per randomness/MEV. |
| M19 | `[M] Proper Signature Verification` | `soddisfatto` | `TLSNotaryZKTLSAdapter.sol:66-67` usa `ECDSA.tryRecover` di OpenZeppelin `v5.7.0` (verifica `s` basso contro malleabilità, lunghezza 65 byte e `err == NoError`), `DOMAIN_TAG`, `block.chainid` e prefisso EIP-191; testato in `TLSNotaryZKTLSAdapter.t.sol` (`testRejectsSignatureWrongLengthHighSAndBadV`, fuzz 256 run). |
| M20 | `[M] No Improper Usage of Signatures for Replay Attack Protection` | `soddisfatto` | Le attestazioni di `TLSNotaryZKTLSAdapter` vincolano `DOMAIN_TAG`, `block.chainid`, `certHash`, `sbomHash`, `commitHash`, `sourceDigest` e `transcriptCommitment` (`TLSNotaryZKTLSAdapter.sol:61-63`); `CertificateRegistry.sol:117-119` impedisce la ri-registrazione di un `certHash` esistente (`CertificateAlreadyExists`). |
| M21 | `[M] Solidity Compiler Bug 2023-1` | `non applicabile` | Compilatore Solc `0.8.28` (> `0.8.20`). |
| M22 | `[M] Compiler Bug SOL-2022-7` | `non applicabile` | Compilatore Solc `0.8.28` (bug riguarda `0.8.13–0.8.17`). |
| M23 | `[M] Compiler Bug SOL-2022-5 in assembly {}` | `non applicabile` | Compilatore Solc `0.8.28` (bug riguarda `< 0.8.15`). |
| M24 | `[M] Compiler Bug SOL-2022-4` | `non applicabile` | Compilatore Solc `0.8.28` (bug riguarda `0.8.13–0.8.14`). |
| M25 | `[M] Compiler Bug SOL-2021-3` | `non applicabile` | Compilatore Solc `0.8.28` (bug riguarda `0.6.5–0.8.8`). |
| M26 | `[M] Compiler Bug Check Constructor Payment` | `non applicabile` | Nessun costruttore `payable` e compilatore Solc `0.8.28` (> `0.6.7`). |
| M27 | `[M] Use a Modern Compiler` | `soddisfatto` | `solc = "0.8.28"` (`foundry.toml:7`, >= `0.6.0`). |

---

## Security Level `[Q]` (21 requisiti)

| # | Requisito | Esito | Evidenza / Motivazione |
| :--- | :--- | :--- | :--- |
| Q01 | `[Q] Pass Security Level [M]` | `non soddisfatto` | `[M]` non è integralmente soddisfatto (`M01`, `M10`, `M13` aperti per via dei blocchi `assembly` in `HonkVerifier.sol` auto-generato). |
| Q02 | `[Q] Code Linting` | `soddisfatto` | `forge fmt --check` e `solhint@6.2.5 --max-warnings 0 'src/**/*.sol'` passano con **0 errori e 0 warning** ([`solhint.txt`](./solhint.txt)). Eseguito anche Remix Analyzer (`0.5.100`, [`remix-analyzer.md`](./remix-analyzer.md)) con ogni segnalazione valutata in [`README.md`](./README.md) (noti i 2 limiti del parser AST di `remix-analyzer` su `NoirVerifierAdapter.sol`). |
| Q03 | `[Q] Manage Gas Use Increases` | `soddisfatto` | Nessun ciclo su array di storage illimitati nei 5 contratti del team; `CertificateRegistry` usa un mapping `_certificates[certHash]` in $O(1)$ (`CertificateRegistry.sol:35`). |
| Q04 | `[Q] Protect Gas Usage` | `soddisfatto` | Input verificati prima delle operazioni costose (`proof.length == 0`, `verifierInputs.length != 32/64`, `certHash` duplicato, `expiresAt`); nessun loop non limitato controllabile da attaccante; `registerCertificate` richiede `ORACLE_ROLE` e `revokeCertificate` richiede `REVOKER_ROLE`. |
| Q05 | `[Q] Protect against Oracle Failure` | `non soddisfatto` | In caso di oracolo compromesso, `REVOKER_ROLE` e `PAUSER_ROLE` possono mitigare (`revokeCertificate`, `pause`) e il verifier on-chain respinge prove/firme non valide; tuttavia non è presente un meccanismo multi-oracle o quorum on-chain per la registrazione (`CertificateRegistry.sol:110` accetta un singolo account con `ORACLE_ROLE`). |
| Q06 | `[Q] Protect against Front-Running` | `soddisfatto` | Rete privata permissioned Besu QBFT; tutte le operazioni di scrittura richiedono ruoli privilegiati (`ORACLE_ROLE`, `REVOKER_ROLE`, `PAUSER_ROLE`, `DEFAULT_ADMIN_ROLE`) e le prove/firme vincolano tutti i 4 hash e `chainid`. |
| Q07 | `[Q] Protect against MEV Attacks` | `soddisfatto` | Nessun asset scambiabile, asta o mercato; rete permissioned QBFT senza mempool pubblico; le operazioni amministrate da ruoli non traggono vantaggio da riordinamento di transazioni. |
| Q08 | `[Q] Protect Against Governance Takeovers` | `non applicabile` | I contratti non implementano un sistema di governance basato su token o votazione pubblica. |
| Q09 | `[Q] Process All Inputs` | `soddisfatto` | Validazione esplicita su tutti i parametri (`ZeroAddress`, `ZeroHash`, `InvalidCommitHash`, `InvalidExpiration`, `InvalidVerifierContract`, `EmptyRevocationReason`, lunghezze `proof`/`publicInputs`/`verifierInputs`/`signature`). Testato con fuzzing (`CertificateRegistry.t.sol`, `TLSNotaryZKTLSAdapter.t.sol`: `testFuzzNeverAcceptsArbitraryBytes`, `testMalformedProofRevertsOrReturnsFalseNeverTrue`). |
| Q10 | `[Q] State Changes Trigger Events` | `soddisfatto` | Tutte le funzioni mutanti emettono eventi: `CertificateRegistered` (`141`), `CertificateRevoked` (`159`), `ZKVerifierUpdated` (`169`), più `Paused`/`Unpaused` (ereditati da `Pausable`) e `RoleGranted`/`RoleRevoked` (ereditati da `AccessControl`). |
| Q11 | `[Q] No Private Data` | `soddisfatto` | On-chain sono memorizzati solo hash crittografici (`certHash`, `sbomHash`, `commitHash`, `sourceDigest`), indirizzo `issuer`, timestamp, booleani `revoked`/`exists` e motivazione testuale della revoca; nessun codice sorgente, PAT, SBOM in chiaro o dato personale. |
| Q12 | `[Q] Intended Replay` | `non applicabile` | Nessun riuso intenzionale di firme necessario (`M20` già soddisfatto). |
| Q13 | `[Q] Document Contract Logic` | `soddisfatto` | Logica descritta in [`../README.md`](../README.md), [`../../../docs/development/architecture.md`](../../../docs/development/architecture.md) e [`../../../docs/development/api-contracts.md`](../../../docs/development/api-contracts.md). |
| Q14 | `[Q] Document System Architecture` | `soddisfatto` | Architettura, ruoli privilegiati, separazione chiavi, assunzioni di sicurezza e reti Docker documentati in [`../../../docs/development/architecture.md`](../../../docs/development/architecture.md). |
| Q15 | `[Q] Annotate Code with NatSpec` | `non soddisfatto` | Quasi tutte le interfacce pubbliche hanno commenti NatSpec completi, ma in `src/CertificateRegistry.sol` mancano commenti NatSpec sui custom error alle righe `65–71` (`ZeroAddress`, `ZeroHash`, `InvalidExpiration`, `CertificateAlreadyExists`, `CertificateNotFound`, `CertificateAlreadyRevoked`, `InvalidZKProof`), sul `constructor` (riga `81`), e `@return` su `isValid` (riga `185`) e `getCertificate` (riga `192`). |
| Q16 | `[Q] Implement as Documented` | `soddisfatto` | Comportamento verificato rispetto a [`../README.md`](../README.md) e `architecture.md` tramite 60/60 test Foundry (unit, fuzz e invarianti), inclusa l'interoperabilità byte-per-byte dei vettori `expected.json` e `proof.json`. |
| Q17 | `[Q] Enforce Least Privilege` | `soddisfatto` | Ruoli distinti `DEFAULT_ADMIN_ROLE` + `PAUSER_ROLE` (admin), `ORACLE_ROLE`, `REVOKER_ROLE`; `script/Deploy.s.sol:102-104` impone che i tre indirizzi siano distinti (`AdminCannotBeOracle`, `AdminCannotBeRevoker`, `OracleCannotBeRevoker`). |
| Q18 | `[Q] Use Revocable and Transferable Access Control Permissions` | `soddisfatto` | OpenZeppelin `AccessControl` espone `grantRole`, `revokeRole` e `renounceRole` per tutti i ruoli (incluso `DEFAULT_ADMIN_ROLE`). Nota: non è presente un meccanismo 2-step con delay (`AccessControlDefaultAdminRules`). |
| Q19 | `[Q] No Single Admin EOA for Privileged Actions` | `non soddisfatto` | Nella configurazione attuale (`script/Deploy.s.sol`, `deploy/scripts/setup.sh`), `ADMIN_SIGNER_PRIVATE_KEY` è un **singolo EOA** che detiene `DEFAULT_ADMIN_ROLE` e `PAUSER_ROLE` (può cambiare `zkVerifier` e gestire i ruoli senza multisig né timelock). |
| Q20 | `[Q] Verify External Calls` | `soddisfatto` | Le chiamate esterne verso `IZKVerifier` e `HonkVerifier` sono documentate in NatSpec, vincolate a `STATICCALL` (`view`), e `setZKVerifier` richiede `DEFAULT_ADMIN_ROLE` e `newVerifier.code.length > 0`. |
| Q21 | `[Q] Verify tx.origin Usage` | `non applicabile` | Nessun uso di `tx.origin` (`S03` soddisfatto). |

---

## Riepilogo conteggi

| Livello | Totale | `soddisfatto` | `non applicabile` | `non soddisfatto` |
| :--- | ---: | ---: | ---: | ---: |
| `[S]` | 34 | 14 | 19 | 1 |
| `[M]` | 27 | 11 | 13 | 3 |
| `[Q]` | 21 | 14 | 3 | 4 |
| **Totale `[S]+[M]+[Q]`** | **82** | **39** | **35** | **8** |

> **Nota sulle `[GP]` (Recommended Good Practices, informative):** sono adottati licenza MIT (`SPDX-License-Identifier: MIT`), compilatore recente (`0.8.28`), fuzzing e invariant testing Foundry (`forge test` con 256 run fuzz e 128 000 chiamate invarianti). Non sono ancora adottati audit esterno di terze parti, verifica formale dei contratti Solidity (PRISM in `docs/formal/` riguarda il monitor), wallet multisig (`M-of-N`) e `TimelockController` sulle operazioni sensibili (`setZKVerifier`, gestione ruoli).
