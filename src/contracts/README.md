# Smart Contract (`src/contracts`)

Progetto **Foundry** (Solidity `0.8.28`, OpenZeppelin v5) destinato a **Hyperledger Besu QBFT**. Dietro l'interfaccia comune `IZKVerifier` sono disponibili tre adapter espliciti:

- **`NoirVerifierAdapter.sol` + `HonkVerifier.sol`** (`ZKTLS_MODE=noir`): verifica on-chain di prove ZK **UltraHonk** reali generate offline da Noir `1.0.0` / Barretenberg `bb 6.0.0` sulle 3 firme Ed25519 degli analizzatori (finestra temporale `24 ore` / tolleranza futuro `5 minuti`).
- **`TLSNotaryZKTLSAdapter.sol`** (`ZKTLS_MODE=tlsnotary`): verifica on-chain di una firma di attestazione secp256k1 EIP-191 emessa dal `zk-notary` locale (`tlsn v0.1.0-beta.1`, modalità congelata).
- **`MockZKVerifier.sol`** (`ZKTLS_MODE=mock`): solo per sviluppo locale e test unitari.

## Versioni pinnate

Le stesse versioni e i commit SHA (`SEC-10`) sono usati da [Dockerfile](./Dockerfile), [foundry.toml](./foundry.toml), CI e hook Git (`MC-CLU-SBOM-01`):

| Componente | Versione / Pin |
| :--- | :--- |
| Foundry (`forge`, `cast`, `anvil`) | `v1.11.0` (`ghcr.io/foundry-rs/foundry:v1.11.0@sha256:73cea6c040a2389ba81024b192450226be495638e390d3aa1a943c69b4d94610`) |
| Solidity (`solc`) | `0.8.28` |
| `openzeppelin-contracts` | `v5.7.0` (`cab19933c33c2ad1d4c7a84864a3601dddfd16f3`) |
| `forge-std` | `v1.18.0` (`429be6ed31a005436cf769b5919680a53d3cefac`) |
| Noir (`nargo` / `noir-execute`) | `1.0.0` (solo `zk-circuit` e immagine `zk-prover`) |
| Barretenberg (`bb`) | `6.0.0` (generatore di `HonkVerifier.sol`) |
| `solhint` | `6.2.5` (`--max-warnings 0`) |
| `@remix-project/remix-analyzer` | `0.5.100` |

`MessageHashUtils` di OpenZeppelin 5.7 richiede `solc ^0.8.31`: `TLSNotaryZKTLSAdapter` calcola a mano il prefisso EIP-191.

## Setup dipendenze (prima esecuzione)

```bash
# Installa Foundry v1.11.0: curl -L https://foundry.paradigm.xyz | bash && foundryup --install v1.11.0
cd src/contracts
forge install --no-git \
  foundry-rs/forge-std@429be6ed31a005436cf769b5919680a53d3cefac \
  OpenZeppelin/openzeppelin-contracts@cab19933c33c2ad1d4c7a84864a3601dddfd16f3
```

## Test, Copertura e Analisi Statica (criteri `eval_criteria.md`)

> **Nota sul mount di `src/`**: `test/NoirVerifierAdapter.t.sol` legge la prova reale `../services/testdata/noir/proof.json`, quindi in Docker occorre montare l'intera cartella `src/` (`-v "$(pwd)/src:/w/src:ro" -w /w/src/contracts`), non la sola `src/contracts/`.

```bash
# Dalla root del repository (via Docker, sorgenti montati :ro)
docker run --rm --user "$(id -u):$(id -g)" \
  -v "$(pwd)/src:/w/src:ro" -w /w/src/contracts \
  -e FOUNDRY_OUT=/tmp/out -e FOUNDRY_CACHE_PATH=/tmp/cache \
  --entrypoint sh \
  ghcr.io/foundry-rs/foundry:v1.11.0@sha256:73cea6c040a2389ba81024b192450226be495638e390d3aa1a943c69b4d94610 \
  -c 'forge fmt --check && forge test -vvv && forge coverage --report lcov --report-file /tmp/lcov.info'

# Gate di copertura 100% (usato in CI) e generazione completa dei 4 report
./scripts/check-lcov-coverage.sh /tmp/lcov.info src/ src/verifiers/HonkVerifier.sol
./src/contracts/scripts/run-static-analysis.sh
```

Motivi delle regole Solhint disabilitate in [`.solhint.json`](./.solhint.json) (il formato JSON non ammette commenti):

- `not-rely-on-time: "off"`: `CertificateRegistry` e `NoirVerifierAdapter` confrontano intenzionalmente scadenza e finestra temporale delle attestazioni con `block.timestamp` (tolleranza tipica di Besu QBFT nell'ordine dei secondi, ampiamente inferiore a `MAX_VALIDITY_DURATION` e `MAX_AGE`).
- `import-path-check: "off"`: Solhint non risolve i remapping Foundry (`@openzeppelin/contracts/=lib/openzeppelin-contracts/contracts/`).
- `gas-strict-inequalities: "off"`: i controlli di bordo inclusivi/esclusivi (`expiresAt <= block.timestamp`, `expiresAt > block.timestamp + MAX_VALIDITY_DURATION`) sono intenzionali e verificati dai test sui valori limite.

`src/verifiers/HonkVerifier.sol` è escluso in [`.solhintignore`](./.solhintignore) e dall'analisi statica perché auto-generato da Barretenberg (`bb 6.0.0`) e verificato bit-a-bit in CI.

I report generati (`forge-test-gas.txt`, `forge-coverage.txt`, `solhint.txt`, `remix-analyzer.md`) e l'autovalutazione `ethtrust-sl-v2.md` sono raccolti in [`reports/`](./reports/README.md).

`test/TLSNotaryZKTLSAdapter.t.sol` contiene come costanti i valori di `src/services/testdata/zktls/expected.json` (digest, firma, `proofHex`, `publicInputsHex`), così Go, Rust e Solidity sono verificati sugli stessi byte: `forge` monta solo `src/contracts` e non può leggere quel file.

## Controlli e nuovi errori di `CertificateRegistry.sol`

Oltre a `ZeroAddress`, `ZeroHash`, `InvalidExpiration`, `CertificateAlreadyExists`, `CertificateNotFound`, `CertificateAlreadyRevoked` e `InvalidZKProof`, il registro impone tre invarianti difensive aggiuntive:

- `InvalidVerifierContract(address verifier)`: costruttore e `setZKVerifier` rifiutano indirizzi senza bytecode (`code.length == 0`).
- `InvalidCommitHash(bytes32 commitHash)`: `registerCertificate` richiede che i 12 byte alti siano nulli (`uint256(commitHash) >> 160 == 0`, codifica canonica del commit SHA a 40 hex).
- `EmptyRevocationReason()`: `revokeCertificate` rifiuta stringhe di motivazione vuote (`bytes(reason).length == 0`).

Le proprietà di sicurezza sono coperte anche da test a invarianti (`test/CertificateRegistry.invariant.t.sol`: un certificato revocato non torna mai valido, un record non viene mai sovrascritto e la validità non supera mai 90 giorni).

## Adapter `NoirVerifierAdapter` + `HonkVerifier` (`ZKTLS_MODE=noir`)

`src/verifiers/HonkVerifier.sol` è generato automaticamente da Barretenberg (`bb 6.0.0`, senza `--optimized`): **non va mai modificato a mano** e in CI (`noir-circuit`) viene ricompilato e confrontato bit-a-bit con `cmp`, oltre al controllo dell'impronta `vk_hash`.

`NoirVerifierAdapter.sol` implementa `IZKVerifier`, deploya `HonkVerifier` nel proprio costruttore e fissa come immutabili:

- `SAST_KEY`, `DAST_KEY`, `LLM_KEY` (chiavi pubbliche Ed25519 grezze a 32 byte degli analizzatori; il costruttore rifiuta valori nulli con `ZeroAnalyzerKey`);
- `CIRCUIT_VK_HASH = bytes32(VK_HASH)`;
- `MAX_AGE = 24 hours` e `MAX_CLOCK_SKEW = 5 minutes` (costanti non configurabili rispetto a `block.timestamp`).

Flusso di `verify(proof, publicInputs)`:

- `verifierInputs` (dentro l'envelope ABI prodotto da `CertificateRegistry`) deve essere esattamente `abi.encode(uint64 oldest, uint64 newest)` (64 byte);
- rifiuta con `false` se `uint256(oldest) + MAX_AGE < block.timestamp` oppure `newest > block.timestamp + MAX_CLOCK_SKEW`;
- costruisce i **16 input pubblici** nell'ordine della specifica (§4.2): `[chainId, certHi, certLo, sbomHi, sbomLo, commit, sourceHi, sourceLo, sastHi, sastLo, dastHi, dastLo, llmHi, llmLo, oldest, newest]`;
- invoca `HONK.verify(proof, inputs)` dentro un `try/catch` *fail-closed* che restituisce `false` su qualunque errore o revert.

## Adapter `TLSNotaryZKTLSAdapter` (`ZKTLS_MODE=tlsnotary`)

Non è una verifica ZK on-chain, ma una **firma di attestazione**: `verify` recupera con `ECDSA.tryRecover` il firmatario EIP-191 e lo confronta con `NOTARY_SIGNER` (immutabile, `ZK_NOTARY_ADDRESS`).

- `proof = abi.encode(bytes32 transcriptCommitment, bytes signature)` (firma `r || s || v`, 65 byte, `s` basso);
- `publicInputs` (envelope di `CertificateRegistry`) contiene `abi.encode(bytes32 transcriptCommitment)` come `verifierInputs`;
- digest firmato: `keccak256(abi.encode(DOMAIN_TAG, block.chainid, certHash, sbomHash, commitHash, sourceDigest, transcriptCommitment))` con `DOMAIN_TAG = keccak256("eth-adam:tlsnotary:v1")`, poi prefisso EIP-191 a 32 byte.

Input ben formati ma non validi (hash nulli, commitment diverso, firma di altro firmatario o altra chain, `s` alto) restituiscono `false`; una codifica ABI non decodificabile fa invece revertire la chiamata. In nessun caso viene restituito `true`.

## Deploy automatico su Besu QBFT (`contract-deployer`)

Il deploy su Besu (`chain-net`, `internal: true`) è automatizzato e deterministico:

1. `./deploy/scripts/setup.sh` genera `ADMIN_SIGNER_PRIVATE_KEY` / `ADMIN_ADDRESS` (distinte da oracle, revoker e `zk-notary`), pre-calcola l'indirizzo del registro (`CREATE` a `nonce=1` dell'**admin**) e lo salva in `deploy/.env` (`CERTIFICATE_REGISTRY_ADDRESS`), insieme a `REVOKER_ADDRESS`, `ZK_NOTARY_ADDRESS` e alle tre chiavi pubbliche Ed25519 `ZK_{SAST,DAST,LLM}_PUBLIC_KEY`.
2. Il job one-shot `contract-deployer` ([Dockerfile](./Dockerfile) + [entrypoint-deploy.sh](./entrypoint-deploy.sh), rootfs `read_only`, build e cache di `forge` su `/tmp`) attende il consenso QBFT, deriva **`ADMIN_ADDR` via `DeployScript.adminAddress()` leggendo la chiave privata solo dall'ambiente — mai passata su riga di comando (`SEC-08`)** — ed esegue [script/Deploy.s.sol](./script/Deploy.s.sol) (`--offline`, gas price 0) con `ADMIN_SIGNER_PRIVATE_KEY` come deployer:
   - a `nonce=0` **esattamente un verifier senza librerie linkate**: `MockZKVerifier` (`mock`), `TLSNotaryZKTLSAdapter(ZK_NOTARY_ADDRESS)` (`tlsnotary`) oppure **`BootstrapVerifier`** *fail-closed* (`noir`, che restituisce sempre `false`);
   - a `nonce=1` `CertificateRegistry`.
   In modalità `noir` la separazione tra [script/Deploy.s.sol](./script/Deploy.s.sol) e [script/DeployNoir.s.sol](./script/DeployNoir.s.sol) evita che le librerie esterne linkate da `HonkVerifier` (`RelationsLib` e `ZKTranscriptLib`) consumino nonce dell'account admin spostando il registro oltre `nonce=1`: subito dopo il bootstrap, `entrypoint-deploy.sh` invoca `DeployNoirScript.syncVerifier(address)` per deployare `NoirVerifierAdapter` e chiamare `setZKVerifier`.
3. Ruoli (separazione dei privilegi, `SEC-11`): l'admin riceve solo `DEFAULT_ADMIN_ROLE` e `PAUSER_ROLE`, `ORACLE_ADDRESS` solo `ORACLE_ROLE`, `REVOKER_ADDRESS` solo `REVOKER_ROLE`; i tre indirizzi devono essere distinti (`AdminCannotBeOracle`, `AdminCannotBeRevoker`, `OracleCannotBeRevoker`). `contract-deployer` riceve **solo gli indirizzi** `ORACLE_ADDRESS` e `REVOKER_ADDRESS` (mai le relative chiavi private); la chiave admin non va mai montata in `monitor`.
4. L'indirizzo verificato è scritto in `REGISTRY_ADDRESS_FILE` (default `/work/contracts/registry.address`).

### Nessun fallback a mock

`ZKTLS_MODE` ammette **solo** `mock`, `tlsnotary` e `noir`. Un valore diverso, vuoto o assente fa fallire sia `entrypoint-deploy.sh` (`exit 1`) sia `Deploy.s.sol` (`UnsupportedZKTLSMode`); `tlsnotary` con `ZK_NOTARY_ADDRESS` assente o `0x0` fallisce con `ZeroNotaryAddress`; `noir` senza tutte e tre le chiavi `ZK_{SAST,DAST,LLM}_PUBLIC_KEY` fallisce con `ZeroAnalyzerKey`. `mock` è solo per sviluppo e test e viene segnalato nei log.

### Rilancio su una chain esistente

`entrypoint-deploy.sh` è idempotente e, a registro già presente, non ridistribuisce nulla:

- `CERTIFICATE_REGISTRY_ADDRESS` impostato, senza bytecode e diverso dall'indirizzo atteso: errore (`.env` obsoleto, rilanciare `setup.sh`);
- l'admin non ha `DEFAULT_ADMIN_ROLE` sul registro (chain creata con il vecchio deployer): errore con istruzioni, la chain di sviluppo va ricreata con `docker compose down -v` (lo script non cancella nulla; il comando cancella anche i database locali);
- `verifier_status()` distingue esplicitamente `mock`, `tlsnotary` e `noir` (`SEC-07`, controllando `NOTARY_SIGNER()`, `CIRCUIT_VK_HASH()` rispetto a `DeployNoirScript.expectedCircuitVkHash()`, `BOOTSTRAP_TAG()` e le 3 chiavi `SAST_KEY()`/`DAST_KEY()`/`LLM_KEY()`): se il verifier attivo non corrisponde alla configurazione, invoca `DeployScript.syncVerifier` (`mock`/`tlsnotary`) o `DeployNoirScript.syncVerifier` (`noir`);
- ogni `cast` fallita per errore di rete interrompe lo script: solo un *revert* di un getter viene interpretato come funzione assente su quel contratto.

### Variabili d'ambiente

| Variabile | Obbligatoria | Note |
| :--- | :--- | :--- |
| `BESU_RPC_URL` | no | default `http://besu-node-1:8545` |
| `ADMIN_SIGNER_PRIVATE_KEY` | sì | `0x` + 64 hex; deployer e admin del registro (letta solo da env, `SEC-08`) |
| `ADMIN_ADDRESS` | no | se impostato deve coincidere con la chiave, altrimenti errore |
| `ZKTLS_MODE` | sì | `mock`, `tlsnotary` oppure `noir` |
| `ZK_NOTARY_ADDRESS` | solo `tlsnotary` | indirizzo Ethereum del `zk-notary`, diverso da `0x0` |
| `ZK_SAST_PUBLIC_KEY`, `ZK_DAST_PUBLIC_KEY`, `ZK_LLM_PUBLIC_KEY` | solo `noir` | chiavi pubbliche Ed25519 grezze (`0x` + 64 hex, diverse da zero) |
| `ORACLE_ADDRESS` o `ORACLE_SIGNER_PRIVATE_KEY` | una delle due | `contract-deployer` riceve solo `ORACLE_ADDRESS` |
| `REVOKER_ADDRESS` o `REVOKER_SIGNER_PRIVATE_KEY` | una delle due | `contract-deployer` riceve solo `REVOKER_ADDRESS` (`SEC-11`); la chiave resta in `monitor` |
| `CERTIFICATE_REGISTRY_ADDRESS` | no | `0x0` o vuoto = indirizzo calcolato dall'admin a `nonce=1` |
| `REGISTRY_ADDRESS_FILE` | no | default `/work/contracts/registry.address` |

Nessuna chiave privata viene scritta nei log.
