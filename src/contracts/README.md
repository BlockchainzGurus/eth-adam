# Smart Contract (`src/contracts`)

Progetto **Foundry** (Solidity `0.8.28`, OpenZeppelin v5, adapter `TLSNotaryZKTLSAdapter.sol` per l'attestazione zkTLS MPC-TLS locale) destinato a **Hyperledger Besu QBFT**.

## Versioni pinnate

Le stesse versioni sono usate da [Dockerfile](./Dockerfile), [foundry.toml](./foundry.toml), CI e hook Git (MC-CLU-SBOM-01):

| Componente | Versione |
| :--- | :--- |
| Foundry (`forge`, `cast`, `anvil`) | `v1.11.0` (`ghcr.io/foundry-rs/foundry:v1.11.0`) |
| Solidity (`solc`) | `0.8.28` |
| `openzeppelin-contracts` | `v5.7.0` |
| `forge-std` | `v1.18.0` |

`MessageHashUtils` di OpenZeppelin 5.7 richiede `solc ^0.8.31`: l'adapter calcola a mano il prefisso EIP-191.

## Setup dipendenze (prima esecuzione)

```bash
# Installa Foundry v1.11.0: curl -L https://foundry.paradigm.xyz | bash && foundryup --install v1.11.0
cd src/contracts
forge install --no-git foundry-rs/forge-std@v1.18.0 OpenZeppelin/openzeppelin-contracts@v5.7.0
```

## Test e Analisi Statica (criteri `eval_criteria.md`)

```bash
forge fmt --check
forge test -vvv
solhint --max-warnings 0 'src/**/*.sol'
./scripts/run-static-analysis.sh
```

Motivi delle regole Solhint disabilitate in [`.solhint.json`](./.solhint.json) (il formato JSON non ammette commenti):

- `not-rely-on-time: "off"`: `CertificateRegistry` e `NoirVerifierAdapter` confrontano intenzionalmente scadenza e finestra temporale delle attestazioni con `block.timestamp` (tolleranza tipica di Besu QBFT nell'ordine dei secondi, ampiamente inferiore a `MAX_VALIDITY_DURATION` e `MAX_AGE`).
- `import-path-check: "off"`: Solhint non risolve i remapping Foundry (`@openzeppelin/contracts/=lib/openzeppelin-contracts/contracts/`).
- `gas-strict-inequalities: "off"`: i controlli di bordo inclusivi/esclusivi (`expiresAt <= block.timestamp`, `expiresAt > block.timestamp + MAX_VALIDITY_DURATION`) sono intenzionali e verificati dai test sui valori limite.

`src/verifiers/HonkVerifier.sol` è escluso in [`.solhintignore`](./.solhintignore) e dall'analisi statica perché auto-generato da Barretenberg (`bb 6.0.0`) e verificato bit-a-bit in CI.

I report generati (`forge-test-gas.txt`, `forge-coverage.txt`, `solhint.txt`, `remix-analyzer.md`) e l'autovalutazione `ethtrust-sl-v2.md` sono raccolti in [`reports/`](./reports/README.md).

`test/TLSNotaryZKTLSAdapter.t.sol` contiene come costanti i valori di `src/services/testdata/zktls/expected.json` (digest, firma, `proofHex`, `publicInputsHex`), così Go, Rust e Solidity sono verificati sugli stessi byte: `forge` monta solo `src/contracts` e non può leggere quel file.

## Adapter `TLSNotaryZKTLSAdapter`

Non è una verifica ZK on-chain, ma una **firma di attestazione**: `verify` recupera con `ECDSA.tryRecover` il firmatario EIP-191 e lo confronta con `NOTARY_SIGNER` (immutabile, `ZK_NOTARY_ADDRESS`).

- `proof = abi.encode(bytes32 transcriptCommitment, bytes signature)` (firma `r || s || v`, 65 byte, `s` basso);
- `publicInputs` (envelope di `CertificateRegistry`) contiene `abi.encode(bytes32 transcriptCommitment)` come `verifierInputs`;
- digest firmato: `keccak256(abi.encode(DOMAIN_TAG, block.chainid, certHash, sbomHash, commitHash, sourceDigest, transcriptCommitment))` con `DOMAIN_TAG = keccak256("eth-adam:tlsnotary:v1")`, poi prefisso EIP-191 a 32 byte.

Input ben formati ma non validi (hash nulli, commitment diverso, firma di altro firmatario o altra chain, `s` alto) restituiscono `false`; una codifica ABI non decodificabile fa invece revertire la chiamata. In nessun caso viene restituito `true`.

## Deploy automatico su Besu QBFT (`contract-deployer`)

Il deploy su Besu (`chain-net`, `internal: true`) è automatizzato e deterministico:

1. `./deploy/scripts/setup.sh` genera `ADMIN_SIGNER_PRIVATE_KEY` / `ADMIN_ADDRESS` (distinte da oracle, revoker e `zk-notary`), pre-calcola l'indirizzo del registro (`CREATE` a `nonce=1` dell'**admin**) e lo salva in `deploy/.env` (`CERTIFICATE_REGISTRY_ADDRESS`), insieme a `ZK_NOTARY_ADDRESS`.
2. Il job one-shot `contract-deployer` ([Dockerfile](./Dockerfile) + [entrypoint-deploy.sh](./entrypoint-deploy.sh), rootfs `read_only`, build e cache di `forge` su `/tmp`) attende il consenso QBFT ed esegue [script/Deploy.s.sol](./script/Deploy.s.sol) (`--offline`, gas price 0) con `ADMIN_SIGNER_PRIVATE_KEY` come deployer: **esattamente un verifier** a `nonce=0` (`MockZKVerifier` se `ZKTLS_MODE=mock`, `TLSNotaryZKTLSAdapter(ZK_NOTARY_ADDRESS)` se `ZKTLS_MODE=tlsnotary`) e `CertificateRegistry` a `nonce=1`.
3. Ruoli (separazione dei privilegi): l'admin riceve solo `DEFAULT_ADMIN_ROLE` e `PAUSER_ROLE`, `ORACLE_ADDRESS` solo `ORACLE_ROLE`, `REVOKER_ADDRESS` solo `REVOKER_ROLE`; i tre indirizzi devono essere distinti (`AdminCannotBeOracle`, `AdminCannotBeRevoker`, `OracleCannotBeRevoker`). La chiave admin non va mai montata in `monitor`.
4. L'indirizzo verificato è scritto in `REGISTRY_ADDRESS_FILE` (default `/work/contracts/registry.address`).

### Nessun fallback a mock

`ZKTLS_MODE` ammette **solo** `mock` e `tlsnotary`. Un valore diverso, vuoto o assente fa fallire sia `entrypoint-deploy.sh` (`exit 1`) sia `Deploy.s.sol` (`UnsupportedZKTLSMode`); `tlsnotary` con `ZK_NOTARY_ADDRESS` assente o `0x0` fallisce con `ZeroNotaryAddress`. `mock` è solo per sviluppo e test e viene segnalato nei log.

### Rilancio su una chain esistente

`entrypoint-deploy.sh` è idempotente e, a registro già presente, non ridistribuisce nulla:

- `CERTIFICATE_REGISTRY_ADDRESS` impostato, senza bytecode e diverso dall'indirizzo atteso: errore (`.env` obsoleto, rilanciare `setup.sh`);
- l'admin non ha `DEFAULT_ADMIN_ROLE` sul registro (chain creata con il vecchio deployer): errore con istruzioni, la chain di sviluppo va ricreata con `docker compose down -v` (lo script non cancella nulla);
- il verifier attivo (`zkVerifier()`) non corrisponde a `ZKTLS_MODE` / `ZK_NOTARY_ADDRESS` (`NOTARY_SIGNER()` diverso, o presente in `mock`, o assente in `tlsnotary`): `DeployScript.syncVerifier` deploya il nuovo verifier e chiama `setZKVerifier` con la chiave admin;
- ogni `cast` fallita per errore di rete interrompe lo script: solo un *revert* di `NOTARY_SIGNER()` è interpretato come "verifier senza Notary" (mock).

### Variabili d'ambiente

| Variabile | Obbligatoria | Note |
| :--- | :--- | :--- |
| `BESU_RPC_URL` | no | default `http://besu-node-1:8545` |
| `ADMIN_SIGNER_PRIVATE_KEY` | sì | `0x` + 64 hex; deployer e admin del registro |
| `ADMIN_ADDRESS` | no | se impostato deve coincidere con la chiave, altrimenti errore |
| `ZKTLS_MODE` | sì | `mock` oppure `tlsnotary` |
| `ZK_NOTARY_ADDRESS` | solo `tlsnotary` | indirizzo Ethereum del `zk-notary`, diverso da `0x0` |
| `ORACLE_ADDRESS` o `ORACLE_SIGNER_PRIVATE_KEY` | una delle due | l'indirizzo ha la precedenza; altrimenti è derivato dalla chiave |
| `REVOKER_ADDRESS` o `REVOKER_SIGNER_PRIVATE_KEY` | una delle due | come sopra |
| `CERTIFICATE_REGISTRY_ADDRESS` | no | `0x0` o vuoto = indirizzo calcolato dall'admin a `nonce=1` |
| `REGISTRY_ADDRESS_FILE` | no | default `/work/contracts/registry.address` |

Nessuna chiave privata viene scritta nei log.
