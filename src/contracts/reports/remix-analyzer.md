# Report Analisi Statica - Remix Solidity Analyzer

- **Analizzatore**: `@remix-project/remix-analyzer@0.5.100`
- **Compiler**: Solc 0.8.28 (Foundry AST)
- **Moduli eseguiti**: 21
- **Target**: `src/CertificateRegistry.sol`, `src/interfaces/IZKVerifier.sol`, `src/verifiers/MockZKVerifier.sol`, `src/verifiers/TLSNotaryZKTLSAdapter.sol`, `src/verifiers/NoirVerifierAdapter.sol`
- **Esclusioni**: `src/verifiers/HonkVerifier.sol` (verifier UltraHonk auto-generato da Barretenberg `bb 6.0.0`, non scritto manualmente; escluso dai sorgenti analizzati e verificato bit-a-bit in CI)

## Risultati sui contratti `src/`

### Check-effects-interaction: 
- **File**: `unknown` (`n/a`) - INTERNAL ERROR in module Check-effects-interaction: Cannot read properties of undefined (reading 'name')

### Constant/View/Pure functions: 
- **File**: `unknown` (`n/a`) - INTERNAL ERROR in module Constant/View/Pure functions: Cannot read properties of undefined (reading 'name')

### Block timestamp: 
- **File**: `src/CertificateRegistry.sol` (`5774:15:32`) - Use of "block.timestamp": "block.timestamp" can be influenced by miners to a certain degree. That means that a miner can "choose" the block.timestamp, to a certain degree, to change the outcome of a transaction in the mined block.
- **File**: `src/CertificateRegistry.sol` (`5805:15:32`) - Use of "block.timestamp": "block.timestamp" can be influenced by miners to a certain degree. That means that a miner can "choose" the block.timestamp, to a certain degree, to change the outcome of a transaction in the mined block.
- **File**: `src/CertificateRegistry.sol` (`5896:15:32`) - Use of "block.timestamp": "block.timestamp" can be influenced by miners to a certain degree. That means that a miner can "choose" the block.timestamp, to a certain degree, to change the outcome of a transaction in the mined block.
- **File**: `src/CertificateRegistry.sol` (`6385:15:32`) - Use of "block.timestamp": "block.timestamp" can be influenced by miners to a certain degree. That means that a miner can "choose" the block.timestamp, to a certain degree, to change the outcome of a transaction in the mined block.
- **File**: `src/CertificateRegistry.sol` (`8846:15:32`) - Use of "block.timestamp": "block.timestamp" can be influenced by miners to a certain degree. That means that a miner can "choose" the block.timestamp, to a certain degree, to change the outcome of a transaction in the mined block.
- **File**: `src/verifiers/NoirVerifierAdapter.sol` (`4103:15:36`) - Use of "block.timestamp": "block.timestamp" can be influenced by miners to a certain degree. That means that a miner can "choose" the block.timestamp, to a certain degree, to change the outcome of a transaction in the mined block.
- **File**: `src/verifiers/NoirVerifierAdapter.sol` (`4131:15:36`) - Use of "block.timestamp": "block.timestamp" can be influenced by miners to a certain degree. That means that a miner can "choose" the block.timestamp, to a certain degree, to change the outcome of a transaction in the mined block.

### No return: 
- **File**: `src/interfaces/IZKVerifier.sol` (`581:102:33`) - IZKVerifier.verify(bytes,bytes): Defines a return type but never explicitly returns a value.

## Riepilogo

- **Errori interni dell'analizzatore**: 2
- **Segnalazioni su `src/`**: 10

### Conteggio per modulo
- `Check-effects-interaction`: 1
- `Constant/View/Pure functions`: 1
- `Block timestamp`: 7
- `No return`: 1
