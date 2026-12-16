# Smart Contract (`src/contracts`)

Progetto **Foundry** (Solidity `0.8.28`, OpenZeppelin v5, adapter Primus zkTLS) destinato a **Hyperledger Besu QBFT**.

## Setup dipendenze (prima esecuzione)

```bash
# Installa Foundry (se non presente): curl -L https://foundry.paradigm.xyz | bash && foundryup
cd src/contracts
forge install foundry-rs/forge-std OpenZeppelin/openzeppelin-contracts primus-labs/zktls-contracts --no-git
```

## Test e Analisi Statica (criteri `eval_criteria.md`)

```bash
forge test -vvv
solhint 'src/**/*.sol'
```

Prima della consegna finale verificare i contratti anche con **Remix Solidity Analyzer** e mirare alla conformità **EthTrust SL v2**.

## Deploy su Besu QBFT locale

```bash
forge script script/Deploy.s.sol --rpc-url http://localhost:8545 --broadcast
```
