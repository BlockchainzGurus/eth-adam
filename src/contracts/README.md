# Smart Contract (`src/contracts`)

Progetto **Foundry** (Solidity `0.8.28`, OpenZeppelin v5, adapter `TLSNotaryZKTLSAdapter.sol` per zkTLS MPC-TLS locale) destinato a **Hyperledger Besu QBFT**.

## Setup dipendenze (prima esecuzione)

```bash
# Installa Foundry (se non presente): curl -L https://foundry.paradigm.xyz | bash && foundryup
cd src/contracts
forge install foundry-rs/forge-std OpenZeppelin/openzeppelin-contracts --no-git
```

## Test e Analisi Statica (criteri `eval_criteria.md`)

```bash
forge test -vvv
solhint 'src/**/*.sol'
```

Prima della consegna finale verificare i contratti anche con **Remix Solidity Analyzer** e mirare alla conformità **EthTrust SL v2**.

## Deploy automatico su Besu QBFT (`contract-deployer`)

Il deploy su Besu (`chain-net`, `internal: true`) è completamente automatizzato e deterministico:
1. `./deploy/scripts/setup.sh` pre-calcola l'indirizzo deterministico (`CREATE` a `nonce=1` di `ORACLE_SIGNER_PRIVATE_KEY`) e lo salva in `deploy/.env` (`CERTIFICATE_REGISTRY_ADDRESS`), insieme a `ZK_NOTARY_ADDRESS`.
2. All'avvio di Docker Compose, il container one-shot pre-compilato `contract-deployer` ([Dockerfile](./Dockerfile) + [entrypoint-deploy.sh](./entrypoint-deploy.sh)) attende l'attivazione del consenso QBFT, esegue in modalità `--offline` e `--gas-price 0` [script/Deploy.s.sol](./script/Deploy.s.sol) deployando **esattamente un solo verifier** a `nonce=0` (`MockZKVerifier` se `ZKTLS_MODE=mock` o `ZK_NOTARY_ADDRESS=0x0`, altrimenti `TLSNotaryZKTLSAdapter(zkNotaryAddress)`) seguito da `CertificateRegistry` a `nonce=1`, assegnando `ORACLE_ROLE` e `REVOKER_ROLE` alle chiavi separate del `monitor`, e scrive l'indirizzo verificato in `/work/contracts/registry.address`.
