# Report Dimostrazione End-to-End (Track 1 — Noir + Besu QBFT 4 Nodi)

- **Data esecuzione (UTC)**: `2026-12-29T21:56:26Z`
- **Commit**: `2b4ac7b` (`dirty`)
- **Chain ID**: `13370`
- **Indirizzo `CertificateRegistry`**: `0x2270a256E5f941722C1e1E3d280ec4eAf79caF4c`
- **Indirizzo `NoirVerifierAdapter`**: `0xBf71285B59dA836fcAB978476aA8B1e395dcEA33`
- **`CIRCUIT_VK_HASH`**: `0x2e68d968af84b02ed7912cdde1976040411460c99f331dd39fa35e2d82985e43`

## Versioni Fissate

| Componente | Versione / Immagine |
| :--- | :--- |
| Hyperledger Besu | `hyperledger/besu:26.12.0` |
| Foundry | `ghcr.io/foundry-rs/foundry:v1.11.0@sha256:73cea6c040a2389ba81024b192450226be495638e390d3aa1a943c69b4d94610` |
| Go builder | `golang:1.27` (`go version go1.27.5 linux/amd64`) |
| Finto oracle (`e2e-oracle`) | `alpine:3.21.10` |
| Noir / Barretenberg | `nargo v1.0.0` / `bb 6.0.0` (embedded in `zk-prover`) |

## Esiti degli 8 Scenari

| # | Scenario | Esito | Evidenza |
| :- | :--- | :--- | :--- |
| 1 | Bootstrap 4 validatori + `contract-deployer` + chiavi/`vk_hash` | **PASS** | `registry=0x2270a256E5f941722C1e1E3d280ec4eAf79caF4c`, `verifier=0xBf71285B59dA836fcAB978476aA8B1e395dcEA33`, `CIRCUIT_VK_HASH` conforme, `net_peerCount=0x3` |
| 2 | Caso `stale` (prova valida per `bb verify`, rifiutata on-chain per `MAX_AGE`) | **PASS** | `bb verify` exit `0`, tx `0xbbef7a66bb76abcd2c0fa4943e179789978dcd3181b96b1784af552ebb34a0a4` (`status=0x0`, `InvalidZKProof()`), record assente |
| 3 | Caso `tampered` (attestazione Ed25519 manomessa) | **PASS** | `zk-prover` HTTP `502`, nessun file `tampered.json` prodotto |
| 4 | Caso `valid` con 1 byte mutato al centro della prova | **PASS** | `cast call` `InvalidZKProof()`, tx `0xf5e5be9f2e927046355bce8982e834e6a38c99692daa909703f51855e5051d74` (`status=0x0`), record assente |
| 5 | Caso `valid` intatto (`registerCertificate` + `isValid` + `getCertificate`) | **PASS** | tx `0x120448f5be9e81513c432f84763847d9a4ae124f7c317de6e62e218d1c5d1ce3` (`status=0x1`), `isValid=true`, 4 hash e `expiresAt` verificati |
| 6 | Failover 3/4 (`besu-node-4` fermo) + caso `second` | **PASS** | `net_peerCount=0x2`, blocchi `#37` -> `#38`, tx `0xa8e0dbea42d8feadcd9c27216ef7ccc40a5c203c1c17bba762eadc14ecd8034e`, `isValid=true` |
| 7 | Revoca del primo certificato a 3/4 | **PASS** | tx `0xe8bfea2ebba76e3287c30105dfa82a311cade49a17e318d26f25f6d493a7bc43` (`status=0x1`), `isValid(first)=false`, `isValid(second)=true` |
| 8 | Recovery 4/4 (riavvio `besu-node-4`) | **PASS** | `net_peerCount=0x3`, blocco importato/persistito `#46` (>= `#45`) |

## Metriche di Prova e Gas

| Operazione | Transaction Hash | Gas usato (dec / hex) | Tempo generazione prova |
| :--- | :--- | :--- | :--- |
| `registerCertificate` (`valid`) | `0x120448f5be9e81513c432f84763847d9a4ae124f7c317de6e62e218d1c5d1ce3` | `3057073` (`0x2ea5b1`) | `10s` |
| `registerCertificate` (`second`, 3/4) | `0xa8e0dbea42d8feadcd9c27216ef7ccc40a5c203c1c17bba762eadc14ecd8034e` | `3057061` (`0x2ea5a5`) | `11s` |
| `revokeCertificate` (`valid`, 3/4) | `0xe8bfea2ebba76e3287c30105dfa82a311cade49a17e318d26f25f6d493a7bc43` | `33127` (`0x8167`) | n/a |
| Prova `stale` (rifiutata per `MAX_AGE`) | `0xbbef7a66bb76abcd2c0fa4943e179789978dcd3181b96b1784af552ebb34a0a4` (`status=0x0`) | n/a | `13s` |

> Nota: tutti gli account Ethereum, i certificati mTLS, le chiavi Ed25519 e i nodi Besu sono effimeri e distrutti al termine dell'esecuzione. Nessun segreto è presente in questo report.
