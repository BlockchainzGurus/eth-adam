# Report Dimostrazione End-to-End (Track 1 — Noir + Besu QBFT 4 Nodi)

- **Data esecuzione (UTC)**: `2026-12-20T21:46:53Z`
- **Commit**: `98a87d3` (`dirty`)
- **Chain ID**: `13370`
- **Indirizzo `CertificateRegistry`**: `0x5AC84a100bA89501CAF0A815bF6a73575dddC085`
- **Indirizzo `NoirVerifierAdapter`**: `0xdA15C510211A7a3C907a8BBF3D1Af4c31B251246`
- **`CIRCUIT_VK_HASH`**: `0x0208f5d9931ca5a51a3e83b877074668d08d2ae3324d346f440d1aaeb4992bfa`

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
| 1 | Bootstrap 4 validatori + `contract-deployer` + chiavi/`vk_hash` | **PASS** | `registry=0x5AC84a100bA89501CAF0A815bF6a73575dddC085`, `verifier=0xdA15C510211A7a3C907a8BBF3D1Af4c31B251246`, `CIRCUIT_VK_HASH` conforme, `net_peerCount=0x3` |
| 2 | Caso `stale` (prova valida per `bb verify`, rifiutata on-chain per `MAX_AGE`) | **PASS** | `bb verify` exit `0`, tx `0x99bbca01357bd1c07fabe41c850e083830ed1bd8cddf09565e35415a18475b3e` (`status=0x0`, `InvalidZKProof()`), record assente |
| 3 | Caso `tampered` (attestazione Ed25519 manomessa) | **PASS** | `zk-prover` HTTP `502`, nessun file `tampered.json` prodotto |
| 4 | Caso `valid` con 1 byte mutato al centro della prova | **PASS** | `cast call` `InvalidZKProof()`, tx `0xc45c7e06de1353bc2c5e30bdb1c0a3cc25e20908bd23fb7654015c489f2cf7ec` (`status=0x0`), record assente |
| 5 | Caso `valid` intatto (`registerCertificate` + `isValid` + `getCertificate`) | **PASS** | tx `0x8d44a239905b181dd8fa96333321aa1b2a9ad502f917babaa4abdbdc2ddae806` (`status=0x1`), `isValid=true`, 4 hash e `expiresAt` verificati |
| 6 | Failover 3/4 (`besu-node-4` fermo) + caso `second` | **PASS** | `net_peerCount=0x2`, blocchi `#17` -> `#18`, tx `0xf89b39f9b30ee199bacd267fd24134548bcf29b025f7e7c08cded4f918a170a1`, `isValid=true` |
| 7 | Revoca del primo certificato a 3/4 | **PASS** | tx `0x2ead4d9181e911fe74519f4dc79e76b74d33011b93e2706e6d5f4086b42eec57` (`status=0x1`), `isValid(first)=false`, `isValid(second)=true` |
| 8 | Recovery 4/4 (riavvio `besu-node-4`) | **PASS** | `net_peerCount=0x3`, blocco importato/persistito `#23` (>= `#22`) |

## Metriche di Prova e Gas

| Operazione | Transaction Hash | Gas usato (dec / hex) | Tempo generazione prova |
| :--- | :--- | :--- | :--- |
| `registerCertificate` (`valid`) | `0x8d44a239905b181dd8fa96333321aa1b2a9ad502f917babaa4abdbdc2ddae806` | `3053889` (`0x2e9941`) | `8s` |
| `registerCertificate` (`second`, 3/4) | `0xf89b39f9b30ee199bacd267fd24134548bcf29b025f7e7c08cded4f918a170a1` | `3053937` (`0x2e9971`) | `8s` |
| `revokeCertificate` (`valid`, 3/4) | `0x2ead4d9181e911fe74519f4dc79e76b74d33011b93e2706e6d5f4086b42eec57` | `33127` (`0x8167`) | n/a |
| Prova `stale` (rifiutata per `MAX_AGE`) | `0x99bbca01357bd1c07fabe41c850e083830ed1bd8cddf09565e35415a18475b3e` (`status=0x0`) | n/a | `8s` |

> Nota: tutti gli account Ethereum, i certificati mTLS, le chiavi Ed25519 e i nodi Besu sono effimeri e distrutti al termine dell'esecuzione. Nessun segreto è presente in questo report.
