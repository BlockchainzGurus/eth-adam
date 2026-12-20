# Report Dimostrazione End-to-End (Track 1 — Noir + Besu QBFT 4 Nodi)

- **Data esecuzione (UTC)**: `2026-12-20T22:10:22Z`
- **Commit**: `cb765e8` (`dirty`)
- **Chain ID**: `13370`
- **Indirizzo `CertificateRegistry`**: `0x2E9d3A60E1CCf73dea0d0A6a97A514DED289EE25`
- **Indirizzo `NoirVerifierAdapter`**: `0x08Dd4A41A4A124FF6096B8D3AB93CA90e7a993BE`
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
| 1 | Bootstrap 4 validatori + `contract-deployer` + chiavi/`vk_hash` | **PASS** | `registry=0x2E9d3A60E1CCf73dea0d0A6a97A514DED289EE25`, `verifier=0x08Dd4A41A4A124FF6096B8D3AB93CA90e7a993BE`, `CIRCUIT_VK_HASH` conforme, `net_peerCount=0x3` |
| 2 | Caso `stale` (prova valida per `bb verify`, rifiutata on-chain per `MAX_AGE`) | **PASS** | `bb verify` exit `0`, tx `0x28ce5512732e1231fba7b37d689acd23f399d98ee979fd1ff9955671b69e03bf` (`status=0x0`, `InvalidZKProof()`), record assente |
| 3 | Caso `tampered` (attestazione Ed25519 manomessa) | **PASS** | `zk-prover` HTTP `502`, nessun file `tampered.json` prodotto |
| 4 | Caso `valid` con 1 byte mutato al centro della prova | **PASS** | `cast call` `InvalidZKProof()`, tx `0x591f232d5ebe2dff0a28ad8eb570789d5f3c3251c3839a6d17f2c543dc606ca0` (`status=0x0`), record assente |
| 5 | Caso `valid` intatto (`registerCertificate` + `isValid` + `getCertificate`) | **PASS** | tx `0xd3c6723446d49b05ebe27d8972b51abdf51d0d92dbb86a46178c236c8b3b0344` (`status=0x1`), `isValid=true`, 4 hash e `expiresAt` verificati |
| 6 | Failover 3/4 (`besu-node-4` fermo) + caso `second` | **PASS** | `net_peerCount=0x2`, blocchi `#26` -> `#27`, tx `0x3e3cd9f7d8c080ab1684b3f827a3db156a2ef54f5b395166c52052bbed5defc6`, `isValid=true` |
| 7 | Revoca del primo certificato a 3/4 | **PASS** | tx `0x5255638b233ea71adbbd85d27e6eacf0741bf3cd89ac9d3eeb8a5790efb02a99` (`status=0x1`), `isValid(first)=false`, `isValid(second)=true` |
| 8 | Recovery 4/4 (riavvio `besu-node-4`) | **PASS** | `net_peerCount=0x3`, blocco importato/persistito `#32` (>= `#31`) |

## Metriche di Prova e Gas

| Operazione | Transaction Hash | Gas usato (dec / hex) | Tempo generazione prova |
| :--- | :--- | :--- | :--- |
| `registerCertificate` (`valid`) | `0xd3c6723446d49b05ebe27d8972b51abdf51d0d92dbb86a46178c236c8b3b0344` | `3053877` (`0x2e9935`) | `8s` |
| `registerCertificate` (`second`, 3/4) | `0x3e3cd9f7d8c080ab1684b3f827a3db156a2ef54f5b395166c52052bbed5defc6` | `3053769` (`0x2e98c9`) | `8s` |
| `revokeCertificate` (`valid`, 3/4) | `0x5255638b233ea71adbbd85d27e6eacf0741bf3cd89ac9d3eeb8a5790efb02a99` | `33127` (`0x8167`) | n/a |
| Prova `stale` (rifiutata per `MAX_AGE`) | `0x28ce5512732e1231fba7b37d689acd23f399d98ee979fd1ff9955671b69e03bf` (`status=0x0`) | n/a | `8s` |

> Nota: tutti gli account Ethereum, i certificati mTLS, le chiavi Ed25519 e i nodi Besu sono effimeri e distrutti al termine dell'esecuzione. Nessun segreto è presente in questo report.
