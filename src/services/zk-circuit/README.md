# Circuito Noir (`zk-circuit`)

Workspace Noir che verifica in zero-knowledge quattro attestazioni firmate Ed25519
(`SAST`, `DAST`, `LLM`, `SBOM`) e le relative regole di validazione (`rules`) senza esporre
`jobId`, `engineVersion`, `rulesetHash`, `reportHashSha256`, firme né date singole.

## Struttura

- `Nargo.toml` — workspace con membri `rules` e `attestation`.
- `rules/` — libreria pura Noir: costruzione payload canonico (con verdetto fissato a `PASS`),
  divieto di caratteri di controllo (`< 0x20` e `0x7f`), validazione hex minuscolo,
  conversione e validazione date RFC 3339 UTC `YYYY-MM-DDTHH:MM:SS[.frazione]Z` in secondi Unix.
- `attestation/` — circuito binario principale con i 18 valori pubblici nell'ordine fissato
  dalla specifica (§4.2):
  - `0`: `chain_id`
  - `1..2`: `cert` (due metà da 128 bit)
  - `3..4`: `sbom` (due metà da 128 bit)
  - `5`: `commit` (singolo campo da 20 byte)
  - `6..7`: `source` (due metà da 128 bit)
  - `8..15`: `keys` (`SAST`, `DAST`, `LLM`, `SBOM`, due metà da 128 bit ciascuna)
  - `16`: `oldest` (`u64` secondi Unix)
  - `17`: `newest` (`u64` secondi Unix)

  Il report firmato nell'attestazione `SBOM` deve essere uguale a `sbom`: la SBOM ancorata è quella firmata da `sbom-gen`.
  Il circuito usa 972.927 gate su un massimo di 1.048.576: una quinta firma non ci sta.
- `scripts/` — script standalone per installazione strumenti, test, verifica negativa e build.

## Versioni fissate

| Componente | Versione / Tag | Note |
|---|---|---|
| Noir (`nargo`) | `1.0.0` | sha256 verificato in `scripts/install-tools.sh` |
| Barretenberg (`bb`) | `6.0.0` | sha512 verificato in `scripts/install-tools.sh` |
| CRS `bn254_g1.dat` | 67.108.864 byte | scaricato da `bb`, sha256 verificato in `scripts/build.sh` |
| `noir-lang/noir-bignum` | `v0.10.0` | richiamata per tag in `attestation/Nargo.toml` |
| `zkpassport/sha512` | `v0.2.0` | richiamata per tag in `attestation/Nargo.toml` (`sha512` calcolato **dentro** il circuito) |
| `willemolding/noir-edwards-bignum` | `v0.1.0-alpha.4` | richiamata per tag; **mai** scendere sotto `alpha.4` (vedi sotto) |

## Licenze e attribuzioni

- `attestation/src/ed25519.nr` è derivato da
  [`willemolding/noir-ed25519`](https://github.com/willemolding/noir-ed25519)
  (commit `f9e0b44e39284d771f374eafc080adaa0d47babc`), rilasciato sotto licenza
  **Apache 2.0** (intestazione e attribuzione preservate in testa al file).
- Motivo della copia locale: la release pubblicata di `noir-ed25519` dipende da
  `noir-edwards-bignum v0.1.0-alpha.2`, priva del vincolo sulla scomposizione dello
  scalare in `ScalarField::from`. Questo repository compila il codice contro
  `noir-edwards-bignum v0.1.0-alpha.4`, richiamata solo per tag in `Nargo.toml`.
- Tutte le altre librerie (`noir-bignum`, `sha512`, `noir-edwards-bignum`) sono
  richiamate esclusivamente per tag e **mai** copiate nel repository.

## Installazione strumenti (isolata dalla `$HOME` reale)

```bash
TOOLS_DIR="$(mktemp -d)"
./src/services/zk-circuit/scripts/install-tools.sh "$TOOLS_DIR"
export HOME="$TOOLS_DIR/home"
export NARGO_HOME="$TOOLS_DIR/home/nargo"
export BB_CRS_PATH="$TOOLS_DIR/crs"
export PATH="$TOOLS_DIR/bin:$PATH"
```

## Comandi principali

### Formattazione e test unitari su `rules`

```bash
(cd src/services/zk-circuit && nargo fmt --check && nargo test)
```

### Casi di prova end-to-end Ed25519 (`3` accettati + `18` rifiutati)

Richiede solo `python3` (libreria standard). Legge
`src/services/testdata/zktls/bundle.json` e `keys/{sast,dast,llm,sbom}.pub` in sola
lettura e lavora interamente in una directory temporanea:

```bash
python3 src/services/zk-circuit/scripts/test-cases.py
```

### Verifica negativa ("cheating prover")

Verifica in una directory temporanea:
1. I 7 siti segnalati dal compilatore in `zkpassport/sha512 v0.2.0` (`src/encoding.nr`):
   controllo non alterato accettato **con digest SHA-512 esatto**, tutti i 75 mutanti rifiutati.
2. La scomposizione dello scalare in `noir-edwards-bignum v0.1.0-alpha.4`:
   versione onesta accettata (`true`), alterata (`get_wnaf_slices(x + 1)`) rifiutata.
3. Con `--with-a2`, controprova su `noir-edwards-bignum v0.1.0-alpha.2` che mostra come
   la stessa alterazione venga **accettata** (`Circuit output: false`).

```bash
./src/services/zk-circuit/scripts/cheating-prover.sh --with-a2
```

### Build, verifica gate e rigenerazione di `HonkVerifier.sol`

Compila il circuito in una directory temporanea, verifica che `circuit_size < 1.048.576`,
controlla l'impronta sha256 di `bn254_g1.dat`, genera `vk`, `vk_hash` e `HonkVerifier.sol`
(senza `--optimized`, versione leggibile):

```bash
OUT_DIR="$(mktemp -d)"
./src/services/zk-circuit/scripts/build.sh "$OUT_DIR"
cp "$OUT_DIR/HonkVerifier.sol" src/contracts/src/verifiers/HonkVerifier.sol
```

> **Non modificare mai `src/contracts/src/verifiers/HonkVerifier.sol` a mano.**
> Per verificare la riproducibilità byte-per-byte, esegui `build.sh` in due directory
> distinte e confronta con `cmp`.

### Rigenerazione di `src/services/testdata/noir/proof.json`

A partire dal testimone del bundle `src/services/testdata/zktls/bundle.json`
(`chain_id = 13370`), esegui `nargo execute` in una directory temporanea, genera
e verifica la prova con:

```bash
bb -c "$BB_CRS_PATH" prove -b "$OUT_DIR/attestation.json" -w "$WITNESS_GZ" \
  -k "$OUT_DIR/vk" -t evm -o "$PROOF_DIR" --verify
```

Esporta quindi in `src/services/testdata/noir/proof.json` i campi esatti
`proof`, `cert`, `sbom`, `commit`, `source`, `sast`, `dast`, `llm`, `sbomSigner`, `oldest`, `newest`
(tutti gli hash/chiavi/proof come stringhe hex con prefisso `0x`, `commit` di 32 byte
con padding di zeri a sinistra; nessuna chiave privata).
