#!/usr/bin/env bash
set -euo pipefail

# Compila il circuito attestation, controlla il limite dei gate (< 1.048.576),
# verifica il CRS bn254_g1.dat (67.108.864 byte + sha256) e genera:
#   <out_dir>/attestation.json
#   <out_dir>/vk
#   <out_dir>/vk_hash
#   <out_dir>/HonkVerifier.sol  (senza --optimized)

if [ $# -ne 1 ] || [ -z "$1" ]; then
  echo "Uso: $0 <cartella_output>" >&2
  exit 2
fi

MAX_GATES=1048576
CRS_FILE="bn254_g1.dat"
CRS_SIZE="67108864"
CRS_SHA256="5d0ff516149e0c6644ab16567b914c9d02bf41f872c1129af8436b41d4d82c62"

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
CIRCUIT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
OUT_DIR="$1"
mkdir -p "$OUT_DIR"
OUT_DIR="$(cd "$OUT_DIR" && pwd)"

CRS_DIR="${BB_CRS_PATH:-$HOME/.bb-crs}"
mkdir -p "$CRS_DIR"

if ! command -v nargo >/dev/null 2>&1; then
  echo "Errore: nargo non trovato nel PATH" >&2
  exit 1
fi
if ! command -v bb >/dev/null 2>&1; then
  echo "Errore: bb non trovato nel PATH" >&2
  exit 1
fi
if ! command -v jq >/dev/null 2>&1; then
  echo "Errore: jq non trovato nel PATH" >&2
  exit 1
fi

BUILD_TMP="$(mktemp -d)"
trap 'rm -rf "$BUILD_TMP"' EXIT

cp -a "$CIRCUIT_DIR/Nargo.toml" "$BUILD_TMP/"
cp -a "$CIRCUIT_DIR/rules" "$BUILD_TMP/"
cp -a "$CIRCUIT_DIR/attestation" "$BUILD_TMP/"
rm -rf "$BUILD_TMP/rules/target" "$BUILD_TMP/attestation/target"

echo "[build] Compilo workspace Noir in directory temporanea..."
(
  cd "$BUILD_TMP"
  nargo compile --workspace
)

BYTECODE="$BUILD_TMP/target/attestation.json"
if [ ! -f "$BYTECODE" ]; then
  echo "Errore: artifact non trovato: $BYTECODE" >&2
  exit 1
fi

echo "[build] Misuro gate con bb gates..."
GATES_JSON="$(bb -c "$CRS_DIR" gates -b "$BYTECODE" -t evm)"
CIRCUIT_SIZE="$(printf '%s\n' "$GATES_JSON" | jq -r '.functions[0].circuit_size')"
echo "[build] circuit_size = $CIRCUIT_SIZE (limite: < $MAX_GATES)"

if [ -z "$CIRCUIT_SIZE" ] || [ "$CIRCUIT_SIZE" = "null" ]; then
  echo "Errore: impossibile leggere circuit_size da bb gates:" >&2
  echo "$GATES_JSON" >&2
  exit 1
fi
if [ "$CIRCUIT_SIZE" -ge "$MAX_GATES" ]; then
  echo "Errore: circuito troppo grande ($CIRCUIT_SIZE >= $MAX_GATES gate)" >&2
  exit 1
fi

echo "[build] Genero vk e vk_hash..."
bb -c "$CRS_DIR" write_vk -b "$BYTECODE" -t evm -o "$OUT_DIR"

if [ ! -f "$OUT_DIR/vk" ]; then
  echo "Errore: vk non generato in $OUT_DIR" >&2
  exit 1
fi
if [ ! -f "$OUT_DIR/vk_hash" ]; then
  sha256sum "$OUT_DIR/vk" | awk '{print "0x" $1}' > "$OUT_DIR/vk_hash"
fi

# Verifica impronta del CRS bn254_g1.dat scaricato da bb write_vk (bb gates non lo scarica).
CRS_PATH="$CRS_DIR/$CRS_FILE"
if [ ! -f "$CRS_PATH" ]; then
  echo "Errore: CRS non trovato dopo bb write_vk: $CRS_PATH" >&2
  exit 1
fi
ACTUAL_CRS_SIZE="$(wc -c < "$CRS_PATH" | tr -d ' ')"
ACTUAL_CRS_SHA256="$(sha256sum "$CRS_PATH" | awk '{print $1}')"
if [ "$ACTUAL_CRS_SIZE" != "$CRS_SIZE" ] || [ "$ACTUAL_CRS_SHA256" != "$CRS_SHA256" ]; then
  echo "Errore: CRS non valido ($CRS_PATH): size=$ACTUAL_CRS_SIZE (atteso $CRS_SIZE), sha256=$ACTUAL_CRS_SHA256 (atteso $CRS_SHA256)" >&2
  exit 1
fi
echo "[build] CRS verificato: $CRS_PATH ($ACTUAL_CRS_SIZE byte, sha256 ok)"

echo "[build] Genero HonkVerifier.sol (senza --optimized)..."
bb -c "$CRS_DIR" write_solidity_verifier -k "$OUT_DIR/vk" -t evm -o "$OUT_DIR/HonkVerifier.sol"

cp -f "$BYTECODE" "$OUT_DIR/attestation.json"

echo "[build] Completato:"
echo "  attestation.json: $OUT_DIR/attestation.json"
echo "  vk:               $OUT_DIR/vk"
echo "  vk_hash:          $(cat "$OUT_DIR/vk_hash" | xxd -p -c 64 2>/dev/null || cat "$OUT_DIR/vk_hash")"
echo "  HonkVerifier.sol: $OUT_DIR/HonkVerifier.sol"
