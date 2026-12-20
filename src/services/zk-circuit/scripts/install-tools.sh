#!/usr/bin/env bash
set -euo pipefail

# Installa nargo v1.0.0 e bb 6.0.0 in <dest> (MAI nella $HOME reale).
# Verifica le impronte esatte prima di estrarre i binari.
# Il CRS bn254_g1.dat (67.108.864 byte) viene scaricato da bb su richiesta
# e verificato con sha256 da questo script (se presente) e da build.sh.

usage() {
  echo "Uso: $0 <dest>" >&2
  exit 2
}

if [ $# -ne 1 ] || [ -z "$1" ]; then
  usage
fi

DEST="$1"

NOIR_VERSION="1.0.0"
NOIR_SHA256_X86_64="a62f5b44a6db8ca8f0c20f841aa788ea56776e5aaf2ebd672c02dcf397901264"
NOIR_SHA256_AARCH64="b4ad6521a580c576548f1fc8240d7f2b245ab569a9e8dde33ec0dd6b8cd55056"

BB_VERSION="6.0.0"
BB_SHA512_X64="NeQWJi9/SMdt4+N5u7U4+Vk2ZLzUtyBV1xD9XFwWg/HeiXRv9OcbWzj2keZtaZm3l3kC7hHRoeRcfDurdNctkw=="
BB_SHA512_ARM64="y5EYi6UOmta8Z+mcuoF1T1t6duYJygoqo+SISb8YrcU9IFMFUuGPERTCm6J8pWu6sLro3NWh+HLMY+NRb2t1Cw=="

CRS_FILE="bn254_g1.dat"
CRS_SIZE="67108864"
CRS_SHA256="5d0ff516149e0c6644ab16567b914c9d02bf41f872c1129af8436b41d4d82c62"

OS="$(uname -s)"
if [ "$OS" != "Linux" ]; then
  echo "Errore: sistema operativo non supportato: $OS (atteso Linux)" >&2
  exit 1
fi

ARCH="$(uname -m)"
case "$ARCH" in
  x86_64)
    NOIR_ARCH="x86_64"
    NOIR_SHA256="$NOIR_SHA256_X86_64"
    BB_ARCH="x64"
    BB_SHA512="$BB_SHA512_X64"
    ;;
  aarch64 | arm64)
    NOIR_ARCH="aarch64"
    NOIR_SHA256="$NOIR_SHA256_AARCH64"
    BB_ARCH="arm64"
    BB_SHA512="$BB_SHA512_ARM64"
    ;;
  *)
    echo "Errore: architettura non supportata: $ARCH" >&2
    exit 1
    ;;
esac

mkdir -p "$DEST/bin" "$DEST/home" "$DEST/crs"
DEST="$(cd "$DEST" && pwd)"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

NOIR_TAR="noir-${NOIR_ARCH}-unknown-linux-gnu.tar.gz"
NOIR_URL="https://github.com/noir-lang/noir/releases/download/v${NOIR_VERSION}/${NOIR_TAR}"
NOIR_ARCHIVE="$TMP/$NOIR_TAR"

echo "[install-tools] Scarico ${NOIR_TAR}..."
curl -fsSL "$NOIR_URL" -o "$NOIR_ARCHIVE"
ACTUAL_NOIR_SHA256="$(sha256sum "$NOIR_ARCHIVE" | awk '{print $1}')"
if [ "$ACTUAL_NOIR_SHA256" != "$NOIR_SHA256" ]; then
  echo "Errore: sha256 di ${NOIR_TAR} non corrisponde" >&2
  echo "  atteso:   $NOIR_SHA256" >&2
  echo "  ottenuto: $ACTUAL_NOIR_SHA256" >&2
  exit 1
fi
mkdir -p "$TMP/noir"
tar -xzf "$NOIR_ARCHIVE" -C "$TMP/noir"
install -m 0755 "$TMP/noir/nargo" "$DEST/bin/nargo"
if [ -f "$TMP/noir/noir-execute" ]; then
  install -m 0755 "$TMP/noir/noir-execute" "$DEST/bin/noir-execute"
fi

BB_PKG="bb-linux-${BB_ARCH}"
BB_TAR="${BB_PKG}-${BB_VERSION}.tgz"
BB_URL="https://registry.npmjs.org/@aztec-foundation/${BB_PKG}/-/${BB_TAR}"
BB_ARCHIVE="$TMP/$BB_TAR"

echo "[install-tools] Scarico @aztec-foundation/${BB_PKG}@${BB_VERSION}..."
curl -fsSL "$BB_URL" -o "$BB_ARCHIVE"
ACTUAL_BB_SHA512="$(openssl dgst -sha512 -binary "$BB_ARCHIVE" | openssl base64 -A)"
if [ "$ACTUAL_BB_SHA512" != "$BB_SHA512" ]; then
  echo "Errore: sha512 di ${BB_TAR} non corrisponde" >&2
  echo "  atteso:   $BB_SHA512" >&2
  echo "  ottenuto: $ACTUAL_BB_SHA512" >&2
  exit 1
fi
mkdir -p "$TMP/bb"
tar -xzf "$BB_ARCHIVE" -C "$TMP/bb"
install -m 0755 "$TMP/bb/package/bin/bb" "$DEST/bin/bb"

# Se bn254_g1.dat e' gia' presente nella directory CRS, verificane dimensione e sha256.
CRS_PATH="$DEST/crs/$CRS_FILE"
if [ ! -f "$CRS_PATH" ] && [ -f "$DEST/home/.bb-crs/$CRS_FILE" ]; then
  CRS_PATH="$DEST/home/.bb-crs/$CRS_FILE"
fi
if [ -f "$CRS_PATH" ]; then
  ACTUAL_CRS_SIZE="$(wc -c < "$CRS_PATH" | tr -d ' ')"
  ACTUAL_CRS_SHA256="$(sha256sum "$CRS_PATH" | awk '{print $1}')"
  if [ "$ACTUAL_CRS_SIZE" != "$CRS_SIZE" ] || [ "$ACTUAL_CRS_SHA256" != "$CRS_SHA256" ]; then
    echo "Errore: ${CRS_PATH} non valido (size=$ACTUAL_CRS_SIZE, sha256=$ACTUAL_CRS_SHA256)" >&2
    exit 1
  fi
  echo "[install-tools] Verificato ${CRS_PATH} (sha256 ok)."
else
  echo "[install-tools] Nota: ${CRS_FILE} sara' scaricato da bb alla prima esecuzione di build.sh (e verificato contro sha256 ${CRS_SHA256})."
fi

echo "[install-tools] Installato:"
"$DEST/bin/nargo" --version
echo "bb $("$DEST/bin/bb" --version)"
