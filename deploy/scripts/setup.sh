#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
DEPLOY_DIR="${ROOT_DIR}/deploy"
CERTS_DIR="${DEPLOY_DIR}/certs"
KEYS_DIR="${DEPLOY_DIR}/keys"
BESU_NODES_DIR="${DEPLOY_DIR}/besu/nodes"
ENV_FILE="${DEPLOY_DIR}/.env"

echo "[eth-adam] Setup ambiente cross-platform (macOS / Linux)..."

for bin in openssl docker; do
  if ! command -v "$bin" >/dev/null 2>&1; then
    echo "Errore: '$bin' non trovato nel PATH." >&2
    exit 1
  fi
done

mkdir -p "${CERTS_DIR}" "${KEYS_DIR}" "${BESU_NODES_DIR}"
chmod 700 "${CERTS_DIR}" "${KEYS_DIR}"

# 0. Attiva gli hook Git nativi in .githooks/ (zero tool extra oltre a Docker)
if command -v git >/dev/null 2>&1 && [[ -d "${ROOT_DIR}/.git" ]]; then
  echo "[0/4] Attivazione Git hooks nativi (.githooks/)..."
  git -C "${ROOT_DIR}" config core.hooksPath .githooks
fi

# 1. Genera deploy/.env se assente con segreti casuali locali
if [[ ! -f "${ENV_FILE}" ]]; then
  echo "[1/4] Creazione ${ENV_FILE} da .env.example..."
  cp "${DEPLOY_DIR}/.env.example" "${ENV_FILE}"
  rand_hex() { openssl rand -hex "$1"; }
  # Sostituzione portabile macOS/Linux via Python
  python3 - "${ENV_FILE}" "$(rand_hex 16)" "$(rand_hex 16)" "$(rand_hex 16)" "$(rand_hex 16)" "$(rand_hex 32)" <<'PY'
import sys, pathlib
env_path, id_root, id_app, cert_root, cert_app, eth_key = sys.argv[1:]
p = pathlib.Path(env_path)
txt = p.read_text()
txt = txt.replace("CHANGE_ME_IDENTITY_ROOT", id_root)
txt = txt.replace("CHANGE_ME_IDENTITY_APP", id_app)
txt = txt.replace("CHANGE_ME_CERT_ROOT", cert_root)
txt = txt.replace("CHANGE_ME_CERT_APP", cert_app)
txt = txt.replace("CHANGE_ME_ORACLE_ETH_KEY", "0x" + eth_key)
p.write_text(txt)
PY
  chmod 600 "${ENV_FILE}"
else
  echo "[1/4] ${ENV_FILE} già presente, salto."
fi

# 2. Genera CA interna + certificati mTLS per i servizi e TLS per MongoDB
if [[ ! -f "${CERTS_DIR}/ca.crt" ]]; then
  echo "[2/4] Generazione CA interna e certificati mTLS..."
  openssl req -x509 -newkey rsa:4096 -days 365 -nodes \
    -keyout "${CERTS_DIR}/ca.key" \
    -out "${CERTS_DIR}/ca.crt" \
    -subj "/CN=eth-adam-internal-ca" >/dev/null 2>&1

  SERVICES=(
    gateway auth verifier sbom-gen sast-analyzer dast-analyzer
    llm-analyzer oracle monitor identity-db certificate-db
  )

  for svc in "${SERVICES[@]}"; do
    openssl req -newkey rsa:2048 -nodes \
      -keyout "${CERTS_DIR}/${svc}.key" \
      -out "${CERTS_DIR}/${svc}.csr" \
      -subj "/CN=${svc}" >/dev/null 2>&1

    openssl x509 -req -in "${CERTS_DIR}/${svc}.csr" \
      -CA "${CERTS_DIR}/ca.crt" -CAkey "${CERTS_DIR}/ca.key" -CAcreateserial \
      -out "${CERTS_DIR}/${svc}.crt" -days 365 \
      -extfile <(printf "subjectAltName=DNS:%s,DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth,clientAuth\n" "${svc}") \
      >/dev/null 2>&1

    rm -f "${CERTS_DIR}/${svc}.csr"
    chmod 644 "${CERTS_DIR}/${svc}.crt"
    chmod 600 "${CERTS_DIR}/${svc}.key"
  done

  # MongoDB richiede certificateKeyFile con cert + key concatenati
  cat "${CERTS_DIR}/identity-db.crt" "${CERTS_DIR}/identity-db.key" > "${CERTS_DIR}/identity-db.pem"
  cat "${CERTS_DIR}/certificate-db.crt" "${CERTS_DIR}/certificate-db.key" > "${CERTS_DIR}/certificate-db.pem"
  chmod 600 "${CERTS_DIR}/identity-db.pem" "${CERTS_DIR}/certificate-db.pem"
else
  echo "[2/4] Certificati mTLS già presenti, salto."
fi

# 3. Genera chiavi Ed25519 dedicate per la firma delle attestazioni (AC-EXT-CERT-02)
echo "[3/4] Verifica chiavi Ed25519 per SAST / DAST / LLM..."
for analyzer in sast dast llm; do
  if [[ ! -f "${KEYS_DIR}/${analyzer}.key" ]]; then
    openssl genpkey -algorithm ed25519 -out "${KEYS_DIR}/${analyzer}.key"
    openssl pkey -in "${KEYS_DIR}/${analyzer}.key" -pubout -out "${KEYS_DIR}/${analyzer}.pub"
    chmod 600 "${KEYS_DIR}/${analyzer}.key"
    chmod 644 "${KEYS_DIR}/${analyzer}.pub"
  fi
done

# 4. Genera chiavi validatori QBFT Hyperledger Besu (4 nodi)
if [[ ! -f "${BESU_NODES_DIR}/node-1/key" ]]; then
  echo "[4/4] Generazione chiavi validatori Besu QBFT (4 nodi)..."
  if docker info >/dev/null 2>&1; then
    TMP_QBFT="$(mktemp -d)"
    cat > "${TMP_QBFT}/qbftConfig.json" <<JSON
{
  "genesis": $(cat "${DEPLOY_DIR}/besu/genesis.json"),
  "blockchain": {
    "nodes": {
      "generate": true,
      "count": 4
    }
  }
}
JSON
    docker run --rm -v "${TMP_QBFT}:/work" "${BESU_IMAGE:-hyperledger/besu:26}" \
      operator generate-blockchain-config \
      --config-file=/work/qbftConfig.json \
      --to=/work/networkFiles \
      --private-key-file-name=key >/dev/null

    cp "${TMP_QBFT}/networkFiles/genesis.json" "${DEPLOY_DIR}/besu/genesis.json"
    idx=1
    for dir in "${TMP_QBFT}"/networkFiles/keys/*; do
      mkdir -p "${BESU_NODES_DIR}/node-${idx}"
      cp "${dir}/key" "${dir}/key.pub" "${BESU_NODES_DIR}/node-${idx}/"
      chmod 600 "${BESU_NODES_DIR}/node-${idx}/key"
      idx=$((idx + 1))
    done
    rm -rf "${TMP_QBFT}"
  else
    echo "Avviso: Docker daemon non attivo. Avvia Docker e riesegui setup.sh per generare i 4 validatori Besu."
  fi
else
  echo "[4/4] Chiavi validatori Besu già presenti, salto."
fi

echo ""
echo "[eth-adam] Setup completato."
echo "Prossimi passi:"
if [[ "$(uname -s)" == "Darwin" ]]; then
  echo "  1) Avvia Shieldstral su Metal: ./deploy/scripts/run-shieldstral-macos.sh"
  echo "  2) Avvia lo stack: docker compose --env-file deploy/.env -f deploy/docker-compose.yml -f deploy/docker-compose.macos.yml up --build"
else
  echo "  - Con GPU NVIDIA CUDA: docker compose --env-file deploy/.env -f deploy/docker-compose.yml -f deploy/docker-compose.cuda.yml up --build"
  echo "  - Senza GPU:           docker compose --env-file deploy/.env -f deploy/docker-compose.yml up --build"
fi
