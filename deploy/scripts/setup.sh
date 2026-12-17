#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
DEPLOY_DIR="${ROOT_DIR}/deploy"
CA_DIR="${DEPLOY_DIR}/certs-ca"
CERTS_DIR="${DEPLOY_DIR}/certs"
KEYS_DIR="${DEPLOY_DIR}/keys"
BESU_NODES_DIR="${DEPLOY_DIR}/besu/nodes"
ENV_FILE="${DEPLOY_DIR}/.env"

echo "[eth-adam] Setup ambiente cross-platform (macOS / Linux)..."

for bin in openssl docker python3; do
  if ! command -v "$bin" >/dev/null 2>&1; then
    echo "Errore: '$bin' non trovato nel PATH." >&2
    exit 1
  fi
done

mkdir -p "${CA_DIR}" "${CERTS_DIR}" "${KEYS_DIR}" "${BESU_NODES_DIR}"
chmod 700 "${CA_DIR}" "${CERTS_DIR}" "${KEYS_DIR}"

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
  python3 - "${ENV_FILE}" \
    "$(rand_hex 16)" \
    "$(rand_hex 16)" \
    "$(rand_hex 16)" \
    "$(rand_hex 16)" \
    "$(rand_hex 32)" \
    "$(rand_hex 32)" \
    "$(rand_hex 32)" \
    "$(rand_hex 32)" <<'PY'
import pathlib, sys
(
    env_path,
    id_root,
    id_app,
    cert_root,
    cert_app,
    eth_oracle_key,
    eth_revoker_key,
    session_key,
    ip_salt,
) = sys.argv[1:]
p = pathlib.Path(env_path)
txt = p.read_text()
txt = txt.replace("CHANGE_ME_IDENTITY_ROOT", id_root)
txt = txt.replace("CHANGE_ME_IDENTITY_APP", id_app)
txt = txt.replace("CHANGE_ME_CERT_ROOT", cert_root)
txt = txt.replace("CHANGE_ME_CERT_APP", cert_app)
txt = txt.replace("CHANGE_ME_ORACLE_ETH_KEY", "0x" + eth_oracle_key)
txt = txt.replace("CHANGE_ME_REVOKER_ETH_KEY", "0x" + eth_revoker_key)
txt = txt.replace("CHANGE_ME_SESSION_SIGNING_KEY", session_key)
txt = txt.replace("CHANGE_ME_AUDIT_IP_SALT", ip_salt)
p.write_text(txt)
PY
  chmod 600 "${ENV_FILE}"
else
  echo "[1/4] ${ENV_FILE} già presente, salto."
fi

# 2. Genera CA interna (isolata in certs-ca/, mai montata nei container) e certificati mTLS per-servizio
if [[ ! -f "${CA_DIR}/ca.crt" ]]; then
  echo "[2/4] Generazione CA interna e certificati mTLS per-servizio..."
  openssl req -x509 -newkey rsa:4096 -days 365 -nodes \
    -keyout "${CA_DIR}/ca.key" \
    -out "${CA_DIR}/ca.crt" \
    -subj "/CN=eth-adam-internal-ca" >/dev/null 2>&1
  chmod 600 "${CA_DIR}/ca.key"
  chmod 644 "${CA_DIR}/ca.crt"

  SERVICES=(
    gateway auth verifier sbom-gen sast-analyzer dast-analyzer
    llm-analyzer oracle monitor identity-db certificate-db
  )

  for svc in "${SERVICES[@]}"; do
    SVC_CERT_DIR="${CERTS_DIR}/${svc}"
    mkdir -p "${SVC_CERT_DIR}"
    chmod 700 "${SVC_CERT_DIR}"
    cp "${CA_DIR}/ca.crt" "${SVC_CERT_DIR}/ca.crt"
    chmod 644 "${SVC_CERT_DIR}/ca.crt"

    openssl req -newkey rsa:2048 -nodes \
      -keyout "${SVC_CERT_DIR}/${svc}.key" \
      -out "${SVC_CERT_DIR}/${svc}.csr" \
      -subj "/CN=${svc}" >/dev/null 2>&1

    openssl x509 -req -in "${SVC_CERT_DIR}/${svc}.csr" \
      -CA "${CA_DIR}/ca.crt" -CAkey "${CA_DIR}/ca.key" -CAcreateserial \
      -out "${SVC_CERT_DIR}/${svc}.crt" -days 365 \
      -extfile <(printf "subjectAltName=DNS:%s,DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth,clientAuth\n" "${svc}") \
      >/dev/null 2>&1

    rm -f "${SVC_CERT_DIR}/${svc}.csr"
    chmod 644 "${SVC_CERT_DIR}/${svc}.crt"
    chmod 600 "${SVC_CERT_DIR}/${svc}.key"
  done
  rm -f "${CA_DIR}/ca.srl"
else
  echo "[2/4] Certificati mTLS già presenti, salto."
fi

# 3. Genera chiavi Ed25519 isolate per la firma delle attestazioni (AC-EXT-CERT-02)
# Ogni analizzatore monta solo keys/<analyzer>/ (chiave privata propria);
# oracle e monitor montano solo keys/pub/ (sole chiavi pubbliche).
echo "[3/4] Verifica chiavi Ed25519 isolate per SAST / DAST / LLM..."
mkdir -p "${KEYS_DIR}/pub"
chmod 755 "${KEYS_DIR}/pub"
for analyzer in sast dast llm; do
  ANALYZER_KEY_DIR="${KEYS_DIR}/${analyzer}"
  mkdir -p "${ANALYZER_KEY_DIR}"
  chmod 700 "${ANALYZER_KEY_DIR}"
  if [[ ! -f "${ANALYZER_KEY_DIR}/${analyzer}.key" ]]; then
    openssl genpkey -algorithm ed25519 -out "${ANALYZER_KEY_DIR}/${analyzer}.key"
    openssl pkey -in "${ANALYZER_KEY_DIR}/${analyzer}.key" -pubout -out "${KEYS_DIR}/pub/${analyzer}.pub"
    chmod 600 "${ANALYZER_KEY_DIR}/${analyzer}.key"
    chmod 644 "${KEYS_DIR}/pub/${analyzer}.pub"
  fi
done

# 4. Genera chiavi validatori QBFT Hyperledger Besu (4 nodi) e popola BESU_BOOTNODE_ENODE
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
    docker run --rm --user "$(id -u):$(id -g)" -v "${TMP_QBFT}:/work" "${BESU_IMAGE:-hyperledger/besu:26.12.0}" \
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

if [[ -f "${BESU_NODES_DIR}/node-1/key.pub" && -f "${ENV_FILE}" ]]; then
  if grep -q "CHANGE_ME_BESU_BOOTNODE_ENODE" "${ENV_FILE}"; then
    PUB_HEX="$(tr -d '[:space:]' < "${BESU_NODES_DIR}/node-1/key.pub")"
    PUB_HEX="${PUB_HEX#0x}"
    ENODE_URL="enode://${PUB_HEX}@besu-node-1:30303"
    python3 - "${ENV_FILE}" "${ENODE_URL}" <<'PY'
import pathlib, sys
env_path, enode = sys.argv[1:]
p = pathlib.Path(env_path)
p.write_text(p.read_text().replace("CHANGE_ME_BESU_BOOTNODE_ENODE", enode))
PY
    echo "[4/4] BESU_BOOTNODE_ENODE aggiornato in ${ENV_FILE}."
  fi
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
echo "  3) Deploya CertificateRegistry.sol su Besu (vedi src/contracts/README.md) e aggiorna CERTIFICATE_REGISTRY_ADDRESS in deploy/.env."
