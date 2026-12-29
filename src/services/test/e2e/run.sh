#!/usr/bin/env bash
set -euo pipefail

# Dimostrazione end-to-end isolata (Track 1, Task 9):
#   - 4 validatori Hyperledger Besu QBFT effimeri
#   - zk-notary, zk-prover (modalità noir) e contract-deployer reali
#   - finto oracle confinato (`e2e-oracle`, alpine:3.21.10, non-root, read-only)
#   - nessuna chiave o file letto da deploy/certs, deploy/keys, deploy/besu/nodes o deploy/.env
#   - pulizia garantita su EXIT, INT e TERM

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/../../../.." && pwd)"
DEPLOY_DIR="${ROOT_DIR}/deploy"
COMPOSE_FILE="${DEPLOY_DIR}/docker-compose.yml"
E2E_COMPOSE_FILE="${SCRIPT_DIR}/compose.e2e.yml"
ENV_EXAMPLE="${DEPLOY_DIR}/.env.example"
GENESIS_TEMPLATE="${DEPLOY_DIR}/besu/genesis.json"
VK_HASH_FILE="${ROOT_DIR}/src/services/zk-circuit/vk_hash"
REPORT_DIR="${SCRIPT_DIR}/reports"
REPORT_FILE="${REPORT_DIR}/e2e-report.md"

FOUNDRY_IMAGE="ghcr.io/foundry-rs/foundry:v1.11.0@sha256:73cea6c040a2389ba81024b192450226be495638e390d3aa1a943c69b4d94610"
GO_IMAGE="golang:1.27"
ALPINE_IMAGE="alpine:3.21.10"
BESU_RPC="http://besu-node-1:8545"
TX_GAS_LIMIT="3000000"

for bin in docker openssl python3 git; do
  if ! command -v "${bin}" >/dev/null 2>&1; then
    echo "Errore: '${bin}' non trovato nel PATH." >&2
    exit 1
  fi
done

if ! docker info >/dev/null 2>&1; then
  echo "Errore: Docker daemon non attivo." >&2
  exit 1
fi

for req in "${COMPOSE_FILE}" "${E2E_COMPOSE_FILE}" "${ENV_EXAMPLE}" "${GENESIS_TEMPLATE}" "${VK_HASH_FILE}"; do
  if [ ! -f "${req}" ]; then
    echo "Errore: file richiesto mancante: ${req}" >&2
    exit 1
  fi
done

BESU_IMAGE="$(grep -E '^BESU_IMAGE=' "${ENV_EXAMPLE}" | head -n 1 | cut -d '=' -f 2- | tr -d '[:space:]')"
BESU_IMAGE="${BESU_IMAGE:-hyperledger/besu:26.12.0}"
BESU_CHAIN_ID="$(grep -E '^BESU_CHAIN_ID=' "${ENV_EXAMPLE}" | head -n 1 | cut -d '=' -f 2- | tr -d '[:space:]')"
BESU_CHAIN_ID="${BESU_CHAIN_ID:-13370}"
EXPECTED_VK_HASH="$(tr -d '[:space:]' < "${VK_HASH_FILE}" | tr '[:upper:]' '[:lower:]')"

TMP_DIR="$(mktemp -d)"
chmod 700 "${TMP_DIR}"
PROJECT_NAME="eth-adam-e2e-$(openssl rand -hex 4)"
export E2E_WORK_DIR="${TMP_DIR}"

HOST_UID="$(id -u)"
HOST_GID="$(id -g)"
if [ "${HOST_UID}" -eq 0 ]; then
  E2E_UID="65532"
  E2E_GID="65532"
else
  E2E_UID="${HOST_UID}"
  E2E_GID="${HOST_GID}"
fi
export E2E_UID E2E_GID

CLEANED=0
COMPOSE_READY=0
INTERRUPTED_SIG=""

compose_cmd() {
  docker compose \
    -p "${PROJECT_NAME}" \
    --env-file "${TMP_DIR}/.env" \
    -f "${COMPOSE_FILE}" \
    -f "${E2E_COMPOSE_FILE}" \
    "$@"
}

cleanup() {
  local rc="$?"
  if [ "${CLEANED}" -eq 1 ]; then
    return 0
  fi
  CLEANED=1

  if [ "${INTERRUPTED_SIG}" = "INT" ]; then
    rc=130
  elif [ "${INTERRUPTED_SIG}" = "TERM" ]; then
    rc=143
  fi

  if [ "${rc}" -ne 0 ] && [ -z "${INTERRUPTED_SIG}" ] && [ "${COMPOSE_READY}" -eq 1 ]; then
    echo "" >&2
    echo "[e2e] Errore (exit=${rc}). Ultimi log dei servizi coinvolti:" >&2
    compose_cmd logs --no-color --tail=80 \
      besu-node-1 besu-node-2 besu-node-3 besu-node-4 \
      contract-deployer zk-notary zk-prover >&2 || true
  fi

  if [ "${COMPOSE_READY}" -eq 1 ]; then
    echo "[e2e] Pulizia risorse Docker del progetto ${PROJECT_NAME}..." >&2
    compose_cmd down -v --remove-orphans --rmi local >/dev/null 2>&1 || true
  fi

  if [ -n "${TMP_DIR:-}" ] && [ -d "${TMP_DIR}" ]; then
    chmod -R u+w "${TMP_DIR}" >/dev/null 2>&1 || true
    rm -rf "${TMP_DIR}"
  fi

  trap - EXIT INT TERM
  exit "${rc}"
}

trap cleanup EXIT
trap 'INTERRUPTED_SIG=INT; exit 130' INT
trap 'INTERRUPTED_SIG=TERM; exit 143' TERM

echo "[e2e] Progetto: ${PROJECT_NAME}"
echo "[e2e] Directory temporanea: ${TMP_DIR}"

run_cast() {
  docker run --rm --entrypoint sh \
    --network "${PROJECT_NAME}_chain-net" \
    -v "${PROJECT_NAME}_contract-meta:/work/contracts:ro" \
    -v "${TMP_DIR}/out:/work/out:ro" \
    "$@"
}

send_tx_allow_revert() {
  local out rc=0
  out="$(run_cast "$@" 2>"${TMP_DIR}/cast.err")" || rc=$?
  if python3 -c 'import json, sys; d = json.load(sys.stdin); assert "status" in d' <<< "${out}" >/dev/null 2>&1; then
    printf '%s' "${out}"
    return 0
  fi
  echo "Errore cast send (exit=${rc}): stdout=${out} stderr=$(cat "${TMP_DIR}/cast.err")" >&2
  return 1
}

assert_call_reverts_with() {
  local expected_sel="$1"
  local label="$2"
  shift 2
  local out="" rc=0
  out="$(run_cast "$@" 2>&1)" || rc=$?
  if [ "${rc}" -eq 0 ]; then
    echo "Errore: ${label} non ha fatto revert (output: ${out})." >&2
    return 1
  fi
  if ! grep -qi "${expected_sel}" <<< "${out}"; then
    echo "Errore: ${label} ha fatto revert senza selettore atteso ${expected_sel} (output: ${out})." >&2
    return 1
  fi
}

wait_for_peers() {
  local expected_hex="$1"
  local max_attempts="$2"
  local context="$3"
  local attempt=0
  local peer_count=""
  while :; do
    peer_count="$(run_cast "${FOUNDRY_IMAGE}" -c "cast rpc net_peerCount --rpc-url ${BESU_RPC}" 2>/dev/null | tr -d '"[:space:]' || true)"
    if [ "${peer_count}" = "${expected_hex}" ]; then
      printf '%s\n' "${peer_count}"
      return 0
    fi
    attempt=$((attempt + 1))
    if [ "${attempt}" -ge "${max_attempts}" ]; then
      echo "Timeout ${context} (atteso peer=${expected_hex}, ultimo: '${peer_count}')." >&2
      return 1
    fi
    sleep 2
  done
}

wait_for_block_advance() {
  local context="$1"
  local max_attempts="$2"
  local blk_before=""
  local blk_after=""
  local attempt=0
  blk_before="$(run_cast "${FOUNDRY_IMAGE}" -c "cast block-number --rpc-url ${BESU_RPC}" | tr -d '[:space:]')"
  while :; do
    blk_after="$(run_cast "${FOUNDRY_IMAGE}" -c "cast block-number --rpc-url ${BESU_RPC}" 2>/dev/null | tr -d '[:space:]' || true)"
    if [ -n "${blk_after}" ] && [ "${blk_after}" -gt "${blk_before}" ] 2>/dev/null; then
      printf '%s %s\n' "${blk_before}" "${blk_after}"
      return 0
    fi
    attempt=$((attempt + 1))
    if [ "${attempt}" -ge "${max_attempts}" ]; then
      echo "Timeout ${context} (${blk_before} -> '${blk_after}')." >&2
      return 1
    fi
    sleep 2
  done
}

json_field() {
  local file="$1"
  local key="$2"
  python3 - "${file}" "${key}" <<'PY'
import json, pathlib, sys
data = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
print(data[sys.argv[2]])
PY
}

tx_field() {
  local raw_json="$1"
  local key="$2"
  python3 -c 'import json, sys; print(json.load(sys.stdin)[sys.argv[1]])' "${key}" <<< "${raw_json}"
}

lower_hex() {
  printf '%s' "$1" | tr '[:upper:]' '[:lower:]'
}

# ============================================================================
# Preparazione ambiente effimero
# ============================================================================
echo "[prep] Generazione genesi e 4 chiavi validatori QBFT (${BESU_IMAGE})..."
python3 - "${GENESIS_TEMPLATE}" "${TMP_DIR}/qbftConfig.json" <<'PY'
import json, pathlib, sys
genesis = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
cfg = {"genesis": genesis, "blockchain": {"nodes": {"generate": True, "count": 4}}}
pathlib.Path(sys.argv[2]).write_text(json.dumps(cfg, indent=2), encoding="utf-8")
PY

docker run --rm --user "${HOST_UID}:${HOST_GID}" -v "${TMP_DIR}:/work" "${BESU_IMAGE}" \
  operator generate-blockchain-config \
  --config-file=/work/qbftConfig.json \
  --to=/work/networkFiles \
  --private-key-file-name=key >/dev/null

mkdir -p "${TMP_DIR}/besu/nodes"
cp "${TMP_DIR}/networkFiles/genesis.json" "${TMP_DIR}/besu/genesis.json"
chmod 644 "${TMP_DIR}/besu/genesis.json"
idx=1
for dir in "${TMP_DIR}"/networkFiles/keys/*; do
  mkdir -p "${TMP_DIR}/besu/nodes/node-${idx}"
  chmod 755 "${TMP_DIR}/besu/nodes/node-${idx}"
  cp "${dir}/key" "${dir}/key.pub" "${TMP_DIR}/besu/nodes/node-${idx}/"
  chmod 600 "${TMP_DIR}/besu/nodes/node-${idx}/key"
  chmod 644 "${TMP_DIR}/besu/nodes/node-${idx}/key.pub"
  idx=$((idx + 1))
done
if [ "${idx}" -ne 5 ]; then
  echo "Errore: attese 4 chiavi validatori Besu, generate $((idx - 1))." >&2
  exit 1
fi

PUB_HEX="$(tr -d '[:space:]' < "${TMP_DIR}/besu/nodes/node-1/key.pub")"
PUB_HEX="${PUB_HEX#0x}"
BOOTNODE_ENODE="enode://${PUB_HEX}@besu-node-1:30303"

echo "[prep] Generazione CA effimera e certificati mTLS (oracle, zk-prover, zk-notary)..."
CA_DIR="${TMP_DIR}/certs-ca"
mkdir -p "${CA_DIR}" "${TMP_DIR}/certs"
chmod 700 "${CA_DIR}"
openssl req -x509 -newkey rsa:4096 -days 365 -nodes \
  -keyout "${CA_DIR}/ca.key" \
  -out "${CA_DIR}/ca.crt" \
  -subj "/CN=eth-adam-internal-ca" >/dev/null 2>&1
chmod 600 "${CA_DIR}/ca.key"
chmod 644 "${CA_DIR}/ca.crt"

for svc in oracle zk-prover zk-notary; do
  SVC_CERT_DIR="${TMP_DIR}/certs/${svc}"
  mkdir -p "${SVC_CERT_DIR}"
  cp "${CA_DIR}/ca.crt" "${SVC_CERT_DIR}/ca.crt"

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
  chmod 755 "${SVC_CERT_DIR}"
  chmod 644 "${SVC_CERT_DIR}/ca.crt" "${SVC_CERT_DIR}/${svc}.crt" "${SVC_CERT_DIR}/${svc}.key"
done
rm -f "${CA_DIR}/ca.srl"

echo "[prep] Generazione 4 chiavi Ed25519 effimere (sast, dast, llm, sbom)..."
mkdir -p "${TMP_DIR}/keys/priv" "${TMP_DIR}/keys/pub" "${TMP_DIR}/out" "${TMP_DIR}/verify"
chmod 755 "${TMP_DIR}/keys/priv" "${TMP_DIR}/keys/pub" "${TMP_DIR}/out" "${TMP_DIR}/verify"
if [ "${HOST_UID}" -eq 0 ]; then
  chown "${E2E_UID}:${E2E_GID}" "${TMP_DIR}/out"
fi
for analyzer in sast dast llm sbom; do
  openssl genpkey -algorithm ed25519 -out "${TMP_DIR}/keys/priv/${analyzer}.key"
  openssl pkey -in "${TMP_DIR}/keys/priv/${analyzer}.key" -pubout -out "${TMP_DIR}/keys/pub/${analyzer}.pub"
  chmod 644 "${TMP_DIR}/keys/priv/${analyzer}.key" "${TMP_DIR}/keys/pub/${analyzer}.pub"
done

ZK_KEYS_LINES="$(python3 - "${TMP_DIR}/keys/pub" <<'PY'
import pathlib, subprocess, sys
SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")
pub_dir = pathlib.Path(sys.argv[1])
for name in ("sast", "dast", "llm", "sbom"):
    pub_file = pub_dir / f"{name}.pub"
    der = subprocess.check_output(
        ["openssl", "pkey", "-pubin", "-in", str(pub_file), "-outform", "DER"]
    )
    if len(der) != 44 or not der.startswith(SPKI_PREFIX):
        raise SystemExit(f"Chiave pubblica Ed25519 SPKI non valida: {pub_file}")
    print(f"ZK_{name.upper()}_PUBLIC_KEY=0x{der[-32:].hex()}")
PY
)"
ZK_SAST_PUBLIC_KEY="$(printf '%s\n' "${ZK_KEYS_LINES}" | awk -F= '$1=="ZK_SAST_PUBLIC_KEY"{print $2}')"
ZK_DAST_PUBLIC_KEY="$(printf '%s\n' "${ZK_KEYS_LINES}" | awk -F= '$1=="ZK_DAST_PUBLIC_KEY"{print $2}')"
ZK_LLM_PUBLIC_KEY="$(printf '%s\n' "${ZK_KEYS_LINES}" | awk -F= '$1=="ZK_LLM_PUBLIC_KEY"{print $2}')"
ZK_SBOM_PUBLIC_KEY="$(printf '%s\n' "${ZK_KEYS_LINES}" | awk -F= '$1=="ZK_SBOM_PUBLIC_KEY"{print $2}')"

echo "[prep] Generazione 4 account Ethereum effimeri e calcolo indirizzo registro (nonce=1)..."
ADMIN_PK="0x$(openssl rand -hex 32)"
ORACLE_PK="0x$(openssl rand -hex 32)"
REVOKER_PK="0x$(openssl rand -hex 32)"
NOTARY_PK="0x$(openssl rand -hex 32)"

# shellcheck disable=SC2016
ADMIN_INFO="$(docker run --rm --entrypoint sh -e PK="${ADMIN_PK}" "${FOUNDRY_IMAGE}" -c \
  'addr=$(cast wallet address --private-key "$PK"); reg=$(cast compute-address "$addr" --nonce 1 | sed -n "s/.*\(0x[0-9a-fA-F]\{40\}\).*/\1/p" | tail -n 1); printf "%s %s\n" "$addr" "$reg"')"
ADMIN_ADDR="${ADMIN_INFO%% *}"
EXPECTED_REGISTRY_ADDR="${ADMIN_INFO##* }"
# shellcheck disable=SC2016
ORACLE_ADDR="$(docker run --rm --entrypoint sh -e PK="${ORACLE_PK}" "${FOUNDRY_IMAGE}" -c 'cast wallet address --private-key "$PK"' | tr -d '[:space:]')"
# shellcheck disable=SC2016
REVOKER_ADDR="$(docker run --rm --entrypoint sh -e PK="${REVOKER_PK}" "${FOUNDRY_IMAGE}" -c 'cast wallet address --private-key "$PK"' | tr -d '[:space:]')"
# shellcheck disable=SC2016
NOTARY_ADDR="$(docker run --rm --entrypoint sh -e PK="${NOTARY_PK}" "${FOUNDRY_IMAGE}" -c 'cast wallet address --private-key "$PK"' | tr -d '[:space:]')"

for var_addr in "${ADMIN_ADDR}" "${ORACLE_ADDR}" "${REVOKER_ADDR}" "${NOTARY_ADDR}" "${EXPECTED_REGISTRY_ADDR}"; do
  if ! grep -Eq '^0x[0-9a-fA-F]{40}$' <<< "${var_addr}"; then
    echo "Errore: indirizzo derivato non valido: '${var_addr}'." >&2
    exit 1
  fi
done

UNIQUE_ADDR_COUNT="$(printf '%s\n' "${ADMIN_ADDR}" "${ORACLE_ADDR}" "${REVOKER_ADDR}" "${NOTARY_ADDR}" | tr '[:upper:]' '[:lower:]' | sort -u | wc -l | tr -d '[:space:]')"
if [ "${UNIQUE_ADDR_COUNT}" -ne 4 ]; then
  echo "Errore: i 4 account Ethereum effimeri non sono distinti." >&2
  exit 1
fi

(umask 077 && cp "${ENV_EXAMPLE}" "${TMP_DIR}/.env")
python3 - "${TMP_DIR}/.env" \
  "${ADMIN_PK}" "${ADMIN_ADDR}" \
  "${ORACLE_PK}" "${ORACLE_ADDR}" \
  "${REVOKER_PK}" "${REVOKER_ADDR}" \
  "${NOTARY_PK}" "${NOTARY_ADDR}" \
  "${BOOTNODE_ENODE}" "${EXPECTED_REGISTRY_ADDR}" \
  "${ZK_SAST_PUBLIC_KEY}" "${ZK_DAST_PUBLIC_KEY}" "${ZK_LLM_PUBLIC_KEY}" "${ZK_SBOM_PUBLIC_KEY}" <<'PY'
import pathlib, re, sys

(
    env_path,
    admin_pk, admin_addr,
    oracle_pk, oracle_addr,
    revoker_pk, revoker_addr,
    notary_pk, notary_addr,
    bootnode_enode, registry_addr,
    sast_key, dast_key, llm_key, sbom_key,
) = sys.argv[1:]

p = pathlib.Path(env_path)
txt = p.read_text(encoding="utf-8")

updates = {
    "ZKTLS_MODE": "noir",
    "BESU_BOOTNODE_ENODE": bootnode_enode,
    "CERTIFICATE_REGISTRY_ADDRESS": registry_addr,
    "ADMIN_SIGNER_PRIVATE_KEY": admin_pk,
    "ADMIN_ADDRESS": admin_addr,
    "ORACLE_SIGNER_PRIVATE_KEY": oracle_pk,
    "ORACLE_ADDRESS": oracle_addr,
    "REVOKER_SIGNER_PRIVATE_KEY": revoker_pk,
    "REVOKER_ADDRESS": revoker_addr,
    "ZK_NOTARY_PRIVATE_KEY": notary_pk,
    "ZK_NOTARY_ADDRESS": notary_addr,
    "ZK_SAST_PUBLIC_KEY": sast_key,
    "ZK_DAST_PUBLIC_KEY": dast_key,
    "ZK_LLM_PUBLIC_KEY": llm_key,
    "ZK_SBOM_PUBLIC_KEY": sbom_key,
}

for key, val in updates.items():
    pat = re.compile(rf"^{re.escape(key)}=.*$", re.MULTILINE)
    line = f"{key}={val}"
    if pat.search(txt):
        txt = pat.sub(lambda _m, replacement=line: replacement, txt, count=1)
    else:
        sep = "" if txt.endswith("\n") else "\n"
        txt = f"{txt}{sep}{line}\n"

p.write_text(txt, encoding="utf-8")
PY
chmod 600 "${TMP_DIR}/.env"

COMPOSE_READY=1

echo "[prep] Verifica isolamento volumi tramite docker compose config..."
compose_cmd config --format json > "${TMP_DIR}/compose-config.json"
python3 - "${TMP_DIR}/compose-config.json" <<'PY'
import json, pathlib, re, sys

services = (
    "besu-node-1",
    "besu-node-2",
    "besu-node-3",
    "besu-node-4",
    "contract-deployer",
    "zk-prover",
    "zk-notary",
    "e2e-oracle",
)
forbidden = re.compile(r"(?:^|/)deploy/(?:certs|keys|besu/nodes|besu/genesis\.json)(?:/|$)")

cfg = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
svcs = cfg.get("services", {})
errors = []
for name in services:
    svc = svcs.get(name)
    if svc is None:
        errors.append(f"Servizio mancante in compose config: {name}")
        continue
    for vol in svc.get("volumes", []) or []:
        source = vol.get("source", "") if isinstance(vol, dict) else str(vol)
        if forbidden.search(source):
            errors.append(f"Mount vietato su {name}: {source}")

if errors:
    for err in errors:
        print(f"Errore isolamento Compose: {err}", file=sys.stderr)
    raise SystemExit(1)
PY
rm -f "${TMP_DIR}/compose-config.json"
echo "[prep] Isolamento volumi verificato: nessun riferimento a deploy/{certs,keys,besu/nodes,besu/genesis.json}."

echo "[prep] Compilazione binario e2e.test (${GO_IMAGE})..."
mkdir -p "${TMP_DIR}/bin" "${TMP_DIR}/gocache" "${TMP_DIR}/gomodcache"
chmod 755 "${TMP_DIR}/bin"
GO_VERSION="$(docker run --rm "${GO_IMAGE}" go version)"
docker run --rm \
  --user "${HOST_UID}:${HOST_GID}" \
  -v "${ROOT_DIR}/src/services:/src:ro" \
  -v "${TMP_DIR}/bin:/out:rw" \
  -v "${TMP_DIR}/gocache:/tmp/gocache:rw" \
  -v "${TMP_DIR}/gomodcache:/tmp/gomodcache:rw" \
  -e GOCACHE=/tmp/gocache \
  -e GOMODCACHE=/tmp/gomodcache \
  -e CGO_ENABLED=0 \
  -e GOOS=linux \
  -e HOME=/tmp \
  -w /src \
  "${GO_IMAGE}" \
  go test -c -tags e2e -o /out/e2e.test ./test/e2e
chmod 755 "${TMP_DIR}/bin/e2e.test"

# ============================================================================
# Scenario 1: Avvio Besu (4 nodi), zk-notary, zk-prover, contract-deployer
# ============================================================================
echo "[1/8] Avvio besu-node-1..4, zk-notary, zk-prover e contract-deployer..."
compose_cmd up -d --build besu-node-1 besu-node-2 besu-node-3 besu-node-4 zk-notary zk-prover
compose_cmd up --build --exit-code-from contract-deployer contract-deployer

REGISTRY_ADDR="$(run_cast "${FOUNDRY_IMAGE}" -c 'tr -d "[:space:]" < /work/contracts/registry.address')"
if [ "$(lower_hex "${REGISTRY_ADDR}")" != "$(lower_hex "${EXPECTED_REGISTRY_ADDR}")" ]; then
  echo "Errore: REGISTRY_ADDR=${REGISTRY_ADDR} diverso da atteso ${EXPECTED_REGISTRY_ADDR}." >&2
  exit 1
fi

PEER_INIT="$(wait_for_peers "0x3" 45 "mesh P2P iniziale 4/4")"
VERIFIER_ADDR="$(run_cast "${FOUNDRY_IMAGE}" -c "cast call ${REGISTRY_ADDR} 'zkVerifier()(address)' --rpc-url ${BESU_RPC}" | tr -d '[:space:]')"
ACTIVE_SAST="$(run_cast "${FOUNDRY_IMAGE}" -c "cast call ${VERIFIER_ADDR} 'SAST_KEY()(bytes32)' --rpc-url ${BESU_RPC}" | tr -d '[:space:]')"
ACTIVE_DAST="$(run_cast "${FOUNDRY_IMAGE}" -c "cast call ${VERIFIER_ADDR} 'DAST_KEY()(bytes32)' --rpc-url ${BESU_RPC}" | tr -d '[:space:]')"
ACTIVE_LLM="$(run_cast "${FOUNDRY_IMAGE}" -c "cast call ${VERIFIER_ADDR} 'LLM_KEY()(bytes32)' --rpc-url ${BESU_RPC}" | tr -d '[:space:]')"
ACTIVE_SBOM="$(run_cast "${FOUNDRY_IMAGE}" -c "cast call ${VERIFIER_ADDR} 'SBOM_KEY()(bytes32)' --rpc-url ${BESU_RPC}" | tr -d '[:space:]')"
ACTIVE_VK_HASH="$(run_cast "${FOUNDRY_IMAGE}" -c "cast call ${VERIFIER_ADDR} 'CIRCUIT_VK_HASH()(bytes32)' --rpc-url ${BESU_RPC}" | tr -d '[:space:]')"

if [ "$(lower_hex "${ACTIVE_SAST}")" != "$(lower_hex "${ZK_SAST_PUBLIC_KEY}")" ] || \
   [ "$(lower_hex "${ACTIVE_DAST}")" != "$(lower_hex "${ZK_DAST_PUBLIC_KEY}")" ] || \
   [ "$(lower_hex "${ACTIVE_LLM}")" != "$(lower_hex "${ZK_LLM_PUBLIC_KEY}")" ] || \
   [ "$(lower_hex "${ACTIVE_SBOM}")" != "$(lower_hex "${ZK_SBOM_PUBLIC_KEY}")" ]; then
  echo "Errore: chiavi pubbliche Ed25519 su NoirVerifierAdapter non corrispondono alle chiavi temporanee." >&2
  exit 1
fi
if [ "$(lower_hex "${ACTIVE_VK_HASH}")" != "${EXPECTED_VK_HASH}" ]; then
  echo "Errore: CIRCUIT_VK_HASH=${ACTIVE_VK_HASH} diverso da vk_hash=${EXPECTED_VK_HASH}." >&2
  exit 1
fi

INVALID_ZK_PROOF_SEL="$(run_cast "${FOUNDRY_IMAGE}" -c "cast sig 'InvalidZKProof()'" | tr -d '[:space:]')"
CERT_NOT_FOUND_SEL="$(run_cast "${FOUNDRY_IMAGE}" -c "cast sig 'CertificateNotFound(bytes32)'" | tr -d '[:space:]')"

PROVER_CONTAINER="$(compose_cmd ps -q zk-prover)"
PROVER_IMAGE="$(docker inspect --format '{{.Image}}' "${PROVER_CONTAINER}")"
echo "      PASS: registry=${REGISTRY_ADDR}, verifier=${VERIFIER_ADDR}, vk_hash ok, peers=${PEER_INIT}."

# ============================================================================
# Scenario 2: Caso stale (bb verify accetta, on-chain rifiuta per MAX_AGE)
# ============================================================================
echo "[2/8] Scenario stale: generazione prova, verifica offline bb verify e rifiuto on-chain..."
T0="$(date +%s)"
compose_cmd run --rm --use-aliases -e E2E_CASE=stale e2e-oracle -test.v -test.run '^TestScenario$'
STALE_PROOF_SEC=$(( $(date +%s) - T0 ))

STALE_JSON="${TMP_DIR}/out/stale.json"
if [ ! -f "${STALE_JSON}" ]; then
  echo "Errore: ${STALE_JSON} non generato." >&2
  exit 1
fi

python3 - "${STALE_JSON}" "${TMP_DIR}/verify" "${BESU_CHAIN_ID}" \
  "${ZK_SAST_PUBLIC_KEY}" "${ZK_DAST_PUBLIC_KEY}" "${ZK_LLM_PUBLIC_KEY}" "${ZK_SBOM_PUBLIC_KEY}" <<'PY'
import json, pathlib, sys

out_json, verify_dir, chain_id_s, sast_k, dast_k, llm_k, sbom_k = sys.argv[1:]
data = json.loads(pathlib.Path(out_json).read_text(encoding="utf-8"))
vdir = pathlib.Path(verify_dir)
vdir.mkdir(parents=True, exist_ok=True)

def hex_bytes(s: str, expected_len: int | None = None) -> bytes:
    raw = bytes.fromhex(s.removeprefix("0x"))
    if expected_len is not None and len(raw) != expected_len:
        raise SystemExit(f"Lunghezza inattesa: {len(raw)} != {expected_len}")
    return raw

chain_id = int(chain_id_s)
cert = hex_bytes(data["certHash"], 32)
sbom = hex_bytes(data["sbomHash"], 32)
commit = hex_bytes(data["commitHash"], 32)
source = hex_bytes(data["sourceDigest"], 32)
keys = [hex_bytes(sast_k, 32), hex_bytes(dast_k, 32), hex_bytes(llm_k, 32), hex_bytes(sbom_k, 32)]
window = hex_bytes(data["publicInputs"], 64)
oldest = window[0:32]
newest = window[32:64]
proof = hex_bytes(data["proof"])

def split(b: bytes) -> bytes:
    return (b"\x00" * 16) + b[:16] + (b"\x00" * 16) + b[16:]

pi = bytearray()
pi.extend(chain_id.to_bytes(32, "big"))
pi.extend(split(cert))
pi.extend(split(sbom))
pi.extend(commit)
pi.extend(split(source))
for k in keys:
    pi.extend(split(k))
pi.extend(oldest)
pi.extend(newest)
if len(pi) != 576:
    raise SystemExit(f"public_inputs errati: {len(pi)} byte")

(vdir / "public_inputs").write_bytes(bytes(pi))
(vdir / "proof").write_bytes(proof)
(vdir / "public_inputs").chmod(0o644)
(vdir / "proof").chmod(0o644)
PY

docker run --rm --network none --read-only \
  --tmpfs /tmp:rw,noexec,nosuid,nodev,size=64m \
  --entrypoint /opt/noir/bb \
  -v "${TMP_DIR}/verify:/verify:ro" \
  "${PROVER_IMAGE}" \
  -c /opt/noir/crs verify -k /opt/noir/vk -p /verify/proof -i /verify/public_inputs -t evm

STALE_CERT="$(json_field "${STALE_JSON}" certHash)"
STALE_SBOM="$(json_field "${STALE_JSON}" sbomHash)"
STALE_COMMIT="$(json_field "${STALE_JSON}" commitHash)"
STALE_SOURCE="$(json_field "${STALE_JSON}" sourceDigest)"
STALE_PI="$(json_field "${STALE_JSON}" publicInputs)"
json_field "${STALE_JSON}" proof > "${TMP_DIR}/out/stale.proof.hex"
chmod 644 "${TMP_DIR}/out/stale.proof.hex"
STALE_EXPIRES_AT=$(( $(date -u +%s) + 86400 ))
wait_for_block_advance "besu-node-1 attivo prima di tx stale" 30 >/dev/null

# shellcheck disable=SC2016
assert_call_reverts_with "${INVALID_ZK_PROOF_SEL}" "stale cast call registerCertificate" \
  "${FOUNDRY_IMAGE}" -c \
  'PROOF="$(cat /work/out/stale.proof.hex)"; cast call "$1" "registerCertificate(bytes32,bytes32,bytes32,bytes32,uint64,bytes,bytes)" "$2" "$3" "$4" "$5" "$6" "$PROOF" "$7" --from "$8" --rpc-url "$9"' \
  -- "${REGISTRY_ADDR}" "${STALE_CERT}" "${STALE_SBOM}" "${STALE_COMMIT}" "${STALE_SOURCE}" "${STALE_EXPIRES_AT}" "${STALE_PI}" "${ORACLE_ADDR}" "${BESU_RPC}"

# shellcheck disable=SC2016
STALE_TX_JSON="$(send_tx_allow_revert -e PK="${ORACLE_PK}" "${FOUNDRY_IMAGE}" -c \
  'PROOF="$(cat /work/out/stale.proof.hex)"; cast send "$1" "registerCertificate(bytes32,bytes32,bytes32,bytes32,uint64,bytes,bytes)" "$2" "$3" "$4" "$5" "$6" "$PROOF" "$7" --private-key "$PK" --gas-limit "$8" --legacy --gas-price 0 --rpc-url "$9" --json' \
  -- "${REGISTRY_ADDR}" "${STALE_CERT}" "${STALE_SBOM}" "${STALE_COMMIT}" "${STALE_SOURCE}" "${STALE_EXPIRES_AT}" "${STALE_PI}" "${TX_GAS_LIMIT}" "${BESU_RPC}")"
STALE_STATUS="$(tx_field "${STALE_TX_JSON}" status)"
if [ "$(lower_hex "${STALE_STATUS}")" != "0x0" ]; then
  echo "Errore: tx stale ha status='${STALE_STATUS}', atteso 0x0." >&2
  exit 1
fi
STALE_TX_HASH="$(tx_field "${STALE_TX_JSON}" transactionHash)"

assert_call_reverts_with "${CERT_NOT_FOUND_SEL}" "stale getCertificate" \
  "${FOUNDRY_IMAGE}" -c \
  "cast call ${REGISTRY_ADDR} 'getCertificate(bytes32)((bytes32,bytes32,bytes32,bytes32,address,uint64,uint64,bool,bool))' ${STALE_CERT} --rpc-url ${BESU_RPC}"
echo "      PASS: bb verify ok, tx stale status=0x0 (${STALE_TX_HASH}), record assente (${STALE_PROOF_SEC}s)."

# ============================================================================
# Scenario 3: Caso tampered (zk-prover risponde 502, nessun file)
# ============================================================================
echo "[3/8] Scenario tampered: attestazione manomessa rifiutata con 502..."
compose_cmd run --rm --use-aliases -e E2E_CASE=tampered e2e-oracle -test.v -test.run '^TestScenario$'
if [ -e "${TMP_DIR}/out/tampered.json" ]; then
  echo "Errore: tampered.json non doveva essere scritto." >&2
  exit 1
fi
echo "      PASS: HTTP 502 confermato, nessun file tampered.json."

# ============================================================================
# Scenario 4: Caso valid con 1 byte mutato al centro della prova
# ============================================================================
echo "[4/8] Scenario valid (prova mutata): generazione prova valida e test mutazione 1 byte..."
T0="$(date +%s)"
compose_cmd run --rm --use-aliases -e E2E_CASE=valid e2e-oracle -test.v -test.run '^TestScenario$'
VALID_PROOF_SEC=$(( $(date +%s) - T0 ))

VALID_JSON="${TMP_DIR}/out/valid.json"
if [ ! -f "${VALID_JSON}" ]; then
  echo "Errore: ${VALID_JSON} non generato." >&2
  exit 1
fi

python3 - "${VALID_JSON}" "${TMP_DIR}/out/valid.proof.hex" "${TMP_DIR}/out/valid.mutated.proof.hex" <<'PY'
import json, pathlib, sys
data = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
proof_hex = data["proof"].removeprefix("0x")
raw = bytearray(bytes.fromhex(proof_hex))
if not raw:
    raise SystemExit("Prova vuota")
pathlib.Path(sys.argv[2]).write_text("0x" + raw.hex(), encoding="utf-8")
raw[len(raw) // 2] ^= 0xFF
pathlib.Path(sys.argv[3]).write_text("0x" + raw.hex(), encoding="utf-8")
pathlib.Path(sys.argv[2]).chmod(0o644)
pathlib.Path(sys.argv[3]).chmod(0o644)
PY

VALID_CERT="$(json_field "${VALID_JSON}" certHash)"
VALID_SBOM="$(json_field "${VALID_JSON}" sbomHash)"
VALID_COMMIT="$(json_field "${VALID_JSON}" commitHash)"
VALID_SOURCE="$(json_field "${VALID_JSON}" sourceDigest)"
VALID_PI="$(json_field "${VALID_JSON}" publicInputs)"
VALID_EXPIRES_AT=$(( $(date -u +%s) + 86400 ))
wait_for_block_advance "besu-node-1 attivo prima di tx valid mutata" 30 >/dev/null

# shellcheck disable=SC2016
assert_call_reverts_with "${INVALID_ZK_PROOF_SEL}" "mutated valid cast call registerCertificate" \
  "${FOUNDRY_IMAGE}" -c \
  'PROOF="$(cat /work/out/valid.mutated.proof.hex)"; cast call "$1" "registerCertificate(bytes32,bytes32,bytes32,bytes32,uint64,bytes,bytes)" "$2" "$3" "$4" "$5" "$6" "$PROOF" "$7" --from "$8" --rpc-url "$9"' \
  -- "${REGISTRY_ADDR}" "${VALID_CERT}" "${VALID_SBOM}" "${VALID_COMMIT}" "${VALID_SOURCE}" "${VALID_EXPIRES_AT}" "${VALID_PI}" "${ORACLE_ADDR}" "${BESU_RPC}"

# shellcheck disable=SC2016
MUT_TX_JSON="$(send_tx_allow_revert -e PK="${ORACLE_PK}" "${FOUNDRY_IMAGE}" -c \
  'PROOF="$(cat /work/out/valid.mutated.proof.hex)"; cast send "$1" "registerCertificate(bytes32,bytes32,bytes32,bytes32,uint64,bytes,bytes)" "$2" "$3" "$4" "$5" "$6" "$PROOF" "$7" --private-key "$PK" --gas-limit "$8" --legacy --gas-price 0 --rpc-url "$9" --json' \
  -- "${REGISTRY_ADDR}" "${VALID_CERT}" "${VALID_SBOM}" "${VALID_COMMIT}" "${VALID_SOURCE}" "${VALID_EXPIRES_AT}" "${VALID_PI}" "${TX_GAS_LIMIT}" "${BESU_RPC}")"
MUT_STATUS="$(tx_field "${MUT_TX_JSON}" status)"
if [ "$(lower_hex "${MUT_STATUS}")" != "0x0" ]; then
  echo "Errore: tx prova mutata ha status='${MUT_STATUS}', atteso 0x0." >&2
  exit 1
fi
MUT_TX_HASH="$(tx_field "${MUT_TX_JSON}" transactionHash)"

assert_call_reverts_with "${CERT_NOT_FOUND_SEL}" "mutated valid getCertificate" \
  "${FOUNDRY_IMAGE}" -c \
  "cast call ${REGISTRY_ADDR} 'getCertificate(bytes32)((bytes32,bytes32,bytes32,bytes32,address,uint64,uint64,bool,bool))' ${VALID_CERT} --rpc-url ${BESU_RPC}"
echo "      PASS: prova mutata rifiutata (InvalidZKProof, tx status=0x0 ${MUT_TX_HASH}, record assente; generazione ${VALID_PROOF_SEC}s)."

# ============================================================================
# Scenario 5: Registrazione prova valid intatta
# ============================================================================
echo "[5/8] Scenario valid (prova intatta): registerCertificate, isValid e getCertificate..."
# shellcheck disable=SC2016
VALID_TX_JSON="$(run_cast -e PK="${ORACLE_PK}" "${FOUNDRY_IMAGE}" -c \
  'PROOF="$(cat /work/out/valid.proof.hex)"; cast send "$1" "registerCertificate(bytes32,bytes32,bytes32,bytes32,uint64,bytes,bytes)" "$2" "$3" "$4" "$5" "$6" "$PROOF" "$7" --private-key "$PK" --legacy --gas-price 0 --rpc-url "$8" --json' \
  -- "${REGISTRY_ADDR}" "${VALID_CERT}" "${VALID_SBOM}" "${VALID_COMMIT}" "${VALID_SOURCE}" "${VALID_EXPIRES_AT}" "${VALID_PI}" "${BESU_RPC}")"
VALID_STATUS="$(tx_field "${VALID_TX_JSON}" status)"
if [ "$(lower_hex "${VALID_STATUS}")" != "0x1" ]; then
  echo "Errore: registerCertificate valid ha status='${VALID_STATUS}', atteso 0x1." >&2
  exit 1
fi
VALID_TX_HASH="$(tx_field "${VALID_TX_JSON}" transactionHash)"
VALID_GAS_HEX="$(tx_field "${VALID_TX_JSON}" gasUsed)"
VALID_GAS_DEC="$(python3 -c 'import sys; print(int(sys.argv[1], 16) if sys.argv[1].startswith("0x") else int(sys.argv[1]))' "${VALID_GAS_HEX}")"

VALID_IS_VALID="$(run_cast "${FOUNDRY_IMAGE}" -c "cast call ${REGISTRY_ADDR} 'isValid(bytes32)(bool)' ${VALID_CERT} --rpc-url ${BESU_RPC}" | tr -d '[:space:]')"
if [ "${VALID_IS_VALID}" != "true" ]; then
  echo "Errore: isValid(valid) ha restituito '${VALID_IS_VALID}', atteso true." >&2
  exit 1
fi
VALID_RECORD="$(run_cast "${FOUNDRY_IMAGE}" -c "cast call ${REGISTRY_ADDR} 'getCertificate(bytes32)((bytes32,bytes32,bytes32,bytes32,address,uint64,uint64,bool,bool))' ${VALID_CERT} --rpc-url ${BESU_RPC}")"
for expected_val in "${VALID_CERT}" "${VALID_SBOM}" "${VALID_COMMIT}" "${VALID_SOURCE}" "${VALID_EXPIRES_AT}"; do
  if ! grep -qi "${expected_val}" <<< "${VALID_RECORD}"; then
    echo "Errore: valore atteso '${expected_val}' assente in getCertificate(valid): ${VALID_RECORD}" >&2
    exit 1
  fi
done
echo "      PASS: tx=${VALID_TX_HASH}, gas=${VALID_GAS_DEC} (${VALID_GAS_HEX}), isValid=true, 4 hash + expiresAt verificati."

# ============================================================================
# Scenario 6: Failover 3/4 (stop besu-node-4) e registrazione caso second
# ============================================================================
echo "[6/8] Scenario failover 3/4: stop besu-node-4, avanzamento blocchi e registrazione second..."
compose_cmd stop besu-node-4 >/dev/null
PEER_DEGRADED="$(wait_for_peers "0x2" 30 "disconnessione besu-node-4")"
BLK_DEG_PAIR="$(wait_for_block_advance "consenso QBFT fermo con 3/4 validatori" 20)"
BLK_DEG_1="${BLK_DEG_PAIR%% *}"
BLK_DEG_2="${BLK_DEG_PAIR##* }"

T0="$(date +%s)"
compose_cmd run --rm --use-aliases -e E2E_CASE=second e2e-oracle -test.v -test.run '^TestScenario$'
SECOND_PROOF_SEC=$(( $(date +%s) - T0 ))

SECOND_JSON="${TMP_DIR}/out/second.json"
if [ ! -f "${SECOND_JSON}" ]; then
  echo "Errore: ${SECOND_JSON} non generato." >&2
  exit 1
fi
json_field "${SECOND_JSON}" proof > "${TMP_DIR}/out/second.proof.hex"
chmod 644 "${TMP_DIR}/out/second.proof.hex"

SECOND_CERT="$(json_field "${SECOND_JSON}" certHash)"
SECOND_SBOM="$(json_field "${SECOND_JSON}" sbomHash)"
SECOND_COMMIT="$(json_field "${SECOND_JSON}" commitHash)"
SECOND_SOURCE="$(json_field "${SECOND_JSON}" sourceDigest)"
SECOND_PI="$(json_field "${SECOND_JSON}" publicInputs)"
SECOND_EXPIRES_AT=$(( $(date -u +%s) + 86400 ))

# shellcheck disable=SC2016
SECOND_TX_JSON="$(run_cast -e PK="${ORACLE_PK}" "${FOUNDRY_IMAGE}" -c \
  'PROOF="$(cat /work/out/second.proof.hex)"; cast send "$1" "registerCertificate(bytes32,bytes32,bytes32,bytes32,uint64,bytes,bytes)" "$2" "$3" "$4" "$5" "$6" "$PROOF" "$7" --private-key "$PK" --legacy --gas-price 0 --rpc-url "$8" --json' \
  -- "${REGISTRY_ADDR}" "${SECOND_CERT}" "${SECOND_SBOM}" "${SECOND_COMMIT}" "${SECOND_SOURCE}" "${SECOND_EXPIRES_AT}" "${SECOND_PI}" "${BESU_RPC}")"
SECOND_STATUS="$(tx_field "${SECOND_TX_JSON}" status)"
if [ "$(lower_hex "${SECOND_STATUS}")" != "0x1" ]; then
  echo "Errore: registerCertificate second ha status='${SECOND_STATUS}', atteso 0x1." >&2
  exit 1
fi
SECOND_TX_HASH="$(tx_field "${SECOND_TX_JSON}" transactionHash)"
SECOND_GAS_HEX="$(tx_field "${SECOND_TX_JSON}" gasUsed)"
SECOND_GAS_DEC="$(python3 -c 'import sys; print(int(sys.argv[1], 16) if sys.argv[1].startswith("0x") else int(sys.argv[1]))' "${SECOND_GAS_HEX}")"

SECOND_IS_VALID="$(run_cast "${FOUNDRY_IMAGE}" -c "cast call ${REGISTRY_ADDR} 'isValid(bytes32)(bool)' ${SECOND_CERT} --rpc-url ${BESU_RPC}" | tr -d '[:space:]')"
if [ "${SECOND_IS_VALID}" != "true" ]; then
  echo "Errore: isValid(second) ha restituito '${SECOND_IS_VALID}', atteso true." >&2
  exit 1
fi
echo "      PASS: peers=${PEER_DEGRADED}, blocchi #${BLK_DEG_1}->#${BLK_DEG_2}, tx=${SECOND_TX_HASH}, gas=${SECOND_GAS_DEC}, isValid=true (${SECOND_PROOF_SEC}s)."

# ============================================================================
# Scenario 7: Revoca del primo certificato con 3/4 nodi attivi
# ============================================================================
echo "[7/8] Scenario revoca a 3/4: revokeCertificate del primo certificato..."
# shellcheck disable=SC2016
REVOKE_TX_JSON="$(run_cast -e PK="${REVOKER_PK}" "${FOUNDRY_IMAGE}" -c \
  'cast send "$1" "revokeCertificate(bytes32,string)" "$2" "e2e-failover-revocation" --private-key "$PK" --legacy --gas-price 0 --rpc-url "$3" --json' \
  -- "${REGISTRY_ADDR}" "${VALID_CERT}" "${BESU_RPC}")"
REVOKE_STATUS="$(tx_field "${REVOKE_TX_JSON}" status)"
if [ "$(lower_hex "${REVOKE_STATUS}")" != "0x1" ]; then
  echo "Errore: revokeCertificate ha status='${REVOKE_STATUS}', atteso 0x1." >&2
  exit 1
fi
REVOKE_TX_HASH="$(tx_field "${REVOKE_TX_JSON}" transactionHash)"
REVOKE_GAS_HEX="$(tx_field "${REVOKE_TX_JSON}" gasUsed)"
REVOKE_GAS_DEC="$(python3 -c 'import sys; print(int(sys.argv[1], 16) if sys.argv[1].startswith("0x") else int(sys.argv[1]))' "${REVOKE_GAS_HEX}")"

VALID_AFTER_REVOKE="$(run_cast "${FOUNDRY_IMAGE}" -c "cast call ${REGISTRY_ADDR} 'isValid(bytes32)(bool)' ${VALID_CERT} --rpc-url ${BESU_RPC}" | tr -d '[:space:]')"
SECOND_AFTER_REVOKE="$(run_cast "${FOUNDRY_IMAGE}" -c "cast call ${REGISTRY_ADDR} 'isValid(bytes32)(bool)' ${SECOND_CERT} --rpc-url ${BESU_RPC}" | tr -d '[:space:]')"
if [ "${VALID_AFTER_REVOKE}" != "false" ] || [ "${SECOND_AFTER_REVOKE}" != "true" ]; then
  echo "Errore: stato post-revoca inatteso (first=${VALID_AFTER_REVOKE}, second=${SECOND_AFTER_REVOKE})." >&2
  exit 1
fi
echo "      PASS: tx=${REVOKE_TX_HASH}, gas=${REVOKE_GAS_DEC}, isValid(first)=false, isValid(second)=true."

# ============================================================================
# Scenario 8: Recovery 4/4 (riavvio besu-node-4 e riallineamento altezza)
# ============================================================================
echo "[8/8] Scenario recovery 4/4: riavvio besu-node-4 e verifica blocco >= altezza al riavvio..."
HEIGHT_AT_RESTART="$(run_cast "${FOUNDRY_IMAGE}" -c "cast block-number --rpc-url ${BESU_RPC}" | tr -d '[:space:]')"
RESTART_TS="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"
compose_cmd start besu-node-4 >/dev/null
PEER_RECOVERED="$(wait_for_peers "0x3" 45 "rientro besu-node-4 nella mesh")"

RECOVERED_HEIGHT=""
attempt=0
while :; do
  compose_cmd logs --no-color --since "${RESTART_TS}" besu-node-4 > "${TMP_DIR}/node4.logs" 2>&1 || true
  RECOVERED_HEIGHT="$(python3 - "${HEIGHT_AT_RESTART}" "${TMP_DIR}/node4.logs" <<'PY'
import pathlib, re, sys
target = int(sys.argv[1])
text = pathlib.Path(sys.argv[2]).read_text(encoding="utf-8", errors="replace")
nums = [int(m) for m in re.findall(r"(?:Imported|Persisted)[^\n#]*#([0-9]+)", text)]
ok = [n for n in nums if n >= target]
if ok:
    print(max(ok))
PY
)"
  if [ -n "${RECOVERED_HEIGHT}" ]; then
    break
  fi
  attempt=$((attempt + 1))
  if [ "${attempt}" -ge 45 ]; then
    echo "Timeout attesa blocco >= ${HEIGHT_AT_RESTART} nei log di besu-node-4 dopo riavvio." >&2
    tail -n 30 "${TMP_DIR}/node4.logs" >&2
    exit 1
  fi
  sleep 2
done
echo "      PASS: peers=${PEER_RECOVERED}, besu-node-4 ha importato/persistito blocco #${RECOVERED_HEIGHT} (>= #${HEIGHT_AT_RESTART})."

# ============================================================================
# Generazione atomica del report (solo dopo 8/8 PASS)
# ============================================================================
REPORT_DATE="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"
GIT_SHA="$(git -C "${ROOT_DIR}" rev-parse --short HEAD 2>/dev/null || echo "unknown")"
GIT_DIRTY="clean"
if [ -n "$(git -C "${ROOT_DIR}" status --porcelain 2>/dev/null || true)" ]; then
  GIT_DIRTY="dirty"
fi

mkdir -p "${REPORT_DIR}"
REPORT_TMP="${TMP_DIR}/e2e-report.md.tmp"
cat > "${REPORT_TMP}" <<EOF
# Report Dimostrazione End-to-End (Track 1 — Noir + Besu QBFT 4 Nodi)

- **Data esecuzione (UTC)**: \`${REPORT_DATE}\`
- **Commit**: \`${GIT_SHA}\` (\`${GIT_DIRTY}\`)
- **Chain ID**: \`${BESU_CHAIN_ID}\`
- **Indirizzo \`CertificateRegistry\`**: \`${REGISTRY_ADDR}\`
- **Indirizzo \`NoirVerifierAdapter\`**: \`${VERIFIER_ADDR}\`
- **\`CIRCUIT_VK_HASH\`**: \`${ACTIVE_VK_HASH}\`

## Versioni Fissate

| Componente | Versione / Immagine |
| :--- | :--- |
| Hyperledger Besu | \`${BESU_IMAGE}\` |
| Foundry | \`${FOUNDRY_IMAGE}\` |
| Go builder | \`${GO_IMAGE}\` (\`${GO_VERSION}\`) |
| Finto oracle (\`e2e-oracle\`) | \`${ALPINE_IMAGE}\` |
| Noir / Barretenberg | \`nargo v1.0.0\` / \`bb 6.0.0\` (embedded in \`zk-prover\`) |

## Esiti degli 8 Scenari

| # | Scenario | Esito | Evidenza |
| :- | :--- | :--- | :--- |
| 1 | Bootstrap 4 validatori + \`contract-deployer\` + chiavi/\`vk_hash\` | **PASS** | \`registry=${REGISTRY_ADDR}\`, \`verifier=${VERIFIER_ADDR}\`, \`CIRCUIT_VK_HASH\` conforme, \`net_peerCount=${PEER_INIT}\` |
| 2 | Caso \`stale\` (prova valida per \`bb verify\`, rifiutata on-chain per \`MAX_AGE\`) | **PASS** | \`bb verify\` exit \`0\`, tx \`${STALE_TX_HASH}\` (\`status=0x0\`, \`InvalidZKProof()\`), record assente |
| 3 | Caso \`tampered\` (attestazione Ed25519 manomessa) | **PASS** | \`zk-prover\` HTTP \`502\`, nessun file \`tampered.json\` prodotto |
| 4 | Caso \`valid\` con 1 byte mutato al centro della prova | **PASS** | \`cast call\` \`InvalidZKProof()\`, tx \`${MUT_TX_HASH}\` (\`status=0x0\`), record assente |
| 5 | Caso \`valid\` intatto (\`registerCertificate\` + \`isValid\` + \`getCertificate\`) | **PASS** | tx \`${VALID_TX_HASH}\` (\`status=0x1\`), \`isValid=true\`, 4 hash e \`expiresAt\` verificati |
| 6 | Failover 3/4 (\`besu-node-4\` fermo) + caso \`second\` | **PASS** | \`net_peerCount=${PEER_DEGRADED}\`, blocchi \`#${BLK_DEG_1}\` -> \`#${BLK_DEG_2}\`, tx \`${SECOND_TX_HASH}\`, \`isValid=true\` |
| 7 | Revoca del primo certificato a 3/4 | **PASS** | tx \`${REVOKE_TX_HASH}\` (\`status=0x1\`), \`isValid(first)=false\`, \`isValid(second)=true\` |
| 8 | Recovery 4/4 (riavvio \`besu-node-4\`) | **PASS** | \`net_peerCount=${PEER_RECOVERED}\`, blocco importato/persistito \`#${RECOVERED_HEIGHT}\` (>= \`#${HEIGHT_AT_RESTART}\`) |

## Metriche di Prova e Gas

| Operazione | Transaction Hash | Gas usato (dec / hex) | Tempo generazione prova |
| :--- | :--- | :--- | :--- |
| \`registerCertificate\` (\`valid\`) | \`${VALID_TX_HASH}\` | \`${VALID_GAS_DEC}\` (\`${VALID_GAS_HEX}\`) | \`${VALID_PROOF_SEC}s\` |
| \`registerCertificate\` (\`second\`, 3/4) | \`${SECOND_TX_HASH}\` | \`${SECOND_GAS_DEC}\` (\`${SECOND_GAS_HEX}\`) | \`${SECOND_PROOF_SEC}s\` |
| \`revokeCertificate\` (\`valid\`, 3/4) | \`${REVOKE_TX_HASH}\` | \`${REVOKE_GAS_DEC}\` (\`${REVOKE_GAS_HEX}\`) | n/a |
| Prova \`stale\` (rifiutata per \`MAX_AGE\`) | \`${STALE_TX_HASH}\` (\`status=0x0\`) | n/a | \`${STALE_PROOF_SEC}s\` |

> Nota: tutti gli account Ethereum, i certificati mTLS, le chiavi Ed25519 e i nodi Besu sono effimeri e distrutti al termine dell'esecuzione. Nessun segreto è presente in questo report.
EOF
mv -f "${REPORT_TMP}" "${REPORT_FILE}"

echo "[OK] Dimostrazione E2E completata: 8/8 PASS. Report: ${REPORT_FILE}"
