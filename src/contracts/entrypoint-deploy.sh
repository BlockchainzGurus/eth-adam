#!/usr/bin/env sh
set -eu

BESU_RPC_URL="${BESU_RPC_URL:-http://besu-node-1:8545}"
REGISTRY_ADDRESS_FILE="${REGISTRY_ADDRESS_FILE:-/work/contracts/registry.address}"
ZERO_ADDR="0x0000000000000000000000000000000000000000"

if [ -z "${ORACLE_SIGNER_PRIVATE_KEY:-}" ] || [ "${ORACLE_SIGNER_PRIVATE_KEY}" = "CHANGE_ME_ORACLE_ETH_KEY" ]; then
  echo "[contract-deployer] Errore: ORACLE_SIGNER_PRIVATE_KEY non configurata (esegui ./deploy/scripts/setup.sh)." >&2
  exit 1
fi

echo "[contract-deployer] Attesa consenso QBFT su ${BESU_RPC_URL}..."
attempt=0
while :; do
  block_num="$(cast block-number --rpc-url "${BESU_RPC_URL}" 2>/dev/null || echo "")"
  if [ -n "${block_num}" ] && [ "${block_num}" -ge 1 ] 2>/dev/null; then
    echo "[contract-deployer] Besu attivo (blocco #${block_num})."
    break
  fi
  attempt=$((attempt + 1))
  if [ "${attempt}" -ge 60 ]; then
    echo "[contract-deployer] Timeout in attesa di Besu QBFT su ${BESU_RPC_URL}." >&2
    exit 1
  fi
  sleep 2
done

ORACLE_ADDR="$(cast wallet address --private-key "${ORACLE_SIGNER_PRIVATE_KEY}")"
COMPUTED_ADDR="$(cast compute-address "${ORACLE_ADDR}" --nonce 1 | sed -n 's/.*\(0x[0-9a-fA-F]\{40\}\).*/\1/p' | tail -n 1)"

TARGET_ADDR="${CERTIFICATE_REGISTRY_ADDRESS:-${ZERO_ADDR}}"
if [ "${TARGET_ADDR}" = "${ZERO_ADDR}" ] || [ -z "${TARGET_ADDR}" ]; then
  TARGET_ADDR="${COMPUTED_ADDR}"
fi

EXISTING_CODE="$(cast code "${TARGET_ADDR}" --rpc-url "${BESU_RPC_URL}" 2>/dev/null || echo "0x")"
if [ "${EXISTING_CODE}" != "0x" ] && [ -n "${EXISTING_CODE}" ]; then
  echo "[contract-deployer] CertificateRegistry gia' presente su ${TARGET_ADDR}."
else
  echo "[contract-deployer] Deploy di IZKVerifier + CertificateRegistry su Besu (gasPrice=0)..."
  forge script script/Deploy.s.sol:DeployScript \
    --offline \
    --rpc-url "${BESU_RPC_URL}" \
    --broadcast \
    --legacy \
    --gas-price 0

  TARGET_ADDR="${COMPUTED_ADDR}"
  DEPLOYED_CODE="$(cast code "${TARGET_ADDR}" --rpc-url "${BESU_RPC_URL}" 2>/dev/null || echo "0x")"
  if [ "${DEPLOYED_CODE}" = "0x" ] || [ -z "${DEPLOYED_CODE}" ]; then
    echo "[contract-deployer] Errore: bytecode assente all'indirizzo atteso ${TARGET_ADDR}." >&2
    exit 1
  fi
  echo "[contract-deployer] CertificateRegistry deployato con successo a ${TARGET_ADDR} (ORACLE=${ORACLE_ADDR})."
fi

if [ -n "${REGISTRY_ADDRESS_FILE}" ]; then
  reg_dir="$(dirname "${REGISTRY_ADDRESS_FILE}")"
  if [ -d "${reg_dir}" ] && [ -w "${reg_dir}" ]; then
    printf '%s\n' "${TARGET_ADDR}" > "${REGISTRY_ADDRESS_FILE}"
  fi
fi
