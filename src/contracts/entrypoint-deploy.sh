#!/usr/bin/env sh
# Job one-shot `contract-deployer`: deploy idempotente di verifier + CertificateRegistry su Besu QBFT.
# Fail-closed: ZKTLS_MODE ammette solo `mock`, `tlsnotary` o `noir`; qualunque errore RPC interrompe lo script.
set -eu

BESU_RPC_URL="${BESU_RPC_URL:-http://besu-node-1:8545}"
REGISTRY_ADDRESS_FILE="${REGISTRY_ADDRESS_FILE:-/work/contracts/registry.address}"
ZERO_ADDR="0x0000000000000000000000000000000000000000"
ZERO_BYTES32="0x0000000000000000000000000000000000000000000000000000000000000000"
DEFAULT_ADMIN_ROLE="0x0000000000000000000000000000000000000000000000000000000000000000"

# Il container gira read_only (tmpfs solo su /tmp, /app/broadcast, /app/cache): build e cache di forge vanno su /tmp.
export FOUNDRY_OUT="${FOUNDRY_OUT:-/tmp/forge-out}"
export FOUNDRY_CACHE_PATH="${FOUNDRY_CACHE_PATH:-/tmp/forge-cache}"

log() { printf '[contract-deployer] %s\n' "$*"; }
die() {
  printf '[contract-deployer] Errore: %s\n' "$*" >&2
  exit 1
}
lower() { printf '%s' "$1" | tr '[:upper:]' '[:lower:]'; }
is_address() { printf '%s' "$1" | grep -Eq '^0x[0-9a-fA-F]{40}$'; }
is_bytes32() { printf '%s' "$1" | grep -Eq '^0x[0-9a-fA-F]{64}$'; }
is_private_key() { printf '%s' "$1" | grep -Eq '^0x[0-9a-fA-F]{64}$'; }
same_address() { [ "$(lower "$1")" = "$(lower "$2")" ]; }
same_hex() { [ "$(lower "$1")" = "$(lower "$2")" ]; }

# Valore di una variabile opzionale: vuoto se assente, placeholder CHANGE_ME* o indirizzo zero.
# Un valore presente ma malformato e' un errore (mai ignorato).
optional_address() {
  case "$2" in
    "" | CHANGE_ME*) return 0 ;;
  esac
  is_address "$2" || die "$1 non e' un indirizzo Ethereum valido."
  if same_address "$2" "${ZERO_ADDR}"; then
    return 0
  fi
  printf '%s' "$2"
}

# Valore bytes32 opzionale: vuoto se assente, placeholder CHANGE_ME* o 32 byte nulli.
# Un valore presente ma malformato e' un errore (mai ignorato).
optional_bytes32() {
  case "$2" in
    "" | CHANGE_ME*) return 0 ;;
  esac
  is_bytes32 "$2" || die "$1 non e' un valore esadecimale a 32 byte con prefisso 0x."
  if same_hex "$2" "${ZERO_BYTES32}"; then
    return 0
  fi
  printf '%s' "$2"
}

# Chiave privata opzionale: vuoto se assente o placeholder CHANGE_ME*; malformata = errore (il valore non e' mai stampato).
optional_private_key() {
  case "$2" in
    "" | CHANGE_ME*) return 0 ;;
  esac
  is_private_key "$2" || die "$1 non e' una chiave privata esadecimale a 32 byte con prefisso 0x."
  printf '%s' "$2"
}

# Esporta la variabile se valorizzata, altrimenti la rimuove: forge non deve vedere stringhe vuote o placeholder.
export_or_unset() {
  if [ -n "$2" ]; then
    export "$1=$2"
  else
    unset "$1"
  fi
}

probe_err="$(mktemp)"
trap 'rm -f "${probe_err}"' EXIT

# Invoca un getter view/pure dello script indicato offline (la chiave privata passa solo via env, mai su argv).
script_return_value() {
  script_target="$1"
  sig="$2"
  type_name="$3"
  label="$4"
  if ! raw="$(forge script "${script_target}" --sig "${sig}" --offline 2>"${probe_err}")"; then
    die "esecuzione offline di ${label} fallita."
  fi
  printf '%s\n' "${raw}" | awk -v t="${type_name}" '
    /^== Return ==$/ { in_ret = 1; next }
    in_ret && $2 == t { print $3; exit }
  '
}

# Esegue `cast <args> --rpc-url`: ogni errore e' fatale e non viene mai trattato come "valore assente".
chain_read() {
  if ! out="$(cast "$@" --rpc-url "${BESU_RPC_URL}" 2>"${probe_err}")"; then
    die "cast $1 fallito su ${BESU_RPC_URL}: $(head -n 1 "${probe_err}")"
  fi
  printf '%s' "${out}"
}

# Interroga un getter del verifier: restituisce `none` se il contratto reverte (es. funzione assente).
# Qualunque altro errore (rete, timeout, risposta malformata) e' fatale.
contract_getter_or_none() {
  addr="$1"
  sig="$2"
  expected_type="$3"
  if val="$(cast call "${addr}" "${sig}" --rpc-url "${BESU_RPC_URL}" 2>"${probe_err}")"; then
    if [ "${expected_type}" = "address" ]; then
      is_address "${val}" || die "risposta inattesa da ${sig} su ${addr}."
    else
      is_bytes32 "${val}" || die "risposta inattesa da ${sig} su ${addr}."
    fi
    printf '%s' "${val}"
  elif grep -qi 'revert' "${probe_err}"; then
    printf 'none'
  else
    die "${sig} su ${addr} fallita senza revert: $(head -n 1 "${probe_err}")"
  fi
}

# Stampa `match` se il verifier attivo del registro corrisponde a ZKTLS_MODE e ai relativi parametri, altrimenti `mismatch`.
verifier_status() {
  active="$(chain_read call "${TARGET_ADDR}" 'zkVerifier()(address)')" || exit 1
  is_address "${active}" || die "zkVerifier() di ${TARGET_ADDR} ha restituito un valore inatteso."
  active_code="$(chain_read code "${active}")" || exit 1
  if [ "${active_code}" = "0x" ]; then
    printf 'mismatch'
    return 0
  fi
  status="mismatch"
  if [ "${ZKTLS_MODE}" = "mock" ]; then
    active_signer="$(contract_getter_or_none "${active}" 'NOTARY_SIGNER()(address)' address)" || exit 1
    active_vk="$(contract_getter_or_none "${active}" 'CIRCUIT_VK_HASH()(bytes32)' bytes32)" || exit 1
    active_bootstrap="$(contract_getter_or_none "${active}" 'BOOTSTRAP_TAG()(bytes32)' bytes32)" || exit 1
    if [ "${active_signer}" = "none" ] && [ "${active_vk}" = "none" ] && [ "${active_bootstrap}" = "none" ]; then
      status="match"
    fi
  elif [ "${ZKTLS_MODE}" = "tlsnotary" ]; then
    active_signer="$(contract_getter_or_none "${active}" 'NOTARY_SIGNER()(address)' address)" || exit 1
    if [ "${active_signer}" != "none" ] && same_address "${active_signer}" "${ZK_NOTARY_ADDRESS}"; then
      status="match"
    fi
  else
    active_vk="$(contract_getter_or_none "${active}" 'CIRCUIT_VK_HASH()(bytes32)' bytes32)" || exit 1
    active_sast="$(contract_getter_or_none "${active}" 'SAST_KEY()(bytes32)' bytes32)" || exit 1
    active_dast="$(contract_getter_or_none "${active}" 'DAST_KEY()(bytes32)' bytes32)" || exit 1
    active_llm="$(contract_getter_or_none "${active}" 'LLM_KEY()(bytes32)' bytes32)" || exit 1
    active_sbom="$(contract_getter_or_none "${active}" 'SBOM_KEY()(bytes32)' bytes32)" || exit 1
    if [ "${active_vk}" != "none" ] && same_hex "${active_vk}" "${EXPECTED_VK_HASH}" &&
      [ "${active_sast}" != "none" ] && same_hex "${active_sast}" "${ZK_SAST_PUBLIC_KEY}" &&
      [ "${active_dast}" != "none" ] && same_hex "${active_dast}" "${ZK_DAST_PUBLIC_KEY}" &&
      [ "${active_llm}" != "none" ] && same_hex "${active_llm}" "${ZK_LLM_PUBLIC_KEY}" &&
      [ "${active_sbom}" != "none" ] && same_hex "${active_sbom}" "${ZK_SBOM_PUBLIC_KEY}"; then
      status="match"
    fi
  fi
  printf '%s' "${status}"
}

# --- Validazione della configurazione (prima di qualunque accesso alla rete) -----------------------------------------

is_private_key "${ADMIN_SIGNER_PRIVATE_KEY:-}" ||
  die "ADMIN_SIGNER_PRIVATE_KEY non configurata o non valida (esegui ./deploy/scripts/setup.sh)."

case "${ZKTLS_MODE:-}" in
  mock) ;;
  tlsnotary) ;;
  noir) ;;
  *) die "ZKTLS_MODE='${ZKTLS_MODE:-}' non supportato: valori ammessi 'mock', 'tlsnotary' o 'noir' (nessun fallback a mock)." ;;
esac

ZK_NOTARY_ADDRESS="$(optional_address ZK_NOTARY_ADDRESS "${ZK_NOTARY_ADDRESS:-}")"
ZK_SAST_PUBLIC_KEY="$(optional_bytes32 ZK_SAST_PUBLIC_KEY "${ZK_SAST_PUBLIC_KEY:-}")"
ZK_DAST_PUBLIC_KEY="$(optional_bytes32 ZK_DAST_PUBLIC_KEY "${ZK_DAST_PUBLIC_KEY:-}")"
ZK_LLM_PUBLIC_KEY="$(optional_bytes32 ZK_LLM_PUBLIC_KEY "${ZK_LLM_PUBLIC_KEY:-}")"
ZK_SBOM_PUBLIC_KEY="$(optional_bytes32 ZK_SBOM_PUBLIC_KEY "${ZK_SBOM_PUBLIC_KEY:-}")"
EXPECTED_VK_HASH=""

if [ "${ZKTLS_MODE}" = "tlsnotary" ]; then
  [ -n "${ZK_NOTARY_ADDRESS}" ] || die "ZKTLS_MODE=tlsnotary richiede ZK_NOTARY_ADDRESS diverso da 0x0 (esegui ./deploy/scripts/setup.sh)."
  ZK_SAST_PUBLIC_KEY=""
  ZK_DAST_PUBLIC_KEY=""
  ZK_LLM_PUBLIC_KEY=""
  ZK_SBOM_PUBLIC_KEY=""
elif [ "${ZKTLS_MODE}" = "noir" ]; then
  [ -n "${ZK_SAST_PUBLIC_KEY}" ] || die "ZKTLS_MODE=noir richiede ZK_SAST_PUBLIC_KEY diversa da zero (esegui ./deploy/scripts/setup.sh)."
  [ -n "${ZK_DAST_PUBLIC_KEY}" ] || die "ZKTLS_MODE=noir richiede ZK_DAST_PUBLIC_KEY diversa da zero (esegui ./deploy/scripts/setup.sh)."
  [ -n "${ZK_LLM_PUBLIC_KEY}" ] || die "ZKTLS_MODE=noir richiede ZK_LLM_PUBLIC_KEY diversa da zero (esegui ./deploy/scripts/setup.sh)."
  [ -n "${ZK_SBOM_PUBLIC_KEY}" ] || die "ZKTLS_MODE=noir richiede ZK_SBOM_PUBLIC_KEY diversa da zero (esegui ./deploy/scripts/setup.sh)."
  ZK_NOTARY_ADDRESS=""
else
  log "ATTENZIONE: ZKTLS_MODE=mock usa MockZKVerifier (solo sviluppo/test, nessuna verifica crittografica)."
  ZK_NOTARY_ADDRESS=""
  ZK_SAST_PUBLIC_KEY=""
  ZK_DAST_PUBLIC_KEY=""
  ZK_LLM_PUBLIC_KEY=""
  ZK_SBOM_PUBLIC_KEY=""
fi
export_or_unset ZK_NOTARY_ADDRESS "${ZK_NOTARY_ADDRESS}"
export_or_unset ZK_SAST_PUBLIC_KEY "${ZK_SAST_PUBLIC_KEY}"
export_or_unset ZK_DAST_PUBLIC_KEY "${ZK_DAST_PUBLIC_KEY}"
export_or_unset ZK_LLM_PUBLIC_KEY "${ZK_LLM_PUBLIC_KEY}"
export_or_unset ZK_SBOM_PUBLIC_KEY "${ZK_SBOM_PUBLIC_KEY}"

ADMIN_ADDRESS="$(optional_address ADMIN_ADDRESS "${ADMIN_ADDRESS:-}")"
ORACLE_ADDRESS="$(optional_address ORACLE_ADDRESS "${ORACLE_ADDRESS:-}")"
REVOKER_ADDRESS="$(optional_address REVOKER_ADDRESS "${REVOKER_ADDRESS:-}")"
ORACLE_SIGNER_PRIVATE_KEY="$(optional_private_key ORACLE_SIGNER_PRIVATE_KEY "${ORACLE_SIGNER_PRIVATE_KEY:-}")"
REVOKER_SIGNER_PRIVATE_KEY="$(optional_private_key REVOKER_SIGNER_PRIVATE_KEY "${REVOKER_SIGNER_PRIVATE_KEY:-}")"
if [ -z "${ORACLE_ADDRESS}" ] && [ -z "${ORACLE_SIGNER_PRIVATE_KEY}" ]; then
  die "serve ORACLE_ADDRESS oppure ORACLE_SIGNER_PRIVATE_KEY (esegui ./deploy/scripts/setup.sh)."
fi
if [ -z "${REVOKER_ADDRESS}" ] && [ -z "${REVOKER_SIGNER_PRIVATE_KEY}" ]; then
  die "serve REVOKER_ADDRESS oppure REVOKER_SIGNER_PRIVATE_KEY (esegui ./deploy/scripts/setup.sh)."
fi
export_or_unset ADMIN_ADDRESS "${ADMIN_ADDRESS}"
export_or_unset ORACLE_ADDRESS "${ORACLE_ADDRESS}"
export_or_unset REVOKER_ADDRESS "${REVOKER_ADDRESS}"
export_or_unset ORACLE_SIGNER_PRIVATE_KEY "${ORACLE_SIGNER_PRIVATE_KEY}"
export_or_unset REVOKER_SIGNER_PRIVATE_KEY "${REVOKER_SIGNER_PRIVATE_KEY}"

# SEC-08: ADMIN_ADDR viene derivato via DeployScript.adminAddress() leggendo la chiave solo dall'ambiente (mai argv).
ADMIN_ADDR="$(script_return_value 'script/Deploy.s.sol:DeployScript' 'adminAddress()' address 'adminAddress()')"
is_address "${ADMIN_ADDR}" || die "impossibile derivare l'indirizzo da ADMIN_SIGNER_PRIVATE_KEY."
if [ -n "${ADMIN_ADDRESS:-}" ] && ! same_address "${ADMIN_ADDRESS}" "${ADMIN_ADDR}"; then
  die "ADMIN_ADDRESS (${ADMIN_ADDRESS}) non corrisponde a ADMIN_SIGNER_PRIVATE_KEY (${ADMIN_ADDR}): rilancia ./deploy/scripts/setup.sh."
fi

if [ "${ZKTLS_MODE}" = "noir" ]; then
  EXPECTED_VK_HASH="$(script_return_value 'script/DeployNoir.s.sol:DeployNoirScript' 'expectedCircuitVkHash()' bytes32 'expectedCircuitVkHash()')"
  is_bytes32 "${EXPECTED_VK_HASH}" || die "impossibile derivare expectedCircuitVkHash() da DeployNoirScript."
fi

CONFIGURED_REGISTRY="$(optional_address CERTIFICATE_REGISTRY_ADDRESS "${CERTIFICATE_REGISTRY_ADDRESS:-}")"

# --- Attesa del consenso QBFT ----------------------------------------------------------------------------------------

log "Attesa consenso QBFT su ${BESU_RPC_URL}..."
attempt=0
while :; do
  block_num="$(cast block-number --rpc-url "${BESU_RPC_URL}" 2>/dev/null || echo "")"
  if [ -n "${block_num}" ] && [ "${block_num}" -ge 1 ] 2>/dev/null; then
    log "Besu attivo (blocco #${block_num})."
    break
  fi
  attempt=$((attempt + 1))
  if [ "${attempt}" -ge 60 ]; then
    die "timeout in attesa di Besu QBFT su ${BESU_RPC_URL}."
  fi
  sleep 2
done

# --- Registro: deploy deterministico (admin a nonce=1) oppure registro esistente -------------------------------------

COMPUTED_ADDR="$(cast compute-address "${ADMIN_ADDR}" --nonce 1 | sed -n 's/.*\(0x[0-9a-fA-F]\{40\}\).*/\1/p' | tail -n 1)"
is_address "${COMPUTED_ADDR}" || die "impossibile calcolare l'indirizzo atteso del registro."

TARGET_ADDR="${CONFIGURED_REGISTRY:-${COMPUTED_ADDR}}"

EXISTING_CODE="$(chain_read code "${TARGET_ADDR}")"
if [ "${EXISTING_CODE}" != "0x" ]; then
  log "CertificateRegistry gia' presente su ${TARGET_ADDR}."
else
  if ! same_address "${TARGET_ADDR}" "${COMPUTED_ADDR}"; then
    die "CERTIFICATE_REGISTRY_ADDRESS=${TARGET_ADDR} non ha bytecode e differisce dall'indirizzo atteso ${COMPUTED_ADDR} (.env obsoleto: rilancia ./deploy/scripts/setup.sh)."
  fi
  ADMIN_NONCE="$(chain_read nonce "${ADMIN_ADDR}")"
  if [ "${ADMIN_NONCE}" != "0" ]; then
    die "l'admin ${ADMIN_ADDR} ha nonce ${ADMIN_NONCE} ma nessun registro a ${COMPUTED_ADDR}: indirizzi non deterministici. Ricrea la chain di sviluppo (docker compose down -v)."
  fi

  log "Deploy di verifier (${ZKTLS_MODE}) + CertificateRegistry su Besu (gasPrice=0)..."
  forge script script/Deploy.s.sol:DeployScript \
    --offline \
    --rpc-url "${BESU_RPC_URL}" \
    --broadcast \
    --legacy \
    --gas-price 0 \
    --with-gas-price 0

  DEPLOYED_CODE="$(chain_read code "${TARGET_ADDR}")"
  if [ "${DEPLOYED_CODE}" = "0x" ]; then
    die "bytecode assente all'indirizzo atteso ${TARGET_ADDR}."
  fi
  log "CertificateRegistry deployato con successo a ${TARGET_ADDR} (ADMIN=${ADMIN_ADDR})."
fi

HAS_ADMIN="$(chain_read call "${TARGET_ADDR}" 'hasRole(bytes32,address)(bool)' "${DEFAULT_ADMIN_ROLE}" "${ADMIN_ADDR}")"
if [ "${HAS_ADMIN}" != "true" ]; then
  die "${ADMIN_ADDR} non ha DEFAULT_ADMIN_ROLE su ${TARGET_ADDR}: la chain e' stata creata con un deployer precedente. Ricreala (docker compose down -v) e rilancia ./deploy/scripts/setup.sh; nessun dato e' stato cancellato."
fi

# --- Verifier: allineamento a ZKTLS_MODE / ZK_NOTARY_ADDRESS ---------------------------------------------------------

STATUS="$(verifier_status)"
if [ "${STATUS}" != "match" ]; then
  log "Verifier attivo non coerente con ZKTLS_MODE=${ZKTLS_MODE}: deploy del nuovo verifier e setZKVerifier..."
  if [ "${ZKTLS_MODE}" = "noir" ]; then
    SYNC_SCRIPT="script/DeployNoir.s.sol:DeployNoirScript"
  else
    SYNC_SCRIPT="script/Deploy.s.sol:DeployScript"
  fi
  forge script "${SYNC_SCRIPT}" \
    --sig 'syncVerifier(address)' "${TARGET_ADDR}" \
    --offline \
    --rpc-url "${BESU_RPC_URL}" \
    --broadcast \
    --legacy \
    --gas-price 0 \
    --with-gas-price 0

  STATUS="$(verifier_status)"
  [ "${STATUS}" = "match" ] || die "dopo setZKVerifier il verifier attivo di ${TARGET_ADDR} non corrisponde a ZKTLS_MODE=${ZKTLS_MODE}."
fi
log "Verifier attivo coerente con ZKTLS_MODE=${ZKTLS_MODE}."

if [ -n "${REGISTRY_ADDRESS_FILE}" ]; then
  reg_dir="$(dirname "${REGISTRY_ADDRESS_FILE}")"
  if [ -d "${reg_dir}" ] && [ -w "${reg_dir}" ]; then
    printf '%s\n' "${TARGET_ADDR}" >"${REGISTRY_ADDRESS_FILE}"
  else
    log "ATTENZIONE: ${reg_dir} non scrivibile, ${REGISTRY_ADDRESS_FILE} non aggiornato."
  fi
fi
