#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
DEPLOY_DIR="${ROOT_DIR}/deploy"
CA_DIR="${DEPLOY_DIR}/certs-ca"
CERTS_DIR="${DEPLOY_DIR}/certs"
KEYS_DIR="${DEPLOY_DIR}/keys"
BESU_NODES_DIR="${DEPLOY_DIR}/besu/nodes"
ENV_FILE="${DEPLOY_DIR}/.env"
DEV_SEED="eth-adam-local-dev-chain-13370-v1"

echo "[eth-adam] Setup ambiente cross-platform (macOS / Linux)..."

for bin in openssl docker python3; do
  if ! command -v "$bin" >/dev/null 2>&1; then
    echo "Errore: '$bin' non trovato nel PATH." >&2
    exit 1
  fi
done

mkdir -p "${CA_DIR}" "${CERTS_DIR}" "${KEYS_DIR}" "${BESU_NODES_DIR}"
chmod 700 "${CA_DIR}"
chmod 755 "${CERTS_DIR}" "${KEYS_DIR}"

# 0. Attiva gli hook Git nativi in .githooks/ (zero tool extra oltre a Docker)
if command -v git >/dev/null 2>&1 && [[ -d "${ROOT_DIR}/.git" ]]; then
  echo "[0/5] Attivazione Git hooks nativi (.githooks/)..."
  git -C "${ROOT_DIR}" config core.hooksPath .githooks
fi

# Deriva chiavi secp256k1 e indirizzi Ethereum deterministici da seed fisso dev (chainId: 13370).
# Usa esclusivamente stdlib Python 3 (secp256k1 + Keccak-256 originale con padding 0x01 + RLP CREATE nonce=1).
derive_dev_material() {
  python3 - "${DEV_SEED}" <<'PY'
import hashlib, json, sys

SEED = sys.argv[1]

# Parametri curva secp256k1
P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
G = (GX, GY)

def point_add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % P == 0:
            return None
        lam = (3 * x1 * x1 * pow(2 * y1, P - 2, P)) % P
    else:
        lam = ((y2 - y1) * pow(x2 - x1, P - 2, P)) % P
    x3 = (lam * lam - x1 - x2) % P
    y3 = (lam * (x1 - x3) - y1) % P
    return (x3, y3)

def scalar_mul(k, point):
    res = None
    addend = point
    while k:
        if k & 1:
            res = point_add(res, addend)
        addend = point_add(addend, addend)
        k >>= 1
    return res

# Keccak-256 originale (padding 0x01, NON NIST SHA3-256 0x06)
RC = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
]
RHO = [
    [0, 36, 3, 41, 18],
    [1, 44, 10, 45, 2],
    [62, 6, 43, 15, 61],
    [28, 55, 25, 21, 56],
    [27, 20, 39, 8, 14],
]
MASK64 = (1 << 64) - 1

def rotl64(x, n):
    return ((x << n) | (x >> (64 - n))) & MASK64 if n else x

def keccak_f1600(state):
    for rc in RC:
        c = [state[x][0] ^ state[x][1] ^ state[x][2] ^ state[x][3] ^ state[x][4] for x in range(5)]
        d = [c[(x - 1) % 5] ^ rotl64(c[(x + 1) % 5], 1) for x in range(5)]
        for x in range(5):
            for y in range(5):
                state[x][y] ^= d[x]
        b = [[0] * 5 for _ in range(5)]
        for x in range(5):
            for y in range(5):
                b[y][(2 * x + 3 * y) % 5] = rotl64(state[x][y], RHO[x][y])
        for x in range(5):
            for y in range(5):
                state[x][y] = b[x][y] ^ ((~b[(x + 1) % 5][y]) & b[(x + 2) % 5][y])
        state[0][0] ^= rc

def keccak256(data: bytes) -> bytes:
    rate = 136  # 1088 bits
    buf = bytearray(data)
    buf.append(0x01)
    while len(buf) % rate != 0:
        buf.append(0x00)
    buf[-1] |= 0x80
    state = [[0] * 5 for _ in range(5)]
    for off in range(0, len(buf), rate):
        block = buf[off:off + rate]
        for i in range(rate // 8):
            lane = int.from_bytes(block[i * 8:(i + 1) * 8], "little")
            state[i % 5][i // 5] ^= lane
        keccak_f1600(state)
    out = bytearray()
    for i in range(4):
        out.extend(state[i % 5][i // 5].to_bytes(8, "little"))
    return bytes(out)

def to_checksum_address(addr_bytes: bytes) -> str:
    hex_addr = addr_bytes.hex()
    digest = keccak256(hex_addr.encode("ascii")).hex()
    chars = []
    for ch, h in zip(hex_addr, digest):
        if ch in "abcdef" and int(h, 16) >= 8:
            chars.append(ch.upper())
        else:
            chars.append(ch)
    return "0x" + "".join(chars)

def derive_keypair(label: str):
    ctr = 0
    while True:
        digest = hashlib.sha256(f"{SEED}:{label}:{ctr}".encode("utf-8")).digest()
        priv = int.from_bytes(digest, "big")
        if 1 <= priv < N:
            break
        ctr += 1
    x, y = scalar_mul(priv, G)
    pub_bytes = x.to_bytes(32, "big") + y.to_bytes(32, "big")
    addr_bytes = keccak256(pub_bytes)[12:]
    return {
        "priv": "0x" + priv.to_bytes(32, "big").hex(),
        "pub": "0x" + pub_bytes.hex(),
        "pub_raw": pub_bytes.hex(),
        "addr_bytes_hex": addr_bytes.hex(),
        "addr": to_checksum_address(addr_bytes),
    }

def compute_create_address(sender_hex: str, nonce: int) -> str:
    sender = bytes.fromhex(sender_hex)
    if nonce == 0:
        nonce_rlp = b"\x80"
    elif nonce < 128:
        nonce_rlp = bytes([nonce])
    else:
        nb = nonce.to_bytes((nonce.bit_length() + 7) // 8, "big")
        nonce_rlp = bytes([0x80 + len(nb)]) + nb
    payload = b"\x94" + sender + nonce_rlp
    rlp_list = bytes([0xC0 + len(payload)]) + payload
    return to_checksum_address(keccak256(rlp_list)[12:])

validators = [derive_keypair(f"besu-validator-{i}") for i in range(1, 5)]
oracle = derive_keypair("oracle-signer")
revoker = derive_keypair("revoker-signer")
zk_notary = derive_keypair("zk-notary-signer")
registry_addr = compute_create_address(oracle["addr_bytes_hex"], 1)

print(json.dumps({
    "validators": validators,
    "oracle": oracle,
    "revoker": revoker,
    "zk_notary": zk_notary,
    "registry_address": registry_addr,
    "bootnode_enode": f"enode://{validators[0]['pub_raw']}@besu-node-1:30303",
}))
PY
}

DEV_MATERIAL_JSON="$(derive_dev_material)"

# 1. Genera deploy/.env se assente (o aggiorna placeholder/nuove variabili senza sovrascrivere segreti random)
rand_hex() { openssl rand -hex "$1"; }
if [[ ! -f "${ENV_FILE}" ]]; then
  echo "[1/5] Creazione ${ENV_FILE} da .env.example..."
  cp "${DEPLOY_DIR}/.env.example" "${ENV_FILE}"
  python3 - "${ENV_FILE}" \
    "$(rand_hex 16)" \
    "$(rand_hex 16)" \
    "$(rand_hex 16)" \
    "$(rand_hex 16)" \
    "$(rand_hex 32)" \
    "$(rand_hex 32)" \
    "$(rand_hex 32)" \
    "${DEV_MATERIAL_JSON}" <<'PY'
import json, pathlib, sys
(
    env_path,
    id_root,
    id_app,
    cert_root,
    cert_app,
    session_key,
    ip_salt,
    zk_auth_key,
    mat_json,
) = sys.argv[1:]
mat = json.loads(mat_json)
p = pathlib.Path(env_path)
txt = p.read_text()
txt = txt.replace("CHANGE_ME_IDENTITY_ROOT", id_root)
txt = txt.replace("CHANGE_ME_IDENTITY_APP", id_app)
txt = txt.replace("CHANGE_ME_CERT_ROOT", cert_root)
txt = txt.replace("CHANGE_ME_CERT_APP", cert_app)
txt = txt.replace("CHANGE_ME_SESSION_SIGNING_KEY", session_key)
txt = txt.replace("CHANGE_ME_AUDIT_IP_SALT", ip_salt)
txt = txt.replace("CHANGE_ME_ZK_PROVER_AUTH_KEY", zk_auth_key)
txt = txt.replace("CHANGE_ME_ORACLE_ETH_KEY", mat["oracle"]["priv"])
txt = txt.replace("CHANGE_ME_REVOKER_ETH_KEY", mat["revoker"]["priv"])
txt = txt.replace("CHANGE_ME_BESU_BOOTNODE_ENODE", mat["bootnode_enode"])
txt = txt.replace(
    "CERTIFICATE_REGISTRY_ADDRESS=0x0000000000000000000000000000000000000000",
    f"CERTIFICATE_REGISTRY_ADDRESS={mat['registry_address']}",
)
txt = txt.replace(
    "ZK_NOTARY_ADDRESS=0x0000000000000000000000000000000000000000",
    f"ZK_NOTARY_ADDRESS={mat['zk_notary']['addr']}",
)
p.write_text(txt)
PY
  chmod 600 "${ENV_FILE}"
else
  echo "[1/5] ${ENV_FILE} già presente, aggiorno eventuali chiavi/variabili mancanti..."
  python3 - "${ENV_FILE}" "$(rand_hex 32)" "${DEV_MATERIAL_JSON}" <<'PY'
import json, pathlib, re, sys

env_path, zk_auth_key, mat_json = sys.argv[1:]
mat = json.loads(mat_json)
p = pathlib.Path(env_path)
txt = p.read_text()

def ensure_kv(content: str, key: str, value: str, placeholder: str = "") -> str:
    pattern = re.compile(rf"^{re.escape(key)}=.*$", re.MULTILINE)
    m = pattern.search(content)
    if not m:
        sep = "" if content.endswith("\n") else "\n"
        return f"{content}{sep}{key}={value}\n"
    cur = m.group(0).split("=", 1)[1].strip()
    if not cur or (placeholder and cur == placeholder):
        return pattern.sub(f"{key}={value}", content, count=1)
    return content

zero_addr = "0x0000000000000000000000000000000000000000"
txt = ensure_kv(txt, "ZK_PROVER_AUTH_KEY", zk_auth_key, "CHANGE_ME_ZK_PROVER_AUTH_KEY")
txt = ensure_kv(txt, "TLSNOTARY_IMAGE", "ghcr.io/tlsnotary/tlsn/notary-server:v0.1.0-alpha.12")
txt = ensure_kv(txt, "ZK_NOTARY_URL", "https://zk-notary:8443")
txt = ensure_kv(txt, "ZK_NOTARY_ADDRESS", mat["zk_notary"]["addr"], zero_addr)
txt = ensure_kv(txt, "ORACLE_SIGNER_PRIVATE_KEY", mat["oracle"]["priv"], "CHANGE_ME_ORACLE_ETH_KEY")
txt = ensure_kv(txt, "REVOKER_SIGNER_PRIVATE_KEY", mat["revoker"]["priv"], "CHANGE_ME_REVOKER_ETH_KEY")
txt = ensure_kv(txt, "BESU_BOOTNODE_ENODE", mat["bootnode_enode"], "CHANGE_ME_BESU_BOOTNODE_ENODE")
txt = ensure_kv(txt, "CERTIFICATE_REGISTRY_ADDRESS", mat["registry_address"], zero_addr)
p.write_text(txt)
PY
  chmod 600 "${ENV_FILE}"
fi

# 2. Genera CA interna (isolata in certs-ca/, mai montata nei container) e certificati mTLS per-servizio
if [[ ! -f "${CA_DIR}/ca.crt" ]]; then
  echo "[2/5] Generazione CA interna..."
  openssl req -x509 -newkey rsa:4096 -days 365 -nodes \
    -keyout "${CA_DIR}/ca.key" \
    -out "${CA_DIR}/ca.crt" \
    -subj "/CN=eth-adam-internal-ca" >/dev/null 2>&1
fi
chmod 700 "${CA_DIR}"
[[ -f "${CA_DIR}/ca.key" ]] && chmod 600 "${CA_DIR}/ca.key"
[[ -f "${CA_DIR}/ca.crt" ]] && chmod 644 "${CA_DIR}/ca.crt"

echo "[2/5] Verifica certificati mTLS per-servizio..."
SERVICES=(
  gateway auth verifier sbom-gen sast-analyzer dast-analyzer
  llm-analyzer oracle monitor zk-prover zk-notary identity-db certificate-db
)

for svc in "${SERVICES[@]}"; do
  SVC_CERT_DIR="${CERTS_DIR}/${svc}"
  if [[ ! -f "${SVC_CERT_DIR}/${svc}.crt" ]]; then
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
  fi
  chmod 755 "${SVC_CERT_DIR}"
  chmod 644 "${SVC_CERT_DIR}/ca.crt" "${SVC_CERT_DIR}/${svc}.crt" "${SVC_CERT_DIR}/${svc}.key"
done
rm -f "${CA_DIR}/ca.srl"

# 3. Genera chiavi Ed25519 isolate per la firma delle attestazioni (AC-EXT-CERT-02)
#    e chiave secp256k1 PKCS#8 PEM deterministica per il notary TLSNotary ufficiale.
# Ogni analizzatore monta solo keys/<analyzer>/ (chiave privata propria);
# oracle e monitor montano solo keys/pub/ (sole chiavi pubbliche);
# zk-notary monta solo keys/zk-notary/ (chiave privata PKCS#8 secp256k1).
echo "[3/5] Verifica chiavi Ed25519 (SAST / DAST / LLM) e chiave secp256k1 PKCS#8 (zk-notary)..."
mkdir -p "${KEYS_DIR}/pub" "${KEYS_DIR}/zk-notary"
chmod 755 "${KEYS_DIR}/pub" "${KEYS_DIR}/zk-notary"
for analyzer in sast dast llm; do
  ANALYZER_KEY_DIR="${KEYS_DIR}/${analyzer}"
  mkdir -p "${ANALYZER_KEY_DIR}"
  if [[ ! -f "${ANALYZER_KEY_DIR}/${analyzer}.key" ]]; then
    openssl genpkey -algorithm ed25519 -out "${ANALYZER_KEY_DIR}/${analyzer}.key"
    openssl pkey -in "${ANALYZER_KEY_DIR}/${analyzer}.key" -pubout -out "${KEYS_DIR}/pub/${analyzer}.pub"
  fi
  chmod 755 "${ANALYZER_KEY_DIR}"
  chmod 644 "${ANALYZER_KEY_DIR}/${analyzer}.key" "${KEYS_DIR}/pub/${analyzer}.pub"
done

python3 - "${KEYS_DIR}/zk-notary/notary.key" "${DEV_MATERIAL_JSON}" <<'PY'
import base64, json, os, pathlib, sys

def der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    nb = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(nb)]) + nb

def der_tlv(tag: int, value: bytes) -> bytes:
    return bytes([tag]) + der_len(len(value)) + value

key_path = pathlib.Path(sys.argv[1])
mat = json.loads(sys.argv[2])
priv_hex = mat["zk_notary"]["priv"].removeprefix("0x")
pub_raw_hex = mat["zk_notary"]["pub"].removeprefix("0x")

priv_bytes = bytes.fromhex(priv_hex)
pub_raw = bytes.fromhex(pub_raw_hex)
if len(priv_bytes) != 32:
    raise ValueError(f"Expected 32-byte secp256k1 private key, got {len(priv_bytes)}")
if len(pub_raw) != 64:
    raise ValueError(f"Expected 64-byte raw secp256k1 public key, got {len(pub_raw)}")
pub_uncompressed = b"\x04" + pub_raw

# RFC 5915 ECPrivateKey
ec_private_key = der_tlv(
    0x30,
    der_tlv(0x02, b"\x01")
    + der_tlv(0x04, priv_bytes)
    + der_tlv(0xA1, der_tlv(0x03, b"\x00" + pub_uncompressed)),
)

# RFC 5958 PrivateKeyInfo with AlgorithmIdentifier = { id-ecPublicKey, secp256k1 }
oid_ec_public_key = bytes.fromhex("06072a8648ce3d0201")
oid_secp256k1 = bytes.fromhex("06052b8104000a")
alg_id = der_tlv(0x30, oid_ec_public_key + oid_secp256k1)
pkcs8_der = der_tlv(
    0x30,
    der_tlv(0x02, b"\x00")
    + alg_id
    + der_tlv(0x04, ec_private_key),
)

b64 = base64.b64encode(pkcs8_der).decode("ascii")
lines = [b64[i : i + 64] for i in range(0, len(b64), 64)]
pem = "-----BEGIN PRIVATE KEY-----\n" + "\n".join(lines) + "\n-----END PRIVATE KEY-----\n"

key_path.parent.mkdir(parents=True, exist_ok=True)
if not key_path.exists() or key_path.read_text() != pem:
    key_path.write_text(pem)
os.chmod(key_path.parent, 0o755)
os.chmod(key_path, 0o644)
PY

# 4. Scrive in modo deterministico e idempotente le 4 chiavi validatori QBFT Hyperledger Besu
#    SENZA mai sovrascrivere deploy/besu/genesis.json (tracciato da Git).
echo "[4/5] Allineamento chiavi deterministiche validatori Besu QBFT (4 nodi)..."
python3 - "${BESU_NODES_DIR}" "${DEV_MATERIAL_JSON}" <<'PY'
import json, os, pathlib, sys

nodes_dir = pathlib.Path(sys.argv[1])
mat = json.loads(sys.argv[2])
for idx, val in enumerate(mat["validators"], start=1):
    d = nodes_dir / f"node-{idx}"
    d.mkdir(parents=True, exist_ok=True)
    key_file = d / "key"
    pub_file = d / "key.pub"
    key_file.write_text(val["priv"])
    pub_file.write_text(val["pub"])
    os.chmod(key_file, 0o600)
    os.chmod(pub_file, 0o644)
PY

# 5. Stampa riepilogo indirizzi deterministici (senza esporre chiavi private)
echo "[5/5] Riepilogo indirizzi deterministici (chainId 13370):"
python3 - "${DEV_MATERIAL_JSON}" <<'PY'
import json, sys
mat = json.loads(sys.argv[1])
print(f"  - ORACLE_ADDRESS               : {mat['oracle']['addr']}")
print(f"  - REVOKER_ADDRESS              : {mat['revoker']['addr']}")
print(f"  - ZK_NOTARY_ADDRESS            : {mat['zk_notary']['addr']}")
print(f"  - CERTIFICATE_REGISTRY_ADDRESS : {mat['registry_address']} (CREATE nonce=1)")
print(f"  - BESU_BOOTNODE_ENODE          : {mat['bootnode_enode']}")
PY

echo ""
echo "[eth-adam] Setup completato."
echo "Nota: deploy/besu/genesis.json NON viene mai sovrascritto da setup.sh."
echo "Prossimi passi:"
if [[ "$(uname -s)" == "Darwin" ]]; then
  echo "  1) Avvia Shieldstral su Metal: ./deploy/scripts/run-shieldstral-macos.sh"
  echo "  2) Avvia lo stack (include deploy automatico CertificateRegistry.sol su Besu):"
  echo "     docker compose --env-file deploy/.env -f deploy/docker-compose.yml -f deploy/docker-compose.macos.yml up --build"
else
  echo "  - Con GPU NVIDIA CUDA: docker compose --env-file deploy/.env -f deploy/docker-compose.yml -f deploy/docker-compose.cuda.yml up --build"
  echo "  - Senza GPU:           docker compose --env-file deploy/.env -f deploy/docker-compose.yml up --build"
fi
