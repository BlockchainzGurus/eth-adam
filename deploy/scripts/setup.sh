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
  python3 - "${1:-${DEV_SEED}}" "${2:-}" <<'PY'
import hashlib, json, sys

ARG = sys.argv[1]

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
        digest = hashlib.sha256(f"{ARG}:{label}:{ctr}".encode("utf-8")).digest()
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

if ARG == "--revoker-addr-from-env-file":
    import pathlib, re
    content = pathlib.Path(sys.argv[2]).read_text()
    m = re.search(r"^REVOKER_SIGNER_PRIVATE_KEY=(.*)$", content, re.MULTILINE)
    if not m:
        sys.exit(1)
    raw = m.group(1).strip()
    if len(raw) >= 2 and raw[0] == raw[-1] and raw[0] in "\"'":
        raw = raw[1:-1]
    if len(raw) != 66 or not raw.startswith("0x"):
        sys.exit(1)
    priv = int(raw[2:], 16)
    if not (1 <= priv < N):
        sys.exit(1)
    x, y = scalar_mul(priv, G)
    pub_bytes = x.to_bytes(32, "big") + y.to_bytes(32, "big")
    print(to_checksum_address(keccak256(pub_bytes)[12:]))
    sys.exit(0)

validators = [derive_keypair(f"besu-validator-{i}") for i in range(1, 5)]
oracle = derive_keypair("oracle-signer")
revoker = derive_keypair("revoker-signer")
admin = derive_keypair("admin-signer")
zk_notary = derive_keypair("zk-notary-signer")
# Il registro è deployato da `admin` (DEFAULT_ADMIN_ROLE) a nonce=1 (nonce=0 = verifier ZK).
registry_addr = compute_create_address(admin["addr_bytes_hex"], 1)
# Vecchio schema (prima della separazione dei privilegi): registro deployato da `oracle`.
legacy_registry_addr = compute_create_address(oracle["addr_bytes_hex"], 1)

print(json.dumps({
    "validators": validators,
    "oracle": oracle,
    "revoker": revoker,
    "admin": admin,
    "zk_notary": zk_notary,
    "registry_address": registry_addr,
    "legacy_registry_address": legacy_registry_addr,
    "bootnode_enode": f"enode://{validators[0]['pub_raw']}@besu-node-1:30303",
}))
PY
}

DEV_MATERIAL_JSON="$(derive_dev_material)"

# 1. Genera deploy/.env se assente; se presente lo migra senza toccare i segreti già compilati
#    (ensure/put aggiornano solo valori vuoti, placeholder CHANGE_ME_* o valori derivati dal vecchio schema).
rand_hex() { openssl rand -hex "$1"; }
if [[ ! -f "${ENV_FILE}" ]]; then
  echo "[1/5] Creazione ${ENV_FILE} da .env.example..."
  (umask 077 && cp "${DEPLOY_DIR}/.env.example" "${ENV_FILE}")
  ENV_MODE="new"
  ENV_RANDOM=("$(rand_hex 16)" "$(rand_hex 16)" "$(rand_hex 16)" "$(rand_hex 16)" "$(rand_hex 32)" "$(rand_hex 32)")
else
  echo "[1/5] ${ENV_FILE} già presente, aggiorno eventuali chiavi/variabili mancanti..."
  ENV_MODE="update"
  ENV_RANDOM=()
fi
python3 - "${ENV_FILE}" "${ENV_MODE}" "${DEV_MATERIAL_JSON}" "${ENV_RANDOM[@]}" <<'PY'
import json, pathlib, re, secrets, sys

env_path, mode, mat_json = sys.argv[1:4]
rand = sys.argv[4:]
mat = json.loads(mat_json)
p = pathlib.Path(env_path)
txt = p.read_text()
notes = []
ZERO_ADDR = "0x" + "0" * 40


def get(content, key):
    m = re.search(rf"^{re.escape(key)}=(.*)$", content, re.MULTILINE)
    if m is None:
        return None
    val = m.group(1).strip()
    if len(val) >= 2 and val[0] == val[-1] and val[0] in "\"'":
        val = val[1:-1]
    return val


def put(content, key, value):
    pattern = re.compile(rf"^{re.escape(key)}=.*$", re.MULTILINE)
    line = f"{key}={value}"
    if pattern.search(content):
        return pattern.sub(lambda _m: line, content, count=1)
    sep = "" if content.endswith("\n") else "\n"
    return f"{content}{sep}{line}\n"


def ensure(content, key, value, placeholder=""):
    """Scrive `key` solo se assente, vuota o uguale al placeholder: non tocca mai valori già compilati."""
    cur = get(content, key)
    if cur is None or cur == "" or (placeholder and cur == placeholder):
        return put(content, key, value)
    return content


def is_zero(addr):
    return addr is None or addr == "" or addr.lower() == ZERO_ADDR


def sync_pair(content, label, key_var, addr_var, derived, key_placeholder, defer_custom_addr=False):
    """Allinea (chiave privata, indirizzo) alla coppia derivata dal seed di sviluppo.

    La coppia viene scritta solo se entrambi i valori sono vuoti, placeholder o già uguali
    ai valori derivati. Se uno dei due è personalizzato, nessuno dei due viene modificato.
    Ritorna (contenuto, True se la coppia è quella derivata).
    """
    key = get(content, key_var)
    addr = get(content, addr_var)
    key_ok = key is None or key == "" or key == key_placeholder or key.lower() == derived["priv"].lower()
    addr_ok = is_zero(addr) or addr.lower() == derived["addr"].lower()
    if key_ok and addr_ok:
        return put(put(content, key_var, derived["priv"]), addr_var, derived["addr"]), True
    key_missing = key is None or key == "" or key == key_placeholder
    if defer_custom_addr and not key_missing and is_zero(addr) and re.fullmatch(r"0x[0-9a-fA-F]{64}", key):
        return content, False
    if key_missing or is_zero(addr):
        notes.append(
            f"ATTENZIONE: {label} personalizzato ma incompleto ({key_var}/{addr_var}): "
            "valori lasciati invariati, impostali entrambi e coerenti tra loro."
        )
    return content, False


if mode == "new":
    id_root, id_app, cert_root, cert_app, session_key, ip_salt = rand
    for placeholder, value in (
        ("CHANGE_ME_IDENTITY_ROOT", id_root),
        ("CHANGE_ME_IDENTITY_APP", id_app),
        ("CHANGE_ME_CERT_ROOT", cert_root),
        ("CHANGE_ME_CERT_APP", cert_app),
        ("CHANGE_ME_SESSION_SIGNING_KEY", session_key),
        ("CHANGE_ME_AUDIT_IP_SALT", ip_salt),
    ):
        txt = txt.replace(placeholder, value)

# Migrazione di .env esistenti: se SESSION_SIGNING_KEY o AUDIT_IP_SALT mancano, sono vuote o placeholder,
# genera chiavi casuali (altrimenti auth rifiuta di avviarsi).
for key, placeholder in (
    ("SESSION_SIGNING_KEY", "CHANGE_ME_SESSION_SIGNING_KEY"),
    ("AUDIT_IP_SALT", "CHANGE_ME_AUDIT_IP_SALT"),
):
    cur = get(txt, key)
    if cur is None or cur == "" or cur == placeholder:
        txt = put(txt, key, secrets.token_hex(32))
        notes.append(f"{key} mancante o placeholder: generata nuova chiave casuale.")

# Coppie (chiave privata, indirizzo): admin (solo contract-deployer), oracle, revoker (solo monitor), notary (solo zk-notary).
txt, admin_derived = sync_pair(txt, "admin", "ADMIN_SIGNER_PRIVATE_KEY", "ADMIN_ADDRESS", mat["admin"], "CHANGE_ME_ADMIN_ETH_KEY")
txt, _ = sync_pair(txt, "oracle", "ORACLE_SIGNER_PRIVATE_KEY", "ORACLE_ADDRESS", mat["oracle"], "CHANGE_ME_ORACLE_ETH_KEY")
txt, _ = sync_pair(txt, "revoker", "REVOKER_SIGNER_PRIVATE_KEY", "REVOKER_ADDRESS", mat["revoker"], "CHANGE_ME_REVOKER_ETH_KEY", defer_custom_addr=True)
txt, _ = sync_pair(txt, "zk-notary", "ZK_NOTARY_PRIVATE_KEY", "ZK_NOTARY_ADDRESS", mat["zk_notary"], "CHANGE_ME_ZK_NOTARY_ETH_KEY")
txt = ensure(txt, "BESU_BOOTNODE_ENODE", mat["bootnode_enode"], "CHANGE_ME_BESU_BOOTNODE_ENODE")
txt = ensure(txt, "ZK_NOTARY_URL", "https://zk-notary:8443")
txt = ensure(txt, "BESU_RPC_FALLBACK_URL", "http://besu-node-2:8545")

# Indirizzo del registro: CREATE nonce=1 di ADMIN_ADDRESS. I .env creati con il vecchio schema
# contengono quello derivato da oracle: va riscritto, altrimenti UI e monitor leggerebbero un indirizzo vuoto.
registry = get(txt, "CERTIFICATE_REGISTRY_ADDRESS")
if registry is not None and registry.lower() == mat["registry_address"].lower():
    pass
elif not admin_derived:
    notes.append(
        "ATTENZIONE: ADMIN_SIGNER_PRIVATE_KEY/ADMIN_ADDRESS personalizzati: CERTIFICATE_REGISTRY_ADDRESS non modificato. "
        "Deve coincidere con l'indirizzo CREATE (nonce=1) di ADMIN_ADDRESS, altrimenti contract-deployer termina con errore."
    )
elif is_zero(registry):
    txt = put(txt, "CERTIFICATE_REGISTRY_ADDRESS", mat["registry_address"])
elif registry.lower() == mat["legacy_registry_address"].lower():
    txt = put(txt, "CERTIFICATE_REGISTRY_ADDRESS", mat["registry_address"])
    notes.append(
        "CERTIFICATE_REGISTRY_ADDRESS aggiornato: il vecchio valore derivava da oracle, ora il registro è deployato da admin. "
        "Se avevi già avviato lo stack, la chain di sviluppo persistita nei volumi Docker va ricreata "
        "(docker compose ... down -v: cancella tutti i volumi di quel progetto Compose)."
    )
else:
    notes.append(
        f"ATTENZIONE: CERTIFICATE_REGISTRY_ADDRESS personalizzato, lasciato invariato. "
        f"L'indirizzo atteso per ADMIN_ADDRESS è {mat['registry_address']}: se differisce, contract-deployer termina con errore."
    )

# Valori di default cambiati: aggiorna solo se coincidono con il vecchio default, mai se personalizzati.
for key, old, new in (
    ("GEMINI_MODEL", "gemini-2.5-flash", "gemini-3.5-flash-lite"),
    ("POSTGRES_IMAGE", "postgres:19", "postgres:19.0"),
):
    if get(txt, key) == old:
        txt = put(txt, key, new)
        notes.append(f"{key} aggiornato: {old} -> {new}.")
txt = ensure(txt, "GEMINI_MODEL", "gemini-3.5-flash-lite")

for obsolete in ("ZK_PROVER_AUTH_KEY", "TLSNOTARY_IMAGE"):
    if get(txt, obsolete) is not None:
        notes.append(f"{obsolete} è obsoleta (non più usata da Compose): puoi rimuoverla da deploy/.env.")

p.write_text(txt)
for note in notes:
    print(f"  [!] {note}")
PY

# Se REVOKER_SIGNER_PRIVATE_KEY e' personalizzata e REVOKER_ADDRESS e' assente o zero,
# deriva REVOKER_ADDRESS dalla chiave personalizzata senza mai sovrascrivere la chiave privata.
REVOKER_NEEDS_DERIVE="$(python3 - "${ENV_FILE}" <<'PY'
import pathlib, re, sys
ZERO_ADDR = "0x" + "0" * 40
content = pathlib.Path(sys.argv[1]).read_text()
def get(key):
    m = re.search(rf"^{re.escape(key)}=(.*)$", content, re.MULTILINE)
    if m is None:
        return None
    val = m.group(1).strip()
    if len(val) >= 2 and val[0] == val[-1] and val[0] in "\"'":
        val = val[1:-1]
    return val
key = get("REVOKER_SIGNER_PRIVATE_KEY")
addr = get("REVOKER_ADDRESS")
if key and re.fullmatch(r"0x[0-9a-fA-F]{64}", key) and (addr is None or addr == "" or addr.lower() == ZERO_ADDR):
    print("yes")
PY
)"
if [[ "${REVOKER_NEEDS_DERIVE}" == "yes" ]]; then
  DERIVED_REVOKER_ADDR="$(derive_dev_material --revoker-addr-from-env-file "${ENV_FILE}")"
  python3 - "${ENV_FILE}" "${DERIVED_REVOKER_ADDR}" <<'PY'
import pathlib, re, sys
p = pathlib.Path(sys.argv[1])
addr = sys.argv[2]
txt = p.read_text()
pattern = re.compile(r"^REVOKER_ADDRESS=.*$", re.MULTILINE)
line = f"REVOKER_ADDRESS={addr}"
if pattern.search(txt):
    txt = pattern.sub(lambda _m: line, txt, count=1)
else:
    sep = "" if txt.endswith("\n") else "\n"
    txt = f"{txt}{sep}{line}\n"
p.write_text(txt)
PY
  echo "  [!] REVOKER_ADDRESS derivato dalla chiave personalizzata REVOKER_SIGNER_PRIVATE_KEY (chiave lasciata invariata)."
fi
chmod 600 "${ENV_FILE}"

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

# 3. Genera chiavi Ed25519 isolate per la firma delle attestazioni (AC-EXT-CERT-02).
# Ogni analizzatore e sbom-gen montano solo keys/<nome>/ (chiave privata propria);
# oracle, monitor e zk-notary montano solo keys/pub/ (sole chiavi pubbliche).
# La chiave secp256k1 del notary NON è più un file: zk-notary la legge da ZK_NOTARY_PRIVATE_KEY (.env).
echo "[3/5] Verifica chiavi Ed25519 (SAST / DAST / LLM / SBOM)..."
mkdir -p "${KEYS_DIR}/pub"
chmod 755 "${KEYS_DIR}/pub"
for analyzer in sast dast llm sbom; do
  ANALYZER_KEY_DIR="${KEYS_DIR}/${analyzer}"
  PRIVATE_KEY="${ANALYZER_KEY_DIR}/${analyzer}.key"
  PUBLIC_KEY="${KEYS_DIR}/pub/${analyzer}.pub"
  mkdir -p "${ANALYZER_KEY_DIR}"
  if [[ ! -f "${PRIVATE_KEY}" ]]; then
    openssl genpkey -algorithm ed25519 -out "${PRIVATE_KEY}"
  fi
  # La chiave pubblica si deriva SEMPRE dalla privata: se manca (o non è coerente) viene ricreata,
  # così nessun servizio (oracle, monitor, zk-notary) resta senza la chiave pubblica dell'analizzatore.
  EXPECTED_PUB="$(openssl pkey -in "${PRIVATE_KEY}" -pubout)"
  if [[ ! -f "${PUBLIC_KEY}" ]]; then
    printf '%s\n' "${EXPECTED_PUB}" >"${PUBLIC_KEY}"
  elif [[ "$(cat "${PUBLIC_KEY}")" != "${EXPECTED_PUB}" ]]; then
    echo "  [!] ${PUBLIC_KEY} non corrisponde a ${PRIVATE_KEY}: rigenerata dalla chiave privata."
    printf '%s\n' "${EXPECTED_PUB}" >"${PUBLIC_KEY}"
  fi
  chmod 755 "${ANALYZER_KEY_DIR}"
  chmod 644 "${PRIVATE_KEY}" "${PUBLIC_KEY}"
done

# Esporta in deploy/.env i 32 byte grezzi delle chiavi pubbliche Ed25519 (per ZKTLS_MODE=noir).
# Ogni esecuzione riallinea sempre ZK_{SAST,DAST,LLM,SBOM}_PUBLIC_KEY alle chiavi in deploy/keys/pub/.
python3 - "${ENV_FILE}" "${KEYS_DIR}/pub" <<'PY'
import pathlib, re, subprocess, sys

SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")
env_path = pathlib.Path(sys.argv[1])
pub_dir = pathlib.Path(sys.argv[2])
txt = env_path.read_text()

for name in ("sast", "dast", "llm", "sbom"):
    pub_file = pub_dir / f"{name}.pub"
    der = subprocess.check_output(
        ["openssl", "pkey", "-pubin", "-in", str(pub_file), "-outform", "DER"]
    )
    if len(der) != 44 or not der.startswith(SPKI_PREFIX):
        raise SystemExit(f"Errore: {pub_file} non e' una chiave pubblica Ed25519 SPKI valida (len={len(der)}).")
    raw_hex = "0x" + der[-32:].hex()
    key = f"ZK_{name.upper()}_PUBLIC_KEY"
    line = f"{key}={raw_hex}"
    pattern = re.compile(rf"^{re.escape(key)}=.*$", re.MULTILINE)
    if pattern.search(txt):
        txt = pattern.sub(lambda _m: line, txt, count=1)
    else:
        sep = "" if txt.endswith("\n") else "\n"
        txt = f"{txt}{sep}{line}\n"

env_path.write_text(txt)
PY
chmod 600 "${ENV_FILE}"

# Pulizia dei file orfani di vecchie versioni dello script. Vengono toccati SOLO i file regolari
# *.key / *.crt / *.pub / *.srl che stanno direttamente in deploy/certs/, deploy/keys/ e
# deploy/keys/zk-notary/ (la chiave PKCS#8 del vecchio notary-server). Mai deploy/certs-ca/,
# mai le sottocartelle per-servizio (certs/<svc>/, keys/{sast,dast,llm,sbom,pub}/), nessuna ricorsione.
# Viene eseguita dopo la verifica delle chiavi pubbliche, così non può lasciare un servizio senza chiave.
remove_orphans() {
  local dir file removed=0
  for dir in "${CERTS_DIR}" "${KEYS_DIR}" "${KEYS_DIR}/zk-notary"; do
    [[ -d "${dir}" && ! -L "${dir}" ]] || continue
    for file in "${dir}"/*.key "${dir}"/*.crt "${dir}"/*.pub "${dir}"/*.srl; do
      if [[ -f "${file}" && ! -L "${file}" ]]; then
        rm -f -- "${file}"
        echo "  - rimosso file orfano: ${file#"${ROOT_DIR}"/}"
        removed=$((removed + 1))
      fi
    done
  done
  # La cartella del vecchio notary-server si elimina solo se è rimasta vuota.
  if [[ -d "${KEYS_DIR}/zk-notary" && ! -L "${KEYS_DIR}/zk-notary" ]]; then
    if [[ -z "$(find "${KEYS_DIR}/zk-notary" -mindepth 1 -maxdepth 1 -print -quit)" ]]; then
      rmdir -- "${KEYS_DIR}/zk-notary"
      echo "  - rimossa cartella vuota: deploy/keys/zk-notary"
    else
      echo "  [!] deploy/keys/zk-notary contiene file inattesi, lasciata invariata."
    fi
  fi
  if [[ "${removed}" -eq 0 ]]; then
    echo "  nessun file orfano da rimuovere."
  fi
}
echo "[3/5] Pulizia file orfani (certs/*.*, keys/*.*, keys/zk-notary/)..."
remove_orphans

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
python3 - "${DEV_MATERIAL_JSON}" "${ENV_FILE}" <<'PY'
import json, pathlib, re, sys
mat = json.loads(sys.argv[1])
env_txt = pathlib.Path(sys.argv[2]).read_text()
m = re.search(r"^REVOKER_ADDRESS=(.*)$", env_txt, re.MULTILINE)
revoker_addr = m.group(1).strip().strip("\"'") if m else mat["revoker"]["addr"]
print(f"  - ADMIN_ADDRESS                : {mat['admin']['addr']} (DEFAULT_ADMIN_ROLE, solo contract-deployer)")
print(f"  - ORACLE_ADDRESS               : {mat['oracle']['addr']}")
print(f"  - REVOKER_ADDRESS              : {revoker_addr} (solo monitor riceve la chiave)")
print(f"  - ZK_NOTARY_ADDRESS            : {mat['zk_notary']['addr']} (solo zk-notary)")
print(f"  - CERTIFICATE_REGISTRY_ADDRESS : {mat['registry_address']} (CREATE nonce=1 di ADMIN_ADDRESS)")
print(f"  - BESU_BOOTNODE_ENODE          : {mat['bootnode_enode']}")
PY

echo ""
echo "[eth-adam] Setup completato."
echo "Nota: deploy/besu/genesis.json NON viene mai sovrascritto da setup.sh."
echo "Nota: le chiavi secp256k1 (admin, oracle, revoker, notary, validatori) derivano da un seed pubblico nel repository: valgono SOLO per lo sviluppo locale."
echo "Prossimi passi:"
if [[ "$(uname -s)" == "Darwin" ]]; then
  echo "  1) Avvia Shieldstral su Metal: ./deploy/scripts/run-shieldstral-macos.sh"
  echo "  2) Avvia lo stack (include deploy automatico CertificateRegistry.sol su Besu):"
  echo "     docker compose --env-file deploy/.env -f deploy/docker-compose.yml -f deploy/docker-compose.macos.yml up --build"
else
  echo "  - Con GPU NVIDIA CUDA: docker compose --env-file deploy/.env -f deploy/docker-compose.yml -f deploy/docker-compose.cuda.yml up --build"
  echo "  - Senza GPU:           docker compose --env-file deploy/.env -f deploy/docker-compose.yml up --build"
fi
