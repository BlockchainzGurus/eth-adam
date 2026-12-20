#!/usr/bin/env bash
set -euo pipefail

# Verifica negativa ("cheating prover") in una directory temporanea:
#   1. Tutti i 7 siti non vincolati di zkpassport/sha512 v0.2.0 (encoding.nr):
#      il controllo non alterato DEVE passare con il digest SHA-512 corretto;
#      ogni singolo mutante DEVE essere rifiutato.
#   2. Scomposizione dello scalare in noir-edwards-bignum v0.1.0-alpha.4:
#      get_wnaf_slices(x) accettato (output true);
#      get_wnaf_slices(x + 1) rifiutato.
#   3. Opzionale --with-a2: controprova su noir-edwards-bignum v0.1.0-alpha.2
#      che mostra che get_wnaf_slices(x + 1) VIENE ACCETTATO (output false).

WITH_A2=0
for arg in "$@"; do
  case "$arg" in
    --with-a2) WITH_A2=1 ;;
    -h | --help)
      echo "Uso: $0 [--with-a2]" >&2
      exit 0
      ;;
    *)
      echo "Argomento sconosciuto: $arg" >&2
      exit 2
      ;;
  esac
done

if ! command -v nargo >/dev/null 2>&1; then
  echo "Errore: nargo non trovato nel PATH" >&2
  exit 1
fi
if ! command -v python3 >/dev/null 2>&1; then
  echo "Errore: python3 non trovato nel PATH" >&2
  exit 1
fi

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

NARGO_CACHE="${NARGO_HOME:-${HOME}/.nargo}"

fetch_lib() {
  local repo="$1"
  local tag="$2"
  local dst="$3"
  local org_name
  org_name="$(basename "$(dirname "$repo")")"
  local pkg_name
  pkg_name="$(basename "$repo")"
  local cached="${NARGO_CACHE}/github.com/${org_name}/${pkg_name}/${tag}"
  if [ -d "$cached" ]; then
    cp -a "$cached" "$dst"
    rm -rf "$dst/.git" "$dst/target"
  else
    git clone --depth 1 --branch "$tag" "https://github.com/${repo}.git" "$dst" >/dev/null 2>&1
    rm -rf "$dst/.git"
  fi
}

echo "[cheating-prover] Recupero sha512 v0.2.0 e noir-edwards-bignum v0.1.0-alpha.4..."
fetch_lib "zkpassport/sha512" "v0.2.0" "$TMP/sha512-src"
fetch_lib "willemolding/noir-edwards-bignum" "v0.1.0-alpha.4" "$TMP/eb-a4-src"
fetch_lib "noir-lang/noir-bignum" "v0.10.0" "$TMP/bignum-src"

if [ "$WITH_A2" -eq 1 ]; then
  echo "[cheating-prover] Recupero noir-edwards-bignum v0.1.0-alpha.2 (controprova)..."
  fetch_lib "willemolding/noir-edwards-bignum" "v0.1.0-alpha.2" "$TMP/eb-a2-src"
fi

echo "[cheating-prover] Test 1: 7 siti in zkpassport/sha512 v0.2.0 (encoding.nr)..."
python3 - "$TMP" <<'PY'
import concurrent.futures
import hashlib
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

tmp = Path(sys.argv[1])
sha_src = tmp / "sha512-src"
src = (sha_src / "src" / "encoding.nr").read_text(encoding="utf-8")

widths = {
    "w": [1, 5, 1, 1, 8, 3, 8, 8, 8, 9, 9, 3],
    "e": [8, 6, 4, 6, 8, 9, 7, 8, 8],
    "a": [8, 8, 8, 4, 6, 5, 9, 8, 8],
    "x": [10] * 13,
}
sites = [
    ("w", "__decompose_witness(w)", 0),
    ("e", "__decompose_e(e)", 0),
    ("a", "__decompose_a(a)", 0),
] + [
    ("x", f"__split_into_base4_5bit_slices({v})", occ)
    for v, occ in (
        ("encoded", 0),
        ("two_e_plus_g", 0),
        ("e_plus_f", 0),
        ("encoded", 1),
    )
]
cheat_helper = """
unconstrained fn cheat<let N: u32>(s: [u32; N], i: u32, unit: u32) -> [u32; N] {
    let mut r = s;
    if s[i + 1] != 0 { r[i] += unit; r[i + 1] -= 1; }
    r
}
"""

msg_bytes = bytes((i * 37 + 11) % 256 for i in range(100))
expected_digest = list(hashlib.sha512(msg_bytes).digest())
prover_toml = "m = [" + ", ".join(str(b) for b in msg_bytes) + "]\n"
nargo_toml = (
    '[package]\nname = "m"\ntype = "bin"\nauthors = [""]\n'
    '[dependencies]\nsha512 = { path = "../sha512" }\n'
)
main_nr = (
    "fn main(m: [u8; 100]) -> pub [u8; 64] { "
    "sha512::sha512::sha512_var(BoundedVec::from_parts(m, 100)) }\n"
)


def make_case(name: str, encoding_text: str) -> Path:
    d = tmp / "mut" / name
    shutil.copytree(sha_src, d / "sha512")
    (d / "sha512" / "src" / "encoding.nr").write_text(encoding_text, encoding="utf-8")
    m_dir = d / "m"
    (m_dir / "src").mkdir(parents=True)
    (m_dir / "Nargo.toml").write_text(nargo_toml, encoding="utf-8")
    (m_dir / "src" / "main.nr").write_text(main_nr, encoding="utf-8")
    (m_dir / "Prover.toml").write_text(prover_toml, encoding="utf-8")
    return m_dir


def run_case(name: str, m_dir: Path) -> tuple[str, int, str]:
    proc = subprocess.run(
        ["nargo", "execute", "--silence-warnings"],
        cwd=m_dir,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        check=False,
    )
    return name, proc.returncode, proc.stdout


def parse_output_bytes(out: str) -> list[int] | None:
    m = re.search(r"Circuit output:\s*\[([^\]]+)\]", out)
    if not m:
        return None
    vals = []
    for tok in m.group(1).split(","):
        tok = tok.strip()
        vals.append(int(tok, 16) if tok.startswith("0x") else int(tok))
    return vals


ctrl_dir = make_case("control", src + cheat_helper)
_, rc, out = run_case("control", ctrl_dir)
if rc != 0:
    print("ERRORE: controllo SHA-512 fallito!", file=sys.stderr)
    print(out, file=sys.stderr)
    sys.exit(1)
got_digest = parse_output_bytes(out)
if got_digest != expected_digest:
    print("ERRORE: digest SHA-512 del controllo non corrisponde!", file=sys.stderr)
    print("  atteso:  ", expected_digest, file=sys.stderr)
    print("  ottenuto:", got_digest, file=sys.stderr)
    sys.exit(1)
print(f"  [PASS] control -> ACCETTATO con digest SHA-512 corretto ({hashlib.sha512(msg_bytes).hexdigest()[:16]}...)")

mutants: list[tuple[str, Path]] = []
for n, (kind, call, occ) in enumerate(sites):
    pat = "unsafe { " + call + " }"
    positions = [m.start() for m in re.finditer(re.escape(pat), src)]
    if len(positions) <= occ:
        print(f"ERRORE: sito non trovato: {pat} occ={occ}", file=sys.stderr)
        sys.exit(1)
    for i, w in enumerate(widths[kind][:-1]):
        new = f"unsafe {{ cheat({call}, {i}, {1 << w}) }}"
        text = src[: positions[occ]] + new + src[positions[occ] + len(pat) :] + cheat_helper
        name = f"s{n}-{kind}-{i}"
        mutants.append((name, make_case(name, text)))

accepted: list[str] = []
workers = min(max(os.cpu_count() or 2, 1), 8)
with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
    futures = [ex.submit(run_case, name, d) for name, d in mutants]
    for fut in concurrent.futures.as_completed(futures):
        name, rc, out = fut.result()
        if rc == 0:
            accepted.append(name)
            print(f"  [FAIL] {name} -> ACCETTATO (atteso RIFIUTATO)", file=sys.stderr)

if accepted:
    print(f"ERRORE: {len(accepted)}/{len(mutants)} mutanti SHA-512 accettati!", file=sys.stderr)
    sys.exit(1)
print(f"  [PASS] tutti i {len(mutants)}/{len(mutants)} mutanti SHA-512 rifiutati")
PY

run_scalar_case() {
  local label="$1"
  local src_dir="$2"
  local cheat="$3"
  local d="$TMP/scal/$label"
  mkdir -p "$d/m/src"
  cp -a "$src_dir" "$d/lib"
  if [ "$cheat" -eq 1 ]; then
    sed -i 's/unsafe { get_wnaf_slices(x) }/unsafe { get_wnaf_slices(x + 1) }/' "$d/lib/src/scalar_field.nr"
  fi
  cat > "$d/m/Nargo.toml" <<EOF
[package]
name = "m"
type = "bin"
authors = [""]

[dependencies]
edwards_bignum = { path = "../lib" }
bignum = { path = "$TMP/bignum-src" }
EOF
  cat > "$d/m/src/main.nr" <<'EOF'
use edwards_bignum::{CurveTrait, ed25519::Ed25519, ScalarField};

// 5*B deve essere B+B+B+B+B: il valore restituito indica se il risultato e' corretto.
fn main(x: Field) -> pub bool {
    let b = Ed25519::one();
    let r = b.mul(ScalarField::<64>::from(x));
    let five = b.dbl().dbl() + b;
    (r.x == five.x) & (r.y == five.y)
}
EOF
  printf 'x = 5\n' > "$d/m/Prover.toml"
  (
    cd "$d/m"
    nargo execute --silence-warnings 2>&1
  )
}

echo "[cheating-prover] Test 2: scomposizione scalare noir-edwards-bignum v0.1.0-alpha.4..."
set +e
OUT_A4_OK="$(run_scalar_case "a4-onesto" "$TMP/eb-a4-src" 0)"
RC_A4_OK=$?
set -e
if [ "$RC_A4_OK" -ne 0 ] || ! grep -q "Circuit output: true" <<< "$OUT_A4_OK"; then
  echo "ERRORE: a4-onesto fallito o non ha restituito true (rc=$RC_A4_OK):" >&2
  echo "$OUT_A4_OK" >&2
  exit 1
fi
echo "  [PASS] a4-onesto -> ACCETTATO (Circuit output: true)"

set +e
OUT_A4_BAD="$(run_scalar_case "a4-bara" "$TMP/eb-a4-src" 1)"
RC_A4_BAD=$?
set -e
if [ "$RC_A4_BAD" -eq 0 ]; then
  echo "ERRORE: a4-bara ACCETTATO (atteso RIFIUTATO)!" >&2
  echo "$OUT_A4_BAD" >&2
  exit 1
fi
echo "  [PASS] a4-bara -> RIFIUTATO (vincolo su get_wnaf_slices attivo)"

if [ "$WITH_A2" -eq 1 ]; then
  echo "[cheating-prover] Test 3: controprova noir-edwards-bignum v0.1.0-alpha.2..."
  set +e
  OUT_A2_OK="$(run_scalar_case "a2-onesto" "$TMP/eb-a2-src" 0)"
  RC_A2_OK=$?
  set -e
  if [ "$RC_A2_OK" -ne 0 ] || ! grep -q "Circuit output: true" <<< "$OUT_A2_OK"; then
    echo "ERRORE: a2-onesto fallito o non ha restituito true (rc=$RC_A2_OK):" >&2
    echo "$OUT_A2_OK" >&2
    exit 1
  fi
  echo "  [PASS] a2-onesto -> ACCETTATO (Circuit output: true)"

  set +e
  OUT_A2_BAD="$(run_scalar_case "a2-bara" "$TMP/eb-a2-src" 1)"
  RC_A2_BAD=$?
  set -e
  if [ "$RC_A2_BAD" -ne 0 ]; then
    echo "ERRORE: controprova a2-bara rifiutata (attesa ACCETTATA con output false)!" >&2
    echo "$OUT_A2_BAD" >&2
    exit 1
  fi
  grep -q "Circuit output: false" <<< "$OUT_A2_BAD" || {
    echo "ERRORE: controprova a2-bara non ha restituito false:" >&2
    echo "$OUT_A2_BAD" >&2
    exit 1
  }
  echo "  [PASS] a2-bara -> ACCETTATO con Circuit output: false (vulnerabilita' confermata su alpha.2)"
fi

echo "[cheating-prover] TUTTI I CONTROLLI COMPLETATI CON SUCCESSO."
