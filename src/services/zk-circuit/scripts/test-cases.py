#!/usr/bin/env python3
"""Esegue i casi di prova Ed25519 (3 accettati + 18 rifiutati) sul circuito attestation.

Legge `src/services/testdata/zktls/bundle.json` e `keys/{sast,dast,llm,sbom}.pub` in sola
lettura, lavora esclusivamente in una directory temporanea e non lascia chiavi o file
temporanei nel repository.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

# Parametri Ed25519 (RFC 8032)
P = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493
D = (-121665 * pow(121666, -1, P)) % P
ED25519_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")
KINDS = ("SAST", "DAST", "LLM", "SBOM")


def ed_add(pt1: tuple[int, int], pt2: tuple[int, int]) -> tuple[int, int]:
    x1, y1 = pt1
    x2, y2 = pt2
    t = (D * x1 * x2 * y1 * y2) % P
    x3 = ((x1 * y2 + x2 * y1) * pow(1 + t, -1, P)) % P
    y3 = ((y1 * y2 + x1 * x2) * pow(1 - t, -1, P)) % P
    return (x3, y3)


def ed_mul(k: int, pt: tuple[int, int]) -> tuple[int, int]:
    res = (0, 1)
    cur = pt
    while k:
        if k & 1:
            res = ed_add(res, cur)
        cur = ed_add(cur, cur)
        k >>= 1
    return res


def ed_decode(b: bytes) -> tuple[int, int]:
    if len(b) != 32:
        raise ValueError(f"chiave/punto Ed25519 atteso 32 byte, ottenuti {len(b)}")
    n = int.from_bytes(b, "little")
    y = n & (2**255 - 1)
    sign = n >> 255
    xx = ((y * y - 1) * pow(D * y * y + 1, -1, P)) % P
    x = pow(xx, (P + 3) // 8, P)
    if (x * x - xx) % P != 0:
        x = (x * pow(2, (P - 1) // 4, P)) % P
    if (x * x - xx) % P != 0:
        raise ValueError("punto non sulla curva Ed25519")
    return (x if (x & 1) == sign else P - x, y)


BASEPOINT = ed_decode(((4 * pow(5, -1, P)) % P).to_bytes(32, "little"))


def ed_encode(pt: tuple[int, int]) -> bytes:
    x, y = pt
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def ed_keygen() -> tuple[bytes, bytes]:
    seed = secrets.token_bytes(32)
    h = hashlib.sha512(seed).digest()
    a = (int.from_bytes(h[:32], "little") & ((1 << 254) - 8)) | (1 << 254)
    return seed, ed_encode(ed_mul(a, BASEPOINT))


def ed_sign(seed: bytes, pk: bytes, msg: bytes) -> bytes:
    h = hashlib.sha512(seed).digest()
    a = (int.from_bytes(h[:32], "little") & ((1 << 254) - 8)) | (1 << 254)
    r = int.from_bytes(hashlib.sha512(h[32:] + msg).digest(), "little") % L
    r_enc = ed_encode(ed_mul(r, BASEPOINT))
    k = int.from_bytes(hashlib.sha512(r_enc + pk + msg).digest(), "little") % L
    s = (r + k * a) % L
    return r_enc + s.to_bytes(32, "little")


def fmt_arr(seq: bytes | list[int]) -> str:
    return "[" + ", ".join(str(v) for v in seq) + "]"


def to_be32(n: int) -> bytes:
    return n.to_bytes(32, "big")


def pad_bytes(s: str, n: int) -> list[int]:
    raw = s.encode("utf-8")
    if len(raw) > n:
        raise ValueError(f"campo troppo lungo ({len(raw)} > {n})")
    return list(raw) + [0] * (n - len(raw))


def split_hex32(h: str) -> str:
    return f'["0x{h[:32]}", "0x{h[32:]}"]'


def iso_to_unix(s: str) -> int:
    return int(
        datetime.strptime(s[:19], "%Y-%m-%dT%H:%M:%S")
        .replace(tzinfo=timezone.utc)
        .timestamp()
    )


def payload_bytes(att: dict) -> bytes:
    fields = (
        "jobId",
        "kind",
        "engineVersion",
        "rulesetHash",
        "commitSha",
        "sourceDigest",
        "verdict",
        "reportHashSha256",
        "issuedAt",
    )
    return "\n".join(att[k] for k in fields).encode("utf-8")


def load_fixture_pubkey(path: Path) -> bytes:
    lines = [
        line.strip()
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("-----")
    ]
    der = base64.b64decode("".join(lines), validate=True)
    if len(der) != 44 or not der.startswith(ED25519_SPKI_PREFIX):
        raise ValueError(f"{path} non e' una chiave pubblica Ed25519 SPKI valida")
    return der[12:]


def decode_sig(raw_sig: bytes) -> dict:
    rx, ry = ed_decode(raw_sig[:32])
    s = int.from_bytes(raw_sig[32:], "little")
    return {"rx": to_be32(rx), "ry": to_be32(ry), "s": s}


def fixture_sigs(bundle: dict) -> list[dict]:
    return [decode_sig(base64.b64decode(a["signature"])) for a in bundle["attestations"]]


def build_prover_toml(
    bundle: dict,
    sigs: list[dict],
    keys_raw: list[bytes],
    key_points: list[tuple[int, int]],
    oldest: int,
    newest: int,
    chain_id: int = 13370,
) -> str:
    lines = [
        f'chain_id = "{chain_id}"',
        f'cert = {split_hex32(bundle["certHashSha256"])}',
        f'sbom = {split_hex32(bundle["sbomHashSha256"])}',
        f'commit = "0x{bundle["commitSha"]}"',
        f'source = {split_hex32(bundle["sourceDigestSha256"])}',
        f'job = {fmt_arr(pad_bytes(bundle["jobId"], 64))}',
        f'job_len = {len(bundle["jobId"].encode("utf-8"))}',
        f"oldest = {oldest}",
        f"newest = {newest}",
        "keys = [" + ", ".join(split_hex32(k.hex()) for k in keys_raw) + "]",
    ]
    for x, y in key_points:
        lines.append("[[key_points]]")
        lines.append(f"x = {fmt_arr(to_be32(x))}")
        lines.append(f"y = {fmt_arr(to_be32(y))}")
    for att in bundle["attestations"]:
        lines.append("[[atts]]")
        lines.append(f'ruleset = {fmt_arr(att["rulesetHash"].encode("ascii"))}')
        lines.append(f'report = {fmt_arr(att["reportHashSha256"].encode("ascii"))}')
        lines.append(f'engine = {fmt_arr(pad_bytes(att["engineVersion"], 64))}')
        lines.append(f'engine_len = {len(att["engineVersion"].encode("utf-8"))}')
        lines.append(f'issued = {fmt_arr(pad_bytes(att["issuedAt"], 30))}')
        lines.append(f'issued_len = {len(att["issuedAt"].encode("utf-8"))}')
    for sig in sigs:
        lines.append("[[sigs]]")
        lines.append(f'rx = {fmt_arr(sig["rx"])}')
        lines.append(f'ry = {fmt_arr(sig["ry"])}')
        lines.append(f's = "{sig["s"]}"')
    return "\n".join(lines) + "\n"


def copy_workspace(src: Path, dst: Path) -> None:
    def ignore(_dir: str, names: list[str]) -> set[str]:
        return {n for n in names if n == "target"}

    shutil.copytree(src / "rules", dst / "rules", ignore=ignore)
    shutil.copytree(src / "attestation", dst / "attestation", ignore=ignore)
    shutil.copy2(src / "Nargo.toml", dst / "Nargo.toml")
    if (src / "Nargo.lock").exists():
        shutil.copy2(src / "Nargo.lock", dst / "Nargo.lock")


def generate_cases(
    bundle: dict,
    keys_map: dict[str, bytes],
) -> list[tuple[str, bool, str | None, str]]:
    """Restituisce lista di (nome, atteso_accettato, vincolo_atteso, contenuto_prover_toml)."""
    base_keys = [keys_map[k] for k in KINDS]
    base_kps = [ed_decode(keys_map[k]) for k in KINDS]
    base_sigs = fixture_sigs(bundle)
    oldest = min(iso_to_unix(a["issuedAt"]) for a in bundle["attestations"])
    newest = max(iso_to_unix(a["issuedAt"]) for a in bundle["attestations"])

    cases: list[tuple[str, bool, str | None, str]] = []

    def add(
        name: str,
        expect_ok: bool,
        b: dict = bundle,
        sigs: list[dict] = base_sigs,
        keys_raw: list[bytes] = base_keys,
        kps: list[tuple[int, int]] = base_kps,
        old: int = oldest,
        new: int = newest,
        expected_constraint: str | None = None,
    ) -> None:
        if not expect_ok and not expected_constraint:
            raise ValueError(f"caso negativo senza vincolo atteso: {name}")
        cases.append(
            (name, expect_ok, expected_constraint, build_prover_toml(b, sigs, keys_raw, kps, old, new))
        )

    # 1. Accettati
    add("ok", True)

    # ok_otherkey: SAST firmata da un'altra chiave generata al volo e dichiarata in pubblico
    alt_seed, alt_pk_raw = ed_keygen()
    alt_pt = ed_decode(alt_pk_raw)
    alt_sast_sig = decode_sig(ed_sign(alt_seed, alt_pk_raw, payload_bytes(bundle["attestations"][0])))
    sigs_other = [alt_sast_sig, *base_sigs[1:]]
    keys_other = [alt_pk_raw, *base_keys[1:]]
    kps_other = [alt_pt, *base_kps[1:]]
    add("ok_otherkey", True, sigs=sigs_other, keys_raw=keys_other, kps=kps_other)

    # ok_max: jobId e engineVersion di 64 byte, firmati Ed25519 con chiavi generate al volo
    max_pairs = [ed_keygen() for _ in KINDS]
    max_keys = [pk for _, pk in max_pairs]
    max_kps = [ed_decode(k) for k in max_keys]
    b_max = copy.deepcopy(bundle)
    b_max["jobId"] = "j" * 64
    for a in b_max["attestations"]:
        a["jobId"] = "j" * 64
        a["engineVersion"] = "x" * 64
    max_sigs = [
        decode_sig(ed_sign(max_pairs[i][0], max_pairs[i][1], payload_bytes(b_max["attestations"][i])))
        for i in range(len(KINDS))
    ]
    add("ok_max", True, b=b_max, sigs=max_sigs, keys_raw=max_keys, kps=max_kps)

    # 2. Rifiutati (ogni caso specifica il vincolo esatto atteso in "Failed constraint")
    def mutated_bundle(name: str, fn, expected_constraint: str = "ed25519_verify") -> None:
        c = copy.deepcopy(bundle)
        fn(c)
        add(name, False, b=c, expected_constraint=expected_constraint)

    mutated_bundle("bad_job", lambda c: c.update(jobId="job_fixture-0002"))
    mutated_bundle("bad_commit", lambda c: c.update(commitSha="0" * 40))
    mutated_bundle("bad_source", lambda c: c.update(sourceDigestSha256="0" * 64))
    mutated_bundle("bad_engine", lambda c: c["attestations"][1].update(engineVersion="zap-fixturf"))
    mutated_bundle("bad_report", lambda c: c["attestations"][2].update(reportHashSha256="0" * 64))
    # +1s resta dentro [oldest, newest], cosi' il rifiuto dipende dalla firma e non dalla finestra temporale.
    mutated_bundle(
        "bad_date",
        lambda c: c["attestations"][0].update(issuedAt="2026-12-20T10:00:01.123456789Z"),
        expected_constraint="ed25519_verify",
    )

    # bad_sig: scalare alterato
    sigs_bad = copy.deepcopy(base_sigs)
    sigs_bad[0]["s"] = (sigs_bad[0]["s"] + 1) % L
    add("bad_sig", False, sigs=sigs_bad, expected_constraint="ed25519_verify")

    # bad_swap: firme SAST e DAST scambiate
    sigs_swap = copy.deepcopy(base_sigs)
    sigs_swap[0], sigs_swap[1] = sigs_swap[1], sigs_swap[0]
    add("bad_swap", False, sigs=sigs_swap, expected_constraint="ed25519_verify")

    # bad_fail: firma Ed25519 autentica su verdetto FAIL con chiave dichiarata nei valori pubblici
    fail_seed, fail_pk = ed_keygen()
    fail_pt = ed_decode(fail_pk)
    b_fail = copy.deepcopy(bundle)
    b_fail["attestations"][2]["verdict"] = "FAIL"
    sigs_fail = [
        *base_sigs[:2],
        decode_sig(ed_sign(fail_seed, fail_pk, payload_bytes(b_fail["attestations"][2]))),
        base_sigs[3],
    ]
    add(
        "bad_fail",
        False,
        b=bundle,
        sigs=sigs_fail,
        keys_raw=[*base_keys[:2], fail_pk, base_keys[3]],
        kps=[*base_kps[:2], fail_pt, base_kps[3]],
        expected_constraint="ed25519_verify",
    )

    # bad_newline: campo firmato Ed25519 contenente '\n' con firma autentica e chiave pubblica
    nl_seed, nl_pk = ed_keygen()
    nl_pt = ed_decode(nl_pk)
    b_nl = copy.deepcopy(bundle)
    b_nl["attestations"][0]["engineVersion"] = "a\nb"
    sigs_nl = [
        decode_sig(ed_sign(nl_seed, nl_pk, payload_bytes(b_nl["attestations"][0]))),
        *base_sigs[1:],
    ]
    add(
        "bad_newline",
        False,
        b=b_nl,
        sigs=sigs_nl,
        keys_raw=[nl_pk, *base_keys[1:]],
        kps=[nl_pt, *base_kps[1:]],
        expected_constraint="s[i] >= 0x20",
    )

    # bad_forged: firma costruita scegliendo S e h senza chiave privata ([8S]B == [8]R + [8h]A)
    a_pt = base_kps[0]
    s_forge = secrets.randbelow(L)
    h_forge = secrets.randbelow(L)
    hx, hy = ed_mul(h_forge, a_pt)
    r_forge = ed_add(ed_mul(s_forge, BASEPOINT), ((-hx) % P, hy))
    assert ed_mul(8 * s_forge, BASEPOINT) == ed_add(ed_mul(8, r_forge), ed_mul(8 * h_forge, a_pt))
    sigs_forged = copy.deepcopy(base_sigs)
    sigs_forged[0] = {"rx": to_be32(r_forge[0]), "ry": to_be32(r_forge[1]), "s": s_forge}
    add("bad_forged", False, sigs=sigs_forged, expected_constraint="ed25519_verify")

    # bad_key: firma di altra chiave ma chiave vera dichiarata nei valori pubblici
    add(
        "bad_key",
        False,
        sigs=sigs_other,
        keys_raw=base_keys,
        kps=kps_other,
        expected_constraint="compress(key)",
    )

    # bad_keysign: coordinata x opposta (p - x)
    x0, y0 = base_kps[0]
    add(
        "bad_keysign",
        False,
        kps=[(P - x0, y0), *base_kps[1:]],
        expected_constraint="compress(key)",
    )

    # Attestazione SBOM: firme autentiche di una chiave dichiarata nei valori pubblici
    sbom_seed, sbom_pk = ed_keygen()
    sbom_pt = ed_decode(sbom_pk)

    def signed_sbom(name: str, expected_constraint: str, declared: dict | None = None, **fields: str) -> None:
        c = copy.deepcopy(bundle)
        c["attestations"][3].update(fields)
        sig = decode_sig(ed_sign(sbom_seed, sbom_pk, payload_bytes(c["attestations"][3])))
        add(
            name,
            False,
            b=declared or c,
            sigs=[*base_sigs[:3], sig],
            keys_raw=[*base_keys[:3], sbom_pk],
            kps=[*base_kps[:3], sbom_pt],
            expected_constraint=expected_constraint,
        )

    # bad_sbom: sbom-gen ha firmato una SBOM diversa da quella ancorata
    signed_sbom("bad_sbom", "atts[3].report == source_hex(sbom)", reportHashSha256="0" * 64)
    # bad_sbomfail: la SBOM e' quella giusta ma il verdetto firmato e' FAIL
    signed_sbom("bad_sbomfail", "ed25519_verify", declared=bundle, verdict="FAIL")

    # bad_sbomswap: SBOM ancorata e report sostituiti insieme, senza una nuova firma di sbom-gen
    def swap_sbom(c: dict) -> None:
        c["sbomHashSha256"] = "0" * 64
        c["attestations"][3]["reportHashSha256"] = "0" * 64

    mutated_bundle("bad_sbomswap", swap_sbom)

    # bad_oldest / bad_newest
    add("bad_oldest", False, old=oldest + 1, expected_constraint="oldest <= t")
    add("bad_newest", False, new=newest - 1, expected_constraint="oldest <= t")

    return cases


def main() -> int:
    nargo = shutil.which("nargo")
    if not nargo:
        print("Errore: nargo non trovato nel PATH", file=sys.stderr)
        return 1

    circuit_dir = Path(__file__).resolve().parents[1]
    zktls_dir = circuit_dir.parent / "testdata" / "zktls"
    bundle = json.loads((zktls_dir / "bundle.json").read_text(encoding="utf-8"))
    keys_map = {k: load_fixture_pubkey(zktls_dir / "keys" / f"{k.lower()}.pub") for k in KINDS}

    cases = generate_cases(bundle, keys_map)
    env = os.environ.copy()

    failed: list[str] = []
    with tempfile.TemporaryDirectory(prefix="noir-test-cases-") as tmp:
        ws = Path(tmp) / "zk-circuit"
        copy_workspace(circuit_dir, ws)
        att_dir = ws / "attestation"

        for name, expect_ok, expected_constraint, content in cases:
            prover_file = att_dir / f"{name}.toml"
            prover_file.write_text(content, encoding="utf-8")
            proc = subprocess.run(
                [nargo, "execute", "--silence-warnings", "--package", "attestation", "--prover-name", name],
                cwd=ws,
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                check=False,
            )
            prover_file.unlink(missing_ok=True)
            actual_ok = proc.returncode == 0
            if expect_ok:
                passed = actual_ok
                detail = "atteso: ACCETTATO"
            else:
                has_failed_constraint = "Failed constraint" in proc.stdout
                has_expected_line = bool(expected_constraint) and expected_constraint in proc.stdout
                passed = (not actual_ok) and has_failed_constraint and has_expected_line
                detail = f"vincolo: {expected_constraint}" if passed else f"atteso Failed constraint su '{expected_constraint}'"
            status = "PASS" if passed else "FAIL"
            label = "ACCETTATO" if actual_ok else "RIFIUTATO"
            print(f"[{status}] {name:14s} -> {label:9s} ({detail})")
            if not passed:
                failed.append(name)
                print(proc.stdout, file=sys.stderr)

    print(f"\nTotale casi: {len(cases)} (falliti: {len(failed)})")
    if failed:
        print("Casi falliti:", ", ".join(failed), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
