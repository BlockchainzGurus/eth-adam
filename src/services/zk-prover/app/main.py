"""Microservizio isolato dietro l'interfaccia ZKProver (v1: Primus zktls-py-sdk)."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
from typing import Annotated, Any

from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel, Field

app = FastAPI(title="eth-adam zk-prover", version="0.1.0")
_UNSET_PLACEHOLDER = "CHANGE_ME_ZK_PROVER_AUTH_KEY"


def verify_oracle_caller(
    x_internal_token: Annotated[str | None, Header(alias="X-Internal-Token")] = None,
) -> None:
    """Consente l'invocazione di /prove esclusivamente a Off-Chain Oracle su oracle-net."""
    expected_key = os.getenv("ZK_PROVER_AUTH_KEY", "").strip()
    require_auth = os.getenv("REQUIRE_INTERNAL_AUTH", "false").lower() in {"1", "true", "yes"}

    if not expected_key or expected_key == _UNSET_PLACEHOLDER:
        if require_auth:
            raise HTTPException(
                status_code=503,
                detail="ZK_PROVER_AUTH_KEY non configurata in modalita' autenticata",
            )
        return

    if not x_internal_token or not hmac.compare_digest(
        x_internal_token.encode("utf-8"),
        expected_key.encode("utf-8"),
    ):
        raise HTTPException(status_code=403, detail="Chiamante non autorizzato su zk-prover")


class ProofRequest(BaseModel):
    job_id: str = Field(..., min_length=1, max_length=64)
    owner: str = Field(..., min_length=1, max_length=100)
    repo: str = Field(..., min_length=1, max_length=100)
    commit_sha: str = Field(..., pattern=r"^[0-9a-f]{40}$")
    source_digest: str = Field(..., pattern=r"^[0-9a-f]{64}$")
    cert_hash: str = Field(..., pattern=r"^[0-9a-f]{64}$")
    sbom_hash: str = Field(..., pattern=r"^[0-9a-f]{64}$")


class ProofResponse(BaseModel):
    mode: str
    attestation: dict[str, Any]
    public_inputs_hex: str
    data_hash_hex: str
    valid_locally: bool


@app.get("/healthz")
async def healthz() -> dict[str, str]:
    mode = os.getenv("ZKTLS_MODE", "mock").lower()
    return {"status": "ok", "service": "zk-prover", "mode": mode}


@app.post(
    "/prove",
    response_model=ProofResponse,
    dependencies=[Depends(verify_oracle_caller)],
)
async def generate_proof(req: ProofRequest) -> ProofResponse:
    mode = os.getenv("ZKTLS_MODE", "mock").lower()
    binding_raw = (
        f"{req.owner}/{req.repo}:{req.commit_sha}:"
        f"{req.source_digest}:{req.cert_hash}:{req.sbom_hash}"
    )
    binding_digest = hashlib.sha256(binding_raw.encode()).hexdigest()

    if mode == "mock":
        # Modalita' sviluppo senza credenziali Primus:
        # usare SOLO con MockZKVerifier su rete dev Besu.
        return ProofResponse(
            mode="mock",
            attestation={
                "mock": True,
                "job_id": req.job_id,
                "commit_sha": req.commit_sha,
                "source_digest": req.source_digest,
                "binding_digest": binding_digest,
            },
            public_inputs_hex="0x" + binding_digest,
            data_hash_hex="0x" + binding_digest,
            valid_locally=True,
        )

    if mode != "primus":
        raise HTTPException(status_code=500, detail="Unsupported ZKTLS_MODE")

    app_id = os.getenv("PRIMUS_APP_ID", "")
    app_secret = os.getenv("PRIMUS_APP_SECRET", "")
    if not app_id or not app_secret:
        raise HTTPException(
            status_code=503,
            detail="PRIMUS_APP_ID e PRIMUS_APP_SECRET obbligatori quando ZKTLS_MODE=primus",
        )

    try:
        from zktls import NodeWrapper  # type: ignore[import-untyped]
    except ImportError as exc:
        raise HTTPException(status_code=500, detail=f"zktls-py-sdk non disponibile: {exc}") from exc

    wrapper = NodeWrapper()
    await wrapper.init(app_id, app_secret)

    # Nota v1: zkTLS verso api.github.com attesta repository pubblici
    # senza esporre PAT su terze parti.
    request_cfg = {
        "url": f"https://api.github.com/repos/{req.owner}/{req.repo}/commits/{req.commit_sha}",
        "header": {"Accept": "application/vnd.github+json", "User-Agent": "eth-adam-zktls"},
        "method": "GET",
        "body": "",
    }
    response_resolves = [
        {"keyName": "sha", "parseType": "string", "parsePath": "$.sha"},
        {"keyName": "tree_sha", "parseType": "string", "parsePath": "$.commit.tree.sha"},
    ]

    attestation = await wrapper.start_attestation(
        request=request_cfg,
        response_resolves=response_resolves,
    )
    verified = await wrapper.verify_attestation(attestation)
    if not verified:
        raise HTTPException(status_code=502, detail="Verifica locale attestazione zkTLS fallita")

    # Nota implementazione Primus: PrimusZKTLSAdapter.sol verifica
    # keccak256(bytes(attestation.data)); popolare data_hash_hex con
    # keccak256(attestation["data"]) e codificare proof come ABI Attestation.
    att_hash = hashlib.sha256(json.dumps(attestation, sort_keys=True).encode()).hexdigest()
    return ProofResponse(
        mode="primus",
        attestation=attestation,
        public_inputs_hex="0x" + att_hash,
        data_hash_hex="0x" + att_hash,
        valid_locally=True,
    )
