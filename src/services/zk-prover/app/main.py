"""Microservizio isolato dietro l'interfaccia ZKProver (v1: mock | tlsnotary locale)."""

from __future__ import annotations

import hashlib
import hmac
import os
from typing import Annotated, Any

from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel, Field

app = FastAPI(title="eth-adam zk-prover", version="0.2.0")
_UNSET_PLACEHOLDER = "CHANGE_ME_ZK_PROVER_AUTH_KEY"
_ZERO_ADDRESS = "0x0000000000000000000000000000000000000000"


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
        # Modalita' sviluppo locale offline:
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

    if mode == "tlsnotary":
        notary_url = os.getenv("ZK_NOTARY_URL", "https://zk-notary:8443").strip()
        notary_address = os.getenv("ZK_NOTARY_ADDRESS", "").strip()
        if not notary_url or not notary_address or notary_address.lower() == _ZERO_ADDRESS:
            raise HTTPException(
                status_code=503,
                detail="ZK_NOTARY_URL e ZK_NOTARY_ADDRESS obbligatori quando ZKTLS_MODE=tlsnotary",
            )
        raise HTTPException(
            status_code=501,
            detail=(
                "Modalita' tlsnotary predisposta in Fase 0: "
                "handshake MPC-TLS 2PC verso zk-notary da implementare in Track 1"
            ),
        )

    raise HTTPException(
        status_code=500,
        detail="Unsupported ZKTLS_MODE: expected 'mock' or 'tlsnotary'",
    )
