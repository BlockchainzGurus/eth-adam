"""Stub del Notary MPC-TLS locale (TLSNotary) su oracle-net (Track 1)."""

from __future__ import annotations

import hmac
import os
from typing import Annotated

from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel, Field

app = FastAPI(title="eth-adam zk-notary", version="0.1.0")
_UNSET_PLACEHOLDER = "CHANGE_ME_ZK_PROVER_AUTH_KEY"
_ZERO_ADDRESS = "0x0000000000000000000000000000000000000000"


def verify_prover_caller(
    x_internal_token: Annotated[str | None, Header(alias="X-Internal-Token")] = None,
) -> None:
    """Consente l'invocazione di /v1/notarize esclusivamente a zk-prover su oracle-net."""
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
        raise HTTPException(status_code=403, detail="Chiamante non autorizzato su zk-notary")


class NotarizeRequest(BaseModel):
    job_id: str = Field(..., min_length=1, max_length=64)
    commit_sha: str = Field(..., pattern=r"^[0-9a-f]{40}$")
    source_digest: str = Field(..., pattern=r"^[0-9a-f]{64}$")
    cert_hash: str = Field(..., pattern=r"^[0-9a-f]{64}$")
    sbom_hash: str = Field(..., pattern=r"^[0-9a-f]{64}$")


@app.get("/healthz")
async def healthz() -> dict[str, str]:
    notary_address = os.getenv("ZK_NOTARY_ADDRESS", _ZERO_ADDRESS).strip() or _ZERO_ADDRESS
    return {
        "status": "ok",
        "service": "zk-notary",
        "mode": "stub",
        "notary_address": notary_address,
    }


@app.post("/v1/notarize", dependencies=[Depends(verify_prover_caller)])
async def notarize(_req: NotarizeRequest) -> dict[str, str]:
    raise HTTPException(
        status_code=501,
        detail="TLSNotary MPC-TLS notarization stub (Track 1)",
    )
