# syntax=docker/dockerfile:1
# Multi-stage Dockerfile per i microservizi Rust: SERVICE = zk-prover | zk-notary
ARG SERVICE

FROM rust:1.95-bookworm@sha256:6258907abe69656e41cd992e0b705cdcfabcbbe3db374f92ed2d47121282d4a1 AS builder
SHELL ["/bin/bash", "-o", "pipefail", "-c"]

ARG SERVICE
RUN case "${SERVICE}" in zk-prover|zk-notary) ;; *) echo "SERVICE non valido: '${SERVICE}'" >&2; exit 1 ;; esac

WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY zk-common ./zk-common
COPY zk-prover ./zk-prover
COPY zk-notary ./zk-notary

# touch: cargo confronta gli mtime, e la cache di target/ può essere più recente dei sorgenti copiati.
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    --mount=type=cache,target=/src/target,sharing=locked \
    find zk-common zk-prover zk-notary -type f -exec touch {} + \
    && cargo build --release --locked -p "${SERVICE}" \
    && install -D "target/release/${SERVICE}" /out/service

FROM rust:1.95-bookworm@sha256:6258907abe69656e41cd992e0b705cdcfabcbbe3db374f92ed2d47121282d4a1 AS noir-builder
SHELL ["/bin/bash", "-o", "pipefail", "-c"]

ARG SERVICE
ARG TARGETARCH
WORKDIR /src/zk-circuit
COPY zk-circuit ./

RUN if [ "${SERVICE}" != "zk-prover" ]; then \
      echo "noir-builder skipped for SERVICE=${SERVICE}"; \
      exit 0; \
    fi; \
    set -euo pipefail; \
    NOIR_VERSION="1.0.0"; \
    BB_VERSION="6.0.0"; \
    CRS_SIZE="67108864"; \
    CRS_SHA256="5d0ff516149e0c6644ab16567b914c9d02bf41f872c1129af8436b41d4d82c62"; \
    MAX_GATES="1048576"; \
    case "${TARGETARCH}" in \
      amd64) \
        NOIR_ARCH="x86_64"; \
        NOIR_SHA256="a62f5b44a6db8ca8f0c20f841aa788ea56776e5aaf2ebd672c02dcf397901264"; \
        BB_ARCH="x64"; \
        BB_SHA512="NeQWJi9/SMdt4+N5u7U4+Vk2ZLzUtyBV1xD9XFwWg/HeiXRv9OcbWzj2keZtaZm3l3kC7hHRoeRcfDurdNctkw==" ;; \
      arm64) \
        NOIR_ARCH="aarch64"; \
        NOIR_SHA256="b4ad6521a580c576548f1fc8240d7f2b245ab569a9e8dde33ec0dd6b8cd55056"; \
        BB_ARCH="arm64"; \
        BB_SHA512="y5EYi6UOmta8Z+mcuoF1T1t6duYJygoqo+SISb8YrcU9IFMFUuGPERTCm6J8pWu6sLro3NWh+HLMY+NRb2t1Cw==" ;; \
      *) \
        echo "TARGETARCH non supportata: '${TARGETARCH}'" >&2; \
        exit 1 ;; \
    esac; \
    TMP="$(mktemp -d)"; \
    trap 'rm -rf "${TMP}"' EXIT; \
    mkdir -p "${TMP}/bin" "${TMP}/home" /opt/noir/crs; \
    NOIR_TAR="noir-${NOIR_ARCH}-unknown-linux-gnu.tar.gz"; \
    curl -fsSL "https://github.com/noir-lang/noir/releases/download/v${NOIR_VERSION}/${NOIR_TAR}" -o "${TMP}/${NOIR_TAR}"; \
    ACTUAL_NOIR_SHA256="$(sha256sum "${TMP}/${NOIR_TAR}" | awk '{print $1}')"; \
    [ "${ACTUAL_NOIR_SHA256}" = "${NOIR_SHA256}" ] || { echo "sha256 noir non valido: ${ACTUAL_NOIR_SHA256}" >&2; exit 1; }; \
    mkdir -p "${TMP}/noir"; \
    tar -xzf "${TMP}/${NOIR_TAR}" -C "${TMP}/noir"; \
    install -m 0755 "${TMP}/noir/nargo" "${TMP}/bin/nargo"; \
    install -m 0755 "${TMP}/noir/noir-execute" /opt/noir/noir-execute; \
    BB_PKG="bb-linux-${BB_ARCH}"; \
    BB_TAR="${BB_PKG}-${BB_VERSION}.tgz"; \
    curl -fsSL "https://registry.npmjs.org/@aztec-foundation/${BB_PKG}/-/${BB_TAR}" -o "${TMP}/${BB_TAR}"; \
    ACTUAL_BB_SHA512="$(openssl dgst -sha512 -binary "${TMP}/${BB_TAR}" | openssl base64 -A)"; \
    [ "${ACTUAL_BB_SHA512}" = "${BB_SHA512}" ] || { echo "sha512 bb non valido: ${ACTUAL_BB_SHA512}" >&2; exit 1; }; \
    mkdir -p "${TMP}/bb"; \
    tar -xzf "${TMP}/${BB_TAR}" -C "${TMP}/bb"; \
    install -m 0755 "${TMP}/bb/package/bin/bb" /opt/noir/bb; \
    rm -rf /src/zk-circuit/target /src/zk-circuit/rules/target /src/zk-circuit/attestation/target; \
    HOME="${TMP}/home" NARGO_HOME="${TMP}/home/nargo" "${TMP}/bin/nargo" compile --workspace; \
    BYTECODE="/src/zk-circuit/target/attestation.json"; \
    GATES_JSON="$(/opt/noir/bb -c /opt/noir/crs gates -b "${BYTECODE}" -t evm)"; \
    CIRCUIT_SIZE="$(printf '%s' "${GATES_JSON}" | python3 -c 'import json, sys; print(json.load(sys.stdin)["functions"][0]["circuit_size"])')"; \
    echo "[noir-builder] circuit_size=${CIRCUIT_SIZE} (limite < ${MAX_GATES})"; \
    [ "${CIRCUIT_SIZE}" -lt "${MAX_GATES}" ] || { echo "circuito troppo grande: ${CIRCUIT_SIZE}" >&2; exit 1; }; \
    /opt/noir/bb -c /opt/noir/crs write_vk -b "${BYTECODE}" -t evm -o /opt/noir; \
    ACTUAL_CRS_SIZE="$(wc -c < /opt/noir/crs/bn254_g1.dat | tr -d ' ')"; \
    ACTUAL_CRS_SHA256="$(sha256sum /opt/noir/crs/bn254_g1.dat | awk '{print $1}')"; \
    [ "${ACTUAL_CRS_SIZE}" = "${CRS_SIZE}" ] && [ "${ACTUAL_CRS_SHA256}" = "${CRS_SHA256}" ] || { \
      echo "CRS non valido: size=${ACTUAL_CRS_SIZE} sha256=${ACTUAL_CRS_SHA256}" >&2; exit 1; \
    }; \
    echo "[noir-builder] CRS verificato: ${ACTUAL_CRS_SIZE} byte, sha256 ok"; \
    python3 -c 'import pathlib, sys; raw = pathlib.Path(sys.argv[1]).read_bytes(); actual = ("0x" + raw.hex()) if len(raw) == 32 else raw.decode("utf-8").strip().lower(); expected = pathlib.Path(sys.argv[2]).read_text("utf-8").strip().lower(); assert actual == expected, f"vk_hash diverso: ottenuto={actual}, atteso={expected}"; pathlib.Path(sys.argv[1]).write_text(expected + "\n", encoding="utf-8"); print(f"[noir-builder] vk_hash verificato: {expected}")' /opt/noir/vk_hash /src/zk-circuit/vk_hash; \
    cp -f "${BYTECODE}" /opt/noir/attestation.json

FROM gcr.io/distroless/cc-debian12:nonroot@sha256:9dac0a79194e45a7da0158a9c6da57b217585af0786db3845d1f0ec1a0dd182f AS final-zk-notary
COPY --from=builder /out/service /service
USER nonroot:nonroot
ENTRYPOINT ["/service"]

FROM gcr.io/distroless/cc-debian12:nonroot@sha256:9dac0a79194e45a7da0158a9c6da57b217585af0786db3845d1f0ec1a0dd182f AS final-zk-prover
COPY --from=builder /out/service /service
COPY --from=noir-builder /opt/noir/noir-execute /opt/noir/noir-execute
COPY --from=noir-builder /opt/noir/bb /opt/noir/bb
COPY --from=noir-builder /opt/noir/attestation.json /opt/noir/attestation.json
COPY --from=noir-builder /opt/noir/vk /opt/noir/vk
COPY --from=noir-builder /opt/noir/vk_hash /opt/noir/vk_hash
COPY --from=noir-builder /opt/noir/crs/bn254_g1.dat /opt/noir/crs/bn254_g1.dat
USER nonroot:nonroot
ENTRYPOINT ["/service"]

# hadolint ignore=DL3006
FROM final-${SERVICE} AS final
