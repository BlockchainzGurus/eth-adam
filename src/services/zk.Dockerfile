# syntax=docker/dockerfile:1
# Multi-stage Dockerfile per i microservizi Rust: SERVICE = zk-prover | zk-notary
FROM rust:1.95-bookworm AS builder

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

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=builder /out/service /service
USER nonroot:nonroot
ENTRYPOINT ["/service"]
