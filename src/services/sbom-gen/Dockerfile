# syntax=docker/dockerfile:1
# Container air-gapped dedicato per sbom-gen (Syft + Trivy con DB CVE pre-scaricato per --skip-db-update --offline-scan)
FROM golang:1.27-alpine AS builder
WORKDIR /src
COPY go.mod go.sum ./
COPY pkg ./pkg
COPY sbom-gen ./sbom-gen
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/sbom-gen ./sbom-gen

FROM anchore/syft:v1.26.1 AS syft

FROM aquasec/trivy:0.63.0 AS trivy
RUN mkdir -p /var/cache/trivy && \
    trivy image --download-db-only --cache-dir /var/cache/trivy && \
    chmod -R a+rX /var/cache/trivy

FROM alpine:3.21
RUN apk add --no-cache ca-certificates && \
    adduser -D -u 10001 -s /sbin/nologin sbom && \
    mkdir -p /var/cache/trivy && \
    chown -R sbom:sbom /var/cache/trivy

COPY --from=syft /syft /usr/local/bin/syft
COPY --from=trivy /usr/local/bin/trivy /usr/local/bin/trivy
COPY --from=trivy --chown=sbom:sbom /var/cache/trivy /var/cache/trivy
COPY --from=builder /out/sbom-gen /usr/local/bin/sbom-gen

ENV TRIVY_CACHE_DIR=/var/cache/trivy
USER sbom
ENTRYPOINT ["/usr/local/bin/sbom-gen"]
