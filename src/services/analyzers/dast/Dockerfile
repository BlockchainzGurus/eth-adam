# syntax=docker/dockerfile:1
FROM golang:1.27-alpine AS builder
WORKDIR /src
COPY go.mod go.sum ./
COPY pkg ./pkg
COPY analyzers/dast ./analyzers/dast
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/dast-analyzer ./analyzers/dast

# Base per runner DAST (OWASP ZAP / sandbox HTTP client)
FROM ghcr.io/zaproxy/zaproxy:stable
USER root
COPY --from=builder /out/dast-analyzer /usr/local/bin/dast-analyzer
USER zap
ENTRYPOINT ["/usr/local/bin/dast-analyzer"]
