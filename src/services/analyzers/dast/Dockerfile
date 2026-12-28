# syntax=docker/dockerfile:1
FROM golang:1.27-alpine AS builder
WORKDIR /src
COPY go.mod go.sum ./
COPY pkg ./pkg
COPY analyzers/dast ./analyzers/dast
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/dast-analyzer ./analyzers/dast

# OWASP ZAP 2.17.1 (security release), "bare" variant: same add-ons as "stable", without browsers and Python scripts.
FROM ghcr.io/zaproxy/zaproxy:2.17.1-bare@sha256:e9421ba95e28b0a901738be36ef3bc5697844185b839e1ae12ff1089a85821bc
USER root
# Only the add-ons of the scan plan and their dependencies stay (oast is required by ascanrules, callhome by ZAP
# itself; both are switched off in zap.go). Their digest is part of rulesetHash. Nothing is downloaded at run time.
RUN mkdir /tmp/keep && \
    for addon in ascanrules-release-84 automation-beta-0.62.0 callhome-release-0.23.0 commonlib-release-1.45.0 \
        database-alpha-0.9.0 network-beta-0.33.0 oast-beta-0.26.0 openapi-beta-58 pscan-alpha-0.6.0 \
        pscanrules-release-79 reports-release-0.46.0 spider-release-0.20.0; do \
      mv "/zap/plugin/${addon}.zap" /tmp/keep/ || exit 1; \
    done && \
    rm -rf /zap/plugin && mv /tmp/keep /zap/plugin && chmod -R a+rX,go-w /zap/plugin
COPY --from=builder /out/dast-analyzer /usr/local/bin/dast-analyzer
# UID of the user "zap" of the base image.
USER 1000
# The base image checks the ZAP daemon, which never runs here.
HEALTHCHECK NONE
ENTRYPOINT ["/usr/local/bin/dast-analyzer"]
