# syntax=docker/dockerfile:1
FROM golang:1.27-alpine AS builder
WORKDIR /src
COPY go.mod go.sum ./
COPY pkg ./pkg
COPY analyzers/sast ./analyzers/sast
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/sast-analyzer ./analyzers/sast

FROM python:3.12-slim
RUN useradd --create-home --uid 10001 --shell /usr/sbin/nologin scanner && \
    pip install --no-cache-dir semgrep==1.190.0 bandit==1.9.4 && \
    pip check
COPY --from=builder /out/sast-analyzer /usr/local/bin/sast-analyzer
USER scanner
ENTRYPOINT ["/usr/local/bin/sast-analyzer"]
