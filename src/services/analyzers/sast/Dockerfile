# syntax=docker/dockerfile:1
FROM golang:1.27-alpine AS builder
WORKDIR /src
COPY go.mod go.sum ./
COPY pkg ./pkg
COPY analyzers/sast ./analyzers/sast
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/sast-analyzer ./analyzers/sast

# Semgrep rules of the public registry, pinned to a commit and a checksum, fetched at build time
# because the service has no egress. Semgrep Rules License: they are not copied into this repository.
FROM alpine:3.21.10 AS rules
ARG SEMGREP_RULES_COMMIT=bcee624f7732fd29d7fea9a3256a4aa9d3a9bbe3
ADD --checksum=sha256:608db49226f57d2dc3ac0cf31ddfe1f1c7f45a2f42cf109388d8c8a6d6466ac4 \
    https://github.com/semgrep/semgrep-rules/archive/${SEMGREP_RULES_COMMIT}.tar.gz /tmp/rules.tar.gz
COPY analyzers/sast/select-rules.sh /tmp/select-rules.sh
RUN mkdir /tmp/all && tar -xzf /tmp/rules.tar.gz -C /tmp/all --strip-components=1 \
    && sh /tmp/select-rules.sh /tmp/all /opt/semgrep-rules

FROM python:3.12-slim
RUN useradd --create-home --uid 10001 --shell /usr/sbin/nologin scanner && \
    pip install --no-cache-dir semgrep==1.190.0 bandit==1.9.4 && \
    pip check
COPY --from=rules /opt/semgrep-rules /opt/semgrep-rules
COPY --chmod=0444 analyzers/sast/bandit.ini /opt/bandit.ini
COPY --from=builder /out/sast-analyzer /usr/local/bin/sast-analyzer
USER 10001
ENTRYPOINT ["/usr/local/bin/sast-analyzer"]
