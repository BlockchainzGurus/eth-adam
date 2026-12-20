# syntax=docker/dockerfile:1
FROM golang:1.27-alpine AS builder
WORKDIR /src
COPY go.mod go.sum ./
COPY pkg ./pkg
COPY analyzers/dast-target ./analyzers/dast-target
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/dast-target ./analyzers/dast-target

FROM python:3.12-slim
# La sandbox gira su rete internal senza Internet: i framework webapp supportati dal perimetro v1 sono
# pre-installati con versioni esatte (requirements.txt) e verificati con `pip check`.
COPY analyzers/dast-target/requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt && \
    pip check && \
    rm /tmp/requirements.txt && \
    useradd --create-home --uid 10001 --shell /usr/sbin/nologin sandbox
COPY --from=builder /out/dast-target /usr/local/bin/dast-target
USER sandbox
ENTRYPOINT ["/usr/local/bin/dast-target"]
