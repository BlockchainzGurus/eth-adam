# syntax=docker/dockerfile:1
# Multi-stage Dockerfile riutilizzabile per tutti i microservizi Go in src/services/
FROM golang:1.27-alpine AS builder

ARG SERVICE
RUN test -n "${SERVICE}"

WORKDIR /src
COPY go.mod go.sum ./
COPY pkg ./pkg
COPY . .

RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/service "./${SERVICE}"

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=builder /out/service /service
USER nonroot:nonroot
ENTRYPOINT ["/service"]
