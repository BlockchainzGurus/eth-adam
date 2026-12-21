# syntax=docker/dockerfile:1
# Container air-gapped dedicato per sbom-gen: Syft e Trivy fissati per digest, database CVE e indice del
# vendored code preparati al build, perché a runtime il servizio non ha rete.
# Aggiornare il database: docker compose build --no-cache sbom-gen
FROM golang:1.27-alpine AS builder
WORKDIR /src
COPY go.mod go.sum ./
COPY pkg ./pkg
COPY sbom-gen ./sbom-gen
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/sbom-gen ./sbom-gen

# v1.58.0
FROM anchore/syft@sha256:1be4f32a53fdf0e20751603b88a26853044648089a017cc5cad7f5778a9fda03 AS syft

# v0.77.0. Le 0.69.4-0.69.6 sono state compromesse (GHSA-69fq-xp46-6x23): mai un tag senza digest.
FROM aquasec/trivy@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36 AS trivy

# Latest CVE database at build time. Its digest and date are recorded in the image and end up in
# engineVersion and rulesetHash. Change DB_REFRESH (or use --no-cache) to download it again.
FROM trivy AS trivydb
ARG DB_REFRESH=unset
RUN echo "db refresh: ${DB_REFRESH}" && mkdir -p /var/cache/trivy /opt/sbom && \
    trivy image --download-db-only --no-progress --cache-dir /var/cache/trivy && \
    chmod -R a+rX,a-w /var/cache/trivy
WORKDIR /var/cache/trivy/db
RUN sha256sum trivy.db > /opt/sbom/trivy-db.sha256 && \
    cat /opt/sbom/trivy-db.sha256 metadata.json

FROM alpine:3.21.10@sha256:bc21487101ae47172509130ee1092cc273a831968d64b617776d1f69c81e42ab AS vendored
RUN apk add --no-cache openssl
COPY sbom-gen/vendored-libs.txt sbom-gen/build-vendored-index.sh /tmp/
RUN sh /tmp/build-vendored-index.sh /tmp/vendored-libs.txt /tmp/vendored-index.tsv && wc -l /tmp/vendored-index.tsv

FROM alpine:3.21.10@sha256:bc21487101ae47172509130ee1092cc273a831968d64b617776d1f69c81e42ab
RUN adduser -D -u 10001 -s /sbin/nologin sbom
COPY --from=syft /syft /usr/local/bin/syft
COPY --from=trivy /usr/local/bin/trivy /usr/local/bin/trivy
COPY --from=trivydb /var/cache/trivy /var/cache/trivy
COPY --from=trivydb /opt/sbom/trivy-db.sha256 /opt/sbom/trivy-db.sha256
COPY --from=vendored --chmod=0444 /tmp/vendored-index.tsv /opt/sbom/vendored-index.tsv
COPY --chmod=0444 sbom-gen/syft.yaml sbom-gen/trivy.yaml sbom-gen/trivyignore /opt/sbom/
COPY --from=builder /out/sbom-gen /usr/local/bin/sbom-gen

ENV TRIVY_CACHE_DIR=/var/cache/trivy
USER 10001
ENTRYPOINT ["/usr/local/bin/sbom-gen"]
