#!/bin/sh
set -eu

: "${PG_TLS_NAME:?PG_TLS_NAME must be set (e.g. identity-db or certificate-db)}"

TLS_RO_DIR="/etc/eth-adam/certs-ro"
TLS_RUN_DIR="/run/pg-tls"

mkdir -p "${TLS_RUN_DIR}"
cp "${TLS_RO_DIR}/ca.crt" "${TLS_RUN_DIR}/ca.crt"
cp "${TLS_RO_DIR}/${PG_TLS_NAME}.crt" "${TLS_RUN_DIR}/server.crt"
cp "${TLS_RO_DIR}/${PG_TLS_NAME}.key" "${TLS_RUN_DIR}/server.key"

chown -R postgres:postgres "${TLS_RUN_DIR}"
chmod 0700 "${TLS_RUN_DIR}"
chmod 0644 "${TLS_RUN_DIR}/ca.crt" "${TLS_RUN_DIR}/server.crt"
chmod 0600 "${TLS_RUN_DIR}/server.key"

exec docker-entrypoint.sh "$@"
