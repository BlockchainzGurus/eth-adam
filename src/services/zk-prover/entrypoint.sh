#!/usr/bin/env sh
set -eu

PORT="${PORT:-8443}"
TLS_DIR="${TLS_CERT_DIR:-}"

set -- uvicorn app.main:app --host 0.0.0.0 --port "${PORT}"

if [ "${DEV_RELOAD:-0}" = "1" ]; then
  set -- "$@" --reload --reload-dir /app/app
fi

if [ -n "${TLS_DIR}" ] && [ -f "${TLS_DIR}/zk-prover.crt" ] && [ -f "${TLS_DIR}/zk-prover.key" ] && [ -f "${TLS_DIR}/ca.crt" ]; then
  # ssl.CERT_REQUIRED = 2 (mTLS contro la CA interna eth-adam)
  set -- "$@" \
    --ssl-certfile "${TLS_DIR}/zk-prover.crt" \
    --ssl-keyfile "${TLS_DIR}/zk-prover.key" \
    --ssl-ca-certs "${TLS_DIR}/ca.crt" \
    --ssl-cert-reqs 2
fi

exec "$@"
