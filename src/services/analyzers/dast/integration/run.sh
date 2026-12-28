#!/usr/bin/env bash
# Integration tests with the real ZAP and the real Compose entries. Usage: integration/run.sh [regular expression ...]
# Every expression runs in its own Compose project, in parallel. Needs Docker, openssl and about 3 GB of RAM per project.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../../../.." && pwd)"
HERE="${ROOT}/src/services/analyzers/dast"
IT_DIR="$(mktemp -d /tmp/dast-it.XXXXXX)"
export IT_DIR
chmod 755 "${IT_DIR}"
if [[ $# -eq 0 ]]; then set -- 'TestRealApps' 'TestRealStart' 'TestRealIsolation' 'TestRealHostile'; fi

compose() { docker compose --env-file /dev/null -p "$1" -f "${ROOT}/deploy/docker-compose.yml" -f "${HERE}/integration/override.yml" "${@:2}"; }
# shellcheck disable=SC2329  # invoked by the EXIT trap below
cleanup() {
  for i in $(seq 1 "${COUNT}"); do compose "dast-it-$$-${i}" down -v --remove-orphans >/dev/null 2>&1 || true; done
  rm -rf "${IT_DIR}"
}
COUNT=$#
trap cleanup EXIT

mkdir -p "${IT_DIR}/keys" "${IT_DIR}/certs"
openssl genpkey -algorithm ed25519 -out "${IT_DIR}/keys/dast.key" 2>/dev/null
openssl pkey -in "${IT_DIR}/keys/dast.key" -pubout -out "${IT_DIR}/keys/dast.pub"
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=it-ca -keyout "${IT_DIR}/ca.key" -out "${IT_DIR}/ca.crt" 2>/dev/null
for svc in dast-analyzer verifier; do
  dir="${IT_DIR}/certs/${svc}"
  mkdir -p "${dir}"
  openssl req -newkey rsa:2048 -nodes -subj "/CN=${svc}" -keyout "${dir}/${svc}.key" -out "${dir}/${svc}.csr" 2>/dev/null
  openssl x509 -req -in "${dir}/${svc}.csr" -CA "${IT_DIR}/ca.crt" -CAkey "${IT_DIR}/ca.key" -CAcreateserial -days 2 \
    -extfile <(printf 'subjectAltName=DNS:%s' "${svc}") -out "${dir}/${svc}.crt" 2>/dev/null
  cp "${IT_DIR}/ca.crt" "${dir}/ca.crt"
done
cp -R "${HERE}/testdata" "${IT_DIR}/testdata"

docker build -q -t dast-analyzer:test -f "${HERE}/Dockerfile" "${ROOT}/src/services" &
docker build -q -t dast-target:test -f "${ROOT}/src/services/analyzers/dast-target/Dockerfile" "${ROOT}/src/services" &
docker run --rm -v "${ROOT}/src:/app/src:ro" -v "${IT_DIR}:/out" -v eth-adam-go-cache:/go -v eth-adam-go-build-cache:/root/.cache/go-build \
  -e CGO_ENABLED=0 -w /app/src/services golang:1.27 \
  sh -c 'go test -c -tags=integration -o /out/dast.test ./analyzers/dast && chmod 755 /out/dast.test'
wait
chmod -R a+rX "${IT_DIR}/keys" "${IT_DIR}/certs" "${IT_DIR}/testdata"

status=0
pids=()
i=0
for run in "$@"; do
  i=$((i + 1))
  (
    code=0
    IT_RUN="${run}" compose "dast-it-$$-${i}" up --no-build --exit-code-from it-client it-client >"${IT_DIR}/log-${i}.txt" 2>&1 || code=$?
    echo "=== ${run} (exit ${code})"
    grep 'it-client' "${IT_DIR}/log-${i}.txt" | sed 's/^it-client-1 *| //' | grep -v 'Attaching'
    if [[ ${code} -ne 0 ]]; then tail -n 60 "${IT_DIR}/log-${i}.txt"; compose "dast-it-$$-${i}" logs --no-color --tail 60 dast-analyzer dast-target; fi
    exit "${code}"
  ) &
  pids+=($!)
done
for pid in "${pids[@]}"; do wait "${pid}" || status=1; done
exit "${status}"
