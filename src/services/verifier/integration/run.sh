#!/usr/bin/env bash
# Whole jobs on the real stack (analyzers, oracle, DB, prover, monitor, Besu) with a fake GitHub. Usage: integration/run.sh
# Needs Docker, openssl and python3. deploy/.env, keys and certificates are never read: setup.sh makes throwaway ones in a
# copy of deploy/. Compose project and volumes are its own and are removed at the end. Variables:
#   IT_GPU=1            adds docker-compose.cuda.yml (Shieldstral)
#   IT_EXPECT=CERTIFIED expected state of the clean repository (default REJECTED: without a model the LLM signs ERROR)
#   IT_PUBLIC=1         the fake GitHub says that the repository is public
#   IT_GEMINI_API_KEY, IT_LOCAL_LLM_BASE_URL, IT_LOCAL_LLM_MODEL  model for llm-analyzer
#   IT_KEEP=1           leaves the stack running
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../../.." && pwd)"
IT_DIR="$(mktemp -d /tmp/verifier-it.XXXXXX)"
export IT_DIR
chmod 755 "${IT_DIR}"
PROJECT="${IT_PROJECT:-verifier-it}"
DEPLOY="${IT_DIR}/repo/deploy"
FILES=(-f "${DEPLOY}/docker-compose.yml")
if [[ -n "${IT_GPU:-}" ]]; then FILES+=(-f "${DEPLOY}/docker-compose.cuda.yml"); fi
FILES+=(-f "${ROOT}/src/services/verifier/integration/override.yml")

compose() { docker compose --env-file "${DEPLOY}/.env" -p "${PROJECT}" "${FILES[@]}" "$@"; }
# Removes the volumes of the project except the weights of Shieldstral (several GB). Every run makes new passwords and
# keys, so a database or chain left by an earlier run must never be reused.
drop_volumes() {
  docker volume ls -q --filter "label=com.docker.compose.project=${PROJECT}" | grep -v '_hf-cache$' | xargs -r docker volume rm >/dev/null
}
# shellcheck disable=SC2329  # invoked by the EXIT trap below
cleanup() {
  if [[ -n "${IT_KEEP:-}" ]]; then echo "Stack left running: docker compose -p ${PROJECT} down -v"; return; fi
  # The weights of Shieldstral are several GB: keep their volume.
  compose down --remove-orphans >/dev/null 2>&1 || true
  drop_volumes || true
  rm -rf "${IT_DIR}"
}
trap cleanup EXIT

# A run stopped before its cleanup leaves containers and volumes: start from scratch.
docker compose -p "${PROJECT}" down --remove-orphans >/dev/null 2>&1 || true
drop_volumes || true

mkdir -p "${DEPLOY}/besu"
cp -R "${ROOT}/deploy/"{docker-compose.yml,docker-compose.cuda.yml,.env.example,postgres,proxy,scripts} "${DEPLOY}/"
cp "${ROOT}/deploy/besu/genesis.json" "${DEPLOY}/besu/"
ln -s "${ROOT}/src" "${IT_DIR}/repo/src"
"${DEPLOY}/scripts/setup.sh" >"${IT_DIR}/setup.log" 2>&1 || { tail -n 20 "${IT_DIR}/setup.log"; exit 1; }

mkdir "${IT_DIR}/client"
cp -R "${ROOT}/src/services/analyzers/dast/testdata" "${IT_DIR}/client/testdata"
SERVICES=(sbom-gen sast-analyzer dast-target dast-analyzer llm-analyzer oracle zk-prover zk-notary monitor contract-deployer)
compose build --quiet "${SERVICES[@]}" &
build=$!
docker run --rm -v "${ROOT}/src:/app/src:ro" -v "${IT_DIR}/client:/out" -v eth-adam-go-cache:/go -v eth-adam-go-build-cache:/root/.cache/go-build \
  -e CGO_ENABLED=0 -w /app/src/services golang:1.27 \
  sh -c 'go test -c -tags=integration -o /out/verifier.test ./verifier && chmod 755 /out/verifier.test'
wait "${build}"
chmod -R a+rX "${IT_DIR}/client/testdata"

NODES=(besu-node-1 besu-node-2 besu-node-3 besu-node-4)
if [[ -n "${IT_GPU:-}" ]]; then
  compose up -d --no-build shieldstral-vllm
  echo "Waiting for Shieldstral (the first start downloads the weights)..."
  until compose exec -T shieldstral-vllm python3 -c 'import urllib.request as u; u.urlopen("http://127.0.0.1:8000/health")' 2>/dev/null; do
    if [[ -z "$(compose ps -q --status running shieldstral-vllm)" ]]; then compose logs --tail 40 shieldstral-vllm; exit 1; fi
    sleep 5
  done
fi
compose up -d --no-build "${NODES[@]}" oracle
code=0
compose run --rm --no-TTY it-client || code=$?
if [[ ${code} -ne 0 ]]; then compose logs --no-color --tail 40 sbom-gen sast-analyzer dast-analyzer dast-target llm-analyzer oracle zk-prover monitor; fi
echo "=== analyzer versions recorded by oracle"
# shellcheck disable=SC2016  # expanded inside the container
compose exec -T certificate-db sh -c 'psql -U "$POSTGRES_USER" -d eth_adam_certs -Atc "select * from analyzer_versions"' || code=1
exit "${code}"
