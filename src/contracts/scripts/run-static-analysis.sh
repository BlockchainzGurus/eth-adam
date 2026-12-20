#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CONTRACTS_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${CONTRACTS_DIR}/../.." && pwd)"
REPORT_DIR="${CONTRACTS_DIR}/reports"

FOUNDRY_IMAGE="ghcr.io/foundry-rs/foundry:v1.11.0@sha256:73cea6c040a2389ba81024b192450226be495638e390d3aa1a943c69b4d94610"
NODE_IMAGE="node:22-alpine"
SOLHINT_VERSION="6.2.5"
REMIX_ANALYZER_VERSION="0.5.100"

mkdir -p "${REPORT_DIR}"

if ! command -v docker >/dev/null 2>&1 || ! docker info >/dev/null 2>&1; then
  echo "Errore: Docker non disponibile o daemon non attivo." >&2
  exit 1
fi

TMP_BUILD_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_BUILD_DIR}"' EXIT
mkdir -p "${TMP_BUILD_DIR}/out" "${TMP_BUILD_DIR}/cache"

echo "[1/4] Esecuzione forge test -vvv --gas-report..."
docker run --rm --user "$(id -u):$(id -g)" --entrypoint forge \
  -v "${REPO_ROOT}/src:/w/src:ro" -w /w/src/contracts \
  -e FOUNDRY_OUT=/tmp/out -e FOUNDRY_CACHE_PATH=/tmp/cache \
  "${FOUNDRY_IMAGE}" test -vvv --gas-report \
  > "${REPORT_DIR}/forge-test-gas.txt"

echo "[2/4] Esecuzione forge coverage --report summary..."
docker run --rm --user "$(id -u):$(id -g)" --entrypoint forge \
  -v "${REPO_ROOT}/src:/w/src:ro" -w /w/src/contracts \
  -e FOUNDRY_OUT=/tmp/out -e FOUNDRY_CACHE_PATH=/tmp/cache \
  "${FOUNDRY_IMAGE}" coverage --report summary \
  > "${REPORT_DIR}/forge-coverage.txt"

echo "[3/4] Esecuzione Solhint (${SOLHINT_VERSION}, --max-warnings 0) su src/**/*.sol..."
docker run --rm --user "$(id -u):$(id -g)" \
  -v "${CONTRACTS_DIR}:/app:ro" -w /app \
  -e HOME=/tmp -e npm_config_cache=/tmp/npm \
  "${NODE_IMAGE}" npx --yes "solhint@${SOLHINT_VERSION}" --max-warnings 0 'src/**/*.sol' \
  > "${REPORT_DIR}/solhint.txt"
if [ -z "$(tr -d '[:space:]' < "${REPORT_DIR}/solhint.txt")" ]; then
  printf 'Solhint: 0 errors, 0 warnings across src/**/*.sol\n' > "${REPORT_DIR}/solhint.txt"
fi

echo "[4/4] Esecuzione Remix Solidity Analyzer (${REMIX_ANALYZER_VERSION}) su AST Solc 0.8.28..."
docker run --rm --user "$(id -u):$(id -g)" --entrypoint forge \
  -v "${REPO_ROOT}/src:/w/src:ro" \
  -v "${TMP_BUILD_DIR}:/tmp/build" \
  -w /w/src/contracts \
  -e FOUNDRY_OUT=/tmp/build/out -e FOUNDRY_CACHE_PATH=/tmp/build/cache \
  "${FOUNDRY_IMAGE}" build --ast --force >/dev/null

docker run --rm --user "$(id -u):$(id -g)" \
  -v "${TMP_BUILD_DIR}/out:/out:ro" -w /tmp \
  -e HOME=/tmp -e npm_config_cache=/tmp/npm \
  -e REMIX_ANALYZER_VERSION="${REMIX_ANALYZER_VERSION}" \
  "${NODE_IMAGE}" sh -c '
    npm install --no-save --prefix /tmp/ra "@remix-project/remix-analyzer@${REMIX_ANALYZER_VERSION}" >/dev/null 2>&1
    NODE_PATH=/tmp/ra/node_modules node - <<'\''JS'\'' >/dev/null
const fs = require("fs");
const path = require("path");
const { CodeAnalysis } = require("@remix-project/remix-analyzer");

function walkJson(dir, acc = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) walkJson(full, acc);
    else if (entry.name.endsWith(".json")) acc.push(full);
  }
  return acc;
}

const sources = {};
const contracts = {};
const idToPath = {};

const allowedRoots = ["src/", "lib/openzeppelin-contracts/contracts/"];
const excludedSources = new Set(["src/verifiers/HonkVerifier.sol"]);

for (const file of walkJson("/out")) {
  const art = JSON.parse(fs.readFileSync(file, "utf8"));
  if (!art.ast || !art.ast.absolutePath) continue;
  const srcPath = art.ast.absolutePath;
  if (!allowedRoots.some((prefix) => srcPath.startsWith(prefix))) continue;

  const contractName = path.basename(file, ".json");
  const fileId = art.id !== undefined ? art.id : art.ast.id;
  idToPath[String(fileId)] = srcPath;
  if (excludedSources.has(srcPath)) continue;

  sources[srcPath] = { ast: art.ast };
  if (!contracts[srcPath]) contracts[srcPath] = {};
  contracts[srcPath][contractName] = {
    abi: art.abi || [],
    evm: {
      bytecode: art.bytecode || { object: "" },
      deployedBytecode: art.deployedBytecode || { object: "" },
    },
  };
}

const runner = new CodeAnalysis();
const allIndices = runner.modules().map((_, idx) => idx);
const rawResults = runner.run({ sources, contracts }, allIndices);

function locationPath(loc) {
  if (!loc) return "";
  const parts = String(loc).split(":");
  const fileId = parts[parts.length - 1];
  return idToPath[fileId] || "";
}

const version = process.env.REMIX_ANALYZER_VERSION || "unknown";
const lines = [];
lines.push("# Report Analisi Statica - Remix Solidity Analyzer");
lines.push("");
lines.push(`- **Analizzatore**: \`@remix-project/remix-analyzer@${version}\``);
lines.push("- **Compiler**: Solc 0.8.28 (Foundry AST)");
lines.push(`- **Moduli eseguiti**: ${rawResults.length}`);
lines.push("- **Target**: `src/CertificateRegistry.sol`, `src/interfaces/IZKVerifier.sol`, `src/verifiers/MockZKVerifier.sol`, `src/verifiers/TLSNotaryZKTLSAdapter.sol`, `src/verifiers/NoirVerifierAdapter.sol`");
lines.push("- **Esclusioni**: `src/verifiers/HonkVerifier.sol` (verifier UltraHonk auto-generato da Barretenberg `bb 6.0.0`, non scritto manualmente; escluso dai sorgenti analizzati e verificato bit-a-bit in CI)");
lines.push("");

let srcFindingCount = 0;
let internalErrorCount = 0;

lines.push("## Risultati sui contratti `src/`");
lines.push("");

const moduleCounts = [];
for (const mod of rawResults) {
  const items = (mod.report || []).filter((item) => {
    if (item.error) {
      internalErrorCount += 1;
      return true;
    }
    const p = locationPath(item.location);
    return p.startsWith("src/") && !excludedSources.has(p);
  });
  if (items.length === 0) continue;

  const cleanName = mod.name.replace(/:\s*$/, "");
  moduleCounts.push(`- \`${cleanName}\`: ${items.length}`);
  lines.push(`### ${mod.name}`);
  for (const item of items) {
    srcFindingCount += 1;
    const filePath = locationPath(item.location) || "unknown";
    const msg = String(item.warning || item.error || "").replace(/\s+/g, " ").trim();
    lines.push(`- **File**: \`${filePath}\` (\`${item.location || "n/a"}\`) - ${msg}`);
  }
  lines.push("");
}

if (srcFindingCount === 0 && internalErrorCount === 0) {
  lines.push("Nessuna segnalazione rilevata sui contratti target.");
  lines.push("");
}

lines.push("## Riepilogo");
lines.push("");
lines.push(`- **Errori interni dell'\''analizzatore**: ${internalErrorCount}`);
lines.push(`- **Segnalazioni su \`src/\`**: ${srcFindingCount}`);
if (moduleCounts.length > 0) {
  lines.push("");
  lines.push("### Conteggio per modulo");
  lines.push(...moduleCounts);
}

fs.writeFileSync("/tmp/remix-analyzer.md", lines.join("\n") + "\n", "utf8");
if (internalErrorCount > 0) process.exit(1);
JS
    cat /tmp/remix-analyzer.md
  ' > "${REPORT_DIR}/remix-analyzer.md"

echo "[OK] Report generati in ${REPORT_DIR}"
