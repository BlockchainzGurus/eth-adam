#!/usr/bin/env bash
set -euo pipefail

# Avvia Shieldstral-1.0-3B localmente su macOS Apple Silicon con accelerazione Metal.
# Il container llm-analyzer raggiunge questo server via GUARDRAIL_BASE_URL=http://host.docker.internal:11435/v1

PORT="${SHIELDSTRAL_PORT:-11435}"
MODEL_PATH="${SHIELDSTRAL_GGUF_PATH:-}"
HF_REPO="${SHIELDSTRAL_HF_REPO:-noctrex/Shieldstral-1.0-3B-GGUF:Q4_K_M}"

if ! command -v llama-server >/dev/null 2>&1; then
  cat >&2 <<'EOF'
Errore: 'llama-server' (llama.cpp) non trovato.
Installalo su macOS con Homebrew (compilato con supporto Metal):
  brew install llama.cpp
EOF
  exit 1
fi

ARGS=(
  --host 0.0.0.0
  --port "${PORT}"
  --n-gpu-layers 99
  # Contesto su cui il modello è stato addestrato, intero per una sola richiesta: con più slot verrebbe diviso.
  --ctx-size 32768
  --parallel 1
)

if [[ -n "${MODEL_PATH}" ]]; then
  echo "[eth-adam] Avvio Shieldstral da file locale: ${MODEL_PATH} (porta ${PORT}, Metal)"
  exec llama-server -m "${MODEL_PATH}" "${ARGS[@]}"
else
  echo "[eth-adam] Avvio Shieldstral da Hugging Face GGUF: ${HF_REPO} (porta ${PORT}, Metal)"
  exec llama-server -hf "${HF_REPO}" "${ARGS[@]}"
fi
