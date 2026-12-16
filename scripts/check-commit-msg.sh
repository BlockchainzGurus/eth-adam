#!/usr/bin/env bash
set -euo pipefail

# Enforces Conventional Commits format locally (lefthook commit-msg) and in CI.
PATTERN='^(feat|fix|sec|docs|style|refactor|perf|test|build|ci|chore|revert)(\([a-z0-9._/-]+\))?!?: .{3,100}$'

read_subject() {
  if [[ $# -eq 0 ]]; then
    echo "Usage: $0 <commit-msg-file> | --stdin | --msg <subject>" >&2
    exit 2
  fi

  case "$1" in
    --stdin)
      head -n1
      ;;
    --msg)
      if [[ $# -lt 2 ]]; then
        echo "Error: --msg requires an argument" >&2
        exit 2
      fi
      printf '%s\n' "$2" | head -n1
      ;;
    *)
      if [[ ! -f "$1" ]]; then
        echo "Error: commit message file not found: $1" >&2
        exit 2
      fi
      grep -v '^[[:space:]]*#' "$1" | head -n1 || true
      ;;
  esac
}

subject="$(read_subject "$@")"
subject="${subject%$'\r'}"

if [[ -z "${subject}" ]]; then
  echo "[commit-checker] Errore: messaggio di commit vuoto." >&2
  exit 1
fi

# Consenti header generati automaticamente da Git merge/revert.
if [[ "${subject}" =~ ^Merge\  ]] || [[ "${subject}" =~ ^Revert\ \" ]]; then
  exit 0
fi

if [[ "${subject}" =~ ${PATTERN} ]]; then
  exit 0
fi

cat >&2 <<EOF
[commit-checker] Commit rifiutato: il titolo non rispetta lo standard Conventional Commits.
  Ricevuto: "${subject}"
  Formato atteso: <type>(<scope opzionale>): <descrizione breve (3..100 caratteri)>
  Tipi ammessi: feat, fix, sec, docs, style, refactor, perf, test, build, ci, chore, revert
  Esempi validi:
    feat(llm): screen full payload with shieldstral
    sec(ci): enforce govulncheck and gitleaks
    fix(monitor): reject sast fail overridden by llm pass
EOF
exit 1
