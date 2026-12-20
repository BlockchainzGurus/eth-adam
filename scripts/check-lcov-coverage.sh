#!/usr/bin/env bash
set -euo pipefail

if [ "$#" -lt 2 ]; then
  echo "Uso: $0 <file.lcov> <prefisso> [file escluso...]" >&2
  exit 1
fi

LCOV_FILE="$1"
PREFIX="$2"
shift 2

if [ ! -f "${LCOV_FILE}" ] || [ ! -s "${LCOV_FILE}" ]; then
  echo "Errore: file LCOV inesistente o vuoto: ${LCOV_FILE}" >&2
  exit 1
fi

EXCLUDED_COUNT="$#"
EXCLUDED_LIST=""
if [ "${EXCLUDED_COUNT}" -gt 0 ]; then
  EXCLUDED_LIST="$(printf '%s\n' "$@")"
fi

# shellcheck disable=SC2016
awk \
  -v prefix="${PREFIX}" \
  -v excluded_count="${EXCLUDED_COUNT}" \
  -v excluded_list="${EXCLUDED_LIST}" '
  BEGIN {
    if (excluded_count > 0) {
      n = split(excluded_list, tmp, "\n")
      for (i = 1; i <= n; i++) {
        if (tmp[i] != "") {
          excluded[tmp[i]] = 1
          excl_order[++num_excl] = tmp[i]
          seen_excl[tmp[i]] = 0
        }
      }
    }
    in_record = 0
    matched = 0
    failed = 0
    has_data = 0
    reset_record()
  }

  function reset_record() {
    sf = ""
    lf = 0; lh = 0
    brf = 0; brh = 0
    fnf = 0; fn_h = 0
  }

  function check_record() {
    if (!in_record || sf == "") {
      reset_record()
      in_record = 0
      return
    }
    if (sf in excluded) {
      seen_excl[sf] = 1
    } else if (index(sf, prefix) == 1) {
      matched++
      if (lh != lf || brh != brf || fn_h != fnf) {
        printf "Copertura incompleta per %s: LF=%d LH=%d BRF=%d BRH=%d FNF=%d FNH=%d\n",
          sf, lf, lh, brf, brh, fnf, fn_h > "/dev/stderr"
        failed = 1
      }
    }
    reset_record()
    in_record = 0
  }

  {
    sub(/\r$/, "")
  }

  /^SF:/ {
    if (in_record) {
      check_record()
    }
    has_data = 1
    in_record = 1
    sf = substr($0, 4)
    next
  }

  /^LF:/ { lf = substr($0, 4) + 0; next }
  /^LH:/ { lh = substr($0, 4) + 0; next }
  /^BRF:/ { brf = substr($0, 5) + 0; next }
  /^BRH:/ { brh = substr($0, 5) + 0; next }
  /^FNF:/ { fnf = substr($0, 5) + 0; next }
  /^FNH:/ { fn_h = substr($0, 5) + 0; next }

  /^end_of_record$/ {
    check_record()
    next
  }

  END {
    if (in_record) {
      check_record()
    }
    if (!has_data) {
      printf "Errore: file LCOV senza record SF: validi\n" > "/dev/stderr"
      exit 1
    }
    for (i = 1; i <= num_excl; i++) {
      ex = excl_order[i]
      if (!seen_excl[ex]) {
        printf "Errore: file escluso non presente nel report LCOV: %s\n", ex > "/dev/stderr"
        failed = 1
      }
    }
    if (matched == 0) {
      printf "Errore: nessun file (non escluso) corrisponde al prefisso %s\n", prefix > "/dev/stderr"
      exit 1
    }
    if (failed) {
      exit 1
    }
    printf "Copertura LCOV 100%% verificata su %d file con prefisso %s\n", matched, prefix
  }
' "${LCOV_FILE}"
