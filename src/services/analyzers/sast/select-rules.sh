#!/bin/sh
# Copies the security and secrets rules of the selected languages: select-rules.sh <semgrep-rules> <dest>.
set -eu
src=$1
dest=$2
cd "$src"
find bash c csharp dockerfile generic go java javascript kotlin php python ruby rust scala solidity \
    terraform typescript yaml -type f \( -name '*.yaml' -o -name '*.yml' \) \
    \( -path '*/security/*' -o -path 'generic/secrets/*' \) ! -name '*.test.*' ! -name '*.fixed.*' |
    while read -r rule; do
        # Test targets of the YAML rules are YAML too: keep only rule files.
        if grep -q '^rules:' "$rule"; then
            mkdir -p "$dest/$(dirname "$rule")"
            cp "$rule" "$dest/$rule"
        fi
    done
test -d "$dest/python"
