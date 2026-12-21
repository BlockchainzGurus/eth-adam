#!/bin/sh
# Builds "sha256<TAB>ecosystem:name@versions" for every source file of the libraries of vendored-libs.txt.
# Run at image build time: each artifact is checked against its pinned checksum.
set -eu
list=$1
out=$2
tmp=$(mktemp -d)
: >"$tmp/all"
while read -r ecosystem name version url checksum; do
  case "$ecosystem" in '' | '#'*) continue ;; esac
  wget -q -O "$tmp/artifact" "$url"
  mkdir "$tmp/files"
  case "$ecosystem" in
  pypi)
    echo "$checksum  $tmp/artifact" | sha256sum -c -s
    case "$url" in
    *.tar.gz) tar -xzf "$tmp/artifact" -C "$tmp/files" ;;
    *) unzip -q "$tmp/artifact" -d "$tmp/files" ;;
    esac
    ;;
  npm)
    [ "$(openssl dgst -sha512 -binary "$tmp/artifact" | openssl base64 -A)" = "$checksum" ]
    tar -xzf "$tmp/artifact" -C "$tmp/files"
    ;;
  *) echo "unknown ecosystem $ecosystem" >&2 && exit 1 ;;
  esac
  # Same size threshold as minVendoredBytes (vendored.go).
  find "$tmp/files" -type f -size +511c \( -name '*.py' -o -name '*.js' -o -name '*.mjs' -o -name '*.cjs' \) \
    -exec sha256sum {} + | awk -v lib="$ecosystem:$name" -v v="$version" '{print $1 "\t" lib "\t" v}' >>"$tmp/all"
  rm -rf "$tmp/files" "$tmp/artifact"
done <"$list"
sort -u "$tmp/all" | awk -F'\t' '
  { key = $1 "\t" $2; if (!(key in versions)) { order[++n] = key; versions[key] = $3 } else versions[key] = versions[key] "," $3 }
  END { for (i = 1; i <= n; i++) { split(order[i], k, "\t"); if (!(k[1] in seen)) { seen[k[1]] = 1; print k[1] "\t" k[2] "@" versions[order[i]] } } }
' >"$out"
rm -rf "$tmp"
[ -s "$out" ]
