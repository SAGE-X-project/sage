#!/usr/bin/env bash
# The Go toolchain version is declared once in go.mod (`toolchain goX.Y.Z`),
# and the second release that the CI tests once in docs/GO_VERSION_REQUIREMENT.md.
# This script fails when a Dockerfile, a workflow, another module, README.md or
# that document says something else, and for a version in a workflow that it
# cannot read.
set -euo pipefail
cd "$(dirname "$0")/../.."

doc=docs/GO_VERSION_REQUIREMENT.md
want=$(sed -n 's/^toolchain go\([0-9.]*\)$/\1/p' go.mod)
language=$(sed -n 's/^go \([0-9.]*\)$/\1/p' go.mod)
second=$(sed -n 's/^| Second release that the CI tests | Go \([0-9.]*\) |.*/\1/p' "$doc")
if [ -z "$want" ] || [ -z "$language" ] || [ -z "$second" ]; then
  echo "go.mod needs a go and a toolchain line, and $doc the second release" >&2
  exit 1
fi

fail=0
bad() { echo "$1: $2; want $3" >&2; fail=1; }

for f in Dockerfile deployments/docker/Dockerfile; do
  while IFS= read -r line; do
    case $line in
      "FROM golang:$want-alpine@sha256:"*) ;;
      *) bad "$f" "$line" "golang:$want-alpine with a digest" ;;
    esac
  done < <(grep -iE '^ *FROM .*golang' "$f" || echo "no golang image")
done

# Every line of a workflow that sets a Go version has one of these forms.
for f in .github/workflows/*.yml; do
  while IFS= read -r line; do
    value=$(sed -E 's/^[- ]*(GO_VERSION|go-version|go): *//; s/ +#.*$//' <<<"$line")
    case $value in
      "'$want'" | '${{ env.GO_VERSION }}' | '${{ matrix.go }}' | "['$want', '$second']") ;;
      *) bad "$f" "$line" "'$want' or ['$want', '$second']" ;;
    esac
  done < <(grep -E '^[- ]*(GO_VERSION|go-version|go):' "$f" || true)
done

while IFS= read -r f; do
  if grep -q '^toolchain ' "$f"; then bad "$f" "has a toolchain line" "it only in the root go.mod"; fi
  grep -qx "go $language" "$f" || bad "$f" "$(grep '^go ' "$f" || echo 'no go line')" "go $language"
done < <(git ls-files -- '*/go.mod')

grep -qF "You need Go ${language%.*} or later" README.md || bad README.md "the quick start names another minimum" "Go ${language%.*}"
grep -qF "container images | Go $want |" "$doc" || bad "$doc" "the table has another toolchain" "$want"
grep -qF "users of the modules | Go $language |" "$doc" || bad "$doc" "the table has another minimum" "$language"

[ $fail -eq 0 ] && echo "Go $want (language $language, second release $second) is consistent"
exit $fail
