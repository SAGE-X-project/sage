#!/usr/bin/env bash
# The Go toolchain version is declared once in go.mod (`toolchain goX.Y.Z`).
# The Dockerfiles and the GitHub workflows must build with the same version;
# this script fails when any of them drifts. A matrix (`go: ['X', 'Y']`) names
# the supported Go releases, the toolchain version first.
set -euo pipefail
cd "$(dirname "$0")/../.."

want=$(sed -n 's/^toolchain go\([0-9.]*\).*/\1/p' go.mod)
if [ -z "$want" ]; then
  echo "go.mod has no toolchain directive" >&2
  exit 1
fi

fail=0
for f in Dockerfile deployments/docker/Dockerfile; do
  [ -f "$f" ] || continue
  got=$(sed -n 's/^FROM golang:\([0-9.]*\)-alpine.*/\1/p' "$f" | head -1)
  if [ "$got" != "$want" ]; then echo "$f: golang image $got, go.mod toolchain $want" >&2; fail=1; fi
done
for f in .github/workflows/*.yml; do
  while IFS= read -r got; do
    if [ "$got" != "$want" ]; then echo "$f: GO_VERSION $got, go.mod toolchain $want" >&2; fail=1; fi
  done < <(sed -n "s/^ *GO_VERSION: *'\([0-9.]*\)'.*/\1/p" "$f")
  while IFS= read -r got; do
    if [ "$got" != "$want" ]; then echo "$f: go-version $got, go.mod toolchain $want" >&2; fail=1; fi
  done < <(sed -n "s/^ *go-version: *'\([0-9.]*\)'.*/\1/p" "$f")
  while IFS= read -r got; do
    if [ "$got" != "$want" ]; then echo "$f: Go matrix starts with $got, go.mod toolchain $want" >&2; fail=1; fi
  done < <(sed -n "s/^ *go: *\['\([0-9.]*\)'.*/\1/p" "$f")
done
got=$(sed -n 's|.*badge/Go-\([0-9.]*\)-blue.*|\1|p' README.md)
if [ "$got" != "$want" ]; then echo "README.md: Go badge $got, go.mod toolchain $want" >&2; fail=1; fi
[ $fail -eq 0 ] && echo "Go version $want is consistent across go.mod, Dockerfiles, workflows and README.md"
exit $fail
