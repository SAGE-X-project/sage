#!/usr/bin/env bash
# Runs a command in the directory of every adapter module, and fails when
# there is no module or the command fails in one:
#   adapters/scripts/each-module.sh go vet ./...
set -euo pipefail

root=$(git rev-parse --show-toplevel)
mods=$(git -C "$root" ls-files ':(glob)adapters/**/go.mod')
if [ -z "$mods" ]; then
  echo "no module under adapters/" >&2
  exit 1
fi
for mod in $mods; do
  dir=${mod%/go.mod}
  echo "== $dir"
  (cd "$root/$dir" && "$@")
done
