#!/usr/bin/env bash
# Fail if any non-test file under pkg/ declares func init(). Library packages
# must not register themselves as an import side effect; wiring belongs to the
# caller.
set -euo pipefail
cd "$(dirname "$0")/../.."
hits=$(grep -rn "^func init()" pkg --include='*.go' | grep -v "_test.go" || true)
if [ -n "$hits" ]; then
  echo "init() is not allowed in pkg/ (REFACTORING_DESIGN.md Phase 1.5):"
  echo "$hits"
  exit 1
fi
echo "no init() in pkg/"
