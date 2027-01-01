#!/usr/bin/env bash
# Generate the Go bindings of the 0.9.0 AgentCardRegistry from the ABI file
# published by the sage-contracts repository, with the abigen that matches the
# go-ethereum version in the go.mod of adapters/registry/ethereum.
#
# Usage:
#   tools/scripts/gen-bindings.sh [OUT_DIR]
#
# OUT_DIR defaults to adapters/registry/ethereum/internal/agentcardregistry.
# The bindings in pkg/blockchain/ethereum/contracts are not generated any more;
# see the doc.go there.
# The ABI is read from $CONTRACTS_DIR/v1/abi (default: .sage-contracts, a
# checkout of SAGE-X-project/sage-contracts at the commit in
# .contracts-version; `make contracts-checkout` creates it).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
CONTRACTS_DIR="${CONTRACTS_DIR:-$ROOT/.sage-contracts}"
ABI_DIR="$CONTRACTS_DIR/v1/abi"
MODULE="$ROOT/adapters/registry/ethereum"
OUT="${1:-$MODULE/internal/agentcardregistry}"
PKG=agentcardregistry

GETH_VERSION="$(cd "$MODULE" && go list -m -f '{{.Version}}' github.com/ethereum/go-ethereum)"
ABIGEN=(go run "github.com/ethereum/go-ethereum/cmd/abigen@${GETH_VERSION}")

CONTRACTS=(AgentCardRegistry)

if [ ! -d "$ABI_DIR" ]; then
  echo "gen-bindings: $ABI_DIR not found; run 'make contracts-checkout' or set CONTRACTS_DIR" >&2
  exit 1
fi

mkdir -p "$OUT"
for name in "${CONTRACTS[@]}"; do
  abi="$ABI_DIR/$name.json"
  if [ ! -f "$abi" ]; then
    echo "gen-bindings: missing ABI $abi; run 'make contracts-checkout' or set CONTRACTS_DIR" >&2
    exit 1
  fi
  "${ABIGEN[@]}" --abi "$abi" --pkg "$PKG" --type "$name" --out "$OUT/$name.go"
  echo "gen-bindings: $OUT/$name.go (abigen $GETH_VERSION)"
done
