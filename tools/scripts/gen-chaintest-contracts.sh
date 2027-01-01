#!/usr/bin/env bash
# Compile the 0.9.0 registry contracts at the commit in .contracts-version and
# write their creation bytecode for the chain tests of the Ethereum adapter
# (adapters/registry/ethereum/chaintest). Run it when .contracts-version moves;
# a test there fails until the file names the same commit.
#
# Usage:
#   tools/scripts/gen-chaintest-contracts.sh
#
# Needs Node.js, and network access for npm and the Solidity compiler unless
# both are cached. The contracts are read from $CONTRACTS_DIR (default:
# .sage-contracts, made by `make contracts-checkout`).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
CONTRACTS_DIR="${CONTRACTS_DIR:-$ROOT/.sage-contracts}"
PIN="$(cat "$ROOT/.contracts-version")"
OUT="$ROOT/adapters/registry/ethereum/chaintest/testdata/contracts.json"

if [ "$(git -C "$CONTRACTS_DIR" rev-parse HEAD)" != "$PIN" ] || [ -n "$(git -C "$CONTRACTS_DIR" status --porcelain -- v1/ethereum/contracts v1/ethereum/hardhat.config.js v1/ethereum/package.json v1/ethereum/package-lock.json)" ]; then
  echo "gen-chaintest-contracts: $CONTRACTS_DIR is not a clean checkout of $PIN; run 'make contracts-checkout'" >&2
  exit 1
fi

cd "$CONTRACTS_DIR/v1/ethereum"
[ -d node_modules ] || npm ci --no-audit --no-fund
npx --no-install hardhat compile --force

mkdir -p "$(dirname "$OUT")"
node -e '
  const fs = require("fs");
  const [pin, out] = process.argv.slice(1);
  const contracts = {};
  for (const [name, dir] of [["AgentCardRegistry", ""], ["AgentCardVerifyHook", ""], ["Ed25519Verifier", "crypto/"]]) {
    contracts[name] = JSON.parse(fs.readFileSync(`artifacts/contracts/${dir}${name}.sol/${name}.json`)).bytecode;
  }
  fs.writeFileSync(out, JSON.stringify({ commit: pin, contracts }, null, 2) + "\n");
' "$PIN" "$OUT"
echo "gen-chaintest-contracts: $OUT"
