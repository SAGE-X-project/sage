#!/usr/bin/env bash
# Checks the rules of one adapter module that the compiler does not enforce:
# 1. the dependency budget: its packages and their tests import only the
#    standard library, the core module and what the file allowed-imports of
#    the module lists. What those bring along is pinned by go.mod and go.sum,
#    so a new indirect dependency shows in the change that adds it;
# 2. as in the core, no console output, environment access, init functions,
#    global logger or package-level variables in non-test code;
# 3. go.mod requires a version of the core that exists. The replace directive
#    hides a wrong one from every build here, but not from users.
# Run from the directory of the module.
set -euo pipefail

core=github.com/sage-x-project/sage/core
own=$(go list -m)
status=0

if [ ! -f allowed-imports ]; then
  printf '%s has no file allowed-imports\n' "$own" >&2
  exit 1
fi
allowed=$(grep -vE '^(#|$)' allowed-imports || true)

# Files for one system only import packages that the others do not show.
imports=$(for os in linux darwin windows; do
  GOOS=$os go list -f '{{range .Imports}}{{println .}}{{end}}{{range .TestImports}}{{println .}}{{end}}{{range .XTestImports}}{{println .}}{{end}}' ./... || exit 1
done | sort -u)
for pkg in $imports; do
  # Only the packages of the standard library have no dot before the slash.
  case "${pkg%%/*}" in *.*) ;; *) continue ;; esac
  found=no
  for entry in "$own" "$core" $allowed; do
    case "$pkg" in "$entry" | "$entry"/*) found=yes ;; esac
  done
  if [ "$found" = no ]; then
    printf 'import outside the budget of %s: %s\n' "$own" "$pkg" >&2
    status=1
  fi
done

if grep -qE "^(require)?[[:space:]]*$core v0\.0\.0( |\$)" go.mod; then
  printf '%s requires %s v0.0.0, which does not exist\n' "$own" "$core" >&2
  status=1
fi

forbidden='fmt\.Print|os\.Getenv|os\.LookupEnv|os\.Environ|os\.ExpandEnv|syscall\.Getenv|os\.Stdout|os\.Stderr|^func init\(\)|(^|[^.A-Za-z_])print(ln)?\(|"log"$|log\.(Print|Fatal|Panic|Default)|slog\.(Default|SetDefault|Debug|Info|Warn|Error|Log)\('
matches=$(grep -rnE "$forbidden" --include='*.go' . | grep -v '_test\.go:' || true)
if [ -n "$matches" ]; then
  printf 'forbidden pattern in non-test code:\n%s\n' "$matches" >&2
  status=1
fi

# Package-level variables: only error sentinels made with errors.New and
# compile-time interface assertions (var _ T = ...) are allowed. abigen
# exports the ABI of a contract as a variable, so its output is exempt.
vars=$(grep -rnE '^var ' --include='*.go' . | grep -v '_test\.go:' \
  | grep -vE '^\./internal/agentcardregistry/' \
  | grep -vE '^[^:]+:[0-9]+:var Err[A-Za-z0-9]* = errors\.New\(' \
  | grep -vE '^[^:]+:[0-9]+:var _ ' || true)
if [ -n "$vars" ]; then
  printf 'package-level variable in non-test code:\n%s\n' "$vars" >&2
  status=1
fi

if [ "$status" -eq 0 ]; then
  echo "budget of $own: ok"
fi
exit "$status"
