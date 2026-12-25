#!/usr/bin/env bash
# Builds the adapter in the current directory with the version of the core that
# its go.mod requires. Every other build here uses the core of the working tree
# instead, because of the replace directive, which does not count for users: they
# get the version that go.mod names, or a later one that they ask for.
# Needs the history of the repository.
set -euo pipefail

core=github.com/sage-x-project/sage/core
own=$(go list -m)
version=$(go list -m -f '{{.Version}}' "$core")

fail() {
  printf '%s requires %s %s: %s\n' "$own" "$core" "$version" "$1" >&2
  exit 1
}

# A pseudo-version ends with the time and the revision of its commit.
if [[ ! "$version" =~ [-.]([0-9]{14})-([0-9a-f]{12})$ ]]; then
  [ "$version" != v0.0.0 ] || fail 'there is no such version'
  echo "$own requires the release $version of the core, which only the release workflow can check"
  exit 0
fi
time=${BASH_REMATCH[1]} revision=${BASH_REMATCH[2]}
# Go takes only vX.0.0-TIME-REVISION, or a form with "0." before the time that
# follows a tag.
[[ "$version" =~ ^v[0-9]+\.0\.0-[0-9]{14}-|[-.]0\.[0-9]{14}- ]] || fail 'Go refuses a pseudo-version of this form'
root=$(git rev-parse --show-toplevel)
git merge-base --is-ancestor "$revision" HEAD 2>/dev/null || fail 'the commit is not in the history of this one'
[ "$(TZ=UTC git show -s --format=%cd --date=format-local:%Y%m%d%H%M%S "$revision")" = "$time" ] || fail 'the commit has another time'

dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
git -C "$root" archive "$revision" core | tar -x -C "$dir"
cp go.mod "$dir/adapter.mod"
cp go.sum "$dir/adapter.sum"
go mod edit -replace "$core=$dir/core" "$dir/adapter.mod"
go build -mod=mod -modfile="$dir/adapter.mod" ./... || fail 'the adapter does not build with it; require a newer commit'
echo "$own builds with the core $version that it requires"
