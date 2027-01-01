#!/bin/bash
# Sets the version of the root module: the tools and the container image.
# It writes the two files that hold the version. The core and the adapters have
# no version file; their tags are their versions (docs/dev/releasing-modules.md).

set -e

VERSION_PATTERN='[0-9]+\.[0-9]+\.[0-9]+(-[a-zA-Z0-9.]+)?'

# Script location
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

VERSION_FILE="$PROJECT_ROOT/VERSION"
VERSION_GO="$PROJECT_ROOT/pkg/version/version.go"

usage() {
    echo "Usage: $0 <new-version>"
    echo ""
    echo "Examples:"
    echo "  $0 1.6.0"
    echo "  $0 1.6.0-rc.1"
    echo ""
    echo "This script updates the version in VERSION and pkg/version/version.go."
    exit 1
}

if [ $# -ne 1 ]; then
    usage
fi

NEW_VERSION="$1"

if ! [[ "$NEW_VERSION" =~ ^${VERSION_PATTERN}$ ]]; then
    echo "Error: Invalid version format. Use semantic versioning (e.g., 1.6.0 or 1.6.0-rc.1)"
    exit 1
fi

echo "Current version: $(cat "$VERSION_FILE")"
echo "New version:     $NEW_VERSION"

read -p "Update version to $NEW_VERSION? (y/N) " -n 1 -r
echo
if [[ ! $REPLY =~ ^[Yy]$ ]]; then
    echo "Aborted."
    exit 0
fi

echo "$NEW_VERSION" > "$VERSION_FILE"
sed -i.bak -E "s/Version = \"${VERSION_PATTERN}\"/Version = \"${NEW_VERSION}\"/" "$VERSION_GO"
rm -f "$VERSION_GO.bak"

# The Go file is changed by a pattern, so check that the pattern matched.
if ! grep -qF "Version = \"$NEW_VERSION\"" "$VERSION_GO"; then
    echo "Error: pkg/version/version.go does not have the new version"
    exit 1
fi

echo "VERSION and pkg/version/version.go have $NEW_VERSION."
echo "Check the change with git diff. docs/dev/releasing-modules.md has the next steps."
