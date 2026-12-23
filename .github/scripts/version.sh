#!/usr/bin/env bash
set -euo pipefail

# Cargo parses SemVer. Keep one spelling across Git tags and the registry.
version=$(cargo metadata --locked --no-deps --format-version 1 |
    jq -er '.packages[] | select(.name == "warpgate-tui") | .version' | tr -d '\r')
if [[ $version == *+* ]]; then
    echo "Use a release version without build metadata." >&2
    exit 1
fi
if [[ $# -gt 0 && $1 != "v$version" ]]; then
    echo "Expected tag v$version, got $1." >&2
    exit 1
fi
echo "$version"
