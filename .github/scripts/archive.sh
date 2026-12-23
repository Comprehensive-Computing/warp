#!/usr/bin/env bash
set -euo pipefail

target=$1
version=$2
binary_dir="target/$target/release"
archive="dist/warp-$version-$target"
mkdir -p dist
case "$target" in
    *-windows-msvc)
        # Compress-Archive stores the executable at the root alongside the licenses.
        BINARY="$binary_dir/warp.exe" ARCHIVE="$archive.zip" pwsh -NoProfile -NonInteractive -Command '
            $ErrorActionPreference = "Stop"
            Compress-Archive -LiteralPath $env:BINARY, "LICENSE-MIT", "LICENSE-APACHE", "README.md" -DestinationPath $env:ARCHIVE
        '
        ;;
    *)
        tar -czf "$archive.tar.gz" LICENSE-MIT LICENSE-APACHE README.md -C "$binary_dir" warp
        ;;
esac
