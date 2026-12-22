#!/usr/bin/env bash
set -euo pipefail

version=$(bash .github/scripts/version.sh "$GITHUB_REF_NAME")
package="warpgate-tui-$version"
mkdir -p dist
# A retry may find this version already published. Never pair it with a different commit.
curl -fsSL --retry 5 --retry-all-errors --retry-delay 5 \
    "https://static.crates.io/crates/warpgate-tui/$package.crate" -o "dist/$package.crate"
tar -xOf "dist/$package.crate" "$package/.cargo_vcs_info.json" |
    jq -e --arg sha "$(git rev-parse HEAD)" '.git.sha1 == $sha and (.git.dirty != true)'

cargo build --release --locked
tar -czf "dist/warp-$version-x86_64-unknown-linux-gnu.tar.gz" \
    LICENSE-MIT LICENSE-APACHE README.md -C target/release warp
cd dist
sha256sum ./*.crate ./*.tar.gz > SHA256SUMS
