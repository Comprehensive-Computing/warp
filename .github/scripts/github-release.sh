#!/usr/bin/env bash
set -euo pipefail

tag=$GITHUB_REF_NAME
version=$(bash .github/scripts/version.sh "$tag")
flags=()
if [[ $version == *-* ]]; then
    flags+=(--prerelease --latest=false)
fi

# Resume an interrupted upload without changing an already published release.
if draft=$(gh release view "$tag" --json isDraft --jq '.isDraft'); then
    [[ $draft == true ]] || exit 0
else
    gh release create "$tag" --verify-tag --draft --title "$tag" --generate-notes \
        --notes "Install with \`cargo install --locked warpgate-tui --version =$version\`."
fi
gh release upload "$tag" dist/* --clobber
gh release edit "$tag" --draft=false "${flags[@]}"
