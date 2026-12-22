#!/usr/bin/env bash
set -euo pipefail

fail() { echo "$*" >&2; exit 1; }

bump=${1:-current}
current=$(bash .github/scripts/version.sh)
IFS=. read -r major minor patch <<< "${current%%-*}"
case "$bump" in
    current) version=$current ;;
    patch)   version="$major.$minor.$((patch + 1))" ;;
    minor)   version="$major.$((minor + 1)).0" ;;
    major)   version="$((major + 1)).0.0" ;;
    *) fail "Usage: just release [patch|minor|major]" ;;
esac
tag="v$version"

check_checkout() {
    [[ $(git branch --show-current) == main ]] || fail "Release from main."
    [[ -z $(git status --porcelain) ]] || fail "Commit your changes before releasing."
    [[ $(git rev-parse HEAD) == "$base" ]] || fail "The working branch changed during release."
}

base=$(git rev-parse --verify --quiet HEAD) || fail "Commit the project before releasing."
check_checkout
git fetch origin main
[[ $(git rev-parse FETCH_HEAD) == "$base" ]] || fail "Release from the current tip of origin/main."
remote_tag=$(git ls-remote --refs origin "refs/tags/$tag")
if [[ -n $remote_tag ]] || git show-ref --verify --quiet "refs/tags/$tag"; then
    fail "Tag $tag already exists."
fi

if [[ $bump != current ]]; then
    # Check the bumped source in isolation so a failed preflight leaves the checkout clean.
    work=$(mktemp -d)
    trap 'rm -rf -- "$work"' EXIT
    git archive "$base" | tar -x -C "$work"
    sed -E "/^\\[package\\]$/,/^\\[/s/^version = \"[^\"]+\"/version = \"$version\"/" \
        Cargo.toml > "$work/Cargo.toml"
    (
        export CARGO_TARGET_DIR="$PWD/target"
        cd "$work"
        cargo check
        bash .github/scripts/version.sh "$tag"
        just preflight
    )
    check_checkout
    cp "$work/Cargo.toml" "$work/Cargo.lock" .
    git commit --only -m "Release $tag" -- Cargo.toml Cargo.lock
else
    just preflight
    check_checkout
fi

git tag -a "$tag" -m "Release $tag"
git push --atomic origin HEAD:refs/heads/main "refs/tags/$tag"
