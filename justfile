set positional-arguments

default:
    @just --list

# Run warp, e.g. just run reconnect
run *args:
    cargo run --locked -- "$@"

# Format Rust sources
fmt:
    cargo fmt

lint:
    cargo clippy --locked --all-targets -- -D warnings

test *args:
    cargo test --locked "$@"

# Run the local development checks
check:
    cargo fmt --check
    just lint
    just test

build:
    cargo build --release --locked

install:
    cargo install --locked --path .

# Check the package without uploading it
preflight: check
    cargo publish --locked --dry-run

# Show the SemVer version from Cargo.toml
version:
    @bash .github/scripts/version.sh

# Publish the current version or bump patch, minor, or major first
release bump="current":
    @bash .github/scripts/release.sh "$1"
