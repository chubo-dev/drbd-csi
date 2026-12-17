#!/bin/sh
# Unprivileged checks run by CI and reproducible locally with `sh scripts/check.sh`.
# Fetches locked dependencies once, then builds and tests offline.
set -eu

cd "$(dirname "$0")/.."

cargo fetch --locked
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked --offline -- -D warnings
cargo test --workspace --all-targets --locked --offline
cargo test --workspace --doc --locked --offline
