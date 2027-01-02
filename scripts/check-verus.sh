#!/bin/sh
# Optional proof of the executable former-writer release check.
set -eu
cd "$(dirname "$0")/.."
verus=${VERUS:-verus}
# Keep the proof toolchain separate from the workspace override.
export RUSTUP_TOOLCHAIN=1.100.1
result=$("$verus" --edition=2024 --crate-type=lib --verify-root \
    --verify-function release_matches crates/core/src/types.rs)
printf '%s\n' "$result"
# A missing or unselected proof must not count as a pass.
printf '%s\n' "$result" | grep -q '^verification results:: 1 verified, 0 errors'
