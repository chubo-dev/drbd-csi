# Development

The workspace builds and tests on macOS and Linux without root, block devices
or kernel modules. `rust-toolchain.toml` pins Rust 1.96.0 with rustfmt and
clippy. Rustup installs it on first use.

## Crates

| Crate | Path | Role |
| --- | --- | --- |
| `drbd-csi-core` | `crates/core` | Pure decision core. No I/O, no clock and no workspace dependencies. |
| `drbd-csi-store` | `crates/store` | StateStore contract and conformance tests shared by backends. |
| `drbd-csi-sim` | `crates/sim` | Deterministic simulation harness driven by named seeds. |
| `drbd-csi` | `crates/driver` | Controller and node driver. Linux adapters live in `src/linux.rs` and compile only on Linux. |

Dependencies point toward the core. The core depends on nothing in the
workspace. `crates/core/clippy.toml` rejects common clock, file, process,
network, environment and hash-ordered collection APIs in the core. The
workspace denies `unsafe_code` and the core, store and sim crates forbid it.

## Commands

Fetch dependencies once while online.

```sh
cargo fetch --locked
```

Then work offline.

```sh
cargo fmt --all
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked --offline -- -D warnings
cargo test --workspace --locked --offline
```

`Cargo.lock` is committed. Use `--locked` so a stale lockfile fails instead of
being rewritten.

## Reproducing CI

CI runs the same script on Ubuntu and macOS with `RUSTFLAGS=-D warnings`.

```sh
RUSTFLAGS='-D warnings' RUSTDOCFLAGS='-D warnings' sh scripts/check.sh
```

CI uses no secrets, live storage or privileged devices. Tests that need real
DRBD or LVM run only on disposable guests as described in `CONTRIBUTING.md`.
