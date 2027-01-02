# Checking former-writer release with Verus

The [promotion guard](../crates/core/src/machine.rs) calls
[`release_matches`](../crates/core/src/types.rs) for each former owner with
recorded evidence. The Verus contract on that same Rust function checks
both directions of the decision for all values of its arguments.

A release passes exactly when the volume incarnation, transfer generation,
node and boot match, the node fits the 32-bit mask, and the corresponding
bit is set in the right observation. Revocation needs a connected
secondary (R1). Fencing needs a held fence (R2). An implementation that
always refuses also fails this contract.

## Run locally

Use [Verus 0.2026.12.27.fb52791](https://github.com/verus-lang/verus/releases/tag/release%2F0.2026.12.27.fb52791)
with Rust 1.100.1. Extract the release for your platform and keep its files
together. From the project root run

```sh
rustup toolchain install 1.100.1 --profile minimal
VERUS=/path/to/verus sh scripts/check-verus.sh
cargo test --locked -p drbd-csi-core release_must_match
```

Expect one selected function verified with zero errors. The script sets the
toolchain for its own process. Ordinary Cargo checks still use the pinned
workspace Rust version and need no proof dependencies.

To check the proof can detect a regression, remove the generation comparison
from the function body in a disposable checkout, keeping the contract intact.
Verus should report an unsatisfied postcondition. The core test separately
checks that the caller rejects each single-field mismatch with both masks set.

## Assumptions and limits

The predicate receives a single owner's evidence and two observation masks.
The proof assumes the caller supplies the right values. It cannot establish
that the former-owner list is complete, the observations are fresh, a
physical fence took effect, or a stale writer can no longer issue I/O.
Those are separate [ownership obligations](design/ownership.md).
The [simulation](simulation.md) and guest tests remain necessary.
