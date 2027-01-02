# drbd-csi

Experimental Rust CSI driver for replicated block storage on small Linux clusters.
OpenWonton on [Chubo OS](https://github.com/chubo-dev/chubo) is the first target.
Kubernetes on Talos will use the same reconciliation logic.

**Status — model and simulation.** There is no deployable driver yet.
The [design brief](docs/design.md) describes the proposed behavior and the evidence
needed before running real workloads.

## Start here

Run the portable checks with `sh scripts/check.sh`. They need Rust and the
pinned toolchain components. They do not need root, Linux or storage devices.

- [Writer handoff](docs/design/ownership.md) defines when promotion must wait.
- [Verus proof](docs/verification.md) checks the release decision for one former writer.
- [State store](docs/design/store.md) describes the single-key CAS protocol.
- [Simulation](docs/simulation.md) explains the model bounds and replay.
- [Three-guest lab](lab/qemu/baseline.md) records real DRBD quorum and thin
  provisioning observations from disposable Linux guests.

Use the [contribution workflow](CONTRIBUTING.md) to find unassigned work
with no open blockers before starting a branch.

## Releases

GitHub [milestones](https://github.com/chubo-dev/drbd-csi/milestones) track release scope.
Dependencies on individual issues determine what can proceed in parallel.

| Milestone | Evidence required |
| --- | --- |
| [v0.1 · Core and deterministic simulation](https://github.com/chubo-dev/drbd-csi/milestone/1) | Reproducible fault histories and bounded checks of ownership, allocation and cleanup |
| [v0.2 · OpenWonton and Chubo OS](https://github.com/chubo-dev/drbd-csi/milestone/2) | A working CSI lifecycle, recovery on three guests, measured resource use and a cloud workload test |
| [v0.3 · Kubernetes and Talos](https://github.com/chubo-dev/drbd-csi/milestone/3) | CRD conformance, recovery on Talos and independently tested installation guides |

Released under the [Mozilla Public License 2.0](LICENSE).
