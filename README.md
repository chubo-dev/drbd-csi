# drbd-csi

A planned Rust CSI driver for replicated block storage on small Linux clusters.
OpenWonton on [Chubo OS](https://github.com/chubo-dev/chubo) is the first target.
Kubernetes on Talos will use the same reconciliation logic.

**Status — design and planning.** There is no deployable driver yet.
The [design brief](docs/design.md) describes the proposed behavior and the evidence
needed before running real workloads.

## Start here

The first four issues have no prerequisites. Each has a separate deliverable.

| Work | First deliverable | What it unblocks |
| --- | --- | --- |
| [#1 Rust workspace](https://github.com/chubo-dev/drbd-csi/issues/1) | Portable build and test commands | Core and adapter development |
| [#2 Writer handoff](https://github.com/chubo-dev/drbd-csi/issues/2) | Promotion and refusal rules for partitions | State machine and kernel checks |
| [#3 Store contract](https://github.com/chubo-dev/drbd-csi/issues/3) | CAS, watch recovery and reservation semantics | Shared backend tests |
| [#4 Disposable Linux lab](https://github.com/chubo-dev/drbd-csi/issues/4) | Two replicas with data and a diskless witness | DRBD, LVM and Chubo integration |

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
