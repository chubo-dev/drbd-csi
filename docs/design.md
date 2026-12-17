# Design brief

A three-node cluster should be able to run a database on replicated storage
without a separate storage database or a per-volume userspace replication process.
The initial workload is a single writer using ext4 or XFS. The critical question
is when a replacement writer can safely start.

## A failure the driver must handle

A is writing to a volume. It loses its connection to OpenWonton while its DRBD
connections remain healthy. OpenWonton can skip the node-side unpublish on a down
node and schedule the workload on B. The old mount may still be writable.

B must refuse to serve writes until exclusive access is established. A successful
compare-and-swap records intent. It cannot revoke access to an open device.
The [handoff design](https://github.com/chubo-dev/drbd-csi/issues/2) must identify
the evidence required for promotion, how that evidence is rechecked at execution
time, and what happens if A returns with stale state.

## Boundaries

| Component | Responsibility |
| --- | --- |
| Pure Rust core | Turn desired state, observations and an event into a bounded sequence of typed commands. Make time, ordering, errors and uncertain outcomes explicit inputs. |
| Controller | Provision idempotently, reserve minors and ports, place replicas across failure domains and serialize attachment generations. |
| Node | Confirm local identity, observe kernel state, execute commands, stage and publish mounts, then recover after restart. |
| StateStore | Use the orchestrator's consensus service. Support conditional writes, snapshots and resumable watches with recovery from gaps. |
| Host OS | Prepare disks, VG and thin pool. Load compatible DRBD9, TCP transport and dm-thin modules. |
| Linux adapters | Manage owned thin LVs, DRBD metadata and replication, and monitor thin-pool data and metadata space. |

The intended distribution is one static executable with controller and node
subcommands. Document external host tools separately. Verify the available DRBD
Generic Netlink family on the actual module. Keep resource configuration out of
mutable /etc files and support disabled usermode helpers without systemd.

The first backends are OpenWonton Variables and OpenGyoza KV. Kubernetes will use
StorageNode and ReplicatedVolume CRDs. Test all three against the same store
contract. A watch event triggers reconciliation. Destructive operations require
fresh evidence about the device, its generation and its users.

## Safety and scope

- Permit at most one successful writer per volume. Require DRBD quorum and
  explicit promotion. Recovery must handle delayed operations from a former owner.
- Use synchronous replication. With two diskful replicas, place a diskless
  witness on a third node. It contributes no data copy. Specify the minimum
  number of up-to-date copies for degraded writes separately from quorum.
- Keep minors and TCP ports unique across the cluster and node IDs stable within
  a resource. Bound per-node volumes, queued events and concurrent resyncs.
- Never delete an attached LV or initialize storage of uncertain provenance.
  On reboot, recover existing metadata and resync from the authoritative copy.
- Support online expansion, local thin snapshots and diskless clients. Test
  each feature under failure before enabling it. Remote snapshot shipping,
  extra storage layers, embedded consensus and legacy cloud integrations are
  outside the initial scope. Compose conversion belongs in a companion tool.

## What counts as evidence

1. Replay simulated failures with named seeds. Include a deliberately unsafe
   history to check the detector. Record which properties were explored
   exhaustively and what the model assumes about the kernel.
2. Run three disposable guests. Separate agent crashes, host power loss,
   asymmetric partitions and disk stalls. Compare recovered data with
   acknowledgements recorded outside the fault domain.
3. Measure agent RSS (target ≤30 MiB), controller RSS (≤40 MiB) and idle CPU
   (<1% of one vCPU per node). Report kernel costs, helper peaks and resync
   overhead separately. These are targets, not benchmark results.
4. In a separately authorized cloud run, deploy Astronomy Shop on three 4 GiB
   nodes using OpenWonton service discovery. Exercise PostgreSQL and Kafka
   failure under sustained traffic. Check data, recovery time, tail latency
   and memory pressure against limits set before the run.

See the [issues](https://github.com/chubo-dev/drbd-csi/issues) for the acceptance
criteria and dependency graph. Record changes to these assumptions in the same
pull request as the behavior they affect.
