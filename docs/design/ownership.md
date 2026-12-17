# Exclusive writer handoff

This defines when a replacement writer may start, including when the old one
is unreachable. **[T#]** marks an assumption about DRBD, the fence device or
the orchestrator. A test can falsify an assumption but never proves it, so the
driver stays fail-closed whether or not a test passed.

| Network | Carries | What its loss means |
| --- | --- | --- |
| Orchestrator (O) | Scheduling, health, unpublish calls | OpenWonton may mark the node down and skip node unpublish |
| Store (S) | Conditional writes and watches | The agent cannot learn or record ownership changes |
| Replication (D) | DRBD connections between replicas | Kernel quorum, peer roles and replication change |

## Attachment generations

Each network fails independently. The controller serializes ownership as an
attachment generation `G`. A compare-and-swap from `(G, A)` to `(G+1, B)`
records intent only. A store lease cannot stop I/O on A, because A's kernel
knows nothing of it. Quorum loss on A, loss of D to A, an expired lease or a
down node in OpenWonton are not evidence of release or freshness.

Every node named by a generation since the last confirmed exclusive release is
a former owner, including cancelled, retried and unknown-outcome transfers.
None is skipped. Each needs release evidence bound to the volume, the
transfer, the node and that node's boot ID.

## Release evidence

**R1 handoff.** A's agent takes the per-volume command lock and drains it,
cancels queued commands for `G`, confirms no promote, mount, publish or resize
is pending, unmounts, demotes and reads back role Secondary. It writes
`Revoked(G, A, boot)` conditional on the store still showing the transfer and
then rejects commands for `G` or older. B counts R1 only after reading the
revocation and then seeing A Connected and Secondary in its own kernel **[T1]**.

**R2 power fence.** A fence device outside A's fault domain powers A off, reads
back Off and holds it off until explicit release **[T8]**. The controller
records `Fenced(transfer, A, boot, device, readback)` by compare-and-swap. Data
disk detachment, isolating A on D, port blocking or an unread command return
are not R2. An isolated writer may keep quorum through the witness.

## Freshness evidence

Release does not make B current. A writer cut off from B may acknowledge writes
with only the witness, and fencing it leaves them on its disk alone. B needs
all of these.

- **F1 lineage.** DRBD generation identifiers of every connected diskful copy
  form one history with no split-brain marker **[T6]**.
- **F2 coverage.** With `D` diskful replicas and minimum redundancy `M`, at
  least `D - M + 1` UpToDate disks are connected to B. This intersection rule
  requires fixed membership, no lost or replaced disk identities and evidence
  that every acknowledged write reached at least `M` durable copies **[T5]**.
  Count B itself. Use the smallest verified write floor since the last full
  sync. A configuration value alone cannot establish that floor. Until
  verified, require every original disk and refuse on any ambiguous history.
- **F3 current copy.** B is UpToDate with no resync or out-of-sync blocks
  pending against connected peers.
- **F4 redundancy.** Meet the current minimum of UpToDate copies, even if
  it exceeds the historical write floor.

Otherwise B refuses and waits for missing disks to rejoin and resync.
Acknowledged data is never discarded for availability.

## Promotion and stale commands

For every path, including first use, require fresh positive kernel quorum,
a matching volume incarnation, single-primary mode and no unexpected Primary.
Unknown observations block progress. No command may override a kernel refusal.
The driver never force-promotes. Separate initialization of a proven blank
replica set from attaching an existing volume.

Commands carry volume, generation, node and boot ID. Agents run them serially
per volume and drop any with a stale generation or foreign boot ID. Just before
`drbdsetup primary`, B rereads the store linearizably, finds R1 or R2 for every
former owner and re-observes F1 to F4. A peer role observation older than the
latest revocation or fence is void, so no delayed promotion relies on it. An
uncertain promote counts as Primary. B mounts read-write and publishes only
after reading back role Primary, quorum and intent `(G+1, B)`. If any guard
fails, stop publication, unmount safely and demote. A transfer remains pending
until these commands drain. Another controller cannot skip that pending owner.

**First use.** Generation 1 has no former owner. It needs no prior attachment,
known provenance and observed Secondary role per replica, initial sync and F4.

## Transition table

| Case | A's connectivity | Release | Freshness | Outcome |
| --- | --- | --- | --- | --- |
| Clean detach | All up | R1 | A's disk connected, F2 holds | B promotes after recheck |
| Agent loss, host alive | O and S down, D up | R1 after agent restart, else R2 | After R2, F2 without A | B waits |
| Node power loss | All down | R2 with hold-off | F2 without A | Wait for A unless all freshness and redundancy guards still hold |
| Asymmetric, A–B down, C sees both | Any | R2 | F2 without A | `M=1` refuses since A may still write **[T2]** |
| A isolated on D | O and S up, D down | R2, since R1 needs D | F2 without A | As node power loss **[T3]** |
| Cancelled or retried transfer | Any | R1 or R2 per former owner | F1 to F4 | No owner skipped |
| Stale rejoin | Returns after `G+1` | Held by B | Not applicable | A quarantined, see below |

## Replication settings

| Setting | Value | Reason |
| --- | --- | --- |
| Protocol | C | Completes after connected diskful peers have the write stable **[T4]** |
| Primaries | `allow-two-primaries no` | Kernel backstop for the driver checks |
| Promotion | `auto-promote no` | Opening the device never promotes it |
| Quorum | `quorum majority` | No partition writes without quorum |
| Loss of quorum | `on-no-quorum io-error` | `suspend-io` could complete stale writes after healing |
| Loss of data access | `on-no-data-accessible io-error` | No queued write completes later |
| Split brain | `after-sb-*` disconnect | No automatic discard of either side |
| Redundancy | `quorum-minimum-redundancy` per topology | Separate from quorum |

Quorum decides whether a partition may write. Minimum redundancy decides how
many UpToDate copies must be present to write. A diskless witness is not a
normal voter. It breaks ties between diskful halves **[T2]**, holds no data and
cannot tell which disk is current.

| Topology | Quorum | `M` | Disks for F2 | Degraded behavior |
| --- | --- | --- | --- | --- |
| Two disks plus witness | Kernel quorum with a tie-breaker | 1 | 2 | Writes continue on one disk. Writer loss blocks until its disk returns. Explicit availability option |
| Two disks plus witness | Same | 2 | 1 | Any disk loss stops writes and B alone fails F4 |
| Three disks | Majority of diskful replicas | 2 | 2 | Permit one loss only with verified F2 and R2 for a lost writer |

Require an explicit durability policy. Use three diskful replicas and a
minimum of two for the HA acceptance workload. Before enabling automatic
failover, validate the fence provider and the write floor under mid-write
failure. Without a verified fence, only R1 is available.

**Diskless limitations.** The witness is never promoted and is never release
or freshness evidence. A diskless writer is a former owner needing R1 or R2,
with F1 to F4 applied to the diskful peers it reaches. Losing every UpToDate
peer gives it I/O errors **[T7]**. Diskless writers stay disabled for now.

## Trace with A still on DRBD

Two disks A and B, witness C, `M=1`. A owns `G=7`.

```text
t0  A Primary, mounted. Store (7, A). D links A-B, A-C, B-C up
t1  A loses O and S. D stays up. A's kernel stays Primary and mounted
t2  OpenWonton marks A down, skips unpublish, schedules the workload on B
t3  Controller CAS (7, A) -> (8, B) succeeds
t4  B reads (8, B). No R1 or R2 for A. B refuses promotion and publish
t5  Controller requests R1 from A's agent and R2 from the fence, or alerts
t6a A's agent regains S and performs R1. B sees A Secondary. F1 to F4 hold
t6b Fence holds A off. F2 needs A's disk, so B refuses. A boots in quarantine.
    Its agent confirms a fresh R1 before B can proceed after resync
t7  B rechecks, promotes, reads back role and intent, recovers, publishes
```

The workload is unavailable from t1 to t7, in t6b through A's boot and resync.

## Stale rejoin and quarantine

After any boot or S gap, A's agent discards commands from earlier boots and
brings resources up Secondary only. Without the store it takes no ownership
action. If A is not the owner it unmounts, demotes and reads back the role. A
busy unmount is reported, never forced without an operator. A hung agent never
runs these guards, so they are not evidence. Diverged lineage leaves the
connection down **[T6]** and both copies are kept until an operator decides.

## Manual recovery

1. Power fence every former owner with readback and hold-off, recording the
   R2 fields and operator. Never substitute disk detachment or D isolation.
2. Releasing a power fence invalidates R2 immediately. Before release, block
   the transfer by CAS, drain all pending commands and quarantine the node.
   Require a new R1 on the new boot ID, a verified resync and all promotion
   guards before retrying. If quarantine cannot be enforced, keep it off.
3. If a disk needed for coverage is permanently lost, B stays blocked. An operator may copy B
   into a new volume recorded as possibly missing acknowledged writes.

## Assumptions to test

| ID | Claim | Check |
| --- | --- | --- |
| T1 | Peer role is visible and a second Primary is refused | Promote B while A is Primary and connected |
| T2 | Witness tiebreaker behavior when A–B breaks | Cut A–B with C linked to both, record quorum and writes |
| T3 | Writes on A fail after quorum loss, and the delay | Cut A from D under load and timestamp errors |
| T4 | Protocol C acknowledgement semantics | Power off A after acks, compare with an external ack log |
| T5 | No ack reaches fewer than `M` disks, even on peer loss mid-write | Drop a peer during writes and compare acks with copies |
| T6 | Lineage is exposed and divergence stays disconnected | Write each side in separate single-primary periods, reconnect |
| T7 | Diskless I/O fails on loss of data access | Remove all UpToDate peers of a diskless Primary |
| T8 | Fence readback and hold-off are durable | Power requests and BMC restarts on the actual device |
