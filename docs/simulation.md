# Deterministic checks

## Ownership enumeration

`cargo test --locked --test handoff` checks 36,864 inputs to a single
transfer decision. One former owner and one candidate have fixed identities,
matching boots and incarnation, known store intent, initialized backing,
and a connected, attached Secondary. The candidate has no prior commands
in its core. The test varies these inputs.

- Two or three disks, each possible current minimum, unknown or each
  possible historical write floor, and one through all current copies.
- No release record, revocation or fence.
- All combinations of eight booleans covering drained commands, fresh
  Secondary and fence readbacks, quorum, peer role, lineage, local
  freshness and outstanding resync.

Every granting case is repeated with ten separate changes to unknown, stale
or mismatched evidence. Each must block the transition.

The oracle enumerates every possible subset of disks that could hold the
last acknowledged write. Promotion requires that every such subset overlap
the visible current disks. With an unknown floor, even a singleton is
possible. Disk identities are symmetric here, so one visible set per size
suffices. For example, with two disks and a floor of one, seeing just the
first disk cannot rule out a last write on the second. Dropping one from
the required coverage in a disposable copy of the core made this test fail.

This enumerates inputs, not arbitrary event histories. It assumes truthful
kernel and fence evidence, fixed disk identities and no silent corruption.
It cannot validate power fencing, flush ordering or a Linux adapter. The
[lab observations](../lab/qemu/baseline.md) are separate measurements.

## Local teardown enumeration

A second table covers 1,944 combinations for an initialized LV with an
authoritative deletion target or a stale view of one. Exactly one input
authorizes Delete. The store read is linearizable, the observation follows
that read, commands are drained, the incarnation matches, and the device
is detached, Secondary, unmounted and unpublished. Safe release across
*other* nodes is a separate controller prerequisite.

## Seeded histories

Run the standard suite with `sh scripts/check.sh`. The longer seed runner is
an ignored test invoked separately by CI. Both platforms run seeds 0–127 on pull
requests. Pushes to main run 0–65535 on Linux and 0–127 on macOS.
The runner prints the inclusive range
and elapsed time. To replay a range locally, use the same release profile.

```sh
DRBD_FIRST_SEED=0 DRBD_SEEDS=65536 cargo test --release --locked --offline \
  -p drbd-csi-sim --test histories -- --ignored --nocapture
cargo run --locked --offline --example replay -- 2
```

Each seed exercises two separate models.

- Two allocator controllers race for two minor and port pairs over 48
  steps, with reordered, delayed and duplicate writes. Check each holder
  against its live volume and both holds for every ready volume after each
  delivery. Older holds must be eligible for sweeping. Require both volumes
  to finish after delivery becomes reliable. Tests for controller takeover,
  retirement and stale deletion live alongside the allocator. This typed
  model assumes fresh controller seeds and trustworthy node records. It
  does not measure backend behavior or reserve physical pool capacity.
- A single replicated volume uses one real core per data node and synthetic
  store, disks and kernel. The two-disk layout has a witness and requires one
  durable copy per acknowledgement. The three-disk layout requires two.
  Initialization includes a reboot. Each run then schedules three to six
  150-tick fault episodes and may end in deletion. Episodes cover transfers,
  control-plane isolation, a missing peer link, stalls, stale watches and
  reboots. Dispatch and acknowledgement delays vary independently of the
  desired generation. The checker tracks acknowledged writes and detects
  overlapping successful writers, promotion without quorum, deletion of
  attached storage and lost acknowledged history.

A failure prints its seed, tick and recent events. The replay example also
saves a trace in the current directory on failure. As a negative control,
run `cargo run --locked --offline --example replay -- 2 --unsafe-control`.
The deliberately dishonest observations and skipped recheck cause the
checker to reject the history. This flag only affects the simulation.

Healing has a separate bound of 800 ticks after faults end. It assumes
communication, disks and processes recover, held nodes can return, commands
resolve, exhausted agents restart and missing log prefixes can resync.
These ticks have no wall-clock interpretation.

The witness is a voter only. Links fail in pairs and the model derives
quorum from majority connectivity. Real DRBD retained quorum after sequential
link losses in the [lab experiment](../lab/qemu/baseline.md). Simulated writes
are atomic log appends. This leaves real quorum transitions, torn writes,
bitmap behavior, fencing, loss of a disk and cross-volume I/O contention
outside the evidence here.
