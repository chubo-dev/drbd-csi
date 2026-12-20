# Chubo host integration contract (issue #13)

**Proposed requirements**. Nothing in this document has been measured on
a Chubo or OpenWonton host yet. The lab results so far come from disposable
QEMU guests (`lab/qemu/`). Each item below is a prerequisite the host must
provide. None of it describes existing Chubo configuration or credentials.

## Scope

This document covers Chubo hosts running OpenWonton workloads only. The driver
never selects a disk and never creates, activates, initializes, authorizes or
repairs a PV, VG or thin pool. A trusted OS layer provisions those before the
driver runs. The driver then checks them read-only.

## Proposed prerequisites

### Kernel modules and version

- Build DRBD and its TCP transport against the exact running kernel and verify
  the module build and vermagic before loading. A version string alone cannot
  establish compatibility.
- `/sys/module/drbd/version` reads exactly `9.3.4\n`.
- Generic Netlink must report the expected `drbd` operations and confirm
  that `drbd2` is absent. The preflight calls `genl::check_drbd_934_profile`.
  This checks the advertised profile only. Verify the module build and
  payload layouts separately before enabling any control path.
- `/sys/module/drbd_transport_tcp` and `/sys/module/dm_thin_pool` exist, so
  both modules are loaded. The OS loads the modules. The driver never runs
  `modprobe`.
- `/sys/module/drbd/parameters/usermode_helper` reads exactly `disabled\n`. No
  DRBD userspace helper runs.

### Storage identity

- The OS pins the approved PV devices by stable identity, such as by-id paths
  or a WWN. An isolated LVM configuration has a `devices` file or a filter that
  accepts only those devices. No other disk is eligible.
- The operator records one VG name and UUID and one thin pool name and UUID.
  Every check passes them in explicitly. Names alone are never trusted, because
  a name can be reused for a different pool.
- The pool must be active, healthy and writable (`twi-a-tz--` or
  `twi-aotz--`). An inactive, missing, foreign or reused pool fails.
- LVM output alone does **not** prove which physical device backs the pool, its
  usable capacity, kernel target health, mount isolation or exclusive use. The
  trusted OS configuration has to guarantee these. The operator has to verify
  them separately.

### Immutable OS and private writable paths

- The root filesystem is immutable. The driver needs only private writable
  state paths, each owned by the driver alone. This includes the LVM
  configuration, locks and archive and backup directories. Keep the parent
  `/run/drbd-csi` root-owned and unwritable by group and others. Provide a
  root-owned `/run/drbd-csi/lvm` directory with mode 0700 and a nonempty,
  root-owned, owner-readable `lvm.conf` unwritable by group and others.
  Use real directories and a regular file. The runner checks these paths
  and sets `LVM_SYSTEM_DIR` explicitly. The OS must verify the filter
  contents and prevent changes during each poll.
- No credentials or machine configuration live in those paths or in logs.

### Device and sysfs visibility

- The node container sees the host `/dev` for the pinned PVs, the `dm-*` and
  `drbd*` devices, and the `/dev/mapper` nodes. It sees `/sys/module` and
  `/sys/block` as the host sees them, read-only.
- Device access is limited to the block majors the driver needs.
- Give the OpenWonton client and CSI node plugin a dedicated shared mount
  subtree. Require bidirectional propagation between the host and plugin for
  staging and publication. Verify mount and unmount visibility from the
  workload namespace. Keep other mount trees private.
- Provide the trusted executable at `/usr/sbin/lvs`, the device mapper
  control node, and private writable runtime directories for the plugin
  socket and locks. Rebuild volatile configuration on each boot. Preserve
  durable ownership records independently of these runtime paths.

## Ordering

1. **Provisioning** is a one-time step run by the trusted OS or the operator,
   outside the driver. If no approved disk exists or a candidate is ambiguous,
   stop without formatting or adopting any device. Install the restrictive
   LVM filter first. Only on a proven new approved disk, create the PV,
   VG and thin pool and record their UUIDs outside volatile state.
2. **Reactivation** runs on every boot. The OS activates only the pinned VG and
   loads the modules. Then the operator runs `chubo_preflight`. Workload
   scheduling to the node must wait until it succeeds.
3. **Reboot.** Re-run the preflight after every boot. If any value differs from
   the recorded identity or profile, the run fails. Do not re-provision or
   auto-repair.
4. **Quarantine.** On failure, keep the node unschedulable for DRBD volumes and
   leave the existing LVs and metadata untouched until an operator has
   investigated.
5. **Rollback.** Revert to the previously approved OS image or module set, then
   re-run the preflight against the same recorded UUIDs. Never reuse a pool
   name with a new UUID without new approval.

## `chubo_preflight`

```sh
chubo_preflight VG VG_UUID POOL POOL_UUID
```

- The command takes exactly four UTF-8 arguments. Names must be valid LVM
  names, UUIDs must be canonical, and the two UUIDs must differ. A bad argument
  is refused before any probe runs.
- It checks the profile first. Then it runs one `lvs` poll of
  `VG/POOL` with `LC_ALL=C` and no shell. The poll rejects results past
  five seconds. Blocking OS calls can take longer. Finally it checks the profile again,
  so a mismatch at either boundary fails. A transient change can go unseen.
- On success it prints only
  `chubo-preflight-v1 profile-pool-profile matched` and exits 0. On any
  failure it prints `chubo_preflight: refused` and exits nonzero. There are no
  retries, environment inputs, persistence or mutations.
- Success means only that the listed values matched at that moment. It is
  **not** a readiness claim.
- On non-Linux it always refuses.
- Run it as a privileged one-shot under the isolated LVM configuration above,
  after reactivation and before scheduling.

### Opt-in single-PV form

```sh
chubo_preflight VG VG_UUID POOL POOL_UUID --single-pv BOOT_ID MAJ:MIN
```

- The v1 form above is unchanged. The fifth argument `--single-pv` selects
  this form, which takes exactly seven UTF-8 arguments. `BOOT_ID` must be a
  canonical lowercase nonzero UUID. `MAJ:MIN` must be canonical decimal `u32`
  values with a nonzero major and no padding. All arguments are validated
  before any probe.
- The trusted OS maps the approved stable disk identity to `BOOT_ID` and
  `MAJ:MIN` on each boot. The preflight never guesses, discovers, opens
  devices or falls back to another layout.
- It reads `/proc/sys/kernel/random/boot_id` and `/sys/block` only, before
  and after the unchanged v1 profile/poll/profile run. Each observation
  requires the approved boot, exactly one `dm-N` whose `dm/uuid` is
  `LVM-<VG_UUID without hyphens><POOL_UUID without hyphens>-tpool`, exactly
  two distinct `dm-N` slaves, and under each exactly one identical direct
  slave. That slave must be a whole disk under `/sys/block` (no `partition`),
  not a DM device, with no slaves of its own and `dev` equal to `MAJ:MIN`.
  Each slave link must resolve to the corresponding entry in the same
  sysfs tree. Device numbers must be distinct across the four devices.
  Reads and listings are bounded and names must be simple. The two
  observations must match on boot and on every sorted name and device number.
- No `lvs` runs unless the first observation matches. On success it prints
  only `chubo-preflight-v2 single-pv graph-profile-pool-profile-graph matched`.
  Any failure prints the same `chubo_preflight: refused`.
- Reauthorize every boot, including after a rollback. Obtain a fresh
  `BOOT_ID` and `MAJ:MIN` approval from the trusted OS for the current boot.
- Limits: it trusts sysfs to be complete and stable between reads. A device
  number is a per-boot approval, not a stable identity. Success does not mean
  exclusive access or readiness. A change followed by reversal can escape
  observation. The OS must prevent device number reuse during approval.

### Refusal stage exit codes

On Linux every refusal still prints only `chubo_preflight: refused`. The exit
code identifies the stage that refused in both forms.

| Code | Stage |
| ---- | ----- |
| 2 | invalid arguments (no probe ran) |
| 3 | first single-PV graph observation (no profile or `lvs` ran) |
| 4 | first profile check (no `lvs` ran) |
| 5 | pool poll |
| 6 | final profile check |
| 7 | final single-PV graph observation |

Codes 3 and 7 occur only in the single-PV form. A code identifies the stage
only. It carries no detail, no argument value and no readiness meaning. Exit 0
still requires every observation to match. Non-Linux always exits 1.

Run `cargo test --locked -p drbd-csi --example chubo_preflight` on Unix to
simulate reboot and rollback. The tests drive CLI dispatch and module-tree
checks against temporary fixture trees with fake `lvs` and netlink, and check
stage codes, call counts, a stale approval refused after reboot, a fresh
approval passing and both previous approvals refused on a third boot.
The rollback simulation requires fresh approval and the original pool UUID.
A live Chubo reboot and rollback remain untested.

## Remaining proof

- Unprivileged unit tests (`cargo test --example chubo_preflight`) cover
  argument parsing, call ordering and counts, pool mismatch, timeout, drift and
  reboot mismatch with fake inputs. The single-PV tests also cover stale boot
  approval, ambiguous and missing devices, misdirected links, split backing
  and graph changes. They simulate reactivation. Chubo verification remains open.
- Remaining checks include
  - a run on a Chubo guest with the real module set and a preprovisioned pool,
    plus adverse runs (helper enabled, module absent, wrong UUID, inactive
    pool);
  - a check after a real reboot;
  - evidence of the LVM filter, mount propagation and device isolation on an
    OpenWonton node.
