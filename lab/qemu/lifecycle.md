# Thin volume lifecycle in one isolated QEMU guest

This destructive test uses the driver's pool poll, VG inventory, admission
and retry decisions. The Rust example creates and removes the tagged LV.
The guest shell provisions the pool, exercises ext4 and creates an
untagged replacement. Use only a fresh single-user fixture
with no concurrent storage operations.

The observer commands are read-only and use a simulated reservation.
In this single-guest procedure, `guest_inventory apply-create VG_UUID POOL_UUID HOSTNAME` creates the LV
and only `guest_inventory apply-delete VG_UUID POOL_UUID HOSTNAME CREATE_BOOT LV_UUID` can remove it.
The recovery mode writes a private binding file.

### Caller-retained create history

On the first boot, the controller retains four values outside both guest
disks. Check the VG and pool UUIDs against the provisioned pool, the
create boot ID against the running kernel and the trial LV UUID against
the successful witnessed create. The first-boot records under
`/root/lifecycle` are `identity`, `boot` and `oracle`, respectively.
Keep the verified values with the original fixture identity through reboot.
Never reconstruct them from the rebooted guest.

The recovery script requires the four literals to match those records
before calling recovery. The current boot must differ. Every ordinary
delete uses the same literals. The negative tests deliberately vary
individual arguments. Rust checks the retained boot and LV against the
pinned history before looking up an attempt, including on an absence
retry. A coherent substitution of either value stops the trial.
Before formatting, the read-only allocation check must report zero mapped
bytes against the full 134217728-byte data charge. An identical rollback
can still match all records. This procedure needs a fresh guest trial.

Run it through the script, which verifies the PV, 4 MiB extents, 64 KiB
chunks and a pool-only VG. Before allowing the create, the script tests
that a wrong hostname fails and leaves the VG unchanged.

For the [paired metadata trials](metadata.md#paired-creation-and-binding),
use `apply-create-pair` on the first boot and the
[pair binding test](pair-binding.sh) on the second. Decide the ordered
pair before creation. Those trials require the v3 intent and the exact
create witness on each side. The single-guest script below creates v2
records and its recovery phase formats the LV. Do not use either phase
of that script to prepare a pair.

The Rust create path checks root, QEMU DMI, a `csi` plus digits hostname
matching the virtio serial, and a 4,194,304-sector `/dev/vdb` at 253:16.
It requires matching VG and pool UUIDs in `/root/lifecycle/identity`, a
matching boot ID and no saved oracle. It polls once with `PoolMonitor`,
requires only the pool in the visible inventory, then calls
`CreateReservations::admit` and `check_create` for the same unbound
intent. It charges the entire 128 MiB plus 1 MiB of metadata and reserves
64 MiB of data and 3 MiB of metadata. These are test budgets based on
LVM estimates. The reservation lasts only for this process. The 3 MiB
metadata reserve is chosen so that a 4 MiB metadata LV with any observed
metadata use cannot admit (used + 1 MiB + 3 MiB > 4 MiB). The normal
fixture therefore provisions 8 MiB of metadata explicitly.

The example invokes `/sbin/lvcreate` once with fixed arguments including
`--devices /dev/vdb` and the token 7 tag, null stdio and a cleared
environment with fixed PATH, locale and private LVM configuration.
It rejects late results and attempts to kill and reap a child still
running at 60 seconds. Blocking OS calls can take longer. If the command
fails or times out, discard the guest without retrying.

The read-only observer simulates intent and reservation. Create and
recovery use fixed replica IDs, with boot epochs 1 and 2 distinguished
by the full Linux boot IDs. Recovery admits the full charge again for token 7.
All modes assume exclusive ownership and settled effects. The mounted refusal comes
from LVM's open flag.

A bound `Present` or `Delete` is printed only with real read-only
evidence. `apply-delete` collects the same evidence itself. Both
`/dev/csilab/trial` and `/dev/mapper/csilab-trial` must be block devices
with the same rdev before and after the reads. The sysfs `dm/uuid` and
`size` for that rdev must pass `lv::mapping::check`. The sysfs `holders`
directory must be empty, and no `/proc/self/mountinfo` line may name the
same major:minor. One `/sbin/dmsetup info -c --noheadings -o open -j MAJ -m MIN`
run uses fixed arguments, a cleared environment, a 10-second limit and
a 256-byte output limit. The open count must be zero even for `Present`.
An evidence failure exits nonzero. The observer stops waiting for stdout
at the deadline and manages only the direct child. Blocking OS calls can
take longer. Other decisions, including `Deleted` after absence, still use
simulated clear users. `apply-delete` takes DRBD detachment from the
kernel evidence under Guarded delete. A single mount namespace and no concurrent openers, writers or remaps between the reads
and the Rust effect are fixture assumptions. These observations do
not pin the device. This fixture does not test production fencing, durable
CAS, DRBD attachment, CSI, sustained admission during resync or a crash
during an LVM command.

## Persisted intent and binding recovery

After admission and before `check_create`, `apply-create` writes
`/root/lifecycle/intent` once. The directory must be a root-owned,
mode 0700 real directory. The saved identity and boot files must also be
private, single-link regular files owned by root. The script syncs those
records before admission. Rust creates the intent exclusively with mode
0600, then syncs the file and its directory. It holds one canonical line
naming the host, VG UUID, pool UUID, original boot ID and the fixed
operation, name, size, token, incarnation, volume, node and generation.
Version 2 of the line also records the exact outstanding create charge
(`data=` and `meta=`), the extent and chunk sizes it was computed from and
the `data_reserve=` and `meta_reserve=` admission constants. Create and
recovery derive these from one shared sizing function, so a version 1
file or any changed constant fails the byte match.
An existing intent or binding refuses creation. A failed write or sync
is final. Discard the guest and never retry.

`apply-create` enforces a fresh guest itself, so a direct CLI call without
the script is held to the same setup. It pins the boot ID read first and,
before admission, before persisting the intent and after its sync, repeats
the guest identity checks, requires that boot and the saved boot, and
requires that `oracle`, `binding`, `delete-attempt`, `metadata-plan` and
`metadata-attempt` do not exist even as dangling symlinks. The intent must
be absent before persistence and byte-match the canonical line after it.
Each check also requires the real DRBD detachment evidence used by delete
(an error or `false` refuses; a nonempty dump or wrong helper refuses),
that `/dev/csilab/trial` and `/dev/mapper/csilab-trial` are absent even as
dangling links, and that no `/sys/block/*/dm/name` is `csilab-trial`. Each
name read is bounded to 128 bytes and must be one printable line; any
unreadable entry refuses. Detachment is evidence only, not fencing. After
the last check a second fresh inventory must still hold only the pool, and
the same reservation owner polls if due and repeats `check_create` for the
same intent with that inventory. Only then does the one `lvcreate` run. A
failure before persistence leaves no intent; a later failure leaves the
spent intent and the guest must be discarded. Recovery also refuses an
existing `metadata-plan`, which can only follow a binding.
Every fresh gate also requires `/root/lifecycle/create-observed` absent.

`apply-create` and `apply-create-pair` also run the read-only kernel
thin-pool veto through one `monitor::kernel::CreateGuard` five
times: after the exclusion immediately before admission, before persisting
the intent and before `final_check`, then after the post-dispatch guards
before verification and again immediately before the witness (which still
requires a fresh sample). Each call independently resolves the pool by its
exact `-tpool` DM UUID for the given VG and pool UUIDs, reads status by
device number and refuses an absent, foreign, ambiguous or drifting
mapping, a non-`rw` or failed pool, or data/metadata pressure; the
inactive `csilab-pool` to active `csilab-pool-tpool` name change across
`lvcreate` is allowed. A veto before persistence leaves no intent, at the
third position keeps the spent intent with no dispatch, and after dispatch
is uncertain with no witness and no cleanup. It is never retried and adds
no effect. With a healthy kernel the existing `admit` and `check_create`
pressure messages are unchanged. A wrong pool UUID refuses at the first
veto, before any record or LVM effect.

The first three reads pin one name, device number and sector count.
The fourth pins the mapping after creation for the final read. All five
must agree on both data and metadata totals. The reservation owner's
current `lvs` sample must match those totals after admission, at the end
of the final check before dispatch and after verification. A missing
sample or even a larger total stops the sequence. A transient change
reversed between observations can escape detection.

In `apply-create` the first call (before the reservation owner exists) is
a health check so the first `lvs` admission retains its pressure errors.
The four later calls repeat the identity and status checks and refuse unless
kernel-reported remaining data covers `LV_BYTES + data_reserve` (192 MiB)
and remaining metadata (whose used count already includes the kernel
metadata reserve) covers `META_CHARGE + meta_reserve` (4 MiB), in exact
bytes with checked arithmetic; equality passes. So healthy, `rw`,
not-full but nearly full kernel counters refuse even when `lvs` reports
ample headroom. It only vetoes: it never grants admission or changes the
independent `lvs` reservation, and the monitor and next-volume charges are
unchanged. This is a fake-kernel tested guard, not a claim about physical
exhaustion behaviour.

The same veto now also runs in native DRBD attachment, join and teardown
(`attach.rs`, post-metadata only). Every `Effects::capacity` gate there
(before each of the twelve ordinary sends, before each of the ten
disconnected-pair sends including teardown, and the hold, drain and
late joined gates) first keeps `outer.tick` and `revalidate_capacity`;
an LVM failure stops there and is never waived by kernel status. Only then
it runs exactly one fresh read through the invocation-owned
`monitor::Lifetime` guard (`Live::guard`, created with the context and
never reset, not on an `Idle` tick, decreased usage or teardown): the
`monitor-active` pin (hidden `csilab-pool-tpool` name mandatory, target
and geometry pinned) with the strict charge plus reserve, then
`monitor::Usage` on that same status, refusing growth above the original
baseline by more than one data charge or `META_CHARGE` (equality passes).
After the growth check passes, the same status's absolute kernel
`data_used` must not exceed one whole `LV_BYTES` charge (equality passes),
else terminal `USAGE_DATA_ABSOLUTE`; this closes the case where growth from
a nonzero first sample fits (for example 1 chunk then 2049) but the pool
already holds more than one LV. `Usage` is observed on a copy and only
committed when both checks pass, so a refused sample is never kept, and
the shared `monitor-usage` semantics are unchanged. This assumes the
exclusive single 128 MiB thin fixture with no other thin or snapshot;
absolute metadata stays growth-only because pool metadata overhead makes
it incomparable to the LV charge. Like the rest, it is a sampled point
check: it does not prove actual sparse resync allocation or rule out
exhaustion between samples.
Between that read and `Usage`, the kernel `data_total`/`meta_total` bytes
must exactly equal the `lvs` totals of the one outer observation retained
after the tick and revalidation (the same observation whose time feeds the
freshness check, also on an `Idle` tick); a missing observation or either
total different, even when both sides have ample room, is terminal
`LVS_DRIFT` with usage unchanged. Used counters are not compared and no
extra read is made. No caching and no retry. A refusal (one data chunk or
one metadata block short or over the growth budget, missing or foreign
pool, wrong alias, failed `dmsetup`, target or geometry drift, `lvs`/kernel
totals mismatch, including at the final detached check) stops before the next send with
the attempt spent and no compensating effect. The freshness check still
follows the kernel gate. Live and fake gates share `kernel_gate`; the
example tests drive the real `check_charge_with` against the fake kernel
at both exact edges, and route the scripted kernel through the same
`Lifetime` guard for late vetoes, injecting fixture-matching `lvs` totals
with a scripted mismatch at the first, a middle and the last capacity
call. These are sampled point checks only: actual
resync must still be exercised. Remaining gaps: the gates still observe accounting only, so
physical exhaustion, actual resync allocation and production use are not
covered, and guest evidence for the attach-path veto is still to be
collected.

### Verified create result

Only after `lvcreate` succeeds, `apply-create` verifies its own result
while the same `CreateReservations` owner still holds the full charge. It
repeats the persisted guards (guest identity, pinned and saved boot, all
prior markers including `create-observed`, the exact intent bytes and
real DRBD detachment) but not alias or DM name absence, since the LV now
exists. A fresh inventory must hold exactly the pool and `trial`. With
real user evidence, `check_record` for the same unbound boot-epoch-1
intent must return the UUID, the bound decision must be `Present` and
`lv::mapping::check` must pass; the owner polls if due and repeats
`check_record`. The guards run again, then the sample must still be fresh
and the example exclusively creates `create-observed` (mode 0600, file and
directory synced) holding `observed-v1 UUID ` followed by the exact
canonical v2 intent line including its LF, at most 512 bytes. It never
writes the binding. A wrong mapping, users present, a stale boot, lost
capacity, a planted marker, intent drift, any other uncertainty or a
partial sync reports an uncertain outcome (`do not retry`) with the intent
spent; nothing is retried or removed.

Single-guest recovery pins the mandatory witness at entry (identity,
metadata and exact bytes; only `NotFound` counts as absent) and every guard
requires it unchanged. Absence refuses with `single create witness missing; LV
quarantined` before any charge admission, observation or binding, as in
paired recovery. An unwitnessed LV may be an unrelated same-name,
same-tag replacement. The witness must byte-match the witness line for
each pass's candidate UUID before binding, so a replacement with a
different UUID refuses. A changed, hard-linked, symlinked or malformed
witness refuses. The witness grants no authority by itself; all existing
recovery checks still apply. A quarantined LV is never adopted, repaired,
initialized or removed by these tools. Pool-only pending-charge
monitoring, pre-create absence checks and read-only create/loss inspection
deliberately run without a witness. The shell oracle stays separate and is
never read. VG commit
interruption and sparse resync remain open.

#### Simulated result loss after a real `lvcreate`

The ignored test `create::loss::tests::lost_lvcreate_result` drives the
real v2 creation sequence with all guards through the ordinary `Real`
gates. A test-only wrapper lets the single tagged `lvcreate` run; only
after it succeeds does it discard the success and return a unique
injected error. The sequence must stop uncertain with the synced intent
spent, after exactly one dispatch, without verification, witness or
binding; a repeated dispatch, a late verify or witness, a real failure or
any other result fails the test. Only then it repeats the post-dispatch
guards, reads the tagged LV through the original reservation owner as
read-only evidence and repeats the guards again. It prints no
identifiers, never retries and removes nothing. This simulates a lost
result after the command really committed; it is not an interrupted VG
metadata commit, which remains open.

Use a new dedicated single-placement guest prepared exactly as for
`apply-create` (identity and boot recorded, no intent or later record),
never an existing fixture:

```sh
DRBD_CSI_DISPOSABLE_HOST=csiNNN DRBD_CSI_VG_UUID=... DRBD_CSI_POOL_UUID=... \
  cargo test --example guest_inventory \
  create::loss::tests::lost_lvcreate_result -- --ignored --exact
```

Without all three non-empty variables it refuses before any observation.
Afterwards the guest holds a spent intent and an unwitnessed LV. Before
discarding it, optionally inspect refusal: reboot the guest, then run
`recover-binding` once. It must stop nonzero with a `create witness missing`
error. Check that the LV reported by `lvs`, the
private records and the absence of `binding`, `create-observed` and
`delete-attempt` are unchanged. Never replay `lvcreate` or any other
mutation. Then discard the guest and its disks instead of cleaning up. If `DRBD_CSI_PAIR_LEFT` or
`DRBD_CSI_PAIR_RIGHT` is present, this v2 test refuses so the paired
variant cannot be skipped by accident.

The paired variant `create::loss::tests::lost_pair_lvcreate_result` runs
the same body after additionally requiring explicit, non-empty
`DRBD_CSI_PAIR_LEFT` and `DRBD_CSI_PAIR_RIGHT`. Missing, partial, equal or
foreign members (the host is neither) fail validation. Then
the process placement is installed before any observation, so the
sequence writes and checks the exact canonical v3 intent for the installed
side (left node 0, right node 1) under the pinned boot, and the evidence
step uses the same full held charge. Because the placement is a
process-wide global, run it alone in its own process on a fresh disposable
guest. The other member only needs a distinct name for this test.

```sh
DRBD_CSI_DISPOSABLE_HOST=csiNNN DRBD_CSI_VG_UUID=... DRBD_CSI_POOL_UUID=... \
  DRBD_CSI_PAIR_LEFT=csiNNN DRBD_CSI_PAIR_RIGHT=csiMMM \
  cargo test --example guest_inventory \
  create::loss::tests::lost_pair_lvcreate_result -- --ignored --exact
```

Afterwards the member holds a spent v3 intent and a tagged LV but no
witness or binding. After a reboot, check that the paired recovery
(`recover-binding-pair VG_UUID POOL_UUID HOST LEFT RIGHT`) refuses without
a witness even while the original LV UUID is still visible. Check that
`init-pair-connect` and a repeated `apply-create-pair` refuse with the same
arguments and that the tagged LV and intent remain unchanged. This tests
a settled success whose reply was lost. Interruption inside the VG
metadata commit needs a separate test. Discard the guest and its disks
afterwards.

#### Simulated stop before a paired `lvcreate` dispatch

The ignored test `create::loss::tests::interrupted_pair_before_dispatch`
covers the opposite boundary. It requires `DRBD_CSI_BEFORE_DISPATCH=yes`
before any other check, then the same explicit pair opt-in and placement
install as `lost_pair_lvcreate_result`, all before any observation. It
drives the real v3 sequence through `Real` with every guard, through the
persisted intent and a successful `final_check` under the full held charge.
A test-only wrapper then returns a unique injected error at `lvcreate`
entry. The wrapper has no path to the real command, so it cannot run on any
call. Verification and witness are denied and counted. The sequence must
stop uncertain after exactly one refused call with no follow-up. A missing
opt-in, a malformed pair, an earlier refusal or any other result fails the
test. Only then it repeats the full fresh exclusion with the exact spent
intent, runs `Real::final_check` again (pool-only inventory and
`check_create` under the same full reservation) and repeats the exclusion.
It prints no identifiers or records, never retries and never mutates or
removes anything after persistence.

The stop is in process, so it covers only the spent, no-effect window: the
intent is synced and no storage command was started. It does not show an
interrupted VG metadata commit, which remains open.

Run it alone in its own process on a new disposable paired member prepared
exactly as for `apply-create-pair`:

```sh
DRBD_CSI_BEFORE_DISPATCH=yes \
  DRBD_CSI_DISPOSABLE_HOST=csiNNN DRBD_CSI_VG_UUID=... DRBD_CSI_POOL_UUID=... \
  DRBD_CSI_PAIR_LEFT=csiNNN DRBD_CSI_PAIR_RIGHT=csiMMM \
  cargo test --example guest_inventory \
  create::loss::tests::interrupted_pair_before_dispatch -- --ignored --exact
```

Before rebooting, record a digest of `/root/lifecycle/intent` privately
and do not share it. After the reboot, run the checks below in this order.
Do not print the intent or any identifiers.

1. A read-only inventory of the VG still lists only the pool. Neither
   `trial` nor `/dev/csilab/trial` nor `/dev/mapper/csilab-trial` exists.
2. `create-observed`, `binding`, `delete-attempt`, `metadata-plan` and
   `metadata-attempt` are absent, even as dangling symlinks.
3. The intent is still a private single-link root file whose digest
   matches the recorded one.
4. A repeated `apply-create-pair` with the same arguments refuses with
   `persisted boot mismatch` before checking the spent intent. It creates
   no LV.
5. `recover-binding-pair VG_UUID POOL_UUID HOST LEFT RIGHT` refuses and
   writes no binding.
6. Repeat checks 1 to 3.
7. Optionally, observe that the full outstanding charge is still counted
   (read-only, as root in the guest), then repeat checks 1 to 3:

   ```
   guest_inventory monitor-pending-pair VG_UUID POOL_UUID HOST LEFT RIGHT SAMPLES
   ```

Discard the guest and its disks afterwards. Do not clean up in place.

`monitor-pending-pair` takes exactly six arguments (`SAMPLES` as for
`monitor-next`) and installs the pair placement first. It behaves like
`monitor-next-pair` (same timing, output, full `ReservationId(7)` held and
never released, transient `ReservationId(8)` released each sample, sticky
pressure exit) but requires `create-observed` to be completely absent: any
entry, even a dangling symlink or a malformed file, refuses. It needs no
`LV_UUID` and counts the full charge whether or not an LV exists. Before
starting and before and after every poll it reruns the guest, changed
boot, persisted intent and marker guards, requires the exact pinned v3
intent for the installed `LEFT RIGHT` order and witness absence. A missing
or reversed placement, a v2 intent, boot or intent drift, a marker or a
witness appearing refuses or stops nonzero; a failure after a poll prints
no line for that sample. It performs no discovery, inventory, adoption,
release of the outstanding charge or storage write and grants no
authority. As with `check-next`, the charges are in memory only and any
allocated space is double counted; it says nothing about physical
exhaustion. `monitor-next-pair` is unchanged and still requires its
witness.

#### Interrupted VG transaction during a single-guest `lvcreate`

The ignored test `create::interrupt::tests::interrupted_vg_commit` drives
the real v2 sequence through `Real` with every gate and the one
reservation owner. Before any observation it requires exactly
`DRBD_CSI_VG_INTERRUPT=YES`, no `DRBD_CSI_PAIR_LEFT`/`DRBD_CSI_PAIR_RIGHT`
(not even empty) and the same validated environment as
`lost_lvcreate_result`. `/root/lifecycle/vg-schedule` must be absent as an
lstat entry (a symlink refuses) before the sequence and again immediately
before dispatch.

LVM 2.03.35 initializes `use_aio` from `lvm.conf` in
`lib/commands/toolcontext.c` before it applies command-line overrides. On
the previous guest `lvs` still used `io_submit` with `--config` alone, so
that trial did not exercise synchronous I/O. The test therefore requires a
dedicated private `/run/drbd-csi/lvm/lvm.conf` (the fixed
`LVM_SYSTEM_DIR`) whose bytes are exactly the step 3 file followed by one
final line:

```
global { use_aio=0 }
```

with a final newline and nothing else (only the `/dev/vdb` filters, no
devices file, no monitoring). It must be a regular root-owned file with
mode 0600, one link, at most 4096 bytes, not a symlink, in a root-owned
directory without group or world write. A wrong, missing or duplicated
setting, any other byte difference, a link, a nonregular or oversized file
refuses before any intent. The same device, inode and bytes are rechecked
after the schedule check and immediately before dispatch. A replacement
or rewrite after persistence refuses without dispatch (the outcome is then
reported uncertain with a spent intent). There is no fallback and the test
never writes or repairs the config. Write it in the step 3 shell:

```sh
cat >"$LVM_SYSTEM_DIR/lvm.conf" <<'CONF'
devices {
    use_devicesfile = 0
    filter = [ "a|^/dev/vdb$|", "r|.*|" ]
    global_filter = [ "a|^/dev/vdb$|", "r|.*|" ]
}
activation {
    monitoring = 0
}
global { use_aio=0 }
CONF
chmod 0600 "$LVM_SYSTEM_DIR/lvm.conf"
```

The config alone is not proof. Before the trial, on the same brand new
guest and under the same environment and config, the fixture owner must
trace a read-only `lvs` twice with `strace -f -qq -e raw=all`. Use
`-e trace=io_setup,io_submit,io_uring_enter,lseek` to exclude asynchronous
I/O, then `-P /dev/vdb -e trace=lseek,read,pread64,readv,preadv,preadv2`
to confirm successful plain reads of that PV. Never decode read buffers.
Otherwise do not run the trial. Also record
beforehand, without logging device bytes, that slot zero holds a valid
committed location and slot one (precommit) is empty.

The single dispatch, without a shell, is:

```
/usr/bin/strace --kill-on-exit -qq -P /dev/vdb -e trace=lseek,write -e raw=write \
  -e inject=write:error=EIO:signal=SIGKILL:when=3 \
  -o /root/lifecycle/vg-schedule \
  /sbin/lvcreate --config 'global { use_aio=0 }' <the fixed lvcreate arguments>
```

The fixed arguments are the same constant the normal guest `lvcreate` uses.
A test-only wrapper caps dispatch at one and refuses and counts
verification and witness. The trial passes only if the sequence stops
uncertain with exactly the signalled `/usr/bin/strace` error, after one
dispatch. A zero exit, a nonzero exit, a timeout, a missing tracer, a
skipped or second dispatch, or any verification or witness attempt fails
it. It then reruns the read-only post-dispatch guards with the original
boot and the exact spent intent. It runs no other LVM command and never
retries, repairs or cleans up.

```sh
DRBD_CSI_VG_INTERRUPT=YES \
  DRBD_CSI_DISPOSABLE_HOST=csiNNN DRBD_CSI_VG_UUID=... DRBD_CSI_POOL_UUID=... \
  cargo test --example guest_inventory \
  create::interrupt::tests::interrupted_vg_commit -- --ignored --exact
```

A pass, or a signal on its own, does not show that the VG commit was
interrupted. The expected write order is a hypothesis for LVM 2.03.35 with
synchronous bcache: PV metadata text, then precommit, then the commit
header (`format-text.c` `_vg_commit_raw_rlocn`). It must be proven
separately on the same fresh guest:

1. Record the exact `lvm version` and `strace -V` versions. Anything other
   than LVM 2.03.35 invalidates the trial.
2. From the schedule, using only syscall names, offsets, sizes and return
   values (no buffer contents), check that exactly three `write`s on
   `/dev/vdb` were attempted. Require the first two to complete and
   the third to fail at injection. Account for aligned bcache writes.
   The first range must cover the new metadata text. Both following
   ranges must cover the same header and end at its sector boundary.
   First verify the same injection on a private regular file inside
   this guest. With strace 6.19 and `raw=write` the third return is
   `?` followed by `+++ killed by SIGKILL +++` without an `INJECTED`
   marker. Require this precise outcome on both traces and exactly two
   completed writes. This does not establish that LVM received EIO.
   Never infer the targeted write from
   the signal. Independently verify that slot zero still holds the
   unchanged original committed location and that slot one, empty
   before dispatch, now holds the new precommit location, with valid
   checksums, before and after reboot. Never log device bytes.
   Incomplete evidence or a different schedule invalidates the trial.
   An unexpected successful command is a failed trial. If `trial`
   exists, never bind, replay, delete or initialize it.
3. Before rebooting, record privately (never share) a digest of the intent,
   the VG UUID, the pool UUID and the VG seqno. After rebooting, check
   that the identity and the intent digest are unchanged. Record from a
   read-only inventory whether `trial` exists, without assuming either
   outcome. The create outcome stays unknown.
4. `create-observed`, `binding`, `delete-attempt`, `metadata-plan` and
   `metadata-attempt` are absent, even as dangling symlinks.
   `recover-binding VG_UUID POOL_UUID HOST` refuses because the witness is
   missing and writes no binding. Do not replay the create.
5. Discard the guest and its disks. Do not repair or tear down in place, and
   do not run anything on the host.

#### Simulated result loss after a real `lvremove`

The ignored test `delete::loss::tests::lost_lvremove_result` shares the
same caller-retained history and guest-side pins as `apply-delete`.
Supply the original boot and LV UUID retained outside the guest at create.
A coherent rewrite of the saved boot, intent and witness must stop before
attempt lookup even if the binding still names the expected LV.
It still checks the live gates (identity, changed
boot, canonical v2 intent, binding, create witness, users, mapping and all
rechecks). Before any effect it requires no prior delete attempt, the
pinned binding equal to `DRBD_CSI_LV_UUID` and a present create witness.
A test-only wrapper lets the one UUID-selected `lvremove` run; only after
it succeeds does it return a unique injected error. The run must stop with
exactly that error after one dispatch, with the attempt spent and no later
call. Then, under the same pin, a read-only reconciliation (`prior` true)
forbids any persist or removal and must prove absence with full rechecks.
A real failure, a repeated or missing dispatch, a late call, a present LV,
mapping residue or an authority change fails the test. It prints no
identifiers, never retries and cleans nothing up. This is a lost reply
after a settled removal, not an interrupted VG metadata commit.

Use a dedicated, otherwise unused fresh v2 single-placement guest prepared
by `apply-create`, a reboot and witnessed `recover-binding`, with no
formatting and no metadata plan or attempt:

```sh
DRBD_CSI_DISPOSABLE_HOST=csiNNN DRBD_CSI_VG_UUID=... DRBD_CSI_POOL_UUID=... \
  DRBD_CSI_CREATE_BOOT=... DRBD_CSI_LV_UUID=... DRBD_CSI_DELETE_LOSS=yes \
  cargo test --example guest_inventory \
  delete::loss::tests::lost_lvremove_result -- --ignored --exact
```

It refuses before any observation without every variable,
`DRBD_CSI_DELETE_LOSS=yes`, or if `DRBD_CSI_PAIR_LEFT` or
`DRBD_CSI_PAIR_RIGHT` is present or a placement is installed. Discard the
guest and its disks afterwards. The live run is pending a dedicated guest.

Fresh-guest refusals are exercised in unit tests with injected
observations at every gate. In a guest they can be checked without host
devices by running `apply-create` under `unshare --mount` with a private
tmpfs over `/root/lifecycle` holding a planted marker, then confirming the
refusal and that no intent and no LV were created.

After the reboot, `recover-binding VG_UUID POOL_UUID HOSTNAME` repeats
the guest identity checks and requires a changed boot ID. It requires a
private, single-link intent of at most 512 bytes that byte-matches the
canonical line for these arguments and the saved original boot. It also
requires that neither `/root/lifecycle/binding` nor
`/root/lifecycle/delete-attempt` exist. It then reconstructs the one
outstanding create charge: a fresh `CreateReservations` owner and pool
monitor under the same lab policy must poll successfully and admit the
unbound boot-epoch-2 plan with the full 128 MiB data and 1 MiB metadata
charge. This is deliberately conservative. Whatever part of the LV is
already allocated is counted twice: once in the sample and once in the
charge. Recovery therefore refuses on a pool with enough space for the
existing LV but not for a second full charge, and succeeds once capacity
is restored. It never runs `lvcreate` and never releases the charge.

With real user evidence and a fresh inventory, `check_record` must
return the unbound `Record` UUID. It repeats the plan, clear-user,
decision and capacity checks of `check_create`, but uses the admission
it holds rather than any claimed reservation. Recovery then requires
`Present` and `lv::mapping::check` for the candidate binding. It polls
again if due, and repeats `check_record` with the same evidence. Only
then does it exclusively write and sync `/root/lifecycle/binding` while
the owner still holds the charge. A stale or failed sample, either
dimension underfunded, a wrong size, boot or charge, a swapped candidate,
a missing, duplicate or foreign mapping, users present, or a prior delete
attempt each refuse without binding or touching the LV. The charge lives
in memory only and dies with the process. Production persistence of
charges, admission during resync and real ENOSPC handling remain open.

Both `recover-binding` and `recover-binding-pair` also run the read-only
kernel pool veto (`monitor::kernel::check_charge`, the identity check described
under "Kernel pool veto on the next-volume paths", plus the outstanding
create charge coverage described under `apply-create`, at every call) so
a substituted, unhealthy or nearly full pool
refuses even when the `lvs` inventory and the create witness (v2, v3 or
v4 intent) look correct. It runs once after the persisted guards and
before the charge is reconstructed or admitted, immediately before and
after each of the two observations, and once more after the final guard
and detachment check, immediately before the binding write. The sample
freshness check runs inside the write after that last veto, so a slow
final veto that outlives the sample refuses. An absent, ambiguous,
changed, failed or full pool at any of these points, a late timeout, a
changed UUID or a changed witness refuses without writing the binding,
releasing the charge or cleaning anything up. Nothing is retried. A
binding write or sync error leaves the outcome unknown and the guest must
be discarded.

Recovery refuses missing, malformed, stale or
already recorded state and never reads `lifecycle/oracle`. The script
compares the recovered UUID with the oracle. It also checks that a repeated
create, same-boot recovery, wrong host or pool, tampered or missing intent
and repeated recovery each fail without changing the records. The guest
remains a single-writer fixture.

## Guarded delete

`apply-delete VG_UUID POOL_UUID HOSTNAME CREATE_BOOT LV_UUID` repeats the guest identity
checks, requires a changed boot ID and the same canonical intent as
recovery, and compares the caller's create boot and LV UUID against the
saved boot and private one-line `/root/lifecycle/binding`. Rust never reads
`lifecycle/oracle`. The request is the fixed intent with boot epoch 2,
the delete operation and that binding. A fresh poll and inventory must
show exactly the pool plus at most `trial`.

Every `apply-delete` observation (before and after the attempt marker,
after removal and on replay) first requires
`/root/lifecycle/metadata-attempt` to be absent by `symlink_metadata`, so
a symlink also refuses. A recorded metadata handoff therefore strands the
LV and the guest is discarded. Each observation then requires positive
DRBD detachment evidence, which alone feeds `Users::detached`:

- module absent: `/sys/module` is an inspectable directory and
  `/sys/module/drbd` is `NotFound`. Nothing loads or probes the module.
- or module loaded: `/sys/module/drbd/version` is exactly `9.3.4` and
  `parameters/usermode_helper` exactly `disabled` (one optional trailing
  LF), and `dump_drbd_934_state` succeeds with no resources, devices,
  connections or peer devices.

In both cases a complete `/sys/block` enumeration must show no `drbd*`
entry (rechecked after the dump), and the module state is re-read at the
end and must be unchanged. Any other version or helper, a partial or
nonempty dump, an orphan device or an unreadable entry refuses before any
effect, and on the first observation before the attempt record exists.
Any configured resource refuses, even an unrelated or diskless one; the
check does not guess from backing paths. sysfs is trusted as the kernel's
view and the single-writer fixture serializes DRBD configuration; a
concurrent change between this check and `lvremove` is not excluded.
Real DRBD attachment, racing operations, resync and Chubo remain untested.

If `lv::decide` proposes `Delete` for the bound UUID, the example collects
the real user and mapping evidence above, requires clear users, repeats
the decision and runs `lv::mapping::check` immediately before the effect.
It then invokes `/sbin/lvremove --devices /dev/vdb --yes --select
"vg_uuid=VG && lv_uuid=UUID"` once as argv, with only validated LVM IDs
and the same environment, null stdio, 60-second limit, kill and reap
handling as `lvcreate`. It reports `Deleted` only after a fresh poll and
inventory show only the pool, neither alias exists (checked with
`symlink_metadata`, so a dangling link fails) and no `/sys/block/*/dm/uuid`
starts with the LV's `LVM-` UUID. If the first observation is already
`Deleted`, it requires the same absence proof and makes no change. Any
other decision, evidence error or uncertain report fails nonzero. Never
repeat an uncertain removal. Discard the guest if the attempt record or
drain is uncertain. Only the read-only reconciliation below is safe after
a lost result.

### One delete attempt

After the first `Delete` observation and before `lvremove`, the example
exclusively creates `/root/lifecycle/delete-attempt` (mode 0600, file and
directory synced). Its one line is `drbd-csi-delete v1 lv=UUID ` followed
by the exact persisted intent line, so it binds host, VG, pool, LV UUID,
original boot and the fixed operation fields. It is bounded to 512 bytes,
never read from `lifecycle/oracle`, and never cleared or replaced. After
writing it, the full observation (users and mapping evidence included)
repeats and must still be `Delete` immediately before the single
UUID-selected argv. A command failure is not retried.

A later invocation that finds a byte-identical attempt accepts only a fresh
`Deleted` observation plus the absence proof, and then reports `Deleted`
without any effect. This reconciles a lost `lvremove` result (timeout after
success). If the LV is still present it refuses: the attempt may have
crashed before dispatch or the outcome is unknown, and the guest must be
discarded. A truncated, wrong-identity, unsafe, hard-linked or symlinked
attempt refuses even when the LV is absent. Only a true `NotFound`
counts as no attempt; with no attempt and the LV already absent the full
absence proof is still required. Refusals before the effect (mounted LV,
wrong identity, bad binding) do not create the attempt.

### Pinned authority

At start `apply-delete` pins the current boot from the guest checks, the
binding UUID and the canonical intent line for the saved original boot
(which `check_persisted` must match exactly), and derives exactly one
attempt line from them. A read-only recheck repeats the guest checks with
the same boot, `check_persisted`, the exact intent bytes, the same saved
boot and private binding, requires `metadata-plan` and `metadata-attempt`
absent (even dangling) and requires the attempt presence to be exactly as
expected. It runs before the first observation, after it before the
attempt is persisted or absence is reported, after the marker sync and
before the second observation, immediately before `lvremove`, after
`lvremove` around the post observation, and after the absence proof on
every successful path, including the lost-result reconciliation. A changed
binding, boot or intent, a planted plan, or a marker missing or changed
after sync refuses before removal with no further effect. After dispatch
any failed recheck, observation or proof reports an uncertain outcome
(`outcome unknown, do not retry`); the marker is kept. This assumes a
trusted single writer and settled effects; it is not fencing.

Before reading the attempt, both `apply-delete` and `check-allocation` pin
the mandatory private witness `/root/lifecycle/create-observed` once
(absence refuses; symlinked, hard-linked, non-regular,
inaccessible or changing records refuse). It must byte-match
`observed-v1 BINDING ` plus the exact canonical intent line, so a binding
swapped to a same-tag, same-size replacement refuses while the witness
still names the original, before any attempt, observation or removal.
Every recheck above, including those after the absence proof and around
the allocation measurement, requires the same inode identity, metadata and
bytes; substitution (even with identical bytes) or disappearance refuses,
and after dispatch is reported as an uncertain outcome with the marker
kept. A missing witness quarantines the LV: no attempt, removal or
allocation, including already-deleted reconciliation.
Errors carry no record payloads.

#### Guest refusal procedure (disposable fixture only)

Run in the identified disposable guest after a successful create and
binding, with the LV present and no `delete-attempt`. Do not substitute
any real device; only records are overlaid, and only inside a private mount
namespace, so the fixture's own `/root/lifecycle` is unchanged.

1. Record the LV UUID, `sha256sum` and `stat -c '%d %i %h %s %Y %Z'` of
   `create-observed`, `binding` and `intent`.
2. `unshare --mount --propagation private sh -c '...'`: inside, copy
   `/root/lifecycle` to a private `tmpfs` mounted over a scratch directory,
   replace the copy's `binding` with a different well-formed UUID (keeping
   mode 0600, one line), bind-mount the copy over `/root/lifecycle`, then
   run `apply-delete VG_UUID POOL_UUID HOSTNAME CREATE_BOOT LV_UUID` and
   `check-allocation VG_UUID POOL_UUID HOSTNAME`. Both must fail with
   `create witness does not match candidate` and print no allocation.
3. Outside the namespace confirm the LV UUID, `lvs` inventory, and every
   recorded hash and `stat` line are unchanged and no `delete-attempt`
   exists.

This shows refusal only. Drift between pin and recheck is covered by unit
tests, not by the guest procedure.

### Metadata initialization after binding

Every metadata initialization mode pins the original boot, canonical
intent, binding UUID and mandatory `create-observed` file at entry; absence
refuses with `create witness does not bind`. The witness must name that UUID and contain exactly the canonical intent.
The caller checks the records again on both sides of the metadata
attempt, after blocking observations, before dispatch, around readback
and throughout native attachment and teardown. A changed witness inode,
metadata or content, or disappearance stops the run. Consistent
replacement of the original boot and intent before entry can go undetected
by the guest's own markers. The single `init-metadata` and `init-attach`
modes therefore also require the caller's CREATE_BOOT and LV_UUID, held on
the host since before the reboot, and refuse a coherent substitute before
any attempt. Only an identical full rollback remains undetected.

To test refusal in a fresh disposable guest after binding, prepare the
[metadata fixture](metadata.md). Keep the original witness. In a private
mount namespace as above, substitute a different valid binding UUID in
the copy and run
`guest_inventory init-metadata VG_UUID POOL_UUID HOSTNAME CREATE_BOOT LV_UUID`
with the host-held values. Expect `create witness does not bind` before
any attempt. Confirm that
there is no metadata attempt inside or outside the namespace and that
the original record hashes and file metadata match. Stop and discard
the guest on any unexpected result. Once an attempt exists, never retry
initialization or remove the marker.

### Attached deletion refusal

During a single init-attach, exactly once after Attach and the first
attached check and before NewPeer, the driver runs the actual read-only
deletion preflight for the witnessed bound LV, using the create boot and
LV UUID that were matched to external history at entry. It pins the same
guest state and history as `apply-delete`, refuses if any delete attempt
exists, and then requires the first recheck to fail with exactly
`metadata-plan already exists`. Success, any other error or a prior
attempt stops the run before NewPeer. It never observes, persists an
attempt or removes anything. Because `absent` cannot tell a read error
from existence, the fixture checks of both exact markers before and after
the probe are mandatory. The separate DRBD-device and holder vetoes stay
mandatory, and are rechecked right after a full re-observation (fixture,
identity, profile, state) before the capacity gate.

After ordinary teardown, verify read-only that the trial LV still has the
bound UUID in `lvs -o lv_name,lv_uuid --devices /dev/vdb csilab`, that
`metadata-plan` and `metadata-attempt` both hold the original exact
contents, and that there is no delete attempt record.

### Thin allocation check

`guest_inventory check-allocation VG_UUID POOL_UUID HOSTNAME` is
read-only and shares the guest-side pins without the caller history. Any existing
delete attempt refuses before observation. It then requires a recheck
(attempt absent, `metadata-plan` and `metadata-attempt` absent), a full
observation classified `Delete` (used only as evidence that the LV is
present, detached, unmounted, unopened and correctly mapped; nothing is
dispatched) and another recheck. It measures once with a fixed, bounded
`/sbin/dmsetup status --noflush -j MAJ -m MIN` for the rdev shared by both
aliases, compares the aliases again, and repeats all three checks.

Only the single Linux thin target line `0 262144 thin MAPPED HIGHEST` is
accepted (sectors; HIGHEST is the inclusive highest mapped sector or `-`
when empty), in canonical unsigned ASCII with no prefix, sign or extra
field. With 64 KiB chunks MAPPED must be a multiple of 128 and at most
262144; `-` iff MAPPED is 0; otherwise HIGHEST is below 262144 and
HIGHEST+1 is chunk-aligned and at least MAPPED. `Fail`, multiple targets,
overflow and any other form refuse. MAPPED in bytes must not exceed
`fixed_size()?.data_charge_bytes()`. Success prints only
`mapped_bytes=N budget_bytes=B`.

Absent, foreign, mounted or open LVs, DM drift, attached DRBD, any
attempt, a metadata plan, or a changed binding, boot or intent refuse with
no result. No path persists, removes or writes anything. The value is a
point in time for a detached idle LV in the single-writer fixture; it
releases no charge and excludes pool metadata and other users. Live
resync and physical metadata exhaustion are not covered.

### Post-DRBD allocation point

At the successful end of each native `init-attach` and pair trial, after
the ordinary teardown, the same continuation (same context, held backing
identity and outer admission) takes one comparable detached measurement.
It requires the identity pinned during the trial, then brackets one
`dmsetup` thin status read with two full gates: identity, fixture
(including the exact spent attempt marker and create proof), profile, an
empty DRBD dump (no resources, devices, connections or peer devices),
minor 100 absent, capacity, closed-LV evidence (inventory, UUID, aliases,
holders, users, record and mapping), capacity and fixture. MAPPED * 512,
checked for overflow, must not exceed `fixed_size()?.data_charge_bytes()`.
Only then is one extra flushed line printed before the existing success:
`AfterDetach mapped_bytes=N budget_bytes=B`.

The value includes the DRBD internal metadata written into the LV. It is a
single-writer, detached point in time, not a proof about live resync or
later writes. Any absent identity, nonempty dump, drift on either side,
malformed status, overflow, excess or output error stops with the attempt
spent, no success line and no further storage effect.

Kernel agreement (both the joined measurement and this post-detach one):
the single thin read is bracketed, inside the outer gates, by one fresh
capacity check immediately before and one immediately after on the same
pinned held identity. Each check must commit exactly one new lifetime guard
sample (otherwise stale), and that sample's kernel pool data used must be
present and exactly equal to MAPPED * 512. The held charge must be the full
fixed `LV_BYTES`. The whole check/read/check bracket is also one bounded
observation: a monotonic clock is sampled immediately before the first check
and after each check and the read, every sample must be no earlier than the
previous one, and the last must be at most 5000 ms (inclusive) after the
first, so individually timely steps cannot hide a delayed thin read. A
backward or expired sample stops at once with no further read. This bounds
only the observation, not the time to print or later validity. Any discrepancy, even one 64 KiB chunk on either side or a
transient mismatch that returns to the original value, a missing or stale
sample, overflow, changed identity or read error stops before any line is
printed and before agreement, with no retry, fallback or guard reset. This
relies on the explicit fixture having no other thins, sharing, snapshots or
parallel activity, and is taken only at quiescent points, never during a
moving resync. It does not infer identity or continuous exclusion from the
counters, and it is not a proof of behaviour under physical pool exhaustion
or that a sparse resync stays sparse; neither has been demonstrated.

On the single native attach and the `init-pair-connect` trial only (excluding
agreement, hold, audit, diagnose and path modes), a successful `AfterDetach` is followed by one more
flushed line from the samples the lifetime guard already kept from its
first read through the final detached gates:
`NativeUsage reads=R data_first=.. data_peak=.. data_last=..
data_peak_growth=.. meta_first=.. meta_peak=.. meta_last=..
meta_peak_growth=..` (one line, raw pool bytes). No extra reads or reset.
It requires at least 4 reads, both tracks, peak at least first and last,
and peak growth within `LV_BYTES` / `META_CHARGE` (equality passes). The
peak is the maximum of discrete guard samples, not a continuous peak; the
growth is pool-wide and not attributed to this LV or to resync. Any
refusal or output error stops with no success line.

On plain `init-pair-connect` only (not agreement), a successful
`NativeUsage` is followed by one more flushed line:
`ConnectUsage start_read=S end_read=E samples=N data_first=.. data_peak=..
data_last=.. meta_first=.. meta_peak=.. meta_last=..` (raw pool bytes).
It is an interval over the very same committed lifetime guard samples,
with no extra reads, mutations, threads, deadlines or gate changes. It opens
at Connect preflight after the final capacity gate and before the final
approvals and clock tick, from the already committed last sample (lifetime
read ordinal `S`, included as baseline). It closes at Disconnect preflight
after the final state gate and before its approvals and clock tick (ordinal
`E`), so on the right side it includes the retreat. Attach samples before
`S` and teardown samples after `E` are excluded. `N = E - S + 1` exactly;
at least one fresh sample after `S` is required. Missing samples, duplicate
or backwards marks, stale ordinals, a refused gate inside the interval or an
output error stop with no success line, with no retry or fallback. The
lifetime budget, not interval growth, governs admission. The peak is the
maximum of discrete samples, not a continuous peak, and nothing is attributed
to resync. This run authorizes no resync: it does not show real sync traffic
or its pool use, and does not prove behaviour under data or metadata
exhaustion.

The read-only `drbd_discover --lineage-934` line ends with
` effective_sectors=N received_sectors=N sent_sectors=N`: the device
effective size and the joined peer's received and sent counters, all in
512-byte sectors, each exactly equal across both complete samples (any
drift, in either direction, refuses with no line). These are quiescent
joined baseline observations only, not traffic proof or authority: the
underlying 9.3.4 counters are `unsigned int` and can reset or wrap, and
failed transfers can be counted. Measuring thin usage against real transfer
independently requires uninterrupted custody, before/during/after bilateral
transfer and convergence evidence, and pool and LV samples compared
separately. Never infer completion from these counters alone.

The read-only `drbd_discover --transfer-934` prints one redacted line from a
fresh family and one complete, non-atomic sequence of four strict dumps:
`transfer RESOURCE/VOLUME minor=N peer=N replication=SyncSource|SyncTarget|Established
quorum=true|false effective_sectors=N received_sectors=N sent_sectors=N
out_of_sync_sectors=N failed=0`. It accepts only node 0 SyncSource (local
UpToDate, peer Inconsistent), node 1 SyncTarget (local Inconsistent, peer
UpToDate), or either node Established with both UpToDate and zero
out-of-sync; otherwise the joined pair rows exactly (no suspension, opener,
primary, unknown or other drift), nonzero effective size and zero failed.
Local quorum is observed, never treated as authority. Any other state,
extra row, disconnect or ABI error refuses with no line and no retry. One
sample is not proof of convergence, history, completed IO or authority;
comparison with thin allocation still requires independent bilateral
continuous custody, lineage, event loss handling, pool sampling, mapping and
fresh quorum. The joined lineage and first-use checks still reject these
transfer profiles. `--check-934` checks only the controller profile.

### Joined allocation point (`init-pair-connect`)

On each side of the disposable connect trial, `await_join` brackets one
thin measurement between its two consecutive exact joined samples
(Connected, peer Secondary, Established, peer disk Inconsistent). After the
first exact joined gate (holder, capacity, all approvals, clock), it
requires the held identity and calls `users::held_thin_mapped_sectors`
once. Both here and for the detached measurement, the held device number
selects the bounded status request. Before and after it, both aliases must
resolve to that number and the sysfs device number, DM UUID and size must
match the held mapping. A change and reversal between reads can escape
detection. The budget remains `data_charge_bytes()`. MAPPED * 512,
checked for overflow, must not exceed the budget; only that pair is kept,
then the clock is checked. Only after the complete second exact joined gate
(approvals and clock included) is one extra flushed line printed, followed
by a clock check, before the unchanged `Joined` line:
`WhileJoined mapped_bytes=N budget_bytes=B`.

This is the local backing LV's point-in-time thin usage while Established.
It is not resync progress or completion, and not physical pool exhaustion
or free space. No threshold, new approval, transition, mutation or
authority. Missing identity, read failure, overflow, excess, expired or
regressed clock, a late approval, state drift or an output failure on the
second gate stops spent before `Joined` with no further command and no
cleanup; a second-gate failure reports no allocation.

Recovery precondition: the earlier invocation is known drained, by a guest
reboot or because the lab wrapper that ran it exited with no remaining
children. There is no concurrency, no fault injection in the binary and no
production authorization.

The script checks that a mounted LV, a wrong host, a malformed binding
and a missing binding are refused with the LV UUID unchanged and no
attempt marker. It then requires `Deleted` from the real removal, the
exact marker afterwards, refusals with a tampered, truncated or dangling
marker, `Deleted` from a retry with the marker restored and unchanged, and
that a later untagged same-name replacement is refused with its UUID
unchanged.

## Admission pressure

`lifecycle.sh create-pressure HOSTNAME` replaces `create` on the first
boot and shares all of its checks and the later create and recovery
sequence. It requires an initial pool-only `csilab` with 160 MiB of data,
4 MiB of metadata, 4 MiB extents and 64 KiB chunks. After the identity,
geometry and wrong-host checks it runs the real `apply-create`, which
must exit nonzero with exactly
`guest_inventory: apply-create refused: admit: Capacity(InsufficientData)`
on stderr and nothing on stdout. The script then requires no intent,
binding or oracle (dangling symlinks included), no `trial`, and the same
VG and pool UUIDs and exact sizes from a successful `lvs`. Only then does
it run `lvextend --devices /dev/vdb -L 768M csilab/pool`, recheck identity
and sizes, require the exact `Capacity(InsufficientMeta)` refusal with
the same unchanged state, and run
`lvextend --devices /dev/vdb --poolmetadatasize 8M csilab/pool`. After a
final identity and size check (768 MiB data, 8 MiB metadata) it continues
with the normal successful create, reboot, recovery and deletion.

The guest identity gate (`guest_identity` in `lifecycle.sh`) runs at the
start of every boot's invocation, immediately before each `lvextend` and,
with `check_trial`, immediately before the recovery `mkfs.ext4`. It
requires, from standalone successful commands with nonempty output, uid 0,
vendor `QEMU`, hostname and `vdb` serial equal to the host argument,
`vdb` device number `253:16`, 4194304 sectors, a non-symlink block node,
and exactly one `pvs` row `/dev/vdb:csilab` with only leading or trailing
space padding. A command that fails after printing matching output stops
the script at that check. After deletion the marker is compared byte for
byte with `drbd-csi-delete v1 lv=UUID ` followed by the intent file,
newline included, through a pipefail `cmp`. Nothing is retried.
`test_lifecycle.py` extracts only these read-only definitions and runs
them against mock commands; it never runs an effect.

Both refusals happen in `CreateReservations::admit`, before the intent is
written and before any LVM effect, so re-running `apply-create` after an
extension is safe. Any other error, output, record, LV, size or identity
change aborts the script. All LVM effects are serialized by the script
under the private single-guest assumptions above.

This exercises exhaustion of the driver's admission budget only. The pool
is never actually full: there are no raw device writes and no kernel
ENOSPC. Real out-of-data or out-of-metadata behavior (thin pool switching
to `out_of_data_space` or read-only, queued or errored I/O, `needs_check`
metadata), sustained admission during DRBD resync, and Chubo integration
remain untested here.

The focused Rust test
`pressure_sequence_refuses_data_then_meta_then_admits` in
`crates/driver/examples/guest_inventory/create.rs` applies the real policy
and `PoolModel::admit` to each of the three geometries with nonzero
metadata use.

## Periodic capacity probe

For the periodic pool, active, usage and next-volume monitors, one 5000 ms
window starts just before the first guard of each due sample. It covers both
guards, the LVM poll, admission or revalidation and the last check before
reporting. The one-shot next-volume check starts that window just before
the first kernel read. A first guard taking 5001 ms prevents the poll.
With 3000 ms before the poll, 10 ms inside it and 1990 ms after it, the
sample still fits. One more millisecond stops reporting. The poller's own
timeout and observation age still apply.

Clock rollback or expiry invalidates capacity. A delay after admission
suppresses the sample and terminates the invocation with any held charge
retained until monitor drop. The periodic next-volume probe still releases
its hypothetical second charge. No usage summary follows a failed sample.
These checks do not bound output latency or confer authority to mutate storage.

`guest_inventory monitor-pool VG_UUID POOL_UUID HOSTNAME SAMPLES` is
read-only and independent of create and delete. `SAMPLES` must be a
canonical decimal from 1 to 60. Before each due poll, and again after each
successful poll before admission, it repeats the `check_guest` identity
checks and requires the boot ID seen at start, so every reported sample is
bracketed by the same verified guest, boot and pool. A sample whose
post-check fails, or that ages past the 5000 ms policy freshness (or sees
time regress) during that check, prints no line, takes no charge and stops
before the next poll. One
`PoolMonitor` under the create lab policy polls `csilab/pool` immediately,
then every 1000 ms from poll completion (5000 ms poll timeout), sleeping
to `next_due` on the same monotonic origin. After each successful poll it
admits one hypothetical full create charge (`ReservationId(1)`, 128 MiB
data, 1 MiB metadata) or, once held, revalidates that same charge. A
refused first admission is retried only after the next successful poll.
The charge is never released or charged twice, so headroom regained
after pressure means room for one full copy again.

Each sample prints one line:
`sample N data_total=B data_used=B meta_total=B meta_used=B STATUS` with
`Held`, `InsufficientData` or `InsufficientMeta`, written to locked
standard output and flushed per line; a write or flush failure exits
nonzero without further polls. A pool at 100 percent data or metadata
reports pressure, and an unhealthy pool attribute fails the poll; neither
reports `Held`. Run it only in the disposable guest, with stdout to a
terminal or file that stays writable for the whole run. A poll error, identity
or boot drift, stale or other refusal, timer overflow or unexpected tick
exits nonzero immediately without further polls. If any sample showed
pressure, the final exit is nonzero even when later samples recovered.

Limitations: the charge is hypothetical and in memory only. Other charges,
including a create in another process, are neither adopted nor assumed.
Nothing is written and no LVM change is made. As with recovery, space
already allocated by an existing `trial` is counted in the sample and the
hypothetical charge. Real ENOSPC remains untested.

### Kernel pool status veto

Each `monitor-pool` guard (before and after every poll, inside the same
freshness window) also reads the kernel's thin-pool status. It is a
veto only: it never relaxes `lvs`, grants admission, affects other modes
or infers production geometry. Preconditions are the exclusive fixture
above with fixed 64 KiB chunks.

On Alpine with LVM 2.03.35, the mapping name is `csilab-pool`. Only the
DM UUID ends in `-tpool`. The monitor resolves the mapping from
`/dev/mapper/csilab-pool` when that node exists. Otherwise it
searches `/sys/block/dm-*` for exactly one `dm/name` match, because hidden
pool nodes can be absent. Its sysfs `dev`, `dm/name`, `dm/uuid` (`LVM-`,
the unhyphenated VG and pool UUIDs, then `-tpool`) and a positive `size`
must match. It then runs one bounded
`/sbin/dmsetup status --noflush -j MAJ -m MIN` by that device number and reads the identity
again, which must be unchanged. The output must be exactly one
`0 SECTORS thin-pool PAYLOAD` line ending in LF. Only a stripped final
payload space is restored before `drbd_csi::pool::status::decode` runs
with 65536-byte chunks. Full data or metadata, `ro`, `out_of_data_space`,
`needs_check`, a held metadata root, `Fail`, unknown keywords, overflow,
extra lines, size or device drift, a wrong UUID or a command failure
exit nonzero without printing that sample and without retrying, even when
`lvs` reported headroom. The output format is unchanged.

For the lifetime of one `monitor-pool` invocation, the first successful
guard pins the expected DM UUID, device number, sector count and exact
data and metadata totals. Both guards must agree with the same LVM
sample on both totals before admission, revalidation or output. Used
counters can vary. A change, even an extension, stops this invocation
without reporting the affected sample. Start a fresh monitor after an
extension. Changes reversed between observations can escape detection.

On that same decoded read (no extra status read), kernel free data must
also cover `LV_BYTES + POLICY.data_reserve` and kernel free metadata
`META_CHARGE + POLICY.meta_reserve`, in exact bytes. The kernel metadata
used count already includes its reserve, so the reserve is counted once.
Equality passes. A shortfall of one 64 KiB data chunk or one metadata
block on any guard exits nonzero with
`kernel pool data cannot cover outstanding charge` or
`kernel pool metadata cannot cover outstanding charge` before that sample
is printed, so `Held` is never printed against a kernel shortfall. On the
first sample nothing is admitted; on a later sample the earlier
reservation stays held until the process exits. Identity, full and
unhealthy errors take priority. A later invocation recovers once the
kernel covers the charge.

Reproducible pressure and recovery, each in a fresh isolated disposable
guest before any `create`, with the fixture recreated at each geometry
(pool data/metadata size) and one `monitor-pool` run each:

1. `160M`/`4M`: expect a nonzero exit with the data shortfall error (or
   an earlier `lvs` refusal line) and no `Held` line.
2. `256M`/`4M`: data covered; expect a nonzero exit with the metadata
   shortfall error, or an `InsufficientMeta` line from `lvs`, and no `Held`.
3. `256M`/`8M`: expect every sample `Held` and exit 0.

Record exit status and lines for each, plus `dmsetup status --noflush` by
hand. This shows the veto's threshold on real kernel accounting; it does
not claim or demonstrate physical exhaustion.

Guest procedure: in the disposable guest, set up the fixture as above.
Before the run, check `dmsetup info -c -o name,uuid` and
`dmsetup status --noflush csilab-pool` by hand. Confirm the target
name, UUID form and single-line framing. Run
`monitor-pool` and record the exit status and lines.

Other naming conventions fail closed. Physical
metadata exhaustion is not demonstrated: only injected status text is
tested. The identity reads before and after the status read cannot detect
ABA changes between them.

### Kernel pressure inspection

`guest_inventory inspect-pressure VG_UUID POOL_UUID HOSTNAME` is a
read-only, single-shot report for the inactive fixed pool fixture only
(64 KiB chunks, no thin active). It validates the identity and runs
`check_guest`, performs exactly one strict `monitor-pool` kernel read (the
same identity, `dmsetup status --noflush`, identity, decode path as the
`monitor-pool` guard, unpinned), then validates and runs `check_guest`
again with the same boot ID. Everything from before the first guest check
through the second must fit within the 5000 ms poll timeout (inclusive,
monotonic). It never runs `lvs`, never admits or holds a charge, never
retries and writes nothing.

On success it prints exactly one line:

```
pressure-v1 data_used=B data_total=B meta_used=B meta_total=B STATE
```

with decoded kernel bytes and `STATE` the first of `DataFull`,
`MetaFull`, `DataShort`, `MetaShort` or `Covered`, using the same full
veto and single-charge cover (128 MiB data, 1 MiB metadata, policy
reserves, metadata reserve counted once) as `monitor-pool`'s guard.
`Covered` is hypothetical kernel-only headroom and grants nothing. The
four pressure states exit nonzero after printing; `Covered` exits 0.
Malformed or unhealthy status (`ro`, `needs_check`, unknown state),
overflow, identity failure or drift, boot change, timeout, clock
rollback or any command failure prints no line and exits nonzero.

`MetaFull` with data below its total is healthy `rw` status with zero
reported free metadata blocks; it separates that from an ordinary
`MetaShort` charge shortfall. It is not the kernel's metadata exhaustion
state: Linux v6.18 (`drivers/md/dm-thin.c`) switches the pool to
`PM_OUT_OF_METADATA_SPACE` on exhaustion and reports it as `ro`, which
every `inspect-pressure` variant refuses with no line (see
`inspect-read-only-full` below). Resumption after an extension is
shown only by a fresh invocation reporting `Covered` on healthy status.
The counters say nothing about `ENOSPC` outcomes, repair or production
geometry, and the identity bracket cannot detect ABA changes.

`guest_inventory inspect-pressure-active VG_UUID POOL_UUID HOSTNAME` is
the same single-shot report (same validation, guest/boot bracket, 5000 ms
bound, line, states, exit codes, no `lvs`, no admission, no retry, no
writes) for the hidden layout. On Alpine, as observed in the lab, the
`csilab-pool` alias becomes a linear mapping as soon as one thin LV
exists, even when that thin LV is inactive, so the strict
`inspect-pressure` read then refuses the alias. The active variant never
reads the alias: it scans `/sys/block` for the unique `dm-N` carrying the
exact `-tpool` UUID, requires its name to be `csilab-pool-tpool`, issues
one `dmsetup status --noflush` by its device number, rereads the same
name, device number, UUID and size, and decodes the single status line at
that size with the same classifier. The layout is chosen by the operator
and never inferred; there is no fallback between the two commands.
An alias-only layout, the hidden name with a different UUID, a duplicate
exact UUID, the pool still named `csilab-pool`, name/device/size changes
across the read, malformed or unhealthy status, boot change, lateness or
clock rollback all print no line and exit nonzero, with at most one
status read and none when the first identity read fails. This reports
injected-status behavior only; physical exhaustion is not demonstrated.

`guest_inventory inspect-read-only-full VG_UUID POOL_UUID HOSTNAME` is a
separate diagnostic for the hidden layout only, with the same identity
validation, guest/boot bracket, 5000 ms bound and single active-layout
read as `inspect-pressure-active` (no fallback, no extra I/O). The status
must be strict `ro` with no held root, no `needs_check`, every geometry
check passing, metadata used equal to its total (zero reported free
blocks) and data used below its total. Only then does it print exactly

```
refused-v1 ro no-reported-metadata-space
```

and it always exits nonzero, whether or not it printed. `ro` with room
(for example `511/512`), both full, `rw` full, `needs_check`, unknown
fields, overflow, data size mismatch, identity drift on either side,
boot change, lateness or clock rollback print nothing.

The kernel subtracts its metadata reserve before reporting free blocks,
so `512/512` means no *reported* space, not that every block is used,
and `511/512` is reported room. Linux v6.18 reports `ro` both for
`PM_OUT_OF_METADATA_SPACE` and for an ordinary read-only pool (for
example after a metadata operation failure or an explicit read-only
mode), so the line is consistent with metadata exhaustion but does not
diagnose its cause. It is a separate snapshot from any
`inspect-pressure` run. On `ro` the operator stops: the command never
infers that repair, `thin_check` or an extension is appropriate, never
admits or authorizes writes, and every guard and `decode` still refuse
the same status. Physical exhaustion, a supported recovery procedure
and DRBD resync remain undemonstrated.

### Active-layout probe

`guest_inventory monitor-active VG_UUID POOL_UUID HOSTNAME SAMPLES` is
`monitor-pool` (same argument validation, `check_guest` with the boot
pinned at start, `lvs` poller, freshness, single hypothetical charge,
timing and output) for when a thin LV is active. On Alpine the thin-pool
target then sits behind the hidden `csilab-pool-tpool` mapping, while
`csilab-pool` may be a linear alias that `monitor-pool`'s name lookup
cannot measure. `monitor-pool` is unchanged and still requires the
inactive layout.

The mode is fixed per invocation; neither command retries or falls back
to the other. Each guard, before and after every poll, scans `/sys/block`
for the unique `dm-N` whose `dm/uuid` is exactly
`LVM-<VG_UUID><POOL_UUID>-tpool` (hyphens removed), requires a canonical
`dev` with minor `N`, positive `size` and name exactly
`csilab-pool-tpool` before issuing one bounded
`dmsetup status --noflush -j MAJ -m MIN`, then requires the same
identity again. The alias cannot supply status. The lookup uses sysfs
instead of a mapper node. The alias alone, the inactive name, several matches,
malformed or missing identity, a rename or `dev`/size drift, unhealthy
state, full data or metadata, a shortfall of even one block against the
charge plus reserves, or a status error stops with a terminal error. A
veto after a good `lvs` poll prints no line for that tick and takes no
further sample. A fresh invocation after the fixture is expanded may
succeed.

The first fully successful guard pins, for that one invocation only, the
verified identity (name, `dev`, sector count) and the decoded data and
metadata totals. Every later guard, on both sides of every poll, must
match exactly: a different `dev` (even with the same UUID and name), a
changed sector count or a changed data or metadata total (even a larger
one with full headroom) stops with `pool target changed during
invocation`. Identity drift stops before any status is read from the
other device; no `Held` is printed for that tick, nothing is retried and
no later sample is taken. Used counters may vary within the veto. Each
guard still rescans the exact UUID, reads status once and applies the
full veto; no admission is cached and no transaction ID is inferred.
Recovery is by a fresh invocation only, which pins anew. A swap and
restoration entirely between two observations remains undetectable, and
the pin grants no write authority.

Preconditions: the exclusive 64 KiB-chunk fixture in one disposable
guest, a thin LV active, nothing else using `csilab`. A `Held` line is
read-only evidence of headroom at that instant; it reserves nothing and
authorizes no create. Measurement procedure: confirm by hand with
`dmsetup info -c -o name,uuid` that `csilab-pool-tpool` carries the
`-tpool` UUID, run `monitor-active` and record the exit status and lines.
Use independent kernel counters to distinguish physical exhaustion from
a reserve shortfall; physical metadata exhaustion remains untested.
This monitor alone cannot measure sparse resync, which still needs its
own test.

### Sampled allocation growth (`monitor-usage`)

`guest_inventory monitor-usage VG_UUID POOL_UUID HOSTNAME SAMPLES` is
`monitor-active` with the same validation, schedule, deadlines, pinned
guard, sample lines and nonzero exit on pressure. It additionally records
kernel `data_used` and `meta_used` in bytes from the same verified status
read of every guard, on both sides of every poll. The first successful
guard is the baseline and is never reset. Any later reading whose data used
exceeds the baseline by more than `create::LV_BYTES`, or whose metadata
used exceeds it by more than `create::META_CHARGE`, stops the run before
that sample is printed (equality and decreases pass), even with ample
headroom. A transient peak counts even if the counter falls later. The
full-charge kernel cover still applies independently. Only on full success
without pressure and exactly `2 * SAMPLES` readings is one flushed line
`usage reads=N data_first=… data_peak=… data_last=… meta_first=…
meta_peak=… meta_last=…` appended; any failure, drift, stale sample,
output failure or pressure prints no summary.

### Transfer counters between usage readings (`monitor-transfer`, Linux)

`guest_inventory monitor-transfer VG_UUID POOL_UUID HOSTNAME SAMPLES` is
`monitor-usage` (same validation, pins, schedule, pressure and summary)
where each sample's pre guard, after its usage reading and before it
returns, takes exactly one native DRBD 9.3.4 transfer dump. Each normal
sample line then appends `kernel_data_before=… kernel_meta_before=…
kernel_data_after=… kernel_meta_after=…` (the pre and post guard readings)
and the redacted transfer line. A dump error ends the run before `lvs`
with the fixed `transfer dump failed`; a rejected sample prints no partial
line; nothing is retried or rebaselined. This is a read-only observer
started mid-transfer or Established: it cannot see peaks outside the
invocation, prove identity across DRBD and LVM, infer convergence, or
replace continuous custody or the native attach guards. It grants no
first-use or ownership authority.

### Joined baseline through copy (`monitor-copy`, Linux)

`guest_inventory monitor-copy VG_UUID POOL_UUID HOSTNAME SAMPLES` uses the
same guards, 1 s schedule and 5 s freshness bound for 3 to 60 samples.
Each pre-guard takes one typed DRBD dump sequence. The first point must
match the joined first-use shape with zero traffic. This single sample
cannot replace the independent two-sample initialization gate. Require a
stable resource and peer, 262056 effective sectors, one or more active
SyncSource (node 0) or SyncTarget (node 1) points, then Established with
quorum, zero outstanding and exactly 262056 sectors sent or received
respectively. Reject reverse traffic, counter decrease, increasing
out-of-sync sectors, missing phases, regressions or a failed dump.
Every typed point, Joined, SyncSource, SyncTarget and Established alike,
must carry positive first-use DISK_CONF and NET_CONF policy evidence in
that same sample. Missing or unsafe policy on either peer fails the dump
and the run; an earlier valid point never covers it. Active points get no
idle-only Joined checks, and the generic `transfer` line stays permissive
about policy. Sampled policy, allocation totals and independent proof of
quiescent thin mappings are distinct evidence; a one-chunk target alone
can neither prove nor disprove a full copy. A copy shorter than the polling interval can be missed and must then
remain unproven.

Only a complete pressure-free run emits the final usage line. Lifetime
fields include every pre- and post-guard reading in this invocation.
The appended `copy_window_first` and `copy_window_last` are one-based
sample numbers from the last Joined through the first Established,
inclusive. Both readings at each point contribute to the window's data
and metadata first, peak and last bytes. Later samples still count
against the original lifetime budget. Compare both peers independently.
These sampled peaks cannot establish a continuous maximum, bind the pool
to a replica, or prove that the traffic was a successful full copy.
Require separate custody, lineage, event and quiescent mapping evidence.
No observation permits a storage operation.

Bilateral offline comparison (`copy_usage.py`): after both peers'
`monitor-copy` runs and an independently obtained detached
`check-allocation-pair` on each, concatenate on stdin, in this order, the source
block (its sample lines with `peer=1`, its `usage` line, its
`mapped_bytes=… budget_bytes=…` line) then the target block (`peer=0`), and
run `python3 -I lab/qemu/copy_usage.py LEFT < bundle`. Both peers'
`monitor-copy` and both detached `check-allocation-pair` probes must have
succeeded before a bundle is formed. Single-node `check-allocation` cannot
read the paired markers. Run on each side
`guest_inventory check-allocation-pair --run RUN VG_UUID POOL_UUID HOST
LEFT RIGHT LV_UUID INIT_BOOT EXPECTED_PLAN` with the retained external
complete `agree2 RUN …` line without its LF (never read from disk). `--run` is mandatory and the
current boot must equal `INIT_BOOT`; it shares every `audit-pair-agree`
gate, mutates nothing, claims no authority and prints only
`mapped_bytes=N budget_bytes=B`. A trusted controller may instead import
`copy_measure.Measurement`, constructed before monitoring from the retained
run, ordered hosts, witnessed creates, init boots and plan, whose one-shot
`collect` builds both argument vectors, validates both monitor outputs
before either detached probe and returns only the redacted comparison; its
callbacks are trusted, not authenticated, and it has not been run live.
`copy_measure.collect_pipes(measurement, start, finish, detached, intact,
deadline)` drives that `collect` from the two concurrent monitors' four
caller-owned nonblocking stdout/stderr read ends, draining all of them with
`select` (at most 100 ms waits, 4 KiB fair reads) so a long run cannot stall
on a full pipe. The caller must bound its own callbacks. A fixed monotonic
deadline rejects late responses, including the detached probes. It requires EOF on all four, empty
stderr, stdout within the input cap and a later `finish()` of exactly
`(0, 0)` after the controller verified exits, custody and detach; it never
closes or reconfigures the descriptors or launches processes. Failure
suppresses all remaining probes and the report. Tested only with in-process pipe
writers.
An optional keyword-only `on_joined` (measurement-only, #258) is called
once, with no arguments and between custody checks, after the first full
select round in which both stdout buffers hold only complete LF rows, each
passing the same per-sample checks as final validation and all `Joined`
(at most samples-2 per side), with at least one row each, no partial bytes,
no stderr and all four pipes still open. It must return literal `True`.
A non-`Joined` row, a bad row, EOF or deadline before the notice, or a
false, raising, late or reentrant callback refuses the run with no report or
detached probe. The notice records validated buffered evidence only: it is
not a simultaneous barrier or a permission, stream health may change at once,
and no action may depend on it. Final validation is unchanged.

`copy_process.collect_processes(measurement, start_one, detached_ready,
detached, intact, deadline, *, on_joined=None)` (import-only, #258) calls
`collect_pipes` once from two local child processes. The trusted, bounded
`start_one(i, argv)` gets the exact monitor argv in order and transfers one
new `subprocess.Popen` (binary stdout/stderr pipes, stdin DEVNULL, no other
reaper, writers or descendants, default SIGCHLD). The caller authenticates
transport and owns the external watchdog for uncertain cleanup. The caller
checks custody, the same supervisor PID, the active measurement
and the deadline around each start and before later callbacks.
Both original processes must exit 0. After closing their pipes and validating
both reports, the caller requires literal `True` from `detached_ready()` before any
detached probe. Failure closes the pipes and attempts to kill and reap only
its own live children through `Popen` within a fixed cleanup window.
Tests use inert host Python children. Live sparse transfer, metadata recovery
and guest integration remain untested.

The measurement’s peer attribution is exercised end to end, simulated only, by the
unprivileged Linux example test
`monitor::tests::copy_window_wire_conforms_to_python_measurement`: the real
Rust producer for a source and a substantially sparser target history plus
the real Bare detached formatter, piped (at most 4 KiB, 10 s bound) to
`python3 -I -B lab/qemu/check_copy_wire.py`, which requires only a Python 3
standard library on `PATH`. Run it with `cargo test -p drbd-csi --example
guest_inventory monitor::tests::copy_window_wire_conforms_to_python_measurement -- --exact`.
`LEFT` is the only and required
argument: the externally pinned left guest name (`csi` plus 1 to 16 ASCII
digits, such as a generated `csi12345678`), checked before any input is
read. It is never inferred from the bundle and never echoed. It opens no
paths and runs nothing; an input read failure is the fixed refusal. Input is at most 128 KiB of exact ASCII
LF lines with unpadded decimals. Each side must have 3 to 60 contiguous
`Held` samples with stable geometry, a nonzero 64 KiB aligned data total
and 8 MiB metadata total, used within totals, every row on both peers naming
exactly `LEFT`, the copy sequence above, and a `usage` line that matches an
exact recomputation. Kernel readings must be 64 KiB (data) and 4 KiB
(metadata) aligned; lifetime data peak at most 128 MiB (one thin volume),
metadata growth at most 1 MiB and peak at most 4 MiB. The detached mapped
bytes must be chunk aligned, within and equal to the final kernel data
reading, with `budget_bytes` exactly 128 MiB; `AfterDetach` lines are not
accepted. Only when both sides pass does it print one redacted line per side
(lifetime and window peaks and growth, detached bytes); otherwise one fixed
error and exit 1. This is a conservative comparison on an idle unchanged
pool, not proof of no writes, continuous peaks, clock alignment between
peers or any minimum target density. The caller owns exit status, custody,
binding and probe order, and the result grants no authority.

Geometry cross-check (`monitor-active` and `monitor-usage`): both guards of
every sample, including the first, must report kernel `data_total` and
`meta_total` bytes (fixed 64 KiB chunks) exactly equal to that sample's
`lvs` pool and metadata sizes before admission, revalidation or output.
A mismatch on either side (for example an ample 768 MiB `lvs` pool against
512 MiB in the kernel, or 12 MiB against 8 MiB metadata) or a missing
total stops before that sample with no summary and no later poll; earlier
lines stand. Used counters are not compared. `monitor-pool` (inactive
layout) applies the same geometry check to its guards.

Procedure and limits: establish the baseline before the activity being
measured and take a separate last run after it; a single run does not
bracket the activity by itself. The counters cover the entire pool,
including every thin and the kernel metadata reserve, not one volume.
Sampling at one-second ticks may miss peaks between reads. This is not
proof of attribution, complete transfer, sparse resync, exhaustion
behavior, continuous identity between reads or production authority.

## Next-volume admission after reboot

For each invocation of `check-next`, `monitor-next`, `monitor-next-pair`
or `monitor-pending-pair`, the first healthy two-charge kernel check
pins the target name, device number, sector count and both pool totals.
Either supported layout may be present initially. A switch between them
stops that run, even under the same UUID. Both reads around each poll
must match its LVM data and metadata totals before either charge or any
sample output. Used counters can differ. After resizing, start a fresh
observation. This check grants no write authority and cannot detect a
change reversed entirely between observations.

`guest_inventory check-next VG_UUID POOL_UUID HOSTNAME` is read-only and
runs after the reboot, before `recover-binding`. It repeats the
`check_guest` identity checks and requires a changed boot, the exact
canonical v2 intent and no `delete-attempt`, `binding`, `metadata-plan`
or `metadata-attempt` entry (a dangling symlink counts as present). The
boot and exact intent bytes read at start must be unchanged at the end. Even if the
create is ambiguous, it counts one full outstanding demand (128 MiB data
charge, 1 MiB metadata) as `ReservationId(7)` regardless of inventory or
allocation, so space already allocated by `trial` is double counted. One
`PoolMonitor` under the create lab policy takes one fresh poll, admits and
revalidates 7, admits a distinct `ReservationId(8)` with the same demand
for the next volume and revalidates both. It then repeats the guest, boot
and persisted-file checks and prints `NextAdmissible`.

Refusals name the failing charge and resource, for example
`outstanding create: insufficient data` or
`next volume: insufficient metadata`. A failed or non-fresh poll, a stale
sample, a mismatched private file, a deleted or bound intent, an unknown
or unchanged boot or a wrong host also exit nonzero. One charge fitting is
not enough: it refuses even when no LV is visible.

Limitations: this is a single-intent reboot fixture. Both charges exist
only in this process and are never released early, adopted or used to
authorize a create. Nothing is written and no LVM or device-mapper command
other than the `lvs` poll and the read-only kernel veto below runs. Durable multi-owner accounting, real resync, production
use and Chubo remain open.

### Periodic next-volume headroom

`guest_inventory monitor-next VG_UUID POOL_UUID HOSTNAME SAMPLES` is the
read-only periodic form of `check-next`, run while the create intent stays
unresolved after the reboot. `SAMPLES` is a canonical decimal from 1 to
60, and timing matches `monitor-pool` (immediate first poll, then
`next_due` every 1000 ms, 5000 ms poll timeout). The same guards, with the
boot and exact intent bytes pinned at start, run immediately before and
after every poll. After each poll the outstanding `ReservationId(7)` is
admitted once, or revalidated once held; a refused admission is retried
only after the next poll and 7 is never released. Only when 7 fits is
`ReservationId(8)` admitted, both revalidated and 8 released at once, so
no hypothetical charge outlives its sample.

Each sample prints
`sample N data_total=B data_used=B meta_total=B meta_used=B STATUS` with
`NextAdmissible`, `OutstandingData`, `OutstandingMeta` (the outstanding
create itself does not fit), `NextData` or `NextMeta` (it fits but a second
full copy does not). Any status other than `NextAdmissible` is pressure and
makes the final exit nonzero even if later samples recovered. A poll
error, stale sample, unexpected tick, guard, boot or intent drift, any
marker appearing, failed revalidation after 8 is admitted or failed
release exits nonzero immediately; a guard failure after a poll prints no
line for that sample.

Limitations: as for `check-next`, the charges are in memory only, already
allocated space is double counted, and the output grants no authority to
create. Pool pressure here is accounting headroom; physical exhaustion
(ENOSPC) and resync are distinct and untested.

### Kernel pool veto on the next-volume paths

`check-next`, `monitor-next`, `monitor-pending-pair` and
`monitor-next-pair` run a read-only kernel veto immediately before and
after every `lvs` poll, after the existing boot, intent, witness and
placement guards. It reuses the `monitor-pool` status decoding (one
bounded `/sbin/dmsetup status --noflush -j MAJ -m MIN`, exactly one
`0 SECTORS thin-pool PAYLOAD` line, 65536-byte chunks) but resolves the
mapping differently, because a thin such as `trial` may be active after
the reboot. Then LVM may expose `csilab-pool` as a linear alias with its
own UUID over a hidden `csilab-pool-tpool` mapping.

`/dev/mapper` is ignored. A bounded scan of `/sys/block` (at most 4096
entries) reads `dm/uuid` of every `dm-*` entry. Each must be a canonical
`dm-N` with a readable UUID. Exactly one may equal `LVM-`, the unhyphenated
VG and pool UUIDs, then `-tpool`; a second match refuses even under a
foreign name. That entry's `dev` must be a canonical `MAJ:MIN` with minor
`N`, its `dm/name` exactly `csilab-pool` or `csilab-pool-tpool`, its UUID
unchanged on reread and its `size` positive. After the status read the
same scan must give the same name, device number, size and UUID; a change
between the two allowed names also refuses.

Full data or metadata, any unhealthy or unknown status, a missing,
ambiguous or unreadable mapping, a malformed device number, drift or a
command failure exits nonzero without retrying. A failure before the poll
takes no poll; a failure after it prints no sample line and, for
`check-next`, admits no charge. Errors carry no identifiers or raw status.
`monitor-pool` keeps its own resolution unchanged. The veto only refuses;
it never relaxes `lvs`, grants admission or authorizes a create.

These paths model two charges (the outstanding create and the next
volume), so the veto (`monitor::kernel::NextGuard`) also requires the
kernel-reported free space of a healthy, not-full pool to cover both:
at least `2 * LV_BYTES + data_reserve` (320 MiB) data and
`2 * META_CHARGE + meta_reserve` (5 MiB) metadata, reserves counted once,
in exact bytes with checked arithmetic; metadata used already includes
the kernel reserve. Equality passes. One 64 KiB chunk or one metadata
block short refuses with `kernel pool data cannot cover outstanding and
next charges` or the metadata equivalent, even when `lvs` reports ample
capacity. Like a full pool this is a terminal kernel veto: before the
poll it takes no poll, after it prints no sample line and admits nothing,
and after earlier `NextAdmissible` lines no further line is printed. It
reuses the same single status read; there are no new commands and no
retry. With kernel headroom, `lvs`-only pressure (`OutstandingData`,
`NextMeta` and so on) and the sticky nonzero exit behave as before.
`apply-create`, binding recovery and attachment keep the single-charge
`check_charge`.

Guest procedure: in the disposable guest after the reboot, with `trial`
in whatever activation state the run left it, record
`dmsetup info -c -o name,uuid,major,minor` and
`ls /sys/block` by hand to confirm which name carries the `-tpool` UUID,
then run `check-next` and `monitor-next` and record exits and lines.
Also record `dmsetup status` of that mapping and compute remaining data
and metadata by hand: below the two-charge requirement both commands must
exit nonzero with the two-charge error and print no `NextAdmissible`.
The guest's pool sizing decides which case a run shows; do not fill the
pool to provoke it.

Limitations: only scripted status text and sysfs layouts are tested; the
actual active naming must be confirmed on a fresh Linux trial. Physical
exhaustion and resync are not demonstrated. The identity reads around the
status read cannot detect ABA changes between them.

On either real paired guest, after its `apply-create-pair` reboot and
before `recover-binding-pair`, run (read-only, as root in the guest):

```
guest_inventory monitor-next-pair VG_UUID POOL_UUID HOST LEFT RIGHT LV_UUID SAMPLES
```

It installs the pair placement first, then behaves exactly like
`monitor-next` (same timing, output, charges 7 and 8 and sticky pressure
exit), always charging the full existing intent regardless of sparse
allocation. `LV_UUID` is an independently supplied expected UUID; the
mandatory `create-observed` witness is pinned at start and must byte-match
`observed-v1 LV_UUID` plus the exact canonical v3 intent before any poll.
Before and after every poll the boot, guest, persisted intent and marker
guards rerun and the witness must be unchanged, including its inode and
metadata. A missing, replaced, changed or mismatched witness, a wrong or
swapped placement, a v2 intent, boot drift or a `binding` marker stops
before any sample line for that poll. It performs no inventory, adoption,
binding or storage write and grants no authority. `monitor-next` itself is
unchanged and refuses inside a paired process.

## Reproduce

1. Build the example from the repository root with the pinned Rust
   toolchain and a Linux linker. For example, on x86-64 Linux with the
   musl target installed, run the following command.

   ```sh
   cargo build --locked --release --target x86_64-unknown-linux-musl -p drbd-csi --example guest_inventory
   ```

2. Follow the [fixture instructions](README.md) for a single new Alpine
   guest, with no host storage or network peers. Use a unique hostname
   consisting of `csi` followed by digits and set the fresh 2 GiB virtio
   disk serial to the same value. Use a private loopback management port.
   Install lvm2, lvm2-extra, device-mapper, thin-provisioning-tools,
   util-linux, coreutils and e2fsprogs. Put the compiled example from
   `target/x86_64-unknown-linux-musl/release/examples/guest_inventory`
   and [lifecycle.sh](lifecycle.sh) in the guest's private `/root`.
   Alpine ships `/sbin/lvs`. Provide the driver's trusted `/usr/sbin/lvs`
   path with a symlink to it inside this guest if absent.
3. In the guest verify the unique hostname and serial, that the second disk
   is `/dev/vdb` at 253:16 with 4,194,304 sectors, and that it has no partitions,
   holders, signatures or mounts. Require no existing VG. Stop on any
   uncertainty. Run as root inside this guest only. Use this setup on
   **both** boots before executing commands below.

   ```sh
   set -eu
   umask 077
   export LC_ALL=C LVM_SYSTEM_DIR=/run/drbd-csi/lvm
   modprobe dm_thin_pool
   mkdir -p "$LVM_SYSTEM_DIR"
   cat >"$LVM_SYSTEM_DIR/lvm.conf" <<'CONF'
   devices {
       use_devicesfile = 0
       filter = [ "a|^/dev/vdb$|", "r|.*|" ]
       global_filter = [ "a|^/dev/vdb$|", "r|.*|" ]
   }
   activation {
       monitoring = 0
   }
   CONF
   ```

4. On the first boot only of a freshly created guest, in the same shell
   as step 3, set `serial` to the expected unique disk serial. Provision
   the blank fixture and simulate an unrecorded create.

   ```sh
   ash /root/lifecycle.sh provision "$serial"
   ```

   `provision` first runs a read-only preflight and stops before any
   change unless every check passes: root in a QEMU guest whose hostname
   and `/dev/vdb` serial equal `csi` plus digits; `/dev/vdb` is a real
   block node, not a link, at 253:16 in both sysfs and `lsblk`, with
   4,194,304 sectors; `lsblk` lists only `vdb` (no partitions); there are
   no holders, mounts or signatures; `pvs` and `vgs` report nothing; no
   `/root/lifecycle` exists, even as a dangling link; and the step 3 LVM
   configuration and `guest_inventory` are present. Every probe must exit
   0 and print exactly the expected line, or nothing for empty reports.
   Signature-free is not blank, so it then runs the read-only
   `guest_inventory check-blank HOST` (exactly one host argument), which
   rechecks the QEMU vendor, hostname, serial, sysfs `253:16` and size and
   empty holders, requires `/dev/vdb` to be a real block node with that
   device number, opens it read-only with `O_NOFOLLOW|O_EXCL` (Linux
   x86_64 only; other architectures refuse), checks the descriptor and
   path are the same inode before and after reading all 2,147,483,648
   bytes, requires every byte to be zero and rechecks the identity. Only
   the exact line `blank-v1 HOST 2147483648` with exit 0 is accepted; any
   refusal, extra output or failed exit stops before any change, with no
   retry. The full preflight then runs once more. This trusts the
   exclusive disposable guest; it does not prove the disk's history or
   authorize its use, and nothing else may open `/dev/vdb` meanwhile.
   Only then does it run `vgcreate csilab /dev/vdb` (without force),
   recheck the identity including the single `/dev/vdb:csilab` PV row,
   create the pool with the fixed geometry below and continue as `create`.

   For the admission pressure variant use a separate fresh guest and run
   `provision-pressure` instead, which creates a 160 MiB data and 4 MiB
   metadata pool and continues as `create-pressure`.

   ```sh
   ash /root/lifecycle.sh provision-pressure "$serial"
   ```

   The normal pool is 768 MiB data and 8 MiB metadata, both with 64 KiB
   chunks. Never retry or resume provisioning. Any failure, including a
   refusal after `vgcreate`, means the guest and its disks are discarded
   and the run starts again from step 2. Exclusive use of the guest and a
   freshly written trusted LVM filter from step 3 remain the operator's
   responsibility; the script cannot prove them. Never attach a host disk.

   After either successful provisioning variant, retain and verify the
   [create history](#caller-retained-create-history) outside the guest
   **before** rebooting it. Stop if any value is uncertain.

5. After reboot, use the same guest and disks. Repeat the runtime setup
   from step 3. Set `serial`, `vg_uuid`, `pool_uuid`, `create_boot` and
   `lv_uuid` from the original controller record.

   ```sh
   vgchange -ay csilab
   ash /root/lifecycle.sh recover "$serial" "$vg_uuid" "$pool_uuid" "$create_boot" "$lv_uuid"
   vgchange -an csilab
   dmsetup ls
   poweroff
   ```

Expect `PASS` and no remaining mappings. The untagged replacement stays
on the disposable disk to prove it survived the refusal. On failure,
stop the guest and start with new disks. Never reuse the fixture for a
second format. Verify QEMU exited before discarding the private run files.

## Observed on 2026-12-18

Alpine 3.24.1 x86-64, kernel 6.18.35-0-virt, LVM 2.03.35, Intel HVF.
The first real report contained an empty top-level command log. Both
readers now accept that shape and reject nonempty or malformed logs.
On a fresh run, an incorrect serial, a same-boot recovery and a wrong
pool UUID all failed. After reboot, the decision was to record the
original 128 MiB LV. Both bound retries reported it present. A mounted
delete was refused. The ext4 record passed SHA-256 verification after
read-only remount. UUID-selected removal succeeded, another delete
reported absence, and the old binding could not recreate the missing LV.
An untagged same-name replacement survived both attempted operations.
The VG was deactivated, no device mappings remained and QEMU exited.

The Rust create path also passed the two-boot sequence after a low-space
test in a separate guest. A 160 MiB pool with 64 KiB chunks refused the
128 MiB request with `Capacity(InsufficientData)` and only the pool
remained. Extending that empty pool to 768 MiB preserved its UUID and
allowed the create. A stale saved boot ID and a dangling oracle symlink
each prevented creation. The new mode also refused the untagged replacement
with its UUID unchanged. These observations cover admission and recovery
after adding space. Metadata exhaustion and resync remain untested.
These observations used a 1 MiB metadata reserve and predate
`create-pressure`, which was tested separately.

The bound observer passed the same two-boot sequence. A separate open
file descriptor caused the LVM inventory to refuse deletion. In private
mount namespaces we overlaid individual sysfs attributes with a wrong
UUID or a size one sector too large. Both bound operations failed with
the corresponding mapping error. Substituting a test command for
`dmsetup` in those namespaces tested a nonzero open count, two lines
of output and oversized output. Both operations refused each case.
When the command exited successfully but a descendant kept stdout open
for 22 seconds, the observer rejected the result after 10 seconds.

A second guest refused both proposals when one alias pointed to the
pool and when a private mount supplied a nonempty holders directory.
We also stacked a real read-only linear DM mapping on the blank LV.
The LVM open flag caused `Refuse Foreign` while that mapping existed.
After removing only the test mapping and verifying the holders directory
was empty, the observer again proposed deletion of the bound UUID.

The observations above predate `apply-delete`; in them the shell ran
`lvremove`. Use the procedure above to test the Rust delete path.
