# First use of a bound thin LV

For a pair, start with [paired creation and binding](#paired-creation-and-binding).
For a single node, use a **separate fresh disposable guest** following the [lifecycle
procedure](lifecycle.md). Stop after the first reboot and reactivate the
verified VG using the same private LVM configuration. Do not run the
ext4 recovery script or any delete. Require one writer with exclusive
control of the guest, mount namespace and devices throughout. Discard
the fixture if any earlier command is uncertain.

Install drbd-utils 9.34.0-r0 and the matching DRBD 9.3.4 module as in the
[guest procedure](README.md). Check the package version and executable
path, load only the matching module with usermode_helper disabled and
require a successful empty four-part state dump. Verify the original
PV, VG and pool UUIDs, host, serial, boot change, exact trial LV, no users,
no signatures and uninterrupted provenance since create. The LV must
never have been attached, mounted, formatted or used for any other purpose.

Run `guest_inventory recover-binding VG_UUID POOL_UUID HOSTNAME`.
Verify the binding against the original LV UUID. Immediately record a
private, exclusively created, file- and directory-synced
`/root/lifecycle/metadata-plan` with exactly one LF-terminated line
`v1 HOST VG POOL LV CURRENT_BOOT 134217728 2`. Substitute the verified
hostname, three UUIDs and current Linux boot ID. This is the operator's
assertion of the package version and creation history. An all-zero read
alone cannot supply that history.

Before the reboot that follows creation, the supervising caller records
the create boot ID and the created LV UUID on the host, from its own
observation of the create run, outside the guest disk and outside any
snapshot that can be restored with it. Keep that record under the
caller's exclusive custody through the reboot. Never read either value
back from the restored or rebooted guest.

Run `guest_inventory init-metadata VG_UUID POOL_UUID HOSTNAME CREATE_BOOT LV_UUID`
once, passing that host record. There is no shorter form. Missing
arguments fail before any IO. Immediately after pinning the guest's
create proof, a malformed or swapped value, a current boot equal to the
create boot, or any saved create boot, intent, binding or witness that
differs from the record refuses with a fixed error, even when every saved
marker agrees with the others. Nothing is attempted, no utility runs and
nothing attaches. An identical full rollback, including the same boot and
LV, remains indistinguishable.

Expect `FreshStructure` only after a full admission, two preflight stages,
one fixed noninteractive drbdmeta invocation, sync and fresh v09 structure
readback. Between the stages first_use_handoff consumes the plan through
exclusive synced creation of metadata-attempt with the exact plan line.
Never remove or replace that marker, even if a failure leaves the LV
blank. A repeat invocation must refuse. Stop on uncertainty and discard
the guest. Deactivate the VG, verify no mappings and confirm shutdown.

The first validated device identity (rdev, raw dm/uuid, raw size) is the
only pin. Each final gate, including the one immediately before
drbdmeta, ends with a users check of that original pin (present, exact
fields, no openers, unmounted) before the age check. The same check, with
the attempt marker, marker pins and create proof, runs immediately before
and after the post-dispatch readback. Each superblock readback, including
the attach trial's, opens the LV once and requires a block device with
the pinned rdev and an end of exactly 134217728 bytes before sync and
again after the read, before the structure is accepted. A missing pin or
any mismatch refuses; after the CAS every failure leaves the attempt
spent. These are point-in-time checks, not continuous exclusion, and
drbdmeta still opens the device by path.

Single-writer exclusion keeps the device stable across closes. The
example cannot prevent concurrent remaps or prove that a restored
guest is fresh. It does not record Initialized, recover an identity,
attach, start replication, prove power-loss durability or enable
production effects.

## Optional first-use attach trial

The single v2 fixture records node 1 while the native loopback resource
uses local node 0. Keep this trial separate from paired recovery. Never
use its records to infer the local node for reattachment.

For this variant start with another new guest and follow the same procedure
through creation of the private metadata plan. Also require an unused
`drbd100` minor and a hostname of `csi` followed by 1 to 16 digits. Load
the matching transport module for the [native profile](README.md).
Choose `guest_inventory init-attach VG_UUID POOL_UUID HOSTNAME CREATE_BOOT LV_UUID`
in place of `init-metadata`, with the same host-held create boot and LV
record and the same refusals. Never run it on a previously initialized device.

The trial holds an additional full reservation from before initialization
through the last check. Only a successful utility return and fresh readback
in that invocation lead to native requests. The synced metadata attempt
is spent even on failure. The trial checks the original files, boot,
helper-disabled profile and four kernel dumps before and after each request.
It creates a Secondary resource with explicit promotion, majority quorum and
minimum redundancy one, adds volume 0 at minor 100, attaches the trial LV
with flexible internal metadata, then configures one peer (node 1,
`probepeer1`, protocol C, two primaries off) while the trial LV stays
attached. On that peer it adds and removes exactly one fixed loopback path
(local 127.0.0.1:7788, remote 127.0.0.2:7788, IPv4) with native NewPath
and DelPath. Between them it sends one native Connect toward the absent
loopback peer, requires exactly Connecting, then sends one ordinary
Disconnect and requires StandAlone again before DelPath. It then removes
the peer, detaches normally and removes the minor and resource. Nothing
listens at 127.0.0.2:7788, so no connection, replication, promotion or
data authority results. There are no writes through the DRBD device. This
does not show connectivity, synchronization or fencing. Connect can dirty
the bitmap even when it fails; there is no force, discard, tentative or
recovery request.

Isolation: immediately before Connect the trial binds TCP 127.0.0.1:7788
and 127.0.0.2:7788 at the same time and drops both at once without
accepting; an occupied port stops before Connect. This is only a snapshot,
so run the trial only in a dedicated disposable guest with no other
service on those ports and no concurrent DRBD, network or LVM changes.
After Connect, and after Disconnect, at most 20 fresh full observations
50 ms apart may show only the otherwise exact Unconnected, respectively
Disconnecting, state; anything else, including Connected, or no settled
state by the twentieth sample, stops without retry or cleanup. Every
preflight is exact.

While the peer is configured the trial requires exactly one connection
(StandAlone, or Connecting only after Connect), unknown peer role and
disk, and a peer device in replication Off without suspension flags and
without quorum. Before NewPath and again before DelPeer the
connection must have no path. While the path exists the dump must show
exactly that one pair, byte for byte, with the same protocol profile; a
missing, swapped, duplicate, extra or different path stops the trial. The
local disk must stay Inconsistent on the same backing. A missing, extra or
changed peer, any connection or replication start, or local drift stops
before the next request. A failed or uncertain peer or path request may
leave the resource, attached minor, peer or path configured; do not retry
or remove it manually.

Expect `AttachedThenDetached` only after a return to empty kernel state
and a closed LV with the original identity. Attachment requires an
Inconsistent disk without quorum, exact backing configuration, the sole
drbd100 holder and a matching reverse link, checked again before adding
the peer, removing it and detaching. The ordinary user and delete
checks must reject that state. Any unexpected result stops the sequence.
Never retry or attempt cleanup commands against uncertain storage.
Shut down the disposable guest and verify exit before discarding it.
A successful trial still supplies no recovery or promotion authority.

## Interruption before drbdmeta

This ignored Linux test shows that the real single first-use path stops
safely when interrupted immediately before `drbdmeta`, after the durable
attempt is spent. It is independent of the paired native watch. Use one
new disposable single v2 guest, prepared as for `init-attach` through the
private metadata plan, with the binding create witness present. Never use a
guest that has run any `init-*` mode.

Before running, independently record the blank LV, the bound LV UUID from
your own read, and that `/root/lifecycle/metadata-attempt` is absent. Then,
as root in the guest:

```sh
DRBD_CSI_STOP_METADATA=YES VG_UUID=... POOL_UUID=... HOSTNAME=csiN \
DRBD_CSI_CREATE_BOOT=... LV_UUID=... \
cargo test -p drbd-csi --example guest_inventory -- \
  --ignored --exact initialize::stop::stop_before_drbdmeta
```

`DRBD_CSI_CREATE_BOOT` and `LV_UUID` are the create boot and LV UUID that
the supervisor witnessed and retained outside the guest at creation, as for
`init-metadata`; never read them back from the guest. All single-guest
tests in this file require both. Immediately after pinning the guest's
create proof, and before the attempt check or any arming, each test
requires the pinned create boot and binding to equal those two values and
the current boot to differ from the create boot. A missing, malformed,
current or substituted create boot, or a substituted LV, refuses without a
spend, even when the guest's saved boot, intent and witness agree with each
other. The same two strings are passed to the guarded path, which checks
them again before the attempt lookup, and to the same-boot refusal. An
identical full rollback of boot and LV is still not detected.

The test refuses before dispatch on a missing or inexact opt-in, a
malformed UUID, create boot or hostname, a paired placement, caller history
that differs from the pinned proof, an existing attempt, a binding other
than `LV_UUID`, a missing witness or a stale plan, then relies on every
real `init-attach` guard and the full outer charge. At the exact
utility site it calls a refusal-only closure; the real utility is never
reachable. It requires the exact spent error after exactly one call, an
attempt marker equal to the original plan, an unchanged binding and witness
and idle kernel state. It then confirms same-boot refusal at the absent
attempt check with zero calls. Nothing is deleted, resumed or cleaned up.

Afterwards, check identity, blankness and the attempt independently with
read-only commands; after a reboot, check that the attempt is still
present. Never retry a mutation to check refusal. This does not cover an
interruption inside the utility, power loss, or reattachment. Discard the
guest.

## Lost drbdmeta success

This ignored Linux test shows the single-guest response-loss boundary: the
real `drbdmeta` returns success but the caller does not learn of it. Use
one witnessed v2 trial LV in a new disposable single guest, prepared
exactly as for the interruption test above. Never reuse a guest, and never
use one that has run any `init-*` mode or the interruption test.

Before running, independently record the LV identity, its prior data, the
bound LV UUID from your own read, and that
`/root/lifecycle/metadata-attempt` is absent. Then, as root in the guest:

```sh
DRBD_CSI_LOST_METADATA=YES VG_UUID=... POOL_UUID=... HOSTNAME=csiN \
DRBD_CSI_CREATE_BOOT=... LV_UUID=... \
cargo test -p drbd-csi --example guest_inventory -- \
  --ignored --exact initialize::stop::lost_drbdmeta_success
```

`DRBD_CSI_STOP_METADATA` does not enable this test, and
`DRBD_CSI_LOST_METADATA` does not enable the others. The test refuses before
dispatch on a missing or inexact opt-in, a malformed UUID, create boot or
hostname, a paired placement, caller history that differs from the pinned
proof (see above), an existing attempt, a binding other than `LV_UUID`, a
missing witness or a stale plan. It then runs `init-attach`'s path with
every real guard and the full outer charge. At the utility site a closure
runs the real `drbdmeta` exactly once. Only if that call succeeds does it
count the success and return the fixed error `lost-drbdmeta-success:
success suppressed by test closure`. It never returns success. A utility
failure propagates as itself and fails the test.

The test requires exactly one call, one counted success and the exact
error with `; attempt spent, discard guest` appended. A real failure,
preflight refusal, other error or wrong count fails the test. It then
requires an attempt marker equal to the original plan, an unchanged binding
and witness, and idle kernel state. Before dispatch the utility directory
must still be empty. After success the pinned utility leaves exactly one
root-owned regular single-link file, `/var/lib/drbd/drbd-minor-100.lkbd`.
The test checks that shape without reading its contents. The minor must
remain absent, the helper disabled and the full DRBD dump empty.
No backing data is read back by the test after dispatch, attached or
re-created. Same-boot refusal is checked only with the refusal-only
closure at the absent attempt check, with zero calls. There is never a
second real utility call. Any uncertain result leaves the attempt spent.

Afterwards, use read-only commands inside the guest to check
independently for a fresh v09 structure, the bitmap, the prior data outside
the metadata area and the LV identity. Repeat after a reboot and confirm
the attempt is still present. Do not log raw device bytes. Never retry a
mutation to check refusal. This does not cover an interruption during the
write, restore fencing, `AL_CLEAN` or reattachment. Discard the guest.

## Partial drbdmeta write

This ignored Linux test (#11) attempts to interrupt a write by the real
`drbdmeta create-md`. Use one witnessed v2 trial LV in a new disposable single guest with
`/usr/bin/strace`, prepared exactly as for the interruption test above.
Never reuse a guest, and never use one that has run any `init-*` mode or
another test in this file.

Record the same independent preconditions as above. Then, as root:

```sh
DRBD_CSI_PARTIAL_METADATA=YES VG_UUID=... POOL_UUID=... HOSTNAME=csiN \
DRBD_CSI_CREATE_BOOT=... LV_UUID=... \
cargo test -p drbd-csi --example guest_inventory -- \
  --ignored --exact initialize::stop::partial_drbdmeta_write
```

Only the exact `DRBD_CSI_PARTIAL_METADATA=YES` enables this test, and it
enables no other. Inputs and preconditions are refused before dispatch as
for the lost-success test. The test then runs `init-attach`'s path with every
real guard and the full outer charge. At the utility site a closure calls
`run_tool` once with the fixed command

```
/usr/bin/strace --kill-on-exit -qq -e trace=pwritev2 -e raw=pwritev2 \
  -e inject=pwritev2:error=EIO:when=2 -- \
  /usr/sbin/drbdmeta /dev/drbd100 v09 /dev/csilab/trial flex-internal create-md 2
```

with null standard streams and no trace files. Raw syscall formatting avoids
decoding the write buffers. On Alpine x86-64 with musl 1.2.6-r2, an isolated
in-memory file probe observed `pwritev2` for positional writes. Targeting
`pwrite64` missed that probe and allowed a real creation to succeed. The
syscall and write order are fixture assumptions. Verify the actual partial
state independently on each new guest.

Whatever the result, including an
unexpected success, the closure returns the fixed error
`partial-drbdmeta-write: fault-injected run refused by test closure`; there
is no fallback or second call. The test requires exactly one call, the
exact nonzero-exit result from `run_tool` (not a timeout, spawn failure or
success) and the fixed error with `; attempt spent, discard guest`
appended. `run_tool` returns that exact
`/usr/bin/strace failed; outcome unknown, do not retry` only for a numeric
nonzero exit reaped before the 60-second deadline. A late exit (even
success) returns `... timed out; outcome unknown, do not retry`, a signal at
any time returns `... killed by signal; outcome unknown, do not retry`, and
a pending child is killed and reaped with the timed-out error; none of these,
nor a spawn failure, can pass. It then requires the attempt marker equal to the plan, an
unchanged binding and witness, and `check_drbd_idle`. Same-boot refusal is
checked only with the refusal-only closure, with zero calls.

A nonzero exit alone is never evidence of a partial write: a missing
tracer, unsupported option or utility failure before the second write looks
the same to the test. Only the supervisor's independent read-only postchecks
establish it: a nonzero activity log region and a zero superblock, then the
identical partial state, attempt marker and binding after a reboot. The test
never reads or logs device bytes. No retry, resume or reinitialization. Any
unknown outcome means discard the guest.

## Exit before drbdmeta

This ignored Linux test (#11) checks that abrupt loss of the real guest
initialization process, immediately after the one-time authorization is
spent and before any utility call, cannot cause a second dispatch after a
reboot. Unlike `stop_before_drbdmeta`, the call never returns, so unwinding
and destructors are not a confounder. Use one new dedicated disposable
single v2 guest, prepared exactly as for the interruption test above. Never
reuse a guest, and never use one that has run any `init-*` mode or another
test in this file.

Before running, independently record the LV identity, verify the entire LV
reads as zero, check the bound LV UUID against the original witness, and
verify the plan and the absence of `/root/lifecycle/metadata-attempt`.
Use the already verified Linux test executable for the example, installed
as `/root/guest-tests` in the guest. Run only the exact test in its own
process so you can observe its exit status directly.

```sh
if DRBD_CSI_EXIT_METADATA=YES VG_UUID=... POOL_UUID=... HOSTNAME=csiN \
  DRBD_CSI_CREATE_BOOT=... LV_UUID=... \
  /root/guest-tests --ignored --exact initialize::stop::exit_before_drbdmeta --test-threads=1
then
  exit 1
else
  status=$?
fi
test "$status" = 86 || exit 1
```

Only the exact `DRBD_CSI_EXIT_METADATA=YES` enables this test, and it
enables no other; `DRBD_CSI_STOP_METADATA` and the other opt-ins do not
enable it. Inputs and preconditions are refused before dispatch exactly as
for `stop_before_drbdmeta`, through the same shared setup and exact plan
check. It then runs `init-attach`'s path (attach, no pair, mandatory caller
history) with every real guard and the full outer charge. At the final tool
closure only, it calls `std::process::exit(86)`: no panic, no Rust
destructors and no utility. Any return from the guarded path fails the
test. A normal test result, including "ok", is never proof.

The trial is valid only if all of these hold, checked independently:

1. The test process exit status is exactly 86. Any other status, an earlier
   refusal or failure, or an ordinary pass invalidates the trial.
2. With read-only commands, the attempt marker equals the original plan
   line, the plan marker, binding and create witness are unchanged, and the
   whole LV still reads as zeros. The minor is absent and DRBD is idle.
3. Reboot the guest and record a boot ID distinct from both the create boot
   and the boot that ran this test (the init boot).
4. Repeat the read-only checks in step 2.
5. Run `reboot_spent_attempt` below with `DRBD_CSI_INIT_BOOT` set to the
   init boot from your own records. It must pass with the exact
   `... already exists` refusal and zero closure calls.
6. Repeat the read-only checks once more, then discard the guest.

Absent or wrong opt-in, wrong caller history, a missing plan, an earlier
failure, an ordinary success, a wrong exit status, a marker mismatch, a
nonblank LV or a reused boot ID invalidates the trial. Do not retry on any
ambiguity. Never delete the attempt or make a spend retryable, never run the
real `drbdmeta` and never attach. This is a process exit, not a power
failure or SIGKILL, and it shows nothing about a completed utility call. Do
not log raw device bytes.

## Exit after drbdmeta

This ignored Linux test (#11) checks that abrupt loss of the real guest
initialization process, after the real `drbdmeta` returned success but
before any readback, attach or acknowledgement to the caller, cannot cause
a second dispatch after a reboot. Use one new dedicated disposable single
v2 guest, prepared exactly as for the interruption test above. Never reuse
a guest, and never use one that has run any `init-*` mode or another test
in this file. Record the same independent preconditions as for "Exit before
drbdmeta", and retain the create boot ID externally.

Run only the exact test in a fresh process of the verified executable so
you observe its exit status directly:

```sh
if DRBD_CSI_POST_EXIT_METADATA=YES VG_UUID=... POOL_UUID=... HOSTNAME=csiN \
  DRBD_CSI_CREATE_BOOT=... LV_UUID=... \
  /root/guest-tests --ignored --exact initialize::stop::exit_after_drbdmeta --test-threads=1
then
  exit 1
else
  status=$?
fi
test "$status" = 87 || exit 1
```

Only the exact `DRBD_CSI_POST_EXIT_METADATA=YES` enables this test, and it
enables no other; none of the other opt-ins enable it. Inputs and
preconditions are refused before dispatch through the same shared setup and
exact plan check as `exit_before_drbdmeta`. It then runs `init-attach`'s
path (attach, no pair, mandatory caller history) with every real guard and
the full outer charge. At the final tool closure only, it calls
`run_tool` for the real `drbdmeta` exactly once. A utility failure
propagates unchanged and the test fails without exiting. Only on success
does it call `std::process::exit(87)`. Init never sees the success, so
nothing is read back, attached, retried or resumed. Any return from the
guarded path fails the test; a normal test result is never proof.

The trial is valid only if all of these hold, checked independently:

1. The test process exit status is exactly 87. Any other status, an earlier
   refusal, a utility failure or an ordinary pass invalidates the trial.
2. With read-only commands, the attempt marker equals the original plan
   line, and the plan marker, binding and create witness are unchanged. The
   utility state matches the idle post-success shape from
   `lost_drbdmeta_success`: exactly one root-owned regular single-link
   `/var/lib/drbd/drbd-minor-100.lkbd`, the minor absent and DRBD idle.
   Check independently for a fresh v09 metadata structure (blank metadata
   invalidates the trial), that the exposed data area outside the metadata
   still reads as zeros, and record digests of the geometry and bitmap.
3. Reboot the guest and record a boot ID distinct from both the create boot
   and the init boot that ran this test.
4. Repeat the checks in step 2; the geometry and bitmap digests must match.
5. Run `reboot_spent_attempt` with `DRBD_CSI_INIT_BOOT` set to the init
   boot from your own records. It must pass with the exact
   `... already exists` refusal and zero closure calls.
6. Repeat the checks once more, keep the markers, then discard the guest.

Absent or wrong opt-in, another opt-in alone, swapped caller history, a
missing proof or stale plan, a utility failure, a wrong exit status,
unchanged blank metadata, a marker mismatch or a reused boot ID invalidates
the trial. Do not retry on any ambiguity, never delete the attempt and never
run the utility a second time. This is a process exit, not a power failure
or SIGKILL. Do not log raw device bytes.

## Spent attempt after another reboot

This ignored Linux test (#11) checks that the real single-guest
initialization caller still refuses a spent attempt after another reboot.
Use only a disposable guest that already ran one interruption, lost-success,
partial-write or exit test above, then rebooted with its markers retained. Hold
the isolated fixture exclusively throughout. Order: spend the attempt,
record that boot ID externally, reboot, run your independent read-only
device and checksum checks, run this test, then repeat those checks. The
create and init boot IDs come from the supervisor's own records, never from
the guest. As root:

```sh
DRBD_CSI_REBOOT_SPENT=YES VG_UUID=... POOL_UUID=... HOSTNAME=csiN \
DRBD_CSI_CREATE_BOOT=... DRBD_CSI_INIT_BOOT=... LV_UUID=... \
cargo test -p drbd-csi --example guest_inventory -- \
  --ignored --exact initialize::stop::reboot_spent_attempt
```

Only the exact `DRBD_CSI_REBOOT_SPENT=YES` enables this test, and it
enables no other. It requires single mode, a create boot, init boot and
current boot that are all valid and distinct, the pinned witnessed create
proof matching the caller history and `LV_UUID`, and plan and attempt
markers both pinned to the exact plan line for the init boot. A delete
attempt refuses the test. It then makes one `init-metadata` call (no attach)
with a refusal-only closure, and passes only on the exact
`... already exists` refusal with zero closure calls. Afterwards it requires
the same boot, the original proof and both original marker pins. It does
not read DRBD state or device bytes, and it never recreates markers, cleans
up, attaches or reinitializes. A spent marker is never a completion receipt.
A pass does not show that restored state is identical. Only your independent
checks can show that.

## Lost final DelResource acknowledgement

This ignored Linux test shows how the real single-guest diskful
`init-attach` path handles an ambiguous reply after the last DelResource.
Prepare one new disposable single v2 guest exactly as for the interruption
test above (private plan, create witness, absent attempt, idle DRBD). Never
reuse a guest. Then, as root in the guest:

```sh
DRBD_CSI_LOST_ACK=YES VG_UUID=... POOL_UUID=... HOSTNAME=csiN \
DRBD_CSI_CREATE_BOOT=... LV_UUID=... \
cargo test -p drbd-csi --example guest_inventory -- \
  --ignored --exact initialize::loss::lost_final_del_resource_ack
```

`DRBD_CSI_STOP_METADATA` does not enable this test. It refuses before
dispatch on a missing or inexact opt-in, malformed inputs (including the
create boot), a paired placement, caller history that differs from the
pinned proof (checked first, as above), an existing attempt, non-idle DRBD state, a binding other than
`LV_UUID`, a missing witness or a stale plan. It then calls `init_attach`
once with the caller's `DRBD_CSI_CREATE_BOOT` and `LV_UUID` (never the
guest's own pin), the real `drbdmeta` and every real guard.

A test-only, thread-local observer in `Live::send` (`attach/loss.rs`,
compiled only under `cfg(test)`) records each send. All existing checks,
the real exchange and reply validation still run. Only after the 12th
send, a DelResource with no pair side, returns a **verified success** does
the observer replace that result with `TimedOut` inside
`uncertain::guarded`. The kernel did apply the command, so this is a
suppressed acknowledgement, not real packet loss. The real
`recover_drbd_934_state` then runs once, and its result is recorded
(reason and counts only) without change. The observer blocks any send
after the injection.

The test passes only with all of these: the exact ordered 12 steps, one
injection, no blocked sends, one `Recovery` resnapshot showing four empty
tables, and the exact propagated error
`attach: Admin(DelResource) uncertain (uncertain native exchange (TimedOut);
refresh Recovery resources=0 devices=0 connections=0 peer_devices=0;
attempt stopped); stopped without recovery; attempt spent, discard guest`.
It then independently checks for empty native state and an absent minor
100, and that the attempt and plan still equal the original line, the
binding is unchanged and the witness holds. It never retries, repairs,
promotes or cleans up, and it logs no bytes or identities.

Limits: this does not cover lost replies at other steps, delivery failure,
a kernel that did not apply the command, or recovery dump failure on a
real guest (the last two are covered only by non-device tests).
`/var/lib/drbd` keeps the utility files. Discard the guest.

### Unread final DelResource reply

A separate ignored test covers an ambiguous outcome where the kernel result
is unknown. Prepare a **new** disposable single v2 guest exactly as above,
then, as root in the guest:

```sh
DRBD_CSI_UNREAD_ACK=YES VG_UUID=... POOL_UUID=... HOSTNAME=csiN \
DRBD_CSI_CREATE_BOOT=... LV_UUID=... \
cargo test -p drbd-csi --example guest_inventory -- \
  --ignored --exact initialize::loss::unread_final_del_resource_ack
```

Only `DRBD_CSI_UNREAD_ACK=YES` enables it. `DRBD_CSI_LOST_ACK` does not, and
`DRBD_CSI_UNREAD_ACK` does not enable the test above. It shares that test's
input checks, preconditions, single `init_attach` call and postchecks.

The observer is armed in a separate unread mode. The admin exchange runs
through `live::exchange_with_before_recv`. Its hook runs only after one full
send and immediately before `recvfrom`. Only for the 12th send, a
DelResource with no pair side after the exact 11-step prefix, does the hook
return `TimedOut`. The reply is never received or checked. A failed or short
send never reaches the hook. Unread mode never replaces a result after the
exchange. It counts its injection apart from the suppression injection, so
neither test can pass on the other's record. Recovery runs once, and any
later send is blocked.

The test passes only with the same exact terminal error as above, the exact
12 steps, one unread injection, no suppression injection, no blocked sends
and one `Recovery` resnapshot with four empty tables. It then runs the same
independent empty-dump and spent-state checks.

Limits: the test closes the socket with an unread reply. It does not lose
anything on the network. It never infers success from the dump: an empty
dump is checked against the terminal error, which is still required. It does
not cover a kernel that did not apply the command. Discard the guest.

## Paired creation and binding

Use this setup for each path, hold or connect trial. Start each trial on
fresh disks in the [isolated guest fixture](README.md). Choose two distinct
names, each `csi` followed by 1 to 16 digits. Fix their order **before**
creating either LV. Use the same `LEFT RIGHT` arguments on both guests.
`HOST` is the local name and disk serial. The shared DRBD resource name is
`LEFT`. Left persists node 0 and right persists node 1.

1. Follow the [lifecycle setup](lifecycle.md#reproduce) through blank-disk
   verification and creation of the 768 MiB pool with 8 MiB metadata.
   Stop before `lifecycle.sh`. Keep the same private LVM configuration,
   exclusive guest and empty DRBD checks. Verify the only PV is the new
   data disk, the only LV is the pool, extents are 4 MiB and chunks are
   64 KiB. Save the original PV UUID independently.
2. In each guest, create a new root-owned `/root/lifecycle` directory
   (0700). Exclusively write private files (0600) named `identity` with
   one line `VG_UUID POOL_UUID` and `boot` with the current boot ID.
   Sync both and their directory. Run
   `guest_inventory apply-create-pair VG_UUID POOL_UUID HOST LEFT RIGHT`
   once. Require `Created`, the tagged 128 MiB trial LV, and an intent
   beginning with `drbd-csi-intent v3 left=LEFT right=RIGHT host=HOST `
   containing the expected local node. Verify `create-observed` contains
   `observed-v1 LV_UUID ` followed by that exact intent including its LF.
   Use the LV UUID from an independent LVM report. Save it as one line
   in `oracle`, copy the intent byte for byte to `intent.copy`, and sync
   these private test records. Leave the LV unbound. Deactivate the VG,
   verify no mappings and reboot.
3. Recheck guest identity and boot change. Restore the private LVM
   configuration and verify the original PV, VG, pool and LV UUIDs before
   reactivating the VG. Require the module, utility, empty state,
   provenance and idle device checks from the first section. Place [pair-binding.sh](pair-binding.sh), `guest_inventory`
   and `drbd_discover` in the guest's private `/root`. Use util-linux
   `unshare` with private mount propagation. Run
   `ash /root/pair-binding.sh HOST LEFT RIGHT` once. The test checks
   refusals for single mode, reversed order, a changed peer, legacy v2
   and a missing witness on copies in a private mount namespace. It then runs
   `recover-binding-pair VG_UUID POOL_UUID HOST LEFT RIGHT` on the original
   records and requires the original UUID in the binding and
   `PairBound node=0` or `PairBound node=1` on the corresponding side.
4. Proceed only on complete success. Never migrate the original records,
   supply a missing witness, retry an uncertain binding or run the
   single-guest recovery script. Stop and discard the fixture on any unexpected outcome. Binding
   proves neither cluster ownership nor readiness for synchronization.

## Disconnected private path trial

Start with [paired creation and binding](#paired-creation-and-binding).
Use the local boot ID after binding, together with the verified UUIDs,
to form the v1 metadata plan line described above.

Instead of the original plan, prefix the local v1 line with
`pair1 LEFT RIGHT NODE ` including the trailing space. Substitute both
names and the local DRBD node number (0 on the left, 1 on the right).
Keep the same exclusive private plan creation and sync rules. Use
`guest_inventory init-pair-path VG_UUID POOL_UUID HOST LEFT RIGHT` in
place of init-attach. Never run both on one LV.

The same single-use initialization and readback continue into native
resource creation, minor creation, attach, peer creation, path creation
and their ordinary reverse operations. Protocol C and the existing
single-primary and quorum policy remain required. The left path runs
from 10.99.0.11 to 10.99.0.12 on TCP port 7788. The right reverses it.
No Connect request is issued. Each side can be checked alone with no
replication network. Any other state, ambiguous reply or changed identity
halts the trial. Leave the attempt spent and discard the isolated guest
after shutdown. Expect `PairPathDetached` only after complete teardown.
This exercises local configuration only. It establishes nothing about the
remote host, synchronization, quorum, fencing or recovery.

### Coordinated hold (no Connect)

Use two further fresh disposable guests prepared as for the pair path, with
the prefix `hold1 LEFT RIGHT NODE ` instead of `pair1`, and run
`guest_inventory init-pair-hold VG_UUID POOL_UUID HOST LEFT RIGHT` on
each. Never run it on an LV used by any other mode. `/root/lifecycle/pair-release`
must be absent before starting; the run refuses otherwise and checks it is
still absent before every forward request and before signalling.

Every native diskful trial (`init-attach`, `init-pair-path`, `init-pair-hold`
and `init-pair-connect`) ticks the outer poll if due and revalidates the same
held full pool reservation before every request, including the forward
steps before Ready. `init-pair-connect` also checks capacity after stages
1 through 4 and again at the Ready gate. A failed, stale or low sample stops before that request with
earlier effects and the spent intent retained and no cleanup. Tests use
simulated pressure. Real pressure during replication is unproven.

After the checked path creation each side verifies the exact state, the
attached holder and the held capacity, prints exactly one flushed line
`Ready LEFT RIGHT NODE` and then samples every 250 ms for at most 60 s.
Only the exclusive fixture harness may release, and only after it has read
Ready from both sides. On each guest it writes a fully written private
regular file (root, mode 0600, one link) containing `release-v1 ` followed
by that guest's complete `hold1` line including its final newline, syncs
it, installs it at `/root/lifecycle/pair-release` with one atomic
no-replace operation and syncs the directory. Do not edit it afterwards.
The release does not prove the identity of the peer.

A missing release means keep waiting. A different, malformed, linked,
symlinked or replaced release, any sample failure, changed state or holder,
low or stale capacity, clock regression or the deadline halts with a
nonzero exit and no further request. Do not retry. After two identical
complete good samples with the release present the normal reverse
operations run from path deletion, rechecking the release and capacity
before each. Expect `PairHoldReleased` only after complete teardown.
Leave the attempt spent and discard both guests after shutdown. This
grants no storage authority or recovery and does not cover Connect,
connected states, role changes or partitions.

### Coordinated connect (`init-pair-connect`)

On two fresh guests follow [paired creation and binding](#paired-creation-and-binding).
Use the plan prefix `connect1 LEFT RIGHT NODE ` and invoke
`guest_inventory init-pair-connect VG_UUID POOL_UUID HOST LEFT RIGHT`
on each guest once the harness is ready. Before initialization
`/root/lifecycle/pair-release`, `pair-arm`, `pair-disconnect` and
`pair-drain` must all be absent on each guest. Every approval is a private
regular file (root, mode 0600, one link) written and installed by the
exclusive harness exactly as for the hold release, containing the given
prefix followed by that guest's complete `connect1` line including its
final newline. The harness proceeds strictly in this order:

1. Each side prints `Ready LEFT RIGHT NODE`. Harness writes
   `connect-v1 ` to `pair-release` on both. Each sends one Connect and,
   after two exact joined samples, prints `Joined LEFT RIGHT NODE`.
2. After both Joined, harness writes `arm-v1 ` to `pair-arm` on the right
   only. The right requires two exact joined gates with the same marker
   and prints `Armed LEFT RIGHT NODE`. It sends nothing until step 4.
3. After Armed, harness writes `disconnect-v1 ` to `pair-disconnect` on
   the left. The left sends one ordinary Disconnect. Meanwhile the right
   accepts only joined, then a monotonic subset of TearDown, Unconnected,
   Connecting with the exact stage 6 profile, unknown peer role,
   replication Off and peer disk Inconsistent, and after two stable
   Connecting gates prints `Waiting LEFT RIGHT NODE`.
4. Only after the left printed `Disconnected LEFT RIGHT NODE` and the
   right printed Waiting, harness writes `disconnect-v1 ` on the right.
   The right requires the retained Connecting state through approval and
   preflight, sends one ordinary Disconnect and prints Disconnected.
5. After both Disconnected, harness writes `drain-v1 ` to `pair-drain` on
   both. Each runs the ordinary reverse stages from path deletion.

Real DRBD 9.3.4 keeps the peer disk Inconsistent after Established, so
stage 7 (with only its Disconnecting transient) and stage 8 require that
retained peer disk; this comparison is local to the connect mode and the
general decoding is unchanged. `pair-arm` must stay absent on the left
throughout. Every gate takes a full sample, the attached holder where
applicable, capacity, and checks every marker: accepted ones unchanged in
body and inode, the rest absent. One 60 s deadline runs from Ready through
the final `pair-drain` acceptance; the clock is checked after blocking
approval reads and before Connect and Disconnect. Reverse removal after
that approval uses fresh guards outside this deadline. An early, foreign or replaced marker, a
backwards or unknown transition, an unexpected peer disk, lost capacity,
an uncertain send, the deadline or a lost harness halts with a nonzero exit
and no further request. Do not retry or recover; leave the attempt spent
and discard both guests.

`init-pair-agree` (`agree1` plans, `-v2 NODE` approvals) inserts one step
between steps 1 and 2; `init-pair-connect` is unchanged and never reads
`/root/lifecycle/pair-initial`. In agreement mode `pair-initial` must be
absent before initialization and through Joined. The driver checks before
spending the attempt, immediately before running the metadata utility and
at the connect trial gates. After accepting the relay it pins the body and
inode through teardown.

- 1a. Only after seeing both exact `Joined` lines from the current,
  still-running processes, and validating that both run the common
  externally built `agree1` plan, the harness writes `initial-v1 PEER `
  followed by that guest's complete `agree1` line including its final
  newline (PEER is the opposite node, `1` on the left and `0` on the right;
  at most 512 bytes) to `pair-initial` on both. Each side accepts it with
  two exact joined gates under the same 60 s clock, then runs exactly one
  read-only DRBD 9.3.4 `events` multicast invalidation: it discards its
  baseline, waits once (a bounded quiet wait of up to 5 s inside the same
  clock, ticked immediately before and after), rechecks the family profile
  and takes all four fresh dumps even after silent loss or ENOBUFS. Only
  Event, Overflow, Timeout and AmbiguousAck wakes with the exact joined
  state are accepted; Recovery, any table drift, a lost group, a read
  failure (reported by error kind only), a changed marker or an elapsed or
  regressed clock stops spent with Connect as the last command and no
  Initial. A wake is never a command acknowledgement, and a timeout is not
  proof of quorum or of no change. The full joined gate (holder,
  exclusion, capacity), every marker and the clock are then rechecked. It
  then takes a fresh virgin-lineage sample and allocation within the held identity and the
  budget measured during the join, an exact joined gate and every marker,
  and prints `Initial LEFT RIGHT NODE`. After that flush it writes one
  bounded line `joined watch accepted reason=REASON` to stderr only, as
  guest evidence; stdout protocol lines are unchanged. Subscription
  interval (changed): agreement mode now begins this one watch after the
  stage-5 hold under the hold clock and before Ready (verified family and
  group, one subscription, a 1024-byte receive buffer on that socket only,
  a dropped complete baseline bracketed by profile checks), then repeats
  the hold gate, every marker, the side address check and the clock before
  Ready. Any begin error stops before Ready and Connect. After the Initial
  relay it consumes that same socket once; there is no later or fallback
  subscription, and a missing or duplicate watch stops spent. Every wake
  reason still requires four fresh dumps bracketed by the original group
  checks. Overflow is not promised. Only `reason=Overflow` after both
  Joined lines, with fresh independent matching dumps on both members,
  counts as guest evidence for lost-notification recovery; Timeout, Event
  and AmbiguousAck do not. Real guest evidence on both joined members is
  still needed. Only after both
  Initial lines may
  the harness write `arm-v2` on the right and continue with step 2 and
  the same ordinary disconnect path.
- Strict quiet window (agreement only, separate from the trial watch
  above). When the join first sees an exact joined candidate, before its
  first retained lineage sample, the member opens a fresh normal-buffer
  socket (not starved), pins the family and `events` group, subscribes
  once and drops a complete bracketed baseline, then reconfirms the joined
  state gate. The same window spans both lineage reads, both allocations,
  the Joined relay and the trial watch. It is checked before `WhileJoined`
  and before `Joined`, and consumed immediately before `Initial`, each
  bracketed by the hold clock. A check verifies the same group and does one
  nonblocking receive; only EAGAIN passes. Any datagram (event, ACK, empty
  or truncated), overflow, interruption, group drift, reuse or missing
  window stops the spent trial with no further send or line, even when
  every snapshot is identical. Failure latches; there is no filtering,
  wait, retry or resubscription. Ordinary starved-watch `Overflow` remains
  an accepted wake reason and is distinct from strict-window loss. The
  window is an invalidation veto only: it is not proof that nothing
  happened before subscription and authorizes nothing. Pre-join
  continuity, initial flags, fresh paired evidence and independent
  first-copy authorization remain outstanding.
- Virgin-lineage samples (both the check before Joined and the one before
  Initial) also refuse prior-role and pending I/O state. The two samples
  must keep identical device flags. In each sample the flags must be 0 or
  only `MDF_AL_CLEAN` (bit 7). Any other bit is refused, including primary,
  crashed primary, lost quorum, consistent, was up to date, AL disabled,
  have quorum and unknown bits. The device read and write sectors, upper
  and lower pending, and the peer received and sent sectors, pending and
  unacked counts must all be zero in both samples. A nonzero value in
  either sample stops the sequence without replay. The gate is never
  relaxed to accept counts seen on a real guest. AL and bitmap writes are
  excluded from these counters. Zero counters do not prove continuous
  inactivity, because a reconnect resets them, and a clean sample says
  nothing about history. Lost event coverage, prior-role history, exclusive
  ownership, open users and in-flight connection statistics still need
  separate proof.
- The same virgin-lineage samples also require the raw peer flags (u32)
  to be exactly `0x80000013` (`MDF_PEER_CONNECTED`, `MDF_PEER_OUTDATED`,
  which is also set for an Inconsistent peer, `MDF_PEER_DEVICE_SEEN` and
  `MDF_HAVE_BITMAP`) and the UUID flags (u64) to be exactly `0x24`
  (`UUID_FLAG_INCONSISTENT`, `UUID_FLAG_STABLE`) in both samples. These are
  separate from the device flags. Any missing or extra bit is refused with
  `InvalidData`, including discard, crashed primary, skip initial sync,
  reconnect, sync target, has-unalloc, node-exists, divergence,
  authoritative, UUID-flags bit 31 and any high UUID index. A word that
  changes between samples is refused earlier as a lineage change. The
  values come from LINBIT/drbd `e59b287b` (`update_peer_md_flags`,
  `allocate_bitmap_index`, `drbd_collect_local_uuid_flags`) and drbd-headers
  `778d527b` (`drbd.h:365`, `drbd_protocol.h:491`). They are a hypothesis
  derived from source, not a guest observation, and need an isolated paired
  run to confirm. Neither value is printed. A match authorizes nothing.

This is sequential evidence on an exclusive disposable fixture, not an
atomic or remote-liveness proof. It issues only additional reads,
authorizes nothing and cannot select a source, promote, clear or sync. The
harness must stop on peer exit or plan mismatch and never replay a relay.
The driver cannot distinguish a byte-identical replay at the expected
time. A missing, prematurely observed, foreign or replaced relay, lineage
or charge change, output failure or timeout stops the trial. Leave any
spent attempt in place without retries or blind cleanup. Do not log the
relay or plan records.

### Binding one paired trial to a run

For a fresh disposable pair, the external coordinator can generate one
nonzero 128-bit identifier before creation. Pass `--run RUN` immediately
after the mode and before the VG UUID on both guests, using the same
32 lowercase hexadecimal digits throughout. Supported modes are
`apply-create-pair`, `recover-binding-pair`, `monitor-next-pair`,
`monitor-pending-pair`, `init-pair-agree`, `audit-pair-agree` and
`diagnose-pair-agree`. The v4 intent begins with
`drbd-csi-intent v4 run=RUN left=LEFT right=RIGHT` and is included in
the create witness. Omitting the flag selects v3 and cannot recover v4.

Use `agree2 RUN` in place of `agree1` in the plan, every approval
including Initial, and the external audit argument. Keep the same ordered
tuples, geometry, marker rules and 512-byte limit. A mismatch stops the
trial. After either side spends its attempt, never replay it.

Each side verifies only its own tuple. Require independent coordinator
history and both live process identities before relaying approvals.
Restoring both guests and reusing a run could reproduce these markers.
This identifier alone cannot fence writers, prove first use, select a
source or authorize promotion.

### External Initial relay caller (`initial.py`)

[initial.py](initial.py) is the stdlib caller for step 1a of a run-bound
pair, for import by one trusted exclusive coordinator process. In an
existing private directory (owned, 0700) construct
`Trial(directory, (LEFT, RIGHT))` once **before** provisioning either guest.
It generates a nonzero random `trial.run`, exclusively creates
`run-RUN` (0600, `trial-v1 RUN LEFT RIGHT`), syncs file and directory and
pins directory, file and PID. Pass `--run RUN` to both guests.

Then call `trial.provision(i, inspect, create)` once for node 0, then once
for node 1, each before that guest reboots. `inspect(i)` must return the exact
`(vm_id, host, create_boot, vg, pool)` of the verified live, fresh,
exclusive pool-only guest; `vm_id` is a distinct opaque ASCII identity of
the VM process and its new data disk, pinned at launch and unchanged
through guest reboot. The trial validates it (host matches node `i`; VM,
boot and LVM identities distinct across both nodes), exclusively creates
`pre-RUN-i` (0600, `pre-v1 RUN i TUPLE`) and syncs it and the directory
before calling `create(i, run)` exactly once. `create` must return
`(vm_id, host, create_boot, vg, pool, lv)` only after a witnessed successful
guarded `apply-create-pair` with matching v4 output; it must equal the
inspected tuple plus a distinct `lv`. The result is persisted the same way
as `made-RUN-i`. The coordinator rechecks the records around provisioning
callbacks and before each relay delivery. `relay` refuses unless both creates are
witnessed.

After both guests have rebooted and verified their bindings, follow
[bound plan preparation](initial-binding.md). Call
`plan = trial.prepare(inspect_bound)` once. The coordinator witnesses the
live tuples, syncs `bound-RUN` and verifies both tuples again. Pass the
returned canonical `agree2 RUN` plan with its LF to both native trials.

After both `Joined` lines call `trial.relay(plan, identities, observe,
send)` exactly once. Pin two distinct ASCII process identities at launch.
Each `observe(i)` must return `(vm_id, process_identity, live_init_boot,
plan, joined_line)` from the still-running process or raise. Each live boot
must match the prepared node. Return `True` from `send(i, body)` only
after exclusive delivery to `pair-initial` on guest `i`.

The trial is spent in memory on entry, even on error. Both sides are
checked live before the spend, again before each send and after the last
delivery. The journal is checked before and between sends. Before any send
it exclusively creates `spent-RUN` (0600, run, identities and plan) and
syncs it and the directory. It then sends `initial-v1 1 PLAN` to node 0
and `initial-v1 0 PLAN` to node 1, each at most 512 bytes. Any failure,
including an uncertain or lost first acknowledgement, blocks further sends.
There is no retry, resume, replay or missing-state bootstrap. Only one
operation runs at a time. Concurrent callers are refused without cancelling
the active operation. Reentry on the same thread, an exception during the
operation, an uncertain result or a failed record check poisons the trial. Errors carry no values and the plan is never printed.

Limits: it does not launch processes, write guest files, use the network
or select a source. The caller is trusted for fresh exclusive disks, no
restore, writers or publications, liveness and truthful callbacks, so a
dishonest `inspect`, `create`, `observe` or `send` defeats the checks. Coordinator history outside the run
directory and exclusion against restore are still required. Unit tests
(`python3 -m unittest lab/qemu/test_initial.py`) use temporary directories
and fakes only.

### Read-only inspection after `init-pair-agree`

After a completed `init-pair-agree` run, a new process (for example after
a reboot) may run, on each guest independently,
`guest_inventory audit-pair-agree VG_UUID POOL_UUID HOST LEFT RIGHT LV_UUID INIT_BOOT EXPECTED_PLAN`
or `diagnose-pair-agree` with the same arguments. These modes never
accept, and `audit-pair`/`diagnose-pair` never accept, the other format.

- `INIT_BOOT` is the boot of the `init-pair-agree` run (distinct from the
  create boot; the current boot may differ).
- `EXPECTED_PLAN` is the complete canonical two-sided `agree1` line as one
  argument, without its trailing newline. The caller must regenerate it
  from both guests' recorded identities, never from the saved PLAN or
  ATTEMPT. The tool appends exactly one LF, validates it strictly against
  the local create proof (witness required, original create boot, supplied
  init boot, local node index, UUIDs, fixed key and geometry), then
  requires the private PLAN and spent ATTEMPT to equal it byte for byte
  before any live auditing.
- The peer tuple is the caller's assertion only: this guest cannot observe
  its peer, so the caller is trusted to have built it independently.
  Agreement of the saved markers with each other is not evidence.
- Reboot gap: nothing proves the LV and markers were untouched while the
  guest was down beyond the pinned proof, binding and marker checks; a
  pass establishes no anti-restore authority, prior success, bitmap,
  resync or reattach safety.

Output is only `AfterDetach` (audit) or the initialized-log line
(diagnose). Nothing is written, dispatched, retried or recovered.
