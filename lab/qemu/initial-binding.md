# Bound agree2 preparation (`lab/qemu/initial.py`)

Lab use only. The external coordinator witnesses both rebooted bindings and builds the only agree2 plan the trial will relay.

## Caller ordering

1. `trial = Trial(directory, (LEFT, RIGHT))` in one trusted exclusive
   coordinator process.
2. `trial.provision(0, inspect, create)`, then `trial.provision(1, inspect, create)`.
3. Reboot both guests and wait until each has verified its binding.
4. `plan = trial.prepare(inspect_bound)` exactly once.
5. Start both `init-pair-agree` callers with `--run trial.run` and exactly
   `plan`. Never build or edit a plan elsewhere.
6. After both `Joined` lines, `trial.relay(plan, identities, observe, send)`
   exactly once.

Failure within an operation, repeated preparation, an out-of-order call or same-thread reentry poisons the trial. A concurrent caller is refused while the active operation continues. There is no resume, retry or replay. Discard both guests.

## Callback contract

`inspect_bound(i)` returns exactly the tuple of str
`(vm_id, host, create_boot, vg, pool, lv, init_boot)` read from the same
still-running VM for node `i` after that guest verified its binding. The
first six fields must equal the witnessed create for node `i`. `init_boot` is
a lowercase, non-nil boot UUID. All four boots (two create, two init) must
be distinct. `prepare` calls it for node 0 then node 1, syncs the exclusive
`bound-RUN` record (`bound-v1 PLAN`, PLAN including its trailing LF), then
calls it again for both nodes and requires identical tuples.

The plan has fixed geometry `1 42 1 134217728 2 262056`, node order 0 then 1,
and per node `NODE HOST CREATE_BOOT INIT_BOOT VG POOL LV`, ending in one LF.

`observe(i)` during relay returns exactly
`(vm_id, process_identity, live_init_boot, plan, joined_line)`, where
`live_init_boot` must equal the prepared init boot for node `i` at every
check. The previous four-field tuple is refused. `relay` accepts only the
exact prepared plan value; a plan carries no trusted data on its own.

## Limits

- The journal (`run-`, four provisioning records, `bound-`, `spent-`) is
  pinned by inode, ctime, mode, link count, owner and content and rechecked
  around binding inspection and before and between sends. Restoring journal files cannot clear a poisoned process. Restoring the coordinator together with both guests could replay consistent earlier history. Excluding that requires an external fence.
- Use fixed errors without run, plan, identity or boot values in all callbacks. The trial propagates RelayError unchanged.
- No I/O beyond the journal and callbacks. No source authorization, retries
  or guest commands are performed here; callbacks own guest access.
- Tamper detection is best effort against a same-user actor; the coordinator
  directory must be private (0700) and owned by the coordinator.

## Blank-disk preparation (`BlankTrial`, #12, preparation only)

Opt-in subclass; ordinary `Trial` is unchanged and gains nothing. The
constructor exclusively writes and pins `source-RUN` containing
`source-v1 RUN 0 LEFT RIGHT\n` (node 0 is the predesignated source) and every
check verifies it. Call `provision_blank(inspect_disk, scan, setup, inspect,
create)` exactly once, from the original process, holding the trial
exclusively across both nodes. Callback order:

1. `inspect_disk(0)`, `inspect_disk(1)` each return `(vm_id, host, boot)`,
   validated like `Trial` tuples without VG/pool; both vm_ids and boots must
   be distinct.
2. For node 0 then node 1: both identities rechecked, `scan(i)` must return
   exactly `"blank-v1 HOST 2147483648\n"` (output of `guest_inventory
   check-blank HOST`, #10); a nonzero disk must raise. Both identities are
   rechecked, then `disk-RUN-i` (`disk-v1 RUN i VM HOST BOOT 2147483648\n`)
   is written exclusively and pinned.
3. Only after both witnesses: for node 0 then node 1, `setup(i)` (trusted,
   gated VG/pool setup; must return `None`), then the normal `_provision`
   with `inspect`/`create` wrapped so each result's first three fields must
   equal the disk witness. Both identities and all pins are rechecked around
   every callback.

After both guests reboot and bind, `prepare(inspect_bound)` runs the normal
preparation and additionally requires both witnesses and that each binding
matches its disk witness. `provision` and `relay` always refuse and poison;
there is no path from this class to `send`. Any failure, malformed result,
reentry or journal change poisons permanently with a fixed message.

Missing proof (supplied by the trusted coordinator, not inferred here): that
`inspect_disk` reports fresh guest state, that `scan` read the same disk that
`setup` uses, that no write occurred between scan and setup, and any authority
for initial sync, role or access. The source record grants none of these.

## Boot-readiness port (`Plan.ready_port`, #12, host side only)

Opt-in, default `False` (argv unchanged). `True` appends, after the NIC, a
null-chardev virtio-serial port `bootready` (`org.chubo.bootready`); valid
only with the identity-only `reset_pair=True` reboot profile, otherwise
refused before SSH. Within the original PREBOOT window (never extended) the
host requires at most one isolated NIC event before, then exactly one strict
`VSERPORT_CHANGE` open followed by close, then arms immediately. Any other
frame, tail, duplicate or lateness refuses before SSH, with no fallback.
Readiness is scheduling only: never identity, boot count or proof. The guest
side (port pinning, sshd ownership, one-shot signal) is not implemented and
needs separate review before any live run.

## Read-only paired LV preflight (#12)

After `BlankTrial.prepare`, install the exact returned plan in both fresh
disposable guests using the private plan procedure. Neither guest may have
an attempt or pair marker. Keep both guests under the original controller's
exclusive control throughout.

Call `trial.preflight_lvs(plan, inspect_bound, probe)` once. It checks the
prepared plan and pinned journal, then checks both bound tuples including
init boots before, between and after the probes. Node 0 goes first.
Each `probe(i, env)` receives a fresh dictionary with exactly nine entries.

- `DRBD_CSI_BLANK_PAIR=YES` opts into this ignored Linux test.
- `DRBD_CSI_HOSTNAME`, `DRBD_CSI_VG_UUID`, `DRBD_CSI_POOL_UUID` and
  `DRBD_CSI_LV_UUID` identify the local witnessed binding.
- `DRBD_CSI_LEFT`, `DRBD_CSI_RIGHT` and `DRBD_CSI_RUN` bind the ordered pair.
- `DRBD_CSI_PLAN` holds the entire ASCII agree2 plan with its single final LF.
  Preserve the LF when passing the environment. The line must fit
  `agreement::LINE_MAX`.

The trusted probe must run only the ignored test
`initialize::blank::blank_pair_preflight` from the guest_inventory test
executable as root inside the corresponding guest. Require that exactly this
one test ran and passed. A successful process exit with zero tests is a
failure. Return literal `True` only after verifying that result. The
coordinator cannot establish these facts itself.

The guest installs the run-bound placement once. It verifies the local
create witness, both identities in the ordered plan, the geometry and an
exact match to the controller's plan. Only the local tuple is compared to
local evidence. The caller holds the outer reservation and scans the full
128 MiB LV for zeros. It checks users and mapping on either side of the
scan and the opened block device number before and after the read.
The pure metadata decision must propose the same planned binding and
`preflight::check` must accept evidence for the original request and size.
The final checks cover the fixture, proof, plan, boot, absence of the attempt
and all five pair markers, kernel charge and admission age.

Success returns `None` with the journal unchanged. A lost or invalid reply,
drift, same-thread reentry or repeated call poisons the trial. A concurrent
caller is refused while the owner continues. Do not retry. The guest test
stops before the attempt and never calls the metadata tool. Device identity
checks cannot exclude transient swaps. These observations grant no later
authority to initialize, synchronize, change roles or clear bitmaps.

## Starting both callers to Ready (#12, lab preparation only)

Opt-in `BlankTrial.start_ready(plan, inspect_bound, launch, observe)`.
Call it once, from the original process and journal, only after
`preflight_lvs` succeeded. It holds the trial exclusively and any failure
poisons permanently with a fixed message. There is no retry, resume or replay.
It stops at Ready. It never releases, connects, relays or syncs, and it adds
no power to `relay` or diagnostics. `relay` still refuses and poisons.

Order:

1. Check the prepared plan, source, disk, create and bound pins, then
   re-inspect both exact bound tuples.
2. Exclusively write, fsync and pin `starting-RUN` (`starting-v1 RUN PLAN`).
   Every later check verifies it with all other pins.
3. For node 0 then node 1: re-inspect both bindings and observe every
   already-started caller (node 0 is rechecked before the peer launch).
   Then call `launch(i, argv)` once with exactly
   `("guest_inventory", "init-pair-agree", "--run", RUN, VG, POOL, HOST,
   LEFT, RIGHT)`, built only from witnessed values for node `i`. Pins are
   checked immediately after, so a swallowed reentry is caught. Both bindings
   are re-inspected and every started caller is observed again.
4. Finally, re-inspect both bindings and observe both callers.

`launch` must return a plain `str` matching `[\x21-\x7e]{1,256}` that
identifies the original live process and is distinct from the other node.
`observe(i)` must return a plain tuple of exactly five plain `str`:
`(vm_id, process_identity, live_init_boot, plan, "Ready LEFT RIGHT NODE\n")`.
Subclasses are refused before comparison, so no foreign `__eq__` is used.
The validated identities are kept in memory only, for a future guarded
continuation. Nothing on disk or in the return value grants authority.

The trusted `launch` and `observe` callbacks must prove the following. The
coordinator cannot establish these facts itself:

- Both VMs and both disks are the pinned ones. There has been no writer, remap
  or other attach since provisioning.
- The exclusive control channels have no in-flight commands.
- The exact guest command was started under continuous exclusion with normal
  guest gates. `launch` returns only after that process printed its Ready line.
- Every wait has a bounded deadline. On a timeout, lost reply, ambiguous start
  or any other uncertainty, raise. The coordinator then halts and both guests
  are discarded.

Missing live evidence: this module has no executable guest transport. Deadline
values, the process-identity format and proof that Ready came from the
launched process all belong to the callback. Ready shows only that each
caller reached its pre-release state at the time of observation. It does not
prove that any future guard will still hold.

### Phase-specific backing exclusion (#12)

Detached phases (before attach) use `users::collect`: no sysfs holders, no
mount and the device-mapper open count fed to `lv::decide`.

Attached phases, at Ready and through every attached gate, are checked by
the real native agreement caller through `attach::Live::attached`, which
calls `users::attached(rdev, dm_uuid, size)` with the held tuple and keeps
its existing negative cross-checks. An empty tuple field or zero rdev is
refused before any I/O. The full read-only gate then runs before and after
exactly one bounded `dmsetup info` open count selected only by the held
rdev. The gate checks both aliases, the sysfs `dev`, `dm/uuid` and `size`,
that `drbd100` is the sole holder and its sole slave is the LV, that
`/sys/block/drbd100/holders` is empty (read errors refuse), that
`/sys/block/drbd100/dev` is exactly `147:100` LF and that the bounded
mountinfo names neither the LV nor the DRBD device. The count must be
exactly 2. Any error, drift or other count refuses with no later
observation, retry, device open or write.

The pinned [DRBD 9.3.4 attach path](https://github.com/LINBIT/drbd/blob/e59b287b199f7224468af85b68a10e83c68213f5/drbd/drbd_nl.c#L3122-L3173)
opens the data and metadata files separately. With flexible internal
metadata both files refer to the same LV. DRBD links the holder once.
A fresh single-guest trial showed two opens with only that holder and
no userspace device descriptors. A count of one is incomplete evidence,
and three could indicate a direct opener alongside DRBD. Reject both.
There is no learning or fallback. These are point-in-time reads. They
reject an extra opener present at the count read but do not detect
openers that race the reads, and they are not continuous exclusion.
Existing time and capacity gates still apply. A phase-aware live
controller and timing proof are still missing, and the blank-pair sync
trial stays disabled.

### Observed caller identity (`start_observed`, #12, preparation only)

`BlankTrial.start_observed(plan, inspect_bound, launch, observe)` is opt-in
and delegates exclusively to `start_ready` through wrapped callbacks;
`start_ready` keeps all poisoning, ordering, pins and tuple validation. It
has no extra launcher, retry or fallback and authorizes no sync.

- `inspect_bound(i, phase)` receives literal `'detached'` until node i
  launched successfully, then `'ready'`, and returns the same bound tuple.
- `launch(i, argv)` comes from the exclusive supervisor of that actual guest
  child, after its Ready, and returns `(pid, start_ticks)`: exact plain ints,
  `1 <= pid <= 4194304`, nonzero u64 ticks. The identity passed to
  `start_ready` is `proc-v1:HOST:INIT_BOOT:PID:TICKS`.
- `observe(i)` returns `(vm_id, init_boot, plan, ready_line, probe_result)`;
  Ready comes from that original child's own stdout and `probe_result` is
  `probe_caller(pid)` run inside guest i: exact `(pid, start_ticks,
  argv_tuple)`. Shapes and values are compared, exact types first, against
  the original launch and the exact requested argv on every observation:
  before the peer launch and at each later Ready inspection. The first
  mismatch poisons and no peer starts.

`probe_caller(pid)` runs only inside a disposable Linux guest. It reads the
fixed `/proc/PID/stat` before and after (bounded, binary, exactly 52 fields
with one terminal LF on this guest), requires comm
`guest_inventory`, state `R` or `S`, canonical field 22 start ticks that do
not change, `/proc/PID/exe` exactly `/root/guest_inventory` (a deleted
binary fails) and a NUL-terminated ASCII cmdline of nonempty fields up to
4096 bytes. Errors are fixed and redacted. It has no configurable root,
shell, subprocess or writes.

Trusted boundary: the controller transport that runs the probe, executable
digest and VM custody stay with the caller. Process identity alone cannot
prove continuous exclusion or disk state. Readiness deadlines and a real
transport are still required.

### Blank pair binding (`start_checked`, #12, preparation only)

`BlankTrial.start_checked(plan, rdevs, inspect_bound, probe, launch,
observe)` is opt-in and delegates exclusively to `start_observed`. It adds a
live guest check of the detached versus Ready backing at every bound
inspection, including the detached check of node 1 immediately before its
launch. It does no validation outside the delegate's poisoning flow, so any
invalid input poisons the trial. It has no retry or fallback. It
authorizes no release, connect or sync.

- `rdevs` is the exact plain tuple of two plain ints `1 <= r < 2**64`. Each
  is the raw `st_rdev` of `/dev/csilab/trial` that the trusted controller
  recorded in guest i at the detached preflight. The two values may be equal
  because they come from different VMs.
- Wrapped `inspect_bound(i, phase)`: `phase` must be literal `detached` or
  `ready`. The trusted callback first does its own VM, PV, inventory,
  reservation, executable, user and deadline checks, then returns a fresh
  original tuple. That tuple must be an exact plain tuple of seven plain
  strings equal to the prepared binding. `self._check()` runs before and
  after every callback, so a swallowed reentry poisons the trial.
- `probe(i, env)` must return literal `True`. `env` is the preflight
  environment plus `DRBD_CSI_PHASE` (`detached` or `ready`) and
  `DRBD_CSI_RDEV` (the canonical decimal of `rdevs[i]`). The trusted
  transport must run ONLY `initialize::blank::blank_pair_binding` (ignored
  test) in guest i, with exactly `env` and a bounded deadline. It must
  confirm that exactly one test ran and passed; zero tests is a failure.

The Rust test only reads. It never writes and never calls `init*`. It runs
these checks:

- It validates the inputs, the exact plain phase and the canonical rdev.
- It checks `install_run`, `Pair::new_agree`, `check_guest`,
  `CreateProof::pin` (witnessed, same binding) and `check_init_boot`.
- It validates the plan with `agreement::validate` against the local tuple,
  the geometry and the current boot.
- A bracket runs before and after the user check. It requires the exact
  private saved `PLAN`, no `DELETE_ATTEMPT` and no `PAIR_MARKERS`. It also
  requires an unchanged `check_guest` boot and `proof.check`. The plan and
  any required attempt keep the same inode, metadata and contents across
  both checks within one probe. The next probe establishes fresh pins.
- In the detached phase, `ATTEMPT` must be absent and `check_drbd_idle` must
  pass before and after. `users::collect` must report the LV unmounted, with
  zero opens, the exact rdev, DM UUID `LVM-` + dashless VG UUID + dashless
  LV UUID + LF, and size `262144\n`.
- In the Ready phase, `ATTEMPT` must exist and equal the plan exactly
  (spent). `users::attached` must pass with the same rdev, UUID and size
  (exactly two opens by DRBD).

Errors are fixed and redacted.

#### Guest probe adapter (`initial_probe.py`)

`initial_probe.Probe` is the one `probe(i, env)` shared by `preflight_lvs`
and `start_checked`. Its schedule is fixed: preflight 0 then 1, then six
binding rounds (`detached`/`detached` twice, `ready`/`detached` twice,
`ready`/`ready` twice). Before sending, each call is checked against a tuple
pinned from trusted records: node, host, run, boot (`bound[i][6]`), plan,
executable SHA-256, phase and raw rdev. A drifted node or env is refused
before anything is sent. In socket mode each call opens a fresh socket from the injected
exclusive opener and sends one canonical ASCII JSON frame plus LF (at most
8192 bytes) with a fresh 32-byte challenge, then half-closes. It reads one
reply to EOF and checks that reply against the challenge, sequence, node,
run and phase. All of this runs under one absolute monotonic deadline. Any
refusal, reentry, late reply or exhausted schedule poisons the probe. It
never retries.

On the guest, `serve_once` uses its own trusted expected request and a
guest-local set of spent challenges and schedule steps. The guest supervisor
retains this set across calls and disposes of the trial on any failure.
It checks boot ID and hostname. It opens `/root/guest-tests` with no symlinks and nonblocking, checks that the
file is regular, root-owned and private, and hashes it through the same
descriptor. It then spawns that file through `/proc/self/fd/N` with fixed
argv `TEST --ignored --exact --test-threads=1 --color never`, the exact env,
stdin set to DEVNULL and no shell. Stdout is capped at 64 KiB and stderr at
4 KiB. The call requires exit 0, empty stderr and exactly one `... ok` line
for the named test, with a summary of 1 passed, 0 failed and 0 ignored. Raw
child output is never sent back. On failure the guest kills only its own
test child. There is no endpoint for init, launch, release or general
commands.

This is still missing (external custody):

- The authenticated per-VM channel and its exclusive, non-retrying opener.
- The watchdog that stops the trial and disposes of guests when the channel
  is lost or a deadline passes. A native child that is still running stays
  quarantined.
- Continuous invalidation between probes.
- Evidence from a real Linux guest. Only local socket pairs and fake children
  are tested.

The same probe supplies `check_window()` to `start_checked`. After each
journal check in the launch sequence, including immediately before each
launch and before accepting Ready, it requires a live idle probe and less
than 60 seconds remaining. A late process observation cannot trigger
the peer launch or complete the pair. Failure poisons the trial. A wrapper
around the probe must forward this method to the same instance.

The controller must set its deadline to expire before the end of the
native shared 60-second Ready hold. Budget from before the first launch,
since the native timer starts before Ready is printed. A probe pass authorizes no marker,
release or copy.

Additional trusted assumptions:

- The transport runs this one test with a deadline. The controller's rdev
  record is correct.
- The independent PV, reservation, process and VM checks are done by
  `inspect_bound`.
- "Zero opens" in the detached phase counts only device-mapper opens at the
  read. It does not count client opens that race the read.
- Every observation holds only at the moment it is read. These checks do
  not claim continuous exclusion, a copy, or anything about sync.

The guest channel still requires external authentication and supervision.

#### Framed stream transport (`initial_stream.py`, observation only)

`Probe(..., opener=None, deadline=end, stream=StreamPair(...))` uses
one stdin/stdout pipe pair per guest for the entire schedule. The lab
controller starts and owns each original guest supervisor process and its
authenticated transport. It transfers four distinct, unbuffered descriptors
to the pair, with each tuple ordered as (write to guest, read from guest).
Each guest gets its pins independently at construction. The protocol has no
setup request.

Each frame has a four-byte big-endian length in 1..8192 followed by that
many bytes. Nonblocking reads and writes use selectors and stop exactly
at the frame boundary. Supply the same absolute monotonic deadline to the
controller probe and its stream pair. Both socket and stream probes now
require positive time remaining below 60 seconds before preflight I/O.
Each guest enforces its own local monotonic deadline.

Before and after every exchange and on every check, `custody()` must
return literal True after confirming both original processes and exclusive
controller ownership. Each check requires that neither stream has pending
data or EOF. Future bytes can only be detected at a later check.
Recheck the probe after custody and before sending. A swallowed reentry,
lost custody, late or malformed reply, wrong challenge or unexpected EOF
poisons both sessions. An in-flight check finishes unwinding before the
descriptors close to prevent reuse. There is no reconnect or retry.

The guest `serve_stream` runs its seven scheduled steps through
`handle_request`, the same validator and test runner as `serve_once`.
It retains its history and waits for EOF after the last reply.
`Probe.check_window()` checks both streams before peer launch and Ready.
Keep the final streams alive until explicit closure by the controller.

Binding rules. `StreamPair` takes four distinct plain nonnegative integer
descriptors; each must be a FIFO (`fstat`) with the matching access mode
(`F_GETFL & O_ACCMODE`: write end `O_WRONLY`, read end `O_RDONLY`), checked
before any nonblocking setup. Stream-mode `Probe` accepts only an actual
`StreamPair`, with the identical clock callable and the equal finite
absolute deadline, and takes the pair's one-use, lock-protected claim. Any
constructor refusal (bad pins, mixed opener, mismatched clock or deadline,
repeat binding) aborts and closes a real pair. `serve_stream` takes its own
guest-local finite deadline with under 60 seconds remaining (never a bool).
It borrows its descriptors and never closes them: the caller closes them,
and the guest process exits immediately on any return or error.

`initial_stream.observe_pair(trial, plan, rdevs, digest, pipes, custody,
inspect_bound, launch, observe, deadline, clock)` is the single controller
path. It builds one `StreamPair` and one `Probe` under one clock and one
deadline. Pins come from the prepared trial plus the explicit independent
`rdevs` and `digest`, never from a second plan. It then runs
`trial.preflight_lvs` and `start_checked` with that same probe, and requires
`done`, fourteen exchanges, a `check_window()`, the trial journal and custody
check, then one more `check_window()` and an unpoisoned trial (read under
the trial lock, never held over callbacks): the last journal read may block
past the deadline and a custody callback may swallow a reentrant failure.
Nothing but closure follows. This is observation only; it adds no dispatch
authority and claims no atomicity between observations. Both channels are
closed whether it succeeds or fails. `inspect_bound(i, phase)` sees phase
`None` during preflight. Custody must hold before the first inspection. Any failure poisons the
trial and the channel pair. The only
error is `ProbeError("observation refused")`; there is no retry. It starts
no process, adds no authority and authorizes no sync. Authentication,
custody, the watchdog and quarantine remain caller prerequisites.

#### Supervised loopback SSH children (`initial_ssh.py`, observation only)

`initial_ssh.observe_ssh(trial, plan, rdevs, digest, endpoints, custody,
inspect_bound, launch, observe, deadline, clock=time.monotonic)` ties one
`observe_pair` call to two specific supervised local `ssh` children and the
original controller process. `endpoints` is an exact tuple of two
`(port, identity, known_hosts)` tuples: plain int unprivileged ports
(1024..65535), distinct, and four distinct absolute normalized ASCII paths
of `[A-Za-z0-9._/-]` with no empty, `.` or `..` segment. Bad endpoints are
refused before any spawn.

Each child runs fixed argv `/usr/bin/ssh -F /dev/null -T` with `BatchMode`,
`IdentitiesOnly`, `IdentityAgent=none`, `ClearAllForwardings`,
`ForwardAgent=no`, `StrictHostKeyChecking=yes`, `UpdateHostKeys=no`,
`GlobalKnownHostsFile=/dev/null`, the given `UserKnownHostsFile`,
`ControlMaster=no`, `ControlPath=none`, `ConnectionAttempts=1`,
`ConnectTimeout=3`, `-i identity -p port root@127.0.0.1` and only the remote
command `exec /root/initial-observer`. No shell, unbuffered binary pipes,
stderr to DEVNULL, `close_fds`, no logging. Pins are never sent on the stream.

The controller pid is pinned at entry. Before each spawn and as the custody
callback throughout `observe_pair`, it requires the original pid, literal
True from the external `custody()`, both original Popen handles live and the
same under-60-second absolute window. Dup'd pipe ends are transferred once;
the original stdout readers are kept. After closure both children must exit
0 under the same deadline and each stdout must reach EOF with no trailing
byte; then custody, pid, trial health and the window are rechecked. Before
any spawn the trial's own pid must equal the pinned pid and `trial._check()`
must pass. Because custody can be lost during the final journal check (seen
after both children exited 0), after the last `trial._check()` the original
pid, literal True custody, the pid again and the window are rechecked
outside the lock, and only then `_poisoned` is read under the trial lock (no
callbacks under the lock). Any
failure closes owned fds, kills and reaps only owned local ssh children
(bounded), poisons the trial and raises `ProbeError("ssh observation
refused")`. No retry. Tests patch Popen to a local child; no network.

#### Guest observer (`initial_observer.py`)

Installed privately as `/root/initial-observer` (root-owned, not writable by
others), with its trusted modules `initial.py`, `initial_probe.py` and
`initial_stream.py` in `/root`, run by an isolated interpreter
(`#!/usr/bin/python3 -I`; `/root` is added to the path only by the entry
point). It takes no arguments; any argument refuses. A single local deadline
of `time.monotonic() + 50` starts before setup. It reads its own independent
pins once from `/root/initial-pins`, which the controller provisions before
connect and holds immutable under exclusive control: opened with
`O_NOFOLLOW|O_NONBLOCK`, regular, one link, mode 0600, owned by the current
euid, at most 8192 bytes, `fstat` unchanged before and after the read and the
same path identity by `lstat`. The body must be exactly
`ip.canonical([node, run, hosts, plan, bound, rdevs, digest])`; tuples are
reconstructed and checked with `ip._check_trusted`, `initial._RUN` (nonzero),
distinct `initial._HOST` names, distinct VM ids, `initial._tuple_ok` on each
`b[:6]`, `initial._plan_ok` against both `b[:6]`, and the plan's bound boot
tokens 11 and 18 equal to `b[6]`. `ip._hostname()` and `ip._boot_id()` must
match node's pins. Then it calls `initial_stream.serve_stream(0, 1, node,
pins, deadline)` with real handler defaults on fd 0 (FIFO, read only) and
fd 1 (FIFO, write only), as observed on a real disposable Alpine sshd, and
exits 0 only for literal True; every other outcome exits with a fixed
nonzero status and no output. Pins never come from the stream; no
provisioning, retry, mutation or authority. Tests use trusted fixtures and
mock `serve_stream`.

Remaining prerequisites: real guest endpoints and loopback forwarding,
authentication and host key provisioning (verified independently and
immutable), the controller-side private installation of the observer,
modules and pins (and trust in that controller), no reconnect on any
failure, the external watchdog for hung calls and remote descendants,
uninterrupted VM exclusion between checks, and actual paired end-to-end
evidence over two guests, which is still missing. Nothing here grants,
touches storage, promotes or syncs.

The lab controller and watchdog still own VM creation, provisioning records,
management authentication, killing and reaping descendants, bounding blocking
calls, keeping the executable immutable and quarantining guests after any
refusal. The stream tests use separate local processes with simulated
observations. They grant no storage authority.

### Terminal detached SSH observation

Use a fresh BlankTrial prepared as above. Independently install both
private pin files and the same trusted modules, including
`initial_observer.py`. Install `initial_detached.py` as the root-only
executable `/root/initial-detached`. It accepts no arguments. The fixed
local entry point selects two requests per guest and waits for EOF.
There is no mode switch on the wire.

Call `initial_ssh.observe_detached_ssh(trial, plan, rdevs, digest, endpoints,
custody, inspect_bound, deadline)` once. It uses the same SSH supervision
and deadline, with the fixed remote command `exec /root/initial-detached`.
Before the preflight the stream controller consumes the start opportunity
in memory. Otherwise a callback could start a caller after preflight and
before the last binding check. The four requests are the two whole LV
preflights and one detached binding check per guest. Reinspect that
guest's binding before and after each binding probe. As in the full
trial, require exclusive control from before provisioning, original
boot and process identities, and an external watchdog throughout.

Even success poisons the trial after the final checks. A short exchange,
extra byte, changed binding, lost custody or attempted start stops the
trial. Check for no starting record, metadata attempt, users or kernel
resources, deactivate the mappings and discard both fixtures. This
trial never reaches Ready or establishes synchronization authority.

### Terminal Ready caller (native half only)

The separate `init-pair-stop` lab mode requires an explicit `--run`
and a private stdin pipe. It spends the normal metadata attempt and uses
the same witnessed agree2 plan, guarded attach and Ready prefix as the
agreement caller. It also begins a strict quiet window before Ready.
The ordinary agreement caller and the existing observation and relay
protocols cannot select this continuation.

A future exclusive supervisor must choose this mode before provisioning,
authenticate both guests and retain both original children and pipes.
It must verify the two whole-LV preflights, the full binding schedule,
both live Ready identities and uninterrupted custody under one deadline
before sending anything. Only that supervisor may write one ASCII
`Stop-v1 NODE PLAN` to each original pipe and close the writer. NODE is
the local decimal index and PLAN includes its single final LF. Bytes
alone cannot prove when they were written or authenticate the sender.

After the exact line and EOF, two complete Ready gates and a final quiet
check precede the standalone reverse steps. The same 60-second hold
bounds the wait and each reverse dispatch. No Connect, Disconnect,
approval, resume or sync is available here. Success requires normal
postchecks, the final allocation measurement, PairStopped and clean exit.
Any lost channel, stale identity, uncertain result or refusal leaves the
attempt spent. Quarantine both guests without further storage commands.

### First-use replication policy evidence (#12, observation only)

`Live::joined_initial` -> `check_drbd_934_initial` takes two complete
samples of the same four strict dumps (no extra requests). Besides the
existing protocol C, two-primaries-off, endpoint, binding, quorum, flag,
pin and activity checks, both samples must show, explicitly and in their
native ABI widths, the fixed 9.3.4 profile: DISK_CONF 25
`rs_discard_granularity` u32 0; NET_CONF 5 `csums_alg` exactly one NUL
byte; 17/18/19 `after_sb_0p/1p/2p` and 20 `rr_conflict` u32 0
(ASB_DISCONNECT); 30 `fencing_policy` u32 0 for the helper-disabled lab.
Missing fields, flagged aliases and differing values refuse even when
both samples agree; duplicates, wrong widths and malformed framing are
decode errors. Only redacted booleans are kept and no value is reported.
Ordinary transfer and lineage dumps stay measurements and ignore these
fields. The gate authorizes nothing: a future copy authorization must
re-check these settings before Connect and at the final effect
boundary, after confirming the guest ABI, and stop on incompatibility.
The values are source-derived for 9.3.4 and not yet confirmed by a live
guest observation.

### Terminal controller orchestration (test doubles only)

`BlankTrial(directory, hosts, terminal=True)` (strict bool, default
False) pins `source-stop-v1` instead of `source-v1` before provisioning;
every journal check compares it, so a changed mode stops the trial. The
mode never comes from the wire. Only `initial_ssh.observe_terminal_ssh`
threads a private sentinel through the stream controller into
`start_checked`, `start_observed` and `start_ready`, which then launch
`guest_inventory init-pair-stop --run RUN VG POOL HOST LEFT RIGHT`. A
terminal trial refuses `observe_ssh`, `observe_detached_ssh`, the pair
controllers and every direct start; an ordinary trial refuses the
sentinel and keeps its exact `init-pair-agree` argv. The SSH observer
command and argv are unchanged, and observers never launch.

The whole sequence shares one absolute deadline with at most 55 seconds
left before the first SSH spawn. After the 14 exchanges, both observer
exits, EOFs and the final pid, custody and journal checks,
`trial.stop_terminal` runs node 0 then node 1. Before each stop, every
still-ready caller is revalidated with a fresh `inspect_bound(i, "ready")`,
`observe(i)` against the stored VM, pid, ticks, argv, boot, plan and Ready
line, the journal, custody, deadline and reentry poison. Trusted
`stop(i, line)` gets the exact ASCII bytes `Stop-v1 NODE PLAN` (PLAN
ending in LF), writes them and EOF once on the original child pipe, and
returns `(0, b"AfterDetach mapped_bytes=N budget_bytes=134217728\nPairStopped\n")`.
N is canonical decimal, positive after metadata initialization, a multiple
of the fixed 64 KiB thin chunk and at most the budget. Then
`inspect_bound(i, "stopped")` must return the original binding and the same
mapped byte count from a separate closed-device check. Any doubt stops before the next
dispatch. The trial is always poisoned afterwards, even on success.

#### Fixed-purpose terminal channel (`initial_terminal.py`, disabled)

`observe_terminal_channels` passes its own `Channels.launch`, `observe` and
`stop` into `observe_terminal_ssh`. Each node gets one dedicated child,
opened on demand on the first launch through the same pinned endpoint with
`initial_ssh.terminal_argv` (fixed remote `exec /root/initial-terminal`).
That channel is separate from the observer, and `initial_ssh.argv` still
refuses it. The deadline must be strictly below 55 seconds before either
observer starts. Before every spawn and every call, `watchdog()` and
`custody()` must each return literal True. Frames are
`initial_stream` length-prefixed canonical `initial_probe` JSON. Each frame
carries the trial run, plan, boot, node, endpoint port, a per-channel token,
a monotone per-node index and a fresh `secrets.token_hex(16)` challenge. The
controller accepts a single matching reply. Surplus bytes stop the trial. The only wire argument is the exact Stop-v1 line, which both
sides derive independently. Requests cannot supply argv, paths, modes or environment. The guest
reports its observed argv for comparison. Each guest requires launch, then
exactly five observations on node zero or four on node one, then stop.
The observation count follows the controller schedule. Only the trusted
controller knows whether independent observations succeeded. Launch is one-shot and stop is one-shot per node. There is no
retry. Any exception, reentry or custody doubt poisons the channels and the
trial, closes owned fds and reaps only owned children.

Guest `serve_terminal(rfd, wfd, node, pins, ...)` checks the supplied pins against the plan,
using pins separate from the observer pins. They include the
`/root/guest_inventory` SHA-256 in hexadecimal. The guest verifies the binary on the descriptor it will execute. The guest derives the single argv and Ready line
from those pins and requires index 0 `launch` first. It requires the durable
one-shot `marker()` before `spawn(argv)`, then exactly one Ready line
followed by a quiet stdout. It checks `probe_caller(pid)` against the
original pid, ticks and argv on every request and again at the send
boundary. On stop it writes the exact line, then EOF, and reads bounded
stdout to EOF. After that it requires channel EOF with no surplus. It
never replies after a refusal.

Protocol `terminal-v2` (no v1 fallback) adds a required header `pin`: the
strict lowercase SHA-256 of `ip.canonical([node, pins])`. The controller
builds the exact `pins_ok` dictionary itself from `trial.run`, the plan, the
`_bound` tuple, the ordered hosts, the pinned endpoint port and the separate
`inventory_sha256` argument of `observe_terminal_channels(trial, plan, rdevs,
digest, inventory_sha256, endpoints, ...)`. Both digests must be exact,
nonzero lowercase hex and unequal before any child. Both sides recompute the
pin and compare it in every header before marker or launch. A digest binds
expectations; it never grants authority.

`initial_terminal_guest.py` is the guest entrypoint, installed as
`/root/initial-terminal` (`python3 -I`, no args, fixed `/root` imports,
disabled while `ENABLED` is False, one use, fixed nonzero failure). It pins a
private root directory fd (0700), reads `terminal-pins` and `initial-pins`
relative to it (regular, one link, 0600, exact EOF, stable identity) and
cross-checks them through `initial_observer._parse`. It checks the hostname
and boot. It opens `guest_inventory` once through `_open_exe` and keeps the
fd. After the exact launch request it exclusively creates `terminal-spent`
(the terminal-pins bytes, file then directory synced; never removed or
retried). The marker must match the inode recorded before either sync.
Everything is revalidated before spawn and on every probe. Spawn
uses `executable=/proc/self/fd/N` with `pass_fds=(N,)`. The caller is
identified by `initial.probe_fd_caller`: exact comm `str(N)`, `/proc/PID/exe`
and the inherited `/proc/PID/fd/N` matching the original fd's dev and inode.
`probe_caller` is unchanged. Tests use temporary directories, unprivileged
seams and inert children only.

Review corrections: `/root` is appended after the stdlib on `sys.path`.
The `guest_inventory` identity (dev, inode, mode, links, uid, size, mtime,
ctime) is pinned by `lstat` before `_open_exe`; the returned fd and the path
must both match that original tuple, which is kept for all later checks.
The original read pipe must be quiet (no byte, EOF or error) after the last
check immediately before the marker's `O_EXCL` (in `serve_terminal` and in
`Guest.marker`) and immediately before `Popen`; otherwise nothing is spent
or launched respectively. The directory timestamps are pinned right after
marker creation, before any write or sync, and compared (not repinned) after
both syncs; the marker fd stays open until the path and both syncs are
validated. Any mismatch is final: the marker stays, no spawn, no retry, the
guest is poisoned and its fds closed.

Limits: edit detection relies on mtime/ctime, so a change within the
filesystem timestamp resolution, or by a writer that restores timestamps
(root), is not detected. Trusted exclusive provisioning and no racing
writers remain mandatory; nothing here proves exclusion of a hostile root.

Still missing: the external watchdog for hung callbacks, proof of
uninterrupted exclusion, independent review of the guest entrypoint, and
acceptance evidence. No Connect, release,
sync, approval or production authority exists here.

Do not run this mode live until the dedicated guest supervisor, independent review
and external watchdog are in place. The watchdog must dispose of only the
original isolated VMs on loss of control, even if a guest process blocks.
A terminal success cannot authorize another trial.

##### Inert paired rehearsal (`test_initial_pair.py`, test only)

One test lifetime (16 s absolute, 6 s reserved for cleanup) runs two original
`_launch_observed` owners with fake guardians bound to a digest of their
terminal pins, node and plan, then the real controller (patched on) with its
14 observer frames and exactly Stop 0 then Stop 1. Guardians are challenged
with fresh nonces before work, around each Stop and after success; custody
checks only live owners, pinned descriptors, pins, deadline and sticky poison.
Only after both Stops is one END sent each, and both original receipts and
waits must be positive. Any refusal revokes through the parent pipe and sends
nothing further.

Limits: the guardians are fakes, so actual guardian-to-VM pinning, a real
guest, simultaneous stalls of both sides and sync remain unexercised. Terminal
success (trial poisoned) is distinct from historical disposal. This never
proves continuous exclusion.

`test_initial_guarded_pair.py` repeats the paired rehearsal with the real
guardian (`run_guarded`) and a real QMP `_Session` handshake against inert
loopback Python peers (hosts `csi42` and `csi43`). Before launch the test
pins both ordered plans and terminal bindings. Each VM UUID and forwarded
management port must match the corresponding terminal identity and endpoint.
The fixture supplies the boot and volume identities. QMP runs over stdio
and cannot attest the guest boot.

The test replaces the session watch loop and adds the `orderly` cause.
Each session rechecks pins and quiet QMP, derives its own row from the
observer plan and open files, and answers a fresh nonce on a private socket.
The controller checks the answer against the ordinal, original row and
manifest digest. Exchanging a single field between the launch plans prevents
launch. A changed boot after Stop 0 prevents Stop 1. Only `END` can request
an orderly exit.
Each challenge has an absolute deadline, min(operation, now + challenge),
fixed before sending; a reply completed at or after it is refused even if the
operation is still valid, and poisons the trial. Late bytes arriving after the
final check cannot be ruled out. Explicit empty guardian/session seams are
refused before spawning. On an early control-seam refusal the guardian's
control copy is released only by the guardian's exit. Limits: file and
listener pins are synthetic, and there is no simultaneous-stall proof,
independent VM identity, live custody or full copy proof. Nothing is
activated.

#### External watchdog (`initial_watchdog.py`, inert peers only)

The supervising parent owns both original peer handles and the parent end of
one private, preconnected, unnamed AF_UNIX socket pair per peer for their
whole lifetimes. An immutable `Manifest` binds the run, two ordered distinct
VM identities, the handles and the channels. Each peer must first announce
exactly `ID <vm>`; a mismatch is treated as a possible substitute and left
untouched.

`Watchdog` fixes one absolute monotonic deadline, strictly less than 55 s
away, before the controller starts, and never extends it. One exclusive
one-shot controller is attached by its owning handle; it gets neither
monitor socket nor the watchdog side of its pipe (`close_fds=True`). Its
`watchdog()` callback is `Heartbeat`: an 8-byte request that must increase by
exactly one, answered by an exact echo within a bound; surplus, EOF,
mismatch or a late answer make it return False for good. The parent never
calls into the controller.

Controller exit or EOF (including apparent terminal success), deadline,
any monitor event, identity mismatch or a heartbeat violation quarantines
both peers before any further echo. Quarantine is sticky. The parent then
revokes the controller pipe, sends at most one fixed `DISPOSE` per channel
still trusted, waits a fixed bound for exact `DISPOSED`, EOF and exit 0, and
reaps the controller, killing only its owning handle after a bound. A
missing channel, substitute or unacknowledged disposal is reported in
`Report.unresolved` even when the sibling exits. No retry, reopen or
PID/path-only action. Both original peer handles are polled on every watch
iteration and again immediately before each `DISPOSE`, after the quiet
check: a peer that already exited is dropped as unresolved and never written
to, even if an inherited endpoint keeps its channel open and could echo
`DISPOSED`. Channel close and controller reap run in nested `finally`
blocks, so a disposal fault cannot skip them.

`Heartbeat(rfd, wfd, deadline)` takes the parent's finite absolute monotonic
deadline (strictly less than `LIMIT` away). Every roundtrip, including the
final exact echo, is clamped to both that deadline and the per-call bound; an
expired deadline writes nothing and is sticky False. The test controller
receives the deadline via `float.hex` and passes the same value, with the real
monotonic clock, to `observe_terminal_channels`.

`initial_inert.run_inert(window)` is a fixed inert-only launch: no CLI,
executable or path injection, preexisting handles or adoption. It creates a
fresh private temp dir, independent socket pairs, a random nonzero run and
ordered distinct ids, launches this tree's `test_initial_watchdog.py` `wpeer`
pair, and only starts `wcontroller ok` if both hellos were accepted, both
handles are alive, both sockets are quiet and more than `BEAT_BOUND` remains.
It then runs `Watchdog.watch`. On every path it closes all channels, revokes
the controller pipe and reaps each child within `REAP`, killing only through
its owning handle. Cleanup failure raises. Time budget: the window (which
includes controller startup), plus `DISPOSE_BOUND`, plus `REAP` before and
after the controller kill, up to two `REAP` waits per peer during partial
construction, and one final `REAP` for the drain.

Before the controller starts, `run_inert` creates a private pipe. It passes
the write end to the controller and closes its own copy immediately after
the launch attempt. Only the drain descriptor passes on to the inert
observers, terminal helpers and their callers. Each keeps it until exit.
After reaping direct children the parent waits at most one more `REAP`
for EOF with no data. A byte, late or missing EOF or uncertain reap
leaves the directory in place and raises `WatchdogError`. A removal error
also raises and may leave partial contents.

This relies on the fixed helpers keeping their descriptors open. EOF
only establishes closure of the writers, not process exit. The drain wait
adds one more `REAP` to the time budget. If it fails, live orphans may
remain even while the parent is alive: `run_inert` never signals helpers it
does not own and only preserves the directory. If the parent dies, the
directory and orphans may remain. A peer can exit even after receiving `DISPOSE`
while another holder of its endpoint acknowledges and closes. The fixed
launcher forbids such inheritance. A `Report` never grants authority.

Tests (`test_initial_watchdog.py`) run the real
`observe_terminal_channels` path in a controller subprocess with inert
peers and stall it inside launch, observe, the stopped readback, before the
second stop and in final cleanup. They also kill it through its handle and
cover heartbeat EOF, replay, busy heartbeats until expiry, a closed peer
endpoint, a substituted identity and a withheld acknowledgement. They also
cover an exited peer whose held endpoint stays open (dropped in watch, and
never sent `DISPOSE` at disposal), a disposal fault that still reaps the
controller, and heartbeat echoes read at the per-call bound, at an earlier
parent deadline, and timely. A deterministic clock advances only after the
complete read, and the tests assert that read happened. They also cover an
expired deadline and deadline refusals. `test_initial_inert.py` runs the real
fixed launch through `observe_terminal_channels`, and checks bad identity
(no controller), second-peer, controller-spawn and attach failures (no leaked
children or fds) and window refusals. It also checks the drain fd is the only
one passed to the controller and closed in the parent, and that a lost
controller with a live writer, a surplus byte, heartbeat pipe loss and a
removal failure never report success. The drain writer's close is checked
at the close, before its number can be reused. In a private `hold` mode the
controller exits during observe and each real terminal helper, after
`serve_terminal` has unwound, keeps its drain writer for at most
`test_initial_terminal.HOLD`. Rendezvous uses fresh marker files in the
launch's private temp dir, passed only to the helper, not its caller. The
test requires the cleanup refusal while each helper is marked held and still
present, then releases it. It then requires a bounded quiet EOF on a
duplicate drain reader and bounded `ESRCH` for each helper and caller PID
recorded by the terminal helpers. Tests never send a signal, and a PID
is never treated as authority. Every test records its temp dir, including
partial spawns and attach failures. A retained dir is removed only after
the same proof; otherwise it is preserved and the test fails. Limits: PID
absence can be confounded by reuse and only covers recorded processes, and
parent loss is not exercised. Real QEMU custody still needs its own owned
monitor and process handles.

#### Owned QMP stdio observation (`initial_qmp.py`, disabled)

`run_owned(spawn, parent_fd, name, uuid, pins, deadline)` is private. It is
meant to run inside one dedicated owner process per child, separate from the
fallible controller. No live caller is enabled. Arguments are checked before
anything is spawned. `name` and lowercase `uuid` must match fixed patterns,
`parent_fd` must be an open pipe and `deadline` a finite float strictly
inside `(now, now + LIMIT)`. A parent pipe that is already readable returns
`parent-lost` without a spawn.

Integration contract: `spawn` is a trusted one-shot launcher with no
command built from input. It returns the original non-daemonized
`subprocess.Popen(stdin=PIPE, stdout=PIPE, stderr=DEVNULL, bufsize=0,
close_fds=True)`. Neither the parent writer nor the QMP fds may go anywhere
else. `parent_fd` is the read end of an anonymous liveness pipe whose only
writer belongs to the original supervisor. Any readability (data or EOF)
counts as loss. `pins(proc)` is a trusted, bounded, local callback. Only a
literal `True` keeps custody, and an exception counts as False.

Exchange on the original stdio only: the QEMU 9.1.0 greeting, then
`qmp_capabilities`, `query-uuid`, `query-name` and `query-status` with ids
1 to 4. Each reply must be exactly `{"return", "id"}` with an integer id
and a type-exact value (`{"running": true, "status": "running"}` for
status). Frames are CRLF JSON of at most `MAX_FRAME` (16 KiB) bytes.
Duplicate keys, nonfinite numbers, bare LF, surplus bytes and events are
rejected. A nonblocking `select` covers parent loss, partial frames, writes
and the idle watch. Parent, deadline, pins and child state are rechecked on
each wait and on both sides of the pins callback after each frame. After verification the owner watches until
parent loss, deadline, any stdout byte (event or unsolicited) or child exit.
Every stop is a permanent quarantine.

Disposal always runs. It calls `Popen.terminate` only if the original
handle is still live, then `wait(REAP)`. It never uses a numeric PID,
reconnects, retries or sends other QMP commands. `Report` keeps `identity`
(observed exactly, or `None`), `cause`, `exit` (the actual returncode, or
`None`) and `disposed` (True only when `wait` returned) separate. `pid` is
informational only. No cause means success, and EOF alone never sets
`disposed`. The deadline bounds I/O waits. Allow additional time for the trusted
launcher, local callbacks, scheduling and `REAP`. A child that ignores SIGTERM is
left unreaped and reported `disposed=False`, with no escalation.

Tests (`test_initial_qmp.py`) use short-lived Python fake QMP peers in a
real owner subprocess. The only parent writer is a separate writer process
that actually exits. They cover the exact successful exchange, parent loss
mid-frame and after verification, event, child exit before and after
verification, hang and late reply until the deadline, wrong version,
duplicate keys, NaN, oversize and LF frames, stale ids, surplus replies,
mid-handshake events, name and status mismatch, pins that change or return
a non-literal truthy value, argument refusals and spawn failure. Each owner
test requires a reaped child and bounded absence of the peer PID (probe
only).

Missing: real disk, guest, network and listener pins, a positive listener
teardown proof, the paired owner and watchdog wiring, and SIGTERM-ignoring
children. Not exercised against real QEMU. This does not authorize
synchronization, Ready or production use.

A live QEMU launcher and independent VM custody checks remain required.
Before real guests: review the pinned QEMU launch and monitor adapter, prove
disposal with fresh disposable guests, and independently review paired
Ready and guarded stop. Also require verified disk, process, network and key
pins and sole immutable command authority before provisioning.

#### Fixed QEMU launcher (`initial_launch.py`, private, rehearsal only)

`run_trial(plan, parent_fd, deadline)` runs inside the trusted dedicated
owner and wires `initial_qmp.run_owned` (unchanged) to one fixed
`/usr/local/bin/qemu-system-x86_64` (QEMU 9.1.0) launch of a single blank
guest. It yields historical identity and positive disposal evidence only. It adds no CLI,
storage commands, Ready, pair, SSH or production authority.

`Plan` comes only from the trusted fresh provisioning supervisor. That
supervisor keeps the private directory fd and the original regular-file fds
for `vm.qcow2` (a new writable overlay, never the read-only base), new blank
`data.qcow2` and `seed.iso` open through exit. Filenames are fixed and none
come from input. Before spawn, inside `spawn` and on every pins call the
launcher rechecks several things. The directory must have a canonical absolute
path, be owned by the effective uid and have mode `0700`. Path and fd identity
must match. Each file must be regular, single-link and owner-matched, on the
same device, with distinct `dev+ino` agreeing across fd, `dir_fd` entry and
path. Host and serial are `csi` plus 1 to 8 digits. The UUID is canonical
lowercase and nonzero. The MAC is lowercase local unicast. The port is an
integer from 1024 to 65535.

The argv matches the design exactly. `Popen` uses `stdin/stdout=PIPE`,
`stderr=DEVNULL`, `bufsize=0`, `close_fds=True`, no `pass_fds`, cwd set to
the private directory and env `{PATH=/usr/bin:/bin, LC_ALL=C}`. An exclusive
loopback bind probe (no `SO_REUSE*`, never `listen`) must succeed before
spawn.

`pins(proc)` accepts only the original handle while it is unreaped. Its
listener query is a bounded (`LSOF_TIMEOUT`)
`/usr/sbin/lsof -nP -a -p PID -iTCP -sTCP:LISTEN -Fpn`. It requires exactly
one listener, `127.0.0.1:PORT`, and treats wrong pid, malformed, extra or
changed listeners as failure. The PID is used only while the original child
is unreaped, which is checked on both sides of the query. Only the first
pins call, which precedes the greeting, may wait for a missing listener. It
waits in `STARTUP_STEP` slices that recheck parent loss, the deadline,
liveness and files. After the first pin there is no retry.

`Trial.disposed` is True only when `run_owned` actually reaped the original
child and a later exclusive bind of the port succeeded. Otherwise
`Trial.proc` keeps the original handle. There is no escalation.

Tests (`test_initial_launch.py`) go through the real `run_owned` using temporary
dummy files, an injected `Popen` that runs a Python fake QMP peer with the
launcher's exact kwargs, and an injected listener observer. They cover exact
argv and kwargs, successful exchange and disposal, startup wait, no retry
after pin, extra, changed, wrong-pid and malformed listeners, missing-listener
timeout, swaps before and during, hardlink, symlink, non-private directory,
field refusals, busy port, parent loss, SIGTERM-ignoring child and a port
that is not reclaimed.

A failed verification inside spawn stops with cause `spawn` and no child.
The owner requires normal SIGCHLD disposition and exclusive wait ownership.
Each listener check may delay loss detection by the subprocess timeout plus
scheduling and cleanup. A bind proves availability only on that endpoint.

Disk custody (`initial_disks.py`). `Plan` also carries the original
read-only `base_fd`, the canonical absolute `base_path` and the trusted
lowercase `base_sha512` of the upstream qcow2, supplied by the supervisor and
never learned from the file. Before spawn the launcher requires `SIGCHLD` at
`SIG_DFL` (again inside `spawn`), five distinct fds, a base fd opened
`O_RDONLY`, a regular single-link same-owner base whose fd and path identity
agree and differ from the three images, and the exact digest by bounded
`pread` (at most `MAX_BASE_BYTES`, metadata unchanged across the read). The
base metadata (dev, ino, mode, links, uid, size, mtime, ctime) is then pinned
and checked on every later verification. Header validation reads only the first 64 KiB cluster of each
image through its original fd. It must be qcow2 v3 with 64 KiB
clusters, refcount order 4, header length 104 or 112 (zlib), no encryption,
snapshots, incompatible, compatible or autoclear bits, cluster-aligned
nonoverlapping L1 and refcount tables inside the file, and only the
feature-name and backing-format extensions. `vm.qcow2` is 5 GiB with backing
format `qcow2` and a backing name exactly equal to the bytes of `base_path`;
`data.qcow2` is 2 GiB and the base (at most 5 GiB) have no backing. Unknown
extensions (external data, bitmaps, encryption), truncation and invalid
offsets refuse. No header pointer is followed to another path.

QEMU gets an explicit `-blockdev` JSON graph: a read-only qcow2 `base` node
with `backing: null` over a read-only `file` node, the `os` qcow2 overlay
with `backing: "base"`, `data` with `backing: null`, and the seed as a
read-only `raw` node on `ide-cd`. All file nodes use absolute paths.

On every successful listener pin, between liveness checks, a bounded
`/usr/sbin/lsof -nP -a -p PID -FpfatDi -- VM DATA SEED BASE` must return
exactly one record for the pid with four distinct descriptors and unique `REG` device/inode pairs equal
to the original fds, access `u` for vm and data and `r` for seed and base.
Stderr, nonzero exit, oversize, malformed, missing, duplicate, extra or
mismatched records fail the pin. A failed check ends the trial and runs disposal.
Any earlier identity observation is historical only.

Assumptions: trusted fresh `qemu-img` creation, an exclusive directory and
no hostile process with the same uid. A header check is point in time; the
base digest and metadata pin, not the header, bind its content. QEMU may
open an image through more than one descriptor in some configurations; that
fails closed as a duplicate. The lsof `D` field is assumed to be the hex
`st_dev`. The tests use fake peers. Real QEMU behavior remains unverified.

Missing: no run against real QEMU, hvf or a guest. External lifetime
containment of the owner and child (for example a watchdog or launchd job)
and independent live verification of identity, listener and disposal are
still required.
