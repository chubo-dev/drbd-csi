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

## Blank paired preflight (`blank_pair_preflight`, #12, observation only)

Ignored Linux test in
`crates/driver/examples/guest_inventory/initialize/blank.rs`. Run it as root
in one fresh isolated disposable paired guest only, after `BlankTrial`
provisioning, bind and `prepare`, with the agree2 private plan in place and
no attempt or pair marker. Fixed inputs (errors never echo values):

- `DRBD_CSI_BLANK_PAIR=YES` (exact), `DRBD_CSI_HOSTNAME`,
  `DRBD_CSI_VG_UUID`, `DRBD_CSI_POOL_UUID`, `DRBD_CSI_LV_UUID`,
  `DRBD_CSI_LEFT`, `DRBD_CSI_RIGHT`, `DRBD_CSI_RUN`.

It installs `placement::install_run(HOST, LEFT, RIGHT, Some(RUN))` once,
requires the create witness and that `LV_UUID` equals the witnessed binding,
then calls the real first-use caller (`init_inner`, attach=true,
`Pair::new_agree`, `Mode::Blank`) with a refusal-only tool closure. The
caller runs every normal gate (placement match, pinning, agree2 validation
with both boots, hosts and LV geometry, outer admission), one full stage
(fixture, admission, kernel charge, users, record, mapping, a whole 128 MiB
read-only zero scan bracketed by descriptor rdev checks, users and mapping
again), then rechecks the fixture, proof, plan, boot, absence of the attempt
and all five pair markers, kernel charge and admission age.

Expected outcome: the distinct terminal success, zero tool calls, no
`metadata-attempt`, proof unchanged and DRBD idle. Any refusal fails the
test; there is no fallthrough to the CAS.

Limits: observation only, never persisted or reused as proof. It does not
authorize synchronization, initialization, promotion or bitmap changes. The
identity pin (rdev, dm uuid, size) is exact across observations but relies
on continuous external exclusion; it infers nothing about transient swaps.
