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
