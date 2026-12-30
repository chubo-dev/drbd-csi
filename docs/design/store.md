# StateStore contract

Every backend implements one single-key protocol. Correctness relies only on
conditional writes to one key, never on cross-key ordering or atomicity. No key
is ever physically deleted. A backend failing any probe check stays read-only.

| Call | Success | Other outcomes |
| --- | --- | --- |
| `get(key)` authoritative | `Found(rec, rev)` or `Absent` | `Unavailable` |
| `create(key, rec)` if absent | `Created(rev)` | `Conflict`, `Ambiguous`, `TooLarge` |
| `update(key, rec, rev)` | `Updated(rev')` | `Conflict`, `Ambiguous`, `TooLarge` |
| `list(prefix, cursor)` | up to 500 `(key, rec, rev)`, next cursor | `Unavailable`, `Expired` |
| `watch(prefix, token)` | dirty keys and a new token | `Gap` |

There is no delete call. A revision is opaque and compared for equality on one
key only. Each successful mutation stores a fresh operation ID and revision. A key never
returns to a revision it held before. An authoritative read reflects every
write acknowledged before it began. `list` and `watch` are hints, so any
recycle or reuse decision rests on a `get`.

## Records and keys

Each record is JSON of at most 8 KiB with an integer `schema` major version and
a random 128-bit `op` naming the write that produced it. Volumes and nodes also
carry a random 128-bit `incarnation` per key life. The following array illustrates
three separate
records with shortened IDs.

```json
[
{"schema":1,"kind":"volume","incarnation":"6f1c…","op":"a41d…","name":"pg-data",
 "state":"pending","attempt":1,"minor":1000,"port":7000,"size_bytes":10737418240,
 "replicas":["n1","n2"],"witness":"n3","torn_down":[]},
{"schema":1,"kind":"slot","op":"77c2…","state":"held","volume":"pg-data",
 "incarnation":"6f1c…","attempt":1},
{"schema":1,"kind":"node","incarnation":"c3d0…","op":"19fa…","name":"n1",
 "state":"active","node_uid":"5e2a…","boot":"8d41…","failure_domain":"rack-a"}
]
```

Keys are `volumes/<name>`, `nodes/<name>`, `slots/minor/<n>`, `slots/port/<n>`
and `meta/epoch`, with names as DNS labels of at most 63 bytes. Caps are 4096
volumes, 256 nodes, 4096 values per slot range, three replicas, one witness and
four `torn_down` entries. The limits on volumes and nodes bound controller tables.
A list count cannot enforce an atomic quota for distinct names. Count
tombstones too, refuse new admissions on overflow, and continue reconciling
existing owners in bounded pages. Enforce a hard storage quota at the backend
if required. No online tombstone compaction in v0.1.

## Outcomes and retries

`Conflict` means this request wrote nothing. `Ambiguous` covers timeouts,
dropped connections and leader changes after sending, and the write may apply
at any later time. The caller retries the identical request, same `op` and
expected revision, within a bounded retry budget, sending no other write for that
intent and never switching candidate or key. Each copy is conditional, so at
most one applies. Exhaustion leaves the operation uncertain and blocks
conflicting work until reconciled. After `Ambiguous` then `Conflict`, the caller
reads. A stored
`op` equal to ours means our write applied and nothing followed. A different
`op` means history is unknown, since ours may have applied and been overwritten
or never applied. The caller abandons the intent and decides afresh from the
current record. Every step below is safe under both histories.

## Lifecycles and tombstone reuse

`create` succeeds once per key over the store's life. The key then exists
forever, so a delayed or duplicated `create` only gets `Conflict` and cannot
revive an old life. This removes delete and recreate ABA.

Volume states are `pending`, `ready`, `deleting` and `deleted`. Deletion is an
`update` to `deleting` with slots still held. Each replica and the witness join
`torn_down` by `update` once their kernel state is gone. The controller first drains
in-flight operations, verifies all
former writers and diskless clients have released the device, and then
recycles each slot held by that incarnation and moves the volume to `deleted`.
Reuse is only an `update` from the `deleted` revision to `pending` with a new
`incarnation` and attempt 1. Old-life writes fail on the changed revision.
Nodes are `active` or `retired`, where retiring is an operator `update`
attesting the host is wiped or permanently off. A retired key is reused only by
`update` with a new `incarnation` and `node_uid`.

No timer or TTL releases anything. With a listed node unreachable, the volume
stays `deleting` with slots held and alerts until that node confirms teardown,
possibly after reboot, or an operator retires it.

## Slots

Each minor and port value has one slot key, `free` or `held`, never removed.
Slots are created only as `free`, so a stale `create` for a previously unseen
slot grants nothing however late it lands. Ownership comes only from `update` of
a `free` revision and counts only while the volume names that incarnation,
attempt and value.

1. `create(volumes/v)` or reuse a `deleted` tombstone, `pending`, attempt 1.
2. Compute the pair once per attempt as the first eligible minor and port in a list
   snapshot (free, absent or held by an older attempt of this same
   incarnation) from offset `hash(name, incarnation, attempt)`. Record it by
   `update(volumes/v)`. Only the writer of the stored `op` continues.
3. For the minor, then the port, read the slot. If absent, `create` it `free`
   and reread. If `free`, send one `update` to `held` naming `(v, incarnation,
   attempt)`. If held by an earlier attempt of this incarnation, adopt it by one
   `update`. A foreign hold or `Conflict` ends the attempt.
4. After confirming both holds for this attempt, `update(volumes/v)` from the step 2
   revision to `ready`.

A new attempt is one `update(volumes/v)` raising `attempt` with a new pair. A
controller takes over after one pending revision persists for five minutes on
its local monotonic clock. After 16 attempts atomically enter `deleting`, alert and
clean up before any new incarnation.

Only step 3 of attempt `N` writes holds naming `N`, one `update` per value with
an expected revision fixed before sending, and retries copy it. So attempt `N`
creates at most two holds ever and a volume at most 32. This bounds count, not
time. An indefinitely delayed command may land arbitrarily late, so cleanup
relies on periodic relisting and a late stale hold blocks only its value until
swept. Liveness assumes commands eventually resolve.

The sweeper reads a hold `(v, inc, N)` and then `volumes/v`. The hold is
orphaned if the volume shows another incarnation, an attempt above `N`, a pair
for `N` lacking this value, or `deleted`. These are permanent because
incarnations never repeat, attempts only grow, pairs are fixed per attempt and
`deleted` is left only with a new incarnation. The sweeper then sends
`update(slot, free, rev)` at the slot revision it read. An absent volume means
lost data and disables writes. Takeover adoption and sweeper recycling both
write at that same slot revision, so exactly one applies. If the sweeper wins,
adoption conflicts and attempt `N+1` ends. No interleaving recycles a current
hold.

## Trace of two concurrent creations

| Step | Controller A, volume `a` | Controller B, volume `b` |
| --- | --- | --- |
| 1 | creates `volumes/a` attempt 1 | creates `volumes/b` attempt 1 |
| 2 | records pair (1000, 7000) | records pair (1000, 7001) |
| 3 | holds minor 1000 for `(a, 1)` | gets `Conflict` on 1000, attempt 1 ends |
| 4 | holds port 7000, crashes before step 4 | records attempt 2 with (1001, 7001) |
| 5 | | holds 1001 and 7001, commits `b` ready |
| 6 | C sees `a` stalled, records attempt 2 with (1000, 7000) | |
| 7 | C adopts both holds for `(a, 2)` and commits `a` ready | |

A resumed A gets `Conflict` at step 4, sees a foreign `op` and stops. A delayed
A port update lands before C reads the slot and is adopted, or fails on C's
newer revision. If C crashes, the sweeper recycles A's holds after attempt 3.

## List and watch recovery

A consumer takes a watch token before the first page, or from it when paging is
consistent, reads every page, reconciles and watches from that token. Events
may be coalesced, duplicated or valueless and only mark keys for a reread. On
`Gap`, `Expired`, a reconnect without resume or a detected reset, it drops its
cache and relists. It also relists every ten minutes.

The core cannot detect a reset from opaque revisions or tokens. The adapter
can. It reads `meta/epoch`, created once with a random value, at session start
and each relist, and disables writes if the epoch is absent or changed or a
native index falls below the highest it has seen. A snapshot restore can
reissue old revisions, so restore rotates the epoch and writes resume only
after a fresh probe and relist. Epoch detection alone cannot fence delayed
requests. Restore offline into a new key namespace with old writers and old
credentials fenced, then reconcile live devices before enabling publication.

## Node identity and schema evolution

`node_uid` is random, generated once and kept on durable local storage that
survives reboots and agent reinstalls. Never reconstruct it from the store, ephemeral container
storage, tmpfs or a cache. An agent registers by `create(nodes/<name>)` and
refuses to act if the active key holds another `node_uid` until an operator
retires it. Each boot writes the kernel boot ID into `boot`, invalidating older
observations. Readers keep unknown fields, skip higher major versions and
rewrite one key at a time by `update` after all readers upgrade.

## Backend mapping and write enablement

| Backend | Revision | Create | Update | Authoritative read | Paging and resume |
| --- | --- | --- | --- | --- | --- |
| OpenWonton Variables | modify index | check index 0 | check index | leader, not stale | next token, blocking index |
| OpenGyoza KV | modify index | `cas=0` | `cas=<index>` | `consistent` | one list, blocking index |
| Kubernetes | `resourceVersion` | `409 AlreadyExists` | `resourceVersion` | no `resourceVersion` | `continue`, `410 Gone` |

These mappings are unverified. Writes stay off until a probe on a never-deleted
scratch prefix passes on the deployed version. It checks that racing creates
yield one `Created`, stale updates conflict, a fresh operation ID changes revision,
no revision repeats across leader changes and restarts, reads after a leader
change see the last acknowledged write, partition timeouts resolve to applied
or not, 8 KiB records round-trip, paging under concurrent writes misses no
stable key, reset tokens yield `Gap` and `node_uid` is on persistent storage.

### `verify-backend` binary

`verify-backend --backend=wonton --port=N` runs the read-only
`wonton::bootstrap::verify_backend` check against an OpenWonton server on
`127.0.0.1:N` (canonical decimal, 1024..=65535). The optional final argument selects one of
`--checkpoint`, `--seed-checkpoint` or, on Unix, `--retire-checkpoint`.
No mode writes to the service or uses the scratch prefix.

Without an optional argument, stdin carries three LF-terminated JSON lines from a trusted supervisor:

1. Manifest, at most 36 MiB including the LF:
   `{"generation":G,"epoch_index":u64,"slots":[{"key":str,"created":u64,"modified":u64,"record":hex}]}`
2. Current generation before the scan, at most 256 bytes including LF.
   Use `{"namespace":str,"epoch":hex}`.

3. Current generation after the scan, with the same format and limit.

The binary prints and flushes `current` immediately before reading each
generation line, once before and once after the reads, so the supervisor
should acquire each generation on demand, not prefetch it. Every level must be
a JSON object; arrays in place of objects, unknown or duplicate fields and
anything but lowercase even-length hex are refused. `epoch` is 16 bytes. Slot
count, keys, indices and record size use the limits of `verify_backend`.

Each read is one `GET /v1/var/drbd-csi/<key>?namespace=<ns>` over HTTP/1.0
with `Connection: close`, no body, credentials, proxy, DNS, redirects or
retries. One absolute 5 s deadline bounds connect, request and reply. Headers
are capped at 8 KiB and bodies at `MAX_REPLY_BYTES`. Only status 200 is
accepted; transfer or content encoding, `X-Nomad-NextToken`, `Location`,
duplicate or invalid `Content-Length`, a length mismatch, bare LF, folded or
control-character headers are refused. Only HTTP/1.0 may omit `Content-Length`. Such a reply is
read to clean EOF, as OpenWonton does for 8 KiB records. Repeated `Vary`
headers are allowed.

Every reply, in all four OpenWonton modes including retirement, must carry
exactly one case-insensitive `X-Nomad-Index` header. After trimming HTTP
optional whitespace its value must be a canonical positive decimal `u64`
(no sign, padding, leading zero or overflow), and it must equal the body's
`ModifyIndex`, a single, present unsigned integer. OpenWonton sets this
header from the existing key's `ModifyIndex`. A missing, duplicate (even
equal), malformed or mismatched index refuses immediately, with no further
read, later prompt, success or retirement. `X-Consul-Index` is not a substitute.
The header grants no authority and is not compared across keys; the external
complete seed history, restore fence and writer drain assumptions still
apply.

It prints `matched` and exits 0 only on success. Any refusal exits nonzero
without a reason. Success grants no authority and is not durable fencing. The
manifest is not an authority: the stdin provider alone must ensure that the
generation is independently live, the manifest is the latest complete
inventory, writers are quiescent and drained, and a new namespace and epoch
follow any restore. A stale service and a stale authority together cannot be
detected. Nothing is inferred about keys the manifest omits.

#### Checkpoint comparison (`--checkpoint`)

The generation-only check cannot reject a stale manifest together with a
matching rollback of the service inside a still-current epoch. For example, a
writer commits record `r2` over `r1` in epoch `E`, the service is restored to
`r1` without provisioning a new namespace or epoch, and the supervisor still
holds the `r1` manifest. Every GET and both generation answers match.

`verify-backend --backend=wonton --port=N --checkpoint` (the exact optional
final argument) runs `wonton::bootstrap::verify_checkpoint` instead. The old
form and its protocol are unchanged. The new mode uses the following input.

1. The comparison manifest, as above.
2. On each flushed `checkpoint` prompt, one attestation line of at most 512
   bytes including the LF,
   `{"id":hex32,"hold":hex32,"clean":true,"exclusive":true,"drained":true}`,
   followed by a separate ordinary manifest line holding the entire latest
   clean inventory recorded by that checkpoint.

There is exactly one prompt before and one after the reads. Each supplied
inventory must equal the comparison manifest exactly, including slot order,
before its generation is used. Otherwise the run stops, before any GET on the
first prompt. `id` and `hold` are opaque, nonzero and from distinct domains.
The first answer pins both and the last must repeat them, so a replaced or
lost hold, or a new checkpoint with an identical inventory, is refused. Any
`false`, missing, malformed, unknown or repeated field, uppercase hex, an
array, the old generation format, or EOF is refused. There is no fallback,
write, reopen, lock acquisition, retry or absence inference. Success prints
`matched`.

The trusted parent must supply
them on demand from a provider that returns only the latest independently
durable clean checkpoint under an active exclusive hold with every writer
fenced and drained, or refuses. Writers must mark the state dirty, outside the
restore domain, before any write, and every restore must still provision a
fresh namespace and epoch. An untrusted or stale provider remains an external
blocker. This mode is not a provider and enables no writes.

#### Seed receipt comparison (`--seed-checkpoint`)

`verify-backend --backend=wonton --port=N --seed-checkpoint` is a stricter
`--checkpoint` for a bounded serial bootstrap profile only. The trusted
external provider reserves a never-used namespace and epoch, predeclares every
key before any provisioning, creates each slot empty with a separate serial
CAS create, and retains the original positive seed receipts outside the
restore domain. Stdin carries first the complete original seed manifest, then
the current comparison manifest (both in the manifest format above), then
exactly the `--checkpoint` prompts and answers.

Before any prompt or GET, `verify_seed_checkpoint` validates both manifests
and requires identical generation, `epoch_index`, slot count, ordered keys and
`created` indices. Every seed must be empty with `created == modified`,
created strictly increasing after `epoch_index`, and every changed current
slot must have `modified` greater than the last seed creation. Updated record
bytes are not otherwise restricted. Omitted, extra, reordered, stale,
pre-epoch, malformed, recreated or overlapping seeds cause refusal. A
same-byte update cannot serve as a seed. The `--checkpoint` comparison then runs unchanged, so
hold loss, 403/404 or changed live state refuse without retry. Success prints
`matched` and grants no authority or local retirement.

This closes the case where a truncated manifest and equally truncated current
answers would match, but only relative to the receipts. History omitted from
both the trusted receipts and the inventory remains undetectable. Independent
complete history, the current generation, external and internal writer drain
and a fresh restore namespace remain essential. Listing or a 404 is never
authority.

#### Local checkpoint retirement (`--retire-checkpoint`)

`verify-backend --backend=wonton --port=N --retire-checkpoint` (Unix only, the
exact optional final argument, separate from both protocols above) runs the
`--checkpoint` protocol and, only on a full match, retires one local
checkpoint file once, before any future writer could start. It performs no
service mutation, grants no authorization and production writes stay disabled.

The trusted supervisor must independently provision, as the process working
directory, a private stable directory outside the service restore domain:
mode `0700`, no symlink, holding a preexisting regular single-link `0600`
`wonton.checkpoint` with the same owner. The file contains exactly the two
lines of a `--checkpoint` answer (attestation with `id` and `hold` as the
external drain attestation, then the complete inventory) and EOF. The CLI
never creates it. It opens it read and append only, checks the descriptor's
device, inode, mode, link count and owner against the path, and holds a
nonblocking exclusive `File::try_lock` through completion; a busy lock
refuses at once.

Both on-demand answers must equal the locked file, including `id` and `hold`,
and the file is reread fresh to EOF, with identity rechecked, at each prompt
(before and after the GETs) and once more after the scan. Only then is the
fixed line `dirty\n` appended and `sync_all` completed before `retired` is
printed. The file is never truncated, unlinked, rewritten or reset. Any byte
after the two lines, including a partial suffix left by a failed append,
refuses every later run, so retirement is one-shot and survives restart.

Refusals, all opaque nonzero with no payload in output: a missing, swapped,
symlinked, linked, wrongly permissioned or busy file; malformed, stale or
mismatched attestations, holds, ids or inventories; a failed final check;
write, flush or sync errors; unexpected trailing bytes. There is no fallback.

Limits. Neither stdin nor the file proves writer drain or latest authority.
The namespace is trusted to be stable with only cooperating access; checks
are not atomic against a hostile local actor, the lock is advisory, and the
owner check compares file to directory rather than to the process user (std
exposes no effective uid). External provisioning, lifetime fencing of delayed
requests and a fresh namespace and epoch on every restore remain mandatory.
No effective writer exists.

#### Seeded checkpoint retirement (`--retire-seeded-checkpoint`)

Running `--seed-checkpoint` and then `--retire-checkpoint` as separate
commands is unsafe. The second command never sees the original receipts, so a
truncated current inventory with matching truncated answers and local
checkpoint passes retirement, even when the earlier seed run compared a
different inventory. `verify-backend --backend=wonton --port=N
--retire-seeded-checkpoint` (Unix only) closes this gap in one locked run.

It uses the same private `wonton.checkpoint` path, the same checks, lock and
stdin protocol (current manifest, then two `checkpoint` prompts and answers),
with a strictly disjoint file format: exactly one original seed manifest line,
then the two checkpoint lines, then EOF. The size cap includes the seed line.
Only the exact flag picks the format. There is no detection or fallback, and
the CLI never creates the file. `--retire-checkpoint` refuses three-line
files, and this mode refuses two-line files. The seeds and the checkpoint must
parse equal on every locked reread, at each prompt and after the scan, before
`dirty\n` is appended and synced once. The comparison is
`verify_seed_checkpoint`. An omitted, reordered or substituted seed key refuses
before any prompt or request.

Provenance. The seed line must be the complete original serial receipt set,
written by a trustworthy external provisioner for a namespace that has never
been used before and lies outside the service restore domain. The CLI cannot
detect absence. If that receipt set itself omits a key, or if receipts,
checkpoint and service all roll back together, there is no authority to detect
it. The restore and fencing limits above still apply, and there is no
independent fencing.
