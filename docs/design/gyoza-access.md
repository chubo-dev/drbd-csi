# OpenGyoza scratch access (contributor note, #14)

Scope: the scratch-only KV client in `crates/driver/src/gyoza.rs` (`Kv`) and
the fixture that provisions its `_owner` lock. This note describes the
minimum ACL policies checked offline against the pinned evaluator
(OpenGyoza `f9661ea91e7f69207ce06ccdd1096e831efc6c9c`). It makes no claim
about any live deployment. It is not a storage fence and grants no
authorization of its own.

`<run>` below is the example run `0123456789abcdef0123456789abcdef`.
`<full>` is `drbd-csi-scratch/<run>/<key>`. The `_owner` segment cannot be
reached as a record key.

## Requests and required permissions

| Operation | Request(s) | Permission checked |
|---|---|---|
| `observe` / `get` | `GET /v1/kv/<full>?consistent` | KeyRead on `<full>` |
| `wait`, unchanged | one `GET /v1/kv/<full>?consistent&index=<modify>&wait=1s`. No second GET | KeyRead on `<full>` |
| `wait`, changed | indexed GET, then one confirming `GET /v1/kv/<full>?consistent` | KeyRead on `<full>` |
| `wait`, gap | indexed GET, then one discarded `GET /v1/kv/<full>?consistent` | KeyRead on `<full>` |
| `create` / `update` | one `PUT /v1/txn` with `cas` and `get` on `<full>` | KeyWrite (cas) and KeyRead (get) on `<full>` |
| `update_held` | one `PUT /v1/txn`: `check-session` on `drbd-csi-scratch/<run>/_owner`, then `cas` and `get` on `<full>` | KeyRead on `_owner`, plus KeyWrite and KeyRead on `<full>` |

Evaluator behavior these rows depend on, at the pinned commit:

- `agent/consul/kvs_endpoint.go` `kvsPreApply` checks KeyRead for
  `check-session` and KeyWrite for `cas` and lock verbs. The lock path checks
  the lock delay, and `state/kvs.go` checks only that the session exists. It
  does not prove that the caller owns that session.
- `Get` requires KeyRead. `List` may gate on KeyList and then filters the
  results.
- `txn_endpoint.go` filters returned results after apply. A denied read inside
  a transaction can therefore drop a result from a reply that would otherwise
  succeed.
- `session_endpoint.go` gates SessionWrite only when `ACLEnforceVersion8` is
  set. That enforcement is **required**. Without it the session grant below
  restricts nothing.

## Policies

Both policies assume a deny-all parent (`default_policy = "deny"`) with no
other grants. Neither policy includes tokens. Each block is a complete
policy on its own.

Caller (driver under test):

```hcl
key_prefix "drbd-csi-scratch/0123456789abcdef0123456789abcdef/" {
  policy = "write"
}

key "drbd-csi-scratch/0123456789abcdef0123456789abcdef/_owner" {
  policy = "read"
}
```

Provisioner (a separate fixture identity):

```hcl
key "drbd-csi-scratch/0123456789abcdef0123456789abcdef/_owner" {
  policy = "write"
}

session "fixture-node" {
  policy = "write"
}
```

The provisioner creates a fresh session with `Behavior = "release"` on
`fixture-node` and acquires `_owner` with flags 0. It never reacquires or
reuses that session.

## Residual powers (verified in `acl/acl.go`, `KeyWritePrefix`)

- Caller: a recursive delete of the whole run prefix is denied because of the
  exact-key `_owner` read exception. The caller can still delete the `vol/`
  subtree and individual records. It can also issue unguarded set or CAS
  writes and take or release locks on record keys. `update_held` protects only
  writes that go through it.
- Provisioner: it can create, renew or destroy **any** session on
  `fixture-node`, including sessions it did not create.

## Failure handling

`selective_acl_loss_after_valid_prior` in `crates/driver/src/gyoza/tests.rs`
covers losing ACL access after a valid observation:

- `update_held`: a 409 caused by a denial at the lock or at the record, an
  HTTP 403, or a hypothetical 200 reply that is missing the lock entry or the
  record result all return `Error::Ambiguous` without retry.
- Truncated or filtered results are injected defensively in tests. This note
  does not claim that the server produces them under these policies.
- An ordinary denied read (`observe` / `get`, non-200) returns
  `Error::Failed`.

## Fixture scratch watch

`verify-backend --backend=consul --port=N --scratch-watch` reads exactly one
`<run>\n` line (32 lowercase hex, not all zeros) then EOF from stdin, and
drives `Kv::observe` then one `Kv::wait` of `vol/probe` against
`127.0.0.1:N`. It sends only bodiless consistent `GET`s of that key (at most
three, 5s each including connect). It flushes `observed` after the snapshot,
then `unchanged` or `changed` and exits 0. A gap, denial or any other failure
exits nonzero with no further output. Fixture only: no credentials, writes or retries.

## Volume receipt check

`verify-backend --backend=consul --port=N --verify-volume` is separate from
the scratch watch. It reads exactly one LF-terminated line then EOF (at most
17000 bytes including LF): `EPOCH EPOCH_INDEX NAME CREATE MODIFY FLAGS HEX`,
single spaces, where `EPOCH` is 32 lowercase hex (16 raw bytes, not all
zeros), `NAME` a lowercase DNS label, the indices canonical nonzero u64
decimals (`FLAGS` may be `0`), `CREATE <= MODIFY`, `FLAGS` 0 iff
`CREATE == MODIFY` else `CREATE <= FLAGS < MODIFY`, and `HEX` lowercase,
2..16384 characters, the exact opaque payload. Malformed input is refused
before any I/O. `gyoza::verify_volume` then sends exactly three sequential
bodiless `GET`s to `127.0.0.1:N`, 5s each:
`/v1/kv/drbd-csi/<EPOCH>/meta/epoch?consistent`,
`/v1/kv/drbd-csi/<EPOCH>/volumes/<NAME>?consistent`, then the epoch again.
Each body must be exactly one entry for that key with the byte-`1` envelope,
no lock or session. The epoch record must hold the 16 raw epoch bytes with
`CreateIndex = ModifyIndex = EPOCH_INDEX` and `Flags = 0` both times; the
volume record must match the payload, both indices and `Flags` exactly. It
prints `matched` only on full success; any mismatch, status or deadline fault
stops without further requests and exits nonzero silently.

This is a positive per-key comparison only. The reads are not atomic and
prove no absence, completeness, ownership or write authority; no listings,
fallbacks, retries or writes are used. A stale receipt can still match a
backend restored to that state, so internal writers must be drained
externally. No credentials are read.

## Volume receipt watch

`verify-backend --backend=consul --port=N --watch-volume` takes the same
receipt line and is separate from both the check above and the scratch watch.
`gyoza::watch_volume` first runs the unchanged three-read check, then flushes
`observed` and sends at most three more `GET`s: the volume key with
`?consistent&index=MODIFY&wait=1s` (only a canonical nonzero u64 index is
allowed, and only in this mode), the plain consistent volume key, then the
epoch. The indexed entry must be the exact key with the receipt's
`CreateIndex` and either identical indices, `Flags` and payload (`unchanged`)
or a strictly higher `ModifyIndex` whose `Flags` equal the receipt's
`ModifyIndex`, the one direct successor (`changed`, even with identical
bytes). Because OpenGyoza assigns the applying Raft log index as
`ModifyIndex`, a changed successor must also be strictly newer than every
index the baseline observed: the epoch index and watched `ModifyIndex` for a
single volume (its sequential reads all precede the wait), or every receipt
and the epoch for the atomic snapshot watch. Equal or lower is refused after
`observed`, before any confirmation request. The rule applies only to a
changed entry across that time boundary: unchanged entries may legitimately
share an index or be older than siblings. It is ordering only and cannot
detect a complete restore whose indexes all exceed the baseline. The plain
read must equal the indexed entry in every field and the epoch must still
match. It prints `changed` or `unchanged` only on full
success; any gap, drift, fault or failed flush stops without further requests,
retry or rebase and exits nonzero. Six exchanges at most. The same limits
apply: non-atomic positive reads, no ownership proof, no writer fencing, and a
stale service may still match a stale receipt.

`verify-backend --backend=consul --port=N --verify-volumes` is a separate,
independent check for use after a watch has stopped on a gap. It never retries,
resumes a watch or derives inventory from the failed read. Stdin is a count
line `N` (canonical `1`..`8`) and exactly `N` receipt lines, each ending in LF,
at most `2 + 8 * MAX_RECEIPT` bytes. Every line is validated before any
request: names strictly increasing bytewise and unique, one shared epoch and
epoch index. `gyoza::verify_volumes` then sends one consistent epoch `GET`,
each named volume in order and the epoch again (ten exchanges at most), and
stops at the first mismatch or failure. It prints `matched` only on full
success and otherwise exits nonzero silently. It lists nothing and claims no
absence, atomicity or completeness: an external authority must supply the
complete current receipts, drain writers and fence restores.

Every `GET` sent by `--verify-volume`, `--verify-volumes` and `--watch-volume`
(epoch, ordinary volume, blocking and confirming reads) must carry exactly one
canonical `X-Consul-Index` header, parsed by the same `http::send_indexed` rule
as the snapshot watch, equal to that key's own decoded `ModifyIndex`. This
relies on the pinned OpenGyoza `KVS.Get` setting `reply.Index` to the existing
single key's `ModifyIndex` for every read, including plain consistent ones
(`agent/consul/kvs_endpoint.go:145`). There is no cross-key ordering: the epoch
index may be lower than a volume's. An absent, duplicate, malformed, lower or
higher index refuses at once with no further request, even when the body and
receipts match; `observed` appears only if it was already flushed. The check
adds no authority or completeness claim, and after a gap a new complete,
independent inventory is still required.

`verify-backend --backend=consul --port=N --watch-snapshot` takes the same
set of one to four receipts. It runs the snapshot transaction, prints
`observed`, then makes one consistent blocking `GET` of the first volume
(`&index=MODIFY&wait=1s`). The result must be unchanged or the one direct
same-incarnation successor. A second atomic `get`-only transaction must then
hold the epoch, that exact candidate and every original sibling. Only then
does it print `changed` or `unchanged`. A sibling or epoch that drifted during
the wait refuses even when the first volume matches. It never retries,
rebases, lists or writes. Siblings are confirmed, not watched, and it makes no
claim about completeness, writer drain, restore or ownership.
The blocking `GET` reply must also carry exactly one `X-Consul-Index` header
(name case-insensitive, HTTP OWS trimmed, canonical positive ASCII decimal
`u64`: no sign, padding, leading zero, overflow or zero) equal to the decoded
candidate's `ModifyIndex`; otherwise it refuses after `observed` without the
confirming transaction. This relies on the pinned server setting the blocking
index of an existing single key to exactly that entry's `ModifyIndex`
(`agent/consul/kvs_endpoint.go` `KVS.Get`, surfaced by `setMeta`), so a
reversed or inconsistent index is caught even when the body and both atomic
confirmations agree. Other transports keep their previous header policy. A
gap or refusal needs a fresh, externally supplied snapshot; there is no
fallback or automatic retry, and the index proves nothing beyond that key.

`verify-backend --backend=consul --port=N --snapshot-volumes` closes the
torn-read gap of those sequential reads, which can match volume A before its
update and B after its update although the pair never coexisted. Stdin uses
the same validated receipt set but at most four volumes, refused before any
I/O so the request and response fit the 64 KiB transport with base64 values.
`gyoza::verify_snapshot` builds one JSON array of only
`{"KV":{"Verb":"get","Key":...}}` operations, epoch first then each volume
key in order, with no values or other verbs. The caller sends it once as
`PUT /v1/txn?consistent` over the loopback HTTP/1.0 exchange (Content-Length,
`application/json`, connection close) within one absolute exchange timeout;
upstream routes get-only transactions to the read-only path. The response must
be a strict object with exactly the ordered non-null `Results` entries,
`Errors` null, `Index` 0, `LastContact` 0, `KnownLeader` true and
`ConsistencyLevel` empty (pinned defaults; verified against a live isolated
service by the supervisor), each entry matching its receipt. No retries,
fallback, redirects, credentials or writes. It prints `matched` only on full
success and otherwise exits nonzero silently. It proves no completeness,
ownership or restore fencing.

## Stale sessions, restore and fencing

- A stale session (one that is invalidated, destroyed or replaced) causes
  `check-session` to fail. The result is `Ambiguous`, not proof that another
  holder exists. "Expired" means the backend has committed the invalidation,
  not that local time has passed.
- A snapshot restore can bring back older sessions, lock holders or index
  values. Indexes and session IDs from before a restore are not continuous
  with those after it. Recovering from a restore requires external
  reconciliation.
- Neither visibility (whether a key or session can be read) nor a session
  lease proves ownership or absence. Any real exclusion must come from an
  independent fence outside this client.
