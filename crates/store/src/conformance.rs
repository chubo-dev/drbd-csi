//! Backend-independent conformance checks and a reference cache consumer.
//!
//! Each check panics on violation. Run them against a fresh store, or a
//! never-deleted scratch prefix ending in `/`, from any backend's tests.

use std::collections::BTreeMap;

use crate::{
    Cursor, ListError, Lookup, MAX_PAGE_ITEMS, MAX_RECORD_BYTES, Revision, StateStore, WatchError,
    WatchToken, WriteError,
};

mod adoption;
pub use adoption::{AdoptionOutcome, adoption_race, concurrent_adoption};

/// Runs every check, each on a store from `fresh`, under `prefix`.
pub fn run_all<S: StateStore>(mut fresh: impl FnMut() -> S, prefix: &str) {
    create_get_update(&fresh(), prefix);
    revisions_are_fresh(&fresh(), prefix);
    record_size_limit(&fresh(), prefix);
    list_pages_every_key(&fresh(), prefix);
    snapshot_to_watch_handoff(&fresh(), prefix);
    foreign_positions_rejected(&fresh(), prefix);
}

/// Create-if-absent, authoritative get and compare-and-swap update.
pub fn create_get_update<S: StateStore + ?Sized>(s: &S, prefix: &str) {
    let key = format!("{prefix}a");
    assert_eq!(s.get(&key), Ok(Lookup::Absent));
    let r1 = create_get_update_probe(
        prefix,
        |key, record| s.create(key, record),
        |key, record, expected| s.update(key, record, expected),
        |key| match s.get(key) {
            Ok(Lookup::Found { record, revision }) => Some((record, revision)),
            _ => None,
        },
    )
    .expect("create_get_update");
    let missing = format!("{prefix}missing");
    assert_eq!(s.update(&missing, b"x", &r1), Err(WriteError::Conflict));
    assert_eq!(s.get(&missing), Ok(Lookup::Absent));
}

/// Positive body of [`create_get_update`], without any absence checks.
///
/// In order: checked `create({prefix}a, one)` must succeed; `get` must
/// return exactly `one` at that revision; a duplicate `create` of `again`
/// must be exactly [`WriteError::Conflict`]; `update` to `two` from the first
/// revision must succeed with a distinct revision; `get` must return exactly
/// `two` at it. Returns the first revision. `None` from `get` fails and is
/// never read as absence; a wrong-key revision rejection or 404 is never
/// proof of absence, so callers with authoritative absence check it
/// separately. Fails at the first error with no further calls, retries or
/// cleanup. The error carries no data.
pub fn create_get_update_probe<C, U, G>(
    prefix: &str,
    create: C,
    update: U,
    get: G,
) -> Result<Revision, SlotProbeFailed>
where
    C: Fn(&str, &[u8]) -> Result<Revision, WriteError>,
    U: Fn(&str, &[u8], &Revision) -> Result<Revision, WriteError>,
    G: Fn(&str) -> Option<(Vec<u8>, Revision)>,
{
    let key = format!("{prefix}a");
    let r1 = create(&key, b"one").map_err(|_| SlotProbeFailed)?;
    expect(&get, &key, b"one", &r1)?;
    if create(&key, b"again") != Err(WriteError::Conflict) {
        return Err(SlotProbeFailed);
    }
    let r2 = advance(&update, &key, b"two", &r1)?;
    expect(&get, &key, b"two", &r2)?;
    Ok(r1)
}

/// Identical bytes still produce a new revision, and old revisions never
/// match again.
pub fn revisions_are_fresh<S: StateStore + ?Sized>(s: &S, prefix: &str) {
    let result = revisions_probe(
        prefix,
        |key, record| s.create(key, record),
        |key, record, expected| s.update(key, record, expected),
        |key| match s.get(key) {
            Ok(Lookup::Found { record, revision }) => Some((record, revision)),
            _ => None,
        },
    );
    assert_eq!(result, Ok(()), "revisions_are_fresh");
}

/// Same-byte CAS updates in [`revisions_probe`] after the create.
pub const REVISION_UPDATES: usize = 8;

/// Fallible body of [`revisions_are_fresh`].
///
/// Creates `{prefix}a` with `same`, then CAS-updates it
/// [`REVISION_UPDATES`] times with identical bytes, each from the latest
/// revision. All nine revisions must be pairwise distinct (adjacent or not).
/// Each of the eight stale revisions must then yield exactly
/// [`WriteError::Conflict`] on an update to `late`; success or any other
/// error fails. Finally `get` must return exactly `same` at the latest
/// revision; `None` (including any unverified miss) fails and is never read
/// as absence. Fails at the first error with no further calls, retries or
/// cleanup. The error carries no data.
pub fn revisions_probe<C, U, G>(
    prefix: &str,
    create: C,
    update: U,
    get: G,
) -> Result<(), SlotProbeFailed>
where
    C: Fn(&str, &[u8]) -> Result<Revision, WriteError>,
    U: Fn(&str, &[u8], &Revision) -> Result<Revision, WriteError>,
    G: Fn(&str) -> Option<(Vec<u8>, Revision)>,
{
    let key = format!("{prefix}a");
    let mut seen = vec![create(&key, b"same").map_err(|_| SlotProbeFailed)?];
    for _ in 0..REVISION_UPDATES {
        let last = seen.last().ok_or(SlotProbeFailed)?;
        let next = update(&key, b"same", last).map_err(|_| SlotProbeFailed)?;
        if seen.contains(&next) {
            return Err(SlotProbeFailed);
        }
        seen.push(next);
    }
    let latest = seen.last().ok_or(SlotProbeFailed)?;
    for stale in &seen[..seen.len() - 1] {
        if update(&key, b"late", stale) != Err(WriteError::Conflict) {
            return Err(SlotProbeFailed);
        }
    }
    match get(&key) {
        Some((record, revision)) if record == b"same" && &revision == latest => Ok(()),
        _ => Err(SlotProbeFailed),
    }
}

/// Records of exactly 8 KiB round-trip; larger ones write nothing.
pub fn record_size_limit<S: StateStore + ?Sized>(s: &S, prefix: &str) {
    let result = size_probe(
        prefix,
        |key, record| s.create(key, record),
        |key, record, expected| s.update(key, record, expected),
        |key| match s.get(key) {
            Ok(Lookup::Found { record, revision }) => Some((record, revision)),
            _ => None,
        },
        // A StateStore has authoritative absence: require exactly Absent.
        |key| match s.get(key) {
            Ok(Lookup::Absent) => Ok(()),
            _ => Err(SlotProbeFailed),
        },
    );
    assert_eq!(result, Ok(()), "record_size_limit");
}

/// Fallible body of [`record_size_limit`].
///
/// In order: `create({prefix}over, 8193 bytes)` must be exactly
/// [`WriteError::TooLarge`]; then `after_rejection({prefix}over)` runs and
/// must succeed; then `create({prefix}big, 8192 bytes)` must succeed, `get`
/// must return exactly those bytes at that revision, `update` of `big` to
/// the oversized record from that revision must be exactly
/// [`WriteError::TooLarge`], and `get` must still return the 8192 bytes at
/// the same revision. `None` from `get` fails and is never read as absence.
///
/// `after_rejection` is how the caller checks the rejected create wrote
/// nothing. A `StateStore` requires exactly `Lookup::Absent`; a caller
/// without authoritative absence (Variables) instead requires a checked
/// create of a sentinel on the same key. Fails at the first error with no
/// further calls, retries or cleanup. The error carries no data.
pub fn size_probe<C, U, G, A>(
    prefix: &str,
    create: C,
    update: U,
    get: G,
    after_rejection: A,
) -> Result<(), SlotProbeFailed>
where
    C: Fn(&str, &[u8]) -> Result<Revision, WriteError>,
    U: Fn(&str, &[u8], &Revision) -> Result<Revision, WriteError>,
    G: Fn(&str) -> Option<(Vec<u8>, Revision)>,
    A: FnOnce(&str) -> Result<(), SlotProbeFailed>,
{
    let key = format!("{prefix}big");
    let max: Vec<u8> = (0..MAX_RECORD_BYTES).map(|i| (i % 251) as u8).collect();
    let over = vec![7u8; MAX_RECORD_BYTES + 1];
    let other = format!("{prefix}over");
    if create(&other, &over) != Err(WriteError::TooLarge) {
        return Err(SlotProbeFailed);
    }
    after_rejection(&other)?;
    let rev = create(&key, &max).map_err(|_| SlotProbeFailed)?;
    match get(&key) {
        Some((record, revision)) if record == max && revision == rev => {}
        _ => return Err(SlotProbeFailed),
    }
    if update(&key, &over, &rev) != Err(WriteError::TooLarge) {
        return Err(SlotProbeFailed);
    }
    match get(&key) {
        Some((record, revision)) if record == max && revision == rev => Ok(()),
        _ => Err(SlotProbeFailed),
    }
}

/// Paging returns every key under the prefix exactly once, in order, in
/// pages of at most [`MAX_PAGE_ITEMS`]. `prefix` must end in `/`.
pub fn list_pages_every_key<S: StateStore + ?Sized>(s: &S, prefix: &str) {
    let result = pages_probe(
        prefix,
        |key, record| s.create(key, record).ok(),
        |cursor| s.list(prefix, cursor).ok(),
    );
    assert_eq!(result, Ok(()), "list_pages_every_key");
}

/// Changes made after the first page are reported by a watch from its token.
pub fn snapshot_to_watch_handoff<S: StateStore + ?Sized>(s: &S, prefix: &str) {
    let result = handoff_probe(
        prefix,
        |key, record| s.create(key, record).ok(),
        |key, record, expected| s.update(key, record, expected).ok(),
        |cursor| s.list(prefix, cursor).ok(),
        |token| s.watch(prefix, token).ok(),
    );
    assert_eq!(result, Ok(()), "snapshot_to_watch_handoff");
}

/// Sibling key just outside `prefix` (which must end in `/`). Uses `-` so it
/// fits both the memory and the OpenWonton key grammars.
fn sibling(prefix: &str) -> String {
    format!("{}-outside", prefix.trim_end_matches('/'))
}

/// Fallible body of [`list_pages_every_key`].
///
/// Creates `2 * MAX_PAGE_ITEMS + 1` keys `{prefix}kNNNNN` (record = key
/// bytes) and the sibling `{prefix-without-slash}-outside`, then pages from
/// `list(None)` following each `next`. Requires at most [`MAX_PAGE_ITEMS`]
/// per page, a token on the first page only, every record equal to its key,
/// termination within `n + 1` pages and exactly the created keys in sorted
/// order. `list` is bound to `prefix` by the caller. Any write or list
/// failure, or any unexpected observation, fails immediately with no further
/// calls, retries or cleanup. The error carries no data.
pub fn pages_probe<C, L>(prefix: &str, create: C, list: L) -> Result<(), SlotProbeFailed>
where
    C: Fn(&str, &[u8]) -> Option<Revision>,
    L: Fn(Option<&Cursor>) -> Option<crate::Page>,
{
    let n = 2 * MAX_PAGE_ITEMS + 1;
    let mut want: Vec<String> = (0..n).map(|i| format!("{prefix}k{i:05}")).collect();
    for key in &want {
        create(key, key.as_bytes()).ok_or(SlotProbeFailed)?;
    }
    create(&sibling(prefix), b"x").ok_or(SlotProbeFailed)?;
    want.sort();
    let mut got = Vec::with_capacity(n);
    let mut cursor: Option<Cursor> = None;
    for page_no in 0..=n {
        let page = list(cursor.as_ref()).ok_or(SlotProbeFailed)?;
        if page.items.len() > MAX_PAGE_ITEMS || page.token.is_some() != (page_no == 0) {
            return Err(SlotProbeFailed);
        }
        for item in page.items {
            if item.record != item.key.as_bytes() {
                return Err(SlotProbeFailed);
            }
            got.push(item.key);
        }
        match page.next {
            Some(next) => cursor = Some(next),
            None => {
                return if got == want {
                    Ok(())
                } else {
                    Err(SlotProbeFailed)
                };
            }
        }
    }
    Err(SlotProbeFailed)
}

/// Fallible body of [`snapshot_to_watch_handoff`].
///
/// In order: create `{prefix}a`; first `list(None)`, which must carry a
/// token; CAS `a` from its create revision; create `{prefix}b`; watch from
/// the token, which must report both `a` and `b`; create the sibling; watch
/// from the new token, which must not report the sibling. `list` and `watch`
/// are bound to `prefix` by the caller. Fails at the first error or
/// unexpected observation with no further calls, retries or cleanup. The
/// error carries no data.
pub fn handoff_probe<C, U, L, W>(
    prefix: &str,
    create: C,
    update: U,
    list: L,
    watch: W,
) -> Result<(), SlotProbeFailed>
where
    C: Fn(&str, &[u8]) -> Option<Revision>,
    U: Fn(&str, &[u8], &Revision) -> Option<Revision>,
    L: Fn(Option<&Cursor>) -> Option<crate::Page>,
    W: Fn(&WatchToken) -> Option<crate::Changes>,
{
    let a = format!("{prefix}a");
    let b = format!("{prefix}b");
    let ra = create(&a, b"a1").ok_or(SlotProbeFailed)?;
    let page = list(None).ok_or(SlotProbeFailed)?;
    let token = page.token.ok_or(SlotProbeFailed)?;
    update(&a, b"a2", &ra).ok_or(SlotProbeFailed)?;
    create(&b, b"b1").ok_or(SlotProbeFailed)?;
    let changes = watch(&token).ok_or(SlotProbeFailed)?;
    if !(changes.dirty.contains(&a) && changes.dirty.contains(&b)) {
        return Err(SlotProbeFailed);
    }
    let outside = sibling(prefix);
    create(&outside, b"x").ok_or(SlotProbeFailed)?;
    let later = watch(&changes.token).ok_or(SlotProbeFailed)?;
    if later.dirty.contains(&outside) {
        return Err(SlotProbeFailed);
    }
    Ok(())
}

/// Tokens and cursors the backend never issued are refused.
pub fn foreign_positions_rejected<S: StateStore + ?Sized>(s: &S, prefix: &str) {
    let result = positions_probe(
        prefix,
        |key, record| s.create(key, record).ok(),
        |token| s.watch(prefix, token),
        |cursor| s.list(prefix, Some(cursor)),
    );
    assert_eq!(result, Ok(()), "foreign_positions_rejected");
}

/// Fallible body of [`foreign_positions_rejected`].
///
/// In order: create `{prefix}a` with `a`; watch from a junk token, which
/// must be exactly [`WatchError::Gap`]; list from a junk cursor, which must
/// be exactly [`ListError::Expired`]. `watch` and `list` are bound to
/// `prefix` by the caller. Success or any other error fails, at the first
/// failure, with no further calls, retries or cleanup. The error carries no
/// data.
pub fn positions_probe<C, W, L>(
    prefix: &str,
    create: C,
    watch: W,
    list: L,
) -> Result<(), SlotProbeFailed>
where
    C: Fn(&str, &[u8]) -> Option<Revision>,
    W: Fn(&WatchToken) -> Result<crate::Changes, WatchError>,
    L: Fn(&Cursor) -> Result<crate::Page, ListError>,
{
    create(&format!("{prefix}a"), b"a").ok_or(SlotProbeFailed)?;
    let junk = b"not-a-position".to_vec();
    if watch(&WatchToken::from_bytes(junk.clone())) != Err(WatchError::Gap) {
        return Err(SlotProbeFailed);
    }
    if list(&Cursor::from_bytes(junk)) != Err(ListError::Expired) {
        return Err(SlotProbeFailed);
    }
    Ok(())
}

/// Concurrent writers in [`single_slot_race`].
pub const SLOT_RACE_CONTENDERS: usize = 8;

/// A single-slot race probe did not produce clean evidence. Carries no data,
/// so it never leaks records or revisions into diagnostics.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlotProbeFailed;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Gate {
    Wait,
    Go,
    Abort,
}

/// Races [`SLOT_RACE_CONTENDERS`] conditional updates of one slot, all from
/// the same `free` revision, and checks that exactly one wins.
///
/// The caller must already have created the fixed key as free at `free`, in
/// a never-deleted scratch location. `update` writes the key conditionally;
/// `read` returns its current bytes and revision, or `None` if unreadable.
/// Each contender writes a distinct small synthetic payload holding its
/// contender number. Passing requires one `Ok` with a revision distinct from
/// `free`, every other result exactly `Conflict`, a further update from the
/// stale `free` revision to conflict, and `read` to return exactly the
/// winner's bytes and revision. Nothing is retried, and nothing more is
/// written once a failure is observed. All started calls finish before this
/// returns. This is synthetic contention evidence only, never slot authority.
pub fn single_slot_race(
    free: &Revision,
    update: impl Fn(&[u8], &Revision) -> Result<Revision, WriteError> + Sync,
    read: impl FnOnce() -> Option<(Vec<u8>, Revision)>,
) -> Result<(), SlotProbeFailed> {
    use std::sync::{Condvar, Mutex, PoisonError};
    use std::thread;

    let payloads: Vec<Vec<u8>> = (0..SLOT_RACE_CONTENDERS)
        .map(|i| format!("held:{i}").into_bytes())
        .collect();
    let gate = (Mutex::new(Gate::Wait), Condvar::new());
    let outcome = thread::scope(|scope| {
        let mut handles = Vec::with_capacity(payloads.len());
        let mut spawned_all = true;
        for payload in &payloads {
            let (gate, update) = (&gate, &update);
            let spawned = thread::Builder::new().spawn_scoped(scope, move || {
                let (lock, ready) = gate;
                let mut state = lock.lock().unwrap_or_else(PoisonError::into_inner);
                while *state == Gate::Wait {
                    state = ready.wait(state).unwrap_or_else(PoisonError::into_inner);
                }
                let go = *state == Gate::Go;
                drop(state);
                go.then(|| update(payload, free))
            });
            match spawned {
                Ok(handle) => handles.push(handle),
                Err(_) => {
                    spawned_all = false;
                    break;
                }
            }
        }
        // Always release waiters, so a failed spawn cannot hang the others.
        *gate.0.lock().unwrap_or_else(PoisonError::into_inner) =
            if spawned_all { Gate::Go } else { Gate::Abort };
        gate.1.notify_all();
        let joined: Vec<_> = handles.into_iter().map(|h| h.join()).collect();
        if !spawned_all {
            return None;
        }
        joined
            .into_iter()
            .map(|r| r.ok().flatten())
            .collect::<Option<Vec<_>>>()
    });
    let results = outcome.ok_or(SlotProbeFailed)?;

    let mut winner = None;
    for (i, result) in results.into_iter().enumerate() {
        match result {
            Ok(revision) if winner.is_none() && revision != *free => {
                winner = Some((i, revision));
            }
            Err(WriteError::Conflict) => {}
            _ => return Err(SlotProbeFailed),
        }
    }
    let (index, revision) = winner.ok_or(SlotProbeFailed)?;
    if update(b"stale", free) != Err(WriteError::Conflict) {
        return Err(SlotProbeFailed);
    }
    match read() {
        Some((bytes, current)) if bytes == payloads[index] && current == revision => Ok(()),
        _ => Err(SlotProbeFailed),
    }
}

/// Creates `key` as free exactly once, then runs [`single_slot_race`] on it
/// through `s`. `key` must be fresh; a preexisting key fails. Any lookup
/// other than `Found` fails the read.
pub fn concurrent_slot<S: StateStore + Sync>(s: &S, key: &str) -> Result<(), SlotProbeFailed> {
    let free = s.create(key, b"free").map_err(|_| SlotProbeFailed)?;
    single_slot_race(
        &free,
        |record, expected| s.update(key, record, expected),
        || match s.get(key) {
            Ok(Lookup::Found { record, revision }) => Some((record, revision)),
            _ => None,
        },
    )
}

/// Fixed scratch keys used by [`pair_race`], in contender order.
pub const PAIR_VOLUMES: [&str; 2] = ["volumes/race-a", "volumes/race-b"];
/// Fixed minor slot key contested by [`pair_race`].
pub const PAIR_MINOR: &str = "slots/minor/1001";
/// Fixed port slot key held by the [`pair_race`] winner.
pub const PAIR_PORT: &str = "slots/port/7001";

fn pair_volume(owner: &str, state: &str) -> Vec<u8> {
    format!("volume:{owner}:attempt=1:minor=1001:port=7001:state={state}").into_bytes()
}

fn pair_hold(slot: &str, owner: &str) -> Vec<u8> {
    format!("slot:{slot}:held-by={owner}:attempt=1").into_bytes()
}

/// Runs `call(i)` for `i in 0..count` on scoped threads released together.
/// Returns `None` if any spawn failed (nothing then calls) or any thread
/// panicked. All started threads are joined before returning.
fn contend<R: Send>(count: usize, call: impl Fn(usize) -> R + Sync) -> Option<Vec<R>> {
    use std::sync::{Condvar, Mutex, PoisonError};
    use std::thread;

    let gate = (Mutex::new(Gate::Wait), Condvar::new());
    thread::scope(|scope| {
        let mut handles = Vec::with_capacity(count);
        let mut spawned_all = true;
        for i in 0..count {
            let (gate, call) = (&gate, &call);
            let spawned = thread::Builder::new().spawn_scoped(scope, move || {
                let (lock, ready) = gate;
                let mut state = lock.lock().unwrap_or_else(PoisonError::into_inner);
                while *state == Gate::Wait {
                    state = ready.wait(state).unwrap_or_else(PoisonError::into_inner);
                }
                let go = *state == Gate::Go;
                drop(state);
                go.then(|| call(i))
            });
            match spawned {
                Ok(handle) => handles.push(handle),
                Err(_) => {
                    spawned_all = false;
                    break;
                }
            }
        }
        *gate.0.lock().unwrap_or_else(PoisonError::into_inner) =
            if spawned_all { Gate::Go } else { Gate::Abort };
        gate.1.notify_all();
        let joined: Vec<_> = handles.into_iter().map(|h| h.join()).collect();
        if !spawned_all {
            return None;
        }
        joined
            .into_iter()
            .map(|r| r.ok().flatten())
            .collect::<Option<Vec<_>>>()
    })
}

/// Two synthetic pending volumes race for the same minor and port; only the
/// sole winner is published ready, after an explicit readback.
///
/// Assumes a fresh, exclusive, never-deleted scratch namespace in which the
/// fixed keys [`PAIR_VOLUMES`], [`PAIR_MINOR`] and [`PAIR_PORT`] have never
/// existed. `create` is create-if-absent, `update` is a conditional write,
/// and `get` returns current bytes and revision or `None` when the key is
/// unreadable, denied or missing (absence is never inferred).
///
/// Steps: create both pending volumes, the minor and the port as free; race
/// both contenders' minor holds from the same free revision; require one
/// fresh success and one exact `Conflict`; hold the port for the winner once;
/// read back both holds and the winner's pending volume, requiring exact
/// records and revisions; publish the winner ready from its pinned pending
/// revision once; finally read every key and require the expected records
/// and revisions (loser still pending). Every update success must change
/// that key's revision; revisions of different keys are never compared.
///
/// Fails closed at the first unexpected observation, with no further writes,
/// no retries and no cleanup: partial holds are left stranded in the
/// disposable namespace. The error carries no records or revisions. This is
/// a fixed synthetic concurrency probe, not an allocator, ACL or full
/// [`StateStore`] conformance check.
pub fn pair_race<C, U, G>(create: C, update: U, get: G) -> Result<(), SlotProbeFailed>
where
    C: Fn(&str, &[u8]) -> Result<Revision, WriteError>,
    U: Fn(&str, &[u8], &Revision) -> Result<Revision, WriteError> + Sync,
    G: Fn(&str) -> Option<(Vec<u8>, Revision)>,
{
    const OWNERS: [&str; 2] = ["race-a", "race-b"];
    let fail = |_| SlotProbeFailed;

    let pending: Vec<Vec<u8>> = OWNERS.iter().map(|o| pair_volume(o, "pending")).collect();
    let mut volume_revs = Vec::with_capacity(2);
    for (key, record) in PAIR_VOLUMES.iter().zip(&pending) {
        volume_revs.push(create(key, record).map_err(fail)?);
    }
    let minor_free = create(PAIR_MINOR, b"slot:minor:1001:free").map_err(fail)?;
    let port_free = create(PAIR_PORT, b"slot:port:7001:free").map_err(fail)?;

    let minor_holds: Vec<Vec<u8>> = OWNERS.iter().map(|o| pair_hold("minor", o)).collect();
    let results = contend(OWNERS.len(), |i| {
        update(PAIR_MINOR, &minor_holds[i], &minor_free)
    })
    .ok_or(SlotProbeFailed)?;

    let mut winner = None;
    let mut conflicts = 0;
    for (i, result) in results.into_iter().enumerate() {
        match result {
            Ok(revision) if winner.is_none() && revision != minor_free => {
                winner = Some((i, revision));
            }
            Err(WriteError::Conflict) => conflicts += 1,
            _ => return Err(SlotProbeFailed),
        }
    }
    let (w, minor_held) = winner.ok_or(SlotProbeFailed)?;
    if conflicts != 1 {
        return Err(SlotProbeFailed);
    }
    let loser = 1 - w;

    let port_hold = pair_hold("port", OWNERS[w]);
    let port_held = match update(PAIR_PORT, &port_hold, &port_free) {
        Ok(revision) if revision != port_free => revision,
        _ => return Err(SlotProbeFailed),
    };

    let expect = |key: &str, record: &[u8], revision: &Revision| match get(key) {
        Some((bytes, current)) if bytes == record && current == *revision => Ok(()),
        _ => Err(SlotProbeFailed),
    };
    expect(PAIR_MINOR, &minor_holds[w], &minor_held)?;
    expect(PAIR_PORT, &port_hold, &port_held)?;
    expect(PAIR_VOLUMES[w], &pending[w], &volume_revs[w])?;

    let ready = pair_volume(OWNERS[w], "ready");
    let ready_rev = match update(PAIR_VOLUMES[w], &ready, &volume_revs[w]) {
        Ok(revision) if revision != volume_revs[w] => revision,
        _ => return Err(SlotProbeFailed),
    };

    expect(PAIR_VOLUMES[w], &ready, &ready_rev)?;
    expect(PAIR_VOLUMES[loser], &pending[loser], &volume_revs[loser])?;
    expect(PAIR_MINOR, &minor_holds[w], &minor_held)?;
    expect(PAIR_PORT, &port_hold, &port_held)
}

/// Runs [`pair_race`] through `s` on its fixed keys. Any lookup other than
/// `Found` fails a read; a reused key fails its create.
pub fn concurrent_pair<S: StateStore + Sync>(s: &S) -> Result<(), SlotProbeFailed> {
    pair_race(
        |key, record| s.create(key, record),
        |key, record, expected| s.update(key, record, expected),
        |key| match s.get(key) {
            Ok(Lookup::Found { record, revision }) => Some((record, revision)),
            _ => None,
        },
    )
}

/// Fixed scratch volume key used by [`pair_takeover`].
pub const TAKEOVER_VOLUME: &str = "volumes/takeover";
/// Fixed minor slot key used by [`pair_takeover`].
pub const TAKEOVER_MINOR: &str = "slots/minor/1002";
/// Fixed port slot key used by [`pair_takeover`].
pub const TAKEOVER_PORT: &str = "slots/port/7002";

const TAKEOVER_MINOR_FREE: &[u8] = b"slot:minor:1002:free";
const TAKEOVER_PORT_FREE: &[u8] = b"slot:port:7002:free";

fn takeover_volume(attempt: u32, state: &str) -> Vec<u8> {
    format!(
        "volume:takeover:incarnation=1:attempt={attempt}:minor=1002:port=7002:op=create:state={state}"
    )
    .into_bytes()
}

fn takeover_hold(slot: &str, attempt: u32) -> Vec<u8> {
    format!("slot:{slot}:held-by=takeover:incarnation=1:attempt={attempt}:op=create:state=held")
        .into_bytes()
}

/// Conditional update that must succeed with a changed revision.
fn advance(
    update: &impl Fn(&str, &[u8], &Revision) -> Result<Revision, WriteError>,
    key: &str,
    record: &[u8],
    from: &Revision,
) -> Result<Revision, SlotProbeFailed> {
    match update(key, record, from) {
        Ok(revision) if revision != *from => Ok(revision),
        _ => Err(SlotProbeFailed),
    }
}

/// Read that must return exactly `record` at `revision`.
fn expect(
    get: &impl Fn(&str) -> Option<(Vec<u8>, Revision)>,
    key: &str,
    record: &[u8],
    revision: &Revision,
) -> Result<(), SlotProbeFailed> {
    match get(key) {
        Some((bytes, current)) if bytes == record && current == *revision => Ok(()),
        _ => Err(SlotProbeFailed),
    }
}

/// Revisions pinned by [`takeover_prefix`].
struct TakeoverPrefix {
    pending2_rev: Revision,
    minor1_rev: Revision,
    port1_rev: Revision,
    minor2_rev: Revision,
}

/// Shared prefix of [`pair_takeover`] and [`adoption_race`]: steps 1-5 of
/// [`pair_takeover`], then attempt 2 adopts the minor from the pinned held1
/// revision. Fails closed with no further writes.
fn takeover_prefix<C, U, G>(
    create: &C,
    update: &U,
    get: &G,
) -> Result<TakeoverPrefix, SlotProbeFailed>
where
    C: Fn(&str, &[u8]) -> Result<Revision, WriteError>,
    U: Fn(&str, &[u8], &Revision) -> Result<Revision, WriteError>,
    G: Fn(&str) -> Option<(Vec<u8>, Revision)>,
{
    let fail = |_| SlotProbeFailed;

    // Attempt 1: pending volume, free slots, then holds.
    let pending1 = takeover_volume(1, "pending");
    let pending1_rev = create(TAKEOVER_VOLUME, &pending1).map_err(fail)?;
    let minor_free = create(TAKEOVER_MINOR, TAKEOVER_MINOR_FREE).map_err(fail)?;
    let port_free = create(TAKEOVER_PORT, TAKEOVER_PORT_FREE).map_err(fail)?;
    let minor1 = takeover_hold("minor", 1);
    let port1 = takeover_hold("port", 1);
    let minor1_rev = advance(update, TAKEOVER_MINOR, &minor1, &minor_free)?;
    let port1_rev = advance(update, TAKEOVER_PORT, &port1, &port_free)?;

    // Attempt 1 interrupted; takeover timeout assumed elapsed (simulated).
    // Attempt 2 pins both holds, then takes over the volume.
    expect(get, TAKEOVER_MINOR, &minor1, &minor1_rev)?;
    expect(get, TAKEOVER_PORT, &port1, &port1_rev)?;
    let pending2 = takeover_volume(2, "pending");
    let pending2_rev = advance(update, TAKEOVER_VOLUME, &pending2, &pending1_rev)?;

    // Delayed stale publisher.
    match update(TAKEOVER_VOLUME, &takeover_volume(1, "ready"), &pending1_rev) {
        Err(WriteError::Conflict) => {}
        _ => return Err(SlotProbeFailed),
    }

    // Sweeper, having observed the held1 holds, rereads the volume.
    expect(get, TAKEOVER_VOLUME, &pending2, &pending2_rev)?;

    // Attempt 2 adopts the minor from the pinned held1 revision.
    let minor2 = takeover_hold("minor", 2);
    let minor2_rev = advance(update, TAKEOVER_MINOR, &minor2, &minor1_rev)?;
    Ok(TakeoverPrefix {
        pending2_rev,
        minor1_rev,
        port1_rev,
        minor2_rev,
    })
}

/// A stale attempt cannot publish, and a stale sweeper cannot free, a pair
/// adopted by a newer attempt after attempt 1 was interrupted before ready.
///
/// Same scratch assumptions and closure contracts as [`pair_race`]: a fresh,
/// exclusive, never-deleted namespace in which [`TAKEOVER_VOLUME`],
/// [`TAKEOVER_MINOR`] and [`TAKEOVER_PORT`] have never existed; `get`
/// returns `None` for unreadable, denied or missing keys.
///
/// Deterministic interleaving, single caller, no threads:
/// 1. Attempt 1 creates its pending volume and both slots free, then holds
///    minor then port from their free revisions.
/// 2. Attempt 1 is treated as interrupted and its takeover timeout as already
///    elapsed. This is simulated only: no real timer or epoch authority.
/// 3. Attempt 2 pins both held1 revisions by `get`, then moves the volume
///    from the exact pending1 revision to pending2 with the same pair.
/// 4. Attempt 1's delayed ready CAS from pending1 must be exactly `Conflict`.
/// 5. A sweeper that observed the held1 holds rereads the volume and must see
///    exact pending2 at its revision.
/// 6. Attempt 2 adopts minor then port from the pinned held1 revisions.
/// 7. The sweeper's delayed CAS of each slot to free from held1 must be
///    exactly `Conflict`.
/// 8. Attempt 2 reads both held2 holds and pending2, requiring exact bytes and
///    revisions, then publishes ready2 once from pending2.
/// 9. All three keys are read back and must match exactly.
///
/// Every successful update must change that key's revision; revisions of
/// different keys are never compared. Fails closed at the first unexpected
/// observation with no further writes, retries or cleanup. The error carries
/// no records or revisions. Synthetic evidence only, not an allocator,
/// timeout, epoch authority or ACL check.
pub fn pair_takeover<C, U, G>(create: C, update: U, get: G) -> Result<(), SlotProbeFailed>
where
    C: Fn(&str, &[u8]) -> Result<Revision, WriteError>,
    U: Fn(&str, &[u8], &Revision) -> Result<Revision, WriteError> + Sync,
    G: Fn(&str) -> Option<(Vec<u8>, Revision)>,
{
    let advance = |key: &str, record: &[u8], from: &Revision| advance(&update, key, record, from);
    let refused = |key: &str, record: &[u8], from: &Revision| match update(key, record, from) {
        Err(WriteError::Conflict) => Ok(()),
        _ => Err(SlotProbeFailed),
    };
    let expect =
        |key: &str, record: &[u8], revision: &Revision| expect(&get, key, record, revision);

    // Steps 1-5 and attempt 2's minor adoption (step 6, first half).
    let TakeoverPrefix {
        pending2_rev,
        minor1_rev,
        port1_rev,
        minor2_rev,
    } = takeover_prefix(&create, &update, &get)?;
    let pending2 = takeover_volume(2, "pending");
    let minor2 = takeover_hold("minor", 2);
    let port2 = takeover_hold("port", 2);
    let port2_rev = advance(TAKEOVER_PORT, &port2, &port1_rev)?;

    // Delayed stale sweeper.
    refused(TAKEOVER_MINOR, TAKEOVER_MINOR_FREE, &minor1_rev)?;
    refused(TAKEOVER_PORT, TAKEOVER_PORT_FREE, &port1_rev)?;

    // Readback before the single ready publication.
    expect(TAKEOVER_MINOR, &minor2, &minor2_rev)?;
    expect(TAKEOVER_PORT, &port2, &port2_rev)?;
    expect(TAKEOVER_VOLUME, &pending2, &pending2_rev)?;
    let ready2 = takeover_volume(2, "ready");
    let ready2_rev = advance(TAKEOVER_VOLUME, &ready2, &pending2_rev)?;

    expect(TAKEOVER_VOLUME, &ready2, &ready2_rev)?;
    expect(TAKEOVER_MINOR, &minor2, &minor2_rev)?;
    expect(TAKEOVER_PORT, &port2, &port2_rev)
}

/// Runs [`pair_takeover`] through `s` on its fixed keys. Any lookup other
/// than `Found` fails a read; a reused key fails its create.
pub fn concurrent_takeover<S: StateStore + Sync>(s: &S) -> Result<(), SlotProbeFailed> {
    pair_takeover(
        |key, record| s.create(key, record),
        |key, record, expected| s.update(key, record, expected),
        |key| match s.get(key) {
            Ok(Lookup::Found { record, revision }) => Some((record, revision)),
            _ => None,
        },
    )
}

/// Why [`Mirror::sync`] did not converge.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SyncError {
    /// The backend could not answer. Retry later.
    Unavailable,
    /// The relist or page budget ran out. The cache is empty.
    Exhausted,
}

/// Reference list-then-watch consumer. Its contents are hints only.
///
/// On `Gap` or `Expired` it drops the whole cache before relisting, so a
/// failed recovery leaves nothing stale behind.
#[derive(Debug)]
pub struct Mirror {
    prefix: String,
    token: Option<WatchToken>,
    max_relists: usize,
    max_pages: usize,
    /// Cached records and revisions by key.
    pub entries: BTreeMap<String, (Vec<u8>, Revision)>,
    /// Number of relists started, for observing recovery.
    pub relists: u64,
}

impl Mirror {
    /// Creates an empty mirror with bounded recovery budgets per sync.
    pub fn new(prefix: &str, max_relists: usize, max_pages: usize) -> Self {
        Self {
            prefix: prefix.to_owned(),
            token: None,
            max_relists,
            max_pages,
            entries: BTreeMap::new(),
            relists: 0,
        }
    }

    /// Applies pending changes, relisting on gaps within the budget.
    pub fn sync<S: StateStore + ?Sized>(&mut self, s: &S) -> Result<(), SyncError> {
        if let Some(token) = &self.token {
            match s.watch(&self.prefix, token) {
                Ok(changes) => {
                    for key in changes.dirty {
                        match s.get(&key).map_err(|_| SyncError::Unavailable)? {
                            Lookup::Found { record, revision } => {
                                self.entries.insert(key, (record, revision));
                            }
                            Lookup::Absent => {
                                self.entries.remove(&key);
                            }
                        }
                    }
                    self.token = Some(changes.token);
                    return Ok(());
                }
                Err(WatchError::Unavailable) => return Err(SyncError::Unavailable),
                Err(WatchError::Gap) => {}
            }
        }
        for _ in 0..=self.max_relists {
            match self.relist(s) {
                Ok(true) => return Ok(()),
                Ok(false) => {}
                Err(e) => return Err(e),
            }
        }
        Err(SyncError::Exhausted)
    }

    /// Returns `Ok(false)` when a cursor expired and a retry is worthwhile.
    fn relist<S: StateStore + ?Sized>(&mut self, s: &S) -> Result<bool, SyncError> {
        self.entries.clear();
        self.token = None;
        self.relists += 1;
        let result = self.fill(s);
        if !matches!(result, Ok(true)) {
            self.entries.clear();
            self.token = None;
        }
        result
    }

    fn fill<S: StateStore + ?Sized>(&mut self, s: &S) -> Result<bool, SyncError> {
        let mut cursor: Option<Cursor> = None;
        let mut token = None;
        for _ in 0..self.max_pages {
            let page = match s.list(&self.prefix, cursor.as_ref()) {
                Ok(page) => page,
                Err(ListError::Expired) => return Ok(false),
                Err(ListError::Unavailable) => return Err(SyncError::Unavailable),
            };
            if cursor.is_none() {
                token = Some(page.token.ok_or(SyncError::Exhausted)?);
            }
            for item in page.items {
                self.entries.insert(item.key, (item.record, item.revision));
            }
            match page.next {
                Some(next) => cursor = Some(next),
                None => {
                    self.token = token;
                    return Ok(true);
                }
            }
        }
        Err(SyncError::Exhausted)
    }
}

#[cfg(test)]
mod takeover_tests {
    use std::sync::Mutex;

    use super::*;
    use crate::memory::MemoryStore;

    fn read(s: &MemoryStore, key: &str) -> (Vec<u8>, Revision) {
        match s.get(key) {
            Ok(Lookup::Found { record, revision }) => (record, revision),
            other => panic!("unexpected {other:?}"),
        }
    }

    /// Runs the probe on `s` with `hook` wrapping each update; records the
    /// sent update payloads in order.
    fn run(
        s: &MemoryStore,
        hook: impl Fn(&str, &[u8], &Revision) -> Result<Revision, WriteError> + Sync,
    ) -> (Result<(), SlotProbeFailed>, Vec<Vec<u8>>) {
        let sent = Mutex::new(Vec::new());
        let result = pair_takeover(
            |k, r| s.create(k, r),
            |k, r, e| {
                sent.lock().unwrap().push(r.to_vec());
                hook(k, r, e)
            },
            |k| match s.get(k) {
                Ok(Lookup::Found { record, revision }) => Some((record, revision)),
                _ => None,
            },
        );
        (result, sent.into_inner().unwrap())
    }

    #[test]
    fn memory_store_passes_takeover_then_refuses_reuse() {
        let s = MemoryStore::default();
        assert_eq!(concurrent_takeover(&s), Ok(()));
        assert_eq!(read(&s, TAKEOVER_VOLUME).0, takeover_volume(2, "ready"));
        assert_eq!(read(&s, TAKEOVER_MINOR).0, takeover_hold("minor", 2));
        assert_eq!(read(&s, TAKEOVER_PORT).0, takeover_hold("port", 2));
        let before: Vec<_> = [TAKEOVER_VOLUME, TAKEOVER_MINOR, TAKEOVER_PORT]
            .iter()
            .map(|k| read(&s, k))
            .collect();
        let creates = Mutex::new(0usize);
        let result = pair_takeover(
            |k, r| {
                *creates.lock().unwrap() += 1;
                s.create(k, r)
            },
            |_, _, _| panic!("no update after refused create"),
            |_| panic!("no read after refused create"),
        );
        assert_eq!(result, Err(SlotProbeFailed));
        assert_eq!(*creates.lock().unwrap(), 1);
        let after: Vec<_> = [TAKEOVER_VOLUME, TAKEOVER_MINOR, TAKEOVER_PORT]
            .iter()
            .map(|k| read(&s, k))
            .collect();
        assert_eq!(before, after);
    }

    #[test]
    fn accepted_stale_publisher_fails_before_adoption() {
        let s = MemoryStore::default();
        let stale = takeover_volume(1, "ready");
        let (result, sent) = run(&s, |k, r, e| {
            if r == stale.as_slice() {
                return Ok(Revision::from_bytes(vec![0xAB]));
            }
            s.update(k, r, e)
        });
        assert_eq!(result, Err(SlotProbeFailed));
        assert_eq!(sent.last().unwrap(), &stale);
        assert_eq!(read(&s, TAKEOVER_MINOR).0, takeover_hold("minor", 1));
        assert_eq!(read(&s, TAKEOVER_PORT).0, takeover_hold("port", 1));
        assert_eq!(read(&s, TAKEOVER_VOLUME).0, takeover_volume(2, "pending"));
    }

    #[test]
    fn applied_adoption_lost_reply_fails_without_further_writes() {
        let s = MemoryStore::default();
        let minor2 = takeover_hold("minor", 2);
        let (result, sent) = run(&s, |k, r, e| {
            let applied = s.update(k, r, e);
            if r == minor2.as_slice() {
                assert!(applied.is_ok());
                return Err(WriteError::Ambiguous);
            }
            applied
        });
        assert_eq!(result, Err(SlotProbeFailed));
        assert_eq!(sent.last().unwrap(), &minor2);
        assert_eq!(read(&s, TAKEOVER_MINOR).0, minor2);
        assert_eq!(read(&s, TAKEOVER_PORT).0, takeover_hold("port", 1));
        assert_eq!(read(&s, TAKEOVER_VOLUME).0, takeover_volume(2, "pending"));
    }

    #[test]
    fn changed_hold_before_ready_blocks_publication() {
        let s = MemoryStore::default();
        let port2 = takeover_hold("port", 2);
        let (result, sent) = run(&s, |k, r, e| {
            let applied = s.update(k, r, e);
            if r == port2.as_slice() {
                // An intruder rewrites the adopted minor after adoption.
                let (_, current) = read(&s, TAKEOVER_MINOR);
                s.update(TAKEOVER_MINOR, b"slot:minor:intruder", &current)
                    .expect("intruder write");
            }
            applied
        });
        assert_eq!(result, Err(SlotProbeFailed));
        assert!(!sent.contains(&takeover_volume(2, "ready")));
        assert_eq!(read(&s, TAKEOVER_VOLUME).0, takeover_volume(2, "pending"));
    }

    #[test]
    fn sweeper_winning_before_port_adoption_strands_minor() {
        let s = MemoryStore::default();
        let port2 = takeover_hold("port", 2);
        let (result, sent) = run(&s, |k, r, e| {
            if r == port2.as_slice() {
                // The sweeper frees the port from held1 first.
                s.update(TAKEOVER_PORT, TAKEOVER_PORT_FREE, e)
                    .expect("sweeper wins");
            }
            s.update(k, r, e)
        });
        assert_eq!(result, Err(SlotProbeFailed));
        assert_eq!(sent.last().unwrap(), &port2);
        assert!(!sent.contains(&takeover_volume(2, "ready")));
        assert_eq!(read(&s, TAKEOVER_VOLUME).0, takeover_volume(2, "pending"));
        assert_eq!(read(&s, TAKEOVER_MINOR).0, takeover_hold("minor", 2));
        assert_eq!(read(&s, TAKEOVER_PORT).0, TAKEOVER_PORT_FREE);
    }
}

#[cfg(test)]
mod probe_tests {
    use std::cell::{Cell, RefCell};

    use super::*;
    use crate::memory::MemoryStore;
    use crate::{Changes, Page};

    const P: &str = "probe/";

    fn rev(n: u8) -> Revision {
        Revision::from_bytes(vec![n])
    }

    /// Scripted revisions: create returns rev(0), the i-th same-byte update
    /// returns `assign(i)`, stale updates return `stale(i)`, `get` returns
    /// `last`. Returns the result and the number of calls made.
    fn revisions_with(
        assign: impl Fn(u8) -> Revision,
        stale: impl Fn(usize) -> Result<Revision, WriteError>,
        last: Option<(Vec<u8>, Revision)>,
    ) -> (Result<(), SlotProbeFailed>, usize) {
        let calls = Cell::new(0usize);
        let n = Cell::new(0u8);
        let s = Cell::new(0usize);
        let result = revisions_probe(
            P,
            |_, _| {
                calls.set(calls.get() + 1);
                Ok(rev(0))
            },
            |_, record, _| {
                calls.set(calls.get() + 1);
                if record == b"same" {
                    n.set(n.get() + 1);
                    Ok(assign(n.get()))
                } else {
                    s.set(s.get() + 1);
                    stale(s.get())
                }
            },
            |_| {
                calls.set(calls.get() + 1);
                last.clone()
            },
        );
        (result, calls.get())
    }

    fn good() -> Option<(Vec<u8>, Revision)> {
        Some((b"same".to_vec(), rev(8)))
    }

    #[test]
    fn revisions_probe_passes_on_memory_store() {
        let s = MemoryStore::default();
        revisions_are_fresh(&s, P);
    }

    #[test]
    fn revisions_probe_scripted_positive() {
        let r = revisions_with(rev, |_| Err(WriteError::Conflict), good());
        assert_eq!(r, (Ok(()), 1 + 8 + 8 + 1));
    }

    #[test]
    fn revisions_probe_rejects_reuse() {
        // Adjacent reuse and non-adjacent reuse of the create revision.
        for bad in [3u8, 0] {
            let (r, calls) = revisions_with(
                |i| if i == 5 { rev(bad) } else { rev(i) },
                |_| Err(WriteError::Conflict),
                good(),
            );
            assert_eq!((r, calls), (Err(SlotProbeFailed), 1 + 5));
        }
        let (r, _) = revisions_with(
            |i| if i == 4 { rev(3) } else { rev(i) },
            |_| Err(WriteError::Conflict),
            good(),
        );
        assert_eq!(r, Err(SlotProbeFailed));
    }

    #[test]
    fn revisions_probe_requires_exact_conflict() {
        for bad in [
            Ok(rev(99)),
            Err(WriteError::Ambiguous),
            Err(WriteError::TooLarge),
        ] {
            for at in 1..=8 {
                let bad = bad.clone();
                let (r, calls) = revisions_with(
                    rev,
                    |i| {
                        if i == at {
                            bad.clone()
                        } else {
                            Err(WriteError::Conflict)
                        }
                    },
                    good(),
                );
                assert_eq!((r, calls), (Err(SlotProbeFailed), 1 + 8 + at));
            }
        }
    }

    #[test]
    fn revisions_probe_requires_latest_readback() {
        for last in [
            None,
            Some((b"same".to_vec(), rev(7))),
            Some((b"same".to_vec(), rev(0))),
            Some((b"late".to_vec(), rev(8))),
        ] {
            let r = revisions_with(rev, |_| Err(WriteError::Conflict), last);
            assert_eq!(r, (Err(SlotProbeFailed), 18));
        }
    }

    #[test]
    fn revisions_probe_write_failure_stops() {
        let (r, calls) = revisions_with(|_| rev(1), |_| Err(WriteError::Conflict), good());
        assert_eq!((r, calls), (Err(SlotProbeFailed), 3));
        let r = revisions_probe(
            P,
            |_, _| Err(WriteError::Ambiguous),
            |_, _, _| panic!("no update after failed create"),
            |_| panic!("no get"),
        );
        assert_eq!(r, Err(SlotProbeFailed));
    }

    /// Scripted create/get/update: replies in order, returns result and log.
    fn cgu_with(
        creates: [Result<Revision, WriteError>; 2],
        upd: Result<Revision, WriteError>,
        gets: [Option<(Vec<u8>, Revision)>; 2],
    ) -> (Result<Revision, SlotProbeFailed>, Vec<String>) {
        let log = RefCell::new(Vec::new());
        let creates = RefCell::new(creates.into_iter());
        let gets = RefCell::new(gets.into_iter());
        let result = create_get_update_probe(
            P,
            |key, record| {
                log.borrow_mut()
                    .push(format!("create {key} {}", String::from_utf8_lossy(record)));
                creates.borrow_mut().next().expect("unscripted create")
            },
            |key, record, expected| {
                log.borrow_mut().push(format!(
                    "update {key} {} {:?}",
                    String::from_utf8_lossy(record),
                    expected.as_bytes()
                ));
                upd.clone()
            },
            |key| {
                log.borrow_mut().push(format!("get {key}"));
                gets.borrow_mut().next().flatten()
            },
        );
        (result, log.into_inner())
    }

    fn at(record: &[u8], n: u8) -> Option<(Vec<u8>, Revision)> {
        Some((record.to_vec(), rev(n)))
    }

    #[test]
    fn create_get_update_passes_on_memory_store() {
        create_get_update(&MemoryStore::default(), P);
    }

    #[test]
    fn create_get_update_probe_scripted_sequence() {
        let (r, log) = cgu_with(
            [Ok(rev(1)), Err(WriteError::Conflict)],
            Ok(rev(2)),
            [at(b"one", 1), at(b"two", 2)],
        );
        assert_eq!(r, Ok(rev(1)));
        assert_eq!(
            log,
            [
                "create probe/a one",
                "get probe/a",
                "create probe/a again",
                "update probe/a two [1]",
                "get probe/a",
            ]
        );
    }

    #[test]
    fn create_get_update_probe_fails_closed() {
        let ok = || [Ok(rev(1)), Err(WriteError::Conflict)];
        let good = || [at(b"one", 1), at(b"two", 2)];
        let cases: Vec<(_, _, _, usize)> = vec![
            (
                [Err(WriteError::Ambiguous), Ok(rev(9))],
                Ok(rev(2)),
                good(),
                1,
            ),
            (
                [Err(WriteError::Conflict), Ok(rev(9))],
                Ok(rev(2)),
                good(),
                1,
            ),
            (ok(), Ok(rev(2)), [None, at(b"two", 2)], 2),
            (ok(), Ok(rev(2)), [at(b"one", 2), at(b"two", 2)], 2),
            (ok(), Ok(rev(2)), [at(b"uno", 1), at(b"two", 2)], 2),
            // Duplicate create accepted, ambiguous or otherwise failed.
            ([Ok(rev(1)), Ok(rev(3))], Ok(rev(2)), good(), 3),
            (
                [Ok(rev(1)), Err(WriteError::Ambiguous)],
                Ok(rev(2)),
                good(),
                3,
            ),
            (
                [Ok(rev(1)), Err(WriteError::TooLarge)],
                Ok(rev(2)),
                good(),
                3,
            ),
            // Lost update reply, conflict or reused revision.
            (ok(), Err(WriteError::Ambiguous), good(), 4),
            (ok(), Err(WriteError::Conflict), good(), 4),
            (ok(), Ok(rev(1)), good(), 4),
            (ok(), Ok(rev(2)), [at(b"one", 1), None], 5),
            (ok(), Ok(rev(2)), [at(b"one", 1), at(b"two", 1)], 5),
            (ok(), Ok(rev(2)), [at(b"one", 1), at(b"one", 2)], 5),
        ];
        for (c, u, g, calls) in cases {
            let (r, log) = cgu_with(c, u, g);
            assert_eq!((r, log.len()), (Err(SlotProbeFailed), calls));
        }
    }

    /// The StateStore wrapper keeps its exact initial and final absence checks.
    #[test]
    fn create_get_update_requires_absent() {
        for seed in ["a", "missing"] {
            let s = MemoryStore::default();
            s.create(&format!("{P}{seed}"), b"x").expect("seed");
            let r =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| create_get_update(&s, P)));
            assert!(r.is_err(), "{seed}");
        }
    }

    #[test]
    fn size_probe_passes_on_memory_store() {
        record_size_limit(&MemoryStore::default(), P);
    }

    /// Scripted size probe: `over_create`, `max_create`, `over_update` and
    /// the two `get` replies in order. Returns result and the call log.
    fn size_with(
        over_create: Result<Revision, WriteError>,
        max_create: Result<Revision, WriteError>,
        over_update: Result<Revision, WriteError>,
        gets: [Option<(Vec<u8>, Revision)>; 2],
        after: Result<(), SlotProbeFailed>,
    ) -> (Result<(), SlotProbeFailed>, Vec<String>) {
        let log = RefCell::new(Vec::new());
        let gets = RefCell::new(gets.into_iter());
        let result = size_probe(
            P,
            |key, record| {
                log.borrow_mut()
                    .push(format!("create {key} {}", record.len()));
                if record.len() > MAX_RECORD_BYTES {
                    over_create.clone()
                } else {
                    max_create.clone()
                }
            },
            |key, record, _| {
                log.borrow_mut()
                    .push(format!("update {key} {}", record.len()));
                over_update.clone()
            },
            |key| {
                log.borrow_mut().push(format!("get {key}"));
                gets.borrow_mut().next().flatten()
            },
            |key| {
                log.borrow_mut().push(format!("after {key}"));
                after
            },
        );
        (result, log.into_inner())
    }

    fn max_bytes() -> Vec<u8> {
        (0..MAX_RECORD_BYTES).map(|i| (i % 251) as u8).collect()
    }

    fn max_at(n: u8) -> Option<(Vec<u8>, Revision)> {
        Some((max_bytes(), rev(n)))
    }

    #[test]
    fn size_probe_scripted_sequence() {
        let (r, log) = size_with(
            Err(WriteError::TooLarge),
            Ok(rev(1)),
            Err(WriteError::TooLarge),
            [max_at(1), max_at(1)],
            Ok(()),
        );
        assert_eq!(r, Ok(()));
        assert_eq!(
            log,
            [
                "create probe/over 8193",
                "after probe/over",
                "create probe/big 8192",
                "get probe/big",
                "update probe/big 8193",
                "get probe/big",
            ]
        );
    }

    #[test]
    fn size_probe_fails_closed() {
        let too = || Err(WriteError::TooLarge);
        let cases = vec![
            (
                Ok(rev(1)),
                Ok(rev(1)),
                too(),
                [max_at(1), max_at(1)],
                Ok(()),
                1,
            ),
            (
                Err(WriteError::Ambiguous),
                Ok(rev(1)),
                too(),
                [max_at(1), max_at(1)],
                Ok(()),
                1,
            ),
            (
                too(),
                Ok(rev(1)),
                too(),
                [max_at(1), max_at(1)],
                Err(SlotProbeFailed),
                2,
            ),
            (
                too(),
                Err(WriteError::Ambiguous),
                too(),
                [max_at(1), max_at(1)],
                Ok(()),
                3,
            ),
            (too(), Ok(rev(1)), too(), [None, max_at(1)], Ok(()), 4),
            (too(), Ok(rev(1)), too(), [max_at(2), max_at(1)], Ok(()), 4),
            (
                too(),
                Ok(rev(1)),
                Ok(rev(2)),
                [max_at(1), max_at(1)],
                Ok(()),
                5,
            ),
            (
                too(),
                Ok(rev(1)),
                Err(WriteError::Conflict),
                [max_at(1), max_at(1)],
                Ok(()),
                5,
            ),
            (too(), Ok(rev(1)), too(), [max_at(1), None], Ok(()), 6),
            (too(), Ok(rev(1)), too(), [max_at(1), max_at(2)], Ok(()), 6),
            (
                too(),
                Ok(rev(1)),
                too(),
                [max_at(1), Some((vec![7; 8], rev(1)))],
                Ok(()),
                6,
            ),
        ];
        for (oc, mc, ou, gets, after, calls) in cases {
            let (r, log) = size_with(oc, mc, ou, gets, after);
            assert_eq!((r, log.len()), (Err(SlotProbeFailed), calls));
        }
    }

    /// The StateStore wrapper still requires exactly `Lookup::Absent` after
    /// the oversized create.
    #[test]
    fn record_size_limit_requires_absent() {
        let s = MemoryStore::default();
        s.create(&format!("{P}over"), b"x").expect("seed");
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| record_size_limit(&s, P)));
        assert!(r.is_err());
    }

    fn pages_with(s: &MemoryStore, edit: impl Fn(usize, &mut Page)) -> Result<(), SlotProbeFailed> {
        let calls = Cell::new(0);
        pages_probe(
            P,
            |k, r| s.create(k, r).ok(),
            |c| {
                let n = calls.get();
                calls.set(n + 1);
                let mut page = s.list(P, c).ok()?;
                edit(n, &mut page);
                Some(page)
            },
        )
    }

    #[test]
    fn memory_store_passes_probes() {
        assert_eq!(pages_with(&MemoryStore::default(), |_, _| {}), Ok(()));
        let s = MemoryStore::default();
        assert_eq!(
            handoff_probe(
                P,
                |k, r| s.create(k, r).ok(),
                |k, r, e| s.update(k, r, e).ok(),
                |c| s.list(P, c).ok(),
                |t| s.watch(P, t).ok(),
            ),
            Ok(())
        );
    }

    #[test]
    fn broken_pages_fail() {
        let s = MemoryStore::default();
        // Interrupted: the second page is lost.
        let interrupted = Cell::new(0);
        let result = pages_probe(
            P,
            |k, r| s.create(k, r).ok(),
            |c| {
                interrupted.set(interrupted.get() + 1);
                if c.is_some() { None } else { s.list(P, c).ok() }
            },
        );
        assert_eq!(result, Err(SlotProbeFailed));
        assert_eq!(interrupted.get(), 2);
        // Missing first token, repeated token, dropped item, wrong record,
        // sibling leak and early termination.
        let bad: [fn(usize, &mut Page); 6] = [
            |n, p| {
                if n == 0 {
                    p.token = None
                }
            },
            |n, p| {
                if n == 1 {
                    p.token = Some(WatchToken::from_bytes(vec![1]))
                }
            },
            |n, p| {
                if n == 1 {
                    p.items.pop();
                }
            },
            |n, p| {
                if n == 0 {
                    p.items[0].record = b"x".to_vec()
                }
            },
            |n, p| {
                if p.next.is_none() && n > 0 {
                    let mut extra = p.items[0].clone();
                    extra.key = "probe-outside".into();
                    extra.record = extra.key.clone().into_bytes();
                    p.items.push(extra);
                }
            },
            |_, p| p.next = None,
        ];
        for edit in bad {
            assert_eq!(
                pages_with(&MemoryStore::default(), edit),
                Err(SlotProbeFailed)
            );
        }
    }

    #[test]
    fn refused_write_fails_before_list() {
        let s = MemoryStore::default();
        s.create("probe/k00000", b"pre").expect("preexisting");
        let listed = Cell::new(false);
        let result = pages_probe(
            P,
            |k, r| s.create(k, r).ok(),
            |_| {
                listed.set(true);
                None
            },
        );
        assert_eq!(result, Err(SlotProbeFailed));
        assert!(!listed.get());
    }

    fn handoff_with(
        update_ok: bool,
        edit: impl Fn(usize, &mut Changes),
        drop_token: bool,
    ) -> (Result<(), SlotProbeFailed>, usize) {
        let s = MemoryStore::default();
        let watches = Cell::new(0);
        let result = handoff_probe(
            P,
            |k, r| s.create(k, r).ok(),
            |k, r, e| {
                if update_ok {
                    s.update(k, r, e).ok()
                } else {
                    None
                }
            },
            |c| {
                let mut page = s.list(P, c).ok()?;
                if drop_token {
                    page.token = None;
                }
                Some(page)
            },
            |t| {
                let n = watches.get();
                watches.set(n + 1);
                let mut changes = s.watch(P, t).ok()?;
                edit(n, &mut changes);
                Some(changes)
            },
        );
        (result, watches.get())
    }

    #[test]
    fn broken_watch_fails() {
        // Missing token or failed CAS: no watch at all.
        assert_eq!(
            handoff_with(true, |_, _| {}, true),
            (Err(SlotProbeFailed), 0)
        );
        assert_eq!(
            handoff_with(false, |_, _| {}, false),
            (Err(SlotProbeFailed), 0)
        );
        // Stale first watch: stops without a second watch.
        let stale = |n: usize, c: &mut Changes| {
            if n == 0 {
                c.dirty.retain(|k| k != "probe/b");
            }
        };
        assert_eq!(handoff_with(true, stale, false), (Err(SlotProbeFailed), 1));
        // Sibling reported by the next poll.
        let leak = |n: usize, c: &mut Changes| {
            if n == 1 {
                c.dirty.push("probe-outside".into());
            }
        };
        assert_eq!(handoff_with(true, leak, false), (Err(SlotProbeFailed), 2));
    }
}

#[cfg(test)]
mod slot_race_tests {
    use std::sync::Mutex;

    use super::*;
    use crate::memory::{Fault, MemoryStore};

    #[test]
    fn memory_store_passes_concurrent_slot() {
        let s = MemoryStore::default();
        assert_eq!(concurrent_slot(&s, "scratch/slots/minor/1000"), Ok(()));
        // A second invocation on the same key sees it preexisting and fails.
        assert_eq!(
            concurrent_slot(&s, "scratch/slots/minor/1000"),
            Err(SlotProbeFailed)
        );
    }

    #[test]
    fn ambiguous_contender_fails_without_follow_up() {
        let s = MemoryStore::default();
        let key = "scratch/slots/minor/1000";
        let free = s.create(key, b"free").expect("create");
        s.inject(Fault::AmbiguousApplied);
        let calls = Mutex::new(0usize);
        let mut read = false;
        let result = single_slot_race(
            &free,
            |r, e| {
                *calls.lock().unwrap() += 1;
                s.update(key, r, e)
            },
            || {
                read = true;
                None
            },
        );
        assert_eq!(result, Err(SlotProbeFailed));
        assert_eq!(*calls.lock().unwrap(), SLOT_RACE_CONTENDERS);
        assert!(!read);
    }

    #[test]
    fn wrong_readback_fails() {
        let s = MemoryStore::default();
        let key = "k";
        let free = s.create(key, b"free").expect("create");
        let wrong_bytes = single_slot_race(
            &free,
            |r, e| s.update(key, r, e),
            || match s.get(key) {
                Ok(Lookup::Found { revision, .. }) => Some((b"held:9".to_vec(), revision)),
                _ => None,
            },
        );
        assert_eq!(wrong_bytes, Err(SlotProbeFailed));

        let s = MemoryStore::default();
        let free = s.create(key, b"free").expect("create");
        let wrong_revision = single_slot_race(
            &free,
            |r, e| s.update(key, r, e),
            || match s.get(key) {
                Ok(Lookup::Found { record, .. }) => Some((record, free.clone())),
                _ => None,
            },
        );
        assert_eq!(wrong_revision, Err(SlotProbeFailed));

        let s = MemoryStore::default();
        let free = s.create(key, b"free").expect("create");
        assert_eq!(
            single_slot_race(&free, |r, e| s.update(key, r, e), || None),
            Err(SlotProbeFailed)
        );
    }

    /// Scripted outcomes by call order; the stale check is call 8.
    fn scripted(
        wins: &'static [usize],
    ) -> impl Fn(&[u8], &Revision) -> Result<Revision, WriteError> + Sync {
        let n = Mutex::new(0usize);
        move |_, _| {
            let mut n = n.lock().unwrap();
            let i = *n;
            *n += 1;
            if wins.contains(&i) {
                Ok(Revision::from_bytes(vec![1, i as u8]))
            } else {
                Err(WriteError::Conflict)
            }
        }
    }

    #[test]
    fn memory_store_passes_concurrent_pair_then_refuses_reuse() {
        let s = MemoryStore::default();
        assert_eq!(concurrent_pair(&s), Ok(()));
        let ready: Vec<bool> = PAIR_VOLUMES
            .iter()
            .map(|k| match s.get(k) {
                Ok(Lookup::Found { record, .. }) => record.ends_with(b"state=ready"),
                other => panic!("unexpected {other:?}"),
            })
            .collect();
        assert_eq!(ready.iter().filter(|r| **r).count(), 1);
        assert_eq!(concurrent_pair(&s), Err(SlotProbeFailed));
    }

    fn found_pair(s: &MemoryStore, key: &str) -> Option<(Vec<u8>, Revision)> {
        match s.get(key) {
            Ok(Lookup::Found { record, revision }) => Some((record, revision)),
            _ => None,
        }
    }

    #[test]
    fn lost_port_acknowledgement_fails_without_further_writes() {
        let s = MemoryStore::default();
        let writes = Mutex::new(Vec::<String>::new());
        let reads = Mutex::new(0usize);
        let result = pair_race(
            |k, r| s.create(k, r),
            |k, r, e| {
                writes.lock().unwrap().push(k.to_owned());
                let applied = s.update(k, r, e);
                if k == PAIR_PORT {
                    assert!(applied.is_ok());
                    return Err(WriteError::Ambiguous);
                }
                applied
            },
            |k| {
                *reads.lock().unwrap() += 1;
                found_pair(&s, k)
            },
        );
        assert_eq!(result, Err(SlotProbeFailed));
        let writes = writes.into_inner().unwrap();
        assert_eq!(writes.len(), 3);
        assert_eq!(writes.last().unwrap(), PAIR_PORT);
        assert_eq!(*reads.lock().unwrap(), 0);
        for k in PAIR_VOLUMES {
            assert!(found_pair(&s, k).unwrap().0.ends_with(b"state=pending"));
        }
    }

    fn stale_read_blocks_ready(stale: &'static str) {
        let s = MemoryStore::default();
        let volume_writes = Mutex::new(0usize);
        let result = pair_race(
            |k, r| s.create(k, r),
            |k, r, e| {
                if k.starts_with("volumes/") {
                    *volume_writes.lock().unwrap() += 1;
                }
                s.update(k, r, e)
            },
            |k| {
                let got = found_pair(&s, k);
                if k == stale || (stale == "volumes/" && k.starts_with(stale)) {
                    // A stale view: right bytes, revision from before.
                    got.map(|(r, _)| (r, Revision::from_bytes(vec![0xEE])))
                } else {
                    got
                }
            },
        );
        assert_eq!(result, Err(SlotProbeFailed));
        assert_eq!(*volume_writes.lock().unwrap(), 0);
        for k in PAIR_VOLUMES {
            assert!(found_pair(&s, k).unwrap().0.ends_with(b"state=pending"));
        }
    }

    #[test]
    fn stale_hold_or_pending_read_blocks_ready() {
        stale_read_blocks_ready(PAIR_MINOR);
        stale_read_blocks_ready(PAIR_PORT);
        stale_read_blocks_ready("volumes/");
    }

    #[test]
    fn double_win_or_unchanged_revision_fails_before_port() {
        let s = MemoryStore::default();
        let ports = Mutex::new(0usize);
        let result = pair_race(
            |k, r| s.create(k, r),
            |k, _, e| {
                if k == PAIR_PORT {
                    *ports.lock().unwrap() += 1;
                }
                Ok(e.clone())
            },
            |k| found_pair(&s, k),
        );
        assert_eq!(result, Err(SlotProbeFailed));
        assert_eq!(*ports.lock().unwrap(), 0);
    }

    #[test]
    fn bad_race_shapes_fail() {
        let free = Revision::from_bytes(vec![0]);
        let any = || Some((Vec::new(), Revision::from_bytes(vec![9])));
        assert_eq!(
            single_slot_race(&free, scripted(&[]), any),
            Err(SlotProbeFailed)
        );
        assert_eq!(
            single_slot_race(&free, scripted(&[0, 1]), any),
            Err(SlotProbeFailed)
        );
        assert_eq!(
            single_slot_race(&free, scripted(&[0, 8]), any),
            Err(SlotProbeFailed)
        );
        let same = |_: &[u8], r: &Revision| Ok(r.clone());
        assert_eq!(single_slot_race(&free, same, any), Err(SlotProbeFailed));
    }
}
