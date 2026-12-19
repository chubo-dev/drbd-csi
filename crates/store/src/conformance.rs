//! Backend-independent conformance checks and a reference cache consumer.
//!
//! Each check panics on violation. Run them against a fresh store, or a
//! never-deleted scratch prefix ending in `/`, from any backend's tests.

use std::collections::BTreeMap;

use crate::{
    Cursor, ListError, Lookup, MAX_PAGE_ITEMS, MAX_RECORD_BYTES, Revision, StateStore, WatchError,
    WatchToken, WriteError,
};

/// Runs every check, each on a store from `fresh`, under `prefix`.
pub fn run_all<S: StateStore>(mut fresh: impl FnMut() -> S, prefix: &str) {
    create_get_update(&fresh(), prefix);
    revisions_are_fresh(&fresh(), prefix);
    record_size_limit(&fresh(), prefix);
    list_pages_every_key(&fresh(), prefix);
    snapshot_to_watch_handoff(&fresh(), prefix);
    foreign_positions_rejected(&fresh(), prefix);
}

fn found<S: StateStore + ?Sized>(s: &S, key: &str) -> (Vec<u8>, Revision) {
    match s.get(key) {
        Ok(Lookup::Found { record, revision }) => (record, revision),
        other => panic!("expected {key} found, got {other:?}"),
    }
}

/// Create-if-absent, authoritative get and compare-and-swap update.
pub fn create_get_update<S: StateStore + ?Sized>(s: &S, prefix: &str) {
    let key = format!("{prefix}a");
    assert_eq!(s.get(&key), Ok(Lookup::Absent));
    let r1 = s.create(&key, b"one").expect("create");
    assert_eq!(found(s, &key), (b"one".to_vec(), r1.clone()));
    assert_eq!(s.create(&key, b"again"), Err(WriteError::Conflict));
    let r2 = s.update(&key, b"two", &r1).expect("update");
    assert_eq!(found(s, &key), (b"two".to_vec(), r2));
    let missing = format!("{prefix}missing");
    assert_eq!(s.update(&missing, b"x", &r1), Err(WriteError::Conflict));
    assert_eq!(s.get(&missing), Ok(Lookup::Absent));
}

/// Identical bytes still produce a new revision, and old revisions never
/// match again.
pub fn revisions_are_fresh<S: StateStore + ?Sized>(s: &S, prefix: &str) {
    let key = format!("{prefix}a");
    let mut seen = vec![s.create(&key, b"same").expect("create")];
    for _ in 0..8 {
        let last = seen.last().expect("nonempty").clone();
        let next = s.update(&key, b"same", &last).expect("update");
        assert!(!seen.contains(&next), "revision repeated");
        seen.push(next);
    }
    for stale in &seen[..seen.len() - 1] {
        assert_eq!(s.update(&key, b"late", stale), Err(WriteError::Conflict));
    }
    assert_eq!(found(s, &key).0, b"same");
}

/// Records of exactly 8 KiB round-trip; larger ones write nothing.
pub fn record_size_limit<S: StateStore + ?Sized>(s: &S, prefix: &str) {
    let key = format!("{prefix}big");
    let max: Vec<u8> = (0..MAX_RECORD_BYTES).map(|i| (i % 251) as u8).collect();
    let over = vec![7u8; MAX_RECORD_BYTES + 1];
    let other = format!("{prefix}over");
    assert_eq!(s.create(&other, &over), Err(WriteError::TooLarge));
    assert_eq!(s.get(&other), Ok(Lookup::Absent));
    let rev = s.create(&key, &max).expect("8 KiB create");
    assert_eq!(found(s, &key), (max.clone(), rev.clone()));
    assert_eq!(s.update(&key, &over, &rev), Err(WriteError::TooLarge));
    assert_eq!(found(s, &key), (max, rev));
}

/// Paging returns every key under the prefix exactly once, in order, in
/// pages of at most [`MAX_PAGE_ITEMS`]. `prefix` must end in `/`.
pub fn list_pages_every_key<S: StateStore + ?Sized>(s: &S, prefix: &str) {
    let n = 2 * MAX_PAGE_ITEMS + 1;
    let mut want: Vec<String> = (0..n).map(|i| format!("{prefix}k{i:05}")).collect();
    for key in &want {
        s.create(key, key.as_bytes()).expect("create");
    }
    let outside = format!("{}~outside", prefix.trim_end_matches('/'));
    s.create(&outside, b"x").expect("create outside");
    want.sort();
    let mut got = Vec::new();
    let mut cursor: Option<Cursor> = None;
    for page_no in 0.. {
        assert!(page_no <= n, "paging did not terminate");
        let page = s.list(prefix, cursor.as_ref()).expect("list");
        assert!(page.items.len() <= MAX_PAGE_ITEMS);
        assert_eq!(
            page.token.is_some(),
            page_no == 0,
            "token on first page only"
        );
        for item in page.items {
            assert_eq!(item.record, item.key.as_bytes());
            got.push(item.key);
        }
        match page.next {
            Some(next) => cursor = Some(next),
            None => break,
        }
    }
    assert_eq!(got, want);
}

/// Changes made after the first page are reported by a watch from its token.
pub fn snapshot_to_watch_handoff<S: StateStore + ?Sized>(s: &S, prefix: &str) {
    let a = format!("{prefix}a");
    let b = format!("{prefix}b");
    let ra = s.create(&a, b"a1").expect("create");
    let page = s.list(prefix, None).expect("list");
    let token = page.token.expect("first page token");
    s.update(&a, b"a2", &ra).expect("update");
    s.create(&b, b"b1").expect("create");
    let changes = s.watch(prefix, &token).expect("watch");
    assert!(changes.dirty.contains(&a) && changes.dirty.contains(&b));
    let outside = format!("{}~outside", prefix.trim_end_matches('/'));
    s.create(&outside, b"x").expect("create outside");
    let later = s.watch(prefix, &changes.token).expect("watch");
    assert!(!later.dirty.contains(&outside));
}

/// Tokens and cursors the backend never issued are refused.
pub fn foreign_positions_rejected<S: StateStore + ?Sized>(s: &S, prefix: &str) {
    s.create(&format!("{prefix}a"), b"a").expect("create");
    let junk = b"not-a-position".to_vec();
    assert_eq!(
        s.watch(prefix, &WatchToken::from_bytes(junk.clone())),
        Err(WatchError::Gap)
    );
    assert_eq!(
        s.list(prefix, Some(&Cursor::from_bytes(junk))),
        Err(ListError::Expired)
    );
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
