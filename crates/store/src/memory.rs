//! Bounded deterministic in-memory backend with fault injection.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ops::Bound;
use std::sync::{Mutex, MutexGuard, PoisonError};

use crate::{
    Changes, Cursor, Item, ListError, Lookup, MAX_PAGE_ITEMS, MAX_RECORD_BYTES, Page, Revision,
    StateStore, Unavailable, WatchError, WatchToken, WriteError,
};

const MAX_KEY: usize = 256;
const MAX_FAULTS: usize = 256;

/// Bounds of a [`MemoryStore`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Most keys ever created. Further creates fail with `TooLarge`.
    pub max_keys: usize,
    /// Retained change events. Older tokens and cursors fail after eviction.
    pub max_events: usize,
    /// Items per page, clamped to `1..=MAX_PAGE_ITEMS`.
    pub page_items: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_keys: 16_384,
            max_events: 4_096,
            page_items: MAX_PAGE_ITEMS,
        }
    }
}

/// Injected fault. Faults queue in order; the head is consumed by the first
/// call it applies to and blocks the faults behind it until then.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// Next write applies but reports `Ambiguous`.
    AmbiguousApplied,
    /// Next write is dropped and reports `Ambiguous`.
    AmbiguousNotApplied,
    /// Next write reports `Ambiguous` and is held until
    /// [`MemoryStore::deliver_deferred`], when it applies conditionally.
    AmbiguousDeferred,
    /// Next `get` or `list` reports unavailable.
    ReadUnavailable,
    /// Reject the next continuation page, simulating a lost cursor.
    ExpireCursor,
    /// Next `watch` reports unavailable.
    WatchUnavailable,
    /// Next `watch` returns its dirty keys reversed with a duplicate.
    ReorderHints,
}

#[derive(Debug)]
struct Pending {
    key: String,
    record: Vec<u8>,
    expected: Option<Revision>,
}

#[derive(Debug)]
struct Inner {
    limits: Limits,
    generation: u64,
    seq: u64,
    floor: u64,
    entries: BTreeMap<String, (Vec<u8>, u64)>,
    events: VecDeque<(u64, String)>,
    faults: VecDeque<Fault>,
    deferred: Vec<Pending>,
}

/// Deterministic [`StateStore`] for tests and simulation.
///
/// Revisions come from one global counter, so they never repeat. Tokens and
/// cursors embed a generation that [`MemoryStore::reset_positions`] rotates.
#[derive(Debug)]
pub struct MemoryStore {
    inner: Mutex<Inner>,
}

impl Default for MemoryStore {
    fn default() -> Self {
        Self::new(Limits::default())
    }
}

fn rev(seq: u64) -> Revision {
    Revision::from_bytes(seq.to_be_bytes().to_vec())
}

fn position(generation: u64, seq: u64, tail: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(16 + tail.len());
    v.extend_from_slice(&generation.to_be_bytes());
    v.extend_from_slice(&seq.to_be_bytes());
    v.extend_from_slice(tail);
    v
}

fn split(bytes: &[u8]) -> Option<(u64, u64, &[u8])> {
    let generation = u64::from_be_bytes(bytes.get(..8)?.try_into().ok()?);
    let seq = u64::from_be_bytes(bytes.get(8..16)?.try_into().ok()?);
    Some((generation, seq, &bytes[16..]))
}

impl MemoryStore {
    /// Creates an empty store with the given bounds.
    pub fn new(mut limits: Limits) -> Self {
        limits.page_items = limits.page_items.clamp(1, MAX_PAGE_ITEMS);
        limits.max_events = limits.max_events.max(1);
        Self {
            inner: Mutex::new(Inner {
                limits,
                generation: 0,
                seq: 0,
                floor: 0,
                entries: BTreeMap::new(),
                events: VecDeque::new(),
                faults: VecDeque::new(),
                deferred: Vec::new(),
            }),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Queues a fault.
    ///
    /// Panics if a simulation schedules more than 256 outstanding faults.
    pub fn inject(&self, fault: Fault) {
        let mut inner = self.lock();
        assert!(
            inner.faults.len() + inner.deferred.len() < MAX_FAULTS,
            "simulation fault queue full"
        );
        inner.faults.push_back(fault);
    }

    /// Applies held deferred writes in order and returns how many succeeded.
    pub fn deliver_deferred(&self) -> usize {
        let mut inner = self.lock();
        let pending = std::mem::take(&mut inner.deferred);
        pending
            .into_iter()
            .filter(|p| inner.apply(&p.key, &p.record, p.expected.as_ref()).is_ok())
            .count()
    }

    /// Discards all retained events, as a backend compaction would.
    pub fn compact(&self) {
        let mut inner = self.lock();
        inner.floor = inner.seq;
        inner.events.clear();
    }

    /// Invalidates every issued token and cursor, as after a backend reset.
    /// Revisions keep counting upward.
    pub fn reset_positions(&self) {
        let mut inner = self.lock();
        inner.generation = inner
            .generation
            .checked_add(1)
            .expect("simulation generation exhausted");
    }
}

impl Inner {
    fn take(&mut self, applies: impl Fn(Fault) -> bool) -> Option<Fault> {
        let head = *self.faults.front()?;
        applies(head).then(|| self.faults.pop_front()).flatten()
    }

    fn apply(
        &mut self,
        key: &str,
        record: &[u8],
        expected: Option<&Revision>,
    ) -> Result<Revision, WriteError> {
        match (self.entries.get(key), expected) {
            (Some((_, seq)), Some(want)) if rev(*seq) == *want => {}
            (None, None) if self.entries.len() >= self.limits.max_keys => {
                return Err(WriteError::TooLarge);
            }
            (None, None) => {}
            _ => return Err(WriteError::Conflict),
        }
        self.seq = self
            .seq
            .checked_add(1)
            .expect("simulation sequence exhausted");
        let seq = self.seq;
        self.entries.insert(key.to_owned(), (record.to_vec(), seq));
        self.events.push_back((seq, key.to_owned()));
        while self.events.len() > self.limits.max_events {
            if let Some((evicted, _)) = self.events.pop_front() {
                self.floor = evicted;
            }
        }
        Ok(rev(seq))
    }

    fn write(
        &mut self,
        key: &str,
        record: &[u8],
        expected: Option<&Revision>,
    ) -> Result<Revision, WriteError> {
        if record.len() > MAX_RECORD_BYTES
            || key.len() > MAX_KEY
            || expected.is_some_and(|r| r.as_bytes().len() > MAX_KEY)
        {
            return Err(WriteError::TooLarge);
        }
        let fault = self.take(|f| {
            matches!(
                f,
                Fault::AmbiguousApplied | Fault::AmbiguousNotApplied | Fault::AmbiguousDeferred
            )
        });
        match fault {
            Some(Fault::AmbiguousApplied) => {
                let _ = self.apply(key, record, expected);
                Err(WriteError::Ambiguous)
            }
            Some(Fault::AmbiguousDeferred) => {
                self.deferred.push(Pending {
                    key: key.to_owned(),
                    record: record.to_vec(),
                    expected: expected.cloned(),
                });
                Err(WriteError::Ambiguous)
            }
            Some(_) => Err(WriteError::Ambiguous),
            None => self.apply(key, record, expected),
        }
    }

    /// Decodes a position of this generation still inside retained history.
    fn decode<'a>(&self, bytes: &'a [u8]) -> Option<(u64, &'a [u8])> {
        let (generation, seq, tail) = split(bytes)?;
        (generation == self.generation && self.floor <= seq && seq <= self.seq)
            .then_some((seq, tail))
    }
}

impl StateStore for MemoryStore {
    fn get(&self, key: &str) -> Result<Lookup, Unavailable> {
        let mut inner = self.lock();
        if inner.take(|f| f == Fault::ReadUnavailable).is_some() {
            return Err(Unavailable);
        }
        Ok(match inner.entries.get(key) {
            Some((record, seq)) => Lookup::Found {
                record: record.clone(),
                revision: rev(*seq),
            },
            None => Lookup::Absent,
        })
    }

    fn create(&self, key: &str, record: &[u8]) -> Result<Revision, WriteError> {
        self.lock().write(key, record, None)
    }

    fn update(
        &self,
        key: &str,
        record: &[u8],
        expected: &Revision,
    ) -> Result<Revision, WriteError> {
        self.lock().write(key, record, Some(expected))
    }

    fn list(&self, prefix: &str, cursor: Option<&Cursor>) -> Result<Page, ListError> {
        let mut inner = self.lock();
        if inner.take(|f| f == Fault::ReadUnavailable).is_some() {
            return Err(ListError::Unavailable);
        }
        if prefix.len() > MAX_KEY
            || (cursor.is_some() && inner.take(|f| f == Fault::ExpireCursor).is_some())
        {
            return Err(ListError::Expired);
        }
        let (snapshot, start) = match cursor {
            None => (inner.seq, Bound::Included(prefix.to_owned())),
            Some(c) => {
                let (seq, tail) = inner.decode(c.as_bytes()).ok_or(ListError::Expired)?;
                let tail = tail
                    .strip_prefix(&(prefix.len() as u16).to_be_bytes())
                    .ok_or(ListError::Expired)?;
                let after = std::str::from_utf8(tail).map_err(|_| ListError::Expired)?;
                if after.len() > MAX_KEY
                    || !after.starts_with(prefix)
                    || !inner.entries.contains_key(after)
                {
                    return Err(ListError::Expired);
                }
                (seq, Bound::Excluded(after.to_owned()))
            }
        };
        let limit = inner.limits.page_items;
        let mut matching = inner
            .entries
            .range((start, Bound::Unbounded))
            .take_while(|(k, _)| k.starts_with(prefix));
        let items: Vec<Item> = matching
            .by_ref()
            .take(limit)
            .map(|(k, (record, seq))| Item {
                key: k.clone(),
                record: record.clone(),
                revision: rev(*seq),
            })
            .collect();
        let more = matching.next().is_some();
        let next = match items.last() {
            Some(last) if more => Some(Cursor::from_bytes(position(
                inner.generation,
                snapshot,
                &[
                    &(prefix.len() as u16).to_be_bytes()[..],
                    last.key.as_bytes(),
                ]
                .concat(),
            ))),
            _ => None,
        };
        let token = cursor.is_none().then(|| {
            WatchToken::from_bytes(position(inner.generation, inner.seq, prefix.as_bytes()))
        });
        Ok(Page { items, next, token })
    }

    fn watch(&self, prefix: &str, token: &WatchToken) -> Result<Changes, WatchError> {
        let mut inner = self.lock();
        if inner.take(|f| f == Fault::WatchUnavailable).is_some() {
            return Err(WatchError::Unavailable);
        }
        let since = match inner.decode(token.as_bytes()) {
            Some((seq, tail)) if tail == prefix.as_bytes() => seq,
            _ => return Err(WatchError::Gap),
        };
        let dirty: BTreeSet<&String> = inner
            .events
            .iter()
            .filter(|(seq, key)| *seq > since && key.starts_with(prefix))
            .map(|(_, key)| key)
            .collect();
        let mut dirty: Vec<String> = dirty.into_iter().cloned().collect();
        if inner.take(|f| f == Fault::ReorderHints).is_some() {
            dirty.reverse();
            if let Some(first) = dirty.first().cloned() {
                dirty.push(first);
            }
        }
        let token =
            WatchToken::from_bytes(position(inner.generation, inner.seq, prefix.as_bytes()));
        Ok(Changes { dirty, token })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::conformance::{self, Mirror, SyncError};

    const P: &str = "volumes/";

    fn small() -> MemoryStore {
        MemoryStore::new(Limits {
            max_keys: 64,
            max_events: 4,
            page_items: 2,
        })
    }

    fn assert_mirrors(m: &Mirror, s: &MemoryStore) {
        let mut all = Vec::new();
        let mut cursor = None;
        loop {
            let page = s.list(P, cursor.as_ref()).expect("list");
            all.extend(
                page.items
                    .into_iter()
                    .map(|i| (i.key, (i.record, i.revision))),
            );
            match page.next {
                Some(c) => cursor = Some(c),
                None => break,
            }
        }
        assert_eq!(m.entries, all.into_iter().collect());
    }

    #[test]
    fn conformance_suite() {
        conformance::run_all(MemoryStore::default, P);
    }

    #[test]
    fn ambiguous_applied_then_conflict_reads_our_record() {
        let s = MemoryStore::default();
        s.inject(Fault::AmbiguousApplied);
        assert_eq!(s.create("volumes/a", b"op1"), Err(WriteError::Ambiguous));
        assert_eq!(s.create("volumes/a", b"op1"), Err(WriteError::Conflict));
        assert!(matches!(s.get("volumes/a"), Ok(Lookup::Found { record, .. }) if record == b"op1"));
    }

    #[test]
    fn ambiguous_not_applied_retry_applies_once() {
        let s = MemoryStore::default();
        let r1 = s.create("volumes/a", b"op1").expect("create");
        s.inject(Fault::AmbiguousNotApplied);
        assert_eq!(
            s.update("volumes/a", b"op2", &r1),
            Err(WriteError::Ambiguous)
        );
        assert!(matches!(s.get("volumes/a"), Ok(Lookup::Found { record, .. }) if record == b"op1"));
        let r2 = s.update("volumes/a", b"op2", &r1).expect("retry");
        assert_eq!(
            s.update("volumes/a", b"op2", &r1),
            Err(WriteError::Conflict)
        );
        assert!(matches!(s.get("volumes/a"), Ok(Lookup::Found { revision, .. }) if revision == r2));
    }

    #[test]
    fn late_ambiguous_copy_never_applies_twice_or_over_newer_write() {
        let s = MemoryStore::default();
        let r1 = s.create("volumes/a", b"op1").expect("create");
        s.inject(Fault::AmbiguousDeferred);
        assert_eq!(
            s.update("volumes/a", b"op2", &r1),
            Err(WriteError::Ambiguous)
        );
        let r2 = s.update("volumes/a", b"op2", &r1).expect("retry");
        let r3 = s.update("volumes/a", b"other", &r2).expect("other writer");
        s.inject(Fault::AmbiguousDeferred);
        assert_eq!(s.create("volumes/a", b"late"), Err(WriteError::Ambiguous));
        assert_eq!(s.deliver_deferred(), 0);
        assert_eq!(
            s.get("volumes/a"),
            Ok(Lookup::Found {
                record: b"other".to_vec(),
                revision: r3
            })
        );
    }

    #[test]
    fn ambiguous_then_foreign_op_is_unknown_history() {
        let s = MemoryStore::default();
        let r1 = s.create("volumes/a", b"op1").expect("create");
        s.inject(Fault::AmbiguousApplied);
        assert_eq!(
            s.update("volumes/a", b"ours", &r1),
            Err(WriteError::Ambiguous)
        );
        let Ok(Lookup::Found { revision, .. }) = s.get("volumes/a") else {
            panic!()
        };
        s.update("volumes/a", b"theirs", &revision)
            .expect("foreign");
        assert_eq!(
            s.update("volumes/a", b"ours", &r1),
            Err(WriteError::Conflict)
        );
        assert!(
            matches!(s.get("volumes/a"), Ok(Lookup::Found { record, .. }) if record == b"theirs")
        );
    }

    #[test]
    fn reordered_and_duplicated_hints_converge() {
        let s = small();
        let mut m = Mirror::new(P, 2, 16);
        s.create("volumes/a", b"a").expect("create");
        m.sync(&s).expect("sync");
        s.create("volumes/b", b"b").expect("create");
        s.create("volumes/c", b"c").expect("create");
        s.inject(Fault::ReorderHints);
        m.sync(&s).expect("sync");
        assert_eq!(m.relists, 1);
        assert_mirrors(&m, &s);
    }

    #[test]
    fn missed_hints_after_eviction_force_one_relist() {
        let s = small();
        let mut m = Mirror::new(P, 2, 16);
        let mut r = s.create("volumes/a", b"0").expect("create");
        m.sync(&s).expect("sync");
        for i in 1..10u8 {
            r = s.update("volumes/a", &[i], &r).expect("update");
            s.create(&format!("volumes/k{i}"), b"x").expect("create");
        }
        m.sync(&s).expect("sync");
        assert_eq!(m.relists, 2);
        assert_mirrors(&m, &s);
    }

    #[test]
    fn compaction_expires_cursor_and_gaps_token() {
        let s = small();
        for k in ["a", "b", "c"] {
            s.create(&format!("volumes/{k}"), b"x").expect("create");
        }
        let first = s.list(P, None).expect("list");
        let cursor = first.next.expect("more pages");
        let token = first.token.expect("token");
        s.create("volumes/d", b"x").expect("create");
        s.compact();
        assert_eq!(s.list(P, Some(&cursor)), Err(ListError::Expired));
        assert_eq!(s.watch(P, &token), Err(WatchError::Gap));
    }

    #[test]
    fn reset_invalidates_positions_but_not_revisions() {
        let s = small();
        let r = s.create("volumes/a", b"x").expect("create");
        s.create("volumes/b", b"x").expect("create");
        s.create("volumes/c", b"x").expect("create");
        let page = s.list(P, None).expect("list");
        s.reset_positions();
        assert_eq!(
            s.watch(P, &page.token.expect("token")),
            Err(WatchError::Gap)
        );
        assert_eq!(
            s.list(P, Some(&page.next.expect("next"))),
            Err(ListError::Expired)
        );
        let r2 = s.update("volumes/a", b"y", &r).expect("update");
        assert_ne!(r, r2);
    }

    #[test]
    fn failed_recovery_leaves_no_stale_cache() {
        let s = small();
        let mut m = Mirror::new(P, 2, 16);
        let r1 = s.create("volumes/a", b"1").expect("create");
        m.sync(&s).expect("sync");
        let cached = m.entries["volumes/a"].1.clone();
        s.update("volumes/a", b"2", &r1).expect("update");
        assert_eq!(
            s.update("volumes/a", b"stale", &cached),
            Err(WriteError::Conflict)
        );
        s.compact();
        s.inject(Fault::ReadUnavailable);
        assert_eq!(m.sync(&s), Err(SyncError::Unavailable));
        assert!(m.entries.is_empty());
        m.sync(&s).expect("recover");
        assert_mirrors(&m, &s);
    }

    #[test]
    fn unavailable_watch_keeps_token() {
        let s = small();
        let mut m = Mirror::new(P, 0, 16);
        s.create("volumes/a", b"1").expect("create");
        m.sync(&s).expect("sync");
        s.inject(Fault::WatchUnavailable);
        assert_eq!(m.sync(&s), Err(SyncError::Unavailable));
        s.create("volumes/b", b"1").expect("create");
        m.sync(&s).expect("sync");
        assert_eq!(m.relists, 1);
        assert_mirrors(&m, &s);
    }

    #[test]
    fn page_budget_bounds_recovery() {
        let s = small();
        for k in ["a", "b", "c", "d", "e"] {
            s.create(&format!("volumes/{k}"), b"x").expect("create");
        }
        let mut m = Mirror::new(P, 1, 2);
        assert_eq!(m.sync(&s), Err(SyncError::Exhausted));
        assert!(m.entries.is_empty());
        assert_eq!(m.relists, 1);
    }

    #[test]
    fn key_bound_refuses_new_keys_only() {
        let s = MemoryStore::new(Limits {
            max_keys: 1,
            ..Limits::default()
        });
        let r = s.create("volumes/a", b"x").expect("create");
        assert_eq!(s.create("volumes/b", b"x"), Err(WriteError::TooLarge));
        s.update("volumes/a", b"y", &r).expect("update existing");
    }

    #[test]
    fn cursor_and_token_cannot_skip_a_different_prefix() {
        let s = small();
        for k in ["a/b", "a/c", "a/d"] {
            s.create(k, b"data").unwrap();
        }
        let page = s.list("a/", None).unwrap();
        assert_eq!(s.list("a", page.next.as_ref()), Err(ListError::Expired));
        assert_eq!(s.watch("a", &page.token.unwrap()), Err(WatchError::Gap));
    }
    #[test]
    fn expired_pages_discard_partial_cache_and_bound_retries() {
        let s = small();
        for k in ["a/b", "a/c", "a/d"] {
            s.create(k, b"data").unwrap();
        }
        let mut m = Mirror::new("a/", 1, 4);
        s.inject(Fault::ExpireCursor);
        s.inject(Fault::ExpireCursor);
        assert_eq!(m.sync(&s), Err(SyncError::Exhausted));
        assert!(m.entries.is_empty());
        assert_eq!(m.relists, 2);
        m.sync(&s).unwrap();
        assert_eq!(m.entries.len(), 3);
    }
    #[test]
    fn change_behind_page_cursor_survives_handoff() {
        let s = small();
        for k in ["a/b", "a/c", "a/d"] {
            s.create(k, b"data").unwrap();
        }
        let page = s.list("a/", None).unwrap();
        s.create("a/a", b"new").unwrap();
        assert_eq!(s.list("a/", page.next.as_ref()).unwrap().items.len(), 1);
        assert_eq!(s.watch("a/", &page.token.unwrap()).unwrap().dirty, ["a/a"]);
    }
}
