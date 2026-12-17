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
