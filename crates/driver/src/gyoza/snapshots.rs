//! Shared paging and watch conformance probes run through the real [`Kv`]
//! transaction caller and a bounded consistent recurse reader, on one
//! disposable exclusive OpenGyoza scratch run.
//!
//! Public probe only. This is not a `StateStore` implementation and makes no
//! production, restore or concurrency claims.
//!
//! Precondition (caller's, not checked): `run` names a fresh, exclusive,
//! empty scratch prefix that is never restored, cleaned or shared, and no
//! key is ever deleted. Every successful write is kept in a bounded local
//! table and every snapshot must equal that table exactly within its prefix,
//! so truncated, hidden, foreign, deleted or equivocated replies are refused.
//! Absence is never inferred and no read is ever synthesized. Any uncertain
//! result aborts the probe with no retry or cleanup. Errors carry no payload.

use std::cell::RefCell;

use drbd_csi_store::conformance::{SlotProbeFailed, handoff_probe, pages_probe, positions_probe};
use drbd_csi_store::{
    Changes, Cursor, Item, ListError, MAX_PAGE_ITEMS, Page, Revision, Unavailable, WatchError,
    WatchToken,
};

use super::{Entry, Kv, ROOT, Transport, Version, check_entry};

/// Largest snapshot body.
const MAX_SNAPSHOT_BODY: usize = 256 * 1024;
/// Largest number of entries in one snapshot and of rows in the table.
const MAX_ENTRIES: usize = 1024;

/// One consistent prefix snapshot exchange.
///
/// Implementers must send exactly one `GET`, bound the body to 262144 bytes
/// before returning, follow no redirects and never retry. They must refuse
/// (return [`Unavailable`]) a missing, duplicate, non-canonical or zero
/// `X-Consul-Index`, any sign of ACL filtering, and incomplete or truncated
/// responses. The returned index is the parsed `X-Consul-Index`.
/// Single-record requests keep using the 64 KiB [`Transport`].
pub trait SnapshotTransport: Transport {
    /// Sends one consistent GET and returns the status, index and body.
    fn snapshot(&mut self, path: &str) -> Result<(u16, u64, Vec<u8>), Unavailable>;
}

/// One acknowledged write, the exact state the backend must now report.
struct Row {
    /// Run-relative key.
    key: String,
    bytes: Vec<u8>,
    version: Version,
    /// Expected `Flags`: previous `ModifyIndex`, or 0 on creation.
    flags: u64,
    rev: u32,
}

#[derive(Default)]
struct Table {
    rows: Vec<Row>,
    last_rev: u32,
}

fn revision(rev: u32) -> Revision {
    Revision::from_bytes(rev.to_be_bytes().to_vec())
}

impl Table {
    /// Records a successful write. Only called after the write succeeded.
    fn record(
        &mut self,
        key: &str,
        bytes: &[u8],
        version: Version,
        flags: u64,
    ) -> Option<Revision> {
        let rev = self.last_rev.checked_add(1)?;
        let row = Row {
            key: key.to_owned(),
            bytes: bytes.to_vec(),
            version,
            flags,
            rev,
        };
        let room = self.rows.len() < MAX_ENTRIES;
        match self.rows.iter_mut().find(|r| r.key == key) {
            Some(r) => *r = row,
            None if room => self.rows.push(row),
            None => return None,
        }
        self.last_rev = rev;
        Some(revision(rev))
    }
}

struct Run<'a, F> {
    run: &'a str,
    connect: &'a F,
    table: RefCell<Table>,
}

/// Current watch position of one scope: the only token honored.
struct Watch {
    bytes: Vec<u8>,
    index: u64,
    /// Key and `ModifyIndex` at the snapshot the token was issued for.
    seen: Vec<(String, u64)>,
}

#[derive(Default)]
struct State {
    /// One snapshot sequence per scope per run.
    issued: bool,
    index: u64,
    /// Items not yet paged out, from the single snapshot.
    rest: Vec<Item>,
    /// The single outstanding cursor and its offset.
    cursor: Option<Vec<u8>>,
    offset: usize,
    token: Option<Watch>,
    generation: u64,
}

/// One prefix of the run as sequential shared-probe closures.
struct Scope<'a, F> {
    run: &'a Run<'a, F>,
    prefix: &'static str,
    state: RefCell<State>,
}

impl<T: SnapshotTransport, F: Fn() -> T> Scope<'_, F> {
    fn new<'a>(run: &'a Run<'a, F>, prefix: &'static str) -> Scope<'a, F> {
        Scope {
            run,
            prefix,
            state: RefCell::new(State::default()),
        }
    }

    fn kv(&self) -> Option<Kv<T>> {
        Kv::new(self.run.run, (self.run.connect)()).ok()
    }

    fn create(&self, key: &str, bytes: &[u8]) -> Option<Revision> {
        {
            let t = self.run.table.borrow();
            if t.rows.len() >= MAX_ENTRIES || t.rows.iter().any(|r| r.key == key) {
                return None;
            }
        }
        let v = self.kv()?.create(key, bytes).ok()?;
        self.run.table.borrow_mut().record(key, bytes, v, 0)
    }

    fn update(&self, key: &str, bytes: &[u8], rev: &Revision) -> Option<Revision> {
        let r: [u8; 4] = rev.as_bytes().try_into().ok()?;
        let r = u32::from_be_bytes(r);
        let prev = {
            let t = self.run.table.borrow();
            let row = t.rows.iter().find(|x| x.key == key && x.rev == r)?;
            row.version.clone()
        };
        let v = self.kv()?.update(key, bytes, &prev).ok()?;
        self.run
            .table
            .borrow_mut()
            .record(key, bytes, v, prev.modify)
    }

    fn base(&self) -> String {
        format!(
            "/v1/kv/{ROOT}/{}/{}?consistent&recurse",
            self.run.run, self.prefix
        )
    }

    /// One snapshot GET, validated against the acknowledged table. Returns
    /// the index and the in-prefix items with their `ModifyIndex`.
    fn read(&self, path: &str, floor: u64) -> Option<(u64, Vec<(Item, u64)>)> {
        let (status, index, body) = (self.run.connect)().snapshot(path).ok()?;
        if status != 200 || index == 0 || index < floor || body.len() > MAX_SNAPSHOT_BODY {
            return None;
        }
        let entries: Vec<Entry> = serde_json::from_slice(&body).ok()?;
        if entries.len() > MAX_ENTRIES {
            return None;
        }
        let base = format!("{ROOT}/{}/", self.run.run);
        let scoped = format!("{base}{}", self.prefix);
        let table = self.run.table.borrow();
        let want: Vec<&Row> = table
            .rows
            .iter()
            .filter(|r| r.key.starts_with(self.prefix))
            .collect();
        if entries.len() != want.len() {
            return None;
        }
        let mut out = Vec::with_capacity(entries.len());
        let mut last: Option<String> = None;
        let mut max = 0;
        for e in entries {
            // Strictly increasing keys: sorted and unique.
            if !e.key.starts_with(&scoped) || last.as_ref().is_some_and(|l| *l >= e.key) {
                return None;
            }
            let full = e.key.clone();
            let rel = full[base.len()..].to_owned();
            let obs = check_entry(&full, e)?;
            let row = want.iter().find(|r| r.key == rel)?;
            if obs.bytes != row.bytes || obs.version != row.version || obs.predecessor != row.flags
            {
                return None;
            }
            max = max.max(obs.version.modify);
            out.push((
                Item {
                    key: rel,
                    record: obs.bytes,
                    revision: revision(row.rev),
                },
                obs.version.modify,
            ));
            last = Some(full);
        }
        (max == index).then_some((index, out))
    }

    fn issue_token(&self, st: &mut State, index: u64, seen: Vec<(String, u64)>) -> WatchToken {
        st.generation += 1;
        let bytes = format!(
            "w/{}/{}{index}/{}",
            self.run.run, self.prefix, st.generation
        )
        .into_bytes();
        st.token = Some(Watch {
            bytes: bytes.clone(),
            index,
            seen,
        });
        WatchToken::from_bytes(bytes)
    }

    /// Takes the next page from the stored snapshot and issues the single
    /// next cursor, bound to run, prefix, index and offset.
    fn page(&self, st: &mut State, token: Option<WatchToken>) -> Page {
        let take = st.rest.len().min(MAX_PAGE_ITEMS);
        let items: Vec<Item> = st.rest.drain(..take).collect();
        st.offset += take;
        let next = if st.rest.is_empty() {
            st.cursor = None;
            None
        } else {
            let bytes = format!(
                "c/{}/{}{}/{}",
                self.run.run, self.prefix, st.index, st.offset
            )
            .into_bytes();
            st.cursor = Some(bytes.clone());
            Some(Cursor::from_bytes(bytes))
        };
        Page { items, next, token }
    }

    fn list(&self, cursor: Option<&Cursor>) -> Result<Page, ListError> {
        let mut st = self.state.borrow_mut();
        let Some(c) = cursor else {
            if st.issued {
                return Err(ListError::Expired);
            }
            st.issued = true;
            let (index, items) = self.read(&self.base(), 0).ok_or(ListError::Unavailable)?;
            let seen = items.iter().map(|(i, m)| (i.key.clone(), *m)).collect();
            st.index = index;
            st.rest = items.into_iter().map(|(i, _)| i).collect();
            let token = self.issue_token(&mut st, index, seen);
            return Ok(self.page(&mut st, Some(token)));
        };
        if st.cursor.as_deref() != Some(c.as_bytes()) {
            return Err(ListError::Expired);
        }
        st.cursor = None;
        Ok(self.page(&mut st, None))
    }

    fn watch(&self, token: &WatchToken) -> Result<Changes, WatchError> {
        let mut st = self.state.borrow_mut();
        let cur = match st.token.take() {
            Some(w) if w.bytes == token.as_bytes() => w,
            other => {
                st.token = other;
                return Err(WatchError::Gap);
            }
        };
        // The token is consumed: a failure below leaves no valid position.
        let path = format!("{}&index={}&wait=1s", self.base(), cur.index);
        let (index, items) = self.read(&path, cur.index).ok_or(WatchError::Gap)?;
        let dirty: Vec<String> = items
            .iter()
            .filter(|(i, m)| !cur.seen.iter().any(|(k, s)| *k == i.key && s == m))
            .map(|(i, _)| i.key.clone())
            .collect();
        if index == cur.index && !dirty.is_empty() {
            return Err(WatchError::Gap);
        }
        let seen = items.into_iter().map(|(i, m)| (i.key, m)).collect();
        let token = self.issue_token(&mut st, index, seen);
        Ok(Changes { dirty, token })
    }
}

/// Runs the shared `pages_probe`, `handoff_probe` and `positions_probe` on
/// scratch run `run` under `pages/`, `handoff/` and `positions/`. Writes go
/// through [`Kv`] on a fresh `connect()` transport each; reads are single
/// consistent prefix snapshots. Stops at the first refusal with no retry or
/// cleanup. `run` must be fresh, exclusive and empty (see module docs).
pub fn probe_snapshots<T: SnapshotTransport>(
    run: &str,
    connect: impl Fn() -> T,
) -> Result<(), SlotProbeFailed> {
    if Kv::new(run, connect()).is_err() {
        return Err(SlotProbeFailed);
    }
    let shared = Run {
        run,
        connect: &connect,
        table: RefCell::new(Table::default()),
    };

    let pages = Scope::new(&shared, "pages/");
    pages_probe("pages/", |k, b| pages.create(k, b), |c| pages.list(c).ok())?;

    let handoff = Scope::new(&shared, "handoff/");
    handoff_probe(
        "handoff/",
        |k, b| handoff.create(k, b),
        |k, b, r| handoff.update(k, b, r),
        |c| handoff.list(c).ok(),
        |t| handoff.watch(t).ok(),
    )?;

    let positions = Scope::new(&shared, "positions/");
    positions_probe(
        "positions/",
        |k, b| positions.create(k, b),
        |t| positions.watch(t),
        |c| positions.list(Some(c)),
    )
}

#[cfg(test)]
mod tests;
