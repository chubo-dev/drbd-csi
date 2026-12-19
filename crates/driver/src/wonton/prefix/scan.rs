//! Bounded, epoch-pinned, multi-page relist of visible scratch metadata.
//!
//! [`Variables::scan_visible`] reads the pinned epoch, sends
//! `GET /v1/vars?namespace=<ns>&prefix=drbd-csi-scratch/&per_page=100`, then
//! follows each continuation with `&next_token=<token>`, and finally reads the
//! epoch again. Every page must report the same `X-Nomad-Index`. Either all
//! visible rows are returned at that one table index or the whole scan fails.
//!
//! On OpenWonton e1d97117a the continuation is `<namespace>.<full path>` of
//! the first row of the next page. The token is untrusted: it must name this
//! namespace and a canonical scratch path strictly after the last returned
//! row, and the next page must start with exactly that row. Only the token
//! rebuilt from the validated path is sent back, never the raw value.
//!
//! This is not a snapshot and not authoritative. Pages are separate requests;
//! an insertion before the continuation can be missed when a later page
//! reports a matching index that the service did not advance for it. Rows hidden by ACLs
//! are simply absent, so a successful scan never proves absence or ACL
//! completeness. No stale reads, no values, no writes and no retries.

use std::collections::BTreeMap;
use std::fmt;
use std::num::NonZeroU64;

use drbd_csi_store::Revision;

use super::super::{
    Method, Request, SCRATCH_PREFIX, Transport, Variables, decode_revision, encode_revision,
    var_path,
};
use super::session::{EPOCH_PATH, VisibleRecord, read_at, read_epoch};
use super::{Gap, WATCH_WAIT, parse_row_list};

mod hints;
mod missing;
mod seeded;

pub use hints::HintStream;

/// Rows requested and accepted per page.
pub const SCAN_PAGE_ROWS: usize = 100;
/// Most list pages requested by one scan.
pub const MAX_SCAN_PAGES: usize = 128;
/// Most rows accepted by one scan, including the epoch row.
pub const MAX_SCAN_ROWS: usize = 12545;

/// Every visible non-epoch scratch row at one table index, sorted by key.
/// Read-only, opaque and redacted. Not authoritative.
pub struct VisibleScan {
    entries: Vec<(String, Revision)>,
    /// `(CreateIndex, ModifyIndex)` per entry, same order. Private; used for
    /// [`ScanSession`] continuity only.
    meta: Vec<(NonZeroU64, NonZeroU64)>,
    index: NonZeroU64,
}

impl VisibleScan {
    /// Number of non-epoch rows.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether no non-epoch row was visible. Never proves absence.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Keys relative to the scratch prefix, in sorted order, with revisions
    /// bound to this namespace and path.
    pub fn entries(&self) -> impl ExactSizeIterator<Item = (&str, &Revision)> + '_ {
        self.entries.iter().map(|(k, r)| (k.as_str(), r))
    }
}

impl fmt::Debug for VisibleScan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VisibleScan")
            .field("len", &self.entries.len())
            .finish_non_exhaustive()
    }
}

/// Outcome of one [`ScanSession::watch`]. Neither is authoritative.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScanStep {
    /// Same table index and identical visible rows and revisions.
    Quiet,
    /// Higher table index, even with identical rows. Re-read before acting.
    Dirty,
}

/// Blocking refresh over complete multi-page scans, pinned to one scratch
/// epoch. Owns the last successful scan. Any error permanently poisons the
/// session; later calls fail with [`Gap::Invalid`] without I/O. Never proves
/// absence, ACL completeness or storage authority.
pub struct ScanSession<'a, T> {
    vars: &'a Variables<T>,
    expected: [u8; 16],
    revision: Revision,
    scan: VisibleScan,
    poisoned: bool,
}

impl<T> fmt::Debug for ScanSession<'_, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScanSession")
            .field("poisoned", &self.poisoned)
            .finish_non_exhaustive()
    }
}

impl<'a, T: Transport> ScanSession<'a, T> {
    /// The last successful complete scan. [`Gap::Invalid`] once poisoned.
    pub fn scan(&self) -> Result<&VisibleScan, Gap> {
        if self.poisoned {
            return Err(Gap::Invalid);
        }
        Ok(&self.scan)
    }

    /// Sends a pinned epoch `get`, the first list page with
    /// `index=<previous table index>&wait=2s`, any continuation pages
    /// without `index`/`wait`, and a final pinned epoch `get`, stopping at
    /// the first error. All pages must report one unchanged index.
    ///
    /// Every previously seen row must remain visible as the same incarnation
    /// ([`Gap::Missing`], [`Gap::Replaced`], [`Gap::Rollback`] otherwise). At
    /// the same index anything else that differs is [`Gap::Unavailable`]. At
    /// a higher index each changed `ModifyIndex` and each new row's
    /// `CreateIndex` must exceed the previous index ([`Gap::Rollback`]), and
    /// the result is always [`ScanStep::Dirty`]. The held scan is replaced
    /// only on success. Nothing is retried.
    pub fn watch(&mut self) -> Result<ScanStep, Gap> {
        if self.poisoned {
            return Err(Gap::Invalid);
        }
        self.poisoned = true;
        read_epoch(self.vars, &self.expected, Some(&self.revision))?;
        let next = self
            .vars
            .scan_pinned(&self.expected, &self.revision, Some(self.scan.index))?;
        let step = compare(&self.scan, &next)?;
        self.scan = next;
        self.poisoned = false;
        Ok(step)
    }

    /// Nonblocking dirty-key discovery against the held scan. Sends a pinned
    /// epoch `get`, every list page without `index`/`wait` and a closing
    /// pinned epoch `get`, stopping at the first error, then holds the result
    /// to exactly the continuity rules of [`ScanSession::watch`].
    ///
    /// Returns every non-epoch relative key whose row is new or whose
    /// `ModifyIndex` changed since the held scan, sorted, each exactly once,
    /// including insertions sorting before any earlier position and rewrites
    /// with identical bytes. Empty when quiet or when only rows outside the
    /// scratch prefix changed. No values, revisions or epoch.
    ///
    /// Polling advances the **whole** session baseline. There is no prefix
    /// argument: filter the returned [`ScanChanges`] with
    /// [`ScanChanges::under`] so switching filters never skips a change.
    ///
    /// The baseline advances only after a successful full comparison. Any
    /// error poisons the session before the result is known, keeps the last
    /// good scan for [`ScanSession::relist_on`] and returns no partial
    /// result. Nothing is retried; invisible unknown keys are never inferred.
    /// [`Gap::Invalid`] without I/O once poisoned. Grants no authority and
    /// proves no absence.
    pub fn poll_dirty(&mut self) -> Result<ScanChanges, Gap> {
        if self.poisoned {
            return Err(Gap::Invalid);
        }
        self.poisoned = true;
        read_epoch(self.vars, &self.expected, Some(&self.revision))?;
        let next = self
            .vars
            .scan_pinned(&self.expected, &self.revision, None)?;
        compare(&self.scan, &next)?;
        let keys = changed_keys(&self.scan, &next);
        self.scan = next;
        self.poisoned = false;
        Ok(ScanChanges { keys })
    }

    /// Starts reading values of the held scan from its first row. Call after
    /// opening or after a [`ScanStep::Dirty`] wake. The reader borrows the
    /// session mutably, so no watch can replace the scan while it is alive.
    /// Sends nothing. [`Gap::Invalid`] once poisoned.
    pub fn records(&mut self) -> Result<ScanReader<'_, 'a, T>, Gap> {
        if self.poisoned {
            return Err(Gap::Invalid);
        }
        Ok(ScanReader {
            session: self,
            offset: 0,
        })
    }

    /// Explicit recovery after a gap: relists a **poisoned** session against
    /// `target`, a replacement transport for the same namespace, and on
    /// success returns a separate new unpoisoned session. This session stays
    /// permanently poisoned whatever the outcome.
    ///
    /// [`Gap::Invalid`] without I/O for a live session or a different
    /// namespace. Otherwise uses `target` only: a pinned epoch `get` with the
    /// original expected bytes and revision, every list page without
    /// `index`/`wait` (never blocking) and a closing pinned epoch `get`,
    /// stopping at the first error. The result is held to the same
    /// continuity as [`ScanSession::watch`] against the last successful
    /// scan: no prior row may be hidden, deleted or recreated, no index may
    /// regress and the epoch must keep its revision. [`ScanStep::Quiet`] at
    /// the same table index, [`ScanStep::Dirty`] above it. On error nothing
    /// is returned and no session exists. Nothing is retried.
    ///
    /// Caller-trusted assumptions: `target` reaches the same cluster and
    /// epoch, with no unrelated restore or fork in between. Continuity is
    /// from the last successful metadata scan, not from any value read.
    /// Grants no authority and proves no absence or ACL completeness.
    ///
    /// This poisoned session remains a reusable checkpoint, but it does not
    /// learn what later sessions observe; relisting from it again forgets
    /// their history. Callers must continue from the newest session only.
    pub fn relist_on<'b, U: Transport>(
        &self,
        target: &'b Variables<U>,
    ) -> Result<(ScanSession<'b, U>, ScanStep), Gap> {
        if !self.poisoned || target.namespace != self.vars.namespace {
            return Err(Gap::Invalid);
        }
        read_epoch(target, &self.expected, Some(&self.revision))?;
        let next = target.scan_pinned(&self.expected, &self.revision, None)?;
        let step = compare(&self.scan, &next)?;
        Ok((
            ScanSession {
                vars: target,
                expected: self.expected,
                revision: self.revision.clone(),
                scan: next,
                poisoned: false,
            },
            step,
        ))
    }
}

/// Values per [`ScanReader::next_batch`].
pub const READ_BATCH_ROWS: usize = 100;

/// Sequential value reader over one held [`VisibleScan`]. Starts at the first
/// row; no external offsets. Dropping it does not change the session, and a
/// new reader starts again at the first row. Opaque and redacted.
pub struct ScanReader<'s, 'a, T> {
    session: &'s mut ScanSession<'a, T>,
    offset: usize,
}

impl<T> fmt::Debug for ScanReader<'_, '_, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScanReader")
            .field("poisoned", &self.session.poisoned)
            .finish_non_exhaustive()
    }
}

impl<T: Transport> ScanReader<'_, '_, T> {
    /// Reads the next up to [`READ_BATCH_ROWS`] non-epoch values in sorted
    /// scan order, each at exactly its scanned revision. `None` at the end,
    /// including for an empty scan, without I/O.
    ///
    /// Sends a pinned epoch `get`, one `get` per key in the batch and a final
    /// pinned epoch `get`, stopping at the first error: [`Gap::Replaced`] for
    /// a different revision or epoch, [`Gap::Missing`] for a 404 (never
    /// absence) and [`Gap::Unavailable`] for a read error. No partial batch
    /// is returned and nothing is retried. Any error poisons the whole
    /// session, even after this reader is dropped, and later calls fail with
    /// [`Gap::Invalid`] without I/O.
    ///
    /// Batches are individually matched, not an atomic snapshot; earlier
    /// batches are not revoked by a later failure. Grants no authority and
    /// proves no absence. The held scan and watch index are unchanged.
    pub fn next_batch(&mut self) -> Result<Option<Vec<VisibleRecord>>, Gap> {
        let sess = &mut *self.session;
        if sess.poisoned {
            return Err(Gap::Invalid);
        }
        let entries = &sess.scan.entries;
        if self.offset >= entries.len() {
            return Ok(None);
        }
        let end = entries.len().min(self.offset + READ_BATCH_ROWS);
        sess.poisoned = true;
        read_epoch(sess.vars, &sess.expected, Some(&sess.revision))?;
        let mut out = Vec::with_capacity(end - self.offset);
        for (key, want) in &entries[self.offset..end] {
            out.push(read_at(sess.vars, key, want)?);
        }
        read_epoch(sess.vars, &sess.expected, Some(&sess.revision))?;
        self.offset = end;
        sess.poisoned = false;
        Ok(Some(out))
    }
}

/// Relative keys changed by one [`ScanSession::poll_dirty`], sorted and
/// unique. Keys only; redacted. Not authoritative.
pub struct ScanChanges {
    keys: Vec<String>,
}

impl ScanChanges {
    /// Every changed relative key, sorted.
    pub fn keys(&self) -> impl ExactSizeIterator<Item = &str> + '_ {
        self.keys.iter().map(String::as_str)
    }

    /// Changed keys that literally start with `prefix`, sorted. No
    /// validation or normalisation; pass a directory ending in `/` to avoid
    /// matching siblings.
    pub fn under<'s>(&'s self, prefix: &'s str) -> impl Iterator<Item = &'s str> + 's {
        self.keys().filter(move |k| k.starts_with(prefix))
    }

    /// Number of changed keys.
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    /// Whether nothing visible changed. Never proves absence.
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }
}

impl fmt::Debug for ScanChanges {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScanChanges")
            .field("len", &self.keys.len())
            .finish_non_exhaustive()
    }
}

/// New keys and keys whose `ModifyIndex` changed. Call only after
/// [`compare`] succeeded; both scans are sorted and unique.
fn changed_keys(old: &VisibleScan, new: &VisibleScan) -> Vec<String> {
    let prior: BTreeMap<&str, NonZeroU64> = old
        .entries
        .iter()
        .map(|(k, _)| k.as_str())
        .zip(old.meta.iter().map(|&(_, m)| m))
        .collect();
    new.entries
        .iter()
        .zip(new.meta.iter())
        .filter(|((k, _), (_, m))| prior.get(k.as_str()) != Some(m))
        .map(|((k, _), _)| k.clone())
        .collect()
}

fn compare(old: &VisibleScan, new: &VisibleScan) -> Result<ScanStep, Gap> {
    if new.index < old.index {
        return Err(Gap::Rollback);
    }
    let rows: BTreeMap<&str, (NonZeroU64, NonZeroU64)> = new
        .entries
        .iter()
        .map(|(k, _)| k.as_str())
        .zip(new.meta.iter().copied())
        .collect();
    if rows.len() != new.entries.len() {
        return Err(Gap::Unavailable);
    }
    let mut prior: BTreeMap<&str, (NonZeroU64, NonZeroU64)> = BTreeMap::new();
    for ((key, _), (create, modify)) in old.entries.iter().zip(old.meta.iter()) {
        let (c, m) = rows.get(key.as_str()).ok_or(Gap::Missing)?;
        if c != create {
            return Err(Gap::Replaced);
        }
        if m < modify {
            return Err(Gap::Rollback);
        }
        prior.insert(key.as_str(), (*create, *modify));
    }
    if new.index == old.index {
        // Same index: anything different is ACL visibility drift.
        return if new.entries == old.entries && new.meta == old.meta {
            Ok(ScanStep::Quiet)
        } else {
            Err(Gap::Unavailable)
        };
    }
    for (key, (create, modify)) in &rows {
        match prior.get(key) {
            Some((_, m)) if m == modify => {}
            Some(_) if *modify <= old.index => return Err(Gap::Rollback),
            None if *create <= old.index => return Err(Gap::Rollback),
            _ => {}
        }
    }
    Ok(ScanStep::Dirty)
}

type Row = (String, NonZeroU64, NonZeroU64);

impl<T: Transport> Variables<T> {
    /// Lists every visible row under the scratch prefix at one table index,
    /// pinned to the caller's nonzero epoch. Sends an epoch `get`, between one
    /// and [`MAX_SCAN_PAGES`] list pages and a final epoch `get`, in that
    /// order, and stops at the first error. The visible epoch row must appear
    /// exactly once as an untouched create at the revision first read.
    ///
    /// Errors: [`Gap::Invalid`] for a zero epoch (no I/O),
    /// [`Gap::Interrupted`] for a failed list request, [`Gap::Rollback`] for a
    /// lower index on a later page, [`Gap::Replaced`] or [`Gap::Missing`] for
    /// epoch changes or masking, and [`Gap::Unavailable`] otherwise. Partial
    /// results are discarded. Nothing is retried.
    pub fn scan_visible(&self, expected: [u8; 16]) -> Result<VisibleScan, Gap> {
        if expected == [0; 16] {
            return Err(Gap::Invalid);
        }
        let revision = read_epoch(self, &expected, None)?;
        self.scan_pinned(&expected, &revision, None)
    }

    /// Opens a [`ScanSession`]: one [`Variables::scan_visible`] whose result
    /// the session owns. Same requests and errors as `scan_visible`.
    pub fn scan_session(&self, expected: [u8; 16]) -> Result<ScanSession<'_, T>, Gap> {
        if expected == [0; 16] {
            return Err(Gap::Invalid);
        }
        let revision = read_epoch(self, &expected, None)?;
        let scan = self.scan_pinned(&expected, &revision, None)?;
        Ok(ScanSession {
            vars: self,
            expected,
            revision,
            scan,
            poisoned: false,
        })
    }

    /// Opens a [`ScanSession`] only after checking it against a trusted,
    /// complete inventory of the non-epoch scratch rows and their exact
    /// revisions, then reading every value and relisting once.
    ///
    /// `inventory` holds relative keys (any order) with the revisions of
    /// their last successful writes for a quiescent scratch prefix, and
    /// `epoch_revision` the epoch's revision. Both are validated before any
    /// I/O: between 1 and [`MAX_SCAN_ROWS`] (exclusive) distinct valid keys,
    /// none under `meta`, and every revision bound to this namespace and its
    /// path, else [`Gap::Invalid`].
    ///
    /// Requests, stopping at the first error: everything sent by
    /// [`Variables::scan_session`]; then, only if the epoch revision equals
    /// `epoch_revision` ([`Gap::Replaced`] otherwise) and the listed rows
    /// match the inventory exactly ([`Gap::Missing`] for an omitted row,
    /// [`Gap::Rollback`] for a smaller `ModifyIndex`, [`Gap::Unavailable`]
    /// for any other mismatch or extra row), every value batch via
    /// [`ScanSession::records`]; then a pinned epoch `get`, a nonblocking
    /// full relist and a closing epoch `get`, which must be
    /// [`ScanStep::Quiet`] against the first scan ([`Gap::Unavailable`] for
    /// index movement). Values are discarded. Nothing is retried and only the
    /// original session is returned.
    ///
    /// Detects known rows filtered by ACLs and denied reads. Does not detect
    /// hidden unknown keys, restores, later ACL changes or concurrent
    /// mutation, and proves no absence. The caller must trust the cluster and
    /// inventory independently. Grants no authority.
    pub fn verified_session(
        &self,
        expected: [u8; 16],
        epoch_revision: &Revision,
        inventory: &[(&str, Revision)],
    ) -> Result<ScanSession<'_, T>, Gap> {
        if expected == [0; 16] || inventory.is_empty() || inventory.len() >= MAX_SCAN_ROWS {
            return Err(Gap::Invalid);
        }
        decode_revision(epoch_revision, &self.namespace, EPOCH_PATH).ok_or(Gap::Invalid)?;
        let mut want: BTreeMap<&str, NonZeroU64> = BTreeMap::new();
        for (key, rev) in inventory {
            if *key == "meta" || key.starts_with("meta/") {
                return Err(Gap::Invalid);
            }
            let path = var_path(key).ok_or(Gap::Invalid)?;
            let index = decode_revision(rev, &self.namespace, &path).ok_or(Gap::Invalid)?;
            if want.insert(*key, index).is_some() {
                return Err(Gap::Invalid);
            }
        }

        let mut session = self.scan_session(expected)?;
        if session.revision != *epoch_revision {
            return Err(Gap::Replaced);
        }
        {
            let scan = &session.scan;
            let rows: BTreeMap<&str, NonZeroU64> = scan
                .entries
                .iter()
                .map(|(k, _)| k.as_str())
                .zip(scan.meta.iter().map(|&(_, m)| m))
                .collect();
            if rows.len() != scan.entries.len() {
                return Err(Gap::Unavailable);
            }
            for (key, index) in &want {
                let got = rows.get(key).ok_or(Gap::Missing)?;
                if got < index {
                    return Err(Gap::Rollback);
                }
                if got != index {
                    return Err(Gap::Unavailable);
                }
            }
            if rows.len() != want.len() {
                return Err(Gap::Unavailable);
            }
        }
        {
            let mut reader = session.records()?;
            while reader.next_batch()?.is_some() {}
        }
        read_epoch(self, &expected, Some(epoch_revision))?;
        let next = self.scan_pinned(&expected, epoch_revision, None)?;
        match compare(&session.scan, &next)? {
            ScanStep::Quiet => Ok(session),
            ScanStep::Dirty => Err(Gap::Unavailable),
        }
    }

    /// Pages (blocking on the first one when `wait` is given), the epoch row
    /// check and the closing epoch `get`. The opening `get` is the caller's.
    fn scan_pinned(
        &self,
        expected: &[u8; 16],
        revision: &Revision,
        wait: Option<NonZeroU64>,
    ) -> Result<VisibleScan, Gap> {
        let (index, rows) = self.list_pages(wait)?;
        let mut epoch = false;
        let mut entries = Vec::with_capacity(rows.len().saturating_sub(1));
        let mut meta = Vec::with_capacity(rows.len().saturating_sub(1));
        for (path, create, modify) in rows {
            if path == EPOCH_PATH {
                if epoch {
                    return Err(Gap::Unavailable);
                }
                if create != modify || encode_revision(&self.namespace, &path, modify) != *revision
                {
                    return Err(Gap::Replaced);
                }
                epoch = true;
                continue;
            }
            let key = path
                .strip_prefix(SCRATCH_PREFIX)
                .and_then(|rest| rest.strip_prefix('/'))
                .ok_or(Gap::Unavailable)?
                .to_owned();
            let rev = encode_revision(&self.namespace, &path, modify);
            entries.push((key, rev));
            meta.push((create, modify));
        }
        // A hidden epoch row is not proof of deletion.
        if !epoch {
            return Err(Gap::Unavailable);
        }
        read_epoch(self, expected, Some(revision))?;
        Ok(VisibleScan {
            entries,
            meta,
            index,
        })
    }

    /// All pages in wire order, strictly increasing by path, at one index.
    /// With `wait`, only the first page carries `index=<wait>&wait=2s`, and a
    /// first-page index below `wait` is [`Gap::Rollback`] before parsing.
    fn list_pages(&self, wait: Option<NonZeroU64>) -> Result<(NonZeroU64, Vec<Row>), Gap> {
        let mut header: Option<NonZeroU64> = None;
        let mut rows: Vec<Row> = Vec::new();
        let mut after: Option<String> = None;
        for _ in 0..MAX_SCAN_PAGES {
            let mut query = vec![
                ("namespace", self.namespace.clone()),
                ("prefix", format!("{SCRATCH_PREFIX}/")),
                ("per_page", SCAN_PAGE_ROWS.to_string()),
            ];
            if let Some(path) = &after {
                query.push(("next_token", format!("{}.{path}", self.namespace)));
            } else if let Some(w) = wait {
                query.push(("index", w.to_string()));
                query.push(("wait", WATCH_WAIT.to_owned()));
            }
            let request = Request {
                method: Method::Get,
                path: "/v1/vars".to_owned(),
                query,
                body: None,
            };
            let reply = self
                .transport
                .send(&request)
                .map_err(|_| Gap::Interrupted)?;
            if !reply.paged || reply.status != 200 {
                return Err(Gap::Unavailable);
            }
            let index = reply
                .index
                .and_then(NonZeroU64::new)
                .ok_or(Gap::Unavailable)?;
            match header {
                None if wait.is_some_and(|w| index < w) => return Err(Gap::Rollback),
                None => header = Some(index),
                Some(h) if index < h => return Err(Gap::Rollback),
                Some(h) if index != h => return Err(Gap::Unavailable),
                Some(_) => {}
            }
            let page = parse_row_list(&reply.body, &self.namespace, index, SCAN_PAGE_ROWS)
                .ok_or(Gap::Unavailable)?;
            if let Some(first) = &after
                && page.first().map(|r| &r.0) != Some(first)
            {
                return Err(Gap::Unavailable);
            }
            if page.windows(2).any(|w| w[0].0 >= w[1].0) {
                return Err(Gap::Unavailable);
            }
            if let (Some(last), Some(first)) = (rows.last(), page.first())
                && first.0 <= last.0
            {
                return Err(Gap::Unavailable);
            }
            if rows.len() + page.len() > MAX_SCAN_ROWS {
                return Err(Gap::Unavailable);
            }
            let Some(raw) = reply.next.as_deref() else {
                rows.extend(page);
                return Ok((index, rows));
            };
            let last = &page.last().ok_or(Gap::Unavailable)?.0;
            let next = check_token(raw, &self.namespace, last).ok_or(Gap::Unavailable)?;
            rows.extend(page);
            after = Some(next);
        }
        Err(Gap::Unavailable)
    }
}

/// Accepts only `<namespace>.<canonical scratch path>` strictly after `last`.
fn check_token(raw: &str, namespace: &str, last: &str) -> Option<String> {
    if raw.len() > namespace.len() + 1 + SCRATCH_PREFIX.len() + 1 + super::super::MAX_KEY_BYTES {
        return None;
    }
    let path = raw.strip_prefix(namespace)?.strip_prefix('.')?;
    let key = path.strip_prefix(SCRATCH_PREFIX)?.strip_prefix('/')?;
    if var_path(key)? != path || path <= last {
        return None;
    }
    Some(path.to_owned())
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::VecDeque;

    use super::super::super::{
        Observation, ReadError, Reply, TransportFailure, WriteError, hex_encode,
    };
    use super::super::PrefixStep;
    use super::*;

    const NS: &str = "scratch";
    const EPOCH: [u8; 16] = *b"epoch-CANARY-000";

    type Shape = (String, Vec<(&'static str, String)>);

    #[derive(Default)]
    struct Script {
        replies: RefCell<VecDeque<Result<Reply, TransportFailure>>>,
        sent: RefCell<Vec<Request>>,
    }

    impl Script {
        fn push(&self, r: Result<Reply, TransportFailure>) {
            self.replies.borrow_mut().push_back(r);
        }
        fn count(&self) -> usize {
            self.sent.borrow().len()
        }
        fn shapes(&self) -> Vec<Shape> {
            self.sent
                .borrow()
                .iter()
                .map(|r| (r.path().to_owned(), r.query().to_vec()))
                .collect()
        }
    }

    impl Transport for Script {
        fn send(&self, request: &Request) -> Result<Reply, TransportFailure> {
            self.sent.borrow_mut().push(request.clone());
            self.replies
                .borrow_mut()
                .pop_front()
                .expect("unscripted send")
        }
    }

    fn epoch_var(record: &[u8], create: u64, modify: u64) -> Result<Reply, TransportFailure> {
        Ok(Reply::indexed(
            200,
            format!(
                r#"{{"Namespace":"{NS}","Path":"{EPOCH_PATH}","CreateIndex":{create},"ModifyIndex":{modify},"Items":{{"record":"{}"}}}}"#,
                hex_encode(record)
            )
            .into_bytes(),
            modify,
        ))
    }

    fn row(path: &str, create: u64, modify: u64) -> String {
        format!(
            r#"{{"Namespace":"{NS}","Path":"{path}","CreateIndex":{create},"ModifyIndex":{modify}}}"#
        )
    }

    fn page(rows: &[String], index: u64, next: Option<&str>) -> Result<Reply, TransportFailure> {
        Ok(Reply::paged(
            200,
            format!("[{}]", rows.join(",")).into_bytes(),
            index,
            next.map(str::to_owned),
        ))
    }

    fn path(i: usize) -> String {
        format!("drbd-csi-scratch/k{i:05}")
    }

    fn get_shape() -> Shape {
        (
            format!("/v1/var/{EPOCH_PATH}"),
            vec![("namespace", NS.to_owned())],
        )
    }

    fn list_shape(token: Option<&str>) -> Shape {
        let mut q = vec![
            ("namespace", NS.to_owned()),
            ("prefix", "drbd-csi-scratch/".to_owned()),
            ("per_page", "100".to_owned()),
        ];
        if let Some(t) = token {
            q.push(("next_token", t.to_owned()));
        }
        ("/v1/vars".to_owned(), q)
    }

    /// Paths of `n` non-epoch keys plus the epoch, sorted, split into pages
    /// of `per` with observed-format tokens.
    fn pages(
        n: usize,
        per: usize,
        index: u64,
    ) -> (Vec<Result<Reply, TransportFailure>>, Vec<String>) {
        let mut paths: Vec<String> = (0..n).map(path).collect();
        paths.push(EPOCH_PATH.to_owned());
        paths.sort();
        let chunks: Vec<&[String]> = paths.chunks(per).collect();
        let mut out = Vec::new();
        let mut tokens = Vec::new();
        for (i, chunk) in chunks.iter().enumerate() {
            let rows: Vec<String> = chunk
                .iter()
                .map(|p| {
                    if p == EPOCH_PATH {
                        row(p, 5, 5)
                    } else {
                        row(p, 3, 7)
                    }
                })
                .collect();
            let next = chunks.get(i + 1).map(|c| format!("{NS}.{}", c[0]));
            if let Some(t) = &next {
                tokens.push(t.clone());
            }
            out.push(page(&rows, index, next.as_deref()));
        }
        (out, tokens)
    }

    fn run(replies: Vec<Result<Reply, TransportFailure>>) -> (Result<VisibleScan, Gap>, Script) {
        let s = Script::default();
        for r in replies {
            s.push(r);
        }
        let vars = Variables::new(NS, &s).unwrap();
        let got = vars.scan_visible(EPOCH);
        (got, s)
    }

    fn fails(replies: Vec<Result<Reply, TransportFailure>>, gap: Gap) {
        let n = replies.len();
        let (got, s) = run(replies);
        assert_eq!(got.err(), Some(gap));
        assert_eq!(s.count(), n, "request count");
        assert!(s.replies.borrow().is_empty());
    }

    #[test]
    fn eleven_pages_exact_requests_sorted_and_redacted() {
        let (list, tokens) = pages(1001, 100, 40);
        assert_eq!(list.len(), 11);
        let mut replies = vec![epoch_var(&EPOCH, 5, 5)];
        replies.extend(list);
        replies.push(epoch_var(&EPOCH, 5, 5));
        let (got, s) = run(replies);
        let scan = got.expect("scan");
        assert_eq!(scan.len(), 1001);
        assert_eq!(scan.entries().len(), 1001);
        for (i, (key, rev)) in scan.entries().enumerate() {
            assert_eq!(key, format!("k{i:05}"));
            assert_eq!(
                *rev,
                encode_revision(NS, &path(i), NonZeroU64::new(7).unwrap())
            );
        }
        assert_eq!(scan.index.get(), 40);
        let mut want = vec![get_shape(), list_shape(None)];
        want.extend(tokens.iter().map(|t| list_shape(Some(t))));
        want.push(get_shape());
        assert_eq!(s.shapes(), want);
        assert_eq!(tokens[0], format!("{NS}.drbd-csi-scratch/k00100"));
        assert!(
            s.sent
                .borrow()
                .iter()
                .all(|r| r.method() == Method::Get && r.body().is_none())
        );

        let reply = Reply::paged(200, b"[]".to_vec(), 9, Some("scratch.CANARY".into()));
        let dbg = format!("{scan:?} {reply:?} {:?}", s.sent.borrow());
        for needle in ["CANARY", NS, "k00", "drbd-csi", "epoch"] {
            assert!(!dbg.contains(needle), "{needle} leaked: {dbg}");
        }
    }

    #[test]
    fn single_page_and_epoch_only() {
        let (list, _) = pages(0, 100, 9);
        let mut replies = vec![epoch_var(&EPOCH, 5, 5)];
        replies.extend(list);
        replies.push(epoch_var(&EPOCH, 5, 5));
        let (got, s) = run(replies);
        assert!(got.expect("scan").is_empty());
        assert_eq!(s.shapes(), vec![get_shape(), list_shape(None), get_shape()]);
    }

    #[test]
    fn zero_epoch_rejected_before_io() {
        let s = Script::default();
        let vars = Variables::new(NS, &s).unwrap();
        assert_eq!(vars.scan_visible([0; 16]).err(), Some(Gap::Invalid));
        assert_eq!(s.count(), 0);
    }

    fn two_pages(index2: u64, second_first: &str) -> Vec<Result<Reply, TransportFailure>> {
        vec![
            epoch_var(&EPOCH, 5, 5),
            page(
                &[row(&path(0), 1, 2)],
                9,
                Some(&format!("{NS}.{}", path(1))),
            ),
            page(
                &[row(second_first, 1, 2), row(EPOCH_PATH, 5, 5)],
                index2,
                None,
            ),
        ]
    }

    #[test]
    fn epoch_failures() {
        let other = *b"epoch-OTHER-0000";
        let ok = || page(&[row(EPOCH_PATH, 5, 5)], 9, None);
        fails(vec![epoch_var(&other, 5, 5)], Gap::Replaced);
        fails(vec![Ok(Reply::indexed(404, Vec::new(), 9))], Gap::Missing);
        fails(
            vec![Ok(Reply::indexed(403, b"denied".to_vec(), 9))],
            Gap::Unavailable,
        );
        // ACL-masked or missing epoch row is not absence.
        fails(
            vec![epoch_var(&EPOCH, 5, 5), page(&[], 9, None)],
            Gap::Unavailable,
        );
        // Mutated or recreated epoch row.
        fails(
            vec![
                epoch_var(&EPOCH, 5, 5),
                page(&[row(EPOCH_PATH, 5, 6)], 9, None),
            ],
            Gap::Replaced,
        );
        fails(
            vec![
                epoch_var(&EPOCH, 5, 5),
                page(&[row(EPOCH_PATH, 8, 8)], 9, None),
            ],
            Gap::Replaced,
        );
        // Recreated or changed by the final read.
        fails(
            vec![epoch_var(&EPOCH, 5, 5), ok(), epoch_var(&EPOCH, 10, 10)],
            Gap::Replaced,
        );
        fails(
            vec![epoch_var(&EPOCH, 5, 5), ok(), epoch_var(&other, 5, 5)],
            Gap::Replaced,
        );
        fails(
            vec![
                epoch_var(&EPOCH, 5, 5),
                ok(),
                Ok(Reply::indexed(404, Vec::new(), 9)),
            ],
            Gap::Missing,
        );
    }

    #[test]
    fn index_change_and_wrong_next_row() {
        let mut r = two_pages(9, &path(1));
        r.push(epoch_var(&EPOCH, 5, 5));
        assert_eq!(run(r).0.expect("ok").len(), 2);
        fails(two_pages(10, &path(1)), Gap::Unavailable);
        fails(two_pages(8, &path(1)), Gap::Rollback);
        fails(two_pages(9, &path(2)), Gap::Unavailable);
        // Next page repeats the last returned row.
        let mut r = two_pages(9, &path(1));
        r[2] = page(&[row(&path(1), 1, 2), row(&path(1), 1, 2)], 9, None);
        fails(r, Gap::Unavailable);
        // Timeout on a follow-up page.
        let mut r = two_pages(9, &path(1));
        r[2] = Err(TransportFailure);
        fails(r, Gap::Interrupted);
    }

    #[test]
    fn rejected_tokens_send_nothing_more() {
        let first = [row(&path(0), 1, 2), row(&path(2), 1, 2)];
        let bad = [
            String::new(),
            "scratch.".into(),
            format!("other.{}", path(3)),
            format!("{NS}{}", path(3)),
            format!("{NS}.{}", path(0)),
            format!("{NS}.{}", path(2)),
            format!("{NS}.{}", path(1)),
            format!("{NS}.drbd-csi-scratch//k9"),
            format!("{NS}.drbd-csi-scratch/K9"),
            format!("{NS}.drbd-csi-scratch2/k9"),
            format!("{NS}.drbd-csi-scratch/k9&namespace=other"),
            format!("{NS}.drbd-csi-scratch/k9%2f"),
            format!("{NS}.{}", "drbd-csi-scratch/k9").repeat(9),
        ];
        for t in bad {
            fails(
                vec![epoch_var(&EPOCH, 5, 5), page(&first, 9, Some(&t))],
                Gap::Unavailable,
            );
        }
        // Non-final empty page.
        fails(
            vec![
                epoch_var(&EPOCH, 5, 5),
                page(&[], 9, Some(&format!("{NS}.{}", path(1)))),
            ],
            Gap::Unavailable,
        );
    }

    #[test]
    fn malformed_pages() {
        let e = || epoch_var(&EPOCH, 5, 5);
        let over: Vec<String> = (0..=SCAN_PAGE_ROWS).map(|i| row(&path(i), 1, 1)).collect();
        let cases = vec![
            page(&over, 9, None),
            Ok(Reply::paged(200, vec![b' '; super::super::super::MAX_REPLY_BYTES + 1], 9, None)),
            page(&[row(&path(1), 1, 1), row(&path(0), 1, 1)], 9, None),
            page(&[row(&path(0), 1, 10)], 9, None),
            page(&[row(&path(0), 3, 2)], 9, None),
            page(&[row("drbd-csi-scratch2/a", 1, 1)], 9, None),
            page(
                &[r#"{"Namespace":"scratch","Path":"drbd-csi-scratch/a","CreateIndex":1,"ModifyIndex":1,"Lock":{}}"#.into()],
                9,
                None,
            ),
            page(
                &[r#"{"Namespace":"other","Path":"drbd-csi-scratch/a","CreateIndex":1,"ModifyIndex":1}"#.into()],
                9,
                None,
            ),
            page(&[], 0, None),
            Ok(Reply::paged(403, b"denied".to_vec(), 9, None)),
            // Unpaged reply to a paged request.
            Ok(Reply::indexed(200, b"[]".to_vec(), 9)),
            Ok(Reply::new(200, b"[]".to_vec())),
        ];
        for c in cases {
            fails(vec![e(), c], Gap::Unavailable);
        }
        fails(vec![e(), Err(TransportFailure)], Gap::Interrupted);
    }

    #[test]
    fn page_and_row_caps() {
        // MAX_SCAN_PAGES pages, each still advertising more: stops without
        // a further request.
        let (list, _) = pages(MAX_SCAN_PAGES + 5, 1, 9);
        let mut r = vec![epoch_var(&EPOCH, 5, 5)];
        r.extend(list.into_iter().take(MAX_SCAN_PAGES));
        fails(r, Gap::Unavailable);
        // Total row cap, including the epoch row.
        let (list, _) = pages(MAX_SCAN_ROWS + 50, 100, 9);
        let take = MAX_SCAN_ROWS / 100 + 1;
        let mut r = vec![epoch_var(&EPOCH, 5, 5)];
        r.extend(list.into_iter().take(take));
        fails(r, Gap::Unavailable);
    }

    fn wait_shape(index: u64) -> Shape {
        let mut s = list_shape(None);
        s.1.push(("index", index.to_string()));
        s.1.push(("wait", "2s".to_owned()));
        s
    }

    fn assert_poisoned(sess: &mut ScanSession<'_, &Script>, s: &Script) {
        let n = s.count();
        assert_eq!(sess.scan().err(), Some(Gap::Invalid));
        assert_eq!(sess.watch(), Err(Gap::Invalid));
        assert_eq!(sess.watch(), Err(Gap::Invalid));
        assert_eq!(s.count(), n, "I/O after poison");
    }

    #[test]
    fn session_eleven_pages_quiet_then_unrelated_dirty() {
        let s = Script::default();
        let vars = Variables::new(NS, &s).unwrap();
        let (list, _) = pages(1001, 100, 40);
        s.push(epoch_var(&EPOCH, 5, 5));
        list.into_iter().for_each(|r| s.push(r));
        s.push(epoch_var(&EPOCH, 5, 5));
        let mut sess = vars.scan_session(EPOCH).expect("open");
        assert_eq!(sess.scan().unwrap().len(), 1001);
        let opened = s.count();
        assert_eq!(opened, 13);

        // Quiet: same index and rows.
        let (list, tokens) = pages(1001, 100, 40);
        s.push(epoch_var(&EPOCH, 5, 5));
        list.into_iter().for_each(|r| s.push(r));
        s.push(epoch_var(&EPOCH, 5, 5));
        assert_eq!(sess.watch(), Ok(ScanStep::Quiet));
        let mut want = vec![get_shape(), wait_shape(40)];
        want.extend(tokens.iter().map(|t| list_shape(Some(t))));
        want.push(get_shape());
        assert_eq!(s.shapes()[opened..], want[..]);

        // Unrelated advance: identical rows, still dirty; next wait uses 45.
        let (list, _) = pages(1001, 100, 45);
        s.push(epoch_var(&EPOCH, 5, 5));
        list.into_iter().for_each(|r| s.push(r));
        s.push(epoch_var(&EPOCH, 5, 5));
        assert_eq!(sess.watch(), Ok(ScanStep::Dirty));
        assert_eq!(sess.scan().unwrap().index.get(), 45);
        let (list, _) = pages(1001, 100, 45);
        let at = s.count();
        s.push(epoch_var(&EPOCH, 5, 5));
        list.into_iter().for_each(|r| s.push(r));
        s.push(epoch_var(&EPOCH, 5, 5));
        assert_eq!(sess.watch(), Ok(ScanStep::Quiet));
        assert_eq!(s.shapes()[at + 1], wait_shape(45));
        assert!(s.replies.borrow().is_empty());

        let dbg = format!("{sess:?} {:?}", sess.scan().unwrap());
        for needle in ["CANARY", NS, "k00", "drbd-csi", "epoch"] {
            assert!(!dbg.contains(needle), "{needle} leaked: {dbg}");
        }
    }

    /// Opens on `a`(3,7) + epoch at index 9, then runs one watch.
    fn session_case(after: Vec<Result<Reply, TransportFailure>>, want: Result<ScanStep, Gap>) {
        let s = Script::default();
        let vars = Variables::new(NS, &s).unwrap();
        s.push(epoch_var(&EPOCH, 5, 5));
        s.push(page(&[row(&path(0), 3, 7), row(EPOCH_PATH, 5, 5)], 9, None));
        s.push(epoch_var(&EPOCH, 5, 5));
        let mut sess = vars.scan_session(EPOCH).expect("open");
        let n = after.len();
        after.into_iter().for_each(|r| s.push(r));
        assert_eq!(sess.watch(), want);
        assert_eq!(s.count(), 3 + n, "request count");
        assert!(s.replies.borrow().is_empty());
        match want {
            Ok(_) => assert!(sess.scan().is_ok()),
            Err(_) => assert_poisoned(&mut sess, &s),
        }
    }

    fn one(rows: &[(usize, u64, u64)], index: u64) -> Vec<Result<Reply, TransportFailure>> {
        let mut r: Vec<String> = rows.iter().map(|&(i, c, m)| row(&path(i), c, m)).collect();
        r.push(row(EPOCH_PATH, 5, 5));
        vec![
            epoch_var(&EPOCH, 5, 5),
            page(&r, index, None),
            epoch_var(&EPOCH, 5, 5),
        ]
    }

    #[test]
    fn session_changes_and_continuity() {
        session_case(one(&[(0, 3, 7)], 9), Ok(ScanStep::Quiet));
        session_case(one(&[(0, 3, 10)], 12), Ok(ScanStep::Dirty));
        session_case(one(&[(0, 3, 7), (1, 10, 11)], 12), Ok(ScanStep::Dirty));
        // Changed ModifyIndex not above the old table index.
        session_case(one(&[(0, 3, 8)], 12), Err(Gap::Rollback));
        // Addition created at or before the old table index.
        session_case(one(&[(0, 3, 7), (1, 4, 4)], 12), Err(Gap::Rollback));
        // Loss is never compensated by a new row.
        session_case(one(&[(1, 11, 11)], 12), Err(Gap::Missing));
        session_case(one(&[(0, 11, 11)], 12), Err(Gap::Replaced));
        session_case(one(&[(0, 3, 6)], 12), Err(Gap::Rollback));
        // Same index: ACL drift, loss, recreation, regression.
        session_case(one(&[(0, 3, 7), (1, 4, 4)], 9), Err(Gap::Unavailable));
        session_case(one(&[], 9), Err(Gap::Missing));
        session_case(one(&[(0, 8, 8)], 9), Err(Gap::Replaced));
        session_case(one(&[(0, 3, 6)], 9), Err(Gap::Rollback));
    }

    #[test]
    fn session_failures_poison() {
        let e = || epoch_var(&EPOCH, 5, 5);
        // First-page rollback refused before anything else is sent.
        session_case(
            vec![e(), page(&[row(&path(0), 3, 7)], 8, Some("x"))],
            Err(Gap::Rollback),
        );
        // Epoch changed with the same value (recreated), at either GET.
        session_case(vec![epoch_var(&EPOCH, 10, 10)], Err(Gap::Replaced));
        let mut r = one(&[(0, 3, 7)], 12);
        r[2] = epoch_var(&EPOCH, 10, 10);
        session_case(r, Err(Gap::Replaced));
        session_case(
            vec![Ok(Reply::indexed(404, Vec::new(), 9))],
            Err(Gap::Missing),
        );
        // Timeout on the blocking page.
        session_case(vec![e(), Err(TransportFailure)], Err(Gap::Interrupted));
        let tok = format!("{NS}.{}", path(1));
        let first = || page(&[row(&path(0), 3, 7)], 12, Some(&tok));
        // Advance between pages.
        session_case(
            vec![
                e(),
                first(),
                page(&[row(&path(1), 10, 10), row(EPOCH_PATH, 5, 5)], 13, None),
            ],
            Err(Gap::Unavailable),
        );
        // Timeout between pages.
        session_case(
            vec![e(), first(), Err(TransportFailure)],
            Err(Gap::Interrupted),
        );
        // Conflicting continuation.
        session_case(
            vec![
                e(),
                first(),
                page(&[row(&path(2), 10, 10), row(EPOCH_PATH, 5, 5)], 12, None),
            ],
            Err(Gap::Unavailable),
        );
        session_case(
            vec![
                e(),
                page(
                    &[row(&path(0), 3, 7)],
                    12,
                    Some(&format!("{NS}.{}", path(0))),
                ),
            ],
            Err(Gap::Unavailable),
        );
        // Truncated: non-final empty page.
        session_case(vec![e(), page(&[], 12, Some(&tok))], Err(Gap::Unavailable));
        // Hidden epoch row.
        session_case(
            vec![e(), page(&[row(&path(0), 3, 7)], 12, None)],
            Err(Gap::Unavailable),
        );
        // Continuation pages never carry index/wait.
        let s = Script::default();
        let vars = Variables::new(NS, &s).unwrap();
        for r in one(&[(0, 3, 7)], 9) {
            s.push(r);
        }
        let mut sess = vars.scan_session(EPOCH).unwrap();
        s.push(e());
        s.push(first());
        s.push(page(
            &[row(&path(1), 10, 10), row(EPOCH_PATH, 5, 5)],
            12,
            None,
        ));
        s.push(e());
        assert_eq!(sess.watch(), Ok(ScanStep::Dirty));
        let shapes = s.shapes();
        assert_eq!(shapes[4], wait_shape(9));
        assert_eq!(shapes[5], list_shape(Some(&tok)));
        assert_eq!(sess.scan().unwrap().len(), 2);
    }

    fn var_at(path: &str, record: &[u8], modify: u64) -> Result<Reply, TransportFailure> {
        Ok(Reply::indexed(
            200,
            format!(
                r#"{{"Namespace":"{NS}","Path":"{path}","CreateIndex":3,"ModifyIndex":{modify},"Items":{{"record":"{}"}}}}"#,
                hex_encode(record)
            )
            .into_bytes(),
            modify,
        ))
    }

    fn key_shape(i: usize) -> Shape {
        (
            format!("/v1/var/{}", path(i)),
            vec![("namespace", NS.to_owned())],
        )
    }

    /// Opens a session over `n` keys (3,7) at table index `index`.
    fn open_n<'v, 's>(
        vars: &'v Variables<&'s Script>,
        s: &Script,
        n: usize,
        index: u64,
    ) -> ScanSession<'v, &'s Script> {
        let (list, _) = pages(n, 100, index);
        s.push(epoch_var(&EPOCH, 5, 5));
        list.into_iter().for_each(|r| s.push(r));
        s.push(epoch_var(&EPOCH, 5, 5));
        vars.scan_session(EPOCH).expect("open")
    }

    /// Scripts one successful batch over keys `from..to`.
    fn push_batch(s: &Script, from: usize, to: usize) {
        s.push(epoch_var(&EPOCH, 5, 5));
        for i in from..to {
            s.push(var_at(&path(i), format!("v{i}").as_bytes(), 7));
        }
        s.push(epoch_var(&EPOCH, 5, 5));
    }

    #[test]
    fn reader_1001_keys_exact_chunks_and_end_without_io() {
        let s = Script::default();
        let vars = Variables::new(NS, &s).unwrap();
        let mut sess = open_n(&vars, &s, 1001, 40);
        let opened = s.count();
        let big: Vec<u8> = (0..8192u32).map(|i| (i % 251) as u8).collect();
        let mut reader = sess.records().expect("reader");
        let mut seen = 0;
        for b in 0..11 {
            let from = b * READ_BATCH_ROWS;
            let to = (from + READ_BATCH_ROWS).min(1001);
            let before = s.count();
            if b == 5 {
                s.push(epoch_var(&EPOCH, 5, 5));
                s.push(var_at(&path(from), &big, 7));
                for i in from + 1..to {
                    s.push(var_at(&path(i), format!("v{i}").as_bytes(), 7));
                }
                s.push(epoch_var(&EPOCH, 5, 5));
            } else {
                push_batch(&s, from, to);
            }
            let got = reader.next_batch().expect("batch").expect("some");
            assert_eq!(got.len(), to - from);
            for (j, r) in got.iter().enumerate() {
                let i = from + j;
                assert_eq!(r.key(), format!("k{i:05}"));
                assert_eq!(
                    *r.revision(),
                    encode_revision(NS, &path(i), NonZeroU64::new(7).unwrap())
                );
                if b == 5 && j == 0 {
                    assert_eq!(r.record(), &big[..]);
                } else {
                    assert_eq!(r.record(), format!("v{i}").as_bytes());
                }
            }
            let mut want = vec![get_shape()];
            want.extend((from..to).map(key_shape));
            want.push(get_shape());
            assert_eq!(s.shapes()[before..], want[..]);
            seen += got.len();
        }
        assert_eq!(seen, 1001);
        assert_eq!(s.count(), opened + 1001 + 2 * 11);
        let n = s.count();
        assert!(reader.next_batch().expect("end").is_none());
        assert!(reader.next_batch().expect("end").is_none());
        assert_eq!(s.count(), n, "I/O at end");
        let dbg = format!("{reader:?}");
        for needle in ["CANARY", NS, "k00", "drbd-csi", "epoch", "v1", "40", "7"] {
            assert!(!dbg.contains(needle), "{needle} leaked: {dbg}");
        }
        // Reading consumed no table change: next watch waits on 40, Quiet.
        let (list, _) = pages(1001, 100, 40);
        s.push(epoch_var(&EPOCH, 5, 5));
        list.into_iter().for_each(|r| s.push(r));
        s.push(epoch_var(&EPOCH, 5, 5));
        assert_eq!(sess.watch(), Ok(ScanStep::Quiet));
        assert_eq!(s.shapes()[n + 1], wait_shape(40));
        assert!(s.replies.borrow().is_empty());
    }

    #[test]
    fn reader_empty_scan_ends_without_io() {
        let s = Script::default();
        let vars = Variables::new(NS, &s).unwrap();
        let mut sess = open_n(&vars, &s, 0, 9);
        let n = s.count();
        let mut reader = sess.records().unwrap();
        assert!(reader.next_batch().unwrap().is_none());
        assert_eq!(s.count(), n);
    }

    #[test]
    fn reader_early_drop_then_dirty_then_fresh_read() {
        let s = Script::default();
        let vars = Variables::new(NS, &s).unwrap();
        let mut sess = open_n(&vars, &s, 150, 40);
        push_batch(&s, 0, 100);
        {
            let mut reader = sess.records().unwrap();
            assert_eq!(reader.next_batch().unwrap().unwrap().len(), 100);
        }
        // Watch from the old scan after an early drop.
        let at = s.count();
        let (list, _) = pages(150, 100, 45);
        s.push(epoch_var(&EPOCH, 5, 5));
        list.into_iter().for_each(|r| s.push(r));
        s.push(epoch_var(&EPOCH, 5, 5));
        assert_eq!(sess.watch(), Ok(ScanStep::Dirty));
        assert_eq!(s.shapes()[at + 1], wait_shape(40));
        // A fresh reader starts at the first key again.
        let before = s.count();
        push_batch(&s, 0, 100);
        push_batch(&s, 100, 150);
        let mut reader = sess.records().unwrap();
        let first = reader.next_batch().unwrap().unwrap();
        assert_eq!(first[0].key(), "k00000");
        assert_eq!(s.shapes()[before + 1], key_shape(0));
        let second = reader.next_batch().unwrap().unwrap();
        assert_eq!(second.len(), 50);
        assert_eq!(second[49].key(), "k00149");
        assert!(reader.next_batch().unwrap().is_none());
        assert_eq!(s.count(), before + 102 + 52);
        assert!(s.replies.borrow().is_empty());
    }

    /// Opens 150 keys, optionally reads the first batch, then scripts
    /// `replies` for the next batch, which must fail with `gap`.
    fn reader_fails(middle: bool, replies: Vec<Result<Reply, TransportFailure>>, gap: Gap) {
        let s = Script::default();
        let vars = Variables::new(NS, &s).unwrap();
        let mut sess = open_n(&vars, &s, 150, 40);
        let mut reader = sess.records().unwrap();
        if middle {
            push_batch(&s, 0, 100);
            assert_eq!(reader.next_batch().unwrap().unwrap().len(), 100);
        }
        let n = s.count() + replies.len();
        replies.into_iter().for_each(|r| s.push(r));
        assert_eq!(reader.next_batch().err(), Some(gap));
        assert_eq!(s.count(), n, "request count");
        assert!(s.replies.borrow().is_empty());
        assert_eq!(reader.next_batch().err(), Some(Gap::Invalid));
        assert_eq!(sess.records().err(), Some(Gap::Invalid));
        assert_poisoned(&mut sess, &s);
    }

    #[test]
    fn reader_failures_poison_without_more_io() {
        for middle in [false, true] {
            let base = if middle { 100 } else { 0 };
            let end = if middle { 150 } else { 100 };
            let e = || epoch_var(&EPOCH, 5, 5);
            let good = |to: usize| -> Vec<Result<Reply, TransportFailure>> {
                let mut v = vec![e()];
                v.extend((base..to).map(|i| var_at(&path(i), b"v", 7)));
                v
            };
            // Epoch replaced at either boundary.
            reader_fails(middle, vec![epoch_var(&EPOCH, 10, 10)], Gap::Replaced);
            reader_fails(
                middle,
                vec![epoch_var(b"epoch-OTHER-0000", 5, 5)],
                Gap::Replaced,
            );
            let mut r = good(end);
            r.push(epoch_var(&EPOCH, 10, 10));
            reader_fails(middle, r, Gap::Replaced);
            let mut r = good(end);
            r.push(Ok(Reply::indexed(404, Vec::new(), 9)));
            reader_fails(middle, r, Gap::Missing);
            // Stale first and final value of the batch.
            let mut r = good(base);
            r.push(var_at(&path(base), b"v", 8));
            reader_fails(middle, r, Gap::Replaced);
            let mut r = good(end - 1);
            r.push(var_at(&path(end - 1), b"v", 41));
            reader_fails(middle, r, Gap::Replaced);
            // Permission loss, masking, malformed value, timeout.
            let mut r = good(base + 1);
            r.push(Ok(Reply::indexed(403, b"denied".to_vec(), 9)));
            reader_fails(middle, r, Gap::Unavailable);
            let mut r = good(base + 1);
            r.push(Ok(Reply::indexed(404, Vec::new(), 9)));
            reader_fails(middle, r, Gap::Missing);
            let mut r = good(base + 1);
            r.push(Ok(Reply::indexed(200, b"{not json".to_vec(), 9)));
            reader_fails(middle, r, Gap::Unavailable);
            let mut r = good(base + 1);
            r.push(Err(TransportFailure));
            reader_fails(middle, r, Gap::Unavailable);
        }
    }

    #[test]
    fn records_refused_after_watch_poison() {
        let s = Script::default();
        let vars = Variables::new(NS, &s).unwrap();
        let mut sess = open_n(&vars, &s, 1, 9);
        s.push(Err(TransportFailure));
        assert_eq!(sess.watch(), Err(Gap::Unavailable));
        let n = s.count();
        assert_eq!(sess.records().err(), Some(Gap::Invalid));
        assert_eq!(s.count(), n);
    }

    #[test]
    fn session_zero_epoch_rejected_before_io() {
        let s = Script::default();
        let vars = Variables::new(NS, &s).unwrap();
        assert_eq!(vars.scan_session([0; 16]).err(), Some(Gap::Invalid));
        assert_eq!(s.count(), 0);
    }

    /// Opens `n` keys (3,7) at index 40 on `vars`, then poisons it with an
    /// interrupted blocking page.
    fn poisoned_n<'v, 's>(
        vars: &'v Variables<&'s Script>,
        s: &Script,
        n: usize,
    ) -> ScanSession<'v, &'s Script> {
        let mut sess = open_n(vars, s, n, 40);
        s.push(epoch_var(&EPOCH, 5, 5));
        s.push(Err(TransportFailure));
        assert_eq!(sess.watch(), Err(Gap::Interrupted));
        sess
    }

    fn assert_dead(sess: &mut ScanSession<'_, &Script>, s: &Script) {
        let n = s.count();
        assert_eq!(sess.records().err(), Some(Gap::Invalid));
        assert_poisoned(sess, s);
        assert_eq!(s.count(), n);
    }

    #[test]
    fn relist_refused_on_live_or_foreign_before_io() {
        let s = Script::default();
        let vars = Variables::new(NS, &s).unwrap();
        let live = open_n(&vars, &s, 3, 40);
        let t = Script::default();
        let target = Variables::new(NS, &t).unwrap();
        let n = s.count();
        assert_eq!(live.relist_on(&target).err(), Some(Gap::Invalid));
        assert_eq!(s.count(), n, "source I/O");
        assert!(live.scan().is_ok());
        let mut dead = poisoned_n(&vars, &s, 3);
        let n = s.count();
        let other = Variables::new("other", &t).unwrap();
        assert_eq!(dead.relist_on(&other).err(), Some(Gap::Invalid));
        assert_eq!(t.count(), 0);
        assert_eq!(s.count(), n, "source I/O");
        assert_dead(&mut dead, &s);
    }

    #[test]
    fn relist_quiet_multi_page_then_records_and_watch() {
        let s = Script::default();
        let vars = Variables::new(NS, &s).unwrap();
        let mut dead = poisoned_n(&vars, &s, 150);
        let src = s.count();
        let t = Script::default();
        let target = Variables::new(NS, &t).unwrap();
        let (list, tokens) = pages(150, 100, 40);
        t.push(epoch_var(&EPOCH, 5, 5));
        list.into_iter().for_each(|r| t.push(r));
        t.push(epoch_var(&EPOCH, 5, 5));
        let (mut sess, step) = dead.relist_on(&target).expect("relist");
        assert_eq!(step, ScanStep::Quiet);
        // Nonblocking full pagination only on the target.
        let mut want = vec![get_shape(), list_shape(None)];
        want.extend(tokens.iter().map(|t| list_shape(Some(t))));
        want.push(get_shape());
        assert_eq!(t.shapes(), want);
        assert_eq!(s.count(), src);
        assert_dead(&mut dead, &s);
        assert_eq!(sess.scan().unwrap().len(), 150);

        // Usable records and watch on the new session, from index 40.
        push_batch(&t, 0, 100);
        push_batch(&t, 100, 150);
        {
            let mut reader = sess.records().unwrap();
            assert_eq!(reader.next_batch().unwrap().unwrap()[0].key(), "k00000");
            assert_eq!(reader.next_batch().unwrap().unwrap().len(), 50);
            assert!(reader.next_batch().unwrap().is_none());
        }
        let at = t.count();
        let (list, _) = pages(150, 100, 40);
        t.push(epoch_var(&EPOCH, 5, 5));
        list.into_iter().for_each(|r| t.push(r));
        t.push(epoch_var(&EPOCH, 5, 5));
        assert_eq!(sess.watch(), Ok(ScanStep::Quiet));
        assert_eq!(t.shapes()[at + 1], wait_shape(40));
        assert!(t.replies.borrow().is_empty());
        assert_eq!(s.count(), src);

        let dbg = format!("{sess:?} {dead:?}");
        for needle in ["CANARY", NS, "k00", "drbd-csi", "epoch", "40"] {
            assert!(!dbg.contains(needle), "{needle} leaked: {dbg}");
        }
    }

    #[test]
    fn relist_dirty_multi_page_then_watch_from_new_index() {
        let s = Script::default();
        let vars = Variables::new(NS, &s).unwrap();
        let dead = poisoned_n(&vars, &s, 2);
        let t = Script::default();
        let target = Variables::new(NS, &t).unwrap();
        let tok = format!("{NS}.{}", path(1));
        t.push(epoch_var(&EPOCH, 5, 5));
        t.push(page(&[row(&path(0), 3, 50)], 52, Some(&tok)));
        t.push(page(
            &[
                row(&path(1), 3, 7),
                row(&path(2), 51, 51),
                row(EPOCH_PATH, 5, 5),
            ],
            52,
            None,
        ));
        t.push(epoch_var(&EPOCH, 5, 5));
        let (mut sess, step) = dead.relist_on(&target).expect("relist");
        assert_eq!(step, ScanStep::Dirty);
        assert_eq!(sess.scan().unwrap().len(), 3);
        assert_eq!(
            t.shapes(),
            vec![
                get_shape(),
                list_shape(None),
                list_shape(Some(&tok)),
                get_shape()
            ]
        );
        let at = t.count();
        t.push(epoch_var(&EPOCH, 5, 5));
        t.push(Err(TransportFailure));
        assert_eq!(sess.watch(), Err(Gap::Interrupted));
        assert_eq!(t.shapes()[at + 1], wait_shape(52));
    }

    /// Poisoned source over k0,k1 (3,7) at 40; relists on a fresh target
    /// scripted with `replies`, which must fail with `gap`.
    fn relist_fails(replies: Vec<Result<Reply, TransportFailure>>, gap: Gap) {
        let s = Script::default();
        let vars = Variables::new(NS, &s).unwrap();
        let mut dead = poisoned_n(&vars, &s, 2);
        let src = s.count();
        let t = Script::default();
        let target = Variables::new(NS, &t).unwrap();
        let n = replies.len();
        replies.into_iter().for_each(|r| t.push(r));
        assert_eq!(dead.relist_on(&target).err(), Some(gap));
        assert_eq!(t.count(), n, "request count");
        assert!(t.replies.borrow().is_empty());
        assert_eq!(s.count(), src);
        assert_dead(&mut dead, &s);
        // Checkpoint survives: a later relist still compares to the old scan.
        let (list, _) = pages(2, 100, 40);
        t.push(epoch_var(&EPOCH, 5, 5));
        list.into_iter().for_each(|r| t.push(r));
        t.push(epoch_var(&EPOCH, 5, 5));
        let (sess, step) = dead.relist_on(&target).expect("retry relist");
        assert_eq!(step, ScanStep::Quiet);
        assert_eq!(sess.scan().unwrap().len(), 2);
    }

    #[test]
    fn relist_failures_produce_no_session() {
        let e = || epoch_var(&EPOCH, 5, 5);
        // Hidden, deleted, recreated or regressed prior rows.
        relist_fails(one(&[(0, 3, 7)], 40), Gap::Missing);
        relist_fails(one(&[(0, 3, 7)], 60), Gap::Missing);
        relist_fails(one(&[(0, 3, 7), (1, 55, 55)], 60), Gap::Replaced);
        relist_fails(one(&[(0, 3, 7), (1, 3, 6)], 60), Gap::Rollback);
        relist_fails(one(&[(0, 3, 7), (1, 3, 8)], 60), Gap::Rollback);
        relist_fails(one(&[(0, 3, 7), (1, 3, 7), (2, 9, 9)], 60), Gap::Rollback);
        // Same index, extra row: ACL drift.
        relist_fails(
            one(&[(0, 3, 7), (1, 3, 7), (2, 9, 9)], 40),
            Gap::Unavailable,
        );
        // Lower table index.
        relist_fails(one(&[(0, 3, 7), (1, 3, 7)], 39), Gap::Rollback);
        // Epoch with same bytes but a new revision, at either get or in the list.
        relist_fails(vec![epoch_var(&EPOCH, 10, 10)], Gap::Replaced);
        let mut r = one(&[(0, 3, 7), (1, 3, 7)], 40);
        r[2] = epoch_var(&EPOCH, 10, 10);
        relist_fails(r, Gap::Replaced);
        relist_fails(
            vec![
                e(),
                page(
                    &[
                        row(&path(0), 3, 7),
                        row(&path(1), 3, 7),
                        row(EPOCH_PATH, 10, 10),
                    ],
                    40,
                    None,
                ),
            ],
            Gap::Replaced,
        );
        relist_fails(vec![epoch_var(b"epoch-OTHER-0000", 5, 5)], Gap::Replaced);
        // 404 is never absence.
        relist_fails(vec![Ok(Reply::indexed(404, Vec::new(), 9))], Gap::Missing);
        let mut r = one(&[(0, 3, 7), (1, 3, 7)], 40);
        r[2] = Ok(Reply::indexed(404, Vec::new(), 9));
        relist_fails(r, Gap::Missing);
        // Conflict across pages, malformed reply, re-interruption.
        let tok = format!("{NS}.{}", path(1));
        let first = || page(&[row(&path(0), 3, 7)], 40, Some(&tok));
        relist_fails(
            vec![
                e(),
                first(),
                page(&[row(&path(1), 3, 7), row(EPOCH_PATH, 5, 5)], 41, None),
            ],
            Gap::Unavailable,
        );
        relist_fails(
            vec![
                e(),
                first(),
                page(&[row(&path(2), 3, 7), row(EPOCH_PATH, 5, 5)], 40, None),
            ],
            Gap::Unavailable,
        );
        relist_fails(
            vec![e(), Ok(Reply::paged(200, b"{bad".to_vec(), 40, None))],
            Gap::Unavailable,
        );
        relist_fails(vec![e(), Err(TransportFailure)], Gap::Interrupted);
        relist_fails(vec![e(), first(), Err(TransportFailure)], Gap::Interrupted);
    }

    #[test]
    fn relist_after_reader_poison() {
        let s = Script::default();
        let vars = Variables::new(NS, &s).unwrap();
        let mut sess = open_n(&vars, &s, 150, 40);
        {
            let mut reader = sess.records().unwrap();
            push_batch(&s, 0, 100);
            assert!(reader.next_batch().unwrap().is_some());
            s.push(epoch_var(&EPOCH, 5, 5));
            s.push(Err(TransportFailure));
            assert_eq!(reader.next_batch().err(), Some(Gap::Unavailable));
        }
        let t = Script::default();
        let target = Variables::new(NS, &t).unwrap();
        let (list, _) = pages(150, 100, 41);
        t.push(epoch_var(&EPOCH, 5, 5));
        list.into_iter().for_each(|r| t.push(r));
        t.push(epoch_var(&EPOCH, 5, 5));
        let (mut fresh, step) = sess.relist_on(&target).expect("relist");
        assert_eq!(step, ScanStep::Dirty);
        // New reader starts from the first row.
        push_batch(&t, 0, 100);
        assert_eq!(
            fresh.records().unwrap().next_batch().unwrap().unwrap()[0].key(),
            "k00000"
        );
        assert_dead(&mut sess, &s);
    }

    #[test]
    fn legacy_callers_reject_paged_replies() {
        let s = Script::default();
        let vars = Variables::new(NS, &s).unwrap();
        let body = format!(
            r#"{{"Namespace":"{NS}","Path":"drbd-csi-scratch/a","CreateIndex":1,"ModifyIndex":1,"Items":{{"record":"{}"}}}}"#,
            hex_encode(b"x")
        );
        let paged = |b: &str| Ok(Reply::paged(200, b.as_bytes().to_vec(), 1, None));
        s.push(paged(&body));
        assert_eq!(vars.get("a"), Err(ReadError::Unavailable));
        s.push(paged(&body));
        assert_eq!(vars.create("a", b"x"), Err(WriteError::Ambiguous));
        s.push(paged(&body));
        assert_eq!(vars.watch_key("a", None), Err(Gap::Unavailable));
        s.push(paged(&format!("[{}]", row("drbd-csi-scratch/a", 1, 1))));
        assert_eq!(vars.watch_prefix(None), Err(Gap::Unavailable));
        assert_eq!(s.count(), 4);
        // Unpaged forms still work.
        s.push(Ok(Reply::indexed(200, body.into_bytes(), 1)));
        assert!(matches!(vars.get("a"), Ok(Observation::Found { .. })));
        s.push(Ok(Reply::indexed(
            200,
            format!("[{}]", row("drbd-csi-scratch/a", 1, 1)).into_bytes(),
            1,
        )));
        assert!(matches!(
            vars.watch_prefix(None),
            Ok(PrefixStep::Baseline(_))
        ));
        assert!(
            s.sent
                .borrow()
                .iter()
                .all(|r| r.query().iter().all(|(k, _)| *k != "per_page"))
        );
    }

    fn epoch_rev(modify: u64) -> Revision {
        encode_revision(NS, EPOCH_PATH, NonZeroU64::new(modify).unwrap())
    }

    /// Inventory of keys `0..n` at `ModifyIndex` 7, reversed (any order).
    fn inventory(n: usize) -> Vec<(String, Revision)> {
        (0..n)
            .rev()
            .map(|i| {
                (
                    format!("k{i:05}"),
                    encode_revision(NS, &path(i), NonZeroU64::new(7).unwrap()),
                )
            })
            .collect()
    }

    fn refs(inv: &[(String, Revision)]) -> Vec<(&str, Revision)> {
        inv.iter().map(|(k, r)| (k.as_str(), r.clone())).collect()
    }

    /// Open (epoch, pages, epoch) over `n` keys (3,7) at `index`.
    fn push_open(s: &Script, n: usize, index: u64) {
        let (list, _) = pages(n, 100, index);
        s.push(epoch_var(&EPOCH, 5, 5));
        list.into_iter().for_each(|r| s.push(r));
        s.push(epoch_var(&EPOCH, 5, 5));
    }

    fn verified_fails(
        inv: &[(&str, Revision)],
        epoch: &Revision,
        replies: Vec<Result<Reply, TransportFailure>>,
        gap: Gap,
    ) {
        let s = Script::default();
        let vars = Variables::new(NS, &s).unwrap();
        let n = replies.len();
        replies.into_iter().for_each(|r| s.push(r));
        assert_eq!(vars.verified_session(EPOCH, epoch, inv).err(), Some(gap));
        assert_eq!(s.count(), n, "request count");
        assert!(s.replies.borrow().is_empty());
    }

    #[test]
    fn verified_multi_page_exact_requests_and_usable_session() {
        let s = Script::default();
        let vars = Variables::new(NS, &s).unwrap();
        let inv = inventory(150);
        push_open(&s, 150, 40);
        push_batch(&s, 0, 100);
        push_batch(&s, 100, 150);
        push_open(&s, 150, 40);
        let mut sess = vars
            .verified_session(EPOCH, &epoch_rev(5), &refs(&inv))
            .expect("verified");
        let (_, tokens) = pages(150, 100, 40);
        let scan_shapes = || {
            let mut v = vec![get_shape(), list_shape(None)];
            v.extend(tokens.iter().map(|t| list_shape(Some(t))));
            v.push(get_shape());
            v
        };
        let mut want = scan_shapes();
        want.push(get_shape());
        want.extend((0..100).map(key_shape));
        want.push(get_shape());
        want.push(get_shape());
        want.extend((100..150).map(key_shape));
        want.push(get_shape());
        want.extend(scan_shapes());
        assert_eq!(s.shapes(), want);
        assert!(s.replies.borrow().is_empty());
        assert_eq!(sess.scan().unwrap().len(), 150);
        assert_eq!(sess.scan().unwrap().index.get(), 40);
        // The returned session is usable: watch from 40, then read.
        let at = s.count();
        let (list, _) = pages(150, 100, 40);
        s.push(epoch_var(&EPOCH, 5, 5));
        list.into_iter().for_each(|r| s.push(r));
        s.push(epoch_var(&EPOCH, 5, 5));
        assert_eq!(sess.watch(), Ok(ScanStep::Quiet));
        assert_eq!(s.shapes()[at + 1], wait_shape(40));
        push_batch(&s, 0, 100);
        assert_eq!(
            sess.records().unwrap().next_batch().unwrap().unwrap()[0].key(),
            "k00000"
        );
        let dbg = format!("{sess:?}");
        for needle in ["CANARY", NS, "k00", "drbd-csi", "epoch", "40"] {
            assert!(!dbg.contains(needle), "{needle} leaked: {dbg}");
        }
    }

    #[test]
    fn verified_invalid_input_sends_nothing() {
        let inv = inventory(2);
        let good = refs(&inv);
        let e = epoch_rev(5);
        let k = |key: &'static str| -> (&'static str, Revision) {
            let p = format!("drbd-csi-scratch/{key}");
            (key, encode_revision(NS, &p, NonZeroU64::new(7).unwrap()))
        };
        let mut cases: Vec<(Vec<(&str, Revision)>, Revision)> = vec![
            (Vec::new(), e.clone()),
            // Duplicate key.
            (vec![good[0].clone(), good[0].clone()], e.clone()),
            // Invalid paths, meta and epoch.
            (vec![k("K9")], e.clone()),
            (vec![k("a//b")], e.clone()),
            (vec![k("meta")], e.clone()),
            (vec![k("meta/epoch")], e.clone()),
            (vec![k("meta/x")], e.clone()),
            // Revision for another key, namespace or a malformed one.
            (vec![(good[0].0, good[1].1.clone())], e.clone()),
            (
                vec![(
                    "k00000",
                    encode_revision("other", &path(0), NonZeroU64::new(7).unwrap()),
                )],
                e.clone(),
            ),
            (
                vec![("k00000", Revision::from_bytes(b"ow1:x".to_vec()))],
                e.clone(),
            ),
            // Bad epoch revisions.
            (good.clone(), Revision::from_bytes(Vec::new())),
            (
                good.clone(),
                encode_revision(NS, &path(0), NonZeroU64::new(5).unwrap()),
            ),
            (
                good.clone(),
                encode_revision("other", EPOCH_PATH, NonZeroU64::new(5).unwrap()),
            ),
        ];
        let big = inventory(MAX_SCAN_ROWS);
        cases.push((refs(&big), e.clone()));
        for (inv, epoch) in cases {
            verified_fails(&inv, &epoch, Vec::new(), Gap::Invalid);
        }
        let s = Script::default();
        let vars = Variables::new(NS, &s).unwrap();
        assert_eq!(
            vars.verified_session([0; 16], &e, &good).err(),
            Some(Gap::Invalid)
        );
        assert_eq!(s.count(), 0);
    }

    #[test]
    fn verified_metadata_mismatch_reads_no_values() {
        let inv = inventory(2);
        let good = refs(&inv);
        let e = epoch_rev(5);
        // Epoch replaced since the inventory.
        verified_fails(
            &good,
            &epoch_rev(4),
            one(&[(0, 3, 7), (1, 3, 7)], 9),
            Gap::Replaced,
        );
        // Omitted row on the very first list.
        verified_fails(&good, &e, one(&[(0, 3, 7)], 9), Gap::Missing);
        verified_fails(&good, &e, one(&[(1, 3, 7)], 9), Gap::Missing);
        // Smaller ModifyIndex.
        verified_fails(&good, &e, one(&[(0, 3, 6), (1, 3, 7)], 9), Gap::Rollback);
        // Larger ModifyIndex, extra row.
        verified_fails(&good, &e, one(&[(0, 3, 7), (1, 3, 8)], 9), Gap::Unavailable);
        verified_fails(
            &good,
            &e,
            one(&[(0, 3, 7), (1, 3, 7), (2, 3, 7)], 9),
            Gap::Unavailable,
        );
        // Malformed later page of the initial scan.
        let tok = format!("{NS}.{}", path(1));
        verified_fails(
            &good,
            &e,
            vec![
                epoch_var(&EPOCH, 5, 5),
                page(&[row(&path(0), 3, 7)], 9, Some(&tok)),
                Ok(Reply::paged(200, b"{bad".to_vec(), 9, None)),
            ],
            Gap::Unavailable,
        );
    }

    /// Open + first batch of 150 keys at 40, then `tail`.
    fn after_first_batch(
        tail: Vec<Result<Reply, TransportFailure>>,
    ) -> Vec<Result<Reply, TransportFailure>> {
        let s = Script::default();
        push_open(&s, 150, 40);
        push_batch(&s, 0, 100);
        let mut v: Vec<_> = s.replies.borrow_mut().drain(..).collect();
        v.extend(tail);
        v
    }

    #[test]
    fn verified_second_batch_failures() {
        let inv = inventory(150);
        let good = refs(&inv);
        let e = epoch_rev(5);
        let head = || {
            let mut v = vec![epoch_var(&EPOCH, 5, 5)];
            v.extend((100..120).map(|i| var_at(&path(i), b"v", 7)));
            v
        };
        let mut t = head();
        t.push(Ok(Reply::indexed(403, b"denied".to_vec(), 40)));
        verified_fails(&good, &e, after_first_batch(t), Gap::Unavailable);
        let mut t = head();
        t.push(Ok(Reply::indexed(404, Vec::new(), 40)));
        verified_fails(&good, &e, after_first_batch(t), Gap::Missing);
        let mut t = head();
        t.push(Err(TransportFailure));
        verified_fails(&good, &e, after_first_batch(t), Gap::Unavailable);
    }

    #[test]
    fn verified_final_relist_failures() {
        let inv = inventory(150);
        let good = refs(&inv);
        let e = epoch_rev(5);
        let reads = || {
            let s = Script::default();
            push_open(&s, 150, 40);
            push_batch(&s, 0, 100);
            push_batch(&s, 100, 150);
            let v: Vec<_> = s.replies.borrow_mut().drain(..).collect();
            v
        };
        // Index movement with identical rows.
        let mut r = reads();
        let (list, _) = pages(150, 100, 41);
        r.push(epoch_var(&EPOCH, 5, 5));
        r.extend(list);
        r.push(epoch_var(&EPOCH, 5, 5));
        verified_fails(&good, &e, r, Gap::Unavailable);
        // Malformed later page.
        let mut r = reads();
        let (mut list, _) = pages(150, 100, 40);
        list[1] = Ok(Reply::paged(200, b"{bad".to_vec(), 40, None));
        r.push(epoch_var(&EPOCH, 5, 5));
        r.extend(list);
        verified_fails(&good, &e, r, Gap::Unavailable);
        // Relist truncated: continuation answered by an empty final page.
        let mut r = reads();
        let (mut list, _) = pages(150, 100, 40);
        list.pop();
        r.push(epoch_var(&EPOCH, 5, 5));
        r.extend(list);
        r.push(Ok(Reply::paged(200, b"[]".to_vec(), 40, None)));
        verified_fails(&good, &e, r, Gap::Unavailable);
        // Epoch recreated at the closing get.
        let mut r = reads();
        let (list, _) = pages(150, 100, 40);
        r.push(epoch_var(&EPOCH, 5, 5));
        r.extend(list);
        r.push(epoch_var(&EPOCH, 10, 10));
        verified_fails(&good, &e, r, Gap::Replaced);
    }

    fn sp(key: &str) -> String {
        format!("drbd-csi-scratch/{key}")
    }

    /// Epoch, then one page per group (rows as `(key, create, modify)`),
    /// tokens naming the next group's first row, then the closing epoch.
    fn poll_replies(
        groups: &[&[(&str, u64, u64)]],
        index: u64,
    ) -> Vec<Result<Reply, TransportFailure>> {
        let mut out = vec![epoch_var(&EPOCH, 5, 5)];
        for (i, g) in groups.iter().enumerate() {
            let rows: Vec<String> = g
                .iter()
                .map(|&(k, c, m)| {
                    if k == "meta/epoch" {
                        row(EPOCH_PATH, 5, 5)
                    } else {
                        row(&sp(k), c, m)
                    }
                })
                .collect();
            let next = groups.get(i + 1).map(|n| format!("{NS}.{}", sp(n[0].0)));
            out.push(page(&rows, index, next.as_deref()));
        }
        out.push(epoch_var(&EPOCH, 5, 5));
        out
    }

    const BASE: &[(&str, u64, u64)] = &[("meta/epoch", 5, 5), ("vol/a", 3, 7), ("vol/c", 3, 7)];

    fn open_base<'v, 's>(
        vars: &'v Variables<&'s Script>,
        s: &Script,
    ) -> ScanSession<'v, &'s Script> {
        poll_replies(&[BASE], 9).into_iter().for_each(|r| s.push(r));
        vars.scan_session(EPOCH).expect("open")
    }

    fn keys(c: &ScanChanges) -> Vec<&str> {
        c.keys().collect()
    }

    #[test]
    fn poll_dirty_writes_outside_quiet_and_advance() {
        let s = Script::default();
        let vars = Variables::new(NS, &s).unwrap();
        let mut sess = open_base(&vars, &s);
        let opened = s.count();

        // Same-bytes rewrite of vol/a (newer ModifyIndex) plus an insertion
        // sorting before it, across two pages.
        for r in poll_replies(
            &[
                &[("meta/epoch", 5, 5), ("vol/0", 11, 11)],
                &[("vol/a", 3, 12), ("vol/c", 3, 7)],
            ],
            12,
        ) {
            s.push(r);
        }
        let c = sess.poll_dirty().expect("poll");
        assert_eq!(keys(&c), ["vol/0", "vol/a"]);
        assert_eq!(c.under("vol/").collect::<Vec<_>>(), ["vol/0", "vol/a"]);
        assert_eq!(c.under("other/").count(), 0);
        let tok = format!("{NS}.{}", sp("vol/a"));
        assert_eq!(
            s.shapes()[opened..],
            [
                get_shape(),
                list_shape(None),
                list_shape(Some(&tok)),
                get_shape()
            ]
        );
        assert_eq!(sess.scan().unwrap().len(), 3);

        // Write outside the caller's filter: reported once, filtered out.
        let base2: &[(&str, u64, u64)] = &[
            ("meta/epoch", 5, 5),
            ("other/b", 13, 13),
            ("vol/0", 11, 11),
            ("vol/a", 3, 12),
            ("vol/c", 3, 7),
        ];
        poll_replies(&[base2], 13)
            .into_iter()
            .for_each(|r| s.push(r));
        let c = sess.poll_dirty().expect("poll");
        assert_eq!(keys(&c), ["other/b"]);
        assert_eq!(c.under("vol/").count(), 0);

        // Quiet: same index and rows.
        poll_replies(&[base2], 13)
            .into_iter()
            .for_each(|r| s.push(r));
        assert!(sess.poll_dirty().expect("quiet").is_empty());

        // Only unrelated updates: higher index, identical rows, empty; the
        // baseline still advances to 20.
        poll_replies(&[base2], 20)
            .into_iter()
            .for_each(|r| s.push(r));
        assert!(sess.poll_dirty().expect("advance").is_empty());
        assert_eq!(sess.scan().unwrap().index.get(), 20);
        let mut r = base2.to_vec();
        r[4] = ("vol/c", 3, 15);
        poll_replies(&[&r[..]], 21)
            .into_iter()
            .for_each(|x| s.push(x));
        assert_eq!(sess.poll_dirty().err(), Some(Gap::Rollback));
        assert!(s.replies.borrow().is_empty());
        assert!(
            s.sent
                .borrow()
                .iter()
                .all(|q| q.query().iter().all(|(k, _)| *k != "index" && *k != "wait"))
        );

        let dbg = format!("{c:?} {sess:?}");
        for needle in ["vol", "other", NS, "drbd-csi", "epoch", "13"] {
            assert!(!dbg.contains(needle), "{needle} leaked: {dbg}");
        }
    }

    /// Opens [`BASE`] at 9, scripts `after` for one poll that must fail with
    /// `gap`, then checks poison and that relisting keeps the old baseline.
    fn poll_fails(after: Vec<Result<Reply, TransportFailure>>, gap: Gap) {
        let s = Script::default();
        let vars = Variables::new(NS, &s).unwrap();
        let mut sess = open_base(&vars, &s);
        let n = s.count() + after.len();
        after.into_iter().for_each(|r| s.push(r));
        assert_eq!(sess.poll_dirty().err(), Some(gap));
        assert_eq!(s.count(), n, "request count");
        assert!(s.replies.borrow().is_empty());
        let m = s.count();
        assert_eq!(sess.poll_dirty().err(), Some(Gap::Invalid));
        assert_poisoned(&mut sess, &s);
        assert_eq!(s.count(), m, "I/O after poison");
        // Last good baseline (index 9, vol/a at 7) is what relist compares to.
        let t = Script::default();
        let target = Variables::new(NS, &t).unwrap();
        poll_replies(&[BASE], 9).into_iter().for_each(|r| t.push(r));
        let (_, step) = sess.relist_on(&target).expect("relist");
        assert_eq!(step, ScanStep::Quiet);
    }

    #[test]
    fn poll_dirty_adverse_gaps_poison() {
        let e = || epoch_var(&EPOCH, 5, 5);
        // Missing known row (deleted or ACL-masked).
        poll_fails(
            poll_replies(&[&[("meta/epoch", 5, 5), ("vol/c", 3, 7)]], 12),
            Gap::Missing,
        );
        // Same index, masked row.
        poll_fails(
            poll_replies(&[&[("meta/epoch", 5, 5), ("vol/c", 3, 7)]], 9),
            Gap::Missing,
        );
        // Recreated row.
        poll_fails(
            poll_replies(
                &[&[("meta/epoch", 5, 5), ("vol/a", 11, 11), ("vol/c", 3, 7)]],
                12,
            ),
            Gap::Replaced,
        );
        // Rollbacks: table index, ModifyIndex, stale change, stale insert.
        poll_fails(poll_replies(&[BASE], 8), Gap::Rollback);
        poll_fails(
            poll_replies(
                &[&[("meta/epoch", 5, 5), ("vol/a", 3, 6), ("vol/c", 3, 7)]],
                12,
            ),
            Gap::Rollback,
        );
        poll_fails(
            poll_replies(
                &[&[("meta/epoch", 5, 5), ("vol/a", 3, 8), ("vol/c", 3, 7)]],
                12,
            ),
            Gap::Rollback,
        );
        poll_fails(
            poll_replies(
                &[&[
                    ("meta/epoch", 5, 5),
                    ("vol/0", 4, 4),
                    ("vol/a", 3, 7),
                    ("vol/c", 3, 7),
                ]],
                12,
            ),
            Gap::Rollback,
        );
        // Same index, extra row: visibility drift.
        poll_fails(
            poll_replies(
                &[&[
                    ("meta/epoch", 5, 5),
                    ("vol/0", 4, 4),
                    ("vol/a", 3, 7),
                    ("vol/c", 3, 7),
                ]],
                9,
            ),
            Gap::Unavailable,
        );
        // Epoch replaced at the opening or closing get, or missing.
        poll_fails(vec![epoch_var(&EPOCH, 10, 10)], Gap::Replaced);
        let mut r = poll_replies(&[BASE], 12);
        let last = r.len() - 1;
        r[last] = epoch_var(&EPOCH, 10, 10);
        poll_fails(r, Gap::Replaced);
        poll_fails(vec![Ok(Reply::indexed(404, Vec::new(), 9))], Gap::Missing);
        // Table moved between pages.
        let mut r = poll_replies(
            &[&[("meta/epoch", 5, 5), ("vol/a", 3, 7)], &[("vol/c", 3, 7)]],
            12,
        );
        r[2] = page(&[row(&sp("vol/c"), 3, 7)], 13, None);
        r.pop();
        poll_fails(r, Gap::Unavailable);
        // Malformed reply.
        poll_fails(
            vec![e(), Ok(Reply::paged(200, b"{bad".to_vec(), 12, None))],
            Gap::Unavailable,
        );
        // Interrupted first and continuation pages.
        poll_fails(vec![e(), Err(TransportFailure)], Gap::Interrupted);
        let mut r = poll_replies(
            &[&[("meta/epoch", 5, 5), ("vol/a", 3, 7)], &[("vol/c", 3, 7)]],
            12,
        );
        r[2] = Err(TransportFailure);
        r.pop();
        poll_fails(r, Gap::Interrupted);
    }
}
