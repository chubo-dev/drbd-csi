//! Runs the shared [`drbd_csi_store::conformance::pages_probe`] and
//! [`drbd_csi_store::conformance::handoff_probe`] against Variables scratch
//! writes and one [`HintStream`], and
//! [`drbd_csi_store::conformance::revisions_probe`] against the real
//! Variables writes and reads (no stream; see [`Variables::probe_revisions`]),
//! as are [`drbd_csi_store::conformance::create_get_update_probe`] and
//! [`drbd_csi_store::conformance::size_probe`].
//!
//! Synthetic evidence only: not a `StateStore`, no authority, no proof of
//! absence (404 stays unverified and is never consulted). The caller must
//! supply a fresh, exclusive, never-deleted namespace whose
//! `meta/epoch` already holds `epoch`, and a stream id unique per run.
//! Nothing is retried or cleaned up.
//!
//! Epoch preflight: one [`Variables::scan_session`] is opened before any
//! write, so a wrong, missing, masked (403/404) or malformed epoch, or a
//! failed listing, stops the probe with no `PUT`. That session is held
//! through seeding and, at the first `list(None)`, advanced once with
//! [`ScanSession::poll_dirty`] (a nonblocking relist pinned to the epoch
//! bytes and revision first read, checked for continuity) before the
//! [`HintStream`] is built from it. An epoch replaced during seeding, even
//! with identical bytes, or lost visibility therefore fails before any
//! stream exists. The listing is never used to infer absence.
//!
//! Assumptions and gaps: the epoch is exclusive to this run and immutable
//! (the probe never writes it). Preflight is a point-in-time check, not a
//! lock: the epoch may change between preflight and each write, which is
//! detected only at the post-seed relist. A failure after preflight can
//! leave partial seed rows behind; they are not cleaned up or retried.

use std::cell::RefCell;

use drbd_csi_store::WriteError as StoreWriteError;
use drbd_csi_store::conformance::{
    SlotProbeFailed, create_get_update_probe, handoff_probe, pages_probe, positions_probe,
    revisions_probe, size_probe,
};
use drbd_csi_store::{Changes, Cursor, Item, ListError, Page, Revision, WatchError, WatchToken};

use super::{HintStream, Observation, ScanSession, Transport, Variables, WriteError};

/// Relative prefix used by [`Variables::probe_pages`].
pub const PROBE_PAGES_PREFIX: &str = "probe-pages/";
/// Relative prefix used by [`Variables::probe_handoff`].
pub const PROBE_HANDOFF_PREFIX: &str = "probe-handoff/";
/// Relative prefix used by [`Variables::probe_revisions`].
pub const PROBE_REVISIONS_PREFIX: &str = "probe-revisions/";
/// Relative prefix used by [`Variables::probe_positions`].
pub const PROBE_POSITIONS_PREFIX: &str = "probe-positions/";
/// Relative prefix used by [`Variables::probe_size`].
pub const PROBE_SIZE_PREFIX: &str = "probe-size/";
/// Relative prefix used by [`Variables::probe_create_get_update`].
pub const PROBE_CREATE_PREFIX: &str = "probe-create/";
/// Sentinel created on the rejected key by [`Variables::probe_size`].
const SIZE_SENTINEL: &[u8] = b"control";

/// Stream built once, at the first `list(None)`, from the preflight session.
struct Lazy<'a, T> {
    /// The preflight session; taken exactly once.
    pending: RefCell<Option<ScanSession<'a, T>>>,
    stream: RefCell<Option<HintStream<'a, T>>>,
}

impl<'a, T: Transport> Lazy<'a, T> {
    /// Opens the preflight session. Sends only what `scan_session` sends.
    fn preflight(vars: &'a Variables<T>, epoch: [u8; 16]) -> Option<Self> {
        let session = vars.scan_session(epoch).ok()?;
        Some(Self {
            pending: RefCell::new(Some(session)),
            stream: RefCell::new(None),
        })
    }

    fn list(&self, prefix: &str, id: [u8; 16], cursor: Option<&Cursor>) -> Option<Page> {
        let pending = self.pending.borrow_mut().take();
        if let Some(mut session) = pending {
            if cursor.is_some() {
                return None;
            }
            session.poll_dirty().ok()?;
            *self.stream.borrow_mut() = Some(HintStream::new(session, prefix, id).ok()?);
        }
        self.stream.borrow_mut().as_mut()?.list(cursor).ok()
    }

    fn watch(&self, token: &WatchToken) -> Option<Changes> {
        self.stream.borrow_mut().as_mut()?.watch(token).ok()
    }
}

impl<T: Transport> Variables<T> {
    /// Runs [`pages_probe`] under [`PROBE_PAGES_PREFIX`]. Zero `epoch` or
    /// `id` fails before any request. A scan session is opened before any
    /// write (any failure there sends no `PUT`), then relisted once pinned at
    /// the first list, after every seed write, before the stream is built.
    pub fn probe_pages(&self, epoch: [u8; 16], id: [u8; 16]) -> Result<(), SlotProbeFailed> {
        if epoch == [0; 16] || id == [0; 16] {
            return Err(SlotProbeFailed);
        }
        let lazy = Lazy::preflight(self, epoch).ok_or(SlotProbeFailed)?;
        pages_probe(
            PROBE_PAGES_PREFIX,
            |key, record| self.create(key, record).ok(),
            |cursor| lazy.list(PROBE_PAGES_PREFIX, id, cursor),
        )
    }

    /// Runs [`handoff_probe`] under [`PROBE_HANDOFF_PREFIX`]. Same input,
    /// ordering and stream rules as [`Variables::probe_pages`].
    pub fn probe_handoff(&self, epoch: [u8; 16], id: [u8; 16]) -> Result<(), SlotProbeFailed> {
        if epoch == [0; 16] || id == [0; 16] {
            return Err(SlotProbeFailed);
        }
        let lazy = Lazy::preflight(self, epoch).ok_or(SlotProbeFailed)?;
        handoff_probe(
            PROBE_HANDOFF_PREFIX,
            |key, record| self.create(key, record).ok(),
            |key, record, expected: &Revision| self.update(key, record, expected).ok(),
            |cursor| lazy.list(PROBE_HANDOFF_PREFIX, id, cursor),
            |token| lazy.watch(token),
        )
    }

    /// Runs [`revisions_probe`] under [`PROBE_REVISIONS_PREFIX`] with the real
    /// [`Variables::create`], [`Variables::update`] and [`Variables::get`].
    ///
    /// Zero `epoch` fails before any request. A scan session is opened
    /// before any write (any failure there sends no `PUT`). Only a service
    /// `409` counts as `Conflict`; every other write failure is ambiguous and
    /// fails the probe. Only a decoded `Found` is a readback; a 404 is never
    /// treated as absence. After the probe passes, one pinned
    /// [`ScanSession::poll_dirty`] must succeed, so an epoch replaced (even
    /// with identical bytes) or lost during the probe fails it.
    ///
    /// Assumes a fresh, exclusive, never-deleted namespace whose `meta/epoch`
    /// already holds `epoch` and where the prefix was never written. The
    /// epoch checks are point-in-time: drift between them and any write is
    /// detected only by the final relist, after the writes. Failure leaves
    /// the written rows behind; nothing is retried or cleaned up. Synthetic
    /// evidence only, never authority.
    pub fn probe_revisions(&self, epoch: [u8; 16]) -> Result<(), SlotProbeFailed> {
        if epoch == [0; 16] {
            return Err(SlotProbeFailed);
        }
        let mut session = self.scan_session(epoch).map_err(|_| SlotProbeFailed)?;
        let map = |r: Result<Revision, WriteError>| match r {
            Ok(revision) => Ok(revision),
            Err(WriteError::Conflict) => Err(StoreWriteError::Conflict),
            Err(_) => Err(StoreWriteError::Ambiguous),
        };
        revisions_probe(
            PROBE_REVISIONS_PREFIX,
            |key, record| map(self.create(key, record)),
            |key, record, expected| map(self.update(key, record, expected)),
            |key| match self.get(key) {
                Ok(Observation::Found { record, revision }) => Some((record, revision)),
                _ => None,
            },
        )?;
        session.poll_dirty().map_err(|_| SlotProbeFailed)?;
        Ok(())
    }

    /// Runs [`create_get_update_probe`] under [`PROBE_CREATE_PREFIX`] with
    /// the real [`Variables::create`], [`Variables::update`] and
    /// [`Variables::get`].
    ///
    /// Same zero-epoch refusal, preflight scan session and closing pinned
    /// [`ScanSession::poll_dirty`] as [`Variables::probe_revisions`]. Only a
    /// service `409` maps to `Conflict` (so the duplicate create must be a
    /// real 409); every other failure is ambiguous. Only a decoded `Found` is
    /// a readback. Unlike the `StateStore` wrapper, no absence is checked: a
    /// 404 or a wrong-key revision rejection is never proof of absence.
    /// Nothing is retried or cleaned up; a failure can leave scratch rows
    /// behind. Synthetic evidence only.
    pub fn probe_create_get_update(&self, epoch: [u8; 16]) -> Result<(), SlotProbeFailed> {
        if epoch == [0; 16] {
            return Err(SlotProbeFailed);
        }
        let mut session = self.scan_session(epoch).map_err(|_| SlotProbeFailed)?;
        let map = |r: Result<Revision, WriteError>| match r {
            Ok(revision) => Ok(revision),
            Err(WriteError::Conflict) => Err(StoreWriteError::Conflict),
            Err(_) => Err(StoreWriteError::Ambiguous),
        };
        create_get_update_probe(
            PROBE_CREATE_PREFIX,
            |key, record| map(self.create(key, record)),
            |key, record, expected| map(self.update(key, record, expected)),
            |key| match self.get(key) {
                Ok(Observation::Found { record, revision }) => Some((record, revision)),
                _ => None,
            },
        )?;
        session.poll_dirty().map_err(|_| SlotProbeFailed)?;
        Ok(())
    }

    /// Runs [`size_probe`] under [`PROBE_SIZE_PREFIX`] with the real
    /// [`Variables::create`], [`Variables::update`] and [`Variables::get`].
    ///
    /// Same zero-epoch refusal, preflight scan session and closing pinned
    /// [`ScanSession::poll_dirty`] as [`Variables::probe_revisions`]. Only an
    /// adapter `TooLarge` maps to `TooLarge`; every other failure is
    /// ambiguous. Oversized writes are refused by the adapter, so the only
    /// `PUT`s are the sentinel and the 8192 byte create.
    ///
    /// Unlike the `StateStore` wrapper, this does not check absence after the
    /// oversized create (a 404 is never authoritative here). Instead
    /// `after_rejection` requires a successful checked create of the sentinel
    /// `control` on that same `over` key, retains its revision and, after
    /// the shared probe, requires an exact `Found` readback of `control` at
    /// that revision. Nothing is retried, deleted or cleaned up; a failure
    /// can leave scratch rows behind. Synthetic evidence only.
    pub fn probe_size(&self, epoch: [u8; 16]) -> Result<(), SlotProbeFailed> {
        if epoch == [0; 16] {
            return Err(SlotProbeFailed);
        }
        let mut session = self.scan_session(epoch).map_err(|_| SlotProbeFailed)?;
        let map = |r: Result<Revision, WriteError>| match r {
            Ok(revision) => Ok(revision),
            Err(WriteError::TooLarge) => Err(StoreWriteError::TooLarge),
            Err(_) => Err(StoreWriteError::Ambiguous),
        };
        let found = |key: &str| match self.get(key) {
            Ok(Observation::Found { record, revision }) => Some((record, revision)),
            _ => None,
        };
        let mut sentinel = None;
        size_probe(
            PROBE_SIZE_PREFIX,
            |key, record| map(self.create(key, record)),
            |key, record, expected| map(self.update(key, record, expected)),
            found,
            |key| {
                let revision = self
                    .create(key, SIZE_SENTINEL)
                    .map_err(|_| SlotProbeFailed)?;
                sentinel = Some((key.to_owned(), revision));
                Ok(())
            },
        )?;
        let (key, revision) = sentinel.ok_or(SlotProbeFailed)?;
        match found(&key) {
            Some((record, seen)) if record == SIZE_SENTINEL && seen == revision => {}
            _ => return Err(SlotProbeFailed),
        }
        session.poll_dirty().map_err(|_| SlotProbeFailed)?;
        Ok(())
    }

    /// Runs [`positions_probe`] under [`PROBE_POSITIONS_PREFIX`], then shows
    /// the same [`HintStream`] still serves a valid list and watch.
    ///
    /// Zero `epoch` or `id` fails before any request. A scan session is
    /// opened before any write (any failure there sends no `PUT`). The seed
    /// is written with the real [`Variables::create`], then that session is
    /// relisted once pinned ([`ScanSession::poll_dirty`]) and the stream is
    /// built from it; lost visibility or epoch drift fails with no stream.
    /// The junk watch and junk list go straight to the stream (no I/O, no
    /// advancing); missing state fails as `Unavailable`, never a fabricated
    /// `Gap` or `Expired`. Then `list(None)` must hold exactly the seed (key,
    /// `a`, create revision), no `next`, and a token; a real CAS to `b` must
    /// return a fresh revision; a watch from the token must report only the
    /// seed key with a changed token; and a real `get` must decode exactly
    /// `b` at the CAS revision. A 404 is never read as absence.
    ///
    /// Assumes a fresh, exclusive, never-deleted namespace whose `meta/epoch`
    /// holds `epoch`, a prefix never written, and an `id` unique per run.
    /// Epoch checks are point-in-time. Nothing is retried or cleaned up.
    /// Synthetic evidence only, never authority.
    pub fn probe_positions(&self, epoch: [u8; 16], id: [u8; 16]) -> Result<(), SlotProbeFailed> {
        if epoch == [0; 16] || id == [0; 16] {
            return Err(SlotProbeFailed);
        }
        let pending = RefCell::new(Some(self.scan_session(epoch).map_err(|_| SlotProbeFailed)?));
        let seeded: RefCell<Option<(Revision, HintStream<'_, T>)>> = RefCell::new(None);
        positions_probe(
            PROBE_POSITIONS_PREFIX,
            |key, record| {
                let mut session = pending.borrow_mut().take()?;
                let revision = self.create(key, record).ok()?;
                session.poll_dirty().ok()?;
                let stream = HintStream::new(session, PROBE_POSITIONS_PREFIX, id).ok()?;
                *seeded.borrow_mut() = Some((revision.clone(), stream));
                Some(revision)
            },
            |token| match seeded.borrow_mut().as_mut() {
                Some((_, stream)) => stream.watch(token),
                None => Err(WatchError::Unavailable),
            },
            |cursor| match seeded.borrow_mut().as_mut() {
                Some((_, stream)) => stream.list(Some(cursor)),
                None => Err(ListError::Unavailable),
            },
        )?;
        let (seed, mut stream) = seeded.into_inner().ok_or(SlotProbeFailed)?;
        let key = format!("{PROBE_POSITIONS_PREFIX}a");
        let page = stream.list(None).map_err(|_| SlotProbeFailed)?;
        let want = Item {
            key: key.clone(),
            record: b"a".to_vec(),
            revision: seed.clone(),
        };
        if page.items != [want] || page.next.is_some() {
            return Err(SlotProbeFailed);
        }
        let token = page.token.ok_or(SlotProbeFailed)?;
        let updated = self
            .update(&key, b"b", &seed)
            .map_err(|_| SlotProbeFailed)?;
        if updated == seed {
            return Err(SlotProbeFailed);
        }
        let changes = stream.watch(&token).map_err(|_| SlotProbeFailed)?;
        if changes.dirty != [key.clone()] || changes.token == token {
            return Err(SlotProbeFailed);
        }
        match self.get(&key) {
            Ok(Observation::Found { record, revision })
                if record == b"b" && revision == updated =>
            {
                Ok(())
            }
            _ => Err(SlotProbeFailed),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::VecDeque;

    use super::super::{Method, Reply, Request, TransportFailure, hex_encode};
    use super::*;

    const NS: &str = "scratch";
    const EPOCH_PATH: &str = "drbd-csi-scratch/meta/epoch";
    const EPOCH: [u8; 16] = *b"epoch-CANARY-000";
    const WRONG: [u8; 16] = *b"epoch-OTHER-0000";
    const ID: [u8; 16] = *b"stream-CANARY-01";

    type R = Result<Reply, TransportFailure>;

    /// Scripted replies; panics on an unscripted send so extra requests fail
    /// the test.
    #[derive(Default)]
    struct Script {
        replies: RefCell<VecDeque<R>>,
        sent: RefCell<Vec<(Method, String)>>,
    }

    impl Script {
        fn with(rs: Vec<R>) -> Self {
            let s = Self::default();
            s.replies.borrow_mut().extend(rs);
            s
        }
    }

    impl Transport for Script {
        fn send(&self, request: &Request) -> R {
            self.sent
                .borrow_mut()
                .push((request.method(), request.path().to_owned()));
            self.replies
                .borrow_mut()
                .pop_front()
                .expect("unscripted send")
        }
    }

    fn epoch_bytes_at(bytes: &[u8; 16], create: u64, modify: u64) -> R {
        Ok(Reply::indexed(
            200,
            format!(
                r#"{{"Namespace":"{NS}","Path":"{EPOCH_PATH}","CreateIndex":{create},"ModifyIndex":{modify},"Items":{{"record":"{}"}}}}"#,
                hex_encode(bytes)
            )
            .into_bytes(),
            modify,
        ))
    }

    fn epoch() -> R {
        epoch_bytes_at(&EPOCH, 5, 5)
    }

    /// One nonblocking page holding only the epoch row.
    fn page() -> R {
        Ok(Reply::paged(
            200,
            format!(
                r#"[{{"Namespace":"{NS}","Path":"{EPOCH_PATH}","CreateIndex":5,"ModifyIndex":5}}]"#
            )
            .into_bytes(),
            5,
            None,
        ))
    }

    /// Successful preflight: epoch get, one page, epoch get.
    fn preflight() -> Vec<R> {
        vec![epoch(), page(), epoch()]
    }

    fn put_ok(key: &str, index: u64) -> R {
        Ok(Reply::new(
            200,
            format!(
                r#"{{"Namespace":"{NS}","Path":"drbd-csi-scratch/{key}","CreateIndex":{index},"ModifyIndex":{index},"CreateTime":1,"ModifyTime":2,"Items":{{"record":"{}"}}}}"#,
                hex_encode(b"a1")
            )
            .into_bytes(),
        ))
    }

    fn puts(s: &Script) -> usize {
        s.sent
            .borrow()
            .iter()
            .filter(|(m, _)| *m == Method::Put)
            .count()
    }

    fn methods(s: &Script) -> Vec<Method> {
        s.sent.borrow().iter().map(|(m, _)| *m).collect()
    }

    type Probe = fn(&Variables<Script>, [u8; 16], [u8; 16]) -> Result<(), SlotProbeFailed>;
    const PROBES: [Probe; 2] = [Variables::probe_pages, Variables::probe_handoff];

    #[test]
    fn zero_inputs_refused_before_any_request() {
        for probe in PROBES {
            let v = Variables::new(NS, Script::default()).expect("ns");
            for (e, i) in [([0; 16], ID), (EPOCH, [0; 16])] {
                assert_eq!(probe(&v, e, i), Err(SlotProbeFailed));
            }
            assert!(v.transport().sent.borrow().is_empty());
        }
    }

    /// Wrong bytes, 403, masked 404, malformed body, list failure and an
    /// epoch replaced within preflight each stop before any `PUT`.
    #[test]
    fn failed_preflight_sends_no_put() {
        let cases: Vec<fn() -> Vec<R>> = vec![
            || vec![epoch_bytes_at(&WRONG, 5, 5)],
            || vec![Ok(Reply::new(403, Vec::new()))],
            || vec![Ok(Reply::new(404, Vec::new()))],
            || vec![Ok(Reply::indexed(200, b"{not json".to_vec(), 5))],
            || vec![Err(TransportFailure)],
            || vec![epoch(), Err(TransportFailure)],
            || vec![epoch(), page(), epoch_bytes_at(&EPOCH, 9, 9)],
        ];
        for probe in PROBES {
            for case in &cases {
                let script = case();
                let n = script.len();
                let v = Variables::new(NS, Script::with(script)).expect("ns");
                assert_eq!(probe(&v, EPOCH, ID), Err(SlotProbeFailed));
                assert_eq!(puts(v.transport()), 0);
                assert_eq!(v.transport().sent.borrow().len(), n);
            }
        }
    }

    #[test]
    fn preflight_precedes_seed_and_conflict_stops() {
        for (probe, key) in [
            (PROBES[0], "/v1/var/drbd-csi-scratch/probe-pages/k00000"),
            (PROBES[1], "/v1/var/drbd-csi-scratch/probe-handoff/a"),
        ] {
            for put in [Ok(Reply::new(409, Vec::new())), Err(TransportFailure)] {
                let mut script = preflight();
                script.push(put);
                let v = Variables::new(NS, Script::with(script)).expect("ns");
                assert_eq!(probe(&v, EPOCH, ID), Err(SlotProbeFailed));
                let sent = v.transport().sent.borrow();
                assert_eq!(
                    methods(v.transport()),
                    vec![Method::Get, Method::Get, Method::Get, Method::Put]
                );
                assert_eq!(sent[3].1, key);
            }
        }
    }

    /// Smaller handoff: one seed, then the pinned relist at the first list.
    /// Same bytes at a new revision, a masked epoch or a failed relist stop
    /// the probe with no stream, no retry and no further write.
    #[test]
    fn post_seed_relist_failure_stops_handoff() {
        let cases: Vec<fn() -> Vec<R>> = vec![
            || vec![epoch_bytes_at(&EPOCH, 12, 12)],
            || vec![Ok(Reply::new(404, Vec::new()))],
            || vec![epoch(), Err(TransportFailure)],
        ];
        for case in cases {
            let mut script = preflight();
            script.push(put_ok("probe-handoff/a", 10));
            let tail = case();
            let n = 4 + tail.len();
            script.extend(tail);
            let v = Variables::new(NS, Script::with(script)).expect("ns");
            assert_eq!(v.probe_handoff(EPOCH, ID), Err(SlotProbeFailed));
            assert_eq!(puts(v.transport()), 1);
            assert_eq!(v.transport().sent.borrow().len(), n);
            assert_eq!(*methods(v.transport()).last().expect("sent"), Method::Get);
        }
    }

    const REV_KEY: &str = "probe-revisions/a";

    fn var_ok(record: &[u8], index: u64) -> R {
        Ok(Reply::new(
            200,
            format!(
                r#"{{"Namespace":"{NS}","Path":"drbd-csi-scratch/{REV_KEY}","CreateIndex":10,"ModifyIndex":{index},"CreateTime":1,"ModifyTime":2,"Items":{{"record":"{}"}}}}"#,
                hex_encode(record)
            )
            .into_bytes(),
        ))
    }

    /// Nonblocking relist page holding the epoch row and the probe row.
    fn page_with_probe(index: u64) -> R {
        Ok(Reply::paged(
            200,
            format!(
                r#"[{{"Namespace":"{NS}","Path":"{EPOCH_PATH}","CreateIndex":5,"ModifyIndex":5}},{{"Namespace":"{NS}","Path":"drbd-csi-scratch/{REV_KEY}","CreateIndex":10,"ModifyIndex":{index}}}]"#
            )
            .into_bytes(),
            index,
            None,
        ))
    }

    fn conflict() -> R {
        Ok(Reply::new(409, Vec::new()))
    }

    /// Preflight, create at 10, eight same-byte updates at 11..=18.
    fn revision_writes() -> Vec<R> {
        let mut s = preflight();
        for index in 10..=18 {
            s.push(var_ok(b"same", index));
        }
        s
    }

    fn stale_conflicts() -> Vec<R> {
        (0..8).map(|_| conflict()).collect()
    }

    fn run(script: Vec<R>) -> (Result<(), SlotProbeFailed>, usize, usize) {
        let n = script.len();
        let v = Variables::new(NS, Script::with(script)).expect("ns");
        let result = v.probe_revisions(EPOCH);
        let sent = v.transport().sent.borrow().len();
        assert_eq!(sent, n, "every scripted reply consumed, nothing extra");
        (result, puts(v.transport()), sent)
    }

    #[test]
    fn revisions_zero_epoch_refused_before_any_request() {
        let v = Variables::new(NS, Script::default()).expect("ns");
        assert_eq!(v.probe_revisions([0; 16]), Err(SlotProbeFailed));
        assert!(v.transport().sent.borrow().is_empty());
    }

    #[test]
    fn revisions_failed_preflight_sends_no_put() {
        let cases: Vec<fn() -> Vec<R>> = vec![
            || vec![epoch_bytes_at(&WRONG, 5, 5)],
            || vec![Ok(Reply::new(403, Vec::new()))],
            || vec![Ok(Reply::new(404, Vec::new()))],
            || vec![Err(TransportFailure)],
            || vec![epoch(), Err(TransportFailure)],
            || vec![epoch(), page(), epoch_bytes_at(&EPOCH, 9, 9)],
        ];
        for case in cases {
            let (result, puts, _) = run(case());
            assert_eq!((result, puts), (Err(SlotProbeFailed), 0));
        }
    }

    fn full(final_relist: Vec<R>) -> Vec<R> {
        let mut s = revision_writes();
        s.extend(stale_conflicts());
        s.push(var_ok(b"same", 18));
        s.extend(final_relist);
        s
    }

    #[test]
    fn revisions_pass_with_pinned_final_relist() {
        let (result, puts, sent) = run(full(vec![epoch(), page_with_probe(18), epoch()]));
        assert_eq!(result, Ok(()));
        assert_eq!(puts, 9 + 8);
        assert_eq!(sent, 3 + 9 + 8 + 1 + 3);
    }

    /// Epoch replaced with identical bytes, masked or unlistable after the
    /// writes fails at the final relist with no retry or cleanup.
    #[test]
    fn revisions_final_epoch_drift_fails() {
        let cases: Vec<fn() -> Vec<R>> = vec![
            || vec![epoch_bytes_at(&EPOCH, 12, 12)],
            || vec![Ok(Reply::new(404, Vec::new()))],
            || vec![epoch(), Err(TransportFailure)],
        ];
        for case in cases {
            let (result, puts, _) = run(full(case()));
            assert_eq!((result, puts), (Err(SlotProbeFailed), 17));
        }
    }

    #[test]
    fn revisions_reused_index_fails() {
        let mut s = preflight();
        s.push(var_ok(b"same", 10));
        s.push(var_ok(b"same", 11));
        // A reply reusing index 11 for a CAS from 11 is ambiguous at the
        // adapter, which the probe treats as failure.
        s.push(var_ok(b"same", 11));
        let (result, puts, _) = run(s);
        assert_eq!((result, puts), (Err(SlotProbeFailed), 3));
    }

    /// A stale write that succeeds, or any non-409 reply, fails immediately.
    #[test]
    fn revisions_stale_must_be_exact_conflict() {
        let bad: Vec<fn() -> R> = vec![
            || var_ok(b"late", 19),
            || Ok(Reply::new(500, Vec::new())),
            || Ok(Reply::new(403, Vec::new())),
            || Err(TransportFailure),
        ];
        for make in bad {
            for at in 0..8 {
                let mut s = revision_writes();
                s.extend((0..at).map(|_| conflict()));
                s.push(make());
                let (result, puts, _) = run(s);
                assert_eq!((result, puts), (Err(SlotProbeFailed), 9 + at + 1));
            }
        }
    }

    /// Missing (404), unreadable or stale-revision same-byte readback fails
    /// with no final relist.
    #[test]
    fn revisions_readback_must_be_latest() {
        let bad: Vec<fn() -> R> = vec![
            || Ok(Reply::new(404, Vec::new())),
            || Err(TransportFailure),
            || var_ok(b"same", 17),
            || var_ok(b"late", 18),
        ];
        for make in bad {
            let mut s = revision_writes();
            s.extend(stale_conflicts());
            s.push(make());
            let (result, puts, _) = run(s);
            assert_eq!((result, puts), (Err(SlotProbeFailed), 17));
        }
    }

    const OVER_KEY: &str = "probe-size/over";
    const BIG_KEY: &str = "probe-size/big";

    fn size_var(key: &str, record: &[u8], index: u64) -> R {
        Ok(Reply::new(
            200,
            format!(
                r#"{{"Namespace":"{NS}","Path":"drbd-csi-scratch/{key}","CreateIndex":{index},"ModifyIndex":{index},"CreateTime":1,"ModifyTime":2,"Items":{{"record":"{}"}}}}"#,
                hex_encode(record)
            )
            .into_bytes(),
        ))
    }

    fn max_bytes() -> Vec<u8> {
        (0..drbd_csi_store::MAX_RECORD_BYTES)
            .map(|i| (i % 251) as u8)
            .collect()
    }

    /// Nonblocking relist page holding the epoch row and both probe rows.
    fn page_with_size() -> R {
        Ok(Reply::paged(
            200,
            format!(
                r#"[{{"Namespace":"{NS}","Path":"{EPOCH_PATH}","CreateIndex":5,"ModifyIndex":5}},{{"Namespace":"{NS}","Path":"drbd-csi-scratch/{BIG_KEY}","CreateIndex":11,"ModifyIndex":11}},{{"Namespace":"{NS}","Path":"drbd-csi-scratch/{OVER_KEY}","CreateIndex":10,"ModifyIndex":10}}]"#
            )
            .into_bytes(),
            11,
            None,
        ))
    }

    /// Preflight, sentinel PUT at 10, max PUT at 11, two max readbacks.
    fn size_writes() -> Vec<R> {
        let mut s = preflight();
        s.push(size_var(OVER_KEY, b"control", 10));
        s.push(size_var(BIG_KEY, &max_bytes(), 11));
        s.push(size_var(BIG_KEY, &max_bytes(), 11));
        s.push(size_var(BIG_KEY, &max_bytes(), 11));
        s
    }

    fn size_full(final_relist: Vec<R>) -> Vec<R> {
        let mut s = size_writes();
        s.push(size_var(OVER_KEY, b"control", 10));
        s.extend(final_relist);
        s
    }

    fn run_size(script: Vec<R>) -> (Result<(), SlotProbeFailed>, Vec<(Method, String)>) {
        let n = script.len();
        let v = Variables::new(NS, Script::with(script)).expect("ns");
        let result = v.probe_size(EPOCH);
        let sent = v.transport().sent.borrow().clone();
        assert_eq!(
            sent.len(),
            n,
            "every scripted reply consumed, nothing extra"
        );
        (result, sent)
    }

    #[test]
    fn size_passes_with_exact_sequence() {
        let (result, sent) = run_size(size_full(vec![epoch(), page_with_size(), epoch()]));
        assert_eq!(result, Ok(()));
        let over = format!("/v1/var/drbd-csi-scratch/{OVER_KEY}");
        let big = format!("/v1/var/drbd-csi-scratch/{BIG_KEY}");
        let body: Vec<(Method, &str)> = sent[3..7].iter().map(|(m, p)| (*m, p.as_str())).collect();
        assert_eq!(
            body,
            [
                (Method::Put, over.as_str()),
                (Method::Put, big.as_str()),
                (Method::Get, big.as_str()),
                (Method::Get, big.as_str()),
            ]
        );
        assert_eq!(
            (sent[7].0, sent[7].1.as_str()),
            (Method::Get, over.as_str())
        );
        assert_eq!(sent.iter().filter(|(m, _)| *m == Method::Put).count(), 2);
        assert!(
            sent.iter()
                .all(|(m, _)| matches!(m, Method::Put | Method::Get))
        );
    }

    #[test]
    fn size_zero_epoch_and_failed_preflight_send_no_put() {
        let v = Variables::new(NS, Script::default()).expect("ns");
        assert_eq!(v.probe_size([0; 16]), Err(SlotProbeFailed));
        assert!(v.transport().sent.borrow().is_empty());
        let cases: Vec<fn() -> Vec<R>> = vec![
            || vec![epoch_bytes_at(&WRONG, 5, 5)],
            || vec![Ok(Reply::new(403, Vec::new()))],
            || vec![Ok(Reply::new(404, Vec::new()))],
            || vec![epoch(), Err(TransportFailure)],
            || vec![epoch(), page(), epoch_bytes_at(&EPOCH, 9, 9)],
        ];
        for case in cases {
            let (result, sent) = run_size(case());
            assert_eq!(result, Err(SlotProbeFailed));
            assert!(sent.iter().all(|(m, _)| *m != Method::Put));
        }
    }

    /// Ambiguous or conflicting sentinel or max create stops immediately.
    #[test]
    fn size_ambiguous_writes_fail_closed() {
        let bad: Vec<fn() -> R> = vec![
            conflict,
            || Ok(Reply::new(500, Vec::new())),
            || Ok(Reply::new(404, Vec::new())),
            || Err(TransportFailure),
        ];
        for make in &bad {
            let mut s = preflight();
            s.push(make());
            let (result, sent) = run_size(s);
            assert_eq!((result, sent.len()), (Err(SlotProbeFailed), 4));
        }
        for make in &bad {
            let mut s = preflight();
            s.push(size_var(OVER_KEY, b"control", 10));
            s.push(make());
            let (result, sent) = run_size(s);
            assert_eq!((result, sent.len()), (Err(SlotProbeFailed), 5));
        }
    }

    /// Missing, changed bytes or changed revision at either max readback,
    /// or at the sentinel readback, fails with no final relist.
    #[test]
    fn size_readbacks_must_be_exact() {
        let bad: Vec<fn() -> R> = vec![
            || Ok(Reply::new(404, Vec::new())),
            || Err(TransportFailure),
            || size_var(BIG_KEY, &max_bytes(), 12),
            || size_var(BIG_KEY, &[7; 16], 11),
        ];
        for make in &bad {
            for at in [5, 6] {
                let mut s = size_writes();
                s.truncate(at);
                if at == 6 {
                    s.push(make());
                    let (result, sent) = run_size(s);
                    assert_eq!((result, sent.len()), (Err(SlotProbeFailed), 7));
                } else {
                    s.push(make());
                    let (result, sent) = run_size(s);
                    assert_eq!((result, sent.len()), (Err(SlotProbeFailed), 6));
                }
            }
        }
        let sentinel: Vec<fn() -> R> = vec![
            || Ok(Reply::new(404, Vec::new())),
            || size_var(OVER_KEY, b"control", 12),
            || size_var(OVER_KEY, b"other", 10),
        ];
        for make in sentinel {
            let mut s = size_writes();
            s.push(make());
            let (result, sent) = run_size(s);
            assert_eq!((result, sent.len()), (Err(SlotProbeFailed), 8));
        }
    }

    /// Epoch replaced with identical bytes, masked or unlistable after the
    /// writes fails at the final relist with no retry or cleanup.
    #[test]
    fn size_final_epoch_drift_fails() {
        let cases: Vec<fn() -> Vec<R>> = vec![
            || vec![epoch_bytes_at(&EPOCH, 12, 12)],
            || vec![Ok(Reply::new(404, Vec::new()))],
            || vec![epoch(), Err(TransportFailure)],
        ];
        for case in cases {
            let (result, sent) = run_size(size_full(case()));
            assert_eq!(result, Err(SlotProbeFailed));
            assert_eq!(sent.iter().filter(|(m, _)| *m == Method::Put).count(), 2);
        }
    }

    const CGU_KEY: &str = "probe-create/a";

    fn cgu_var(record: &[u8], index: u64) -> R {
        Ok(Reply::new(
            200,
            format!(
                r#"{{"Namespace":"{NS}","Path":"drbd-csi-scratch/{CGU_KEY}","CreateIndex":10,"ModifyIndex":{index},"CreateTime":1,"ModifyTime":2,"Items":{{"record":"{}"}}}}"#,
                hex_encode(record)
            )
            .into_bytes(),
        ))
    }

    fn cgu_page(index: u64) -> R {
        Ok(Reply::paged(
            200,
            format!(
                r#"[{{"Namespace":"{NS}","Path":"{EPOCH_PATH}","CreateIndex":5,"ModifyIndex":5}},{{"Namespace":"{NS}","Path":"drbd-csi-scratch/{CGU_KEY}","CreateIndex":10,"ModifyIndex":{index}}}]"#
            )
            .into_bytes(),
            index,
            None,
        ))
    }

    /// Preflight, create at 10, readback, duplicate 409, CAS to 11, readback.
    fn cgu_writes() -> Vec<R> {
        let mut s = preflight();
        s.extend([
            cgu_var(b"one", 10),
            cgu_var(b"one", 10),
            conflict(),
            cgu_var(b"two", 11),
            cgu_var(b"two", 11),
        ]);
        s
    }

    fn run_cgu(script: Vec<R>) -> (Result<(), SlotProbeFailed>, Vec<(Method, String)>) {
        let n = script.len();
        let v = Variables::new(NS, Script::with(script)).expect("ns");
        let result = v.probe_create_get_update(EPOCH);
        let sent = v.transport().sent.borrow().clone();
        assert_eq!(
            sent.len(),
            n,
            "every scripted reply consumed, nothing extra"
        );
        (result, sent)
    }

    #[test]
    fn cgu_passes_with_exact_sequence() {
        let mut s = cgu_writes();
        s.extend([epoch(), cgu_page(11), epoch()]);
        let (result, sent) = run_cgu(s);
        assert_eq!(result, Ok(()));
        let key = format!("/v1/var/drbd-csi-scratch/{CGU_KEY}");
        let body: Vec<(Method, &str)> = sent[3..8].iter().map(|(m, p)| (*m, p.as_str())).collect();
        let (g, p) = (Method::Get, Method::Put);
        assert_eq!(
            body,
            [
                (p, key.as_str()),
                (g, key.as_str()),
                (p, key.as_str()),
                (p, key.as_str()),
                (g, key.as_str())
            ]
        );
        assert_eq!(sent.len(), 3 + 5 + 3);
    }

    #[test]
    fn cgu_zero_epoch_and_failed_preflight_send_no_put() {
        let v = Variables::new(NS, Script::default()).expect("ns");
        assert_eq!(v.probe_create_get_update([0; 16]), Err(SlotProbeFailed));
        assert!(v.transport().sent.borrow().is_empty());
        let cases: Vec<fn() -> Vec<R>> = vec![
            || vec![epoch_bytes_at(&WRONG, 5, 5)],
            || vec![Ok(Reply::new(403, Vec::new()))],
            || vec![Ok(Reply::new(404, Vec::new()))],
            || vec![epoch(), Err(TransportFailure)],
            || vec![epoch(), page(), epoch_bytes_at(&EPOCH, 9, 9)],
        ];
        for case in cases {
            let (result, sent) = run_cgu(case());
            assert_eq!(result, Err(SlotProbeFailed));
            assert!(sent.iter().all(|(m, _)| *m != Method::Put));
        }
    }

    /// Each step's bad reply stops the probe right there: lost create reply,
    /// 404 or wrong readback, duplicate accepted or ambiguous (not a real
    /// 409), lost update reply, and a 404 or stale final readback.
    #[test]
    fn cgu_steps_fail_closed() {
        let cases: Vec<(usize, fn() -> R)> = vec![
            (3, || Err(TransportFailure)),
            (3, conflict),
            (4, || Ok(Reply::new(404, Vec::new()))),
            (4, || cgu_var(b"one", 11)),
            (4, || cgu_var(b"uno", 10)),
            (5, || cgu_var(b"again", 12)),
            (5, || Ok(Reply::new(500, Vec::new()))),
            (5, || Ok(Reply::new(404, Vec::new()))),
            (5, || Err(TransportFailure)),
            (6, || Err(TransportFailure)),
            (6, || Ok(Reply::new(500, Vec::new()))),
            (6, conflict),
            (7, || Ok(Reply::new(404, Vec::new()))),
            (7, || cgu_var(b"two", 10)),
            (7, || cgu_var(b"one", 11)),
        ];
        for (at, make) in cases {
            let mut s = cgu_writes();
            s.truncate(at);
            s.push(make());
            let (result, sent) = run_cgu(s);
            assert_eq!((result, sent.len()), (Err(SlotProbeFailed), at + 1), "{at}");
        }
    }

    /// Epoch replaced with identical bytes, masked or unlistable after the
    /// writes fails at the final relist with no retry or cleanup.
    #[test]
    fn cgu_final_epoch_drift_fails() {
        let cases: Vec<fn() -> Vec<R>> = vec![
            || vec![epoch_bytes_at(&EPOCH, 12, 12)],
            || vec![Ok(Reply::new(404, Vec::new()))],
            || vec![epoch(), Err(TransportFailure)],
        ];
        for case in cases {
            let mut s = cgu_writes();
            s.extend(case());
            let (result, sent) = run_cgu(s);
            assert_eq!(result, Err(SlotProbeFailed));
            assert_eq!(sent.iter().filter(|(m, _)| *m == Method::Put).count(), 3);
        }
    }

    const POS_KEY: &str = "probe-positions/a";

    fn pos_var(record: &[u8], index: u64) -> R {
        Ok(Reply::new(
            200,
            format!(
                r#"{{"Namespace":"{NS}","Path":"drbd-csi-scratch/{POS_KEY}","CreateIndex":10,"ModifyIndex":{index},"CreateTime":1,"ModifyTime":2,"Items":{{"record":"{}"}}}}"#,
                hex_encode(record)
            )
            .into_bytes(),
        ))
    }

    fn pos_page(index: u64) -> R {
        Ok(Reply::paged(
            200,
            format!(
                r#"[{{"Namespace":"{NS}","Path":"{EPOCH_PATH}","CreateIndex":5,"ModifyIndex":5}},{{"Namespace":"{NS}","Path":"drbd-csi-scratch/{POS_KEY}","CreateIndex":10,"ModifyIndex":{index}}}]"#
            )
            .into_bytes(),
            index,
            None,
        ))
    }

    /// Preflight, seed create at 10 and the pinned post-seed relist.
    fn pos_seeded() -> Vec<R> {
        let mut s = preflight();
        s.push(pos_var(b"a", 10));
        s.extend([epoch(), pos_page(10), epoch()]);
        s
    }

    /// Seeded, then the bracketed seed read of `list(None)` and the CAS.
    fn pos_updated() -> Vec<R> {
        let mut s = pos_seeded();
        s.extend([epoch(), pos_var(b"a", 10), epoch()]);
        s.push(pos_var(b"b", 11));
        s
    }

    fn pos_full() -> Vec<R> {
        let mut s = pos_updated();
        s.extend([epoch(), pos_page(11), epoch()]);
        s.push(pos_var(b"b", 11));
        s
    }

    fn run_pos(script: Vec<R>) -> (Result<(), SlotProbeFailed>, Vec<Method>) {
        let n = script.len();
        let v = Variables::new(NS, Script::with(script)).expect("ns");
        let result = v.probe_positions(EPOCH, ID);
        assert_eq!(
            v.transport().sent.borrow().len(),
            n,
            "every scripted reply consumed, nothing extra"
        );
        (result, methods(v.transport()))
    }

    /// Junk positions send nothing: the exact sequence is preflight, seed,
    /// relist, list(None) read, CAS, watch relist, get.
    #[test]
    fn positions_pass_with_exact_sequence() {
        let (result, sent) = run_pos(pos_full());
        assert_eq!(result, Ok(()));
        let (g, p) = (Method::Get, Method::Put);
        assert_eq!(sent, vec![g, g, g, p, g, g, g, g, g, g, p, g, g, g, g]);
    }

    #[test]
    fn positions_zero_inputs_refused_before_any_request() {
        for (e, i) in [([0; 16], ID), (EPOCH, [0; 16])] {
            let v = Variables::new(NS, Script::default()).expect("ns");
            assert_eq!(v.probe_positions(e, i), Err(SlotProbeFailed));
            assert!(v.transport().sent.borrow().is_empty());
        }
    }

    #[test]
    fn positions_failed_preflight_sends_no_put() {
        let cases: Vec<fn() -> Vec<R>> = vec![
            || vec![epoch_bytes_at(&WRONG, 5, 5)],
            || vec![Ok(Reply::new(404, Vec::new()))],
            || vec![epoch(), page(), epoch_bytes_at(&EPOCH, 9, 9)],
        ];
        for case in cases {
            let (result, sent) = run_pos(case());
            assert_eq!(result, Err(SlotProbeFailed));
            assert!(!sent.contains(&Method::Put));
        }
    }

    /// Seed conflict, or epoch drift / lost visibility at the post-seed
    /// relist, fails with one PUT and no stream use.
    #[test]
    fn positions_seed_or_relist_failure_stops() {
        let mut conflict_seed = preflight();
        conflict_seed.push(conflict());
        let (result, sent) = run_pos(conflict_seed);
        assert_eq!((result, sent.len()), (Err(SlotProbeFailed), 4));
        let tails: Vec<fn() -> Vec<R>> = vec![
            || vec![epoch_bytes_at(&EPOCH, 12, 12)],
            || vec![Ok(Reply::new(404, Vec::new()))],
            || vec![epoch(), Err(TransportFailure)],
        ];
        for tail in tails {
            let mut s = preflight();
            s.push(pos_var(b"a", 10));
            s.extend(tail());
            let (result, sent) = run_pos(s);
            assert_eq!(result, Err(SlotProbeFailed));
            assert_eq!(sent.iter().filter(|m| **m == Method::Put).count(), 1);
        }
    }

    /// Stale seed read, ambiguous CAS, watch drift or stale/missing final
    /// get each fail with no retry and nothing extra sent.
    #[test]
    fn positions_later_steps_must_be_exact() {
        let mut stale_read = pos_seeded();
        stale_read.extend([epoch(), pos_var(b"a", 11)]);
        let mut cas_fail = pos_seeded();
        cas_fail.extend([epoch(), pos_var(b"a", 10), epoch(), Err(TransportFailure)]);
        let mut watch_drift = pos_updated();
        watch_drift.push(epoch_bytes_at(&EPOCH, 12, 12));
        let finals: Vec<R> = vec![
            Ok(Reply::new(404, Vec::new())),
            pos_var(b"a", 11),
            pos_var(b"b", 10),
        ];
        let mut scripts = vec![stale_read, cas_fail, watch_drift];
        for last in finals {
            let mut s = pos_updated();
            s.extend([epoch(), pos_page(11), epoch()]);
            s.push(last);
            scripts.push(s);
        }
        for s in scripts {
            let (result, _) = run_pos(s);
            assert_eq!(result, Err(SlotProbeFailed));
        }
    }
}
