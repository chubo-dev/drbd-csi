//! Runs the shared [`drbd_csi_store::conformance::pages_probe`] and
//! [`drbd_csi_store::conformance::handoff_probe`] against Variables scratch
//! writes and one [`HintStream`].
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

use drbd_csi_store::conformance::{SlotProbeFailed, handoff_probe, pages_probe};
use drbd_csi_store::{Changes, Cursor, Page, Revision, WatchToken};

use super::{HintStream, ScanSession, Transport, Variables};

/// Relative prefix used by [`Variables::probe_pages`].
pub const PROBE_PAGES_PREFIX: &str = "probe-pages/";
/// Relative prefix used by [`Variables::probe_handoff`].
pub const PROBE_HANDOFF_PREFIX: &str = "probe-handoff/";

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
}
