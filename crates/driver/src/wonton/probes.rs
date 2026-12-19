//! Runs the shared [`drbd_csi_store::conformance::pages_probe`] and
//! [`drbd_csi_store::conformance::handoff_probe`] against Variables scratch
//! writes and one [`HintStream`].
//!
//! Synthetic evidence only: not a `StateStore`, no authority, no proof of
//! absence (404 stays unverified and is never consulted). The caller must
//! supply a fresh, exclusive, never-deleted namespace whose
//! `meta/epoch` already holds `epoch`, and a stream id unique per run.
//! Nothing is retried or cleaned up.

use std::cell::RefCell;

use drbd_csi_store::conformance::{SlotProbeFailed, handoff_probe, pages_probe};
use drbd_csi_store::{Changes, Cursor, Page, Revision, WatchToken};

use super::{HintStream, Transport, Variables};

/// Relative prefix used by [`Variables::probe_pages`].
pub const PROBE_PAGES_PREFIX: &str = "probe-pages/";
/// Relative prefix used by [`Variables::probe_handoff`].
pub const PROBE_HANDOFF_PREFIX: &str = "probe-handoff/";

/// Lazily opened stream: started once, at the first `list(None)`.
struct Lazy<'a, T> {
    stream: RefCell<Option<HintStream<'a, T>>>,
    started: RefCell<bool>,
}

impl<'a, T: Transport> Lazy<'a, T> {
    fn new() -> Self {
        Self {
            stream: RefCell::new(None),
            started: RefCell::new(false),
        }
    }

    fn list(
        &self,
        vars: &'a Variables<T>,
        prefix: &str,
        epoch: [u8; 16],
        id: [u8; 16],
        cursor: Option<&Cursor>,
    ) -> Option<Page> {
        if !*self.started.borrow() {
            if cursor.is_some() {
                return None;
            }
            *self.started.borrow_mut() = true;
            let session = vars.scan_session(epoch).ok()?;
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
    /// `id` fails before any request. The scan session and stream are opened
    /// only at the first list, after every seed write.
    pub fn probe_pages(&self, epoch: [u8; 16], id: [u8; 16]) -> Result<(), SlotProbeFailed> {
        if epoch == [0; 16] || id == [0; 16] {
            return Err(SlotProbeFailed);
        }
        let lazy = Lazy::new();
        pages_probe(
            PROBE_PAGES_PREFIX,
            |key, record| self.create(key, record).ok(),
            |cursor| lazy.list(self, PROBE_PAGES_PREFIX, epoch, id, cursor),
        )
    }

    /// Runs [`handoff_probe`] under [`PROBE_HANDOFF_PREFIX`]. Same input,
    /// ordering and stream rules as [`Variables::probe_pages`].
    pub fn probe_handoff(&self, epoch: [u8; 16], id: [u8; 16]) -> Result<(), SlotProbeFailed> {
        if epoch == [0; 16] || id == [0; 16] {
            return Err(SlotProbeFailed);
        }
        let lazy = Lazy::new();
        handoff_probe(
            PROBE_HANDOFF_PREFIX,
            |key, record| self.create(key, record).ok(),
            |key, record, expected: &Revision| self.update(key, record, expected).ok(),
            |cursor| lazy.list(self, PROBE_HANDOFF_PREFIX, epoch, id, cursor),
            |token| lazy.watch(token),
        )
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use super::super::{Method, Reply, Request, TransportFailure};
    use super::*;

    /// Records requests; answers every `PUT` with 409 and anything else with
    /// a transport failure.
    #[derive(Default)]
    struct Refusing {
        sent: RefCell<Vec<(Method, String)>>,
    }

    impl Transport for Refusing {
        fn send(&self, request: &Request) -> Result<Reply, TransportFailure> {
            self.sent
                .borrow_mut()
                .push((request.method(), request.path().to_owned()));
            match request.method() {
                Method::Put => Ok(Reply::new(409, Vec::new())),
                Method::Get => Err(TransportFailure),
            }
        }
    }

    const ONE: [u8; 16] = [1; 16];

    #[test]
    fn zero_inputs_refused_before_any_request() {
        let v = Variables::new("scratch", Refusing::default()).expect("ns");
        for (e, i) in [([0; 16], ONE), (ONE, [0; 16])] {
            assert_eq!(v.probe_pages(e, i), Err(SlotProbeFailed));
            assert_eq!(v.probe_handoff(e, i), Err(SlotProbeFailed));
        }
        assert!(v.transport().sent.borrow().is_empty());
    }

    #[test]
    fn write_conflict_stops_after_one_put() {
        let v = Variables::new("scratch", Refusing::default()).expect("ns");
        assert_eq!(v.probe_pages(ONE, ONE), Err(SlotProbeFailed));
        assert_eq!(
            *v.transport().sent.borrow(),
            vec![(
                Method::Put,
                "/v1/var/drbd-csi-scratch/probe-pages/k00000".to_owned()
            )]
        );
        let v = Variables::new("scratch", Refusing::default()).expect("ns");
        assert_eq!(v.probe_handoff(ONE, ONE), Err(SlotProbeFailed));
        assert_eq!(
            *v.transport().sent.borrow(),
            vec![(
                Method::Put,
                "/v1/var/drbd-csi-scratch/probe-handoff/a".to_owned()
            )]
        );
    }
}
