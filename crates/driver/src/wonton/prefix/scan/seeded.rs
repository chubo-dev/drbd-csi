//! Logical first creation over a positively observed never-used slot, via
//! one checked transition on an epoch-pinned, inventory-verified
//! [`super::ScanSession`].
//!
//! Missing reads are never trusted here: a 404 can be ACL masking. Instead
//! the slot `probe-seeded/a` must already exist, seeded independently with
//! the bytes `unused` at a revision the caller pins, and still be the
//! untouched original create (`CreateIndex == ModifyIndex`). "Creation" is
//! then exactly one `cas=<seed index>` update to `claimed`, never `cas=0`.
//!
//! Caller-trusted assumptions, outside this module: the namespace is
//! exclusive to this probe; `meta/epoch` and the seed were written by an
//! external process whose durable record supplies `epoch_revision` and
//! `seed_revision`; and the protocol never deletes or recreates the slot,
//! so the seed index identifies one incarnation. Without such durable pins
//! and a nondeleting protocol, `unused` at some revision proves nothing.
//! This proves no authoritative absence, gives no protection against
//! restores or forks, makes no production claim, grants no authority and
//! changes no `StateStore` contract. Nothing is retried, rolled back or
//! deleted; a conflicting or ambiguous update leaves whatever it left.

use std::num::NonZeroU64;

use drbd_csi_store::Revision;
use drbd_csi_store::conformance::SlotProbeFailed;

use super::super::super::{Observation, Transport, Variables};

/// Relative scratch key used by [`Variables::probe_seeded_claim`].
const PROBE_SEEDED_KEY: &str = "probe-seeded/a";
/// Seed bytes that mark the slot as never used.
const UNUSED: &[u8] = b"unused";
/// Bytes written by the single claim.
const CLAIMED: &[u8] = b"claimed";

impl<T: Transport> Variables<T> {
    /// Runs the probe described in the module docs. Requests, stopping at
    /// the first failure: [`Variables::verified_session`] with the
    /// inventory `[("probe-seeded/a", seed_revision)]`; one `GET` of the
    /// slot; one `cas=<seed index>` `PUT`; one `GET`; one nonblocking
    /// [`ScanSession::poll_dirty`](super::ScanSession::poll_dirty).
    ///
    /// Before the `PUT`: zero epoch or revisions not bound to this
    /// namespace and path (no I/O); any verified-session failure (wrong,
    /// replaced or lost epoch; slot absent, masked, recreated or at another
    /// revision; extra rows); a slot whose opening `CreateIndex` differs
    /// from its `ModifyIndex`; or a direct read that is not `Found` with
    /// exactly `unused` at `seed_revision`. After the `PUT`: any write error
    /// (including conflict or lost success), a read that is not exactly
    /// `claimed` at the returned revision, or a poll whose changes are not
    /// exactly this key, or whose row has another `CreateIndex`, another
    /// revision, or a `ModifyIndex` outside `(opening index, closing index]`.
    /// Errors carry no payloads.
    pub fn probe_seeded_claim(
        &self,
        epoch: [u8; 16],
        epoch_revision: &Revision,
        seed_revision: &Revision,
    ) -> Result<(), SlotProbeFailed> {
        if epoch == [0; 16] {
            return Err(SlotProbeFailed);
        }
        let mut session = self
            .verified_session(
                epoch,
                epoch_revision,
                &[(PROBE_SEEDED_KEY, seed_revision.clone())],
            )
            .map_err(|_| SlotProbeFailed)?;
        let opening = session.scan.index;
        let (revision, (create, modify)) =
            visible(&session.scan, PROBE_SEEDED_KEY).ok_or(SlotProbeFailed)?;
        if revision != seed_revision || create != modify {
            return Err(SlotProbeFailed);
        }
        let seed_index = create;

        match self.get(PROBE_SEEDED_KEY) {
            Ok(Observation::Found { record, revision })
                if record == UNUSED && revision == *seed_revision => {}
            _ => return Err(SlotProbeFailed),
        }

        let claimed = self
            .update(PROBE_SEEDED_KEY, CLAIMED, seed_revision)
            .map_err(|_| SlotProbeFailed)?;

        match self.get(PROBE_SEEDED_KEY) {
            Ok(Observation::Found { record, revision })
                if record == CLAIMED && revision == claimed => {}
            _ => return Err(SlotProbeFailed),
        }

        let changes = session.poll_dirty().map_err(|_| SlotProbeFailed)?;
        if changes.keys().ne([PROBE_SEEDED_KEY]) {
            return Err(SlotProbeFailed);
        }
        let closing = session.scan.index;
        let (revision, (create, modify)) =
            visible(&session.scan, PROBE_SEEDED_KEY).ok_or(SlotProbeFailed)?;
        if *revision != claimed || create != seed_index || modify <= opening || modify > closing {
            return Err(SlotProbeFailed);
        }
        Ok(())
    }
}

fn visible<'s>(
    scan: &'s super::VisibleScan,
    key: &str,
) -> Option<(&'s Revision, (NonZeroU64, NonZeroU64))> {
    let at = scan.entries.iter().position(|(k, _)| k == key)?;
    Some((&scan.entries[at].1, scan.meta[at]))
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::VecDeque;

    use super::super::super::super::{
        Method, Reply, Request, TransportFailure, encode_revision, hex_encode,
    };
    use super::super::super::session::EPOCH_PATH;
    use super::*;

    const NS: &str = "scratch";
    const EPOCH: [u8; 16] = *b"epoch-CANARY-000";
    const KEY_PATH: &str = "drbd-csi-scratch/probe-seeded/a";
    const SEED: u64 = 6;

    type R = Result<Reply, TransportFailure>;

    #[derive(Default)]
    struct Script {
        replies: RefCell<VecDeque<R>>,
        sent: RefCell<Vec<Request>>,
    }

    impl Transport for Script {
        fn send(&self, request: &Request) -> R {
            self.sent.borrow_mut().push(request.clone());
            self.replies
                .borrow_mut()
                .pop_front()
                .expect("unscripted send")
        }
    }

    fn rev(ns: &str, path: &str, index: u64) -> Revision {
        encode_revision(ns, path, NonZeroU64::new(index).unwrap())
    }

    fn var(path: &str, record: &[u8], create: u64, modify: u64) -> R {
        Ok(Reply::indexed(
            200,
            format!(
                r#"{{"Namespace":"{NS}","Path":"{path}","CreateIndex":{create},"ModifyIndex":{modify},"Items":{{"record":"{}"}}}}"#,
                hex_encode(record)
            )
            .into_bytes(),
            modify,
        ))
    }

    fn epoch() -> R {
        var(EPOCH_PATH, &EPOCH, 5, 5)
    }

    fn seed(create: u64, modify: u64, record: &[u8]) -> R {
        var(KEY_PATH, record, create, modify)
    }

    fn row(path: &str, c: u64, m: u64) -> String {
        format!(r#"{{"Namespace":"{NS}","Path":"{path}","CreateIndex":{c},"ModifyIndex":{m}}}"#)
    }

    /// Epoch(5,5), optional slot row and extra rows, sorted, at `index`.
    fn list(slot: Option<(u64, u64)>, extra: &[(&str, u64, u64)], index: u64) -> Vec<R> {
        let mut rows = vec![row(EPOCH_PATH, 5, 5)];
        if let Some((c, m)) = slot {
            rows.push(row(KEY_PATH, c, m));
        }
        rows.extend(extra.iter().map(|&(p, c, m)| row(p, c, m)));
        rows.sort();
        let body = format!("[{}]", rows.join(",")).into_bytes();
        vec![epoch(), Ok(Reply::paged(200, body, index, None)), epoch()]
    }

    /// Verified session over slot (c,m) at index 9: open, values, relist.
    fn opening(c: u64, m: u64, record: &[u8]) -> Vec<R> {
        let mut s = list(Some((c, m)), &[], 9);
        s.extend([epoch(), seed(c, m, record), epoch()]);
        s.extend(list(Some((c, m)), &[], 9));
        s
    }

    /// 9 open, 1 GET, 1 PUT, 1 GET, 3 poll.
    fn happy() -> Vec<R> {
        let mut s = opening(SEED, SEED, UNUSED);
        s.push(seed(SEED, SEED, UNUSED));
        s.push(seed(SEED, 12, CLAIMED));
        s.push(seed(SEED, 12, CLAIMED));
        s.extend(list(Some((SEED, 12)), &[], 12));
        s
    }

    fn run_with(script: Vec<R>, seed_index: u64) -> (Result<(), SlotProbeFailed>, Vec<Request>) {
        let s = Script::default();
        let total = script.len();
        s.replies.borrow_mut().extend(script);
        let vars = Variables::new(NS, &s).unwrap();
        let got = vars.probe_seeded_claim(
            EPOCH,
            &rev(NS, EPOCH_PATH, 5),
            &rev(NS, KEY_PATH, seed_index),
        );
        let unused = s.replies.borrow().len();
        let sent = s.sent.take();
        assert_eq!(sent.len() + unused, total);
        (got, sent)
    }

    fn run(script: Vec<R>) -> (Result<(), SlotProbeFailed>, Vec<Request>) {
        run_with(script, SEED)
    }

    fn puts(sent: &[Request]) -> usize {
        sent.iter().filter(|r| r.method() == Method::Put).count()
    }

    fn fails(script: Vec<R>, sent_len: usize, put_count: usize) {
        let (got, sent) = run(script);
        assert_eq!(
            (got, sent.len(), puts(&sent)),
            (Err(SlotProbeFailed), sent_len, put_count)
        );
    }

    #[test]
    fn positive_cas_with_seed_index() {
        let (got, sent) = run(happy());
        assert_eq!(got, Ok(()));
        assert_eq!(sent.len(), 15);
        assert_eq!(puts(&sent), 1);
        let k = format!("/v1/var/{KEY_PATH}");
        assert_eq!(
            (sent[9].method(), sent[9].path()),
            (Method::Get, k.as_str())
        );
        assert_eq!(sent[9].query(), &[("namespace", NS.to_owned())]);
        assert_eq!(
            (sent[10].method(), sent[10].path()),
            (Method::Put, k.as_str())
        );
        assert_eq!(
            sent[10].query(),
            &[("namespace", NS.to_owned()), ("cas", SEED.to_string())]
        );
        assert_eq!(
            (sent[11].method(), sent[11].path()),
            (Method::Get, k.as_str())
        );
        assert!(
            sent[13]
                .query()
                .iter()
                .all(|(k, _)| *k != "index" && *k != "wait")
        );
    }

    #[test]
    fn bad_inputs_no_io() {
        let s = Script::default();
        let vars = Variables::new(NS, &s).unwrap();
        let e = rev(NS, EPOCH_PATH, 5);
        let k = rev(NS, KEY_PATH, SEED);
        assert_eq!(
            vars.probe_seeded_claim([0; 16], &e, &k),
            Err(SlotProbeFailed)
        );
        // Foreign pins: other namespace or other path.
        for bad in [
            rev("other", KEY_PATH, SEED),
            rev(NS, "drbd-csi-scratch/x", SEED),
        ] {
            assert_eq!(
                vars.probe_seeded_claim(EPOCH, &e, &bad),
                Err(SlotProbeFailed)
            );
        }
        assert_eq!(
            vars.probe_seeded_claim(EPOCH, &rev("other", EPOCH_PATH, 5), &k),
            Err(SlotProbeFailed)
        );
        assert!(s.sent.borrow().is_empty());
    }

    #[test]
    fn stops_before_put() {
        // Wrong epoch bytes.
        fails(vec![var(EPOCH_PATH, b"epoch-OTHER-0000", 5, 5)], 1, 0);
        // Absent or masked slot.
        fails(list(None, &[], 9), 3, 0);
        // Recreated slot: another incarnation than the pinned seed.
        fails(list(Some((8, 8)), &[], 9), 3, 0);
        // Masked value read during verification.
        let mut s = list(Some((SEED, SEED)), &[], 9);
        s.extend([epoch(), Ok(Reply::indexed(403, b"denied".to_vec(), 9))]);
        fails(s, 5, 0);
        // Previously updated back to unused, pinned at its current revision.
        let (got, sent) = run_with(opening(4, 8, UNUSED), 8);
        assert_eq!((got, sent.len(), puts(&sent)), (Err(SlotProbeFailed), 9, 0));
        // Direct read: wrong bytes even at the expected revision, hidden,
        // reused or unreadable.
        for read in [
            seed(SEED, SEED, b"claimed"),
            seed(SEED, SEED, b"unused\0"),
            seed(SEED, 7, UNUSED),
            seed(10, 10, UNUSED),
            Ok(Reply::indexed(404, b"Variable not found".to_vec(), 9)),
            Err(TransportFailure),
        ] {
            let mut s = opening(SEED, SEED, UNUSED);
            s.push(read);
            fails(s, 10, 0);
        }
    }

    #[test]
    fn conflict_or_lost_success_dispatches_once() {
        for put in [
            Ok(Reply::new(409, b"cas conflict".to_vec())),
            Err(TransportFailure),
            Ok(Reply::new(500, Vec::new())),
        ] {
            let mut s = happy();
            s[10] = put;
            fails(s, 11, 1);
        }
    }

    #[test]
    fn replaced_hidden_or_drifting_result() {
        for read in [
            seed(SEED, 13, CLAIMED),
            seed(13, 13, CLAIMED),
            seed(SEED, 12, b"other"),
            seed(SEED, 12, UNUSED),
            Ok(Reply::indexed(404, b"Variable not found".to_vec(), 12)),
            Err(TransportFailure),
        ] {
            let mut s = happy();
            s[11] = read;
            fails(s, 12, 1);
        }
        let finals: Vec<Vec<R>> = vec![
            // Hidden.
            vec![epoch(), Ok(Reply::paged(200, b"[]".to_vec(), 12, None))],
            // Other revision.
            list(Some((SEED, 13)), &[], 13),
            // Another change alongside.
            list(Some((SEED, 12)), &[("drbd-csi-scratch/z", 11, 11)], 12),
            // Wrong epoch.
            vec![var(EPOCH_PATH, b"epoch-OTHER-0000", 5, 5)],
            vec![var(EPOCH_PATH, &EPOCH, 10, 10)],
        ];
        for f in finals {
            let mut s = happy();
            s.truncate(12);
            let n = 12 + f.len();
            s.extend(f);
            fails(s, n, 1);
        }
        // Recreated with a matching modify index: create differs.
        let mut s = happy();
        s.truncate(12);
        s.extend(list(Some((12, 12)), &[], 12));
        fails(s, 15, 1);
    }

    #[test]
    fn errors_redacted() {
        let mut s = happy();
        s.truncate(11);
        s[10] = Ok(Reply::new(409, b"CANARY unused claimed".to_vec()));
        let dbg = format!("{:?}", run(s).0);
        for needle in ["CANARY", "unused", "claimed", "probe-seeded", NS] {
            assert!(!dbg.contains(needle), "{needle} leaked: {dbg}");
        }
    }
}
