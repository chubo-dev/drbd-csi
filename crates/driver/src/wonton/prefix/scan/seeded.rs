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

    /// Runs [`create_get_update_probe`] over the seeded slot under prefix
    /// `probe-seeded/`, with the same opening checks as
    /// [`Variables::probe_seeded_claim`] (verified session, `CreateIndex ==
    /// ModifyIndex`, direct exact `GET` of `unused` at `seed_revision`).
    ///
    /// The direct seed read and all readbacks must also carry the original
    /// `CreateIndex`, even if the bytes and revision match.
    /// Each logical create is one `cas=<seed index>` `PUT`, so the duplicate
    /// create must physically conflict. The update is permitted only from
    /// the first create's returned revision. Each successful read is
    /// followed by one nonblocking poll whose changes must be exactly this
    /// key, with the seed `CreateIndex`, the read revision and a
    /// `ModifyIndex` in `(previous index, closing index]`. Finally one stale
    /// `PUT` from the first revision must conflict and a `GET` must still
    /// return `two` at the second revision. Any failure stops all further
    /// requests; nothing is retried. Errors carry no payloads.
    ///
    /// [`create_get_update_probe`]: drbd_csi_store::conformance::create_get_update_probe
    pub fn probe_seeded_lifecycle(
        &self,
        epoch: [u8; 16],
        epoch_revision: &Revision,
        seed_revision: &Revision,
    ) -> Result<(), SlotProbeFailed> {
        use std::cell::{Cell, RefCell};

        use drbd_csi_store::WriteError as StoreWriteError;

        use super::super::super::WriteError;

        if epoch == [0; 16] {
            return Err(SlotProbeFailed);
        }
        let session = self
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

        match self.get_pinned(PROBE_SEEDED_KEY, Some(seed_index)) {
            Ok(Observation::Found { record, revision })
                if record == UNUSED && revision == *seed_revision => {}
            _ => return Err(SlotProbeFailed),
        }

        let session = RefCell::new(session);
        let broken = Cell::new(false);
        let last_index = Cell::new(opening);
        // Latest successful write: bytes and returned revision.
        let latest: RefCell<Option<(Vec<u8>, Revision)>> = RefCell::new(None);
        // Revision returned by the first create; the only allowed update base.
        let first: RefCell<Option<Revision>> = RefCell::new(None);

        let map = |e: WriteError| match e {
            WriteError::Conflict => StoreWriteError::Conflict,
            _ => StoreWriteError::Ambiguous,
        };
        let refuse = || {
            broken.set(true);
            Err(StoreWriteError::Ambiguous)
        };

        let create_fn = |key: &str, record: &[u8]| {
            if broken.get() || key != PROBE_SEEDED_KEY {
                return refuse();
            }
            match self.update(PROBE_SEEDED_KEY, record, seed_revision) {
                Ok(r) => {
                    if first.borrow().is_some() {
                        // A second create must never succeed.
                        broken.set(true);
                        return Ok(r);
                    }
                    *first.borrow_mut() = Some(r.clone());
                    *latest.borrow_mut() = Some((record.to_vec(), r.clone()));
                    Ok(r)
                }
                Err(e) => {
                    let e = map(e);
                    if e != StoreWriteError::Conflict || first.borrow().is_none() {
                        broken.set(true);
                    }
                    Err(e)
                }
            }
        };

        let update_fn = |key: &str, record: &[u8], expected: &Revision| {
            if broken.get()
                || key != PROBE_SEEDED_KEY
                || first.borrow().as_ref() != Some(expected)
                || latest.borrow().as_ref().map(|(_, r)| r) != Some(expected)
            {
                return refuse();
            }
            match self.update(PROBE_SEEDED_KEY, record, expected) {
                Ok(r) => {
                    *latest.borrow_mut() = Some((record.to_vec(), r.clone()));
                    Ok(r)
                }
                Err(e) => {
                    broken.set(true);
                    Err(map(e))
                }
            }
        };

        let get_fn = |key: &str| -> Option<(Vec<u8>, Revision)> {
            if broken.get() || key != PROBE_SEEDED_KEY {
                broken.set(true);
                return None;
            }
            let ok = (|| {
                let (want, want_rev) = latest.borrow().clone()?;
                let (record, revision) = match self.get_pinned(PROBE_SEEDED_KEY, Some(seed_index)) {
                    Ok(Observation::Found { record, revision }) => (record, revision),
                    _ => return None,
                };
                if record != want || revision != want_rev {
                    return None;
                }
                let mut s = session.borrow_mut();
                let changes = s.poll_dirty().ok()?;
                if changes.keys().ne([PROBE_SEEDED_KEY]) {
                    return None;
                }
                let closing = s.scan.index;
                let (seen, (c, m)) = visible(&s.scan, PROBE_SEEDED_KEY)?;
                if *seen != revision || c != seed_index || m <= last_index.get() || m > closing {
                    return None;
                }
                last_index.set(closing);
                Some((record, revision))
            })();
            if ok.is_none() {
                broken.set(true);
            }
            ok
        };

        let r1 = drbd_csi_store::conformance::create_get_update_probe(
            "probe-seeded/",
            create_fn,
            update_fn,
            get_fn,
        )?;
        if broken.get() || first.borrow().as_ref() != Some(&r1) {
            return Err(SlotProbeFailed);
        }
        let (want, r2) = latest.borrow().clone().ok_or(SlotProbeFailed)?;
        if r2 == r1 {
            return Err(SlotProbeFailed);
        }

        match self.update(PROBE_SEEDED_KEY, b"late", &r1) {
            Err(WriteError::Conflict) => {}
            _ => return Err(SlotProbeFailed),
        }
        match self.get_pinned(PROBE_SEEDED_KEY, Some(seed_index)) {
            Ok(Observation::Found { record, revision }) if record == want && revision == r2 => {
                Ok(())
            }
            _ => Err(SlotProbeFailed),
        }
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

    fn conflict() -> R {
        Ok(Reply::new(409, b"cas conflict".to_vec()))
    }

    /// 9 open, GET seed, PUT one, GET, 3 poll, PUT again (409), PUT two,
    /// GET, 3 poll, stale PUT (409), GET.
    fn lifecycle() -> Vec<R> {
        let mut s = opening(SEED, SEED, UNUSED);
        s.push(seed(SEED, SEED, UNUSED));
        s.push(seed(SEED, 12, b"one"));
        s.push(seed(SEED, 12, b"one"));
        s.extend(list(Some((SEED, 12)), &[], 12));
        s.push(conflict());
        s.push(seed(SEED, 13, b"two"));
        s.push(seed(SEED, 13, b"two"));
        s.extend(list(Some((SEED, 13)), &[], 13));
        s.push(conflict());
        s.push(seed(SEED, 13, b"two"));
        s
    }

    fn run_lifecycle(script: Vec<R>) -> (Result<(), SlotProbeFailed>, Vec<Request>) {
        let s = Script::default();
        let total = script.len();
        s.replies.borrow_mut().extend(script);
        let vars = Variables::new(NS, &s).unwrap();
        let got =
            vars.probe_seeded_lifecycle(EPOCH, &rev(NS, EPOCH_PATH, 5), &rev(NS, KEY_PATH, SEED));
        let unused = s.replies.borrow().len();
        let sent = s.sent.take();
        assert_eq!(sent.len() + unused, total);
        (got, sent)
    }

    fn lifecycle_fails(script: Vec<R>, sent_len: usize, put_count: usize) {
        let (got, sent) = run_lifecycle(script);
        assert_eq!(
            (got, sent.len(), puts(&sent)),
            (Err(SlotProbeFailed), sent_len, put_count)
        );
    }

    #[test]
    fn lifecycle_positive_order_and_cas() {
        let (got, sent) = run_lifecycle(lifecycle());
        assert_eq!(got, Ok(()));
        assert_eq!(sent.len(), 23);
        let k = format!("/v1/var/{KEY_PATH}");
        let expect: [(usize, Method, Option<u64>); 8] = [
            (9, Method::Get, None),
            (10, Method::Put, Some(SEED)),
            (11, Method::Get, None),
            (15, Method::Put, Some(SEED)),
            (16, Method::Put, Some(12)),
            (17, Method::Get, None),
            (21, Method::Put, Some(12)),
            (22, Method::Get, None),
        ];
        for (i, m, cas) in expect {
            assert_eq!((sent[i].method(), sent[i].path()), (m, k.as_str()), "{i}");
            let mut q = vec![("namespace", NS.to_owned())];
            if let Some(c) = cas {
                q.push(("cas", c.to_string()));
            }
            assert_eq!(sent[i].query(), q.as_slice(), "{i}");
        }
        assert_eq!(puts(&sent), 4);
        assert!(
            sent.iter()
                .all(|r| r.query().iter().all(|(k, v)| !(*k == "cas" && v == "0")))
        );
        for poll in [13, 19] {
            assert!(
                sent[poll]
                    .query()
                    .iter()
                    .all(|(k, _)| *k != "index" && *k != "wait")
            );
        }
    }

    #[test]
    fn lifecycle_stops_before_put() {
        // Previously used slot.
        let mut s = opening(SEED, 8, UNUSED);
        s.truncate(3);
        lifecycle_fails(s, 3, 0);
        // Masked direct read.
        let mut s = lifecycle();
        s[9] = Ok(Reply::indexed(404, b"Variable not found".to_vec(), 9));
        lifecycle_fails(s, 10, 0);
    }

    #[test]
    fn lifecycle_adverse_writes_stop() {
        // First create conflicts or is lost: no later request.
        for put in [
            conflict(),
            Err(TransportFailure),
            Ok(Reply::new(500, Vec::new())),
        ] {
            let mut s = lifecycle();
            s[10] = put;
            lifecycle_fails(s, 11, 1);
        }
        // Duplicate create succeeds, is lost or errors otherwise.
        for put in [
            seed(SEED, 14, b"again"),
            Err(TransportFailure),
            Ok(Reply::new(500, Vec::new())),
        ] {
            let mut s = lifecycle();
            s[15] = put;
            lifecycle_fails(s, 16, 2);
        }
        // Update lost or conflicting.
        for put in [conflict(), Err(TransportFailure)] {
            let mut s = lifecycle();
            s[16] = put;
            lifecycle_fails(s, 17, 3);
        }
        // Stale CAS succeeds or is lost.
        for put in [seed(SEED, 14, b"late"), Err(TransportFailure)] {
            let mut s = lifecycle();
            s[21] = put;
            lifecycle_fails(s, 22, 4);
        }
        // A contradictory creation index on the last GET must also fail.
        let mut s = lifecycle();
        s[22] = seed(13, 13, b"two");
        lifecycle_fails(s, 23, 4);
        // Final read moved on.
        let mut s = lifecycle();
        s[22] = seed(SEED, 14, b"late");
        lifecycle_fails(s, 23, 4);
    }

    #[test]
    fn lifecycle_drift_after_create_stops() {
        // Masked or wrong read after create.
        for read in [
            Ok(Reply::indexed(404, b"Variable not found".to_vec(), 12)),
            seed(SEED, 13, b"one"),
            seed(12, 12, b"one"),
        ] {
            let mut s = lifecycle();
            s[11] = read;
            lifecycle_fails(s, 12, 1);
        }
        // Epoch drift in the first poll: no later PUT.
        let mut s = lifecycle();
        s.truncate(12);
        s.push(var(EPOCH_PATH, b"epoch-OTHER-0000", 5, 5));
        lifecycle_fails(s, 13, 1);
        // Recreated slot seen by the first poll.
        let mut s = lifecycle();
        s.truncate(12);
        s.extend(list(Some((12, 12)), &[], 12));
        lifecycle_fails(s, 15, 1);
        // Extra change seen by the second poll.
        let mut s = lifecycle();
        s.truncate(18);
        s.extend(list(
            Some((SEED, 13)),
            &[("drbd-csi-scratch/z", 13, 13)],
            13,
        ));
        lifecycle_fails(s, 21, 3);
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
