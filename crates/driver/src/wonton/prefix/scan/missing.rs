//! Single-key missing → checked create → visible probe over an epoch-pinned
//! [`super::ScanSession`].
//!
//! Exercises one transition only: an ordinary indexed `GET` that answers 404
//! at the opening table index, then exactly one `cas=0` create of fixed
//! bytes, then an independently verified read and relist that show the new
//! row at the returned revision.
//!
//! Caller-trusted assumptions: the namespace is exclusive to this probe and
//! fresh (the key has never been written), and the transport reaches the
//! leader of the intended cluster. A 404 can be ACL masking and never proves
//! that the key was never created; a conflicting or ambiguous create can
//! leave a row behind. Nothing is retried or cleaned up. Grants no
//! authority and changes no `StateStore` contract.

use std::num::NonZeroU64;

use drbd_csi_store::conformance::SlotProbeFailed;

use super::super::super::{
    MAX_REPLY_BYTES, Method, Observation, Request, Transport, Variables, url_path, var_path,
};

/// Relative scratch key used by [`Variables::probe_missing_create`].
const PROBE_MISSING_KEY: &str = "probe-missing/a";
/// Fixed bytes written by [`Variables::probe_missing_create`].
const CONTROL: &[u8] = b"control";

impl<T: Transport> Variables<T> {
    /// Runs the probe described in the module docs. Requests, stopping at
    /// the first failure: [`Variables::scan_session`]; one `GET` of
    /// `probe-missing/a` with only `namespace`; one nonblocking
    /// [`ScanSession::poll_dirty`](super::ScanSession::poll_dirty); one
    /// `cas=0` `PUT`; one `GET`; one more `poll_dirty`.
    ///
    /// Before the `PUT`: zero epoch (no I/O), key already visible, any reply
    /// other than an unpaged 404 with a body within [`MAX_REPLY_BYTES`] and a
    /// positive `X-Nomad-Index` equal to the opening table index, or a poll
    /// that moves the table index, reports any change or shows the key, all
    /// fail without writing. After the `PUT`: any write error (including
    /// conflict or lost success), a read that is not exactly the returned
    /// revision and bytes, or a relist where the key is hidden, has another
    /// revision, `CreateIndex != ModifyIndex`, or an index outside
    /// `(opening index, closing index]` fails with no further writes.
    pub fn probe_missing_create(&self, epoch: [u8; 16]) -> Result<(), SlotProbeFailed> {
        if epoch == [0; 16] {
            return Err(SlotProbeFailed);
        }
        let path = var_path(PROBE_MISSING_KEY).ok_or(SlotProbeFailed)?;
        let mut session = self.scan_session(epoch).map_err(|_| SlotProbeFailed)?;
        let opening = session.scan.index;
        if visible(&session.scan, PROBE_MISSING_KEY).is_some() {
            return Err(SlotProbeFailed);
        }

        // Variables.Read answers a missing key at the table index.
        let request = Request {
            method: Method::Get,
            path: url_path(&path),
            query: vec![("namespace", self.namespace.clone())],
            body: None,
        };
        let reply = self.transport.send(&request).map_err(|_| SlotProbeFailed)?;
        if reply.paged
            || reply.status != 404
            || reply.body.len() > MAX_REPLY_BYTES
            || reply.index.and_then(NonZeroU64::new) != Some(opening)
        {
            return Err(SlotProbeFailed);
        }

        let changes = session.poll_dirty().map_err(|_| SlotProbeFailed)?;
        if !changes.is_empty()
            || session.scan.index != opening
            || visible(&session.scan, PROBE_MISSING_KEY).is_some()
        {
            return Err(SlotProbeFailed);
        }

        let created = self
            .create(PROBE_MISSING_KEY, CONTROL)
            .map_err(|_| SlotProbeFailed)?;

        match self.get(PROBE_MISSING_KEY) {
            Ok(Observation::Found { record, revision })
                if record == CONTROL && revision == created => {}
            _ => return Err(SlotProbeFailed),
        }

        let changes = session.poll_dirty().map_err(|_| SlotProbeFailed)?;
        if changes.keys().ne([PROBE_MISSING_KEY]) {
            return Err(SlotProbeFailed);
        }
        let closing = session.scan.index;
        let (revision, (create, modify)) =
            visible(&session.scan, PROBE_MISSING_KEY).ok_or(SlotProbeFailed)?;
        if *revision != created || create != modify || modify <= opening || modify > closing {
            return Err(SlotProbeFailed);
        }
        Ok(())
    }
}

fn visible<'s>(
    scan: &'s super::VisibleScan,
    key: &str,
) -> Option<(&'s drbd_csi_store::Revision, (NonZeroU64, NonZeroU64))> {
    let at = scan.entries.iter().position(|(k, _)| k == key)?;
    Some((&scan.entries[at].1, scan.meta[at]))
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::VecDeque;

    use super::super::super::super::{Reply, TransportFailure, hex_encode};
    use super::super::super::session::EPOCH_PATH;
    use super::*;

    const NS: &str = "scratch";
    const EPOCH: [u8; 16] = *b"epoch-CANARY-000";
    const KEY_PATH: &str = "drbd-csi-scratch/probe-missing/a";
    const OTHER: &str = "drbd-csi-scratch/k0";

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

    fn row(path: &str, c: u64, m: u64) -> String {
        format!(r#"{{"Namespace":"{NS}","Path":"{path}","CreateIndex":{c},"ModifyIndex":{m}}}"#)
    }

    /// `other`(3,7), optional probe row, epoch(5,5), sorted, at `index`.
    fn list(probe: Option<(u64, u64)>, index: u64) -> Vec<R> {
        let mut rows = vec![row(EPOCH_PATH, 5, 5), row(OTHER, 3, 7)];
        if let Some((c, m)) = probe {
            rows.push(row(KEY_PATH, c, m));
        }
        rows.sort();
        let body = format!("[{}]", rows.join(",")).into_bytes();
        vec![epoch(), Ok(Reply::paged(200, body, index, None)), epoch()]
    }

    fn missing(index: u64) -> R {
        Ok(Reply::indexed(404, b"Variable not found".to_vec(), index))
    }

    /// Full happy script: 3 open, 1 GET, 3 poll, 1 PUT, 1 GET, 3 poll.
    fn happy() -> Vec<R> {
        let mut s = list(None, 9);
        s.push(missing(9));
        s.extend(list(None, 9));
        s.push(var(KEY_PATH, CONTROL, 12, 12));
        s.push(var(KEY_PATH, CONTROL, 12, 12));
        s.extend(list(Some((12, 12)), 12));
        s
    }

    fn run(script: Vec<R>) -> (Result<(), SlotProbeFailed>, Vec<Request>, usize) {
        let s = Script::default();
        let left = script.len();
        s.replies.borrow_mut().extend(script);
        let vars = Variables::new(NS, &s).unwrap();
        let got = vars.probe_missing_create(EPOCH);
        let unused = s.replies.borrow().len();
        let sent = s.sent.take();
        assert_eq!(sent.len() + unused, left);
        (got, sent, unused)
    }

    fn puts(sent: &[Request]) -> usize {
        sent.iter().filter(|r| r.method() == Method::Put).count()
    }

    #[test]
    fn exact_sequence() {
        let (got, sent, unused) = run(happy());
        assert_eq!((got, unused), (Ok(()), 0));
        let shape: Vec<(Method, &str)> = sent.iter().map(|r| (r.method(), r.path())).collect();
        let e = format!("/v1/var/{EPOCH_PATH}");
        let k = format!("/v1/var/{KEY_PATH}");
        let want = [
            (Method::Get, e.as_str()),
            (Method::Get, "/v1/vars"),
            (Method::Get, e.as_str()),
            (Method::Get, k.as_str()),
            (Method::Get, e.as_str()),
            (Method::Get, "/v1/vars"),
            (Method::Get, e.as_str()),
            (Method::Put, k.as_str()),
            (Method::Get, k.as_str()),
            (Method::Get, e.as_str()),
            (Method::Get, "/v1/vars"),
            (Method::Get, e.as_str()),
        ];
        assert_eq!(shape, want);
        assert_eq!(sent[3].query(), &[("namespace", NS.to_owned())]);
        assert!(sent[3].body().is_none());
        assert_eq!(
            sent[7].query(),
            &[("namespace", NS.to_owned()), ("cas", "0".to_owned())]
        );
        // Neither poll blocks.
        for i in [5, 10] {
            assert!(
                sent[i]
                    .query()
                    .iter()
                    .all(|(k, _)| *k != "index" && *k != "wait")
            );
        }
    }

    #[test]
    fn zero_epoch_no_io() {
        let s = Script::default();
        let vars = Variables::new(NS, &s).unwrap();
        assert_eq!(vars.probe_missing_create([0; 16]), Err(SlotProbeFailed));
        assert!(s.sent.borrow().is_empty());
    }

    #[test]
    fn stops_before_put() {
        // (replacement for step 3 onward, expected requests sent)
        let at_get: Vec<R> = vec![
            Ok(Reply::indexed(403, b"denied".to_vec(), 9)),
            Ok(Reply::new(404, Vec::new())),
            Ok(Reply::indexed(404, Vec::new(), 0)),
            Ok(Reply::paged(404, Vec::new(), 9, None)),
            missing(8),
            missing(10),
            Ok(Reply::indexed(404, vec![b' '; MAX_REPLY_BYTES + 1], 9)),
            var(KEY_PATH, CONTROL, 8, 8),
            Err(TransportFailure),
        ];
        for r in at_get {
            let mut s = list(None, 9);
            s.push(r);
            s.extend(happy().into_iter().skip(4));
            let (got, sent, _) = run(s);
            assert_eq!((got, sent.len(), puts(&sent)), (Err(SlotProbeFailed), 4, 0));
        }
        // Key already visible at open.
        let mut s = list(Some((8, 8)), 9);
        s.extend(happy().into_iter().skip(3));
        let (got, sent, _) = run(s);
        assert_eq!((got, sent.len(), puts(&sent)), (Err(SlotProbeFailed), 3, 0));
        // Drift before write: index moved, or key appeared.
        for poll in [
            list(None, 10),
            list(Some((10, 10)), 10),
            list(Some((8, 8)), 9),
        ] {
            let mut s = list(None, 9);
            s.push(missing(9));
            s.extend(poll);
            s.extend(happy().into_iter().skip(7));
            let (got, sent, _) = run(s);
            assert_eq!((got, sent.len(), puts(&sent)), (Err(SlotProbeFailed), 7, 0));
        }
        // Epoch lost or replaced at the poll.
        for e in [missing(9), var(EPOCH_PATH, &EPOCH, 10, 10)] {
            let mut s = list(None, 9);
            s.push(missing(9));
            s.push(e);
            let (got, sent, _) = run(s);
            assert_eq!((got, sent.len(), puts(&sent)), (Err(SlotProbeFailed), 5, 0));
        }
    }

    #[test]
    fn masked_404_then_conflict_or_lost_success_writes_once() {
        for put in [
            Ok(Reply::new(409, b"cas conflict".to_vec())),
            Err(TransportFailure),
            Ok(Reply::new(500, Vec::new())),
        ] {
            let mut s = happy();
            s[7] = put;
            let (got, sent, unused) = run(s);
            assert_eq!(
                (got, sent.len(), puts(&sent), unused),
                (Err(SlotProbeFailed), 8, 1, 4)
            );
        }
    }

    #[test]
    fn masked_404_then_replacement_or_hidden_row() {
        // Read-back shows another incarnation, other bytes or nothing.
        for read in [
            var(KEY_PATH, CONTROL, 13, 13),
            var(KEY_PATH, b"other", 12, 12),
            missing(12),
            Err(TransportFailure),
        ] {
            let mut s = happy();
            s[8] = read;
            let (got, sent, _) = run(s);
            assert_eq!((got, sent.len(), puts(&sent)), (Err(SlotProbeFailed), 9, 1));
        }
        // Closing relist: hidden, other revision, row predating the open
        // (replacement of a masked row), or lost epoch.
        let finals: Vec<Vec<R>> = vec![
            list(None, 12),
            list(Some((13, 13)), 13),
            list(Some((4, 12)), 12),
            vec![epoch(), Ok(Reply::paged(200, b"[]".to_vec(), 12, None))],
            vec![missing(12)],
        ];
        for f in finals {
            let mut s = happy();
            s.truncate(9);
            let n = 9 + f.len();
            s.extend(f);
            let (got, sent, _) = run(s);
            assert_eq!((got, sent.len(), puts(&sent)), (Err(SlotProbeFailed), n, 1));
        }
    }
}
