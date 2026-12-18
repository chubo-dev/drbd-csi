//! Read-only scratch reset detection over the prefix watch.
//!
//! A [`PrefixSession`] pins a caller-chosen 16-byte epoch stored, by an
//! immutable checked create, at `drbd-csi-scratch/meta/epoch`. Opening reads
//! the epoch, takes a prefix baseline and reads the epoch again. Each
//! [`PrefixSession::watch`] runs one prefix watch and then rechecks the
//! visible epoch row and the epoch value before accepting the step.
//!
//! This is scratch reset detection only: it notices epoch replacement, a
//! masked or hidden epoch and Variables table rollback across observations.
//! It proves nothing about ACL completeness, continuity between calls,
//! restore fencing or production authority. Any error permanently poisons the
//! session; the caller must verify the store externally and open a new one.
//! Nothing is written and nothing is retried.

use std::fmt;
use std::num::NonZeroU64;

use drbd_csi_store::Revision;

use super::super::{Observation, Transport, Variables, encode_revision};
use super::{Gap, PrefixCursor, PrefixStep};

const EPOCH_KEY: &str = "meta/epoch";
const EPOCH_PATH: &str = "drbd-csi-scratch/meta/epoch";

/// Bounded read-only session pinned to one scratch epoch. Not authoritative.
pub struct PrefixSession<'a, T> {
    vars: &'a Variables<T>,
    expected: [u8; 16],
    revision: Revision,
    cursor: PrefixCursor,
    poisoned: bool,
}

impl<T> fmt::Debug for PrefixSession<'_, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PrefixSession")
            .field("poisoned", &self.poisoned)
            .finish_non_exhaustive()
    }
}

impl<T: Transport> Variables<T> {
    /// Opens a session for the caller-pinned nonzero epoch bytes. Sends a
    /// `get` of the epoch, a prefix baseline and a second `get`, in that order.
    pub fn prefix_session(&self, expected: [u8; 16]) -> Result<PrefixSession<'_, T>, Gap> {
        if expected == [0; 16] {
            return Err(Gap::Invalid);
        }
        let revision = read_epoch(self, &expected, None)?;
        let PrefixStep::Baseline(cursor) = self.watch_prefix(None)? else {
            return Err(Gap::Unavailable);
        };
        check_row(self, &cursor, &revision)?;
        read_epoch(self, &expected, Some(&revision))?;
        Ok(PrefixSession {
            vars: self,
            expected,
            revision,
            cursor,
            poisoned: false,
        })
    }
}

impl<T: Transport> PrefixSession<'_, T> {
    /// One prefix watch, then a visible-row check and an epoch `get`. Returns
    /// [`PrefixStep::Quiet`] or [`PrefixStep::Dirty`] and adopts the new
    /// cursor. Any error poisons the session; later calls fail with
    /// [`Gap::Invalid`] without I/O.
    pub fn watch(&mut self) -> Result<PrefixStep, Gap> {
        if self.poisoned {
            return Err(Gap::Invalid);
        }
        self.poisoned = true;
        let step = self.vars.watch_prefix(Some(&self.cursor))?;
        let cursor = match &step {
            PrefixStep::Quiet(c) | PrefixStep::Dirty(c) => c.clone(),
            PrefixStep::Baseline(_) => return Err(Gap::Unavailable),
        };
        check_row(self.vars, &cursor, &self.revision)?;
        read_epoch(self.vars, &self.expected, Some(&self.revision))?;
        self.cursor = cursor;
        self.poisoned = false;
        Ok(step)
    }
}

/// Reads the epoch; requires exact bytes and, if given, the same revision.
fn read_epoch<T: Transport>(
    vars: &Variables<T>,
    expected: &[u8; 16],
    pinned: Option<&Revision>,
) -> Result<Revision, Gap> {
    match vars.get(EPOCH_KEY) {
        Ok(Observation::Found { record, revision }) => {
            if record != expected || pinned.is_some_and(|p| *p != revision) {
                return Err(Gap::Replaced);
            }
            Ok(revision)
        }
        // A 404 may be deletion or ACL masking; never absence.
        Ok(Observation::MissingUnverified) => Err(Gap::Missing),
        Err(_) => Err(Gap::Unavailable),
    }
}

/// The visible epoch row must be an untouched checked create at `revision`.
fn check_row<T>(
    vars: &Variables<T>,
    cursor: &PrefixCursor,
    revision: &Revision,
) -> Result<(), Gap> {
    if cursor.namespace != vars.namespace {
        return Err(Gap::Invalid);
    }
    // A hidden row is not proof of deletion.
    let (create, modify): &(NonZeroU64, NonZeroU64) =
        cursor.rows.get(EPOCH_PATH).ok_or(Gap::Unavailable)?;
    if create != modify || encode_revision(&vars.namespace, EPOCH_PATH, *modify) != *revision {
        return Err(Gap::Replaced);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::VecDeque;

    use super::super::super::{Method, Reply, Request, TransportFailure, hex_encode};
    use super::*;

    const NS: &str = "scratch";
    const EPOCH: [u8; 16] = *b"epoch-CANARY-000";

    type Shape = (Method, String, Vec<(&'static str, String)>);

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
                .map(|r| (r.method(), r.path().to_owned(), r.query().to_vec()))
                .collect()
        }
    }

    impl Transport for Script {
        fn send(&self, request: &Request) -> Result<Reply, TransportFailure> {
            assert_eq!(request.method(), Method::Get);
            assert_eq!(request.body(), None);
            self.sent.borrow_mut().push(request.clone());
            self.replies
                .borrow_mut()
                .pop_front()
                .expect("unscripted send")
        }
    }

    fn var(record: &[u8], create: u64, modify: u64) -> Result<Reply, TransportFailure> {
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

    fn list(rows: &[String], index: u64) -> Result<Reply, TransportFailure> {
        Ok(Reply::indexed(
            200,
            format!("[{}]", rows.join(",")).into_bytes(),
            index,
        ))
    }

    fn get_shape() -> Shape {
        (
            Method::Get,
            format!("/v1/var/{EPOCH_PATH}"),
            vec![("namespace", NS.to_owned())],
        )
    }

    fn list_shape(index: Option<u64>) -> Shape {
        let mut q = vec![
            ("namespace", NS.to_owned()),
            ("prefix", "drbd-csi-scratch/".to_owned()),
        ];
        if let Some(i) = index {
            q.push(("index", i.to_string()));
            q.push(("wait", "2s".to_owned()));
        }
        (Method::Get, "/v1/vars".to_owned(), q)
    }

    fn open<'a, 'b>(vars: &'a Variables<&'b Script>, s: &Script) -> PrefixSession<'a, &'b Script> {
        s.push(var(&EPOCH, 5, 5));
        s.push(list(
            &[row(EPOCH_PATH, 5, 5), row("drbd-csi-scratch/a", 3, 7)],
            9,
        ));
        s.push(var(&EPOCH, 5, 5));
        vars.prefix_session(EPOCH).expect("session")
    }

    fn assert_poisoned(sess: &mut PrefixSession<'_, &Script>, s: &Script) {
        let n = s.count();
        assert_eq!(sess.watch(), Err(Gap::Invalid));
        assert_eq!(sess.watch(), Err(Gap::Invalid));
        assert_eq!(s.count(), n);
    }

    #[test]
    fn baseline_quiet_dirty_exact_sequence() {
        let s = Script::default();
        let vars = Variables::new(NS, &s).unwrap();
        let mut sess = open(&vars, &s);
        assert_eq!(s.shapes(), vec![get_shape(), list_shape(None), get_shape()]);

        s.push(list(
            &[row(EPOCH_PATH, 5, 5), row("drbd-csi-scratch/a", 3, 7)],
            9,
        ));
        s.push(var(&EPOCH, 5, 5));
        assert!(matches!(sess.watch(), Ok(PrefixStep::Quiet(_))));

        s.push(list(
            &[row(EPOCH_PATH, 5, 5), row("drbd-csi-scratch/a", 3, 11)],
            11,
        ));
        s.push(var(&EPOCH, 5, 5));
        assert!(matches!(sess.watch(), Ok(PrefixStep::Dirty(_))));

        // The dirty cursor was adopted.
        s.push(list(
            &[row(EPOCH_PATH, 5, 5), row("drbd-csi-scratch/a", 3, 11)],
            11,
        ));
        s.push(var(&EPOCH, 5, 5));
        assert!(matches!(sess.watch(), Ok(PrefixStep::Quiet(_))));

        assert_eq!(
            s.shapes()[3..],
            [
                list_shape(Some(9)),
                get_shape(),
                list_shape(Some(9)),
                get_shape(),
                list_shape(Some(11)),
                get_shape(),
            ]
        );
        let dbg = format!("{sess:?}");
        assert!(!dbg.contains("CANARY") && !dbg.contains(NS) && !dbg.contains("epoch"));
    }

    #[test]
    fn all_zero_rejected_before_io() {
        let s = Script::default();
        let vars = Variables::new(NS, &s).unwrap();
        assert_eq!(vars.prefix_session([0; 16]).err(), Some(Gap::Invalid));
        assert_eq!(s.count(), 0);
    }

    #[test]
    fn open_failures() {
        let other = *b"epoch-OTHER-0000";
        let base = || vec![row(EPOCH_PATH, 5, 5)];
        type Case = (Vec<Result<Reply, TransportFailure>>, Gap);
        let cases: Vec<Case> = vec![
            // Missing or masked epoch.
            (vec![Ok(Reply::indexed(404, Vec::new(), 9))], Gap::Missing),
            (
                vec![Ok(Reply::indexed(403, b"denied".to_vec(), 9))],
                Gap::Unavailable,
            ),
            (vec![Err(TransportFailure)], Gap::Unavailable),
            // Changed bytes.
            (vec![var(&other, 5, 5)], Gap::Replaced),
            // Epoch row hidden from the list (empty is not absence).
            (vec![var(&EPOCH, 5, 5), list(&[], 9)], Gap::Unavailable),
            // Mutated (not an immutable create).
            (
                vec![var(&EPOCH, 5, 6), list(&[row(EPOCH_PATH, 5, 6)], 9)],
                Gap::Replaced,
            ),
            // Mutation between first read and list.
            (
                vec![var(&EPOCH, 5, 5), list(&[row(EPOCH_PATH, 8, 8)], 9)],
                Gap::Replaced,
            ),
            // Recreated with same bytes between list and second read.
            (
                vec![var(&EPOCH, 5, 5), list(&base(), 9), var(&EPOCH, 10, 10)],
                Gap::Replaced,
            ),
            // Changed bytes on the second read.
            (
                vec![var(&EPOCH, 5, 5), list(&base(), 9), var(&other, 5, 5)],
                Gap::Replaced,
            ),
            (
                vec![
                    var(&EPOCH, 5, 5),
                    list(&base(), 9),
                    Ok(Reply::indexed(404, Vec::new(), 9)),
                ],
                Gap::Missing,
            ),
            (
                vec![var(&EPOCH, 5, 5), Err(TransportFailure)],
                Gap::Interrupted,
            ),
            (
                vec![
                    var(&EPOCH, 5, 5),
                    Ok(Reply::indexed(403, b"denied".to_vec(), 9)),
                ],
                Gap::Unavailable,
            ),
            // Wrong namespace row.
            (
                vec![
                    var(&EPOCH, 5, 5),
                    list(
                        &[format!(
                            r#"{{"Namespace":"other","Path":"{EPOCH_PATH}","CreateIndex":5,"ModifyIndex":5}}"#
                        )],
                        9,
                    ),
                ],
                Gap::Unavailable,
            ),
        ];
        for (replies, gap) in cases {
            let s = Script::default();
            let vars = Variables::new(NS, &s).unwrap();
            let n = replies.len();
            for r in replies {
                s.push(r);
            }
            assert_eq!(vars.prefix_session(EPOCH).err(), Some(gap));
            assert_eq!(s.count(), n);
        }
    }

    fn watch_case(replies: Vec<Result<Reply, TransportFailure>>, gap: Gap) {
        let s = Script::default();
        let vars = Variables::new(NS, &s).unwrap();
        let mut sess = open(&vars, &s);
        let n = s.count() + replies.len();
        for r in replies {
            s.push(r);
        }
        assert_eq!(sess.watch(), Err(gap));
        assert_eq!(s.count(), n);
        assert_poisoned(&mut sess, &s);
    }

    #[test]
    fn table_rollback() {
        watch_case(vec![list(&[row(EPOCH_PATH, 5, 5)], 8)], Gap::Rollback);
    }

    #[test]
    fn epoch_recreation() {
        watch_case(vec![list(&[row(EPOCH_PATH, 12, 12)], 12)], Gap::Replaced);
        // Row unchanged but value read reveals a recreation.
        watch_case(
            vec![list(&[row(EPOCH_PATH, 5, 5)], 12), var(&EPOCH, 12, 12)],
            Gap::Replaced,
        );
        watch_case(
            vec![
                list(&[row(EPOCH_PATH, 5, 5)], 12),
                var(b"epoch-OTHER-0000", 5, 5),
            ],
            Gap::Replaced,
        );
    }

    #[test]
    fn acl_masking() {
        // Row hidden after a table advance.
        watch_case(vec![list(&[], 12)], Gap::Unavailable);
        // Row hidden at the same index.
        watch_case(
            vec![list(&[row("drbd-csi-scratch/a", 3, 7)], 9)],
            Gap::Unavailable,
        );
        // Value read denied or masked.
        watch_case(
            vec![
                list(&[row(EPOCH_PATH, 5, 5)], 12),
                Ok(Reply::indexed(403, b"denied".to_vec(), 9)),
            ],
            Gap::Unavailable,
        );
        watch_case(
            vec![
                list(&[row(EPOCH_PATH, 5, 5)], 12),
                Ok(Reply::indexed(404, Vec::new(), 9)),
            ],
            Gap::Missing,
        );
    }

    #[test]
    fn interruption_and_timeout() {
        watch_case(vec![Err(TransportFailure)], Gap::Interrupted);
        watch_case(
            vec![list(&[row(EPOCH_PATH, 5, 5)], 12), Err(TransportFailure)],
            Gap::Unavailable,
        );
    }
}
