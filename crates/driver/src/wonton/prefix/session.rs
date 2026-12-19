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
//! Each watch also requires every previously observed row to remain visible
//! as the same incarnation (scratch-only no-delete lifetime rule), so a
//! permission change or external deletion poisons the session even when the
//! table index advances. It proves nothing about rows never visible,
//! atomicity, ACL completeness, restore fencing or production authority. Any error permanently poisons the
//! session; the caller must verify the store externally and open a new one.
//! Nothing is written and nothing is retried.

use std::fmt;
use std::num::NonZeroU64;

use drbd_csi_store::Revision;

use super::super::{Observation, SCRATCH_PREFIX, Transport, Variables, encode_revision};
use super::{Gap, PrefixCursor, PrefixStep};

const EPOCH_KEY: &str = "meta/epoch";
pub(super) const EPOCH_PATH: &str = "drbd-csi-scratch/meta/epoch";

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
    /// One prefix watch, then a visible-row check, a continuity check of every
    /// previously observed row (missing is [`Gap::Missing`], a new
    /// `CreateIndex` is [`Gap::Replaced`], a lower `ModifyIndex` is
    /// [`Gap::Rollback`]; no further I/O on failure) and an epoch `get`. Returns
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
        check_continuity(&self.cursor, &cursor)?;
        read_epoch(self.vars, &self.expected, Some(&self.revision))?;
        self.cursor = cursor;
        self.poisoned = false;
        Ok(step)
    }

    /// Fetches every visible non-epoch row of the current cursor, in sorted
    /// key order, as of the advertised revisions. Call after opening or after
    /// a [`PrefixStep::Dirty`] wake.
    ///
    /// Sends one epoch `get`, one `get` per visible non-epoch row (at most
    /// [`MAX_PREFIX_ROWS`](super::MAX_PREFIX_ROWS) minus one) and a final
    /// epoch `get`, in that order. Memory is bounded by that row count and
    /// the per-record limit of [`Variables::get`]. The cursor is not changed.
    ///
    /// Each record must still be found at exactly its advertised revision;
    /// a different revision returns [`Gap::Replaced`] and discards the whole
    /// batch. An ordinary update can cause this result. It does not imply
    /// deletion and recreation. This is not a snapshot: rows
    /// are read one by one and only individually matched. It grants no
    /// authority and proves no absence; a successful batch never shows ACL
    /// completeness, since hidden rows are simply not listed. Nothing is
    /// retried. Any error poisons the session and later calls to this or
    /// [`PrefixSession::watch`] fail with [`Gap::Invalid`] without I/O; the
    /// caller must verify the store externally and open a new session.
    pub fn read_visible(&mut self) -> Result<Vec<VisibleRecord>, Gap> {
        if self.poisoned {
            return Err(Gap::Invalid);
        }
        self.poisoned = true;
        if self.cursor.namespace != self.vars.namespace
            || self.cursor.rows.len() > super::MAX_PREFIX_ROWS
        {
            return Err(Gap::Invalid);
        }
        read_epoch(self.vars, &self.expected, Some(&self.revision))?;
        let mut out = Vec::with_capacity(self.cursor.rows.len().saturating_sub(1));
        for (path, (_, modify)) in &self.cursor.rows {
            if path == EPOCH_PATH {
                continue;
            }
            let key = path
                .strip_prefix(SCRATCH_PREFIX)
                .and_then(|rest| rest.strip_prefix('/'))
                .ok_or(Gap::Invalid)?;
            let want = encode_revision(&self.cursor.namespace, path, *modify);
            out.push(read_at(self.vars, key, &want)?);
        }
        read_epoch(self.vars, &self.expected, Some(&self.revision))?;
        self.poisoned = false;
        Ok(out)
    }
}

/// One record read by [`PrefixSession::read_visible`] or
/// [`ScanReader::next_batch`](super::ScanReader::next_batch). Not
/// authoritative.
pub struct VisibleRecord {
    key: String,
    record: Vec<u8>,
    revision: Revision,
}

impl VisibleRecord {
    /// Key relative to the scratch prefix.
    pub fn key(&self) -> &str {
        &self.key
    }

    /// Stored record bytes.
    pub fn record(&self) -> &[u8] {
        &self.record
    }

    /// Revision the record was read at.
    pub fn revision(&self) -> &Revision {
        &self.revision
    }
}

impl fmt::Debug for VisibleRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VisibleRecord")
            .field("record_len", &self.record.len())
            .finish_non_exhaustive()
    }
}

/// One `get` of `key`, which must be found at exactly `want`: a different
/// revision is [`Gap::Replaced`], a 404 [`Gap::Missing`] (never absence) and
/// any read error [`Gap::Unavailable`]. Nothing is retried.
pub(super) fn read_at<T: Transport>(
    vars: &Variables<T>,
    key: &str,
    want: &Revision,
) -> Result<VisibleRecord, Gap> {
    match vars.get(key) {
        Ok(Observation::Found { record, revision }) => {
            if revision != *want {
                return Err(Gap::Replaced);
            }
            Ok(VisibleRecord {
                key: key.to_owned(),
                record,
                revision,
            })
        }
        // A 404 may be deletion or ACL masking; never absence.
        Ok(Observation::MissingUnverified) => Err(Gap::Missing),
        Err(_) => Err(Gap::Unavailable),
    }
}

/// Reads the epoch; requires exact bytes and, if given, the same revision.
pub(super) fn read_epoch<T: Transport>(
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

/// Scratch lifetime rule from the no-delete contract: every row seen by the
/// session, including the epoch, must stay visible as the same incarnation.
/// A missing row is [`Gap::Missing`] (deletion or ACL masking, never
/// absence), a changed `CreateIndex` is [`Gap::Replaced`] even if
/// `ModifyIndex` grew, and a lower `ModifyIndex` is [`Gap::Rollback`].
/// Additions cannot compensate losses. Says nothing about rows never seen.
fn check_continuity(old: &PrefixCursor, new: &PrefixCursor) -> Result<(), Gap> {
    for (path, (create, modify)) in &old.rows {
        let (c, m) = new.rows.get(path).ok_or(Gap::Missing)?;
        if c != create {
            return Err(Gap::Replaced);
        }
        if m < modify {
            return Err(Gap::Rollback);
        }
    }
    Ok(())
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
        watch_case(vec![list(&same(), 12), var(&EPOCH, 12, 12)], Gap::Replaced);
        watch_case(
            vec![list(&same(), 12), var(b"epoch-OTHER-0000", 5, 5)],
            Gap::Replaced,
        );
    }

    fn same() -> Vec<String> {
        vec![row(EPOCH_PATH, 5, 5), row("drbd-csi-scratch/a", 3, 7)]
    }

    #[test]
    fn known_row_hidden_after_advance() {
        // Epoch still visible, unrelated addition, table index advanced.
        watch_case(
            vec![list(
                &[row(EPOCH_PATH, 5, 5), row("drbd-csi-scratch/z", 12, 12)],
                12,
            )],
            Gap::Missing,
        );
    }

    #[test]
    fn known_row_recreated() {
        // Same path, new CreateIndex, higher ModifyIndex.
        watch_case(
            vec![list(
                &[row(EPOCH_PATH, 5, 5), row("drbd-csi-scratch/a", 12, 12)],
                12,
            )],
            Gap::Replaced,
        );
    }

    #[test]
    fn known_row_modify_decreased() {
        watch_case(
            vec![list(
                &[row(EPOCH_PATH, 5, 5), row("drbd-csi-scratch/a", 3, 6)],
                12,
            )],
            Gap::Rollback,
        );
    }

    #[test]
    fn addition_lost_on_second_wake() {
        let s = Script::default();
        let vars = Variables::new(NS, &s).unwrap();
        let mut sess = open(&vars, &s);
        let mut rows = same();
        rows.push(row("drbd-csi-scratch/b", 10, 10));
        s.push(list(&rows, 10));
        s.push(var(&EPOCH, 5, 5));
        assert!(matches!(sess.watch(), Ok(PrefixStep::Dirty(_))));
        // b hidden while another key appears and the index advances.
        let mut rows = same();
        rows.push(row("drbd-csi-scratch/c", 13, 13));
        s.push(list(&rows, 13));
        let n = s.count() + 1;
        assert_eq!(sess.watch(), Err(Gap::Missing));
        assert_eq!(s.count(), n);
        assert!(s.replies.borrow().is_empty());
        assert_eq!(sess.read_visible().err(), Some(Gap::Invalid));
        assert_poisoned(&mut sess, &s);
        assert_eq!(
            s.shapes()[3..],
            [list_shape(Some(9)), get_shape(), list_shape(Some(10))]
        );
    }

    #[test]
    fn in_place_update_then_read() {
        let s = Script::default();
        let vars = Variables::new(NS, &s).unwrap();
        let mut sess = open(&vars, &s);
        s.push(list(
            &[row(EPOCH_PATH, 5, 5), row("drbd-csi-scratch/a", 3, 11)],
            11,
        ));
        s.push(var(&EPOCH, 5, 5));
        assert!(matches!(sess.watch(), Ok(PrefixStep::Dirty(_))));
        s.push(var(&EPOCH, 5, 5));
        s.push(var_at("drbd-csi-scratch/a", b"rec-a2", 11));
        s.push(var(&EPOCH, 5, 5));
        let got = sess.read_visible().expect("read");
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].record(), b"rec-a2");
        assert_eq!(
            s.shapes()[3..],
            [
                list_shape(Some(9)),
                get_shape(),
                get_shape(),
                key_shape("drbd-csi-scratch/a"),
                get_shape(),
            ]
        );
    }

    #[test]
    fn permission_or_namespace_error_after_session_poisons() {
        watch_case(
            vec![Ok(Reply::indexed(403, b"denied".to_vec(), 12))],
            Gap::Unavailable,
        );
        watch_case(
            vec![list(
                &[
                    format!(
                        r#"{{"Namespace":"other","Path":"{EPOCH_PATH}","CreateIndex":5,"ModifyIndex":5}}"#
                    ),
                    row("drbd-csi-scratch/a", 3, 7),
                ],
                12,
            )],
            Gap::Unavailable,
        );
    }

    #[test]
    fn empty_initial_epoch_only_allows_additions() {
        let s = Script::default();
        let vars = Variables::new(NS, &s).unwrap();
        s.push(var(&EPOCH, 5, 5));
        s.push(list(&[row(EPOCH_PATH, 5, 5)], 9));
        s.push(var(&EPOCH, 5, 5));
        let mut sess = vars.prefix_session(EPOCH).expect("session");
        s.push(list(
            &[row(EPOCH_PATH, 5, 5), row("drbd-csi-scratch/n", 10, 10)],
            10,
        ));
        s.push(var(&EPOCH, 5, 5));
        assert!(matches!(sess.watch(), Ok(PrefixStep::Dirty(_))));
    }

    #[test]
    fn epoch_value_checks_kept() {
        watch_case(
            vec![list(&same(), 12), var(b"epoch-OTHER-0000", 5, 5)],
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
                list(&same(), 12),
                Ok(Reply::indexed(403, b"denied".to_vec(), 9)),
            ],
            Gap::Unavailable,
        );
        watch_case(
            vec![list(&same(), 12), Ok(Reply::indexed(404, Vec::new(), 9))],
            Gap::Missing,
        );
    }

    #[test]
    fn interruption_and_timeout() {
        watch_case(vec![Err(TransportFailure)], Gap::Interrupted);
        watch_case(
            vec![list(&same(), 12), Err(TransportFailure)],
            Gap::Unavailable,
        );
    }

    fn var_at(path: &str, record: &[u8], modify: u64) -> Result<Reply, TransportFailure> {
        Ok(Reply::indexed(
            200,
            format!(
                r#"{{"Namespace":"{NS}","Path":"{path}","CreateIndex":1,"ModifyIndex":{modify},"Items":{{"record":"{}"}}}}"#,
                hex_encode(record)
            )
            .into_bytes(),
            modify,
        ))
    }

    fn key_shape(path: &str) -> Shape {
        (
            Method::Get,
            format!("/v1/var/{path}"),
            vec![("namespace", NS.to_owned())],
        )
    }

    #[test]
    fn read_open_dirty_and_reread() {
        let s = Script::default();
        let vars = Variables::new(NS, &s).unwrap();
        let mut sess = open(&vars, &s);

        s.push(var(&EPOCH, 5, 5));
        s.push(var_at("drbd-csi-scratch/a", b"rec-CANARY-a", 7));
        s.push(var(&EPOCH, 5, 5));
        let got = sess.read_visible().expect("read");
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].key(), "a");
        assert_eq!(got[0].record(), b"rec-CANARY-a");
        assert_eq!(
            *got[0].revision(),
            encode_revision(NS, "drbd-csi-scratch/a", NonZeroU64::new(7).unwrap())
        );

        // Dirty wake: a changed, b/c added. Read in sorted order.
        let big: Vec<u8> = (0..8192u32).map(|i| (i % 256) as u8).collect();
        s.push(list(
            &[
                row("drbd-csi-scratch/c/x", 12, 12),
                row(EPOCH_PATH, 5, 5),
                row("drbd-csi-scratch/a", 3, 11),
                row("drbd-csi-scratch/b", 10, 10),
            ],
            12,
        ));
        s.push(var(&EPOCH, 5, 5));
        assert!(matches!(sess.watch(), Ok(PrefixStep::Dirty(_))));
        let before = s.count();
        s.push(var(&EPOCH, 5, 5));
        s.push(var_at("drbd-csi-scratch/a", b"rec-CANARY-a2", 11));
        s.push(var_at("drbd-csi-scratch/b", &big, 10));
        s.push(var_at("drbd-csi-scratch/c/x", b"", 12));
        s.push(var(&EPOCH, 5, 5));
        let got = sess.read_visible().expect("reread");
        let keys: Vec<&str> = got.iter().map(VisibleRecord::key).collect();
        assert_eq!(keys, ["a", "b", "c/x"]);
        assert_eq!(got[0].record(), b"rec-CANARY-a2");
        assert_eq!(got[1].record(), &big[..]);
        assert_eq!(got[2].record(), b"");
        assert_eq!(
            s.shapes()[before..],
            [
                get_shape(),
                key_shape("drbd-csi-scratch/a"),
                key_shape("drbd-csi-scratch/b"),
                key_shape("drbd-csi-scratch/c/x"),
                get_shape(),
            ]
        );
        assert_eq!(
            s.shapes()[3..5],
            [get_shape(), key_shape("drbd-csi-scratch/a")]
        );

        // Fresh reread without a wake repeats the same requests.
        let before = s.count();
        s.push(var(&EPOCH, 5, 5));
        s.push(var_at("drbd-csi-scratch/a", b"rec-CANARY-a2", 11));
        s.push(var_at("drbd-csi-scratch/b", &big, 10));
        s.push(var_at("drbd-csi-scratch/c/x", b"", 12));
        s.push(var(&EPOCH, 5, 5));
        assert_eq!(sess.read_visible().expect("again").len(), 3);
        assert_eq!(s.count(), before + 5);

        // Cursor was not changed by reads: next watch is Quiet at 12.
        s.push(list(
            &[
                row(EPOCH_PATH, 5, 5),
                row("drbd-csi-scratch/a", 3, 11),
                row("drbd-csi-scratch/b", 10, 10),
                row("drbd-csi-scratch/c/x", 12, 12),
            ],
            12,
        ));
        s.push(var(&EPOCH, 5, 5));
        assert!(matches!(sess.watch(), Ok(PrefixStep::Quiet(_))));
        assert_eq!(s.shapes().last().cloned(), Some(get_shape()));
        assert_eq!(s.shapes()[s.count() - 2], list_shape(Some(12)));

        let dbg = format!("{got:?} {sess:?}");
        for needle in ["CANARY", NS, "epoch", "drbd-csi", "a2", "11"] {
            assert!(!dbg.contains(needle), "{needle} leaked: {dbg}");
        }
    }

    #[test]
    fn read_empty_except_epoch() {
        let s = Script::default();
        let vars = Variables::new(NS, &s).unwrap();
        s.push(var(&EPOCH, 5, 5));
        s.push(list(&[row(EPOCH_PATH, 5, 5)], 9));
        s.push(var(&EPOCH, 5, 5));
        let mut sess = vars.prefix_session(EPOCH).expect("session");
        s.push(var(&EPOCH, 5, 5));
        s.push(var(&EPOCH, 5, 5));
        assert!(sess.read_visible().expect("read").is_empty());
        assert_eq!(s.shapes()[3..], [get_shape(), get_shape()]);
    }

    fn read_case(replies: Vec<Result<Reply, TransportFailure>>, gap: Gap) {
        let s = Script::default();
        let vars = Variables::new(NS, &s).unwrap();
        let mut sess = open(&vars, &s);
        s.push(list(
            &[
                row(EPOCH_PATH, 5, 5),
                row("drbd-csi-scratch/a", 3, 7),
                row("drbd-csi-scratch/b", 10, 10),
            ],
            10,
        ));
        s.push(var(&EPOCH, 5, 5));
        assert!(matches!(sess.watch(), Ok(PrefixStep::Dirty(_))));
        let n = s.count() + replies.len();
        for r in replies {
            s.push(r);
        }
        assert_eq!(sess.read_visible().err(), Some(gap));
        assert_eq!(s.count(), n);
        assert!(s.replies.borrow().is_empty());
        assert_eq!(sess.read_visible().err(), Some(Gap::Invalid));
        assert_poisoned(&mut sess, &s);
        assert_eq!(sess.read_visible().err(), Some(Gap::Invalid));
        assert_eq!(s.count(), n);
    }

    #[test]
    fn read_failures_abort_batch() {
        let a = || var_at("drbd-csi-scratch/a", b"rec-a", 7);
        // Initial epoch check failures.
        read_case(vec![var(&EPOCH, 12, 12)], Gap::Replaced);
        read_case(vec![Ok(Reply::indexed(404, Vec::new(), 9))], Gap::Missing);
        read_case(vec![Err(TransportFailure)], Gap::Unavailable);
        // Stale second row aborts before the final epoch read.
        read_case(
            vec![
                var(&EPOCH, 5, 5),
                a(),
                var_at("drbd-csi-scratch/b", b"x", 13),
            ],
            Gap::Replaced,
        );
        // Stale first row aborts before further I/O.
        read_case(
            vec![var(&EPOCH, 5, 5), var_at("drbd-csi-scratch/a", b"x", 13)],
            Gap::Replaced,
        );
        // Masked or deleted record.
        read_case(
            vec![
                var(&EPOCH, 5, 5),
                a(),
                Ok(Reply::indexed(404, Vec::new(), 9)),
            ],
            Gap::Missing,
        );
        // Permission loss.
        read_case(
            vec![
                var(&EPOCH, 5, 5),
                Ok(Reply::indexed(403, b"denied".to_vec(), 9)),
            ],
            Gap::Unavailable,
        );
        read_case(
            vec![var(&EPOCH, 5, 5), a(), Err(TransportFailure)],
            Gap::Unavailable,
        );
        // Epoch recreated with the same bytes by the final read.
        read_case(
            vec![
                var(&EPOCH, 5, 5),
                a(),
                var_at("drbd-csi-scratch/b", b"rec-b", 10),
                var(&EPOCH, 14, 14),
            ],
            Gap::Replaced,
        );
        read_case(
            vec![
                var(&EPOCH, 5, 5),
                a(),
                var_at("drbd-csi-scratch/b", b"rec-b", 10),
                var(b"epoch-OTHER-0000", 5, 5),
            ],
            Gap::Replaced,
        );
    }

    #[test]
    fn poisoned_watch_rejects_read() {
        let s = Script::default();
        let vars = Variables::new(NS, &s).unwrap();
        let mut sess = open(&vars, &s);
        s.push(Err(TransportFailure));
        assert_eq!(sess.watch(), Err(Gap::Interrupted));
        let n = s.count();
        assert_eq!(sess.read_visible().err(), Some(Gap::Invalid));
        assert_eq!(s.count(), n);
    }
}
