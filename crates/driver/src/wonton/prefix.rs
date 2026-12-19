//! Bounded blocking metadata watch over the fixed scratch prefix.
//!
//! One `GET /v1/vars?namespace=<ns>&prefix=drbd-csi-scratch/` per call, with
//! `index=<table index>&wait=2s` after a baseline. No stale read and no
//! pagination is requested. OpenWonton e1d97117a `Variables.List` authorizes
//! each row and sets `X-Nomad-Index` to the Variables table index, which may
//! advance for keys outside this prefix or hidden by ACLs.
//!
//! Transport contract for this list: a reply carrying any nonempty
//! `X-Nomad-NextToken` header must be reported as a
//! [`TransportFailure`](super::TransportFailure), since a truncated page is
//! not a complete view.
//!
//! The result is a hint only. Values are never requested, nothing is written
//! and nothing is retried. An empty array may be ACL-filtered and never proves
//! absence. A higher table index is always [`PrefixStep::Dirty`], even when
//! the visible rows are identical, because events may have been missed.

use std::collections::BTreeMap;
use std::fmt;
use std::num::NonZeroU64;

use serde::Deserialize;

use super::watch::{Gap, WATCH_WAIT};
use super::{
    MAX_REPLY_BYTES, Method, Request, SCRATCH_PREFIX, Transport, Variables, object, var_path,
};

mod scan;
mod session;

pub use scan::{
    HintStream, MAX_SCAN_PAGES, MAX_SCAN_ROWS, READ_BATCH_ROWS, SCAN_PAGE_ROWS, ScanChanges,
    ScanReader, ScanSession, ScanStep, VisibleScan,
};
pub use session::{PrefixSession, VisibleRecord};

/// Most metadata rows accepted in one list reply.
pub const MAX_PREFIX_ROWS: usize = 128;

/// Table index and visible prefix metadata as last observed. Bound to one
/// namespace; opaque and redacted.
#[derive(Clone, PartialEq, Eq)]
pub struct PrefixCursor {
    namespace: String,
    index: NonZeroU64,
    rows: BTreeMap<String, (NonZeroU64, NonZeroU64)>,
}

impl fmt::Debug for PrefixCursor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PrefixCursor").finish_non_exhaustive()
    }
}

/// One prefix watch observation. None of these is authoritative.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PrefixStep {
    /// First observation.
    Baseline(PrefixCursor),
    /// Same table index and identical visible metadata.
    Quiet(PrefixCursor),
    /// Higher table index. Something may have changed; re-read before acting.
    Dirty(PrefixCursor),
}

#[derive(Deserialize)]
struct Row {
    #[serde(rename = "Namespace")]
    namespace: String,
    #[serde(rename = "Path")]
    path: String,
    #[serde(rename = "CreateIndex")]
    create_index: u64,
    #[serde(rename = "ModifyIndex")]
    modify_index: u64,
    #[serde(rename = "Lock", default)]
    lock: Option<serde_json::Value>,
    #[serde(rename = "Items", default)]
    items: Option<serde_json::Value>,
}

struct ObjRow(Row);

impl<'de> Deserialize<'de> for ObjRow {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        object(d).map(ObjRow)
    }
}

type Rows = BTreeMap<String, (NonZeroU64, NonZeroU64)>;

fn parse_rows(body: &[u8], namespace: &str, header: NonZeroU64) -> Option<Rows> {
    let mut out = BTreeMap::new();
    for (path, create, modify) in parse_row_list(body, namespace, header, MAX_PREFIX_ROWS)? {
        if out.insert(path, (create, modify)).is_some() {
            return None;
        }
    }
    Some(out)
}

/// Strictly parses one list body into rows in wire order. Checks the body
/// cap, `max` rows, unlocked rows without items, the exact namespace, a
/// canonical scratch path and `0 < CreateIndex <= ModifyIndex <= header`.
/// Does not check ordering or duplicates.
fn parse_row_list(
    body: &[u8],
    namespace: &str,
    header: NonZeroU64,
    max: usize,
) -> Option<Vec<(String, NonZeroU64, NonZeroU64)>> {
    if body.len() > MAX_REPLY_BYTES {
        return None;
    }
    let mut de = serde_json::Deserializer::from_slice(body);
    let rows: Vec<ObjRow> = Deserialize::deserialize(&mut de).ok()?;
    de.end().ok()?;
    if rows.len() > max {
        return None;
    }
    let mut out = Vec::with_capacity(rows.len());
    for ObjRow(row) in rows {
        if row.lock.is_some() || row.items.is_some() || row.namespace != namespace {
            return None;
        }
        let key = row.path.strip_prefix(SCRATCH_PREFIX)?.strip_prefix('/')?;
        if var_path(key)? != row.path {
            return None;
        }
        let create = NonZeroU64::new(row.create_index)?;
        let modify = NonZeroU64::new(row.modify_index)?;
        if create > modify || modify > header {
            return None;
        }
        out.push((row.path, create, modify));
    }
    Some(out)
}

impl<T: Transport> Variables<T> {
    /// Takes a baseline of visible scratch-prefix metadata when `previous` is
    /// `None`, otherwise blocks up to [`WATCH_WAIT`] for the table index to
    /// pass the cursor's. Sends at most one request.
    pub fn watch_prefix(&self, previous: Option<&PrefixCursor>) -> Result<PrefixStep, Gap> {
        let mut query = vec![
            ("namespace", self.namespace.clone()),
            ("prefix", format!("{SCRATCH_PREFIX}/")),
        ];
        if let Some(prev) = previous {
            if prev.namespace != self.namespace {
                return Err(Gap::Invalid);
            }
            query.push(("index", prev.index.to_string()));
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
        if reply.paged || reply.status != 200 {
            return Err(Gap::Unavailable);
        }
        let index = reply
            .index
            .and_then(NonZeroU64::new)
            .ok_or(Gap::Unavailable)?;
        let rows = parse_rows(&reply.body, &self.namespace, index).ok_or(Gap::Unavailable)?;
        let cursor = PrefixCursor {
            namespace: self.namespace.clone(),
            index,
            rows,
        };
        let Some(prev) = previous else {
            return Ok(PrefixStep::Baseline(cursor));
        };
        if index < prev.index {
            return Err(Gap::Rollback);
        }
        for (path, (create, modify)) in &cursor.rows {
            if let Some((old_create, old_modify)) = prev.rows.get(path)
                && ((old_create == create && modify < old_modify)
                    || (old_create != create && *create <= prev.index))
            {
                return Err(Gap::Rollback);
            }
        }
        if index == prev.index {
            // Same index with different visible rows: ACL visibility changed.
            return if cursor.rows == prev.rows {
                Ok(PrefixStep::Quiet(cursor))
            } else {
                Err(Gap::Unavailable)
            };
        }
        Ok(PrefixStep::Dirty(cursor))
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::VecDeque;

    use super::super::{Reply, TransportFailure};
    use super::*;

    const NS: &str = "scratch";
    const CANARY: &str = "CANARY";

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
        fn last(&self) -> Request {
            self.sent.borrow().last().unwrap().clone()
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

    fn row(key: &str, create: u64, modify: u64) -> String {
        format!(
            r#"{{"Namespace":"{NS}","Path":"drbd-csi-scratch/{key}","CreateIndex":{create},"ModifyIndex":{modify},"CreateTime":1,"ModifyTime":2}}"#
        )
    }

    fn list(rows: &[String], index: u64) -> Result<Reply, TransportFailure> {
        Ok(Reply::indexed(
            200,
            format!("[{}]", rows.join(",")).into_bytes(),
            index,
        ))
    }

    fn baseline(
        vars: &Variables<&Script>,
        s: &Script,
        rows: &[String],
        index: u64,
    ) -> PrefixCursor {
        s.push(list(rows, index));
        match vars.watch_prefix(None) {
            Ok(PrefixStep::Baseline(c)) => c,
            other => panic!("expected baseline, got {other:?}"),
        }
    }

    #[test]
    fn exact_wire_quiet_and_unrelated_advance() {
        let s = Script::default();
        let vars = Variables::new(NS, &s).unwrap();
        let rows = [row("a", 3, 5), row("b/c", 4, 4)];
        let c = baseline(&vars, &s, &rows, 9);
        let req = s.last();
        assert_eq!(req.method(), Method::Get);
        assert_eq!(req.path(), "/v1/vars");
        assert_eq!(req.body(), None);
        assert_eq!(
            req.query(),
            [
                ("namespace", NS.to_owned()),
                ("prefix", "drbd-csi-scratch/".to_owned()),
            ]
        );

        s.push(list(&rows, 9));
        assert_eq!(
            vars.watch_prefix(Some(&c)),
            Ok(PrefixStep::Quiet(c.clone()))
        );
        assert_eq!(
            s.last().query(),
            [
                ("namespace", NS.to_owned()),
                ("prefix", "drbd-csi-scratch/".to_owned()),
                ("index", "9".to_owned()),
                ("wait", "2s".to_owned()),
            ]
        );

        // Unrelated key advanced the table index: identical rows, still dirty.
        s.push(list(&rows, 12));
        let Ok(PrefixStep::Dirty(d)) = vars.watch_prefix(Some(&c)) else {
            panic!("expected dirty");
        };
        assert_eq!(d.index.get(), 12);
        assert_eq!(d.rows, c.rows);
        assert_eq!(s.count(), 3);
    }

    #[test]
    fn empty_baseline_is_not_authoritative_but_accepted() {
        let s = Script::default();
        let vars = Variables::new(NS, &s).unwrap();
        let c = baseline(&vars, &s, &[], 4);
        assert!(c.rows.is_empty());
    }

    #[test]
    fn same_index_visibility_change_is_gap() {
        let s = Script::default();
        let vars = Variables::new(NS, &s).unwrap();
        let c = baseline(&vars, &s, &[row("a", 3, 5), row("b", 4, 4)], 9);
        s.push(list(&[row("a", 3, 5)], 9));
        assert_eq!(vars.watch_prefix(Some(&c)), Err(Gap::Unavailable));
        s.push(list(&[row("a", 3, 5), row("b", 4, 4), row("c", 6, 6)], 9));
        assert_eq!(vars.watch_prefix(Some(&c)), Err(Gap::Unavailable));
    }

    #[test]
    fn deletion_and_recreation_are_dirty() {
        let s = Script::default();
        let vars = Variables::new(NS, &s).unwrap();
        let c = baseline(&vars, &s, &[row("a", 3, 5)], 9);
        s.push(list(&[], 10));
        assert!(matches!(
            vars.watch_prefix(Some(&c)),
            Ok(PrefixStep::Dirty(_))
        ));
        // Recreated with a creation index beyond the previous table index: not a rollback.
        let c = baseline(&vars, &s, &[row("a", 3, 8)], 9);
        s.push(list(&[row("a", 11, 11)], 11));
        let Ok(PrefixStep::Dirty(d)) = vars.watch_prefix(Some(&c)) else {
            panic!("expected dirty");
        };
        assert_eq!(d.rows["drbd-csi-scratch/a"].0.get(), 11);
    }

    #[test]
    fn rollbacks() {
        let s = Script::default();
        let vars = Variables::new(NS, &s).unwrap();
        let c = baseline(&vars, &s, &[row("a", 3, 5)], 9);
        s.push(list(&[row("a", 3, 5)], 8));
        assert_eq!(vars.watch_prefix(Some(&c)), Err(Gap::Rollback));
        s.push(list(&[row("a", 2, 10)], 10));
        assert_eq!(vars.watch_prefix(Some(&c)), Err(Gap::Rollback));
        s.push(list(&[row("a", 3, 4)], 10));
        assert_eq!(vars.watch_prefix(Some(&c)), Err(Gap::Rollback));
    }

    #[test]
    fn bound_on_rows() {
        let s = Script::default();
        let vars = Variables::new(NS, &s).unwrap();
        let ok: Vec<String> = (0..MAX_PREFIX_ROWS)
            .map(|i| row(&format!("k{i}"), 1, 1))
            .collect();
        baseline(&vars, &s, &ok, 1);
        let over: Vec<String> = (0..=MAX_PREFIX_ROWS)
            .map(|i| row(&format!("k{i}"), 1, 1))
            .collect();
        s.push(list(&over, 1));
        assert_eq!(vars.watch_prefix(None), Err(Gap::Unavailable));
        s.push(Ok(Reply::indexed(200, vec![b' '; MAX_REPLY_BYTES + 1], 1)));
        assert_eq!(vars.watch_prefix(None), Err(Gap::Unavailable));
    }

    #[test]
    fn failure_cases() {
        let s = Script::default();
        let vars = Variables::new(NS, &s).unwrap();
        let r = |body: String, index: u64| Ok(Reply::indexed(200, body.into_bytes(), index));
        let cases: Vec<Result<Reply, TransportFailure>> = vec![
            Ok(Reply::new(200, b"[]".to_vec())),
            r("[]".into(), 0),
            r(format!("[{}]", row("a", 3, 5)), 4),
            r(format!("[{}]", row("a", 0, 5)), 9),
            r(format!("[{}]", row("a", 6, 5)), 9),
            r(format!("[{},{}]", row("a", 3, 5), row("a", 3, 5)), 9),
            r(
                r#"[{"Namespace":"other","Path":"drbd-csi-scratch/a","CreateIndex":1,"ModifyIndex":1}]"#.into(),
                9,
            ),
            r(
                r#"[{"Namespace":"scratch","Path":"drbd-csi-scratch2/a","CreateIndex":1,"ModifyIndex":1}]"#.into(),
                9,
            ),
            r(
                r#"[{"Namespace":"scratch","Path":"drbd-csi-scratch/A","CreateIndex":1,"ModifyIndex":1}]"#.into(),
                9,
            ),
            r(
                r#"[{"Namespace":"scratch","Path":"drbd-csi-scratch/","CreateIndex":1,"ModifyIndex":1}]"#.into(),
                9,
            ),
            r(
                r#"[{"Namespace":"scratch","Path":"drbd-csi-scratch/a","CreateIndex":1,"CreateIndex":1,"ModifyIndex":1}]"#.into(),
                9,
            ),
            r(
                r#"[{"Namespace":"scratch","Path":"drbd-csi-scratch/a","CreateIndex":1,"ModifyIndex":1,"Lock":{}}]"#.into(),
                9,
            ),
            r(
                format!(r#"[{{"Namespace":"scratch","Path":"drbd-csi-scratch/a","CreateIndex":1,"ModifyIndex":1,"Items":{{"record":"{CANARY}"}}}}]"#),
                9,
            ),
            r(r#"[["scratch","drbd-csi-scratch/a",1,1]]"#.into(), 9),
            r("{}".into(), 9),
            r(format!("[{}]x", row("a", 1, 1)), 9),
            Ok(Reply::indexed(403, b"Permission denied".to_vec(), 9)),
            Ok(Reply::indexed(404, Vec::new(), 9)),
        ];
        let n = cases.len();
        for reply in cases {
            s.push(reply);
            assert_eq!(vars.watch_prefix(None), Err(Gap::Unavailable));
        }
        s.push(Err(TransportFailure));
        assert_eq!(vars.watch_prefix(None), Err(Gap::Interrupted));
        assert_eq!(s.count(), n + 1);
    }

    #[test]
    fn null_lock_and_items_allowed() {
        let s = Script::default();
        let vars = Variables::new(NS, &s).unwrap();
        s.push(Ok(Reply::indexed(
            200,
            br#"[{"Namespace":"scratch","Path":"drbd-csi-scratch/a","CreateIndex":1,"ModifyIndex":2,"Lock":null,"Items":null}]"#.to_vec(),
            2,
        )));
        assert!(matches!(
            vars.watch_prefix(None),
            Ok(PrefixStep::Baseline(_))
        ));
    }

    #[test]
    fn foreign_cursor_and_redaction() {
        let s = Script::default();
        let vars = Variables::new(NS, &s).unwrap();
        let c = baseline(&vars, &s, &[row("secret-key", 3, 5)], 9);
        let other = Variables::new("other", &s).unwrap();
        assert_eq!(other.watch_prefix(Some(&c)), Err(Gap::Invalid));
        assert_eq!(s.count(), 1);
        let dbg = format!("{c:?} {:?} {:?}", PrefixStep::Dirty(c.clone()), s.last());
        assert!(!dbg.contains("secret-key") && !dbg.contains(NS) && !dbg.contains('9'));
    }
}
