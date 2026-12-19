//! Single-key blocking read for the scratch adapter.
//!
//! OpenWonton e1d97117a sets `X-Nomad-Index` to the variable's `ModifyIndex`
//! for a present key. A first call reads the key like [`Variables::get`] and
//! returns a baseline. Later calls send the same `GET` with
//! `index=<ModifyIndex>` and `wait=2s`. The result is a hint, never an
//! authoritative state: values are discarded, nothing is written, nothing is
//! retried and the caller decides whether to adopt a returned cursor.
//!
//! Any doubt is a [`Gap`] requiring a fresh baseline. In particular a changed
//! `CreateIndex` reveals a delete and recreation the watch never saw.

use std::fmt;
use std::num::NonZeroU64;

use serde::Deserialize;

use super::{Method, Request, Transport, Variables, object, parse_var, url_path, var_path};

/// Long-poll bound sent to the service.
pub const WATCH_WAIT: &str = "2s";

/// Position of one variable as last observed. Bound to one namespace and
/// full path; makes no claim across deployments.
#[derive(Clone, PartialEq, Eq)]
pub struct WatchCursor {
    namespace: String,
    path: String,
    create: NonZeroU64,
    modify: NonZeroU64,
}

impl fmt::Debug for WatchCursor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WatchCursor").finish_non_exhaustive()
    }
}

/// One watch observation. None of these is authoritative.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WatchStep {
    /// First observation of an existing key.
    Baseline(WatchCursor),
    /// The wait elapsed with the same creation and modification.
    Quiet(WatchCursor),
    /// Same creation, higher modification. Re-read before acting.
    Dirty(WatchCursor),
}

/// The watch lost continuity. Discard the cursor and take a fresh baseline.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Gap {
    /// Key or cursor rejected before any request.
    Invalid,
    /// The transport failed; the read was interrupted.
    Interrupted,
    /// The service answered 404: deleted, never created or hidden.
    Missing,
    /// Unexpected status (including ACL denial), malformed or oversized
    /// reply, wrong identity, or a missing or mismatched index header.
    Unavailable,
    /// `ModifyIndex` went backwards.
    Rollback,
    /// `CreateIndex` changed: the key was deleted and recreated.
    Replaced,
}

#[derive(Deserialize)]
struct Meta {
    #[serde(rename = "CreateIndex")]
    create_index: u64,
    #[serde(rename = "ModifyIndex")]
    modify_index: u64,
}

pub(super) fn parse_meta(body: &[u8]) -> Option<(NonZeroU64, NonZeroU64)> {
    let mut de = serde_json::Deserializer::from_slice(body);
    let meta: Meta = object(&mut de).ok()?;
    de.end().ok()?;
    let create = NonZeroU64::new(meta.create_index)?;
    let modify = NonZeroU64::new(meta.modify_index)?;
    (create <= modify).then_some((create, modify))
}

impl<T: Transport> Variables<T> {
    /// Takes a baseline of `key` when `previous` is `None`, otherwise blocks
    /// up to [`WATCH_WAIT`] for a modification after `previous`. Sends at
    /// most one request.
    pub fn watch_key(&self, key: &str, previous: Option<&WatchCursor>) -> Result<WatchStep, Gap> {
        let path = var_path(key).ok_or(Gap::Invalid)?;
        let mut query = vec![("namespace", self.namespace.clone())];
        if let Some(prev) = previous {
            if prev.namespace != self.namespace || prev.path != path || prev.create > prev.modify {
                return Err(Gap::Invalid);
            }
            query.push(("index", prev.modify.to_string()));
            query.push(("wait", WATCH_WAIT.to_owned()));
        }
        let request = Request {
            method: Method::Get,
            path: url_path(&path),
            query,
            body: None,
        };
        let reply = self
            .transport
            .send(&request)
            .map_err(|_| Gap::Interrupted)?;
        if reply.paged {
            return Err(Gap::Unavailable);
        }
        match reply.status {
            200 => {}
            404 => return Err(Gap::Missing),
            _ => return Err(Gap::Unavailable),
        }
        let (_value, modify) =
            parse_var(&reply.body, &self.namespace, &path).ok_or(Gap::Unavailable)?;
        let (create, meta_modify) = parse_meta(&reply.body).ok_or(Gap::Unavailable)?;
        if meta_modify != modify || reply.index != Some(modify.get()) {
            return Err(Gap::Unavailable);
        }
        let cursor = WatchCursor {
            namespace: self.namespace.clone(),
            path,
            create,
            modify,
        };
        let Some(prev) = previous else {
            return Ok(WatchStep::Baseline(cursor));
        };
        if create != prev.create {
            return Err(Gap::Replaced);
        }
        match modify.cmp(&prev.modify) {
            std::cmp::Ordering::Equal => Ok(WatchStep::Quiet(cursor)),
            std::cmp::Ordering::Greater => Ok(WatchStep::Dirty(cursor)),
            std::cmp::Ordering::Less => Err(Gap::Rollback),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::VecDeque;

    use super::super::{Reply, TransportFailure};
    use super::*;

    const NS: &str = "scratch";
    const PATH: &str = "drbd-csi-scratch/k";
    const CANARY: &str = "43414e415259"; // "CANARY"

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
        fn last_query(&self) -> Vec<(&'static str, String)> {
            self.sent.borrow().last().unwrap().query().to_vec()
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

    fn body(create: u64, modify: u64) -> Vec<u8> {
        format!(
            r#"{{"Namespace":"{NS}","Path":"{PATH}","CreateIndex":{create},"ModifyIndex":{modify},"Items":{{"record":"{CANARY}"}}}}"#
        )
        .into_bytes()
    }

    fn ok(create: u64, modify: u64) -> Result<Reply, TransportFailure> {
        Ok(Reply::indexed(200, body(create, modify), modify))
    }

    fn baseline(vars: &Variables<&Script>, s: &Script, create: u64, modify: u64) -> WatchCursor {
        s.push(ok(create, modify));
        match vars.watch_key("k", None) {
            Ok(WatchStep::Baseline(c)) => c,
            other => panic!("expected baseline, got {other:?}"),
        }
    }

    #[test]
    fn baseline_quiet_dirty_with_exact_queries() {
        let s = Script::default();
        let vars = Variables::new(NS, &s).unwrap();
        let c = baseline(&vars, &s, 3, 7);
        assert_eq!(s.count(), 1);
        let req = s.sent.borrow()[0].clone();
        assert_eq!(req.method(), Method::Get);
        assert_eq!(req.path(), "/v1/var/drbd-csi-scratch/k");
        assert_eq!(req.body(), None);
        assert_eq!(s.last_query(), vec![("namespace", NS.to_owned())]);

        s.push(ok(3, 7));
        let q = vars.watch_key("k", Some(&c)).unwrap();
        assert_eq!(q, WatchStep::Quiet(c.clone()));
        assert_eq!(s.count(), 2);
        assert_eq!(
            s.last_query(),
            vec![
                ("namespace", NS.to_owned()),
                ("index", "7".to_owned()),
                ("wait", "2s".to_owned()),
            ]
        );

        s.push(ok(3, 9));
        let WatchStep::Dirty(d) = vars.watch_key("k", Some(&c)).unwrap() else {
            panic!("expected dirty");
        };
        assert_eq!(s.count(), 3);
        // The caller's cursor was not advanced; the new one is returned.
        assert_eq!(c.modify.get(), 7);
        assert_eq!(d.modify.get(), 9);
        let dbg = format!("{d:?} {:?}", Reply::indexed(200, body(3, 9), 9));
        assert!(!dbg.contains(CANARY) && !dbg.contains("CANARY") && !dbg.contains(PATH));
    }

    #[test]
    fn continuity_gaps() {
        let s = Script::default();
        let vars = Variables::new(NS, &s).unwrap();
        let c = baseline(&vars, &s, 3, 7);
        s.push(ok(8, 8));
        assert_eq!(vars.watch_key("k", Some(&c)), Err(Gap::Replaced));
        s.push(ok(3, 6));
        assert_eq!(vars.watch_key("k", Some(&c)), Err(Gap::Rollback));
        s.push(Err(TransportFailure));
        assert_eq!(vars.watch_key("k", Some(&c)), Err(Gap::Interrupted));
        s.push(Ok(Reply::indexed(404, Vec::new(), 9)));
        assert_eq!(vars.watch_key("k", Some(&c)), Err(Gap::Missing));
        s.push(Ok(Reply::indexed(403, b"Permission denied".to_vec(), 7)));
        assert_eq!(vars.watch_key("k", Some(&c)), Err(Gap::Unavailable));
        assert_eq!(s.count(), 6);
    }

    #[test]
    fn bad_headers_and_bodies() {
        let s = Script::default();
        let vars = Variables::new(NS, &s).unwrap();
        let cases: Vec<Reply> = vec![
            Reply::new(200, body(3, 7)),
            Reply::indexed(200, body(3, 7), 0),
            Reply::indexed(200, body(3, 7), 8),
            Reply::indexed(200, body(0, 7), 7),
            Reply::indexed(200, body(8, 7), 7),
            Reply::indexed(
                200,
                format!(
                    r#"{{"Namespace":"{NS}","Path":"{PATH}","CreateIndex":3,"CreateIndex":3,"ModifyIndex":7,"Items":{{"record":"00"}}}}"#
                )
                .into_bytes(),
                7,
            ),
            Reply::indexed(
                200,
                format!(r#"{{"Namespace":"{NS}","Path":"{PATH}","ModifyIndex":7,"Items":{{"record":"00"}}}}"#)
                    .into_bytes(),
                7,
            ),
            Reply::indexed(200, format!(r#"["{NS}","{PATH}",7]"#).into_bytes(), 7),
            Reply::indexed(200, vec![b' '; MAX + 1], 7),
            Reply::indexed(200, body(3, 7).into_iter().chain(*b"{}").collect(), 7),
        ];
        let n = cases.len();
        for reply in cases {
            s.push(Ok(reply));
            assert_eq!(vars.watch_key("k", None), Err(Gap::Unavailable));
        }
        assert_eq!(s.count(), n);
    }

    const MAX: usize = super::super::MAX_REPLY_BYTES;

    #[test]
    fn foreign_cursor_sends_nothing() {
        let s = Script::default();
        let vars = Variables::new(NS, &s).unwrap();
        let c = baseline(&vars, &s, 3, 7);
        assert_eq!(vars.watch_key("other", Some(&c)), Err(Gap::Invalid));
        let other_ns = Variables::new("other", &s).unwrap();
        assert_eq!(other_ns.watch_key("k", Some(&c)), Err(Gap::Invalid));
        assert_eq!(vars.watch_key("../k", Some(&c)), Err(Gap::Invalid));
        assert_eq!(s.count(), 1);
    }
}
