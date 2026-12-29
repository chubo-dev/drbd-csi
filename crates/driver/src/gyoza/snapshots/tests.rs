use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};

use super::*;

const RUN: &str = "0123456789abcdef0123456789abcdef";

/// One snapshot reply before encoding, for tampering.
struct Snap {
    status: u16,
    index: u64,
    entries: Vec<Value>,
    pad: usize,
}

type Tamper = fn(&mut Snap);

#[derive(Default)]
struct State {
    index: u64,
    // full key -> (flags, encoded value, create, modify)
    kv: BTreeMap<String, (u64, String, u64, u64)>,
    snapshots: usize,
    paths: Vec<String>,
    /// Applied to the n-th snapshot (1-based).
    tamper: Option<(usize, Tamper)>,
}

/// In-memory OpenGyoza: per-key CAS transactions and recurse snapshots
/// whose index is the max `ModifyIndex` under the prefix.
#[derive(Clone, Default)]
struct Mem(Arc<Mutex<State>>);

fn entry(k: &str, e: &(u64, String, u64, u64), value: bool) -> Value {
    json!({"LockIndex":0,"Key":k,"Flags":e.0,
        "Value": if value { json!(e.1) } else { Value::Null },
        "CreateIndex":e.2,"ModifyIndex":e.3})
}

impl Transport for Mem {
    fn send(
        &mut self,
        method: &str,
        path: &str,
        body: &[u8],
    ) -> Result<(u16, Vec<u8>), Unavailable> {
        assert_eq!((method, path), ("PUT", "/v1/txn"));
        let mut s = self.0.lock().unwrap();
        let ops: Value = serde_json::from_slice(body).unwrap();
        let cas = &ops[0]["KV"];
        let full = cas["Key"].as_str().unwrap().to_owned();
        assert!(full.starts_with(&format!("drbd-csi-scratch/{RUN}/")));
        let idx = cas["Index"].as_u64().unwrap();
        let cur = s.kv.get(&full).map(|e| e.3);
        if (idx == 0 && cur.is_some()) || (idx != 0 && cur != Some(idx)) {
            let what = format!("failed to set key \"{full}\", index is stale");
            let b = json!({"Results":null,"Errors":[{"OpIndex":0,"What":what}]});
            return Ok((409, b.to_string().into_bytes()));
        }
        s.index += 1;
        let m = s.index;
        let create = s.kv.get(&full).map_or(m, |e| e.2);
        let e = (
            cas["Flags"].as_u64().unwrap(),
            cas["Value"].as_str().unwrap().to_owned(),
            create,
            m,
        );
        s.kv.insert(full.clone(), e.clone());
        let b = json!({"Results":[{"KV":entry(&full, &e, false)},{"KV":entry(&full, &e, true)}],"Errors":null});
        Ok((200, b.to_string().into_bytes()))
    }
}

impl SnapshotTransport for Mem {
    fn snapshot(&mut self, path: &str) -> Result<(u16, u64, Vec<u8>), Unavailable> {
        let mut s = self.0.lock().unwrap();
        s.snapshots += 1;
        s.paths.push(path.to_owned());
        let rest = path.strip_prefix("/v1/kv/").unwrap();
        let (prefix, _query) = rest.split_once("?consistent&recurse").unwrap();
        assert!(prefix.ends_with('/'));
        let entries: Vec<Value> =
            s.kv.iter()
                .filter(|(k, _)| k.starts_with(prefix))
                .map(|(k, e)| entry(k, e, true))
                .collect();
        let index =
            s.kv.iter()
                .filter(|(k, _)| k.starts_with(prefix))
                .map(|(_, e)| e.3)
                .max()
                .unwrap_or(0);
        let mut snap = Snap {
            status: if entries.is_empty() { 404 } else { 200 },
            index,
            entries,
            pad: 0,
        };
        if let Some((n, f)) = s.tamper
            && n == s.snapshots
        {
            f(&mut snap);
        }
        let mut body = Value::Array(snap.entries).to_string().into_bytes();
        body.extend(std::iter::repeat_n(b' ', snap.pad));
        Ok((snap.status, snap.index, body))
    }
}

fn run_with(n: usize, f: Tamper) -> (Result<(), SlotProbeFailed>, usize) {
    let mem = Mem::default();
    mem.0.lock().unwrap().tamper = Some((n, f));
    let r = probe_snapshots(RUN, || mem.clone());
    let calls = mem.0.lock().unwrap().snapshots;
    (r, calls)
}

#[test]
fn paging_and_watch_pass_on_one_run() {
    let mem = Mem::default();
    assert_eq!(probe_snapshots(RUN, || mem.clone()), Ok(()));
    let s = mem.0.lock().unwrap();
    // One pages snapshot, one handoff snapshot plus two watches, nothing
    // between pages, and no positions I/O.
    assert_eq!(s.snapshots, 4);
    let base = format!("/v1/kv/drbd-csi-scratch/{RUN}");
    assert_eq!(s.paths[0], format!("{base}/pages/?consistent&recurse"));
    assert_eq!(s.paths[1], format!("{base}/handoff/?consistent&recurse"));
    assert!(s.paths[2].starts_with(&format!("{base}/handoff/?consistent&recurse&index=")));
    assert!(s.paths[2].ends_with("&wait=1s"));
    assert!(s.kv.contains_key(&format!("drbd-csi-scratch/{RUN}/pages-outside")));
    assert!(s.kv.contains_key(&format!("drbd-csi-scratch/{RUN}/positions/a")));
}

#[test]
fn bad_run_is_refused_before_io() {
    let mem = Mem::default();
    assert_eq!(probe_snapshots("0", || mem.clone()), Err(SlotProbeFailed));
    assert_eq!(mem.0.lock().unwrap().snapshots, 0);
    assert!(mem.0.lock().unwrap().kv.is_empty());
}

#[test]
fn missing_key_is_refused() {
    assert_eq!(
        run_with(1, |s| {
            s.entries.remove(3);
        }),
        (Err(SlotProbeFailed), 1)
    );
}

#[test]
fn modified_revision_is_refused() {
    let tamper: Tamper = |s| {
        let m = s.entries[0]["ModifyIndex"].as_u64().unwrap();
        s.entries[0]["ModifyIndex"] = json!(m + 5000);
        s.index = s.index.max(m + 5000);
    };
    assert_eq!(run_with(1, tamper), (Err(SlotProbeFailed), 1));
}

#[test]
fn wrong_predecessor_is_refused() {
    // handoff/a was updated, so its Flags name its create index.
    assert_eq!(
        run_with(3, |s| s.entries[0]["Flags"] = json!(0)),
        (Err(SlotProbeFailed), 3)
    );
}

#[test]
fn modified_bytes_are_refused() {
    // Canonical base64 of 0x01 "zz".
    assert_eq!(
        run_with(1, |s| s.entries[0]["Value"] = json!("AXp6")),
        (Err(SlotProbeFailed), 1)
    );
}

#[test]
fn oversized_reply_is_refused() {
    assert_eq!(
        run_with(1, |s| s.pad = MAX_SNAPSHOT_BODY),
        (Err(SlotProbeFailed), 1)
    );
}

#[test]
fn not_found_is_refused() {
    assert_eq!(run_with(1, |s| s.status = 404), (Err(SlotProbeFailed), 1));
}

#[test]
fn shuffled_records_are_refused() {
    assert_eq!(
        run_with(1, |s| s.entries.swap(0, 1)),
        (Err(SlotProbeFailed), 1)
    );
}

#[test]
fn duplicate_keys_are_refused() {
    let tamper: Tamper = |s| {
        let d = s.entries[0].clone();
        s.entries[1] = d;
    };
    assert_eq!(run_with(1, tamper), (Err(SlotProbeFailed), 1));
}

#[test]
fn wrong_prefix_is_refused() {
    let tamper: Tamper = |s| {
        let k = s.entries[0]["Key"]
            .as_str()
            .unwrap()
            .replace("/pages/", "/handoff/");
        s.entries[0]["Key"] = json!(k);
    };
    assert_eq!(run_with(1, tamper), (Err(SlotProbeFailed), 1));
}

#[test]
fn malformed_entry_is_refused() {
    assert_eq!(
        run_with(1, |s| s.entries[0]["Extra"] = json!(1)),
        (Err(SlotProbeFailed), 1)
    );
}

#[test]
fn header_not_max_modify_is_refused() {
    assert_eq!(run_with(1, |s| s.index += 1), (Err(SlotProbeFailed), 1));
    assert_eq!(run_with(1, |s| s.index = 0), (Err(SlotProbeFailed), 1));
}

#[test]
fn index_reversal_on_watch_is_refused() {
    // Second watch reports an index below the token's.
    assert_eq!(run_with(4, |s| s.index -= 1), (Err(SlotProbeFailed), 4));
}

#[test]
fn stale_and_foreign_positions_are_refused_without_io() {
    let mem = Mem::default();
    let connect = || mem.clone();
    let shared = Run {
        run: RUN,
        connect: &connect,
        table: RefCell::new(Table::default()),
    };
    let scope = Scope::new(&shared, "pages/");
    let n = MAX_PAGE_ITEMS + 1;
    for i in 0..n {
        let k = format!("pages/k{i:05}");
        assert!(scope.create(&k, k.as_bytes()).is_some());
    }
    let junk = Cursor::from_bytes(b"junk".to_vec());
    assert_eq!(scope.list(Some(&junk)), Err(ListError::Expired));
    let junk_token = WatchToken::from_bytes(b"junk".to_vec());
    assert_eq!(scope.watch(&junk_token), Err(WatchError::Gap));
    assert_eq!(mem.0.lock().unwrap().snapshots, 0);

    let first = scope.list(None).unwrap();
    assert_eq!(first.items.len(), MAX_PAGE_ITEMS);
    let token = first.token.unwrap();
    let cursor = first.next.unwrap();
    let second = scope.list(Some(&cursor)).unwrap();
    assert_eq!(
        (second.items.len(), second.next, second.token),
        (1, None, None)
    );
    // Single-use cursor, single snapshot sequence per scope.
    assert_eq!(scope.list(Some(&cursor)), Err(ListError::Expired));
    assert_eq!(scope.list(None), Err(ListError::Expired));
    assert_eq!(mem.0.lock().unwrap().snapshots, 1);

    // Watch advances the token; the consumed one is refused before I/O.
    let k = "pages/k00000";
    let rev = first.items[0].revision.clone();
    assert!(scope.update(k, b"new", &rev).is_some());
    let changes = scope.watch(&token).unwrap();
    assert_eq!(changes.dirty, vec![k.to_owned()]);
    assert_eq!(scope.watch(&token), Err(WatchError::Gap));
    assert_eq!(mem.0.lock().unwrap().snapshots, 2);
    // A stale revision is refused before I/O.
    let puts = mem.0.lock().unwrap().index;
    assert!(scope.update(k, b"again", &rev).is_none());
    assert_eq!(mem.0.lock().unwrap().index, puts);
}

#[test]
fn failed_watch_consumes_the_position_and_requires_a_new_snapshot() {
    let mem = Mem::default();
    let connect = || mem.clone();
    let shared = Run {
        run: RUN,
        connect: &connect,
        table: RefCell::new(Table::default()),
    };
    let scope = Scope::new(&shared, "handoff/");
    scope.create("handoff/a", b"first").unwrap();
    let token = scope.list(None).unwrap().token.unwrap();
    mem.0.lock().unwrap().tamper = Some((2, |s| s.status = 403));
    assert_eq!(scope.watch(&token), Err(WatchError::Gap));
    assert_eq!(scope.watch(&token), Err(WatchError::Gap));
    assert_eq!(mem.0.lock().unwrap().snapshots, 2);
}

/// Runs `probe_reversal` with an optional tamper; returns result, snapshot
/// count and write count (the mock index).
fn reversal_with(t: Option<(usize, Tamper)>) -> (Result<(), SlotProbeFailed>, usize, u64) {
    let mem = Mem::default();
    mem.0.lock().unwrap().tamper = t;
    let r = probe_reversal(RUN, || mem.clone());
    let s = mem.0.lock().unwrap();
    (r, s.snapshots, s.index)
}

#[test]
fn reversal_is_detected_then_resnapshotted() {
    let mem = Mem::default();
    assert_eq!(probe_reversal(RUN, || mem.clone()), Ok(()));
    let s = mem.0.lock().unwrap();
    // reversal/key at 1, control/key at 2; no writes after the floor.
    assert_eq!(s.index, 2);
    let base = format!("/v1/kv/drbd-csi-scratch/{RUN}/reversal/?consistent&recurse");
    // List, one blocking GET at the injected floor, one fresh unindexed base.
    assert_eq!(
        s.paths,
        vec![base.clone(), format!("{base}&index=2&wait=1s"), base]
    );
}

#[test]
fn reversal_rejects_adverse_replies() {
    let cases: [(usize, Tamper); 12] = [
        // Blocking reply: same, higher or zero index, missing, hidden,
        // corrupt, altered flags, session, lock, lost or foreign items.
        (2, |s| s.index = 2),
        (2, |s| s.index = 3),
        (2, |s| s.index = 0),
        (2, |s| s.status = 404),
        (2, |s| s.entries[0]["Value"] = Value::Null),
        (2, |s| s.entries[0]["Value"] = json!("!!")),
        (2, |s| s.entries[0]["Flags"] = json!(7)),
        (2, |s| s.entries[0]["Session"] = json!("x")),
        (2, |s| s.entries[0]["LockIndex"] = json!(1)),
        (2, |s| s.entries.clear()),
        // Resnapshot: lost item or header disagreement.
        (3, |s| s.entries.clear()),
        (3, |s| s.index = 2),
    ];
    for (n, f) in cases {
        let (r, calls, writes) = reversal_with(Some((n, f)));
        assert_eq!(r, Err(SlotProbeFailed), "case at snapshot {n}");
        assert_eq!(calls, n, "no retry after snapshot {n}");
        assert_eq!(writes, 2);
    }
}

#[test]
fn spent_token_is_refused_without_io_and_never_revives() {
    let mem = Mem::default();
    let connect = || mem.clone();
    let shared = Run {
        run: RUN,
        connect: &connect,
        table: RefCell::new(Table::default()),
    };
    let scope = Scope::new(&shared, "reversal/");
    scope.create("reversal/key", b"r").unwrap();
    let old = scope.list(None).unwrap().token.unwrap();
    // A resnapshot is refused while the position is still live.
    assert!(scope.resnapshot().is_none());
    assert_eq!(scope.inject_floor(1), None);
    scope.inject_floor(5).unwrap();
    assert_eq!(scope.watch_detailed(&old).err(), Some(WatchFail::Reversal));
    assert_eq!(scope.watch(&old), Err(WatchError::Gap));
    assert_eq!(mem.0.lock().unwrap().snapshots, 2);
    let fresh = scope.resnapshot().unwrap().token.unwrap();
    assert_ne!(fresh.as_bytes(), old.as_bytes());
    assert_eq!(scope.watch(&old), Err(WatchError::Gap));
    assert_eq!(mem.0.lock().unwrap().snapshots, 3);
    // A second resnapshot needs the fresh position spent first.
    assert!(scope.resnapshot().is_none());
    assert_eq!(mem.0.lock().unwrap().snapshots, 3);
}

#[test]
fn shared_watch_reports_reversal_as_gap() {
    let mem = Mem::default();
    let connect = || mem.clone();
    let shared = Run {
        run: RUN,
        connect: &connect,
        table: RefCell::new(Table::default()),
    };
    let scope = Scope::new(&shared, "reversal/");
    scope.create("reversal/key", b"r").unwrap();
    let old = scope.list(None).unwrap().token.unwrap();
    scope.inject_floor(9).unwrap();
    assert_eq!(scope.watch(&old), Err(WatchError::Gap));
}
