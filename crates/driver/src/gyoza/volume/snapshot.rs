//! One read-only consistent transaction over a small receipt set.
//!
//! [`verify_snapshot`] closes the torn-read gap of sequential `GET`s: it
//! compares the epoch record and up to [`MAX_SNAPSHOT`] volume records from a
//! single `get`-only transaction, so every record is observed at one point.
//! Positive comparison only: no completeness, ownership or restore proof.

use std::fmt;

use drbd_csi_store::Unavailable;
use serde::de::{self, Deserialize, Deserializer, MapAccess, Visitor};

use super::super::{KvResult, MAX_BODY, Observation, check_entry, decode_entry, need, put};
use super::{ROOT, Receipt, parse_set, same};

/// Largest set accepted by [`verify_snapshot`], bounding the 64 KiB
/// transport including base64 values.
pub const MAX_SNAPSHOT: usize = 4;

/// Strict read-only transaction response with pinned metadata defaults.
struct Snapshot {
    results: Vec<KvResult>,
    index: u64,
    last_contact: u64,
    known_leader: bool,
    consistency: String,
}

impl<'de> Deserialize<'de> for Snapshot {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Snapshot;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("read-only txn response object")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut m: A) -> Result<Snapshot, A::Error> {
                let (mut results, mut errors, mut index) = (None, None, None);
                let (mut last_contact, mut known_leader, mut consistency) = (None, None, None);
                while let Some(k) = m.next_key::<String>()? {
                    match k.as_str() {
                        // Non-null only.
                        "Results" => put(&mut results, m.next_value::<Vec<KvResult>>()?)?,
                        // Null only.
                        "Errors" => put(&mut errors, m.next_value::<()>()?)?,
                        "Index" => put(&mut index, m.next_value::<u64>()?)?,
                        "LastContact" => put(&mut last_contact, m.next_value::<u64>()?)?,
                        "KnownLeader" => put(&mut known_leader, m.next_value::<bool>()?)?,
                        "ConsistencyLevel" => put(&mut consistency, m.next_value::<String>()?)?,
                        _ => return Err(de::Error::custom("unexpected field")),
                    }
                }
                need::<(), A::Error>(errors)?;
                Ok(Snapshot {
                    results: need(results)?,
                    index: need(index)?,
                    last_contact: need(last_contact)?,
                    known_leader: need(known_leader)?,
                    consistency: need(consistency)?,
                })
            }
        }
        d.deserialize_map(V)
    }
}

/// Validates the same receipt set as [`super::verify_volumes`], refuses more
/// than [`MAX_SNAPSHOT`] volumes before any I/O, then hands one JSON body of
/// `get` operations (epoch first, then each volume in order) to `send`.
/// `send` returns the body of a successful exchange only. Succeeds only if
/// the single response holds exactly those entries, all equal to the set.
pub fn verify_snapshot(
    input: &[u8],
    send: impl FnOnce(&[u8]) -> Result<Vec<u8>, Unavailable>,
) -> Result<(), Unavailable> {
    let receipts = parse_set(input).ok_or(Unavailable)?;
    if receipts.len() > MAX_SNAPSHOT {
        return Err(Unavailable);
    }
    check(&receipts, None, send)
}

/// Runs the exact [`verify_snapshot`] transaction, then calls `observed`
/// once, then sends one consistent blocking `GET` of the first ordered
/// volume `&index=MODIFY&wait=1s` (as [`super::watch_volume`]), then one
/// more atomic `get`-only transaction that must hold the epoch, that exact
/// candidate and every original sibling unchanged. The candidate must be
/// identical or the one direct same-incarnation successor. Returns only
/// whether the first volume changed. `get` returns the blocking index (the
/// pinned server sets it to exactly the entry's `ModifyIndex` for an
/// existing single key) with the body; it must equal the decoded candidate's
/// modify index, or nothing is confirmed. Any failure stops at once: no retry,
/// rebase or listing. Siblings are confirmed, not watched; no completeness,
/// writer drain, restore or ownership claim.
pub fn watch_snapshot(
    input: &[u8],
    mut txn: impl FnMut(&[u8]) -> Result<Vec<u8>, Unavailable>,
    get: impl FnOnce(&str) -> Result<(u64, Vec<u8>), Unavailable>,
    observed: impl FnOnce() -> Result<(), Unavailable>,
) -> Result<bool, Unavailable> {
    let receipts = parse_set(input).ok_or(Unavailable)?;
    if receipts.len() > MAX_SNAPSHOT {
        return Err(Unavailable);
    }
    check(&receipts, None, &mut txn)?;
    observed()?;
    let r = &receipts[0];
    let key = format!("{ROOT}/{}/volumes/{}", r.epoch, r.name);
    let path = format!("/v1/kv/{key}?consistent&index={}&wait=1s", r.modify);
    let (index, body) = get(&path)?;
    let next = decode_entry(&key, &body).ok_or(Unavailable)?;
    if index != next.version.modify {
        return Err(Unavailable);
    }
    // A changed successor was applied after the atomic baseline, so its Raft
    // index must exceed every index that baseline already showed.
    let baseline = receipts
        .iter()
        .map(|s| s.modify)
        .chain([r.epoch_index])
        .max()
        .ok_or(Unavailable)?;
    let changed = if same(&next, r.create, r.modify, r.flags, &r.bytes) {
        false
    } else if next.version.create == r.create
        && next.version.modify > baseline
        && next.predecessor == r.modify
    {
        true
    } else {
        return Err(Unavailable);
    };
    check(&receipts, Some(&next), txn)?;
    Ok(changed)
}

/// One `get`-only transaction over the epoch and `receipts`, the first
/// volume compared against `first` instead of its receipt when given.
fn check(
    receipts: &[Receipt],
    first: Option<&Observation>,
    send: impl FnOnce(&[u8]) -> Result<Vec<u8>, Unavailable>,
) -> Result<(), Unavailable> {
    let head = &receipts[0];
    let mut keys = vec![format!("{ROOT}/{}/meta/epoch", head.epoch)];
    keys.extend(
        receipts
            .iter()
            .map(|r| format!("{ROOT}/{}/volumes/{}", r.epoch, r.name)),
    );
    // Keys hold only [a-z0-9/-], so no escaping.
    let ops: Vec<String> = keys
        .iter()
        .map(|k| format!(r#"{{"KV":{{"Verb":"get","Key":"{k}"}}}}"#))
        .collect();
    let body = format!("[{}]", ops.join(","));
    if body.len() > MAX_BODY {
        return Err(Unavailable);
    }
    let resp = send(body.as_bytes())?;
    if resp.len() > MAX_BODY {
        return Err(Unavailable);
    }
    let s: Snapshot = serde_json::from_slice(&resp).map_err(|_| Unavailable)?;
    if s.index != 0
        || s.last_contact != 0
        || !s.known_leader
        || !s.consistency.is_empty()
        || s.results.len() != keys.len()
    {
        return Err(Unavailable);
    }
    let mut entries = s.results.into_iter();
    let KvResult(e) = entries.next().ok_or(Unavailable)?;
    check_entry(&keys[0], e)
        .filter(|o| same(o, head.epoch_index, head.epoch_index, 0, &head.epoch_raw))
        .ok_or(Unavailable)?;
    for (i, ((r, key), KvResult(e))) in receipts.iter().zip(&keys[1..]).zip(entries).enumerate() {
        check_entry(key, e)
            .filter(|o| match first.filter(|_| i == 0) {
                Some(n) => same(
                    o,
                    n.version.create,
                    n.version.modify,
                    n.predecessor,
                    &n.bytes,
                ),
                None => same(o, r.create, r.modify, r.flags, &r.bytes),
            })
            .ok_or(Unavailable)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const EPOCH: &str = "00112233445566778899aabbccddeeff";
    const EPOCH_VALUE: &str = "AQARIjNEVWZ3iJmqu8zd7v8=";

    fn input(names: &[&str]) -> Vec<u8> {
        let mut v = format!("{}\n", names.len()).into_bytes();
        for n in names {
            v.extend(format!("{EPOCH} 7 {n} 10 20 15 6162\n").into_bytes());
        }
        v
    }

    fn entry(key: &str, c: u64, m: u64, f: u64, v: &str) -> String {
        format!(
            r#"{{"KV":{{"LockIndex":0,"Key":"drbd-csi/{EPOCH}/{key}","Flags":{f},"Value":"{v}","CreateIndex":{c},"ModifyIndex":{m}}}}}"#
        )
    }

    fn results(names: &[&str]) -> Vec<String> {
        let mut r = vec![entry("meta/epoch", 7, 7, 0, EPOCH_VALUE)];
        r.extend(
            names
                .iter()
                .map(|n| entry(&format!("volumes/{n}"), 10, 20, 15, "AWFi")),
        );
        r
    }

    fn resp(results: &[String], tail: &str) -> Vec<u8> {
        format!(r#"{{"Results":[{}],{tail}}}"#, results.join(",")).into_bytes()
    }

    const META: &str =
        r#""Errors":null,"Index":0,"LastContact":0,"KnownLeader":true,"ConsistencyLevel":"""#;

    fn run(stdin: &[u8], reply: Vec<u8>) -> (Result<(), Unavailable>, Vec<Vec<u8>>) {
        let mut sent = Vec::new();
        let r = verify_snapshot(stdin, |b| {
            sent.push(b.to_vec());
            Ok(reply)
        });
        (r, sent)
    }

    /// Snapshot with epoch index `e` and per-sibling modify indexes.
    fn mixed(e: u64, sibs: &[(&str, u64)]) -> (Vec<u8>, Vec<String>) {
        let mut v = format!("{}\n", sibs.len()).into_bytes();
        let mut r = vec![entry("meta/epoch", e, e, 0, EPOCH_VALUE)];
        for (n, m) in sibs {
            v.extend(format!("{EPOCH} {e} {n} 10 {m} 15 6162\n").into_bytes());
            r.push(entry(&format!("volumes/{n}"), 10, *m, 15, "AWFi"));
        }
        (v, r)
    }

    fn get_body(c: u64, m: u64, f: u64) -> Vec<u8> {
        format!(
            r#"[{{"LockIndex":0,"Key":"drbd-csi/{EPOCH}/volumes/a","Flags":{f},"Value":"AWFi","CreateIndex":{c},"ModifyIndex":{m}}}]"#
        )
        .into_bytes()
    }

    /// Drives `watch_snapshot`; returns outcome, txn count, get count and
    /// the txn count when `observed` ran.
    fn watch(
        stdin: &[u8],
        first: Vec<u8>,
        confirm: Vec<u8>,
        next: (u64, Vec<u8>),
    ) -> (Result<bool, Unavailable>, usize, usize, Option<usize>) {
        let txns = std::cell::Cell::new(0);
        let mut gets = 0;
        let mut at = None;
        let mut replies = vec![first, confirm].into_iter();
        let r = watch_snapshot(
            stdin,
            |_| {
                txns.set(txns.get() + 1);
                replies.next().ok_or(Unavailable)
            },
            |_| {
                gets += 1;
                Ok(next)
            },
            || {
                at = Some(txns.get());
                Ok(())
            },
        );
        (r, txns.get(), gets, at)
    }

    #[test]
    fn watch_refuses_changed_successor_predating_baseline() {
        // a@20 watched; newer non-first siblings or epoch, 3+ siblings.
        let cases = [
            (7, vec![("a", 20), ("b", 40)], 30),
            (7, vec![("a", 20), ("b", 40)], 40),
            (7, vec![("a", 20), ("b", 25), ("c", 40)], 39),
            (40, vec![("a", 20), ("b", 25), ("c", 30)], 40),
            (7, vec![("a", 20), ("b", 25), ("c", u64::MAX)], u64::MAX),
            (u64::MAX, vec![("a", 20), ("b", 25)], 30),
        ];
        for (i, (e, sibs, m)) in cases.into_iter().enumerate() {
            let (stdin, res) = mixed(e, &sibs);
            let ok = resp(&res, META);
            let (r, txns, gets, at) = watch(&stdin, ok.clone(), ok, (m, get_body(10, m, 20)));
            assert_eq!(r, Err(Unavailable), "case {i}");
            assert_eq!((txns, gets, at), (1, 1, Some(1)), "case {i}");
        }
    }

    #[test]
    fn watch_controls_with_newer_siblings() {
        let sibs = [("a", 20), ("b", 40), ("c", 30)];
        let (stdin, res) = mixed(7, &sibs);
        let ok = resp(&res, META);
        // Unchanged older watched key stays valid.
        let (r, txns, gets, _) = watch(&stdin, ok.clone(), ok.clone(), (20, get_body(10, 20, 15)));
        assert_eq!((r, txns, gets), (Ok(false), 2, 1));
        // Newer direct successor with identical bytes succeeds.
        let mut moved = res.clone();
        moved[1] = entry("volumes/a", 10, 41, 20, "AWFi");
        let (r, txns, gets, _) = watch(&stdin, ok, resp(&moved, META), (41, get_body(10, 41, 20)));
        assert_eq!((r, txns, gets), (Ok(true), 2, 1));
    }

    #[test]
    fn matched_with_exact_get_only_body() {
        let names = ["a", "b", "c", "d"];
        let (r, sent) = run(&input(&names), resp(&results(&names), META));
        assert_eq!(r, Ok(()));
        let mut want = format!(r#"[{{"KV":{{"Verb":"get","Key":"drbd-csi/{EPOCH}/meta/epoch"}}}}"#);
        for n in names {
            want.push_str(&format!(
                r#",{{"KV":{{"Verb":"get","Key":"drbd-csi/{EPOCH}/volumes/{n}"}}}}"#
            ));
        }
        want.push(']');
        assert_eq!(sent, vec![want.into_bytes()]);
    }

    #[test]
    fn oversize_or_malformed_set_sends_nothing() {
        for stdin in [
            input(&["a", "b", "c", "d", "e"]),
            input(&["b", "a"]),
            input(&["a", "a"]),
            b"0\n".to_vec(),
            b"1\n".to_vec(),
        ] {
            let (r, sent) = run(&stdin, resp(&results(&["a"]), META));
            assert_eq!(r, Err(Unavailable));
            assert!(sent.is_empty());
        }
    }

    #[test]
    fn response_drift_is_refused() {
        let names = ["a", "b"];
        let good = results(&names);
        let mut swapped = good.clone();
        swapped.swap(1, 2);
        let mut session = good.clone();
        session[1] = session[1].replacen(r#""LockIndex":0"#, r#""Session":"x","LockIndex":0"#, 1);
        let mut dup = good.clone();
        dup[1] = dup[1].replacen(r#""Flags":15"#, r#""Flags":15,"Flags":15"#, 1);
        let mut stale = good.clone();
        stale[2] = entry("volumes/b", 10, 21, 15, "AWFi");
        let mut noncanon = good.clone();
        noncanon[2] = entry("volumes/b", 10, 20, 15, "AWFi\n");
        let cases = [
            resp(&good[..2], META),
            resp(&swapped, META),
            resp(&session, META),
            resp(&dup, META),
            resp(&stale, META),
            resp(&noncanon, META),
            resp(&[good.clone(), vec![good[2].clone()]].concat(), META),
            resp(&good, &META.replace("null", "[]")),
            resp(&good, &META.replace(r#""Index":0"#, r#""Index":5"#)),
            resp(
                &good,
                &META.replace(r#""LastContact":0"#, r#""LastContact":1"#),
            ),
            resp(&good, &META.replace("true", "false")),
            resp(&good, &META.replace(r#""""#, r#""leader""#)),
            resp(&good, &META.replace(r#","Index":0"#, "")),
            resp(&good, &format!("{META},\"Extra\":1")),
            format!(r#"{{"Results":null,{META}}}"#).into_bytes(),
            vec![b' '; MAX_BODY + 1],
        ];
        for reply in cases {
            let (r, sent) = run(&input(&names), reply);
            assert_eq!(r, Err(Unavailable));
            assert_eq!(sent.len(), 1);
        }
    }

    #[test]
    fn transport_failure_is_refused_once() {
        let mut calls = 0;
        let r = verify_snapshot(&input(&["a"]), |_| {
            calls += 1;
            Err(Unavailable)
        });
        assert_eq!((r, calls), (Err(Unavailable), 1));
    }
}
