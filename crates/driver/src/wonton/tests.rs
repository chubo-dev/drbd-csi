use std::cell::RefCell;
use std::collections::{BTreeMap, VecDeque};

use serde_json::{Value, json};

use super::*;

const NS: &str = "scratch";
const CANARY: &[u8] = b"CANARY-7f3c";

enum Fault {
    /// Lost before the service applied anything.
    Timeout,
    /// Applied, then the reply was lost.
    LoseReplyAfterApply,
    /// Raw reply without applying.
    Reply(u16, Vec<u8>),
    /// Applied, then the reply JSON is altered.
    Mutate(fn(&mut Value)),
}

#[derive(Default)]
struct State {
    vars: BTreeMap<String, (String, u64)>,
    next: u64,
    requests: Vec<Request>,
    faults: VecDeque<Fault>,
}

/// Deterministic Variables service that checks every request it receives.
struct Fake {
    state: RefCell<State>,
}

impl Fake {
    fn new() -> Self {
        Self {
            state: RefCell::new(State {
                next: 100,
                ..State::default()
            }),
        }
    }

    fn fault(&self, fault: Fault) {
        self.state.borrow_mut().faults.push_back(fault);
    }

    fn count(&self) -> usize {
        self.state.borrow().requests.len()
    }

    fn last(&self) -> Request {
        self.state
            .borrow()
            .requests
            .last()
            .cloned()
            .expect("request")
    }
}

fn var_json(path: &str, hex: &str, index: u64) -> Value {
    json!({
        "Namespace": NS,
        "Path": path,
        "CreateIndex": index,
        "ModifyIndex": index,
        "CreateTime": 1,
        "ModifyTime": 2,
        "Items": { "record": hex },
    })
}

impl Transport for Fake {
    fn send(&self, request: &Request) -> Result<Reply, TransportFailure> {
        let mut s = self.state.borrow_mut();
        s.requests.push(request.clone());
        let path = request
            .path()
            .strip_prefix("/v1/var/")
            .expect("variables path")
            .to_owned();
        assert!(path.starts_with("drbd-csi-scratch/"));
        let fault = match s.faults.pop_front() {
            Some(Fault::Timeout) => return Err(TransportFailure),
            Some(Fault::Reply(status, body)) => return Ok(Reply::new(status, body)),
            other => other,
        };
        let (status, value) = match request.method() {
            Method::Get => {
                assert_eq!(request.query().to_vec(), vec![("namespace", NS.to_owned())]);
                assert!(request.body().is_none());
                match s.vars.get(&path) {
                    Some((hex, index)) => (200, var_json(&path, hex, *index)),
                    None => (404, Value::Null),
                }
            }
            Method::Put => {
                let query = request.query();
                assert_eq!(query.len(), 2);
                assert_eq!(query[0], ("namespace", NS.to_owned()));
                assert_eq!(query[1].0, "cas");
                let cas: u64 = query[1].1.parse().expect("cas");
                let body = request.body().expect("body");
                assert!(body.len() <= MAX_REQUEST_BYTES);
                let body: Value = serde_json::from_slice(body).expect("json");
                assert_eq!(body.as_object().expect("object").len(), 3);
                assert_eq!(body["Namespace"], NS);
                assert_eq!(body["Path"], path.as_str());
                let items = body["Items"].as_object().expect("items");
                assert_eq!(items.len(), 1);
                let hex = items["record"].as_str().expect("record").to_owned();
                assert!(
                    hex.bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                );
                let current = s.vars.get(&path).cloned();
                let applies = match &current {
                    None => cas == 0,
                    Some((_, index)) => cas != 0 && cas == *index,
                };
                if applies {
                    s.next += 1;
                    let index = s.next;
                    s.vars.insert(path.clone(), (hex.clone(), index));
                    (200, var_json(&path, &hex, index))
                } else {
                    let value = current
                        .map(|(hex, index)| var_json(&path, &hex, index))
                        .unwrap_or(Value::Null);
                    (409, value)
                }
            }
        };
        match fault {
            Some(Fault::LoseReplyAfterApply) => Err(TransportFailure),
            Some(Fault::Mutate(change)) => {
                let mut value = value;
                change(&mut value);
                Ok(Reply::new(
                    status,
                    serde_json::to_vec(&value).expect("encode"),
                ))
            }
            _ => {
                let body = if value.is_null() {
                    Vec::new()
                } else {
                    serde_json::to_vec(&value).expect("encode")
                };
                Ok(Reply::new(status, body))
            }
        }
    }
}

fn record(seed: u8, len: usize) -> Vec<u8> {
    let mut out: Vec<u8> = (0..len).map(|i| (i as u8).wrapping_add(seed)).collect();
    let n = CANARY.len().min(len);
    out[..n].copy_from_slice(&CANARY[..n]);
    out
}

fn found(observation: Observation) -> (Vec<u8>, Revision) {
    match observation {
        Observation::Found { record, revision } => (record, revision),
        Observation::MissingUnverified => panic!("expected Found"),
    }
}

fn assert_no_canary(text: &str) {
    assert!(!text.contains("CANARY"), "canary leaked");
    assert!(!text.contains(&hex_encode(CANARY)), "canary hex leaked");
}

#[test]
fn full_binary_record_round_trip() {
    let fake = Fake::new();
    let vars = Variables::new(NS, &fake).expect("namespace");
    let first = record(0, MAX_RECORD_BYTES);
    let second = record(7, MAX_RECORD_BYTES);

    let r1 = vars.create("vol/a", &first).expect("create");
    let req = fake.last();
    assert_eq!(req.method(), Method::Put);
    assert_eq!(req.path(), "/v1/var/drbd-csi-scratch/vol/a");
    assert_eq!(req.query()[1], ("cas", "0".to_owned()));

    let (got, rev) = found(vars.get("vol/a").expect("get"));
    assert_eq!(got, first);
    assert_eq!(rev, r1);

    let r2 = vars.update("vol/a", &second, &r1).expect("update");
    assert_ne!(r1, r2);
    assert_eq!(fake.last().query()[1], ("cas", "101".to_owned()));

    let (got, rev) = found(vars.get("vol/a").expect("get"));
    assert_eq!(got, second);
    assert_eq!(rev, r2);
    assert_eq!(fake.count(), 4);
    assert_no_canary(&format!("{:?} {:?}", vars.get("vol/a"), fake.last()));
}

#[test]
fn stale_and_repeated_updates() {
    let fake = Fake::new();
    let vars = Variables::new(NS, &fake).expect("namespace");
    let r1 = vars.create("k", b"a").expect("create");
    vars.update("k", b"b", &r1).expect("update");
    assert_eq!(fake.count(), 2);

    assert_eq!(vars.update("k", b"c", &r1), Err(WriteError::Conflict));
    assert_eq!(fake.count(), 3);

    // Checked creation of an existing key conflicts.
    assert_eq!(vars.create("k", b"d"), Err(WriteError::Conflict));
    assert_eq!(fake.count(), 4);
    let (got, _) = found(vars.get("k").expect("get"));
    assert_eq!(got, b"b");
}

#[test]
fn foreign_and_malformed_revisions_send_nothing() {
    let fake = Fake::new();
    let vars = Variables::new(NS, &fake).expect("namespace");
    let ra = vars.create("a", b"x").expect("create");
    let start = fake.count();

    assert_eq!(vars.update("b", b"y", &ra), Err(WriteError::Invalid));
    let other_ns = Variables::new("other", &fake).expect("namespace");
    assert_eq!(other_ns.update("a", b"y", &ra), Err(WriteError::Invalid));

    for bytes in [
        &b""[..],
        b"garbage",
        b"ow1:scratch:drbd-csi-scratch/a:0",
        b"ow1:scratch:drbd-csi-scratch/a:0101",
        b"ow1:scratch:drbd-csi-scratch/a:+101",
        b"ow1:scratch:drbd-csi-scratch/a:",
        b"ow1:scratch:drbd-csi-scratch/a:99999999999999999999999",
        b"ow1:scratch:drbd-csi-scratch/a/b:101",
        b"ow1:scratch:a:101",
    ] {
        let revision = Revision::from_bytes(bytes.to_vec());
        assert_eq!(vars.update("a", b"y", &revision), Err(WriteError::Invalid));
    }
    assert_eq!(fake.count(), start);
}

#[test]
fn variable_path_limit_includes_scratch_prefix() {
    let fake = Fake::new();
    let vars = Variables::new(NS, &fake).unwrap();
    let key = "a".repeat(111);
    let revision = vars.create(&key, b"a").unwrap();
    assert_eq!(
        fake.last().path().strip_prefix("/v1/var/").unwrap().len(),
        128
    );
    assert_eq!(found(vars.get(&key).unwrap()).1, revision);
    vars.update(&key, b"b", &revision).unwrap();
    let long = format!("{key}a");
    assert_eq!(vars.get(&long), Err(ReadError::Invalid));
    assert_eq!(vars.create(&long, b"a"), Err(WriteError::Invalid));
    assert_eq!(
        vars.update(&long, b"b", &revision),
        Err(WriteError::Invalid)
    );
    assert_eq!(fake.count(), 3);
}

#[test]
fn oversized_and_bad_input_send_nothing() {
    let fake = Fake::new();
    let vars = Variables::new(NS, &fake).expect("namespace");
    let big = record(0, MAX_RECORD_BYTES + 1);
    assert_eq!(vars.create("k", &big), Err(WriteError::TooLarge));

    let long = "a".repeat(MAX_KEY_BYTES + 1);
    let deep = ["a"; MAX_KEY_SEGMENTS + 1].join("/");
    for key in [
        "",
        "/",
        "a/",
        "/a",
        "a//b",
        "*",
        "a/*",
        ".",
        "..",
        "a/../b",
        "a.b",
        "%2e",
        "a%2fb",
        "a?b",
        "a#b",
        "a\nb",
        "a\u{0}b",
        "A",
        "a b",
        "é",
        "a\\b",
        long.as_str(),
        deep.as_str(),
    ] {
        assert_eq!(vars.get(key), Err(ReadError::Invalid), "{key:?}");
        assert_eq!(vars.create(key, b"x"), Err(WriteError::Invalid), "{key:?}");
    }
    assert!(vars.get(&"a".repeat(MAX_KEY_BYTES)).is_ok());
    assert_eq!(fake.count(), 1);

    let long_ns = "a".repeat(MAX_NAMESPACE_BYTES + 1);
    for ns in ["", "-a", "a-", "A", "a.b", "a/b", "a?b", long_ns.as_str()] {
        assert!(Variables::new(ns, &fake).is_err(), "{ns:?}");
    }
    assert_eq!(fake.count(), 1);
}

#[test]
fn wrong_namespace_or_path_in_success() {
    let fake = Fake::new();
    let vars = Variables::new(NS, &fake).expect("namespace");
    fake.fault(Fault::Mutate(|v| v["Namespace"] = json!("other")));
    assert_eq!(vars.create("k", b"x"), Err(WriteError::Ambiguous));
    fake.fault(Fault::Mutate(|v| v["Path"] = json!("drbd-csi-scratch/z")));
    assert_eq!(vars.get("k"), Err(ReadError::Unavailable));
    fake.fault(Fault::Mutate(|v| v["Namespace"] = json!("other")));
    assert_eq!(vars.get("k"), Err(ReadError::Unavailable));
    assert_eq!(fake.count(), 3);
}

#[test]
fn corrupt_success_replies() {
    let path = "drbd-csi-scratch/k";
    let good = format!(
        r#"{{"Namespace":"{NS}","Path":"{path}","ModifyIndex":5,"Items":{{"record":"{}"}}}}"#,
        hex_encode(CANARY)
    );
    let corrupt: Vec<Vec<u8>> = vec![
        b"not json".to_vec(),
        serde_json::to_vec(&json!([NS, path, 5, {"record":hex_encode(CANARY)},null])).unwrap(),
        serde_json::to_vec(
            &json!({"Namespace":NS,"Path":path,"ModifyIndex":5,"Items":[hex_encode(CANARY)]}),
        )
        .unwrap(),
        Vec::new(),
        format!("{good} trailing").into_bytes(),
        good.replace(r#""ModifyIndex":5"#, r#""ModifyIndex":0"#)
            .into_bytes(),
        good.replace(r#""ModifyIndex":5"#, r#""ModifyIndex":-1"#)
            .into_bytes(),
        good.replace(r#""ModifyIndex":5,"#, "").into_bytes(),
        good.replace(r#""ModifyIndex":5"#, r#""ModifyIndex":5,"ModifyIndex":6"#)
            .into_bytes(),
        good.replace(r#""Path""#, r#""Path":"x","Path""#)
            .into_bytes(),
        good.replace(r#"{"record""#, r#"{"record":"00","record""#)
            .into_bytes(),
        good.replace(r#"{"record""#, r#"{"extra":"00","record""#)
            .into_bytes(),
        good.replace(r#""Items":{"#, r#""Items":{},"Items":{"#)
            .into_bytes(),
        good.replace("}}", r#"},"Lock":{"ID":"x"}}"#).into_bytes(),
        good.replace(&hex_encode(CANARY), &hex_encode(CANARY).to_uppercase())
            .into_bytes(),
        good.replace(&hex_encode(CANARY), "abc").into_bytes(),
        good.replace(&hex_encode(CANARY), "zz").into_bytes(),
        good.replace(&hex_encode(CANARY), &"00".repeat(MAX_RECORD_BYTES + 1))
            .into_bytes(),
        {
            let mut body = good.clone().into_bytes();
            body.pop();
            body.extend(vec![b' '; MAX_REPLY_BYTES]);
            body.push(b'}');
            body
        },
    ];
    // Sanity: the uncorrupted reply is accepted.
    let fake = Fake::new();
    let vars = Variables::new(NS, &fake).expect("namespace");
    fake.fault(Fault::Reply(200, good.clone().into_bytes()));
    let (got, _) = found(vars.get("k").expect("good"));
    assert_eq!(got, CANARY);
    let null_lock = good.replace("}}", r#"},"Lock":null}"#);
    fake.fault(Fault::Reply(200, null_lock.into_bytes()));
    assert!(vars.get("k").is_ok());

    for body in corrupt {
        fake.fault(Fault::Reply(200, body.clone()));
        let read = vars.get("k");
        assert_eq!(read, Err(ReadError::Unavailable));
        fake.fault(Fault::Reply(200, body));
        let write = vars.create("k", CANARY);
        assert_eq!(write, Err(WriteError::Ambiguous));
        assert_no_canary(&format!("{read:?} {write:?}"));
    }
}

#[test]
fn mismatched_record_or_non_increasing_index_is_ambiguous() {
    let fake = Fake::new();
    let vars = Variables::new(NS, &fake).expect("namespace");
    fake.fault(Fault::Mutate(|v| v["Items"]["record"] = json!("00")));
    assert_eq!(vars.create("k", b"x"), Err(WriteError::Ambiguous));
    let (_, r1) = found(vars.get("k").expect("get"));
    fake.fault(Fault::Mutate(|v| v["ModifyIndex"] = json!(101)));
    assert_eq!(vars.update("k", b"y", &r1), Err(WriteError::Ambiguous));
    let (_, r2) = found(vars.get("k").expect("get"));
    fake.fault(Fault::Mutate(|v| v["ModifyIndex"] = json!(100)));
    assert_eq!(vars.update("k", b"z", &r2), Err(WriteError::Ambiguous));
    assert_eq!(fake.count(), 5);
}

#[test]
fn acl_loss_and_other_statuses() {
    let fake = Fake::new();
    let vars = Variables::new(NS, &fake).expect("namespace");
    let r1 = vars.create("k", CANARY).expect("create");
    for status in [401, 403, 500, 503, 201, 204, 301, 307] {
        let denial = format!("Permission denied {}", String::from_utf8_lossy(CANARY));
        fake.fault(Fault::Reply(status, denial.clone().into_bytes()));
        let read = vars.get("k");
        assert_eq!(read, Err(ReadError::Unavailable), "{status}");
        fake.fault(Fault::Reply(status, denial.into_bytes()));
        let write = vars.create("j", CANARY);
        assert_eq!(write, Err(WriteError::Ambiguous), "{status}");
        assert_no_canary(&format!("{read:?} {write:?}"));
    }
    fake.fault(Fault::Reply(403, Vec::new()));
    assert_eq!(vars.update("k", b"y", &r1), Err(WriteError::Ambiguous));
    assert_eq!(fake.count(), 1 + 8 * 2 + 1);
}

#[test]
fn missing_key_is_unverified() {
    let fake = Fake::new();
    let vars = Variables::new(NS, &fake).expect("namespace");
    assert_eq!(vars.get("never"), Ok(Observation::MissingUnverified));
    fake.fault(Fault::Timeout);
    assert_eq!(vars.get("never"), Err(ReadError::Unavailable));
    assert_eq!(fake.count(), 2);
}

#[test]
fn lost_reply_after_applied_update_then_readback() {
    let fake = Fake::new();
    let vars = Variables::new(NS, &fake).expect("namespace");
    let r1 = vars.create("k", b"one").expect("create");

    fake.fault(Fault::LoseReplyAfterApply);
    assert_eq!(vars.update("k", b"two", &r1), Err(WriteError::Ambiguous));
    assert_eq!(fake.count(), 2);

    let (got, r2) = found(vars.get("k").expect("readback"));
    assert_eq!(got, b"two");
    assert_ne!(r2, r1);
    let r3 = vars.update("k", b"three", &r2).expect("update");
    assert_ne!(r3, r2);

    // Timeout before applying: ambiguous, and readback shows no change.
    fake.fault(Fault::Timeout);
    assert_eq!(vars.update("k", b"four", &r3), Err(WriteError::Ambiguous));
    let (got, r) = found(vars.get("k").expect("readback"));
    assert_eq!((got.as_slice(), r), (&b"three"[..], r3.clone()));
    // The caller can explicitly retry the identical conditional request.
    vars.update("k", b"four", &r3).expect("retry");

    fake.fault(Fault::LoseReplyAfterApply);
    assert_eq!(vars.create("n", b"new"), Err(WriteError::Ambiguous));
    let (got, _) = found(vars.get("n").expect("readback"));
    assert_eq!(got, b"new");
    assert_eq!(fake.count(), 9);
}

#[test]
fn hex_is_canonical() {
    let all: Vec<u8> = (0..=255).collect();
    let text = hex_encode(&all);
    assert_eq!(&text[..6], "000102");
    assert_eq!(&text[text.len() - 4..], "feff");
    assert_eq!(hex_decode(&text).as_deref(), Some(&all[..]));
    assert_eq!(hex_decode("FF"), None);
}
