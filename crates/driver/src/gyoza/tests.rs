use std::collections::VecDeque;

use super::*;

const RUN: &str = "0123456789abcdef0123456789abcdef";
const FULL: &str = "drbd-csi-scratch/0123456789abcdef0123456789abcdef/vol/a-1";
const KEY: &str = "vol/a-1";

type Reply = Result<(u16, Vec<u8>), Unavailable>;

#[derive(Default)]
struct Script {
    steps: VecDeque<(String, String, String, Reply)>,
}

impl Script {
    fn expect(mut self, method: &str, path: &str, body: &str, reply: Reply) -> Self {
        self.steps
            .push_back((method.into(), path.into(), body.into(), reply));
        self
    }
}

impl Transport for Script {
    fn send(
        &mut self,
        method: &str,
        path: &str,
        body: &[u8],
    ) -> Result<(u16, Vec<u8>), Unavailable> {
        let (m, p, b, reply) = self.steps.pop_front().expect("unexpected I/O");
        assert_eq!((m.as_str(), p.as_str()), (method, path));
        assert_eq!(b.as_bytes(), body);
        reply
    }
}

fn kv(script: Script) -> Kv<Script> {
    Kv::new(RUN, script).expect("run")
}

fn done(kv: &Kv<Script>) {
    assert!(kv.transport.steps.is_empty(), "unused script steps");
}

fn enc(bytes: &[u8]) -> String {
    let mut raw = vec![1];
    raw.extend_from_slice(bytes);
    STANDARD.encode(raw)
}

fn entry(flags: u64, value: Option<&str>, create: u64, modify: u64) -> String {
    let value = value.map_or("null".to_owned(), |v| format!("\"{v}\""));
    format!(
        r#"{{"LockIndex":0,"Key":"{FULL}","Flags":{flags},"Value":{value},"CreateIndex":{create},"ModifyIndex":{modify}}}"#
    )
}

fn ok_txn(flags: u64, value: &str, create: u64, modify: u64) -> Reply {
    let body = format!(
        r#"{{"Results":[{{"KV":{}}},{{"KV":{}}}],"Errors":null}}"#,
        entry(flags, None, create, modify),
        entry(flags, Some(value), create, modify)
    );
    Ok((200, body.into_bytes()))
}

fn reply(status: u16, body: &str) -> Reply {
    Ok((status, body.as_bytes().to_vec()))
}

fn put_body(idx: u64, value: &str) -> String {
    format!(
        r#"[{{"KV":{{"Verb":"cas","Key":"{FULL}","Index":{idx},"Flags":{idx},"Value":"{value}"}}}},{{"KV":{{"Verb":"get","Key":"{FULL}"}}}}]"#
    )
}

const GET: &str = "/v1/kv/drbd-csi-scratch/0123456789abcdef0123456789abcdef/vol/a-1?consistent";

fn stale() -> String {
    format!(
        r#"{{"Results":null,"Errors":[{{"OpIndex":0,"What":"failed to set key \"{FULL}\", index is stale"}}]}}"#
    )
}

fn ver(create: u64, modify: u64) -> Version {
    Version {
        key: FULL.into(),
        create,
        modify,
    }
}

const WAIT5: &str =
    "/v1/kv/drbd-csi-scratch/0123456789abcdef0123456789abcdef/vol/a-1?consistent&index=5&wait=1s";

fn one(flags: u64, payload: &[u8], create: u64, modify: u64) -> Reply {
    let e = enc(payload);
    reply(
        200,
        &format!("[{}]", entry(flags, Some(&e), create, modify)),
    )
}

/// Observes `b"x"` at create 3, modify 5, then runs one wait with `rest`.
fn watch(rest: Vec<Reply>) -> (Kv<Script>, Wake) {
    let mut s = Script::default().expect("GET", GET, "", one(3, b"x", 3, 5));
    for (i, r) in rest.into_iter().enumerate() {
        s = s.expect("GET", if i == 0 { WAIT5 } else { GET }, "", r);
    }
    let mut kv = kv(s);
    let obs = kv.observe(KEY).expect("observe");
    assert_eq!(obs.bytes(), b"x");
    let w = kv.wait(KEY, obs).expect("wait");
    done(&kv);
    (kv, w)
}

#[test]
fn wait_unchanged_returns_observation() {
    let (_, w) = watch(vec![one(3, b"x", 3, 5)]);
    let Wake::Unchanged(o) = w else {
        panic!("{w:?}")
    };
    assert_eq!(o.bytes(), b"x");
}

#[test]
fn wait_changed_confirms_with_second_get() {
    let (_, w) = watch(vec![one(5, b"y", 3, 7), one(5, b"y", 3, 7)]);
    let Wake::Changed(o) = w else { panic!("{w:?}") };
    assert_eq!(o.bytes(), b"y");
    // Newer coalesced write in the confirmation is accepted.
    let (_, w) = watch(vec![one(5, b"y", 3, 7), one(7, b"z", 3, 9)]);
    let Wake::Changed(o) = w else { panic!("{w:?}") };
    assert_eq!(o.bytes(), b"z");
}

#[test]
fn wait_changed_then_waits_again_at_new_index() {
    let wait7 = "/v1/kv/drbd-csi-scratch/0123456789abcdef0123456789abcdef/vol/a-1?consistent&index=7&wait=1s";
    let mut kv = kv(Script::default()
        .expect("GET", GET, "", one(3, b"x", 3, 5))
        .expect("GET", WAIT5, "", one(5, b"y", 3, 7))
        .expect("GET", GET, "", one(5, b"y", 3, 7))
        .expect("GET", wait7, "", one(5, b"y", 3, 7)));
    let o = kv.observe(KEY).expect("observe");
    let Ok(Wake::Changed(o)) = kv.wait(KEY, o) else {
        panic!()
    };
    assert!(matches!(kv.wait(KEY, o), Ok(Wake::Unchanged(_))));
    done(&kv);
}

#[test]
fn wait_gap_resnapshots_once() {
    let cases: Vec<Vec<Reply>> = vec![
        // Reversal, even though the fresh snapshot looks fine.
        vec![one(0, b"x", 3, 3), one(3, b"x", 3, 5)],
        // Recreated key.
        vec![one(0, b"x", 9, 9), one(0, b"x", 9, 9)],
        // A repeated index with a different predecessor is inconsistent.
        vec![one(4, b"x", 3, 5), one(3, b"x", 3, 5)],
        // A later CAS cannot have skipped backwards over the prior write.
        vec![one(3, b"y", 3, 7), one(5, b"y", 3, 7)],
        // Same modify, different payload.
        vec![one(3, b"q", 3, 5), one(3, b"x", 3, 5)],
        // Interrupted / dropped.
        vec![Err(Unavailable), one(3, b"x", 3, 5)],
        // Bad status, hidden key, malformed, oversized, empty, wrong key.
        vec![reply(500, ""), Err(Unavailable)],
        vec![reply(404, ""), one(3, b"x", 3, 5)],
        vec![reply(200, "{"), one(3, b"x", 3, 5)],
        vec![reply(200, &" ".repeat(MAX_BODY + 1)), one(3, b"x", 3, 5)],
        vec![reply(200, "[]"), one(3, b"x", 3, 5)],
        vec![
            reply(
                200,
                &format!(
                    "[{}]",
                    entry(3, Some(&enc(b"x")), 3, 5).replace("a-1", "a-2")
                ),
            ),
            one(3, b"x", 3, 5),
        ],
    ];
    for rest in cases {
        let (_, w) = watch(rest);
        assert!(matches!(w, Wake::Gap), "{w:?}");
    }
}

#[test]
fn wait_dirty_confirmation_failures_are_gaps_without_third_call() {
    let cases: Vec<Vec<Reply>> = vec![
        vec![one(5, b"y", 3, 7), Err(Unavailable)],
        vec![one(5, b"y", 3, 7), reply(404, "")],
        // Confirmation changed the predecessor or skipped the wake.
        vec![one(5, b"y", 3, 7), one(6, b"y", 3, 7)],
        vec![one(5, b"y", 3, 7), one(5, b"z", 3, 9)],
        // Behind the wake.
        vec![one(5, b"y", 3, 7), one(3, b"x", 3, 5)],
        // Same modify, different bytes.
        vec![one(5, b"y", 3, 7), one(5, b"w", 3, 7)],
        // Recreated.
        vec![one(5, b"y", 3, 7), one(0, b"y", 8, 8)],
    ];
    for rest in cases {
        let (_, w) = watch(rest);
        assert!(matches!(w, Wake::Gap), "{w:?}");
    }
}

#[test]
fn wait_rejects_foreign_prior_before_io() {
    let mut kv = kv(Script::default().expect("GET", GET, "", one(3, b"x", 3, 5)));
    let o = kv.observe(KEY).expect("observe");
    assert_eq!(kv.wait("vol/a-2", o).err(), Some(Error::Invalid));
    let mut other = Kv::new("fedcba9876543210fedcba9876543210", Script::default()).expect("run");
    let foreign = Observation {
        predecessor: 3,
        version: ver(3, 5),
        bytes: b"x".to_vec(),
    };
    assert_eq!(other.wait(KEY, foreign).err(), Some(Error::Invalid));
    assert_eq!(
        kv.wait(
            "Bad",
            Observation {
                predecessor: 3,
                version: ver(3, 5),
                bytes: vec![]
            }
        )
        .err(),
        Some(Error::Invalid)
    );
    done(&kv);
    assert!(other.transport.steps.is_empty());
}

#[test]
fn observation_debug_hides_values() {
    let o = Observation {
        predecessor: 3,
        version: ver(3, 5),
        bytes: b"secret".to_vec(),
    };
    let debug = format!("{o:?}");
    let s = format!("{debug} {:?}", Wake::Changed(o));
    assert!(!s.contains("secret") && !s.contains('5'), "{s}");
}

#[test]
fn rejects_bad_runs() {
    for run in [
        "",
        "0123456789abcdef0123456789abcde",
        "0123456789abcdef0123456789abcdef0",
        "0123456789ABCDEF0123456789abcdef",
        "0123456789abcdeg0123456789abcdef",
        "00000000000000000000000000000000",
    ] {
        assert_eq!(
            Kv::new(run, Script::default()).err(),
            Some(Error::Invalid),
            "{run}"
        );
    }
}

#[test]
fn rejects_bad_keys_before_io() {
    let mut kv = kv(Script::default());
    let long = "a".repeat(129);
    for key in [
        "",
        "/a",
        "a/",
        "a//b",
        "A",
        "a_b",
        "a.b",
        "a b",
        "é",
        long.as_str(),
    ] {
        assert_eq!(kv.get(key).err(), Some(Error::Invalid));
        assert_eq!(kv.create(key, b"x").err(), Some(Error::Invalid));
        assert_eq!(kv.update(key, b"x", &ver(1, 1)).err(), Some(Error::Invalid));
    }
    assert!(kv.full(&"a".repeat(128)).is_ok());
}

#[test]
fn create_read_update_identical_bytes() {
    let v = enc(b"hello");
    let script = Script::default()
        .expect("PUT", "/v1/txn", &put_body(0, &v), ok_txn(0, &v, 7, 7))
        .expect(
            "GET",
            GET,
            "",
            reply(200, &format!("[{}]", entry(0, Some(&v), 7, 7))),
        )
        .expect("PUT", "/v1/txn", &put_body(7, &v), ok_txn(7, &v, 7, 9))
        .expect(
            "GET",
            GET,
            "",
            reply(200, &format!("[{}]", entry(7, Some(&v), 7, 9))),
        );
    let mut kv = kv(script);
    let v1 = kv.create(KEY, b"hello").unwrap();
    assert_eq!(v1, ver(7, 7));
    assert_eq!(kv.get(KEY).unwrap(), (b"hello".to_vec(), ver(7, 7)));
    let v2 = kv.update(KEY, b"hello", &v1).unwrap();
    assert_eq!(v2, ver(7, 9));
    assert_eq!(kv.get(KEY).unwrap(), (b"hello".to_vec(), ver(7, 9)));
    done(&kv);
}

#[test]
fn max_binary_value() {
    let bytes: Vec<u8> = (0..MAX_VALUE).map(|i| (i % 256) as u8).collect();
    let v = enc(&bytes);
    let script = Script::default()
        .expect("PUT", "/v1/txn", &put_body(0, &v), ok_txn(0, &v, 3, 3))
        .expect(
            "GET",
            GET,
            "",
            reply(200, &format!("[{}]", entry(0, Some(&v), 3, 3))),
        );
    let mut kv = kv(script);
    assert_eq!(kv.create(KEY, &bytes).unwrap(), ver(3, 3));
    assert_eq!(kv.get(KEY).unwrap().0, bytes);
    assert_eq!(
        kv.create(KEY, &vec![0; MAX_VALUE + 1]).err(),
        Some(Error::Invalid)
    );
    done(&kv);
}

#[test]
fn empty_payload_round_trips() {
    let v = enc(b"");
    assert_eq!(v, "AQ==");
    let script = Script::default().expect(
        "GET",
        GET,
        "",
        reply(200, &format!("[{}]", entry(0, Some(&v), 3, 3))),
    );
    let mut kv = kv(script);
    assert_eq!(kv.get(KEY).unwrap(), (vec![], ver(3, 3)));
}

#[test]
fn stale_conflict_is_exact() {
    let v = enc(b"x");
    let wrong_what = stale().replace("is stale", "was stale");
    let with_results = stale().replace(r#""Results":null"#, r#""Results":[]"#);
    let script = Script::default()
        .expect("PUT", "/v1/txn", &put_body(5, &v), reply(409, &stale()))
        .expect("PUT", "/v1/txn", &put_body(5, &v), reply(409, &wrong_what))
        .expect(
            "PUT",
            "/v1/txn",
            &put_body(5, &v),
            reply(409, &with_results),
        )
        .expect("PUT", "/v1/txn", &put_body(5, &v), reply(200, &stale()))
        .expect("PUT", "/v1/txn", &put_body(5, &v), reply(500, ""));
    let mut kv = kv(script);
    assert_eq!(
        kv.update(KEY, b"x", &ver(2, 5)).err(),
        Some(Error::Conflict)
    );
    for _ in 0..4 {
        assert_eq!(
            kv.update(KEY, b"x", &ver(2, 5)).err(),
            Some(Error::Ambiguous)
        );
    }
    done(&kv);
}

#[test]
fn lost_reply_then_readback() {
    let v = enc(b"data");
    let script = Script::default()
        .expect("PUT", "/v1/txn", &put_body(0, &v), Err(Unavailable))
        .expect(
            "GET",
            GET,
            "",
            reply(200, &format!("[{}]", entry(0, Some(&v), 4, 4))),
        );
    let mut kv = kv(script);
    assert_eq!(kv.create(KEY, b"data").err(), Some(Error::Ambiguous));
    assert_eq!(kv.get(KEY).unwrap(), (b"data".to_vec(), ver(4, 4)));
    done(&kv);
}

#[test]
fn bad_write_shapes_are_ambiguous() {
    let v = enc(b"x");
    let e = |f, val: Option<&str>, c, m| entry(f, val, c, m);
    let txn = |a: String, b: String| {
        format!(r#"{{"Results":[{{"KV":{a}}},{{"KV":{b}}}],"Errors":null}}"#)
    };
    let good_cas = e(5, None, 2, 8);
    let good_get = e(5, Some(&v), 2, 8);
    let bodies = [
        // unchanged flags
        txn(e(0, None, 2, 8), e(0, Some(&v), 2, 8)),
        // modify not advanced
        txn(e(5, None, 2, 5), e(5, Some(&v), 2, 5)),
        // recreated key
        txn(e(5, None, 6, 8), e(5, Some(&v), 6, 8)),
        // mismatched metadata
        txn(good_cas.clone(), e(5, Some(&v), 2, 9)),
        // CAS value echoed
        txn(e(5, Some(&v), 2, 8), good_get.clone()),
        // readback value differs (ACL filtering, other writer)
        txn(good_cas.clone(), e(5, Some(&enc(b"y")), 2, 8)),
        txn(good_cas.clone(), e(5, None, 2, 8)),
        // wrong key
        txn(good_cas.clone(), good_get.replace("vol/a-1", "vol/a-2")),
        // lock index
        txn(
            good_cas.clone(),
            good_get.replace(r#""LockIndex":0"#, r#""LockIndex":1"#),
        ),
        // session present, even null
        txn(
            good_cas.clone(),
            good_get.replace('}', r#","Session":"s"}"#),
        ),
        txn(
            good_cas.clone(),
            good_get.replace('}', r#","Session":null}"#),
        ),
        // duplicate field
        txn(good_cas.clone(), good_get.replace('}', r#","Flags":5}"#)),
        // unknown field
        txn(good_cas.clone(), good_get.replace('}', r#","Extra":1}"#)),
        // missing field
        txn(good_cas.clone(), good_get.replace(r#""LockIndex":0,"#, "")),
        // null for a number
        txn(
            good_cas.clone(),
            good_get.replace(r#""Flags":5"#, r#""Flags":null"#),
        ),
        // array as object
        txn(good_cas.clone(), format!(r#"[0,"{FULL}",5,"{v}",2,8]"#)),
        // only one result, three results, null record
        format!(r#"{{"Results":[{{"KV":{good_cas}}}],"Errors":null}}"#),
        format!(
            r#"{{"Results":[{{"KV":{good_cas}}},{{"KV":{good_get}}},{{"KV":{good_get}}}],"Errors":null}}"#
        ),
        format!(r#"{{"Results":[{{"KV":{good_cas}}},{{"KV":null}}],"Errors":null}}"#),
        format!(r#"{{"Results":[{{"KV":{good_cas}}},null],"Errors":null}}"#),
        // errors alongside results, missing errors, null results
        format!(r#"{{"Results":[{{"KV":{good_cas}}},{{"KV":{good_get}}}],"Errors":[]}}"#),
        format!(r#"{{"Results":[{{"KV":{good_cas}}},{{"KV":{good_get}}}]}}"#),
        r#"{"Results":null,"Errors":null}"#.to_owned(),
        "not json".to_owned(),
    ];
    let mut script = Script::default();
    for b in &bodies {
        script = script.expect("PUT", "/v1/txn", &put_body(5, &v), reply(200, b));
    }
    let mut kv = kv(script);
    for (i, _) in bodies.iter().enumerate() {
        assert_eq!(
            kv.update(KEY, b"x", &ver(2, 5)).err(),
            Some(Error::Ambiguous),
            "case {i}"
        );
    }
    done(&kv);
    // Control: the good shape is accepted.
    let script = Script::default().expect(
        "PUT",
        "/v1/txn",
        &put_body(5, &v),
        reply(200, &txn(good_cas, good_get)),
    );
    assert_eq!(
        super::tests::kv(script)
            .update(KEY, b"x", &ver(2, 5))
            .unwrap(),
        ver(2, 8)
    );
}

#[test]
fn create_requires_fresh_indices() {
    let v = enc(b"x");
    let script = Script::default()
        .expect("PUT", "/v1/txn", &put_body(0, &v), ok_txn(0, &v, 3, 4))
        .expect("PUT", "/v1/txn", &put_body(0, &v), ok_txn(0, &v, 0, 0));
    let mut kv = kv(script);
    assert_eq!(kv.create(KEY, b"x").err(), Some(Error::Ambiguous));
    assert_eq!(kv.create(KEY, b"x").err(), Some(Error::Ambiguous));
    done(&kv);
}

#[test]
fn bad_read_shapes_fail() {
    let v = enc(b"x");
    let one = |s: String| format!("[{s}]");
    let raw_no_marker = STANDARD.encode(b"\x02x");
    let unpadded = enc(b"x").trim_end_matches('=').to_owned();
    let cases = [
        (404, "[]".to_owned()),
        (404, one(entry(0, Some(&v), 3, 3))),
        (200, "[]".to_owned()),
        (200, "null".to_owned()),
        (
            200,
            format!(
                "[{},{}]",
                entry(0, Some(&v), 3, 3),
                entry(0, Some(&v), 3, 3)
            ),
        ),
        (200, entry(0, Some(&v), 3, 3)),
        // flags rules
        (200, one(entry(1, Some(&v), 3, 3))),
        (200, one(entry(0, Some(&v), 3, 5))),
        (200, one(entry(5, Some(&v), 3, 5))),
        (200, one(entry(2, Some(&v), 3, 5))),
        // indices
        (200, one(entry(0, Some(&v), 0, 0))),
        (200, one(entry(0, Some(&v), 5, 3))),
        // values
        (200, one(entry(0, None, 3, 3))),
        (200, one(entry(0, Some(&raw_no_marker), 3, 3))),
        (200, one(entry(0, Some(&unpadded), 3, 3))),
        (200, one(entry(0, Some(""), 3, 3))),
        (
            200,
            one(entry(0, Some(&enc(&vec![0; MAX_VALUE + 1])), 3, 3)),
        ),
        // key, session, duplicates
        (
            200,
            one(entry(0, Some(&v), 3, 3).replace("vol/a-1", "vol/a-2")),
        ),
        (
            200,
            one(entry(0, Some(&v), 3, 3).replace('}', r#","Session":"s"}"#)),
        ),
        (
            200,
            one(entry(0, Some(&v), 3, 3).replace('}', r#","Key":"x"}"#)),
        ),
        (
            200,
            one(entry(0, Some(&v), 3, 3).replace(r#""LockIndex":0"#, r#""LockIndex":2"#)),
        ),
        (200, "[null]".to_owned()),
    ];
    let mut script = Script::default().expect("GET", GET, "", Err(Unavailable));
    for (s, b) in &cases {
        script = script.expect("GET", GET, "", reply(*s, b));
    }
    let mut kv = kv(script);
    for i in 0..=cases.len() {
        assert_eq!(kv.get(KEY).err(), Some(Error::Failed), "case {i}");
    }
    done(&kv);
    // Control: flags inside [create, modify) are accepted.
    let script =
        Script::default().expect("GET", GET, "", reply(200, &one(entry(3, Some(&v), 3, 5))));
    assert_eq!(super::tests::kv(script).get(KEY).unwrap().1, ver(3, 5));
}

#[test]
fn foreign_or_bad_revision_rejected_before_io() {
    let mut kv = kv(Script::default());
    let other = Version {
        key: "drbd-csi-scratch/fedcba9876543210fedcba9876543210/vol/a-1".into(),
        create: 2,
        modify: 3,
    };
    assert_eq!(kv.update(KEY, b"x", &other).err(), Some(Error::Invalid));
    assert_eq!(
        kv.update("vol/a-2", b"x", &ver(2, 3)).err(),
        Some(Error::Invalid)
    );
    assert_eq!(kv.update(KEY, b"x", &ver(0, 3)).err(), Some(Error::Invalid));
    assert_eq!(kv.update(KEY, b"x", &ver(4, 3)).err(), Some(Error::Invalid));
}

#[test]
fn oversize_responses_rejected() {
    let v = enc(b"x");
    let mut big = format!("[{}]", entry(0, Some(&v), 3, 3));
    big.push_str(&" ".repeat(MAX_BODY + 1 - big.len()));
    let script = Script::default()
        .expect("GET", GET, "", reply(200, &big))
        .expect(
            "PUT",
            "/v1/txn",
            &put_body(0, &v),
            reply(200, &" ".repeat(MAX_BODY + 1)),
        );
    let mut kv = kv(script);
    assert_eq!(kv.get(KEY).err(), Some(Error::Failed));
    assert_eq!(kv.create(KEY, b"x").err(), Some(Error::Ambiguous));
    done(&kv);
}

const SID: &str = "5f2b1c3d-0a4e-4b6f-8c9d-1e2f3a4b5c6d";
const LOCK: &str = "drbd-csi-scratch/0123456789abcdef0123456789abcdef/_owner";

fn held_body(idx: u64, value: &str) -> String {
    format!(
        r#"[{{"KV":{{"Verb":"check-session","Key":"{LOCK}","Session":"{SID}"}}}},{}"#,
        &put_body(idx, value)[1..]
    )
}

fn lock_entry(
    key: &str,
    session: &str,
    lock: u64,
    flags: u64,
    value: &str,
    create: u64,
    modify: u64,
) -> String {
    format!(
        r#"{{"LockIndex":{lock},"Key":"{key}","Flags":{flags},"Value":{value},"Session":"{session}","CreateIndex":{create},"ModifyIndex":{modify}}}"#
    )
}

fn good_lock() -> String {
    lock_entry(LOCK, SID, 1, 0, "null", 4, 4)
}

fn held_txn(first: &str, cas: &str, get: &str) -> Reply {
    reply(
        200,
        &format!(r#"{{"Results":[{{"KV":{first}}},{{"KV":{cas}}},{{"KV":{get}}}],"Errors":null}}"#),
    )
}

fn run_held(r: Reply) -> Result<Version, Error> {
    let v = enc(b"y");
    let mut kv = kv(Script::default().expect("PUT", "/v1/txn", &held_body(5, &v), r));
    let out = kv.update_held(KEY, b"y", &ver(3, 5), SID);
    done(&kv);
    out
}

#[test]
fn update_held_success_single_dispatch() {
    let v = enc(b"y");
    let got = run_held(held_txn(
        &good_lock(),
        &entry(5, None, 3, 9),
        &entry(5, Some(&v), 3, 9),
    ));
    assert_eq!(got, Ok(ver(3, 9)));
}

#[test]
fn update_held_rejects_before_io() {
    let mut kv = kv(Script::default());
    for bad in [
        "",
        "00000000-0000-0000-0000-000000000000",
        "5F2B1C3D-0A4E-4B6F-8C9D-1E2F3A4B5C6D",
        "5f2b1c3d0a4e4b6f8c9d1e2f3a4b5c6d",
        "{5f2b1c3d-0a4e-4b6f-8c9d-1e2f3a4b5c6d}",
        "5f2b1c3d-0a4e-4b6f-8c9d-1e2f3a4b5c6",
        "5f2b1c3d-0a4e-4b6f-8c9d-1e2f3a4b5c6g",
        "5f2b1c3d-0a4e-4b6f-8c9d-1e2f3a4b5c6d0",
        "5f2b1c3d\"0a4e-4b6f-8c9d-1e2f3a4b5c6d",
    ] {
        assert_eq!(
            kv.update_held(KEY, b"y", &ver(3, 5), bad).err(),
            Some(Error::Invalid)
        );
    }
    assert_eq!(
        kv.update_held("vol/a-2", b"y", &ver(3, 5), SID).err(),
        Some(Error::Invalid)
    );
    assert_eq!(
        kv.update_held("_owner", b"y", &ver(3, 5), SID).err(),
        Some(Error::Invalid)
    );
    assert_eq!(
        kv.update_held(KEY, &vec![0; MAX_VALUE + 1], &ver(3, 5), SID)
            .err(),
        Some(Error::Invalid)
    );
    assert_eq!(
        kv.update_held(KEY, b"y", &ver(0, 5), SID).err(),
        Some(Error::Invalid)
    );
    done(&kv);
}

#[test]
fn update_held_failures_are_opaque() {
    let v = enc(b"y");
    let cas = entry(5, None, 3, 9);
    let get = entry(5, Some(&v), 3, 9);
    let other = "drbd-csi-scratch/0123456789abcdef0123456789abcdef/_other";
    let sub = "6f2b1c3d-0a4e-4b6f-8c9d-1e2f3a4b5c6d";
    let with_session =
        |e: &str, s: &str| e.replacen("\"CreateIndex\"", &format!("{s},\"CreateIndex\""), 1);
    let stale_session = format!(
        r#"{{"Results":null,"Errors":[{{"OpIndex":0,"What":"session {SID} secret-detail"}}]}}"#
    );
    let cases: Vec<Reply> = vec![
        // Stale or expired session, and the record CAS conflict, are not Conflict.
        reply(409, &stale_session),
        reply(409, &stale()),
        reply(500, "raw"),
        Err(Unavailable),
        reply(200, ""),
        reply(200, "{}"),
        // Wrong lock key, substituted session, bad lock metadata.
        held_txn(&lock_entry(other, SID, 1, 0, "null", 4, 4), &cas, &get),
        held_txn(&lock_entry(FULL, SID, 1, 0, "null", 4, 4), &cas, &get),
        held_txn(&lock_entry(LOCK, sub, 1, 0, "null", 4, 4), &cas, &get),
        held_txn(&lock_entry(LOCK, SID, 0, 0, "null", 4, 4), &cas, &get),
        held_txn(&lock_entry(LOCK, SID, 1, 7, "null", 4, 4), &cas, &get),
        held_txn(&lock_entry(LOCK, SID, 1, 0, "\"AQ==\"", 4, 4), &cas, &get),
        held_txn(&lock_entry(LOCK, SID, 1, 0, "null", 0, 4), &cas, &get),
        held_txn(&lock_entry(LOCK, SID, 1, 0, "null", 5, 4), &cas, &get),
        // Lock modified at or after the new record revision.
        held_txn(&lock_entry(LOCK, SID, 1, 0, "null", 4, 9), &cas, &get),
        // Null session on the lock entry.
        held_txn(
            &good_lock().replace(&format!("\"{SID}\""), "null"),
            &cas,
            &get,
        ),
        // Wrong order and missing or extra entries.
        held_txn(&cas, &good_lock(), &get),
        held_txn(&cas, &get, &good_lock()),
        reply(
            200,
            &format!(
                r#"{{"Results":[{{"KV":{}}},{{"KV":{cas}}}],"Errors":null}}"#,
                good_lock()
            ),
        ),
        reply(
            200,
            &format!(r#"{{"Results":[{{"KV":{cas}}},{{"KV":{get}}}],"Errors":null}}"#),
        ),
        reply(
            200,
            &format!(
                r#"{{"Results":[{{"KV":{l}}},{{"KV":{cas}}},{{"KV":{get}}},{{"KV":{get}}}],"Errors":null}}"#,
                l = good_lock()
            ),
        ),
        // Session on record entries, even null.
        held_txn(
            &good_lock(),
            &with_session(&cas, &format!("\"Session\":\"{SID}\"")),
            &get,
        ),
        held_txn(
            &good_lock(),
            &cas,
            &with_session(&get, &format!("\"Session\":\"{SID}\"")),
        ),
        held_txn(&good_lock(), &cas, &with_session(&get, "\"Session\":null")),
        // Unknown and duplicate fields, contradictory record metadata.
        held_txn(&with_session(&good_lock(), "\"Extra\":1"), &cas, &get),
        held_txn(
            &with_session(&good_lock(), &format!("\"Session\":\"{SID}\"")),
            &cas,
            &get,
        ),
        held_txn(&good_lock(), &cas, &entry(5, Some(&v), 3, 10)),
        held_txn(
            &good_lock(),
            &entry(5, None, 2, 9),
            &entry(5, Some(&v), 2, 9),
        ),
        held_txn(&good_lock(), &cas, &entry(5, Some(&enc(b"z")), 3, 9)),
        reply(
            200,
            &format!(
                r#"{{"Results":[{{"KV":{l}}},{{"KV":{cas}}},{{"KV":{get}}}],"Errors":[]}}"#,
                l = good_lock()
            ),
        ),
    ];
    for r in cases {
        let err = run_held(r).unwrap_err();
        assert_eq!(err, Error::Ambiguous);
        let text = format!("{err:?}");
        assert!(
            !text.contains(SID) && !text.contains("secret") && !text.contains(&v),
            "{text}"
        );
    }
}

#[test]
fn ordinary_apis_reject_sessions() {
    let v = enc(b"x");
    let rec = entry(0, Some(&v), 3, 3);
    let sess = rec.replacen(
        "\"CreateIndex\"",
        &format!("\"Session\":\"{SID}\",\"CreateIndex\""),
        1,
    );
    let null = rec.replacen("\"CreateIndex\"", "\"Session\":null,\"CreateIndex\"", 1);
    let cas = entry(0, None, 3, 3).replacen(
        "\"CreateIndex\"",
        &format!("\"Session\":\"{SID}\",\"CreateIndex\""),
        1,
    );
    let script = Script::default()
        .expect("GET", GET, "", reply(200, &format!("[{sess}]")))
        .expect("GET", GET, "", reply(200, &format!("[{null}]")))
        .expect(
            "PUT",
            "/v1/txn",
            &put_body(0, &v),
            reply(
                200,
                &format!(r#"{{"Results":[{{"KV":{cas}}},{{"KV":{rec}}}],"Errors":null}}"#),
            ),
        );
    let mut kv = kv(script);
    assert_eq!(kv.get(KEY).err(), Some(Error::Failed));
    assert_eq!(kv.get(KEY).err(), Some(Error::Failed));
    assert_eq!(kv.create(KEY, b"x").err(), Some(Error::Ambiguous));
    done(&kv);
}

#[test]
fn debug_is_redacted() {
    let secret = b"top-secret-payload";
    let v = enc(secret);
    let script = Script::default().expect(
        "PUT",
        "/v1/txn",
        &put_body(0, &v),
        reply(500, "raw backend error top-secret-payload"),
    );
    let mut kv = kv(script);
    let err = kv.create(KEY, secret).unwrap_err();
    for text in [
        format!("{err:?}"),
        format!("{kv:?}"),
        format!("{:?}", ver(1, 1)),
    ] {
        assert!(
            !text.contains("top-secret") && !text.contains(&v) && !text.contains("raw"),
            "{text}"
        );
    }
}

/// Issue #14 (docs/design/gyoza-access.md): a valid prior is observed, then
/// the caller's ACL selectively loses key read on `_owner`, write on the
/// record, or read on the record. Denied held writes are ambiguous (never a
/// stale conflict, never retried); a denied ordinary read is a failure.
#[test]
fn selective_acl_loss_after_valid_prior() {
    let v = enc(b"y");
    let body = held_body(5, &v);
    let denied = |op: u32| {
        reply(
            409,
            &format!(
                r#"{{"Results":null,"Errors":[{{"OpIndex":{op},"What":"Permission denied"}}]}}"#
            ),
        )
    };
    let cas = entry(5, None, 3, 9);
    let get = entry(5, Some(&v), 3, 9);
    let denials = vec![
        denied(0),
        denied(1),
        reply(403, "Permission denied: token secret lacks key:write"),
        // List/read filtering under the ACL drops the lock or the result.
        reply(
            200,
            &format!(r#"{{"Results":[{{"KV":{cas}}},{{"KV":{get}}}],"Errors":null}}"#),
        ),
        reply(
            200,
            &format!(
                r#"{{"Results":[{{"KV":{l}}},{{"KV":{cas}}}],"Errors":null}}"#,
                l = good_lock()
            ),
        ),
    ];
    let n = denials.len();
    let mut script = Script::default().expect("GET", GET, "", one(3, b"x", 3, 5));
    for r in denials {
        script = script.expect("PUT", "/v1/txn", &body, r);
    }
    script = script.expect("GET", GET, "", reply(403, "Permission denied secret"));
    let mut kv = kv(script);
    let prior = kv.observe(KEY).expect("observe");
    assert_eq!(prior.bytes(), b"x");
    for i in 0..n {
        let err = kv.update_held(KEY, b"y", &ver(3, 5), SID).unwrap_err();
        assert_eq!(err, Error::Ambiguous, "case {i}");
        let text = format!("{err:?}");
        assert!(
            !text.contains(SID)
                && !text.contains("secret")
                && !text.contains(&v)
                && !text.contains("ermission"),
            "{text}"
        );
    }
    let err = kv.get(KEY).unwrap_err();
    assert_eq!(err, Error::Failed);
    assert!(!format!("{err:?}").contains("ermission"));
    done(&kv);
}
