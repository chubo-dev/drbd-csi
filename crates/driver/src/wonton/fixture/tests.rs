use std::collections::BTreeMap;
use std::sync::Mutex;

use drbd_csi_store::{
    Cursor, ListError, Lookup, Revision, StateStore, Unavailable, WatchError, WatchToken,
    WriteError, conformance,
};

use super::super::{
    Method, Reply, Request, SCRATCH_PREFIX, Transport, TransportFailure, Variables,
    encode_revision, hex_encode,
};
use super::{EPOCH_KEY, FixtureError, FixtureStore, MAX_FIXTURE_SLOTS};

mod allocate;
mod continuation;
mod holds;
mod restart;

const NS: &str = "fixture-ns";
const EPOCH: [u8; 16] = *b"epoch-0123456789";
const ID: [u8; 16] = *b"fixture-id-00001";

#[derive(Clone)]
struct Var {
    create: u64,
    modify: u64,
    hex: String,
}

#[derive(Default)]
struct Inner {
    vars: BTreeMap<String, Var>,
    index: u64,
    puts: Vec<String>,
    /// Apply the next PUT, then lose its reply.
    lose_put_reply: bool,
    /// Answer every request with this status.
    status: Option<u16>,
    /// Answer requests for these full paths with this status.
    deny: BTreeMap<String, u16>,
    /// GET requests per full path.
    gets: BTreeMap<String, usize>,
}

#[derive(Default)]
struct Fake(Mutex<Inner>);

fn body(path: &str, v: &Var) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "Namespace": NS,
        "Path": path,
        "CreateIndex": v.create,
        "ModifyIndex": v.modify,
        "Items": { "record": v.hex },
    }))
    .unwrap()
}

impl Transport for Fake {
    fn send(&self, request: &Request) -> Result<Reply, TransportFailure> {
        let mut s = self.0.lock().unwrap();
        assert_eq!(request.query()[0], ("namespace", NS.to_owned()));
        let path = request.path().strip_prefix("/v1/var/").unwrap().to_owned();
        if let Some(status) = s.status {
            return Ok(Reply::new(status, Vec::new()));
        }
        if request.method() == Method::Get {
            *s.gets.entry(path.clone()).or_default() += 1;
        }
        if let Some(&status) = s.deny.get(&path) {
            return Ok(Reply::new(status, Vec::new()));
        }
        match request.method() {
            Method::Get => Ok(match s.vars.get(&path) {
                Some(v) => Reply::new(200, body(&path, v)),
                None => Reply::new(404, Vec::new()),
            }),
            Method::Put => {
                let cas = request.query()[1].1.clone();
                s.puts.push(cas.clone());
                let cas: u64 = cas.parse().unwrap();
                let sent: serde_json::Value =
                    serde_json::from_slice(request.body().unwrap()).unwrap();
                let hex = sent["Items"]["record"].as_str().unwrap().to_owned();
                let Some(current) = s.vars.get(&path).cloned() else {
                    return Ok(Reply::new(409, Vec::new()));
                };
                if current.modify != cas {
                    return Ok(Reply::new(409, Vec::new()));
                }
                s.index += 1;
                let v = Var {
                    create: current.create,
                    modify: s.index,
                    hex,
                };
                s.vars.insert(path.clone(), v.clone());
                if std::mem::take(&mut s.lose_put_reply) {
                    return Err(TransportFailure);
                }
                Ok(Reply::new(200, body(&path, &v)))
            }
        }
    }
}

fn full(key: &str) -> String {
    format!("{SCRATCH_PREFIX}/{key}")
}

impl Fake {
    fn seed(&self, key: &str, bytes: &[u8]) -> Revision {
        let mut s = self.0.lock().unwrap();
        s.index += 1;
        let index = s.index;
        s.vars.insert(
            full(key),
            Var {
                create: index,
                modify: index,
                hex: hex_encode(bytes),
            },
        );
        encode_revision(NS, &full(key), index.try_into().unwrap())
    }

    fn with(&self, key: &str, edit: impl FnOnce(&mut Var)) {
        edit(self.0.lock().unwrap().vars.get_mut(&full(key)).unwrap());
    }
}

/// A freshly provisioned namespace: epoch plus empty slots.
fn provision(keys: &[String]) -> (&'static Variables<Fake>, Revision, Vec<(String, Revision)>) {
    let fake = Fake::default();
    // Unrelated history first so slot indexes are not trivially small.
    fake.seed("noise", b"n");
    let epoch = fake.seed(EPOCH_KEY, &EPOCH);
    let slots = keys
        .iter()
        .map(|k| (k.clone(), fake.seed(k, b"")))
        .collect();
    let vars = Box::leak(Box::new(Variables::new(NS, fake).unwrap()));
    (vars, epoch, slots)
}

fn store(keys: &[&str]) -> (FixtureStore<'static, Fake>, &'static Fake) {
    let keys: Vec<String> = keys.iter().map(|k| (*k).to_owned()).collect();
    let (vars, epoch, slots) = provision(&keys);
    let s = FixtureStore::new(vars, EPOCH, epoch, ID, slots).unwrap();
    (s, vars.transport())
}

fn conformance_keys(prefix: &str) -> Vec<String> {
    let mut keys: Vec<String> = ["a", "b", "missing", "over", "big"]
        .iter()
        .map(|k| format!("{prefix}{k}"))
        .collect();
    keys.extend((0..2 * drbd_csi_store::MAX_PAGE_ITEMS + 1).map(|i| format!("{prefix}k{i:05}")));
    keys.push(format!("{}-outside", prefix.trim_end_matches('/')));
    keys
}

#[test]
fn unmodified_shared_suite_passes() {
    let prefix = "fx/";
    conformance::run_all(
        || {
            let (vars, epoch, slots) = provision(&conformance_keys(prefix));
            FixtureStore::new(vars, EPOCH, epoch, ID, slots).unwrap()
        },
        prefix,
    );
}

#[test]
fn never_sends_cas_zero_and_never_retries() {
    let (s, fake) = store(&["a"]);
    let r1 = s.create("a", b"one").unwrap();
    assert_eq!(s.create("a", b"two"), Err(WriteError::Conflict));
    s.update("a", b"two", &r1).unwrap();
    assert_eq!(s.update("a", b"late", &r1), Err(WriteError::Conflict));
    let puts = fake.0.lock().unwrap().puts.clone();
    assert_eq!(puts.len(), 2);
    assert!(puts.iter().all(|c| c != "0"));
}

#[test]
fn constructor_rejects_bad_manifests() {
    let (vars, epoch, slots) = provision(&["a".to_owned()]);
    let new = |id, epoch: &Revision, slots: Vec<(String, Revision)>| {
        FixtureStore::new(vars, EPOCH, epoch.clone(), id, slots).map(|_| ())
    };
    assert_eq!(
        new([0; 16], &epoch, slots.clone()),
        Err(FixtureError::ZeroFixtureId)
    );
    assert_eq!(
        new(ID, &slots[0].1, slots.clone()),
        Err(FixtureError::EpochScope)
    );
    assert_eq!(new(ID, &epoch, Vec::new()), Err(FixtureError::SlotCount));
    let many = (0..=MAX_FIXTURE_SLOTS)
        .map(|i| (format!("k{i}"), slots[0].1.clone()))
        .collect();
    assert_eq!(new(ID, &epoch, many), Err(FixtureError::SlotCount));
    let dup = vec![slots[0].clone(), slots[0].clone()];
    assert_eq!(new(ID, &epoch, dup), Err(FixtureError::InvalidKey));
    let meta = vec![(EPOCH_KEY.to_owned(), epoch.clone())];
    assert_eq!(new(ID, &epoch, meta), Err(FixtureError::InvalidKey));
    let bad = vec![("Bad/Key".to_owned(), slots[0].1.clone())];
    assert_eq!(new(ID, &epoch, bad), Err(FixtureError::InvalidKey));
    let wrong = vec![("b".to_owned(), slots[0].1.clone())];
    assert_eq!(new(ID, &epoch, wrong), Err(FixtureError::SlotScope));
    assert_eq!(new(ID, &epoch, slots), Ok(()));
}

#[test]
fn empty_bytes_past_seed_are_found() {
    let (s, _) = store(&["a"]);
    let r = s.create("a", b"").unwrap();
    assert_eq!(
        s.get("a"),
        Ok(Lookup::Found {
            record: Vec::new(),
            revision: r
        })
    );
    assert_eq!(s.create("a", b"x"), Err(WriteError::Conflict));
}

#[test]
fn missing_forbidden_and_recreated_slots_are_never_absent() {
    for edit in [
        (|f: &Fake| {
            f.0.lock().unwrap().vars.remove(&full("a"));
        }) as fn(&Fake),
        |f| f.0.lock().unwrap().status = Some(403),
        |f| f.with("a", |v| v.create += 100),
        |f| f.with("a", |v| v.hex = "00".into()),
        |f| f.with("a", |v| v.hex = "zz".into()),
    ] {
        let (s, fake) = store(&["a", "b"]);
        edit(fake);
        assert_eq!(s.get("a"), Err(Unavailable));
        assert_eq!(s.create("a", b"x"), Err(WriteError::Ambiguous));
        fake.0.lock().unwrap().status = None;
        // Poisoned: even an intact slot now fails closed.
        assert_eq!(s.get("b"), Err(Unavailable));
        assert_eq!(s.create("b", b"x"), Err(WriteError::Ambiguous));
        assert!(fake.0.lock().unwrap().puts.is_empty());
    }
}

#[test]
fn rollback_and_epoch_changes_poison() {
    let (s, fake) = store(&["a"]);
    let r = s.create("a", b"one").unwrap();
    s.update("a", b"two", &r).unwrap();
    fake.with("a", |v| v.modify -= 1);
    assert_eq!(s.get("a"), Err(Unavailable));

    let (s, fake) = store(&["a"]);
    fake.with(EPOCH_KEY, |v| v.hex = hex_encode(b"epoch-other-0000"));
    assert_eq!(s.get("a"), Err(Unavailable));

    let (s, fake) = store(&["a"]);
    fake.with(EPOCH_KEY, |v| v.modify += 1);
    assert_eq!(s.get("a"), Err(Unavailable));
}

#[test]
fn unknown_keys_and_wrong_key_updates_send_no_write() {
    let (s, fake) = store(&["a", "b"]);
    let ra = s.create("a", b"a").unwrap();
    s.create("b", b"b").unwrap();
    let before = fake.0.lock().unwrap().puts.len();
    assert_eq!(s.get("zzz"), Err(Unavailable));
    assert_eq!(s.create("zzz", b"x"), Err(WriteError::TooLarge));
    assert_eq!(s.update("b", b"x", &ra), Err(WriteError::Conflict));
    assert_eq!(
        s.update("b", b"x", &Revision::from_bytes(b"junk".to_vec())),
        Err(WriteError::Conflict)
    );
    assert_eq!(fake.0.lock().unwrap().puts.len(), before);
    // Unknown keys do not poison.
    assert!(matches!(s.get("a"), Ok(Lookup::Found { .. })));
}

#[test]
fn lost_put_reply_is_ambiguous_without_retry() {
    let (s, fake) = store(&["a"]);
    fake.0.lock().unwrap().lose_put_reply = true;
    assert_eq!(s.create("a", b"x"), Err(WriteError::Ambiguous));
    assert_eq!(fake.0.lock().unwrap().puts.len(), 1);
    assert!(matches!(s.get("a"), Ok(Lookup::Found { record, .. }) if record == b"x"));
}

#[test]
fn reply_with_changed_create_index_is_ambiguous() {
    struct Swap(Fake);
    impl Transport for Swap {
        fn send(&self, request: &Request) -> Result<Reply, TransportFailure> {
            let reply = self.0.send(request)?;
            if request.method() == Method::Put && reply.status == 200 {
                let mut v: serde_json::Value = serde_json::from_slice(&reply.body).unwrap();
                v["CreateIndex"] = serde_json::json!(1);
                return Ok(Reply::new(200, serde_json::to_vec(&v).unwrap()));
            }
            Ok(reply)
        }
    }
    let fake = Fake::default();
    fake.seed("noise", b"n");
    let epoch = fake.seed(EPOCH_KEY, &EPOCH);
    let slot = fake.seed("a", b"");
    let vars = Variables::new(NS, Swap(fake)).unwrap();
    let s = FixtureStore::new(&vars, EPOCH, epoch, ID, vec![("a".into(), slot)]).unwrap();
    assert_eq!(s.create("a", b"x"), Err(WriteError::Ambiguous));
}

#[test]
fn positions_are_scoped_to_store_prefix_and_kind() {
    let keys: Vec<String> = (0..1001).map(|i| format!("p/k{i:04}")).collect();
    let refs: Vec<&str> = keys.iter().map(String::as_str).collect();
    let (s, _) = store(&refs);
    for key in &keys {
        s.create(key, b"v").unwrap();
    }
    let page = s.list("p/", None).unwrap();
    assert_eq!(page.items.len(), 500);
    let cursor = page.next.clone().unwrap();
    let token = page.token.clone().unwrap();
    assert_eq!(s.list("q/", Some(&cursor)), Err(ListError::Expired));
    assert_eq!(s.watch("q/", &token), Err(WatchError::Gap));
    // Kinds are not interchangeable.
    let as_cursor = Cursor::from_bytes(token.as_bytes().to_vec());
    assert_eq!(s.list("p/", Some(&as_cursor)), Err(ListError::Expired));
    let as_token = WatchToken::from_bytes(cursor.as_bytes().to_vec());
    assert_eq!(s.watch("p/", &as_token), Err(WatchError::Gap));

    // Another store's positions are foreign.
    let (other, _) = {
        let (vars, epoch, slots) = provision(&keys);
        let mut id = ID;
        id[15] ^= 1;
        (
            FixtureStore::new(vars, EPOCH, epoch, id, slots).unwrap(),
            (),
        )
    };
    assert_eq!(other.list("p/", Some(&cursor)), Err(ListError::Expired));
    assert_eq!(other.watch("p/", &token), Err(WatchError::Gap));

    // Old positions expire once enough newer ones are issued.
    for _ in 0..super::MAX_POSITIONS {
        s.watch("p/", &s.list("p/", None).unwrap().token.unwrap())
            .unwrap();
    }
    assert_eq!(s.watch("p/", &token), Err(WatchError::Gap));
    assert_eq!(s.list("p/", Some(&cursor)), Err(ListError::Expired));
}

#[test]
fn watch_omits_untouched_and_reports_later_changes() {
    let (s, _) = store(&["w/a", "w/b", "w/c"]);
    let ra = s.create("w/a", b"1").unwrap();
    let page = s.list("w/", None).unwrap();
    assert_eq!(page.items.len(), 1);
    let quiet = s.watch("w/", page.token.as_ref().unwrap()).unwrap();
    assert!(quiet.dirty.is_empty());
    s.update("w/a", b"2", &ra).unwrap();
    s.create("w/c", b"3").unwrap();
    let changes = s.watch("w/", &quiet.token).unwrap();
    assert_eq!(changes.dirty, vec!["w/a".to_owned(), "w/c".to_owned()]);
}

#[test]
fn debug_hides_values() {
    let (s, _) = store(&["a"]);
    s.create("a", b"secret").unwrap();
    assert_eq!(format!("{s:?}"), "FixtureStore { .. }");
}

#[test]
fn store_is_sync() {
    fn sync<S: Sync>() {}
    sync::<FixtureStore<'static, Fake>>();
}

#[test]
fn poisoned_watch_and_exhausted_positions_cannot_resume() {
    let (s, fake) = store(&["a"]);
    let token = s.list("", None).unwrap().token.unwrap();
    fake.0.lock().unwrap().status = Some(403);
    assert_eq!(s.watch("", &token), Err(WatchError::Gap));
    fake.0.lock().unwrap().status = None;
    assert_eq!(s.watch("", &token), Err(WatchError::Gap));
    let (s, _) = store(&["a"]);
    let token = s.list("", None).unwrap().token.unwrap();
    s.lock().serial = u64::MAX;
    assert_eq!(s.list("", None), Err(ListError::Unavailable));
    assert_eq!(s.watch("", &token), Err(WatchError::Gap));
}
