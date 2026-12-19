//! Bounded restart evidence: checkpoint, drop, reopen from original pins
//! plus retained floors, exercised through real `StateStore` calls.

use std::sync::Mutex;

use drbd_csi_store::{ListError, Lookup, Revision, StateStore, Unavailable, WatchError};

use super::super::super::{
    Method, Reply, Request, Transport, TransportFailure, Variables, encode_revision, hex_encode,
};
use super::{EPOCH, EPOCH_KEY, Fake, FixtureStore, ID, NS, full, provision};

const ID2: [u8; 16] = *b"fixture-id-00002";

type Pins = (&'static Variables<Fake>, Revision, Vec<(String, Revision)>);

fn pins(keys: &[&str]) -> Pins {
    let keys: Vec<String> = keys.iter().map(|k| (*k).to_owned()).collect();
    provision(&keys)
}

fn first(p: &Pins) -> FixtureStore<'static, Fake> {
    FixtureStore::new(p.0, EPOCH, p.1.clone(), ID, p.2.clone()).unwrap()
}

fn reopen(p: &Pins, floors: Vec<(String, Revision)>) -> Result<(), Unavailable> {
    FixtureStore::reopen(p.0, EPOCH, p.1.clone(), ID2, p.2.clone(), floors).map(|_| ())
}

fn puts(p: &Pins) -> usize {
    p.0.transport().0.lock().unwrap().puts.len()
}

fn rev(key: &str, index: u64) -> Revision {
    encode_revision(NS, &full(key), index.try_into().unwrap())
}

#[test]
fn mixed_multi_key_restart_resumes() {
    let p = pins(&["a", "b", "c", "d"]);
    let s = first(&p);
    let ra = s.create("a", b"one").unwrap();
    let rb = s.create("b", b"x").unwrap();
    let rb = s.update("b", b"y", &rb).unwrap();
    let rd = s.create("d", b"").unwrap();
    let floors = s.checkpoint().unwrap();
    assert_eq!(
        floors.iter().map(|f| f.0.as_str()).collect::<Vec<_>>(),
        ["a", "b", "c", "d"]
    );
    assert_eq!(floors[2].1, p.2[2].1);
    let token = s.list("", None).unwrap().token.unwrap();
    drop(s);

    let before = puts(&p);
    let s = FixtureStore::reopen(p.0, EPOCH, p.1.clone(), ID2, p.2.clone(), floors).unwrap();
    assert_eq!(puts(&p), before);
    assert_eq!(
        s.get("a"),
        Ok(Lookup::Found {
            record: b"one".to_vec(),
            revision: ra
        })
    );
    assert_eq!(s.get("c"), Ok(Lookup::Absent));
    // A later empty record stays Found.
    assert_eq!(
        s.get("d"),
        Ok(Lookup::Found {
            record: Vec::new(),
            revision: rd
        })
    );
    assert_eq!(s.list("", None).unwrap().items.len(), 3);
    // Old watch position is stale in the new instance.
    assert_eq!(s.watch("", &token), Err(WatchError::Gap));
    s.update("b", b"z", &rb).unwrap();
    s.create("c", b"c").unwrap();
    assert!(s.checkpoint().is_ok());
}

#[test]
fn greater_revisions_than_floor_are_accepted() {
    let p = pins(&["a", "b"]);
    let s = first(&p);
    let r = s.create("a", b"one").unwrap();
    let floors = s.checkpoint().unwrap();
    s.update("a", b"two", &r).unwrap();
    s.create("b", b"b").unwrap();
    drop(s);
    assert_eq!(reopen(&p, floors), Ok(()));
}

#[test]
fn rollback_to_empty_original_seed_is_refused() {
    let p = pins(&["a", "b"]);
    let s = first(&p);
    s.create("a", b"one").unwrap();
    let floors = s.checkpoint().unwrap();
    drop(s);
    let created = p.0.transport().0.lock().unwrap().vars[&full("a")].create;
    p.0.transport().with("a", |v| {
        v.modify = created;
        v.hex = String::new();
    });
    let before = puts(&p);
    assert_eq!(reopen(&p, floors), Err(Unavailable));
    assert_eq!(puts(&p), before);
}

#[test]
fn slot_faults_refuse_reopen_without_writes() {
    for edit in [
        // Equal bytes at a lower revision.
        (|f: &Fake| f.with("a", |v| v.modify -= 1)) as fn(&Fake),
        |f| f.0.lock().unwrap().status = Some(403),
        |f| {
            f.0.lock().unwrap().vars.remove(&full("a"));
        },
        |f| f.with("a", |v| v.create += 100),
        |f| f.with(EPOCH_KEY, |v| v.hex = hex_encode(b"epoch-other-0000")),
        |f| f.with(EPOCH_KEY, |v| v.modify += 1),
    ] {
        let p = pins(&["a", "b"]);
        let s = first(&p);
        let r = s.create("a", b"same").unwrap();
        s.update("a", b"same", &r).unwrap();
        let floors = s.checkpoint().unwrap();
        drop(s);
        edit(p.0.transport());
        let before = puts(&p);
        assert_eq!(reopen(&p, floors), Err(Unavailable));
        assert_eq!(puts(&p), before);
    }
}

#[test]
fn bad_floors_are_refused_without_writes() {
    let p = pins(&["a", "b"]);
    let s = first(&p);
    s.create("a", b"one").unwrap();
    let good = s.checkpoint().unwrap();
    drop(s);
    let created_a = p.0.transport().0.lock().unwrap().vars[&full("a")].create;
    let before = puts(&p);
    let cases: Vec<Vec<(String, Revision)>> = vec![
        Vec::new(),
        vec![good[0].clone()],
        vec![good[0].clone(), good[0].clone(), good[1].clone()],
        vec![good[0].clone(), good[1].clone(), ("c".into(), rev("c", 99))],
        vec![good[0].clone(), ("b".into(), good[0].1.clone())],
        vec![good[0].clone(), (EPOCH_KEY.into(), p.1.clone())],
        vec![("a".into(), rev("a", created_a - 1)), good[1].clone()],
        vec![
            ("a".into(), Revision::from_bytes(b"junk".to_vec())),
            good[1].clone(),
        ],
        // Floor above the observed revision.
        vec![("a".into(), rev("a", created_a + 1_000)), good[1].clone()],
    ];
    for floors in cases {
        assert_eq!(reopen(&p, floors), Err(Unavailable));
    }
    assert_eq!(puts(&p), before);
    assert_eq!(reopen(&p, good), Ok(()));
}

#[test]
fn checkpoint_of_poisoned_or_drifted_store_fails() {
    let p = pins(&["a"]);
    let s = first(&p);
    let r = s.create("a", b"one").unwrap();
    s.update("a", b"two", &r).unwrap();
    p.0.transport().with("a", |v| v.modify -= 1);
    assert_eq!(s.checkpoint(), Err(Unavailable));
    p.0.transport().with("a", |v| v.modify += 1);
    assert_eq!(s.checkpoint(), Err(Unavailable));
    assert!(matches!(s.list("", None), Err(ListError::Unavailable)));
}

/// Changes the epoch record when the `at`-th GET arrives.
struct Drift {
    fake: Fake,
    gets: Mutex<usize>,
    at: usize,
}

impl Transport for Drift {
    fn send(&self, request: &Request) -> Result<Reply, TransportFailure> {
        if request.method() == Method::Get {
            let mut gets = self.gets.lock().unwrap();
            *gets += 1;
            if *gets == self.at {
                self.fake
                    .with(EPOCH_KEY, |v| v.hex = hex_encode(b"epoch-other-0000"));
            }
        }
        self.fake.send(request)
    }
}

#[test]
fn epoch_drift_during_reopen_scan_is_refused() {
    let fake = Fake::default();
    fake.seed("noise", b"n");
    let epoch = fake.seed(EPOCH_KEY, &EPOCH);
    let slots: Vec<_> = ["a", "b"]
        .iter()
        .map(|k| ((*k).to_owned(), fake.seed(k, b"")))
        .collect();
    // GET 1 is the leading epoch check; drift at the first slot read.
    let vars = Variables::new(
        NS,
        Drift {
            fake,
            gets: Mutex::new(0),
            at: 2,
        },
    )
    .unwrap();
    let floors = slots.clone();
    let result = FixtureStore::reopen(&vars, EPOCH, epoch, ID2, slots, floors);
    assert!(matches!(result, Err(Unavailable)));
    assert!(vars.transport().fake.0.lock().unwrap().puts.is_empty());
}
