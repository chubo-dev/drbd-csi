//! Pending-to-ready publication and read-only reconciliation over a real
//! [`FixtureStore`] with fault hooks keyed by PUT ordinal.

use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use drbd_csi_store::allocator::{Hold, Id, Layout, Member, Placement, Slot, Volume, VolumeState};
use drbd_csi_store::{Lookup, StateStore};

use super::super::allocate::encode_volume;
use super::super::holds::encode;
use super::super::{
    FixtureStore, HoldError, PairProgress, SCRATCH_PAIR, allocate_pair, inspect_pair,
};
use super::{EPOCH, EPOCH_KEY, Fake, ID, Method, NS, Reply, Request, Transport, TransportFailure};
use super::{Variables, full, hex_encode};

const VOL: &str = "volumes/pg-data";
const MINOR: &str = "slots/minor/1003";
const PORT: &str = "slots/port/7003";
const OPS: [Id; 6] = [31, 32, 33, 34, 35, 36];

mod adopt;
mod recover;
mod split;
mod sweep;
mod unmoved;

type Arm = Box<dyn FnOnce(&Fake) + Send>;

#[derive(Default)]
struct Hook {
    fake: Fake,
    puts: AtomicUsize,
    /// Request path of every PUT sent, in order.
    paths: Mutex<Vec<String>>,
    arm: Mutex<Option<(usize, Arm)>>,
}

impl Transport for Hook {
    fn send(&self, request: &Request) -> Result<Reply, TransportFailure> {
        if request.method() == Method::Put {
            self.paths.lock().unwrap().push(request.path().to_owned());
            let n = self.puts.fetch_add(1, Ordering::SeqCst);
            let mut arm = self.arm.lock().unwrap();
            if matches!(&*arm, Some((at, _)) if *at == n) {
                let (_, f) = arm.take().unwrap();
                drop(arm);
                f(&self.fake);
            }
        }
        self.fake.send(request)
    }
}

struct Env {
    vars: Variables<Hook>,
    epoch: drbd_csi_store::Revision,
    slots: Vec<(String, drbd_csi_store::Revision)>,
    serial: std::cell::Cell<u8>,
}

impl Env {
    fn new() -> Self {
        let fake = Fake::default();
        fake.seed("noise", b"n");
        let epoch = fake.seed(EPOCH_KEY, &EPOCH);
        let slots = [VOL, MINOR, PORT]
            .iter()
            .map(|k| ((*k).to_owned(), fake.seed(k, b"")))
            .collect();
        let vars = Variables::new(
            NS,
            Hook {
                fake,
                ..Hook::default()
            },
        )
        .unwrap();
        Env {
            vars,
            epoch,
            slots,
            serial: std::cell::Cell::new(0),
        }
    }

    /// A fresh client with a fresh fixture id.
    fn client(&self) -> FixtureStore<'_, Hook> {
        let serial = self.serial.get().checked_add(1).unwrap();
        self.serial.set(serial);
        let mut id = ID;
        id[15] ^= serial;
        FixtureStore::new(
            &self.vars,
            EPOCH,
            self.epoch.clone(),
            id,
            self.slots.clone(),
        )
        .unwrap()
    }

    fn hook(&self) -> &Hook {
        self.vars.transport()
    }

    fn arm(&self, at: usize, f: impl FnOnce(&Fake) + Send + 'static) {
        *self.hook().arm.lock().unwrap() = Some((at, Box::new(f)));
    }

    fn puts(&self) -> usize {
        self.hook().fake.0.lock().unwrap().puts.len()
    }

    fn bytes(&self, key: &str) -> Vec<u8> {
        let hex = self.hook().fake.0.lock().unwrap().vars[&full(key)]
            .hex
            .clone();
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect()
    }
}

/// A concurrent write by someone else: new index, new bytes.
fn foreign(fake: &Fake, key: &str, bytes: &[u8]) {
    let mut s = fake.0.lock().unwrap();
    s.index += 1;
    let index = s.index;
    let v = s.vars.get_mut(&full(key)).unwrap();
    v.modify = index;
    v.hex = hex_encode(bytes);
}

fn pending() -> Volume {
    Volume {
        op: 21,
        incarnation: 22,
        name: "pg-data".into(),
        state: VolumeState::Pending,
        attempt: 1,
        pair: None,
        size_bytes: 1 << 30,
        layout: Layout::ThreeReplicas,
        placement: Placement {
            replicas: ["n1", "n2", "n3"]
                .iter()
                .zip([41, 42, 43])
                .map(|(n, i)| Member {
                    node: (*n).into(),
                    incarnation: i,
                })
                .collect(),
            witness: None,
        },
        torn_down: Vec::new(),
    }
}

fn owner() -> Hold {
    Hold {
        volume: "pg-data".into(),
        incarnation: 22,
        attempt: 1,
    }
}

fn held(op: Id) -> Vec<u8> {
    encode(&Slot {
        op,
        hold: Some(owner()),
    })
    .into_bytes()
}

fn ready() -> Vec<u8> {
    encode_volume(&Volume {
        op: OPS[5],
        state: VolumeState::Ready,
        pair: Some(SCRATCH_PAIR),
        ..pending()
    })
    .into_bytes()
}

#[test]
fn publishes_in_order_and_inspects_ready() {
    let env = Env::new();
    let s = env.client();
    let rev = allocate_pair(&s, &pending(), OPS).unwrap();
    // create, pair, minor free/held, port free/held, ready.
    assert_eq!(env.puts(), 7);
    assert_eq!(env.bytes(VOL), ready());
    assert_eq!(env.bytes(MINOR), held(OPS[2]));
    assert_eq!(env.bytes(PORT), held(OPS[4]));
    assert_eq!(
        s.get(VOL),
        Ok(Lookup::Found {
            record: ready(),
            revision: rev
        })
    );
    let fresh = env.client();
    assert_eq!(
        inspect_pair(&fresh, &pending(), OPS),
        Ok(PairProgress::Ready)
    );
    assert_eq!(env.puts(), 7);
}

#[test]
fn canonical_encoding_is_exact() {
    let v = pending();
    assert_eq!(
        encode_volume(&v),
        concat!(
            r#"{"schema":1,"kind":"volume","incarnation":"00000000000000000000000000000016","#,
            r#""op":"00000000000000000000000000000015","name":"pg-data","state":"pending","#,
            r#""attempt":1,"minor":null,"port":null,"size_bytes":1073741824,"#,
            r#""layout":"three_replicas","replicas":["#,
            r#"{"node":"n1","incarnation":"00000000000000000000000000000029"},"#,
            r#"{"node":"n2","incarnation":"0000000000000000000000000000002a"},"#,
            r#"{"node":"n3","incarnation":"0000000000000000000000000000002b"}],"#,
            r#""witness":null,"torn_down":[]}"#
        )
    );
}

#[test]
fn bad_requests_send_nothing() {
    let env = Env::new();
    let s = env.client();
    let edits: Vec<fn(&mut Volume)> = vec![
        |v| {
            v.placement.replicas.resize(
                4096,
                Member {
                    node: "extra".into(),
                    incarnation: 99,
                },
            )
        },
        |v| v.attempt = 2,
        |v| v.state = VolumeState::Ready,
        |v| v.pair = Some(SCRATCH_PAIR),
        |v| v.torn_down.push("n1".into()),
        |v| v.size_bytes = 0,
        |v| v.name = "Bad_Name".into(),
        |v| v.layout = Layout::TwoPlusWitness,
        |v| {
            v.placement.witness = Some(Member {
                node: "n4".into(),
                incarnation: 44,
            })
        },
        |v| {
            v.placement.replicas.pop();
        },
        |v| v.placement.replicas[1].node = "n1".into(),
        |v| v.placement.replicas[1].incarnation = 41,
        |v| v.placement.replicas[0].incarnation = 0,
        |v| v.placement.replicas[0].node = "-x".into(),
        |v| v.op = 0,
        |v| v.incarnation = 0,
        |v| v.op = OPS[0],
        |v| v.incarnation = 41,
    ];
    for edit in edits {
        let mut v = pending();
        edit(&mut v);
        assert_eq!(allocate_pair(&s, &v, OPS), Err(HoldError::Invalid));
        assert_eq!(inspect_pair(&s, &v, OPS), Err(HoldError::Invalid));
    }
    for ops in [
        [0, 32, 33, 34, 35, 36],
        [31, 32, 33, 34, 35, 31],
        [21, 32, 33, 34, 35, 36],
    ] {
        assert_eq!(allocate_pair(&s, &pending(), ops), Err(HoldError::Invalid));
    }
    assert_eq!(env.puts(), 0);
    assert_eq!(env.hook().puts.load(Ordering::SeqCst), 0);
}

#[test]
fn existing_or_malformed_volume_is_never_overwritten() {
    for bytes in [b"junk".to_vec(), ready()] {
        let env = Env::new();
        let s = env.client();
        env.arm(0, move |f| foreign(f, VOL, &bytes));
        assert_eq!(allocate_pair(&s, &pending(), OPS), Err(HoldError::Conflict));
        assert_eq!(env.puts(), 1);
        assert!(env.bytes(MINOR).is_empty());
        let fresh = env.client();
        assert_eq!(
            inspect_pair(&fresh, &pending(), OPS),
            Err(HoldError::Conflict)
        );
    }
}

#[test]
fn lost_volume_replies_accept_only_exact_readback() {
    for at in [0, 1, 6] {
        let env = Env::new();
        let s = env.client();
        env.arm(at, |f| f.0.lock().unwrap().lose_put_reply = true);
        allocate_pair(&s, &pending(), OPS).unwrap();
        assert_eq!(env.puts(), 7);
        assert_eq!(env.bytes(VOL), ready());
    }
    // Lost before the volume write was applied: never retried.
    let env = Env::new();
    let s = env.client();
    env.arm(1, |f| f.0.lock().unwrap().status = Some(503));
    assert_eq!(
        allocate_pair(&s, &pending(), OPS),
        Err(HoldError::Ambiguous)
    );
    env.hook().fake.0.lock().unwrap().status = None;
    assert_eq!(env.puts(), 1);
    let fresh = env.client();
    assert_eq!(
        inspect_pair(&fresh, &pending(), OPS),
        Ok(PairProgress::Unpaired)
    );
}

#[test]
fn stale_generation_before_ready_blocks_publication() {
    // A takeover must change the volume revision first: the delayed ready CAS
    // from the paired revision then fails and nothing is released.
    let env = Env::new();
    let s = env.client();
    let paired = encode_volume(&Volume {
        op: OPS[0],
        pair: Some(SCRATCH_PAIR),
        ..pending()
    });
    let takeover = paired
        .replace("\"attempt\":1", "\"attempt\":2")
        .into_bytes();
    let t = takeover.clone();
    env.arm(6, move |f| foreign(f, VOL, &t));
    assert_eq!(allocate_pair(&s, &pending(), OPS), Err(HoldError::Conflict));
    assert_eq!(env.bytes(VOL), takeover);
    assert_eq!(env.bytes(MINOR), held(OPS[2]));
    assert_eq!(env.bytes(PORT), held(OPS[4]));
    let fresh = env.client();
    assert_eq!(
        inspect_pair(&fresh, &pending(), OPS),
        Err(HoldError::Conflict)
    );
}

#[test]
fn port_failure_leaves_partial_hold_and_inspection_is_read_only() {
    let env = Env::new();
    let s = env.client();
    // Someone frees the port again under a foreign op before our hold CAS.
    let free = encode(&Slot { op: 99, hold: None }).into_bytes();
    env.arm(5, move |f| foreign(f, PORT, &free));
    assert_eq!(allocate_pair(&s, &pending(), OPS), Err(HoldError::Conflict));
    assert_eq!(env.bytes(MINOR), held(OPS[2]));
    let puts = env.puts();
    let fresh = env.client();
    for _ in 0..2 {
        assert_eq!(
            inspect_pair(&fresh, &pending(), OPS),
            Ok(PairProgress::MinorHeld)
        );
    }
    assert_eq!(env.puts(), puts);
    // Port held without the minor is an impossible order.
    let env = Env::new();
    let s = env.client();
    env.arm(2, |f| f.0.lock().unwrap().status = Some(503));
    assert!(allocate_pair(&s, &pending(), OPS).is_err());
    env.hook().fake.0.lock().unwrap().status = None;
    let fresh = env.client();
    assert_eq!(
        inspect_pair(&fresh, &pending(), OPS),
        Ok(PairProgress::Paired)
    );
    foreign(&env.hook().fake, PORT, &held(OPS[4]));
    let fresh = env.client();
    assert_eq!(
        inspect_pair(&fresh, &pending(), OPS),
        Err(HoldError::Conflict)
    );
}

#[test]
fn inspection_rejects_drift_foreign_and_changed_attempt() {
    let cases: Vec<(&str, Vec<u8>, HoldError)> = vec![
        (MINOR, b"junk".to_vec(), HoldError::Malformed),
        (MINOR, held(77), HoldError::Conflict),
        (
            MINOR,
            encode(&Slot {
                op: OPS[2],
                hold: Some(Hold {
                    attempt: 2,
                    ..owner()
                }),
            })
            .into_bytes(),
            HoldError::Held,
        ),
        (
            VOL,
            encode_volume(&Volume {
                size_bytes: 4096,
                state: VolumeState::Ready,
                pair: Some(SCRATCH_PAIR),
                op: OPS[5],
                ..pending()
            })
            .into_bytes(),
            HoldError::Conflict,
        ),
    ];
    for (key, bytes, want) in cases {
        let env = Env::new();
        allocate_pair(&env.client(), &pending(), OPS).unwrap();
        foreign(&env.hook().fake, key, &bytes);
        let puts = env.puts();
        let fresh = env.client();
        let got = inspect_pair(&fresh, &pending(), OPS);
        assert_eq!(got, Err(want));
        assert_eq!(env.puts(), puts);
    }
    // Malformed volume after success.
    let env = Env::new();
    allocate_pair(&env.client(), &pending(), OPS).unwrap();
    foreign(&env.hook().fake, VOL, b"junk");
    let fresh = env.client();
    assert_eq!(
        inspect_pair(&fresh, &pending(), OPS),
        Err(HoldError::Conflict)
    );
    assert_eq!(env.bytes(VOL), b"junk");
}
