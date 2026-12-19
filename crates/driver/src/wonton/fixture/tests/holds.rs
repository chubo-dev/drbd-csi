//! Two independent [`FixtureStore`]s over one shared transport competing for
//! the scratch pair.

use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use drbd_csi_store::allocator::{Hold, Id, Slot};

use super::super::holds::{decode, encode};
use super::super::{FixtureStore, HoldError, hold_pair};
use super::{EPOCH, Fake, ID, Method, Reply, Request, Transport, TransportFailure, Variables};
use super::{EPOCH_KEY, NS, full, hex_encode};

const MINOR: &str = "slots/minor/1003";
const PORT: &str = "slots/port/7003";

type Arm = Box<dyn FnOnce(&Hook) + Send>;

/// Fake plus fault hooks keyed by PUT ordinal.
#[derive(Default)]
struct Hook {
    fake: Fake,
    puts: AtomicUsize,
    arm: Mutex<Option<(usize, Arm)>>,
    drop_put: AtomicBool,
}

impl Transport for Hook {
    fn send(&self, request: &Request) -> Result<Reply, TransportFailure> {
        if request.method() == Method::Put {
            let n = self.puts.fetch_add(1, Ordering::SeqCst);
            let fire = {
                let mut arm = self.arm.lock().unwrap();
                match arm.take() {
                    Some((at, f)) if at == n => Some(f),
                    other => {
                        *arm = other;
                        None
                    }
                }
            };
            if let Some(f) = fire {
                f(self);
            }
            if self.drop_put.swap(false, Ordering::SeqCst) {
                return Err(TransportFailure);
            }
        }
        self.fake.send(request)
    }
}

type Store = FixtureStore<'static, Hook>;

fn setup() -> (&'static Store, &'static Store, &'static Hook) {
    let fake = Fake::default();
    fake.seed("noise", b"n");
    let epoch = fake.seed(EPOCH_KEY, &EPOCH);
    let slots: Vec<_> = [MINOR, PORT]
        .iter()
        .map(|k| ((*k).to_owned(), fake.seed(k, b"")))
        .collect();
    let vars: &'static Variables<Hook> = Box::leak(Box::new(
        Variables::new(
            NS,
            Hook {
                fake,
                ..Hook::default()
            },
        )
        .unwrap(),
    ));
    let mut id_b = ID;
    id_b[15] ^= 1;
    let a = FixtureStore::new(vars, EPOCH, epoch.clone(), ID, slots.clone()).unwrap();
    let b = FixtureStore::new(vars, EPOCH, epoch, id_b, slots).unwrap();
    (
        Box::leak(Box::new(a)),
        Box::leak(Box::new(b)),
        vars.transport(),
    )
}

fn owner(volume: &str, incarnation: Id) -> Hold {
    Hold {
        volume: volume.into(),
        incarnation,
        attempt: 1,
    }
}

const A_OPS: [Id; 4] = [11, 12, 13, 14];
const B_OPS: [Id; 4] = [21, 22, 23, 24];

fn slot(hook: &Hook, key: &str) -> Option<Slot> {
    let hex = hook.fake.0.lock().unwrap().vars[&full(key)].hex.clone();
    let bytes: Vec<u8> = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect();
    if bytes.is_empty() {
        return None;
    }
    Some(decode(&bytes).expect("canonical slot"))
}

fn held(hook: &Hook, key: &str, op: Id, h: &Hold) -> bool {
    slot(hook, key)
        == Some(Slot {
            op,
            hold: Some(h.clone()),
        })
}

fn puts(hook: &Hook) -> usize {
    hook.fake.0.lock().unwrap().puts.len()
}

#[test]
fn one_winner_then_loser_stops_untouched() {
    let (a, b, hook) = setup();
    let (oa, ob) = (owner("vol-a", 0xa), owner("vol-b", 0xb));
    assert_eq!(hold_pair(a, &oa, A_OPS), Ok(()));
    assert_eq!(puts(hook), 4);
    assert!(held(hook, MINOR, 12, &oa) && held(hook, PORT, 14, &oa));
    assert_eq!(hold_pair(b, &ob, B_OPS), Err(HoldError::Held));
    assert_eq!(puts(hook), 4);
    assert!(held(hook, MINOR, 12, &oa) && held(hook, PORT, 14, &oa));
}

#[test]
fn interleaved_hold_makes_late_update_conflict() {
    let (a, b, hook) = setup();
    let (oa, ob) = (owner("vol-a", 0xa), owner("vol-b", 0xb));
    // B creates the free minor (PUT 0); before B's held update (PUT 1), A
    // runs to completion over the same service.
    *hook.arm.lock().unwrap() = Some((
        1,
        Box::new(move |_: &Hook| assert_eq!(hold_pair(a, &oa, A_OPS), Ok(()))),
    ));
    assert_eq!(hold_pair(b, &ob, B_OPS), Err(HoldError::Conflict));
    let oa = owner("vol-a", 0xa);
    assert!(held(hook, MINOR, 12, &oa) && held(hook, PORT, 14, &oa));
}

#[test]
fn lost_replies_proceed_only_on_exact_readback() {
    for at in 0..4 {
        let (a, _, hook) = setup();
        let oa = owner("vol-a", 0xa);
        *hook.arm.lock().unwrap() = Some((
            at,
            Box::new(|h: &Hook| h.fake.0.lock().unwrap().lose_put_reply = true),
        ));
        assert_eq!(hold_pair(a, &oa, A_OPS), Ok(()), "lost reply {at}");
        assert_eq!(puts(hook), 4);
        assert!(held(hook, MINOR, 12, &oa) && held(hook, PORT, 14, &oa));
    }
}

#[test]
fn unapplied_loss_stops_and_leaves_partial_minor() {
    for at in 0..4 {
        let (a, _, hook) = setup();
        let oa = owner("vol-a", 0xa);
        *hook.arm.lock().unwrap() = Some((
            at,
            Box::new(|h: &Hook| h.drop_put.store(true, Ordering::SeqCst)),
        ));
        assert_eq!(hold_pair(a, &oa, A_OPS), Err(HoldError::Ambiguous));
        assert_eq!(puts(hook), at, "no retry after loss {at}");
        let free = |op| Some(Slot { op, hold: None });
        match at {
            0 => assert_eq!(slot(hook, MINOR), None),
            1 => assert_eq!(slot(hook, MINOR), free(11)),
            _ => assert!(held(hook, MINOR, 12, &oa)),
        }
        match at {
            2 => assert_eq!(slot(hook, PORT), None),
            3 => assert_eq!(slot(hook, PORT), free(13)),
            _ => assert_eq!(slot(hook, PORT), None),
        }
    }
}

#[test]
fn existing_free_from_other_store_is_used_with_opaque_revision() {
    let (a, b, hook) = setup();
    // Seed foreign free records through B's own store writes.
    use drbd_csi_store::StateStore;
    for (key, op) in [(MINOR, 31), (PORT, 33)] {
        b.create(key, encode(&Slot { op, hold: None }).as_bytes())
            .unwrap();
    }
    let oa = owner("vol-a", 0xa);
    assert_eq!(hold_pair(a, &oa, A_OPS), Ok(()));
    assert_eq!(puts(hook), 4);
    assert!(held(hook, MINOR, 12, &oa) && held(hook, PORT, 14, &oa));
}

#[test]
fn poisoned_read_stops_without_writes() {
    let (a, _, hook) = setup();
    hook.fake.0.lock().unwrap().status = Some(403);
    assert_eq!(
        hold_pair(a, &owner("vol-a", 0xa), A_OPS),
        Err(HoldError::Unavailable)
    );
    hook.fake.0.lock().unwrap().status = None;
    assert_eq!(
        hold_pair(a, &owner("vol-a", 0xa), [41, 42, 43, 44]),
        Err(HoldError::Unavailable)
    );
    assert_eq!(puts(hook), 0);
}

#[test]
fn malformed_foreign_and_stale_records_are_untouched() {
    let free = |op: Id| encode(&Slot { op, hold: None });
    let cases: Vec<(String, HoldError)> = vec![
        ("garbage".into(), HoldError::Malformed),
        (free(31).replace("free", "Free"), HoldError::Malformed),
        (
            free(31).replace("\"op\":\"", "\"op\": \""),
            HoldError::Malformed,
        ),
        (free(31).replace("1f", "1F"), HoldError::Malformed),
        (
            free(31).replace("\"free\"}", "\"free\",\"volume\":\"x\"}"),
            HoldError::Malformed,
        ),
        (free(0), HoldError::Malformed),
        (
            encode(&Slot {
                op: 31,
                hold: Some(owner("other", 9)),
            }),
            HoldError::Held,
        ),
        (free(12), HoldError::Stale),
        (free(0xa), HoldError::Stale),
    ];
    for (bytes, want) in cases {
        let (a, _, hook) = setup();
        hook.fake.with(MINOR, |v| {
            v.modify += 1000;
            v.hex = hex_encode(bytes.as_bytes());
        });
        assert_eq!(hold_pair(a, &owner("vol-a", 0xa), A_OPS), Err(want));
        assert_eq!(puts(hook), 0);
        let after = hook.fake.0.lock().unwrap().vars[&full(MINOR)].hex.clone();
        assert_eq!(after, hex_encode(bytes.as_bytes()));
    }
}

#[test]
fn invalid_input_sends_nothing() {
    let ok = owner("vol-a", 0xa);
    let bad_owners = [
        owner("", 1),
        owner("Vol", 1),
        owner("-v", 1),
        owner("v-", 1),
        owner(&"v".repeat(64), 1),
        owner("v\"x", 1),
        owner("v", 0),
        Hold {
            attempt: 0,
            ..ok.clone()
        },
        Hold {
            attempt: drbd_csi_store::allocator::MAX_ATTEMPTS + 1,
            ..ok.clone()
        },
    ];
    let (a, _, hook) = setup();
    for o in &bad_owners {
        assert_eq!(hold_pair(a, o, A_OPS), Err(HoldError::Invalid));
    }
    for ops in [[0, 2, 3, 4], [1, 1, 3, 4], [1, 2, 3, 1], [1, 2, 0xa, 4]] {
        assert_eq!(hold_pair(a, &ok, ops), Err(HoldError::Invalid));
    }
    let s = hook.fake.0.lock().unwrap();
    assert!(s.gets.is_empty() && s.puts.is_empty());
}

#[test]
fn codec_round_trips_canonically() {
    let h = Slot {
        op: Id::MAX,
        hold: Some(owner(&"a".repeat(63), 1)),
    };
    assert_eq!(decode(encode(&h).as_bytes()), Some(h));
    let f = Slot { op: 1, hold: None };
    assert_eq!(
        encode(&f),
        r#"{"schema":1,"kind":"slot","op":"00000000000000000000000000000001","state":"free"}"#
    );
    assert_eq!(decode(encode(&f).as_bytes()), Some(f));
    let lead = encode(&Slot {
        op: 1,
        hold: Some(owner("v", 1)),
    })
    .replace("\"attempt\":1", "\"attempt\":01");
    assert_eq!(decode(lead.as_bytes()), None);
}

#[test]
fn error_debug_carries_no_data() {
    assert_eq!(format!("{:?}", HoldError::Held), "Held");
}
