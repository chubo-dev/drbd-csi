//! Conditional orphan recycling after an attempt 2 takeover, over a real
//! [`FixtureStore`] with PUT-ordinal fault hooks, racing [`adopt_with`].

use std::sync::atomic::Ordering;

use drbd_csi_store::allocator::{Id, SlotKind};
use drbd_csi_store::{Lookup, StateStore, WriteError};

use super::super::super::allocate::adopt::adopt_with;
use super::super::super::{HoldError, sweep_orphan};
use super::adopt::{
    FIRST, FRESH, both_held, clock, free, held2, paired, path, ready2, sent, takeover,
};
use super::{EPOCH_KEY, Env, MINOR, OPS, PORT, VOL, foreign, full, held, pending, ready};

const FREE: Id = 71;

fn ordinal(env: &Env) -> usize {
    env.hook().puts.load(Ordering::SeqCst)
}

/// Adoption recorded the takeover, then its minor CAS was never applied:
/// both attempt 1 holds remain, orphaned.
fn taken_over() -> Env {
    let env = both_held();
    env.arm(FIRST + 1, |f| f.0.lock().unwrap().status = Some(503));
    assert_eq!(
        adopt_with(&env.client(), &pending(), OPS, FRESH, &clock()),
        Err(HoldError::Ambiguous)
    );
    env.hook().fake.0.lock().unwrap().status = None;
    assert_eq!(env.bytes(VOL), takeover());
    assert_eq!(env.bytes(MINOR), held(OPS[2]));
    assert_eq!(env.bytes(PORT), held(OPS[4]));
    env.hook().paths.lock().unwrap().clear();
    env
}

fn sweep(env: &Env, kind: SlotKind) -> Result<drbd_csi_store::Revision, HoldError> {
    sweep_orphan(&env.client(), &pending(), OPS, FRESH, kind, FREE)
}

#[test]
fn frees_exact_orphan_with_one_write() {
    for (kind, key) in [(SlotKind::Minor, MINOR), (SlotKind::Port, PORT)] {
        let env = taken_over();
        let rev = sweep(&env, kind).unwrap();
        assert_eq!(sent(&env), [path(key)]);
        assert_eq!(env.bytes(key), free(FREE));
        assert_eq!(env.bytes(VOL), takeover());
        assert_eq!(
            env.client().get(key),
            Ok(Lookup::Found {
                record: free(FREE),
                revision: rev
            })
        );
        // Not repeatable: the slot no longer holds attempt 1.
        assert_eq!(sweep(&env, kind), Err(HoldError::Conflict));
        assert_eq!(sent(&env).len(), 1);
    }
}

#[test]
fn invalid_inputs_send_nothing() {
    let env = taken_over();
    let s = env.client();
    for free_op in [0, 21, 22, 41, 43, OPS[0], OPS[5], FRESH[0], FRESH[3]] {
        assert_eq!(
            sweep_orphan(&s, &pending(), OPS, FRESH, SlotKind::Port, free_op),
            Err(HoldError::Invalid)
        );
    }
    for fresh in [[0, 52, 53, 54], [51, 52, 53, 51], [OPS[0], 52, 53, 54]] {
        assert_eq!(
            sweep_orphan(&s, &pending(), OPS, fresh, SlotKind::Port, FREE),
            Err(HoldError::Invalid)
        );
    }
    let mut v = pending();
    v.attempt = 2;
    assert_eq!(
        sweep_orphan(&s, &v, OPS, FRESH, SlotKind::Port, FREE),
        Err(HoldError::Invalid)
    );
    assert!(sent(&env).is_empty());
    assert_eq!(env.bytes(PORT), held(OPS[4]));
}

#[test]
fn never_frees_without_exact_takeover() {
    // Before any takeover (stalled attempt 1) and after old ready.
    let env = both_held();
    assert_eq!(sweep(&env, SlotKind::Port), Err(HoldError::Conflict));
    foreign(&env.hook().fake, VOL, &ready());
    assert_eq!(sweep(&env, SlotKind::Port), Err(HoldError::Conflict));
    assert!(sent(&env).is_empty());
    // Volume drift, stale takeover by other fresh IDs, malformed, ready 2.
    let stale = {
        let mut t = String::from_utf8(takeover()).unwrap();
        t = t.replace(&format!("{:032x}", FRESH[0]), &format!("{:032x}", 61));
        t.into_bytes()
    };
    for bytes in [paired(), stale, b"junk".to_vec(), ready2()] {
        let env = taken_over();
        foreign(&env.hook().fake, VOL, &bytes);
        assert_eq!(sweep(&env, SlotKind::Port), Err(HoldError::Conflict));
        assert!(sent(&env).is_empty());
        assert_eq!(env.bytes(PORT), held(OPS[4]));
    }
    // Missing volume is never proof of an orphan.
    let env = taken_over();
    env.hook().fake.0.lock().unwrap().vars.remove(&full(VOL));
    assert_eq!(sweep(&env, SlotKind::Port), Err(HoldError::Unavailable));
    assert!(sent(&env).is_empty());
    // An untouched physical seed is logically absent. A later empty
    // write is a found, malformed record and cannot prove absence.
    let env = Env::new();
    foreign(&env.hook().fake, PORT, &held(OPS[4]));
    assert_eq!(sweep(&env, SlotKind::Port), Err(HoldError::Unavailable));
    foreign(&env.hook().fake, VOL, b"");
    assert_eq!(sweep(&env, SlotKind::Port), Err(HoldError::Conflict));
    assert!(sent(&env).is_empty());
    env.hook().fake.0.lock().unwrap().vars.remove(&full(VOL));
    assert_eq!(sweep(&env, SlotKind::Port), Err(HoldError::Unavailable));
    assert!(sent(&env).is_empty());
}

#[test]
fn rejects_current_foreign_or_malformed_slot() {
    for bytes in [held2(FRESH[2]), held(77), free(98), b"junk".to_vec()] {
        let env = taken_over();
        foreign(&env.hook().fake, PORT, &bytes);
        assert_eq!(sweep(&env, SlotKind::Port), Err(HoldError::Conflict));
        assert!(sent(&env).is_empty());
        assert_eq!(env.bytes(PORT), bytes);
    }
    // Swapped kind: the minor's attempt 1 bytes are not the port hold.
    let env = taken_over();
    foreign(&env.hook().fake, PORT, &held(OPS[2]));
    assert_eq!(sweep(&env, SlotKind::Port), Err(HoldError::Conflict));
}

#[test]
fn slot_is_read_before_volume() {
    // A wrong slot conflicts even when the volume is unreadable.
    let env = taken_over();
    foreign(&env.hook().fake, PORT, b"junk");
    env.hook()
        .fake
        .0
        .lock()
        .unwrap()
        .deny
        .insert(full(VOL), 403);
    assert_eq!(sweep(&env, SlotKind::Port), Err(HoldError::Conflict));
    // Exact slot then an unreadable volume stops without a write.
    let env = taken_over();
    env.hook()
        .fake
        .0
        .lock()
        .unwrap()
        .deny
        .insert(full(VOL), 403);
    assert_eq!(sweep(&env, SlotKind::Port), Err(HoldError::Unavailable));
    assert!(sent(&env).is_empty());
}

#[test]
fn stops_on_permission_or_epoch_loss() {
    let env = taken_over();
    env.hook()
        .fake
        .0
        .lock()
        .unwrap()
        .deny
        .insert(full(PORT), 403);
    assert_eq!(sweep(&env, SlotKind::Port), Err(HoldError::Unavailable));
    let env = taken_over();
    foreign(&env.hook().fake, EPOCH_KEY, b"other-epoch-0000");
    assert_eq!(sweep(&env, SlotKind::Port), Err(HoldError::Unavailable));
    assert!(sent(&env).is_empty());
    assert_eq!(env.bytes(PORT), held(OPS[4]));
}

#[test]
fn adopter_wins_race_and_hold_is_never_freed() {
    // Adoption completes first: nothing left to sweep.
    let env = both_held();
    adopt_with(&env.client(), &pending(), OPS, FRESH, &clock()).unwrap();
    env.hook().paths.lock().unwrap().clear();
    for kind in [SlotKind::Minor, SlotKind::Port] {
        assert_eq!(sweep(&env, kind), Err(HoldError::Conflict));
    }
    assert!(sent(&env).is_empty());
    assert_eq!(env.bytes(PORT), held2(FRESH[2]));
    // Adopter lands between the sweeper's pin and its CAS: the CAS conflicts.
    let env = taken_over();
    env.arm(ordinal(&env), |f| foreign(f, PORT, &held2(FRESH[2])));
    assert_eq!(sweep(&env, SlotKind::Port), Err(HoldError::Conflict));
    assert_eq!(sent(&env), [path(PORT)]);
    assert_eq!(env.bytes(PORT), held2(FRESH[2]));
}

#[test]
fn sweeper_wins_race_and_adopter_never_publishes() {
    // Sweeper frees the old port between takeover and the adopter's port CAS.
    let env = both_held();
    let sweeper = env.client();
    let adopter = env.client();
    let Lookup::Found { revision: pin, .. } = sweeper.get(PORT).unwrap() else {
        panic!("missing port")
    };
    // Adopter records the takeover and minor, then its port PUT is lost.
    env.arm(FIRST + 2, |f| f.0.lock().unwrap().status = Some(503));
    assert_eq!(
        adopt_with(&adopter, &pending(), OPS, FRESH, &clock()),
        Err(HoldError::Ambiguous)
    );
    env.hook().fake.0.lock().unwrap().status = None;
    sweep_orphan(&sweeper, &pending(), OPS, FRESH, SlotKind::Port, FREE).unwrap();
    // The 503 also denied readback, poisoning this client. It cannot
    // send another PUT. Model the delayed CAS on a separate connection.
    assert_eq!(
        adopter.update(PORT, &held2(FRESH[2]), &pin),
        Err(WriteError::Ambiguous)
    );
    assert_eq!(
        env.client().update(PORT, &held2(FRESH[2]), &pin),
        Err(WriteError::Conflict)
    );
    assert_eq!(env.bytes(PORT), free(FREE));
    assert_eq!(env.bytes(VOL), takeover());
    assert_eq!(env.bytes(MINOR), held2(FRESH[1]));
    // The adopted minor is never freed.
    assert_eq!(sweep(&env, SlotKind::Minor), Err(HoldError::Conflict));
}

#[test]
fn stale_delayed_sweep_cas_loses() {
    let env = taken_over();
    let stale = env.client();
    let Lookup::Found { revision: pin, .. } = stale.get(PORT).unwrap() else {
        panic!("missing port")
    };
    foreign(&env.hook().fake, PORT, &held2(FRESH[2]));
    assert_eq!(
        stale.update(PORT, &free(FREE), &pin),
        Err(WriteError::Conflict)
    );
    assert_eq!(env.bytes(PORT), held2(FRESH[2]));
}

#[test]
fn lost_or_interrupted_reply_is_never_retried() {
    let env = taken_over();
    env.arm(ordinal(&env), |f| f.0.lock().unwrap().lose_put_reply = true);
    sweep(&env, SlotKind::Port).unwrap();
    assert_eq!(sent(&env), [path(PORT)]);
    assert_eq!(env.bytes(PORT), free(FREE));
    let env = taken_over();
    env.arm(ordinal(&env), |f| f.0.lock().unwrap().status = Some(503));
    assert_eq!(sweep(&env, SlotKind::Port), Err(HoldError::Ambiguous));
    env.hook().fake.0.lock().unwrap().status = None;
    assert_eq!(sent(&env), [path(PORT)]);
    assert_eq!(env.bytes(PORT), held(OPS[4]));
}
