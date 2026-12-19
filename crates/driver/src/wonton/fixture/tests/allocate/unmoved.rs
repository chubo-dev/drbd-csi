//! Conditional attempt 3 recovery after the attempt 2 takeover applied but
//! was interrupted before either slot moved, over a real [`FixtureStore`]
//! with fake monotonic time and PUT-ordinal fault hooks.

use std::sync::atomic::Ordering;

use drbd_csi_store::{Lookup, Revision, StateStore, WriteError};

use super::super::super::HoldError;
use super::super::super::allocate::adopt::adopt_with;
use super::super::super::allocate::recover::recover_unmoved_with;
use super::adopt::{FIRST, FRESH, both_held, clock, held2, path, ready2, sent, takeover};
use super::recover::{THIRD, held3, ordinal, ready3, takeover3};
use super::{EPOCH_KEY, Env, MINOR, OPS, PORT, VOL, foreign, full, held, pending};

/// Attempt 2 recorded its takeover; its minor PUT was never applied.
fn unmoved() -> Env {
    let env = both_held();
    env.arm(FIRST + 1, |f| f.0.lock().unwrap().status = Some(503));
    assert_eq!(
        adopt_with(&env.client(), &pending(), OPS, FRESH, &clock()),
        Err(HoldError::Ambiguous)
    );
    env.hook().fake.0.lock().unwrap().status = None;
    assert_eq!(env.hook().puts.load(Ordering::SeqCst), FIRST + 2);
    assert_unmoved_bytes(&env);
    env.hook().paths.lock().unwrap().clear();
    env
}

fn recover(env: &Env) -> Result<Revision, HoldError> {
    recover_unmoved_with(&env.client(), &pending(), OPS, FRESH, THIRD, &clock())
}

fn assert_unmoved_bytes(env: &Env) {
    assert_eq!(env.bytes(VOL), takeover());
    assert_eq!(env.bytes(MINOR), held(OPS[2]));
    assert_eq!(env.bytes(PORT), held(OPS[4]));
}

fn assert_unmoved(env: &Env) {
    assert!(sent(env).is_empty());
    assert_unmoved_bytes(env);
}

fn pin(env: &Env, key: &str) -> Revision {
    match env.client().get(key).unwrap() {
        Lookup::Found { revision, .. } => revision,
        Lookup::Absent => panic!("missing {key}"),
    }
}

#[test]
fn unmoved_takeover_recovers_to_ready_attempt_3_in_order() {
    let env = unmoved();
    let before = env.puts();
    let rev = recover(&env).unwrap();
    assert_eq!(sent(&env), [path(VOL), path(MINOR), path(PORT), path(VOL)]);
    assert_eq!(env.puts() - before, 4);
    assert_eq!(env.bytes(VOL), ready3());
    assert_eq!(env.bytes(MINOR), held3(THIRD[1]));
    assert_eq!(env.bytes(PORT), held3(THIRD[2]));
    assert_eq!(
        env.client().get(VOL),
        Ok(Lookup::Found {
            record: ready3(),
            revision: rev
        })
    );
    env.hook().paths.lock().unwrap().clear();
    assert_eq!(recover(&env), Err(HoldError::Conflict));
    assert!(sent(&env).is_empty());
}

#[test]
fn malformed_ids_send_nothing() {
    let env = unmoved();
    let s = env.client();
    for third in [
        [0, 82, 83, 84],
        [81, 82, 83, 81],
        [OPS[2], 82, 83, 84],
        [81, FRESH[1], 83, 84],
        [81, 82, 21, 84],
        [81, 82, 83, 43],
    ] {
        assert_eq!(
            recover_unmoved_with(&s, &pending(), OPS, FRESH, third, &clock()),
            Err(HoldError::Invalid)
        );
    }
    for fresh in [[51, 52, 53, 51], [0, 52, 53, 54], [OPS[0], 52, 53, 54]] {
        assert_eq!(
            recover_unmoved_with(&s, &pending(), OPS, fresh, THIRD, &clock()),
            Err(HoldError::Invalid)
        );
    }
    assert_unmoved(&env);
}

#[test]
fn other_states_are_refused_without_writes() {
    let env = both_held();
    assert_eq!(recover(&env), Err(HoldError::Conflict));
    assert!(sent(&env).is_empty());
    for (key, bytes) in [
        (VOL, ready2()),
        (VOL, takeover3(91)),
        (MINOR, held2(FRESH[1])), // attempt 2 minor already moved
        (PORT, held2(FRESH[2])),
        (MINOR, held(99)),
    ] {
        let env = unmoved();
        foreign(&env.hook().fake, key, &bytes);
        assert_eq!(recover(&env), Err(HoldError::Conflict));
        assert!(sent(&env).is_empty());
        assert_eq!(env.bytes(key), bytes);
    }
}

#[test]
fn changes_during_wait_stop_before_any_write() {
    for (key, bytes) in [
        (VOL, takeover()), // same bytes, newer revision
        (MINOR, held(OPS[2])),
        (PORT, held(OPS[4])),
        (MINOR, held2(FRESH[1])), // delayed attempt 2 minor adoption
        (VOL, ready2()),
    ] {
        let env = unmoved();
        let fake = &env.hook().fake;
        let c = clock().during(move || foreign(fake, key, &bytes));
        let r = recover_unmoved_with(&env.client(), &pending(), OPS, FRESH, THIRD, &c);
        assert_eq!(r, Err(HoldError::Conflict));
        assert!(sent(&env).is_empty());
    }
}

#[test]
fn delayed_attempt_2_minor_before_slot_cas_wins_and_stops() {
    let env = unmoved();
    let at = ordinal(&env) + 1;
    // The delayed attempt 2 minor CAS lands just before ours.
    env.arm(at, |f| foreign(f, MINOR, &held2(FRESH[1])));
    assert_eq!(recover(&env), Err(HoldError::Conflict));
    assert_eq!(sent(&env), [path(VOL), path(MINOR)]);
    assert_eq!(env.bytes(VOL), takeover3(THIRD[0]));
    assert_eq!(env.bytes(MINOR), held2(FRESH[1]));
    assert_eq!(env.bytes(PORT), held(OPS[4]));
}

#[test]
fn delayed_attempt_2_writes_lose_after_slot_cas() {
    let env = unmoved();
    let (vol, minor, port) = (pin(&env, VOL), pin(&env, MINOR), pin(&env, PORT));
    recover(&env).unwrap();
    let late = env.client();
    assert_eq!(
        late.update(MINOR, &held2(FRESH[1]), &minor),
        Err(WriteError::Conflict)
    );
    assert_eq!(
        late.update(PORT, &held2(FRESH[2]), &port),
        Err(WriteError::Conflict)
    );
    assert_eq!(late.update(VOL, &ready2(), &vol), Err(WriteError::Conflict));
    assert_eq!(env.bytes(VOL), ready3());
    assert_eq!(env.bytes(MINOR), held3(THIRD[1]));
    assert_eq!(env.bytes(PORT), held3(THIRD[2]));
}

#[test]
fn racing_change_after_takeover_stops_before_slots() {
    let env = unmoved();
    let at = ordinal(&env) + 1;
    env.arm(at, |f| foreign(f, VOL, &takeover3(91)));
    assert_eq!(recover(&env), Err(HoldError::Conflict));
    assert_eq!(sent(&env), [path(VOL), path(MINOR)]);
    assert_eq!(env.bytes(PORT), held(OPS[4]));
}

#[test]
fn stale_publication_is_refused() {
    // Volume rewritten with the same takeover bytes after both slots moved:
    // ready must not be published from the stale revision.
    let env = unmoved();
    let at = ordinal(&env) + 2;
    env.arm(at, |f| foreign(f, VOL, &takeover3(THIRD[0])));
    assert_eq!(recover(&env), Err(HoldError::Conflict));
    assert_eq!(sent(&env), [path(VOL), path(MINOR), path(PORT)]);
    assert_eq!(env.bytes(VOL), takeover3(THIRD[0]));
}

#[test]
fn epoch_loss_and_selective_denial_stop_and_poison() {
    let env = unmoved();
    foreign(&env.hook().fake, EPOCH_KEY, b"other-epoch-0000");
    assert_eq!(recover(&env), Err(HoldError::Unavailable));
    assert!(sent(&env).is_empty());

    // Minor readback denied after both slot writes, epoch still visible.
    let env = unmoved();
    let at = ordinal(&env) + 2;
    env.arm(at, |f| {
        f.0.lock().unwrap().deny.insert(full(MINOR), 403);
    });
    let s = env.client();
    assert_eq!(
        recover_unmoved_with(&s, &pending(), OPS, FRESH, THIRD, &clock()),
        Err(HoldError::Unavailable)
    );
    assert_eq!(sent(&env), [path(VOL), path(MINOR), path(PORT)]);
    env.hook().fake.0.lock().unwrap().deny.clear();
    assert_eq!(env.bytes(VOL), takeover3(THIRD[0]));
    assert_eq!(env.bytes(MINOR), held3(THIRD[1]));
    assert_eq!(env.bytes(PORT), held3(THIRD[2]));
    // The failed client stays poisoned: nothing more is sent.
    env.hook().paths.lock().unwrap().clear();
    assert_eq!(
        recover_unmoved_with(&s, &pending(), OPS, FRESH, THIRD, &clock()),
        Err(HoldError::Unavailable)
    );
    assert!(sent(&env).is_empty());
}

#[test]
fn interruption_is_never_resumed() {
    let env = unmoved();
    let at = ordinal(&env) + 1;
    env.arm(at, |f| f.0.lock().unwrap().status = Some(503));
    assert_eq!(recover(&env), Err(HoldError::Ambiguous));
    env.hook().fake.0.lock().unwrap().status = None;
    assert_eq!(sent(&env), [path(VOL), path(MINOR)]);
    assert_eq!(env.bytes(VOL), takeover3(THIRD[0]));
    assert_eq!(env.bytes(MINOR), held(OPS[2]));
    env.hook().paths.lock().unwrap().clear();
    assert_eq!(recover(&env), Err(HoldError::Conflict));
    assert!(sent(&env).is_empty());
}
