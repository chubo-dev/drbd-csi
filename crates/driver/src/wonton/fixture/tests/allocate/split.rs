//! Conditional attempt 3 recovery after the attempt 2 takeover applied and
//! moved only the minor while the attempt 1 port stays held, over a real
//! [`FixtureStore`] with fake monotonic time and PUT-ordinal fault hooks.

use std::sync::atomic::Ordering;

use drbd_csi_store::allocator::SlotKind;
use drbd_csi_store::{Lookup, Revision, StateStore, WriteError};

use super::super::super::allocate::adopt::adopt_with;
use super::super::super::allocate::recover::{
    recover_split_with, recover_unmoved_with, recover_with,
};
use super::super::super::{HoldError, sweep_orphan};
use super::adopt::{FIRST, FRESH, both_held, clock, free, held2, path, ready2, sent, takeover};
use super::recover::{THIRD, held3, ordinal, ready3, takeover3};
use super::{EPOCH_KEY, Env, MINOR, OPS, PORT, VOL, foreign, full, held, pending};

/// Attempt 2 recorded its takeover and moved the minor; its port PUT was
/// never applied, so the attempt 1 port hold remains.
fn split() -> Env {
    let env = both_held();
    env.arm(FIRST + 2, |f| f.0.lock().unwrap().status = Some(503));
    assert_eq!(
        adopt_with(&env.client(), &pending(), OPS, FRESH, &clock()),
        Err(HoldError::Ambiguous)
    );
    env.hook().fake.0.lock().unwrap().status = None;
    assert_eq!(env.hook().puts.load(Ordering::SeqCst), FIRST + 3);
    assert_split_bytes(&env);
    env.hook().paths.lock().unwrap().clear();
    env
}

fn recover(env: &Env) -> Result<Revision, HoldError> {
    recover_split_with(&env.client(), &pending(), OPS, FRESH, THIRD, &clock())
}

fn assert_split_bytes(env: &Env) {
    assert_eq!(env.bytes(VOL), takeover());
    assert_eq!(env.bytes(MINOR), held2(FRESH[1]));
    assert_eq!(env.bytes(PORT), held(OPS[4]));
}

fn assert_split(env: &Env) {
    assert!(sent(env).is_empty());
    assert_split_bytes(env);
}

fn pin(env: &Env, key: &str) -> Revision {
    match env.client().get(key).unwrap() {
        Lookup::Found { revision, .. } => revision,
        Lookup::Absent => panic!("missing {key}"),
    }
}

#[test]
fn split_takeover_recovers_to_ready_attempt_3_in_order() {
    let env = split();
    let before = env.puts();
    let rev = recover(&env).unwrap();
    assert_eq!(sent(&env), [path(VOL), path(MINOR), path(PORT), path(VOL)]);
    assert_eq!(env.puts() - before, 4);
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
    let env = split();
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
            recover_split_with(&s, &pending(), OPS, FRESH, third, &clock()),
            Err(HoldError::Invalid)
        );
    }
    for fresh in [[51, 52, 53, 51], [0, 52, 53, 54], [OPS[0], 52, 53, 54]] {
        assert_eq!(
            recover_split_with(&s, &pending(), OPS, fresh, THIRD, &clock()),
            Err(HoldError::Invalid)
        );
    }
    assert_split(&env);
}

#[test]
fn other_recoveries_refuse_split_without_writes() {
    let env = split();
    let s = env.client();
    assert_eq!(
        recover_unmoved_with(&s, &pending(), OPS, FRESH, THIRD, &clock()),
        Err(HoldError::Conflict)
    );
    assert_eq!(
        recover_with(&s, &pending(), OPS, FRESH, 71, THIRD, &clock()),
        Err(HoldError::Conflict)
    );
    assert_split(&env);
}

#[test]
fn other_states_are_refused_without_writes() {
    let env = both_held();
    assert_eq!(recover(&env), Err(HoldError::Conflict));
    assert!(sent(&env).is_empty());
    for (key, bytes) in [
        (VOL, ready2()),
        (VOL, takeover3(91)),
        (MINOR, held(OPS[2])), // unmoved shape
        (PORT, held2(FRESH[2])),
        (PORT, free(71)), // swept shape
        (MINOR, held2(99)),
    ] {
        let env = split();
        foreign(&env.hook().fake, key, &bytes);
        assert_eq!(recover(&env), Err(HoldError::Conflict));
        assert!(sent(&env).is_empty());
        assert_eq!(env.bytes(key), bytes);
    }
}

#[test]
fn real_orphan_sweep_is_refused() {
    let env = split();
    sweep_orphan(&env.client(), &pending(), OPS, FRESH, SlotKind::Port, 71).unwrap();
    env.hook().paths.lock().unwrap().clear();
    assert_eq!(recover(&env), Err(HoldError::Conflict));
    assert!(sent(&env).is_empty());
}

#[test]
fn changes_during_wait_stop_before_any_write() {
    for (key, bytes) in [
        (VOL, takeover()), // same bytes, newer revision
        (MINOR, held2(FRESH[1])),
        (PORT, held(OPS[4])),
        (PORT, held2(FRESH[2])), // delayed attempt 2 port adoption
        (PORT, free(71)),        // orphan sweep
        (VOL, ready2()),
    ] {
        let env = split();
        let fake = &env.hook().fake;
        let c = clock().during(move || foreign(fake, key, &bytes));
        let r = recover_split_with(&env.client(), &pending(), OPS, FRESH, THIRD, &c);
        assert_eq!(r, Err(HoldError::Conflict));
        assert!(sent(&env).is_empty());
    }
}

#[test]
fn delayed_port_or_sweep_before_port_cas_wins_and_blocks_ready() {
    for bytes in [held2(FRESH[2]), free(71)] {
        let env = split();
        let at = ordinal(&env) + 2;
        let b = bytes.clone();
        env.arm(at, move |f| foreign(f, PORT, &b));
        assert_eq!(recover(&env), Err(HoldError::Conflict));
        assert_eq!(sent(&env), [path(VOL), path(MINOR), path(PORT)]);
        assert_eq!(env.bytes(VOL), takeover3(THIRD[0]));
        assert_eq!(env.bytes(MINOR), held3(THIRD[1]));
        assert_eq!(env.bytes(PORT), bytes);
    }
}

#[test]
fn delayed_attempt_2_writes_lose_after_slot_cas() {
    let env = split();
    let (vol, minor, port) = (pin(&env, VOL), pin(&env, MINOR), pin(&env, PORT));
    recover(&env).unwrap();
    let late = env.client();
    assert_eq!(
        late.update(PORT, &held2(FRESH[2]), &port),
        Err(WriteError::Conflict)
    );
    assert_eq!(
        late.update(PORT, &free(71), &port),
        Err(WriteError::Conflict)
    );
    assert_eq!(
        late.update(MINOR, &held2(FRESH[1]), &minor),
        Err(WriteError::Conflict)
    );
    assert_eq!(late.update(VOL, &ready2(), &vol), Err(WriteError::Conflict));
    assert_eq!(env.bytes(VOL), ready3());
    assert_eq!(env.bytes(MINOR), held3(THIRD[1]));
    assert_eq!(env.bytes(PORT), held3(THIRD[2]));
}

#[test]
fn stale_publication_is_refused() {
    let env = split();
    let at = ordinal(&env) + 2;
    env.arm(at, |f| foreign(f, VOL, &takeover3(THIRD[0])));
    assert_eq!(recover(&env), Err(HoldError::Conflict));
    assert_eq!(sent(&env), [path(VOL), path(MINOR), path(PORT)]);
    assert_eq!(env.bytes(VOL), takeover3(THIRD[0]));
}

#[test]
fn epoch_loss_and_selective_denial_stop_without_retry() {
    let env = split();
    foreign(&env.hook().fake, EPOCH_KEY, b"other-epoch-0000");
    assert_eq!(recover(&env), Err(HoldError::Unavailable));
    assert!(sent(&env).is_empty());

    let env = split();
    let at = ordinal(&env) + 2;
    env.arm(at, |f| {
        f.0.lock().unwrap().deny.insert(full(PORT), 403);
    });
    // The denial covers the port PUT and its readback. The caller cannot
    // establish whether it landed, even though the fake rejected the PUT.
    let s = env.client();
    assert_eq!(
        recover_split_with(&s, &pending(), OPS, FRESH, THIRD, &clock()),
        Err(HoldError::Ambiguous)
    );
    assert_eq!(sent(&env), [path(VOL), path(MINOR), path(PORT)]);
    env.hook().fake.0.lock().unwrap().deny.clear();
    assert_eq!(env.bytes(VOL), takeover3(THIRD[0]));
    assert_eq!(env.bytes(MINOR), held3(THIRD[1]));
    assert_eq!(env.bytes(PORT), held(OPS[4]));
    env.hook().paths.lock().unwrap().clear();
    assert_eq!(
        recover_split_with(&s, &pending(), OPS, FRESH, THIRD, &clock()),
        Err(HoldError::Unavailable)
    );
    assert!(sent(&env).is_empty());
}

#[test]
fn interruption_is_never_resumed() {
    let env = split();
    let at = ordinal(&env) + 2;
    env.arm(at, |f| f.0.lock().unwrap().status = Some(503));
    assert_eq!(recover(&env), Err(HoldError::Ambiguous));
    env.hook().fake.0.lock().unwrap().status = None;
    assert_eq!(sent(&env), [path(VOL), path(MINOR), path(PORT)]);
    assert_eq!(env.bytes(MINOR), held3(THIRD[1]));
    assert_eq!(env.bytes(PORT), held(OPS[4]));
    env.hook().paths.lock().unwrap().clear();
    assert_eq!(recover(&env), Err(HoldError::Conflict));
    assert!(sent(&env).is_empty());
}

#[test]
fn lost_ready_reply_accepts_only_exact_readback() {
    let env = split();
    let at = ordinal(&env) + 3;
    env.arm(at, |f| f.0.lock().unwrap().lose_put_reply = true);
    recover(&env).unwrap();
    assert_eq!(sent(&env).len(), 4);
    assert_eq!(env.bytes(VOL), ready3());
}
