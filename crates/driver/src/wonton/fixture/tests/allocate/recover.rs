//! Conditional attempt 3 recovery after a sweeper won the attempt 2 port
//! adoption race, over a real [`FixtureStore`] with fake monotonic time and
//! PUT-ordinal fault hooks.

use std::sync::atomic::Ordering;

use drbd_csi_store::allocator::{Hold, Id, Slot, SlotKind, Volume, VolumeState};
use drbd_csi_store::{Lookup, Revision, StateStore, WriteError};

use super::super::super::allocate::adopt::adopt_with;
use super::super::super::allocate::encode_volume;
use super::super::super::allocate::recover::recover_with;
use super::super::super::holds::encode;
use super::super::super::{HoldError, SCRATCH_PAIR, sweep_orphan};
use super::adopt::{FIRST, FRESH, both_held, clock, free, held2, path, ready2, sent, takeover};
use super::{EPOCH_KEY, Env, MINOR, OPS, PORT, VOL, foreign, full, owner, pending};

const FREE: Id = 71;
pub(super) const THIRD: [Id; 4] = [81, 82, 83, 84];

pub(super) fn ordinal(env: &Env) -> usize {
    env.hook().puts.load(Ordering::SeqCst)
}

pub(super) fn takeover3(op: Id) -> Vec<u8> {
    encode_volume(&Volume {
        op,
        pair: Some(SCRATCH_PAIR),
        attempt: 3,
        ..pending()
    })
    .into_bytes()
}

pub(super) fn ready3() -> Vec<u8> {
    encode_volume(&Volume {
        op: THIRD[3],
        pair: Some(SCRATCH_PAIR),
        attempt: 3,
        state: VolumeState::Ready,
        ..pending()
    })
    .into_bytes()
}

pub(super) fn held3(op: Id) -> Vec<u8> {
    encode(&Slot {
        op,
        hold: Some(Hold {
            attempt: 3,
            ..owner()
        }),
    })
    .into_bytes()
}

/// Attempt 2 recorded the takeover and minor, its port PUT was lost, and
/// the sweeper freed the attempt 1 port first.
fn swept() -> Env {
    let env = both_held();
    env.arm(FIRST + 2, |f| f.0.lock().unwrap().status = Some(503));
    assert_eq!(
        adopt_with(&env.client(), &pending(), OPS, FRESH, &clock()),
        Err(HoldError::Ambiguous)
    );
    env.hook().fake.0.lock().unwrap().status = None;
    sweep_orphan(&env.client(), &pending(), OPS, FRESH, SlotKind::Port, FREE).unwrap();
    assert_eq!(env.bytes(VOL), takeover());
    assert_eq!(env.bytes(MINOR), held2(FRESH[1]));
    assert_eq!(env.bytes(PORT), free(FREE));
    env.hook().paths.lock().unwrap().clear();
    env
}

fn recover(env: &Env) -> Result<Revision, HoldError> {
    recover_with(&env.client(), &pending(), OPS, FRESH, FREE, THIRD, &clock())
}

fn assert_swept(env: &Env) {
    assert!(sent(env).is_empty());
    assert_eq!(env.bytes(VOL), takeover());
    assert_eq!(env.bytes(MINOR), held2(FRESH[1]));
    assert_eq!(env.bytes(PORT), free(FREE));
}

#[test]
fn sweep_winner_recovers_to_ready_attempt_3_in_order() {
    let env = swept();
    let rev = recover(&env).unwrap();
    assert_eq!(sent(&env), [path(VOL), path(MINOR), path(PORT), path(VOL)]);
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
    // Never repeated: ready attempt 3 is not the lost race.
    env.hook().paths.lock().unwrap().clear();
    assert_eq!(recover(&env), Err(HoldError::Conflict));
    assert!(sent(&env).is_empty());
}

#[test]
fn wrong_ids_send_nothing() {
    let env = swept();
    let s = env.client();
    for free_op in [0, 21, 22, 41, OPS[0], FRESH[0], THIRD[0]] {
        assert_eq!(
            recover_with(&s, &pending(), OPS, FRESH, free_op, THIRD, &clock()),
            Err(HoldError::Invalid)
        );
    }
    for third in [
        [0, 82, 83, 84],
        [81, 82, 83, 81],
        [OPS[2], 82, 83, 84],
        [81, FRESH[1], 83, 84],
        [81, 82, FREE, 84],
        [81, 82, 83, 43],
    ] {
        assert_eq!(
            recover_with(&s, &pending(), OPS, FRESH, FREE, third, &clock()),
            Err(HoldError::Invalid)
        );
    }
    assert_eq!(
        recover_with(&s, &pending(), OPS, [51, 52, 53, 51], FREE, THIRD, &clock()),
        Err(HoldError::Invalid)
    );
    assert_swept(&env);
}

#[test]
fn other_states_are_refused_without_writes() {
    // Old attempt 1, still both held.
    let env = both_held();
    assert_eq!(recover(&env), Err(HoldError::Conflict));
    assert!(sent(&env).is_empty());
    // Swept minor instead of port.
    let env = swept();
    foreign(&env.hook().fake, MINOR, &free(FREE));
    foreign(&env.hook().fake, PORT, &held2(FRESH[2]));
    assert_eq!(recover(&env), Err(HoldError::Conflict));
    assert!(sent(&env).is_empty());
    // Attempt 2 ready, another takeover, attempt 2 port hold, other free op.
    for (key, bytes) in [
        (VOL, ready2()),
        (VOL, takeover3(91)),
        (PORT, held2(FRESH[2])),
        (PORT, free(98)),
        (MINOR, held2(99)),
    ] {
        let env = swept();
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
        (MINOR, held2(FRESH[1])),
        (PORT, free(FREE)),
        (PORT, held2(FRESH[2])), // delayed attempt 2 hold
        (VOL, ready2()),         // delayed attempt 2 ready
    ] {
        let env = swept();
        let fake = &env.hook().fake;
        let c = clock().during(move || foreign(fake, key, &bytes));
        let r = recover_with(&env.client(), &pending(), OPS, FRESH, FREE, THIRD, &c);
        assert_eq!(r, Err(HoldError::Conflict));
        assert!(sent(&env).is_empty());
    }
}

#[test]
fn racing_takeover_wins_and_nothing_else_is_written() {
    let env = swept();
    env.arm(ordinal(&env), |f| foreign(f, VOL, &takeover3(91)));
    assert_eq!(recover(&env), Err(HoldError::Conflict));
    assert_eq!(sent(&env), [path(VOL)]);
    assert_eq!(env.bytes(VOL), takeover3(91));
    assert_eq!(env.bytes(MINOR), held2(FRESH[1]));
    assert_eq!(env.bytes(PORT), free(FREE));
}

#[test]
fn racing_change_after_takeover_stops_before_slots() {
    let env = swept();
    let at = ordinal(&env) + 1;
    env.arm(at, |f| foreign(f, VOL, &takeover3(91)));
    assert_eq!(recover(&env), Err(HoldError::Conflict));
    // The minor PUT was already sent; the port is never acquired.
    assert_eq!(sent(&env), [path(VOL), path(MINOR)]);
    assert_eq!(env.bytes(PORT), free(FREE));
}

#[test]
fn delayed_attempt_2_writes_lose_after_recovery() {
    let env = swept();
    let s = env.client();
    let pin = |key| match s.get(key).unwrap() {
        Lookup::Found { revision, .. } => revision,
        Lookup::Absent => panic!("missing {key}"),
    };
    let (vol, port) = (pin(VOL), pin(PORT));
    recover(&env).unwrap();
    let late = env.client();
    assert_eq!(late.update(VOL, &ready2(), &vol), Err(WriteError::Conflict));
    assert_eq!(
        late.update(PORT, &held2(FRESH[2]), &port),
        Err(WriteError::Conflict)
    );
    assert_eq!(env.bytes(VOL), ready3());
    assert_eq!(env.bytes(PORT), held3(THIRD[2]));
}

#[test]
fn epoch_or_selective_denial_stops_without_retry() {
    let env = swept();
    foreign(&env.hook().fake, EPOCH_KEY, b"other-epoch-0000");
    assert_eq!(recover(&env), Err(HoldError::Unavailable));
    assert!(sent(&env).is_empty());
    // Port hidden while the epoch stays visible.
    let env = swept();
    env.hook()
        .fake
        .0
        .lock()
        .unwrap()
        .deny
        .insert(full(PORT), 403);
    assert_eq!(recover(&env), Err(HoldError::Unavailable));
    assert_swept(&env);
    // Port denied after the minor adoption: one port PUT at most, no retry.
    let env = swept();
    let at = ordinal(&env) + 1;
    env.arm(at, |f| {
        f.0.lock().unwrap().deny.insert(full(PORT), 403);
    });
    assert_eq!(recover(&env), Err(HoldError::Ambiguous));
    assert_eq!(sent(&env), [path(VOL), path(MINOR)]);
    env.hook().fake.0.lock().unwrap().deny.clear();
    assert_eq!(env.bytes(VOL), takeover3(THIRD[0]));
    assert_eq!(env.bytes(MINOR), held3(THIRD[1]));
    assert_eq!(env.bytes(PORT), free(FREE));
}

#[test]
fn interruption_is_never_resumed() {
    let env = swept();
    let at = ordinal(&env) + 1;
    env.arm(at, |f| f.0.lock().unwrap().status = Some(503));
    assert_eq!(recover(&env), Err(HoldError::Ambiguous));
    env.hook().fake.0.lock().unwrap().status = None;
    assert_eq!(sent(&env), [path(VOL), path(MINOR)]);
    assert_eq!(env.bytes(VOL), takeover3(THIRD[0]));
    assert_eq!(env.bytes(MINOR), held2(FRESH[1]));
    env.hook().paths.lock().unwrap().clear();
    assert_eq!(recover(&env), Err(HoldError::Conflict));
    assert!(sent(&env).is_empty());
}

#[test]
fn lost_ready_reply_accepts_only_exact_readback() {
    let env = swept();
    let at = ordinal(&env) + 3;
    env.arm(at, |f| f.0.lock().unwrap().lose_put_reply = true);
    recover(&env).unwrap();
    assert_eq!(sent(&env).len(), 4);
    assert_eq!(env.bytes(VOL), ready3());
}
