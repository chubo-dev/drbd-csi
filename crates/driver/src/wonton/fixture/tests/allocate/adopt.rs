//! Conditional attempt 2 takeover from exact `BothHeld` over a real
//! [`FixtureStore`], with fake monotonic time and PUT-ordinal fault hooks.

use std::cell::{Cell, RefCell};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use drbd_csi_store::allocator::{Hold, Id, Slot, TAKEOVER_MS, Volume, VolumeState};
use drbd_csi_store::{Lookup, StateStore};

use super::super::super::allocate::adopt::{Clock, adopt_with};
use super::super::super::allocate::encode_volume;
use super::super::super::holds::encode;
use super::super::super::{HoldError, PairProgress, SCRATCH_PAIR, allocate_pair, inspect_pair};
use super::{EPOCH_KEY, Env, MINOR, OPS, PORT, VOL, foreign, full, held, owner, pending, ready};

pub(super) const FRESH: [Id; 4] = [51, 52, 53, 54];
/// PUT ordinal of the first adoption write after [`both_held`].
pub(super) const FIRST: usize = 7;

pub(super) struct FakeClock<'a> {
    base: Instant,
    elapsed: Cell<Duration>,
    step: Duration,
    sleeps: Cell<u32>,
    on_sleep: RefCell<Option<Box<dyn FnOnce() + 'a>>>,
}

impl<'a> FakeClock<'a> {
    fn new(step: Duration) -> Self {
        FakeClock {
            base: Instant::now(),
            elapsed: Cell::new(Duration::ZERO),
            step,
            sleeps: Cell::new(0),
            on_sleep: RefCell::new(None),
        }
    }

    pub(super) fn during(self, f: impl FnOnce() + 'a) -> Self {
        *self.on_sleep.borrow_mut() = Some(Box::new(f));
        self
    }
}

impl Clock for FakeClock<'_> {
    fn now(&self) -> Instant {
        self.base + self.elapsed.get()
    }
    /// Advances by at most `step`: a short sleep must not end the wait.
    fn sleep(&self, d: Duration) {
        self.sleeps.set(self.sleeps.get() + 1);
        self.elapsed.set(self.elapsed.get() + d.min(self.step));
        if let Some(f) = self.on_sleep.borrow_mut().take() {
            f();
        }
    }
}

pub(super) fn clock<'a>() -> FakeClock<'a> {
    FakeClock::new(Duration::from_millis(TAKEOVER_MS / 4 + 1))
}

pub(super) fn paired() -> Vec<u8> {
    encode_volume(&Volume {
        op: OPS[0],
        pair: Some(SCRATCH_PAIR),
        ..pending()
    })
    .into_bytes()
}

pub(super) fn takeover() -> Vec<u8> {
    encode_volume(&Volume {
        op: FRESH[0],
        pair: Some(SCRATCH_PAIR),
        attempt: 2,
        ..pending()
    })
    .into_bytes()
}

pub(super) fn ready2() -> Vec<u8> {
    encode_volume(&Volume {
        op: FRESH[3],
        pair: Some(SCRATCH_PAIR),
        attempt: 2,
        state: VolumeState::Ready,
        ..pending()
    })
    .into_bytes()
}

pub(super) fn held2(op: Id) -> Vec<u8> {
    encode(&Slot {
        op,
        hold: Some(Hold {
            attempt: 2,
            ..owner()
        }),
    })
    .into_bytes()
}

pub(super) fn free(op: Id) -> Vec<u8> {
    encode(&Slot { op, hold: None }).into_bytes()
}

/// Attempt 1 stalls at `BothHeld`: its ready PUT is never applied.
pub(super) fn both_held() -> Env {
    let env = Env::new();
    env.arm(6, |f| f.0.lock().unwrap().status = Some(503));
    assert_eq!(
        allocate_pair(&env.client(), &pending(), OPS),
        Err(HoldError::Ambiguous)
    );
    env.hook().fake.0.lock().unwrap().status = None;
    assert_eq!(env.hook().puts.load(Ordering::SeqCst), FIRST);
    assert_eq!(
        inspect_pair(&env.client(), &pending(), OPS),
        Ok(PairProgress::BothHeld)
    );
    env.hook().paths.lock().unwrap().clear();
    env
}

pub(super) fn sent(env: &Env) -> Vec<String> {
    env.hook().paths.lock().unwrap().clone()
}

pub(super) fn path(key: &str) -> String {
    format!("/v1/var/{}", full(key))
}

fn assert_untouched(env: &Env) {
    assert!(sent(env).is_empty());
    assert_eq!(env.bytes(MINOR), held(OPS[2]));
    assert_eq!(env.bytes(PORT), held(OPS[4]));
}

#[test]
fn adopts_after_full_wait_in_exact_order() {
    let env = both_held();
    let s = env.client();
    let c = clock();
    let rev = adopt_with(&s, &pending(), OPS, FRESH, &c).unwrap();
    // A short step never ends the wait early.
    assert!(c.elapsed.get() >= Duration::from_millis(TAKEOVER_MS));
    assert_eq!(c.sleeps.get(), 4);
    assert_eq!(sent(&env), [path(VOL), path(MINOR), path(PORT), path(VOL)]);
    assert_eq!(env.bytes(VOL), ready2());
    assert_eq!(env.bytes(MINOR), held2(FRESH[1]));
    assert_eq!(env.bytes(PORT), held2(FRESH[2]));
    assert_eq!(
        env.client().get(VOL),
        Ok(Lookup::Found {
            record: ready2(),
            revision: rev
        })
    );
}

#[test]
fn bad_inputs_send_nothing_and_never_wait() {
    let env = both_held();
    let s = env.client();
    for fresh in [
        [0, 52, 53, 54],
        [51, 52, 53, 51],
        [OPS[0], 52, 53, 54],
        [51, OPS[5], 53, 54],
        [51, 52, 21, 54],
        [51, 52, 53, 22],
        [51, 41, 53, 54],
    ] {
        let c = clock();
        assert_eq!(
            adopt_with(&s, &pending(), OPS, fresh, &c),
            Err(HoldError::Invalid)
        );
        assert_eq!(c.sleeps.get(), 0);
    }
    let mut v = pending();
    v.attempt = 2;
    let c = clock();
    assert_eq!(adopt_with(&s, &v, OPS, FRESH, &c), Err(HoldError::Invalid));
    assert_eq!(env.hook().puts.load(Ordering::SeqCst), FIRST);
    assert_untouched(&env);
}

#[test]
fn only_exact_both_held_is_taken_over() {
    // Ready attempt 1.
    let env = Env::new();
    allocate_pair(&env.client(), &pending(), OPS).unwrap();
    let puts = env.puts();
    let c = clock();
    assert_eq!(
        adopt_with(&env.client(), &pending(), OPS, FRESH, &c),
        Err(HoldError::Conflict)
    );
    assert_eq!((env.puts(), c.sleeps.get()), (puts, 0));
    // Partial or foreign holds.
    for (key, bytes) in [
        (PORT, free(99)),
        (MINOR, held(77)),
        (PORT, held2(OPS[4])),
        (MINOR, b"junk".to_vec()),
    ] {
        let env = both_held();
        foreign(&env.hook().fake, key, &bytes);
        let c = clock();
        assert_eq!(
            adopt_with(&env.client(), &pending(), OPS, FRESH, &c),
            Err(HoldError::Conflict)
        );
        assert_eq!(c.sleeps.get(), 0);
        assert!(sent(&env).is_empty());
        assert_eq!(env.bytes(VOL), paired());
    }
}

#[test]
fn drift_during_wait_stops_before_any_write() {
    type Edit = Box<dyn Fn(&Env)>;
    let cases: Vec<(Edit, HoldError)> = vec![
        // Same bytes, new revision.
        (
            Box::new(|e| foreign(&e.hook().fake, VOL, &paired())),
            HoldError::Conflict,
        ),
        (
            Box::new(|e| foreign(&e.hook().fake, MINOR, &held(OPS[2]))),
            HoldError::Conflict,
        ),
        // Old ready wins.
        (
            Box::new(|e| foreign(&e.hook().fake, VOL, &ready())),
            HoldError::Conflict,
        ),
        // Sweeper releases an old hold at its exact revision.
        (
            Box::new(|e| foreign(&e.hook().fake, PORT, &free(98))),
            HoldError::Conflict,
        ),
        // Epoch drift.
        (
            Box::new(|e| foreign(&e.hook().fake, EPOCH_KEY, b"other-epoch-0000")),
            HoldError::Unavailable,
        ),
        // Lost permission.
        (
            Box::new(|e| {
                let mut s = e.hook().fake.0.lock().unwrap();
                s.deny.insert(full(MINOR), 403);
            }),
            HoldError::Unavailable,
        ),
    ];
    for (edit, want) in cases {
        let env = both_held();
        let s = env.client();
        let c = clock().during(|| edit(&env));
        assert_eq!(adopt_with(&s, &pending(), OPS, FRESH, &c), Err(want));
        assert!(sent(&env).is_empty());
        assert_ne!(env.bytes(VOL), takeover());
    }
}

#[test]
fn races_after_takeover_leave_applied_writes() {
    // Old ready lands just before our volume CAS: it wins.
    let env = both_held();
    env.arm(FIRST, |f| foreign(f, VOL, &ready()));
    assert_eq!(
        adopt_with(&env.client(), &pending(), OPS, FRESH, &clock()),
        Err(HoldError::Conflict)
    );
    assert_eq!(env.bytes(VOL), ready());
    assert_eq!(env.bytes(MINOR), held(OPS[2]));
    assert_eq!(env.bytes(PORT), held(OPS[4]));
    // Sweeper frees the old port before our port CAS.
    let env = both_held();
    env.arm(FIRST + 2, |f| foreign(f, PORT, &free(97)));
    assert_eq!(
        adopt_with(&env.client(), &pending(), OPS, FRESH, &clock()),
        Err(HoldError::Conflict)
    );
    assert_eq!(sent(&env), [path(VOL), path(MINOR), path(PORT)]);
    assert_eq!(env.bytes(VOL), takeover());
    assert_eq!(env.bytes(MINOR), held2(FRESH[1]));
    assert_eq!(env.bytes(PORT), free(97));
    // Volume rewritten (same bytes) alongside the minor CAS: the recheck
    // before the port fails, so port and ready are never sent.
    let env = both_held();
    env.arm(FIRST + 1, |f| foreign(f, VOL, &takeover()));
    assert_eq!(
        adopt_with(&env.client(), &pending(), OPS, FRESH, &clock()),
        Err(HoldError::Conflict)
    );
    assert_eq!(sent(&env), [path(VOL), path(MINOR)]);
    assert_eq!(env.bytes(PORT), held(OPS[4]));
}

#[test]
fn interrupted_adoption_is_never_taken_over_again() {
    let env = both_held();
    env.arm(FIRST + 2, |f| f.0.lock().unwrap().status = Some(503));
    assert_eq!(
        adopt_with(&env.client(), &pending(), OPS, FRESH, &clock()),
        Err(HoldError::Ambiguous)
    );
    env.hook().fake.0.lock().unwrap().status = None;
    assert_eq!(env.bytes(VOL), takeover());
    assert_eq!(env.bytes(MINOR), held2(FRESH[1]));
    assert_eq!(env.bytes(PORT), held(OPS[4]));
    env.hook().paths.lock().unwrap().clear();
    let c = clock();
    assert_eq!(
        adopt_with(&env.client(), &pending(), OPS, [61, 62, 63, 64], &c),
        Err(HoldError::Conflict)
    );
    assert_eq!(c.sleeps.get(), 0);
    assert!(sent(&env).is_empty());
    assert_eq!(
        // Attempt 1 sees a hold now owned by a different attempt.
        inspect_pair(&env.client(), &pending(), OPS),
        Err(HoldError::Held)
    );
}

#[test]
fn lost_applied_replies_accept_only_exact_readback() {
    for at in FIRST..FIRST + 4 {
        let env = both_held();
        env.arm(at, |f| f.0.lock().unwrap().lose_put_reply = true);
        adopt_with(&env.client(), &pending(), OPS, FRESH, &clock()).unwrap();
        assert_eq!(sent(&env).len(), 4);
        assert_eq!(env.bytes(VOL), ready2());
        assert_eq!(env.bytes(MINOR), held2(FRESH[1]));
        assert_eq!(env.bytes(PORT), held2(FRESH[2]));
    }
}

#[test]
fn delayed_ready_cannot_replace_the_new_attempt() {
    let env = both_held();
    let old = env.client();
    let Lookup::Found { revision, .. } = old.get(VOL).unwrap() else {
        panic!("missing pending volume")
    };
    adopt_with(&env.client(), &pending(), OPS, FRESH, &clock()).unwrap();
    assert_eq!(
        old.update(VOL, &ready(), &revision),
        Err(drbd_csi_store::WriteError::Conflict)
    );
    assert_eq!(env.bytes(VOL), ready2());
    assert_eq!(env.bytes(MINOR), held2(FRESH[1]));
    assert_eq!(env.bytes(PORT), held2(FRESH[2]));
}
