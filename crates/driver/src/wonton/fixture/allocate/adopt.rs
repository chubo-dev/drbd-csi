//! Fixture-only conditional takeover of a stalled attempt 1 that reached
//! [`PairProgress::BothHeld`](super::PairProgress::BothHeld), into a ready
//! attempt 2 on the same [`SCRATCH_PAIR`]. Not production wiring and confers
//! no authority.
//!
//! # Trust model
//!
//! The [`allocate_pair`](super::allocate_pair) trust model applies
//! unchanged: exclusive, fresh, never-restored namespace with the external
//! seed and epoch pins, globally fresh caller IDs and exactly one writer per
//! attempt. Nothing outside these modules releases the scratch holds.
//!
//! # Sequence
//!
//! Every step continues only after an exact direct readback; nothing is
//! retried, released or cleaned up, and no lock is held while waiting.
//!
//! 1. Validate all inputs before any request. `fresh` must be nonzero,
//!    distinct, and disjoint from every old input ID (pending op and
//!    incarnation, `ops`, member incarnations).
//! 2. Observe exact attempt 1 `BothHeld`: the paired volume bytes and
//!    revision, both exact attempt 1 holds pinned by revision, then the
//!    volume again at the same revision.
//! 3. Wait [`TAKEOVER_MS`] of monotonic time measured here, never supplied by
//!    the caller, then repeat the full observation and require identical
//!    bytes *and* revisions. A rewrite of the same bytes is drift.
//! 4. CAS the volume from the original paired revision to the same pair at
//!    attempt 2 (`fresh[0]`). This is the takeover point: the old writer's
//!    ready CAS from the paired revision can no longer succeed.
//! 5. Recheck the takeover, CAS the minor from its pinned revision to the
//!    same owner at attempt 2 (`fresh[1]`); recheck the takeover, then the
//!    port likewise (`fresh[2]`).
//! 6. Recheck both new holds and the takeover exactly, then CAS `ready`
//!    (`fresh[3]`) from the takeover revision.
//!
//! # Races
//!
//! If the old attempt publishes `ready` first, step 4 conflicts and the old
//! ready wins. An orphan sweeper may act only at the exact old slot
//! revision; if it does first, the slot CAS conflicts and the attempt stops
//! with the takeover recorded and whatever holds were already moved left in
//! place. Interruption leaves exactly the applied writes. A partially
//! adopted state is never taken over again: it no longer matches step 2.

use std::time::{Duration, Instant};

use drbd_csi_store::allocator::{Hold, Id, Slot, SlotKind, Volume, VolumeState};
use drbd_csi_store::{Lookup, MAX_RECORD_BYTES, Revision, StateStore};

use super::super::super::Transport;
use super::super::FixtureStore;
use super::super::holds::{encode, key};
use super::super::{HoldError, SCRATCH_PAIR};
use super::{Plan, encode_volume, exact, plan, write};

use drbd_csi_store::allocator::TAKEOVER_MS;

/// Monotonic time source. Only tests substitute it.
pub(in super::super) trait Clock {
    fn now(&self) -> Instant;
    fn sleep(&self, d: Duration);
}

pub(super) struct RealClock;

impl Clock for RealClock {
    fn now(&self) -> Instant {
        Instant::now()
    }
    fn sleep(&self, d: Duration) {
        std::thread::sleep(d);
    }
}

/// Takes over attempt 1 of `pending`, started by
/// [`allocate_pair`](super::allocate_pair) with `ops`, once it has stayed
/// exactly `BothHeld` for [`TAKEOVER_MS`], and publishes ready attempt 2.
/// `fresh` are `[takeover, minor held, port held, ready]`. Returns the ready
/// revision. See the module documentation.
pub fn adopt_pair(
    store: &FixtureStore<'_, impl Transport>,
    pending: &Volume,
    ops: [Id; 6],
    fresh: [Id; 4],
) -> Result<Revision, HoldError> {
    adopt_with(store, pending, ops, fresh, &RealClock)
}

#[derive(PartialEq)]
pub(super) struct Observed {
    pub(super) volume: Revision,
    pub(super) minor: Revision,
    pub(super) port: Revision,
}

pub(in super::super) fn adopt_with(
    store: &FixtureStore<'_, impl Transport>,
    pending: &Volume,
    ops: [Id; 6],
    fresh: [Id; 4],
    clock: &impl Clock,
) -> Result<Revision, HoldError> {
    let (old, next) = adoption(pending, &ops, &fresh)?;

    let first = observe(store, &old)?;
    wait(clock);
    let second = observe(store, &old)?;
    if second.volume != first.volume || second.minor != first.minor || second.port != first.port {
        return Err(HoldError::Conflict);
    }

    publish(store, &old.key, &next, &first)
}

/// Shared takeover tail: CAS `next.takeover` from the observed volume
/// revision, then each slot from its observed revision after rechecking the
/// takeover, recheck both new holds and the takeover, then CAS ready.
pub(super) fn publish(
    store: &FixtureStore<'_, impl Transport>,
    vol: &str,
    next: &Adoption,
    from: &Observed,
) -> Result<Revision, HoldError> {
    let t_rev = write(store, vol, &next.takeover, Some(&from.volume))?;
    let mut new_revs = Vec::with_capacity(2);
    for (kind, record, rev) in [
        (SlotKind::Minor, &next.minor_new, &from.minor),
        (SlotKind::Port, &next.port_new, &from.port),
    ] {
        if !exact(store, vol, &next.takeover, &t_rev)? {
            return Err(HoldError::Conflict);
        }
        new_revs.push((kind, record, write(store, &key(kind), record, Some(rev))?));
    }
    for (kind, record, rev) in &new_revs {
        if !exact(store, &key(*kind), record, rev)? {
            return Err(HoldError::Conflict);
        }
    }
    if !exact(store, vol, &next.takeover, &t_rev)? {
        return Err(HoldError::Conflict);
    }
    write(store, vol, &next.ready, Some(&t_rev))
}

/// Canonical attempt 2 records derived from the attempt 1 inputs.
pub(super) struct Adoption {
    /// Paired pending attempt 2 volume (`fresh[0]`).
    pub(super) takeover: String,
    pub(super) ready: String,
    pub(super) minor_new: String,
    pub(super) port_new: String,
}

/// Validates attempt 1 inputs and `fresh` before any request, and builds
/// every attempt 2 record. Shared with the orphan sweeper so both agree on
/// the exact takeover bytes.
pub(super) fn adoption(
    pending: &Volume,
    ops: &[Id; 6],
    fresh: &[Id; 4],
) -> Result<(Plan, Adoption), HoldError> {
    let old = plan(pending, ops)?;
    let used = old_ids(pending, ops);
    let fresh_ok = fresh
        .iter()
        .enumerate()
        .all(|(i, &id)| id != 0 && !used.contains(&id) && !fresh[..i].contains(&id));
    if !fresh_ok {
        return Err(HoldError::Invalid);
    }
    let next = attempt_records(pending, &old.owner, 2, fresh)?;
    Ok((old, next))
}

/// Canonical paired pending, ready and held records for `attempt` of the
/// same incarnation on [`SCRATCH_PAIR`]. `ids` are
/// `[takeover, minor held, port held, ready]`; the caller validates them.
pub(super) fn attempt_records(
    pending: &Volume,
    owner: &Hold,
    attempt: u32,
    fresh: &[Id; 4],
) -> Result<Adoption, HoldError> {
    let takeover_v = Volume {
        op: fresh[0],
        pair: Some(SCRATCH_PAIR),
        attempt,
        ..pending.clone()
    };
    let ready_v = Volume {
        op: fresh[3],
        state: VolumeState::Ready,
        ..takeover_v.clone()
    };
    let takeover = encode_volume(&takeover_v);
    let ready = encode_volume(&ready_v);
    let owner = Hold {
        attempt,
        ..owner.clone()
    };
    let held = |op| {
        encode(&Slot {
            op,
            hold: Some(owner.clone()),
        })
    };
    let minor_new = held(fresh[1]);
    let port_new = held(fresh[2]);
    if [&takeover, &ready, &minor_new, &port_new]
        .iter()
        .any(|r| r.len() > MAX_RECORD_BYTES)
    {
        return Err(HoldError::Invalid);
    }
    Ok(Adoption {
        takeover,
        ready,
        minor_new,
        port_new,
    })
}

/// Every attempt 1 input ID: pending op and incarnation, `ops`, members.
pub(super) fn old_ids(pending: &Volume, ops: &[Id; 6]) -> Vec<Id> {
    let mut used: Vec<Id> = vec![pending.op, pending.incarnation];
    used.extend(ops);
    used.extend(pending.placement.replicas.iter().map(|m| m.incarnation));
    used
}

/// Exact attempt 1 `BothHeld`: volume, minor, port, volume again.
fn observe(store: &FixtureStore<'_, impl Transport>, old: &Plan) -> Result<Observed, HoldError> {
    let volume = found(store, &old.key, &old.paired)?;
    let minor = found(store, &key(SlotKind::Minor), &old.minor_held)?;
    let port = found(store, &key(SlotKind::Port), &old.port_held)?;
    if !exact(store, &old.key, &old.paired, &volume)? {
        return Err(HoldError::Conflict);
    }
    Ok(Observed {
        volume,
        minor,
        port,
    })
}

pub(super) fn found(
    store: &FixtureStore<'_, impl Transport>,
    key: &str,
    record: &str,
) -> Result<Revision, HoldError> {
    match store.get(key).map_err(|_| HoldError::Unavailable)? {
        Lookup::Found {
            record: r,
            revision,
        } if r == record.as_bytes() => Ok(revision),
        _ => Err(HoldError::Conflict),
    }
}

/// Sleeps until [`TAKEOVER_MS`] of monotonic time has elapsed since entry.
pub(super) fn wait(clock: &impl Clock) {
    let need = Duration::from_millis(TAKEOVER_MS);
    let start = clock.now();
    loop {
        let elapsed = clock.now().saturating_duration_since(start);
        if elapsed >= need {
            return;
        }
        clock.sleep(need - elapsed);
    }
}
