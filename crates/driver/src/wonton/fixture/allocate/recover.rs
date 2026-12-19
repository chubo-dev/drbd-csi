//! Fixture-only conditional recovery of an attempt 2 takeover that lost its
//! port adoption race to [`sweep_orphan`](super::sweep_orphan), into a ready
//! attempt 3 on the same [`SCRATCH_PAIR`]. Not production wiring and confers
//! no authority.
//!
//! # Trust model
//!
//! The [`adopt_pair`](super::adopt_pair) and
//! [`sweep_orphan`](super::sweep_orphan) trust models apply unchanged:
//! exclusive, never-restored namespace with the external seed and epoch pins,
//! globally fresh caller IDs and exactly one writer per attempt.
//!
//! # Sequence
//!
//! Every step continues only after an exact direct readback; nothing is
//! retried, released or cleaned up, and attempt 2 is never resumed.
//!
//! 1. Validate all inputs before any request: `fresh`, `free_op` and `third`
//!    nonzero, distinct and disjoint from each other and every old input ID.
//! 2. Observe the exact lost race: paired pending attempt 2 volume
//!    (`fresh[0]`), attempt 2 minor hold (`fresh[1]`), canonical free port
//!    (`free_op`), then the volume again at the same revision.
//! 3. Wait the full [`TAKEOVER_MS`](drbd_csi_store::allocator::TAKEOVER_MS)
//!    of local monotonic time, repeat the observation and require identical
//!    bytes and revisions.
//! 4. CAS the volume from the observed revision to paired pending attempt 3
//!    (`third[0]`), same incarnation and pair.
//! 5. Recheck the takeover, CAS the minor from its observed revision to the
//!    attempt 3 hold (`third[1]`); recheck, then acquire the port from its
//!    observed free revision (`third[2]`).
//! 6. Recheck both new holds and the takeover, then CAS ready (`third[3]`).
//!
//! # Races
//!
//! A delayed attempt 2 write (minor, port or ready) conflicts at its stale
//! revision once step 4 or 5 has landed, and any such write landing first
//! makes step 3 or a later CAS conflict. A different state (swept minor,
//! held port, ready, another takeover) is refused without a write.
//!
//! [`recover_unmoved_pair`] covers the other interruption: the attempt 2
//! takeover applied but neither slot moved. Step 2 instead observes the
//! exact attempt 1 minor and port holds; every other step is shared.
//! [`recover_split_pair`] covers the takeover plus moved minor with the
//! attempt 1 port still held: step 2 observes the attempt 2 minor hold and
//! the exact attempt 1 port hold.

use drbd_csi_store::Revision;
use drbd_csi_store::allocator::{Id, Slot, SlotKind, Volume};

use super::super::super::Transport;
use super::super::FixtureStore;
use super::super::HoldError;
use super::super::holds::{encode, key};
use super::adopt::{
    Clock, Observed, RealClock, adoption, attempt_records, found, old_ids, publish, wait,
};
use super::exact;

/// Takes over the attempt 2 of `pending` (started by
/// [`adopt_pair`](super::adopt_pair) with `ops` and `fresh`) whose port was
/// freed by [`sweep_orphan`](super::sweep_orphan) with `free_op`, and
/// publishes ready attempt 3. `third` are
/// `[takeover, minor held, port held, ready]`. Returns the ready revision.
pub fn recover_swept_pair(
    store: &FixtureStore<'_, impl Transport>,
    pending: &Volume,
    ops: [Id; 6],
    fresh: [Id; 4],
    free_op: Id,
    third: [Id; 4],
) -> Result<Revision, HoldError> {
    recover_with(store, pending, ops, fresh, free_op, third, &RealClock)
}

pub(in super::super) fn recover_with(
    store: &FixtureStore<'_, impl Transport>,
    pending: &Volume,
    ops: [Id; 6],
    fresh: [Id; 4],
    free_op: Id,
    third: [Id; 4],
    clock: &impl Clock,
) -> Result<Revision, HoldError> {
    recover_from(
        store,
        pending,
        ops,
        fresh,
        Shape::Swept(free_op),
        third,
        clock,
    )
}

/// Takes over the attempt 2 of `pending` (started by
/// [`adopt_pair`](super::adopt_pair) with `ops` and `fresh`) that recorded
/// its takeover but was interrupted before either slot moved, so both exact
/// attempt 1 holds remain. Publishes ready attempt 3 through the same
/// conditional sequence as [`recover_swept_pair`], with the minor and port
/// CAS from their observed attempt 1 hold revisions. `third` are
/// `[takeover, minor held, port held, ready]`. Returns the ready revision.
/// Never resumes attempt 2, releases or retries.
pub fn recover_unmoved_pair(
    store: &FixtureStore<'_, impl Transport>,
    pending: &Volume,
    ops: [Id; 6],
    fresh: [Id; 4],
    third: [Id; 4],
) -> Result<Revision, HoldError> {
    recover_unmoved_with(store, pending, ops, fresh, third, &RealClock)
}

pub(in super::super) fn recover_unmoved_with(
    store: &FixtureStore<'_, impl Transport>,
    pending: &Volume,
    ops: [Id; 6],
    fresh: [Id; 4],
    third: [Id; 4],
    clock: &impl Clock,
) -> Result<Revision, HoldError> {
    recover_from(store, pending, ops, fresh, Shape::Unmoved, third, clock)
}

/// Takes over the attempt 2 of `pending` (started by
/// [`adopt_pair`](super::adopt_pair) with `ops` and `fresh`) that recorded
/// its takeover and moved only the minor, so the exact attempt 1 port hold
/// remains. Publishes ready attempt 3 through the same conditional sequence
/// as [`recover_swept_pair`], with the minor CAS from the observed attempt 2
/// hold and the port CAS from the observed attempt 1 hold. `third` are
/// `[takeover, minor held, port held, ready]`. Returns the ready revision.
/// Never resumes attempt 2, releases or retries.
pub fn recover_split_pair(
    store: &FixtureStore<'_, impl Transport>,
    pending: &Volume,
    ops: [Id; 6],
    fresh: [Id; 4],
    third: [Id; 4],
) -> Result<Revision, HoldError> {
    recover_split_with(store, pending, ops, fresh, third, &RealClock)
}

pub(in super::super) fn recover_split_with(
    store: &FixtureStore<'_, impl Transport>,
    pending: &Volume,
    ops: [Id; 6],
    fresh: [Id; 4],
    third: [Id; 4],
    clock: &impl Clock,
) -> Result<Revision, HoldError> {
    recover_from(store, pending, ops, fresh, Shape::Split, third, clock)
}

/// The single interruption the caller expects; never a fallback.
enum Shape {
    /// Minor moved to attempt 2, port freed by this sweep operation.
    Swept(Id),
    /// Takeover recorded, both attempt 1 holds intact.
    Unmoved,
    /// Takeover recorded, minor moved to attempt 2, attempt 1 port held.
    Split,
}

/// The caller specifies exactly one expected interruption, never a fallback.
fn recover_from(
    store: &FixtureStore<'_, impl Transport>,
    pending: &Volume,
    ops: [Id; 6],
    fresh: [Id; 4],
    shape: Shape,
    third: [Id; 4],
    clock: &impl Clock,
) -> Result<Revision, HoldError> {
    let (old, second) = adoption(pending, &ops, &fresh)?;
    let mut used = old_ids(pending, &ops);
    used.extend(fresh);
    let swept_port = match shape {
        Shape::Swept(op) => Some(op),
        Shape::Unmoved | Shape::Split => None,
    };
    for id in swept_port.into_iter().chain(third) {
        if id == 0 || used.contains(&id) {
            return Err(HoldError::Invalid);
        }
        used.push(id);
    }
    let next = attempt_records(pending, &old.owner, 3, &third)?;
    let (minor_hold, port_state) = match shape {
        Shape::Swept(op) => (second.minor_new, encode(&Slot { op, hold: None })),
        Shape::Unmoved => (old.minor_held, old.port_held),
        Shape::Split => (second.minor_new, old.port_held),
    };

    let observe = || -> Result<Observed, HoldError> {
        let volume = found(store, &old.key, &second.takeover)?;
        let minor = found(store, &key(SlotKind::Minor), &minor_hold)?;
        let port = found(store, &key(SlotKind::Port), &port_state)?;
        if !exact(store, &old.key, &second.takeover, &volume)? {
            return Err(HoldError::Conflict);
        }
        Ok(Observed {
            volume,
            minor,
            port,
        })
    };
    let first = observe()?;
    wait(clock);
    if observe()? != first {
        return Err(HoldError::Conflict);
    }
    publish(store, &old.key, &next, &first)
}
