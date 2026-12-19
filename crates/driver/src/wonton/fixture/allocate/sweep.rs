//! Fixture-only conditional recycling of one attempt 1 hold orphaned by an
//! [`adopt_pair`](super::adopt_pair) takeover on the fixed [`SCRATCH_PAIR`].
//! Not production wiring and confers no authority.
//!
//! # Trust model
//!
//! The [`allocate_pair`](super::allocate_pair) and
//! [`adopt_pair`](super::adopt_pair) trust models apply unchanged: the same
//! pinned epoch and manifest, an exclusive never-restored namespace, globally
//! fresh caller IDs and exactly one writer per attempt.
//!
//! # Proof of orphan
//!
//! The volume attempt only ever increases, so the exact paired pending
//! attempt 2 record of the same incarnation (`fresh[0]`) proves attempt 1
//! can no longer publish ready. The old hold is read and its revision pinned
//! *first*; the volume is read second. Any later change to the slot makes the
//! single free CAS conflict.
//!
//! # Sequence
//!
//! 1. Validate all inputs before any request, including `free_op`: nonzero
//!    and disjoint from every old input, `fresh` and member ID.
//! 2. GET the exact attempt 1 hold of `kind` and pin its revision.
//! 3. GET the exact attempt 2 takeover volume. Absent is
//!    [`HoldError::Unavailable`]; any other bytes are a conflict.
//! 4. CAS canonical free (`free_op`) at the pinned slot revision, accepted
//!    only on exact readback. Nothing else is written, retried or cleaned up.
//!
//! # Races
//!
//! The delayed adopter and the sweeper both CAS from the same pinned old slot
//! revision: whichever lands first wins and the other conflicts. If the
//! sweeper wins, the adopter stops with the takeover recorded and never
//! publishes ready. If the adopter wins, the sweeper stops and the adopted
//! hold is never freed. A partially adopted or ready attempt 2 is never
//! swept: its slot no longer holds the exact attempt 1 bytes.

use drbd_csi_store::allocator::{Id, Slot, SlotKind, Volume};
use drbd_csi_store::{Lookup, Revision, StateStore};

use super::super::super::Transport;
use super::super::FixtureStore;
use super::super::HoldError;
use super::super::holds::{encode, key};
use super::adopt::{adoption, old_ids};
use super::write;

/// Frees the attempt 1 `kind` hold of `pending` (started with `ops`) once the
/// volume shows the exact attempt 2 takeover started with `fresh`. Returns
/// the free revision. See the module documentation.
pub fn sweep_orphan(
    store: &FixtureStore<'_, impl Transport>,
    pending: &Volume,
    ops: [Id; 6],
    fresh: [Id; 4],
    kind: SlotKind,
    free_op: Id,
) -> Result<Revision, HoldError> {
    let (old, next) = adoption(pending, &ops, &fresh)?;
    let mut used = old_ids(pending, &ops);
    used.extend(fresh);
    if free_op == 0 || used.contains(&free_op) {
        return Err(HoldError::Invalid);
    }
    let held = match kind {
        SlotKind::Minor => &old.minor_held,
        SlotKind::Port => &old.port_held,
    };
    let free = encode(&Slot {
        op: free_op,
        hold: None,
    });
    let slot = key(kind);

    let pinned = match store.get(&slot).map_err(|_| HoldError::Unavailable)? {
        Lookup::Found { record, revision } if record == held.as_bytes() => revision,
        _ => return Err(HoldError::Conflict),
    };
    match store.get(&old.key).map_err(|_| HoldError::Unavailable)? {
        Lookup::Absent => return Err(HoldError::Unavailable),
        Lookup::Found { record, .. } if record == next.takeover.as_bytes() => {}
        Lookup::Found { .. } => return Err(HoldError::Conflict),
    }
    write(store, &slot, &free, Some(&pinned))
}
