//! Fixture-only free-to-held step of the typed allocator for one fixed
//! scratch pair, `slots/minor/1003` and `slots/port/7003`, over a real
//! [`FixtureStore`]. Not production wiring and not shared conformance.
//!
//! # Trust model
//!
//! An external trusted harness has fixed every competing pending owner to
//! [`SCRATCH_PAIR`] and calls [`hold_pair`] once per distinct attempt. There
//! is no release, recycling or any other writer of these slots, except the
//! conditional attempt 2 takeover in [`adopt_pair`](super::adopt_pair),
//! which moves each exact attempt 1 hold by CAS from its pinned revision.
//! The [`FixtureStore`] trust model applies unchanged.
//!
//! # Semantics
//!
//! `Ok` means only that both exact holds were observed at the revisions this
//! call wrote, rechecked just before returning. It is not readiness, not
//! authority and not an atomic transaction: a failure on the port leaves the
//! minor held. Nothing is retried or cleaned up.
//!
//! # Outstanding
//!
//! The volume record CAS and the `BothHeld` takeover live in the allocate
//! module. Sweeping, release and takeover of partial holds are not
//! implemented.

use drbd_csi_store::allocator::{Hold, Id, MAX_ATTEMPTS, Pair, Slot, SlotKind};
use drbd_csi_store::{Lookup, MAX_RECORD_BYTES, Revision, StateStore, WriteError};

use super::super::Transport;
use super::FixtureStore;

/// The only pair this fixture step may touch.
pub const SCRATCH_PAIR: Pair = Pair {
    minor: 1003,
    port: 7003,
};

/// Why [`hold_pair`] stopped. Carries no data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HoldError {
    /// Owner or ops rejected before any request.
    Invalid,
    /// A read failed or returned an unexpected state.
    Unavailable,
    /// A slot holds bytes that are not a canonical slot record.
    Malformed,
    /// A slot is already held; it was not touched.
    Held,
    /// A free slot carries one of this call's ops or the incarnation.
    Stale,
    /// A conditional write was refused. The attempt ends.
    Conflict,
    /// A write's outcome could not be confirmed by exact readback.
    Ambiguous,
}

/// Moves the scratch minor, then the scratch port, from free to held by
/// `owner`. `ops` are `[minor free, minor held, port free, port held]`:
/// globally unique, nonzero and distinct from `owner.incarnation`. Inputs
/// are validated before any request. See the module documentation.
pub fn hold_pair(
    store: &FixtureStore<'_, impl Transport>,
    owner: &Hold,
    ops: [Id; 4],
) -> Result<(), HoldError> {
    if !valid_hold(owner)
        || ops
            .iter()
            .enumerate()
            .any(|(i, &op)| op == 0 || op == owner.incarnation || ops[..i].contains(&op))
    {
        return Err(HoldError::Invalid);
    }
    let minor = key(SlotKind::Minor);
    let port = key(SlotKind::Port);
    let minor_held = encode(&Slot {
        op: ops[1],
        hold: Some(owner.clone()),
    });
    let port_held = encode(&Slot {
        op: ops[3],
        hold: Some(owner.clone()),
    });
    let minor_rev = hold_one(store, &minor, ops[0], &minor_held, owner, &ops)?;
    let port_rev = hold_one(store, &port, ops[2], &port_held, owner, &ops)?;
    for (key, record, rev) in [
        (&minor, &minor_held, &minor_rev),
        (&port, &port_held, &port_rev),
    ] {
        if !exact(store, key, record.as_bytes(), rev)? {
            return Err(HoldError::Conflict);
        }
    }
    Ok(())
}

fn hold_one(
    store: &FixtureStore<'_, impl Transport>,
    key: &str,
    free_op: Id,
    held: &str,
    owner: &Hold,
    ops: &[Id; 4],
) -> Result<Revision, HoldError> {
    let free_rev = ensure_free(store, key, free_op, owner, ops)?;
    match store.update(key, held.as_bytes(), &free_rev) {
        Ok(rev) => {
            if exact(store, key, held.as_bytes(), &rev)? {
                Ok(rev)
            } else {
                Err(HoldError::Ambiguous)
            }
        }
        Err(WriteError::Conflict) => Err(HoldError::Conflict),
        Err(WriteError::TooLarge) => Err(HoldError::Unavailable),
        Err(WriteError::Ambiguous) => match store.get(key) {
            Ok(Lookup::Found { record, revision })
                if record == held.as_bytes() && revision != free_rev =>
            {
                Ok(revision)
            }
            _ => Err(HoldError::Ambiguous),
        },
    }
}

/// Returns the revision of a validated free record, creating our own free
/// record only where the slot is logically absent.
fn ensure_free(
    store: &FixtureStore<'_, impl Transport>,
    key: &str,
    free_op: Id,
    owner: &Hold,
    ops: &[Id; 4],
) -> Result<Revision, HoldError> {
    match store.get(key).map_err(|_| HoldError::Unavailable)? {
        Lookup::Found { record, revision } => {
            check_free(&record, owner, ops)?;
            return Ok(revision);
        }
        Lookup::Absent => {}
    }
    let free = encode(&Slot {
        op: free_op,
        hold: None,
    });
    match store.create(key, free.as_bytes()) {
        Ok(rev) => {
            if exact(store, key, free.as_bytes(), &rev)? {
                Ok(rev)
            } else {
                Err(HoldError::Ambiguous)
            }
        }
        Err(WriteError::Conflict) => match store.get(key).map_err(|_| HoldError::Unavailable)? {
            Lookup::Found { record, revision } => {
                check_free(&record, owner, ops)?;
                Ok(revision)
            }
            Lookup::Absent => Err(HoldError::Unavailable),
        },
        Err(WriteError::TooLarge) => Err(HoldError::Unavailable),
        Err(WriteError::Ambiguous) => match store.get(key) {
            Ok(Lookup::Found { record, revision }) if record == free.as_bytes() => Ok(revision),
            _ => Err(HoldError::Ambiguous),
        },
    }
}

/// Accepts only a canonical free record written by someone else.
fn check_free(record: &[u8], owner: &Hold, ops: &[Id; 4]) -> Result<(), HoldError> {
    let slot = decode(record).ok_or(HoldError::Malformed)?;
    if slot.hold.is_some() {
        return Err(HoldError::Held);
    }
    if ops.contains(&slot.op) || slot.op == owner.incarnation {
        return Err(HoldError::Stale);
    }
    Ok(())
}

/// Direct read: is `key` exactly `record` (at `rev`, when given)?
fn exact(
    store: &FixtureStore<'_, impl Transport>,
    key: &str,
    record: &[u8],
    rev: &Revision,
) -> Result<bool, HoldError> {
    match store.get(key).map_err(|_| HoldError::Unavailable)? {
        Lookup::Found {
            record: r,
            revision,
        } => Ok(r == record && *rev == revision),
        Lookup::Absent => Ok(false),
    }
}

pub(super) fn key(kind: SlotKind) -> String {
    let value = SCRATCH_PAIR.get(kind);
    match kind {
        SlotKind::Minor => format!("slots/minor/{value}"),
        SlotKind::Port => format!("slots/port/{value}"),
    }
}

pub(super) fn dns_label(name: &str) -> bool {
    let b = name.as_bytes();
    (1..=63).contains(&b.len())
        && b.iter()
            .all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        && b[0] != b'-'
        && b[b.len() - 1] != b'-'
}

fn valid_hold(h: &Hold) -> bool {
    dns_label(&h.volume) && h.incarnation != 0 && (1..=MAX_ATTEMPTS).contains(&h.attempt)
}

/// Canonical schema 1 slot record from `docs/design/store.md`.
pub(super) fn encode(slot: &Slot) -> String {
    let op = slot.op;
    match &slot.hold {
        None => format!(r#"{{"schema":1,"kind":"slot","op":"{op:032x}","state":"free"}}"#),
        Some(h) => format!(
            r#"{{"schema":1,"kind":"slot","op":"{op:032x}","state":"held","volume":"{}","incarnation":"{:032x}","attempt":{}}}"#,
            h.volume, h.incarnation, h.attempt
        ),
    }
}

/// Strict decode: accepted only if it reencodes to exactly `bytes`.
pub(super) fn decode(bytes: &[u8]) -> Option<Slot> {
    if bytes.len() > MAX_RECORD_BYTES {
        return None;
    }
    let s = std::str::from_utf8(bytes).ok()?;
    let rest = s.strip_prefix(r#"{"schema":1,"kind":"slot","op":""#)?;
    let (op, rest) = hex(rest)?;
    let hold = if rest == r#"","state":"free"}"# {
        None
    } else {
        let rest = rest.strip_prefix(r#"","state":"held","volume":""#)?;
        let (volume, rest) = rest.split_once('"')?;
        let rest = rest.strip_prefix(r#","incarnation":""#)?;
        let (incarnation, rest) = hex(rest)?;
        let digits = rest.strip_prefix(r#"","attempt":"#)?.strip_suffix('}')?;
        let h = Hold {
            volume: volume.to_owned(),
            incarnation,
            attempt: digits.parse().ok()?,
        };
        if !valid_hold(&h) {
            return None;
        }
        Some(h)
    };
    if op == 0 {
        return None;
    }
    let slot = Slot { op, hold };
    (encode(&slot).as_bytes() == bytes).then_some(slot)
}

fn hex(s: &str) -> Option<(Id, &str)> {
    let h = s.get(..32)?;
    if !h
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    Some((Id::from_str_radix(h, 16).ok()?, &s[32..]))
}
