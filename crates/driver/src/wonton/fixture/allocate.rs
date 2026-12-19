//! Fixture-only pending-to-ready path of the typed allocator for one volume
//! and the fixed [`SCRATCH_PAIR`], over a real [`FixtureStore`], plus a
//! read-only reconciliation of interrupted publication. Not production
//! wiring, not shared conformance and confers no authority.
//!
//! # Trust model
//!
//! The [`FixtureStore`] and [`hold_pair`] trust models apply unchanged. In
//! addition, `volumes/<name>`, `slots/minor/1003` and `slots/port/7003` are
//! in the preprovisioned manifest; every caller [`Id`] is globally fresh;
//! there is exactly one writer per attempt; and nothing outside this module
//! releases or reuses the scratch slots. A takeover ([`adopt_pair`]) changes
//! the volume revision before touching the slots, so the final ready CAS
//! from the paired revision fails once a takeover has begun.
//!
//! # API
//!
//! [`allocate_pair`] writes, in order and never retried: the pending volume
//! (`pending.op`), the paired pending volume at the created revision
//! (`ops[0]`), both holds via one [`hold_pair`] call (`ops[1..5]`), then
//! `ready` at the paired revision (`ops[5]`). Every step continues only
//! after an exact direct readback, including the revision a write returned.
//! A write whose reply is lost is accepted only if a direct read shows
//! exactly the intended bytes at a changed revision. A conflict stops.
//! Nothing is released or cleaned up: partial holds stay put.
//!
//! [`inspect_pair`] sends no write. With the same inputs, a fresh client
//! classifies how far publication got, reading the volume before and after
//! both slots and requiring identical bytes and revision.
//!
//! # Records
//!
//! Volume records are deterministic schema 1 JSON covering every
//! [`Volume`] field, IDs as 32 lowercase hex digits and members pinned by
//! incarnation. Records are compared as exact canonical bytes only; there is
//! no volume decoder.
//!
//! # Limitations
//!
//! A volume that differs from every expected encoding is reported as
//! [`HoldError::Conflict`] whether it is drifted or malformed. An absent
//! volume (create never applied) is [`HoldError::Unavailable`] from
//! inspection. Inspection proves only what held at read time. Values are
//! never logged.

use drbd_csi_store::allocator::{Hold, Id, Layout, Member, Slot, SlotKind, Volume, VolumeState};
use drbd_csi_store::{Lookup, MAX_RECORD_BYTES, Revision, StateStore, WriteError};

use super::super::Transport;
use super::FixtureStore;
use super::holds::{decode, dns_label, encode, key};
use super::{HoldError, SCRATCH_PAIR, hold_pair};

pub(super) mod adopt;
pub use adopt::adopt_pair;
pub(super) mod sweep;
pub use sweep::sweep_orphan;
pub(super) mod recover;
pub use recover::{recover_split_pair, recover_swept_pair, recover_unmoved_pair};

/// How far one attempt's publication got, as seen by [`inspect_pair`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PairProgress {
    /// The original pending record, no pair, no holds.
    Unpaired,
    /// Pair recorded, neither slot held.
    Paired,
    /// Pair recorded, only the minor held.
    MinorHeld,
    /// Pair recorded, both slots held, not yet ready.
    BothHeld,
    /// Ready with both holds.
    Ready,
}

struct Plan {
    key: String,
    owner: Hold,
    pending: String,
    paired: String,
    ready: String,
    minor_held: String,
    port_held: String,
}

/// Publishes `pending` through pair, both holds and ready. `ops` are
/// `[record pair, minor free, minor held, port free, port held, ready]`.
/// Returns the ready revision. See the module documentation.
pub fn allocate_pair(
    store: &FixtureStore<'_, impl Transport>,
    pending: &Volume,
    ops: [Id; 6],
) -> Result<Revision, HoldError> {
    let plan = plan(pending, &ops)?;
    let created = write(store, &plan.key, &plan.pending, None)?;
    let paired = write(store, &plan.key, &plan.paired, Some(&created))?;
    hold_pair(store, &plan.owner, [ops[1], ops[2], ops[3], ops[4]])?;
    for (kind, held) in [
        (SlotKind::Minor, &plan.minor_held),
        (SlotKind::Port, &plan.port_held),
    ] {
        match store.get(&key(kind)).map_err(|_| HoldError::Unavailable)? {
            Lookup::Found { record, .. } if record == held.as_bytes() => {}
            _ => return Err(HoldError::Conflict),
        }
    }
    if !exact(store, &plan.key, &plan.paired, &paired)? {
        return Err(HoldError::Conflict);
    }
    write(store, &plan.key, &plan.ready, Some(&paired))
}

/// Read-only classification of an attempt started with the same inputs.
/// Never writes, releases, resumes or publishes.
pub fn inspect_pair(
    store: &FixtureStore<'_, impl Transport>,
    pending: &Volume,
    ops: [Id; 6],
) -> Result<PairProgress, HoldError> {
    let plan = plan(pending, &ops)?;
    let (before, rev) = match store.get(&plan.key).map_err(|_| HoldError::Unavailable)? {
        Lookup::Found { record, revision } => (record, revision),
        Lookup::Absent => return Err(HoldError::Unavailable),
    };
    let minor = slot_state(store, SlotKind::Minor, &plan.minor_held, &plan.owner)?;
    let port = slot_state(store, SlotKind::Port, &plan.port_held, &plan.owner)?;
    if !exact_bytes(store, &plan.key, &before, &rev)? {
        return Err(HoldError::Conflict);
    }
    let progress = if before == plan.pending.as_bytes() {
        (!minor && !port).then_some(PairProgress::Unpaired)
    } else if before == plan.paired.as_bytes() {
        match (minor, port) {
            (false, false) => Some(PairProgress::Paired),
            (true, false) => Some(PairProgress::MinorHeld),
            (true, true) => Some(PairProgress::BothHeld),
            (false, true) => None,
        }
    } else if before == plan.ready.as_bytes() {
        (minor && port).then_some(PairProgress::Ready)
    } else {
        None
    };
    progress.ok_or(HoldError::Conflict)
}

/// `true` for our exact hold, `false` for absent or canonical free.
fn slot_state(
    store: &FixtureStore<'_, impl Transport>,
    kind: SlotKind,
    held: &str,
    owner: &Hold,
) -> Result<bool, HoldError> {
    match store.get(&key(kind)).map_err(|_| HoldError::Unavailable)? {
        Lookup::Absent => Ok(false),
        Lookup::Found { record, .. } => {
            if record == held.as_bytes() {
                return Ok(true);
            }
            match decode(&record).ok_or(HoldError::Malformed)? {
                Slot { hold: None, .. } => Ok(false),
                Slot { hold: Some(h), .. } if h == *owner => Err(HoldError::Conflict),
                _ => Err(HoldError::Held),
            }
        }
    }
}

/// Create (`from` is `None`) or CAS update, accepted only on exact readback.
fn write(
    store: &FixtureStore<'_, impl Transport>,
    key: &str,
    record: &str,
    from: Option<&Revision>,
) -> Result<Revision, HoldError> {
    let result = match from {
        None => store.create(key, record.as_bytes()),
        Some(rev) => store.update(key, record.as_bytes(), rev),
    };
    match result {
        Ok(rev) if exact(store, key, record, &rev)? => Ok(rev),
        Ok(_) => Err(HoldError::Ambiguous),
        Err(WriteError::Conflict) => Err(HoldError::Conflict),
        Err(WriteError::TooLarge) => Err(HoldError::Invalid),
        Err(WriteError::Ambiguous) => match store.get(key) {
            Ok(Lookup::Found {
                record: r,
                revision,
            }) if r == record.as_bytes() && from != Some(&revision) => Ok(revision),
            _ => Err(HoldError::Ambiguous),
        },
    }
}

fn exact(
    store: &FixtureStore<'_, impl Transport>,
    key: &str,
    record: &str,
    rev: &Revision,
) -> Result<bool, HoldError> {
    exact_bytes(store, key, record.as_bytes(), rev)
}

fn exact_bytes(
    store: &FixtureStore<'_, impl Transport>,
    key: &str,
    record: &[u8],
    rev: &Revision,
) -> Result<bool, HoldError> {
    match store.get(key).map_err(|_| HoldError::Unavailable)? {
        Lookup::Found {
            record: r,
            revision,
        } => Ok(r == record && revision == *rev),
        Lookup::Absent => Ok(false),
    }
}

/// Validates every input before any request and builds all records.
fn plan(v: &Volume, ops: &[Id; 6]) -> Result<Plan, HoldError> {
    let replicas = &v.placement.replicas;
    let ok = v.state == VolumeState::Pending
        && v.pair.is_none()
        && v.attempt == 1
        && v.torn_down.is_empty()
        && v.size_bytes > 0
        && dns_label(&v.name)
        && v.layout == Layout::ThreeReplicas
        && v.placement.witness.is_none()
        && replicas.len() == 3
        && replicas
            .iter()
            .enumerate()
            .all(|(i, m)| dns_label(&m.node) && replicas[..i].iter().all(|o| o.node != m.node));
    if !ok {
        return Err(HoldError::Invalid);
    }
    let mut ids: Vec<Id> = vec![v.op, v.incarnation];
    ids.extend(ops);
    ids.extend(replicas.iter().map(|m| m.incarnation));
    let distinct = ids
        .iter()
        .enumerate()
        .all(|(i, &id)| id != 0 && !ids[..i].contains(&id));
    if !distinct {
        return Err(HoldError::Invalid);
    }
    let paired_v = Volume {
        op: ops[0],
        pair: Some(SCRATCH_PAIR),
        ..v.clone()
    };
    let ready_v = Volume {
        op: ops[5],
        state: VolumeState::Ready,
        ..paired_v.clone()
    };
    let owner = Hold {
        volume: v.name.clone(),
        incarnation: v.incarnation,
        attempt: v.attempt,
    };
    let held = |op| {
        encode(&Slot {
            op,
            hold: Some(owner.clone()),
        })
    };
    let plan = Plan {
        key: format!("volumes/{}", v.name),
        pending: encode_volume(v),
        paired: encode_volume(&paired_v),
        ready: encode_volume(&ready_v),
        minor_held: held(ops[2]),
        port_held: held(ops[4]),
        owner,
    };
    if [&plan.pending, &plan.paired, &plan.ready]
        .iter()
        .any(|r| r.len() > MAX_RECORD_BYTES)
    {
        return Err(HoldError::Invalid);
    }
    Ok(plan)
}

fn member(m: &Member) -> String {
    format!(
        r#"{{"node":"{}","incarnation":"{:032x}"}}"#,
        m.node, m.incarnation
    )
}

/// Canonical schema 1 volume record. Inputs are validated by [`plan`], so
/// no string needs escaping.
pub(super) fn encode_volume(v: &Volume) -> String {
    let state = match v.state {
        VolumeState::Pending => "pending",
        VolumeState::Ready => "ready",
        VolumeState::Deleting => "deleting",
        VolumeState::Deleted => "deleted",
    };
    let layout = match v.layout {
        Layout::ThreeReplicas => "three_replicas",
        Layout::TwoPlusWitness => "two_plus_witness",
    };
    let (minor, port) = match v.pair {
        Some(p) => (p.minor.to_string(), p.port.to_string()),
        None => ("null".to_owned(), "null".to_owned()),
    };
    let replicas: Vec<String> = v.placement.replicas.iter().map(member).collect();
    let witness = v
        .placement
        .witness
        .as_ref()
        .map_or_else(|| "null".to_owned(), member);
    let torn: Vec<String> = v.torn_down.iter().map(|n| format!(r#""{n}""#)).collect();
    format!(
        r#"{{"schema":1,"kind":"volume","incarnation":"{:032x}","op":"{:032x}","name":"{}","state":"{state}","attempt":{},"minor":{minor},"port":{port},"size_bytes":{},"layout":"{layout}","replicas":[{}],"witness":{witness},"torn_down":[{}]}}"#,
        v.incarnation,
        v.op,
        v.name,
        v.attempt,
        v.size_bytes,
        replicas.join(","),
        torn.join(",")
    )
}
