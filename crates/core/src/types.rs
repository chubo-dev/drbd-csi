//! Bounded identifiers, step inputs and typed outputs.

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// Maximum number of volumes one [`crate::Core`] tracks at once.
pub const MAX_VOLUMES: usize = 64;
/// Volume identifiers are strictly below this bound.
pub const MAX_VOLUME_ID: u32 = 1 << 20;
/// DRBD node identifiers are strictly below this bound.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const MAX_NODES: u8 = 32;
/// Largest accepted attachment generation.
pub const MAX_GENERATION: u64 = 1 << 62;
/// Maximum former owners listed for one transfer.
pub const MAX_FORMER_OWNERS: usize = 8;
/// Maximum diskful replicas a policy may name.
pub const MAX_DISKFUL: u8 = 3;
/// Maximum volumes on one node that may connect and resync concurrently.
pub const MAX_RESYNC_SLOTS: usize = 4;
/// Attempts of the same action before the core holds instead of retrying.
pub const MAX_ATTEMPTS: u8 = 3;
/// Ticks after issue before a missing acknowledgement counts as unknown.
pub const ACK_TIMEOUT: u64 = 30;
/// Ticks of backoff per attempt after a refused or unknown outcome.
pub const RETRY_BACKOFF: u64 = 10;

/// Volume identifier below [`MAX_VOLUME_ID`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VolumeId(u32);

impl VolumeId {
    /// Returns `None` at or above [`MAX_VOLUME_ID`].
    #[must_use]
    pub const fn new(raw: u32) -> Option<Self> {
        if raw < MAX_VOLUME_ID {
            Some(Self(raw))
        } else {
            None
        }
    }

    /// Raw value.
    #[must_use]
    pub const fn get(self) -> u32 {
        self.0
    }
}

/// DRBD node identifier below [`MAX_NODES`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct NodeId(u8);

impl NodeId {
    /// Returns `None` at or above [`MAX_NODES`].
    #[must_use]
    pub const fn new(raw: u8) -> Option<Self> {
        if raw < MAX_NODES {
            Some(Self(raw))
        } else {
            None
        }
    }

    /// Raw value.
    #[must_use]
    pub const fn get(self) -> u8 {
        self.0
    }
}

/// Attachment generation `G`, in `1..=MAX_GENERATION`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct Generation(u64);

impl Generation {
    /// Generation 1, which has no former owner.
    pub const FIRST: Self = Self(1);

    /// Returns `None` for zero or above [`MAX_GENERATION`].
    #[must_use]
    pub const fn new(raw: u64) -> Option<Self> {
        if raw != 0 && raw <= MAX_GENERATION {
            Some(Self(raw))
        } else {
            None
        }
    }

    /// Raw value.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

/// Opaque boot identifier of a node.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct BootId(pub u64);

/// Opaque volume incarnation recorded in the store and on disk.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct Incarnation(pub u128);

/// Per-volume command identifier, unique within one core.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CommandId(pub(crate) u64);

impl CommandId {
    /// Raw value.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

/// Three-valued observation. `Unknown` never permits progress.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tri {
    /// Observed false.
    No,
    /// Observed true.
    Yes,
    /// Not observed or ambiguous.
    Unknown,
}

/// Kind of release evidence for a former owner.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub enum Release {
    /// R1: the owner's agent recorded `Revoked(G, node, boot)` after demoting.
    Revoked,
    /// R2: a power fence read back Off with hold-off.
    Fenced,
}

/// Release evidence bound to a transfer and a boot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct ReleaseEvidence {
    /// R1 or R2.
    pub kind: Release,
    /// Identity from the transfer record, checked against the former owner.
    pub node: NodeId,
    /// Incarnation covered by the transfer.
    pub incarnation: Incarnation,
    /// Generation of the transfer the evidence was recorded for.
    pub generation: Generation,
    /// Boot ID the evidence names.
    pub boot: BootId,
}

/// Check one former writer against this transfer and its live R1 or R2 evidence.
#[cfg_attr(verus_keep_ghost, verus_spec(accepted =>
    ensures
        accepted == (
            evidence.incarnation.0 == incarnation.0
            && evidence.generation.0 == generation.0
            && evidence.node.0 == node.0
            && evidence.boot.0 == boot.0
            && node.0 < 32
            && (evidence.kind is Fenced ==> (held_fences & (1u32 << node.0)) != 0)
            && (evidence.kind is Revoked ==> (connected_secondaries & (1u32 << node.0)) != 0)
        ),
))]
pub(crate) fn release_matches(
    evidence: ReleaseEvidence,
    incarnation: Incarnation,
    generation: Generation,
    node: NodeId,
    boot: BootId,
    connected_secondaries: u32,
    held_fences: u32,
) -> bool {
    let mask = match evidence.kind {
        Release::Revoked => connected_secondaries,
        Release::Fenced => held_fences,
    };
    node.0 < MAX_NODES
        && evidence.generation.0 == generation.0
        && evidence.boot.0 == boot.0
        && evidence.node.0 == node.0
        && evidence.incarnation.0 == incarnation.0
        && mask & (1u32 << node.0) != 0
}

/// A node named by a generation since the last confirmed exclusive release.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FormerOwner {
    /// Former owner node.
    pub node: NodeId,
    /// Boot ID of the former owner when it held the generation.
    pub boot: BootId,
    /// Recorded release, if any.
    pub release: Option<ReleaseEvidence>,
}

/// Bounded list of former owners.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct FormerOwners {
    entries: [Option<FormerOwner>; MAX_FORMER_OWNERS],
    len: usize,
}

impl FormerOwners {
    /// Returns `None` if more than [`MAX_FORMER_OWNERS`] are given.
    #[must_use]
    pub fn from_slice(owners: &[FormerOwner]) -> Option<Self> {
        if owners.len() > MAX_FORMER_OWNERS {
            return None;
        }
        let mut list = Self::default();
        for (slot, owner) in list.entries.iter_mut().zip(owners) {
            *slot = Some(*owner);
        }
        list.len = owners.len();
        Some(list)
    }

    /// Former owners in input order.
    pub fn iter(&self) -> impl Iterator<Item = &FormerOwner> {
        self.entries.iter().take(self.len).flatten()
    }

    /// Number of former owners.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// True if there is no former owner.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }
}

/// Durability policy for one volume.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Policy {
    /// Diskful replicas `D`, in `1..=MAX_DISKFUL`.
    pub diskful: u8,
    /// Current minimum UpToDate copies (F4), in `1..=diskful`.
    pub min_redundancy: u8,
    /// Verified write floor `M` since the last full sync. `None` requires
    /// every original disk for coverage.
    pub verified_write_floor: Option<u8>,
}

impl Policy {
    pub(crate) fn is_valid(&self) -> bool {
        (2..=MAX_DISKFUL).contains(&self.diskful)
            && (1..=self.diskful).contains(&self.min_redundancy)
            && self
                .verified_write_floor
                .is_none_or(|m| (1..=self.diskful).contains(&m))
    }

    /// UpToDate disks needed for F2, counting the local disk.
    pub(crate) fn coverage_needed(&self) -> u8 {
        match self.verified_write_floor {
            Some(m) => self.diskful - m + 1,
            None => self.diskful,
        }
    }
}

/// Facts from a store read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StoreRead {
    /// True if the read was linearizable and made just before this step.
    pub linearizable: bool,
    /// Local sequence of this authoritative read, never a backend revision.
    pub evidence_revision: u64,
}

/// Whether the volume should exist on this node.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target {
    /// Unpublish, demote, detach and delete local storage.
    Absent,
    /// Keep local storage attached and connected. Publish if this node owns
    /// the current generation.
    Present,
}

/// Desired state as read from the store.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Desired {
    /// Current attachment generation.
    pub generation: Generation,
    /// Desired presence on this node.
    pub target: Target,
    /// Intended writer for `generation`, if any.
    pub owner: Option<NodeId>,
    /// Boot ID of this node that commands are bound to.
    pub boot: BootId,
    /// Volume incarnation.
    pub incarnation: Incarnation,
    /// Store read facts.
    pub store: StoreRead,
    /// Former owners that need release evidence.
    pub former_owners: FormerOwners,
    /// Durability policy.
    pub policy: Policy,
}

/// Local backing storage as seen by the agent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Storage {
    /// No backing storage exists.
    Absent,
    /// Created by this volume incarnation and never written.
    ProvenBlank,
    /// DRBD metadata exists.
    Initialized,
    /// Provenance or presence unknown.
    Unknown,
}

/// Local DRBD disk state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Disk {
    /// Backing disk not attached.
    Detached,
    /// Backing disk attached.
    Attached,
    /// Not observed.
    Unknown,
}

/// Local DRBD role.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// Secondary.
    Secondary,
    /// Primary.
    Primary,
    /// Not observed or uncertain.
    Unknown,
}

/// Replication connectivity of the local resource.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Link {
    /// Resource not connected to its peers.
    Disconnected,
    /// Resource connected to its peers.
    Connected,
    /// Not observed.
    Unknown,
}

/// Lineage of connected diskful copies (F1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lineage {
    /// One history with no split-brain marker.
    Single,
    /// Diverged or split-brain.
    Diverged,
    /// Not observed.
    Unknown,
}

/// Kernel and mount observation from this node's agent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Observed {
    /// Observation sequence, monotonic within one boot.
    pub seq: u64,
    /// Boot ID of the observing node.
    pub boot: BootId,
    /// Local sequence of the read preceding this observation.
    pub after_store_revision: u64,
    /// All previously dispatched effects were drained before this observation.
    pub commands_drained: bool,
    /// Bit i requires a fresh Connected Secondary readback for node i after R1.
    pub connected_secondaries: u32,
    /// Bit i requires a current external Off readback with hold-off for node i.
    pub held_fences: u32,
    /// Incarnation on disk, `None` if unknown.
    pub incarnation: Option<Incarnation>,
    /// Backing storage.
    pub storage: Storage,
    /// Disk state.
    pub disk: Disk,
    /// Connection state.
    pub link: Link,
    /// Local role.
    pub role: Role,
    /// Positive kernel quorum.
    pub quorum: Tri,
    /// Any peer reports Primary.
    pub peer_primary: Tri,
    /// Device mounted on this node.
    pub mounted: Tri,
    /// Volume published to a workload on this node.
    pub published: Tri,
    /// Lineage of connected diskful copies.
    pub lineage: Lineage,
    /// Connected UpToDate diskful copies, counting the local disk.
    pub up_to_date: u8,
    /// Local disk UpToDate.
    pub local_up_to_date: bool,
    /// Resync or out-of-sync blocks pending against connected peers.
    pub resync_pending: Tri,
}

/// Result reported for an issued command.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The command reported success. Effects still need an observation.
    Succeeded,
    /// The kernel or tool refused. Never overridden.
    Refused,
    /// The command may or may not have taken effect.
    Unknown,
}

/// Event that triggered a step.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    /// Re-evaluate with the given inputs.
    Tick,
    /// Acknowledgement for the in-flight command.
    Completed {
        /// Command being acknowledged.
        id: CommandId,
        /// Reported outcome.
        outcome: Outcome,
    },
}

/// Inputs to one step.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Input {
    /// Logical time in ticks, monotonic.
    pub now: u64,
    /// Desired state.
    pub desired: Desired,
    /// Latest observation.
    pub observed: Observed,
    /// Triggering event.
    pub event: Event,
}

/// Effect requested from the agent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    /// Create backing storage.
    Create,
    /// Write DRBD metadata on proven blank new storage.
    Initialize,
    /// Attach the backing disk.
    Attach,
    /// Connect to peers.
    Connect,
    /// Promote to Primary, never forced.
    Promote,
    /// Mount read-write and publish.
    Publish,
    /// Stop publication and unmount.
    Unpublish,
    /// Demote to Secondary.
    Demote,
    /// Detach the backing disk.
    Detach,
    /// Delete backing storage.
    Delete,
}

/// Command bound to volume, generation, node and boot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Command {
    /// Identifier for acknowledgement.
    pub id: CommandId,
    /// Target volume.
    pub volume: VolumeId,
    /// The shell revalidates this identity before executing the command.
    pub incarnation: Incarnation,
    /// Generation the command is valid for.
    pub generation: Generation,
    /// Executing node.
    pub node: NodeId,
    /// Boot ID the command is bound to.
    pub boot: BootId,
    /// Effect.
    pub action: Action,
}

/// Why a step issued nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Hold {
    /// A command is in flight.
    InFlight,
    /// Waiting for an observation newer than the last effect.
    Barrier,
    /// Waiting for retry backoff.
    Backoff,
    /// A required observation is unknown.
    Unknown,
    /// The same action failed [`MAX_ATTEMPTS`] times.
    RetriesExhausted,
    /// Command identifiers are exhausted.
    CommandIdsExhausted,
    /// All resync slots are in use.
    ResyncSlots,
    /// Storage is not proven blank and new for first use.
    Provenance,
    /// On-disk incarnation does not match the store.
    IncarnationMismatch,
    /// The store read was not linearizable.
    StoreNotLinearizable,
    /// Observation predates the latest revocation or fence.
    ObservationBeforeEvidence,
    /// No fresh positive kernel quorum.
    NoQuorum,
    /// A peer is or may be Primary.
    PeerPrimary,
    /// A former owner lacks matching release evidence.
    PriorWriterUnreleased,
    /// Lineage diverged (F1).
    Lineage,
    /// Too few UpToDate disks for coverage (F2).
    Coverage,
    /// Local copy not current (F3).
    NotCurrent,
    /// Below minimum redundancy (F4).
    Redundancy,
}

/// Result of an accepted step.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    /// Execute exactly this command and acknowledge it.
    Issue(Command),
    /// Issue nothing for the given reason.
    Hold(Hold),
    /// Observed state matches the desired state.
    Converged,
}

/// Why an input was rejected. Rejection leaves the core unchanged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reject {
    /// Generation older than one already accepted.
    StaleGeneration,
    /// The slot belongs to a different incarnation. Retire it first.
    ForeignIncarnation,
    /// Observation boot differs from the boot commands are bound to.
    ForeignBoot,
    /// Observation sequence went backwards within a boot.
    StaleObservation,
    /// Logical time went backwards.
    TimeWentBackwards,
    /// Acknowledgement for a command that is not in flight.
    UnexpectedAck,
    /// No free volume slot.
    VolumeCapacity,
    /// Policy out of bounds.
    InvalidPolicy,
    /// Observation inconsistent with the policy.
    InvalidObservation,
}
