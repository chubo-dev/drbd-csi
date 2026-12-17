//! Pure decision core for the DRBD CSI driver.
//!
//! The core turns desired state, observations and an event into a bounded
//! sequence of typed commands. Time, ordering, errors and uncertain outcomes
//! arrive as explicit inputs. This crate performs no I/O, reads no clock and
//! depends on no other workspace crate. `clippy.toml` in this directory rejects
//! common OS, clock and randomly ordered collection APIs.
//!
//! [`Core::step`] applies one [`Input`] to one volume and returns at most one
//! [`Command`]. After any acknowledgement or timeout the core waits for an
//! observation newer than the last effect before deciding again. Unknown
//! observations, stale generations or boots, unexpected acknowledgements and
//! failed promotion guards from `docs/design/ownership.md` never produce a
//! command that could create a second writer. All state lives in fixed-size
//! arrays bounded by the `MAX_*` constants.

#![forbid(unsafe_code)]
#![deny(clippy::print_stdout, clippy::print_stderr, clippy::dbg_macro)]

mod machine;
mod queue;
mod types;

pub use machine::Core;
pub use queue::Queue;
pub use types::{
    ACK_TIMEOUT, Action, BootId, Command, CommandId, Decision, Desired, Disk, Event, FormerOwner,
    FormerOwners, Generation, Hold, Incarnation, Input, Lineage, Link, MAX_ATTEMPTS, MAX_DISKFUL,
    MAX_FORMER_OWNERS, MAX_GENERATION, MAX_NODES, MAX_RESYNC_SLOTS, MAX_VOLUME_ID, MAX_VOLUMES,
    NodeId, Observed, Outcome, Policy, RETRY_BACKOFF, Reject, Release, ReleaseEvidence, Role,
    Storage, StoreRead, Target, Tri, VolumeId,
};
