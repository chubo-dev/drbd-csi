//! Read-only `--backend=wonton` bootstrap check.
//!
//! [`verify_backend`] compares a complete, externally retained inventory
//! ([`Manifest`]) with the live OpenWonton Variables under the `drbd-csi`
//! prefix, after a clean stop and before any reopening is considered. It
//! returns only comparison success. It never writes, retries or lists, and
//! returns no records, revisions, store or writer. Success grants no writable
//! authority.
//!
//! Unlike [`super::FixtureStore`] reopening, every reply is checked for exact
//! record bytes as well as `CreateIndex` and `ModifyIndex`, so a record
//! rewritten with the same revision pair is still rejected.
//!
//! # Authority assumptions
//!
//! The check is only meaningful when the embedding caller guarantees all of
//! the following. None of them can be established from the service itself.
//!
//! * The manifest is the latest complete inventory, retained outside the
//!   service and bound to its [`Generation`]. The independent `current`
//!   authority reports the generation that is live now; a revoked or
//!   superseded generation is refused. A stale manifest and a service
//!   restored from the same point in time are otherwise indistinguishable.
//! * Every writer is quiescent, and every older writer, including requests
//!   still in flight or delayed in the network, is fenced before the check.
//! * After any restore of the service a new namespace and a new epoch are
//!   provisioned, so old revisions can never be replayed into a live
//!   generation.
//! * Nothing is inferred about keys the manifest omits. The check neither
//!   lists the prefix nor proves the absence of other variables.

use std::collections::BTreeSet;
use std::num::NonZeroU64;

use drbd_csi_store::MAX_RECORD_BYTES;

use super::fixture::{EPOCH_KEY, MAX_FIXTURE_SLOTS};
use super::{Method, Request, Transport, parse_var, url_path, valid_namespace, var_path, watch};

/// The only accepted backend selection.
pub const BACKEND_SELECTION: &str = "--backend=wonton";
/// Variable path prefix of the real driver backend.
pub const BACKEND_PREFIX: &str = "drbd-csi";
/// Most slots in one manifest.
pub const MAX_MANIFEST_SLOTS: usize = MAX_FIXTURE_SLOTS;

/// Opaque refusal. Carries no key, value or reason.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Refused;

/// Identity of one provisioned backend generation.
#[derive(Clone, PartialEq, Eq)]
pub struct Generation {
    /// Variables namespace.
    pub namespace: String,
    /// Nonzero epoch, stored as the bytes of [`EPOCH_KEY`].
    pub epoch: [u8; 16],
}

/// One retained slot.
#[derive(Clone, PartialEq, Eq)]
pub struct Pin {
    /// Relative key under [`BACKEND_PREFIX`].
    pub key: String,
    /// Expected `CreateIndex`.
    pub created: u64,
    /// Expected `ModifyIndex`.
    pub modified: u64,
    /// Expected record bytes.
    pub record: Vec<u8>,
}

/// Complete externally retained inventory.
#[derive(Clone, PartialEq, Eq)]
pub struct Manifest {
    /// Generation this inventory is bound to.
    pub generation: Generation,
    /// `CreateIndex` and `ModifyIndex` of [`EPOCH_KEY`].
    pub epoch_index: u64,
    /// Every slot, 1..=[`MAX_MANIFEST_SLOTS`].
    pub slots: Vec<Pin>,
}

/// Checks `manifest` against the service read-only. See the module notes for
/// the mandatory external assumptions.
///
/// Order: `current`, `GET meta/epoch`, one `GET` per slot in manifest order,
/// `GET meta/epoch`, `current`. Any deviation refuses immediately.
pub fn verify_backend(
    selection: &str,
    transport: &impl Transport,
    manifest: &Manifest,
    mut current: impl FnMut() -> Result<Generation, Refused>,
) -> Result<(), Refused> {
    if selection != BACKEND_SELECTION {
        return Err(Refused);
    }
    let epoch_index = validate(manifest)?;
    let namespace = manifest.generation.namespace.as_str();
    let check_current = |current: &mut dyn FnMut() -> Result<Generation, Refused>| {
        if current()? == manifest.generation {
            Ok(())
        } else {
            Err(Refused)
        }
    };
    let epoch = || {
        read(
            transport,
            namespace,
            EPOCH_KEY,
            epoch_index,
            epoch_index,
            &manifest.generation.epoch,
        )
    };

    check_current(&mut current)?;
    epoch()?;
    for pin in &manifest.slots {
        // Validated upfront, so both indices are nonzero.
        let created = NonZeroU64::new(pin.created).ok_or(Refused)?;
        let modified = NonZeroU64::new(pin.modified).ok_or(Refused)?;
        read(
            transport,
            namespace,
            &pin.key,
            created,
            modified,
            &pin.record,
        )?;
    }
    epoch()?;
    check_current(&mut current)
}

fn validate(manifest: &Manifest) -> Result<NonZeroU64, Refused> {
    let generation = &manifest.generation;
    if !valid_namespace(&generation.namespace) || generation.epoch == [0; 16] {
        return Err(Refused);
    }
    let epoch_index = NonZeroU64::new(manifest.epoch_index).ok_or(Refused)?;
    if manifest.slots.is_empty() || manifest.slots.len() > MAX_MANIFEST_SLOTS {
        return Err(Refused);
    }
    let mut seen = BTreeSet::new();
    for pin in &manifest.slots {
        if pin.key == EPOCH_KEY || var_path(&pin.key).is_none() || !seen.insert(pin.key.as_str()) {
            return Err(Refused);
        }
        if pin.created == 0 || pin.created > pin.modified || pin.record.len() > MAX_RECORD_BYTES {
            return Err(Refused);
        }
        if pin.created == pin.modified && !pin.record.is_empty() {
            return Err(Refused);
        }
    }
    Ok(epoch_index)
}

/// Full variable path under [`BACKEND_PREFIX`]. The key must already pass
/// the shared key validation.
fn backend_path(key: &str) -> Option<String> {
    var_path(key)?;
    Some(format!("{BACKEND_PREFIX}/{key}"))
}

fn read(
    transport: &impl Transport,
    namespace: &str,
    key: &str,
    created: NonZeroU64,
    modified: NonZeroU64,
    expected: &[u8],
) -> Result<(), Refused> {
    let path = backend_path(key).ok_or(Refused)?;
    let request = Request {
        method: Method::Get,
        path: url_path(&path),
        query: vec![("namespace", namespace.to_owned())],
        body: None,
    };
    let reply = transport.send(&request).map_err(|_| Refused)?;
    if reply.paged || reply.status != 200 {
        return Err(Refused);
    }
    let (record, index) = parse_var(&reply.body, namespace, &path).ok_or(Refused)?;
    if index != modified
        || watch::parse_meta(&reply.body) != Some((created, modified))
        || record != expected
    {
        return Err(Refused);
    }
    Ok(())
}

#[cfg(test)]
mod tests;
