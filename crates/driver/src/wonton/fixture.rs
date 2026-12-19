//! Bounded scratch [`StateStore`] over real OpenWonton Variables, for
//! `drbd_csi_store::conformance::run_all` only. Not production wiring.
//!
//! # Trust model
//!
//! The fixture is sound only inside an exclusive, never-restored, freshly
//! created namespace whose other writers are fenced, where nothing is ever
//! deleted and no Raft index is reused. Before construction an operator
//! independently provisions:
//!
//! * the epoch record [`EPOCH_KEY`], holding the 16 epoch bytes, and
//! * 1..=[`MAX_FIXTURE_SLOTS`] physical records, each holding the empty
//!   record,
//!
//! and keeps an external durable manifest of every key with its original
//! creation [`Revision`]. The fixture never discovers pins: every slot read
//! is a direct pinned read against the manifest's creation index. Restoring
//! the service requires a new namespace, a new manifest and re-fencing; an
//! old manifest must never be reused.
//!
//! # Logical state
//!
//! A slot is logically absent only when its `ModifyIndex` is exactly its
//! original creation index *and* its bytes are empty. Any greater revision is
//! `Found`, even with empty bytes. A 404, 403, hidden, recreated, rolled-back
//! or malformed slot is never absent: the store poisons itself and every
//! later call fails closed. Create is a CAS at the seed index; update is a
//! CAS at the exact current non-seed index; `cas=0` is never sent. Writes are
//! never retried.
//!
//! `list` is a full direct scan of matching manifest keys (untouched slots
//! omitted), snapshotted into pages; each continuation rereads its items
//! between epoch checks before serving them; `watch` rescans and diffs
//! revisions.
//! Neither ever derives absence.

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::num::NonZeroU64;
use std::sync::{Mutex, MutexGuard};

use drbd_csi_store::{
    Changes, Cursor, Item, ListError, Lookup, MAX_PAGE_ITEMS, MAX_RECORD_BYTES, Page, Revision,
    StateStore, Unavailable, WatchError, WatchToken, WriteError,
};

mod allocate;
mod holds;
pub use allocate::{
    PairProgress, adopt_pair, allocate_pair, inspect_pair, recover_split_pair, recover_swept_pair,
    recover_unmoved_pair, sweep_orphan,
};
pub use holds::{HoldError, SCRATCH_PAIR, hold_pair};

use super::{
    Observation, Transport, Variables, WriteError as VarWriteError, decode_revision,
    encode_revision, var_path,
};

/// Relative key of the epoch record. Never usable as a slot.
pub const EPOCH_KEY: &str = "meta/epoch";
/// Most physical slots in one fixture.
pub const MAX_FIXTURE_SLOTS: usize = 2048;
/// Issued positions kept before the oldest become stale.
const MAX_POSITIONS: usize = 64;
const POSITION_TAG: &[u8; 4] = b"fx1:";
const KIND_PAGE: u8 = b'p';
const KIND_TOKEN: u8 = b't';

/// Rejected fixture construction. Carries no data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FixtureError {
    /// The fixture id is all zero.
    ZeroFixtureId,
    /// The epoch revision is not bound to this namespace and [`EPOCH_KEY`].
    EpochScope,
    /// A zero epoch is not a valid fixture identity.
    ZeroEpoch,
    /// The manifest is empty or over [`MAX_FIXTURE_SLOTS`].
    SlotCount,
    /// A key is invalid, duplicated or equal to [`EPOCH_KEY`].
    InvalidKey,
    /// A slot revision is not bound to this namespace and key.
    SlotScope,
}

struct Slot {
    created: NonZeroU64,
    high: NonZeroU64,
}

enum Position {
    Page {
        prefix: String,
        page: Page,
    },
    Token {
        prefix: String,
        revs: BTreeMap<String, NonZeroU64>,
    },
}

struct State {
    poisoned: bool,
    slots: BTreeMap<String, Slot>,
    serial: u64,
    positions: VecDeque<(u64, Position)>,
}

/// Scratch [`StateStore`] over provisioned Variables slots. See the module
/// documentation for the trust model. Calls are serialized.
pub struct FixtureStore<'a, T: Transport> {
    vars: &'a Variables<T>,
    epoch: [u8; 16],
    epoch_revision: Revision,
    epoch_index: NonZeroU64,
    fixture_id: [u8; 16],
    state: Mutex<State>,
}

impl<T: Transport> fmt::Debug for FixtureStore<'_, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FixtureStore").finish_non_exhaustive()
    }
}

type Read = Option<(Vec<u8>, NonZeroU64)>;

impl<'a, T: Transport> FixtureStore<'a, T> {
    /// Binds a fixture to `vars`. `epoch_revision` and each slot revision are
    /// the original creation revisions from the external manifest, which
    /// must list every provisioned slot. Use a fresh unique fixture_id for
    /// each instance, including after restart, to invalidate old cursors.
    /// Sends nothing.
    pub fn new(
        vars: &'a Variables<T>,
        epoch: [u8; 16],
        epoch_revision: Revision,
        fixture_id: [u8; 16],
        slots: Vec<(String, Revision)>,
    ) -> Result<Self, FixtureError> {
        if epoch == [0; 16] {
            return Err(FixtureError::ZeroEpoch);
        }
        if fixture_id == [0; 16] {
            return Err(FixtureError::ZeroFixtureId);
        }
        let epoch_path = var_path(EPOCH_KEY).ok_or(FixtureError::EpochScope)?;
        let epoch_index = decode_revision(&epoch_revision, &vars.namespace, &epoch_path)
            .ok_or(FixtureError::EpochScope)?;
        if slots.is_empty() || slots.len() > MAX_FIXTURE_SLOTS {
            return Err(FixtureError::SlotCount);
        }
        let mut map = BTreeMap::new();
        for (key, revision) in slots {
            if key == EPOCH_KEY || map.contains_key(&key) {
                return Err(FixtureError::InvalidKey);
            }
            let path = var_path(&key).ok_or(FixtureError::InvalidKey)?;
            let created = decode_revision(&revision, &vars.namespace, &path)
                .ok_or(FixtureError::SlotScope)?;
            map.insert(
                key,
                Slot {
                    created,
                    high: created,
                },
            );
        }
        Ok(Self {
            vars,
            epoch,
            epoch_revision,
            epoch_index,
            fixture_id,
            state: Mutex::new(State {
                poisoned: false,
                slots: map,
                serial: 0,
                positions: VecDeque::new(),
            }),
        })
    }

    /// Returns every slot's high-water revision in key order after a full
    /// pinned scan bracketed by epoch checks. Fails closed, and poisons, on
    /// any drift. Sends no write.
    ///
    /// The result is restart evidence only under the [`reopen`] contract:
    /// the caller must have quiesced every writer first and must retain the
    /// result durably and atomically outside the service.
    ///
    /// [`reopen`]: Self::reopen
    pub fn checkpoint(&self) -> Result<Vec<(String, Revision)>, Unavailable> {
        let mut st = self.lock();
        self.scan(&mut st, "").map_err(|()| Unavailable)?;
        st.slots
            .iter()
            .map(|(key, slot)| {
                let path = var_path(key).ok_or(Unavailable)?;
                Ok((
                    key.clone(),
                    encode_revision(&self.vars.namespace, &path, slot.high),
                ))
            })
            .collect()
    }

    /// Reopens a fixture in a fresh process. Inputs are those of [`new`],
    /// with the independently trusted original manifest pins, plus `floors`:
    /// the latest retained [`checkpoint`] taken after a clean stop.
    /// `fixture_id` must be fresh and unique; it is what makes every cursor
    /// and watch token of the previous instance stale.
    ///
    /// Requires exactly one in-scope floor at or above the original pin for
    /// every manifest key, installs the floors as high-water marks before
    /// any slot is read, then requires the epoch, a complete pinned scan and
    /// the epoch again. A slot below its floor, including one rolled back to
    /// its empty original seed, fails closed. Sends no write.
    ///
    /// # Limits
    ///
    /// A separate operator restore fence remains mandatory. This does not
    /// detect a lost checkpoint, a stale checkpoint or manifest, writes after
    /// the checkpoint, or a restore that reuses Raft indexes. Counterexample:
    /// a slot checkpointed at index 7 then written at 9; the service is
    /// restored to a snapshot holding the index-7 value and replays an
    /// unrelated write that reassigns index 9 to that slot with different
    /// bytes. Reopening from either the old or new checkpoint accepts it,
    /// because only the index is compared.
    ///
    /// [`new`]: Self::new
    /// [`checkpoint`]: Self::checkpoint
    pub fn reopen(
        vars: &'a Variables<T>,
        epoch: [u8; 16],
        epoch_revision: Revision,
        fixture_id: [u8; 16],
        slots: Vec<(String, Revision)>,
        floors: Vec<(String, Revision)>,
    ) -> Result<Self, Unavailable> {
        let store =
            Self::new(vars, epoch, epoch_revision, fixture_id, slots).map_err(|_| Unavailable)?;
        {
            let mut st = store.lock();
            let mut seen = BTreeMap::new();
            for (key, revision) in &floors {
                let path = var_path(key).ok_or(Unavailable)?;
                let slot = st.slots.get(key).ok_or(Unavailable)?;
                let floor = decode_revision(revision, &vars.namespace, &path).ok_or(Unavailable)?;
                if floor < slot.created || seen.insert(key.as_str(), floor).is_some() {
                    return Err(Unavailable);
                }
            }
            if seen.len() != st.slots.len() {
                return Err(Unavailable);
            }
            for (key, floor) in seen {
                st.slots.get_mut(key).ok_or(Unavailable)?.high = floor;
            }
            store.scan(&mut st, "").map_err(|()| Unavailable)?;
        }
        Ok(store)
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        // A panic mid-call leaves unknown state: treat it as poisoned.
        match self.state.lock() {
            Ok(guard) => guard,
            Err(poisoned) => {
                let mut guard = poisoned.into_inner();
                guard.poisoned = true;
                guard
            }
        }
    }

    fn check_epoch(&self, st: &mut State) -> Result<(), ()> {
        if st.poisoned {
            return Err(());
        }
        match self.vars.get_pinned(EPOCH_KEY, Some(self.epoch_index)) {
            Ok(Observation::Found { record, revision })
                if record == self.epoch && revision == self.epoch_revision =>
            {
                Ok(())
            }
            _ => {
                st.poisoned = true;
                Err(())
            }
        }
    }

    /// Pinned read of one manifest slot. `Ok(None)` is logical absence.
    /// Any failure poisons the store.
    fn read(&self, st: &mut State, key: &str) -> Result<Read, ()> {
        let result = self.read_inner(st, key);
        if result.is_err() {
            st.poisoned = true;
        }
        result
    }

    fn read_inner(&self, st: &mut State, key: &str) -> Result<Read, ()> {
        let path = var_path(key).ok_or(())?;
        let slot = st.slots.get_mut(key).ok_or(())?;
        let (record, revision) = match self.vars.get_pinned(key, Some(slot.created)) {
            Ok(Observation::Found { record, revision }) => (record, revision),
            _ => return Err(()),
        };
        let index = decode_revision(&revision, &self.vars.namespace, &path).ok_or(())?;
        if index < slot.high {
            return Err(());
        }
        slot.high = index;
        if index == slot.created {
            // The seed must be empty; anything else contradicts the manifest.
            return if record.is_empty() { Ok(None) } else { Err(()) };
        }
        Ok(Some((record, index)))
    }

    /// Records a successful write's index against the high-water mark.
    fn advance(&self, st: &mut State, key: &str, revision: &Revision) -> Result<(), ()> {
        let path = var_path(key).ok_or(())?;
        let index = decode_revision(revision, &self.vars.namespace, &path).ok_or(())?;
        let slot = st.slots.get_mut(key).ok_or(())?;
        if index <= slot.high {
            st.poisoned = true;
            return Err(());
        }
        slot.high = index;
        Ok(())
    }

    /// Pinned CAS from `cas` with the before/after epoch checks.
    fn write(
        &self,
        st: &mut State,
        key: &str,
        record: &[u8],
        cas: NonZeroU64,
    ) -> Result<Revision, WriteError> {
        let created = st.slots.get(key).ok_or(WriteError::Ambiguous)?.created;
        let revision = self
            .vars
            .update_pinned(key, record, cas, created)
            .map_err(|e| match e {
                VarWriteError::Conflict => WriteError::Conflict,
                VarWriteError::TooLarge => WriteError::TooLarge,
                VarWriteError::Invalid | VarWriteError::Ambiguous => WriteError::Ambiguous,
            })?;
        self.advance(st, key, &revision)
            .map_err(|()| WriteError::Ambiguous)?;
        self.check_epoch(st).map_err(|()| WriteError::Ambiguous)?;
        Ok(revision)
    }

    /// Checks size and manifest membership before any request.
    fn admit(st: &State, key: &str, record: &[u8]) -> Result<(), WriteError> {
        if record.len() > MAX_RECORD_BYTES || !st.slots.contains_key(key) {
            return Err(WriteError::TooLarge);
        }
        Ok(())
    }

    /// Reads every manifest slot under `prefix`, bracketed by epoch checks.
    fn scan(&self, st: &mut State, prefix: &str) -> Result<Vec<(String, Read)>, ()> {
        self.check_epoch(st)?;
        let keys: Vec<String> = st
            .slots
            .keys()
            .filter(|k| k.starts_with(prefix))
            .cloned()
            .collect();
        let mut out = Vec::with_capacity(keys.len());
        for key in keys {
            let read = self.read(st, &key)?;
            out.push((key, read));
        }
        self.check_epoch(st)?;
        Ok(out)
    }

    fn baseline(&self, st: &State, scan: &[(String, Read)]) -> BTreeMap<String, NonZeroU64> {
        scan.iter()
            .filter_map(|(key, read)| {
                let index = match read {
                    Some((_, index)) => *index,
                    None => st.slots.get(key)?.created,
                };
                Some((key.clone(), index))
            })
            .collect()
    }

    fn issue(&self, st: &mut State, kind: u8, position: Position) -> Vec<u8> {
        st.serial += 1;
        let serial = st.serial;
        st.positions.push_back((serial, position));
        while st.positions.len() > MAX_POSITIONS {
            st.positions.pop_front();
        }
        let mut bytes = Vec::with_capacity(POSITION_TAG.len() + 16 + 1 + 8);
        bytes.extend_from_slice(POSITION_TAG);
        bytes.extend_from_slice(&self.fixture_id);
        bytes.push(kind);
        bytes.extend_from_slice(&serial.to_be_bytes());
        bytes
    }

    fn find<'s>(&self, st: &'s State, kind: u8, bytes: &[u8]) -> Option<&'s Position> {
        let rest = bytes.strip_prefix(POSITION_TAG.as_slice())?;
        let rest = rest.strip_prefix(self.fixture_id.as_slice())?;
        let (&k, serial) = rest.split_first()?;
        if k != kind {
            return None;
        }
        let serial = u64::from_be_bytes(serial.try_into().ok()?);
        st.positions
            .iter()
            .find(|(s, _)| *s == serial)
            .map(|(_, p)| p)
    }

    /// Rechecks a cached continuation page before serving it: the pinned
    /// epoch, a fresh direct [`read`](Self::read) of every item about to be
    /// returned, then the epoch again. Cached bytes are released only when
    /// each item still reads back at exactly its cached revision with
    /// identical bytes.
    ///
    /// Any read failure, logical absence, rollback, or equal-revision content
    /// change poisons and yields `Unavailable`. A legitimately later revision
    /// (even with the same bytes) drops the page and yields `Expired` without
    /// poisoning, so the caller relists. Never returns a partial page; sends
    /// no write and never retries.
    ///
    /// # Limits
    ///
    /// Costs up to [`MAX_PAGE_ITEMS`] + 2 reads per resumed page. These
    /// sequential checks prove only that access held at read time; they do
    /// not protect against a revocation after this call returns. Soundness
    /// still requires the trusted exclusive, fenced fixture. This is not
    /// production authorization.
    fn revalidate(&self, st: &mut State, cursor: &Cursor, page: Page) -> Result<Page, ListError> {
        self.check_epoch(st).map_err(|()| ListError::Unavailable)?;
        let mut expired = false;
        for cached in &page.items {
            let poison = |st: &mut State| {
                st.poisoned = true;
                ListError::Unavailable
            };
            let path = var_path(&cached.key).ok_or_else(|| poison(st))?;
            let cached_index = decode_revision(&cached.revision, &self.vars.namespace, &path)
                .ok_or_else(|| poison(st))?;
            match self.read(st, &cached.key) {
                Err(()) => return Err(ListError::Unavailable),
                // Cached items were never at the seed: absence now is a
                // rollback or a masked slot, never a legitimate state.
                Ok(None) => return Err(poison(st)),
                Ok(Some((record, index))) => {
                    if index == cached_index {
                        if record != cached.record {
                            return Err(poison(st));
                        }
                    } else if index > cached_index {
                        expired = true;
                    } else {
                        return Err(poison(st));
                    }
                }
            }
        }
        self.check_epoch(st).map_err(|()| ListError::Unavailable)?;
        if expired {
            let serial = cursor
                .as_bytes()
                .get(cursor.as_bytes().len().saturating_sub(8)..)
                .and_then(|b| b.try_into().ok())
                .map(u64::from_be_bytes);
            st.positions
                .retain(|(s, p)| !(Some(*s) == serial && matches!(p, Position::Page { .. })));
            return Err(ListError::Expired);
        }
        Ok(page)
    }

    fn item(&self, key: &str, record: Vec<u8>, index: NonZeroU64) -> Option<Item> {
        let path = var_path(key)?;
        Some(Item {
            key: key.to_owned(),
            record,
            revision: encode_revision(&self.vars.namespace, &path, index),
        })
    }
}

impl<T: Transport> StateStore for FixtureStore<'_, T> {
    fn get(&self, key: &str) -> Result<Lookup, Unavailable> {
        let mut st = self.lock();
        if !st.slots.contains_key(key) {
            return Err(Unavailable);
        }
        self.check_epoch(&mut st).map_err(|()| Unavailable)?;
        let read = self.read(&mut st, key).map_err(|()| Unavailable)?;
        self.check_epoch(&mut st).map_err(|()| Unavailable)?;
        let path = var_path(key).ok_or(Unavailable)?;
        Ok(match read {
            None => Lookup::Absent,
            Some((record, index)) => Lookup::Found {
                record,
                revision: encode_revision(&self.vars.namespace, &path, index),
            },
        })
    }

    fn create(&self, key: &str, record: &[u8]) -> Result<Revision, WriteError> {
        let mut st = self.lock();
        Self::admit(&st, key, record)?;
        self.check_epoch(&mut st)
            .map_err(|()| WriteError::Ambiguous)?;
        match self.read(&mut st, key) {
            Err(()) => Err(WriteError::Ambiguous),
            Ok(Some(_)) => Err(WriteError::Conflict),
            Ok(None) => {
                let seed = st.slots.get(key).ok_or(WriteError::Ambiguous)?.created;
                self.write(&mut st, key, record, seed)
            }
        }
    }

    fn update(
        &self,
        key: &str,
        record: &[u8],
        expected: &Revision,
    ) -> Result<Revision, WriteError> {
        let mut st = self.lock();
        Self::admit(&st, key, record)?;
        self.check_epoch(&mut st)
            .map_err(|()| WriteError::Ambiguous)?;
        let current = match self.read(&mut st, key) {
            Err(()) => return Err(WriteError::Ambiguous),
            Ok(None) => return Err(WriteError::Conflict),
            Ok(Some((_, index))) => index,
        };
        // A revision of another key or scope never decodes here: a definite
        // mismatch, nothing sent.
        let path = var_path(key).ok_or(WriteError::Ambiguous)?;
        if decode_revision(expected, &self.vars.namespace, &path) != Some(current) {
            return Err(WriteError::Conflict);
        }
        self.write(&mut st, key, record, current)
    }

    fn list(&self, prefix: &str, cursor: Option<&Cursor>) -> Result<Page, ListError> {
        let mut st = self.lock();
        if st.poisoned || prefix.len() > super::MAX_KEY_BYTES {
            return Err(ListError::Unavailable);
        }
        if let Some(cursor) = cursor {
            // Invalid, foreign or stale cursors are rejected before any IO.
            let page = match self.find(&st, KIND_PAGE, cursor.as_bytes()) {
                Some(Position::Page { prefix: p, page }) if p == prefix => page.clone(),
                _ => return Err(ListError::Expired),
            };
            return self.revalidate(&mut st, cursor, page);
        }
        // Reserve room for the watch token and every continuation before
        // allocating positions. A wrapped serial could revive a stale cursor.
        let max_positions = MAX_FIXTURE_SLOTS.div_ceil(MAX_PAGE_ITEMS) as u64;
        st.serial
            .checked_add(max_positions)
            .ok_or(ListError::Unavailable)?;
        let scan = self
            .scan(&mut st, prefix)
            .map_err(|()| ListError::Unavailable)?;
        let revs = self.baseline(&st, &scan);
        let mut items = Vec::new();
        for (key, read) in scan {
            if let Some((record, index)) = read {
                items.push(
                    self.item(&key, record, index)
                        .ok_or(ListError::Unavailable)?,
                );
            }
        }
        let token = self.issue(
            &mut st,
            KIND_TOKEN,
            Position::Token {
                prefix: prefix.to_owned(),
                revs,
            },
        );
        let mut chunks: Vec<Vec<Item>> =
            items.chunks(MAX_PAGE_ITEMS).map(<[Item]>::to_vec).collect();
        let first = if chunks.is_empty() {
            Vec::new()
        } else {
            chunks.remove(0)
        };
        // Register later pages back to front so each knows its successor.
        let mut next: Option<Cursor> = None;
        while let Some(chunk) = chunks.pop() {
            let page = Page {
                items: chunk,
                next: next.take(),
                token: None,
            };
            let bytes = self.issue(
                &mut st,
                KIND_PAGE,
                Position::Page {
                    prefix: prefix.to_owned(),
                    page,
                },
            );
            next = Some(Cursor::from_bytes(bytes));
        }
        Ok(Page {
            items: first,
            next,
            token: Some(WatchToken::from_bytes(token)),
        })
    }

    fn watch(&self, prefix: &str, token: &WatchToken) -> Result<Changes, WatchError> {
        let mut st = self.lock();
        let before = match self.find(&st, KIND_TOKEN, token.as_bytes()) {
            Some(Position::Token { prefix: p, revs }) if p == prefix => revs.clone(),
            _ => return Err(WatchError::Gap),
        };
        if st.poisoned || st.serial == u64::MAX {
            return Err(WatchError::Gap);
        }
        let scan = self.scan(&mut st, prefix).map_err(|()| WatchError::Gap)?;
        let revs = self.baseline(&st, &scan);
        let dirty = revs
            .iter()
            .filter(|(key, index)| before.get(*key) != Some(*index))
            .map(|(key, _)| key.clone())
            .collect();
        let next = self.issue(
            &mut st,
            KIND_TOKEN,
            Position::Token {
                prefix: prefix.to_owned(),
                revs,
            },
        );
        Ok(Changes {
            dirty,
            token: WatchToken::from_bytes(next),
        })
    }
}

#[cfg(test)]
mod tests;
