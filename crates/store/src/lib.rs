//! StateStore contract for the DRBD CSI driver.
//!
//! The contract covers conditional writes, snapshots and resumable watches with
//! recovery from gaps. Every backend runs against the same conformance tests.
//! Backends that need network clients live outside this crate.
//!
//! Records are opaque bytes here. Serialization, `schema`, `op` and
//! `incarnation` handling belong to callers. There is deliberately no delete.

#![forbid(unsafe_code)]

pub mod allocator;
pub mod conformance;
pub mod memory;

/// Largest record a backend accepts, in bytes.
pub const MAX_RECORD_BYTES: usize = 8 * 1024;

/// Largest number of items in one [`Page`].
pub const MAX_PAGE_ITEMS: usize = 500;

macro_rules! opaque {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        #[derive(Clone, Debug, PartialEq, Eq, Hash)]
        pub struct $name(Vec<u8>);

        impl $name {
            /// Wraps backend-specific bytes. Only backends should call this.
            pub fn from_bytes(bytes: Vec<u8>) -> Self {
                Self(bytes)
            }

            /// Returns the backend-specific bytes.
            pub fn as_bytes(&self) -> &[u8] {
                &self.0
            }
        }
    };
}

opaque! {
    /// Opaque revision of one key. Compare only for equality and only on the
    /// key it came from. A key never returns to a revision it held before.
    Revision
}

opaque! {
    /// Opaque position inside a paginated [`StateStore::list`].
    Cursor
}

opaque! {
    /// Opaque resume point for [`StateStore::watch`].
    WatchToken
}

/// Result of an authoritative read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Lookup {
    /// The key exists with this record and revision.
    Found {
        /// Stored record bytes.
        record: Vec<u8>,
        /// Current revision of the key.
        revision: Revision,
    },
    /// The key has never been created.
    Absent,
}

/// The backend could not answer. Nothing can be concluded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Unavailable;

/// Failed conditional write.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WriteError {
    /// The condition did not hold and this request wrote nothing.
    Conflict,
    /// The outcome is unknown and the write may apply at any later time.
    /// Retry the identical request within a bounded budget, then read.
    Ambiguous,
    /// The record exceeds [`MAX_RECORD_BYTES`] or the backend's key bound.
    /// Nothing was written.
    TooLarge,
}

/// One listed key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Item {
    /// Full key.
    pub key: String,
    /// Stored record bytes.
    pub record: Vec<u8>,
    /// Revision at the time of listing. A hint, not authority.
    pub revision: Revision,
}

/// One page of a listing in key order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Page {
    /// At most [`MAX_PAGE_ITEMS`] items.
    pub items: Vec<Item>,
    /// Cursor for the next page, or `None` after the last page.
    pub next: Option<Cursor>,
    /// Set on the first page only: a watch token taken no later than the
    /// first page was read. Watching from it covers every later change.
    pub token: Option<WatchToken>,
}

/// Failed listing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ListError {
    /// The backend could not answer.
    Unavailable,
    /// The cursor is stale or foreign. Drop the cache and relist.
    Expired,
}

/// Keys that may have changed since a token.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Changes {
    /// Keys to reread. May be coalesced, duplicated or in any order.
    pub dirty: Vec<String>,
    /// Token to resume from.
    pub token: WatchToken,
}

/// Failed watch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WatchError {
    /// Changes since the token cannot be listed. Drop the cache and relist.
    Gap,
    /// The backend could not answer. The token stays valid to retry.
    Unavailable,
}

/// Single-key conditional store shared by all backends.
///
/// Correctness relies only on conditional writes to one key. `list` and
/// `watch` are hints; every decision rests on [`StateStore::get`].
pub trait StateStore {
    /// Authoritative read reflecting every write acknowledged before it began.
    fn get(&self, key: &str) -> Result<Lookup, Unavailable>;

    /// Creates `key` if it has never existed.
    fn create(&self, key: &str, record: &[u8]) -> Result<Revision, WriteError>;

    /// Replaces the record if the key is at `expected`. Every success yields a
    /// fresh revision, even for identical bytes.
    fn update(&self, key: &str, record: &[u8], expected: &Revision)
    -> Result<Revision, WriteError>;

    /// Lists keys starting with `prefix` in key order, one page at a time.
    fn list(&self, prefix: &str, cursor: Option<&Cursor>) -> Result<Page, ListError>;

    /// Returns keys under `prefix` changed after `token`, without blocking.
    fn watch(&self, prefix: &str, token: &WatchToken) -> Result<Changes, WatchError>;
}
