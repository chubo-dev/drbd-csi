//! OpenWonton Variables scratch adapter.
//!
//! One read, a checked create and a conditional update against a fixed
//! drbd-csi scratch prefix, through an injected [`Transport`]. This is a probe,
//! not a [`drbd_csi_store::StateStore`] backend: it offers only
//! non-authoritative watch hints, for a single key ([`Variables::watch_key`])
//! and for prefix metadata ([`Variables::watch_prefix`]), and grants no live
//! authority. A 404 is reported as an unverified
//! missing observation, because the never-created guarantee needs prefix and
//! ACL invariants this probe does not establish.
//!
//! Request shape, confirmed against OpenWonton e1d97117a: `GET` or `PUT` on
//! `/v1/var/<prefix>/<key>` with an explicit `namespace` query. `PUT` always
//! carries `cas`: `0` for creation, the current `ModifyIndex` for updates.
//! `200` is a complete success and `409` a CAS conflict. There is no stale
//! read, no `DELETE`, no unconditional `PUT` and no automatic retry.
//!
//! Records are opaque bytes stored as one `record` item in canonical
//! lowercase hex, so an 8 KiB record fits well within the 64 KiB body bound.

use std::fmt;
use std::num::NonZeroU64;

use drbd_csi_store::{MAX_RECORD_BYTES, Revision};
use serde::{Deserialize, Serialize};

/// Fixed variable path prefix for this probe.
pub const SCRATCH_PREFIX: &str = "drbd-csi-scratch";
/// Longest accepted namespace, in bytes.
pub const MAX_NAMESPACE_BYTES: usize = 63;
/// Longest accepted relative key, in bytes.
/// OpenWonton limits the full variable path, including the prefix and slash.
pub const MAX_KEY_BYTES: usize = 128 - SCRATCH_PREFIX.len() - 1;
/// Most `/`-separated segments in a relative key.
pub const MAX_KEY_SEGMENTS: usize = 8;
/// Largest request body sent, in bytes.
pub const MAX_REQUEST_BYTES: usize = 64 * 1024;
/// Largest reply body parsed, in bytes. Transports should cap at this size.
pub const MAX_REPLY_BYTES: usize = 64 * 1024;

const REVISION_TAG: &str = "ow1:";

/// HTTP method used by the adapter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Method {
    /// Consistent read.
    Get,
    /// Check-and-set write.
    Put,
}

/// One bounded request for the transport. Paths and query values are already
/// restricted to a safe ASCII set and need no further encoding.
#[derive(Clone, PartialEq, Eq)]
pub struct Request {
    method: Method,
    path: String,
    query: Vec<(&'static str, String)>,
    body: Option<Vec<u8>>,
}

impl Request {
    /// HTTP method.
    pub fn method(&self) -> Method {
        self.method
    }

    /// Absolute URL path: `/v1/var/<path>`, or `/v1/vars` for the prefix
    /// list. For a list request without `per_page`, a reply with any
    /// `X-Nomad-NextToken` header must be returned as a [`TransportFailure`],
    /// never as a partial page. A request carrying `per_page` must be
    /// answered with [`Reply::paged`]; every other request with
    /// [`Reply::new`] or [`Reply::indexed`].
    pub fn path(&self) -> &str {
        &self.path
    }

    /// Query parameters in order.
    pub fn query(&self) -> &[(&'static str, String)] {
        &self.query
    }

    /// JSON body for `PUT`, at most [`MAX_REQUEST_BYTES`].
    pub fn body(&self) -> Option<&[u8]> {
        self.body.as_deref()
    }
}

impl fmt::Debug for Request {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Request")
            .field("method", &self.method)
            .field("body_len", &self.body.as_ref().map(Vec::len))
            .finish_non_exhaustive()
    }
}

/// Status and capped body returned by the transport.
#[derive(Clone, PartialEq, Eq)]
pub struct Reply {
    status: u16,
    body: Vec<u8>,
    index: Option<u64>,
    paged: bool,
    next: Option<String>,
}

impl Reply {
    /// Wraps a reply. Bodies over [`MAX_REPLY_BYTES`] are treated as malformed.
    pub fn new(status: u16, body: Vec<u8>) -> Self {
        Self {
            status,
            body,
            index: None,
            paged: false,
            next: None,
        }
    }

    /// Wraps an indexed reply to a paged list request (one carrying
    /// `per_page`). `next` is the untrusted `X-Nomad-NextToken` value, `None`
    /// when the header was absent. Transports must reject duplicate, empty or
    /// malformed index or continuation headers as a [`TransportFailure`].
    /// Only the list pages of [`Variables::scan_visible`],
    /// [`Variables::scan_session`] and [`ScanSession::watch`] accept paged
    /// replies; every other caller, including the per-key reads of
    /// [`ScanReader::next_batch`], rejects them.
    /// The continuation is never logged or shown by `Debug`.
    pub fn paged(status: u16, body: Vec<u8>, index: u64, next: Option<String>) -> Self {
        Self {
            status,
            body,
            index: Some(index),
            paged: true,
            next,
        }
    }

    /// Wraps a reply that carried exactly one well-formed `X-Nomad-Index`
    /// header. Transports must reject duplicate, empty or non-decimal headers
    /// as a [`TransportFailure`] rather than pick one, and must bound both
    /// time and body size.
    pub fn indexed(status: u16, body: Vec<u8>, index: u64) -> Self {
        Self {
            status,
            body,
            index: Some(index),
            paged: false,
            next: None,
        }
    }
}

impl fmt::Debug for Reply {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Reply")
            .field("status", &self.status)
            .field("body_len", &self.body.len())
            .field("index", &self.index)
            .field("paged", &self.paged)
            .finish_non_exhaustive()
    }
}

/// The request may or may not have reached the service: timeout, dropped
/// connection or a reply that could not be read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TransportFailure;

/// Sends exactly one request to the configured endpoint. Credentials, TLS,
/// timeouts and connection policy live here. Implementations must not retry
/// or follow redirects.
pub trait Transport {
    /// Sends `request` once.
    fn send(&self, request: &Request) -> Result<Reply, TransportFailure>;
}

impl<T: Transport + ?Sized> Transport for &T {
    fn send(&self, request: &Request) -> Result<Reply, TransportFailure> {
        (**self).send(request)
    }
}

/// The namespace is empty, too long or outside the allowed characters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidNamespace;

/// Failed read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadError {
    /// The key was rejected before any request.
    Invalid,
    /// No usable answer. Nothing can be concluded.
    Unavailable,
}

/// Failed write.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WriteError {
    /// Key or revision rejected before any request.
    Invalid,
    /// Record or body over its bound. Nothing was sent.
    TooLarge,
    /// The service reported a CAS conflict. This request wrote nothing.
    Conflict,
    /// The outcome is unknown and the write may have applied. Read back
    /// before deciding; never resend blindly.
    Ambiguous,
}

/// Outcome of a read.
#[derive(Clone, PartialEq, Eq)]
pub enum Observation {
    /// The variable exists with this record and revision.
    Found {
        /// Stored record bytes.
        record: Vec<u8>,
        /// Revision bound to this namespace and path.
        revision: Revision,
    },
    /// The service answered 404. This does not prove the key was never
    /// created and grants no authority.
    MissingUnverified,
}

impl fmt::Debug for Observation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Found { record, .. } => f
                .debug_struct("Found")
                .field("record_len", &record.len())
                .finish_non_exhaustive(),
            Self::MissingUnverified => f.write_str("MissingUnverified"),
        }
    }
}

/// Variables adapter for one namespace under [`SCRATCH_PREFIX`].
pub struct Variables<T> {
    namespace: String,
    transport: T,
}

impl<T> fmt::Debug for Variables<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Variables").finish_non_exhaustive()
    }
}

impl<T: Transport> Variables<T> {
    /// Creates an adapter for a validated namespace.
    pub fn new(namespace: &str, transport: T) -> Result<Self, InvalidNamespace> {
        if !valid_namespace(namespace) {
            return Err(InvalidNamespace);
        }
        Ok(Self {
            namespace: namespace.to_owned(),
            transport,
        })
    }

    /// The injected transport.
    pub fn transport(&self) -> &T {
        &self.transport
    }

    /// Reads `key` from the leader. Never a stale read.
    pub fn get(&self, key: &str) -> Result<Observation, ReadError> {
        self.get_pinned(key, None)
    }

    /// The seeded lifecycle must reject even a single contradictory read
    /// before the next write. Ordinary reads have no creation pin.
    fn get_pinned(&self, key: &str, created: Option<NonZeroU64>) -> Result<Observation, ReadError> {
        let path = var_path(key).ok_or(ReadError::Invalid)?;
        let request = Request {
            method: Method::Get,
            path: url_path(&path),
            query: vec![("namespace", self.namespace.clone())],
            body: None,
        };
        let reply = self
            .transport
            .send(&request)
            .map_err(|_| ReadError::Unavailable)?;
        if reply.paged {
            return Err(ReadError::Unavailable);
        }
        match reply.status {
            200 => {
                let (record, index) =
                    parse_var(&reply.body, &self.namespace, &path).ok_or(ReadError::Unavailable)?;
                if let Some(expected) = created
                    && watch::parse_meta(&reply.body) != Some((expected, index))
                {
                    return Err(ReadError::Unavailable);
                }
                Ok(Observation::Found {
                    record,
                    revision: encode_revision(&self.namespace, &path, index),
                })
            }
            404 => Ok(Observation::MissingUnverified),
            _ => Err(ReadError::Unavailable),
        }
    }

    /// Creates `key` with `cas=0`.
    pub fn create(&self, key: &str, record: &[u8]) -> Result<Revision, WriteError> {
        let path = var_path(key).ok_or(WriteError::Invalid)?;
        let body = self.body(&path, record)?;
        self.put(path, body, record, 0)
    }

    /// Replaces `key` with `cas=<ModifyIndex>` from `expected`. Only the service decides CAS.
    pub fn update(
        &self,
        key: &str,
        record: &[u8],
        expected: &Revision,
    ) -> Result<Revision, WriteError> {
        let path = var_path(key).ok_or(WriteError::Invalid)?;
        let index = decode_revision(expected, &self.namespace, &path).ok_or(WriteError::Invalid)?;
        let body = self.body(&path, record)?;
        self.put(path, body, record, index.get())
    }

    /// `update` whose success reply must also carry the original
    /// `CreateIndex` of `key`. Any other success shape is ambiguous.
    fn update_pinned(
        &self,
        key: &str,
        record: &[u8],
        cas: NonZeroU64,
        created: NonZeroU64,
    ) -> Result<Revision, WriteError> {
        let path = var_path(key).ok_or(WriteError::Invalid)?;
        let body = self.body(&path, record)?;
        self.put_checked(path, body, record, cas.get(), Some(created))
    }

    fn body(&self, path: &str, record: &[u8]) -> Result<Vec<u8>, WriteError> {
        if record.len() > MAX_RECORD_BYTES {
            return Err(WriteError::TooLarge);
        }
        let body = serde_json::to_vec(&OutVar {
            namespace: &self.namespace,
            path,
            items: OutItems {
                record: hex_encode(record),
            },
        })
        .map_err(|_| WriteError::Invalid)?;
        if body.len() > MAX_REQUEST_BYTES {
            return Err(WriteError::TooLarge);
        }
        Ok(body)
    }

    fn put(
        &self,
        path: String,
        body: Vec<u8>,
        record: &[u8],
        cas: u64,
    ) -> Result<Revision, WriteError> {
        self.put_checked(path, body, record, cas, None)
    }

    fn put_checked(
        &self,
        path: String,
        body: Vec<u8>,
        record: &[u8],
        cas: u64,
        created: Option<NonZeroU64>,
    ) -> Result<Revision, WriteError> {
        let request = Request {
            method: Method::Put,
            path: url_path(&path),
            query: vec![
                ("namespace", self.namespace.clone()),
                ("cas", cas.to_string()),
            ],
            body: Some(body),
        };
        let reply = self
            .transport
            .send(&request)
            .map_err(|_| WriteError::Ambiguous)?;
        if reply.paged {
            return Err(WriteError::Ambiguous);
        }
        match reply.status {
            200 => {
                let (stored, index) =
                    parse_var(&reply.body, &self.namespace, &path).ok_or(WriteError::Ambiguous)?;
                if stored != record || index.get() <= cas {
                    return Err(WriteError::Ambiguous);
                }
                if let Some(expected) = created
                    && watch::parse_meta(&reply.body) != Some((expected, index))
                {
                    return Err(WriteError::Ambiguous);
                }
                Ok(encode_revision(&self.namespace, &path, index))
            }
            409 => Err(WriteError::Conflict),
            _ => Err(WriteError::Ambiguous),
        }
    }
}

#[derive(Serialize)]
struct OutVar<'a> {
    #[serde(rename = "Namespace")]
    namespace: &'a str,
    #[serde(rename = "Path")]
    path: &'a str,
    #[serde(rename = "Items")]
    items: OutItems,
}

#[derive(Serialize)]
struct OutItems {
    record: String,
}

/// Known fields reject duplicates through serde's derived visitor. Unknown
/// top-level metadata such as times and `CreateIndex` is ignored.
#[derive(Deserialize)]
struct InVar {
    #[serde(rename = "Namespace")]
    namespace: String,
    #[serde(rename = "Path")]
    path: String,
    #[serde(rename = "ModifyIndex")]
    modify_index: u64,
    #[serde(rename = "Items", deserialize_with = "object")]
    items: InItems,
    #[serde(rename = "Lock", default)]
    lock: Option<serde_json::Value>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InItems {
    record: String,
}

// Serde also accepts positional arrays for structs. The Variables wire
// protocol requires objects at both levels, with named fields.
fn object<'de, D, T>(d: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    struct Object<T>(std::marker::PhantomData<T>);
    impl<'de, T: Deserialize<'de>> serde::de::Visitor<'de> for Object<T> {
        type Value = T;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a JSON object")
        }
        fn visit_map<A: serde::de::MapAccess<'de>>(self, map: A) -> Result<T, A::Error> {
            T::deserialize(serde::de::value::MapAccessDeserializer::new(map))
        }
    }
    d.deserialize_map(Object(std::marker::PhantomData))
}

fn parse_var(body: &[u8], namespace: &str, path: &str) -> Option<(Vec<u8>, NonZeroU64)> {
    if body.len() > MAX_REPLY_BYTES {
        return None;
    }
    let mut de = serde_json::Deserializer::from_slice(body);
    let var: InVar = object(&mut de).ok()?;
    de.end().ok()?;
    if var.lock.is_some() || var.namespace != namespace || var.path != path {
        return None;
    }
    let index = NonZeroU64::new(var.modify_index)?;
    if var.items.record.len() > 2 * MAX_RECORD_BYTES {
        return None;
    }
    Some((hex_decode(&var.items.record)?, index))
}

fn valid_namespace(namespace: &str) -> bool {
    let bytes = namespace.as_bytes();
    let edge = |b: &u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    !bytes.is_empty()
        && bytes.len() <= MAX_NAMESPACE_BYTES
        && bytes.first().is_some_and(edge)
        && bytes.last().is_some_and(edge)
        && bytes.iter().all(|b| edge(b) || *b == b'-')
}

/// Validates a relative key and returns the full variable path.
fn var_path(key: &str) -> Option<String> {
    if key.is_empty() || key.len() > MAX_KEY_BYTES {
        return None;
    }
    let mut segments = 0;
    for segment in key.split('/') {
        segments += 1;
        if segment.is_empty()
            || segments > MAX_KEY_SEGMENTS
            || !segment
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
        {
            return None;
        }
    }
    Some(format!("{SCRATCH_PREFIX}/{key}"))
}

fn url_path(path: &str) -> String {
    format!("/v1/var/{path}")
}

fn encode_revision(namespace: &str, path: &str, index: NonZeroU64) -> Revision {
    Revision::from_bytes(format!("{REVISION_TAG}{namespace}:{path}:{index}").into_bytes())
}

fn decode_revision(revision: &Revision, namespace: &str, path: &str) -> Option<NonZeroU64> {
    if revision.as_bytes().len() > REVISION_TAG.len() + namespace.len() + path.len() + 2 + 20 {
        return None;
    }
    let text = std::str::from_utf8(revision.as_bytes()).ok()?;
    let digits = text
        .strip_prefix(REVISION_TAG)?
        .strip_prefix(namespace)?
        .strip_prefix(':')?
        .strip_prefix(path)?
        .strip_prefix(':')?;
    if digits.is_empty() || digits.starts_with('0') || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    NonZeroU64::new(digits.parse().ok()?)
}

fn hex_encode(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(char::from(DIGITS[usize::from(b >> 4)]));
        out.push(char::from(DIGITS[usize::from(b & 0x0f)]));
    }
    out
}

fn hex_decode(text: &str) -> Option<Vec<u8>> {
    fn nibble(c: u8) -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            _ => None,
        }
    }
    let bytes = text.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return None;
    }
    bytes
        .chunks_exact(2)
        .map(|pair| Some((nibble(pair[0])? << 4) | nibble(pair[1])?))
        .collect()
}

pub mod bootstrap;
mod fixture;
mod prefix;
mod probes;
mod race;
mod watch;

pub use fixture::{
    EPOCH_KEY, FixtureError, FixtureStore, HoldError, MAX_FIXTURE_SLOTS, PairProgress,
    SCRATCH_PAIR, adopt_pair, allocate_pair, hold_pair, inspect_pair, recover_split_pair,
    recover_swept_pair, recover_unmoved_pair, sweep_orphan,
};
pub use race::RACE_KEY;

pub use prefix::{
    HintStream, MAX_PREFIX_ROWS, MAX_SCAN_PAGES, MAX_SCAN_ROWS, PrefixCursor, PrefixSession,
    PrefixStep, READ_BATCH_ROWS, SCAN_PAGE_ROWS, ScanChanges, ScanReader, ScanSession, ScanStep,
    VisibleRecord, VisibleScan,
};
pub use watch::{Gap, WatchCursor, WatchStep};

#[cfg(test)]
mod tests;
