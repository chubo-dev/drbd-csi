//! OpenGyoza KV caller for single-key CAS transactions and consistent reads.
//!
//! Scratch-only. This is not a `StateStore` implementation. The caller must
//! guarantee that the run prefix `drbd-csi-scratch/<run>/` is exclusively
//! provisioned, private and unused: no restores, no other writers, no sessions.
//! The injected [`Transport`] must bound bodies to 64 KiB and must not retry or
//! follow redirects.
//!
//! Each stored value is byte `1` followed by the payload. `Flags` stores the
//! expected index of the write (0 on creation, the pinned `ModifyIndex` after),
//! so even an identical payload changes the stored record. Existing OpenGyoza
//! elides equal writes and can echo a phantom revision otherwise.
//!
//! A 404 never means absence. Errors are opaque and carry no payloads.

use std::fmt;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use drbd_csi_store::Unavailable;
use serde::de::{self, Deserialize, Deserializer, MapAccess, Visitor};

/// Largest request or response body.
pub const MAX_BODY: usize = 64 * 1024;
/// Largest payload in bytes.
pub const MAX_VALUE: usize = 8192;
/// Largest relative key in bytes.
pub const MAX_KEY: usize = 128;

const ROOT: &str = "drbd-csi-scratch";

/// One HTTP exchange. Must be bounded and must not retry or redirect.
pub trait Transport {
    /// Sends one request and returns the status and body.
    fn send(
        &mut self,
        method: &str,
        path: &str,
        body: &[u8],
    ) -> Result<(u16, Vec<u8>), Unavailable>;
}

/// Opaque failure. Carries no payload or raw backend error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// Rejected before any I/O: bad run, key, size or revision.
    Invalid,
    /// The CAS failed with the exact stale-index answer. Nothing was written.
    Conflict,
    /// A write whose outcome is unknown. It may have been applied.
    Ambiguous,
    /// A read failed. Nothing can be concluded, including absence.
    Failed,
}

/// Revision bound to one full key. Only produced by this module.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Version {
    key: String,
    create: u64,
    modify: u64,
}

/// Scratch KV caller under `drbd-csi-scratch/<run>/`.
pub struct Kv<T> {
    run: String,
    transport: T,
}

impl<T> fmt::Debug for Kv<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Kv")
            .field("run", &self.run)
            .finish_non_exhaustive()
    }
}

impl<T: Transport> Kv<T> {
    /// `run` must be 32 lowercase hex characters, not all zeros.
    pub fn new(run: &str, transport: T) -> Result<Self, Error> {
        let hex = run.len() == 32 && run.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        if !hex || run.bytes().all(|b| b == b'0') {
            return Err(Error::Invalid);
        }
        Ok(Self {
            run: run.to_owned(),
            transport,
        })
    }

    fn full(&self, key: &str) -> Result<String, Error> {
        let ok = (1..=MAX_KEY).contains(&key.len())
            && key.split('/').all(|s| {
                !s.is_empty()
                    && s.bytes()
                        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-'))
            });
        if !ok {
            return Err(Error::Invalid);
        }
        Ok(format!("{ROOT}/{}/{key}", self.run))
    }

    /// Consistent read of one existing key.
    pub fn get(&mut self, key: &str) -> Result<(Vec<u8>, Version), Error> {
        let full = self.full(key)?;
        let path = format!("/v1/kv/{full}?consistent");
        let (status, body) = self
            .transport
            .send("GET", &path, &[])
            .map_err(|_| Error::Failed)?;
        if status != 200 || body.len() > MAX_BODY {
            return Err(Error::Failed);
        }
        let mut entries: Vec<Entry> = serde_json::from_slice(&body).map_err(|_| Error::Failed)?;
        let e = match (entries.pop(), entries.is_empty()) {
            (Some(e), true) => e,
            _ => return Err(Error::Failed),
        };
        let flags_ok = if e.create == e.modify {
            e.flags == 0
        } else {
            e.create <= e.flags && e.flags < e.modify
        };
        if e.key != full || e.lock != 0 || e.create == 0 || e.modify < e.create || !flags_ok {
            return Err(Error::Failed);
        }
        let enc = e.value.ok_or(Error::Failed)?;
        let raw = STANDARD.decode(&enc).map_err(|_| Error::Failed)?;
        if STANDARD.encode(&raw) != enc || raw.first() != Some(&1) || raw.len() > MAX_VALUE + 1 {
            return Err(Error::Failed);
        }
        let v = Version {
            key: full,
            create: e.create,
            modify: e.modify,
        };
        Ok((raw[1..].to_vec(), v))
    }

    /// Creates a key that must not exist.
    pub fn create(&mut self, key: &str, bytes: &[u8]) -> Result<Version, Error> {
        self.write(key, bytes, None)
    }

    /// Replaces a key pinned at `version`.
    pub fn update(&mut self, key: &str, bytes: &[u8], version: &Version) -> Result<Version, Error> {
        self.write(key, bytes, Some(version))
    }

    fn write(&mut self, key: &str, bytes: &[u8], prev: Option<&Version>) -> Result<Version, Error> {
        let full = self.full(key)?;
        if bytes.len() > MAX_VALUE {
            return Err(Error::Invalid);
        }
        if let Some(v) = prev
            && (v.key != full || v.create == 0 || v.modify < v.create)
        {
            return Err(Error::Invalid);
        }
        let idx = prev.map_or(0, |v| v.modify);
        let mut raw = Vec::with_capacity(bytes.len() + 1);
        raw.push(1);
        raw.extend_from_slice(bytes);
        let enc = STANDARD.encode(&raw);
        let body = txn_body(&full, idx, &enc);
        if body.len() > MAX_BODY {
            return Err(Error::Invalid);
        }
        let (status, resp) = self
            .transport
            .send("PUT", "/v1/txn", body.as_bytes())
            .map_err(|_| Error::Ambiguous)?;
        if resp.len() > MAX_BODY {
            return Err(Error::Ambiguous);
        }
        let parsed: TxnResp = serde_json::from_slice(&resp).map_err(|_| Error::Ambiguous)?;
        match status {
            200 => applied(parsed, &full, idx, &enc, prev).ok_or(Error::Ambiguous),
            409 if is_stale(&parsed, &full) => Err(Error::Conflict),
            _ => Err(Error::Ambiguous),
        }
    }
}

fn txn_body(full: &str, idx: u64, enc: &str) -> String {
    // `full` holds only [a-z0-9/-] and `enc` only base64, so no escaping.
    format!(
        concat!(
            r#"[{{"KV":{{"Verb":"cas","Key":"{k}","Index":{i},"Flags":{i},"Value":"{v}"}}}},"#,
            r#"{{"KV":{{"Verb":"get","Key":"{k}"}}}}]"#
        ),
        k = full,
        i = idx,
        v = enc
    )
}

fn applied(r: TxnResp, full: &str, idx: u64, enc: &str, prev: Option<&Version>) -> Option<Version> {
    if r.errors.is_some() {
        return None;
    }
    let results = r.results?;
    let [cas, get] = <[Entry; 2]>::try_from(results).ok()?;
    let meta = |e: &Entry| {
        let create_ok = match prev {
            None => e.create == e.modify,
            Some(v) => e.create == v.create,
        };
        e.key == full
            && e.lock == 0
            && e.flags == idx
            && e.modify > idx
            && e.create > 0
            && create_ok
    };
    let same = cas.create == get.create && cas.modify == get.modify;
    let values = cas.value.is_none() && get.value.as_deref() == Some(enc);
    (meta(&cas) && meta(&get) && same && values).then(|| Version {
        key: full.to_owned(),
        create: get.create,
        modify: get.modify,
    })
}

fn is_stale(r: &TxnResp, full: &str) -> bool {
    let what = format!("failed to set key \"{full}\", index is stale");
    r.results.is_none() && matches!(r.errors.as_deref(), Some([e]) if e.op == 0 && e.what == what)
}

// Strict decoding: objects only (no arrays-as-objects), no duplicate,
// missing or unknown fields, and null only where explicitly allowed.

fn put<T, E: de::Error>(slot: &mut Option<T>, v: T) -> Result<(), E> {
    if slot.is_some() {
        return Err(E::custom("duplicate field"));
    }
    *slot = Some(v);
    Ok(())
}

fn need<T, E: de::Error>(slot: Option<T>) -> Result<T, E> {
    slot.ok_or_else(|| E::custom("missing field"))
}

struct Entry {
    lock: u64,
    key: String,
    flags: u64,
    value: Option<String>,
    create: u64,
    modify: u64,
}

impl<'de> Deserialize<'de> for Entry {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Entry;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("KV entry object")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut m: A) -> Result<Entry, A::Error> {
                let (mut lock, mut key, mut flags, mut value, mut create, mut modify) =
                    (None, None, None, None, None, None);
                while let Some(k) = m.next_key::<String>()? {
                    match k.as_str() {
                        "LockIndex" => put(&mut lock, m.next_value::<u64>()?)?,
                        "Key" => put(&mut key, m.next_value::<String>()?)?,
                        "Flags" => put(&mut flags, m.next_value::<u64>()?)?,
                        "Value" => put(&mut value, m.next_value::<Option<String>>()?)?,
                        "CreateIndex" => put(&mut create, m.next_value::<u64>()?)?,
                        "ModifyIndex" => put(&mut modify, m.next_value::<u64>()?)?,
                        // Includes "Session": it must be absent.
                        _ => return Err(de::Error::custom("unexpected field")),
                    }
                }
                Ok(Entry {
                    lock: need(lock)?,
                    key: need(key)?,
                    flags: need(flags)?,
                    value: need(value)?,
                    create: need(create)?,
                    modify: need(modify)?,
                })
            }
        }
        d.deserialize_map(V)
    }
}

/// `{"KV": entry}` with a non-null entry.
struct KvResult(Entry);

impl<'de> Deserialize<'de> for KvResult {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = KvResult;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("KV result object")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut m: A) -> Result<KvResult, A::Error> {
                let mut kv = None;
                while let Some(k) = m.next_key::<String>()? {
                    match k.as_str() {
                        "KV" => put(&mut kv, m.next_value::<Entry>()?)?,
                        _ => return Err(de::Error::custom("unexpected field")),
                    }
                }
                Ok(KvResult(need(kv)?))
            }
        }
        d.deserialize_map(V)
    }
}

struct TxnError {
    op: u64,
    what: String,
}

impl<'de> Deserialize<'de> for TxnError {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = TxnError;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("txn error object")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut m: A) -> Result<TxnError, A::Error> {
                let (mut op, mut what) = (None, None);
                while let Some(k) = m.next_key::<String>()? {
                    match k.as_str() {
                        "OpIndex" => put(&mut op, m.next_value::<u64>()?)?,
                        "What" => put(&mut what, m.next_value::<String>()?)?,
                        _ => return Err(de::Error::custom("unexpected field")),
                    }
                }
                Ok(TxnError {
                    op: need(op)?,
                    what: need(what)?,
                })
            }
        }
        d.deserialize_map(V)
    }
}

struct TxnResp {
    results: Option<Vec<Entry>>,
    errors: Option<Vec<TxnError>>,
}

impl<'de> Deserialize<'de> for TxnResp {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = TxnResp;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("txn response object")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut m: A) -> Result<TxnResp, A::Error> {
                let (mut results, mut errors) = (None, None);
                while let Some(k) = m.next_key::<String>()? {
                    match k.as_str() {
                        "Results" => put(&mut results, m.next_value::<Option<Vec<KvResult>>>()?)?,
                        "Errors" => put(&mut errors, m.next_value::<Option<Vec<TxnError>>>()?)?,
                        _ => return Err(de::Error::custom("unexpected field")),
                    }
                }
                let results: Option<Vec<KvResult>> = need(results)?;
                Ok(TxnResp {
                    results: results.map(|r| r.into_iter().map(|KvResult(e)| e).collect()),
                    errors: need(errors)?,
                })
            }
        }
        d.deserialize_map(V)
    }
}

#[cfg(test)]
mod tests;
