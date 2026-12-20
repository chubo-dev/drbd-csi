//! Opt-in single-writer recovery log for the fake runtime (fixture only).
//!
//! The log lives in one caller-provided private temporary regular file. The
//! caller guarantees a fresh independent open description, no outside
//! access, truncation or rollback, and intact acknowledged bytes. This is
//! not a durability, power-loss or hostile-storage claim. The file is held
//! under an exclusive `try_lock` for the runtime's lifetime.
//!
//! Format (ASCII, append-only, no compaction, at most [`MAX_BYTES`]):
//!
//! ```text
//! drbd-csi-fake-journal v1
//! snap <last_id> <count>[ <name> <seq> <generation> <node|none>]*
//! ```
//!
//! One complete snapshot line per committed transition, tuples sorted by
//! name, numbers in canonical decimal. Generation `0` with `none` means the
//! volume was never published. Reopen requires the header, at least one
//! snapshot, an empty initial ledger and one legal change per later line.
//! This detects impossible histories, not rollback to a valid prefix.

use std::fs::{File, TryLockError};
use std::io::{self, Read, Seek, SeekFrom, Write};

use super::{ClaimState, Ledger, NODES, SLOTS, fake_volume, node_index, valid_name};

/// Header line of the v1 format.
pub(super) const HEADER: &str = "drbd-csi-fake-journal v1\n";
/// Maximum log size in bytes.
pub(super) const MAX_BYTES: u64 = 1024 * 1024;

/// Exclusive handle on the log file.
#[derive(Debug)]
pub(super) struct Journal {
    file: File,
    len: u64,
}

fn invalid(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

fn lock(file: &File) -> io::Result<()> {
    file.try_lock().map_err(|e| match e {
        TryLockError::WouldBlock => {
            io::Error::new(io::ErrorKind::WouldBlock, "fixture journal already open")
        }
        TryLockError::Error(e) => e,
    })
}

fn seq_of(volume_id: &str) -> Option<u64> {
    let seq = u64::from_str_radix(volume_id.strip_prefix("fake-")?, 16).ok()?;
    (format!("fake-{seq:016x}") == volume_id).then_some(seq)
}

/// Canonical snapshot line (with trailing newline) of the durable state.
pub(super) fn snapshot(ledger: &Ledger) -> Option<String> {
    let mut s = format!("snap {} {}", ledger.last_id, ledger.by_name.len());
    for (name, volume) in &ledger.by_name {
        let seq = seq_of(&volume.volume_id)?;
        let (generation, node) = match ledger.claims.get(&volume.volume_id) {
            None => (0, "none"),
            Some(c) => (c.generation, c.node.map_or("none", |n| NODES[n].0)),
        };
        s.push_str(&format!(" {name} {seq} {generation} {node}"));
    }
    s.push('\n');
    Some(s)
}

fn parse(line: &str) -> Option<Ledger> {
    let mut t = line.split(' ');
    if t.next()? != "snap" {
        return None;
    }
    let last_id: u64 = t.next()?.parse().ok()?;
    let count: usize = t.next()?.parse().ok()?;
    if count > SLOTS {
        return None;
    }
    let mut ledger = Ledger {
        last_id,
        ..Default::default()
    };
    for _ in 0..count {
        let name = t.next()?;
        let seq: u64 = t.next()?.parse().ok()?;
        let generation: u64 = t.next()?.parse().ok()?;
        let node = match t.next()? {
            "none" => None,
            n => Some(node_index(n)?),
        };
        if !valid_name(name) || !(1..=last_id).contains(&seq) {
            return None;
        }
        if node.is_some() && generation == 0 {
            return None;
        }
        let volume = fake_volume(seq);
        let id = volume.volume_id.clone();
        if ledger.by_id.insert(id.clone(), name.to_owned()).is_some()
            || ledger.by_name.insert(name.to_owned(), volume).is_some()
        {
            return None;
        }
        if generation > 0 {
            ledger.claims.insert(id, ClaimState { generation, node });
        }
    }
    if t.next().is_some() {
        return None;
    }
    // Canonical only: exact re-serialization (also enforces sort order).
    (snapshot(&ledger)?.strip_suffix('\n')? == line).then_some(ledger)
}

/// Parsed ledgers already have unique names and IDs and fixed geometry.
/// Accept exactly one create, unclaimed delete, publish or release. A
/// compatible retry never appends a record.
fn follows(old: &Ledger, new: &Ledger) -> bool {
    let mut changes = 0;
    for (id, name) in &old.by_id {
        let before = old.claims.get(id);
        match new.by_id.get(id) {
            None if before.is_none_or(|c| c.node.is_none()) => {
                changes += 1;
                continue;
            }
            Some(next) if next == name => {}
            _ => return false,
        }
        let after = new.claims.get(id);
        if before == after {
            continue;
        }
        let Some(next) = after else { return false };
        let generation = before.map_or(0, |c| c.generation);
        if before.is_some_and(|c| c.node.is_some()) {
            if next.node.is_some() || next.generation != generation {
                return false;
            }
        } else if next.node.is_none() || generation.checked_add(1) != Some(next.generation) {
            return false;
        }
        changes += 1;
    }
    let mut last_id = old.last_id;
    for id in new.by_id.keys().filter(|id| !old.by_id.contains_key(*id)) {
        let Some(seq) = last_id.checked_add(1) else {
            return false;
        };
        if seq_of(id) != Some(seq) || new.claims.contains_key(id) {
            return false;
        }
        last_id = seq;
        changes += 1;
    }
    changes == 1 && new.last_id == last_id
}

/// Locks a fresh empty file and records the initial snapshot of `empty`.
pub(super) fn initialize(file: File, empty: &Ledger) -> io::Result<Journal> {
    lock(&file)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.len() != 0 {
        return Err(invalid(
            "fixture journal must be a fresh empty regular file",
        ));
    }
    let snap = snapshot(empty).ok_or_else(|| invalid("unrepresentable state"))?;
    let mut journal = Journal { file, len: 0 };
    journal.append(&format!("{HEADER}{snap}"))?;
    Ok(journal)
}

/// Locks an existing log and rebuilds the last complete snapshot.
pub(super) fn reopen(mut file: File) -> io::Result<(Journal, Ledger)> {
    lock(&file)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.len() > MAX_BYTES {
        return Err(invalid("fixture journal is not a bounded regular file"));
    }
    file.seek(SeekFrom::Start(0))?;
    let mut buf = Vec::new();
    (&file).take(MAX_BYTES + 1).read_to_end(&mut buf)?;
    if buf.len() as u64 != meta.len() || !buf.is_ascii() {
        return Err(invalid("fixture journal changed or is not ASCII"));
    }
    let text = std::str::from_utf8(&buf).map_err(|_| invalid("not ASCII"))?;
    let body = text
        .strip_prefix(HEADER)
        .ok_or_else(|| invalid("missing fixture journal header"))?;
    let body = body
        .strip_suffix('\n')
        .filter(|b| !b.is_empty())
        .ok_or_else(|| invalid("empty or torn fixture journal"))?;
    let mut lines = body.split('\n');
    if lines.next() != Some("snap 0 0") {
        return Err(invalid("missing initial empty snapshot"));
    }
    let mut ledger = Ledger::default();
    for line in lines {
        let next = parse(line).ok_or_else(|| invalid("malformed fixture journal record"))?;
        if !follows(&ledger, &next) {
            return Err(invalid("invalid fixture journal transition"));
        }
        ledger = next;
    }
    Ok((
        Journal {
            file,
            len: meta.len(),
        },
        ledger,
    ))
}

impl Journal {
    /// Appends one complete record and syncs it. No retry; on error the
    /// caller must poison the runtime (a torn tail may remain).
    pub(super) fn append(&mut self, record: &str) -> io::Result<()> {
        let total = self
            .len
            .checked_add(record.len() as u64)
            .filter(|t| *t <= MAX_BYTES)
            .ok_or_else(|| io::Error::other("fixture journal full"))?;
        // A fresh file can have a nonzero offset. Append at the verified
        // end even on initialization, never at a caller-selected position.
        if self.file.seek(SeekFrom::End(0))? != self.len {
            return Err(invalid("unexpected fixture journal length"));
        }
        self.file.write_all(record.as_bytes())?;
        self.file.sync_all()?;
        self.len = total;
        Ok(())
    }
}
