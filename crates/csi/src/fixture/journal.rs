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
//! snap <last_id> <count>[ <name> <seq> <generation> <node|none>]*[ boots <A> <B>]
//! ```
//!
//! `<node>` is `lab-a`/`lab-b` for a claim bound to that node's fixed
//! original boot, or `lab-a@<boot>` for a later absolute boot. The trailing
//! `boots A B` (absolute boots of `lab-a` and `lab-b`) appears only once any
//! node has been rebooted by `simulate_reboot`; logs without reboots are
//! byte-identical to earlier v1 logs. A later line may be exactly one reboot
//! (one boot +1, nothing else) or exactly one volume transition with
//! unchanged boots. Boots are simulated counters, not real boot IDs.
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

/// Absolute boots of all nodes, or `None` if any is unrepresentable.
fn abs_boots(ledger: &Ledger) -> Option<[u64; 2]> {
    Some([
        NODES[0].1.checked_add(ledger.boots[0])?,
        NODES[1].1.checked_add(ledger.boots[1])?,
    ])
}

/// Canonical node token: `lab-a` for the original boot, `lab-a@<boot>` for
/// a later absolute boot.
fn node_token((n, boot): (usize, u64)) -> String {
    if boot == NODES[n].1 {
        NODES[n].0.to_owned()
    } else {
        format!("{}@{boot}", NODES[n].0)
    }
}

/// Canonical snapshot line (with trailing newline) of the durable state.
pub(super) fn snapshot(ledger: &Ledger) -> Option<String> {
    let boots = abs_boots(ledger)?;
    let mut s = format!("snap {} {}", ledger.last_id, ledger.by_name.len());
    for (name, volume) in &ledger.by_name {
        let seq = seq_of(&volume.volume_id)?;
        let (generation, node) = match ledger.claims.get(&volume.volume_id) {
            None => (0, "none".to_owned()),
            Some(c) => (c.generation, c.node.map_or("none".to_owned(), node_token)),
        };
        s.push_str(&format!(" {name} {seq} {generation} {node}"));
    }
    if ledger.boots != [0, 0] {
        s.push_str(&format!(" boots {} {}", boots[0], boots[1]));
    }
    s.push('\n');
    Some(s)
}

fn parse_node(token: &str) -> Option<(usize, u64)> {
    let (name, boot) = match token.split_once('@') {
        None => (token, None),
        Some((name, boot)) => (name, Some(boot.parse::<u64>().ok()?)),
    };
    let n = node_index(name)?;
    let boot = boot.unwrap_or(NODES[n].1);
    // Never earlier than the fixed original boot.
    (boot >= NODES[n].1).then_some((n, boot))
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
    let mut owners = Vec::new();
    for _ in 0..count {
        let name = t.next()?;
        let seq: u64 = t.next()?.parse().ok()?;
        let generation: u64 = t.next()?.parse().ok()?;
        let node = match t.next()? {
            "none" => None,
            n => Some(parse_node(n)?),
        };
        owners.extend(node);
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
    match t.next() {
        None => {}
        Some("boots") => {
            for (n, &(_, initial)) in NODES.iter().enumerate() {
                let boot: u64 = t.next()?.parse().ok()?;
                ledger.boots[n] = boot.checked_sub(initial)?;
            }
            if t.next().is_some() {
                return None;
            }
        }
        Some(_) => return None,
    }
    // A claim can never be bound to a boot later than its node's current one.
    if owners.iter().any(|&(n, b)| b > ledger.current_boot(n)) {
        return None;
    }
    // Canonical only: exact re-serialization (also enforces sort order).
    (snapshot(&ledger)?.strip_suffix('\n')? == line).then_some(ledger)
}

/// Parsed ledgers already have unique names and IDs and fixed geometry.
/// Accept exactly one create, unclaimed delete, publish or release. A
/// compatible retry never appends a record.
///
/// Alternatively accept exactly one simulated reboot: one node's boot
/// advanced by exactly one with volumes, claims and IDs unchanged. Every
/// volume transition requires unchanged boots; a new active owner must be
/// bound to its node's current boot and a release must come from an owner
/// bound to the current boot. An active owner is never rebound.
fn follows(old: &Ledger, new: &Ledger) -> bool {
    if old.boots != new.boots {
        let mut stepped = 0;
        for n in 0..NODES.len() {
            if old.boots[n] != new.boots[n] {
                if old.boots[n].checked_add(1) != Some(new.boots[n]) {
                    return false;
                }
                stepped += 1;
            }
        }
        return stepped == 1
            && old.last_id == new.last_id
            && old.by_id == new.by_id
            && old.claims == new.claims;
    }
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
        if let Some(owner) = before.and_then(|c| c.node) {
            // Release only, from the current boot; never a rebinding.
            if next.node.is_some() || next.generation != generation || !old.is_current(owner) {
                return false;
            }
        } else if !next.node.is_some_and(|o| new.is_current(o))
            || generation.checked_add(1) != Some(next.generation)
        {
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
    // The journal is the lock guard from here on: any early return drops it
    // and releases this acquisition.
    let mut journal = Journal { file, len: 0 };
    let meta = journal.file.metadata()?;
    if !meta.is_file() || meta.len() != 0 {
        return Err(invalid(
            "fixture journal must be a fresh empty regular file",
        ));
    }
    let snap = snapshot(empty).ok_or_else(|| invalid("unrepresentable state"))?;
    journal.append(&format!("{HEADER}{snap}"))?;
    Ok(journal)
}

/// Locks an existing log and rebuilds the last complete snapshot.
pub(super) fn reopen(file: File) -> io::Result<(Journal, Ledger)> {
    lock(&file)?;
    // Guard first; `len` is set only from the validated state below.
    let mut journal = Journal { file, len: 0 };
    let file = &mut journal.file;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.len() > MAX_BYTES {
        return Err(invalid("fixture journal is not a bounded regular file"));
    }
    file.seek(SeekFrom::Start(0))?;
    let mut buf = Vec::new();
    (&*file).take(MAX_BYTES + 1).read_to_end(&mut buf)?;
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
    journal.len = meta.len();
    Ok((journal, ledger))
}

/// Unique valid maximum-length dummy name absent from `taken` (existing
/// names plus earlier dummies). Of `taken.len() + 1` distinct candidates one
/// is always free, so adversarial existing names cannot exhaust the search.
fn dummy_name(taken: &Ledger) -> Option<String> {
    (0..=taken.by_name.len())
        .map(|i| format!("{i:0>width$}", width = super::MAX_NAME_BYTES))
        .find(|n| !taken.by_name.contains_key(n))
}

/// Number of further creates (at most `limit`) whose canonical snapshot
/// lines fit cumulatively in `remaining` journal bytes, conservatively
/// charging each a maximum-length name, plus the worst immediate release
/// cost of all current-boot active claims on each resulting projection (so
/// a create never consumes an active writer's exact release bytes). Builds a private projection with
/// copies of the snapshot fields only (no hooks, no journal); no file IO and
/// no mutation of `ledger`. Stops at the first nonfit; overflow or an
/// unrepresentable snapshot counts as a nonfit (fail closed).
pub(super) fn creates_that_fit(ledger: &Ledger, limit: usize, remaining: u64) -> usize {
    let mut p = projection(ledger);
    let mut total: u64 = 0;
    for n in 0..limit {
        let Some(seq) = p.last_id.checked_add(1) else {
            return n;
        };
        let Some(name) = dummy_name(&p) else {
            return n;
        };
        let volume = fake_volume(seq);
        p.last_id = seq;
        p.by_id.insert(volume.volume_id.clone(), name.clone());
        p.by_name.insert(name, volume);
        // Charge the cumulative creates plus the worst immediate release of
        // existing current-boot writers on this resulting projection; the
        // hypothetical releases are not accumulated across iterations.
        let fits = snap_len(&p).and_then(|s| total.checked_add(s)).filter(|t| {
            release_cost(&p)
                .and_then(|w| t.checked_add(w))
                .is_some_and(|c| c <= remaining)
        });
        match fits {
            Some(t) => total = t,
            None => return n,
        }
    }
    limit
}

/// Canonical snapshot length, or `None` if unrepresentable.
fn snap_len(ledger: &Ledger) -> Option<u64> {
    u64::try_from(snapshot(ledger)?.len()).ok()
}

/// Cumulative bytes of releasing `order` one after another from `p`
/// (each release sets only `node = None`, keeping the generation).
fn release_bytes(p: &Ledger, order: &[&String]) -> Option<u64> {
    let mut q = projection(p);
    let mut total: u64 = 0;
    for id in order {
        q.claims.get_mut(*id)?.node = None;
        total = total.checked_add(snap_len(&q)?)?;
    }
    Some(total)
}

/// Whether a new claim of `volume_id` by `owner` at `generation` fits in
/// `remaining` journal bytes (equality fits) together with the immediate
/// exact releases of ALL current-boot active claims after it (the new one
/// and any other live writer), charged at the worst cumulative cost over
/// either release order. With [`SLOTS`] = 2 at most two orders exist; more
/// releasable claims than slots is rejected rather than generalized.
/// A claim stranded on an earlier boot stays in every projected snapshot
/// and is never released. Projects over a private snapshot-only copy; no
/// file IO and no mutation of `ledger`. Overflow or an unrepresentable
/// snapshot is a nonfit (fail closed). Admission only: no promise survives
/// an intervening mutation and nothing is reserved.
pub(super) fn claim_cycle_fits(
    ledger: &Ledger,
    volume_id: &str,
    generation: u64,
    owner: (usize, u64),
    remaining: u64,
) -> bool {
    let mut p = projection(ledger);
    p.claims.insert(
        volume_id.to_owned(),
        ClaimState {
            generation,
            node: Some(owner),
        },
    );
    let Some(publish) = snap_len(&p) else {
        return false;
    };
    if !p.is_current(owner) {
        return false;
    }
    release_cost(&p)
        .and_then(|w| publish.checked_add(w))
        .is_some_and(|t| t <= remaining)
}

/// Worst cumulative bytes of immediately releasing ALL current-boot active
/// claims in `p`: zero if none, the max over both orders if two, `None`
/// (fail closed) on overflow, an unrepresentable snapshot or more
/// releasable claims than [`SLOTS`]. Claims stranded on an earlier boot are
/// never budgeted for release. Pure projection; no IO, no mutation.
fn release_cost(p: &Ledger) -> Option<u64> {
    let releasable: Vec<&String> = p
        .claims
        .iter()
        .filter(|(_, c)| c.node.is_some_and(|o| p.is_current(o)))
        .map(|(id, _)| id)
        .collect();
    match releasable.as_slice() {
        [] => Some(0),
        [a] => release_bytes(p, &[a]),
        [a, b] => release_bytes(p, &[a, b])
            .zip(release_bytes(p, &[b, a]))
            .map(|(x, y)| x.max(y)),
        _ => None,
    }
}

/// Whether any claim in `ledger` other than `except` is a live
/// current-boot writer whose immediate release must stay budgeted.
pub(super) fn has_other_releasable(ledger: &Ledger, except: &str) -> bool {
    ledger
        .claims
        .iter()
        .any(|(id, c)| id != except && c.node.is_some_and(|o| ledger.is_current(o)))
}

/// Whether deleting `volume_id` fits in `remaining` journal bytes (equality
/// fits) together with the worst immediate release cost of every remaining
/// current-boot active claim on the resulting snapshot. Projects the exact
/// post-delete snapshot (keeping `last_id`) over a private copy; no IO, no
/// mutation. Overflow or an unrepresentable snapshot is a nonfit.
pub(super) fn delete_cycle_fits(ledger: &Ledger, volume_id: &str, remaining: u64) -> bool {
    let mut p = projection(ledger);
    if let Some(name) = p.by_id.remove(volume_id) {
        p.by_name.remove(&name);
    }
    p.claims.remove(volume_id);
    snap_len(&p)
        .zip(release_cost(&p))
        .and_then(|(s, w)| s.checked_add(w))
        .is_some_and(|t| t <= remaining)
}

/// Private copy of the snapshot fields only (no hooks, no journal).
fn projection(ledger: &Ledger) -> Ledger {
    Ledger {
        by_name: ledger.by_name.clone(),
        by_id: ledger.by_id.clone(),
        last_id: ledger.last_id,
        claims: ledger
            .claims
            .iter()
            .map(|(id, c)| {
                let c = ClaimState {
                    generation: c.generation,
                    node: c.node,
                };
                (id.clone(), c)
            })
            .collect(),
        boots: ledger.boots,
        ..Default::default()
    }
}

impl Drop for Journal {
    /// Releases this guard's own acquisition explicitly, so an inherited
    /// duplicate descriptor of the same description cannot keep it held.
    /// On failure, rely on close; never retry, panic or assume release.
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

impl Journal {
    /// Bytes still available under [`MAX_BYTES`].
    pub(super) fn remaining(&self) -> u64 {
        MAX_BYTES.saturating_sub(self.len)
    }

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

#[cfg(test)]
mod tests {
    use super::*;

    // Line 1: "snap 1 1" + " <128>" + " 1 0 none" + "\n" = 147 bytes.
    // Line 2: "snap 2 2" + 2 * (" <128>" + " n 0 none") + "\n" = 285 bytes.
    const ONE: u64 = 147;
    const TWO: u64 = ONE + 285;

    #[test]
    fn exact_fit_and_one_byte_short() {
        let l = Ledger::default();
        assert_eq!(creates_that_fit(&l, 1, ONE), 1);
        assert_eq!(creates_that_fit(&l, 1, ONE - 1), 0);
        assert_eq!(creates_that_fit(&l, 0, u64::MAX), 0);
    }

    #[test]
    fn two_slot_projection_is_cumulative() {
        let l = Ledger::default();
        assert_eq!(creates_that_fit(&l, 2, TWO), 2);
        assert_eq!(creates_that_fit(&l, 2, TWO - 1), 1);
        // Each line alone would fit; the sum does not.
        assert_eq!(creates_that_fit(&l, 2, 285), 1);
        assert!(l.by_name.is_empty() && l.last_id == 0, "no mutation");
    }

    #[test]
    fn sequence_digit_rollover_and_id_exhaustion() {
        let l = Ledger {
            last_id: 9,
            ..Default::default()
        };
        // "snap 10 1 ... 10 0 none": two more digits than at seq 1.
        assert_eq!(creates_that_fit(&l, 1, ONE + 2), 1);
        assert_eq!(creates_that_fit(&l, 1, ONE + 1), 0);
        let l = Ledger {
            last_id: u64::MAX - 1,
            ..Default::default()
        };
        assert_eq!(creates_that_fit(&l, 2, u64::MAX), 1);
        let l = Ledger {
            last_id: u64::MAX,
            ..Default::default()
        };
        assert_eq!(creates_that_fit(&l, 2, u64::MAX), 0);
        assert_eq!(l.available_creates().expect("count"), 0);
    }

    #[test]
    fn dummies_avoid_adversarial_existing_names() {
        let mut l = Ledger {
            last_id: 1,
            ..Default::default()
        };
        let first = dummy_name(&l).expect("dummy");
        let volume = fake_volume(1);
        l.by_id.insert(volume.volume_id.clone(), first.clone());
        l.by_name.insert(first.clone(), volume);
        let second = dummy_name(&l).expect("dummy");
        assert_ne!(first, second);
        assert!(valid_name(&second) && second.len() == super::super::MAX_NAME_BYTES);
        // Existing claimed volume plus one projected create, exact bytes.
        l.claims.insert(
            "fake-0000000000000001".to_owned(),
            ClaimState {
                generation: 7,
                node: Some((0, NODES[0].1)),
            },
        );
        let mut p = Ledger {
            last_id: 2,
            ..Default::default()
        };
        for (name, seq) in [(first, 1), (second, 2)] {
            let v = fake_volume(seq);
            p.by_id.insert(v.volume_id.clone(), name.clone());
            p.by_name.insert(name, v);
        }
        p.claims.insert(
            "fake-0000000000000001".to_owned(),
            ClaimState {
                generation: 7,
                node: Some((0, NODES[0].1)),
            },
        );
        // The live current-boot writer's immediate release on the resulting
        // projection is charged too (issue 17).
        let create = snapshot(&p).expect("snap").len() as u64;
        p.claims.get_mut(V1).expect("claim").node = None;
        let release = snapshot(&p).expect("snap").len() as u64;
        let need = create + release;
        assert_eq!(creates_that_fit(&l, 1, need), 1);
        assert_eq!(creates_that_fit(&l, 1, need - 1), 0);
        // Stranded (earlier-boot) claim: never budgeted for release.
        l.boots[0] = 1;
        p.boots[0] = 1;
        p.claims.get_mut(V1).expect("claim").node = Some((0, NODES[0].1));
        let stranded = snapshot(&p).expect("snap").len() as u64;
        assert_eq!(creates_that_fit(&l, 1, stranded), 1);
        assert_eq!(creates_that_fit(&l, 1, stranded - 1), 0);
    }

    #[test]
    fn release_cost_and_delete_preflight_are_exact() {
        let mut l = with_volumes(&["a", "b"]);
        assert_eq!(release_cost(&l), Some(0));
        assert!(!has_other_releasable(&l, V2));
        l.claims.insert(
            V1.to_owned(),
            ClaimState {
                generation: 3,
                node: Some((0, NODES[0].1)),
            },
        );
        assert!(has_other_releasable(&l, V2));
        assert!(!has_other_releasable(&l, V1));
        // Post-delete snapshot of V2 plus V1's immediate release.
        let mut p = projection(&l);
        let n = p.by_id.remove(V2).expect("v2");
        p.by_name.remove(&n);
        let del = snapshot(&p).expect("snap").len() as u64;
        p.claims.get_mut(V1).expect("claim").node = None;
        let rel = snapshot(&p).expect("snap").len() as u64;
        assert!(delete_cycle_fits(&l, V2, del + rel));
        assert!(!delete_cycle_fits(&l, V2, del + rel - 1));
        // Two writers: the max over both release orders.
        l.claims.insert(
            V2.to_owned(),
            ClaimState {
                generation: 1234567,
                node: Some((1, NODES[1].1)),
            },
        );
        let q = projection(&l);
        let a = String::from(V1);
        let b = String::from(V2);
        let worst = release_bytes(&q, &[&a, &b])
            .expect("ab")
            .max(release_bytes(&q, &[&b, &a]).expect("ba"));
        assert_eq!(release_cost(&l), Some(worst));
        // Stranded claims are not releasable.
        l.boots[1] = 1;
        assert_eq!(release_cost(&l), release_bytes(&projection(&l), &[&a]));
    }

    fn with_volumes(names: &[&str]) -> Ledger {
        let mut l = Ledger::default();
        for name in names {
            l.last_id += 1;
            let v = fake_volume(l.last_id);
            l.by_id.insert(v.volume_id.clone(), (*name).to_owned());
            l.by_name.insert((*name).to_owned(), v);
        }
        l
    }

    const V1: &str = "fake-0000000000000001";
    const V2: &str = "fake-0000000000000002";

    /// Exact bytes of the publish line plus the release line.
    fn cycle_bytes(l: &Ledger, id: &str, generation: u64, owner: (usize, u64)) -> (u64, u64) {
        let mut p = projection(l);
        p.claims.insert(
            id.to_owned(),
            ClaimState {
                generation,
                node: Some(owner),
            },
        );
        let publish = snapshot(&p).expect("snap").len() as u64;
        p.claims.get_mut(id).expect("claim").node = None;
        (publish, snapshot(&p).expect("snap").len() as u64)
    }

    #[test]
    fn claim_cycle_exact_fit_and_either_side() {
        let l = with_volumes(&["v"]);
        let owner = (0, NODES[0].1);
        let (publish, release) = cycle_bytes(&l, V1, 1, owner);
        // "snap 1 1 v 1 1 lab-a\n" then "snap 1 1 v 1 1 none\n".
        assert_eq!((publish, release), (21, 20));
        let need = publish + release;
        assert!(claim_cycle_fits(&l, V1, 1, owner, need + 1));
        assert!(claim_cycle_fits(&l, V1, 1, owner, need));
        // The publish alone fits, but its immediate release would not.
        assert!(publish < need);
        assert!(!claim_cycle_fits(&l, V1, 1, owner, need - 1));
        assert!(!claim_cycle_fits(&l, V1, 1, owner, 0));
        assert!(l.claims.is_empty(), "no mutation");
    }

    #[test]
    fn claim_cycle_generation_width_and_boot_token() {
        let mut l = with_volumes(&["v"]);
        let owner = (0, NODES[0].1);
        l.claims.insert(
            V1.to_owned(),
            ClaimState {
                generation: 9,
                node: None,
            },
        );
        let (p9, r9) = cycle_bytes(&l, V1, 9, owner);
        let (p10, r10) = cycle_bytes(&l, V1, 10, owner);
        assert_eq!((p10, r10), (p9 + 1, r9 + 1), "one more decimal digit each");
        assert!(claim_cycle_fits(&l, V1, 10, owner, p10 + r10));
        assert!(!claim_cycle_fits(&l, V1, 10, owner, p10 + r10 - 1));
        // A later boot spells the owner with its decimal boot.
        l.boots[1] = 1;
        let later = (1, NODES[1].1 + 1);
        let (p, r) = cycle_bytes(&l, V1, 10, later);
        assert!(p > p10 && claim_cycle_fits(&l, V1, 10, later, p + r));
        assert!(!claim_cycle_fits(&l, V1, 10, later, p + r - 1));
        assert_eq!(l.claims[V1].generation, 9, "no mutation");
    }

    #[test]
    fn claim_cycle_preserves_second_occupied_slot() {
        let mut l = with_volumes(&["a", "b"]);
        l.claims.insert(
            V1.to_owned(),
            ClaimState {
                generation: 3,
                node: Some((1, NODES[1].1)),
            },
        );
        let owner = (0, NODES[0].1);
        let (publish, release) = cycle_bytes(&l, V2, 1, owner);
        // Both lines keep the other volume and its active claim.
        let mut p = projection(&l);
        p.claims.insert(
            V2.to_owned(),
            ClaimState {
                generation: 1,
                node: None,
            },
        );
        let line = snapshot(&p).expect("snap");
        assert_eq!(line, "snap 2 2 a 1 3 lab-b b 2 1 none\n");
        assert_eq!(release, line.len() as u64);
        // The old single-cycle fit no longer admits: the live other writer
        // must also remain releasable.
        assert!(!claim_cycle_fits(&l, V2, 1, owner, publish + release));
        let need = two_release_need(&l, V2, 1, owner);
        assert!(need > publish + release);
        assert!(claim_cycle_fits(&l, V2, 1, owner, need));
        assert!(!claim_cycle_fits(&l, V2, 1, owner, need - 1));
        assert!(!l.claims.contains_key(V2), "no mutation");
    }

    /// Publish plus the worst cumulative order of releasing both claims,
    /// computed independently by explicit snapshots.
    fn two_release_need(l: &Ledger, id: &str, generation: u64, owner: (usize, u64)) -> u64 {
        let mut p = projection(l);
        p.claims.insert(
            id.to_owned(),
            ClaimState {
                generation,
                node: Some(owner),
            },
        );
        let publish = snapshot(&p).expect("snap").len() as u64;
        let ids: Vec<String> = p.claims.keys().cloned().collect();
        assert_eq!(ids.len(), 2);
        let mut worst = 0;
        for order in [[&ids[0], &ids[1]], [&ids[1], &ids[0]]] {
            let mut q = projection(&p);
            let mut total = 0;
            for i in order {
                q.claims.get_mut(i).expect("claim").node = None;
                total += snapshot(&q).expect("snap").len() as u64;
            }
            worst = worst.max(total);
        }
        publish + worst
    }

    #[test]
    fn rebooted_longer_token_worst_order_is_charged() {
        // Original claimant on lab-b (short token); new claimant on a
        // rebooted lab-a spells "lab-a@<boot>" (longer token).
        let mut l = with_volumes(&["a", "b"]);
        l.claims.insert(
            V1.to_owned(),
            ClaimState {
                generation: 1,
                node: Some((1, NODES[1].1)),
            },
        );
        l.boots[0] = 1;
        let later = (0, NODES[0].1 + 1);
        let mut p = projection(&l);
        p.claims.insert(
            V2.to_owned(),
            ClaimState {
                generation: 1,
                node: Some(later),
            },
        );
        let publish = snapshot(&p).expect("snap").len() as u64;
        // Order A: release the short-token V1 first (longer middle line).
        let mut q = projection(&p);
        q.claims.get_mut(V1).expect("c").node = None;
        let a1 = snapshot(&q).expect("snap").len() as u64;
        q.claims.get_mut(V2).expect("c").node = None;
        let fin = snapshot(&q).expect("snap").len() as u64;
        // Order B: release the long-token V2 first.
        let mut q = projection(&p);
        q.claims.get_mut(V2).expect("c").node = None;
        let b1 = snapshot(&q).expect("snap").len() as u64;
        assert!(a1 > b1, "orders differ");
        let shorter = publish + b1 + fin;
        let longer = publish + a1 + fin;
        assert_eq!(two_release_need(&l, V2, 1, later), longer);
        // The shorter order would fit, but the longer would poison.
        assert!(!claim_cycle_fits(&l, V2, 1, later, shorter));
        assert!(!claim_cycle_fits(&l, V2, 1, later, longer - 1));
        assert!(claim_cycle_fits(&l, V2, 1, later, longer));
    }

    #[test]
    fn stranded_other_claim_is_never_released() {
        // V1 bound to lab-b's original boot, then lab-b rebooted: stranded.
        let mut l = with_volumes(&["a", "b"]);
        l.claims.insert(
            V1.to_owned(),
            ClaimState {
                generation: 2,
                node: Some((1, NODES[1].1)),
            },
        );
        l.boots[1] = 1;
        let owner = (0, NODES[0].1);
        let (publish, release) = cycle_bytes(&l, V2, 1, owner);
        // Only this claim's release is charged; the stranded one stays in
        // every snapshot.
        assert!(claim_cycle_fits(&l, V2, 1, owner, publish + release));
        assert!(!claim_cycle_fits(&l, V2, 1, owner, publish + release - 1));
        assert_eq!(l.claims[V1].node, Some((1, NODES[1].1)), "no mutation");
    }

    #[test]
    fn non_current_proposed_owner_is_rejected() {
        let l = with_volumes(&["v"]);
        let stale = (0, NODES[0].1 + 1);
        assert!(!claim_cycle_fits(&l, V1, 1, stale, u64::MAX));
    }
}
