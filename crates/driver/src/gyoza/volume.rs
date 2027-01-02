//! Read-only positive check of one externally retained volume receipt.
//!
//! The receipt names an immutable generation record
//! `drbd-csi/<EPOCH>/meta/epoch` and one volume record
//! `drbd-csi/<EPOCH>/volumes/<NAME>`. [`verify_volume`] issues exactly three
//! sequential consistent `GET`s (epoch, volume, epoch) through a read-only
//! callback and succeeds only if every record equals the receipt.
//!
//! Positive comparison only: the three reads are not atomic, prove no
//! absence, completeness or ownership, grant no write authority and cannot
//! detect a restore that brings back the receipt's own stale state. Internal
//! writers must be drained externally. Errors are opaque and carry no payloads.

use drbd_csi_store::Unavailable;

use super::{MAX_VALUE, Observation, decode_entry};

mod snapshot;
pub use snapshot::{MAX_SNAPSHOT, verify_snapshot, watch_snapshot};

/// Largest receipt line in bytes, including the trailing LF.
pub const MAX_RECEIPT: usize = 17000;

const ROOT: &str = "drbd-csi";

/// One parsed receipt. Fields are never printed.
struct Receipt {
    epoch: String,
    epoch_raw: [u8; 16],
    epoch_index: u64,
    name: String,
    create: u64,
    modify: u64,
    flags: u64,
    bytes: Vec<u8>,
}

fn hex_val(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    }
}

fn decode_hex(s: &[u8]) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    s.chunks_exact(2)
        .map(|p| Some((hex_val(p[0])? << 4) | hex_val(p[1])?))
        .collect()
}

/// Canonical u64 decimal: no sign, no leading zero except `0` itself.
fn decimal(s: &[u8]) -> Option<u64> {
    if s.is_empty() || !s.iter().all(u8::is_ascii_digit) || (s.len() > 1 && s[0] == b'0') {
        return None;
    }
    std::str::from_utf8(s).ok()?.parse().ok()
}

fn nonzero(s: &[u8]) -> Option<u64> {
    decimal(s).filter(|n| *n != 0)
}

/// Lowercase DNS label, 1..=63 bytes.
fn label(s: &[u8]) -> bool {
    (1..=63).contains(&s.len())
        && s.iter()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-'))
        && s.first() != Some(&b'-')
        && s.last() != Some(&b'-')
}

fn parse(input: &[u8]) -> Option<Receipt> {
    if input.len() > MAX_RECEIPT {
        return None;
    }
    let line = match input.split_last() {
        Some((b'\n', line)) if !line.contains(&b'\n') => line,
        _ => return None,
    };
    let fields: Vec<&[u8]> = line.split(|b| *b == b' ').collect();
    let [epoch, epoch_index, name, create, modify, flags, hex] = fields.as_slice() else {
        return None;
    };
    if epoch.len() != 32 {
        return None;
    }
    let epoch_raw: [u8; 16] = decode_hex(epoch)?.try_into().ok()?;
    if epoch_raw.iter().all(|b| *b == 0) || !label(name) {
        return None;
    }
    let epoch_index = nonzero(epoch_index)?;
    let create = nonzero(create)?;
    let modify = nonzero(modify)?;
    let flags = decimal(flags)?;
    let flags_ok = if create == modify {
        flags == 0
    } else {
        create < modify && create <= flags && flags < modify
    };
    if !flags_ok || hex.len() < 2 || hex.len() > 2 * MAX_VALUE {
        return None;
    }
    let bytes = decode_hex(hex)?;
    Some(Receipt {
        // Validated ASCII above.
        epoch: String::from_utf8(epoch.to_vec()).ok()?,
        epoch_raw,
        epoch_index,
        name: String::from_utf8(name.to_vec()).ok()?,
        create,
        modify,
        flags,
        bytes,
    })
}

fn same(o: &Observation, create: u64, modify: u64, flags: u64, bytes: &[u8]) -> bool {
    o.version.create == create
        && o.version.modify == modify
        && o.predecessor == flags
        && o.bytes == bytes
}

/// One indexed reply: the single `X-Consul-Index` value and the body.
type Indexed = Result<(u64, Vec<u8>), Unavailable>;

/// Decodes the single entry for `key` and requires that its own decoded
/// `ModifyIndex` equals the reply's `X-Consul-Index`. Pinned OpenGyoza
/// `KVS.Get` on an existing single key always sets the reply index to that
/// entry's `ModifyIndex`, including plain consistent reads. No cross-key
/// ordering is implied (the epoch index may be lower than a volume's).
fn indexed_entry(key: &str, reply: (u64, Vec<u8>)) -> Result<Observation, Unavailable> {
    let (index, body) = reply;
    decode_entry(key, &body)
        .filter(|o| o.version.modify == index)
        .ok_or(Unavailable)
}

/// Parses one bounded receipt line (exactly one LF-terminated line), then
/// sends exactly three consistent `GET` paths to `get` in order: epoch,
/// volume, epoch. `get` returns the index and body of a successful exchange
/// only; each entry's `ModifyIndex` must equal that index.
/// Stops at the first mismatch or failure without further requests.
pub fn verify_volume(
    input: &[u8],
    mut get: impl FnMut(&str) -> Indexed,
) -> Result<(), Unavailable> {
    let r = parse(input).ok_or(Unavailable)?;
    let epoch_key = format!("{ROOT}/{}/meta/epoch", r.epoch);
    let volume_key = format!("{ROOT}/{}/volumes/{}", r.epoch, r.name);
    let epoch_path = format!("/v1/kv/{epoch_key}?consistent");
    let volume_path = format!("/v1/kv/{volume_key}?consistent");
    let check_epoch = |reply: (u64, Vec<u8>)| {
        Some(indexed_entry(&epoch_key, reply)?)
            .filter(|o| same(o, r.epoch_index, r.epoch_index, 0, &r.epoch_raw))
            .map(drop)
            .ok_or(Unavailable)
    };
    check_epoch(get(&epoch_path)?)?;
    Some(indexed_entry(&volume_key, get(&volume_path)?)?)
        .filter(|o| same(o, r.create, r.modify, r.flags, &r.bytes))
        .ok_or(Unavailable)?;
    check_epoch(get(&epoch_path)?)
}

/// Largest receipt set accepted by [`verify_volumes`].
pub const MAX_RECEIPTS: usize = 8;

/// Validates a whole receipt set before any request: a count line `N\n`
/// (canonical `1..=8`) and exactly `N` receipt lines with strictly
/// increasing unique names sharing one epoch and epoch index.
fn parse_set(input: &[u8]) -> Option<Vec<Receipt>> {
    if input.len() > 2 + MAX_RECEIPTS * MAX_RECEIPT {
        return None;
    }
    let (n, mut rest) = match input {
        [c @ b'1'..=b'8', b'\n', rest @ ..] => (usize::from(c - b'0'), rest),
        _ => return None,
    };
    let mut receipts: Vec<Receipt> = Vec::with_capacity(n);
    for _ in 0..n {
        let end = rest.iter().position(|b| *b == b'\n')?;
        let (line, tail) = rest.split_at(end + 1);
        let r = parse(line)?;
        if receipts
            .first()
            .is_some_and(|f| f.epoch != r.epoch || f.epoch_index != r.epoch_index)
        {
            return None;
        }
        if receipts
            .last()
            .is_some_and(|p| p.name.as_bytes() >= r.name.as_bytes())
        {
            return None;
        }
        receipts.push(r);
        rest = tail;
    }
    rest.is_empty().then_some(receipts)
}

/// Parses a count line `N\n` (canonical `1..=8`) followed by exactly `N`
/// receipt lines, all validated before any request: strictly increasing
/// unique names (bytewise) sharing one epoch and epoch index. Then sends
/// one consistent epoch `GET`, each volume in order, and the epoch again.
/// Positive comparison only: no listing, absence, atomicity or completeness
/// claim. Stops at the first mismatch or failure; never retries.
pub fn verify_volumes(
    input: &[u8],
    mut get: impl FnMut(&str) -> Indexed,
) -> Result<(), Unavailable> {
    let receipts = parse_set(input).ok_or(Unavailable)?;
    let head = &receipts[0];
    let epoch_key = format!("{ROOT}/{}/meta/epoch", head.epoch);
    let epoch_path = format!("/v1/kv/{epoch_key}?consistent");
    let check_epoch = |reply: (u64, Vec<u8>)| {
        Some(indexed_entry(&epoch_key, reply)?)
            .filter(|o| same(o, head.epoch_index, head.epoch_index, 0, &head.epoch_raw))
            .map(drop)
            .ok_or(Unavailable)
    };
    check_epoch(get(&epoch_path)?)?;
    for r in &receipts {
        let key = format!("{ROOT}/{}/volumes/{}", r.epoch, r.name);
        let reply = get(&format!("/v1/kv/{key}?consistent"))?;
        Some(indexed_entry(&key, reply)?)
            .filter(|o| same(o, r.create, r.modify, r.flags, &r.bytes))
            .ok_or(Unavailable)?;
    }
    check_epoch(get(&epoch_path)?)
}

/// Runs the exact [`verify_volume`] sequence, then calls `observed` once,
/// then sends exactly three more consistent `GET`s: one blocking volume read
/// `&index=MODIFY&wait=1s`, one ordinary volume read that must equal the
/// indexed result in every field, and one final epoch read. The indexed
/// result must be the same incarnation and either identical (unchanged) or
/// the one direct successor of the receipt (`Flags` equal to the receipt's
/// `ModifyIndex`), possibly with identical bytes. Returns only whether it
/// changed. Any failure or gap stops at once: no retry or rebase.
///
/// Positive comparison only: reads are not atomic, a stale service may
/// match a stale receipt, and nothing proves ownership or fences writers.
pub fn watch_volume(
    input: &[u8],
    mut get: impl FnMut(&str) -> Indexed,
    observed: impl FnOnce() -> Result<(), Unavailable>,
) -> Result<bool, Unavailable> {
    verify_volume(input, &mut get)?;
    // Parsed again only after the unchanged strict path succeeded.
    let r = parse(input).ok_or(Unavailable)?;
    observed()?;
    let epoch_key = format!("{ROOT}/{}/meta/epoch", r.epoch);
    let volume_key = format!("{ROOT}/{}/volumes/{}", r.epoch, r.name);
    let volume_path = format!("/v1/kv/{volume_key}?consistent");
    let wait_path = format!("{volume_path}&index={}&wait=1s", r.modify);
    let next = indexed_entry(&volume_key, get(&wait_path)?)?;
    // The baseline reads all preceded the wait, so a changed successor must
    // be newer than every index they observed, including the epoch.
    let baseline = r.modify.max(r.epoch_index);
    let changed = if same(&next, r.create, r.modify, r.flags, &r.bytes) {
        false
    } else if next.version.create == r.create
        && next.version.modify > baseline
        && next.predecessor == r.modify
    {
        true
    } else {
        return Err(Unavailable);
    };
    Some(indexed_entry(&volume_key, get(&volume_path)?)?)
        .filter(|o| {
            same(
                o,
                next.version.create,
                next.version.modify,
                next.predecessor,
                &next.bytes,
            )
        })
        .ok_or(Unavailable)?;
    Some(indexed_entry(
        &epoch_key,
        get(&format!("/v1/kv/{epoch_key}?consistent"))?,
    )?)
    .filter(|o| same(o, r.epoch_index, r.epoch_index, 0, &r.epoch_raw))
    .ok_or(Unavailable)?;
    Ok(changed)
}

// Keep malformed fixtures intact and supply a valid header so the decoder
// itself must reject the body. Valid fixtures use their own key index.
#[cfg(test)]
fn auto(reply: Result<Vec<u8>, Unavailable>) -> Indexed {
    reply.map(|body| {
        let index = serde_json::from_slice::<serde_json::Value>(&body)
            .ok()
            .and_then(|v| v[0]["ModifyIndex"].as_u64())
            .unwrap_or(1);
        (index, body)
    })
}

#[cfg(test)]
mod watch_tests {
    use super::*;
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD;
    use std::collections::VecDeque;

    const EPOCH: &str = "00112233445566778899aabbccddeeff";

    fn body(key: &str, create: u64, modify: u64, flags: u64, lock: u64, p: &[u8]) -> Vec<u8> {
        let mut raw = vec![1];
        raw.extend_from_slice(p);
        format!(
            r#"[{{"Key":"{key}","CreateIndex":{create},"ModifyIndex":{modify},"LockIndex":{lock},"Flags":{flags},"Value":"{}"}}]"#,
            STANDARD.encode(raw)
        )
        .into_bytes()
    }

    fn ep() -> Result<Vec<u8>, Unavailable> {
        let raw = decode_hex(EPOCH.as_bytes()).unwrap();
        Ok(body(
            &format!("drbd-csi/{EPOCH}/meta/epoch"),
            7,
            7,
            0,
            0,
            &raw,
        ))
    }

    fn ep_at(i: u64) -> Result<Vec<u8>, Unavailable> {
        let raw = decode_hex(EPOCH.as_bytes()).unwrap();
        Ok(body(
            &format!("drbd-csi/{EPOCH}/meta/epoch"),
            i,
            i,
            0,
            0,
            &raw,
        ))
    }

    fn vol(c: u64, m: u64, f: u64, p: &[u8]) -> Result<Vec<u8>, Unavailable> {
        Ok(body(
            &format!("drbd-csi/{EPOCH}/volumes/pv-1"),
            c,
            m,
            f,
            0,
            p,
        ))
    }

    fn locked(c: u64, m: u64, f: u64, p: &[u8]) -> Result<Vec<u8>, Unavailable> {
        Ok(body(
            &format!("drbd-csi/{EPOCH}/volumes/pv-1"),
            c,
            m,
            f,
            3,
            p,
        ))
    }

    fn receipt() -> Vec<u8> {
        format!("{EPOCH} 7 pv-1 10 20 15 6162\n").into_bytes()
    }

    type Reply = Result<Vec<u8>, Unavailable>;

    /// Returns the outcome, paths sent and the step at which `observed` ran
    /// (number of paths sent before it), if it ran.
    fn drive(
        input: &[u8],
        replies: Vec<Reply>,
        flush: Result<(), Unavailable>,
    ) -> (Result<bool, Unavailable>, Vec<String>, Option<usize>) {
        drive_indexed(input, replies.into_iter().map(auto).collect(), flush)
    }

    fn drive_indexed(
        input: &[u8],
        replies: Vec<Indexed>,
        flush: Result<(), Unavailable>,
    ) -> (Result<bool, Unavailable>, Vec<String>, Option<usize>) {
        let mut q: VecDeque<_> = replies.into();
        let paths = std::cell::RefCell::new(Vec::new());
        let mut at = None;
        let r = watch_volume(
            input,
            |p| {
                paths.borrow_mut().push(p.to_owned());
                q.pop_front().unwrap_or(Err(Unavailable))
            },
            || {
                at = Some(paths.borrow().len());
                flush
            },
        );
        (r, paths.into_inner(), at)
    }

    fn unchanged_seq() -> Vec<Indexed> {
        vec![
            ep(),
            vol(10, 20, 15, b"ab"),
            ep(),
            vol(10, 20, 15, b"ab"),
            vol(10, 20, 15, b"ab"),
            ep(),
        ]
        .into_iter()
        .map(auto)
        .collect()
    }

    fn changed_seq() -> Vec<Indexed> {
        vec![
            ep(),
            vol(10, 20, 15, b"ab"),
            ep(),
            vol(10, 30, 20, b"cd"),
            vol(10, 30, 20, b"cd"),
            ep(),
        ]
        .into_iter()
        .map(auto)
        .collect()
    }

    #[test]
    fn indexed_positives_unchanged_and_changed() {
        let (r, p, at) = drive_indexed(&receipt(), unchanged_seq(), Ok(()));
        assert!(matches!(r, Ok(false)));
        assert_eq!((p.len(), at), (6, Some(3)));
        let (r, p, at) = drive_indexed(&receipt(), changed_seq(), Ok(()));
        assert!(matches!(r, Ok(true)));
        assert_eq!((p.len(), at), (6, Some(3)));
    }

    #[test]
    fn index_drift_at_any_phase_stops_at_once() {
        for seq in [unchanged_seq, changed_seq] {
            for i in 0..6 {
                for delta in [1i64, -1] {
                    let mut replies = seq();
                    if let Ok((idx, _)) = &mut replies[i] {
                        *idx = idx.wrapping_add_signed(delta);
                    }
                    let (r, p, at) = drive_indexed(&receipt(), replies, Ok(()));
                    assert!(r.is_err(), "phase {i} delta {delta}");
                    assert_eq!(p.len(), i + 1, "no request after drift");
                    assert_eq!(at, (i >= 3).then_some(3));
                }
            }
        }
    }

    fn prefix() -> Vec<Reply> {
        vec![ep(), vol(10, 20, 15, b"ab"), ep()]
    }

    fn with(tail: Vec<Reply>) -> Vec<Reply> {
        let mut v = prefix();
        v.extend(tail);
        v
    }

    #[test]
    fn unchanged_with_exact_six_paths() {
        let (r, paths, at) = drive(
            &receipt(),
            with(vec![vol(10, 20, 15, b"ab"), vol(10, 20, 15, b"ab"), ep()]),
            Ok(()),
        );
        assert_eq!(r, Ok(false));
        assert_eq!(at, Some(3));
        let e = format!("/v1/kv/drbd-csi/{EPOCH}/meta/epoch?consistent");
        let v = format!("/v1/kv/drbd-csi/{EPOCH}/volumes/pv-1?consistent");
        assert_eq!(
            paths,
            vec![
                e.clone(),
                v.clone(),
                e.clone(),
                format!("{v}&index=20&wait=1s"),
                v,
                e
            ]
        );
    }

    #[test]
    fn changed_direct_successor_including_identical_bytes() {
        for p in [&b"ab"[..], b"cd", b""] {
            let (r, paths, _) = drive(
                &receipt(),
                with(vec![vol(10, 30, 20, p), vol(10, 30, 20, p), ep()]),
                Ok(()),
            );
            assert_eq!(r, Ok(true));
            assert_eq!(paths.len(), 6);
        }
    }

    #[test]
    fn failures_stop_without_further_requests() {
        type Case = (Vec<u8>, Vec<Reply>, usize, Option<usize>);
        let cases: Vec<Case> = vec![
            // Malformed, oversize and stale initial receipts.
            (b"x\n".to_vec(), vec![], 0, None),
            (vec![b'0'; MAX_RECEIPT + 1], vec![], 0, None),
            (receipt(), vec![ep(), vol(10, 21, 20, b"ab")], 2, None),
            (
                receipt(),
                vec![ep(), vol(10, 20, 15, b"ab"), ep_at(8)],
                3,
                None,
            ),
            (receipt(), vec![Err(Unavailable)], 1, None),
            // Delete/recreate with identical data.
            (receipt(), with(vec![vol(25, 25, 0, b"ab")]), 4, Some(3)),
            (receipt(), with(vec![vol(11, 30, 20, b"ab")]), 4, Some(3)),
            // Rollback.
            (receipt(), with(vec![vol(10, 19, 15, b"ab")]), 4, Some(3)),
            // Skipped predecessor.
            (receipt(), with(vec![vol(10, 40, 30, b"ab")]), 4, Some(3)),
            (receipt(), with(vec![vol(10, 30, 15, b"ab")]), 4, Some(3)),
            // Same revision, new bytes or flags.
            (receipt(), with(vec![vol(10, 20, 15, b"zz")]), 4, Some(3)),
            (receipt(), with(vec![vol(10, 20, 16, b"ab")]), 4, Some(3)),
            // Lock and bad framing.
            (receipt(), with(vec![locked(10, 20, 15, b"ab")]), 4, Some(3)),
            (receipt(), with(vec![Ok(b"[]".to_vec())]), 4, Some(3)),
            (receipt(), with(vec![Err(Unavailable)]), 4, Some(3)),
            // Divergent confirm.
            (
                receipt(),
                with(vec![vol(10, 30, 20, b"cd"), vol(10, 31, 30, b"cd")]),
                5,
                Some(3),
            ),
            (
                receipt(),
                with(vec![vol(10, 30, 20, b"cd"), vol(10, 30, 20, b"ce")]),
                5,
                Some(3),
            ),
            (
                receipt(),
                with(vec![vol(10, 20, 15, b"ab"), vol(10, 30, 20, b"ab")]),
                5,
                Some(3),
            ),
            (
                receipt(),
                with(vec![vol(10, 30, 20, b"cd"), Err(Unavailable)]),
                5,
                Some(3),
            ),
            // Epoch change or loss at the end.
            (
                receipt(),
                with(vec![
                    vol(10, 30, 20, b"cd"),
                    vol(10, 30, 20, b"cd"),
                    ep_at(8),
                ]),
                6,
                Some(3),
            ),
            (
                receipt(),
                with(vec![
                    vol(10, 30, 20, b"cd"),
                    vol(10, 30, 20, b"cd"),
                    Err(Unavailable),
                ]),
                6,
                Some(3),
            ),
        ];
        for (i, (input, replies, n, at)) in cases.into_iter().enumerate() {
            let (r, paths, seen) = drive(&input, replies, Ok(()));
            assert_eq!(r, Err(Unavailable), "case {i}");
            assert_eq!(paths.len(), n, "case {i}");
            assert_eq!(seen, at, "case {i}");
        }
    }

    #[test]
    fn failed_flush_stops_before_wait() {
        let (r, paths, at) = drive(&receipt(), prefix(), Err(Unavailable));
        assert_eq!(r, Err(Unavailable));
        assert_eq!(paths.len(), 3);
        assert_eq!(at, Some(3));
    }

    /// Receipt whose epoch (40) is newer than the watched volume (20).
    fn late_epoch_receipt(epoch: u64) -> Vec<u8> {
        format!("{EPOCH} {epoch} pv-1 10 20 15 6162\n").into_bytes()
    }

    fn late_prefix(epoch: u64) -> Vec<Reply> {
        vec![ep_at(epoch), vol(10, 20, 15, b"ab"), ep_at(epoch)]
    }

    #[test]
    fn changed_successor_not_newer_than_baseline_is_refused_after_observed() {
        // Changed direct successors at or below the newest baseline index.
        let cases: Vec<(u64, u64)> = vec![(40, 30), (40, 40), (u64::MAX, 30), (u64::MAX, u64::MAX)];
        for (epoch, m) in cases {
            let mut replies = late_prefix(epoch);
            replies.push(vol(10, m, 20, b"ab"));
            let (r, paths, at) = drive(&late_epoch_receipt(epoch), replies, Ok(()));
            assert_eq!(r, Err(Unavailable), "epoch {epoch} modify {m}");
            // Stops at the wait: no confirmation read or epoch reread.
            assert_eq!(paths.len(), 4, "epoch {epoch} modify {m}");
            assert_eq!(at, Some(3));
        }
    }

    #[test]
    fn unchanged_older_volume_under_newer_epoch_stays_valid() {
        let mut replies = late_prefix(40);
        replies.extend([vol(10, 20, 15, b"ab"), vol(10, 20, 15, b"ab"), ep_at(40)]);
        let (r, paths, at) = drive(&late_epoch_receipt(40), replies, Ok(()));
        assert_eq!(r, Ok(false));
        assert_eq!(paths.len(), 6);
        assert_eq!(at, Some(3));
    }

    #[test]
    fn newer_successor_with_identical_bytes_beyond_epoch_succeeds() {
        let mut replies = late_prefix(40);
        replies.extend([vol(10, 41, 20, b"ab"), vol(10, 41, 20, b"ab"), ep_at(40)]);
        let (r, paths, at) = drive(&late_epoch_receipt(40), replies, Ok(()));
        assert_eq!(r, Ok(true));
        assert_eq!(paths.len(), 6);
        assert_eq!(at, Some(3));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD;
    use std::collections::VecDeque;

    const EPOCH: &str = "00112233445566778899aabbccddeeff";

    fn body(key: &str, create: u64, modify: u64, flags: u64, lock: u64, payload: &[u8]) -> Vec<u8> {
        let mut raw = vec![1];
        raw.extend_from_slice(payload);
        format!(
            r#"[{{"Key":"{key}","CreateIndex":{create},"ModifyIndex":{modify},"LockIndex":{lock},"Flags":{flags},"Value":"{}"}}]"#,
            STANDARD.encode(raw)
        )
        .into_bytes()
    }

    fn epoch_raw() -> Vec<u8> {
        decode_hex(EPOCH.as_bytes()).unwrap()
    }

    fn epoch_body(index: u64) -> Vec<u8> {
        body(
            &format!("drbd-csi/{EPOCH}/meta/epoch"),
            index,
            index,
            0,
            0,
            &epoch_raw(),
        )
    }

    fn vol_body(create: u64, modify: u64, flags: u64, payload: &[u8]) -> Vec<u8> {
        body(
            &format!("drbd-csi/{EPOCH}/volumes/pv-1"),
            create,
            modify,
            flags,
            0,
            payload,
        )
    }

    fn line(create: u64, modify: u64, flags: u64, payload: &[u8]) -> Vec<u8> {
        let hex: String = payload.iter().map(|b| format!("{b:02x}")).collect();
        format!("{EPOCH} 7 pv-1 {create} {modify} {flags} {hex}\n").into_bytes()
    }

    fn drive(input: &[u8], replies: Vec<Result<Vec<u8>, Unavailable>>) -> (bool, Vec<String>) {
        drive_indexed(input, replies.into_iter().map(auto).collect())
    }

    fn drive_indexed(input: &[u8], replies: Vec<Indexed>) -> (bool, Vec<String>) {
        let mut q: VecDeque<_> = replies.into();
        let mut paths = Vec::new();
        let ok = verify_volume(input, |p| {
            paths.push(p.to_owned());
            q.pop_front().unwrap_or(Err(Unavailable))
        })
        .is_ok();
        (ok, paths)
    }

    fn epoch_path() -> String {
        format!("/v1/kv/drbd-csi/{EPOCH}/meta/epoch?consistent")
    }

    fn named(name: &str, idx: u64) -> Vec<u8> {
        format!("{EPOCH} {idx} {name} 10 20 15 6162\n").into_bytes()
    }

    fn named_body(name: &str, payload: &[u8]) -> Vec<u8> {
        body(
            &format!("drbd-csi/{EPOCH}/volumes/{name}"),
            10,
            20,
            15,
            0,
            payload,
        )
    }

    fn set(names: &[&str]) -> Vec<u8> {
        let mut v = format!("{}\n", names.len()).into_bytes();
        for n in names {
            v.extend(named(n, 7));
        }
        v
    }

    fn drive_set(input: &[u8], replies: Vec<Result<Vec<u8>, Unavailable>>) -> (bool, Vec<String>) {
        drive_set_indexed(input, replies.into_iter().map(auto).collect())
    }

    fn drive_set_indexed(input: &[u8], replies: Vec<Indexed>) -> (bool, Vec<String>) {
        let mut q: VecDeque<_> = replies.into();
        let mut paths = Vec::new();
        let ok = verify_volumes(input, |p| {
            paths.push(p.to_owned());
            q.pop_front().unwrap_or(Err(Unavailable))
        })
        .is_ok();
        (ok, paths)
    }

    fn good_replies(names: &[&str]) -> Vec<Result<Vec<u8>, Unavailable>> {
        let mut r = vec![Ok(epoch_body(7))];
        r.extend(names.iter().map(|n| Ok(named_body(n, b"ab"))));
        r.push(Ok(epoch_body(7)));
        r
    }

    const EIGHT: [&str; 8] = ["a", "b", "c", "d", "e", "f", "g", "h"];

    fn single_seq() -> Vec<Indexed> {
        vec![
            Ok(epoch_body(7)),
            Ok(vol_body(10, 20, 15, b"ab")),
            Ok(epoch_body(7)),
        ]
        .into_iter()
        .map(auto)
        .collect()
    }

    #[test]
    fn unrelated_keys_with_different_indices_match() {
        // Epoch 7, volume 20: no cross-key ordering is required.
        let (ok, p) = drive_indexed(&line(10, 20, 15, b"ab"), single_seq());
        assert!(ok);
        assert_eq!(p.len(), 3);
        let (ok, p) = drive_set_indexed(
            &set(&EIGHT),
            good_replies(&EIGHT).into_iter().map(auto).collect(),
        );
        assert!(ok);
        assert_eq!(p.len(), 10);
    }

    #[test]
    fn single_index_drift_stops_at_once() {
        for i in 0..3 {
            for delta in [1i64, -1] {
                let mut r = single_seq();
                if let Ok((idx, _)) = &mut r[i] {
                    *idx = idx.wrapping_add_signed(delta);
                }
                let (ok, p) = drive_indexed(&line(10, 20, 15, b"ab"), r);
                assert!(!ok, "phase {i} delta {delta}");
                assert_eq!(p.len(), i + 1);
            }
        }
    }

    #[test]
    fn set_index_drift_stops_at_once() {
        for i in 0..10 {
            for delta in [1i64, -1] {
                let mut r: Vec<Indexed> = good_replies(&EIGHT).into_iter().map(auto).collect();
                if let Ok((idx, _)) = &mut r[i] {
                    *idx = idx.wrapping_add_signed(delta);
                }
                let (ok, p) = drive_set_indexed(&set(&EIGHT), r);
                assert!(!ok, "phase {i} delta {delta}");
                assert_eq!(p.len(), i + 1);
            }
        }
    }

    #[test]
    fn set_matches_two_and_max_with_exact_order() {
        for names in [&EIGHT[..2], &EIGHT[..]] {
            let (ok, paths) = drive_set(&set(names), good_replies(names));
            assert!(ok);
            let mut want = vec![epoch_path()];
            want.extend(
                names
                    .iter()
                    .map(|n| format!("/v1/kv/drbd-csi/{EPOCH}/volumes/{n}?consistent")),
            );
            want.push(epoch_path());
            assert_eq!(paths, want);
        }
    }

    #[test]
    fn set_shape_refused_before_io() {
        let mut extra = set(&["a", "b"]);
        extra.extend(named("c", 7));
        let mut mixed = b"2\n".to_vec();
        mixed.extend(named("a", 7));
        mixed.extend(named("b", 8));
        let mut bad_last = set(&["a"]);
        bad_last[0] = b'2';
        bad_last.extend(b"garbage\n");
        let mut no_lf = set(&["a", "b"]);
        no_lf.pop();
        let mut huge = b"1\n".to_vec();
        huge.resize(3 + MAX_RECEIPTS * MAX_RECEIPT, b'0');
        for input in [
            Vec::new(),
            b"0\n".to_vec(),
            b"9\n".to_vec(),
            b"01\n".to_vec(),
            [b"3\n".to_vec(), named("a", 7), named("b", 7)].concat(),
            extra,
            set(&["a", "a"]),
            set(&["b", "a"]),
            mixed,
            bad_last,
            no_lf,
            huge,
        ] {
            let (ok, paths) = drive_set(&input, good_replies(&EIGHT));
            assert!(!ok);
            assert!(paths.is_empty());
        }
    }

    #[test]
    fn set_every_failed_position_stops() {
        let names = ["a", "b", "c"];
        let total = names.len() + 2;
        for at in 0..total {
            for bad in [
                Err(Unavailable),
                Ok(if at == 0 || at == total - 1 {
                    epoch_body(8)
                } else {
                    named_body(names[at - 1], b"zz")
                }),
            ] {
                let mut replies = good_replies(&names);
                replies[at] = bad;
                let (ok, paths) = drive_set(&set(&names), replies);
                assert!(!ok);
                assert_eq!(paths.len(), at + 1);
            }
        }
        // Missing middle row: reply for "b" absent.
        let mut replies = good_replies(&names);
        assert!(replies.remove(2).is_ok());
        let (ok, paths) = drive_set(&set(&names), replies);
        assert!(!ok);
        assert_eq!(paths.len(), 3);
    }

    #[test]
    fn matches_binary_8192_updated_record_with_exact_sequence() {
        let payload: Vec<u8> = (0..8192u32).map(|i| (i % 256) as u8).collect();
        let (ok, paths) = drive(
            &line(10, 20, 15, &payload),
            vec![
                Ok(epoch_body(7)),
                Ok(vol_body(10, 20, 15, &payload)),
                Ok(epoch_body(7)),
            ],
        );
        assert!(ok);
        assert_eq!(
            paths,
            vec![
                epoch_path(),
                format!("/v1/kv/drbd-csi/{EPOCH}/volumes/pv-1?consistent"),
                epoch_path(),
            ]
        );
    }

    #[test]
    fn matches_created_record() {
        let (ok, _) = drive(
            &line(9, 9, 0, b"\x00\xff"),
            vec![
                Ok(epoch_body(7)),
                Ok(vol_body(9, 9, 0, b"\x00\xff")),
                Ok(epoch_body(7)),
            ],
        );
        assert!(ok);
    }

    #[test]
    fn malformed_input_refused_before_io() {
        let good = line(10, 20, 15, b"ab");
        let mut cases: Vec<Vec<u8>> = vec![
            good[..good.len() - 1].to_vec(),
            [good.clone(), b"x".to_vec()].concat(),
            [good.clone(), good.clone()].concat(),
            Vec::new(),
            b"\n".to_vec(),
            line(10, 20, 15, b""),
            line(10, 20, 15, &vec![0; MAX_VALUE + 1]),
            line(10, 10, 5, b"a"),
            line(20, 10, 15, b"a"),
            line(10, 20, 20, b"a"),
            line(10, 20, 9, b"a"),
            line(10, 20, 0, b"a"),
            line(0, 0, 0, b"a"),
        ];
        let s = String::from_utf8(good).unwrap();
        for (from, to) in [
            (EPOCH, "00000000000000000000000000000000"),
            (EPOCH, "00112233445566778899AABBCCDDEEFF"),
            (EPOCH, "00112233445566778899aabbccddeef"),
            (" 7 ", " 0 "),
            (" 7 ", " 07 "),
            (" 7 ", " +7 "),
            (" 10 ", " 010 "),
            (" 15 ", " 99999999999999999999 "),
            ("pv-1", "PV-1"),
            ("pv-1", "-pv"),
            ("pv-1", "pv-"),
            ("pv-1", "../x"),
            ("pv-1", "a/b"),
            ("pv-1", "a.b"),
            (" pv-1 ", "  pv-1 "),
            ("6162\n", "616\n"),
            ("6162\n", "6G62\n"),
            ("6162\n", "6162 \n"),
            ("6162\n", "6162\r\n"),
        ] {
            cases.push(s.replacen(from, to, 1).into_bytes());
        }
        cases.push(format!("{EPOCH} 7 {} 10 20 15 61\n", "a".repeat(64)).into_bytes());
        cases.push(vec![b'a'; MAX_RECEIPT + 1]);
        for c in cases {
            let (ok, paths) = drive(&c, vec![]);
            assert!(!ok);
            assert!(paths.is_empty(), "{:?}", String::from_utf8_lossy(&c));
        }
    }

    #[test]
    fn adverse_replies_stop_without_more_requests() {
        let p = b"ab";
        let key = format!("drbd-csi/{EPOCH}/volumes/pv-1");
        let other = vec![9u8; 16];
        let ek = format!("drbd-csi/{EPOCH}/meta/epoch");
        // (replies, expected request count)
        let cases = vec![
            (vec![Err(Unavailable)], 1),
            (vec![Ok(epoch_body(8))], 1),
            (vec![Ok(body(&ek, 7, 7, 0, 1, &epoch_raw()))], 1),
            (vec![Ok(body(&ek, 7, 7, 0, 0, &other))], 1),
            (vec![Ok(body(&ek, 7, 9, 7, 0, &epoch_raw()))], 1),
            (vec![Ok(b"[]".to_vec())], 1),
            (vec![Ok(epoch_body(7)[..20].to_vec())], 1),
            (vec![Ok(epoch_body(7)), Err(Unavailable)], 2),
            // Recreated with identical bytes.
            (vec![Ok(epoch_body(7)), Ok(vol_body(11, 20, 15, p))], 2),
            (vec![Ok(epoch_body(7)), Ok(vol_body(10, 21, 15, p))], 2),
            (vec![Ok(epoch_body(7)), Ok(vol_body(10, 20, 16, p))], 2),
            (vec![Ok(epoch_body(7)), Ok(vol_body(10, 20, 15, b"ac"))], 2),
            (vec![Ok(epoch_body(7)), Ok(body(&key, 10, 20, 15, 3, p))], 2),
            (
                vec![
                    Ok(epoch_body(7)),
                    Ok(body(
                        &format!("drbd-csi/{EPOCH}/volumes/pv-2"),
                        10,
                        20,
                        15,
                        0,
                        p,
                    )),
                ],
                2,
            ),
            (vec![Ok(epoch_body(7)), Ok(epoch_body(7))], 2),
            (
                vec![
                    Ok(epoch_body(7)),
                    Ok([vol_body(10, 20, 15, p), b" ".to_vec()]
                        .concat()
                        .into_iter()
                        .take(5)
                        .collect()),
                ],
                2,
            ),
            (
                vec![
                    Ok(epoch_body(7)),
                    Ok(vol_body(10, 20, 15, p)),
                    Ok(epoch_body(8)),
                ],
                3,
            ),
            (
                vec![
                    Ok(epoch_body(7)),
                    Ok(vol_body(10, 20, 15, p)),
                    Err(Unavailable),
                ],
                3,
            ),
        ];
        for (i, (replies, n)) in cases.into_iter().enumerate() {
            let (ok, paths) = drive(&line(10, 20, 15, p), replies);
            assert!(!ok, "case {i}");
            assert_eq!(paths.len(), n, "case {i}");
        }
    }
}
