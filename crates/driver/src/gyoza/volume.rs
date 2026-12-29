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

/// Parses one bounded receipt line (exactly one LF-terminated line), then
/// sends exactly three consistent `GET` paths to `get` in order: epoch,
/// volume, epoch. `get` returns the body of a successful exchange only.
/// Stops at the first mismatch or failure without further requests.
pub fn verify_volume(
    input: &[u8],
    mut get: impl FnMut(&str) -> Result<Vec<u8>, Unavailable>,
) -> Result<(), Unavailable> {
    let r = parse(input).ok_or(Unavailable)?;
    let epoch_key = format!("{ROOT}/{}/meta/epoch", r.epoch);
    let volume_key = format!("{ROOT}/{}/volumes/{}", r.epoch, r.name);
    let epoch_path = format!("/v1/kv/{epoch_key}?consistent");
    let volume_path = format!("/v1/kv/{volume_key}?consistent");
    let check_epoch = |body: Vec<u8>| {
        decode_entry(&epoch_key, &body)
            .filter(|o| same(o, r.epoch_index, r.epoch_index, 0, &r.epoch_raw))
            .map(drop)
            .ok_or(Unavailable)
    };
    check_epoch(get(&epoch_path)?)?;
    let body = get(&volume_path)?;
    decode_entry(&volume_key, &body)
        .filter(|o| same(o, r.create, r.modify, r.flags, &r.bytes))
        .ok_or(Unavailable)?;
    check_epoch(get(&epoch_path)?)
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
