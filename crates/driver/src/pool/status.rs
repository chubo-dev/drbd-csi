//! Pure, bounded decoder for one Linux v6.18 dm-thin `thin-pool` target
//! `STATUSTYPE_INFO` payload.
//!
//! Pass the [kernel payload] for one target. Exclude ioctl framing, the NUL
//! terminator and any text added by command-line tools.
//!
//! ```text
//! <transaction_id> <meta_used>/<meta_total> <data_used>/<data_total> - rw \
//!   <discard_passdown|no_discard_passdown|ignore_discard> \
//!   <error_if_no_space|queue_if_no_space> - <metadata_low_water_mark>␠
//! ```
//!
//! `␠` marks the mandatory trailing space. Line breaks are for display.
//!
//! Tokens are separated by single ASCII spaces and the payload ends with one
//! trailing space. The decoder rejects a held
//! metadata root, `needs_check`, `Fail`, `Error`, `ro`, `out_of_data_space`,
//! unknown, missing, extra or truncated fields, and non-canonical decimals.
//!
//! # Caller obligations
//!
//! Verify the device UUID, a single active, healthy `thin-pool` target,
//! and its table geometry, including the metadata device size. Reject
//! truncated ioctl responses. The counters are read sequentially. A status
//! query can trigger a commit. Establish freshness independently and timestamp
//! the sample at collection start using a monotonic clock. The transaction ID
//! and metadata low-water mark are diagnostics only.
//!
//! The kernel subtracts its [metadata reserve] from reported free blocks,
//! saturating at zero. Apply the separate driver reserve in [`super::PoolPolicy`].
//! This decoder alone cannot authorize live admission.
//!
//! [kernel payload]: https://github.com/torvalds/linux/blob/v6.18/drivers/md/dm-thin.c#L3931-L4032
//! [metadata reserve]: https://github.com/torvalds/linux/blob/v6.18/drivers/md/dm-thin-metadata.c#L1938-L1956

use super::{Millis, PoolObservation};

/// Size of one dm-thin metadata block in bytes.
pub const META_BLOCK_BYTES: u64 = 4096;
/// Smallest dm-thin data chunk in bytes.
pub const MIN_CHUNK_BYTES: u64 = 64 << 10;
/// Largest dm-thin data chunk in bytes.
pub const MAX_CHUNK_BYTES: u64 = 1 << 30;
/// Longest accepted payload in bytes.
pub const MAX_STATUS_LEN: usize = 256;

// Linux v6.18 drivers/md/persistent-data/dm-space-map-metadata.h
// (DM_SM_METADATA_MAX_BLOCKS) and dm-thin.c (calc_metadata_threshold).
pub(super) const MAX_META_BLOCKS: u64 = 255 * ((1 << 14) - 64);
const MAX_LOW_WATER_BLOCKS: u64 = 1024;
const SECTOR_BYTES: u64 = 512;
const FIELDS: usize = 9;

/// Capacity reading decoded from one healthy read-write thin pool.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PoolStatus {
    /// Metadata transaction ID, diagnostic only.
    pub transaction_id: u64,
    /// Metadata bytes unavailable, including the kernel reserve.
    pub meta_used: u64,
    /// Metadata device capacity in bytes.
    pub meta_total: u64,
    /// Allocated data bytes.
    pub data_used: u64,
    /// Data device capacity in whole chunks, in bytes.
    pub data_total: u64,
    /// Metadata low-water mark in blocks, diagnostic only.
    pub metadata_low_water_mark: u64,
}

impl PoolStatus {
    /// Convert to a model observation sampled at `observed_at`.
    pub fn observation(&self, observed_at: Millis) -> PoolObservation {
        PoolObservation {
            observed_at,
            data_total: self.data_total,
            data_used: self.data_used,
            meta_total: self.meta_total,
            meta_used: self.meta_used,
        }
    }
}

/// Reason a payload was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StatusError {
    /// Payload is longer than [`MAX_STATUS_LEN`].
    TooLong,
    /// Not canonical ASCII with single separators and one trailing space.
    Malformed,
    /// Wrong number of fields.
    FieldCount,
    /// A count is not a canonical decimal or exceeds `u64`.
    Decimal,
    /// Pool is in `Fail` mode.
    Failed,
    /// Kernel could not read pool status.
    Error,
    /// A metadata snapshot root is held.
    HeldRoot,
    /// Pool is not read-write (`ro` or `out_of_data_space`).
    NotWritable,
    /// Metadata needs checking.
    NeedsCheck,
    /// Unknown mode, discard or no-space keyword.
    Unknown,
    /// A total is zero.
    ZeroTotal,
    /// Used exceeds total.
    Overfull,
    /// Invalid chunk size, target length, block count or metadata threshold.
    Geometry,
    /// A byte count cannot be represented.
    Overflow,
}

/// Decode one thin-pool `STATUSTYPE_INFO` payload.
///
/// `chunk_bytes` is the verified data block size and `target_sectors` the
/// verified table length in 512-byte sectors. The reported data total must
/// equal the number of whole chunks in the target. A partial tail chunk
/// contributes no capacity.
pub fn decode(raw: &str, chunk_bytes: u64, target_sectors: u64) -> Result<PoolStatus, StatusError> {
    let f = parse(raw, chunk_bytes, target_sectors, Expect::Rw)?;
    let bytes = |n: u64, unit: u64| n.checked_mul(unit).ok_or(StatusError::Overflow);
    Ok(PoolStatus {
        transaction_id: f.transaction_id,
        meta_used: bytes(f.meta_used, META_BLOCK_BYTES)?,
        meta_total: bytes(f.meta_total, META_BLOCK_BYTES)?,
        data_used: bytes(f.data_used, chunk_bytes)?,
        data_total: bytes(f.data_total, chunk_bytes)?,
        metadata_low_water_mark: f.metadata_low_water_mark,
    })
}

/// Diagnostic only: whether one payload is exactly a strict `ro` pool with
/// no held root, no `needs_check`, zero reported free metadata blocks
/// (`meta_used == meta_total`) and data below its total, passing every
/// geometry check of [`decode`].
///
/// Linux v6.18 reports `ro` both for `PM_OUT_OF_METADATA_SPACE` and for an
/// ordinary read-only pool, and the reported metadata used count includes
/// the kernel reserve. So `true` is consistent with metadata exhaustion but
/// does not prove its cause, and never authorizes writes, repair or
/// extension. `decode` still refuses the same payload.
pub fn read_only_meta_full(raw: &str, chunk_bytes: u64, target_sectors: u64) -> bool {
    match parse(raw, chunk_bytes, target_sectors, Expect::Ro) {
        Ok(f) => f.meta_used == f.meta_total && f.data_used < f.data_total,
        Err(_) => false,
    }
}

/// Required pool mode for [`parse`].
#[derive(Clone, Copy, PartialEq, Eq)]
enum Expect {
    /// Exactly `rw`, with the original [`decode`] error order.
    Rw,
    /// Exactly `ro`; every other mode is refused.
    Ro,
}

/// Validated raw counts. Never exposed as a healthy [`PoolStatus`].
struct Fields {
    transaction_id: u64,
    meta_used: u64,
    meta_total: u64,
    data_used: u64,
    data_total: u64,
    metadata_low_water_mark: u64,
}

/// Shared bounded parse: framing, fields, mode per `expect`, health and all
/// geometry checks, including byte representability.
fn parse(
    raw: &str,
    chunk_bytes: u64,
    target_sectors: u64,
    expect: Expect,
) -> Result<Fields, StatusError> {
    if raw.len() > MAX_STATUS_LEN {
        return Err(StatusError::TooLong);
    }
    match raw.trim_end_matches(' ') {
        "Fail" => return Err(StatusError::Failed),
        "Error" => return Err(StatusError::Error),
        _ => {}
    }
    if !raw.bytes().all(|b| b.is_ascii_graphic() || b == b' ') {
        return Err(StatusError::Malformed);
    }
    let body = raw.strip_suffix(' ').ok_or(StatusError::Malformed)?;
    let fields: Vec<&str> = body.split(' ').collect();
    if fields.iter().any(|f| f.is_empty()) {
        return Err(StatusError::Malformed);
    }
    if fields.len() != FIELDS {
        return Err(StatusError::FieldCount);
    }

    let transaction_id = decimal(fields[0])?;
    let (meta_used, meta_total) = ratio(fields[1])?;
    let (data_used, data_total) = ratio(fields[2])?;
    if fields[3] != "-" {
        decimal(fields[3])?;
        return Err(StatusError::HeldRoot);
    }
    match (expect, fields[4]) {
        (Expect::Rw, "rw") | (Expect::Ro, "ro") => {}
        (_, "rw" | "ro" | "out_of_data_space") => return Err(StatusError::NotWritable),
        _ => return Err(StatusError::Unknown),
    }
    if !matches!(
        fields[5],
        "discard_passdown" | "no_discard_passdown" | "ignore_discard"
    ) {
        return Err(StatusError::Unknown);
    }
    if !matches!(fields[6], "error_if_no_space" | "queue_if_no_space") {
        return Err(StatusError::Unknown);
    }
    match fields[7] {
        "-" => {}
        "needs_check" => return Err(StatusError::NeedsCheck),
        _ => return Err(StatusError::Unknown),
    }
    let metadata_low_water_mark = decimal(fields[8])?;

    if meta_total == 0 || data_total == 0 {
        return Err(StatusError::ZeroTotal);
    }
    if meta_used > meta_total || data_used > data_total {
        return Err(StatusError::Overfull);
    }
    if !(MIN_CHUNK_BYTES..=MAX_CHUNK_BYTES).contains(&chunk_bytes)
        || !chunk_bytes.is_multiple_of(MIN_CHUNK_BYTES)
    {
        return Err(StatusError::Geometry);
    }
    let target_bytes = target_sectors
        .checked_mul(SECTOR_BYTES)
        .ok_or(StatusError::Overflow)?;
    if data_total != target_bytes / chunk_bytes {
        return Err(StatusError::Geometry);
    }
    let bytes = |n: u64, unit: u64| n.checked_mul(unit).ok_or(StatusError::Overflow);
    bytes(meta_total, META_BLOCK_BYTES)?;
    if meta_total > MAX_META_BLOCKS || metadata_low_water_mark > MAX_LOW_WATER_BLOCKS {
        return Err(StatusError::Geometry);
    }
    // Same representability checks as the byte conversion in `decode`.
    bytes(meta_used, META_BLOCK_BYTES)?;
    bytes(data_used, chunk_bytes)?;
    bytes(data_total, chunk_bytes)?;
    Ok(Fields {
        transaction_id,
        meta_used,
        meta_total,
        data_used,
        data_total,
        metadata_low_water_mark,
    })
}

/// Canonical unsigned decimal: ASCII digits, no sign, no leading zero.
fn decimal(s: &str) -> Result<u64, StatusError> {
    let b = s.as_bytes();
    if b.is_empty() || b.len() > 20 || !b.iter().all(u8::is_ascii_digit) {
        return Err(StatusError::Decimal);
    }
    if b.len() > 1 && b[0] == b'0' {
        return Err(StatusError::Decimal);
    }
    s.parse().map_err(|_| StatusError::Decimal)
}

fn ratio(s: &str) -> Result<(u64, u64), StatusError> {
    let (used, total) = s.split_once('/').ok_or(StatusError::Malformed)?;
    Ok((decimal(used)?, decimal(total)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    const KIB: u64 = 1 << 10;
    const MIB: u64 = 1 << 20;
    const S256: u64 = 256 * MIB / 512;
    const C640: u64 = 640 * KIB;

    fn line(meta: &str, data: &str) -> String {
        format!("7 {meta} {data} - rw discard_passdown queue_if_no_space - 0 ")
    }

    #[test]
    fn decodes_640k_chunks_on_256m() {
        let s = decode(
            "7 12/1024 95/409 - rw discard_passdown queue_if_no_space - 256 ",
            C640,
            S256,
        )
        .unwrap();
        assert_eq!(
            s,
            PoolStatus {
                transaction_id: 7,
                meta_used: 12 * 4096,
                meta_total: 1024 * 4096,
                data_used: 95 * C640,
                data_total: 409 * C640,
                metadata_low_water_mark: 256,
            }
        );
        assert_eq!(s.observation(5).data_total, 409 * C640);
        assert_eq!(s.observation(5).observed_at, 5);
    }

    #[test]
    fn decodes_7616k_chunks_on_260m_without_tail_credit() {
        let c = 7616 * KIB;
        let t = 260 * MIB / 512;
        let s = decode(&line("1/1", "8/34"), c, t).unwrap();
        assert_eq!(s.data_used, 8 * c);
        assert_eq!(s.data_total, 34 * c);
        assert!(s.data_total < 260 * MIB);
        assert_eq!(
            decode(&line("1/1", "8/35"), c, t),
            Err(StatusError::Geometry)
        );
        assert_eq!(
            decode(&line("1/1", "8/33"), c, t),
            Err(StatusError::Geometry)
        );
    }

    #[test]
    fn single_block_and_boundaries() {
        let t = MIN_CHUNK_BYTES / 512;
        let s = decode(&line("0/1", "0/1"), MIN_CHUNK_BYTES, t).unwrap();
        assert_eq!((s.meta_total, s.data_total), (4096, MIN_CHUNK_BYTES));
        let s = decode(&line("1/1", "1/1"), MIN_CHUNK_BYTES, t).unwrap();
        assert_eq!(s.data_used, s.data_total);
        assert_eq!(
            decode(&line("2/1", "0/1"), MIN_CHUNK_BYTES, t),
            Err(StatusError::Overfull)
        );
        assert_eq!(
            decode(&line("0/1", "2/1"), MIN_CHUNK_BYTES, t),
            Err(StatusError::Overfull)
        );
        assert_eq!(
            decode(&line("0/0", "0/1"), MIN_CHUNK_BYTES, t),
            Err(StatusError::ZeroTotal)
        );
        assert_eq!(
            decode(&line("0/1", "0/0"), MIN_CHUNK_BYTES, 1),
            Err(StatusError::ZeroTotal)
        );
        // One sector short of a chunk: no whole chunk.
        assert_eq!(
            decode(&line("0/1", "0/1"), MIN_CHUNK_BYTES, t - 1),
            Err(StatusError::Geometry)
        );
        // Largest chunk.
        let s = decode(&line("0/1", "1/1"), MAX_CHUNK_BYTES, MAX_CHUNK_BYTES / 512).unwrap();
        assert_eq!(s.data_total, MAX_CHUNK_BYTES);
    }

    #[test]
    fn invalid_chunk_sizes_refused() {
        for c in [
            0,
            32 * KIB,
            MIN_CHUNK_BYTES + 512,
            96 * KIB,
            MAX_CHUNK_BYTES + MIN_CHUNK_BYTES,
        ] {
            assert_eq!(
                decode(&line("0/1", "1/1"), c, S256),
                Err(StatusError::Geometry),
                "{c}"
            );
        }
    }

    #[test]
    fn overflow_refused() {
        assert_eq!(
            decode(&line("0/1", "0/1"), C640, u64::MAX),
            Err(StatusError::Overflow)
        );
        let max = u64::MAX.to_string();
        assert_eq!(
            decode(&line(&format!("0/{max}"), "95/409"), C640, S256),
            Err(StatusError::Overflow)
        );
        assert_eq!(
            decode(&line("0/18446744073709551616", "95/409"), C640, S256),
            Err(StatusError::Decimal)
        );
        // Largest representable data geometry.
        let chunks = u64::MAX / MAX_CHUNK_BYTES;
        let sectors = chunks * (MAX_CHUNK_BYTES / 512);
        let s = decode(
            &line("0/1", &format!("0/{chunks}")),
            MAX_CHUNK_BYTES,
            sectors,
        )
        .unwrap();
        assert_eq!(s.data_total, chunks * MAX_CHUNK_BYTES);
    }

    #[test]
    fn metadata_limits() {
        let raw =
            "18446744073709551615 1/4161600 0/1 - rw ignore_discard error_if_no_space - 1024 ";
        let s = decode(raw, MIN_CHUNK_BYTES, 128).unwrap();
        assert_eq!(s.transaction_id, u64::MAX);
        assert_eq!(s.meta_total, 4_161_600 * 4096);
        for bad in [
            raw.replace("4161600", "4161601"),
            raw.replace("1024", "1025"),
        ] {
            assert_eq!(
                decode(&bad, MIN_CHUNK_BYTES, 128),
                Err(StatusError::Geometry)
            );
        }
    }

    #[test]
    fn unhealthy_states_refused() {
        let ok = "7 0/1 0/1 - rw no_discard_passdown error_if_no_space - 0 ";
        assert!(decode(ok, MIN_CHUNK_BYTES, 128).is_ok());
        let cases = [
            ("Fail", StatusError::Failed),
            ("Fail ", StatusError::Failed),
            ("Error", StatusError::Error),
            (
                "7 0/1 0/1 5 rw ignore_discard error_if_no_space - 0 ",
                StatusError::HeldRoot,
            ),
            (
                "7 0/1 0/1 - ro ignore_discard error_if_no_space - 0 ",
                StatusError::NotWritable,
            ),
            (
                "7 0/1 0/1 - out_of_data_space ignore_discard error_if_no_space - 0 ",
                StatusError::NotWritable,
            ),
            (
                "7 0/1 0/1 - rw ignore_discard error_if_no_space needs_check 0 ",
                StatusError::NeedsCheck,
            ),
            (
                "7 0/1 0/1 - RW ignore_discard error_if_no_space - 0 ",
                StatusError::Unknown,
            ),
            (
                "7 0/1 0/1 - rw discard error_if_no_space - 0 ",
                StatusError::Unknown,
            ),
            (
                "7 0/1 0/1 - rw ignore_discard fail_if_no_space - 0 ",
                StatusError::Unknown,
            ),
            (
                "7 0/1 0/1 - rw ignore_discard error_if_no_space x 0 ",
                StatusError::Unknown,
            ),
        ];
        for (raw, err) in cases {
            assert_eq!(decode(raw, MIN_CHUNK_BYTES, 128), Err(err), "{raw:?}");
        }
    }

    fn ro(meta: &str, data: &str) -> String {
        format!("7 {meta} {data} - ro discard_passdown queue_if_no_space - 0 ")
    }

    #[test]
    fn read_only_meta_full_exact_conjunction() {
        let t = 4096 * MIN_CHUNK_BYTES / 512;
        let c = MIN_CHUNK_BYTES;
        // Zero reported free metadata (512/512) with data room.
        assert!(read_only_meta_full(&ro("512/512", "400/4096"), c, t));
        // decode still refuses the very same payload.
        assert_eq!(
            decode(&ro("512/512", "400/4096"), c, t),
            Err(StatusError::NotWritable)
        );
        // One reported free block (511/512): the kernel reserve was already
        // subtracted, so this is room, not exhaustion.
        assert!(!read_only_meta_full(&ro("511/512", "400/4096"), c, t));
        // Both full, data full alone.
        assert!(!read_only_meta_full(&ro("512/512", "4096/4096"), c, t));
        assert!(!read_only_meta_full(&ro("1/512", "4096/4096"), c, t));
        // rw full is never this diagnostic; decode still reports it healthy.
        let rw = line("512/512", "400/4096");
        assert!(!read_only_meta_full(&rw, c, t));
        assert!(decode(&rw, c, t).is_ok());
        for raw in [
            "7 512/512 400/4096 - ro discard_passdown queue_if_no_space needs_check 0 ".into(),
            "7 512/512 400/4096 5 ro discard_passdown queue_if_no_space - 0 ".into(),
            "7 512/512 400/4096 - out_of_data_space discard_passdown queue_if_no_space - 0 ".into(),
            "7 512/512 400/4096 - RO discard_passdown queue_if_no_space - 0 ".into(),
            "7 512/512 400/4096 - ro discard queue_if_no_space - 0 ".into(),
            "7 512/512 400/4096 - ro discard_passdown queue_if_no_space - 0".into(),
            "7 512/512 400/4096 - ro discard_passdown queue_if_no_space - 0 1 ".into(),
            "Fail".into(),
            "Error".into(),
            ro("513/512", "400/4096"),
            ro("512/512", "400/4095"),
            ro("512/512", "400/4097"),
            ro("0/0", "400/4096"),
            ro("4161601/4161601", "400/4096"),
            ro("512/512", "400/18446744073709551616"),
        ] {
            assert!(!read_only_meta_full(&raw, c, t), "{raw:?}");
        }
        // Overflow of geometry and invalid chunk sizes.
        assert!(!read_only_meta_full(&ro("1/1", "0/1"), c, u64::MAX));
        assert!(!read_only_meta_full(
            &ro("512/512", "400/4096"),
            32 * KIB,
            t
        ));
        let max = u64::MAX.to_string();
        assert!(!read_only_meta_full(
            &ro(&format!("{max}/{max}"), "0/1"),
            c,
            128
        ));
    }

    #[test]
    fn non_canonical_text_refused() {
        let cases = [
            ("", StatusError::Malformed),
            (
                "7 0/1 0/1 - rw ignore_discard error_if_no_space - 0",
                StatusError::Malformed,
            ),
            (
                "7 0/1 0/1 - rw ignore_discard error_if_no_space - 0  ",
                StatusError::Malformed,
            ),
            (
                "7  0/1 0/1 - rw ignore_discard error_if_no_space - 0 ",
                StatusError::Malformed,
            ),
            (
                " 7 0/1 0/1 - rw ignore_discard error_if_no_space - 0 ",
                StatusError::Malformed,
            ),
            (
                "7\t0/1 0/1 - rw ignore_discard error_if_no_space - 0 ",
                StatusError::Malformed,
            ),
            (
                "7 0/1 0/1 - rw ignore_discard error_if_no_space - 0 \0",
                StatusError::Malformed,
            ),
            (
                "7 0/1 0/1 - rw ignore_discard error_if_no_space - 0\n",
                StatusError::Malformed,
            ),
            (
                "7 0/1 0/1 - rw ignore_discard error_if_no_space - ",
                StatusError::FieldCount,
            ),
            (
                "7 0/1 0/1 - rw ignore_discard error_if_no_space - 0 1 ",
                StatusError::FieldCount,
            ),
            ("7 0/1 ", StatusError::FieldCount),
            (
                "07 0/1 0/1 - rw ignore_discard error_if_no_space - 0 ",
                StatusError::Decimal,
            ),
            (
                "+7 0/1 0/1 - rw ignore_discard error_if_no_space - 0 ",
                StatusError::Decimal,
            ),
            (
                "7 0/01 0/1 - rw ignore_discard error_if_no_space - 0 ",
                StatusError::Decimal,
            ),
            (
                "7 0/1/1 0/1 - rw ignore_discard error_if_no_space - 0 ",
                StatusError::Decimal,
            ),
            (
                "7 01 0/1 - rw ignore_discard error_if_no_space - 0 ",
                StatusError::Malformed,
            ),
            (
                "7 0/ 0/1 - rw ignore_discard error_if_no_space - 0 ",
                StatusError::Decimal,
            ),
            (
                "7 0/1 0/1 - rw ignore_discard error_if_no_space - -1 ",
                StatusError::Decimal,
            ),
            (
                "7 0/1 0/1 - rw ignore_discard error_if_no_space - 1e3 ",
                StatusError::Decimal,
            ),
        ];
        for (raw, err) in cases {
            assert_eq!(decode(raw, MIN_CHUNK_BYTES, 128), Err(err), "{raw:?}");
        }
        let long = format!("{} ", "1".repeat(MAX_STATUS_LEN));
        assert_eq!(
            decode(&long, MIN_CHUNK_BYTES, 128),
            Err(StatusError::TooLong)
        );
    }
}
