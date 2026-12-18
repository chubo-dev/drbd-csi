//! Pure, bounded decoder for one Linux v6.18 dm-thin `thin-pool` target
//! `STATUSTYPE_TABLE` payload, matched exactly against pinned geometry.
//!
//! Pass the [kernel payload] for one target. Exclude ioctl framing, the NUL
//! terminator and any text added by command-line tools.
//!
//! ```text
//! <meta_major>:<meta_minor> <data_major>:<data_minor> <chunk_sectors> \
//!   <data_low_water_blocks> <feature_count> [<feature>␠]...
//! ```
//!
//! Every token, including the last, is followed by exactly one ASCII space
//! (`␠` above). Line breaks are for display. Features must appear in the
//! [kernel order] `skip_block_zeroing ignore_discard no_discard_passdown
//! read_only error_if_no_space`, without duplicates, and the count must
//! match. `read_only` and `skip_block_zeroing` are refused. Device numbers
//! must be valid Linux `dev_t` values (12-bit nonzero major, 20-bit minor)
//! and distinct. All numbers are canonical unsigned decimals.
//!
//! # Caller obligations
//!
//! - Pin the expected metadata and data device numbers, chunk size and target
//!   length independently. Supply the actual target length from the ioctl
//!   response that contained this payload.
//! - Verify the pool UUID and a single active, writable, unsuspended
//!   `thin-pool` target starting at sector zero. Verify backing identities
//!   and sizes on each use because device numbers can be reused.
//! - Exclude table changes and device replacement throughout sampling and
//!   use. Equal tables before and after `STATUSTYPE_INFO` cannot rule out
//!   a temporary substitution. The flags here describe requested features.
//! - Hold the permissions needed for the ioctl and reject truncated replies.
//! - Use the same geometry for [`PoolGeometry::status`] and
//!   [`PoolGeometry::demand`]. Apply the health and freshness checks in
//!   [`super::status`] and [`super::PoolModel`]. The resulting observation
//!   and demand do not retain pool identity or geometry. This decoder alone
//!   cannot authorize admission.
//!
//! [kernel payload]: https://github.com/torvalds/linux/blob/v6.18/drivers/md/dm-thin.c#L4025-L4032
//! [kernel order]: https://github.com/torvalds/linux/blob/v6.18/drivers/md/dm-thin.c#L3884-L3906

use super::Demand;
use super::status::{self, PoolStatus, StatusError};
use crate::lv::sizing::LvSize;

/// Longest accepted payload in bytes.
pub const MAX_TABLE_LEN: usize = 256;
/// Largest Linux `dev_t` major number (12 bits).
pub const MAX_MAJOR: u32 = (1 << 12) - 1;
/// Largest Linux `dev_t` minor number (20 bits).
pub const MAX_MINOR: u32 = (1 << 20) - 1;

const SECTOR_BYTES: u64 = 512;
const FIXED: usize = 5;
/// Kernel emission order.
const FLAGS: [&str; 5] = [
    "skip_block_zeroing",
    "ignore_discard",
    "no_discard_passdown",
    "read_only",
    "error_if_no_space",
];

/// A valid Linux device number.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DevNum {
    major: u32,
    minor: u32,
}

impl DevNum {
    /// Accept only a nonzero 12-bit major and a 20-bit minor.
    pub fn new(major: u32, minor: u32) -> Option<Self> {
        (major != 0 && major <= MAX_MAJOR && minor <= MAX_MINOR).then_some(Self { major, minor })
    }
    /// Major number.
    pub fn major(&self) -> u32 {
        self.major
    }
    /// Minor number.
    pub fn minor(&self) -> u32 {
        self.minor
    }
}

/// Externally pinned geometry the table must match exactly.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Expected {
    /// Metadata device.
    pub metadata: DevNum,
    /// Data device.
    pub data: DevNum,
    /// Data chunk size in bytes.
    pub chunk_bytes: u64,
    /// Target length in 512-byte sectors.
    pub target_sectors: u64,
}

/// Verified thin-pool geometry. Only obtainable from [`decode`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PoolGeometry {
    metadata: DevNum,
    data: DevNum,
    chunk_bytes: u64,
    target_sectors: u64,
    low_water_blocks: u64,
    ignore_discard: bool,
    no_discard_passdown: bool,
    error_if_no_space: bool,
}

impl PoolGeometry {
    /// Metadata device.
    pub fn metadata(&self) -> DevNum {
        self.metadata
    }
    /// Data device.
    pub fn data(&self) -> DevNum {
        self.data
    }
    /// Data chunk size in bytes.
    pub fn chunk_bytes(&self) -> u64 {
        self.chunk_bytes
    }
    /// Target length in 512-byte sectors.
    pub fn target_sectors(&self) -> u64 {
        self.target_sectors
    }
    /// Data low-water mark in blocks, diagnostic only.
    pub fn low_water_blocks(&self) -> u64 {
        self.low_water_blocks
    }
    /// `ignore_discard` was set.
    pub fn ignore_discard(&self) -> bool {
        self.ignore_discard
    }
    /// `no_discard_passdown` was set.
    pub fn no_discard_passdown(&self) -> bool {
        self.no_discard_passdown
    }
    /// `error_if_no_space` was set.
    pub fn error_if_no_space(&self) -> bool {
        self.error_if_no_space
    }

    /// Decode a `STATUSTYPE_INFO` payload from the same pool and table.
    pub fn status(&self, raw: &str) -> Result<PoolStatus, StatusError> {
        status::decode(raw, self.chunk_bytes, self.target_sectors)
    }

    /// Full-copy demand for `lv`, only if it was sized with exactly this
    /// pool's chunk. `meta_bytes` is the caller's nonzero metadata budget.
    pub fn demand(&self, lv: &LvSize, meta_bytes: u64) -> Result<Demand, TableError> {
        if lv.chunk_bytes() != self.chunk_bytes {
            return Err(TableError::ChunkMismatch);
        }
        if meta_bytes == 0 || lv.data_charge_bytes() == 0 {
            return Err(TableError::ZeroBudget);
        }
        Ok(Demand {
            data: lv.data_charge_bytes(),
            meta: meta_bytes,
        })
    }
}

/// Reason a table payload or demand was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TableError {
    /// Payload is longer than [`MAX_TABLE_LEN`].
    TooLong,
    /// Not canonical ASCII with single separators and one trailing space.
    Malformed,
    /// Field count does not match the feature count.
    FieldCount,
    /// A number is not a canonical decimal or does not fit.
    Decimal,
    /// Device number outside `dev_t` limits or with a zero major.
    Device,
    /// Metadata and data devices are the same.
    SameDevice,
    /// A byte count cannot be represented.
    Overflow,
    /// Illegal chunk size or no whole chunk in the target.
    Geometry,
    /// Feature count too large, flags out of kernel order or duplicated.
    Features,
    /// Unknown feature keyword.
    Unknown,
    /// `read_only` is set.
    ReadOnly,
    /// `skip_block_zeroing` is set.
    SkipBlockZeroing,
    /// Devices, chunk or target length differ from the pinned values.
    Mismatch,
    /// The LV was sized with a different chunk.
    ChunkMismatch,
    /// Zero data or metadata budget.
    ZeroBudget,
}

/// Decode one thin-pool `STATUSTYPE_TABLE` payload and require it to match
/// `expected`. `actual_target_sectors` is the target length reported with
/// the payload and must equal `expected.target_sectors`.
pub fn decode(
    raw: &str,
    expected: &Expected,
    actual_target_sectors: u64,
) -> Result<PoolGeometry, TableError> {
    if raw.len() > MAX_TABLE_LEN {
        return Err(TableError::TooLong);
    }
    if !raw.bytes().all(|b| b.is_ascii_graphic() || b == b' ') {
        return Err(TableError::Malformed);
    }
    let body = raw.strip_suffix(' ').ok_or(TableError::Malformed)?;
    let fields: Vec<&str> = body.split(' ').collect();
    if fields.iter().any(|f| f.is_empty()) {
        return Err(TableError::Malformed);
    }
    if fields.len() < FIXED {
        return Err(TableError::FieldCount);
    }
    let metadata = dev(fields[0])?;
    let data = dev(fields[1])?;
    if metadata == data {
        return Err(TableError::SameDevice);
    }
    let chunk_bytes = decimal(fields[2])?
        .checked_mul(SECTOR_BYTES)
        .ok_or(TableError::Overflow)?;
    let low_water_blocks = decimal(fields[3])?;
    let count = decimal(fields[4])?;
    if count > FLAGS.len() as u64 {
        return Err(TableError::Features);
    }
    if fields.len() != FIXED + count as usize {
        return Err(TableError::FieldCount);
    }
    let mut seen = [false; FLAGS.len()];
    let mut last = None;
    for f in &fields[FIXED..] {
        let i = FLAGS
            .iter()
            .position(|k| k == f)
            .ok_or(TableError::Unknown)?;
        if last.is_some_and(|l| i <= l) {
            return Err(TableError::Features);
        }
        last = Some(i);
        seen[i] = true;
    }
    if seen[0] {
        return Err(TableError::SkipBlockZeroing);
    }
    if seen[3] {
        return Err(TableError::ReadOnly);
    }
    if !(status::MIN_CHUNK_BYTES..=status::MAX_CHUNK_BYTES).contains(&chunk_bytes)
        || !chunk_bytes.is_multiple_of(status::MIN_CHUNK_BYTES)
    {
        return Err(TableError::Geometry);
    }
    let target_bytes = actual_target_sectors
        .checked_mul(SECTOR_BYTES)
        .ok_or(TableError::Overflow)?;
    if target_bytes < chunk_bytes {
        return Err(TableError::Geometry);
    }
    if metadata != expected.metadata
        || data != expected.data
        || chunk_bytes != expected.chunk_bytes
        || actual_target_sectors != expected.target_sectors
    {
        return Err(TableError::Mismatch);
    }
    Ok(PoolGeometry {
        metadata,
        data,
        chunk_bytes,
        target_sectors: actual_target_sectors,
        low_water_blocks,
        ignore_discard: seen[1],
        no_discard_passdown: seen[2],
        error_if_no_space: seen[4],
    })
}

fn dev(s: &str) -> Result<DevNum, TableError> {
    let (ma, mi) = s.split_once(':').ok_or(TableError::Malformed)?;
    let (ma, mi) = (decimal(ma)?, decimal(mi)?);
    let ma = u32::try_from(ma).map_err(|_| TableError::Device)?;
    let mi = u32::try_from(mi).map_err(|_| TableError::Device)?;
    DevNum::new(ma, mi).ok_or(TableError::Device)
}

/// Canonical unsigned decimal: ASCII digits, no sign, no leading zero.
fn decimal(s: &str) -> Result<u64, TableError> {
    let b = s.as_bytes();
    if b.is_empty() || b.len() > 20 || !b.iter().all(u8::is_ascii_digit) {
        return Err(TableError::Decimal);
    }
    if b.len() > 1 && b[0] == b'0' {
        return Err(TableError::Decimal);
    }
    s.parse().map_err(|_| TableError::Decimal)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lv::sizing::lv_size;
    use crate::metadata::sizing::Profile;

    const KIB: u64 = 1 << 10;
    const MIB: u64 = 1 << 20;
    const T804: u64 = 804 * MIB / 512;
    const C7488: u64 = 7488 * KIB;
    const C7552: u64 = 7552 * KIB;
    const PR: Profile = Profile::Drbd934FlexInternalV09;

    fn d(ma: u32, mi: u32) -> DevNum {
        DevNum::new(ma, mi).unwrap()
    }

    fn exp(chunk: u64, sectors: u64) -> Expected {
        Expected {
            metadata: d(253, 1),
            data: d(253, 2),
            chunk_bytes: chunk,
            target_sectors: sectors,
        }
    }

    fn table(chunk: u64, tail: &str) -> String {
        format!("253:1 253:2 {} 0 {tail}", chunk / 512)
    }

    #[test]
    fn decodes_and_exposes_geometry() {
        let raw = table(C7488, "2 ignore_discard error_if_no_space ");
        let g = decode(&raw, &exp(C7488, T804), T804).unwrap();
        assert_eq!((g.metadata(), g.data()), (d(253, 1), d(253, 2)));
        assert_eq!((g.chunk_bytes(), g.target_sectors()), (C7488, T804));
        assert!(g.ignore_discard() && g.error_if_no_space() && !g.no_discard_passdown());
        let g = decode(&table(C7488, "0 "), &exp(C7488, T804), T804).unwrap();
        assert!(!g.ignore_discard() && !g.error_if_no_space());
    }

    #[test]
    fn same_chunk_count_substitution_refused() {
        // Both chunks yield 109 whole chunks on 804 MiB, so INFO alone
        // cannot tell them apart.
        assert_eq!(T804 * 512 / C7488, 109);
        assert_eq!(T804 * 512 / C7552, 109);
        let info = "1 0/1 0/109 - rw discard_passdown queue_if_no_space - 0 ";
        assert!(status::decode(info, C7488, T804).is_ok());
        assert!(status::decode(info, C7552, T804).is_ok());
        let e = exp(C7488, T804);
        assert_eq!(
            decode(&table(C7552, "0 "), &e, T804),
            Err(TableError::Mismatch)
        );
        let g = decode(&table(C7488, "0 "), &e, T804).unwrap();
        assert_eq!(g.status(info).unwrap().data_total, 109 * C7488);

        // A 132 MiB LV sized with the wrong chunk charges less.
        let right = lv_size(PR, 132 * MIB, 4 * MIB, C7488).unwrap();
        let wrong = lv_size(PR, 132 * MIB, 4 * MIB, C7552).unwrap();
        assert_eq!(right.data_charge_bytes(), 19 * C7488);
        assert_eq!(wrong.data_charge_bytes(), 18 * C7552);
        assert_eq!(
            g.demand(&right, MIB),
            Ok(Demand {
                data: 19 * C7488,
                meta: MIB
            })
        );
        assert_eq!(g.demand(&wrong, MIB), Err(TableError::ChunkMismatch));
        assert_eq!(g.demand(&right, 0), Err(TableError::ZeroBudget));
    }

    #[test]
    fn identical_rounded_charge_still_requires_exact_chunk() {
        let a = lv_size(PR, 132 * MIB, 4 * MIB, 64 * KIB).unwrap();
        let b = lv_size(PR, 132 * MIB, 4 * MIB, 128 * KIB).unwrap();
        assert_eq!(a.data_charge_bytes(), b.data_charge_bytes());
        let s = 132 * MIB / 512;
        let g = decode(&table(128 * KIB, "0 "), &exp(128 * KIB, s), s).unwrap();
        assert!(g.demand(&b, MIB).is_ok());
        assert_eq!(g.demand(&a, MIB), Err(TableError::ChunkMismatch));
    }

    #[test]
    fn mismatches_refused() {
        let e = exp(C7488, T804);
        let c = C7488 / 512;
        for raw in [
            format!("253:2 253:1 {c} 0 0 "),
            format!("253:1 253:3 {c} 0 0 "),
            format!("254:1 253:2 {c} 0 0 "),
        ] {
            assert_eq!(decode(&raw, &e, T804), Err(TableError::Mismatch), "{raw}");
        }
        let raw = table(C7488, "0 ");
        assert_eq!(decode(&raw, &e, T804 - 1), Err(TableError::Mismatch));
        assert_eq!(decode(&raw, &e, T804 + 1), Err(TableError::Mismatch));
        assert_eq!(
            decode(&format!("253:1 253:1 {c} 0 0 "), &e, T804),
            Err(TableError::SameDevice)
        );
    }

    #[test]
    fn device_bounds() {
        assert!(DevNum::new(0, 1).is_none());
        assert!(DevNum::new(4096, 0).is_none());
        assert!(DevNum::new(1, 1 << 20).is_none());
        let e = Expected {
            metadata: d(4095, 1_048_575),
            data: d(1, 0),
            ..exp(MIN_CHUNK, MIN_CHUNK / 512)
        };
        let ok = "4095:1048575 1:0 128 0 0 ";
        assert!(decode(ok, &e, 128).is_ok());
        for (raw, err) in [
            ("0:1 1:0 128 0 0 ", TableError::Device),
            ("4096:1 1:0 128 0 0 ", TableError::Device),
            ("1:1048576 1:0 128 0 0 ", TableError::Device),
            ("1:4294967296 1:0 128 0 0 ", TableError::Device),
            ("01:1 1:0 128 0 0 ", TableError::Decimal),
            ("1:01 1:0 128 0 0 ", TableError::Decimal),
            ("1 1:0 128 0 0 ", TableError::Malformed),
            ("1:1:1 1:0 128 0 0 ", TableError::Decimal),
        ] {
            assert_eq!(decode(raw, &e, 128), Err(err), "{raw}");
        }
    }

    const MIN_CHUNK: u64 = status::MIN_CHUNK_BYTES;

    #[test]
    fn chunk_and_target_bounds() {
        let max = status::MAX_CHUNK_BYTES;
        assert!(decode(&table(max, "0 "), &exp(max, max / 512), max / 512).is_ok());
        let s = MIN_CHUNK / 512;
        assert!(decode(&table(MIN_CHUNK, "0 "), &exp(MIN_CHUNK, s), s).is_ok());
        assert_eq!(
            decode(&table(MIN_CHUNK, "0 "), &exp(MIN_CHUNK, s - 1), s - 1),
            Err(TableError::Geometry)
        );
        for c in [0, 32 * KIB, MIN_CHUNK + 512, 96 * KIB, max + MIN_CHUNK] {
            assert_eq!(
                decode(&table(c, "0 "), &exp(c, T804), T804),
                Err(TableError::Geometry),
                "{c}"
            );
        }
        let e = exp(C7488, T804);
        assert_eq!(
            decode(&format!("253:1 253:2 {} 0 0 ", u64::MAX), &e, T804),
            Err(TableError::Overflow)
        );
        assert_eq!(
            decode(&table(C7488, "0 "), &e, u64::MAX),
            Err(TableError::Overflow)
        );
        assert_eq!(
            decode("253:1 253:2 18446744073709551616 0 0 ", &e, T804),
            Err(TableError::Decimal)
        );
        let lw = format!("253:1 253:2 {} {} 0 ", C7488 / 512, u64::MAX);
        assert_eq!(decode(&lw, &e, T804).unwrap().low_water_blocks(), u64::MAX);
    }

    #[test]
    fn features() {
        let e = exp(C7488, T804);
        let all = "3 ignore_discard no_discard_passdown error_if_no_space ";
        assert!(decode(&table(C7488, all), &e, T804).is_ok());
        for (tail, err) in [
            ("1 skip_block_zeroing ", TableError::SkipBlockZeroing),
            ("1 read_only ", TableError::ReadOnly),
            ("2 ignore_discard read_only ", TableError::ReadOnly),
            ("2 error_if_no_space ignore_discard ", TableError::Features),
            ("2 ignore_discard ignore_discard ", TableError::Features),
            ("6 ignore_discard ", TableError::Features),
            ("1 discard_passdown ", TableError::Unknown),
            ("1 IGNORE_DISCARD ", TableError::Unknown),
            ("2 ignore_discard ", TableError::FieldCount),
            (
                "1 ignore_discard error_if_no_space ",
                TableError::FieldCount,
            ),
            ("0 ignore_discard ", TableError::FieldCount),
            ("01 ignore_discard ", TableError::Decimal),
        ] {
            assert_eq!(decode(&table(C7488, tail), &e, T804), Err(err), "{tail}");
        }
    }

    #[test]
    fn truncation_and_text() {
        let e = exp(C7488, T804);
        let full = table(C7488, "1 error_if_no_space ");
        assert!(decode(&full, &e, T804).is_ok());
        for n in 0..full.len() {
            assert!(decode(&full[..n], &e, T804).is_err(), "{n}");
        }
        for raw in [
            format!("{full} "),
            format!(" {full}"),
            format!("{full}\0"),
            full.replace(' ', "\t"),
            full.replacen(' ', "  ", 1),
            format!("{}\n", full.trim_end()),
        ] {
            assert_eq!(
                decode(&raw, &e, T804),
                Err(TableError::Malformed),
                "{raw:?}"
            );
        }
        assert_eq!(
            decode("253:1 253:2 14976 0 ", &e, T804),
            Err(TableError::FieldCount)
        );
        let long = format!("{} ", "1".repeat(MAX_TABLE_LEN));
        assert_eq!(decode(&long, &e, T804), Err(TableError::TooLong));
    }
}
