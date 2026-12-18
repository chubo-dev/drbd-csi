//! Pure, bounded decoder for the used prefix of one successful Linux v6.18
//! `DM_TABLE_STATUS` reply for a single `thin-pool` target, native endian.
//!
//! Layout follows [dm-ioctl.h] and [`retrieve_status`]. The 312-byte
//! `struct dm_ioctl` header is followed at `data_start` by one 40-byte
//! `struct dm_target_spec` and the NUL-terminated payload. The returned
//! payload excludes the NUL and retains the kernel's trailing ASCII space,
//! ready for [`super::table::decode`] (`STATUSTYPE_TABLE`) or
//! [`super::status`] (`STATUSTYPE_INFO`).
//!
//! Checked fields: version `4.50.0`, `data_size` equal to the supplied
//! length, `data_start` 312, one target, flags exactly
//! `DM_ACTIVE_PRESENT_FLAG | DM_STATUS_TABLE_FLAG` (table) or `DM_ACTIVE_PRESENT_FLAG`
//! (info), `dev` equal to the pinned device in `huge_encode_dev` form, the
//! exact pool UUID `LVM-<vg uuid><lv uuid>-tpool` (dashes stripped) as a
//! NUL-terminated string, and a target spec with start 0, the pinned
//! nonzero length, status 0, `next = align_up(data_size - 312, 8)` and type
//! `thin-pool` NUL-padded. The payload must be nonempty ASCII with exactly
//! one terminal NUL. Other header fields (name, open count, event number)
//! are not interpreted.
//!
//! # Caller obligations
//!
//! - Pin the pool device number, identity and target length independently
//!   of this reply, and use the same pins for the table and info calls.
//! - Exclude table loads, renames, removal and device replacement across
//!   both calls and every use of the result. A matching UUID and device
//!   number do not prove ownership or rule out a transient substitution.
//! - Use a zeroed request buffer. Check the returned size against the buffer
//!   before slicing. Only bytes through the first UUID NUL are significant.
//! - Supply only the used prefix (`data_size` bytes) of a reply whose ioctl
//!   succeeded and was not flagged `DM_BUFFER_FULL_FLAG`.
//! - Parse the returned payload for the requested query. Framing does not
//!   establish payload syntax, backing geometry, health or freshness.
//! - On any error, invalidate the pool observation (see
//!   [`super::PoolModel::invalidate`]) and stop. Errors carry no input.
//! - This decoder performs no live I/O and alone cannot authorize admission.
//!
//! [dm-ioctl.h]: https://github.com/torvalds/linux/blob/v6.18/include/uapi/linux/dm-ioctl.h
//! [`retrieve_status`]: https://github.com/torvalds/linux/blob/v6.18/drivers/md/dm-ioctl.c

use super::table::DevNum;
use crate::lvs::PoolIdentity;

/// Size of `struct dm_ioctl` and the required `data_start`.
pub const HEADER_LEN: usize = 312;
/// Size of `struct dm_target_spec`.
pub const SPEC_LEN: usize = 40;
/// Longest accepted payload in bytes, excluding the terminating NUL.
pub const MAX_PAYLOAD_LEN: usize = 1024;
/// Longest accepted used prefix.
pub const MAX_FRAME_LEN: usize = HEADER_LEN + SPEC_LEN + MAX_PAYLOAD_LEN + 1;

const VERSION: [u32; 3] = [4, 50, 0];
const ACTIVE_PRESENT: u32 = 1 << 5;
const STATUS_TABLE: u32 = 1 << 4;
const UUID_OFF: usize = 176;
const UUID_LEN: usize = 129;
const TARGET_TYPE: &[u8] = b"thin-pool";

/// Which status query produced the reply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Query {
    /// `STATUSTYPE_TABLE` (`DM_STATUS_TABLE_FLAG` set).
    Table,
    /// `STATUSTYPE_INFO`.
    Info,
}

impl Query {
    fn flags(self) -> u32 {
        match self {
            Query::Table => ACTIVE_PRESENT | STATUS_TABLE,
            Query::Info => ACTIVE_PRESENT,
        }
    }
}

/// Independently pinned expectations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Expected<'a> {
    /// Query kind that was issued.
    pub query: Query,
    /// Pool device (`-tpool` mapping) number.
    pub dev: DevNum,
    /// Validated pool identity.
    pub identity: PoolIdentity<'a>,
    /// Target length in 512-byte sectors; must be nonzero.
    pub target_sectors: u64,
}

/// Reason a reply is unusable. Carries no input content.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameError {
    /// Expected identity invalid or target length zero.
    InvalidExpected,
    /// Shorter than header plus spec plus one payload byte and NUL.
    Truncated,
    /// Longer than [`MAX_FRAME_LEN`].
    TooLarge,
    /// Unexpected ioctl interface version.
    Version,
    /// `data_size`, `data_start`, `next` or target count inconsistent.
    Layout,
    /// Flags differ from the requested query kind.
    Flags,
    /// Device number differs from the pinned device.
    Device,
    /// UUID differs from the expected pool.
    Uuid,
    /// Target start, length, status or type differs.
    Target,
    /// Payload empty, non-ASCII or not exactly NUL-terminated.
    Payload,
}

/// Linux `huge_encode_dev`.
fn encode_dev(d: DevNum) -> u64 {
    let (major, minor) = (u64::from(d.major()), u64::from(d.minor()));
    (minor & 0xff) | (major << 8) | ((minor & !0xff) << 12)
}

fn bytes<const N: usize>(raw: &[u8], off: usize) -> Option<[u8; N]> {
    raw.get(off..off.checked_add(N)?)?.try_into().ok()
}
fn u32_at(raw: &[u8], off: usize) -> Option<u32> {
    bytes(raw, off).map(u32::from_ne_bytes)
}
fn i32_at(raw: &[u8], off: usize) -> Option<i32> {
    bytes(raw, off).map(i32::from_ne_bytes)
}
fn u64_at(raw: &[u8], off: usize) -> Option<u64> {
    bytes(raw, off).map(u64::from_ne_bytes)
}

fn uuid_matches(field: &[u8], id: &PoolIdentity<'_>) -> bool {
    let mut want = Vec::with_capacity(80);
    want.extend_from_slice(b"LVM-");
    want.extend(id.vg_uuid.bytes().filter(|&b| b != b'-'));
    want.extend(id.lv_uuid.bytes().filter(|&b| b != b'-'));
    want.extend_from_slice(b"-tpool");
    match field.iter().position(|&b| b == 0) {
        Some(n) => field.get(..n) == Some(want.as_slice()),
        None => false,
    }
}

/// Decode the used prefix of one reply and return the borrowed payload
/// without its NUL. See the module docs for checks and caller obligations.
pub fn decode<'r>(raw: &'r [u8], expected: &Expected<'_>) -> Result<&'r str, FrameError> {
    use FrameError as E;
    if expected.identity.validate().is_err() || expected.target_sectors == 0 {
        return Err(E::InvalidExpected);
    }
    if raw.len() > MAX_FRAME_LEN {
        return Err(E::TooLarge);
    }
    let min = HEADER_LEN + SPEC_LEN + 2;
    if raw.len() < min {
        return Err(E::Truncated);
    }
    let field = |off| u32_at(raw, off).ok_or(E::Truncated);
    let version = [field(0)?, field(4)?, field(8)?];
    if version != VERSION {
        return Err(E::Version);
    }
    let data_size = usize::try_from(field(12)?).map_err(|_| E::Layout)?;
    if data_size != raw.len() || field(16)? as usize != HEADER_LEN || field(20)? != 1 {
        return Err(E::Layout);
    }
    if field(28)? != expected.query.flags() {
        return Err(E::Flags);
    }
    if u64_at(raw, 40).ok_or(E::Truncated)? != encode_dev(expected.dev) {
        return Err(E::Device);
    }
    let uuid = raw.get(UUID_OFF..UUID_OFF + UUID_LEN).ok_or(E::Truncated)?;
    if !uuid_matches(uuid, &expected.identity) {
        return Err(E::Uuid);
    }

    let s = HEADER_LEN;
    let start = u64_at(raw, s).ok_or(E::Truncated)?;
    let length = u64_at(raw, s + 8).ok_or(E::Truncated)?;
    let status = i32_at(raw, s + 16).ok_or(E::Truncated)?;
    if start != 0 || length != expected.target_sectors || status != 0 {
        return Err(E::Target);
    }
    let next = field(s + 20)? as usize;
    let used = data_size - HEADER_LEN;
    let aligned = used.checked_add(7).ok_or(E::Layout)? & !7;
    if next != aligned {
        return Err(E::Layout);
    }
    let ty = raw.get(s + 24..s + SPEC_LEN).ok_or(E::Truncated)?;
    let (name, pad) = ty.split_at(TARGET_TYPE.len());
    if name != TARGET_TYPE || pad.iter().any(|&b| b != 0) {
        return Err(E::Target);
    }

    let body = raw.get(s + SPEC_LEN..).ok_or(E::Truncated)?;
    let (last, payload) = body.split_last().ok_or(E::Payload)?;
    if *last != 0 || payload.is_empty() || payload.len() > MAX_PAYLOAD_LEN {
        return Err(E::Payload);
    }
    if payload.iter().any(|&b| b == 0 || !b.is_ascii()) {
        return Err(E::Payload);
    }
    std::str::from_utf8(payload).map_err(|_| E::Payload)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: PoolIdentity<'static> = PoolIdentity {
        vg_name: "vg0",
        vg_uuid: "AbCdEf-1234-5678-9012-3456-7890-abcdef",
        lv_name: "pool0",
        lv_uuid: "ZyXwVu-1234-5678-9012-3456-7890-zyxwvu",
    };
    const UUID: &str = "LVM-AbCdEf12345678901234567890abcdefZyXwVu12345678901234567890zyxwvu-tpool";
    const SECTORS: u64 = 2_097_152;
    const TABLE: &str = "253:0 253:1 128 0 1 error_if_no_space ";

    fn dev() -> DevNum {
        DevNum::new(253, 0x12345).unwrap()
    }

    fn exp(query: Query) -> Expected<'static> {
        Expected {
            query,
            dev: dev(),
            identity: ID,
            target_sectors: SECTORS,
        }
    }

    fn put32(b: &mut [u8], off: usize, v: u32) {
        b[off..off + 4].copy_from_slice(&v.to_ne_bytes());
    }
    fn put64(b: &mut [u8], off: usize, v: u64) {
        b[off..off + 8].copy_from_slice(&v.to_ne_bytes());
    }

    fn frame(query: Query, payload: &str) -> Vec<u8> {
        let mut b = vec![0u8; HEADER_LEN + SPEC_LEN];
        b.extend_from_slice(payload.as_bytes());
        b.push(0);
        let len = b.len();
        put32(&mut b, 0, 4);
        put32(&mut b, 4, 50);
        put32(&mut b, 8, 0);
        put32(&mut b, 12, len as u32);
        put32(&mut b, 16, HEADER_LEN as u32);
        put32(&mut b, 20, 1);
        put32(&mut b, 28, query.flags());
        put64(&mut b, 40, encode_dev(dev()));
        b[UUID_OFF..UUID_OFF + UUID.len()].copy_from_slice(UUID.as_bytes());
        put64(&mut b, HEADER_LEN + 8, SECTORS);
        put32(
            &mut b,
            HEADER_LEN + 20,
            ((len - HEADER_LEN + 7) & !7) as u32,
        );
        b[HEADER_LEN + 24..HEADER_LEN + 33].copy_from_slice(TARGET_TYPE);
        b
    }

    fn reframe(b: &mut [u8]) {
        let len = b.len();
        put32(b, 12, len as u32);
        put32(b, HEADER_LEN + 20, ((len - HEADER_LEN + 7) & !7) as u32);
    }

    #[test]
    fn valid_table_and_info() {
        let t = frame(Query::Table, TABLE);
        assert_eq!(decode(&t, &exp(Query::Table)), Ok(TABLE));
        let pins = super::super::table::Expected {
            metadata: DevNum::new(253, 0).unwrap(),
            data: DevNum::new(253, 1).unwrap(),
            chunk_bytes: 65536,
            target_sectors: SECTORS,
        };
        let geometry =
            super::super::table::decode(decode(&t, &exp(Query::Table)).unwrap(), &pins, SECTORS)
                .unwrap();
        let info = "1 21/2048 4/16384 - rw discard_passdown error_if_no_space - 512 ";
        let i = frame(Query::Info, info);
        let status = geometry
            .status(decode(&i, &exp(Query::Info)).unwrap())
            .unwrap();
        assert_eq!(status.data_used, 4 * pins.chunk_bytes);
    }

    #[test]
    fn dev_encoding() {
        assert_eq!(encode_dev(dev()), 0x45 | (253 << 8) | (0x12300 << 12));
        assert_eq!(encode_dev(DevNum::new(8, 1).unwrap()), 0x801);
    }

    #[test]
    fn all_alignment_residues() {
        for n in 1..=16 {
            let p = "x".repeat(n);
            let b = frame(Query::Table, &p);
            assert_eq!(decode(&b, &exp(Query::Table)), Ok(p.as_str()), "{n}");
            for wrong in [-8i64, -1, 1, 8] {
                let mut c = b.clone();
                let next = ((c.len() - HEADER_LEN + 7) & !7) as i64 + wrong;
                put32(&mut c, HEADER_LEN + 20, next as u32);
                assert_eq!(decode(&c, &exp(Query::Table)), Err(FrameError::Layout));
            }
        }
    }

    #[test]
    fn kind_mismatch_and_flags() {
        let t = frame(Query::Table, TABLE);
        assert_eq!(decode(&t, &exp(Query::Info)), Err(FrameError::Flags));
        let i = frame(Query::Info, TABLE);
        assert_eq!(decode(&i, &exp(Query::Table)), Err(FrameError::Flags));
        for f in [0, 0x10, 0x31, 0x70, 0x230, 1 << 8] {
            let mut b = t.clone();
            put32(&mut b, 28, f);
            assert_eq!(decode(&b, &exp(Query::Table)), Err(FrameError::Flags));
        }
    }

    #[test]
    fn malformed_header() {
        let ok = frame(Query::Table, TABLE);
        let cases: [(usize, u32, FrameError); 7] = [
            (0, 3, FrameError::Version),
            (4, 49, FrameError::Version),
            (8, 1, FrameError::Version),
            (12, ok.len() as u32 + 1, FrameError::Layout),
            (16, 320, FrameError::Layout),
            (20, 0, FrameError::Layout),
            (20, 2, FrameError::Layout),
        ];
        for (off, v, err) in cases {
            let mut b = ok.clone();
            put32(&mut b, off, v);
            assert_eq!(decode(&b, &exp(Query::Table)), Err(err), "{off}");
        }
    }

    #[test]
    fn device_mismatch() {
        let ok = frame(Query::Table, TABLE);
        for d in [DevNum::new(253, 0x12346), DevNum::new(254, 0x12345)] {
            let mut b = ok.clone();
            put64(&mut b, 40, encode_dev(d.unwrap()));
            assert_eq!(decode(&b, &exp(Query::Table)), Err(FrameError::Device));
        }
        let mut b = ok.clone();
        put64(&mut b, 40, (253 << 20) | 0x12345); // raw kernel dev_t
        assert_eq!(decode(&b, &exp(Query::Table)), Err(FrameError::Device));
    }

    #[test]
    fn stale_or_malformed_uuid() {
        let ok = frame(Query::Table, TABLE);
        let mut lower = ok.clone();
        lower[UUID_OFF + 4] = b'a';
        let mut suffix = ok.clone();
        suffix[UUID_OFF + UUID.len() - 1] = b'x';
        let mut extra = ok.clone();
        extra[UUID_OFF + UUID.len()] = b'z';
        let mut unterminated = ok.clone();
        unterminated[UUID_OFF..UUID_OFF + UUID_LEN].fill(b'A');
        for b in [lower, suffix, extra, unterminated] {
            assert_eq!(decode(&b, &exp(Query::Table)), Err(FrameError::Uuid));
        }
        let other = Expected {
            identity: PoolIdentity {
                lv_uuid: "ZyXwVu-1234-5678-9012-3456-7890-zyxwvv",
                ..ID
            },
            ..exp(Query::Table)
        };
        assert_eq!(decode(&ok, &other), Err(FrameError::Uuid));
    }

    #[test]
    fn target_spec() {
        let ok = frame(Query::Table, TABLE);
        let mut cases = Vec::new();
        let mut b = ok.clone();
        put64(&mut b, HEADER_LEN, 1);
        cases.push(b);
        let mut b = ok.clone();
        put64(&mut b, HEADER_LEN + 8, SECTORS - 1);
        cases.push(b);
        let mut b = ok.clone();
        put32(&mut b, HEADER_LEN + 16, u32::MAX);
        cases.push(b);
        for ty in [&b"thin"[..], b"thin-pooL", b"thin-pool2", b"linear"] {
            let mut b = ok.clone();
            b[HEADER_LEN + 24..HEADER_LEN + 40].fill(0);
            b[HEADER_LEN + 24..HEADER_LEN + 24 + ty.len()].copy_from_slice(ty);
            cases.push(b);
        }
        let mut b = ok.clone();
        b[HEADER_LEN + 39] = b'x';
        cases.push(b);
        for b in cases {
            assert_eq!(decode(&b, &exp(Query::Table)), Err(FrameError::Target));
        }
    }

    #[test]
    fn duplicate_target_rejected() {
        let ok = frame(Query::Table, TABLE);
        let mut b = ok.clone();
        put32(&mut b, 20, 2);
        assert_eq!(decode(&b, &exp(Query::Table)), Err(FrameError::Layout));
        // Second spec appended after an aligned first payload.
        let mut b = ok.clone();
        b.resize(((b.len() - HEADER_LEN + 7) & !7) + HEADER_LEN, 0);
        b.extend_from_slice(&ok[HEADER_LEN..]);
        reframe(&mut b);
        assert!(decode(&b, &exp(Query::Table)).is_err());
    }

    #[test]
    fn payload_terminator() {
        let ok = frame(Query::Table, TABLE);
        let mut b = ok.clone();
        b.push(0);
        reframe(&mut b);
        assert_eq!(decode(&b, &exp(Query::Table)), Err(FrameError::Payload));
        let mut b = ok.clone();
        *b.last_mut().unwrap() = b' ';
        assert_eq!(decode(&b, &exp(Query::Table)), Err(FrameError::Payload));
        let mut b = ok.clone();
        b[HEADER_LEN + SPEC_LEN + 2] = 0;
        assert_eq!(decode(&b, &exp(Query::Table)), Err(FrameError::Payload));
        let mut b = ok.clone();
        b[HEADER_LEN + SPEC_LEN] = 0xc3;
        assert_eq!(decode(&b, &exp(Query::Table)), Err(FrameError::Payload));
        let mut b = frame(Query::Table, "x");
        b.truncate(b.len() - 2);
        b.push(0);
        b.push(0);
        assert_eq!(decode(&b, &exp(Query::Table)), Err(FrameError::Payload));
    }

    #[test]
    fn truncated_and_oversize() {
        let ok = frame(Query::Table, TABLE);
        for n in [
            0,
            4,
            HEADER_LEN,
            HEADER_LEN + SPEC_LEN,
            HEADER_LEN + SPEC_LEN + 1,
        ] {
            assert_eq!(
                decode(&ok[..n.min(ok.len())], &exp(Query::Table)),
                Err(FrameError::Truncated)
            );
        }
        // Prefix cut short without fixing data_size.
        assert_eq!(
            decode(&ok[..ok.len() - 1], &exp(Query::Table)),
            Err(FrameError::Layout)
        );
        let max = "y".repeat(MAX_PAYLOAD_LEN);
        assert_eq!(
            decode(&frame(Query::Info, &max), &exp(Query::Info)),
            Ok(max.as_str())
        );
        let big = frame(Query::Info, &"y".repeat(MAX_PAYLOAD_LEN + 1));
        assert_eq!(decode(&big, &exp(Query::Info)), Err(FrameError::TooLarge));
    }

    #[test]
    fn invalid_expected() {
        let ok = frame(Query::Table, TABLE);
        let bad = Expected {
            target_sectors: 0,
            ..exp(Query::Table)
        };
        assert_eq!(decode(&ok, &bad), Err(FrameError::InvalidExpected));
        let bad = Expected {
            identity: PoolIdentity { vg_uuid: "x", ..ID },
            ..exp(Query::Table)
        };
        assert_eq!(decode(&ok, &bad), Err(FrameError::InvalidExpected));
    }
}
