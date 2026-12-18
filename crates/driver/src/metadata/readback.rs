//! Compare a read-back v09 flexible internal superblock with a
//! [`CapacityBound`].
//!
//! Scope: a pure, portable comparison of the geometry fields only. The caller
//! performs the read and passes the expected bound, the backing size it
//! observed separately, the absolute byte offset of the read and a borrowed
//! 4 KiB block. Fields are big endian at the offsets of the packed
//! `struct meta_data_on_disk_9` in [drbd_meta_data.h].
//!
//! Limits: agreement means only that the checked fields match the bound.
//! It does not establish that the metadata is valid, blank, owned by this
//! volume, synchronized or recoverable, and the effective size is not a
//! negotiated capacity. UUIDs, flags, generation, node id, checksums and all
//! unchecked fields are ignored. The block is neither copied nor retained,
//! and errors carry no on-disk content.
//!
//! [drbd_meta_data.h]: https://github.com/LINBIT/drbd-headers/blob/8ab631bfa8eb606e53c86f50b9f2d6f51d0f9ca5/drbd_meta_data.h#L28-L64

use super::sizing::{CapacityBound, Profile, SUPERBLOCK_BYTES};

/// v09 superblock magic (`DRBD_MD_MAGIC_09`).
pub const MAGIC_09: u32 = 0x8374_026d;
/// Activity log offset in sectors relative to the superblock.
pub const AL_OFFSET_SECT: i32 = -64;
/// Bitmap granularity in bytes per bit.
pub const BM_BYTES_PER_BIT: u32 = 4096;
/// Number of activity-log stripes for the profile.
pub const AL_STRIPES: u32 = 1;
/// Activity-log stripe size in 4 KiB units for the profile.
pub const AL_STRIPE_SIZE_4K: u32 = 8;

const SECTOR: u64 = 512;
const OFF_EFFECTIVE_SIZE: usize = 0;
const OFF_MAGIC: usize = 60;
const OFF_MD_SIZE_SECT: usize = 64;
const OFF_AL_OFFSET: usize = 68;
const OFF_BM_OFFSET: usize = 76;
const OFF_BM_BYTES_PER_BIT: usize = 80;
const OFF_BM_MAX_PEERS: usize = 88;
const OFF_AL_STRIPES: usize = 96;
const OFF_AL_STRIPE_SIZE_4K: usize = 100;

/// Why the read-back geometry does not agree. Carries no on-disk content.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadbackError {
    /// Observed backing size differs from the bound's backing size.
    BackingMismatch,
    /// Read offset is not exactly `backing - 4096`.
    OffsetMismatch,
    /// Block is not exactly 4096 bytes.
    LengthMismatch,
    /// Magic is not the v09 magic.
    Magic,
    /// `md_size_sect` differs from the bound.
    MetadataSize,
    /// `al_offset` is not -64.
    AlOffset,
    /// `bm_offset` differs from the bound.
    BitmapOffset,
    /// `bm_bytes_per_bit` is not 4096.
    BytesPerBit,
    /// `bm_max_peers` differs from the planned slots.
    PeerSlots,
    /// `al_stripes` is not 1.
    AlStripes,
    /// `al_stripe_size_4k` is not 8.
    AlStripeSize,
    /// `effective_size` exceeds the data upper bound.
    EffectiveSize,
    /// Arithmetic on the bound would overflow.
    Overflow,
}

/// Checked geometry fields agree with the bound. Says nothing else.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GeometryAgreement {
    effective_sectors: u64,
}

impl GeometryAgreement {
    /// Recorded `effective_size` in 512-byte sectors (may be zero). Not a
    /// negotiated or usable capacity.
    pub fn effective_sectors(&self) -> u64 {
        self.effective_sectors
    }
}

fn be_u32(block: &[u8], off: usize) -> Result<u32, ReadbackError> {
    let b = block
        .get(off..off + 4)
        .and_then(|s| <[u8; 4]>::try_from(s).ok())
        .ok_or(ReadbackError::LengthMismatch)?;
    Ok(u32::from_be_bytes(b))
}

fn be_i32(block: &[u8], off: usize) -> Result<i32, ReadbackError> {
    be_u32(block, off).map(|v| i32::from_be_bytes(v.to_be_bytes()))
}

fn be_u64(block: &[u8], off: usize) -> Result<u64, ReadbackError> {
    let b = block
        .get(off..off + 8)
        .and_then(|s| <[u8; 8]>::try_from(s).ok())
        .ok_or(ReadbackError::LengthMismatch)?;
    Ok(u64::from_be_bytes(b))
}

/// Compare the superblock geometry in `block` with `expected`.
pub fn compare(
    expected: &CapacityBound,
    actual_backing_bytes: u64,
    read_offset: u64,
    block: &[u8],
) -> Result<GeometryAgreement, ReadbackError> {
    use ReadbackError as E;
    let Profile::Drbd934FlexInternalV09 = expected.profile();
    let backing = expected.backing_bytes();
    if actual_backing_bytes != backing {
        return Err(E::BackingMismatch);
    }
    let sb_offset = backing.checked_sub(SUPERBLOCK_BYTES).ok_or(E::Overflow)?;
    if read_offset != sb_offset {
        return Err(E::OffsetMismatch);
    }
    if u64::try_from(block.len()).ok() != Some(SUPERBLOCK_BYTES) {
        return Err(E::LengthMismatch);
    }

    let md_sect = expected.metadata_bytes() / SECTOR;
    let md_sect_u32 = u32::try_from(md_sect).map_err(|_| E::Overflow)?;
    let bm_offset = i64::try_from(md_sect)
        .ok()
        .and_then(|m| 8i64.checked_sub(m))
        .and_then(|v| i32::try_from(v).ok())
        .ok_or(E::Overflow)?;
    let ceiling_sect = expected.data_upper_bound_bytes() / SECTOR;

    if be_u32(block, OFF_MAGIC)? != MAGIC_09 {
        return Err(E::Magic);
    }
    if be_u32(block, OFF_MD_SIZE_SECT)? != md_sect_u32 {
        return Err(E::MetadataSize);
    }
    if be_i32(block, OFF_AL_OFFSET)? != AL_OFFSET_SECT {
        return Err(E::AlOffset);
    }
    if be_i32(block, OFF_BM_OFFSET)? != bm_offset {
        return Err(E::BitmapOffset);
    }
    if be_u32(block, OFF_BM_BYTES_PER_BIT)? != BM_BYTES_PER_BIT {
        return Err(E::BytesPerBit);
    }
    if be_u32(block, OFF_BM_MAX_PEERS)? != u32::from(expected.peer_slots()) {
        return Err(E::PeerSlots);
    }
    if be_u32(block, OFF_AL_STRIPES)? != AL_STRIPES {
        return Err(E::AlStripes);
    }
    if be_u32(block, OFF_AL_STRIPE_SIZE_4K)? != AL_STRIPE_SIZE_4K {
        return Err(E::AlStripeSize);
    }
    let effective = be_u64(block, OFF_EFFECTIVE_SIZE)?;
    if effective > ceiling_sect {
        return Err(E::EffectiveSize);
    }
    Ok(GeometryAgreement {
        effective_sectors: effective,
    })
}

#[cfg(test)]
mod tests {
    use super::super::sizing::capacity_bound;
    use super::*;
    use ReadbackError as E;

    const PR: Profile = Profile::Drbd934FlexInternalV09;
    const B: u64 = 134_217_728;
    const B_MAX: u64 = 1 << 50;

    fn put32(v: &mut [u8], off: usize, x: [u8; 4]) {
        v[off..off + 4].copy_from_slice(&x);
    }

    /// Independent literal vector, not derived from the code under test.
    fn block(eff: u64, md: u32, bm: i32, peers: u32) -> Vec<u8> {
        let mut v = vec![0u8; 4096];
        v[0..8].copy_from_slice(&eff.to_be_bytes());
        put32(&mut v, 60, [0x83, 0x74, 0x02, 0x6d]);
        put32(&mut v, 64, md.to_be_bytes());
        put32(&mut v, 68, [0xff, 0xff, 0xff, 0xc0]);
        put32(&mut v, 76, bm.to_be_bytes());
        put32(&mut v, 80, [0, 0, 0x10, 0]);
        put32(&mut v, 88, peers.to_be_bytes());
        put32(&mut v, 96, [0, 0, 0, 1]);
        put32(&mut v, 100, [0, 0, 0, 8]);
        v
    }

    fn small() -> (CapacityBound, Vec<u8>) {
        (
            capacity_bound(PR, B, 2).unwrap(),
            block(262_056, 88, -80, 2),
        )
    }

    fn check(v: &[u8]) -> Result<GeometryAgreement, ReadbackError> {
        compare(&capacity_bound(PR, B, 2).unwrap(), B, B - 4096, v)
    }

    #[test]
    fn small_vector_agrees_at_ceiling_and_zero() {
        let (c, v) = small();
        assert_eq!(
            compare(&c, B, B - 4096, &v).unwrap().effective_sectors(),
            262_056
        );
        let v0 = block(0, 88, -80, 2);
        assert_eq!(check(&v0).unwrap().effective_sectors(), 0);
        let v1 = block(1, 88, -80, 2);
        assert_eq!(check(&v1).unwrap().effective_sectors(), 1);
    }

    #[test]
    fn max_vector_agrees() {
        let c = capacity_bound(PR, B_MAX, 31).unwrap();
        let ceiling = 1_124_834_754_916_352 / 512;
        let v = block(ceiling, 2_080_374_856, -2_080_374_848, 31);
        let a = compare(&c, B_MAX, B_MAX - 4096, &v).unwrap();
        assert_eq!(a.effective_sectors(), ceiling);
        let v = block(ceiling + 1, 2_080_374_856, -2_080_374_848, 31);
        assert_eq!(compare(&c, B_MAX, B_MAX - 4096, &v), Err(E::EffectiveSize));
    }

    #[test]
    fn effective_size_overflow_rejected() {
        for eff in [262_057, u64::MAX, 1 << 63, u64::MAX / 512 + 1] {
            assert_eq!(
                check(&block(eff, 88, -80, 2)),
                Err(E::EffectiveSize),
                "{eff}"
            );
        }
    }

    #[test]
    fn each_checked_field_rejected() {
        let cases: [(usize, [u8; 4], ReadbackError); 8] = [
            (60, [0x83, 0x74, 0x02, 0x6c], E::Magic),
            (64, 89u32.to_be_bytes(), E::MetadataSize),
            (68, (-63i32).to_be_bytes(), E::AlOffset),
            (76, (-81i32).to_be_bytes(), E::BitmapOffset),
            (80, 512u32.to_be_bytes(), E::BytesPerBit),
            (88, 3u32.to_be_bytes(), E::PeerSlots),
            (96, 2u32.to_be_bytes(), E::AlStripes),
            (100, 4u32.to_be_bytes(), E::AlStripeSize),
        ];
        for (off, val, err) in cases {
            let (_, mut v) = small();
            put32(&mut v, off, val);
            assert_eq!(check(&v), Err(err), "{off}");
        }
    }

    #[test]
    fn wrong_endian_rejected() {
        for (off, err) in [
            (60, E::Magic),
            (64, E::MetadataSize),
            (68, E::AlOffset),
            (76, E::BitmapOffset),
            (80, E::BytesPerBit),
            (88, E::PeerSlots),
            (96, E::AlStripes),
            (100, E::AlStripeSize),
        ] {
            let (_, mut v) = small();
            v[off..off + 4].reverse();
            assert_eq!(check(&v), Err(err), "{off}");
        }
        let (_, mut v) = small();
        v[0..8].reverse();
        assert_eq!(check(&v), Err(E::EffectiveSize));
    }

    #[test]
    fn peer_slots_full_width_258_is_not_2() {
        assert_eq!(check(&block(0, 88, -80, 258)), Err(E::PeerSlots));
        assert_eq!(check(&block(0, 88, -80, 0x0100_0002)), Err(E::PeerSlots));
        assert_eq!(check(&block(0, 88, -80, 31)), Err(E::PeerSlots));
    }

    #[test]
    fn two_by_four_stripes_rejected() {
        let (_, mut v) = small();
        put32(&mut v, 96, 2u32.to_be_bytes());
        put32(&mut v, 100, 4u32.to_be_bytes());
        assert_eq!(check(&v), Err(E::AlStripes));
    }

    #[test]
    fn signed_extremes_rejected() {
        for x in [i32::MIN, i32::MAX, 0, 64, -1] {
            let (_, mut v) = small();
            put32(&mut v, 68, x.to_be_bytes());
            assert_eq!(check(&v), Err(E::AlOffset), "{x}");
            assert_eq!(check(&block(0, 88, x, 2)), Err(E::BitmapOffset), "{x}");
        }
        assert_eq!(check(&block(0, 88, 80, 2)), Err(E::BitmapOffset));
        assert_eq!(check(&block(0, u32::MAX, -80, 2)), Err(E::MetadataSize));
        assert_eq!(check(&block(0, 0, -80, 2)), Err(E::MetadataSize));
    }

    #[test]
    fn block_length_must_be_exact() {
        let (c, v) = small();
        for len in [0, 1, 103, 4095] {
            assert_eq!(compare(&c, B, B - 4096, &v[..len]), Err(E::LengthMismatch));
        }
        let mut long = v.clone();
        long.push(0);
        assert_eq!(compare(&c, B, B - 4096, &long), Err(E::LengthMismatch));
    }

    #[test]
    fn zeroed_block_rejected() {
        assert_eq!(check(&[0u8; 4096]), Err(E::Magic));
    }

    #[test]
    fn stale_size_and_location_rejected() {
        let (c, v) = small();
        for actual in [B - 4096, B + 4096, 0, u64::MAX] {
            assert_eq!(compare(&c, actual, B - 4096, &v), Err(E::BackingMismatch));
        }
        for off in [0, B - 8192, B, B - 4095, B - 512, u64::MAX] {
            assert_eq!(compare(&c, B, off, &v), Err(E::OffsetMismatch), "{off}");
        }
        // Superblock written for a smaller earlier size of the same LV.
        let old = capacity_bound(PR, B + 4096, 2).unwrap();
        assert_eq!(compare(&old, B + 4096, B, &v), Err(E::MetadataSize));
        // Same size, different planned slots: metadata size differs first.
        let p3 = capacity_bound(PR, B, 3).unwrap();
        assert_eq!(compare(&p3, B, B - 4096, &v), Err(E::MetadataSize));
    }
}
