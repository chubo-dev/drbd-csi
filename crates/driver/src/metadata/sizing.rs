//! Local data capacity for DRBD 9.3.4 on a 64-bit host.
//!
//! The profile uses drbd-utils v9.34.0 `drbdmeta` v09 flexible internal
//! metadata. A 4 KiB superblock ends the device. A single activity-log
//! stripe of eight 4 KiB blocks precedes it. The bitmap covers the entire
//! backing device at 4 KiB per bit. Each peer slot rounds up to a 64-bit
//! word before the combined bitmap rounds up to 4 KiB.
//!
//! See `bm_bytes` and `re_initialize_md_offsets` in [drbdmeta.c] and
//! `drbd_capacity_to_on_disk_bm_sect` and `drbd_md_set_sector_offsets`
//! in [drbd_nl.c]. The kernel may further limit [local capacity].
//!
//! Persist the profile, actual backing size and configured maximum peer
//! slots together. Verify the geometry by readback before use. Counting
//! online peers cannot establish the slot count. This bound alone establishes
//! neither device viability nor negotiated capacity. Provenance, attachment
//! safety and thin-pool admission require separate checks.
//!
//! [drbdmeta.c]: https://github.com/LINBIT/drbd-utils/blob/v9.34.0/user/shared/drbdmeta.c#L1349-L1404
//! [drbd_nl.c]: https://github.com/LINBIT/drbd/blob/drbd-9.3.4/drbd/drbd_nl.c#L1563-L1643
//! [local capacity]: https://github.com/LINBIT/drbd/blob/drbd-9.3.4/drbd/drbd_main.c#L6585-L6639

/// The only supported sizing profile.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Profile {
    /// DRBD 9.3.4 (64-bit), drbd-utils v9.34.0 drbdmeta v09 flexible
    /// internal metadata, 4 KiB per bit, one AL stripe of 8 x 4 KiB.
    Drbd934FlexInternalV09,
}

/// Alignment and granularity of backing sizes and metadata regions.
pub const BLOCK: u64 = 4096;
/// Lower bound imposed by drbdmeta's existing-data check. The v09 open
/// path uses `v08_md_open` and then `v07_style_md_open`, which requires
/// [SO_MUCH](https://github.com/LINBIT/drbd-utils/blob/v9.34.0/user/shared/drbdmeta.c#L2603-L2615).
pub const MIN_BACKING_BYTES: u64 = 68 * 1024;
/// Largest accepted backing size (1 PiB).
pub const MAX_BACKING_BYTES: u64 = 1 << 50;
/// Largest accepted number of peer bitmap slots.
pub const MAX_PEER_SLOTS: u8 = 31;
/// Activity log: one stripe of 8 x 4 KiB.
pub const AL_BYTES: u64 = 8 * 4096;
/// Superblock area at the end of the device.
pub const SUPERBLOCK_BYTES: u64 = 4096;

const SECTOR: u64 = 512;
/// Bytes of data covered by one 64-bit bitmap word (64 bits x 4 KiB).
const BYTES_PER_WORD: u64 = 64 * 4096;

/// Why no capacity bound can be produced.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SizingError {
    /// Backing size is below 68 KiB, above 1 PiB or misaligned to 4 KiB.
    UnsupportedBackingSize,
    /// Peer slots outside 1..=31.
    UnsupportedPeerSlots,
    /// Arithmetic or an on-disk sector field would overflow.
    Overflow,
}

/// Computed layout. Immutable: inputs are kept with the result.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CapacityBound {
    profile: Profile,
    backing_bytes: u64,
    peer_slots: u8,
    bitmap_bytes: u64,
    metadata_bytes: u64,
    data_upper_bound_bytes: u64,
}

impl CapacityBound {
    /// Profile the bound was computed for.
    pub fn profile(&self) -> Profile {
        self.profile
    }
    /// Actual backing LV size `B` in bytes.
    pub fn backing_bytes(&self) -> u64 {
        self.backing_bytes
    }
    /// Explicit maximum peer bitmap slots `P`.
    pub fn peer_slots(&self) -> u8 {
        self.peer_slots
    }
    /// Combined, 4 KiB rounded bitmap size.
    pub fn bitmap_bytes(&self) -> u64 {
        self.bitmap_bytes
    }
    /// Bitmap + activity log + superblock.
    pub fn metadata_bytes(&self) -> u64 {
        self.metadata_bytes
    }
    /// Upper bound on local data bytes: `B - metadata_bytes`.
    pub fn data_upper_bound_bytes(&self) -> u64 {
        self.data_upper_bound_bytes
    }
}

/// Compute the local data capacity upper bound for `profile`.
pub fn capacity_bound(
    profile: Profile,
    backing_bytes: u64,
    peer_slots: u8,
) -> Result<CapacityBound, SizingError> {
    let Profile::Drbd934FlexInternalV09 = profile;
    let b = backing_bytes;
    if !(MIN_BACKING_BYTES..=MAX_BACKING_BYTES).contains(&b) || !b.is_multiple_of(BLOCK) {
        return Err(SizingError::UnsupportedBackingSize);
    }
    if !(1..=MAX_PEER_SLOTS).contains(&peer_slots) {
        return Err(SizingError::UnsupportedPeerSlots);
    }
    let overflow = SizingError::Overflow;
    // Words per slot: ceil(B / 4 KiB) bits padded to 64 bits.
    let words = b.div_ceil(BYTES_PER_WORD);
    let raw = words
        .checked_mul(8)
        .and_then(|x| x.checked_mul(u64::from(peer_slots)))
        .ok_or(overflow)?;
    let bitmap = raw.checked_next_multiple_of(BLOCK).ok_or(overflow)?;
    let below_sb = bitmap.checked_add(AL_BYTES).ok_or(overflow)?;
    let md = below_sb.checked_add(SUPERBLOCK_BYTES).ok_or(overflow)?;
    // md_size_sect is u32; bm_offset = -(al + bm) sectors must fit i32.
    u32::try_from(md / SECTOR).map_err(|_| overflow)?;
    let distance = i64::try_from(below_sb / SECTOR).map_err(|_| overflow)?;
    i32::try_from(-distance).map_err(|_| overflow)?;
    let data = b
        .checked_sub(md)
        .filter(|d| *d > 0)
        .ok_or(SizingError::UnsupportedBackingSize)?;
    Ok(CapacityBound {
        profile,
        backing_bytes: b,
        peer_slots,
        bitmap_bytes: bitmap,
        metadata_bytes: md,
        data_upper_bound_bytes: data,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const PR: Profile = Profile::Drbd934FlexInternalV09;

    fn data(b: u64, p: u8) -> u64 {
        capacity_bound(PR, b, p).unwrap().data_upper_bound_bytes()
    }

    #[test]
    fn unsupported_sizes() {
        for b in [0, 1, 4095, 4097, 131073, MAX_BACKING_BYTES + 4096, u64::MAX] {
            assert_eq!(
                capacity_bound(PR, b, 1),
                Err(SizingError::UnsupportedBackingSize),
                "{b}"
            );
        }
    }

    #[test]
    fn unsupported_slots() {
        for p in [0, 32, u8::MAX] {
            assert_eq!(
                capacity_bound(PR, 1 << 30, p),
                Err(SizingError::UnsupportedPeerSlots)
            );
        }
    }

    #[test]
    fn utility_open_floor() {
        for p in [1, 31] {
            for b in [4096, 36864, 40960, 45056, 65536] {
                assert_eq!(
                    capacity_bound(PR, b, p),
                    Err(SizingError::UnsupportedBackingSize)
                );
            }
            assert_eq!(data(69_632, p), 28_672);
        }
    }

    #[test]
    fn keeps_inputs() {
        let r = capacity_bound(PR, 1 << 30, 5).unwrap();
        assert_eq!(r.profile(), PR);
        assert_eq!(r.backing_bytes(), 1 << 30);
        assert_eq!(r.peer_slots(), 5);
        assert_eq!(r.metadata_bytes(), r.bitmap_bytes() + 36864);
        assert_eq!(r.data_upper_bound_bytes() + r.metadata_bytes(), 1 << 30);
    }

    #[test]
    fn maximum() {
        let r = capacity_bound(PR, MAX_BACKING_BYTES, 31).unwrap();
        assert_eq!(r.bitmap_bytes(), (1u64 << 32) * 8 * 31);
        assert_eq!(r.metadata_bytes(), 1_065_151_926_272);
        assert_eq!(r.data_upper_bound_bytes(), 1_124_834_754_916_352);
        assert!(r.metadata_bytes() / 512 <= u64::from(u32::MAX));
        assert!((r.metadata_bytes() - 4096) / 512 <= i32::MAX as u64);
        let r1 = capacity_bound(PR, MAX_BACKING_BYTES, 1).unwrap();
        assert_eq!(r1.bitmap_bytes(), 1 << 35);
    }

    #[test]
    fn transition_128mib_two_slots() {
        let b = 134_217_728;
        assert_eq!(capacity_bound(PR, b, 2).unwrap().bitmap_bytes(), 8192);
        assert_eq!(data(b, 2), 134_172_672);
        assert_eq!(
            capacity_bound(PR, b + 4096, 2).unwrap().bitmap_bytes(),
            12288
        );
        assert_eq!(data(b + 4096, 2), data(b, 2));
    }

    #[test]
    fn round_each_slot_before_combining_three_slots() {
        // At 170 words per slot, 510 words fit. One more data block
        // requires 171 words per slot, spilling into another bitmap block.
        let b = 44_564_480;
        assert_eq!(capacity_bound(PR, b, 3).unwrap().bitmap_bytes(), 4096);
        assert_eq!(data(b, 3), 44_523_520);
        assert_eq!(
            capacity_bound(PR, b + 4096, 3).unwrap().bitmap_bytes(),
            8192
        );
        assert_eq!(data(b + 4096, 3), data(b, 3));
    }

    #[test]
    fn monotone_non_decreasing_sample() {
        let mut prev = 0;
        let mut b = MIN_BACKING_BYTES;
        while b < 64 << 20 {
            let d = data(b, 7);
            assert!(d >= prev, "{b}");
            prev = d;
            b += 4096;
        }
    }
}
