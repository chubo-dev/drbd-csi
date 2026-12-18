//! Pure, checked thin LV sizing before creation.
//!
//! The input is the minimum DRBD backing size, which already includes
//! internal metadata (see [`crate::metadata::sizing`]). LVM rounds a
//! requested size up to whole extents (`extents_from_size` in LVM2
//! v2_03_35 [metadata.c]) and stores extent counts as `uint32_t`
//! ([vg.h]). The thin pool allocates whole data blocks of the pool chunk
//! size (Linux v6.18 [dm-thin.c], `DATA_DEV_BLOCK_SIZE_{MIN,MAX}_SECTORS`
//! of 64 KiB and 1 GiB in multiples of 64 KiB). A full copy therefore
//! charges the extent-rounded LV size rounded up again to whole chunks.
//!
//! Supported extents are powers of two from 4 KiB through 1 GiB. Chunks
//! may be any multiple of 64 KiB through 1 GiB. The caller must supply
//! the extent size from the verified VG and the chunk size from the
//! verified pool. Budget thin-pool metadata separately.
//!
//! Persist [`LvSize::lv_bytes`] in the durable intent before creation and
//! check it with [`LvSize::check_intent`] before every later use. A matching
//! size alone cannot establish pool identity or unchanged geometry. Recheck
//! the actual backing size with [`crate::metadata::sizing::capacity_bound`]
//! and use [`LvSize::data_charge_bytes`] for both admission and revalidation.
//!
//! [metadata.c]: https://github.com/lvmteam/lvm2/blob/v2_03_35/lib/metadata/metadata.c
//! [vg.h]: https://github.com/lvmteam/lvm2/blob/v2_03_35/lib/metadata/vg.h
//! [dm-thin.c]: https://github.com/torvalds/linux/blob/v6.18/drivers/md/dm-thin.c

use crate::metadata::sizing::{BLOCK, MAX_BACKING_BYTES, MIN_BACKING_BYTES, Profile};

/// Bytes per sector.
pub const SECTOR: u64 = 512;
/// Smallest supported VG extent.
pub const MIN_EXTENT_BYTES: u64 = 4096;
/// Largest supported VG extent.
pub const MAX_EXTENT_BYTES: u64 = 1 << 30;
/// Smallest thin-pool chunk and required chunk granularity.
pub const MIN_CHUNK_BYTES: u64 = 64 * 1024;
/// Largest thin-pool chunk.
pub const MAX_CHUNK_BYTES: u64 = 1 << 30;

/// Why no LV size can be produced or the persisted one is unusable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LvSizingError {
    /// Backing size zero, outside the profile or not 4 KiB aligned.
    UnsupportedBackingSize,
    /// Extent size outside the supported subset.
    UnsupportedExtent,
    /// Chunk size outside the supported subset.
    UnsupportedChunk,
    /// More than `u32::MAX` extents.
    TooManyExtents,
    /// The rounded LV exceeds the profile.
    RoundedTooLarge,
    /// Arithmetic overflow.
    Overflow,
    /// The persisted intent size differs from the computed one.
    StaleSize,
}

/// Immutable sizing result, keeping its inputs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LvSize {
    profile: Profile,
    min_backing_bytes: u64,
    extent_bytes: u64,
    chunk_bytes: u64,
    extents: u32,
    lv_bytes: u64,
    sectors: u64,
    data_charge_bytes: u64,
}

impl LvSize {
    /// Profile used for limits.
    pub fn profile(&self) -> Profile {
        self.profile
    }
    /// Requested minimum backing size.
    pub fn min_backing_bytes(&self) -> u64 {
        self.min_backing_bytes
    }
    /// Trusted VG extent size.
    pub fn extent_bytes(&self) -> u64 {
        self.extent_bytes
    }
    /// Verified thin-pool data chunk size.
    pub fn chunk_bytes(&self) -> u64 {
        self.chunk_bytes
    }
    /// Extent count.
    pub fn extents(&self) -> u32 {
        self.extents
    }
    /// Exact extent-rounded LV size for the durable intent.
    pub fn lv_bytes(&self) -> u64 {
        self.lv_bytes
    }
    /// LV size in 512-byte sectors.
    pub fn sectors(&self) -> u64 {
        self.sectors
    }
    /// Full-copy data charge, rounded up to whole chunks.
    pub fn data_charge_bytes(&self) -> u64 {
        self.data_charge_bytes
    }
    /// Fail closed unless `persisted` equals the computed LV size exactly.
    pub fn check_intent(&self, persisted: u64) -> Result<(), LvSizingError> {
        if persisted == self.lv_bytes {
            Ok(())
        } else {
            Err(LvSizingError::StaleSize)
        }
    }
}

/// Compute the LV size and full-copy data charge.
pub fn lv_size(
    profile: Profile,
    min_backing_bytes: u64,
    extent_bytes: u64,
    chunk_bytes: u64,
) -> Result<LvSize, LvSizingError> {
    let Profile::Drbd934FlexInternalV09 = profile;
    let b = min_backing_bytes;
    if !(MIN_BACKING_BYTES..=MAX_BACKING_BYTES).contains(&b) || !b.is_multiple_of(BLOCK) {
        return Err(LvSizingError::UnsupportedBackingSize);
    }
    if !extent_bytes.is_power_of_two()
        || !(MIN_EXTENT_BYTES..=MAX_EXTENT_BYTES).contains(&extent_bytes)
    {
        return Err(LvSizingError::UnsupportedExtent);
    }
    if !(MIN_CHUNK_BYTES..=MAX_CHUNK_BYTES).contains(&chunk_bytes)
        || !chunk_bytes.is_multiple_of(MIN_CHUNK_BYTES)
    {
        return Err(LvSizingError::UnsupportedChunk);
    }
    let extents =
        u32::try_from(b.div_ceil(extent_bytes)).map_err(|_| LvSizingError::TooManyExtents)?;
    let lv = u64::from(extents)
        .checked_mul(extent_bytes)
        .ok_or(LvSizingError::Overflow)?;
    if lv > MAX_BACKING_BYTES {
        return Err(LvSizingError::RoundedTooLarge);
    }
    let charge = lv
        .div_ceil(chunk_bytes)
        .checked_mul(chunk_bytes)
        .ok_or(LvSizingError::Overflow)?;
    Ok(LvSize {
        profile,
        min_backing_bytes: b,
        extent_bytes,
        chunk_bytes,
        extents,
        lv_bytes: lv,
        sectors: lv / SECTOR,
        data_charge_bytes: charge,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pool::{Demand, PoolModel, PoolObservation, PoolPolicy, Refusal, ReservationId};
    use LvSizingError::*;

    const PR: Profile = Profile::Drbd934FlexInternalV09;
    const KIB: u64 = 1024;
    const MIB: u64 = 1 << 20;
    const GIB: u64 = 1 << 30;

    fn pool(available: u64) -> PoolModel {
        let mut m = PoolModel::new();
        m.observe(
            100,
            PoolObservation {
                observed_at: 100,
                data_total: available + MIB,
                data_used: MIB,
                meta_total: 8 * MIB,
                meta_used: MIB,
            },
        )
        .unwrap();
        m
    }

    const POLICY: PoolPolicy = PoolPolicy {
        max_age: 1_000,
        data_reserve: 0,
        meta_reserve: 0,
    };

    #[test]
    fn extent_rounding_charges_more_than_naive_budget() {
        let s = lv_size(PR, 128 * MIB + 4 * KIB, 4 * MIB, 64 * KIB).unwrap();
        assert_eq!(s.extents(), 33);
        assert_eq!(s.lv_bytes(), 132 * MIB);
        assert_eq!(s.sectors(), 132 * MIB / 512);
        assert_eq!(s.data_charge_bytes(), 132 * MIB);
        let d = Demand {
            data: s.data_charge_bytes(),
            meta: MIB,
        };
        let mut m = pool(129 * MIB);
        assert_eq!(
            m.admit(100, &POLICY, ReservationId(1), d),
            Err(Refusal::InsufficientData)
        );
        let mut m = pool(132 * MIB);
        m.admit(100, &POLICY, ReservationId(1), d).unwrap();
        assert_eq!(m.revalidate(100, &POLICY, ReservationId(1), d), Ok(()));
        let naive = Demand {
            data: 129 * MIB,
            ..d
        };
        assert_eq!(
            m.revalidate(100, &POLICY, ReservationId(1), naive),
            Err(Refusal::ReservationMismatch)
        );
    }

    #[test]
    fn partial_and_nonpower_chunks() {
        // 132 MiB = 135168 KiB; 320 KiB chunks need 423 = 135360 KiB.
        let s = lv_size(PR, 128 * MIB + 4 * KIB, 4 * MIB, 320 * KIB).unwrap();
        assert_eq!(s.lv_bytes(), 132 * MIB);
        assert_eq!(s.data_charge_bytes(), 135_360 * KIB);
        // 192 KiB divides 132 MiB exactly.
        let s = lv_size(PR, 132 * MIB, 4 * MIB, 192 * KIB).unwrap();
        assert_eq!(s.data_charge_bytes(), 132 * MIB);
        let s = lv_size(PR, 132 * MIB, 4 * MIB, GIB).unwrap();
        assert_eq!(s.data_charge_bytes(), GIB);
        let mut m = pool(GIB - 1);
        let d = Demand {
            data: s.data_charge_bytes(),
            meta: MIB,
        };
        assert_eq!(
            m.admit(100, &POLICY, ReservationId(1), d),
            Err(Refusal::InsufficientData)
        );
    }

    #[test]
    fn exact_edges() {
        let s = lv_size(PR, 128 * MIB, 4 * MIB, 64 * KIB).unwrap();
        assert_eq!((s.extents(), s.lv_bytes()), (32, 128 * MIB));
        let s = lv_size(PR, MIN_BACKING_BYTES, 4 * KIB, 64 * KIB).unwrap();
        assert_eq!(s.lv_bytes(), MIN_BACKING_BYTES);
        assert_eq!(s.data_charge_bytes(), 128 * KIB);
        let s = lv_size(PR, MAX_BACKING_BYTES, GIB, GIB).unwrap();
        assert_eq!((s.extents(), s.lv_bytes()), (1 << 20, MAX_BACKING_BYTES));
        assert_eq!(s.data_charge_bytes(), MAX_BACKING_BYTES);
        let s = lv_size(PR, MAX_BACKING_BYTES - 4 * KIB, GIB, 192 * KIB).unwrap();
        assert_eq!(s.lv_bytes(), MAX_BACKING_BYTES);
        assert_eq!(
            s.data_charge_bytes(),
            MAX_BACKING_BYTES.div_ceil(192 * KIB) * 192 * KIB
        );
        assert_eq!(s.min_backing_bytes(), MAX_BACKING_BYTES - 4 * KIB);
        assert_eq!(
            (s.extent_bytes(), s.chunk_bytes(), s.profile()),
            (GIB, 192 * KIB, PR)
        );
    }

    #[test]
    fn too_many_extents() {
        let max = u64::from(u32::MAX) * 4096;
        assert_eq!(
            lv_size(PR, max, 4096, 64 * KIB).unwrap().extents(),
            u32::MAX
        );
        assert_eq!(lv_size(PR, max + 4096, 4096, 64 * KIB), Err(TooManyExtents));
        assert_eq!(
            lv_size(PR, MAX_BACKING_BYTES, 4096, 64 * KIB),
            Err(TooManyExtents)
        );
    }

    #[test]
    fn unsupported_and_giant_inputs() {
        for b in [
            0,
            4096,
            MIN_BACKING_BYTES - 4096,
            128 * MIB + 1,
            MAX_BACKING_BYTES + 4096,
            u64::MAX,
        ] {
            assert_eq!(
                lv_size(PR, b, 4 * MIB, 64 * KIB),
                Err(UnsupportedBackingSize),
                "{b}"
            );
        }
        for e in [0, 512, 2048, 3 * 4096, 2 * GIB, 1 << 63, u64::MAX] {
            assert_eq!(
                lv_size(PR, 128 * MIB, e, 64 * KIB),
                Err(UnsupportedExtent),
                "{e}"
            );
        }
        for c in [0, 32 * KIB, 64 * KIB + 4096, GIB + 64 * KIB, u64::MAX] {
            assert_eq!(
                lv_size(PR, 128 * MIB, 4 * MIB, c),
                Err(UnsupportedChunk),
                "{c}"
            );
        }
    }

    #[test]
    fn stale_persisted_size_refused() {
        let s = lv_size(PR, 128 * MIB + 4 * KIB, 4 * MIB, 64 * KIB).unwrap();
        assert_eq!(s.check_intent(132 * MIB), Ok(()));
        for stale in [
            0,
            128 * MIB + 4 * KIB,
            129 * MIB,
            132 * MIB - 1,
            132 * MIB + 1,
            136 * MIB,
            u64::MAX,
        ] {
            assert_eq!(s.check_intent(stale), Err(StaleSize), "{stale}");
        }
    }
}
