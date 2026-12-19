//! Compare a read-back v09 flexible internal superblock with a
//! [`CapacityBound`].
//!
//! [`compare`] checks only the geometry fields. [`check_attached_structure`]
//! also checks the assigned node, activity log clean bit and bitmap indices
//! for a previously attached device. [`check_fresh_structure`] requires the
//! exact default fresh `create-md` superblock of drbd-utils v9.34.0. The caller
//! performs the read and passes the expected bound, the backing size it
//! observed separately, the absolute byte offset of the read and a borrowed
//! 4 KiB block. Fields are big endian at the offsets of the packed
//! `struct meta_data_on_disk_9` in [drbd_meta_data.h].
//!
//! Limits: agreement means only that the checked fields match the bound.
//! It does not establish that the metadata is valid, blank, owned by this
//! volume, synchronized or recoverable, and the effective size is not a
//! negotiated capacity. The fresh UUID marker is shared across devices.
//! No check establishes volume identity or validates generation, checksums,
//! activity log contents or bitmaps. The block is neither copied nor
//! retained, and errors carry no on-disk content.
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

// Previously attached structural subset. Offsets from drbd-headers
// 778d527bdb01eb2d4fe86aea143b73c3294f119b drbd_meta_data.h.
const OFF_FLAGS: usize = 56;
const OFF_NODE_ID: usize = 92;
const OFF_PEERS: usize = 112;
const PEER_RECORD_BYTES: usize = 32;
const PEER_OFF_BITMAP_INDEX: usize = 20;
const PEER_RECORDS: usize = 32;
/// `MDF_AL_CLEAN` from `uapi/linux/drbd.h` (bit 7). Addresses only the
/// activity log; it says nothing about bitmap, data or peer state.
const MDF_AL_CLEAN: u32 = 1 << 7;

/// Why a block is outside the previously attached structural subset.
/// Carries no on-disk content.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StructureError {
    /// [`compare`] rejected the geometry.
    Geometry(ReadbackError),
    /// Signed `node_id` is not the expected assigned node (includes -1).
    NodeId,
    /// `MDF_AL_CLEAN` is not set.
    AlNotClean,
    /// The local node's peer record has a bitmap index other than -1.
    LocalBitmapIndex,
    /// A bitmap index is neither -1 nor in `0..peer_slots`.
    BitmapIndexRange,
    /// Two peer records share a nonnegative bitmap index.
    BitmapIndexDuplicate,
}

/// Geometry agreed and the block lies in the previously attached structural
/// subset. This is a shape check only: it is not identity, blankness,
/// membership, kernel validity, recovery permission or promotion authority.
/// Never derive `IdentityRead::Present` from this result.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AttachedStructure {
    geometry: GeometryAgreement,
}

impl AttachedStructure {
    /// The geometry agreement from [`compare`].
    pub fn geometry(&self) -> GeometryAgreement {
        self.geometry
    }
}

/// Check that `block` has the structure of previously attached v09
/// flexible-internal metadata for `local`.
///
/// Calls [`compare`] on the same arguments first, then requires the full
/// signed big-endian `node_id` to equal `local` (an unassigned -1 is refused,
/// so a fresh initial attach is outside this subset), `MDF_AL_CLEAN` set, and
/// all 32 peer `bitmap_index` fields to be -1 or in `0..peer_slots`, with -1
/// for the local record and no repeated nonnegative index. Other peer record
/// fields, including any UUID in an unused slot, are not examined. Pure: no
/// I/O, copies or allocation.
pub fn check_attached_structure(
    expected: &CapacityBound,
    local: drbd_csi_core::NodeId,
    actual_backing_bytes: u64,
    read_offset: u64,
    block: &[u8],
) -> Result<AttachedStructure, StructureError> {
    use StructureError as S;
    let geometry =
        compare(expected, actual_backing_bytes, read_offset, block).map_err(S::Geometry)?;
    if be_i32(block, OFF_NODE_ID).map_err(S::Geometry)? != i32::from(local.get()) {
        return Err(S::NodeId);
    }
    if be_u32(block, OFF_FLAGS).map_err(S::Geometry)? & MDF_AL_CLEAN == 0 {
        return Err(S::AlNotClean);
    }
    let slots = i32::from(expected.peer_slots());
    let mut seen: u64 = 0;
    for i in 0..PEER_RECORDS {
        let off = OFF_PEERS + PEER_RECORD_BYTES * i + PEER_OFF_BITMAP_INDEX;
        let idx = be_i32(block, off).map_err(S::Geometry)?;
        if idx == -1 {
            continue;
        }
        if !(0..slots).contains(&idx) || idx >= u64::BITS as i32 {
            return Err(S::BitmapIndexRange);
        }
        if i == usize::from(local.get()) {
            return Err(S::LocalBitmapIndex);
        }
        let bit = 1u64 << idx;
        if seen & bit != 0 {
            return Err(S::BitmapIndexDuplicate);
        }
        seen |= bit;
    }
    Ok(AttachedStructure { geometry })
}

// Fresh create-md subset. Layout and values from drbd-utils v9.34.0
// user/shared/drbdmeta.c, v09 initializer (2922-2947), common fields
// (1531-1560), on-disk encoding (662-696) and option defaults and
// overrides (79-87, 4941-4978).
// https://github.com/LINBIT/drbd-utils/blob/v9.34.0/user/shared/drbdmeta.c
const OFF_CURRENT_UUID: usize = 8;
const FRESH_CURRENT_UUID: u64 = 4; // UUID_JUST_CREATED
const FRESH_ZERO_1: core::ops::Range<usize> = 16..56;
const FRESH_FLAGS: u32 = 128; // MDF_AL_CLEAN only
const OFF_AL_EXTENTS: usize = 72;
const FRESH_AL_EXTENTS: u32 = 257;
const OFF_PEER_MAX_BIO: usize = 84;
const FRESH_ZERO_2: core::ops::Range<usize> = 104..112;
const FRESH_TRAILER: core::ops::Range<usize> = 1136..4096;

/// Why a block is outside the fresh create-md subset. Carries no on-disk
/// content.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FreshError {
    /// [`compare`] rejected the geometry.
    Geometry(ReadbackError),
    /// `effective_size` is not zero.
    EffectiveSize,
    /// `current_uuid` is not exactly 4.
    CurrentUuid,
    /// A byte in 16..56 (members, reserved fields, device UUID) is not zero.
    Reserved,
    /// `flags` is not exactly 128.
    Flags,
    /// `al_nr_extents` is not 257.
    AlExtents,
    /// `la_peer_max_bio_size` is not zero.
    PeerMaxBio,
    /// Signed `node_id` is not -1.
    NodeId,
    /// A reserved byte in 104..112 is nonzero.
    Padding,
    /// A peer record is not zero with `bitmap_index` -1.
    PeerRecord,
    /// A byte in 1136..4096 (history and padding) is not zero.
    Trailer,
}

/// Geometry agreed and every byte of the superblock matches the default,
/// unconverted fresh v09 `create-md` output of drbd-utils v9.34.0.
///
/// This is a shape check only. It proves no identity, safe blank state,
/// durability, kernel validity, synchronization, provenance, nor any
/// authority to attach, retry, overwrite or promote.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FreshStructure {
    _private: (),
}

/// Check that `block` is byte-for-byte the conservative fresh subset: exact
/// default unconverted v09 `create-md` output, before any follow-on edit or
/// attach.
///
/// Calls [`compare`] first and requires zero effective sectors, then checks
/// current UUID 4, zeros at 16..56, flags exactly 128, 257 AL extents, peer
/// max bio 0, node id -1, zeros at 104..112, all 32 peer records zero except
/// `bitmap_index` -1, and zeros at 1136..4096. Changed fields from
/// overrides, conversions or later edits fail this check. Identical bytes
/// cannot reveal how they were produced. Never infer first use or rearm
/// a spent attempt from a match. No I/O, block copies or allocation.
pub fn check_fresh_structure(
    expected: &CapacityBound,
    actual_backing_bytes: u64,
    read_offset: u64,
    block: &[u8],
) -> Result<FreshStructure, FreshError> {
    use FreshError as F;
    let g = compare(expected, actual_backing_bytes, read_offset, block).map_err(F::Geometry)?;
    if g.effective_sectors() != 0 {
        return Err(F::EffectiveSize);
    }
    let zero = |r: core::ops::Range<usize>| block.get(r).is_some_and(|s| s.iter().all(|&b| b == 0));
    let geo = F::Geometry;
    if be_u64(block, OFF_CURRENT_UUID).map_err(geo)? != FRESH_CURRENT_UUID {
        return Err(F::CurrentUuid);
    }
    if !zero(FRESH_ZERO_1) {
        return Err(F::Reserved);
    }
    if be_u32(block, OFF_FLAGS).map_err(geo)? != FRESH_FLAGS {
        return Err(F::Flags);
    }
    if be_u32(block, OFF_AL_EXTENTS).map_err(geo)? != FRESH_AL_EXTENTS {
        return Err(F::AlExtents);
    }
    if be_u32(block, OFF_PEER_MAX_BIO).map_err(geo)? != 0 {
        return Err(F::PeerMaxBio);
    }
    if be_i32(block, OFF_NODE_ID).map_err(geo)? != -1 {
        return Err(F::NodeId);
    }
    if !zero(FRESH_ZERO_2) {
        return Err(F::Padding);
    }
    for i in 0..PEER_RECORDS {
        let rec = OFF_PEERS + PEER_RECORD_BYTES * i;
        let idx = rec + PEER_OFF_BITMAP_INDEX;
        if be_i32(block, idx).map_err(geo)? != -1
            || !zero(rec..idx)
            || !zero(idx + 4..rec + PEER_RECORD_BYTES)
        {
            return Err(F::PeerRecord);
        }
    }
    if !zero(FRESH_TRAILER) {
        return Err(F::Trailer);
    }
    Ok(FreshStructure { _private: () })
}

// Initialized activity log shape. The 4096-byte transaction values are the
// initialized AL transaction of drbd-utils v9.34.0 (drbdmeta.c:1417-1448):
// BE magic at 0, BE CRC32C at 8, BE type at 12,
// all other bytes zero.
/// Activity log blocks in the profile.
pub const LOG_BLOCKS: usize = 8;
/// Bytes read for the diagnostic: the activity log and the superblock.
pub const LOG_TAIL_BYTES: u64 = (LOG_BLOCKS as u64 + 1) * SUPERBLOCK_BYTES;
// Native Attach omits al-extents. DRBD 9.3.4 writes the live count in
// drbd_md_encode_9 (drbd_main.c), from DRBD_AL_EXTENTS_DEF in
// drbd-headers 778d527b uapi/linux/drbd_limits.h. Fresh create-md uses 257.
const ATTACHED_AL_EXTENTS: u32 = 1237;
const AL_BLOCK: usize = 4096;
const AL_MAGIC: [u8; 4] = 0x69cb_65a2u32.to_be_bytes();
const AL_CRC: [u8; 4] = 0x709c_c651u32.to_be_bytes();
const AL_TYPE: [u8; 2] = 0xffffu16.to_be_bytes();

/// Why the tail is outside the narrow initialized-log shape. Carries no
/// on-disk content.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogError {
    /// Tail is not exactly [`LOG_TAIL_BYTES`].
    Length,
    /// Read offset is not exactly `backing - LOG_TAIL_BYTES`.
    Offset,
    /// The bound does not plan exactly two peer slots.
    Slots,
    /// Local node is not 0 or 1.
    Local,
    /// [`compare`] rejected the superblock geometry.
    Geometry(ReadbackError),
    /// Signed `node_id` is not the local node.
    NodeId,
    /// `flags` is not exactly zero.
    Flags,
    /// `al_nr_extents` is not the kernel default of 1237.
    AlExtents,
    /// Bitmap indices are not -1 except exactly one in range for the
    /// opposite node.
    BitmapIndex,
    /// Activity log block `n` is not the initialized transaction.
    Block(u8),
}

/// The tail matched the narrow initialized-log shape: eight initialized AL
/// transactions and an attached-shape superblock with zero flags. Diagnostic
/// only: no claim about bitmap content, generation, write history,
/// anti-restore or safety to reattach. Never derive authority from it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InitializedLog {
    _private: (),
}

impl InitializedLog {
    /// The only line this result may produce.
    pub fn line(&self) -> &'static str {
        "InitializedLog blocks=8 clean=false\n"
    }
}

fn initialized_block(b: &[u8]) -> bool {
    b.len() == AL_BLOCK
        && b[0..4] == AL_MAGIC
        && b[4..8].iter().all(|&x| x == 0)
        && b[8..12] == AL_CRC
        && b[12..14] == AL_TYPE
        && b[14..].iter().all(|&x| x == 0)
}

/// Check the final [`LOG_TAIL_BYTES`] of the backing device, read at
/// `read_offset`. Pure: no I/O, copies or allocation. Does not change or
/// replace [`check_attached_structure`].
pub fn check_initialized_log(
    expected: &CapacityBound,
    local: drbd_csi_core::NodeId,
    actual_backing_bytes: u64,
    read_offset: u64,
    tail: &[u8],
) -> Result<InitializedLog, LogError> {
    use LogError as L;
    if u64::try_from(tail.len()).ok() != Some(LOG_TAIL_BYTES) {
        return Err(L::Length);
    }
    if Some(read_offset) != actual_backing_bytes.checked_sub(LOG_TAIL_BYTES) {
        return Err(L::Offset);
    }
    if expected.peer_slots() != 2 {
        return Err(L::Slots);
    }
    let local = i32::from(local.get());
    if !(0..2).contains(&local) {
        return Err(L::Local);
    }
    let al_bytes = LOG_BLOCKS * AL_BLOCK;
    let sb = &tail[al_bytes..];
    let sb_offset = read_offset + al_bytes as u64;
    compare(expected, actual_backing_bytes, sb_offset, sb).map_err(L::Geometry)?;
    let geo = L::Geometry;
    if be_i32(sb, OFF_NODE_ID).map_err(geo)? != local {
        return Err(L::NodeId);
    }
    if be_u32(sb, OFF_FLAGS).map_err(geo)? != 0 {
        return Err(L::Flags);
    }
    if be_u32(sb, OFF_AL_EXTENTS).map_err(geo)? != ATTACHED_AL_EXTENTS {
        return Err(L::AlExtents);
    }
    let opposite = (1 - local) as usize;
    for i in 0..PEER_RECORDS {
        let idx = be_i32(
            sb,
            OFF_PEERS + PEER_RECORD_BYTES * i + PEER_OFF_BITMAP_INDEX,
        )
        .map_err(geo)?;
        let ok = if i == opposite {
            (0..2).contains(&idx)
        } else {
            idx == -1
        };
        if !ok {
            return Err(L::BitmapIndex);
        }
    }
    for (n, b) in tail[..al_bytes].chunks_exact(AL_BLOCK).enumerate() {
        if !initialized_block(b) {
            return Err(L::Block(n as u8));
        }
    }
    Ok(InitializedLog { _private: () })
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

    use StructureError as S;
    use drbd_csi_core::NodeId;

    fn node(n: u8) -> NodeId {
        NodeId::new(n).unwrap()
    }

    fn bmi(v: &mut [u8], rec: usize, x: i32) {
        put32(v, 112 + 32 * rec + 20, x.to_be_bytes());
    }

    /// Small vector with node id, AL clean (0x80) and every index -1.
    fn attached(local: i32) -> Vec<u8> {
        let (_, mut v) = small();
        put32(&mut v, 56, [0, 0, 0, 0x80]);
        put32(&mut v, 92, local.to_be_bytes());
        for r in 0..32 {
            bmi(&mut v, r, -1);
        }
        v
    }

    fn st(local: u8, v: &[u8]) -> Result<AttachedStructure, StructureError> {
        check_attached_structure(
            &capacity_bound(PR, B, 2).unwrap(),
            node(local),
            B,
            B - 4096,
            v,
        )
    }

    #[test]
    fn local_and_peer_nodes_0_and_31() {
        let mut v = attached(0);
        bmi(&mut v, 31, 0);
        assert_eq!(st(0, &v).unwrap().geometry().effective_sectors(), 262_056);
        let mut v = attached(31);
        bmi(&mut v, 0, 1);
        assert!(st(31, &v).is_ok());
        assert_eq!(st(30, &v), Err(S::NodeId));
    }

    #[test]
    fn node_id_full_signed_width() {
        for x in [256, 0x0100_0000, -1, i32::MIN, i32::MAX, 32] {
            assert_eq!(st(0, &attached(x)), Err(S::NodeId), "{x}");
        }
        assert_eq!(st(31, &attached(31 + 256)), Err(S::NodeId));
        let mut v = attached(1);
        v[92..96].reverse();
        assert_eq!(st(1, &v), Err(S::NodeId));
    }

    #[test]
    fn al_clean_required_and_endian() {
        let mut v = attached(0);
        put32(&mut v, 56, [0xff, 0xff, 0xff, 0x7f]);
        assert_eq!(st(0, &v), Err(S::AlNotClean));
        let mut v = attached(0);
        v[56..60].reverse();
        assert_eq!(st(0, &v), Err(S::AlNotClean));
    }

    #[test]
    fn own_index_rejected() {
        for (local, idx) in [(0u8, 0), (31, 1), (5, 0)] {
            let mut v = attached(i32::from(local));
            bmi(&mut v, usize::from(local), idx);
            assert_eq!(st(local, &v), Err(S::LocalBitmapIndex), "{local}");
        }
    }

    #[test]
    fn sparse_assignments_and_unused_uuid() {
        let mut v = attached(7);
        bmi(&mut v, 3, 1);
        bmi(&mut v, 30, 0);
        // UUID in an unused slot is not examined.
        v[112 + 32 * 12..112 + 32 * 12 + 8].copy_from_slice(&[0xab; 8]);
        assert!(st(7, &v).is_ok());
        // Zero effective size does not change the outcome.
        v[0..8].copy_from_slice(&[0; 8]);
        assert_eq!(st(7, &v).unwrap().geometry().effective_sectors(), 0);
    }

    #[test]
    fn duplicate_and_out_of_range_rejected() {
        let mut v = attached(0);
        bmi(&mut v, 1, 1);
        bmi(&mut v, 31, 1);
        assert_eq!(st(0, &v), Err(S::BitmapIndexDuplicate));
        for x in [2, 31, 63, 64, 256, -2, i32::MIN, i32::MAX] {
            let mut v = attached(0);
            bmi(&mut v, 4, x);
            assert_eq!(st(0, &v), Err(S::BitmapIndexRange), "{x}");
        }
        let mut v = attached(0);
        bmi(&mut v, 4, 1);
        v[112 + 32 * 4 + 20..112 + 32 * 4 + 24].reverse();
        assert_eq!(st(0, &v), Err(S::BitmapIndexRange));
    }

    #[test]
    fn full_slots_unique_assignment() {
        let c = capacity_bound(PR, B_MAX, 31).unwrap();
        let ceiling = 1_124_834_754_916_352 / 512;
        let mut v = block(ceiling, 2_080_374_856, -2_080_374_848, 31);
        put32(&mut v, 56, [0, 0, 0, 0x80]);
        put32(&mut v, 92, 31i32.to_be_bytes());
        bmi(&mut v, 31, -1);
        for r in 0..31 {
            bmi(&mut v, r, 30 - r as i32);
        }
        let run = |v: &[u8]| check_attached_structure(&c, node(31), B_MAX, B_MAX - 4096, v);
        assert!(run(&v).is_ok());
        bmi(&mut v, 0, 31);
        assert_eq!(run(&v), Err(S::BitmapIndexRange));
    }

    #[test]
    fn geometry_errors_pass_through() {
        let v = attached(0);
        let c = capacity_bound(PR, B, 2).unwrap();
        assert_eq!(
            check_attached_structure(&c, node(0), B, B, &v),
            Err(S::Geometry(E::OffsetMismatch))
        );
        assert_eq!(
            check_attached_structure(&c, node(0), B, B - 4096, &v[..4095]),
            Err(S::Geometry(E::LengthMismatch))
        );
        let mut w = v.clone();
        put32(&mut w, 60, [0; 4]);
        assert_eq!(st(0, &w), Err(S::Geometry(E::Magic)));
        // Structural fields do not affect compare.
        assert_eq!(compare(&c, B, B - 4096, &v), check(&small().1));
    }

    use FreshError as F;

    /// Literal fresh create-md vector for the small bound.
    fn fresh() -> Vec<u8> {
        let mut v = block(0, 88, -80, 2);
        v[8..16].copy_from_slice(&[0, 0, 0, 0, 0, 0, 0, 4]);
        put32(&mut v, 56, [0, 0, 0, 0x80]);
        put32(&mut v, 72, [0, 0, 0x01, 0x01]);
        put32(&mut v, 92, [0xff; 4]);
        for r in 0..32 {
            bmi(&mut v, r, -1);
        }
        v
    }

    fn fr(v: &[u8]) -> Result<FreshStructure, FreshError> {
        check_fresh_structure(&capacity_bound(PR, B, 2).unwrap(), B, B - 4096, v)
    }

    #[test]
    fn fresh_control_matches() {
        assert!(fr(&fresh()).is_ok());
    }

    #[test]
    fn fresh_rejects_attached() {
        assert_eq!(fr(&attached(0)), Err(F::EffectiveSize));
        let mut v = attached(0);
        v[0..8].copy_from_slice(&[0; 8]);
        assert_eq!(fr(&v), Err(F::CurrentUuid));
        let mut v = fresh();
        put32(&mut v, 92, 0i32.to_be_bytes());
        assert_eq!(fr(&v), Err(F::NodeId));
        // The attached check refuses the fresh vector too.
        assert_eq!(st(0, &fresh()), Err(S::NodeId));
    }

    #[test]
    fn fresh_geometry_errors_pass_through() {
        let c = capacity_bound(PR, B, 2).unwrap();
        let v = fresh();
        assert_eq!(
            check_fresh_structure(&c, B + 4096, B - 4096, &v),
            Err(F::Geometry(E::BackingMismatch))
        );
        assert_eq!(
            check_fresh_structure(&c, B, B, &v),
            Err(F::Geometry(E::OffsetMismatch))
        );
        assert_eq!(
            check_fresh_structure(&c, B, B - 4096, &v[..4095]),
            Err(F::Geometry(E::LengthMismatch))
        );
        let mut w = v.clone();
        w.push(0);
        assert_eq!(
            check_fresh_structure(&c, B, B - 4096, &w),
            Err(F::Geometry(E::LengthMismatch))
        );
        let mut w = v.clone();
        put32(&mut w, 60, [0; 4]);
        assert_eq!(fr(&w), Err(F::Geometry(E::Magic)));
        assert_eq!(fr(&[0u8; 4096]), Err(F::Geometry(E::Magic)));
    }

    #[test]
    fn fresh_field_mutations() {
        let cases: [(usize, u8, FreshError); 18] = [
            (7, 1, F::EffectiveSize),
            (0, 0x80, F::Geometry(E::EffectiveSize)),
            (15, 5, F::CurrentUuid),
            (8, 0x80, F::CurrentUuid),
            (16, 1, F::Reserved),
            (55, 1, F::Reserved),
            (48, 1, F::Reserved), // device UUID
            (59, 0x81, F::Flags),
            (56, 0x01, F::Flags),
            (75, 0x00, F::AlExtents),
            (72, 0x01, F::AlExtents),
            (87, 1, F::PeerMaxBio),
            (92, 0x7f, F::NodeId),
            (104, 1, F::Padding),
            (111, 1, F::Padding),
            (112, 1, F::PeerRecord),
            (1136, 1, F::Trailer),
            (4095, 1, F::Trailer),
        ];
        for (off, val, err) in cases {
            let mut v = fresh();
            v[off] = val;
            assert_eq!(fr(&v), Err(err), "{off}");
        }
    }

    #[test]
    fn fresh_peer_records_every_byte() {
        for r in [0usize, 1, 17, 31] {
            for b in 0..32 {
                let mut v = fresh();
                let off = 112 + 32 * r + b;
                v[off] ^= 0x01;
                assert_eq!(fr(&v), Err(F::PeerRecord), "{r}/{b}");
            }
        }
        let mut v = fresh();
        bmi(&mut v, 31, 0);
        assert_eq!(fr(&v), Err(F::PeerRecord));
        // Last peer record ends at 1136; first trailer byte is separate.
        let mut v = fresh();
        v[1135] = 1;
        assert_eq!(fr(&v), Err(F::PeerRecord));
    }

    #[test]
    fn fresh_non_default_options_refused() {
        let mut v = fresh();
        put32(&mut v, 96, 2u32.to_be_bytes());
        assert_eq!(fr(&v), Err(F::Geometry(E::AlStripes)));
        let mut v = fresh();
        put32(&mut v, 84, 1_048_576u32.to_be_bytes());
        assert_eq!(fr(&v), Err(F::PeerMaxBio));
    }

    use LogError as L;

    /// Independent literal tail: eight literal AL transactions, then an
    /// attached-shape superblock with zero flags for `local`.
    fn tail(local: i32) -> Vec<u8> {
        let mut al = [0u8; 4096];
        al[0..4].copy_from_slice(&[0x69, 0xcb, 0x65, 0xa2]);
        al[8..12].copy_from_slice(&[0x70, 0x9c, 0xc6, 0x51]);
        al[12..14].copy_from_slice(&[0xff, 0xff]);
        let mut v = Vec::new();
        for _ in 0..8 {
            v.extend_from_slice(&al);
        }
        let mut sb = attached(local);
        put32(&mut sb, 56, [0; 4]);
        put32(&mut sb, 72, [0, 0, 0x04, 0xd5]);
        bmi(&mut sb, (1 - local) as usize, 0);
        v.extend_from_slice(&sb);
        v
    }

    const T: u64 = 36_864;

    fn lg(local: u8, v: &[u8]) -> Result<InitializedLog, LogError> {
        check_initialized_log(&capacity_bound(PR, B, 2).unwrap(), node(local), B, B - T, v)
    }

    #[test]
    fn log_both_sides_match() {
        assert_eq!(LOG_TAIL_BYTES, T);
        for local in [0u8, 1] {
            let v = tail(i32::from(local));
            let r = lg(local, &v).unwrap();
            assert_eq!(r.line(), "InitializedLog blocks=8 clean=false\n");
            // Opposite node may hold either in-range index.
            let mut w = v.clone();
            bmi(&mut w[32_768..], usize::from(1 - local), 1);
            assert!(lg(local, &w).is_ok());
            assert_eq!(lg(1 - local, &v), Err(L::NodeId));
        }
    }

    #[test]
    fn log_every_block_mutated() {
        for local in [0u8, 1] {
            for n in 0..8usize {
                for off in [0, 3, 4, 7, 8, 11, 12, 13, 14, 4095] {
                    let mut v = tail(i32::from(local));
                    v[n * 4096 + off] ^= 0x01;
                    assert_eq!(lg(local, &v), Err(L::Block(n as u8)), "{n}/{off}");
                }
            }
        }
    }

    #[test]
    fn log_superblock_mutations() {
        let s = 32_768;
        let cases: [(usize, [u8; 4], LogError); 10] = [
            (60, [0; 4], L::Geometry(E::Magic)),
            (92, (-1i32).to_be_bytes(), L::NodeId),
            (92, 2i32.to_be_bytes(), L::NodeId),
            (56, [0, 0, 0, 0x80], L::Flags), // AL clean
            (56, [0, 0, 0, 0x01], L::Flags),
            (56, 2u32.to_be_bytes(), L::Flags), // primary indicator
            (56, [0x80, 0, 0, 0], L::Flags),
            (72, 257u32.to_be_bytes(), L::AlExtents),
            (112 + 32 + 20, 2i32.to_be_bytes(), L::BitmapIndex),
            (112 + 32 + 20, (-1i32).to_be_bytes(), L::BitmapIndex),
        ];
        for (off, val, err) in cases {
            let mut v = tail(0);
            put32(&mut v[s..], off, val);
            assert_eq!(lg(0, &v), Err(err), "{off}");
        }
        for (rec, x) in [(0usize, 0), (0, 1), (2, 0), (31, 1)] {
            let mut v = tail(0);
            bmi(&mut v[s..], rec, x);
            assert_eq!(lg(0, &v), Err(L::BitmapIndex), "{rec}");
        }
    }

    #[test]
    fn log_length_offset_slots_local() {
        let v = tail(0);
        let c = capacity_bound(PR, B, 2).unwrap();
        assert_eq!(lg(0, &v[..v.len() - 1]), Err(L::Length));
        assert_eq!(lg(0, &v[4096..]), Err(L::Length));
        let mut w = v.clone();
        w.push(0);
        assert_eq!(lg(0, &w), Err(L::Length));
        for off in [B - 4096, B - T - 4096, 0, B] {
            assert_eq!(
                check_initialized_log(&c, node(0), B, off, &v),
                Err(L::Offset)
            );
        }
        assert_eq!(
            check_initialized_log(&c, node(0), B + 4096, B - T, &v),
            Err(L::Offset)
        );
        assert_eq!(
            check_initialized_log(&c, node(0), B + 4096, B + 4096 - T, &v),
            Err(L::Geometry(E::BackingMismatch))
        );
        let c3 = capacity_bound(PR, B, 3).unwrap();
        assert_eq!(
            check_initialized_log(&c3, node(0), B, B - T, &v),
            Err(L::Slots)
        );
        assert_eq!(lg(2, &v), Err(L::Local));
    }

    #[test]
    fn log_does_not_change_attached_priority() {
        let v = tail(0);
        // Zero flags: the attached check still reports AlNotClean.
        assert_eq!(st(0, &v[32_768..]), Err(S::AlNotClean));
        assert_eq!(fr(&v[32_768..]), Err(F::EffectiveSize));
    }
}
