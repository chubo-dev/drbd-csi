//! Pure check of one paired `STATUSTYPE_TABLE` and `STATUSTYPE_INFO` sample
//! of a single thin pool against one independent set of pins.
//!
//! [`check`] derives both [`frame::Expected`] values from [`Pins`], decodes
//! each frame with [`frame::decode`], decodes the table with
//! [`table::decode`] and the info payload with [`PoolGeometry::status`]. The
//! pinned target length is the one expected value for both frames and the
//! table. The pool, metadata and data device numbers must be distinct, and
//! the reported metadata capacity must equal the separately verified size.
//!
//! Supported metadata capacities are a conservative subset: nonzero whole
//! 4096-byte blocks within the dm-thin status limit. Other sizes are refused,
//! never rounded, clamped or treated as auto-grown.
//!
//! # Caller obligations
//!
//! - Pin the pool identity, pool device number, table geometry and metadata
//!   capacity freshly and independently of these replies, from verified
//!   backing devices, before collection.
//! - Hold continuous exclusion of table loads, renames, removal, resizes and
//!   device replacement from before collection until the last use of the
//!   result. Matching transaction IDs, low-water thresholds, UUIDs, device
//!   numbers or two equal reads do not establish exclusion.
//! - Supply only the used prefixes of successful, untruncated replies.
//! - Timestamp the sample at collection start with a monotonic clock and
//!   pass that to [`Sample::observation`].
//! - The metadata budget passed to [`Sample::demand`] is a separate per-LV
//!   charge, unrelated to the pool metadata capacity pinned here.
//! - On any error, invalidate the pool observation (see
//!   [`super::PoolModel::invalidate`]) and stop. Invalidation keeps held
//!   charges. Errors carry no input content.
//! - This check performs no I/O and alone cannot authorize admission.

use super::frame::{self, FrameError, Query};
use super::status::{MAX_META_BLOCKS, META_BLOCK_BYTES, PoolStatus, StatusError};
use super::table::{self, DevNum, PoolGeometry, TableError};
use super::{Demand, Millis, PoolObservation};
use crate::lv::sizing::LvSize;
use crate::lvs::PoolIdentity;

/// Independent pins shared by both replies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pins<'a> {
    /// Validated pool identity.
    pub identity: PoolIdentity<'a>,
    /// Pool (`-tpool` mapping) device number.
    pub pool: DevNum,
    /// Pinned table geometry, including the one target length.
    pub table: table::Expected,
    /// Separately verified metadata device capacity in bytes.
    pub meta_bytes: u64,
}

/// Reason a sample is unusable. Carries no input content.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SampleError {
    /// Pool, metadata and data device numbers are not distinct.
    DeviceAlias,
    /// Pinned metadata capacity outside the supported subset.
    MetaCapacity,
    /// Table reply framing refused.
    TableFrame(FrameError),
    /// Info reply framing refused.
    InfoFrame(FrameError),
    /// Table payload refused.
    Table(TableError),
    /// Info payload refused.
    Status(StatusError),
    /// Reported metadata capacity differs from the pinned capacity.
    MetaMismatch,
}

/// Checked sample. Only obtainable from [`check`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sample<'a> {
    identity: PoolIdentity<'a>,
    pool: DevNum,
    geometry: PoolGeometry,
    status: PoolStatus,
}

impl<'a> Sample<'a> {
    /// Retained pool identity pin.
    pub fn identity(&self) -> PoolIdentity<'a> {
        self.identity
    }
    /// Retained pool device pin.
    pub fn pool(&self) -> DevNum {
        self.pool
    }
    /// Checked table geometry.
    pub fn geometry(&self) -> PoolGeometry {
        self.geometry
    }
    /// Observation stamped with the caller's monotonic collection start.
    pub fn observation(&self, collection_start: Millis) -> PoolObservation {
        self.status.observation(collection_start)
    }
    /// Full-copy demand for `lv` using the same geometry. `meta_bytes` is
    /// the separate per-LV metadata budget.
    pub fn demand(&self, lv: &LvSize, meta_bytes: u64) -> Result<Demand, TableError> {
        self.geometry.demand(lv, meta_bytes)
    }
}

fn supported_meta(bytes: u64) -> bool {
    bytes != 0
        && bytes.is_multiple_of(META_BLOCK_BYTES)
        && bytes / META_BLOCK_BYTES <= MAX_META_BLOCKS
}

/// Check one paired sample. `table_raw` and `info_raw` are the used prefixes
/// of the successful `STATUSTYPE_TABLE` and `STATUSTYPE_INFO` replies.
pub fn check<'a>(
    pins: &Pins<'a>,
    table_raw: &[u8],
    info_raw: &[u8],
) -> Result<Sample<'a>, SampleError> {
    let t = &pins.table;
    if pins.pool == t.metadata || pins.pool == t.data || t.metadata == t.data {
        return Err(SampleError::DeviceAlias);
    }
    if !supported_meta(pins.meta_bytes) {
        return Err(SampleError::MetaCapacity);
    }
    let expected = |query| frame::Expected {
        query,
        dev: pins.pool,
        identity: pins.identity,
        target_sectors: t.target_sectors,
    };
    let table_payload =
        frame::decode(table_raw, &expected(Query::Table)).map_err(SampleError::TableFrame)?;
    let info_payload =
        frame::decode(info_raw, &expected(Query::Info)).map_err(SampleError::InfoFrame)?;
    let geometry = table::decode(table_payload, t, t.target_sectors).map_err(SampleError::Table)?;
    let status = geometry.status(info_payload).map_err(SampleError::Status)?;
    if status.meta_total != pins.meta_bytes {
        return Err(SampleError::MetaMismatch);
    }
    Ok(Sample {
        identity: pins.identity,
        pool: pins.pool,
        geometry,
        status,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lv::sizing::lv_size;
    use crate::metadata::sizing::Profile;

    const MIB: u64 = 1 << 20;
    const CHUNK: u64 = 64 << 10;
    const SECTORS: u64 = 2_097_152;
    const META: u64 = 2048 * 4096;
    const ID: PoolIdentity<'static> = PoolIdentity {
        vg_name: "vg0",
        vg_uuid: "AbCdEf-1234-5678-9012-3456-7890-abcdef",
        lv_name: "pool0",
        lv_uuid: "ZyXwVu-1234-5678-9012-3456-7890-zyxwvu",
    };
    const UUID: &str = "LVM-AbCdEf12345678901234567890abcdefZyXwVu12345678901234567890zyxwvu-tpool";
    const TABLE: &str = "253:0 253:1 128 0 1 error_if_no_space ";
    const INFO: &str = "1 21/2048 4/16384 - rw discard_passdown error_if_no_space - 512 ";

    fn d(ma: u32, mi: u32) -> DevNum {
        DevNum::new(ma, mi).unwrap()
    }

    fn pins() -> Pins<'static> {
        Pins {
            identity: ID,
            pool: d(253, 2),
            table: table::Expected {
                metadata: d(253, 0),
                data: d(253, 1),
                chunk_bytes: CHUNK,
                target_sectors: SECTORS,
            },
            meta_bytes: META,
        }
    }

    fn put(b: &mut [u8], off: usize, v: &[u8]) {
        b[off..off + v.len()].copy_from_slice(v);
    }

    /// Build a reply with Linux v6.18 layout (see [`frame`]).
    fn reply(flags: u32, dev: DevNum, sectors: u64, payload: &str) -> Vec<u8> {
        let h = frame::HEADER_LEN;
        let mut b = vec![0u8; h + frame::SPEC_LEN];
        b.extend_from_slice(payload.as_bytes());
        b.push(0);
        let len = b.len() as u32;
        for (off, v) in [(0, 4), (4, 50), (8, 0), (12, len), (16, h as u32), (20, 1)] {
            put(&mut b, off, &u32::to_ne_bytes(v));
        }
        put(&mut b, 28, &flags.to_ne_bytes());
        let (ma, mi) = (u64::from(dev.major()), u64::from(dev.minor()));
        let enc = (mi & 0xff) | (ma << 8) | ((mi & !0xff) << 12);
        put(&mut b, 40, &enc.to_ne_bytes());
        put(&mut b, 176, UUID.as_bytes());
        put(&mut b, h + 8, &sectors.to_ne_bytes());
        put(&mut b, h + 20, &((len - h as u32 + 7) & !7).to_ne_bytes());
        put(&mut b, h + 24, b"thin-pool");
        b
    }

    const T: u32 = 0x30;
    const I: u32 = 0x20;

    fn table_reply(payload: &str) -> Vec<u8> {
        reply(T, d(253, 2), SECTORS, payload)
    }
    fn info_reply(payload: &str) -> Vec<u8> {
        reply(I, d(253, 2), SECTORS, payload)
    }

    #[test]
    fn good_sample() {
        let s = check(&pins(), &table_reply(TABLE), &info_reply(INFO)).unwrap();
        assert_eq!((s.identity(), s.pool()), (ID, d(253, 2)));
        assert_eq!(s.geometry().chunk_bytes(), CHUNK);
        let o = s.observation(42);
        assert_eq!(o.observed_at, 42);
        assert_eq!((o.meta_total, o.meta_used), (META, 21 * 4096));
        assert_eq!((o.data_total, o.data_used), (16384 * CHUNK, 4 * CHUNK));
        let lv = lv_size(Profile::Drbd934FlexInternalV09, 132 * MIB, 4 * MIB, CHUNK).unwrap();
        let want = s.geometry().demand(&lv, MIB);
        assert!(want.is_ok());
        assert_eq!(s.demand(&lv, MIB), want);
        let other = lv_size(
            Profile::Drbd934FlexInternalV09,
            132 * MIB,
            4 * MIB,
            2 * CHUNK,
        );
        assert_eq!(
            s.demand(&other.unwrap(), MIB),
            Err(TableError::ChunkMismatch)
        );
        assert_eq!(s.demand(&lv, 0), Err(TableError::ZeroBudget));
    }

    #[test]
    fn frame_substitutions() {
        use FrameError as F;
        use SampleError as E;
        let (t, i) = (table_reply(TABLE), info_reply(INFO));
        let p = pins();
        assert_eq!(check(&p, &i, &i), Err(E::TableFrame(F::Flags)));
        assert_eq!(check(&p, &t, &t), Err(E::InfoFrame(F::Flags)));
        assert_eq!(check(&p, &i, &t), Err(E::TableFrame(F::Flags)));
        let other = reply(T, d(253, 3), SECTORS, TABLE);
        assert_eq!(check(&p, &other, &i), Err(E::TableFrame(F::Device)));
        let other = reply(I, d(253, 3), SECTORS, INFO);
        assert_eq!(check(&p, &t, &other), Err(E::InfoFrame(F::Device)));
        let uuid = Pins {
            identity: PoolIdentity {
                lv_uuid: "ZyXwVu-1234-5678-9012-3456-7890-zyxwvv",
                ..ID
            },
            ..p
        };
        assert_eq!(check(&uuid, &t, &i), Err(E::TableFrame(F::Uuid)));
        // Stale length in either frame or in the pins.
        let stale = reply(I, d(253, 2), SECTORS - 128, INFO);
        assert_eq!(check(&p, &t, &stale), Err(E::InfoFrame(F::Target)));
        let stale = reply(T, d(253, 2), SECTORS + 128, TABLE);
        assert_eq!(check(&p, &stale, &i), Err(E::TableFrame(F::Target)));
        let mut short = p;
        short.table.target_sectors -= 128;
        assert_eq!(check(&short, &t, &i), Err(E::TableFrame(F::Target)));
        let mut cut = t.clone();
        cut.pop();
        assert_eq!(check(&p, &cut, &i), Err(E::TableFrame(F::Layout)));
    }

    #[test]
    fn device_aliases_refused() {
        let mut p = pins();
        p.pool = p.table.metadata;
        let (t, i) = (table_reply(TABLE), info_reply(INFO));
        assert_eq!(check(&p, &t, &i), Err(SampleError::DeviceAlias));
        p.pool = p.table.data;
        assert_eq!(check(&p, &t, &i), Err(SampleError::DeviceAlias));
        let mut p = pins();
        p.table.data = p.table.metadata;
        assert_eq!(check(&p, &t, &i), Err(SampleError::DeviceAlias));
        // Table pointing at other backing devices.
        let swapped = table_reply("253:1 253:0 128 0 1 error_if_no_space ");
        assert_eq!(
            check(&pins(), &swapped, &i),
            Err(SampleError::Table(TableError::Mismatch))
        );
    }

    #[test]
    fn chunk_substitution_refused() {
        let i = info_reply(INFO);
        let t = table_reply("253:0 253:1 256 0 1 error_if_no_space ");
        assert_eq!(
            check(&pins(), &t, &i),
            Err(SampleError::Table(TableError::Mismatch))
        );
        let mut p = pins();
        p.table.chunk_bytes = 2 * CHUNK;
        let t = table_reply("253:0 253:1 256 0 1 error_if_no_space ");
        // Data total still reports 64 KiB chunks.
        assert_eq!(
            check(&p, &t, &i),
            Err(SampleError::Status(StatusError::Geometry))
        );
    }

    #[test]
    fn metadata_capacity() {
        let (t, i) = (table_reply(TABLE), info_reply(INFO));
        for bytes in [META - 4096, META + 4096] {
            let p = Pins {
                meta_bytes: bytes,
                ..pins()
            };
            assert_eq!(check(&p, &t, &i), Err(SampleError::MetaMismatch));
        }
        let over = (MAX_META_BLOCKS + 1) * 4096;
        for bytes in [0, 1, META - 1, META + 512, over, u64::MAX] {
            let p = Pins {
                meta_bytes: bytes,
                ..pins()
            };
            assert_eq!(check(&p, &t, &i), Err(SampleError::MetaCapacity), "{bytes}");
        }
        let max = MAX_META_BLOCKS * 4096;
        let i = info_reply(&INFO.replace("21/2048", &format!("21/{MAX_META_BLOCKS}")));
        let p = Pins {
            meta_bytes: max,
            ..pins()
        };
        assert_eq!(check(&p, &t, &i).unwrap().observation(0).meta_total, max);
    }

    #[test]
    fn impossible_and_unhealthy_info_refused() {
        use StatusError as S;
        let t = table_reply(TABLE);
        for (info, err) in [
            (INFO.replace("4/16384", "4/16385"), S::Geometry),
            (INFO.replace("21/2048", "2049/2048"), S::Overfull),
            (INFO.replace("21/2048", "0/0"), S::ZeroTotal),
            (INFO.replace(" - 512", " needs_check 512"), S::NeedsCheck),
            (INFO.replace(" rw ", " ro "), S::NotWritable),
            (INFO.replace("16384 - ", "16384 5 "), S::HeldRoot),
            ("Fail ".to_string(), S::Failed),
            ("Error ".to_string(), S::Error),
        ] {
            assert_eq!(
                check(&pins(), &t, &info_reply(&info)),
                Err(SampleError::Status(err)),
                "{info:?}"
            );
        }
        let ro = table_reply("253:0 253:1 128 0 1 read_only ");
        assert_eq!(
            check(&pins(), &ro, &info_reply(INFO)),
            Err(SampleError::Table(TableError::ReadOnly))
        );
    }
}
