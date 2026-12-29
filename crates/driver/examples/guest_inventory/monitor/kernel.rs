//! Read-only kernel pressure vetoes. CreateGuard pins each side of
//! creation, NextGuard pins two-charge admission probes, and ActiveGuard
//! pins the hidden target. The following alias lookup is for monitor-pool.
//!
//! Under the exclusive fixed 64 KiB-chunk fixture only: one bounded
//! `/sbin/dmsetup status --noflush -j MAJ -m MIN`, bracketed by two
//! identity reads of the `-tpool` mapping (sysfs `dev`, `dm/name`,
//! `dm/uuid`, positive `size`) that must agree exactly. The block identity
//! comes from `/dev/mapper/csilab-pool` when present, otherwise from a
//! bounded search of `/sys/block/dm-*` requiring one unique name match,
//! since hidden pool nodes may be absent. The single status line is decoded
//! with `drbd_csi::pool::status::decode` at 65536-byte chunks. Full data or
//! metadata, any unhealthy or unknown state, drift or command failure is an
//! error, and so is remaining kernel space short of the single monitor
//! charge plus reserves on that same read. This only vetoes; it never relaxes `lvs`, grants admission or
//! infers production geometry. No retry. Errors carry no identifiers.

use drbd_csi::pool::status::{PoolStatus, decode};
use std::io::Read;
use std::os::unix::fs::{FileTypeExt, MetadataExt};

pub const NAME: &str = "csilab-pool";
const MAPPER: &str = "/dev/mapper/csilab-pool";
pub const CHUNK_BYTES: u64 = 64 << 10;
const SYSFS_LIMIT: u64 = 4096;
const MAX_DM_ENTRIES: usize = 4096;

/// Injected reads. The real one touches only sysfs, `/dev/mapper` metadata
/// and the bounded `dmsetup` runner.
pub trait Io {
    /// Rdev of the mapper node; `Ok(None)` iff it does not exist.
    fn mapper_rdev(&mut self) -> Result<Option<u64>, String>;
    /// Bounded list of `/sys/block` entries.
    fn block_names(&mut self) -> Result<Vec<String>, String>;
    /// Bounded read of one sysfs file.
    fn sysfs(&mut self, path: &str) -> Result<Vec<u8>, String>;
    /// One fixed dmsetup invocation.
    fn dmsetup(&mut self, args: &[&str]) -> Result<Vec<u8>, String>;
}

pub struct Real;

impl Io for Real {
    fn mapper_rdev(&mut self) -> Result<Option<u64>, String> {
        match std::fs::metadata(MAPPER) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                match std::fs::symlink_metadata(MAPPER) {
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
                    _ => Err("unresolved pool mapping".into()),
                }
            }
            Err(_) => Err("cannot stat pool mapping".into()),
            Ok(m) if m.file_type().is_block_device() && m.rdev() != 0 => Ok(Some(m.rdev())),
            Ok(_) => Err("pool mapping is not a block device".into()),
        }
    }
    fn block_names(&mut self) -> Result<Vec<String>, String> {
        let mut out = Vec::new();
        for e in std::fs::read_dir("/sys/block").map_err(|_| "cannot read /sys/block")? {
            if out.len() >= MAX_DM_ENTRIES {
                return Err("too many block devices".into());
            }
            let n = e
                .ok()
                .and_then(|e| e.file_name().into_string().ok())
                .ok_or("unreadable sysfs entry")?;
            out.push(n);
        }
        Ok(out)
    }
    fn sysfs(&mut self, path: &str) -> Result<Vec<u8>, String> {
        let f = std::fs::File::open(path).map_err(|_| "cannot read sysfs")?;
        let mut buf = Vec::new();
        f.take(SYSFS_LIMIT + 1)
            .read_to_end(&mut buf)
            .map_err(|_| "cannot read sysfs")?;
        if buf.len() as u64 > SYSFS_LIMIT {
            return Err("sysfs file too large".into());
        }
        Ok(buf)
    }
    fn dmsetup(&mut self, args: &[&str]) -> Result<Vec<u8>, String> {
        crate::users::dmsetup(args)
    }
}

/// `LVM-` + unhyphenated VG and pool UUIDs + `-tpool`.
pub fn expected_uuid(vg_uuid: &str, pool_uuid: &str) -> String {
    let strip = |s: &str| s.chars().filter(|&c| c != '-').collect::<String>();
    format!("LVM-{}{}-tpool", strip(vg_uuid), strip(pool_uuid))
}

/// Linux `dev_t` encoding as in glibc and musl.
fn split(dev: u64) -> (u32, u32) {
    let maj = ((dev >> 32) & 0xffff_f000) | ((dev >> 8) & 0xfff);
    let min = ((dev >> 12) & 0xffff_ff00) | (dev & 0xff);
    (maj as u32, min as u32)
}

/// Canonical positive decimal `u64` followed by exactly one LF.
fn positive_line(b: &[u8]) -> Option<u64> {
    let d = b.strip_suffix(b"\n")?;
    if d.is_empty() || d[0] == b'0' {
        return None;
    }
    d.iter().try_fold(0u64, |n, &c| {
        c.is_ascii_digit().then_some(())?;
        n.checked_mul(10)?.checked_add(u64::from(c - b'0'))
    })
}

/// Canonical decimal `u32`: digits only, no leading zero unless `0`.
fn canonical_u32(x: &str) -> Option<u32> {
    let digits = !x.is_empty() && x.bytes().all(|c| c.is_ascii_digit());
    if !digits || (x.len() > 1 && x.starts_with('0')) {
        return None;
    }
    x.parse::<u32>().ok()
}

/// Canonical `MAJ:MIN` followed by exactly one LF: `(text, minor)`.
fn parse_dev(b: &[u8]) -> Option<(String, u32)> {
    let s = std::str::from_utf8(b).ok()?.strip_suffix('\n')?;
    let (a, m) = s.split_once(':')?;
    canonical_u32(a)?;
    let minor = canonical_u32(m)?;
    Some((s.to_owned(), minor))
}

/// `(MAJ:MIN text, size in sectors)` of the verified `-tpool` mapping.
fn identity(io: &mut impl Io, uuid: &str) -> Result<(String, u64), String> {
    let mapper = io.mapper_rdev()?;
    let base = match mapper {
        Some(rdev) => {
            let (maj, min) = split(rdev);
            format!("/sys/dev/block/{maj}:{min}")
        }
        None => {
            let want = format!("{NAME}\n");
            let mut hit = None;
            for n in io.block_names()? {
                if !n.starts_with("dm-") || n.contains('/') {
                    continue;
                }
                let p = format!("/sys/block/{n}");
                if io.sysfs(&format!("{p}/dm/name"))? == want.as_bytes() {
                    if hit.is_some() {
                        return Err("pool mapping not unique".into());
                    }
                    hit = Some(p);
                }
            }
            hit.ok_or("pool mapping not found")?
        }
    };
    let (dev, _) =
        parse_dev(&io.sysfs(&format!("{base}/dev"))?).ok_or("malformed pool sysfs dev")?;
    if let Some(rdev) = mapper {
        let (maj, min) = split(rdev);
        if dev != format!("{maj}:{min}") {
            return Err("pool sysfs dev mismatch".into());
        }
    }
    if io.sysfs(&format!("{base}/dm/name"))? != format!("{NAME}\n").as_bytes() {
        return Err("pool mapping name mismatch".into());
    }
    if io.sysfs(&format!("{base}/dm/uuid"))? != format!("{uuid}\n").as_bytes() {
        return Err("pool mapping uuid mismatch".into());
    }
    let size = positive_line(&io.sysfs(&format!("{base}/size"))?).ok_or("bad pool size")?;
    Ok((dev, size))
}

/// Single `0 SECTORS thin-pool PAYLOAD` line ending in one LF. dmsetup may
/// keep or strip the payload's single trailing space; only that is
/// normalized before decoding.
fn parse_line(raw: &[u8], sectors: u64) -> Result<PoolStatus, String> {
    let payload = frame(raw, sectors)?;
    decode(&payload, CHUNK_BYTES, sectors).map_err(|e| format!("pool status: {e:?}"))
}

/// The common dmsetup line framing of [`parse_line`]: the payload with its
/// single trailing space restored, undecoded.
fn frame(raw: &[u8], sectors: u64) -> Result<String, String> {
    let bad = || String::from("malformed pool status");
    let line = raw.strip_suffix(b"\n").ok_or_else(bad)?;
    if line.contains(&b'\n') {
        return Err(bad());
    }
    let line = std::str::from_utf8(line).map_err(|_| bad())?;
    let payload = line
        .strip_prefix(&format!("0 {sectors} thin-pool "))
        .ok_or_else(bad)?;
    Ok(if payload.ends_with(' ') {
        payload.to_owned()
    } else {
        format!("{payload} ")
    })
}

/// `inspect-read-only-full` read, diagnostic only: one unpinned
/// [`next_read_named`] requiring [`ACTIVE_NAME`] on both sides of the one
/// status read (no fallback, alias never read), the common [`frame`], then
/// [`drbd_csi::pool::status::read_only_meta_full`] at the verified size.
/// `Ok(true)` only for strict `ro` with zero reported free metadata and
/// data room. That is consistent with, but does not prove,
/// `PM_OUT_OF_METADATA_SPACE`; it grants nothing. No pin, retry or admission.
pub fn read_only_meta_full_with(
    io: &mut impl Io,
    vg_uuid: &str,
    pool_uuid: &str,
) -> Result<bool, String> {
    let (raw, id) = next_read_named(io, vg_uuid, pool_uuid, Some(ACTIVE_NAME), None)?;
    let payload = frame(&raw, id.size)?;
    Ok(drbd_csi::pool::status::read_only_meta_full(
        &payload,
        CHUNK_BYTES,
        id.size,
    ))
}

pub fn read_only_meta_full(vg_uuid: &str, pool_uuid: &str) -> Result<bool, String> {
    read_only_meta_full_with(&mut Real, vg_uuid, pool_uuid)
}

/// Unpinned test-only reference for one [`InactiveGuard`] check: identity,
/// one status read, identity again; then decode and veto. The same decoded
/// status must then independently cover the single monitor charge:
/// `create::LV_BYTES + POLICY.data_reserve` data and
/// `create::META_CHARGE + POLICY.meta_reserve` metadata in exact bytes
/// (the kernel metadata used count already includes its reserve, so the
/// reserve is counted once). Equality passes. No further read, no retry.
#[cfg(test)]
pub fn check_with(io: &mut impl Io, vg_uuid: &str, pool_uuid: &str) -> Result<(), String> {
    InactiveGuard::default()
        .status_with(io, vg_uuid, pool_uuid)
        .map(|_| ())
}

/// Target pinned by the first successful inactive guard of an invocation:
/// verified `(MAJ:MIN, sectors)` under the expected DM UUID and decoded
/// totals in bytes.
#[derive(Debug, PartialEq)]
struct InactivePin {
    uuid: String,
    id: (String, u64),
    data_total: u64,
    meta_total: u64,
}

/// Invocation-local `monitor-pool` veto state, analogous to
/// [`ActiveGuard`] but over the strict `csilab-pool` alias resolver. The
/// first fully successful check pins the verified identity (expected DM
/// UUID, `MAJ:MIN`, sector count) and decoded `data_total`/`meta_total`;
/// every later check must match exactly. Identity drift (same UUID on
/// another device, changed sectors) is refused before any status is issued;
/// geometry drift (even growth, even with headroom) after decode, before
/// the cover. Used counters may vary. Never reset; recovery (for example
/// after a pool extension) is by a fresh invocation only. This cannot
/// detect a swap and restoration between observations and never grants
/// admission.
#[derive(Debug, Default)]
pub struct InactiveGuard {
    pinned: Option<InactivePin>,
}

impl InactiveGuard {
    /// One guarded read: identity, one status read, identity again, decode,
    /// full/health veto, pinned geometry, single-charge cover. Returns the
    /// decoded status only after all pass. No further read, no retry.
    pub(crate) fn status_with(
        &mut self,
        io: &mut impl Io,
        vg_uuid: &str,
        pool_uuid: &str,
    ) -> Result<PoolStatus, String> {
        let uuid = expected_uuid(vg_uuid, pool_uuid);
        let pin = self.pinned.as_ref().map(|p| (p.uuid.as_str(), &p.id));
        let (s, before) = inactive_read(io, &uuid, pin)?;
        full(&s)?;
        if let Some(p) = &self.pinned
            && (p.meta_total != s.meta_total || p.data_total != s.data_total)
        {
            return Err(ACTIVE_DRIFT.into());
        }
        use crate::create::{LV_BYTES, META_CHARGE, POLICY};
        covers(
            &s,
            LV_BYTES,
            POLICY.data_reserve,
            META_CHARGE,
            POLICY.meta_reserve,
        )?;
        if self.pinned.is_none() {
            self.pinned = Some(InactivePin {
                uuid,
                id: before,
                data_total: s.data_total,
                meta_total: s.meta_total,
            });
        }
        Ok(s)
    }
}

/// The one strict `monitor-pool` read shared by [`InactiveGuard`] and
/// [`inspect_with`]: identity, optional pin check (before any status is
/// issued), one status read by device number, identity again, then
/// [`parse_line`]. Errors keep that order. No veto, no retry.
fn inactive_read(
    io: &mut impl Io,
    uuid: &str,
    pin: Option<(&str, &(String, u64))>,
) -> Result<(PoolStatus, (String, u64)), String> {
    let before = identity(io, uuid)?;
    if pin.is_some_and(|(u, id)| u != uuid || *id != before) {
        return Err(ACTIVE_DRIFT.into());
    }
    let (major, minor) = before.0.split_once(':').ok_or("missing device number")?;
    let raw = io.dmsetup(&["status", "--noflush", "-j", major, "-m", minor])?;
    if identity(io, uuid).map_err(|_| String::from("pool mapping changed"))? != before {
        return Err("pool mapping changed during observation".into());
    }
    let s = parse_line(&raw, before.1)?;
    Ok((s, before))
}

/// Kernel pressure classification of one healthy decoded status, in the
/// guard's own veto order. `Covered` is hypothetical kernel-only headroom
/// for the single monitor charge; it never grants admission.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pressure {
    DataFull,
    MetaFull,
    DataShort,
    MetaShort,
    Covered,
}

impl Pressure {
    pub fn label(self) -> &'static str {
        match self {
            Pressure::DataFull => "DataFull",
            Pressure::MetaFull => "MetaFull",
            Pressure::DataShort => "DataShort",
            Pressure::MetaShort => "MetaShort",
            Pressure::Covered => "Covered",
        }
    }
}

/// Test reference for the inactive `inspect-pressure` read: a fresh
/// unpinned [`inactive_read`], then [`classify`]. Any other error
/// (malformed, unhealthy, identity, command, overflow, invalid accounting)
/// returns `Err` and no state. No retry, no `lvs`.
#[cfg(test)]
pub fn inspect_with(
    io: &mut impl Io,
    vg_uuid: &str,
    pool_uuid: &str,
) -> Result<(PoolStatus, Pressure), String> {
    inspect_layout_with(super::Mode::Inactive, io, vg_uuid, pool_uuid)
}

/// `inspect-pressure` / `inspect-pressure-active` read under the explicit
/// caller-chosen layout; nothing is inferred and there is no fallback.
///
/// - [`super::Mode::Inactive`]: a fresh unpinned [`inactive_read`] through
///   the strict `csilab-pool` resolver.
/// - [`super::Mode::Active`]: one unpinned [`next_read_named`] requiring the
///   unique exact `-tpool` UUID to be named [`ACTIVE_NAME`] on both sides of
///   the one status read (the alias is never read), then the same strict
///   single-line [`parse_line`] as [`ActiveGuard`] at the returned size.
///   On Alpine the alias becomes linear as soon as one thin LV exists, even
///   inactive, so this is the layout to name then.
///
/// Both feed the one [`classify`]. Any identity, layout, command, decode or
/// health error returns `Err` with at most one status read, none when the
/// first identity fails. No `lvs`, writes, pin, retry or admission.
pub fn inspect_layout_with(
    mode: super::Mode,
    io: &mut impl Io,
    vg_uuid: &str,
    pool_uuid: &str,
) -> Result<(PoolStatus, Pressure), String> {
    let s = match mode {
        super::Mode::Inactive => {
            let uuid = expected_uuid(vg_uuid, pool_uuid);
            inactive_read(io, &uuid, None)?.0
        }
        super::Mode::Active => {
            let (raw, id) = next_read_named(io, vg_uuid, pool_uuid, Some(ACTIVE_NAME), None)?;
            parse_line(&raw, id.size)?
        }
    };
    let state = classify(&s)?;
    Ok((s, state))
}

/// The one pressure classifier: [`full`] then single-charge [`covers`],
/// exactly as the guards order them, mapped to a state instead of refusing.
fn classify(s: &PoolStatus) -> Result<Pressure, String> {
    let state = match full(s) {
        Err(e) if e == DATA_FULL => Pressure::DataFull,
        Err(e) if e == META_FULL => Pressure::MetaFull,
        Err(e) => return Err(e),
        Ok(()) => {
            use crate::create::{LV_BYTES, META_CHARGE, POLICY};
            match covers(
                s,
                LV_BYTES,
                POLICY.data_reserve,
                META_CHARGE,
                POLICY.meta_reserve,
            ) {
                Ok(()) => Pressure::Covered,
                Err(e) if e == DATA_SHORT => Pressure::DataShort,
                Err(e) if e == META_SHORT => Pressure::MetaShort,
                Err(e) => return Err(e),
            }
        }
    };
    Ok(state)
}

pub fn inspect(
    mode: super::Mode,
    vg_uuid: &str,
    pool_uuid: &str,
) -> Result<(PoolStatus, Pressure), String> {
    inspect_layout_with(mode, &mut Real, vg_uuid, pool_uuid)
}

pub const DATA_SHORT: &str = "kernel pool data cannot cover outstanding charge";
pub const META_SHORT: &str = "kernel pool metadata cannot cover outstanding charge";
pub const DATA_FULL: &str = "kernel pool data full";
pub const META_FULL: &str = "kernel pool metadata full";

/// Refuse full data, then full metadata.
fn full(s: &PoolStatus) -> Result<(), String> {
    if s.data_used >= s.data_total {
        return Err(DATA_FULL.into());
    }
    if s.meta_used >= s.meta_total {
        return Err(META_FULL.into());
    }
    Ok(())
}

/// Decode one status line and refuse full data or metadata.
fn veto(raw: &[u8], sectors: u64) -> Result<PoolStatus, String> {
    let s = parse_line(raw, sectors)?;
    full(&s)?;
    Ok(s)
}

/// Names the `-tpool` UUID may carry on the post-reboot `*-next` paths:
/// the pool itself when no thin is active, or the hidden `-tpool` layer
/// under a linear `csilab-pool` alias while a thin (the trial) is active.
const NEXT_NAMES: [&str; 2] = ["csilab-pool\n", "csilab-pool-tpool\n"];

/// Identity of the unique `/sys/block/dm-N` carrying the exact UUID.
#[derive(Debug, PartialEq)]
struct NextIdentity {
    name: String,
    dev: String,
    size: u64,
}

/// `*-next` identity: a bounded scan of `/sys/block` (the mapper node is
/// ignored, since it may be a linear alias). Every `dm-*` entry must be a
/// canonical `dm-N` whose `dm/uuid` is readable; exactly one may equal the
/// expected UUID, whatever its name. That entry's `dev` must be canonical
/// with minor `N`, its name one of [`NEXT_NAMES`], its UUID unchanged on
/// reread and its size positive.
fn next_identity(io: &mut impl Io, uuid: &str) -> Result<NextIdentity, String> {
    let want = format!("{uuid}\n");
    let names = io.block_names()?;
    if names.len() > MAX_DM_ENTRIES {
        return Err("too many block devices".into());
    }
    let mut hit = None;
    for n in &names {
        let Some(rest) = n.strip_prefix("dm-") else {
            continue;
        };
        let idx = canonical_u32(rest).ok_or("non-canonical mapping entry")?;
        let base = format!("/sys/block/dm-{idx}");
        if io.sysfs(&format!("{base}/dm/uuid"))? == want.as_bytes() {
            if hit.is_some() {
                return Err("pool mapping uuid not unique".into());
            }
            hit = Some((base, idx));
        }
    }
    let (base, idx) = hit.ok_or("pool mapping not found")?;
    let (dev, minor) =
        parse_dev(&io.sysfs(&format!("{base}/dev"))?).ok_or("malformed pool sysfs dev")?;
    if minor != idx {
        return Err("pool sysfs dev mismatch".into());
    }
    let name = io.sysfs(&format!("{base}/dm/name"))?;
    let name = NEXT_NAMES
        .iter()
        .find(|n| n.as_bytes() == name.as_slice())
        .ok_or("pool mapping name mismatch")?;
    if io.sysfs(&format!("{base}/dm/uuid"))? != want.as_bytes() {
        return Err("pool mapping uuid mismatch".into());
    }
    let size = positive_line(&io.sysfs(&format!("{base}/size"))?).ok_or("bad pool size")?;
    Ok(NextIdentity {
        name: (*name).to_owned(),
        dev,
        size,
    })
}

/// `*-next` veto: [`next_identity`], one status read by its verified device
/// number, the same identity (name, dev, size, UUID) again, then decode.
/// No retry. Test-only: live create paths use [`CreateGuard`].
#[cfg(test)]
pub fn check_next_with(io: &mut impl Io, vg_uuid: &str, pool_uuid: &str) -> Result<(), String> {
    let (raw, sectors) = next_read(io, vg_uuid, pool_uuid)?;
    veto(&raw, sectors).map(|_| ())
}

/// The one bounded `*-next` status read shared by [`check_next_with`] and
/// [`check_charge_with`]: identity, status by device number, identity again.
fn next_read(io: &mut impl Io, vg_uuid: &str, pool_uuid: &str) -> Result<(Vec<u8>, u64), String> {
    next_read_named(io, vg_uuid, pool_uuid, None, None).map(|(raw, id)| (raw, id.size))
}

/// [`next_read`] with an optional required exact name (with LF) and an
/// optional pinned identity. When set, the first identity must carry the
/// name and equal the pinned identity exactly before any status is issued;
/// the second must equal the first, so it does too. Returns the status and
/// the verified identity.
fn next_read_named(
    io: &mut impl Io,
    vg_uuid: &str,
    pool_uuid: &str,
    require: Option<&str>,
    pinned: Option<&NextIdentity>,
) -> Result<(Vec<u8>, NextIdentity), String> {
    let uuid = expected_uuid(vg_uuid, pool_uuid);
    let before = next_identity(io, &uuid)?;
    if require.is_some_and(|n| n != before.name) {
        return Err("pool mapping not in active layout".into());
    }
    if pinned.is_some_and(|p| *p != before) {
        return Err(ACTIVE_DRIFT.into());
    }
    let (major, minor) = before.dev.split_once(':').ok_or("missing device number")?;
    let raw = io.dmsetup(&["status", "--noflush", "-j", major, "-m", minor])?;
    if next_identity(io, &uuid).map_err(|_| String::from("pool mapping changed"))? != before {
        return Err("pool mapping changed during observation".into());
    }
    Ok((raw, before))
}

/// Exact name of the hidden thin-pool target while a thin is active.
pub const ACTIVE_NAME: &str = "csilab-pool-tpool\n";

/// Fixed error when the active target or its geometry differs from the one
/// pinned earlier in the same invocation.
pub const ACTIVE_DRIFT: &str = "pool target changed during invocation";

/// Target pinned by the first successful active guard of an invocation.
#[derive(Debug, PartialEq)]
struct Pinned {
    id: NextIdentity,
    meta_total: u64,
    data_total: u64,
}

/// Invocation-local `monitor-active` veto state. The first fully successful
/// check pins the verified identity (name, dev, sector count) and decoded
/// `meta_total`/`data_total`; every later check, on either side of every
/// poll, must match exactly. Identity drift is refused before any status is
/// issued against a different device; geometry drift (even growth) is
/// refused after decode. Used counters may vary within the veto. Nothing
/// is cached beyond this: every check still rescans the exact UUID, reads
/// status once and applies the full veto and cover. Recovery from a refusal
/// is by a fresh invocation only (a new guard). This cannot detect a swap
/// and restoration between observations and never grants write authority.
#[derive(Debug, Default)]
pub struct ActiveGuard {
    pinned: Option<Pinned>,
}

impl ActiveGuard {
    /// `monitor-active` veto: the unique exact `-tpool` UUID found by
    /// [`next_identity`] must be named `csilab-pool-tpool` on both sides of
    /// the one status read by its device number (the `csilab-pool` alias is
    /// never read or trusted), must match any pinned target, then the same
    /// full/health veto and single-charge cover as [`check_charge_with`].
    /// No retry, no fallback to another layout.
    #[cfg(test)]
    pub fn check_with(
        &mut self,
        io: &mut impl Io,
        vg_uuid: &str,
        pool_uuid: &str,
    ) -> Result<(), String> {
        self.status_with(io, vg_uuid, pool_uuid).map(|_| ())
    }

    /// [`Self::check_with`] returning the same decoded status it verified,
    /// only after the pin, veto and cover checks pass. No further read.
    pub(crate) fn status_with(
        &mut self,
        io: &mut impl Io,
        vg_uuid: &str,
        pool_uuid: &str,
    ) -> Result<PoolStatus, String> {
        let pinned = self.pinned.as_ref().map(|p| &p.id);
        let (raw, id) = next_read_named(io, vg_uuid, pool_uuid, Some(ACTIVE_NAME), pinned)?;
        let s = veto(&raw, id.size)?;
        if let Some(p) = &self.pinned
            && (p.meta_total != s.meta_total || p.data_total != s.data_total)
        {
            return Err(ACTIVE_DRIFT.into());
        }
        use crate::create::{LV_BYTES, META_CHARGE, POLICY};
        covers(
            &s,
            LV_BYTES,
            POLICY.data_reserve,
            META_CHARGE,
            POLICY.meta_reserve,
        )?;
        if self.pinned.is_none() {
            self.pinned = Some(Pinned {
                id,
                meta_total: s.meta_total,
                data_total: s.data_total,
            });
        }
        Ok(s)
    }
}

/// Outstanding-charge veto for the single create charge: the same read and
/// checks as [`check_next_with`], then kernel-reported remaining space must
/// independently cover `create::LV_BYTES + POLICY.data_reserve` data and
/// `create::META_CHARGE + POLICY.meta_reserve` metadata, in exact bytes
/// (metadata used already includes the kernel reserve). Equality passes.
/// This only vetoes: it never grants admission and never changes the
/// independent `lvs` reservation. No retry.
pub fn check_charge_with(io: &mut impl Io, vg_uuid: &str, pool_uuid: &str) -> Result<(), String> {
    let (raw, sectors) = next_read(io, vg_uuid, pool_uuid)?;
    let s = veto(&raw, sectors)?;
    use crate::create::{LV_BYTES, META_CHARGE, POLICY};
    covers(
        &s,
        LV_BYTES,
        POLICY.data_reserve,
        META_CHARGE,
        POLICY.meta_reserve,
    )
}

pub fn check_charge(vg_uuid: &str, pool_uuid: &str) -> Result<(), String> {
    check_charge_with(&mut Real, vg_uuid, pool_uuid)
}

/// Unpinned test-only reference for the two-charge veto that the `*-next`
/// observers (`check-next`, `monitor-next` and both paired monitors) apply
/// through [`NextGuard`]: the same single read and checks as
/// [`check_next_with`], then kernel-reported remaining space must cover the
/// outstanding create and the hypothetical next volume together:
/// `2 * create::LV_BYTES + POLICY.data_reserve` data and
/// `2 * create::META_CHARGE + POLICY.meta_reserve` metadata in exact bytes,
/// reserves counted once. Equality passes. Shortfalls carry fixed two-charge
/// errors; full, unhealthy, identity and command errors are unchanged. This
/// only vetoes and never grants admission. No retry.
/// Unpinned; live paths use [`NextGuard`].
#[cfg(test)]
pub fn check_two_with(io: &mut impl Io, vg_uuid: &str, pool_uuid: &str) -> Result<(), String> {
    let (raw, sectors) = next_read(io, vg_uuid, pool_uuid)?;
    let s = veto(&raw, sectors)?;
    cover_two(&s)
}

fn cover_two(s: &PoolStatus) -> Result<(), String> {
    use crate::create::{LV_BYTES, META_CHARGE, POLICY};
    covers_two(
        s,
        LV_BYTES,
        POLICY.data_reserve,
        META_CHARGE,
        POLICY.meta_reserve,
    )
}

/// Invocation-local two-charge veto state for the `*-next` observers. The
/// first fully successful check (either of [`NEXT_NAMES`]) pins the verified
/// identity (name, dev, sector count) and decoded `data_total`/`meta_total`;
/// every later check must match exactly: identity drift (even a switch
/// between the allowed names) refuses before any status is issued, geometry
/// drift (even growth) after decode. Every check still rescans the exact
/// UUID, reads status once and applies the full veto and two-charge cover.
/// No alias fallback, no retry; recovery is by a fresh invocation only.
#[derive(Debug, Default)]
pub struct NextGuard {
    pinned: Option<Pinned>,
}

impl NextGuard {
    /// One guarded read returning the decoded status, only after the pin,
    /// veto and two-charge cover pass.
    pub(crate) fn status_with(
        &mut self,
        io: &mut impl Io,
        vg_uuid: &str,
        pool_uuid: &str,
    ) -> Result<PoolStatus, String> {
        let pinned = self.pinned.as_ref().map(|p| &p.id);
        let (raw, id) = next_read_named(io, vg_uuid, pool_uuid, None, pinned)?;
        let s = veto(&raw, id.size)?;
        if let Some(p) = &self.pinned
            && (p.meta_total != s.meta_total || p.data_total != s.data_total)
        {
            return Err(ACTIVE_DRIFT.into());
        }
        cover_two(&s)?;
        if self.pinned.is_none() {
            self.pinned = Some(Pinned {
                id,
                meta_total: s.meta_total,
                data_total: s.data_total,
            });
        }
        Ok(s)
    }

    pub fn status(&mut self, vg_uuid: &str, pool_uuid: &str) -> Result<PoolStatus, String> {
        self.status_with(&mut Real, vg_uuid, pool_uuid)
    }
}

/// Fixed error for a create kernel read beyond the five fixed gates.
pub const CREATE_SEQUENCE: &str = "kernel gate out of sequence";

/// Fixed error when the `lvs` sample totals differ from the kernel totals
/// pinned by the create guard.
pub const LVS_DRIFT: &str = "lvs pool totals differ from kernel totals";

/// Invocation-local kernel veto for `apply-create` and the paired create:
/// exactly five reads at the five fixed gates of `create::sequence`, no
/// more. Gate 1 (before admission) applies the full/health veto only; gates
/// 2-5 also require the exact single-charge cover. Gate 1 pins the verified
/// identity (either of [`NEXT_NAMES`], dev, sector count) and the decoded
/// `data_total`/`meta_total`. Gates 2 and 3 (before dispatch) must find the
/// same identity before any status is issued. `lvcreate` may change the
/// layout, so gate 4 accepts a fresh identity of the same exact UUID and
/// pins it; gate 5 must find that same identity. All five must decode the
/// identical totals (geometry drift is refused before the cover, so a
/// pressure error never masks it). An extra read is refused without any
/// I/O. No retry; recovery is by a fresh invocation only. This cannot
/// detect a swap and restoration between observations, never grants
/// admission and says nothing about physical exhaustion.
#[derive(Debug, Default)]
pub struct CreateGuard {
    gates: u8,
    pinned: Option<Pinned>,
    post: Option<NextIdentity>,
}

impl CreateGuard {
    /// One guarded read at the next gate, returning the decoded status only
    /// after the pin, veto and (gates 2-5) single-charge cover pass.
    pub(crate) fn gate_with(
        &mut self,
        io: &mut impl Io,
        vg_uuid: &str,
        pool_uuid: &str,
    ) -> Result<PoolStatus, String> {
        if self.gates >= 5 {
            return Err(CREATE_SEQUENCE.into());
        }
        // A refusal at gate 3 must never allow a later call to take
        // gate 4's layout exception. Only a successful read advances.
        let gate = self.gates + 1;
        self.gates = 5;
        let require = match gate {
            2 | 3 => self.pinned.as_ref().map(|p| &p.id),
            5 => self.post.as_ref(),
            _ => None,
        };
        let (raw, id) = next_read_named(io, vg_uuid, pool_uuid, None, require)?;
        let s = veto(&raw, id.size)?;
        if let Some(p) = &self.pinned
            && (p.meta_total != s.meta_total || p.data_total != s.data_total)
        {
            return Err(ACTIVE_DRIFT.into());
        }
        if gate > 1 {
            use crate::create::{LV_BYTES, META_CHARGE, POLICY};
            covers(
                &s,
                LV_BYTES,
                POLICY.data_reserve,
                META_CHARGE,
                POLICY.meta_reserve,
            )?;
        }
        match gate {
            1 => {
                self.pinned = Some(Pinned {
                    id,
                    meta_total: s.meta_total,
                    data_total: s.data_total,
                })
            }
            4 => self.post = Some(id),
            _ => {}
        }
        self.gates = gate;
        Ok(s)
    }

    pub fn gate(&mut self, vg_uuid: &str, pool_uuid: &str) -> Result<PoolStatus, String> {
        self.gate_with(&mut Real, vg_uuid, pool_uuid)
    }

    /// The pinned original `(data_total, meta_total)` in bytes.
    pub fn totals(&self) -> Option<(u64, u64)> {
        self.pinned.as_ref().map(|p| (p.data_total, p.meta_total))
    }

    /// Exact comparison of the pinned kernel totals with an `lvs` sample's
    /// `data_total`/`meta_total` (never rounded usage). A missing pin or
    /// sample refuses.
    pub fn match_lvs(&self, obs: Option<drbd_csi::pool::PoolObservation>) -> Result<(), String> {
        let (d, m) = self.totals().ok_or("kernel totals not pinned")?;
        let o = obs.ok_or("no lvs pool sample")?;
        if o.data_total != d || o.meta_total != m {
            return Err(LVS_DRIFT.into());
        }
        Ok(())
    }
}

pub const TWO_DATA_SHORT: &str = "kernel pool data cannot cover outstanding and next charges";
pub const TWO_META_SHORT: &str = "kernel pool metadata cannot cover outstanding and next charges";

/// Checked: remaining data `>= 2 * data + data_reserve` and remaining
/// metadata `>= 2 * meta + meta_reserve`. Any overflow or underflow refuses.
fn covers_two(
    s: &PoolStatus,
    data: u64,
    data_reserve: u64,
    meta: u64,
    meta_reserve: u64,
) -> Result<(), String> {
    let need_data = data
        .checked_mul(2)
        .and_then(|d| d.checked_add(data_reserve))
        .ok_or("kernel charge overflow")?;
    let need_meta = meta
        .checked_mul(2)
        .and_then(|m| m.checked_add(meta_reserve))
        .ok_or("kernel charge overflow")?;
    let free_data = s
        .data_total
        .checked_sub(s.data_used)
        .ok_or("kernel pool data accounting invalid")?;
    let free_meta = s
        .meta_total
        .checked_sub(s.meta_used)
        .ok_or("kernel pool metadata accounting invalid")?;
    if free_data < need_data {
        return Err(TWO_DATA_SHORT.into());
    }
    if free_meta < need_meta {
        return Err(TWO_META_SHORT.into());
    }
    Ok(())
}

/// Checked: remaining data `>= data + data_reserve` and remaining metadata
/// `>= meta + meta_reserve`. Any overflow or underflow refuses.
fn covers(
    s: &PoolStatus,
    data: u64,
    data_reserve: u64,
    meta: u64,
    meta_reserve: u64,
) -> Result<(), String> {
    let need_data = data
        .checked_add(data_reserve)
        .ok_or("kernel charge overflow")?;
    let need_meta = meta
        .checked_add(meta_reserve)
        .ok_or("kernel charge overflow")?;
    let free_data = s
        .data_total
        .checked_sub(s.data_used)
        .ok_or("kernel pool data accounting invalid")?;
    let free_meta = s
        .meta_total
        .checked_sub(s.meta_used)
        .ok_or("kernel pool metadata accounting invalid")?;
    if free_data < need_data {
        return Err(DATA_SHORT.into());
    }
    if free_meta < need_meta {
        return Err(META_SHORT.into());
    }
    Ok(())
}

#[cfg(test)]
pub mod fake {
    use super::*;
    use std::collections::{HashMap, VecDeque};

    /// Scripted reads: `mapper` per call, fixed sysfs map with optional
    /// per-path queues (second identity read drift), status queue.
    #[derive(Clone, Default)]
    pub struct Fake {
        pub mapper: Option<u64>,
        pub names: Vec<String>,
        pub files: HashMap<String, Vec<u8>>,
        pub drift: HashMap<String, VecDeque<Vec<u8>>>,
        pub status: VecDeque<Result<Vec<u8>, String>>,
        pub status_calls: u32,
    }

    impl Io for Fake {
        fn mapper_rdev(&mut self) -> Result<Option<u64>, String> {
            Ok(self.mapper)
        }
        fn block_names(&mut self) -> Result<Vec<String>, String> {
            Ok(self.names.clone())
        }
        fn sysfs(&mut self, path: &str) -> Result<Vec<u8>, String> {
            if let Some(v) = self.drift.get_mut(path).and_then(VecDeque::pop_front) {
                return Ok(v);
            }
            self.files
                .get(path)
                .cloned()
                .ok_or_else(|| "cannot read sysfs".into())
        }
        fn dmsetup(&mut self, args: &[&str]) -> Result<Vec<u8>, String> {
            assert_eq!(args, ["status", "--noflush", "-j", "253", "-m", "4"]);
            self.status_calls += 1;
            self.status.pop_front().expect("scripted status")
        }
    }

    pub const VU: &str = "aaaaaa-bbbb-cccc-dddd-eeee-ffff-gggggg";
    pub const LU: &str = "AAAAAA-BBBB-CCCC-DDDD-EEEE-FFFF-GGGGGG";
    /// 256 MiB pool: 4096 chunks of 64 KiB.
    pub const SECTORS: u64 = 524_288;
    pub const RDEV: u64 = (253 << 8) | 4;

    pub fn good_files(base: &str) -> HashMap<String, Vec<u8>> {
        let mut m = HashMap::new();
        let f = |s: &str| s.as_bytes().to_vec();
        m.insert(format!("{base}/dev"), f("253:4\n"));
        m.insert(format!("{base}/dm/name"), f("csilab-pool\n"));
        m.insert(
            format!("{base}/dm/uuid"),
            format!("{}\n", expected_uuid(VU, LU)).into_bytes(),
        );
        m.insert(format!("{base}/size"), format!("{SECTORS}\n").into_bytes());
        m
    }

    pub fn line(payload: &str) -> Result<Vec<u8>, String> {
        Ok(format!("0 {SECTORS} thin-pool {payload}\n").into_bytes())
    }

    pub fn healthy() -> Result<Vec<u8>, String> {
        line("7 100/2048 400/4096 - rw discard_passdown queue_if_no_space - 1024 ")
    }

    /// Healthy rw status with `chunks` of 4096 data chunks used.
    pub fn data_line(chunks: u64) -> Result<Vec<u8>, String> {
        line(&format!(
            "7 100/2048 {chunks}/4096 - rw discard_passdown queue_if_no_space - 1024 "
        ))
    }

    /// Healthy rw status with `blocks` of 2048 metadata blocks used.
    pub fn meta_line(blocks: u64) -> Result<Vec<u8>, String> {
        line(&format!(
            "7 {blocks}/2048 400/4096 - rw discard_passdown queue_if_no_space - 1024 "
        ))
    }

    /// Largest used data chunk count that still covers the charge exactly.
    pub fn data_edge() -> u64 {
        use crate::create::{LV_BYTES, POLICY};
        4096 - (LV_BYTES + POLICY.data_reserve) / CHUNK_BYTES
    }

    /// Largest used metadata block count that still covers the charge
    /// exactly, derived through the real decoder rather than assumed. The
    /// kernel-reported metadata used count already includes its reserve;
    /// nothing is added on top.
    pub fn meta_edge() -> u64 {
        use crate::create::{META_CHARGE, POLICY};
        let s = parse_line(&meta_line(0).unwrap(), SECTORS).unwrap();
        let block = s.meta_total / 2048;
        assert_eq!(block * 2048, s.meta_total);
        assert_eq!(s.meta_used % block, 0);
        let need = META_CHARGE + POLICY.meta_reserve;
        assert_eq!(need % block, 0);
        2048 - need / block - s.meta_used / block
    }

    /// Active `*-next` layout with a thin active: `dm-0` the trial thin,
    /// `dm-3` a linear `csilab-pool` alias with its own (non `-tpool`)
    /// UUID, hidden `dm-4` = `csilab-pool-tpool` at 253:4. The mapper node
    /// rdev is deliberately the alias, which the next path ignores.
    pub fn active_layout(status: Vec<Result<Vec<u8>, String>>) -> Fake {
        let mut files = good_files("/sys/block/dm-4");
        let f = |s: &str| s.as_bytes().to_vec();
        files.insert("/sys/block/dm-4/dm/name".into(), f("csilab-pool-tpool\n"));
        let alias = expected_uuid(VU, LU).replace("-tpool", "-pool");
        files.insert("/sys/block/dm-3/dm/name".into(), f("csilab-pool\n"));
        files.insert(
            "/sys/block/dm-3/dm/uuid".into(),
            format!("{alias}\n").into_bytes(),
        );
        files.insert("/sys/block/dm-3/dev".into(), f("253:3\n"));
        files.insert("/sys/block/dm-0/dm/name".into(), f("csilab-trial\n"));
        files.insert("/sys/block/dm-0/dm/uuid".into(), f("LVM-trial\n"));
        Fake {
            mapper: Some((253 << 8) | 3),
            names: ["sda", "loop0", "dm-0", "dm-3", "dm-4"]
                .map(String::from)
                .to_vec(),
            files,
            status: status.into(),
            ..Fake::default()
        }
    }

    /// 512 MiB pool for the two-charge veto: 8192 chunks of 64 KiB, large
    /// enough that a healthy status covers both charges plus reserves.
    pub const BIG_SECTORS: u64 = 1_048_576;

    /// Healthy rw status on the big pool with the given used data chunks
    /// (of 8192) and used metadata blocks (of 2048).
    pub fn big_line(chunks: u64, blocks: u64) -> Result<Vec<u8>, String> {
        Ok(format!(
            "0 {BIG_SECTORS} thin-pool 7 {blocks}/2048 {chunks}/8192 - rw discard_passdown queue_if_no_space - 1024 \n"
        )
        .into_bytes())
    }

    /// Big-pool status with arbitrary payload (full, unhealthy, ...).
    pub fn big_raw(payload: &str) -> Result<Vec<u8>, String> {
        Ok(format!("0 {BIG_SECTORS} thin-pool {payload}\n").into_bytes())
    }

    pub fn big_healthy() -> Result<Vec<u8>, String> {
        big_line(400, 100)
    }

    /// [`active_layout`] over the big pool.
    pub fn big_layout(status: Vec<Result<Vec<u8>, String>>) -> Fake {
        let mut f = active_layout(status);
        f.files.insert(
            "/sys/block/dm-4/size".into(),
            format!("{BIG_SECTORS}\n").into_bytes(),
        );
        f
    }

    /// Largest used data chunk count (of 8192) still covering both charges
    /// plus the data reserve once, exactly.
    pub fn two_data_edge() -> u64 {
        use crate::create::{LV_BYTES, POLICY};
        let need = 2 * LV_BYTES + POLICY.data_reserve;
        assert_eq!(need % CHUNK_BYTES, 0);
        8192 - need / CHUNK_BYTES
    }

    /// Largest used metadata block count still covering both metadata
    /// charges plus the reserve once, derived through the real decoder.
    pub fn two_meta_edge() -> u64 {
        use crate::create::{META_CHARGE, POLICY};
        let s = parse_line(&big_line(0, 0).unwrap(), BIG_SECTORS).unwrap();
        let block = s.meta_total / 2048;
        assert_eq!(block * 2048, s.meta_total);
        assert_eq!(s.meta_used % block, 0);
        let need = 2 * META_CHARGE + POLICY.meta_reserve;
        assert_eq!(need % block, 0);
        2048 - need / block - s.meta_used / block
    }

    /// Mapper node present, identity good, statuses as given.
    pub fn with_mapper(status: Vec<Result<Vec<u8>, String>>) -> Fake {
        Fake {
            mapper: Some(RDEV),
            files: good_files("/sys/dev/block/253:4"),
            status: status.into(),
            ..Fake::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::fake::*;
    use super::*;

    fn run(f: &mut Fake) -> Result<(), String> {
        check_with(f, VU, LU)
    }

    #[test]
    fn uuid_is_unhyphenated_with_tpool_suffix() {
        assert_eq!(
            expected_uuid(VU, LU),
            "LVM-aaaaaabbbbccccddddeeeeffffggggggAAAAAABBBBCCCCDDDDEEEEFFFFGGGGGG-tpool"
        );
    }

    #[test]
    fn healthy_with_and_without_final_space() {
        let mut f = with_mapper(vec![healthy()]);
        assert_eq!(run(&mut f), Ok(()));
        let mut f = with_mapper(vec![line(
            "7 100/2048 400/4096 - rw discard_passdown queue_if_no_space - 1024",
        )]);
        assert_eq!(run(&mut f), Ok(()));
    }

    #[test]
    fn monitor_check_covers_single_charge_exactly() {
        let (d, m) = (data_edge(), meta_edge());
        for (s, want) in [
            (healthy(), Ok(())),
            (data_line(d), Ok(())),
            (data_line(d + 1), Err(DATA_SHORT)),
            (meta_line(m), Ok(())),
            (meta_line(m + 1), Err(META_SHORT)),
            (data_line(4096), Err("kernel pool data full")),
            (meta_line(2048), Err("kernel pool metadata full")),
        ] {
            let mut f = with_mapper(vec![s]);
            assert_eq!(run(&mut f), want.map_err(String::from));
            assert_eq!(f.status_calls, 1, "never retried");
        }
        // Identity drift outranks a short report.
        let mut f = with_mapper(vec![data_line(d + 1)]);
        let q = f
            .drift
            .entry("/sys/dev/block/253:4/size".into())
            .or_default();
        q.push_back(format!("{SECTORS}\n").into_bytes());
        q.push_back(b"1048576\n".to_vec());
        let e = run(&mut f).unwrap_err();
        assert!(e != DATA_SHORT && e.contains("changed"), "{e}");
    }

    #[test]
    fn hidden_node_found_by_unique_sysfs_name() {
        let base = "/sys/block/dm-4";
        let mut f = Fake {
            names: vec!["sda".into(), "dm-0".into(), "dm-4".into()],
            files: good_files(base),
            status: vec![healthy()].into(),
            ..Fake::default()
        };
        f.files
            .insert("/sys/block/dm-0/dm/name".into(), b"csilab-trial\n".to_vec());
        assert_eq!(run(&mut f.clone()), Ok(()));
        // A second mapping with the same name is ambiguous.
        f.names.push("dm-9".into());
        f.files
            .insert("/sys/block/dm-9/dm/name".into(), b"csilab-pool\n".to_vec());
        assert_eq!(run(&mut f), Err("pool mapping not unique".into()));
        assert_eq!(f.status_calls, 0);
        let mut f = Fake {
            names: vec!["dm-0".into()],
            files: good_files("/sys/block/dm-1"),
            ..Fake::default()
        };
        f.files
            .insert("/sys/block/dm-0/dm/name".into(), b"x\n".to_vec());
        assert!(run(&mut f).is_err());
    }

    #[test]
    fn exhaustion_and_unhealthy_states_veto() {
        let p = |s: &str| line(s);
        for s in [
            p("7 2048/2048 400/4096 - rw discard_passdown queue_if_no_space - 1024 "),
            p("7 100/2048 4096/4096 - rw discard_passdown queue_if_no_space - 1024 "),
            p("7 100/2048 400/4096 - ro discard_passdown queue_if_no_space - 1024 "),
            p("7 100/2048 400/4096 - out_of_data_space discard_passdown queue_if_no_space - 1024 "),
            p("7 100/2048 400/4096 - rw discard_passdown queue_if_no_space needs_check 1024 "),
            p("7 100/2048 400/4096 5 rw discard_passdown queue_if_no_space - 1024 "),
            p("7 100/2048 400/4096 - rw weird queue_if_no_space - 1024 "),
            p("7 100/2048 400/4096 - rw discard_passdown queue_if_no_space - 1024  "),
            p("Fail"),
            p("7 100/2048 400/18446744073709551616 - rw discard_passdown queue_if_no_space - 1024 "),
            p("7 100/2048 400/4095 - rw discard_passdown queue_if_no_space - 1024 "),
            Ok(format!(
                "0 {SECTORS} thin-pool 7 1/2 1/4096 - rw discard_passdown queue_if_no_space - 1 \n0 1 thin-pool x\n"
            )
            .into_bytes()),
            Ok(b"0 524288 thin 0 -\n".to_vec()),
            Ok(b"0 524287 thin-pool 7 1/2 1/4096 - rw discard_passdown queue_if_no_space - 1 \n".to_vec()),
            Ok(b"0 524288 thin-pool 7 1/2 1/4096 - rw discard_passdown queue_if_no_space - 1 ".to_vec()),
            Ok(Vec::new()),
            Err("dmsetup failed".into()),
        ] {
            let mut f = with_mapper(vec![s.clone()]);
            assert!(run(&mut f).is_err(), "{s:?}");
            assert_eq!(f.status_calls, 1, "never retried");
        }
    }

    #[test]
    fn identity_mismatches_stop_before_status() {
        let b = "/sys/dev/block/253:4";
        for (k, v) in [
            ("dm/uuid", format!("{}x\n", expected_uuid(VU, LU))),
            (
                "dm/uuid",
                format!("{}\n", expected_uuid(VU, LU).replace("-tpool", "-tdata")),
            ),
            ("dm/name", "csilab-pool-tpool\n".into()),
            ("size", "0\n".into()),
            ("size", "018\n".into()),
            ("size", "99999999999999999999\n".into()),
            ("dev", "253:5\n".into()),
        ] {
            let mut f = with_mapper(vec![healthy()]);
            f.files.insert(format!("{b}/{k}"), v.into_bytes());
            assert!(run(&mut f).is_err(), "{k}");
            assert_eq!(f.status_calls, 0);
        }
    }

    #[test]
    fn drift_across_status_read_is_refused() {
        let b = "/sys/dev/block/253:4";
        for (k, first, second) in [
            ("size", format!("{SECTORS}\n"), "1048576\n".to_string()),
            ("dev", "253:4\n".into(), "253:5\n".into()),
            (
                "dm/uuid",
                format!("{}\n", expected_uuid(VU, LU)),
                "LVM-other-tpool\n".into(),
            ),
        ] {
            let mut f = with_mapper(vec![healthy()]);
            let q = f.drift.entry(format!("{b}/{k}")).or_default();
            q.push_back(first.into_bytes());
            q.push_back(second.into_bytes());
            assert!(run(&mut f).is_err(), "{k}");
            assert_eq!(f.status_calls, 1);
        }
        // Mapper rdev itself drifting between reads.
        struct Flip(Fake, u32);
        impl Io for Flip {
            fn mapper_rdev(&mut self) -> Result<Option<u64>, String> {
                self.1 += 1;
                Ok(Some(if self.1 == 1 { RDEV } else { RDEV + 1 }))
            }
            fn block_names(&mut self) -> Result<Vec<String>, String> {
                self.0.block_names()
            }
            fn sysfs(&mut self, p: &str) -> Result<Vec<u8>, String> {
                self.0.sysfs(p)
            }
            fn dmsetup(&mut self, a: &[&str]) -> Result<Vec<u8>, String> {
                self.0.dmsetup(a)
            }
        }
        let mut f = Flip(with_mapper(vec![healthy()]), 0);
        assert!(check_with(&mut f, VU, LU).is_err());
    }

    mod charge {
        use super::super::fake::*;
        use super::super::*;

        fn run(f: &mut Fake) -> Result<(), String> {
            check_charge_with(f, VU, LU)
        }

        #[test]
        fn exact_boundaries_in_both_dimensions() {
            let (d, m) = (data_edge(), meta_edge());
            assert_eq!(d, 1024);
            assert!(m > 100 && m < 2048, "{m}");
            for (s, ok) in [
                (healthy(), true),
                (data_line(d), true),
                (data_line(d + 1), false),
                (meta_line(m), true),
                (meta_line(m + 1), false),
            ] {
                // The plain next check passes all: healthy, rw, not full.
                assert_eq!(
                    check_next_with(&mut active_layout(vec![s.clone()]), VU, LU),
                    Ok(())
                );
                let mut f = active_layout(vec![s]);
                assert_eq!(run(&mut f).is_ok(), ok);
                assert_eq!(f.status_calls, 1, "never retried");
            }
            let e = run(&mut active_layout(vec![data_line(d + 1)])).unwrap_err();
            assert!(e.contains("data"), "{e}");
            let e = run(&mut active_layout(vec![meta_line(m + 1)])).unwrap_err();
            assert!(e.contains("metadata"), "{e}");
        }

        #[test]
        fn prior_vetoes_and_identity_still_apply() {
            for s in [
                data_line(4096),
                meta_line(2048),
                line("7 100/2048 400/4096 - ro discard_passdown queue_if_no_space - 1024 "),
                Err("dmsetup failed".into()),
            ] {
                let mut f = active_layout(vec![s]);
                assert!(run(&mut f).is_err());
                assert_eq!(f.status_calls, 1);
            }
            let mut f = active_layout(vec![healthy()]);
            f.names.retain(|n| n != "dm-4");
            assert!(run(&mut f).is_err());
            assert_eq!(f.status_calls, 0);
            let mut f = active_layout(vec![healthy()]);
            let q = f.drift.entry("/sys/block/dm-4/size".into()).or_default();
            q.push_back(b"524288\n".to_vec());
            q.push_back(b"1048576\n".to_vec());
            assert!(run(&mut f).is_err());
            assert_eq!(f.status_calls, 1);
        }

        #[test]
        fn checked_arithmetic_refuses_overflow() {
            let s = PoolStatus {
                transaction_id: 0,
                meta_used: 0,
                meta_total: u64::MAX,
                data_used: 0,
                data_total: u64::MAX,
                metadata_low_water_mark: 0,
            };
            assert_eq!(covers(&s, u64::MAX - 1, 1, 0, 0), Ok(()));
            assert!(covers(&s, u64::MAX, 1, 0, 0).is_err());
            assert!(covers(&s, 0, 0, u64::MAX, 1).is_err());
            let bad = PoolStatus {
                data_used: 2,
                data_total: 1,
                ..s
            };
            assert!(covers(&bad, 0, 0, 0, 0).is_err());
        }
    }

    mod two {
        use super::super::fake::*;
        use super::super::*;

        fn run(f: &mut Fake) -> Result<(), String> {
            check_two_with(f, VU, LU)
        }

        #[test]
        fn edges_are_320_mib_data_and_5_mib_metadata() {
            use crate::create::{LV_BYTES, META_CHARGE, POLICY};
            assert_eq!(2 * LV_BYTES + POLICY.data_reserve, 320 << 20);
            assert_eq!(2 * META_CHARGE + POLICY.meta_reserve, 5 << 20);
            assert_eq!(two_data_edge(), 8192 - 5120);
        }

        #[test]
        fn exact_boundaries_on_either_side() {
            let (d, m) = (two_data_edge(), two_meta_edge());
            for (s, want) in [
                (big_healthy(), Ok(())),
                (big_line(d, 100), Ok(())),
                (big_line(d + 1, 100), Err(TWO_DATA_SHORT)),
                (big_line(400, m), Ok(())),
                (big_line(400, m + 1), Err(TWO_META_SHORT)),
                (big_line(d, m), Ok(())),
            ] {
                // Each shortfall still covers the single charge and passes
                // the plain next check: healthy, rw, not full.
                assert_eq!(
                    check_next_with(&mut big_layout(vec![s.clone()]), VU, LU),
                    Ok(())
                );
                assert_eq!(
                    check_charge_with(&mut big_layout(vec![s.clone()]), VU, LU),
                    Ok(())
                );
                let mut f = big_layout(vec![s]);
                assert_eq!(run(&mut f), want.map_err(String::from));
                assert_eq!(f.status_calls, 1, "never retried");
            }
            // The 256 MiB fixture cannot hold two charges at all.
            assert_eq!(
                run(&mut active_layout(vec![healthy()])),
                Err(TWO_DATA_SHORT.into())
            );
        }

        #[test]
        fn prior_vetoes_and_identity_errors_survive() {
            for (s, e) in [
                (big_line(8192, 100), "kernel pool data full"),
                (big_line(400, 2048), "kernel pool metadata full"),
            ] {
                let mut f = big_layout(vec![s]);
                assert_eq!(run(&mut f), Err(e.into()));
                assert_eq!(f.status_calls, 1);
            }
            for s in [
                big_raw("7 100/2048 400/8192 - ro discard_passdown queue_if_no_space - 1024 "),
                big_raw("Fail"),
                Err("dmsetup failed".into()),
            ] {
                let mut f = big_layout(vec![s]);
                let e = run(&mut f).unwrap_err();
                assert!(e != TWO_DATA_SHORT && e != TWO_META_SHORT, "{e}");
                assert_eq!(f.status_calls, 1);
            }
            let mut f = big_layout(vec![big_healthy()]);
            f.names.retain(|n| n != "dm-4");
            assert_eq!(run(&mut f), Err("pool mapping not found".into()));
            assert_eq!(f.status_calls, 0);
        }

        #[test]
        fn checked_arithmetic_refuses_overflow() {
            let s = PoolStatus {
                transaction_id: 0,
                meta_used: 0,
                meta_total: u64::MAX,
                data_used: 0,
                data_total: u64::MAX,
                metadata_low_water_mark: 0,
            };
            assert_eq!(covers_two(&s, u64::MAX / 2, 1, 0, 0), Ok(()));
            assert!(covers_two(&s, u64::MAX / 2 + 1, 0, 0, 0).is_err());
            assert!(covers_two(&s, u64::MAX / 2, 2, 0, 0).is_err());
            assert!(covers_two(&s, 0, 0, u64::MAX / 2 + 1, 0).is_err());
        }
    }

    mod active {
        use super::super::fake::*;
        use super::super::*;

        fn run(f: &mut Fake) -> Result<(), String> {
            ActiveGuard::default().check_with(f, VU, LU)
        }

        #[test]
        fn pins_identity_and_geometry_only_on_success() {
            let mut g = ActiveGuard::default();
            let mut f = active_layout(vec![data_line(data_edge() + 1), healthy(), healthy()]);
            assert_eq!(g.check_with(&mut f, VU, LU), Err(DATA_SHORT.into()));
            assert!(g.pinned.is_none(), "refusal pins nothing");
            assert_eq!(g.check_with(&mut f, VU, LU), Ok(()));
            let p = g.pinned.as_ref().unwrap();
            assert_eq!((p.id.dev.as_str(), p.id.size), ("253:4", SECTORS));
            // Size growth on the same dev refuses before status.
            f.files
                .insert("/sys/block/dm-4/size".into(), b"1048576\n".to_vec());
            assert_eq!(g.check_with(&mut f, VU, LU), Err(ACTIVE_DRIFT.into()));
            assert_eq!(f.status_calls, 2);
        }

        #[test]
        fn hidden_tpool_reads_exact_device_once() {
            let mut f = active_layout(vec![healthy()]);
            assert_eq!(run(&mut f), Ok(()));
            assert_eq!(f.status_calls, 1);
        }

        #[test]
        fn identity_failures_stop_before_status() {
            let tp = format!("{}\n", expected_uuid(VU, LU)).into_bytes();
            let cases: Vec<(&str, Box<dyn Fn(&mut Fake)>)> = vec![
                (
                    "alias alone",
                    Box::new(|f: &mut Fake| f.names.retain(|n| n != "dm-4")),
                ),
                (
                    "alias carrying tpool uuid alone",
                    Box::new({
                        let tp = tp.clone();
                        move |f: &mut Fake| {
                            f.names.retain(|n| n != "dm-4");
                            f.files.insert("/sys/block/dm-3/dm/uuid".into(), tp.clone());
                        }
                    }),
                ),
                (
                    "inactive name",
                    Box::new(|f: &mut Fake| {
                        f.files
                            .insert("/sys/block/dm-4/dm/name".into(), b"csilab-pool\n".to_vec());
                    }),
                ),
                (
                    "multiple matches",
                    Box::new(move |f: &mut Fake| {
                        f.files.insert("/sys/block/dm-3/dm/uuid".into(), tp.clone());
                    }),
                ),
                (
                    "malformed dev",
                    Box::new(|f: &mut Fake| {
                        f.files
                            .insert("/sys/block/dm-4/dev".into(), b"253:04\n".to_vec());
                    }),
                ),
                (
                    "missing uuid",
                    Box::new(|f: &mut Fake| {
                        f.files.remove("/sys/block/dm-4/dm/uuid");
                    }),
                ),
                (
                    "malformed uuid",
                    Box::new(|f: &mut Fake| {
                        f.files.insert(
                            "/sys/block/dm-4/dm/uuid".into(),
                            expected_uuid(VU, LU).into_bytes(),
                        );
                    }),
                ),
            ];
            for (what, edit) in cases {
                let mut f = active_layout(vec![healthy()]);
                edit(&mut f);
                assert!(run(&mut f).is_err(), "{what}");
                assert_eq!(f.status_calls, 0, "{what}");
            }
        }

        #[test]
        fn rename_or_drift_across_status_is_refused() {
            for (k, first, second) in [
                ("dm/name", "csilab-pool-tpool\n", "csilab-pool\n"),
                ("dev", "253:4\n", "253:5\n"),
                ("size", "524288\n", "1048576\n"),
            ] {
                let mut f = active_layout(vec![healthy()]);
                let q = f.drift.entry(format!("/sys/block/dm-4/{k}")).or_default();
                q.push_back(first.as_bytes().to_vec());
                q.push_back(second.as_bytes().to_vec());
                assert!(run(&mut f).is_err(), "{k}");
                assert_eq!(f.status_calls, 1, "never retried");
            }
        }

        #[test]
        fn pressure_and_health_veto_without_retry() {
            let (d, m) = (data_edge(), meta_edge());
            for (s, want) in [
                (data_line(d), Ok(())),
                (meta_line(m), Ok(())),
                (data_line(d + 1), Err(DATA_SHORT)),
                (meta_line(m + 1), Err(META_SHORT)),
                (data_line(4096), Err("kernel pool data full")),
                (meta_line(2048), Err("kernel pool metadata full")),
            ] {
                let mut f = active_layout(vec![s]);
                assert_eq!(run(&mut f), want.map_err(String::from));
                assert_eq!(f.status_calls, 1);
            }
            for s in [
                line("7 100/2048 400/4096 - ro discard_passdown queue_if_no_space - 1024 "),
                line(
                    "7 100/2048 400/4096 - rw discard_passdown queue_if_no_space needs_check 1024 ",
                ),
                line("Fail"),
                Err("dmsetup failed".into()),
            ] {
                let mut f = active_layout(vec![s.clone()]);
                let e = run(&mut f).unwrap_err();
                assert!(!e.contains("LVM-") && !e.contains("253"), "{e}");
                assert_eq!(f.status_calls, 1, "{s:?}");
            }
        }
    }

    mod next_guard {
        use super::super::fake::*;
        use super::super::*;

        fn inactive(status: Vec<Result<Vec<u8>, String>>) -> Fake {
            let mut f = big_layout(status);
            f.files
                .insert("/sys/block/dm-4/dm/name".into(), b"csilab-pool\n".to_vec());
            f.files
                .insert("/sys/block/dm-3/dm/uuid".into(), b"\n".to_vec());
            f
        }

        #[test]
        fn pins_either_name_then_requires_exact_match() {
            for mut f in [
                big_layout(vec![big_healthy(), big_line(500, 120)]),
                inactive(vec![big_healthy(), big_line(500, 120)]),
            ] {
                let mut g = NextGuard::default();
                let s = g.status_with(&mut f, VU, LU).unwrap();
                assert_eq!(s.data_total, 8192 * CHUNK_BYTES);
                // Changing usage within the cover is fine.
                assert!(g.status_with(&mut f, VU, LU).is_ok());
                assert_eq!(f.status_calls, 2);
            }
        }

        #[test]
        fn refusal_pins_nothing_and_fresh_guard_pins_anew() {
            let mut g = NextGuard::default();
            let mut f = big_layout(vec![big_line(two_data_edge() + 1, 100), big_healthy()]);
            assert_eq!(g.status_with(&mut f, VU, LU), Err(TWO_DATA_SHORT.into()));
            assert!(g.pinned.is_none());
            assert!(g.status_with(&mut f, VU, LU).is_ok());
            // A fresh guard accepts the other layout.
            let mut f = inactive(vec![big_healthy()]);
            assert!(NextGuard::default().status_with(&mut f, VU, LU).is_ok());
        }

        #[test]
        fn identity_drift_refuses_before_status() {
            let edits: Vec<(&str, &str, &str)> = vec![
                ("name switch", "/sys/block/dm-4/dm/name", "csilab-pool\n"),
                ("size growth", "/sys/block/dm-4/size", "2097152\n"),
            ];
            for (what, k, v) in edits {
                let mut g = NextGuard::default();
                let mut f = big_layout(vec![big_healthy(), big_healthy()]);
                assert!(g.status_with(&mut f, VU, LU).is_ok());
                f.files.insert(k.into(), v.as_bytes().to_vec());
                assert_eq!(
                    g.status_with(&mut f, VU, LU),
                    Err(ACTIVE_DRIFT.into()),
                    "{what}"
                );
                assert_eq!(f.status_calls, 1, "{what}");
            }
            // Same UUID moved to another dm-N (dev changes with it).
            let mut g = NextGuard::default();
            let mut f = big_layout(vec![big_healthy(), big_healthy()]);
            assert!(g.status_with(&mut f, VU, LU).is_ok());
            for p in ["dev", "dm/name", "dm/uuid", "size"] {
                let v = f.files.remove(&format!("/sys/block/dm-4/{p}")).unwrap();
                f.files.insert(format!("/sys/block/dm-5/{p}"), v);
            }
            f.files
                .insert("/sys/block/dm-5/dev".into(), b"253:5\n".to_vec());
            f.names.retain(|n| n != "dm-4");
            f.names.push("dm-5".into());
            assert_eq!(g.status_with(&mut f, VU, LU), Err(ACTIVE_DRIFT.into()));
            assert_eq!(f.status_calls, 1);
        }

        #[test]
        fn geometry_drift_refuses_even_when_ample() {
            for later in [
                big_raw("7 100/4096 400/8192 - rw discard_passdown queue_if_no_space - 1024 "),
                big_raw("7 100/2048 400/8191 - rw discard_passdown queue_if_no_space - 1024 "),
            ] {
                let mut g = NextGuard::default();
                let mut f = big_layout(vec![big_healthy(), later.clone()]);
                assert!(g.status_with(&mut f, VU, LU).is_ok());
                let r = g.status_with(&mut f, VU, LU);
                assert!(r.is_err(), "{later:?}");
                assert_eq!(f.status_calls, 2);
            }
        }

        #[test]
        fn pressure_by_one_block_refuses_after_pin() {
            for (s, e) in [
                (big_line(two_data_edge() + 1, 100), TWO_DATA_SHORT),
                (big_line(400, two_meta_edge() + 1), TWO_META_SHORT),
            ] {
                let mut g = NextGuard::default();
                let mut f = big_layout(vec![big_healthy(), s]);
                assert!(g.status_with(&mut f, VU, LU).is_ok());
                assert_eq!(g.status_with(&mut f, VU, LU), Err(e.into()));
            }
        }
    }

    mod next {
        use super::super::fake::*;
        use super::super::*;

        fn run(f: &mut Fake) -> Result<(), String> {
            check_next_with(f, VU, LU)
        }

        #[test]
        fn active_alias_layout_and_inactive_pool_name_pass() {
            let mut f = active_layout(vec![healthy()]);
            assert_eq!(run(&mut f), Ok(()));
            assert_eq!(f.status_calls, 1);
            // No thin active: the pool itself carries the -tpool UUID.
            let mut f = active_layout(vec![healthy()]);
            f.files
                .insert("/sys/block/dm-4/dm/name".into(), b"csilab-pool\n".to_vec());
            f.files
                .insert("/sys/block/dm-3/dm/uuid".into(), b"\n".to_vec());
            assert_eq!(run(&mut f), Ok(()));
        }

        #[test]
        fn identity_uncertainty_stops_before_status() {
            let tp = format!("{}\n", expected_uuid(VU, LU)).into_bytes();
            let cases: Vec<(&str, Box<dyn Fn(&mut Fake)>)> = vec![
                (
                    "missing",
                    Box::new(|f: &mut Fake| f.names.retain(|n| n != "dm-4")),
                ),
                (
                    "duplicate under foreign name",
                    Box::new(move |f: &mut Fake| {
                        f.files.insert("/sys/block/dm-0/dm/uuid".into(), tp.clone());
                    }),
                ),
                (
                    "unreadable entry",
                    Box::new(|f: &mut Fake| f.names.push("dm-9".into())),
                ),
                (
                    "non-canonical entry",
                    Box::new(|f: &mut Fake| f.names.push("dm-04".into())),
                ),
                (
                    "alias name",
                    Box::new(|f: &mut Fake| {
                        f.files.insert(
                            "/sys/block/dm-4/dm/name".into(),
                            b"csilab-pool_tdata\n".to_vec(),
                        );
                    }),
                ),
                (
                    "minor not N",
                    Box::new(|f: &mut Fake| {
                        f.files
                            .insert("/sys/block/dm-4/dev".into(), b"253:3\n".to_vec());
                    }),
                ),
                (
                    "malformed dev",
                    Box::new(|f: &mut Fake| {
                        f.files
                            .insert("/sys/block/dm-4/dev".into(), b"253:04\n".to_vec());
                    }),
                ),
                (
                    "missing size",
                    Box::new(|f: &mut Fake| {
                        f.files.remove("/sys/block/dm-4/size");
                    }),
                ),
                (
                    "zero size",
                    Box::new(|f: &mut Fake| {
                        f.files
                            .insert("/sys/block/dm-4/size".into(), b"0\n".to_vec());
                    }),
                ),
                (
                    "too many entries",
                    Box::new(|f: &mut Fake| {
                        f.names = (0..=MAX_DM_ENTRIES).map(|i| format!("sd{i}")).collect();
                    }),
                ),
            ];
            for (what, edit) in cases {
                let mut f = active_layout(vec![healthy()]);
                edit(&mut f);
                assert!(run(&mut f).is_err(), "{what}");
                assert_eq!(f.status_calls, 0, "{what}");
            }
        }

        #[test]
        fn drift_even_between_allowed_names_is_refused() {
            for (k, first, second) in [
                ("dm/name", "csilab-pool-tpool\n", "csilab-pool\n"),
                ("dev", "253:4\n", "253:5\n"),
                ("size", "524288\n", "1048576\n"),
            ] {
                let mut f = active_layout(vec![healthy()]);
                let q = f.drift.entry(format!("/sys/block/dm-4/{k}")).or_default();
                q.push_back(first.as_bytes().to_vec());
                q.push_back(second.as_bytes().to_vec());
                assert!(run(&mut f).is_err(), "{k}");
                assert_eq!(f.status_calls, 1, "never retried");
            }
            // UUID moving to another entry after the status read.
            let mut f = active_layout(vec![healthy()]);
            let tp = format!("{}\n", expected_uuid(VU, LU)).into_bytes();
            let q = f.drift.entry("/sys/block/dm-0/dm/uuid".into()).or_default();
            q.push_back(b"LVM-trial\n".to_vec());
            q.push_back(tp);
            assert!(run(&mut f).is_err());
            assert_eq!(f.status_calls, 1);
        }

        #[test]
        fn exhaustion_and_failed_status_veto_without_raw_data() {
            for s in [
                line("7 2048/2048 400/4096 - rw discard_passdown queue_if_no_space - 1024 "),
                line("7 100/2048 4096/4096 - rw discard_passdown queue_if_no_space - 1024 "),
                line("7 100/2048 400/4096 - ro discard_passdown queue_if_no_space - 1024 "),
                line("Fail"),
                Err("dmsetup failed".into()),
            ] {
                let mut f = active_layout(vec![s.clone()]);
                let e = run(&mut f).unwrap_err();
                assert!(!e.contains("LVM-") && !e.contains("253"), "{e}");
                assert_eq!(f.status_calls, 1, "never retried");
            }
        }
    }

    mod create_guard {
        use super::super::fake::*;
        use super::super::*;

        /// Pre-`lvcreate` layout: `dm-4` named `csilab-pool`, no alias.
        fn inactive(status: Vec<Result<Vec<u8>, String>>) -> Fake {
            let mut f = active_layout(status);
            f.files
                .insert("/sys/block/dm-4/dm/name".into(), b"csilab-pool\n".to_vec());
            f.files
                .insert("/sys/block/dm-3/dm/uuid".into(), b"\n".to_vec());
            f
        }

        fn activate(f: &mut Fake) {
            f.files.insert(
                "/sys/block/dm-4/dm/name".into(),
                b"csilab-pool-tpool\n".to_vec(),
            );
        }

        fn gate(g: &mut CreateGuard, f: &mut Fake) -> Result<(), String> {
            g.gate_with(f, VU, LU).map(|_| ())
        }

        #[test]
        fn stable_and_switched_post_create_layouts_pass() {
            for switch in [false, true] {
                let mut g = CreateGuard::default();
                let mut f = inactive(vec![healthy(); 5]);
                for i in 0..5 {
                    if switch && i == 3 {
                        activate(&mut f);
                    }
                    assert_eq!(gate(&mut g, &mut f), Ok(()), "gate {}", i + 1);
                }
                assert_eq!(f.status_calls, 5);
                // A sixth read is refused without I/O.
                assert_eq!(gate(&mut g, &mut f), Err(CREATE_SEQUENCE.into()));
                assert_eq!(f.status_calls, 5);
            }
        }

        #[test]
        fn gate_one_is_health_only_later_gates_cover_one_charge() {
            let short = data_line(data_edge() + 1);
            let mut g = CreateGuard::default();
            let mut f = inactive(vec![short.clone(), short]);
            assert_eq!(gate(&mut g, &mut f), Ok(()));
            assert_eq!(gate(&mut g, &mut f), Err(DATA_SHORT.into()));
            let mut g = CreateGuard::default();
            let mut f = inactive(vec![healthy(), meta_line(meta_edge() + 1)]);
            assert_eq!(gate(&mut g, &mut f), Ok(()));
            assert_eq!(gate(&mut g, &mut f), Err(META_SHORT.into()));
            // Exact edges pass at every later gate.
            let mut g = CreateGuard::default();
            let mut f = inactive(vec![
                healthy(),
                data_line(data_edge()),
                meta_line(meta_edge()),
                data_line(data_edge()),
                meta_line(meta_edge()),
            ]);
            for _ in 0..5 {
                assert_eq!(gate(&mut g, &mut f), Ok(()));
            }
        }

        #[test]
        fn pre_dispatch_switch_refuses_before_status() {
            for at in [1usize, 2] {
                // Name switch at gate 2 or 3 (allowed only at gate 4).
                let mut g = CreateGuard::default();
                let mut f = inactive(vec![healthy(); 5]);
                for _ in 0..at {
                    assert_eq!(gate(&mut g, &mut f), Ok(()));
                }
                activate(&mut f);
                assert_eq!(gate(&mut g, &mut f), Err(ACTIVE_DRIFT.into()));
                assert_eq!(f.status_calls, at as u32);
                // Never retried: the failed gate is spent.
                assert_eq!(gate(&mut g, &mut f), Err(CREATE_SEQUENCE.into()));
                assert_eq!(f.status_calls, at as u32);
                // Size switch on the same device.
                let mut g = CreateGuard::default();
                let mut f = inactive(vec![healthy(); 5]);
                for _ in 0..at {
                    assert_eq!(gate(&mut g, &mut f), Ok(()));
                }
                f.files
                    .insert("/sys/block/dm-4/size".into(), b"1048576\n".to_vec());
                assert_eq!(gate(&mut g, &mut f), Err(ACTIVE_DRIFT.into()));
                assert_eq!(f.status_calls, at as u32);
            }
        }

        #[test]
        fn switch_between_post_checks_refuses_before_status() {
            let mut g = CreateGuard::default();
            let mut f = inactive(vec![healthy(); 5]);
            for _ in 0..3 {
                assert_eq!(gate(&mut g, &mut f), Ok(()));
            }
            activate(&mut f);
            assert_eq!(gate(&mut g, &mut f), Ok(()));
            f.files
                .insert("/sys/block/dm-4/dm/name".into(), b"csilab-pool\n".to_vec());
            assert_eq!(gate(&mut g, &mut f), Err(ACTIVE_DRIFT.into()));
            assert_eq!(f.status_calls, 4);
        }

        #[test]
        fn totals_must_match_even_across_lvcreate() {
            // 400 of 8192 chunks reported on the same 524288 sectors: a
            // larger data total. And a smaller metadata total.
            let bigger =
                line("7 100/2048 400/8192 - rw discard_passdown queue_if_no_space - 1024 ");
            let smaller =
                line("7 100/1024 400/4096 - rw discard_passdown queue_if_no_space - 1024 ");
            for bad in [bigger, smaller] {
                for at in 1..5usize {
                    let mut g = CreateGuard::default();
                    let mut st = vec![healthy(); at];
                    st.push(bad.clone());
                    let mut f = inactive(st);
                    for i in 0..at {
                        if i == 3 {
                            activate(&mut f);
                        }
                        assert_eq!(gate(&mut g, &mut f), Ok(()));
                    }
                    if at == 3 {
                        activate(&mut f);
                    }
                    let r = gate(&mut g, &mut f);
                    if r.is_ok() {
                        // Only possible if the line does not decode
                        // differently; it must.
                        panic!("gate {} accepted drifted totals", at + 1);
                    }
                    assert_eq!(f.status_calls, at as u32 + 1, "never retried");
                }
            }
        }

        #[test]
        fn geometry_drift_outranks_pressure() {
            let mut g = CreateGuard::default();
            let mut f = inactive(vec![
                healthy(),
                line("7 100/1024 4000/4096 - rw discard_passdown queue_if_no_space - 1024 "),
            ]);
            assert_eq!(gate(&mut g, &mut f), Ok(()));
            assert_eq!(gate(&mut g, &mut f), Err(ACTIVE_DRIFT.into()));
        }

        #[test]
        fn out_of_sequence_and_failed_first_gate_refuse() {
            let mut g = CreateGuard::default();
            let mut f = inactive(vec![data_line(4096)]);
            assert_eq!(gate(&mut g, &mut f), Err("kernel pool data full".into()));
            assert!(g.totals().is_none());
            assert_eq!(gate(&mut g, &mut f), Err(CREATE_SEQUENCE.into()));
            assert_eq!(f.status_calls, 1);
        }

        #[test]
        fn lvs_totals_compare_exactly() {
            use drbd_csi::pool::PoolObservation;
            let mut g = CreateGuard::default();
            assert!(g.match_lvs(None).is_err());
            let mut f = inactive(vec![healthy()]);
            let s = g.gate_with(&mut f, VU, LU).unwrap();
            let o = PoolObservation {
                observed_at: 1,
                data_total: s.data_total,
                data_used: 0,
                meta_total: s.meta_total,
                meta_used: 0,
            };
            assert_eq!(g.match_lvs(Some(o)), Ok(()));
            assert_eq!(g.match_lvs(None), Err("no lvs pool sample".into()));
            for o in [
                PoolObservation {
                    data_total: s.data_total + 1,
                    ..o
                },
                PoolObservation {
                    data_total: s.data_total - CHUNK_BYTES,
                    ..o
                },
                PoolObservation {
                    meta_total: s.meta_total + 1,
                    ..o
                },
                PoolObservation {
                    meta_total: s.meta_total - 1,
                    ..o
                },
            ] {
                assert_eq!(g.match_lvs(Some(o)), Err(LVS_DRIFT.into()));
            }
        }
    }

    mod inspect {
        use super::super::fake::*;
        use super::super::*;

        fn state(s: Result<Vec<u8>, String>) -> (Result<Pressure, String>, String) {
            let mut f = with_mapper(vec![s.clone()]);
            let got = inspect_with(&mut f, VU, LU).map(|(_, p)| p);
            assert_eq!(f.status_calls, 1, "never retried");
            let guard = check_with(&mut with_mapper(vec![s]), VU, LU)
                .err()
                .unwrap_or_default();
            (got, guard)
        }

        #[test]
        fn states_match_guard_veto_at_thresholds() {
            let (d, m) = (data_edge(), meta_edge());
            for (s, want, guard) in [
                (healthy(), Pressure::Covered, ""),
                (data_line(d), Pressure::Covered, ""),
                (data_line(d + 1), Pressure::DataShort, DATA_SHORT),
                (data_line(4095), Pressure::DataShort, DATA_SHORT),
                (data_line(4096), Pressure::DataFull, DATA_FULL),
                (meta_line(m), Pressure::Covered, ""),
                (meta_line(m + 1), Pressure::MetaShort, META_SHORT),
                (meta_line(2047), Pressure::MetaShort, META_SHORT),
                // 100% metadata with free data is physical metadata full.
                (meta_line(2048), Pressure::MetaFull, META_FULL),
                // Priority: data full over metadata full; data short over
                // metadata short.
                (
                    line("7 2048/2048 4096/4096 - rw discard_passdown queue_if_no_space - 1024 "),
                    Pressure::DataFull,
                    DATA_FULL,
                ),
                (
                    line("7 2048/2048 4000/4096 - rw discard_passdown queue_if_no_space - 1024 "),
                    Pressure::MetaFull,
                    META_FULL,
                ),
                (
                    line(&format!(
                        "7 {}/2048 {}/4096 - rw discard_passdown queue_if_no_space - 1024 ",
                        m + 1,
                        d + 1
                    )),
                    Pressure::DataShort,
                    DATA_SHORT,
                ),
            ] {
                assert_eq!(state(s), (Ok(want), guard.to_string()));
            }
        }

        #[test]
        fn counters_are_the_decoded_ones() {
            let mut f = with_mapper(vec![meta_line(2048)]);
            let (s, p) = inspect_with(&mut f, VU, LU).unwrap();
            let r = parse_line(&meta_line(2048).unwrap(), SECTORS).unwrap();
            assert_eq!(p, Pressure::MetaFull);
            assert_eq!(
                (s.data_used, s.data_total, s.meta_used, s.meta_total),
                (r.data_used, r.data_total, r.meta_used, r.meta_total)
            );
            assert_eq!(s.meta_used, s.meta_total);
            assert!(s.data_used < s.data_total);
        }

        #[test]
        fn unhealthy_malformed_and_command_failures_give_no_state() {
            for s in [
                line("7 100/2048 400/4096 - ro discard_passdown queue_if_no_space - 1024 "),
                line(
                    "7 100/2048 400/4096 - rw discard_passdown queue_if_no_space needs_check 1024 ",
                ),
                line(
                    "7 100/2048 400/4096 - out_of_data_space discard_passdown queue_if_no_space - 1024 ",
                ),
                line("Fail"),
                line(
                    "7 100/2048 400/18446744073709551616 - rw discard_passdown queue_if_no_space - 1024 ",
                ),
                Ok(Vec::new()),
                Err("dmsetup failed".into()),
            ] {
                let mut f = with_mapper(vec![s.clone()]);
                assert!(inspect_with(&mut f, VU, LU).is_err(), "{s:?}");
                assert_eq!(f.status_calls, 1);
            }
        }

        #[test]
        fn identity_failures_before_and_after_read() {
            let mut f = with_mapper(vec![meta_line(2048)]);
            f.files
                .insert("/sys/dev/block/253:4/dm/name".into(), b"x\n".to_vec());
            assert!(inspect_with(&mut f, VU, LU).is_err());
            assert_eq!(f.status_calls, 0);
            // Drift after the read outranks a full report.
            let mut f = with_mapper(vec![meta_line(2048)]);
            let q = f
                .drift
                .entry("/sys/dev/block/253:4/size".into())
                .or_default();
            q.push_back(format!("{SECTORS}\n").into_bytes());
            q.push_back(b"1048576\n".to_vec());
            let e = inspect_with(&mut f, VU, LU).unwrap_err();
            assert!(e.contains("changed"), "{e}");
            assert_eq!(f.status_calls, 1);
        }

        #[test]
        fn guard_pin_still_refuses_before_status() {
            let mut g = InactiveGuard::default();
            let mut f = with_mapper(vec![healthy(), healthy()]);
            assert!(g.status_with(&mut f, VU, LU).is_ok());
            f.files
                .insert("/sys/dev/block/253:4/size".into(), b"1048576\n".to_vec());
            assert_eq!(g.status_with(&mut f, VU, LU), Err(ACTIVE_DRIFT.into()));
            assert_eq!(f.status_calls, 1);
        }
    }
}
