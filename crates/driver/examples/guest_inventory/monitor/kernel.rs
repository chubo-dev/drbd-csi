//! Independent kernel pressure veto for `monitor-pool`. Read-only.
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
//! error. This only vetoes; it never relaxes `lvs`, grants admission or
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
    let dev = io.sysfs(&format!("{base}/dev"))?;
    let dev = std::str::from_utf8(&dev)
        .ok()
        .and_then(|s| s.strip_suffix('\n'))
        .filter(|s| {
            s.split_once(':').is_some_and(|(a, b)| {
                [a, b].iter().all(|x| {
                    !x.is_empty()
                        && x.bytes().all(|c| c.is_ascii_digit())
                        && (x.len() == 1 || !x.starts_with('0'))
                        && x.parse::<u32>().is_ok()
                })
            })
        })
        .ok_or("malformed pool sysfs dev")?
        .to_owned();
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
    let bad = || String::from("malformed pool status");
    let line = raw.strip_suffix(b"\n").ok_or_else(bad)?;
    if line.contains(&b'\n') {
        return Err(bad());
    }
    let line = std::str::from_utf8(line).map_err(|_| bad())?;
    let payload = line
        .strip_prefix(&format!("0 {sectors} thin-pool "))
        .ok_or_else(bad)?;
    let payload = if payload.ends_with(' ') {
        payload.to_owned()
    } else {
        format!("{payload} ")
    };
    decode(&payload, CHUNK_BYTES, sectors).map_err(|e| format!("pool status: {e:?}"))
}

/// Identity, one status read, identity again; then decode and veto.
pub fn check_with(io: &mut impl Io, vg_uuid: &str, pool_uuid: &str) -> Result<(), String> {
    let uuid = expected_uuid(vg_uuid, pool_uuid);
    let before = identity(io, &uuid)?;
    let (major, minor) = before.0.split_once(':').ok_or("missing device number")?;
    let raw = io.dmsetup(&["status", "--noflush", "-j", major, "-m", minor])?;
    if identity(io, &uuid).map_err(|_| String::from("pool mapping changed"))? != before {
        return Err("pool mapping changed during observation".into());
    }
    let s = parse_line(&raw, before.1)?;
    if s.data_used >= s.data_total {
        return Err("kernel pool data full".into());
    }
    if s.meta_used >= s.meta_total {
        return Err("kernel pool metadata full".into());
    }
    Ok(())
}

pub fn check(vg_uuid: &str, pool_uuid: &str) -> Result<(), String> {
    check_with(&mut Real, vg_uuid, pool_uuid)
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
}
