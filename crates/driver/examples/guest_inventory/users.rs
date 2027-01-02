//! Real, read-only user and mapping evidence for the bound `csilab/trial` LV
//! in one disposable QEMU guest. Lab use only.
//!
//! Collected facts: both fixed aliases `/dev/csilab/trial` and
//! `/dev/mapper/csilab-trial` resolve to block devices with the same rdev;
//! `/sys/dev/block/MAJ:MIN/dev` names that rdev; its `dm/uuid` and `size`
//! (checked by the caller with `lv::mapping::check`); an empty `holders`
//! directory; no `/proc/self/mountinfo` entry with that `MAJ:MIN`; and the
//! device-mapper open count from one bounded `/sbin/dmsetup` run with fixed
//! arguments and a cleared environment. Both aliases are re-read at the end
//! and must still name the same rdev. Any error or malformed output fails.
//!
//! `thin_mapped_sectors` (for `check-allocation`) runs the same bounded
//! runner once with fixed `status --noflush -j MAJ -m MIN` for the alias
//! rdev and accepts only the single-target thin line described at
//! `parse_thin`; both aliases are compared again afterwards.
//!
//! Limits: these are point-in-time reads, not a pin. A single mount
//! namespace, no DRBD (detached), and no concurrent writers, openers or
//! remaps between the reads and any later effect are fixture assumptions.
//! Mounts in other namespaces, openers that race the reads and stacked
//! users other than sysfs holders are not detected.

use std::io::Read;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const ALIASES: [&str; 2] = ["/dev/csilab/trial", "/dev/mapper/csilab-trial"];
const SYSFS_LIMIT: u64 = 4096;
const MOUNTINFO_LIMIT: u64 = 1 << 20;
const DMSETUP_LIMIT: u64 = 256;
const DMSETUP_TIMEOUT: Duration = Duration::from_secs(10);

/// Raw positive evidence. `dm_uuid` and `size` are unparsed sysfs bytes.
pub struct Evidence {
    pub dm_uuid: Vec<u8>,
    pub size: Vec<u8>,
    pub unmounted: bool,
    pub open: u32,
    /// The shared alias rdev, re-read at the end.
    pub rdev: u64,
}

/// The only holder name accepted while the trial LV is attached.
pub const DRBD_HOLDER: &str = "drbd100";

/// Canonical `dev` line of the fixture's DRBD minor 100.
const DRBD_DEV: (u32, u32) = (147, 100);

/// Read-only evidence while DRBD minor 100 holds the LV by design: the full
/// `attached_gate`, then exactly one bounded `dmsetup info` open count
/// selected only by the held rdev, then the full gate again. DRBD 9.3.4
/// open_backing_devices retains separate data and internal metadata files
/// on this same LV with a single holder link. Require exactly two opens.
/// There is no learning or fallback. This rejects an extra opener
/// present at the count read, not openers that race the reads, and is not
/// continuous exclusion. Not a clear-users observation and never fed to
/// `lv::decide`.
pub fn attached(rdev: u64, dm_uuid: &[u8], size: &[u8]) -> Result<(), String> {
    attached_steps(rdev, dm_uuid, size, attached_gate, dmsetup)
}

/// Empty-tuple refusal, gate, one open count by the held rdev (exactly 2),
/// gate. Any error stops all later observation. Injected for tests.
fn attached_steps(
    rdev: u64,
    dm_uuid: &[u8],
    size: &[u8],
    mut gate: impl FnMut(u64, &[u8], &[u8]) -> Result<(), String>,
    info: impl FnOnce(&[&str]) -> Result<Vec<u8>, String>,
) -> Result<(), String> {
    if rdev == 0 || dm_uuid.is_empty() || size.is_empty() {
        return Err("empty held identity".into());
    }
    gate(rdev, dm_uuid, size)?;
    let (maj, min) = split(rdev);
    let (maj, min) = (maj.to_string(), min.to_string());
    let buf = info(&open_args(&maj, &min))?;
    match parse_open(&buf) {
        Some(2) => {}
        Some(_) => return Err("unexpected open count".into()),
        None => return Err("malformed dmsetup output".into()),
    }
    gate(rdev, dm_uuid, size).map_err(|_| String::from("device changed during observation"))
}

/// Exactly `147:100\n`.
fn parse_drbd_dev(raw: &[u8]) -> Option<(u32, u32)> {
    parse_dev(raw.strip_suffix(b"\n")?).filter(|d| *d == DRBD_DEV)
}

/// Neither the LV nor the DRBD device appears in one mountinfo table.
fn neither_mounted(info: &[u8], lv: (u32, u32), drbd: (u32, u32)) -> Result<(), String> {
    let m = |(a, b): (u32, u32)| mounted(info, a, b).map_err(|e| format!("mountinfo: {e}"));
    if m(lv)? {
        return Err("device is mounted".into());
    }
    if m(drbd)? {
        return Err("DRBD device is mounted".into());
    }
    Ok(())
}

/// Read-only complete attached gate: both aliases still name `rdev`, the
/// sysfs `dev`, raw `dm/uuid` and `size` equal the held values, its only
/// holder is `drbd100`, that holder's only slave is this device (canonical
/// sysfs paths), `drbd100` itself has no holders, and no mount names the LV
/// or the DRBD device (`/sys/block/drbd100/dev`, exactly `147:100`).
fn attached_gate(rdev: u64, dm_uuid: &[u8], size: &[u8]) -> Result<(), String> {
    if alias_device()? != rdev {
        return Err("device changed".into());
    }
    let (maj, min) = split(rdev);
    let base = format!("/sys/dev/block/{maj}:{min}");
    if bounded(&format!("{base}/dev"), SYSFS_LIMIT)? != format!("{maj}:{min}\n").as_bytes() {
        return Err("sysfs dev mismatch".into());
    }
    if bounded(&format!("{base}/dm/uuid"), SYSFS_LIMIT)? != dm_uuid
        || bounded(&format!("{base}/size"), SYSFS_LIMIT)? != size
    {
        return Err("attached mapping changed".into());
    }
    let canon =
        |p: &str| std::fs::canonicalize(p).map_err(|_| String::from("cannot resolve sysfs"));
    let dev = canon(&base)?;
    let holder = sole_entry(&format!("{base}/holders"))?;
    if holder != DRBD_HOLDER {
        return Err("unexpected holder".into());
    }
    let drbd = canon(&format!("{base}/holders/{DRBD_HOLDER}"))?;
    if drbd != canon("/sys/block/drbd100")? {
        return Err("holder identity mismatch".into());
    }
    let drbd = drbd.to_str().ok_or("non-UTF-8 sysfs path")?.to_owned();
    let slave = sole_entry(&format!("{drbd}/slaves"))?;
    if canon(&format!("{drbd}/slaves/{slave}"))? != dev {
        return Err("holder slave mismatch".into());
    }
    let mut stacked =
        std::fs::read_dir(format!("{drbd}/holders")).map_err(|_| "cannot read DRBD holders")?;
    if stacked.next().is_some() {
        return Err("DRBD device has holders".into());
    }
    let drbd_dev = parse_drbd_dev(&bounded(&format!("{drbd}/dev"), SYSFS_LIMIT)?)
        .ok_or("DRBD dev mismatch")?;
    let info = bounded("/proc/self/mountinfo", MOUNTINFO_LIMIT)?;
    neither_mounted(&info, (maj, min), drbd_dev)?;
    if alias_device()? != rdev {
        return Err("device changed during observation".into());
    }
    Ok(())
}

/// The name of the only entry of a directory.
fn sole_entry(dir: &str) -> Result<String, String> {
    let names = std::fs::read_dir(dir)
        .map_err(|_| "cannot read sysfs directory")?
        .map(|e| {
            e.ok()
                .and_then(|e| e.file_name().into_string().ok())
                .ok_or("unreadable sysfs entry")
        })
        .collect::<Result<Vec<_>, _>>()?;
    only(names)
}

fn only(mut names: Vec<String>) -> Result<String, String> {
    match (names.pop(), names.is_empty()) {
        (Some(n), true) => Ok(n),
        _ => Err("expected exactly one sysfs entry".into()),
    }
}

pub fn collect() -> Result<Evidence, String> {
    let rdev = alias_device()?;
    let (maj, min) = split(rdev);
    let base = format!("/sys/dev/block/{maj}:{min}");
    if bounded(&format!("{base}/dev"), SYSFS_LIMIT)? != format!("{maj}:{min}\n").as_bytes() {
        return Err("sysfs dev mismatch".into());
    }
    let dm_uuid = bounded(&format!("{base}/dm/uuid"), SYSFS_LIMIT)?;
    let size = bounded(&format!("{base}/size"), SYSFS_LIMIT)?;
    let mut holders =
        std::fs::read_dir(format!("{base}/holders")).map_err(|_| "cannot read holders")?;
    if holders.next().is_some() {
        return Err("device has holders".into());
    }
    let info = bounded("/proc/self/mountinfo", MOUNTINFO_LIMIT)?;
    let mounted = mounted(&info, maj, min).map_err(|e| format!("mountinfo: {e}"))?;
    let open = dmsetup_open(maj, min)?;
    if alias_device()? != rdev {
        return Err("device changed during observation".into());
    }
    Ok(Evidence {
        dm_uuid,
        size,
        unmounted: !mounted,
        open,
        rdev,
    })
}

/// Both aliases must be block devices with the same nonzero rdev.
fn alias_device() -> Result<u64, String> {
    let mut rdev = None;
    for a in ALIASES {
        let m = std::fs::metadata(a).map_err(|_| format!("missing {a}"))?;
        if !m.file_type().is_block_device() || m.rdev() == 0 {
            return Err(format!("{a} is not a block device"));
        }
        match rdev {
            None => rdev = Some(m.rdev()),
            Some(r) if r == m.rdev() => {}
            Some(_) => return Err("aliases differ".into()),
        }
    }
    rdev.ok_or_else(|| "no alias".into())
}

/// Linux `dev_t` encoding as in glibc and musl `major`/`minor`.
fn split(dev: u64) -> (u32, u32) {
    let maj = ((dev >> 32) & 0xffff_f000) | ((dev >> 8) & 0xfff);
    let min = ((dev >> 12) & 0xffff_ff00) | (dev & 0xff);
    (maj as u32, min as u32)
}

fn bounded(path: &str, limit: u64) -> Result<Vec<u8>, String> {
    let f = std::fs::File::open(path).map_err(|_| format!("cannot read {path}"))?;
    let mut buf = Vec::new();
    f.take(limit + 1)
        .read_to_end(&mut buf)
        .map_err(|_| format!("cannot read {path}"))?;
    if buf.len() as u64 > limit {
        return Err(format!("{path} too large"));
    }
    Ok(buf)
}

/// Decimal `u32` without sign or leading zero (except `0`).
fn dec(b: &[u8]) -> Option<u32> {
    if b.is_empty() || (b.len() > 1 && b[0] == b'0') {
        return None;
    }
    b.iter().try_fold(0u32, |n, &c| {
        c.is_ascii_digit().then_some(())?;
        n.checked_mul(10)?.checked_add(u32::from(c - b'0'))
    })
}

fn parse_dev(b: &[u8]) -> Option<(u32, u32)> {
    let i = b.iter().position(|&c| c == b':')?;
    Some((dec(&b[..i])?, dec(&b[i + 1..])?))
}

/// Whether any well-formed mountinfo line names `maj:min`. Every line must
/// parse (proc(5): ID PARENT MAJ:MIN ROOT MOUNT OPTS [OPTIONAL...] - TYPE
/// SOURCE SUPER), otherwise the whole table is rejected.
fn mounted(raw: &[u8], maj: u32, min: u32) -> Result<bool, &'static str> {
    let body = raw.strip_suffix(b"\n").ok_or("missing final newline")?;
    if body.is_empty() {
        return Err("empty");
    }
    let mut found = false;
    for line in body.split(|&c| c == b'\n') {
        let f: Vec<&[u8]> = line.split(|&c| c == b' ').collect();
        if f.iter().any(|x| x.is_empty() || x.contains(&0)) {
            return Err("empty field");
        }
        let sep = f
            .iter()
            .skip(6)
            .position(|x| *x == b"-")
            .ok_or("missing separator")?
            + 6;
        if f.len() != sep + 4 {
            return Err("field count");
        }
        dec(f[0]).zip(dec(f[1])).ok_or("bad mount id")?;
        if parse_dev(f[2]).ok_or("bad device")? == (maj, min) {
            found = true;
        }
    }
    Ok(found)
}

/// One line: optional space padding around a decimal count.
fn parse_open(raw: &[u8]) -> Option<u32> {
    let line = raw.strip_suffix(b"\n")?;
    if line.contains(&b'\n') {
        return None;
    }
    let start = line.iter().position(|&c| c != b' ')?;
    let end = line.iter().rposition(|&c| c != b' ')? + 1;
    dec(&line[start..end])
}

/// One bounded `dmsetup info` by device number. No retry.
fn dmsetup_open(maj: u32, min: u32) -> Result<u32, String> {
    let (maj, min) = (maj.to_string(), min.to_string());
    let buf = dmsetup(&open_args(&maj, &min))?;
    parse_open(&buf).ok_or_else(|| "malformed dmsetup output".into())
}

/// Fixed `dmsetup info` open-count arguments selected by device number.
fn open_args<'a>(maj: &'a str, min: &'a str) -> [&'a str; 9] {
    [
        "info",
        "-c",
        "--noheadings",
        "-o",
        "open",
        "-j",
        maj,
        "-m",
        min,
    ]
}

/// Fixed geometry of the trial LV: 128 MiB in 512-byte sectors.
const TRIAL_SECTORS: u64 = 262_144;
/// Required pool chunk: 64 KiB in sectors.
const CHUNK_SECTORS: u64 = 128;

/// Mapped sectors of the bound trial thin LV from one fixed, bounded
/// `dmsetup status --noflush` by the alias rdev. Both aliases must name the
/// same rdev before and after. Point in time; read-only; no retry.
pub fn thin_mapped_sectors() -> Result<u64, String> {
    let rdev = alias_device()?;
    let (maj, min) = split(rdev);
    let (maj, min) = (maj.to_string(), min.to_string());
    let buf = dmsetup(&["status", "--noflush", "-j", &maj, "-m", &min])?;
    let mapped = parse_thin(&buf).ok_or("malformed or impossible thin status")?;
    if alias_device()? != rdev {
        return Err("device changed during observation".into());
    }
    Ok(mapped)
}

/// Mapped sectors of the held trial thin LV. `rdev`, `dm_uuid` and `size`
/// are the exact nonzero held tuple established under admission. Before and
/// after one fixed, bounded `dmsetup status --noflush` selected only by the
/// held rdev, both aliases must name that rdev, and the sysfs `dev` line,
/// raw `dm/uuid` and `size` must equal the held values. Point in time;
/// cannot detect between-read ABA and confers no authority; read-only; no
/// retry. Errors never carry identifiers or raw output.
pub fn held_thin_mapped_sectors(rdev: u64, dm_uuid: &[u8], size: &[u8]) -> Result<u64, String> {
    held_steps(rdev, dm_uuid, size, held_identity, dmsetup)
}

/// Read-only identity gate against the held tuple.
fn held_identity(rdev: u64, dm_uuid: &[u8], size: &[u8]) -> Result<(), String> {
    if alias_device()? != rdev {
        return Err("device changed".into());
    }
    let (maj, min) = split(rdev);
    let base = format!("/sys/dev/block/{maj}:{min}");
    if bounded(&format!("{base}/dev"), SYSFS_LIMIT)? != format!("{maj}:{min}\n").as_bytes() {
        return Err("sysfs dev mismatch".into());
    }
    if bounded(&format!("{base}/dm/uuid"), SYSFS_LIMIT)? != dm_uuid
        || bounded(&format!("{base}/size"), SYSFS_LIMIT)? != size
    {
        return Err("held mapping changed".into());
    }
    Ok(())
}

/// Gate, one status read by the held rdev, gate, then parse. Injected
/// callbacks for adverse tests.
fn held_steps(
    rdev: u64,
    dm_uuid: &[u8],
    size: &[u8],
    mut gate: impl FnMut(u64, &[u8], &[u8]) -> Result<(), String>,
    status: impl FnOnce(&[&str]) -> Result<Vec<u8>, String>,
) -> Result<u64, String> {
    if rdev == 0 || dm_uuid.is_empty() || size.is_empty() {
        return Err("empty held identity".into());
    }
    gate(rdev, dm_uuid, size)?;
    let (maj, min) = split(rdev);
    let (maj, min) = (maj.to_string(), min.to_string());
    let buf = status(&["status", "--noflush", "-j", &maj, "-m", &min])?;
    gate(rdev, dm_uuid, size).map_err(|_| String::from("device changed during observation"))?;
    parse_thin(&buf).ok_or_else(|| "malformed or impossible thin status".into())
}

/// Canonical decimal `u64`: ASCII digits only, no sign or leading zero
/// (except `0`), no overflow.
fn dec64(b: &[u8]) -> Option<u64> {
    if b.is_empty() || (b.len() > 1 && b[0] == b'0') {
        return None;
    }
    b.iter().try_fold(0u64, |n, &c| {
        c.is_ascii_digit().then_some(())?;
        n.checked_mul(10)?.checked_add(u64::from(c - b'0'))
    })
}

/// Exactly `0 262144 thin MAPPED HIGHEST\n` (Linux thin target status, in
/// sectors; HIGHEST is the inclusive highest mapped sector or `-` when
/// nothing is mapped). Requires 64 KiB chunks: MAPPED is a multiple of 128
/// and at most the LV length; `-` iff MAPPED is 0; otherwise HIGHEST is
/// inside the LV, HIGHEST+1 is chunk-aligned and covers MAPPED. `Fail`,
/// multiple targets, extra fields or any other form is rejected.
fn parse_thin(raw: &[u8]) -> Option<u64> {
    let line = raw.strip_suffix(b"\n")?;
    if line.contains(&b'\n') {
        return None;
    }
    let rest = line.strip_prefix(b"0 262144 thin ")?;
    let mut f = rest.split(|&c| c == b' ');
    let (m, h) = (f.next()?, f.next()?);
    if f.next().is_some() {
        return None;
    }
    let mapped = dec64(m)?;
    if mapped % CHUNK_SECTORS != 0 || mapped > TRIAL_SECTORS {
        return None;
    }
    if h == b"-" {
        return (mapped == 0).then_some(0);
    }
    let end = dec64(h)?.checked_add(1)?;
    if mapped == 0 || end > TRIAL_SECTORS || end % CHUNK_SECTORS != 0 || end < mapped {
        return None;
    }
    Some(mapped)
}

/// One bounded `/sbin/dmsetup` run with fixed arguments and a cleared
/// environment. Returns raw stdout. No retry.
pub(crate) fn dmsetup(args: &[&str]) -> Result<Vec<u8>, String> {
    let deadline = Instant::now() + DMSETUP_TIMEOUT;
    let mut child = Command::new("/sbin/dmsetup")
        .args(args)
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LC_ALL", "C")
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| "dmsetup spawn failed")?;
    let out = child.stdout.take().ok_or("dmsetup stdout")?;
    let reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        out.take(DMSETUP_LIMIT + 1)
            .read_to_end(&mut buf)
            .map(|_| buf)
    });
    // A successful child exit does not imply EOF. Never join a blocked
    // reader if a descendant has inherited stdout. This one-shot observer
    // exits on error and only manages the direct child.
    loop {
        let status = child.try_wait();
        if Instant::now() >= deadline || status.is_err() {
            let _ = child.kill();
            let _ = child.wait();
            return Err("dmsetup wait failed or timed out".into());
        }
        if let Ok(Some(st)) = status {
            if !st.success() {
                return Err("dmsetup failed".into());
            }
            if reader.is_finished() {
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let buf = reader
        .join()
        .ok()
        .and_then(Result::ok)
        .ok_or("dmsetup read failed")?;
    if Instant::now() >= deadline || buf.len() as u64 > DMSETUP_LIMIT {
        return Err("late or oversized dmsetup output".into());
    }
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    const LINE: &[u8] =
        b"36 35 253:3 / /root/lifecycle/mnt rw,relatime - ext4 /dev/mapper/csilab-trial rw\n";

    #[test]
    fn requires_exactly_one_entry() {
        assert_eq!(only(vec!["drbd100".into()]), Ok("drbd100".into()));
        assert!(only(vec![]).is_err());
        assert!(only(vec!["drbd100".into(), "dm-4".into()]).is_err());
    }

    #[test]
    fn splits_dev_t() {
        assert_eq!(split(0xfd10), (253, 16));
        assert_eq!(split(0), (0, 0));
        assert_eq!(split(0x0000_0fff_ffff_ffff), (0xfff, u32::MAX));
        assert_eq!(split(0xffff_f000_0000_0000 | 0xfff00), (0xffff_ffff, 0));
    }

    #[test]
    fn finds_mounts() {
        let root = b"1 0 254:0 / / rw - ext4 /dev/vda3 rw\n";
        let opt = b"2 1 253:3 / /m rw shared:1 master:2 - ext4 /dev/dm-3 rw\n";
        assert_eq!(mounted(root, 253, 3), Ok(false));
        assert_eq!(mounted(LINE, 253, 3), Ok(true));
        assert_eq!(mounted(opt, 253, 3), Ok(true));
        assert_eq!(mounted(&[&root[..], LINE].concat(), 253, 3), Ok(true));
        assert_eq!(mounted(LINE, 253, 30), Ok(false));
        assert_eq!(mounted(LINE, 25, 3), Ok(false));
    }

    #[test]
    fn rejects_adverse_mountinfo() {
        let good = LINE.to_vec();
        let mut nul = good.clone();
        nul[10] = 0;
        for bad in [
            b"".to_vec(),
            b"\n".to_vec(),
            good[..good.len() - 1].to_vec(),
            [&good[..], b"\n"].concat(),
            [&good[..], &good[..good.len() - 1]].concat(),
            b"36 35 253:3 / /m rw ext4 /dev/x rw\n".to_vec(),
            b"36 35 253:3 / /m - ext4 /dev/x rw\n".to_vec(),
            b"36 35 253:3 / /m rw - ext4 /dev/x\n".to_vec(),
            b"36 35 253:3 / /m rw - ext4 /dev/x rw extra\n".to_vec(),
            b"36 35 253:3 / /m  rw - ext4 /dev/x rw\n".to_vec(),
            b"36 35 0253:3 / /m rw - ext4 /dev/x rw\n".to_vec(),
            b"36 35 253:03 / /m rw - ext4 /dev/x rw\n".to_vec(),
            b"36 35 253 / /m rw - ext4 /dev/x rw\n".to_vec(),
            b"36 35 253:3:1 / /m rw - ext4 /dev/x rw\n".to_vec(),
            b"36 35 -253:3 / /m rw - ext4 /dev/x rw\n".to_vec(),
            b"36 35 4294967296:3 / /m rw - ext4 /dev/x rw\n".to_vec(),
            b"x 35 253:3 / /m rw - ext4 /dev/x rw\n".to_vec(),
            b"36 35 253:3 / /m rw\t- ext4 /dev/x rw\n".to_vec(),
            nul,
        ] {
            assert!(
                mounted(&bad, 253, 3).is_err(),
                "{:?}",
                String::from_utf8_lossy(&bad)
            );
        }
    }

    #[test]
    fn parses_open_count() {
        assert_eq!(parse_open(b"0\n"), Some(0));
        assert_eq!(parse_open(b"    0\n"), Some(0));
        assert_eq!(parse_open(b"  2  \n"), Some(2));
        assert_eq!(parse_open(b"4294967295\n"), Some(u32::MAX));
        for bad in [
            &b""[..],
            b"\n",
            b"0",
            b"   \n",
            b"0\n0\n",
            b"0\n\n",
            b"\n0\n",
            b"-1\n",
            b"+1\n",
            b"01\n",
            b"0 0\n",
            b"\t0\n",
            b"0\0\n",
            b"x\n",
            b"4294967296\n",
            b"Device does not exist.\n",
        ] {
            assert_eq!(parse_open(bad), None, "{:?}", String::from_utf8_lossy(bad));
        }
    }

    #[test]
    fn parses_thin_status() {
        assert_eq!(parse_thin(b"0 262144 thin 0 -\n"), Some(0));
        assert_eq!(parse_thin(b"0 262144 thin 128 127\n"), Some(128));
        // Sparse: one chunk near the end.
        assert_eq!(parse_thin(b"0 262144 thin 128 262143\n"), Some(128));
        assert_eq!(parse_thin(b"0 262144 thin 1024 131071\n"), Some(1024));
        // Full.
        assert_eq!(parse_thin(b"0 262144 thin 262144 262143\n"), Some(262_144));
    }

    #[test]
    fn rejects_adverse_thin_status() {
        for bad in [
            &b""[..],
            b"\n",
            b"0 262144 thin 0 -",
            b"0 262144 thin 0 -\n\n",
            b"0 262144 thin 0 -\n0 262144 thin 0 -\n",
            b"0 131072 thin 0 -\n0 131072 thin 0 -\n",
            b"0 262144 thin Fail\n",
            b"0 262144 thin\n",
            b"0 262144 thin \n",
            b"0 262144 thin 0\n",
            b"0 262144 thin 0 - x\n",
            b"0 262144 thin 0  -\n",
            b"0 262144 thin 0 -\0\n",
            b" 0 262144 thin 0 -\n",
            b"0 262144 thin-pool 0 -\n",
            b"0 262144 linear 0 -\n",
            b"0 262143 thin 0 -\n",
            b"0 262144 thin\t0 -\n",
            b"trial: 0 262144 thin 0 -\n",
            b"0 262144 thin +128 127\n",
            b"0 262144 thin -128 127\n",
            b"0 262144 thin 0128 127\n",
            b"0 262144 thin 128 0127\n",
            b"0 262144 thin 18446744073709551616 127\n",
            b"0 262144 thin 128 18446744073709551615\n",
            // Unaligned or impossible.
            b"0 262144 thin 64 127\n",
            b"0 262144 thin 128 126\n",
            b"0 262144 thin 128 128\n",
            b"0 262144 thin 256 127\n",
            b"0 262144 thin 262272 262143\n",
            b"0 262144 thin 128 262271\n",
            b"0 262144 thin 128 -\n",
            b"0 262144 thin 0 127\n",
            b"0 262144 thin 0 0\n",
        ] {
            assert_eq!(parse_thin(bad), None, "{:?}", String::from_utf8_lossy(bad));
        }
    }

    #[test]
    fn canonical_u64() {
        assert_eq!(dec64(b"0"), Some(0));
        assert_eq!(dec64(b"18446744073709551615"), Some(u64::MAX));
        for bad in [
            &b""[..],
            b"00",
            b"01",
            b"+1",
            b"-1",
            b" 1",
            b"1a",
            b"18446744073709551616",
        ] {
            assert_eq!(dec64(bad), None);
        }
    }

    /// Held rdev 253:3.
    const RDEV: u64 = (253 << 8) | 3;
    type World = (u64, &'static [u8], &'static [u8]);
    const GOOD: World = (RDEV, b"LVM-abc\n", b"262144\n");

    /// Runs `held_steps` against the held `GOOD` tuple; `worlds[i]` is the
    /// observed identity at gate call `i` (aliases, uuid, size).
    fn held(
        worlds: &[World],
        out: Result<&'static [u8], &'static str>,
    ) -> (Result<u64, String>, usize, Vec<Vec<String>>) {
        let mut gates = 0;
        let mut reqs = Vec::new();
        let r = held_steps(
            GOOD.0,
            GOOD.1,
            GOOD.2,
            |r, u, s| {
                let w = worlds[gates];
                gates += 1;
                if w.0 != r {
                    return Err("device changed".into());
                }
                if w.1 != u || w.2 != s {
                    return Err("held mapping changed".into());
                }
                Ok(())
            },
            |args| {
                reqs.push(args.iter().map(|a| a.to_string()).collect());
                out.map(<[u8]>::to_vec).map_err(String::from)
            },
        );
        (r, gates, reqs)
    }

    fn exact() -> Vec<Vec<String>> {
        vec![
            ["status", "--noflush", "-j", "253", "-m", "3"]
                .map(String::from)
                .to_vec(),
        ]
    }

    #[test]
    fn held_stable_read_selects_held_rdev() {
        let (r, gates, reqs) = held(&[GOOD, GOOD], Ok(b"0 262144 thin 1024 131071\n"));
        assert_eq!(r, Ok(1024));
        assert_eq!(gates, 2);
        assert_eq!(reqs, exact());
    }

    #[test]
    fn held_pre_change_never_reads_status() {
        let other = (253 << 8) | 4;
        for pre in [
            // Both aliases agree on another rdev (restored later).
            (other, GOOD.1, GOOD.2),
            (RDEV, &b"LVM-xyz\n"[..], GOOD.2),
            (RDEV, GOOD.1, &b"262145\n"[..]),
        ] {
            let (r, gates, reqs) = held(&[pre, GOOD], Ok(b"0 262144 thin 0 -\n"));
            assert!(r.is_err());
            assert_eq!(gates, 1);
            assert!(reqs.is_empty());
        }
    }

    #[test]
    fn held_post_drift_or_bad_status_fails() {
        let other = (253 << 8) | 4;
        for post in [
            (other, GOOD.1, GOOD.2),
            (RDEV, &b"LVM-xyz\n"[..], GOOD.2),
            (RDEV, GOOD.1, &b"0\n"[..]),
        ] {
            let (r, gates, reqs) = held(&[GOOD, post], Ok(b"0 262144 thin 128 127\n"));
            assert_eq!(r, Err("device changed during observation".into()));
            assert_eq!((gates, reqs), (2, exact()));
        }
        // Failed status: no second gate, no measurement.
        let (r, gates, reqs) = held(&[GOOD, GOOD], Err("dmsetup failed"));
        assert!(r.is_err());
        assert_eq!((gates, reqs.len()), (1, 1));
        for bad in [&b""[..], b"0 262144 thin 128 127", b"0 262144 error\n"] {
            let (r, gates, reqs) = held(&[GOOD, GOOD], Ok(bad));
            assert!(r.is_err());
            assert_eq!((gates, reqs.len()), (2, 1));
        }
    }

    #[test]
    fn held_rejects_empty_evidence() {
        for (r, u, s) in [
            (0, GOOD.1, GOOD.2),
            (RDEV, &b""[..], GOOD.2),
            (RDEV, GOOD.1, &b""[..]),
        ] {
            let out = held_steps(
                r,
                u,
                s,
                |_, _, _| panic!("unexpected identity check"),
                |_| panic!("unexpected status request"),
            );
            assert_eq!(out, Err("empty held identity".into()));
        }
    }

    /// Held rdev 253:300 (minor uses the split high bits).
    const ARDEV: u64 = 0x0010_fd2c;
    const AGOOD: World = (ARDEV, b"LVM-abc\n", b"262144\n");

    /// Runs `attached_steps` against `AGOOD`; `worlds[i]` is the identity
    /// at gate call `i`. Returns result, gate calls and info requests,
    /// with a trace of the call order.
    fn att(
        worlds: &[World],
        out: Result<&'static [u8], &'static str>,
    ) -> (Result<(), String>, Vec<&'static str>, Vec<Vec<String>>) {
        let trace = std::cell::RefCell::new(Vec::new());
        let mut gates = 0;
        let mut reqs = Vec::new();
        let r = attached_steps(
            AGOOD.0,
            AGOOD.1,
            AGOOD.2,
            |r, u, s| {
                trace.borrow_mut().push("gate");
                let w = worlds[gates];
                gates += 1;
                if (w.0, w.1, w.2) != (r, u, s) {
                    return Err("attached mapping changed".into());
                }
                Ok(())
            },
            |args| {
                trace.borrow_mut().push("info");
                reqs.push(args.iter().map(|a| a.to_string()).collect());
                out.map(<[u8]>::to_vec).map_err(String::from)
            },
        );
        (r, trace.into_inner(), reqs)
    }

    fn att_exact() -> Vec<Vec<String>> {
        vec![
            [
                "info",
                "-c",
                "--noheadings",
                "-o",
                "open",
                "-j",
                "253",
                "-m",
                "300",
            ]
            .map(String::from)
            .to_vec(),
        ]
    }

    #[test]
    fn attached_requires_two_opens_between_gates() {
        assert_eq!(split(ARDEV), (253, 300));
        let (r, trace, reqs) = att(&[AGOOD, AGOOD], Ok(b"    2\n"));
        assert_eq!(r, Ok(()));
        assert_eq!(trace, ["gate", "info", "gate"]);
        assert_eq!(reqs, att_exact());
    }

    #[test]
    fn attached_rejects_other_counts_without_postcheck() {
        for bad in [
            &b"0\n"[..],
            b"1\n",
            b"3\n",
            b"4294967295\n",
            b"",
            b"2",
            b"2\n2\n",
            b"02\n",
            b"x\n",
        ] {
            let (r, trace, reqs) = att(&[AGOOD, AGOOD], Ok(bad));
            assert!(r.is_err(), "{:?}", String::from_utf8_lossy(bad));
            assert_eq!(trace, ["gate", "info"]);
            assert_eq!(reqs, att_exact());
        }
        let (r, trace, _) = att(&[AGOOD, AGOOD], Err("dmsetup failed"));
        assert_eq!(r, Err("dmsetup failed".into()));
        assert_eq!(trace, ["gate", "info"]);
    }

    #[test]
    fn attached_pre_failure_never_counts() {
        for pre in [
            ((253 << 8) | 4, AGOOD.1, AGOOD.2),
            (ARDEV, &b"LVM-xyz\n"[..], AGOOD.2),
            (ARDEV, AGOOD.1, &b"262145\n"[..]),
        ] {
            let (r, trace, reqs) = att(&[pre, AGOOD], Ok(b"2\n"));
            assert!(r.is_err());
            assert_eq!(trace, ["gate"]);
            assert!(reqs.is_empty());
        }
    }

    #[test]
    fn attached_post_drift_fails() {
        for post in [
            ((253 << 8) | 4, AGOOD.1, AGOOD.2),
            (ARDEV, &b"LVM-xyz\n"[..], AGOOD.2),
            (ARDEV, AGOOD.1, &b"0\n"[..]),
        ] {
            let (r, trace, reqs) = att(&[AGOOD, post], Ok(b"2\n"));
            assert_eq!(r, Err("device changed during observation".into()));
            assert_eq!(trace, ["gate", "info", "gate"]);
            assert_eq!(reqs, att_exact());
        }
    }

    #[test]
    fn attached_rejects_empty_tuple_before_io() {
        for (r, u, s) in [
            (0, AGOOD.1, AGOOD.2),
            (ARDEV, &b""[..], AGOOD.2),
            (ARDEV, AGOOD.1, &b""[..]),
        ] {
            let out = attached_steps(
                r,
                u,
                s,
                |_, _, _| panic!("unexpected gate"),
                |_| panic!("unexpected info request"),
            );
            assert_eq!(out, Err("empty held identity".into()));
        }
    }

    #[test]
    fn parses_drbd_dev_exactly() {
        assert_eq!(parse_drbd_dev(b"147:100\n"), Some((147, 100)));
        for bad in [
            &b""[..],
            b"\n",
            b"147:100",
            b"147:100\n\n",
            b"147:101\n",
            b"148:100\n",
            b"0147:100\n",
            b"147:0100\n",
            b" 147:100\n",
            b"147:100 \n",
            b"147 100\n",
            b"147:100:0\n",
            b"253:300\n",
        ] {
            assert_eq!(
                parse_drbd_dev(bad),
                None,
                "{:?}",
                String::from_utf8_lossy(bad)
            );
        }
    }

    #[test]
    fn refuses_lv_or_drbd_mount() {
        let lv = (253, 300);
        let root = b"1 0 254:0 / / rw - ext4 /dev/vda3 rw\n";
        let on_lv = b"2 1 253:300 / /m rw - ext4 /dev/dm-3 rw\n";
        let on_drbd = b"3 1 147:100 / /d rw - ext4 /dev/drbd100 rw\n";
        assert_eq!(neither_mounted(root, lv, DRBD_DEV), Ok(()));
        assert_eq!(
            neither_mounted(&[&root[..], on_lv].concat(), lv, DRBD_DEV),
            Err("device is mounted".into())
        );
        assert_eq!(
            neither_mounted(&[&root[..], on_drbd].concat(), lv, DRBD_DEV),
            Err("DRBD device is mounted".into())
        );
        assert!(neither_mounted(b"", lv, DRBD_DEV).is_err());
        assert!(neither_mounted(b"1 0 254:0 / / rw\n", lv, DRBD_DEV).is_err());
    }
}
