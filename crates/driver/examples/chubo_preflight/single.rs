//! Opt-in `--single-pv` mode for `chubo_preflight`.
//!
//! `chubo_preflight VG VG_UUID POOL POOL_UUID --single-pv BOOT_ID MAJ:MIN`
//! validates every argument first, then brackets the unchanged v1
//! profile/poll/profile run with two read-only sysfs observations. Both must
//! show the boot approved by the trusted OS and the same complete graph: one
//! `dm-N` thin pool pinned by its exact LVM `-tpool` DM UUID, exactly two
//! distinct `dm-N` slaves, and one identical direct whole disk under each,
//! whose `dev` equals the approved `MAJ:MIN` and which has no slaves and is
//! not a partition. It never opens devices, discovers, guesses or falls back.
//! A device number is a per-boot approval only. It is not a stable identity
//! and success does not imply exclusive access or readiness.

#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use super::check::{self, Args};
use drbd_csi::poll::{Clock, Runner};
use std::ffi::OsString;
use std::io::Read;
use std::path::{Path, PathBuf};

/// Printed only on an exact v2 match.
pub const MATCHED: &str = "chubo-preflight-v2 single-pv graph-profile-pool-profile-graph matched";
/// The literal selecting this mode at argument position five.
pub const FLAG: &str = "--single-pv";
/// Bound for each sysfs or procfs file read.
const MAX_READ: u64 = 256;
/// Bound for entries in one directory listing.
const MAX_ENTRIES: usize = 4096;

/// Reason for refusal. Never printed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// Invalid v2 arguments, including any v1 argument refusal.
    Args,
    /// The first observation did not match. No `lvs` ran.
    Graph,
    /// The unchanged v1 run refused.
    Base(check::Refusal),
    /// The second observation failed or differed from the first.
    Drift,
}

/// Validated v2 arguments.
#[derive(Debug, PartialEq, Eq)]
pub struct Single {
    base: Args,
    boot: String,
    dev: String,
    tpool_uuid: String,
}

/// Roots of the two observed trees. Fixed in the live path.
pub struct Roots {
    pub boot_id: PathBuf,
    pub sys_block: PathBuf,
}

impl Roots {
    pub fn live() -> Self {
        Roots {
            boot_id: PathBuf::from("/proc/sys/kernel/random/boot_id"),
            sys_block: PathBuf::from("/sys/block"),
        }
    }
}

/// True when argument five selects this mode. Anything else stays v1.
pub fn selected(args: &[OsString]) -> bool {
    args.get(4).and_then(|a| a.to_str()) == Some(FLAG)
}

/// Parse all seven arguments. No probe happens here.
pub fn parse(args: impl IntoIterator<Item = OsString>) -> Result<Single, Refusal> {
    let v: Vec<String> = args
        .into_iter()
        .take(8)
        .map(|a| a.into_string().map_err(|_| Refusal::Args))
        .collect::<Result<_, _>>()?;
    let [vg, vu, pool, pu, flag, boot, dev] =
        <[String; 7]>::try_from(v).map_err(|_| Refusal::Args)?;
    if flag != FLAG || !boot_ok(&boot) || !devno_ok(&dev) {
        return Err(Refusal::Args);
    }
    let tpool_uuid = format!("LVM-{}{}-tpool", vu.replace('-', ""), pu.replace('-', ""));
    let base = check::parse([vg, vu, pool, pu].map(OsString::from)).map_err(|_| Refusal::Args)?;
    Ok(Single {
        base,
        boot,
        dev,
        tpool_uuid,
    })
}

/// Canonical lowercase 8-4-4-4-12 UUID, not all zero.
fn boot_ok(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 36
        && b.iter().enumerate().all(|(i, &c)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                c == b'-'
            } else {
                c.is_ascii_digit() || (b'a'..=b'f').contains(&c)
            }
        })
        && b.iter().any(|&c| c != b'-' && c != b'0')
}

/// Canonical decimal u32 without padding.
fn num(s: &str) -> Option<u32> {
    if s.is_empty() || !s.bytes().all(|c| c.is_ascii_digit()) || (s.len() > 1 && s.starts_with('0'))
    {
        return None;
    }
    s.parse().ok()
}

/// Canonical `MAJ:MIN` with a nonzero major.
fn devno_ok(s: &str) -> bool {
    s.split_once(':')
        .and_then(|(a, b)| Some((num(a)?, num(b)?)))
        .is_some_and(|(major, _)| major != 0)
}

fn g<T>(_: T) -> Refusal {
    Refusal::Graph
}

/// Bounded read of one newline-terminated single-line UTF-8 value.
fn read(p: &Path) -> Result<String, Refusal> {
    let f = std::fs::File::open(p).map_err(g)?;
    let mut buf = Vec::new();
    f.take(MAX_READ + 1).read_to_end(&mut buf).map_err(g)?;
    if u64::try_from(buf.len()).map_err(g)? > MAX_READ {
        return Err(Refusal::Graph);
    }
    let s = String::from_utf8(buf).map_err(g)?;
    s.strip_suffix('\n')
        .filter(|t| !t.contains('\n'))
        .map(str::to_owned)
        .ok_or(Refusal::Graph)
}

fn simple(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 64
        && n != "."
        && n != ".."
        && n.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.' | b'!'))
}

/// Sorted, bounded, validated names of one directory.
fn names(p: &Path) -> Result<Vec<String>, Refusal> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(p).map_err(g)? {
        let n = e.map_err(g)?.file_name().into_string().map_err(g)?;
        if !simple(&n) || out.len() >= MAX_ENTRIES {
            return Err(Refusal::Graph);
        }
        out.push(n);
    }
    out.sort();
    Ok(out)
}

fn is_dm(n: &str) -> bool {
    n.strip_prefix("dm-")
        .is_some_and(|d| !d.is_empty() && d.bytes().all(|c| c.is_ascii_digit()))
}

/// One complete observation: boot, then (name, dev) of each graph node.
#[derive(Debug, PartialEq, Eq)]
struct Graph {
    boot: String,
    tpool: (String, String),
    mids: Vec<(String, String)>,
    leaf: (String, String),
}

/// A listed slave name alone cannot show where the link points.
/// Resolve both sides through the same trusted sysfs mount.
fn slave(block: &Path, parent: &Path, name: &str) -> Result<PathBuf, Refusal> {
    let edge = parent.join("slaves").join(name);
    let device = block.join(name);
    if !std::fs::symlink_metadata(&edge).map_err(g)?.is_symlink()
        || edge.canonicalize().map_err(g)? != device.canonicalize().map_err(g)?
    {
        return Err(Refusal::Graph);
    }
    Ok(device)
}

fn observe(r: &Roots, s: &Single) -> Result<Graph, Refusal> {
    let boot = read(&r.boot_id)?;
    if boot != s.boot {
        return Err(Refusal::Graph);
    }
    let block = &r.sys_block;
    let mut hits = Vec::new();
    for n in names(block)? {
        if is_dm(&n) && read(&block.join(&n).join("dm").join("uuid"))? == s.tpool_uuid {
            hits.push(n);
        }
    }
    let [tpool] = <[String; 1]>::try_from(hits).map_err(g)?;
    let tdir = block.join(&tpool);
    let mid_names = names(&tdir.join("slaves"))?;
    if mid_names.len() != 2 || !mid_names.iter().all(|n| is_dm(n) && *n != tpool) {
        return Err(Refusal::Graph);
    }
    let mut mids = Vec::with_capacity(2);
    let mut leaf: Option<String> = None;
    for m in mid_names {
        let mdir = slave(block, &tdir, &m)?;
        let [w] = <[String; 1]>::try_from(names(&mdir.join("slaves"))?).map_err(g)?;
        if is_dm(&w) || leaf.as_ref().is_some_and(|l| *l != w) {
            return Err(Refusal::Graph);
        }
        slave(block, &mdir, &w)?;
        mids.push((m, read(&mdir.join("dev"))?));
        leaf = Some(w);
    }
    let leaf = leaf.ok_or(Refusal::Graph)?;
    let ldir = block.join(&leaf);
    let ldev = read(&ldir.join("dev"))?;
    if ldev != s.dev || !names(&ldir.join("slaves"))?.is_empty() {
        return Err(Refusal::Graph);
    }
    match std::fs::symlink_metadata(ldir.join("partition")) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        _ => return Err(Refusal::Graph),
    }
    let tdev = read(&tdir.join("dev"))?;
    let mut devices = std::collections::BTreeSet::new();
    for dev in [&tdev, &mids[0].1, &mids[1].1, &ldev] {
        if !devno_ok(dev) || !devices.insert(dev) {
            return Err(Refusal::Graph);
        }
    }
    Ok(Graph {
        boot,
        tpool: (tpool, tdev),
        mids,
        leaf: (leaf, ldev),
    })
}

/// Graph, unchanged v1 run, graph again. Both graphs must be identical.
pub fn run<P, R, C>(
    s: &Single,
    roots: &Roots,
    profile: P,
    runner: R,
    clock: C,
) -> Result<(), Refusal>
where
    P: FnMut() -> Result<(), ()>,
    R: Runner,
    C: Clock,
{
    let before = observe(roots, s)?;
    check::run(&s.base, profile, runner, clock).map_err(Refusal::Base)?;
    let after = observe(roots, s).map_err(|_| Refusal::Drift)?;
    if before != after {
        return Err(Refusal::Drift);
    }
    Ok(())
}
