//! `guest_inventory apply-delete VG_UUID POOL_UUID HOSTNAME CREATE_BOOT
//! LV_UUID`: the only LVM removal. Lab use in one disposable single-writer
//! QEMU guest only.
//!
//! Before any effect it repeats the guest identity checks, requires a changed
//! boot and the exact canonical persisted intent (as recovery does), and
//! derives the LV UUID from the private one-line `/root/lifecycle/binding`.
//! It never reads `lifecycle/oracle`. `CREATE_BOOT` and `LV_UUID` are the
//! caller's create history retained outside the guest (shape-checked before
//! IO); after pinning the saved original boot, binding and witness, and
//! before reading the attempt, the pinned original boot and binding must
//! equal them and the current boot must be a valid, different boot. A
//! coherently replaced boot or LV thus spends no attempt and removes
//! nothing; a full identical rollback is not detected. The explicit request is the fixed intent with
//! `BootId(2)`, `Op::Delete` and that binding.
//!
//! A fresh poll and inventory must hold exactly the pool plus at most `trial`.
//! `lv::decide` classifies:
//! - `Deleted`: report success only with an absence proof (pool-only
//!   inventory, both aliases absent by `symlink_metadata`, no sysfs DM UUID
//!   for this VG and LV). No effect.
//! - `Delete(uuid)`: real `users::collect` evidence must be clear, a repeated
//!   `lv::decide` must still be `Delete(uuid)` and `lv::mapping::check` must
//!   pass immediately before one fixed `/sbin/lvremove` selected by VG and LV
//!   UUID. Afterwards a fresh poll, inventory and the same absence proof are
//!   required before reporting `Deleted`.
//!
//! Before the removal, after the first `Delete` observation, a canonical
//! one-line attempt (`drbd-csi-delete v1 lv=UUID ` + the exact persisted
//! intent line) is exclusively created and synced at
//! `/root/lifecycle/delete-attempt`, then the full observation repeats. A
//! later invocation that finds a byte-identical attempt accepts only a fresh
//! `Deleted` plus the absence proof; an LV still present is refused and never
//! redispatched. Any other existing attempt (truncated, wrong identity,
//! unsafe, symlink) refuses even if the LV is absent. The attempt is never
//! cleared or replaced. Reconciliation assumes the prior invocation is known
//! drained (reboot, or its wrapper exited with no children).
//!
//! The private create witness (`/root/lifecycle/create-observed`) is pinned
//! once before the attempt is read: it must exist and byte-match
//! `observed-v1 BINDING INTENT`, so a swapped binding naming a matching
//! tagged replacement refuses before any attempt or removal. Every recheck
//! requires the same inode identity, metadata and bytes. Absence refuses:
//! an unwitnessed LV is quarantined and never removed.
//!
//! The boot, saved boot, binding, witness and canonical intent bytes are pinned once;
//! a read-only recheck (also requiring `metadata-plan` absent) must
//! reproduce them with the expected attempt presence before and after every
//! observation, after the marker sync, immediately before dispatch and after
//! every absence proof. After dispatch any failure is an uncertain outcome.
//!
//! Never repeat an uncertain effect. Discard the guest if drain or the
//! attempt record is uncertain. Records are immutable. Settled single writer
//! and no concurrent changes are fixture assumptions.
//!
//! Every observation first requires `/root/lifecycle/metadata-attempt` to be
//! absent (`symlink_metadata` `NotFound`; a symlink also refuses), so a
//! recorded metadata handoff strands the LV for guest discard. It then
//! requires positive kernel evidence of DRBD detachment: either the module
//! is absent (`/sys/module` inspectable, `/sys/module/drbd` `NotFound`; it is
//! never loaded or probed) or it is DRBD 9.3.4 with `usermode_helper`
//! `disabled` (exact sysfs bytes, one optional trailing LF) and a successful
//! `dump_drbd_934_state` with all four vectors empty. In both cases a full
//! `/sys/block` enumeration must show no `drbd*` entry. Any configured
//! resource refuses, even unrelated or diskless. sysfs is trusted as the
//! kernel's view; the module state is re-read at the end of each check and
//! must be unchanged. Only that result feeds `Users::detached`.
//!
//! `check-allocation VG_UUID POOL_UUID HOSTNAME` shares the same pinning
//! and is read-only: it refuses any existing delete attempt, then requires
//! recheck, an observation classified `Delete` (evidence only, never
//! dispatched), recheck, one thin status measurement
//! (`users::thin_mapped_sectors`), and the same three checks again before
//! returning mapped bytes bounded by `fixed_size()?.data_charge_bytes()`.
//! It never persists, removes or proves absence. The result is a point in
//! time for a detached idle LV, releases no charge, and excludes pool
//! metadata and other users.

use crate::create::Mono;
use crate::initialize::Expected;
use drbd_csi::lv::{self, Binding, Decision, Intent, Observation, Op, Users};
use drbd_csi::lvs::PoolIdentity;
use drbd_csi::poll::PoolPoller;
use drbd_csi::poll::inventory::InventoryReader;
use drbd_csi::poll::process::LvsRunner;
use drbd_csi_core::BootId;
use std::time::Instant;

const ALIASES: [&str; 2] = ["/dev/csilab/trial", "/dev/mapper/csilab-trial"];
const SYSFS_LIMIT: u64 = 4096;

/// Modern LVM UUID with alphanumeric groups of length 6-4-4-4-4-4-6.
fn valid_uuid(s: &str) -> bool {
    s.len() == 38
        && s.bytes().enumerate().all(|(i, b)| match i {
            6 | 11 | 16 | 21 | 26 | 31 => b == b'-',
            _ => b.is_ascii_alphanumeric(),
        })
}

/// Exactly the pool, plus at most one LV named `trial`. Returns whether
/// `trial` is listed.
fn shape<'a>(
    rows: impl IntoIterator<Item = (&'a str, &'a str)>,
    pool: &str,
) -> Result<bool, String> {
    let (mut pools, mut trials) = (0, 0);
    for (name, uuid) in rows {
        match name {
            "pool" if uuid == pool => pools += 1,
            "trial" => trials += 1,
            _ => return Err("unexpected LV in VG".into()),
        }
    }
    if pools != 1 || trials > 1 {
        return Err("unexpected VG inventory".into());
    }
    Ok(trials == 1)
}

/// Device-mapper UUID prefix LVM uses for an LV: `LVM-` + dashless IDs.
fn dm_prefix(vg: &str, lv: &str) -> String {
    format!("LVM-{}{}", vg.replace('-', ""), lv.replace('-', ""))
}

fn not_found(path: &str) -> Result<(), String> {
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Ok(_) => Err(format!("{path} still exists")),
        Err(_) => Err(format!("cannot inspect {path}")),
    }
}

/// No `/sys/block/*/dm/uuid` starts with the LV's DM UUID prefix. Any
/// unreadable entry fails closed.
fn no_dm_mapping(prefix: &str) -> Result<(), String> {
    use std::io::Read;
    let dir = std::fs::read_dir("/sys/block").map_err(|_| "cannot read /sys/block")?;
    for entry in dir {
        let entry = entry.map_err(|_| "cannot read /sys/block")?;
        let dm = entry.path().join("dm");
        match std::fs::symlink_metadata(&dm) {
            Err(e)
                if e.kind() == std::io::ErrorKind::NotFound
                    && !entry.file_name().as_encoded_bytes().starts_with(b"dm-") =>
            {
                continue;
            }
            Err(_) => return Err("cannot inspect sysfs dm".into()),
            Ok(_) => {}
        }
        let f = std::fs::File::open(dm.join("uuid")).map_err(|_| "cannot read sysfs dm uuid")?;
        let mut buf = Vec::new();
        f.take(SYSFS_LIMIT + 1)
            .read_to_end(&mut buf)
            .map_err(|_| "cannot read sysfs dm uuid")?;
        if buf.len() as u64 > SYSFS_LIMIT {
            return Err("sysfs dm uuid too large".into());
        }
        let uuid = buf.strip_suffix(b"\n").ok_or("malformed sysfs dm uuid")?;
        if uuid.is_empty() || !uuid.iter().all(u8::is_ascii_graphic) {
            return Err("malformed sysfs dm uuid".into());
        }
        if uuid.starts_with(prefix.as_bytes()) {
            return Err("device mapping still present".into());
        }
    }
    Ok(())
}

/// Fresh poll and inventory, then the shape check and a decision with
/// simulated clear users. Returns the decision as an owned classification.
enum Seen {
    Absent,
    Delete,
}

/// A metadata handoff attempt strands the LV: the guest is discarded instead.
pub(super) const METADATA_ATTEMPT: &str = "/root/lifecycle/metadata-attempt";

/// Real kernel detachment evidence for create recovery; same strict checks
/// (ABI, helper, block devices, empty dump) as deletion.
pub(super) fn kernel_detached() -> Result<bool, String> {
    drbd_detached(&Kernel)
}
const DRBD_VERSION: &[u8] = b"9.3.4";
const DRBD_HELPER: &[u8] = b"disabled";

/// Raw DRBD module observation. Absence is positive only when `/sys/module`
/// itself is inspectable.
#[derive(Debug, Clone, PartialEq)]
enum Module {
    Absent,
    Loaded { version: Vec<u8>, helper: Vec<u8> },
}

/// Kernel evidence sources, injectable for tests. sysfs is trusted as the
/// kernel's view; this fixture is a single writer, so no concurrent DRBD
/// configuration is expected between reads (changes are still re-checked).
trait DrbdKernel {
    fn module(&self) -> Result<Module, String>;
    /// Whether any `/sys/block/drbd*` entry exists; full enumeration or error.
    fn drbd_block(&self) -> Result<bool, String>;
    /// Lengths of resources, devices, connections and peer devices.
    fn dump(&self) -> Result<[usize; 4], String>;
}

/// Exact sysfs value with at most one trailing LF.
fn exact(raw: &[u8], want: &[u8]) -> bool {
    raw.strip_suffix(b"\n").unwrap_or(raw) == want
}

/// Positive evidence that no DRBD device can hold the LV: either the module
/// is absent (never loaded or probed here), or it is the verified
/// helper-disabled 9.3.4 profile with an empty successful state dump. Either
/// way no `/sys/block/drbd*` may exist. Deliberately refuses any configured
/// resource, even unrelated or diskless, rather than guessing from paths.
fn drbd_detached(k: &impl DrbdKernel) -> Result<bool, String> {
    let module = k.module()?;
    if let Module::Loaded { version, helper } = &module {
        if !exact(version, DRBD_VERSION) {
            return Err("unexpected DRBD module version".into());
        }
        if !exact(helper, DRBD_HELPER) {
            return Err("unexpected DRBD usermode helper".into());
        }
    }
    if k.drbd_block()? {
        return Err("DRBD block device present".into());
    }
    if let Module::Loaded { .. } = module {
        let n = k.dump().map_err(|e| format!("DRBD state dump: {e}"))?;
        if n != [0; 4] {
            return Err(format!("DRBD state not empty: {n:?}"));
        }
        if k.drbd_block()? {
            return Err("DRBD block device appeared".into());
        }
    }
    if k.module()? != module {
        return Err("DRBD module state changed during check".into());
    }
    Ok(true)
}

struct Kernel;

fn read_sysfs(path: &str) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let f = std::fs::File::open(path).map_err(|_| format!("cannot read {path}"))?;
    let mut buf = Vec::new();
    f.take(SYSFS_LIMIT + 1)
        .read_to_end(&mut buf)
        .map_err(|_| format!("cannot read {path}"))?;
    if buf.len() as u64 > SYSFS_LIMIT {
        return Err(format!("{path} too large"));
    }
    Ok(buf)
}

impl DrbdKernel for Kernel {
    fn module(&self) -> Result<Module, String> {
        match std::fs::symlink_metadata("/sys/module") {
            Ok(m) if m.is_dir() => {}
            _ => return Err("cannot inspect /sys/module".into()),
        }
        match std::fs::symlink_metadata("/sys/module/drbd") {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Module::Absent),
            Ok(m) if m.is_dir() => Ok(Module::Loaded {
                version: read_sysfs("/sys/module/drbd/version")?,
                helper: read_sysfs("/sys/module/drbd/parameters/usermode_helper")?,
            }),
            _ => Err("cannot inspect /sys/module/drbd".into()),
        }
    }

    fn drbd_block(&self) -> Result<bool, String> {
        let dir = std::fs::read_dir("/sys/block").map_err(|_| "cannot read /sys/block")?;
        let mut found = false;
        for entry in dir {
            let entry = entry.map_err(|_| "cannot read /sys/block")?;
            found |= entry.file_name().as_encoded_bytes().starts_with(b"drbd");
        }
        Ok(found)
    }

    fn dump(&self) -> Result<[usize; 4], String> {
        let s = drbd_csi::genl::dump_drbd_934_state().map_err(|e| e.to_string())?;
        Ok([
            s.resources.len(),
            s.devices.len(),
            s.connections.len(),
            s.peer_devices.len(),
        ])
    }
}

fn observe(id: PoolIdentity<'_>, intent: &Intent<'_>) -> Result<Seen, String> {
    observe_with(id, intent, &Kernel)
}

fn observe_with(
    id: PoolIdentity<'_>,
    intent: &Intent<'_>,
    kernel: &impl DrbdKernel,
) -> Result<Seen, String> {
    // Every observation (before and after the marker, after removal and on
    // replay) refuses a metadata handoff attempt and re-proves detachment.
    crate::intent::absent(METADATA_ATTEMPT)?;
    let detached = drbd_detached(kernel)?;
    let start = Instant::now();
    let mut poller = PoolPoller::new(id, LvsRunner, Mono(start), 5_000).map_err(|_| "poller")?;
    poller.poll().map_err(|e| format!("poll failed: {e:?}"))?;
    let mut reader =
        InventoryReader::new(id, LvsRunner, Mono(start), 5_000).map_err(|_| "reader")?;
    let rows = reader.read().map_err(|e| format!("read failed: {e:?}"))?;
    let listed = shape(rows.iter().map(|r| (r.name, r.uuid)), intent.pool_uuid)?;
    // Settled single writer; real users replace mount/open before an effect.
    let obs = Observation {
        key: intent.key,
        settled: true,
        vg_uuid: intent.vg_uuid,
        pool_uuid: intent.pool_uuid,
        inventory: Some(&rows),
        reservation: Some(intent.token),
        users: Users {
            detached: Some(detached),
            unmounted: Some(true),
            open: Some(0),
        },
    };
    let Binding::Bound(uuid) = intent.binding else {
        return Err("unbound".into());
    };
    match lv::decide(intent, intent, &obs) {
        Decision::Deleted if !listed => Ok(Seen::Absent),
        Decision::Delete(u) if u == uuid && listed => {
            let ev = crate::users::collect().map_err(|e| format!("user evidence: {e}"))?;
            let real = Observation {
                users: Users {
                    detached: Some(detached),
                    unmounted: Some(ev.unmounted),
                    open: Some(ev.open),
                },
                ..obs
            };
            if !real.users.clear() {
                return Err("device is in use".into());
            }
            if lv::decide(intent, intent, &real) != Decision::Delete(uuid) {
                return Err("decision changed with real users".into());
            }
            lv::mapping::check(intent, intent, &real, &ev.dm_uuid, &ev.size)
                .map_err(|e| format!("mapping evidence: {e:?}"))?;
            Ok(Seen::Delete)
        }
        d => Err(format!("expected Delete or Deleted, got {d:?}")),
    }
}

fn absence(vg: &str, uuid: &str) -> Result<(), String> {
    for a in ALIASES {
        not_found(a)?;
    }
    no_dm_mapping(&dm_prefix(vg, uuid))
}

const ATTEMPT_TAG: &str = "drbd-csi-delete v1 lv=";
const INTENT_TAG: &str = "drbd-csi-intent v2 ";

/// Canonical v1 delete attempt: marker, bound LV UUID, then the exact
/// validated persisted create intent line (host, VG, pool, original boot and
/// fixed operation fields).
fn attempt_line(uuid: &str, intent_line: &str) -> Result<String, String> {
    if !valid_uuid(uuid) {
        return Err("invalid attempt LV UUID".into());
    }
    let body = intent_line
        .strip_prefix(INTENT_TAG)
        .and_then(|s| s.strip_suffix('\n'))
        .ok_or("invalid attempt intent")?;
    if body.is_empty() || !body.bytes().all(|b| b == b' ' || b.is_ascii_graphic()) {
        return Err("invalid attempt intent".into());
    }
    let line = format!("{ATTEMPT_TAG}{uuid} {intent_line}");
    if line.len() as u64 > crate::intent::MAX {
        return Err("attempt record too large".into());
    }
    Ok(line)
}

/// Whether a prior attempt exists. Only a true `NotFound` means none; a
/// present record must equal `expected` byte for byte (and pass the private
/// file checks), else fail even if the LV is absent.
fn prior_attempt(expected: &str) -> Result<bool, String> {
    match std::fs::symlink_metadata(crate::intent::DELETE_ATTEMPT) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(_) => return Err("cannot inspect delete attempt".into()),
        Ok(_) => {}
    }
    if crate::intent::read_private(crate::intent::DELETE_ATTEMPT)? != expected {
        return Err("delete attempt mismatch".into());
    }
    Ok(true)
}

#[derive(Debug, PartialEq)]
enum Step {
    /// Prove absence; no effect.
    ProveAbsent,
    /// No prior attempt and the LV is removable: persist the attempt first.
    Persist,
}

/// After a recorded attempt only absence is acceptable: a present LV may
/// mean a crash before dispatch or a lost result, and is never redispatched.
fn gate(prior: bool, seen: &Seen) -> Result<Step, String> {
    match (prior, seen) {
        (_, Seen::Absent) => Ok(Step::ProveAbsent),
        (false, Seen::Delete) => Ok(Step::Persist),
        (true, Seen::Delete) => {
            Err("delete already attempted and LV present; outcome unknown, do not retry".into())
        }
    }
}

const SAVED_BOOT: &str = "/root/lifecycle/boot";

/// Authority pinned once per invocation. Every recheck must reproduce it.
struct Pinned {
    boot: String,
    original: String,
    intent_line: String,
    uuid: String,
    /// Private create witness pinned once (`None` only on `NotFound`),
    /// validated against `uuid` and `intent_line` before any action.
    witness: Option<crate::intent::Witness>,
}

/// One read-only snapshot of the persisted authority.
struct Snapshot {
    boot: String,
    original: String,
    intent_line: String,
    binding: String,
    witness: Option<crate::intent::Witness>,
    prior: bool,
}

/// Pure comparison: the snapshot must equal the pinned authority exactly
/// and the attempt presence must equal `expected`.
fn same_authority(p: &Pinned, s: &Snapshot, expected: bool) -> Result<(), String> {
    if s.boot != p.boot {
        return Err("boot changed".into());
    }
    if s.original != p.original {
        return Err("saved boot changed".into());
    }
    if s.intent_line != p.intent_line {
        return Err("persisted intent changed".into());
    }
    if s.binding != p.uuid {
        return Err("binding changed".into());
    }
    // The pin must hold a witness (the entry gate already refuses absence;
    // checked again so no orchestration path acts on an unwitnessed LV).
    if p.witness.is_none() {
        return Err("create witness missing; LV quarantined".into());
    }
    // Exact inode identity, metadata and bytes. A witness disappearing or
    // changing after the pin refuses.
    if s.witness != p.witness {
        return Err("create witness changed".into());
    }
    if s.prior != expected {
        return Err(if expected {
            "delete attempt missing".into()
        } else {
            "delete attempt appeared".into()
        });
    }
    Ok(())
}

/// Effects of one invocation; live in `Live`, scripted in tests.
trait Effects {
    /// Read-only authority recheck; `expected` is the attempt presence.
    fn recheck(&mut self, expected: bool) -> Result<(), String>;
    fn observe(&mut self) -> Result<Seen, String>;
    fn absence(&mut self) -> Result<(), String>;
    fn persist(&mut self) -> Result<(), String>;
    fn remove(&mut self) -> Result<(), String>;
}

fn uncertain(e: String) -> String {
    format!("post-check: {e}; outcome unknown, do not retry")
}

/// The orchestration. `prior` is the attempt presence found at pin time.
/// Any error stops with no further effect; nothing is retried.
fn run(e: &mut impl Effects, prior: bool) -> Result<(), String> {
    e.recheck(prior)?;
    let seen = e.observe()?;
    e.recheck(prior)?;
    match gate(prior, &seen)? {
        Step::ProveAbsent => {
            e.absence()?;
            return e.recheck(prior);
        }
        Step::Persist => {}
    }
    // One attempt only: exclusive create, file and directory sync. Never
    // cleared or replaced. A failure here leaves the guest to be discarded.
    e.persist()?;
    e.recheck(true)?;
    // Repeat the full observation, including users and mapping evidence.
    match e.observe()? {
        Seen::Delete => {}
        Seen::Absent => {
            return Err("LV vanished after attempt was recorded; do not retry".into());
        }
    }
    e.recheck(true)?;
    e.remove()?;
    e.recheck(true).map_err(uncertain)?;
    match e.observe().map_err(uncertain)? {
        Seen::Absent => {}
        Seen::Delete => return Err("LV still present after lvremove; do not retry".into()),
    }
    e.recheck(true).map_err(uncertain)?;
    e.absence().map_err(uncertain)?;
    e.recheck(true).map_err(uncertain)
}

struct Live<'a> {
    id: PoolIdentity<'a>,
    intent: Intent<'a>,
    host: &'a str,
    pinned: &'a Pinned,
    attempt: &'a str,
}

impl Live<'_> {
    fn snapshot(&self) -> Result<Snapshot, String> {
        let (vg, pool) = (self.id.vg_uuid, self.id.lv_uuid);
        let boot = crate::create::check_guest(vg, pool, self.host)?;
        crate::intent::check_persisted(self.host, vg, pool, &boot)?;
        Ok(Snapshot {
            boot,
            original: crate::create::saved_line(SAVED_BOOT)?,
            intent_line: crate::intent::read_private(crate::intent::INTENT)?,
            binding: crate::create::saved_line(crate::intent::BINDING)?,
            witness: crate::intent::pin_witness()?,
            prior: prior_attempt(self.attempt)?,
        })
    }
}

impl Effects for Live<'_> {
    fn recheck(&mut self, expected: bool) -> Result<(), String> {
        crate::intent::absent(crate::intent::METADATA_PLAN)?;
        crate::intent::absent(METADATA_ATTEMPT)?;
        same_authority(self.pinned, &self.snapshot()?, expected)
    }
    fn observe(&mut self) -> Result<Seen, String> {
        observe(self.id, &self.intent)
    }
    fn absence(&mut self) -> Result<(), String> {
        absence(self.id.vg_uuid, &self.pinned.uuid)
    }
    fn persist(&mut self) -> Result<(), String> {
        crate::intent::create_once(crate::intent::DELETE_ATTEMPT, self.attempt)
    }
    fn remove(&mut self) -> Result<(), String> {
        // Only validated LVM IDs reach the selection. No name fallback.
        let select = format!(
            "vg_uuid={} && lv_uuid={}",
            self.id.vg_uuid, self.pinned.uuid
        );
        crate::create::run_lvm(
            "lvremove",
            &["--devices", "/dev/vdb", "--yes", "--select", &select],
        )
    }
}

/// Read-only thin allocation measurement; live in `Live`, scripted in tests.
trait Measure {
    /// Validated mapped sectors of the bound trial LV.
    fn measure(&mut self) -> Result<u64, String>;
}

impl Measure for Live<'_> {
    fn measure(&mut self) -> Result<u64, String> {
        crate::users::thin_mapped_sectors()
    }
}

/// Mapped sectors as bytes, bounded by the fixed data charge.
fn mapped_bytes(sectors: u64, budget: u64) -> Result<u64, String> {
    let bytes = sectors.checked_mul(512).ok_or("mapped size overflow")?;
    if bytes > budget {
        return Err("mapped bytes exceed data charge".into());
    }
    Ok(bytes)
}

/// The three guards around a measurement: recheck, a removable `Delete`
/// observation (evidence only, never dispatched), recheck.
fn guard(e: &mut impl Effects) -> Result<(), String> {
    e.recheck(false)?;
    match e.observe()? {
        Seen::Delete => {}
        Seen::Absent => return Err("trial LV absent".into()),
    }
    e.recheck(false)
}

/// `check-allocation` orchestration. Never calls `persist`, `remove` or
/// `absence`. Any prior delete attempt refuses before any observation.
fn allocation(e: &mut (impl Effects + Measure), prior: bool, budget: u64) -> Result<u64, String> {
    if prior {
        return Err("delete attempt recorded; allocation not measured".into());
    }
    guard(e)?;
    let sectors = e.measure()?;
    guard(e)?;
    mapped_bytes(sectors, budget)
}

/// Read-only attached-refusal orchestration. Requires no prior attempt and
/// exactly the first real recheck veto (the metadata plan exists). Never
/// calls `observe`, `persist`, `remove` or `absence`; any other recheck
/// result, including success, fails.
fn attached_refusal(e: &mut impl Effects, prior: bool) -> Result<(), String> {
    if prior {
        return Err("delete attempt recorded; refusal not checked".into());
    }
    let want = format!("{} already exists", crate::intent::METADATA_PLAN);
    match e.recheck(false) {
        Err(got) if got == want => Ok(()),
        Err(_) => Err("delete preflight refused for an unexpected reason".into()),
        Ok(()) => Err("delete preflight did not refuse while attached".into()),
    }
}

enum Mode<'a> {
    /// Carries the caller-retained create history (never read from guest).
    Delete(Expected<'a>),
    /// Read-only: history checked like `Delete`, then only the refusal.
    Attached(Expected<'a>),
    CheckAllocation,
    /// Test only: the loss probe in `delete::loss`.
    #[cfg(test)]
    Probe(Expected<'a>),
}

impl<'a> Mode<'a> {
    fn history(&self) -> Option<Expected<'a>> {
        match self {
            Self::Delete(e) | Self::Attached(e) => Some(*e),
            #[cfg(test)]
            Self::Probe(e) => Some(*e),
            Self::CheckAllocation => None,
        }
    }
}

enum Done {
    Deleted,
    Refused,
    Allocation {
        mapped: u64,
        budget: u64,
    },
    #[cfg(test)]
    Probed,
}

/// Pure comparison of the pinned saved original boot, pinned binding and
/// current boot against the caller-retained create history. Fixed errors,
/// no values. A full identical rollback (boot and LV) is not detected.
fn history_matches(
    expected: &Expected<'_>,
    original: &str,
    uuid: &str,
    boot: &str,
) -> Result<(), String> {
    if original != expected.create_boot {
        return Err("create boot differs from retained history".into());
    }
    if uuid != expected.lv {
        return Err("binding differs from retained history".into());
    }
    if !crate::intent::valid_boot(boot) || boot == expected.create_boot {
        return Err("current boot not a valid later boot".into());
    }
    Ok(())
}

/// Returns `Ok(())` only for verified absence of the bound LV. `expected`
/// is the caller-retained create history; its shape is validated before
/// any IO and it is compared before the attempt record is read.
pub fn apply_delete(
    vg_uuid: &str,
    pool_uuid: &str,
    host: &str,
    expected: Expected<'_>,
) -> Result<(), String> {
    match pin_and_run(vg_uuid, pool_uuid, host, Mode::Delete(expected))? {
        Done::Deleted => Ok(()),
        #[allow(unreachable_patterns)]
        _ => Err("unexpected mode result".into()),
    }
}

/// Read-only: `Ok(())` only when the real deletion preflight for the
/// witnessed, history-matched bound LV refuses with exactly the metadata
/// plan veto and no delete attempt exists. No attempt, removal or
/// observation. The separate DRBD and holder vetoes remain the caller's.
pub fn check_attached_refusal(
    vg_uuid: &str,
    pool_uuid: &str,
    host: &str,
    expected: Expected<'_>,
) -> Result<(), String> {
    match pin_and_run(vg_uuid, pool_uuid, host, Mode::Attached(expected))? {
        Done::Refused => Ok(()),
        #[allow(unreachable_patterns)]
        _ => Err("unexpected mode result".into()),
    }
}

/// `check-allocation VG_UUID POOL_UUID HOSTNAME`: read-only, so unlike
/// `apply-delete` it takes no caller-retained history. Returns
/// `(mapped_bytes, budget_bytes)` for the detached, idle bound trial LV at
/// one point in time. Excludes pool metadata and other users; releases no
/// charge.
pub fn check_allocation(vg_uuid: &str, pool_uuid: &str, host: &str) -> Result<(u64, u64), String> {
    match pin_and_run(vg_uuid, pool_uuid, host, Mode::CheckAllocation)? {
        Done::Allocation { mapped, budget } => Ok((mapped, budget)),
        #[allow(unreachable_patterns)]
        _ => Err("unexpected mode result".into()),
    }
}

/// Every mode that can remove an LV must carry independent history.
fn pin_and_run(vg_uuid: &str, pool_uuid: &str, host: &str, mode: Mode<'_>) -> Result<Done, String> {
    let id = PoolIdentity {
        vg_name: "csilab",
        vg_uuid,
        lv_name: "pool",
        lv_uuid: pool_uuid,
    };
    id.validate().map_err(|_| "invalid identity")?;
    if let Some(expected) = mode.history() {
        expected.validate()?;
    }
    let boot = crate::create::check_guest(vg_uuid, pool_uuid, host)?;
    let original = crate::create::saved_line(SAVED_BOOT)?;
    if !crate::intent::valid_boot(&original) {
        return Err("malformed boot id".into());
    }
    // The attempt derives from the canonical line for the pinned original
    // boot; the persisted file must be exactly these bytes.
    let intent_line = crate::intent::canonical(host, vg_uuid, pool_uuid, &original)?;
    crate::intent::check_persisted(host, vg_uuid, pool_uuid, &boot)?;
    let uuid = crate::create::saved_line(crate::intent::BINDING)?;
    if !valid_uuid(&uuid) || uuid == pool_uuid || uuid == vg_uuid {
        return Err("malformed binding".into());
    }
    // Pin the create witness once and require it to exist and name this
    // binding for this canonical intent before reading the attempt or acting.
    // Absence refuses (quarantine), including already-deleted reconciliation.
    let witness = crate::intent::pin_witness()?;
    crate::intent::witness_binds(&witness, &uuid, &intent_line)?;
    // Caller-retained history gate: a coherently replaced original boot or
    // LV refuses here, before the attempt is read, spent, removed or absent.
    if let Some(expected) = mode.history() {
        history_matches(&expected, &original, &uuid, &boot)?;
    }
    let attempt = attempt_line(&uuid, &intent_line)?;
    let prior = prior_attempt(&attempt)?;
    let pinned = Pinned {
        boot,
        original,
        intent_line,
        uuid,
        witness,
    };

    let mut intent = crate::create::fixed_intent(vg_uuid, pool_uuid);
    intent.key.boot = BootId(2);
    let intent = Intent {
        op: Op::Delete,
        binding: Binding::Bound(&pinned.uuid),
        ..intent
    };
    let mut live = Live {
        id,
        intent,
        host,
        pinned: &pinned,
        attempt: &attempt,
    };
    match mode {
        Mode::Delete(_) => run(&mut live, prior).map(|()| Done::Deleted),
        Mode::Attached(_) => attached_refusal(&mut live, prior).map(|()| Done::Refused),
        Mode::CheckAllocation => {
            let budget = crate::create::fixed_size()?.data_charge_bytes();
            let mapped = allocation(&mut live, prior, budget)?;
            Ok(Done::Allocation { mapped, budget })
        }
        #[cfg(test)]
        Mode::Probe(expected) => loss::probe(
            &mut live,
            prior,
            &pinned.uuid,
            pinned.witness.is_some(),
            expected.lv,
        )
        .map(|()| Done::Probed),
    }
}

#[cfg(test)]
mod attached_refusal_tests {
    use super::*;

    /// Scripted recheck result; every other effect is a recorded mutation
    /// or observation that the refusal path must never reach.
    struct Veto {
        recheck: Option<Result<(), String>>,
        log: Vec<&'static str>,
    }

    impl Effects for Veto {
        fn recheck(&mut self, expected: bool) -> Result<(), String> {
            assert!(!expected);
            self.log.push("recheck");
            self.recheck.take().expect("one recheck")
        }
        fn observe(&mut self) -> Result<Seen, String> {
            self.log.push("observe");
            Ok(Seen::Delete)
        }
        fn absence(&mut self) -> Result<(), String> {
            self.log.push("absence");
            Ok(())
        }
        fn persist(&mut self) -> Result<(), String> {
            self.log.push("persist");
            Ok(())
        }
        fn remove(&mut self) -> Result<(), String> {
            self.log.push("remove");
            Ok(())
        }
    }

    fn veto(r: Result<(), String>) -> Veto {
        Veto {
            recheck: Some(r),
            log: Vec::new(),
        }
    }

    fn exact() -> String {
        format!("{} already exists", crate::intent::METADATA_PLAN)
    }

    #[test]
    fn exact_metadata_veto_only() {
        let mut v = veto(Err(exact()));
        attached_refusal(&mut v, false).unwrap();
        assert_eq!(v.log, ["recheck"]);
    }

    #[test]
    fn prior_attempt_refuses_before_any_effect() {
        let mut v = veto(Err(exact()));
        assert!(attached_refusal(&mut v, true).is_err());
        assert!(v.log.is_empty());
    }

    #[test]
    fn unexpected_success_fails() {
        let mut v = veto(Ok(()));
        assert!(attached_refusal(&mut v, false).is_err());
        assert_eq!(v.log, ["recheck"]);
    }

    #[test]
    fn wrong_refusals_fail() {
        for e in [
            format!("{METADATA_ATTEMPT} already exists"),
            "binding changed".to_string(),
            format!("{} already exists ", crate::intent::METADATA_PLAN),
            String::new(),
        ] {
            let mut v = veto(Err(e));
            assert!(attached_refusal(&mut v, false).is_err());
            assert_eq!(v.log, ["recheck"]);
        }
    }
}

#[cfg(test)]
#[path = "delete/loss.rs"]
mod loss;

#[cfg(test)]
mod tests {
    use super::*;

    const VG: &str = "aBcDeF-gHiJ-kLmN-oPqR-sTuV-wXyZ-012345";
    const POOL: &str = "Po0l00-0000-0000-0000-0000-0000-000000";
    const LV: &str = "Lv0123-4567-89ab-cdef-ghij-klmn-opqrst";
    const OTHER_LV: &str = "Zz0123-4567-89ab-cdef-ghij-klmn-opqrst";
    const BOOT1: &str = "11111111-1111-4111-8111-111111111111";
    const BOOT2: &str = "22222222-2222-4222-8222-222222222222";
    const BOOT3: &str = "33333333-3333-4333-8333-333333333333";

    fn exp<'a>(create_boot: &'a str, lv: &'a str) -> Expected<'a> {
        Expected { create_boot, lv }
    }

    #[test]
    fn loss_probe_requires_the_same_history_as_delete() {
        let expected = exp(BOOT1, LV);
        for mode in [Mode::Probe(expected), Mode::Delete(expected)] {
            let history = mode.history().expect("removal requires external history");
            assert!(history_matches(&history, BOOT1, LV, BOOT2).is_ok());
            assert!(history_matches(&history, BOOT3, LV, BOOT2).is_err());
            assert!(history_matches(&history, BOOT1, OTHER_LV, BOOT2).is_err());
        }
        let bad = Mode::Probe(exp("bad", LV));
        assert!(matches!(pin_and_run(VG, POOL, "h", bad),
            Err(e) if e == "invalid expected create boot"));
    }

    #[test]
    fn history_matching_tuple_passes() {
        assert!(history_matches(&exp(BOOT1, LV), BOOT1, LV, BOOT2).is_ok());
    }

    #[test]
    fn history_refuses_coherent_replacement_and_same_boot() {
        let e = exp(BOOT1, LV);
        // Substituted valid original boot (coherent replacement records).
        assert!(history_matches(&e, BOOT3, LV, BOOT2).is_err());
        // Substituted valid LV binding.
        assert!(history_matches(&e, BOOT1, OTHER_LV, BOOT2).is_err());
        // Current boot equals create boot.
        assert!(history_matches(&e, BOOT1, LV, BOOT1).is_err());
        // Malformed current boot.
        assert!(history_matches(&e, BOOT1, LV, "not-a-boot").is_err());
        assert!(history_matches(&e, BOOT1, LV, "").is_err());
        // Errors carry no values.
        let err = history_matches(&e, BOOT3, OTHER_LV, BOOT2).unwrap_err();
        assert!(!err.contains(BOOT3) && !err.contains(OTHER_LV) && !err.contains(BOOT1));
    }

    /// Malformed caller history refuses on shape before any guest IO: the
    /// error is the fixed shape error, not a guest/identity read failure.
    #[test]
    fn apply_delete_refuses_malformed_history_before_io() {
        for (b, l) in [
            ("", LV),
            ("bad", LV),
            (BOOT1, ""),
            (BOOT1, "bad"),
            ("bad", "bad"),
        ] {
            let err = apply_delete(VG, POOL, "h", exp(b, l)).unwrap_err();
            assert!(
                err == "invalid expected create boot" || err == "invalid expected binding",
                "{err}"
            );
        }
    }

    #[test]
    fn dm_prefix_matches_lvm_encoding() {
        assert_eq!(
            dm_prefix(VG, LV),
            "LVM-aBcDeFgHiJkLmNoPqRsTuVwXyZ012345Lv0123456789abcdefghijklmnopqrst"
        );
    }

    #[test]
    fn validates_uuids() {
        assert!(valid_uuid(VG) && valid_uuid(LV));
        for bad in [
            "",
            "aBcDeFgHiJ-kLmN-oPqR-sTuV-wXyZ-012345",
            "aBcDeF-gHiJ-kLmN-oPqR-sTuV-wXyZ-01234",
            "aBcDeF-gHiJ-kLmN-oPqR-sTuV-wXyZ-0123456",
            "aBcDeF-gHiJ-kLmN-oPqR-sTuV-wXyZ-01234 ",
            "aBcDeF-gHiJ-kLmN-oPqR-sTuV-wXyZ-01234\"",
            "aBcDeF-gHiJ-kLmN-oPqR-sTuV-wXyZ-0123&&",
        ] {
            assert!(!valid_uuid(bad), "{bad:?}");
        }
    }

    const BOOT: &str = "01234567-89ab-cdef-0123-456789abcdef";

    fn intent_line(host: &str) -> String {
        crate::intent::canonical(host, VG, POOL, BOOT).unwrap()
    }

    #[test]
    fn existing_attempt_refuses_present_lv() {
        assert!(gate(true, &Seen::Delete).is_err());
        assert_eq!(gate(true, &Seen::Absent), Ok(Step::ProveAbsent));
        assert_eq!(gate(false, &Seen::Absent), Ok(Step::ProveAbsent));
        assert_eq!(gate(false, &Seen::Delete), Ok(Step::Persist));
    }

    #[test]
    fn attempt_is_canonical_and_bounded() {
        let host = "a".repeat(64);
        let line = attempt_line(LV, &intent_line(&host)).unwrap();
        assert!(line.len() as u64 <= crate::intent::MAX, "{}", line.len());
        assert_eq!(
            line,
            format!("drbd-csi-delete v1 lv={LV} {}", intent_line(&host))
        );
        assert_eq!(line.matches('\n').count(), 1);
        assert!(line.ends_with('\n'));
        assert!(attempt_line(LV, &intent_line(&host).replace(" v2 ", " v1 ")).is_err());
        let long = format!("drbd-csi-intent v2 {}\n", "x".repeat(512));
        assert!(attempt_line(LV, &long).is_err());
    }

    #[test]
    fn attempt_identity_mismatch_differs() {
        let base = attempt_line(LV, &intent_line("host")).unwrap();
        assert_ne!(base, attempt_line(LV, &intent_line("host0")).unwrap());
        assert_ne!(base, attempt_line(VG, &intent_line("host")).unwrap());
        let other_boot = crate::intent::canonical("host", VG, POOL, &BOOT.replace('0', "1"));
        assert_ne!(base, attempt_line(LV, &other_boot.unwrap()).unwrap());
        // Truncated forms never match the canonical record.
        assert_ne!(base, base[..base.len() - 1]);
    }

    #[test]
    fn attempt_rejects_malformed_inputs() {
        let good = intent_line("host");
        assert!(attempt_line("bad", &good).is_err());
        assert!(attempt_line(LV, good.trim_end()).is_err());
        assert!(attempt_line(LV, &format!("{good}\n")).is_err());
        assert!(attempt_line(LV, &good.replace("drbd-csi-intent", "drbd-csi-other")).is_err());
        assert!(attempt_line(LV, "drbd-csi-intent v2 \n").is_err());
    }

    use std::cell::{Cell, RefCell};
    use std::collections::VecDeque;

    /// Scripted kernel: each call pops the next outcome; an exhausted queue
    /// fails the test. Counts dumps to prove no probing when absent.
    struct Fake {
        modules: RefCell<VecDeque<Result<Module, String>>>,
        blocks: RefCell<VecDeque<Result<bool, String>>>,
        dump: Result<[usize; 4], String>,
        dumps: Cell<u32>,
    }

    fn fake(
        modules: Vec<Result<Module, String>>,
        blocks: Vec<Result<bool, String>>,
        dump: Result<[usize; 4], String>,
    ) -> Fake {
        Fake {
            modules: RefCell::new(modules.into()),
            blocks: RefCell::new(blocks.into()),
            dump,
            dumps: Cell::new(0),
        }
    }

    impl DrbdKernel for Fake {
        fn module(&self) -> Result<Module, String> {
            self.modules.borrow_mut().pop_front().expect("module call")
        }
        fn drbd_block(&self) -> Result<bool, String> {
            self.blocks.borrow_mut().pop_front().expect("block call")
        }
        fn dump(&self) -> Result<[usize; 4], String> {
            self.dumps.set(self.dumps.get() + 1);
            self.dump.clone()
        }
    }

    fn loaded(version: &[u8], helper: &[u8]) -> Module {
        Module::Loaded {
            version: version.to_vec(),
            helper: helper.to_vec(),
        }
    }

    fn good() -> Module {
        loaded(b"9.3.4\n", b"disabled\n")
    }

    #[test]
    fn absent_module_is_detached_without_dump() {
        let k = fake(
            vec![Ok(Module::Absent), Ok(Module::Absent)],
            vec![Ok(false)],
            Err("must not dump".into()),
        );
        assert_eq!(drbd_detached(&k), Ok(true));
        assert_eq!(k.dumps.get(), 0);
    }

    #[test]
    fn absent_module_refuses_orphan_or_unreadable_block() {
        for b in [Ok(true), Err("cannot read /sys/block".to_string())] {
            let k = fake(vec![Ok(Module::Absent)], vec![b], Ok([0; 4]));
            assert!(drbd_detached(&k).is_err());
            assert_eq!(k.dumps.get(), 0);
        }
    }

    #[test]
    fn verified_empty_profile_is_detached() {
        for m in [good(), loaded(b"9.3.4", b"disabled")] {
            let k = fake(
                vec![Ok(m.clone()), Ok(m)],
                vec![Ok(false), Ok(false)],
                Ok([0; 4]),
            );
            assert_eq!(drbd_detached(&k), Ok(true));
            assert_eq!(k.dumps.get(), 1);
        }
    }

    #[test]
    fn nonempty_or_failed_dump_refuses() {
        for d in [
            Ok([1, 0, 0, 0]),
            Ok([0, 1, 0, 0]),
            Ok([0, 0, 1, 0]),
            Ok([0, 0, 0, 1]),
            Err("partial dump".to_string()),
        ] {
            let k = fake(vec![Ok(good()), Ok(good())], vec![Ok(false), Ok(false)], d);
            assert!(drbd_detached(&k).is_err());
        }
    }

    #[test]
    fn malformed_profile_refuses_before_dump() {
        for m in [
            loaded(b"9.3.3\n", b"disabled\n"),
            loaded(b"9.3.4\n\n", b"disabled\n"),
            loaded(b"9.3.4 \n", b"disabled\n"),
            loaded(b"", b"disabled\n"),
            loaded(b"9.3.4\n", b"/sbin/drbdadm\n"),
            loaded(b"9.3.4\n", b"disabled\n\n"),
            loaded(b"9.3.4\n", b""),
        ] {
            let k = fake(vec![Ok(m)], vec![], Ok([0; 4]));
            assert!(drbd_detached(&k).is_err());
            assert_eq!(k.dumps.get(), 0);
        }
        let k = fake(
            vec![Err("cannot inspect /sys/module".into())],
            vec![],
            Ok([0; 4]),
        );
        assert!(drbd_detached(&k).is_err());
    }

    #[test]
    fn changes_between_reads_refuse() {
        // Device appears after the dump.
        let k = fake(vec![Ok(good())], vec![Ok(false), Ok(true)], Ok([0; 4]));
        assert!(drbd_detached(&k).is_err());
        // Module loaded during an absent check.
        let k = fake(
            vec![Ok(Module::Absent), Ok(good())],
            vec![Ok(false)],
            Ok([0; 4]),
        );
        assert!(drbd_detached(&k).is_err());
        // Module unloaded or unreadable after a verified check.
        for last in [Ok(Module::Absent), Err("x".to_string())] {
            let k = fake(
                vec![Ok(good()), last],
                vec![Ok(false), Ok(false)],
                Ok([0; 4]),
            );
            assert!(drbd_detached(&k).is_err());
        }
    }

    /// Scripted effects. Rechecks fail at `fail_recheck` (0-based index);
    /// observations pop in order (exhaustion fails the test).
    #[derive(Default)]
    struct Script {
        log: Vec<String>,
        rechecks: Vec<bool>,
        fail_recheck: Option<usize>,
        observes: VecDeque<Result<bool, String>>,
        fail_absence: Option<usize>,
        absences: usize,
        persists: usize,
        removes: usize,
        fail_remove: bool,
    }

    impl Effects for Script {
        fn recheck(&mut self, expected: bool) -> Result<(), String> {
            let i = self.rechecks.len();
            self.rechecks.push(expected);
            self.log.push("recheck".into());
            if self.fail_recheck == Some(i) {
                return Err("binding changed".into());
            }
            Ok(())
        }
        fn observe(&mut self) -> Result<Seen, String> {
            self.log.push("observe".into());
            let present = self.observes.pop_front().expect("observe call")?;
            Ok(if present { Seen::Delete } else { Seen::Absent })
        }
        fn absence(&mut self) -> Result<(), String> {
            let i = self.absences;
            self.absences += 1;
            self.log.push("absence".into());
            if self.fail_absence == Some(i) {
                return Err("alias still exists".into());
            }
            Ok(())
        }
        fn persist(&mut self) -> Result<(), String> {
            self.persists += 1;
            self.log.push("persist".into());
            Ok(())
        }
        fn remove(&mut self) -> Result<(), String> {
            self.removes += 1;
            self.log.push("remove".into());
            if self.fail_remove {
                return Err("lvremove failed".into());
            }
            Ok(())
        }
    }

    fn script(observes: Vec<Result<bool, String>>) -> Script {
        Script {
            observes: observes.into(),
            ..Script::default()
        }
    }

    const CLEAN: [&str; 11] = [
        "recheck", "observe", "recheck", "persist", "recheck", "observe", "recheck", "remove",
        "recheck", "observe", "recheck",
    ];

    #[test]
    fn clean_deletion_order_and_counts() {
        let mut s = script(vec![Ok(true), Ok(true), Ok(false)]);
        assert_eq!(run(&mut s, false), Ok(()));
        let mut want: Vec<&str> = CLEAN.to_vec();
        want.extend(["absence", "recheck"]);
        assert_eq!(s.log, want);
        assert_eq!((s.persists, s.removes, s.absences), (1, 1, 1));
        assert_eq!(s.rechecks, [false, false, true, true, true, true, true]);
    }

    #[test]
    fn already_absent_without_attempt() {
        let mut s = script(vec![Ok(false)]);
        assert_eq!(run(&mut s, false), Ok(()));
        assert_eq!(
            s.log,
            ["recheck", "observe", "recheck", "absence", "recheck"]
        );
        assert_eq!(s.rechecks, [false, false, false]);
        assert_eq!((s.persists, s.removes), (0, 0));
    }

    #[test]
    fn lost_reply_then_absence_is_accepted_once() {
        let mut s = script(vec![Ok(false)]);
        assert_eq!(run(&mut s, true), Ok(()));
        assert_eq!(s.rechecks, [true, true, true]);
        assert_eq!((s.persists, s.removes, s.absences), (0, 0, 1));
    }

    #[test]
    fn spent_attempt_with_present_lv_is_never_redispatched() {
        let mut s = script(vec![Ok(true)]);
        let e = run(&mut s, true).unwrap_err();
        assert!(e.contains("do not retry"), "{e}");
        assert_eq!((s.persists, s.removes, s.absences), (0, 0, 0));
        assert_eq!(s.log, ["recheck", "observe", "recheck"]);
    }

    #[test]
    fn absence_paths_refuse_on_late_change() {
        for prior in [false, true] {
            for fail in 0..3 {
                let mut s = script(vec![Ok(false)]);
                s.fail_recheck = Some(fail);
                assert!(run(&mut s, prior).is_err(), "{prior} {fail}");
                assert_eq!((s.persists, s.removes), (0, 0));
                assert_eq!(s.rechecks.len(), fail + 1);
            }
            let mut s = script(vec![Ok(false)]);
            s.fail_absence = Some(0);
            assert!(run(&mut s, prior).is_err());
            assert_eq!(s.log, ["recheck", "observe", "recheck", "absence"]);
        }
    }

    #[test]
    fn change_before_dispatch_prevents_removal() {
        // Rechecks 0..=3 precede `remove`: before observation, before
        // persist, after marker sync and immediately before dispatch.
        for fail in 0..4 {
            let mut s = script(vec![Ok(true), Ok(true)]);
            s.fail_recheck = Some(fail);
            let e = run(&mut s, false).unwrap_err();
            assert!(!e.contains("outcome unknown"), "{e}");
            assert_eq!(s.removes, 0, "{fail}");
            assert_eq!(s.persists, usize::from(fail >= 2), "{fail}");
            assert_eq!(s.rechecks.len(), fail + 1);
            assert_eq!(s.log.last().map(String::as_str), Some("recheck"));
        }
    }

    #[test]
    fn failed_or_vanished_second_observation_prevents_removal() {
        for second in [Err("users busy".to_string()), Ok(false)] {
            let mut s = script(vec![Ok(true), second]);
            let e = run(&mut s, false).unwrap_err();
            assert!(e.contains("do not retry") || e.contains("busy"), "{e}");
            assert_eq!((s.persists, s.removes), (1, 0));
        }
    }

    #[test]
    fn post_dispatch_failures_are_uncertain_without_retry() {
        // Rechecks 4..=6 follow `remove`.
        for fail in 4..7 {
            let mut s = script(vec![Ok(true), Ok(true), Ok(false)]);
            s.fail_recheck = Some(fail);
            let e = run(&mut s, false).unwrap_err();
            assert!(e.contains("outcome unknown, do not retry"), "{e}");
            assert_eq!((s.persists, s.removes), (1, 1));
            assert_eq!(s.rechecks.len(), fail + 1);
        }
        let mut s = script(vec![Ok(true), Ok(true), Ok(false)]);
        s.fail_absence = Some(0);
        let e = run(&mut s, false).unwrap_err();
        assert!(e.contains("outcome unknown, do not retry"), "{e}");
        assert_eq!((s.persists, s.removes), (1, 1));
        assert_eq!(s.rechecks.len(), 6);

        let mut s = script(vec![Ok(true), Ok(true), Err("poll".into())]);
        assert!(run(&mut s, false).unwrap_err().contains("outcome unknown"));
        assert_eq!((s.removes, s.rechecks.len()), (1, 5));

        let mut s = script(vec![Ok(true), Ok(true), Ok(true)]);
        assert!(run(&mut s, false).unwrap_err().contains("do not retry"));
        assert_eq!((s.removes, s.rechecks.len()), (1, 5));

        let mut s = script(vec![Ok(true), Ok(true)]);
        s.fail_remove = true;
        assert!(run(&mut s, false).is_err());
        assert_eq!((s.removes, s.rechecks.len()), (1, 4));
        assert_eq!(s.log.last().map(String::as_str), Some("remove"));
    }

    /// Allocation script: delegates guards to `Script`, pops measurements.
    struct Alloc {
        s: Script,
        measures: VecDeque<Result<u64, String>>,
        measured: usize,
    }

    impl Effects for Alloc {
        fn recheck(&mut self, expected: bool) -> Result<(), String> {
            self.s.recheck(expected)
        }
        fn observe(&mut self) -> Result<Seen, String> {
            self.s.observe()
        }
        fn absence(&mut self) -> Result<(), String> {
            self.s.absence()
        }
        fn persist(&mut self) -> Result<(), String> {
            self.s.persist()
        }
        fn remove(&mut self) -> Result<(), String> {
            self.s.remove()
        }
    }

    impl Measure for Alloc {
        fn measure(&mut self) -> Result<u64, String> {
            self.measured += 1;
            self.s.log.push("measure".into());
            self.measures.pop_front().expect("measure call")
        }
    }

    const BUDGET: u64 = 132 << 20;

    fn alloc(observes: Vec<Result<bool, String>>, sectors: Result<u64, String>) -> Alloc {
        Alloc {
            s: script(observes),
            measures: vec![sectors].into(),
            measured: 0,
        }
    }

    fn no_mutation(a: &Alloc) {
        assert_eq!((a.s.persists, a.s.removes, a.s.absences), (0, 0, 0));
        assert!(a.s.rechecks.iter().all(|&x| !x));
    }

    #[test]
    fn allocation_order_and_results() {
        for (sectors, bytes) in [(0, 0), (128, 64 << 10), (262_144, 128 << 20)] {
            let mut a = alloc(vec![Ok(true), Ok(true)], Ok(sectors));
            assert_eq!(allocation(&mut a, false, BUDGET), Ok(bytes));
            assert_eq!(
                a.s.log,
                [
                    "recheck", "observe", "recheck", "measure", "recheck", "observe", "recheck"
                ]
            );
            no_mutation(&a);
        }
    }

    #[test]
    fn allocation_refuses_prior_attempt_without_observing() {
        let mut a = alloc(vec![], Ok(0));
        assert!(allocation(&mut a, true, BUDGET).is_err());
        assert!(a.s.log.is_empty());
        assert_eq!(a.measured, 0);
    }

    #[test]
    fn allocation_guard_failures_refuse_without_mutation() {
        // Rechecks 0, 1 precede the measurement; 2, 3 follow it.
        for fail in 0..4 {
            let mut a = alloc(vec![Ok(true), Ok(true)], Ok(128));
            a.s.fail_recheck = Some(fail);
            assert!(allocation(&mut a, false, BUDGET).is_err(), "{fail}");
            assert_eq!(a.s.rechecks.len(), fail + 1);
            assert_eq!(a.measured, usize::from(fail >= 2));
            no_mutation(&a);
        }
        // Absent or failed observation before or after the measurement.
        for (obs, measured) in [
            (vec![Ok(false)], 0),
            (vec![Err("in use".to_string())], 0),
            (vec![Ok(true), Ok(false)], 1),
            (vec![Ok(true), Err("dm drift".to_string())], 1),
        ] {
            let mut a = alloc(obs, Ok(128));
            assert!(allocation(&mut a, false, BUDGET).is_err());
            assert_eq!(a.measured, measured);
            no_mutation(&a);
        }
        // Failed measurement stops before the second guard.
        let mut a = alloc(vec![Ok(true)], Err("malformed thin status".into()));
        assert!(allocation(&mut a, false, BUDGET).is_err());
        assert_eq!(a.s.rechecks.len(), 2);
        no_mutation(&a);
    }

    #[test]
    fn mapped_bytes_is_checked_and_bounded() {
        assert_eq!(mapped_bytes(0, BUDGET), Ok(0));
        assert_eq!(mapped_bytes(262_144, BUDGET), Ok(128 << 20));
        assert_eq!(mapped_bytes(BUDGET / 512, BUDGET), Ok(BUDGET));
        assert!(mapped_bytes(BUDGET / 512 + 1, BUDGET).is_err());
        assert!(mapped_bytes(u64::MAX / 512 + 1, u64::MAX).is_err());
        assert!(mapped_bytes(128, 0).is_err());
    }

    /// The real entry gate refuses an absent witness, so every reachable pin
    /// carries the exact witness for this binding and intent.
    fn pinned() -> Pinned {
        Pinned {
            boot: BOOT.replace('0', "2"),
            original: BOOT.into(),
            intent_line: intent_line("host"),
            uuid: LV.into(),
            witness: Some(original_witness(17)),
        }
    }

    /// Unreachable through the gate; used to prove the orchestration also
    /// refuses with no persist, removal or absence probe.
    fn unwitnessed() -> Pinned {
        Pinned {
            witness: None,
            ..pinned()
        }
    }

    #[test]
    fn absent_witness_quarantines_every_delete_path() {
        let l = intent_line("host");
        // Entry gate: absent from the start or lost before the pin.
        let e = witness_binds(&None, LV, &l).unwrap_err();
        assert!(e.contains("witness missing"), "{e}");
        assert!(witness_binds(&None, NEW, &l).is_err());
        for (observes, prior) in [
            (vec![Ok(true), Ok(true), Ok(false)], false),
            (vec![Ok(false)], false),
            // Already-deleted reconciliation also needs intact evidence.
            (vec![Ok(false)], true),
        ] {
            let mut d = drift(unwitnessed(), observes, None, None);
            assert!(run(&mut d, prior).unwrap_err().contains("witness missing"));
            assert_eq!((d.s.persists, d.s.removes, d.s.absences), (0, 0, 0));
        }
        let mut d = drift(unwitnessed(), vec![Ok(true), Ok(true)], None, None);
        assert!(allocation(&mut d, false, BUDGET).is_err());
        // Witness appearing after an absent pin is still refused.
        let p = unwitnessed();
        let mut s = snap(&p, false);
        s.witness = Some(original_witness(7));
        assert!(same_authority(&p, &s, false).is_err());
    }

    fn snap(p: &Pinned, prior: bool) -> Snapshot {
        Snapshot {
            boot: p.boot.clone(),
            original: p.original.clone(),
            intent_line: p.intent_line.clone(),
            binding: p.uuid.clone(),
            witness: p.witness.clone(),
            prior,
        }
    }

    use crate::intent::{Witness, observed_line, test_witness, witness_binds};

    /// Replacement LV that carries the same tag and size but a new UUID.
    const NEW: &str = "Nw0123-4567-89ab-cdef-ghij-klmn-opqrst";

    fn original_witness(ino: u64) -> Witness {
        test_witness(&observed_line(LV, &intent_line("host")).unwrap(), ino)
    }

    fn witnessed() -> Pinned {
        Pinned {
            witness: Some(original_witness(7)),
            ..pinned()
        }
    }

    #[test]
    fn pin_rejects_swapped_binding_with_original_witness() {
        let l = intent_line("host");
        let w = Some(original_witness(7));
        assert_eq!(witness_binds(&w, LV, &l), Ok(()));
        assert!(witness_binds(&None, NEW, &l).is_err());
        // Binding swapped to a matching tagged replacement: refused at pin,
        // before the attempt is read, persisted or any removal.
        let e = witness_binds(&w, NEW, &l).unwrap_err();
        assert!(!e.contains(LV) && !e.contains(NEW), "{e}");
        // Witness for another intent (foreign host or boot) refuses.
        assert!(witness_binds(&w, LV, &intent_line("host0")).is_err());
        let other = crate::intent::canonical("host", VG, POOL, &BOOT.replace('0', "1"));
        assert!(witness_binds(&w, LV, &other.unwrap()).is_err());
        // Malformed witness bodies refuse.
        for body in ["", "observed-v1 \n", l.as_str()] {
            assert!(witness_binds(&Some(test_witness(body, 7)), LV, &l).is_err());
        }
    }

    #[test]
    fn recheck_requires_unchanged_witness() {
        let p = witnessed();
        assert_eq!(same_authority(&p, &snap(&p, false), false), Ok(()));
        let same_bytes = original_witness(8);
        let edits: Vec<Box<dyn Fn(&mut Snapshot)>> = vec![
            // Disappears after the pin.
            Box::new(|s| s.witness = None),
            // Substituted with the same bytes (new inode).
            Box::new(move |s| s.witness = Some(same_bytes.clone())),
            // Rewritten for the replacement.
            Box::new(|s| {
                s.witness = Some(test_witness(
                    &observed_line(NEW, &intent_line("host")).unwrap(),
                    7,
                ))
            }),
        ];
        for edit in edits {
            let mut s = snap(&p, false);
            edit(&mut s);
            assert_eq!(
                same_authority(&p, &s, false),
                Err("create witness changed".into())
            );
        }
        // Appears after an absent pin.
        let p = unwitnessed();
        let mut s = snap(&p, true);
        s.witness = Some(original_witness(7));
        assert!(same_authority(&p, &s, true).is_err());
        // Matching witness with a swapped binding still refuses.
        let p = witnessed();
        let mut s = snap(&p, true);
        s.binding = NEW.into();
        assert!(same_authority(&p, &s, true).is_err());
    }

    /// Drives `same_authority` from the real orchestration, injecting witness
    /// drift at recheck `drift` (0-based).
    struct Drift {
        s: Script,
        p: Pinned,
        drift: Option<usize>,
        to: Option<Witness>,
    }

    impl Effects for Drift {
        fn recheck(&mut self, expected: bool) -> Result<(), String> {
            let i = self.s.rechecks.len();
            self.s.recheck(expected)?;
            let mut snap = snap(&self.p, expected);
            if self.drift.is_some_and(|d| i >= d) {
                snap.witness = self.to.clone();
            }
            same_authority(&self.p, &snap, expected)
        }
        fn observe(&mut self) -> Result<Seen, String> {
            self.s.observe()
        }
        fn absence(&mut self) -> Result<(), String> {
            self.s.absence()
        }
        fn persist(&mut self) -> Result<(), String> {
            self.s.persist()
        }
        fn remove(&mut self) -> Result<(), String> {
            self.s.remove()
        }
    }

    impl Measure for Drift {
        fn measure(&mut self) -> Result<u64, String> {
            self.s.log.push("measure".into());
            Ok(128)
        }
    }

    fn drifts(p: &Pinned) -> Vec<Option<Witness>> {
        let mut v = vec![Some(original_witness(9))];
        if p.witness.is_some() {
            v.push(None);
        } else {
            v.push(Some(original_witness(7)));
        }
        v
    }

    fn drift(
        p: Pinned,
        observes: Vec<Result<bool, String>>,
        at: Option<usize>,
        to: Option<Witness>,
    ) -> Drift {
        Drift {
            s: script(observes),
            p,
            drift: at,
            to,
        }
    }

    #[test]
    fn matching_witness_paths_succeed() {
        for p in [witnessed, pinned] {
            let mut d = drift(p(), vec![Ok(true), Ok(true), Ok(false)], None, None);
            assert_eq!(run(&mut d, false), Ok(()));
            assert_eq!((d.s.persists, d.s.removes), (1, 1));
            for prior in [false, true] {
                let mut d = drift(p(), vec![Ok(false)], None, None);
                assert_eq!(run(&mut d, prior), Ok(()));
            }
            let mut d = drift(p(), vec![Ok(true), Ok(true)], None, None);
            assert_eq!(allocation(&mut d, false, BUDGET), Ok(128 * 512));
        }
    }

    #[test]
    fn witness_drift_before_dispatch_prevents_removal() {
        for p in [witnessed, pinned] {
            for to in drifts(&p()) {
                for at in 0..4 {
                    let mut d = drift(p(), vec![Ok(true), Ok(true)], Some(at), to.clone());
                    let e = run(&mut d, false).unwrap_err();
                    assert_eq!(e, "create witness changed");
                    assert_eq!(d.s.removes, 0);
                    assert_eq!(d.s.persists, usize::from(at >= 2));
                    assert_eq!(d.s.rechecks.len(), at + 1);
                }
            }
        }
    }

    #[test]
    fn witness_drift_on_prior_and_absent_paths_refuses() {
        for p in [witnessed, pinned] {
            for to in drifts(&p()) {
                for prior in [false, true] {
                    for at in 0..3 {
                        let mut d = drift(p(), vec![Ok(false)], Some(at), to.clone());
                        assert!(run(&mut d, prior).is_err());
                        assert_eq!((d.s.persists, d.s.removes), (0, 0));
                        assert_eq!(d.s.rechecks.len(), at + 1);
                        assert_eq!(d.s.absences, usize::from(at >= 2));
                    }
                }
                // Prior attempt with a present LV still refuses unchanged.
                let mut d = drift(p(), vec![Ok(true)], Some(1), to.clone());
                assert!(run(&mut d, true).is_err());
                assert_eq!((d.s.persists, d.s.removes), (0, 0));
            }
        }
    }

    #[test]
    fn witness_drift_after_dispatch_is_uncertain_and_spent() {
        for p in [witnessed, pinned] {
            for to in drifts(&p()) {
                for at in 4..7 {
                    let mut d = drift(
                        p(),
                        vec![Ok(true), Ok(true), Ok(false)],
                        Some(at),
                        to.clone(),
                    );
                    let e = run(&mut d, false).unwrap_err();
                    assert!(e.contains("outcome unknown, do not retry"), "{e}");
                    assert_eq!((d.s.persists, d.s.removes), (1, 1));
                    assert_eq!(d.s.rechecks.len(), at + 1);
                }
            }
        }
    }

    #[test]
    fn witness_drift_around_allocation_refuses() {
        for p in [witnessed, pinned] {
            for to in drifts(&p()) {
                for at in 0..4 {
                    let mut d = drift(p(), vec![Ok(true), Ok(true)], Some(at), to.clone());
                    assert!(allocation(&mut d, false, BUDGET).is_err());
                    assert_eq!(d.s.rechecks.len(), at + 1);
                    assert_eq!((d.s.persists, d.s.removes, d.s.absences), (0, 0, 0));
                    let measured = d.s.log.iter().filter(|l| *l == "measure").count();
                    assert_eq!(measured, usize::from(at >= 2));
                }
            }
        }
    }

    #[test]
    fn recheck_compares_every_pinned_field() {
        let p = pinned();
        for prior in [false, true] {
            assert_eq!(same_authority(&p, &snap(&p, prior), prior), Ok(()));
            assert!(same_authority(&p, &snap(&p, prior), !prior).is_err());
        }
        let edits: [fn(&mut Snapshot); 5] = [
            |s| s.boot = BOOT.replace('0', "3"),
            |s| s.original = BOOT.replace('0', "4"),
            // Another valid intent line (different host).
            |s| s.intent_line = crate::intent::canonical("host0", VG, POOL, BOOT).unwrap(),
            |s| s.binding = VG.into(),
            |s| {
                s.intent_line.pop();
            },
        ];
        for edit in edits {
            let mut s = snap(&p, true);
            edit(&mut s);
            assert!(same_authority(&p, &s, true).is_err());
        }
    }

    #[test]
    fn requires_pool_and_at_most_trial() {
        assert_eq!(shape([("pool", POOL)], POOL), Ok(false));
        assert_eq!(shape([("pool", POOL), ("trial", LV)], POOL), Ok(true));
        assert_eq!(shape([("trial", LV), ("pool", POOL)], POOL), Ok(true));
        for bad in [
            &[][..],
            &[("trial", LV)],
            &[("pool", LV)],
            &[("pool", POOL), ("pool", POOL)],
            &[("pool", POOL), ("trial", LV), ("trial", VG)],
            &[("pool", POOL), ("other", LV)],
        ] {
            assert!(shape(bad.iter().copied(), POOL).is_err(), "{bad:?}");
        }
    }
}
