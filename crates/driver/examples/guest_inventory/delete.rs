//! `guest_inventory apply-delete VG_UUID POOL_UUID HOSTNAME`: the only LVM
//! removal. Lab use in one disposable single-writer QEMU guest only.
//!
//! Before any effect it repeats the guest identity checks, requires a changed
//! boot and the exact canonical persisted intent (as recovery does), and
//! derives the LV UUID solely from the private one-line
//! `/root/lifecycle/binding`. It never reads `lifecycle/oracle` and takes no
//! LV UUID argument. The explicit request is the fixed intent with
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

use crate::create::Mono;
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

/// Returns `Ok(())` only for verified absence of the bound LV.
pub fn apply_delete(vg_uuid: &str, pool_uuid: &str, host: &str) -> Result<(), String> {
    let id = PoolIdentity {
        vg_name: "csilab",
        vg_uuid,
        lv_name: "pool",
        lv_uuid: pool_uuid,
    };
    id.validate().map_err(|_| "invalid identity")?;
    let boot = crate::create::check_guest(vg_uuid, pool_uuid, host)?;
    crate::intent::check_persisted(host, vg_uuid, pool_uuid, &boot)?;
    let uuid = crate::create::saved_line(crate::intent::BINDING)?;
    if !valid_uuid(&uuid) || uuid == pool_uuid || uuid == vg_uuid {
        return Err("malformed binding".into());
    }

    let mut intent = crate::create::fixed_intent(vg_uuid, pool_uuid);
    intent.key.boot = BootId(2);
    let intent = Intent {
        op: Op::Delete,
        binding: Binding::Bound(&uuid),
        ..intent
    };

    // Exact bytes already validated by `check_persisted`.
    let intent_line = crate::intent::read_private(crate::intent::INTENT)?;
    let attempt = attempt_line(&uuid, &intent_line)?;
    let prior = prior_attempt(&attempt)?;

    match gate(prior, &observe(id, &intent)?)? {
        Step::ProveAbsent => return absence(vg_uuid, &uuid),
        Step::Persist => {}
    }
    // One attempt only: exclusive create, file and directory sync. Never
    // cleared or replaced. A failure here leaves the guest to be discarded.
    crate::intent::create_once(crate::intent::DELETE_ATTEMPT, &attempt)?;
    // Repeat the full observation, including users and mapping evidence.
    match observe(id, &intent)? {
        Seen::Delete => {}
        Seen::Absent => {
            return Err("LV vanished after attempt was recorded; do not retry".into());
        }
    }
    // Only validated LVM IDs reach the selection. No name fallback.
    let select = format!("vg_uuid={vg_uuid} && lv_uuid={uuid}");
    crate::create::run_lvm(
        "lvremove",
        &["--devices", "/dev/vdb", "--yes", "--select", &select],
    )?;
    match observe(id, &intent) {
        Ok(Seen::Absent) => absence(vg_uuid, &uuid)
            .map_err(|e| format!("post-check: {e}; outcome unknown, do not retry")),
        Ok(Seen::Delete) => Err("LV still present after lvremove; do not retry".into()),
        Err(e) => Err(format!("post-check: {e}; outcome unknown, do not retry")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const VG: &str = "aBcDeF-gHiJ-kLmN-oPqR-sTuV-wXyZ-012345";
    const POOL: &str = "Po0l00-0000-0000-0000-0000-0000-000000";
    const LV: &str = "Lv0123-4567-89ab-cdef-ghij-klmn-opqrst";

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
