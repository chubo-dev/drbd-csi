//! `guest_inventory init-metadata VG_UUID POOL_UUID HOSTNAME CREATE_BOOT LV_UUID`: drive
//! `drbd_csi::metadata::first_use_handoff` through one real single-shot
//! `drbdmeta create-md` on the newly bound trial LV. Lab use only, in one
//! dedicated disposable single-writer QEMU guest after `recover-binding`.
//! Production is unaffected. See `lab/qemu/metadata.md`.
//!
//! The fixture must pre-provision `/root/lifecycle/metadata-plan` immediately
//! after the binding with exactly
//! `v1 HOST VG POOL LV CURRENT_BOOT 134217728 2\n`. Writing it asserts that
//! the LV is new, never used and that drbd-utils 9.34.0-r0 is installed.
//! That assertion is the only source of `BlankProof::Proven`.
//!
//! Each stage (before the CAS and again after it) rechecks the guest, the
//! persisted intent, binding and plan, the pinned boot, no delete attempt,
//! no `/dev/drbd100`, an empty `/var/lib/drbd`, the DRBD 9.3.4 module with
//! `usermode_helper` disabled, an empty DRBD 9.3.4 genl state, a fresh full
//! admission, users, `check_record`, mapping, then that the whole LV reads
//! as exactly 128 MiB of zeros, then users and mapping again.
//!
//! The CAS is the exclusive creation of `/root/lifecycle/metadata-attempt`
//! with the same plan line. Any CAS error is uncertain: nothing dispatches.
//! The marker is never removed; any later failure leaves it spent and the
//! guest must be discarded. On success the last 4096 bytes are read back and
//! must pass `check_fresh_structure`. Nothing is marked initialized, retried,
//! reused or deleted. Never prints device contents.

use crate::create::{LV_BYTES, META_CHARGE, Mono};
use crate::intent::{self, BINDING, DELETE_ATTEMPT};
use drbd_csi::lv::reservation::CreateReservations;
use drbd_csi::lv::{self, Binding, Decision, Intent, Observation, Users};
use drbd_csi::lvs::PoolIdentity;
use drbd_csi::metadata::readback::{FreshStructure, check_fresh_structure};
use drbd_csi::metadata::sizing::{CapacityBound, Profile, capacity_bound};
use drbd_csi::metadata::{
    self, BlankProof, CasOutcome, DeviceBinding, Fresh, Handoff, IdentityRead, Intent as MIntent,
    Observation as MObs, Plan, PriorWork, Snapshot, preflight,
};
use drbd_csi::poll::inventory::InventoryReader;
use drbd_csi::poll::process::LvsRunner;
use drbd_csi_core::{BootId, Incarnation};
use std::fs::File;
use std::io::Read;
use std::os::unix::fs::FileExt;
use std::time::Instant;

pub const PLAN: &str = "/root/lifecycle/metadata-plan";
pub const ATTEMPT: &str = "/root/lifecycle/metadata-attempt";
const DEVICE: &str = "/dev/csilab/trial";
const DRBD_MINOR: &str = "/dev/drbd100";
pub(crate) const PEER_SLOTS: u8 = 2;
const CHUNK: usize = 1 << 20;
const SUPERBLOCK: u64 = 4096;
const DRBDMETA: &str = "/usr/sbin/drbdmeta";
const DRBDMETA_ARGS: [&str; 6] = [
    "/dev/drbd100",
    "v09",
    DEVICE,
    "flex-internal",
    "create-md",
    "2",
];

/// The only accepted plan line.
pub fn plan_line(host: &str, vg: &str, pool: &str, lv: &str, boot: &str) -> String {
    format!("v1 {host} {vg} {pool} {lv} {boot} {LV_BYTES} {PEER_SLOTS}\n")
}

/// The 32 ID bytes of a dashed LVM UUID: exactly six dashes, otherwise ASCII
/// alphanumeric.
pub fn binding_uuid(uuid: &str) -> Result<[u8; 32], String> {
    if uuid.len() != 38
        || uuid
            .bytes()
            .enumerate()
            .any(|(i, b)| matches!(i, 6 | 11 | 16 | 21 | 26 | 31) != (b == b'-'))
    {
        return Err("malformed binding".into());
    }
    let mut out = [0u8; 32];
    let mut n = 0;
    for b in uuid.bytes().filter(|&b| b != b'-') {
        if !b.is_ascii_alphanumeric() || n == out.len() {
            return Err("malformed binding".into());
        }
        out[n] = b;
        n += 1;
    }
    if n != out.len() {
        return Err("malformed binding".into());
    }
    Ok(out)
}

/// Read `r` to EOF in bounded chunks and require exactly `expected` zero
/// bytes. Errors carry no content.
pub fn check_zero<R: Read>(mut r: R, expected: u64) -> Result<(), String> {
    let mut buf = vec![0u8; CHUNK];
    let mut total: u64 = 0;
    loop {
        let n = match r.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return Err("device read failed".into()),
        };
        total = total.checked_add(n as u64).ok_or("device read overflow")?;
        if total > expected {
            return Err("device larger than planned".into());
        }
        if buf[..n].iter().any(|&b| b != 0) {
            return Err("device is not blank".into());
        }
    }
    if total != expected {
        return Err("short device read".into());
    }
    Ok(())
}

pub fn sys_line(path: &str) -> Result<String, String> {
    let mut s = String::new();
    File::open(path)
        .and_then(|f| f.take(256).read_to_string(&mut s))
        .map_err(|_| format!("cannot read {path}"))?;
    if s.len() == 256 {
        return Err("oversized sysfs value".into());
    }
    match s.strip_suffix('\n') {
        Some(l) if !l.contains('\n') => Ok(l.to_owned()),
        None if !s.contains('\n') => Ok(s),
        _ => Err(format!("malformed {path}")),
    }
}

/// Exact module and kernel-state guards. No fallback.
fn check_drbd_idle() -> Result<(), String> {
    intent::absent(DRBD_MINOR)?;
    let mut d = std::fs::read_dir("/var/lib/drbd").map_err(|_| "cannot read /var/lib/drbd")?;
    if d.next().is_some() {
        return Err("/var/lib/drbd is not empty".into());
    }
    check_idle_profile()
}

fn check_idle_profile() -> Result<(), String> {
    if sys_line("/sys/module/drbd/version")? != "9.3.4" {
        return Err("unexpected drbd module".into());
    }
    if sys_line("/sys/module/drbd/parameters/usermode_helper")? != "disabled" {
        return Err("usermode_helper not disabled".into());
    }
    let s = drbd_csi::genl::dump_drbd_934_state().map_err(|_| "genl state unavailable")?;
    if !(s.resources.is_empty()
        && s.devices.is_empty()
        && s.connections.is_empty()
        && s.peer_devices.is_empty())
    {
        return Err("drbd state is not empty".into());
    }
    Ok(())
}

#[path = "initialize/proof.rs"]
mod proof;
pub use proof::{CreateProof, Expected};

#[path = "initialize/audit.rs"]
mod audit;
pub use audit::{
    audit_pair, audit_pair_agree, check_allocation_pair, diagnose_pair, diagnose_pair_agree,
};

#[path = "initialize/agreement.rs"]
mod agreement;

#[path = "initialize/markers.rs"]
mod markers;
pub use markers::MarkerPin;

struct Ctx<'a> {
    vg: &'a str,
    pool: &'a str,
    host: &'a str,
    boot: &'a str,
    uuid: &'a str,
    line: &'a str,
    proof: &'a CreateProof,
    markers: &'a MarkerPin,
    /// First validated device identity; exact equality across stages.
    pin: scan::IdentityPin,
    /// Admission sample of the last fully successful stage. Cleared at the
    /// start of every stage, so a failed stage leaves none.
    age: std::cell::Cell<Option<scan::Age>>,
}

impl Ctx<'_> {
    fn check_proof(&self) -> Result<(), String> {
        if self.proof.binding() != self.uuid {
            return Err("binding changed".into());
        }
        self.proof.check(self.host, self.vg, self.pool, self.boot)
    }

    /// Immediately before every final decision (terminal success, attempt
    /// creation, tool): kernel charge and proof (blocking), then the age of
    /// the current stage sample last. Never renews the sample. The last
    /// blocking check is a users observation of the ORIGINAL pin, so the
    /// final age includes it.
    fn final_gate(&self) -> Result<(), String> {
        crate::monitor::kernel::check_charge(self.vg, self.pool)?;
        self.check_proof()?;
        self.markers.check_stage(self.line)?;
        self.check_users()?;
        scan::fresh(self.age.get())
    }

    /// Point-in-time users check of the original pin (present, exact rdev,
    /// raw dm/uuid and size, open 0, unmounted). Not continuous exclusion.
    fn check_users(&self) -> Result<(), String> {
        scan::check_users(&self.pin)
    }
}

#[path = "initialize/scan.rs"]
mod scan;

/// Every persisted and kernel guard shared by both stages.
fn check_fixture(c: &Ctx<'_>) -> Result<(), String> {
    let boot = crate::create::check_guest(c.vg, c.pool, c.host)?;
    if boot != c.boot {
        return Err("boot changed".into());
    }
    intent::check_persisted(c.host, c.vg, c.pool, &boot)?;
    c.check_proof()?;
    if crate::create::saved_line(BINDING)? != c.uuid {
        return Err("binding changed".into());
    }
    if intent::read_private(PLAN)? != c.line {
        return Err("metadata plan mismatch".into());
    }
    c.markers.check_stage(c.line)?;
    intent::absent(DELETE_ATTEMPT)?;
    check_drbd_idle()
}

/// One full stage of fresh evidence. `f` receives preflight evidence built
/// from a fresh admission, inventory, users, record and mapping check, and a
/// whole-device zero read bracketed by user and mapping checks.
fn stage<T>(
    c: &Ctx<'_>,
    request: &Intent<'_>,
    f: impl FnOnce(&preflight::Evidence<'_>) -> T,
) -> Result<T, String> {
    c.age.set(None);
    check_fixture(c)?;
    let id = PoolIdentity {
        vg_name: "csilab",
        vg_uuid: c.vg,
        lv_name: "pool",
        lv_uuid: c.pool,
    };
    let size = crate::create::fixed_size()?;
    let start = Instant::now();
    let mut reservations = crate::create::fresh_reservations(id, start)?;
    let mut reader =
        InventoryReader::new(id, LvsRunner, Mono(start), 5_000).map_err(|_| "reader")?;
    let rows = reader.read().map_err(|e| format!("read failed: {e:?}"))?;
    if rows.len() != 2
        || !rows.iter().any(|r| r.name == "pool" && r.uuid == c.pool)
        || !rows.iter().any(|r| r.name == "trial" && r.uuid == c.uuid)
    {
        return Err("unexpected VG inventory".into());
    }
    let mut unbound = crate::create::fixed_intent(c.vg, c.pool);
    unbound.key.boot = BootId(2);
    reservations
        .admit(&unbound, &size, META_CHARGE)
        .map_err(|e| format!("admit: {e:?}"))?;
    let admitted = reservations.observation().map(|o| o.observed_at);
    crate::monitor::kernel::check_charge(c.vg, c.pool)?;
    let observe = || {
        let ev = crate::users::collect().map_err(|e| format!("user evidence: {e}"))?;
        c.pin.check(ev.rdev, &ev.dm_uuid, &ev.size)?;
        let obs = Observation {
            key: unbound.key,
            settled: true,
            vg_uuid: c.vg,
            pool_uuid: c.pool,
            inventory: Some(&rows),
            reservation: None,
            users: Users {
                detached: Some(true),
                unmounted: Some(ev.unmounted),
                open: Some(ev.open),
            },
        };
        if !obs.users.clear() {
            return Err(String::from("device is in use"));
        }
        Ok::<_, String>((obs, ev))
    };
    let (obs, ev) = observe()?;
    let uuid = reservations
        .check_record(&unbound, &unbound, &obs, &size, META_CHARGE)
        .map_err(|e| format!("check_record: {e:?}"))?;
    if uuid != c.uuid
        || *request
            != (Intent {
                binding: Binding::Bound(uuid),
                ..unbound
            })
    {
        return Err("record does not match binding".into());
    }
    if lv::decide(request, request, &obs) != Decision::Present {
        return Err("binding not present".into());
    }
    lv::mapping::check(request, request, &obs, &ev.dm_uuid, &ev.size)
        .map_err(|e| format!("mapping evidence: {e:?}"))?;
    let pinned = c.pin.rdev()?;
    let dev = File::open(DEVICE).map_err(|_| "cannot open device")?;
    scan::check_descriptor(&dev, pinned)?;
    check_zero(&dev, LV_BYTES)?;
    scan::check_descriptor(&dev, pinned)?;
    drop(dev);
    let (obs, ev) = observe()?;
    lv::mapping::check(request, request, &obs, &ev.dm_uuid, &ev.size)
        .map_err(|e| format!("mapping evidence: {e:?}"))?;
    if reservations.check_record(&unbound, &unbound, &obs, &size, META_CHARGE) != Ok(c.uuid) {
        return Err("stale admission".into());
    }
    let age = scan::sample(
        start,
        admitted,
        reservations.observation().map(|o| o.observed_at),
    )?;
    let evidence = preflight::Evidence {
        intent: request,
        request,
        obs: &obs,
        dm_uuid: &ev.dm_uuid,
        size: &ev.size,
    };
    // After every blocking observation, immediately before `f`.
    c.check_proof()?;
    crate::monitor::kernel::check_charge(c.vg, c.pool)?;
    scan::fresh(Some(age))?;
    c.age.set(Some(age));
    let out = f(&evidence);
    drop(reservations);
    Ok(out)
}

fn snapshot(revision: u64, intent: MIntent, b: DeviceBinding) -> Snapshot<u64> {
    Snapshot {
        revision,
        observation: MObs {
            expected: b,
            device_lv_uuid: b.lv_uuid,
            intent,
            prior: PriorWork::None,
            identity: IdentityRead::Absent,
            blank: BlankProof::Proven(b),
            attach_failed: false,
        },
    }
}

/// The CAS: exclusive synced creation of the attempt marker. Only a
/// completed create confirms; every error is uncertain.
/// The attempt is pinned immediately on a completed create; a failed pin is
/// treated as uncertain, so nothing dispatches.
fn cas(
    line: &str,
    expected: &u64,
    new: MIntent,
    b: DeviceBinding,
    markers: &MarkerPin,
) -> CasOutcome<u64> {
    if *expected != 1 || new != MIntent::InitAttempted(b) {
        return CasOutcome::Conflict;
    }
    match intent::create_once(ATTEMPT, line).and_then(|()| markers.pin_attempt(line)) {
        Ok(()) => CasOutcome::Confirmed(2),
        Err(_) => CasOutcome::Ambiguous,
    }
}

/// Superblock readback of the fixed LV on one opened descriptor that must
/// be a block device with the `pinned` rdev. Never learns a pin, never
/// reopens, never retries. Path-based `drbdmeta` still relies on the
/// explicit external exclusion assumption.
pub fn readback(bound: &CapacityBound, pinned: u64) -> Result<FreshStructure, String> {
    let mut dev = File::open(DEVICE).map_err(|_| "cannot reopen device")?;
    readback_file(&mut dev, |f| scan::check_descriptor(f, pinned), bound)
}

/// Exact end of the opened file via `SeekFrom::End(0)`.
fn check_end(dev: &mut File) -> Result<(), String> {
    use std::io::{Seek, SeekFrom};
    if dev
        .seek(SeekFrom::End(0))
        .map_err(|_| "device seek failed")?
        != LV_BYTES
    {
        return Err("device size mismatch".into());
    }
    Ok(())
}

/// Same file throughout: descriptor and end, sync, read, descriptor and end
/// again, and only then the structure check. Nothing read is accepted
/// before both checks pass.
fn readback_file(
    dev: &mut File,
    descriptor: impl Fn(&File) -> Result<(), String>,
    bound: &CapacityBound,
) -> Result<FreshStructure, String> {
    descriptor(dev)?;
    check_end(dev)?;
    dev.sync_all().map_err(|_| "device sync failed")?;
    let mut block = vec![0u8; SUPERBLOCK as usize];
    let offset = LV_BYTES - SUPERBLOCK;
    dev.read_exact_at(&mut block, offset)
        .map_err(|_| "superblock read failed")?;
    descriptor(dev)?;
    check_end(dev)?;
    check_fresh_structure(bound, LV_BYTES, offset, &block).map_err(|e| format!("readback: {e:?}"))
}

/// `diagnose-pair` read: open only the fixed LV read-only, require a block
/// device whose rdev and checked mapping size equal the held identity and an
/// end of exactly `LV_BYTES`, then read the final tail. The file is dropped
/// before returning. Never syncs, writes or prints the contents.
pub fn read_log_tail(rdev: u64, size: &[u8]) -> Result<Vec<u8>, String> {
    use drbd_csi::metadata::readback::LOG_TAIL_BYTES;
    use std::io::{Seek, SeekFrom};
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let sectors = std::str::from_utf8(size)
        .ok()
        .map(|s| s.strip_suffix('\n').unwrap_or(s))
        .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|s| s.parse::<u64>().ok())
        .ok_or("malformed held size")?;
    if sectors.checked_mul(512) != Some(LV_BYTES) {
        return Err("held size mismatch".into());
    }
    let mut dev = File::open(DEVICE).map_err(|_| "cannot open device")?;
    let m = dev.metadata().map_err(|_| "cannot stat device")?;
    if !m.file_type().is_block_device() || m.rdev() != rdev {
        return Err("device identity mismatch".into());
    }
    if dev
        .seek(SeekFrom::End(0))
        .map_err(|_| "device seek failed")?
        != LV_BYTES
    {
        return Err("device size mismatch".into());
    }
    let len = usize::try_from(LOG_TAIL_BYTES).map_err(|_| "tail size")?;
    let mut tail = vec![0u8; len];
    dev.read_exact_at(&mut tail, LV_BYTES - LOG_TAIL_BYTES)
        .map_err(|_| "log read failed")?;
    drop(dev);
    Ok(tail)
}

/// `expected` is the original create boot and LV UUID retained by the
/// supervising caller outside the guest; never read from the guest.
pub fn init_metadata(
    vg: &str,
    pool: &str,
    host: &str,
    expected: &Expected<'_>,
) -> Result<FreshStructure, String> {
    init(vg, pool, host, false, None, Some(expected))
}

/// `init-attach`: the whole `init-metadata` path under one outer admission
/// held through every effect, then, only after a successful dispatch and
/// readback on this same stack, one guarded native Attach and Detach
/// sequence (`guest_inventory/attach.rs`). The synced attempt marker stays
/// the one-shot guard for both; nothing is resumed from a later invocation.
pub fn init_attach(
    vg: &str,
    pool: &str,
    host: &str,
    expected: &Expected<'_>,
) -> Result<FreshStructure, String> {
    init(vg, pool, host, true, None, Some(expected))
}

/// Continue with the attach sequence on the original context, request,
/// bound, clock origin and outer reservation.
fn continue_attach(
    pair: Option<&crate::attach::Pair>,
    c: &Ctx<'_>,
    request: &Intent<'_>,
    bound: &CapacityBound,
    start: Instant,
    outer: &mut CreateReservations<'_, LvsRunner, Mono>,
) -> Result<(), String> {
    let mut live = crate::attach::Live {
        vg: c.vg,
        guard: Default::default(),
        pool: c.pool,
        host: c.host,
        boot: c.boot,
        uuid: c.uuid,
        line: c.line,
        proof: c.proof,
        markers: c.markers,
        request,
        bound,
        start,
        outer,
        size: crate::create::fixed_size()?,
        // The original stage pin; missing identity is refused.
        held: Some(c.pin.held()?),
        watch: None,
    };
    match pair {
        Some(p) if p.stops() => crate::attach::run_stop(&mut live, c.host, p),
        Some(p) if p.connects() => crate::attach::run_connect(&mut live, c.host, p),
        Some(p) if p.holds() => crate::attach::run_hold(&mut live, c.host, p),
        Some(p) => crate::attach::run_pair(&mut live, c.host, p),
        None => crate::attach::run(&mut live, c.host),
    }?;
    live.finish_allocation()?;
    if pair.is_none_or(|p| p.connects() && !p.agrees()) {
        live.finish_usage()?;
    }
    if pair.is_some_and(|p| p.connects() && !p.agrees()) {
        // Only after a successful NativeUsage; failure stops without success.
        live.finish_connect_usage()?;
    }
    Ok(())
}

pub fn init_pair(
    vg: &str,
    pool: &str,
    host: &str,
    left: &str,
    right: &str,
) -> Result<FreshStructure, String> {
    let pair = crate::attach::Pair::new(host, left, right)?;
    init(vg, pool, host, true, Some(&pair), None)
}

/// `init-pair-hold`: `init-pair-path` with the `hold1` plan, stopping after
/// the checked NewPath until the exact out-of-band release, then ordinary
/// teardown on the same stack, context and outer admission.
pub fn init_pair_hold(
    vg: &str,
    pool: &str,
    host: &str,
    left: &str,
    right: &str,
) -> Result<FreshStructure, String> {
    let pair = crate::attach::Pair::new_hold(host, left, right)?;
    init(vg, pool, host, true, Some(&pair), None)
}

/// `init-pair-connect`: the hold stages with the `connect1` plan, then one
/// coordinated native Connect, Joined, ordinary Disconnect and teardown on
/// the same stack, context and outer admission.
pub fn init_pair_connect(
    vg: &str,
    pool: &str,
    host: &str,
    left: &str,
    right: &str,
) -> Result<FreshStructure, String> {
    let pair = crate::attach::Pair::new_connect(host, left, right)?;
    init(vg, pool, host, true, Some(&pair), None)
}

/// Terminal-only lab mode. Reject missing run or pipe before spending intent.
pub fn init_pair_stop(
    vg: &str,
    pool: &str,
    host: &str,
    left: &str,
    right: &str,
) -> Result<FreshStructure, String> {
    crate::placement::installed()
        .and_then(|p| p.run())
        .ok_or("stop requires --run")?;
    crate::attach::require_stdin_pipe()?;
    let pair = crate::attach::Pair::new_stop(host, left, right)?;
    init(vg, pool, host, true, Some(&pair), None)
}

/// `init-pair-agree`: the connect flow, but the private plan is the
/// validated two-sided `agree1` line and approvals are `-v2 N`.
pub fn init_pair_agree(
    vg: &str,
    pool: &str,
    host: &str,
    left: &str,
    right: &str,
) -> Result<FreshStructure, String> {
    let pair = crate::attach::Pair::new_agree(host, left, right)?;
    init(vg, pool, host, true, Some(&pair), None)
}

#[cfg(test)]
mod pair_placement_tests {
    use super::pair_matches;
    use crate::attach::Pair;
    use crate::placement::Placement;

    #[test]
    fn pair_must_equal_installed_placement_in_the_same_mode() {
        let pl = Placement::new("csi42", "csi42", "csi43").unwrap();
        let p = Some(&pl);
        let ok = Pair::new("csi42", "csi42", "csi43").unwrap();
        assert_eq!(pair_matches(p, "csi42", Some(&ok)), Ok(()));
        let hold = Pair::new_hold("csi42", "csi42", "csi43").unwrap();
        assert_eq!(pair_matches(p, "csi42", Some(&hold)), Ok(()));
        let conn = Pair::new_connect("csi42", "csi42", "csi43").unwrap();
        assert_eq!(pair_matches(p, "csi42", Some(&conn)), Ok(()));
        let agree = Pair::new_agree("csi42", "csi42", "csi43").unwrap();
        assert_eq!(pair_matches(p, "csi42", Some(&agree)), Ok(()));
        assert_ne!(agree.plan(""), conn.plan(""));
        let agree_swapped = Pair::new_agree("csi42", "csi43", "csi42").unwrap();
        assert!(pair_matches(p, "csi42", Some(&agree_swapped)).is_err());
        let swapped = Pair::new("csi42", "csi43", "csi42").unwrap();
        let changed = Pair::new("csi42", "csi42", "csi44").unwrap();
        for bad in [&swapped, &changed] {
            assert!(pair_matches(p, "csi42", Some(bad)).is_err());
        }
        let other = Pair::new("csi43", "csi42", "csi43").unwrap();
        assert!(pair_matches(p, "csi43", Some(&other)).is_err());
        assert!(pair_matches(p, "csi42", None).is_err());
        assert!(pair_matches(None, "csi42", Some(&ok)).is_err());
        assert_eq!(pair_matches(None, "csi42", None), Ok(()));
    }

    /// Pure and before any IO: missing, malformed or mixed expectations
    /// refuse; pair modes take none.
    #[test]
    fn single_runs_require_caller_history_and_pairs_take_none() {
        use super::{Expected, expectation_matches};
        const BOOT: &str = "0123abcd-0123-4567-89ab-0123456789ab";
        const LV: &str = "Lv0123-4567-89ab-cdef-ghij-klmn-opqrst";
        let ok = Expected {
            create_boot: BOOT,
            lv: LV,
        };
        let pair = Pair::new("csi42", "csi42", "csi43").unwrap();
        assert_eq!(expectation_matches(None, Some(&ok)), Ok(()));
        assert_eq!(expectation_matches(Some(&pair), None), Ok(()));
        assert!(expectation_matches(None, None).is_err());
        assert!(expectation_matches(Some(&pair), Some(&ok)).is_err());
        for bad in [
            Expected {
                create_boot: LV,
                lv: BOOT,
            },
            Expected {
                create_boot: "",
                lv: LV,
            },
            Expected {
                create_boot: BOOT,
                lv: "",
            },
            Expected {
                create_boot: BOOT,
                lv: "Lv0123-4567",
            },
        ] {
            let e = expectation_matches(None, Some(&bad)).unwrap_err();
            assert!(!e.contains(BOOT) && !e.contains(LV), "{e}");
        }
    }
}

/// Compares `pair` with the equivalent pair built from `placement` in the
/// same mode, by their `plan("")` lines.
fn pair_matches(
    placement: Option<&crate::placement::Placement>,
    host: &str,
    pair: Option<&crate::attach::Pair>,
) -> Result<(), String> {
    use crate::attach::Pair;
    match (placement, pair) {
        (None, None) => Ok(()),
        (Some(_), None) => Err("paired process cannot run a single initialization".into()),
        (None, Some(_)) => Err("pair placement not installed".into()),
        (Some(pl), Some(p)) => {
            if pl.host() != host {
                return Err("host differs from installed pair placement".into());
            }
            let pinned = if p.agrees() {
                Pair::new_agree(pl.host(), pl.left(), pl.right())
            } else if p.connects() {
                Pair::new_connect(pl.host(), pl.left(), pl.right())
            } else if p.holds() {
                Pair::new_hold(pl.host(), pl.left(), pl.right())
            } else {
                Pair::new(pl.host(), pl.left(), pl.right())
            }?;
            if pinned.plan("") != p.plan("") {
                return Err("pair differs from installed placement".into());
            }
            Ok(())
        }
    }
}

/// The fixed `agree1` header for this fixture: the fixed intent key must be
/// volume 1, `incarnation`, first generation, and the `capacity_bound`
/// geometry must be the fixed LV size and peer slots. Shared by
/// `init-pair-agree` and the agree audits.
fn agreement_geometry(vg: &str, pool: &str, incarnation: Incarnation) -> Result<String, String> {
    let key = crate::create::fixed_intent(vg, pool).key;
    if key.volume.get() != 1
        || key.incarnation != incarnation
        || key.generation != drbd_csi_core::Generation::FIRST
    {
        return Err("agreement key mismatch".into());
    }
    let bound = capacity_bound(Profile::Drbd934FlexInternalV09, LV_BYTES, PEER_SLOTS)
        .map_err(|e| format!("sizing: {e:?}"))?;
    if bound.backing_bytes() != LV_BYTES || bound.peer_slots() != PEER_SLOTS {
        return Err("agreement geometry mismatch".into());
    }
    agreement::geometry(
        1,
        incarnation.0,
        1,
        LV_BYTES,
        PEER_SLOTS,
        bound.data_upper_bound_bytes(),
    )
}

fn init(
    vg: &str,
    pool: &str,
    host: &str,
    attach: bool,
    pair: Option<&crate::attach::Pair>,
    expected: Option<&Expected<'_>>,
) -> Result<FreshStructure, String> {
    init_with_expected(vg, pool, host, attach, pair, expected, || {
        crate::create::run_tool(DRBDMETA, &DRBDMETA_ARGS)
    })
}

/// Pure, before any IO: a single run needs a well-formed caller history and
/// a pair run takes none. Mixed modes are refused.
fn expectation_matches(
    pair: Option<&crate::attach::Pair>,
    expected: Option<&Expected<'_>>,
) -> Result<(), String> {
    match (pair, expected) {
        (None, Some(e)) => e.validate(),
        (Some(_), None) => Ok(()),
        (None, None) => Err("single initialization requires caller create history".into()),
        (Some(_), Some(_)) => Err("paired initialization takes no single expectation".into()),
    }
}

#[cfg(all(test, target_os = "linux"))]
#[path = "initialize/stop.rs"]
mod stop;

#[cfg(all(test, target_os = "linux"))]
#[path = "initialize/loss.rs"]
mod loss;

/// `init` with the dispatch supplied by the caller. `tool` runs at the exact
/// former `run_tool` site, inside every last gate. In production only `init`
/// passes the real utility. Test-only: the guest interruption test passes a
/// refusal-only closure, and the guest lost-success test passes a closure
/// that runs the real utility once and always returns a fixed error.
fn init_with_expected(
    vg: &str,
    pool: &str,
    host: &str,
    attach: bool,
    pair: Option<&crate::attach::Pair>,
    expected: Option<&Expected<'_>>,
    tool: impl FnOnce() -> Result<(), String>,
) -> Result<FreshStructure, String> {
    match init_inner(
        vg,
        pool,
        host,
        attach,
        pair,
        Mode::Normal(expected.copied()),
        tool,
    )? {
        Outcome::Fresh(f) => Ok(f),
        // Unreachable in normal mode; never treated as success.
        #[cfg(all(test, target_os = "linux"))]
        Outcome::Blank => Err("unexpected terminal mode".into()),
    }
}

/// Typed caller mode. Only `Normal` exists outside Linux unit tests.
enum Mode<'a> {
    Normal(Option<Expected<'a>>),
    /// Observation-only: one full pre-CAS stage, terminal rechecks, then a
    /// distinct success. Never reaches the CAS, the tool or persistence.
    /// Expected binding and the exact expected validated plan line.
    #[cfg(all(test, target_os = "linux"))]
    Blank([u8; 32], String),
}

enum Outcome {
    Fresh(FreshStructure),
    #[cfg(all(test, target_os = "linux"))]
    Blank,
}

#[cfg(all(test, target_os = "linux"))]
#[path = "initialize/blank.rs"]
mod blank;

/// Terminal rechecks of the blank mode after its one stage. No fallthrough.
#[cfg(all(test, target_os = "linux"))]
fn blank_terminal(c: &Ctx<'_>) -> Result<(), String> {
    check_fixture(c)?;
    intent::absent(ATTEMPT)?;
    for m in blank::PAIR_MARKERS {
        intent::absent(m)?;
    }
    c.final_gate()
}

fn init_inner(
    vg: &str,
    pool: &str,
    host: &str,
    attach: bool,
    pair: Option<&crate::attach::Pair>,
    mode: Mode<'_>,
    tool: impl FnOnce() -> Result<(), String>,
) -> Result<Outcome, String> {
    let expected = match &mode {
        Mode::Normal(expected) => expected.as_ref(),
        #[cfg(all(test, target_os = "linux"))]
        Mode::Blank(..) => None,
    };
    // Before any IO: the caller history shape and mode.
    expectation_matches(pair, expected)?;
    // Before any IO: a pair must equal the installed placement in the same
    // mode, and a single run must not happen in a paired process.
    pair_matches(crate::placement::installed(), host, pair)?;
    let id = PoolIdentity {
        vg_name: "csilab",
        vg_uuid: vg,
        lv_name: "pool",
        lv_uuid: pool,
    };
    id.validate().map_err(|_| "invalid identity")?;
    let boot = crate::create::check_guest(vg, pool, host)?;
    // Pinned once, before anything can spend the attempt.
    let proof = CreateProof::pin(host, vg, pool, &boot)?;
    // Single mode: the pinned history must equal the caller's retained
    // create boot and LV. Never repinned; later rechecks use this proof.
    if let Some(e) = expected {
        proof.check_expected(e, &boot)?;
    }
    intent::absent(ATTEMPT)?;
    if pair.is_some_and(|p| p.holds()) {
        intent::absent(crate::attach::RELEASE)?;
    }
    if pair.is_some_and(|p| p.connects()) {
        intent::absent(crate::attach::RELEASE)?;
        intent::absent(crate::attach::ARM)?;
        intent::absent(crate::attach::DISCONNECT)?;
        intent::absent(crate::attach::DRAIN)?;
    }
    let no_relay = || {
        if pair.is_some_and(|p| p.agrees()) {
            intent::absent(crate::attach::INITIAL)?;
        }
        Ok::<(), String>(())
    };
    no_relay()?;
    let uuid = crate::create::saved_line(BINDING)?;
    if uuid != proof.binding() {
        return Err("binding changed".into());
    }
    let b = DeviceBinding {
        lv_uuid: binding_uuid(&uuid)?,
        incarnation: Incarnation(42),
    };
    let line = plan_line(host, vg, pool, &uuid, &boot);
    let line = match pair {
        // Agreement: the whole private plan is validated here, before
        // pin_plan and before any effect, against actual local evidence.
        Some(p) if p.agrees() => {
            proof.check_init_boot(&boot)?;
            let geometry = agreement_geometry(vg, pool, b.incarnation)?;
            let planned = intent::read_private(PLAN).map_err(|_| "cannot read agreement plan")?;
            let local = agreement::Local {
                node: p.local_index(),
                host,
                create_boot: proof.original(),
                init_boot: &boot,
                vg,
                pool,
                lv: &uuid,
                witnessed: proof.witnessed(),
                // Exact installed `--run`: agree2 only with it, agree1 only without.
                run: crate::placement::installed().and_then(|p| p.run()),
            };
            agreement::validate(&planned, &geometry, p.left(), p.right(), &local)?;
            planned
        }
        Some(p) => p.plan(&line),
        None => line,
    };
    // Pinned once, before the first stage; required unchanged throughout.
    let markers = MarkerPin::default();
    markers.pin_plan(&line)?;
    let c = Ctx {
        vg,
        pool,
        host,
        boot: &boot,
        uuid: &uuid,
        line: &line,
        proof: &proof,
        markers: &markers,
        pin: scan::IdentityPin::default(),
        age: std::cell::Cell::new(None),
    };
    let mut request = crate::create::fixed_intent(vg, pool);
    request.key.boot = BootId(2);
    let request = Intent {
        binding: Binding::Bound(&uuid),
        ..request
    };
    if request.key.incarnation != b.incarnation {
        return Err("incarnation mismatch".into());
    }
    let bound = capacity_bound(Profile::Drbd934FlexInternalV09, LV_BYTES, PEER_SLOTS)
        .map_err(|e| format!("sizing: {e:?}"))?;
    let planned = snapshot(1, MIntent::InitPlanned(b), b);

    // init-attach only: one fresh outer admission held through all effects.
    let start = Instant::now();
    let mut outer = None;
    if attach {
        let mut r = crate::create::fresh_reservations(id, start)?;
        let mut unbound = crate::create::fixed_intent(vg, pool);
        unbound.key.boot = BootId(2);
        r.admit(&unbound, &crate::create::fixed_size()?, META_CHARGE)
            .map_err(|e| format!("outer admit: {e:?}"))?;
        outer = Some(r);
    }

    #[cfg(all(test, target_os = "linux"))]
    if let Mode::Blank(expected, expected_plan) = mode {
        // Outer admission is mandatory here; the tool is never reachable.
        drop(tool);
        let r = (|| {
            if outer.is_none()
                || !pair.is_some_and(|p| p.agrees())
                || crate::placement::installed()
                    .and_then(|p| p.run())
                    .is_none()
                || !proof.witnessed()
                || b.lv_uuid != expected
            {
                return Err("blank mode requires a witnessed run-bound agreement".to_owned());
            }
            // The whole validated plan must equal the pinned one exactly.
            if line != expected_plan {
                return Err("blank mode plan differs from the pinned plan".to_owned());
            }
            // Pure first-use checks mirroring `first_use_handoff` before the
            // CAS; never calls it, the CAS or the tool.
            stage(&c, &request, |pre| {
                blank::pre_cas(
                    &Plan {
                        snapshot: &planned,
                        request: &request,
                        bound: &bound,
                        evidence: pre,
                    },
                    b,
                )
            })??;
            blank_terminal(&c)
        })();
        drop(outer);
        return r.map(|()| Outcome::Blank);
    }
    let _ = mode;

    let mut post_err: Option<String> = None;
    let handoff = stage(&c, &request, |pre| {
        let plan = Plan {
            snapshot: &planned,
            request: &request,
            bound: &bound,
            evidence: pre,
        };
        metadata::first_use_handoff(
            &plan,
            |e: &u64, n| {
                // Failure before the CAS never spends.
                if c.final_gate().is_err() {
                    return CasOutcome::Conflict;
                }
                cas(&line, e, n, b, &markers)
            },
            |fresh: Fresh<'_, u64>| {
                let r = (|| {
                    if intent::read_private(ATTEMPT)? != line {
                        return Err("attempt marker mismatch".to_owned());
                    }
                    markers.check_both(&line)?;
                    stage(&c, &request, |post| {
                        let attempted = snapshot(2, MIntent::InitAttempted(b), b);
                        fresh.submit(&attempted, post, &bound);
                    })
                })();
                if let Err(e) = r {
                    post_err = Some(e);
                }
            },
            |_| {
                // Last gate: both marker pins, no delete attempt, then the
                // boot and create proof, immediately before DRBDMETA.
                markers.gate(&line, || {
                    proof::gate_live(&proof, host, vg, pool, &boot, || {
                        no_relay()?;
                        c.final_gate()?;
                        tool()
                    })
                })
            },
        )
    })?;
    match handoff {
        Handoff::Dispatched(Ok(())) => {
            let spent = |e: String| format!("{e}; attempt spent, discard guest");
            // Point-in-time checks of the original pin around the first
            // readback; the descriptor is closed inside `readback` before
            // the second users check. Never retried; all failures spent.
            let gate = || {
                if intent::read_private(ATTEMPT)? != line {
                    return Err("attempt marker mismatch".to_owned());
                }
                markers.check_both(&line)?;
                c.check_proof()?;
                c.check_users()
            };
            gate().map_err(spent)?;
            let pinned = c.pin.rdev().map_err(spent)?;
            let fresh = readback(&bound, pinned).map_err(spent)?;
            gate().map_err(spent)?;
            if let Some(r) = outer.as_mut() {
                continue_attach(pair, &c, &request, &bound, start, r)
                    .map_err(|e| format!("attach: {e}; attempt spent, discard guest"))?;
            }
            Ok(Outcome::Fresh(fresh))
        }
        Handoff::Dispatched(Err(e)) => Err(format!("{e}; attempt spent, discard guest")),
        Handoff::RevalidationFailed => Err(format!(
            "post-CAS revalidation failed ({}); attempt spent, discard guest",
            post_err.as_deref().unwrap_or("guards")
        )),
        Handoff::CasAmbiguous => Err("attempt marker uncertain; discard guest".into()),
        h => Err(format!("not dispatched: {h:?}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const VG: &str = "aaaaaa-bbbb-cccc-dddd-eeee-ffff-gggggg";
    const POOL: &str = "AAAAAA-BBBB-CCCC-DDDD-EEEE-FFFF-GGGGGG";
    const LV: &str = "Lv0123-4567-89ab-cdef-ghij-klmn-opqrst";
    const BOOT: &str = "0123abcd-0123-4567-89ab-0123456789ab";

    #[test]
    fn canonical_plan_is_exact() {
        let l = plan_line("csi1", VG, POOL, LV, BOOT);
        assert_eq!(l, format!("v1 csi1 {VG} {POOL} {LV} {BOOT} 134217728 2\n"));
        assert_eq!(l.matches('\n').count(), 1);
        for bad in [
            l.replacen("v1 ", "v2 ", 1),
            l.replace(" 2\n", " 1\n"),
            l.replace("134217728", "134217729"),
            l.trim_end().to_owned(),
            format!("{l}\n"),
            l.replace('\n', "\r\n"),
        ] {
            assert_ne!(bad, l);
        }
        assert_ne!(plan_line("csi2", VG, POOL, LV, BOOT), l);
        assert_ne!(
            plan_line("csi1", VG, POOL, LV, "1123abcd-0123-4567-89ab-0123456789ab"),
            l
        );
        assert_ne!(
            plan_line(
                "csi1",
                VG,
                POOL,
                "Lv0123-4567-89ab-cdef-ghij-klmn-opqrsT",
                BOOT
            ),
            l
        );
    }

    #[test]
    fn binding_uuid_requires_dashless_alphanumeric_32() {
        assert_eq!(
            &binding_uuid(LV).unwrap(),
            b"Lv0123456789abcdefghijklmnopqrst"
        );
        for bad in [
            "Lv0123456789abcdefghijklmnopqrst",
            "Lv0123-4567-89ab-cdef-ghij-klmn-opqrstu",
            "Lv0123-4567-89ab-cdef-ghij-klmn-opqrs",
            "Lv0123-4567-89ab-cdef-ghij-klmn-opqrs_",
            "Lv0123-4567-89ab-cdef-ghij-klmn-opq\nst",
            "",
        ] {
            assert!(binding_uuid(bad).is_err(), "{bad:?}");
        }
    }

    /// Reader yielding at most `step` bytes per call, optionally failing.
    struct Src {
        data: Vec<u8>,
        pos: usize,
        step: usize,
        fail_at: Option<usize>,
    }
    impl Read for Src {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.fail_at.is_some_and(|f| self.pos >= f) {
                return Err(std::io::Error::other("x"));
            }
            let n = buf.len().min(self.step).min(self.data.len() - self.pos);
            buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
            self.pos += n;
            Ok(n)
        }
    }
    fn src(data: Vec<u8>, step: usize, fail_at: Option<usize>) -> Src {
        Src {
            data,
            pos: 0,
            step,
            fail_at,
        }
    }

    #[test]
    fn zero_read_accepts_exact_size_in_partial_reads() {
        let n = 3 * CHUNK + 17;
        assert!(check_zero(src(vec![0; n], CHUNK, None), n as u64).is_ok());
        assert!(check_zero(src(vec![0; n], 4093, None), n as u64).is_ok());
    }

    #[test]
    fn short_long_dirty_and_failed_reads_refused() {
        let n = 2 * CHUNK;
        assert!(check_zero(src(vec![0; n - 1], CHUNK, None), n as u64).is_err());
        assert!(check_zero(src(vec![0; n + 1], CHUNK, None), n as u64).is_err());
        assert!(check_zero(src(vec![], CHUNK, None), n as u64).is_err());
        for at in [0, 1, CHUNK, n - 1] {
            let mut d = vec![0; n];
            d[at] = 1;
            let e = check_zero(src(d, CHUNK, None), n as u64).unwrap_err();
            assert_eq!(e, "device is not blank");
        }
        assert!(check_zero(src(vec![0; n], CHUNK, Some(CHUNK)), n as u64).is_err());
    }

    /// A sparse regular scratch file of `len` bytes, removed on drop.
    struct Scratch(std::path::PathBuf, File);
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }
    fn scratch(tag: &str, len: u64) -> Scratch {
        let p = std::env::temp_dir().join(format!(
            "gi-readback-{tag}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let f = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&p)
            .unwrap();
        f.set_len(len).unwrap();
        Scratch(p, f)
    }
    fn bound() -> CapacityBound {
        capacity_bound(Profile::Drbd934FlexInternalV09, LV_BYTES, PEER_SLOTS).unwrap()
    }

    #[test]
    fn readback_refuses_regular_file_before_any_read() {
        let mut s = scratch("reg", LV_BYTES);
        let e = readback_file(&mut s.1, |f| scan::check_descriptor(f, 7), &bound()).unwrap_err();
        assert_eq!(e, "opened device identity mismatch");
    }

    #[test]
    fn readback_refuses_wrong_length_before_any_read() {
        for len in [LV_BYTES - 1, LV_BYTES + 1, SUPERBLOCK, 0] {
            let mut s = scratch(&format!("len{len}"), len);
            let e = readback_file(&mut s.1, |_| Ok(()), &bound()).unwrap_err();
            assert_eq!(e, "device size mismatch", "{len}");
        }
    }

    #[test]
    fn readback_rechecks_descriptor_after_read_on_the_same_file() {
        use std::cell::Cell;
        let mut s = scratch("re", LV_BYTES);
        let calls = Cell::new(0);
        let e = readback_file(
            &mut s.1,
            |_| {
                calls.set(calls.get() + 1);
                if calls.get() == 2 {
                    Err("opened device identity mismatch".into())
                } else {
                    Ok(())
                }
            },
            &bound(),
        )
        .unwrap_err();
        // The read was never accepted: the second descriptor check refused.
        assert_eq!(e, "opened device identity mismatch");
        assert_eq!(calls.get(), 2);
        // With both checks passing, a blank tail reaches the structure check
        // (and is refused by it); exactly two descriptor checks.
        calls.set(0);
        let e = readback_file(
            &mut s.1,
            |_| {
                calls.set(calls.get() + 1);
                Ok(())
            },
            &bound(),
        )
        .unwrap_err();
        assert!(e.starts_with("readback:"), "{e}");
        assert_eq!(calls.get(), 2);
    }

    #[test]
    fn cas_refuses_wrong_revision_or_intent_without_writing() {
        let b = DeviceBinding {
            lv_uuid: binding_uuid(LV).unwrap(),
            incarnation: Incarnation(42),
        };
        let other = DeviceBinding {
            incarnation: Incarnation(43),
            ..b
        };
        let m = MarkerPin::default();
        assert_eq!(
            cas("x", &2, MIntent::InitAttempted(b), b, &m),
            CasOutcome::Conflict
        );
        assert_eq!(
            cas("x", &1, MIntent::InitPlanned(b), b, &m),
            CasOutcome::Conflict
        );
        assert_eq!(
            cas("x", &1, MIntent::InitAttempted(other), b, &m),
            CasOutcome::Conflict
        );
        // Nothing was pinned by a refused CAS.
        assert!(m.check_both("x").is_err());
    }

    #[test]
    fn spent_planned_snapshot_never_reaches_cas() {
        let b = DeviceBinding {
            lv_uuid: binding_uuid(LV).unwrap(),
            incarnation: Incarnation(42),
        };
        let s = snapshot(1, MIntent::InitPlanned(b), b);
        assert_eq!(
            metadata::decide(&s.observation),
            metadata::Decision::ProposeAttempt(b)
        );
        let spent = snapshot(2, MIntent::InitAttempted(b), b);
        assert_eq!(
            metadata::decide(&spent.observation),
            metadata::Decision::Reject(metadata::Reject::AttemptSpent)
        );
    }
}
