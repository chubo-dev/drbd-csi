//! `guest_inventory apply-create VG_UUID POOL_UUID HOSTNAME`: the only
//! mutating mode. Lab use in one fresh disposable QEMU guest only.
//!
//! Before admission, before persisting the intent and after its sync it
//! repeats one exclusion check (see [`sequence`]): the fixture identity
//! (root, QEMU DMI, `csi` + digits hostname equal to the `/dev/vdb` serial,
//! 4,194,304 sectors, persisted `lifecycle/identity`), the original boot
//! pinned at start and equal to `lifecycle/boot`, no `oracle`, `binding`,
//! `delete-attempt`, `metadata-plan` or `metadata-attempt` (even dangling),
//! intent absent before and byte-exact afterwards, proven DRBD detachment,
//! both trial aliases absent and no `csilab-trial` DM name in sysfs. One
//! [`CreateReservations`] owner ticks, reads a pool-only inventory and admits;
//! after persistence a second fresh pool-only inventory, a tick if due and
//! `check_create` for the same intent precede the effect. On success it runs exactly one
//! fixed `/sbin/lvcreate` for `csilab/trial` (128 MiB, the token 7 tag),
//! with a cleared environment, null stdio and a bounded wait. A timeout kills
//! and reaps the child and fails. Only after a successful `lvcreate`, the
//! same owner (still holding the full charge) repeats the persisted guards
//! (without alias and DM name absence), verifies the result with real
//! inventory, users, `check_record`, bound `Present` and mapping evidence,
//! repeats the guards and exclusively writes `create-observed`
//! (`observed-v1 UUID ` + the exact intent line). It never writes the
//! binding. The read-only kernel thin-pool veto (`monitor::kernel::CreateGuard`,
//! exact `-tpool` UUID, status by device number) runs after each exclusion
//! immediately before admission, persistence, `final_check`, verification
//! and the witness; the target is pinned on each side of creation. A veto before
//! persistence leaves no intent, before dispatch keeps it spent, after
//! dispatch is uncertain. Any failure after dispatch is uncertain. Nothing is retried,
//! removed or released; the process exits and the one-shot in-memory
//! reservation dies with it.

use drbd_csi::lv::reservation::CreateReservations;
use drbd_csi::lv::sizing::{LvSize, lv_size};
use drbd_csi::lv::{Binding, Intent, Observation, Op, OpToken, ReplicaKey, Users};
use drbd_csi::lvs::PoolIdentity;
use drbd_csi::metadata::sizing::Profile;
use drbd_csi::poll::inventory::InventoryReader;
use drbd_csi::poll::monitor::{PoolMonitor, Tick};
use drbd_csi::poll::process::LvsRunner;
use drbd_csi::poll::{Clock, PoolPoller};
use drbd_csi::pool::{Millis, PoolPolicy};
use drbd_csi_core::{BootId, Generation, Incarnation, NodeId, VolumeId};
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const MIB: u64 = 1 << 20;
pub const LV_BYTES: u64 = 128 * MIB;
pub const EXTENT_BYTES: u64 = 4 * MIB;
pub const CHUNK_BYTES: u64 = 64 * 1024;
/// Conservative fixed lab metadata charge.
pub const META_CHARGE: u64 = MIB;
/// Fixed lab admission budget, not a production policy. With the 1 MiB
/// charge, the 3 MiB metadata reserve makes a 4 MiB metadata LV with any
/// observed metadata use refuse `InsufficientMeta`, so `create-pressure`
/// can reach metadata exhaustion of the admission budget without filling
/// the real device. The normal fixture provisions 8 MiB of metadata.
pub const POLICY: PoolPolicy = PoolPolicy {
    max_age: 5_000,
    data_reserve: 64 * MIB,
    meta_reserve: 3 * MIB,
};
const TAG: &str = "drbdcsi.00000000000000000000000000000007.0000000000000000000000000000002a";
const LVCREATE_TIMEOUT: Duration = Duration::from_secs(60);

pub struct Mono(pub Instant);
impl Clock for Mono {
    fn now(&mut self) -> Millis {
        Millis::try_from(self.0.elapsed().as_millis()).unwrap_or(Millis::MAX)
    }
}

fn read(path: &str) -> Result<String, String> {
    std::fs::read_to_string(path).map_err(|_| format!("cannot read {path}"))
}

fn line(path: &str) -> Result<String, String> {
    single_line(path, read(path)?)
}

pub fn saved_line(path: &str) -> Result<String, String> {
    single_line(path, crate::intent::read_private(path)?)
}

fn single_line(path: &str, s: String) -> Result<String, String> {
    match s.strip_suffix('\n') {
        Some(l) if !l.contains('\n') => Ok(l.to_owned()),
        _ => Err(format!("malformed {path}")),
    }
}

/// The fixed unbound create intent shared by create and recovery. A paired
/// process uses its installed placement's node (left 0, right 1); single
/// modes keep node 1.
pub fn fixed_intent<'a>(vg_uuid: &'a str, pool_uuid: &'a str) -> Intent<'a> {
    fixed_intent_for(crate::placement::installed(), vg_uuid, pool_uuid)
}

/// Pure form of [`fixed_intent`] for an explicit placement.
pub fn fixed_intent_for<'a>(
    placement: Option<&crate::placement::Placement>,
    vg_uuid: &'a str,
    pool_uuid: &'a str,
) -> Intent<'a> {
    let node = placement.map_or(1, crate::placement::Placement::node);
    Intent {
        op: Op::Create,
        key: ReplicaKey {
            volume: VolumeId::new(1).unwrap(),
            incarnation: Incarnation(42),
            node: NodeId::new(node).unwrap(),
            generation: Generation::FIRST,
            boot: BootId(1),
        },
        vg_uuid,
        pool_uuid,
        name: "trial",
        size: LV_BYTES,
        token: OpToken(7),
        binding: Binding::Unbound,
    }
}

/// Guest identity common to create and recovery. Returns the current boot ID.
pub fn check_guest(vg_uuid: &str, pool_uuid: &str, host: &str) -> Result<String, String> {
    let uid = read("/proc/self/status")?
        .lines()
        .find_map(|l| l.strip_prefix("Uid:").map(str::to_owned))
        .ok_or("no uid")?;
    if !uid.split_whitespace().eq(["0"; 4]) {
        return Err("not root".into());
    }
    if line("/sys/class/dmi/id/sys_vendor")? != "QEMU" {
        return Err("not a QEMU guest".into());
    }
    let digits = host.strip_prefix("csi").ok_or("bad hostname")?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err("bad hostname".into());
    }
    if line("/proc/sys/kernel/hostname")? != host {
        return Err("hostname mismatch".into());
    }
    // virtio-blk returns the serial without a trailing newline on Alpine.
    if read("/sys/block/vdb/serial")? != host {
        return Err("serial mismatch".into());
    }
    if line("/sys/block/vdb/size")? != "4194304" {
        return Err("disk size mismatch".into());
    }
    // This two-disk Alpine virtio fixture uses 253:16 for the whole data disk.
    let disk = std::fs::symlink_metadata("/dev/vdb").map_err(|_| "missing vdb")?;
    if !disk.file_type().is_block_device()
        || disk.rdev() != 0xfd10
        || line("/sys/block/vdb/dev")? != "253:16"
    {
        return Err("wrong disk node".into());
    }
    let id = saved_line("/root/lifecycle/identity")?;
    let mut f = id.split_whitespace();
    if f.next() != Some(vg_uuid) || f.next() != Some(pool_uuid) || f.next().is_some() {
        return Err("persisted identity mismatch".into());
    }
    let boot = line("/proc/sys/kernel/random/boot_id")?;
    if !crate::intent::valid_boot(&boot) {
        return Err("malformed boot id".into());
    }
    Ok(boot)
}

const ORACLE: &str = "/root/lifecycle/oracle";
/// Lifecycle records that only a later step can write. Any of them, even as
/// a dangling symlink or an unreadable entry, means the guest is not fresh.
const PRIOR: [&str; 6] = [
    ORACLE,
    crate::intent::BINDING,
    crate::intent::DELETE_ATTEMPT,
    crate::intent::METADATA_PLAN,
    crate::delete::METADATA_ATTEMPT,
    crate::intent::CREATE_OBSERVED,
];
/// Both trial aliases must be absent (as lstat entries) before create.
const TRIAL_ALIASES: [&str; 2] = ["/dev/csilab/trial", "/dev/mapper/csilab-trial"];
const TRIAL_DM_NAME: &[u8] = b"csilab-trial";
/// Upper bound on one sysfs `dm/name` read (DM names are at most 127 bytes).
const DM_NAME_MAX: u64 = 128;

/// Observations and effects of `apply-create`, injected in tests.
pub(crate) trait Gates {
    /// `check_guest`: the current boot ID.
    fn guest(&mut self) -> Result<String, String>;
    /// The saved `lifecycle/boot` line.
    fn saved_boot(&mut self) -> Result<String, String>;
    /// `intent::absent`; refuses dangling symlinks and lookup errors.
    fn absent(&mut self, path: &'static str) -> Result<(), String>;
    /// `intent::read_private(INTENT)`.
    fn read_intent(&mut self) -> Result<String, String>;
    /// `delete::kernel_detached`.
    fn detached(&mut self) -> Result<bool, String>;
    /// No block device has the `csilab-trial` DM name.
    fn dm_name_free(&mut self) -> Result<(), String>;
    /// Read-only kernel thin-pool veto through one invocation-local
    /// `monitor::kernel::CreateGuard` for the pinned VG and pool UUIDs, at
    /// exactly five gates. Each call resolves the exact `-tpool` DM UUID,
    /// reads status by device number and refuses absent, foreign,
    /// ambiguous or drifting mappings. Gate 1 is health only; gates 2-5
    /// also require kernel remaining space covering the full outstanding
    /// charge and reserves. Gates 2-3 require the gate-1 identity; gate 4
    /// may pin a fresh identity of the same UUID (after `lvcreate`) and
    /// gate 5 must match it. All five must decode identical totals. Never
    /// retried; a sixth call refuses.
    fn kernel(&mut self) -> Result<(), String>;
    /// First pool-only inventory and admission by the one reservation owner.
    fn admit(&mut self) -> Result<(), String>;
    /// Exclusive intent persistence with file and directory sync.
    fn persist(&mut self) -> Result<(), String>;
    /// Second fresh pool-only inventory, tick if due and `check_create` for
    /// the same intent with that inventory, by the same owner.
    fn final_check(&mut self) -> Result<(), String>;
    /// The single `lvcreate`.
    fn lvcreate(&mut self) -> Result<(), String>;
    /// After `lvcreate`, by the same owner still holding the full charge:
    /// real inventory (exactly pool and trial), real users, `check_record`
    /// for the same unbound boot-1 intent, bound `Present`,
    /// `lv::mapping::check`, a tick if due and `check_record` again.
    /// Returns the created LV UUID.
    fn verify(&mut self) -> Result<String, String>;
    /// Exclusive synced create of `create-observed` with `body`. Never
    /// retried; never the binding.
    fn witness(&mut self, body: &str) -> Result<(), String>;
}

/// Any failure after dispatch: the outcome is unknown and the intent spent.
fn uncertain(e: String) -> String {
    format!("{e}; create outcome uncertain, intent spent, do not retry")
}

/// Persisted guards after `lvcreate`: the fresh exclusion minus alias and
/// DM name absence (the LV now exists), still requiring detachment.
fn post_exclusion(g: &mut impl Gates, boot: &str, line: &str) -> Result<(), String> {
    exclusion_with(g, boot, Some(line), false)
}

/// Fresh-guest exclusion, repeated at every gate. `persisted` is `None`
/// before the intent is written (it must then be absent) and the exact
/// canonical line afterwards.
fn exclusion(g: &mut impl Gates, boot: &str, persisted: Option<&str>) -> Result<(), String> {
    exclusion_with(g, boot, persisted, true)
}

fn exclusion_with(
    g: &mut impl Gates,
    boot: &str,
    persisted: Option<&str>,
    fresh: bool,
) -> Result<(), String> {
    if g.guest()? != boot {
        return Err("guest boot changed during create".into());
    }
    if g.saved_boot()? != boot {
        return Err("persisted boot mismatch".into());
    }
    for p in PRIOR {
        g.absent(p)?;
    }
    match persisted {
        None => g.absent(crate::intent::INTENT)?,
        Some(c) => {
            if g.read_intent()? != c {
                return Err("persisted intent mismatch".into());
            }
        }
    }
    // Detachment is evidence only, never fencing.
    if !g.detached()? {
        return Err("DRBD detachment not proven".into());
    }
    if !fresh {
        return Ok(());
    }
    for a in TRIAL_ALIASES {
        g.absent(a)?;
    }
    g.dm_name_free()
}

/// The whole create sequence. `canonical` maps the pinned original boot to
/// the exact intent line. Failure before `persist` leaves no intent; any
/// later failure keeps it (spent). Nothing is retried or removed.
pub(crate) fn sequence(
    g: &mut impl Gates,
    canonical: impl Fn(&str) -> Result<String, String>,
) -> Result<(), String> {
    let boot = g.guest()?;
    let line = canonical(&boot)?;
    exclusion(g, &boot, None)?;
    // Kernel thin-pool veto at five fixed positions.
    g.kernel()?;
    g.admit()?;
    exclusion(g, &boot, None)?;
    g.kernel()?;
    g.persist()?;
    exclusion(g, &boot, Some(&line))?;
    // A veto here keeps the spent intent and never dispatches.
    g.kernel()?;
    g.final_check()?;
    // Dispatch. From here every error is uncertain and nothing is retried
    // or removed; the spent intent stays.
    g.lvcreate().map_err(uncertain)?;
    post_exclusion(g, &boot, &line).map_err(uncertain)?;
    g.kernel().map_err(uncertain)?;
    let uuid = g.verify().map_err(uncertain)?;
    post_exclusion(g, &boot, &line).map_err(uncertain)?;
    let body = crate::intent::observed_line(&uuid, &line).map_err(uncertain)?;
    g.kernel().map_err(uncertain)?;
    g.witness(&body).map_err(uncertain)
}

/// Strict check of one `dm/name` body: one non-empty line of printable
/// ASCII, at most [`DM_NAME_MAX`] bytes. Returns whether it is the trial.
fn dm_name_is_trial(body: &[u8]) -> Result<bool, String> {
    match body.strip_suffix(b"\n") {
        Some(n)
            if !n.is_empty()
                && body.len() as u64 <= DM_NAME_MAX
                && n.iter().all(|b| b.is_ascii_graphic()) =>
        {
            Ok(n == TRIAL_DM_NAME)
        }
        _ => Err("malformed dm name".into()),
    }
}

/// Enumerates `/sys/block/*/dm/name`. Any unreadable or malformed entry, or
/// the trial name, refuses.
fn sysfs_dm_name_free() -> Result<(), String> {
    check_dm_names(std::path::Path::new("/sys/block"))
}

fn check_dm_names(root: &std::path::Path) -> Result<(), String> {
    use std::io::Read;
    let dir = std::fs::read_dir(root).map_err(|_| "cannot read /sys/block")?;
    for entry in dir {
        let entry = entry.map_err(|_| "cannot read /sys/block")?;
        let dm = entry.path().join("dm");
        match std::fs::symlink_metadata(&dm) {
            // Non-DM block devices normally lack this directory. For a
            // dm-* entry its absence leaves the mapping identity unknown.
            Err(e)
                if e.kind() == std::io::ErrorKind::NotFound
                    && !entry.file_name().as_encoded_bytes().starts_with(b"dm-") =>
            {
                continue;
            }
            Ok(m) if m.file_type().is_dir() => {}
            _ => return Err("cannot read dm directory".into()),
        }
        let mut body = Vec::new();
        std::fs::File::open(dm.join("name"))
            .and_then(|f| f.take(DM_NAME_MAX + 1).read_to_end(&mut body))
            .map_err(|_| "cannot read dm name")?;
        if dm_name_is_trial(&body)? {
            return Err("csilab-trial mapping already exists".into());
        }
    }
    Ok(())
}

/// The exact fixed `lvcreate` arguments, shared with the test-only
/// interruption trial so both dispatch the identical command.
const LVCREATE_ARGS: [&str; 10] = [
    "--devices",
    "/dev/vdb",
    "--thinpool",
    "csilab/pool",
    "--virtualsize",
    "128M",
    "--name",
    "trial",
    "--addtag",
    TAG,
];

/// One fixed `lvcreate`. No retry.
fn lvcreate() -> Result<(), String> {
    run_lvm("lvcreate", &LVCREATE_ARGS)
}

/// One fixed `/sbin/CMD` run as argv (no shell) with a cleared environment,
/// fixed PATH, locale and private LVM configuration, cwd `/`, null stdio and
/// a 60-second bound. A timeout kills and reaps the child; a late or failed
/// result is an unknown outcome. Shared by `lvcreate` and `lvremove`.
pub fn run_lvm(cmd: &str, args: &[&str]) -> Result<(), String> {
    run_tool(&format!("/sbin/{cmd}"), args)
}

/// Shared bounded invocation for fixed lab executables.
pub fn run_tool(cmd: &str, args: &[&str]) -> Result<(), String> {
    let deadline = Instant::now() + LVCREATE_TIMEOUT;
    let mut child = Command::new(cmd)
        .args(args)
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LC_ALL", "C")
        .env("LVM_SYSTEM_DIR", "/run/drbd-csi/lvm")
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| format!("{cmd} spawn failed"))?;
    loop {
        match child.try_wait() {
            Ok(Some(st)) => return classify_wait(cmd, st.code(), Instant::now() < deadline),
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(50)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("{cmd} timed out; outcome unknown, do not retry"));
            }
        }
    }
}

/// Pure classification of a reaped child. Only a timely `Some(0)` is success.
/// Only a timely `Some(nonzero)` yields the exact "failed" message, the one
/// caller-visible sign of a real nonzero exit (still not proof of anything on
/// its own). A late result, even success, is the timed-out unknown outcome; a
/// signal (`None`) at any time is a distinct unknown outcome. Never retried.
fn classify_wait(cmd: &str, code: Option<i32>, timely: bool) -> Result<(), String> {
    match (code, timely) {
        (Some(0), true) => Ok(()),
        (Some(_), true) => Err(format!("{cmd} failed; outcome unknown, do not retry")),
        (Some(_), false) => Err(format!("{cmd} timed out; outcome unknown, do not retry")),
        (None, _) => Err(format!(
            "{cmd} killed by signal; outcome unknown, do not retry"
        )),
    }
}

/// The fixed sizing shared by create, the persisted intent and recovery.
pub fn fixed_size() -> Result<LvSize, String> {
    let size = lv_size(
        Profile::Drbd934FlexInternalV09,
        LV_BYTES,
        EXTENT_BYTES,
        CHUNK_BYTES,
    )
    .map_err(|e| format!("sizing: {e:?}"))?;
    if size.lv_bytes() != LV_BYTES {
        return Err("unexpected rounded size".into());
    }
    Ok(size)
}

/// A fresh single owner of the pool monitor under [`POLICY`], after one
/// successful tick. Shared by create and recovery.
pub fn fresh_reservations(
    id: PoolIdentity<'_>,
    start: Instant,
) -> Result<CreateReservations<'_, LvsRunner, Mono>, String> {
    let poller = PoolPoller::new(id, LvsRunner, Mono(start), 5_000).map_err(|_| "poller")?;
    let monitor = PoolMonitor::new(poller, POLICY, 1_000).map_err(|_| "monitor")?;
    let mut reservations = CreateReservations::new(monitor);
    match reservations.tick() {
        Tick::Polled(Ok(_)) => Ok(reservations),
        t => Err(format!("tick: {t:?}")),
    }
}

pub fn apply_create(vg_uuid: &str, pool_uuid: &str, host: &str) -> Result<(), String> {
    let id = PoolIdentity {
        vg_name: "csilab",
        vg_uuid,
        lv_name: "pool",
        lv_uuid: pool_uuid,
    };
    id.validate().map_err(|_| "invalid identity")?;
    let mut real = Real {
        id,
        host,
        start: Instant::now(),
        size: fixed_size()?,
        reservations: None,
        boot: None,
        sample: None,
        kguard: Default::default(),
    };
    sequence(&mut real, |b| {
        crate::intent::canonical(host, vg_uuid, pool_uuid, b)
    })
    // The one reservation owner lives in `real` until here.
}

struct Real<'a> {
    id: PoolIdentity<'a>,
    host: &'a str,
    start: Instant,
    size: LvSize,
    reservations: Option<CreateReservations<'a, LvsRunner, Mono>>,
    /// The original boot pinned by the first guest check.
    boot: Option<String>,
    /// Sample time of the last successful post-create verification.
    sample: Option<u64>,
    /// The one invocation-local kernel guard for all five gates.
    kguard: crate::monitor::kernel::CreateGuard,
}

impl Real<'_> {
    /// Fresh pool-only inventory; `check` runs with those rows.
    fn with_rows(
        &mut self,
        check: impl FnOnce(
            &mut CreateReservations<'_, LvsRunner, Mono>,
            &[drbd_csi::lv::ObservedLv<'_>],
            &LvSize,
        ) -> Result<(), String>,
    ) -> Result<(), String> {
        let (id, pool) = (self.id, self.id.lv_uuid);
        let mut reader =
            InventoryReader::new(id, LvsRunner, Mono(self.start), 5_000).map_err(|_| "reader")?;
        let rows = reader.read().map_err(|e| format!("read failed: {e:?}"))?;
        if rows.len() != 1 || rows[0].name != "pool" || rows[0].uuid != pool {
            return Err("VG holds an LV other than the pool".into());
        }
        let r = self.reservations.as_mut().ok_or("no reservation owner")?;
        check(r, &rows, &self.size)
    }

    /// The reservation owner's current `lvs` sample must carry exactly the
    /// totals pinned by the kernel guard. A missing sample refuses.
    fn match_lvs(&self) -> Result<(), String> {
        let r = self.reservations.as_ref().ok_or("no reservation owner")?;
        self.kguard.match_lvs(r.observation())
    }
}

impl Gates for Real<'_> {
    fn guest(&mut self) -> Result<String, String> {
        let b = check_guest(self.id.vg_uuid, self.id.lv_uuid, self.host)?;
        match &self.boot {
            None => self.boot = Some(b.clone()),
            Some(o) if *o != b => return Err("guest boot changed during create".into()),
            Some(_) => {}
        }
        Ok(b)
    }
    fn saved_boot(&mut self) -> Result<String, String> {
        saved_line("/root/lifecycle/boot")
    }
    fn absent(&mut self, path: &'static str) -> Result<(), String> {
        crate::intent::absent(path)
    }
    fn read_intent(&mut self) -> Result<String, String> {
        crate::intent::read_private(crate::intent::INTENT)
    }
    fn detached(&mut self) -> Result<bool, String> {
        crate::delete::kernel_detached()
    }
    fn dm_name_free(&mut self) -> Result<(), String> {
        sysfs_dm_name_free()
    }
    fn kernel(&mut self) -> Result<(), String> {
        // Gate 1 (before the reservation owner exists) is health only, so
        // `lvs` admission reports its own pressure errors first; gates 2-5
        // must independently cover the outstanding charge plus reserves.
        // The one guard pins the target and totals for the invocation.
        self.kguard
            .gate(self.id.vg_uuid, self.id.lv_uuid)
            .map(|_| ())
    }
    fn admit(&mut self) -> Result<(), String> {
        if self.reservations.is_some() {
            return Err("reservation owner already exists".into());
        }
        self.reservations = Some(fresh_reservations(self.id, self.start)?);
        let (vg, pool) = (self.id.vg_uuid, self.id.lv_uuid);
        self.with_rows(|r, _, size| {
            r.admit(&fixed_intent(vg, pool), size, META_CHARGE)
                .map_err(|e| format!("admit: {e:?}"))
        })?;
        self.match_lvs()
    }
    fn persist(&mut self) -> Result<(), String> {
        let boot = self.boot.clone().ok_or("boot not pinned")?;
        crate::intent::persist(self.host, self.id.vg_uuid, self.id.lv_uuid, &boot)
    }
    fn final_check(&mut self) -> Result<(), String> {
        let (vg_uuid, pool_uuid) = (self.id.vg_uuid, self.id.lv_uuid);
        self.with_rows(|r, rows, size| {
            let intent = fixed_intent(vg_uuid, pool_uuid);
            // Simulated: settled single writer (fixture history), clear users
            // only after the real detachment, alias and DM name checks above.
            // No reservation is claimed; check_create substitutes its own.
            let obs = Observation {
                key: intent.key,
                settled: true,
                vg_uuid,
                pool_uuid,
                inventory: Some(rows),
                reservation: None,
                users: Users {
                    detached: Some(true),
                    unmounted: Some(true),
                    open: Some(0),
                },
            };
            // Poll if due; a failed, regressed or halted poll refuses, and a
            // stale sample refuses in check_create.
            match r.tick() {
                Tick::Idle | Tick::Polled(Ok(_)) => {}
                t => return Err(format!("tick: {t:?}")),
            }
            r.check_create(&intent, &intent, &obs, size, META_CHARGE)
                .map_err(|e| format!("check_create: {e:?}"))
        })?;
        // Includes any sample newly polled by the tick above.
        self.match_lvs()
    }
    fn lvcreate(&mut self) -> Result<(), String> {
        lvcreate()
    }
    fn verify(&mut self) -> Result<String, String> {
        let (id, start) = (self.id, self.start);
        let intent = fixed_intent(id.vg_uuid, id.lv_uuid);
        let r = self.reservations.as_mut().ok_or("no reservation owner")?;
        // Detachment was just proven by the post-dispatch guards.
        let (uuid, at) =
            crate::intent::observe_bound(r, id, start, intent, &self.size, true, true)?;
        self.sample = at;
        // Before any witness: the post-create sample must still carry the
        // original kernel totals.
        self.match_lvs()?;
        Ok(uuid)
    }
    fn witness(&mut self, body: &str) -> Result<(), String> {
        // The last guard pass can take longer than the sample lifetime.
        crate::intent::require_fresh(self.sample, Mono(self.start).now())?;
        crate::intent::create_once(crate::intent::CREATE_OBSERVED, body)
    }
}

#[cfg(test)]
#[path = "create/loss.rs"]
mod loss;

#[cfg(test)]
#[path = "create/interrupt.rs"]
mod interrupt;

#[cfg(test)]
mod tests {
    use super::*;
    use drbd_csi::pool::{Demand, PoolModel, PoolObservation, Refusal, ReservationId};

    #[test]
    fn classify_wait_distinguishes_timely_nonzero() {
        let c = "/usr/bin/strace";
        let failed = "/usr/bin/strace failed; outcome unknown, do not retry";
        let late = "/usr/bin/strace timed out; outcome unknown, do not retry";
        let sig = "/usr/bin/strace killed by signal; outcome unknown, do not retry";
        assert_eq!(classify_wait(c, Some(0), true), Ok(()));
        assert_eq!(classify_wait(c, Some(0), false), Err(late.into()));
        assert_eq!(classify_wait(c, Some(1), true), Err(failed.into()));
        assert_eq!(classify_wait(c, Some(1), false), Err(late.into()));
        assert_eq!(classify_wait(c, None, true), Err(sig.into()));
        assert_eq!(classify_wait(c, None, false), Err(sig.into()));
    }

    /// The demand `CreateReservations::admit` charges for the fixed intent.
    fn demand() -> Demand {
        let size = lv_size(
            Profile::Drbd934FlexInternalV09,
            LV_BYTES,
            EXTENT_BYTES,
            CHUNK_BYTES,
        )
        .unwrap();
        assert_eq!(size.lv_bytes(), LV_BYTES);
        assert_eq!(size.data_charge_bytes(), LV_BYTES);
        Demand {
            data: size.data_charge_bytes(),
            meta: META_CHARGE,
        }
    }

    fn admit(data_total: u64, meta_total: u64, meta_used: u64) -> Result<(), Refusal> {
        let mut m = PoolModel::new();
        m.observe(
            10,
            PoolObservation {
                observed_at: 10,
                data_total,
                data_used: 0,
                meta_total,
                meta_used,
            },
        )?;
        m.admit(10, &POLICY, ReservationId(1), demand())
    }

    const BOOT: &str = "0123abcd-0123-4567-89ab-0123456789ab";
    const OTHER: &str = "1123abcd-0123-4567-89ab-0123456789ab";
    const LINE: &str = "canonical\n";

    /// Gates over injected observations. `fail` names a gate and the zero-
    /// based call index at which it misbehaves.
    #[derive(Default)]
    struct Fake {
        calls: std::collections::HashMap<&'static str, usize>,
        fail: Option<(&'static str, usize)>,
        present: Vec<&'static str>,
        intent_body: Option<String>,
        persists: usize,
        effects: usize,
        witnesses: Vec<String>,
        log: Vec<&'static str>,
        /// When set, `kernel` runs the real veto over this scripted kernel.
        kfake: Option<crate::monitor::kernel::fake::Fake>,
        /// The real create guard, used when `kfake` is set.
        kguard: crate::monitor::kernel::CreateGuard,
    }

    impl Fake {
        fn hit(&mut self, gate: &'static str) -> bool {
            self.log.push(gate);
            let n = self.calls.entry(gate).or_default();
            let i = *n;
            *n += 1;
            self.fail == Some((gate, i))
        }
    }

    impl Gates for Fake {
        fn guest(&mut self) -> Result<String, String> {
            Ok(if self.hit("guest") { OTHER } else { BOOT }.into())
        }
        fn saved_boot(&mut self) -> Result<String, String> {
            Ok(if self.hit("saved_boot") { OTHER } else { BOOT }.into())
        }
        fn absent(&mut self, path: &'static str) -> Result<(), String> {
            let f = self.hit("absent");
            let written = (path == crate::intent::INTENT && self.persists > 0)
                || (path == crate::intent::CREATE_OBSERVED && !self.witnesses.is_empty());
            if f || written || self.present.contains(&path) {
                return Err(format!("{path} already exists"));
            }
            Ok(())
        }
        fn read_intent(&mut self) -> Result<String, String> {
            if self.hit("read_intent") || self.persists == 0 {
                return Err("missing".into());
            }
            Ok(self.intent_body.clone().unwrap_or(LINE.into()))
        }
        fn detached(&mut self) -> Result<bool, String> {
            if self.hit("detached") {
                // Alternate the false and error refusals.
                return if self.calls["detached"] % 2 == 0 {
                    Ok(false)
                } else {
                    Err("nonempty dump or wrong helper".into())
                };
            }
            Ok(true)
        }
        fn dm_name_free(&mut self) -> Result<(), String> {
            if self.hit("dm_name_free") {
                return Err("orphan csilab-trial mapping".into());
            }
            Ok(())
        }
        fn kernel(&mut self) -> Result<(), String> {
            use crate::monitor::kernel::fake;
            if self.hit("kernel") {
                return Err("kernel veto: foreign or exhausted pool".into());
            }
            // Mirrors Real: the one invocation-local create guard.
            match &mut self.kfake {
                Some(k) => self.kguard.gate_with(k, fake::VU, fake::LU).map(|_| ()),
                None => Ok(()),
            }
        }
        fn admit(&mut self) -> Result<(), String> {
            if self.hit("admit") {
                return Err("admit: Capacity(InsufficientData)".into());
            }
            Ok(())
        }
        fn persist(&mut self) -> Result<(), String> {
            if self.hit("persist") {
                return Err("cannot exclusively create".into());
            }
            self.persists += 1;
            Ok(())
        }
        fn final_check(&mut self) -> Result<(), String> {
            if self.hit("final_check") {
                return Err("check_create: stale sample or changed inventory".into());
            }
            Ok(())
        }
        fn lvcreate(&mut self) -> Result<(), String> {
            let f = self.hit("lvcreate");
            self.effects += 1;
            if f {
                return Err("lvcreate failed; outcome unknown, do not retry".into());
            }
            Ok(())
        }
        fn verify(&mut self) -> Result<String, String> {
            if self.hit("verify") {
                return Err("mapping evidence or stale boot or capacity loss".into());
            }
            Ok(UUID.into())
        }
        fn witness(&mut self, body: &str) -> Result<(), String> {
            if self.hit("witness") {
                return Err("partial sync; outcome unknown".into());
            }
            self.witnesses.push(body.into());
            Ok(())
        }
    }

    const UUID: &str = "UUUUUU-1111-2222-3333-4444-5555-666666";

    fn run(f: &mut Fake) -> Result<(), String> {
        // A pin taken from a drifted first read can never pass the next
        // exclusion, so the line only needs to match for the real boot.
        sequence(f, |b| Ok(if b == BOOT { LINE } else { "x\n" }.into()))
    }

    #[test]
    fn success_persists_once_then_dispatches_once() {
        let mut f = Fake::default();
        assert_eq!(run(&mut f), Ok(()));
        assert_eq!((f.persists, f.effects), (1, 1));
        let pos = |g| f.log.iter().position(|x| *x == g).unwrap();
        assert!(pos("admit") < pos("persist"));
        assert!(pos("persist") < pos("read_intent"));
        assert!(pos("read_intent") < pos("final_check"));
        assert!(pos("final_check") < pos("lvcreate"));
        assert!(pos("lvcreate") < pos("verify"));
        assert_eq!(f.log.last(), Some(&"witness"));
        // Post-dispatch guards surround the verification.
        let after = &f.log[pos("lvcreate") + 1..];
        let v = after.iter().position(|g| *g == "verify").unwrap();
        for side in [&after[..v], &after[v + 1..after.len() - 1]] {
            for g in ["guest", "saved_boot", "absent", "read_intent", "detached"] {
                assert!(side.contains(&g), "{g}");
            }
            assert!(!side.contains(&"dm_name_free"));
        }
        assert_eq!(f.witnesses, [format!("observed-v1 {UUID} {LINE}")]);
        // The kernel veto runs exactly at its five positions, in order.
        let gated: Vec<_> = f
            .log
            .iter()
            .copied()
            .filter(|g| {
                [
                    "kernel",
                    "admit",
                    "persist",
                    "final_check",
                    "lvcreate",
                    "verify",
                    "witness",
                ]
                .contains(g)
            })
            .collect();
        assert_eq!(
            gated,
            [
                "kernel",
                "admit",
                "kernel",
                "persist",
                "kernel",
                "final_check",
                "lvcreate",
                "kernel",
                "verify",
                "kernel",
                "witness"
            ]
        );
        // Each kernel check directly precedes its guarded step, after the
        // exclusion that precedes it.
        // Fresh exclusions end with the DM name check, post-dispatch ones
        // with detachment.
        let around: Vec<_> = (0..f.log.len())
            .filter(|i| f.log[*i] == "kernel")
            .map(|i| (f.log[i - 1], f.log[i + 1]))
            .collect();
        assert_eq!(
            around,
            [
                ("dm_name_free", "admit"),
                ("dm_name_free", "persist"),
                ("dm_name_free", "final_check"),
                ("detached", "verify"),
                ("detached", "witness"),
            ]
        );
        assert_eq!(f.calls["kernel"], 5);
        // Three fresh and two post-dispatch exclusions plus the initial pin.
        assert_eq!(f.calls["guest"], 6);
        assert_eq!(f.calls["detached"], 5);
        assert_eq!(f.calls["dm_name_free"], 3);
        assert_eq!(f.calls["read_intent"], 3);
        // Prior records (create-observed included) at every exclusion,
        // aliases only at fresh ones, intent absence only before persistence.
        assert_eq!(
            f.calls["absent"],
            3 * (PRIOR.len() + 2) + 2 + 2 * PRIOR.len()
        );
    }

    /// Every gate failure at every call: before `lvcreate` nothing is
    /// dispatched; at or after it the one effect is never retried, nothing is
    /// removed, the intent stays spent and the error is uncertain. No
    /// failure writes the witness.
    #[test]
    fn any_gate_failure_never_retries_or_witnesses() {
        let mut ok = Fake::default();
        run(&mut ok).unwrap();
        let calls = ok.calls.clone();
        let persist_at = ok.log.iter().position(|g| *g == "persist").unwrap();
        let lvcreate_at = ok.log.iter().position(|g| *g == "lvcreate").unwrap();
        for (gate, n) in calls {
            for i in 0..n {
                let mut f = Fake {
                    fail: Some((gate, i)),
                    ..Fake::default()
                };
                let r = run(&mut f);
                assert!(r.is_err(), "{gate}#{i}");
                let at = f.log.len() - 1;
                assert_eq!(f.effects, usize::from(at >= lvcreate_at), "{gate}#{i}");
                assert_eq!(f.persists, usize::from(at > persist_at), "{gate}#{i}");
                assert!(f.witnesses.is_empty(), "{gate}#{i}");
                if at >= lvcreate_at {
                    assert!(r.unwrap_err().contains("uncertain"), "{gate}#{i}");
                }
            }
        }
    }

    /// A veto at each kernel position: the first two leave no intent, the
    /// third keeps the spent intent without dispatch, the last two are
    /// uncertain with one effect, no witness and no further step.
    #[test]
    fn kernel_veto_at_every_position() {
        let want = [
            (0, 0, false),
            (0, 0, false),
            (1, 0, false),
            (1, 1, true),
            (1, 1, true),
        ];
        for (i, (persists, effects, unsure)) in want.into_iter().enumerate() {
            let mut f = Fake {
                fail: Some(("kernel", i)),
                ..Fake::default()
            };
            let e = run(&mut f).unwrap_err();
            assert!(e.starts_with("kernel veto"), "{i}");
            assert_eq!(e.contains("uncertain"), unsure, "{i}");
            assert_eq!((f.persists, f.effects), (persists, effects), "{i}");
            assert!(f.witnesses.is_empty(), "{i}");
            assert_eq!(f.log.last(), Some(&"kernel"), "{i}");
            assert_eq!(f.calls["kernel"], i + 1, "{i}");
            assert!(f.calls.get("lvcreate").copied().unwrap_or(0) <= 1);
        }
    }

    /// The real veto over the existing kernel fake: a healthy active pool
    /// passes all five checks; a foreign `-tpool` UUID or an exhausted
    /// metadata status refuses before admission with nothing written.
    #[test]
    fn real_kernel_veto_over_fake_kernel() {
        use crate::monitor::kernel::fake::{active_layout, healthy, line};
        let mut f = Fake {
            kfake: Some(active_layout(vec![healthy(); 5])),
            ..Fake::default()
        };
        assert_eq!(run(&mut f), Ok(()));
        assert_eq!(f.kfake.as_ref().unwrap().status_calls, 5);

        let full_meta =
            line("7 2048/2048 400/4096 - rw discard_passdown queue_if_no_space - 1024 ");
        let mut foreign = active_layout(vec![healthy()]);
        foreign.files.insert(
            "/sys/block/dm-4/dm/uuid".into(),
            b"LVM-foreignforeignforeign-tpool\n".to_vec(),
        );
        for k in [active_layout(vec![full_meta]), foreign] {
            let mut f = Fake {
                kfake: Some(k),
                ..Fake::default()
            };
            assert!(run(&mut f).is_err());
            assert_eq!((f.persists, f.effects), (0, 0));
            assert!(!f.log.contains(&"admit"));
            assert_eq!(f.calls["kernel"], 1);
        }
    }

    /// The real sequence over the kernel fake: healthy, then one chunk or
    /// one metadata block short of the outstanding charge at each of the
    /// four post-admission kernel gates. Before persist nothing is written;
    /// after it the intent is spent; after dispatch the error is uncertain;
    /// never a witness. The first gate (pre-owner) ignores the charge, and
    /// exact equality passes everywhere.
    #[test]
    fn charge_veto_at_each_later_gate_in_both_dimensions() {
        use crate::monitor::kernel::fake::{
            active_layout, data_edge, data_line, healthy, meta_edge, meta_line,
        };
        let want = [(0, 0, false), (1, 0, false), (1, 1, true), (1, 1, true)];
        for short in [data_line(data_edge() + 1), meta_line(meta_edge() + 1)] {
            for (j, (persists, effects, unsure)) in want.into_iter().enumerate() {
                let mut st = vec![healthy(); j + 1];
                st.push(short.clone());
                let mut f = Fake {
                    kfake: Some(active_layout(st)),
                    ..Fake::default()
                };
                let e = run(&mut f).unwrap_err();
                assert!(e.contains("cannot cover outstanding charge"), "{j}: {e}");
                assert_eq!(e.contains("uncertain"), unsure, "{j}");
                assert_eq!((f.persists, f.effects), (persists, effects), "{j}");
                assert!(f.witnesses.is_empty(), "{j}");
                assert_eq!(f.log.last(), Some(&"kernel"), "{j}");
                assert_eq!(f.calls["kernel"], j + 2, "{j}");
                assert_eq!(f.kfake.as_ref().unwrap().status_calls as usize, j + 2);
            }
            // Short before the owner exists: lvs admission decides first.
            let mut st = vec![short.clone()];
            st.extend(vec![healthy(); 4]);
            let mut f = Fake {
                kfake: Some(active_layout(st)),
                ..Fake::default()
            };
            assert_eq!(run(&mut f), Ok(()));
        }
        for edge in [data_line(data_edge()), meta_line(meta_edge())] {
            let mut f = Fake {
                kfake: Some(active_layout(vec![edge; 5])),
                ..Fake::default()
            };
            assert_eq!(run(&mut f), Ok(()));
            assert_eq!(f.witnesses.len(), 1);
        }
    }

    #[test]
    fn failed_lvcreate_stops_without_verification() {
        let mut f = Fake {
            fail: Some(("lvcreate", 0)),
            ..Fake::default()
        };
        assert!(run(&mut f).unwrap_err().contains("uncertain"));
        assert_eq!(f.log.last(), Some(&"lvcreate"));
        assert_eq!((f.persists, f.effects), (1, 1));
    }

    #[test]
    fn replay_after_success_refuses_before_admission() {
        let mut f = Fake::default();
        run(&mut f).unwrap();
        f.log.clear();
        assert!(run(&mut f).is_err());
        assert_eq!((f.persists, f.effects, f.witnesses.len()), (1, 1, 1));
        assert!(!f.log.contains(&"admit"));
        // A planted witness alone also refuses a fresh create.
        let mut f = Fake {
            present: vec![crate::intent::CREATE_OBSERVED],
            ..Fake::default()
        };
        assert!(run(&mut f).is_err());
        assert_eq!((f.persists, f.effects), (0, 0));
    }

    #[test]
    fn intent_change_after_dispatch_is_uncertain_without_witness() {
        let mut f = Fake::default();
        run(&mut f).unwrap();
        let reads = f.calls["read_intent"];
        for i in 1..reads {
            let mut f = Fake {
                fail: Some(("read_intent", i)),
                ..Fake::default()
            };
            assert!(run(&mut f).unwrap_err().contains("uncertain"));
            assert_eq!((f.effects, f.witnesses.len()), (1, 0));
        }
    }

    #[test]
    fn stale_prior_records_and_aliases_refuse_before_admission() {
        let mut all: Vec<&'static str> = PRIOR.to_vec();
        all.extend(TRIAL_ALIASES);
        all.push(crate::intent::INTENT);
        for p in all {
            let mut f = Fake {
                present: vec![p],
                ..Fake::default()
            };
            assert!(run(&mut f).is_err(), "{p}");
            assert_eq!((f.persists, f.effects), (0, 0), "{p}");
            assert!(!f.log.contains(&"admit"), "{p}");
        }
    }

    #[test]
    fn replaced_intent_after_sync_keeps_it_and_never_dispatches() {
        for body in ["canonical", "canonical\nx\n", "other\n"] {
            let mut f = Fake {
                intent_body: Some(body.into()),
                ..Fake::default()
            };
            assert_eq!(run(&mut f), Err("persisted intent mismatch".into()));
            assert_eq!((f.persists, f.effects), (1, 0));
            assert!(!f.log.contains(&"final_check"));
        }
    }

    #[test]
    fn pressure_refusal_writes_no_intent_and_late_pressure_cannot_dispatch() {
        let mut f = Fake {
            fail: Some(("admit", 0)),
            ..Fake::default()
        };
        assert!(run(&mut f).is_err());
        assert_eq!((f.persists, f.effects), (0, 0));
        let mut f = Fake {
            fail: Some(("final_check", 0)),
            ..Fake::default()
        };
        assert!(run(&mut f).is_err());
        assert_eq!((f.persists, f.effects), (1, 0));
    }

    #[test]
    fn missing_dm_directory_cannot_hide_a_mapping() {
        use std::fs;
        let root = std::env::temp_dir().join(format!("csi-dm-names-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        fs::create_dir(root.join("vdb")).unwrap();
        assert_eq!(check_dm_names(&root), Ok(()));
        let dm = root.join("dm-3");
        fs::create_dir(&dm).unwrap();
        assert!(check_dm_names(&root).is_err());
        fs::create_dir(dm.join("dm")).unwrap();
        assert!(check_dm_names(&root).is_err());
        let name = dm.join("dm/name");
        fs::write(&name, b"csilab-trial\n").unwrap();
        assert!(check_dm_names(&root).is_err());
        fs::write(&name, b"csilab-pool\n").unwrap();
        assert_eq!(check_dm_names(&root), Ok(()));
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn dm_name_reads_are_strict() {
        assert_eq!(dm_name_is_trial(b"csilab-trial\n"), Ok(true));
        assert_eq!(dm_name_is_trial(b"csilab-pool\n"), Ok(false));
        assert_eq!(dm_name_is_trial(b"csilab-pool-tpool\n"), Ok(false));
        let long = [b'a'; 128];
        for bad in [
            &b""[..],
            b"\n",
            b"csilab-trial",
            b"csilab-trial\n\n",
            b"csilab trial\n",
            b"csilab-trial\nx\n",
            &long[..],
        ] {
            assert!(dm_name_is_trial(bad).is_err(), "{bad:?}");
        }
        let mut max = vec![b'a'; 127];
        max.push(b'\n');
        assert_eq!(dm_name_is_trial(&max), Ok(false));
        max.insert(0, b'a');
        assert!(dm_name_is_trial(&max).is_err());
    }

    /// The `create-pressure` geometries in lifecycle.sh, in order.
    #[test]
    fn pressure_sequence_refuses_data_then_meta_then_admits() {
        assert_eq!(POLICY.data_reserve, 64 * MIB);
        assert_eq!(POLICY.meta_reserve, 3 * MIB);
        // Nonzero metadata use, as a real thin pool always reports.
        for used in [4096, 64 * 1024, MIB] {
            assert_eq!(
                admit(160 * MIB, 4 * MIB, used),
                Err(Refusal::InsufficientData)
            );
            assert_eq!(
                admit(768 * MIB, 4 * MIB, used),
                Err(Refusal::InsufficientMeta)
            );
            assert_eq!(admit(768 * MIB, 8 * MIB, used), Ok(()));
        }
        // Boundaries: the data budget needs exactly 192 MiB; 4 MiB of
        // metadata fits only with zero observed use.
        assert_eq!(admit(192 * MIB, 8 * MIB, 4096), Ok(()));
        assert_eq!(
            admit(192 * MIB - 1, 8 * MIB, 4096),
            Err(Refusal::InsufficientData)
        );
        assert_eq!(admit(768 * MIB, 4 * MIB, 0), Ok(()));
        assert_eq!(admit(768 * MIB, 8 * MIB, 4 * MIB), Ok(()));
        assert_eq!(
            admit(768 * MIB, 8 * MIB, 4 * MIB + 1),
            Err(Refusal::InsufficientMeta)
        );
    }
}
