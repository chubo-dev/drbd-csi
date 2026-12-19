//! `guest_inventory apply-create VG_UUID POOL_UUID HOSTNAME`: the only
//! mutating mode. Lab use in one fresh disposable QEMU guest only.
//!
//! Before any effect it re-verifies the fixture identity (root, QEMU DMI,
//! `csi` + digits hostname equal to the `/dev/vdb` serial, 4,194,304 sectors,
//! persisted `lifecycle/identity` and `lifecycle/boot` for this boot, no
//! `lifecycle/oracle`, `intent` or `binding`), then runs one real
//! [`CreateReservations`] tick, reads the full VG inventory (only the pool may
//! exist), admits the simulated unbound intent, exclusively persists
//! `lifecycle/intent` (see `intent.rs`) and calls `check_create` immediately
//! before the effect. On success it runs exactly one
//! fixed `/sbin/lvcreate` for `csilab/trial` (128 MiB, the token 7 tag),
//! with a cleared environment, null stdio and a bounded wait. A timeout kills
//! and reaps the child and fails. Nothing is retried or released; the process
//! exits and the one-shot in-memory reservation dies with it.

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

/// The fixed unbound create intent shared by create and recovery.
pub fn fixed_intent<'a>(vg_uuid: &'a str, pool_uuid: &'a str) -> Intent<'a> {
    Intent {
        op: Op::Create,
        key: ReplicaKey {
            volume: VolumeId::new(1).unwrap(),
            incarnation: Incarnation(42),
            node: NodeId::new(1).unwrap(),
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

/// Fresh fixture identity for create. Fails closed on any mismatch.
fn check_fixture(vg_uuid: &str, pool_uuid: &str, host: &str) -> Result<String, String> {
    let boot = check_guest(vg_uuid, pool_uuid, host)?;
    if saved_line("/root/lifecycle/boot")? != boot {
        return Err("persisted boot mismatch".into());
    }
    crate::intent::absent("/root/lifecycle/oracle")?;
    crate::intent::absent(crate::intent::INTENT)?;
    crate::intent::absent(crate::intent::BINDING)?;
    Ok(boot)
}

/// One fixed `lvcreate`. No retry.
fn lvcreate() -> Result<(), String> {
    run_lvm(
        "lvcreate",
        &[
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
        ],
    )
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
            Ok(Some(st)) if st.success() && Instant::now() < deadline => return Ok(()),
            Ok(Some(_)) => return Err(format!("{cmd} failed; outcome unknown, do not retry")),
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(50)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("{cmd} timed out; outcome unknown, do not retry"));
            }
        }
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
    let boot = check_fixture(vg_uuid, pool_uuid, host)?;

    let size = fixed_size()?;
    let start = Instant::now();
    let mut reservations = fresh_reservations(id, start)?;
    let mut reader =
        InventoryReader::new(id, LvsRunner, Mono(start), 5_000).map_err(|_| "reader")?;
    let rows = reader.read().map_err(|e| format!("read failed: {e:?}"))?;
    if rows.len() != 1 || rows[0].name != "pool" || rows[0].uuid != pool_uuid {
        return Err("VG holds an LV other than the pool".into());
    }

    let intent = fixed_intent(vg_uuid, pool_uuid);
    let key = intent.key;
    // Simulated: settled single writer, clear users. No reservation is claimed;
    // check_create substitutes the one it holds.
    let obs = Observation {
        key,
        settled: true,
        vg_uuid,
        pool_uuid,
        inventory: Some(&rows),
        reservation: None,
        users: Users {
            detached: Some(true),
            unmounted: Some(true),
            open: Some(0),
        },
    };
    reservations
        .admit(&intent, &size, META_CHARGE)
        .map_err(|e| format!("admit: {e:?}"))?;
    // One-shot durable intent after admission. Any failure here is final.
    crate::intent::persist(host, vg_uuid, pool_uuid, &boot)?;
    // Revalidated immediately before the only effect.
    reservations
        .check_create(&intent, &intent, &obs, &size, META_CHARGE)
        .map_err(|e| format!("check_create: {e:?}"))?;
    lvcreate()
}

#[cfg(test)]
mod tests {
    use super::*;
    use drbd_csi::pool::{Demand, PoolModel, PoolObservation, Refusal, ReservationId};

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
