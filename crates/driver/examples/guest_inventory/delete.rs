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
//! Anything else refuses. A failed or ambiguous removal is final: discard the
//! guest and never retry. Records are never modified. Settled single writer,
//! no DRBD (detached) and no concurrent changes are fixture assumptions.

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

fn observe(id: PoolIdentity<'_>, intent: &Intent<'_>) -> Result<Seen, String> {
    let start = Instant::now();
    let mut poller = PoolPoller::new(id, LvsRunner, Mono(start), 5_000).map_err(|_| "poller")?;
    poller.poll().map_err(|e| format!("poll failed: {e:?}"))?;
    let mut reader =
        InventoryReader::new(id, LvsRunner, Mono(start), 5_000).map_err(|_| "reader")?;
    let rows = reader.read().map_err(|e| format!("read failed: {e:?}"))?;
    let listed = shape(rows.iter().map(|r| (r.name, r.uuid)), intent.pool_uuid)?;
    // Simulated settled single writer; real users replace these before an effect.
    let obs = Observation {
        key: intent.key,
        settled: true,
        vg_uuid: intent.vg_uuid,
        pool_uuid: intent.pool_uuid,
        inventory: Some(&rows),
        reservation: Some(intent.token),
        users: Users {
            detached: Some(true),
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
                    detached: Some(true),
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

    match observe(id, &intent)? {
        Seen::Absent => return absence(vg_uuid, &uuid),
        Seen::Delete => {}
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
