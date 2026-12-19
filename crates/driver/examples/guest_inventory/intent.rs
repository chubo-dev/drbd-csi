//! One-shot persisted create intent and post-reboot binding recovery for the
//! single-writer disposable QEMU fixture. See `lab/qemu/lifecycle.md`.
//!
//! `apply-create` writes `/root/lifecycle/intent` once, after admission and
//! before the final `check_create` and `lvcreate`. The file is created
//! exclusively (mode 0600), synced, and its directory synced. It is never
//! overwritten or retried; any write or sync failure leaves the outcome
//! unknown and the guest must be discarded.
//!
//! `recover-binding VG_UUID POOL_UUID HOSTNAME` re-verifies the guest, requires
//! a changed boot, the exact canonical intent naming this host, VG, pool and
//! the original boot, a fresh unbound `Record` decision, and real mapping and
//! user evidence for that UUID, then exclusively writes
//! `/root/lifecycle/binding`. It never reads the shell's test oracle.

use crate::create::{META_CHARGE, Mono, POLICY};
use drbd_csi::lv::{self, Binding, Decision, Intent, Observation, Users};
use drbd_csi::lvs::PoolIdentity;
use drbd_csi::poll::inventory::InventoryReader;
use drbd_csi::poll::process::LvsRunner;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::time::Instant;

const DIR: &str = "/root/lifecycle";
pub const INTENT: &str = "/root/lifecycle/intent";
pub const BINDING: &str = "/root/lifecycle/binding";
/// One-shot delete attempt marker written by `apply-delete`.
pub const DELETE_ATTEMPT: &str = "/root/lifecycle/delete-attempt";
/// Upper bound on any persisted file; the canonical v2 intent is under
/// 450 bytes even with a 64-byte host.
pub const MAX: u64 = 512;

/// Linux `boot_id`: lowercase 8-4-4-4-12 hex.
pub fn valid_boot(b: &str) -> bool {
    b.len() == 36
        && b.bytes().enumerate().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => c == b'-',
            _ => matches!(c, b'0'..=b'9' | b'a'..=b'f'),
        })
}

fn field(f: &str) -> bool {
    !f.is_empty() && f.len() <= 64 && f.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// The only accepted intent encoding. Every fixed field is spelled out so a
/// change to the fixture constants invalidates older files. Version 2 adds
/// the exact outstanding create charge (data and metadata), the extent and
/// chunk sizes it was computed from and the admission reserves, all from
/// the same sizing as `apply-create`. Version 1 files never match.
pub fn canonical(host: &str, vg: &str, pool: &str, boot: &str) -> Result<String, String> {
    if !field(host) || !field(vg) || !field(pool) || !valid_boot(boot) {
        return Err("invalid intent field".into());
    }
    let i = crate::create::fixed_intent(vg, pool);
    let size = crate::create::fixed_size()?;
    let line = format!(
        "drbd-csi-intent v2 host={host} vg={vg} pool={pool} boot={boot} op=create \
         name={} size={} token={} incarnation={} volume={} node={} generation={} \
         data={} meta={} extent={} chunk={} data_reserve={} meta_reserve={}\n",
        i.name,
        i.size,
        i.token.0,
        i.key.incarnation.0,
        i.key.volume.get(),
        i.key.node.get(),
        i.key.generation.get(),
        size.data_charge_bytes(),
        META_CHARGE,
        crate::create::EXTENT_BYTES,
        crate::create::CHUNK_BYTES,
        POLICY.data_reserve,
        POLICY.meta_reserve,
    );
    if line.len() as u64 > MAX {
        return Err("intent too large".into());
    }
    Ok(line)
}

fn check_dir() -> Result<(), String> {
    let m = std::fs::symlink_metadata(DIR).map_err(|_| "missing lifecycle directory")?;
    if !m.file_type().is_dir() || m.uid() != 0 || m.mode() & 0o7777 != 0o700 {
        return Err("unsafe lifecycle directory".into());
    }
    Ok(())
}

pub fn absent(path: &str) -> Result<(), String> {
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        _ => Err(format!("{path} already exists")),
    }
}

/// Exclusive create, write, file sync, directory sync. Never retried.
pub fn create_once(path: &str, body: &str) -> Result<(), String> {
    check_dir()?;
    if body.len() as u64 > MAX {
        return Err("record too large".into());
    }
    // O_CREAT|O_EXCL also refuses a dangling symlink.
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|_| format!("cannot exclusively create {path}"))?;
    f.write_all(body.as_bytes())
        .and_then(|()| f.sync_all())
        .map_err(|_| format!("{path} write failed; outcome unknown, do not retry"))?;
    drop(f);
    File::open(DIR)
        .and_then(|d| d.sync_all())
        .map_err(|_| "directory sync failed; outcome unknown, do not retry".into())
}

/// Bounded read of one private regular file with a single link.
pub fn read_private(path: &str) -> Result<String, String> {
    check_dir()?;
    let before = std::fs::symlink_metadata(path).map_err(|_| format!("missing {path}"))?;
    if !before.file_type().is_file()
        || before.uid() != 0
        || before.mode() & 0o7777 != 0o600
        || before.nlink() != 1
        || before.len() > MAX
    {
        return Err(format!("unsafe {path}"));
    }
    let f = File::open(path).map_err(|_| format!("cannot read {path}"))?;
    let m = f.metadata().map_err(|_| format!("cannot read {path}"))?;
    if m.dev() != before.dev() || m.ino() != before.ino() {
        return Err(format!("{path} changed during read"));
    }
    let mut s = String::new();
    f.take(MAX + 1)
        .read_to_string(&mut s)
        .map_err(|_| format!("malformed {path}"))?;
    if s.len() as u64 != before.len() {
        return Err(format!("{path} changed during read"));
    }
    Ok(s)
}

/// Called by `apply-create` after admission, before `check_create`.
pub fn persist(host: &str, vg: &str, pool: &str, boot: &str) -> Result<(), String> {
    create_once(INTENT, &canonical(host, vg, pool, boot)?)
}

/// Shared by recovery and delete: a changed boot and the exact canonical
/// intent for these arguments and the saved original boot.
pub fn check_persisted(host: &str, vg: &str, pool: &str, boot: &str) -> Result<(), String> {
    let original = crate::create::saved_line("/root/lifecycle/boot")?;
    if !valid_boot(&original) {
        return Err("malformed boot id".into());
    }
    if boot == original {
        return Err("boot unchanged; a reboot is required".into());
    }
    if read_private(INTENT)? != canonical(host, vg, pool, &original)? {
        return Err("persisted intent mismatch".into());
    }
    Ok(())
}

pub fn recover(vg_uuid: &str, pool_uuid: &str, host: &str) -> Result<String, String> {
    let id = PoolIdentity {
        vg_name: "csilab",
        vg_uuid,
        lv_name: "pool",
        lv_uuid: pool_uuid,
    };
    id.validate().map_err(|_| "invalid identity")?;
    let boot = crate::create::check_guest(vg_uuid, pool_uuid, host)?;
    check_persisted(host, vg_uuid, pool_uuid, &boot)?;
    absent(BINDING)?;
    // A prior delete attempt may have removed or partly removed the LV.
    absent(DELETE_ATTEMPT)?;

    // Reconstruct the one outstanding create charge, validated above by the
    // exact v2 intent, with a fresh single-owner monitor. The full charge is
    // admitted even if part of it is already allocated (conservative double
    // count). Never lvcreate here and never release: the process exits.
    let size = crate::create::fixed_size()?;
    let start = Instant::now();
    let mut reservations = crate::create::fresh_reservations(id, start)?;
    let mut reader =
        InventoryReader::new(id, LvsRunner, Mono(start), 5_000).map_err(|_| "reader")?;
    let rows = reader.read().map_err(|e| format!("read failed: {e:?}"))?;

    let mut unbound = crate::create::fixed_intent(vg_uuid, pool_uuid);
    // Two fixture epochs, distinguished above by the full Linux boot IDs.
    unbound.key.boot = drbd_csi_core::BootId(2);
    reservations
        .admit(&unbound, &size, META_CHARGE)
        .map_err(|e| format!("admit: {e:?}"))?;

    let ev = crate::users::collect().map_err(|e| format!("user evidence: {e}"))?;
    // No reservation is claimed; check_record substitutes the one it holds.
    let real = Observation {
        key: unbound.key,
        settled: true,
        vg_uuid,
        pool_uuid,
        inventory: Some(&rows),
        reservation: None,
        users: Users {
            detached: Some(true),
            unmounted: Some(ev.unmounted),
            open: Some(ev.open),
        },
    };
    if !real.users.clear() {
        return Err("device is in use".into());
    }
    let uuid = reservations
        .check_record(&unbound, &unbound, &real, &size, META_CHARGE)
        .map_err(|e| format!("check_record: {e:?}"))?;
    let bound = Intent {
        binding: Binding::Bound(uuid),
        ..unbound
    };
    if lv::decide(&bound, &bound, &real) != Decision::Present {
        return Err("candidate binding not present".into());
    }
    lv::mapping::check(&bound, &bound, &real, &ev.dm_uuid, &ev.size)
        .map_err(|e| format!("mapping evidence: {e:?}"))?;
    // Poll if due, then revalidate with the same evidence immediately before
    // the binding. A failed or stale sample refuses here.
    let _ = reservations.tick();
    if reservations.check_record(&unbound, &unbound, &real, &size, META_CHARGE) != Ok(uuid) {
        return Err("check_record changed before binding".into());
    }
    create_once(BINDING, &format!("{uuid}\n"))?;
    // The owner, and with it the charge, is held through the binding sync.
    drop(reservations);
    Ok(uuid.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    const VG: &str = "aaaaaa-bbbb-cccc-dddd-eeee-ffff-gggggg";
    const POOL: &str = "AAAAAA-BBBB-CCCC-DDDD-EEEE-FFFF-GGGGGG";
    const BOOT: &str = "0123abcd-0123-4567-89ab-0123456789ab";

    #[test]
    fn canonical_v2_carries_exact_charge() {
        let l = canonical("csi123", VG, POOL, BOOT).unwrap();
        assert!(l.starts_with("drbd-csi-intent v2 "));
        assert!(l.ends_with(
            " data=134217728 meta=1048576 extent=4194304 chunk=65536 \
             data_reserve=67108864 meta_reserve=3145728\n"
        ));
        assert_eq!(l.matches('\n').count(), 1);
        let long = "c".repeat(64);
        assert!(canonical(&long, VG, POOL, BOOT).unwrap().len() as u64 <= MAX);
    }

    #[test]
    fn damaged_or_v1_intent_never_matches() {
        let l = canonical("csi123", VG, POOL, BOOT).unwrap();
        let v1 = l.replacen(" v2 ", " v1 ", 1);
        let trimmed = l.split(" data=").next().unwrap().to_owned() + "\n";
        for bad in [
            v1,
            trimmed,
            l.replace("meta=1048576", "meta=1048575"),
            l.replace("data=134217728", "data=134217729"),
            l.replace("chunk=65536", "chunk=131072"),
            l.replace("meta_reserve=3145728", "meta_reserve=0"),
            l.trim_end().to_owned(),
        ] {
            assert_ne!(bad, l);
        }
        assert_ne!(canonical("csi124", VG, POOL, BOOT).unwrap(), l);
        let other_boot = "1123abcd-0123-4567-89ab-0123456789ab";
        assert_ne!(canonical("csi123", VG, POOL, other_boot).unwrap(), l);
        for (h, v, p, b) in [
            ("", VG, POOL, BOOT),
            ("csi 1", VG, POOL, BOOT),
            ("csi123", VG, POOL, "not-a-boot"),
            ("csi123", "a\nb", POOL, BOOT),
        ] {
            assert!(canonical(h, v, p, b).is_err());
        }
    }
}
