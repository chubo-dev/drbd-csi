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
use drbd_csi::poll::monitor::Tick;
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
/// Metadata plan written by `init-metadata`, only ever after a binding.
pub const METADATA_PLAN: &str = crate::initialize::PLAN;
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
    // Persisted guards, rechecked on every pass and before the write. Any
    // lookup uncertainty on a marker counts as present and refuses.
    let guards = || -> Result<(), String> {
        if crate::create::check_guest(vg_uuid, pool_uuid, host)? != boot {
            return Err("guest boot changed during recovery".into());
        }
        check_persisted(host, vg_uuid, pool_uuid, &boot)?;
        absent(BINDING)?;
        // A prior delete attempt may have removed or partly removed the LV.
        absent(DELETE_ATTEMPT)?;
        // A metadata plan can only follow a binding, so it is stale here.
        absent(METADATA_PLAN)?;
        // A metadata handoff attempt may have attached DRBD to the LV.
        absent(crate::delete::METADATA_ATTEMPT)
    };
    guards()?;

    // Reconstruct the one outstanding create charge, validated above by the
    // exact v2 intent, with a fresh single-owner monitor. The full charge is
    // admitted even if part of it is already allocated (conservative double
    // count). Never lvcreate here and never release: the process exits. The
    // one admission is held across both passes and the binding sync.
    let size = crate::create::fixed_size()?;
    let start = Instant::now();
    let mut reservations = crate::create::fresh_reservations(id, start)?;
    let mut unbound = crate::create::fixed_intent(vg_uuid, pool_uuid);
    // Two fixture epochs, distinguished above by the full Linux boot IDs.
    unbound.key.boot = drbd_csi_core::BootId(2);
    reservations
        .admit(&unbound, &size, META_CHARGE)
        .map_err(|e| format!("admit: {e:?}"))?;

    let sample = std::cell::Cell::new(None);
    let observe = |detached: bool| -> Result<String, String> {
        let mut reader =
            InventoryReader::new(id, LvsRunner, Mono(start), 5_000).map_err(|_| "reader")?;
        let rows = reader.read().map_err(|e| format!("read failed: {e:?}"))?;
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
                detached: Some(detached),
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
        // Poll if due, then revalidate with the same evidence. A failed,
        // regressed or halted poll, or a stale sample, refuses here.
        match reservations.tick() {
            Tick::Idle | Tick::Polled(Ok(_)) => {}
            t => return Err(format!("tick: {t:?}")),
        }
        match reservations.check_record(&unbound, &unbound, &real, &size, META_CHARGE) {
            Ok(u) if u == uuid => {
                sample.set(reservations.observation().map(|o| o.observed_at));
                Ok(uuid.to_owned())
            }
            _ => Err("check_record changed before binding".into()),
        }
    };
    let write = |uuid: &str| {
        use drbd_csi::poll::Clock;
        // The last kernel dump can take longer than the sample lifetime.
        require_fresh(sample.get(), Mono(start).now())?;
        create_once(BINDING, &format!("{uuid}\n"))
    };
    // Not atomic: the single-writer fixture assumes no concurrent actor
    // between the final guard check and the exclusive create.
    two_pass_bind(guards, crate::delete::kernel_detached, observe, write)
    // The owner, and with it the charge, was held through the binding sync
    // and is dropped here on return.
}

fn require_fresh(sample: Option<u64>, now: u64) -> Result<(), String> {
    match sample.and_then(|t| now.checked_sub(t)) {
        Some(age) if age <= POLICY.max_age => Ok(()),
        _ => Err("capacity sample unavailable or stale before binding".into()),
    }
}

/// Two independent full passes (guards, real detachment, observation) that
/// must name the exact same UUID, then guards and detachment once more, then
/// a single binding write. Any error or mismatch refuses before the write;
/// a write error is returned as-is and never retried.
fn two_pass_bind(
    mut guards: impl FnMut() -> Result<(), String>,
    mut detached: impl FnMut() -> Result<bool, String>,
    mut observe: impl FnMut(bool) -> Result<String, String>,
    write: impl FnOnce(&str) -> Result<(), String>,
) -> Result<String, String> {
    let mut proven = || -> Result<(), String> {
        guards()?;
        if !detached()? {
            return Err("DRBD detachment not proven".into());
        }
        Ok(())
    };
    proven()?;
    let first = observe(true)?;
    proven()?;
    let second = observe(true)?;
    if first != second {
        return Err("candidate UUID changed between passes".into());
    }
    proven()?;
    write(&first)?;
    Ok(first)
}

#[cfg(test)]
mod tests {
    use super::*;

    const VG: &str = "aaaaaa-bbbb-cccc-dddd-eeee-ffff-gggggg";
    const POOL: &str = "AAAAAA-BBBB-CCCC-DDDD-EEEE-FFFF-GGGGGG";
    const BOOT: &str = "0123abcd-0123-4567-89ab-0123456789ab";

    use std::cell::{Cell, RefCell};

    type R<T> = Result<T, String>;

    /// Runs `two_pass_bind` over scripted results; returns the outcome, the
    /// event log and the number of writes.
    fn run(
        guards: Vec<R<()>>,
        detached: Vec<R<bool>>,
        observe: Vec<R<String>>,
        write: R<()>,
    ) -> (R<String>, Vec<&'static str>, usize) {
        let log = RefCell::new(Vec::new());
        let writes = Cell::new(0);
        let g = RefCell::new(guards.into_iter());
        let d = RefCell::new(detached.into_iter());
        let o = RefCell::new(observe.into_iter());
        let r = two_pass_bind(
            || {
                log.borrow_mut().push("guards");
                g.borrow_mut().next().expect("unexpected guards")
            },
            || {
                log.borrow_mut().push("detached");
                d.borrow_mut().next().expect("unexpected detached")
            },
            |det| {
                assert!(det);
                log.borrow_mut().push("observe");
                o.borrow_mut().next().expect("unexpected observe")
            },
            |u| {
                assert_eq!(u, "U");
                log.borrow_mut().push("write");
                writes.set(writes.get() + 1);
                write
            },
        );
        (r, log.into_inner(), writes.get())
    }

    fn ok3() -> Vec<R<()>> {
        vec![Ok(()); 3]
    }
    fn yes3() -> Vec<R<bool>> {
        vec![Ok(true); 3]
    }
    fn u() -> R<String> {
        Ok("U".into())
    }

    #[test]
    fn slow_final_dump_cannot_use_an_expired_sample() {
        assert!(require_fresh(None, 0).is_err());
        assert!(require_fresh(Some(1), 0).is_err());
        assert!(require_fresh(Some(1), POLICY.max_age + 1).is_ok());
        assert!(require_fresh(Some(1), POLICY.max_age + 2).is_err());
        assert!(require_fresh(Some(1), u64::MAX).is_err());
    }

    #[test]
    fn agreeing_passes_write_once_after_final_guards() {
        let (r, log, n) = run(ok3(), yes3(), vec![u(), u()], Ok(()));
        assert_eq!(r, Ok("U".into()));
        assert_eq!(n, 1);
        assert_eq!(
            log,
            [
                "guards", "detached", "observe", "guards", "detached", "observe", "guards",
                "detached", "write"
            ]
        );
    }

    #[test]
    fn second_pass_mismatch_or_error_never_writes() {
        for second in [Ok("V".to_string()), Err("open user".to_string())] {
            let (r, _, n) = run(ok3(), yes3(), vec![u(), second], Ok(()));
            assert!(r.is_err());
            assert_eq!(n, 0);
        }
        // Second-pass guard (marker, boot drift) or detachment failure.
        let (r, log, n) = run(
            vec![Ok(()), Err("marker".into())],
            yes3(),
            vec![u()],
            Ok(()),
        );
        assert!(r.is_err() && n == 0);
        assert_eq!(log.last(), Some(&"guards"));
        for d in [Ok(false), Err("dump".to_string())] {
            let (r, _, n) = run(ok3(), vec![Ok(true), d], vec![u()], Ok(()));
            assert!(r.is_err() && n == 0);
        }
    }

    #[test]
    fn final_guard_or_detachment_failure_never_writes() {
        let g = vec![Ok(()), Ok(()), Err("metadata-attempt exists".into())];
        let (r, _, n) = run(g, yes3(), vec![u(), u()], Ok(()));
        assert!(r.is_err() && n == 0);
        for d in [Ok(false), Err("module changed".to_string())] {
            let (r, _, n) = run(ok3(), vec![Ok(true), Ok(true), d], vec![u(), u()], Ok(()));
            assert!(r.is_err() && n == 0);
        }
    }

    #[test]
    fn first_pass_failure_stops_before_observation() {
        let (r, log, n) = run(ok3(), vec![Ok(false)], vec![], Ok(()));
        assert!(r.is_err() && n == 0);
        assert_eq!(log, ["guards", "detached"]);
    }

    #[test]
    fn write_failure_is_returned_without_retry() {
        let (r, _, n) = run(ok3(), yes3(), vec![u(), u()], Err("outcome unknown".into()));
        assert_eq!(r, Err("outcome unknown".into()));
        assert_eq!(n, 1);
    }

    #[test]
    fn shared_marker_paths_are_the_lifecycle_records() {
        assert_eq!(METADATA_PLAN, "/root/lifecycle/metadata-plan");
        assert_eq!(
            crate::delete::METADATA_ATTEMPT,
            "/root/lifecycle/metadata-attempt"
        );
    }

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
