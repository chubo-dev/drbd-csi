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
//! the original boot, an exact create witness, a fresh unbound `Record` decision, and real mapping and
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
///
/// A paired process (installed placement) uses only version 3, which leads
/// with `left=L right=R host=H` and otherwise carries the same fields; the
/// host must be the installed host and the node its pinned local node.
/// Single observers produce v2 and so never match a v3 record.
pub fn canonical(host: &str, vg: &str, pool: &str, boot: &str) -> Result<String, String> {
    canonical_for(crate::placement::installed(), host, vg, pool, boot)
}

/// Bytes of `observed-v1 UUID ` for a 38-byte LVM UUID.
const WITNESS_PREFIX: u64 = "observed-v1 ".len() as u64 + 38 + 1;

/// Pure form of [`canonical`] for an explicit placement.
pub fn canonical_for(
    placement: Option<&crate::placement::Placement>,
    host: &str,
    vg: &str,
    pool: &str,
    boot: &str,
) -> Result<String, String> {
    if !field(host) || !field(vg) || !field(pool) || !valid_boot(boot) {
        return Err("invalid intent field".into());
    }
    let i = crate::create::fixed_intent_for(placement, vg, pool);
    let head = match placement {
        None => "v2 ".to_owned(),
        Some(p) => {
            if p.host() != host {
                return Err("host differs from installed pair placement".into());
            }
            if i.key.node.get() != p.node() {
                return Err("local node differs from installed pair placement".into());
            }
            match p.run() {
                None => format!("v3 left={} right={} ", p.left(), p.right()),
                // Opt-in `--run`: v4 leads with the external attempt identity,
                // so v3 and v4 records can never be consumed as each other.
                Some(run) => format!("v4 run={run} left={} right={} ", p.left(), p.right()),
            }
        }
    };
    let size = crate::create::fixed_size()?;
    let line = format!(
        "drbd-csi-intent {head}host={host} vg={vg} pool={pool} boot={boot} op=create \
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
    // A pair must also fit its mandatory witness, refused before create.
    if placement.is_some() && line.len() as u64 + WITNESS_PREFIX > MAX {
        return Err("pair witness would not fit".into());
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

/// Private create witness written by `apply-create` only after it verified
/// its own `lvcreate` result. Never written by recovery.
pub const CREATE_OBSERVED: &str = "/root/lifecycle/create-observed";

/// The only accepted witness line: `observed-v1 UUID ` followed by the exact
/// canonical v2, v3 or v4 intent line (including its LF), bounded to [`MAX`].
pub fn observed_line(uuid: &str, intent: &str) -> Result<String, String> {
    let one_line = intent.strip_suffix('\n').is_some_and(|l| !l.contains('\n'));
    if !field(uuid) || !one_line {
        return Err("invalid witness field".into());
    }
    let line = format!("observed-v1 {uuid} {intent}");
    if line.len() as u64 > MAX {
        return Err("witness too large".into());
    }
    Ok(line)
}

/// A pinned witness: its inode identity, metadata and exact bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Witness {
    dev: u64,
    ino: u64,
    mode: u32,
    uid: u32,
    nlink: u64,
    len: u64,
    mtime: (i64, i64),
    ctime: (i64, i64),
    body: String,
}

/// `None` only on a true `NotFound`. Any other lookup error, a non-regular
/// file, a hard link or a change around the read refuses.
fn witness_at(
    path: &str,
    read: impl FnOnce(&str) -> Result<String, String>,
) -> Result<Option<Witness>, String> {
    let before = match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(format!("cannot inspect {path}")),
        Ok(m) => m,
    };
    let body = read(path)?;
    let after = std::fs::symlink_metadata(path).map_err(|_| format!("{path} changed"))?;
    let snap = |m: &std::fs::Metadata, body: String| Witness {
        dev: m.dev(),
        ino: m.ino(),
        mode: m.mode(),
        uid: m.uid(),
        nlink: m.nlink(),
        len: m.len(),
        mtime: (m.mtime(), m.mtime_nsec()),
        ctime: (m.ctime(), m.ctime_nsec()),
        body,
    };
    if !after.file_type().is_file() || after.nlink() != 1 || body.len() as u64 != after.len() {
        return Err(format!("unsafe {path}"));
    }
    let w = snap(&after, body);
    if snap(&before, w.body.clone()) != w {
        return Err(format!("{path} changed during read"));
    }
    Ok(Some(w))
}

/// The current private create witness, if any.
pub fn pin_witness() -> Result<Option<Witness>, String> {
    witness_at(CREATE_OBSERVED, read_private)
}

/// Live snapshot of one private lifecycle marker, as for the create witness.
pub(crate) fn read_marker(path: &str) -> Result<Option<Witness>, String> {
    witness_at(path, read_private)
}

/// A marker snapshot from `read` that must exist and hold exactly
/// `expected`. Errors name only the path, never contents.
pub(crate) fn pin_exact_with(
    path: &str,
    expected: &str,
    read: impl FnOnce(&str) -> Result<Option<Witness>, String>,
) -> Result<Witness, String> {
    match read(path)? {
        None => Err(format!("missing {path}")),
        Some(w) if w.body == expected => Ok(w),
        Some(_) => Err(format!("{path} mismatch")),
    }
}

/// The pinned witness must exist and byte-match the line for `uuid`.
/// Absence always refuses: an unwitnessed LV may be an unrelated
/// exact-name/tag replacement (for example after an ambiguous `lvcreate`),
/// so it is quarantined, never bound, initialized, adopted or removed. A
/// present witness alone grants nothing beyond the other checks.
pub fn witness_binds(pinned: &Option<Witness>, uuid: &str, intent: &str) -> Result<(), String> {
    witness_binds_for(crate::placement::installed(), pinned, uuid, intent)
}

/// Pure form of [`witness_binds`] for an explicit placement.
pub fn witness_binds_for(
    placement: Option<&crate::placement::Placement>,
    pinned: &Option<Witness>,
    uuid: &str,
    intent: &str,
) -> Result<(), String> {
    match pinned {
        None if placement.is_some() => Err("pair create witness missing".into()),
        None => Err("single create witness missing; LV quarantined".into()),
        Some(w) if w.body == observed_line(uuid, intent)? => Ok(()),
        Some(_) => Err("create witness does not match candidate".into()),
    }
}

/// Test fixture: a witness with the given body and inode number, for
/// callers' pure recheck tests. Never constructed outside tests.
#[cfg(test)]
pub fn test_witness(body: &str, ino: u64) -> Witness {
    Witness {
        dev: 1,
        ino,
        mode: 0o100600,
        uid: 0,
        nlink: 1,
        len: body.len() as u64,
        mtime: (1, 0),
        ctime: (1, 0),
        body: body.into(),
    }
}

pub type Owner<'a> = drbd_csi::lv::reservation::CreateReservations<'a, LvsRunner, Mono>;

/// One real observation of the created LV by the reservation `owner` that
/// holds the full charge for `unbound`: fresh inventory (with `only_trial`,
/// exactly the pool and `trial`), real users, `check_record`, bound
/// `Present` and `lv::mapping::check`, a tick if due and the same
/// `check_record` again. Returns the UUID and the sample time.
pub fn observe_bound(
    owner: &mut Owner<'_>,
    id: PoolIdentity<'_>,
    start: Instant,
    unbound: Intent<'_>,
    size: &drbd_csi::lv::sizing::LvSize,
    detached: bool,
    only_trial: bool,
) -> Result<(String, Option<u64>), String> {
    let mut reader =
        InventoryReader::new(id, LvsRunner, Mono(start), 5_000).map_err(|_| "reader")?;
    let rows = reader.read().map_err(|e| format!("read failed: {e:?}"))?;
    if only_trial {
        let pool = rows
            .iter()
            .filter(|r| r.name == "pool" && r.uuid == id.lv_uuid)
            .count();
        let trial = rows.iter().filter(|r| r.name == "trial").count();
        if rows.len() != 2 || pool != 1 || trial != 1 {
            return Err("VG must hold exactly the pool and trial".into());
        }
    }
    let ev = crate::users::collect().map_err(|e| format!("user evidence: {e}"))?;
    // No reservation is claimed; check_record substitutes the one it holds.
    let real = Observation {
        key: unbound.key,
        settled: true,
        vg_uuid: unbound.vg_uuid,
        pool_uuid: unbound.pool_uuid,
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
    let uuid = owner
        .check_record(&unbound, &unbound, &real, size, META_CHARGE)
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
    match owner.tick() {
        Tick::Idle | Tick::Polled(Ok(_)) => {}
        t => return Err(format!("tick: {t:?}")),
    }
    match owner.check_record(&unbound, &unbound, &real, size, META_CHARGE) {
        Ok(u) if u == uuid => Ok((uuid.to_owned(), owner.observation().map(|o| o.observed_at))),
        _ => Err("check_record changed before binding".into()),
    }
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
    // Pinned at entry: the mandatory create witness. It grants no authority
    // alone; it constrains the candidate. Its absence (ambiguous lvcreate,
    // including after reboot) cannot exclude a same-tag replacement, so the
    // LV is quarantined: refused before admission, observation or binding.
    let original = crate::create::saved_line("/root/lifecycle/boot")?;
    let intent_line = canonical(host, vg_uuid, pool_uuid, &original)?;

    let pinned = pin_witness()?;
    if pinned.is_none() {
        if crate::placement::installed().is_some() {
            return Err("pair create witness missing".into());
        }
        return Err("single create witness missing; LV quarantined".into());
    }
    // Persisted guards, rechecked on every pass and before the write. Any
    // lookup uncertainty on a marker counts as present and refuses.
    let guards = || -> Result<(), String> {
        if crate::create::check_guest(vg_uuid, pool_uuid, host)? != boot {
            return Err("guest boot changed during recovery".into());
        }
        check_persisted(host, vg_uuid, pool_uuid, &boot)?;
        if read_private(INTENT)? != intent_line {
            return Err("persisted intent changed during recovery".into());
        }
        if pin_witness()? != pinned {
            return Err("create witness changed during recovery".into());
        }
        absent(BINDING)?;
        // A prior delete attempt may have removed or partly removed the LV.
        absent(DELETE_ATTEMPT)?;
        // A metadata plan can only follow a binding, so it is stale here.
        absent(METADATA_PLAN)?;
        // A metadata handoff attempt may have attached DRBD to the LV.
        absent(crate::delete::METADATA_ATTEMPT)
    };
    guards()?;
    // Read-only kernel thin-pool veto: the pool named by the verified
    // inventory must be the live `-tpool` mapping for these UUIDs and must
    // not be failed, read-only, out of space or under pressure. Checked
    // before any reservation is reconstructed and again around every
    // observation; never retried. Every check also requires kernel-reported
    // remaining space to cover the full reconstructed outstanding charge
    // plus reserves (`check_charge`); a veto suppresses the binding.
    let veto = || crate::monitor::kernel::check_charge(vg_uuid, pool_uuid);
    veto()?;
    // Reconstruct the one outstanding create charge, validated above by the
    // exact v2, v3 or v4 intent, with a fresh single-owner monitor. The full charge is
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
        let (uuid, at) = observe_bound(
            &mut reservations,
            id,
            start,
            unbound,
            &size,
            detached,
            false,
        )?;
        // Checked for each pass's candidate, so both must match the witness.
        witness_binds(&pinned, &uuid, &intent_line)?;
        sample.set(at);
        Ok(uuid)
    };
    let write = |uuid: &str| {
        use drbd_csi::poll::Clock;
        // The last kernel dump and the final pool veto can take longer than
        // the sample lifetime; checked after every other check.
        require_fresh(sample.get(), Mono(start).now())?;
        create_once(BINDING, &format!("{uuid}\n"))
    };
    // Not atomic: the single-writer fixture assumes no concurrent actor
    // between the final guard check and the exclusive create.
    two_pass_bind(guards, crate::delete::kernel_detached, veto, observe, write)
    // The owner, and with it the charge, was held through the binding sync
    // and is dropped here on return.
}

pub fn require_fresh(sample: Option<u64>, now: u64) -> Result<(), String> {
    match sample.and_then(|t| now.checked_sub(t)) {
        Some(age) if age <= POLICY.max_age => Ok(()),
        _ => Err("capacity sample unavailable or stale before binding".into()),
    }
}

/// Two independent full passes (guards, real detachment, observation) that
/// must name the exact same UUID, then guards and detachment once more, then
/// a single binding write. The mandatory kernel pool `veto` runs immediately
/// before and after each observation and once more after the final guards,
/// right before the write. Any error or mismatch refuses before the write;
/// a write error is returned as-is and never retried.
fn two_pass_bind(
    mut guards: impl FnMut() -> Result<(), String>,
    mut detached: impl FnMut() -> Result<bool, String>,
    mut veto: impl FnMut() -> Result<(), String>,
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
    veto()?;
    let first = observe(true)?;
    veto()?;
    proven()?;
    veto()?;
    let second = observe(true)?;
    veto()?;
    if first != second {
        return Err("candidate UUID changed between passes".into());
    }
    proven()?;
    veto()?;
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
        run_v(guards, detached, vec![Ok(()); VETOES], observe, write)
    }

    /// Veto calls on the success path: around each observation and final.
    const VETOES: usize = 5;

    fn run_v(
        guards: Vec<R<()>>,
        detached: Vec<R<bool>>,
        vetoes: Vec<R<()>>,
        observe: Vec<R<String>>,
        write: R<()>,
    ) -> (R<String>, Vec<&'static str>, usize) {
        run_with(guards, detached, vetoes, observe, |_| write)
    }

    fn run_with(
        guards: Vec<R<()>>,
        detached: Vec<R<bool>>,
        vetoes: Vec<R<()>>,
        observe: Vec<R<String>>,
        write: impl FnOnce(&str) -> R<()>,
    ) -> (R<String>, Vec<&'static str>, usize) {
        let log = RefCell::new(Vec::new());
        let writes = Cell::new(0);
        let g = RefCell::new(guards.into_iter());
        let d = RefCell::new(detached.into_iter());
        let v = RefCell::new(vetoes.into_iter());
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
            || {
                log.borrow_mut().push("veto");
                v.borrow_mut().next().expect("unexpected veto")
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
                write(u)
            },
        );
        (r, log.into_inner(), writes.get())
    }

    /// The exact success sequence.
    const ORDER: [&str; 14] = [
        "guards", "detached", "veto", "observe", "veto", "guards", "detached", "veto", "observe",
        "veto", "guards", "detached", "veto", "write",
    ];

    #[test]
    fn veto_at_each_position_stops_before_binding() {
        for k in 0..VETOES {
            let mut v = vec![Ok(()); k];
            v.push(Err("kernel veto: pool pressure".into()));
            let (r, log, n) = run_v(ok3(), yes3(), v, vec![u(), u()], Ok(()));
            assert_eq!(r, Err("kernel veto: pool pressure".into()), "veto {k}");
            assert_eq!(n, 0, "veto {k}");
            // The log is exactly the success order cut at the (k+1)th veto.
            let cut = ORDER
                .iter()
                .enumerate()
                .filter(|(_, e)| **e == "veto")
                .nth(k)
                .unwrap()
                .0;
            assert_eq!(log, ORDER[..=cut], "veto {k}");
        }
    }

    /// Real `check_next_with` over the existing kernel fake as the veto:
    /// healthy passes, pressure or a substituted pool identity refuses.
    #[test]
    fn kernel_fake_veto_healthy_pressure_and_identity() {
        use crate::monitor::kernel::{check_next_with, fake};
        let full =
            || fake::line("7 100/2048 4096/4096 - rw discard_passdown queue_if_no_space - 1024 ");
        // Healthy: one status read per veto call, then the write.
        let k = RefCell::new(fake::active_layout(vec![fake::healthy(); VETOES]));
        let vetoes = (0..VETOES)
            .map(|_| check_next_with(&mut *k.borrow_mut(), fake::VU, fake::LU))
            .collect();
        let (r, _, n) = run_v(ok3(), yes3(), vetoes, vec![u(), u()], Ok(()));
        assert_eq!(r, Ok("U".into()));
        assert_eq!(n, 1);
        assert_eq!(k.borrow().status_calls, VETOES as u32);
        // Pressure at the final veto (after the last proven()).
        let mut st = vec![fake::healthy(); VETOES - 1];
        st.push(full());
        let mut k = fake::active_layout(st);
        let vetoes: Vec<R<()>> = (0..VETOES)
            .map(|_| check_next_with(&mut k, fake::VU, fake::LU))
            .collect();
        assert!(vetoes[VETOES - 1].is_err());
        let (r, log, n) = run_v(ok3(), yes3(), vetoes, vec![u(), u()], Ok(()));
        assert!(r.is_err() && n == 0);
        assert_eq!(log.last(), Some(&"veto"));
        // Substituted pool: inventory names LU but the kernel mapping does
        // not carry it, so the veto refuses without reading status.
        let mut k = fake::active_layout(vec![]);
        let other = "BBBBBB-BBBB-CCCC-DDDD-EEEE-FFFF-GGGGGG";
        let e = check_next_with(&mut k, fake::VU, other);
        assert!(e.is_err());
        assert_eq!(k.status_calls, 0);
        let (r, log, n) = run_v(ok3(), yes3(), vec![e], vec![], Ok(()));
        assert!(r.is_err() && n == 0);
        assert_eq!(log, ["guards", "detached", "veto"]);
    }

    /// Real `check_charge_with` as the recovery veto: exact equality in both
    /// dimensions binds; one chunk or metadata block short at any of the
    /// five positions (healthy, rw, not full) suppresses the binding.
    #[test]
    fn charge_veto_exact_boundaries_suppress_binding() {
        use crate::monitor::kernel::{check_charge_with, fake};
        let veto_all = |st: Vec<R<Vec<u8>>>| -> Vec<R<()>> {
            let mut k = fake::active_layout(st);
            (0..VETOES)
                .map(|_| check_charge_with(&mut k, fake::VU, fake::LU))
                .collect()
        };
        for edge in [
            fake::data_line(fake::data_edge()),
            fake::meta_line(fake::meta_edge()),
        ] {
            let (r, _, n) = run_v(
                ok3(),
                yes3(),
                veto_all(vec![edge; VETOES]),
                vec![u(), u()],
                Ok(()),
            );
            assert_eq!(r, Ok("U".into()));
            assert_eq!(n, 1);
        }
        for short in [
            fake::data_line(fake::data_edge() + 1),
            fake::meta_line(fake::meta_edge() + 1),
        ] {
            for k in 0..VETOES {
                let mut st = vec![fake::healthy(); k];
                st.push(short.clone());
                st.extend(vec![fake::healthy(); VETOES - k - 1]);
                let vetoes = veto_all(st);
                assert!(vetoes[k].is_err(), "{k}");
                let (r, log, n) = run_v(ok3(), yes3(), vetoes, vec![u(), u()], Ok(()));
                assert!(
                    r.unwrap_err().contains("cannot cover outstanding charge"),
                    "{k}"
                );
                assert_eq!(n, 0, "{k}");
                assert_eq!(log.last(), Some(&"veto"), "{k}");
            }
        }
    }

    /// A slow final veto can outlive the sample; `require_fresh` inside the
    /// write runs after it and refuses without creating the binding.
    #[test]
    fn stale_sample_after_slow_final_veto_refuses() {
        let now = Cell::new(1u64);
        let calls = Cell::new(0);
        let created = Cell::new(false);
        let log = RefCell::new(Vec::new());
        let r = two_pass_bind(
            || Ok(()),
            || Ok(true),
            || {
                calls.set(calls.get() + 1);
                if calls.get() == VETOES {
                    now.set(now.get() + POLICY.max_age + 1);
                }
                log.borrow_mut().push("veto");
                Ok(())
            },
            |_| {
                log.borrow_mut().push("observe");
                Ok("U".into())
            },
            |_| {
                log.borrow_mut().push("write");
                require_fresh(Some(1), now.get())?;
                created.set(true);
                Ok(())
            },
        );
        assert!(r.is_err());
        assert!(!created.get());
        assert_eq!(log.borrow().last(), Some(&"write"));
        assert_eq!(calls.get(), VETOES);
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
        assert_eq!(log, ORDER);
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

    const U1: &str = "UUUUUU-1111-2222-3333-4444-5555-666666";
    const U2: &str = "VVVVVV-1111-2222-3333-4444-5555-666666";

    fn tmp(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("csi-witness-{tag}-{}", std::process::id()));
        std::fs::create_dir(&d).unwrap();
        d
    }

    fn plain(p: &str) -> R<String> {
        std::fs::read_to_string(p).map_err(|_| "read".into())
    }

    fn pin(p: &std::path::Path) -> R<Option<Witness>> {
        witness_at(p.to_str().unwrap(), plain)
    }

    fn wit(body: &str) -> Option<Witness> {
        Some(Witness {
            dev: 0,
            ino: 0,
            mode: 0,
            uid: 0,
            nlink: 1,
            len: body.len() as u64,
            mtime: (0, 0),
            ctime: (0, 0),
            body: body.into(),
        })
    }

    #[test]
    fn witness_line_is_exact_and_bounded() {
        let long = "c".repeat(64);
        let l = canonical(&long, VG, POOL, BOOT).unwrap();
        let w = observed_line(U1, &l).unwrap();
        assert_eq!(w, format!("observed-v1 {U1} {l}"));
        assert!(w.len() as u64 <= MAX);
        assert_eq!(w.matches('\n').count(), 1);
        assert!(observed_line("a b", &l).is_err());
        assert!(observed_line(U1, l.trim_end()).is_err());
        assert!(observed_line(U1, &format!("{l}x\n")).is_err());
    }

    #[test]
    fn absent_witness_is_the_ambiguous_path() {
        // Absence is a true NotFound, and it refuses binding unconditionally.
        assert!(witness_binds(&None, U1, "x\n").is_err());
        let d = tmp("absent");
        assert_eq!(pin(&d.join("create-observed")), Ok(None));
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn witness_blocks_replaced_uuid_and_malformed_bodies() {
        let l = canonical("csi123", VG, POOL, BOOT).unwrap();
        let good = observed_line(U1, &l).unwrap();
        assert_eq!(witness_binds(&wit(&good), U1, &l), Ok(()));
        // Same-tag same-name replacement: a different UUID before binding.
        assert!(witness_binds(&wit(&good), U2, &l).is_err());
        let other = canonical("csi123", VG, POOL, "1123abcd-0123-4567-89ab-0123456789ab");
        for bad in [
            good.trim_end().to_owned(),
            good.replacen("observed-v1", "observed-v2", 1),
            format!("{good}\n"),
            observed_line(U1, &other.unwrap()).unwrap(),
            String::new(),
        ] {
            assert!(witness_binds(&wit(&bad), U1, &l).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn changed_linked_or_symlinked_witness_refuses() {
        let d = tmp("changed");
        let p = d.join("create-observed");
        std::fs::write(&p, "observed-v1 a x\n").unwrap();
        let pinned = pin(&p).unwrap();
        assert!(pinned.is_some());
        assert_eq!(pin(&p).unwrap(), pinned);
        // Same-length rewrite changes bytes and ctime.
        std::fs::write(&p, "observed-v1 b x\n").unwrap();
        assert_ne!(pin(&p).unwrap(), pinned);
        // Keep the old inode allocated even on low resolution filesystems.
        std::fs::rename(&p, d.join("old")).unwrap();
        std::fs::write(&p, "observed-v1 a x\n").unwrap();
        assert_ne!(pin(&p).unwrap(), pinned);
        // Removal after pinning.
        std::fs::remove_file(&p).unwrap();
        assert_ne!(pin(&p).unwrap(), pinned);
        // Hard link.
        std::fs::write(&p, "observed-v1 a x\n").unwrap();
        std::fs::hard_link(&p, d.join("other")).unwrap();
        assert!(pin(&p).is_err());
        std::fs::remove_file(d.join("other")).unwrap();
        // Symlink, even dangling, is not absence.
        std::fs::remove_file(&p).unwrap();
        std::os::unix::fs::symlink(d.join("missing"), &p).unwrap();
        assert!(pin(&p).is_err());
        std::fs::remove_dir_all(&d).unwrap();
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

    use crate::placement::Placement;

    fn pl(host: &str) -> Placement {
        Placement::new(host, "csi42", "csi43").unwrap()
    }

    #[test]
    fn pair_canonical_is_v3_with_pinned_node_per_side() {
        let tail = " data=134217728 meta=1048576 extent=4194304 chunk=65536 \
                    data_reserve=67108864 meta_reserve=3145728\n";
        for (host, node) in [("csi42", 0), ("csi43", 1)] {
            let p = pl(host);
            let l = canonical_for(Some(&p), host, VG, POOL, BOOT).unwrap();
            assert_eq!(
                l,
                format!(
                    "drbd-csi-intent v3 left=csi42 right=csi43 host={host} vg={VG} pool={POOL} \
                     boot={BOOT} op=create name=trial size=134217728 token=7 incarnation=42 \
                     volume=1 node={node} generation=1{tail}"
                )
            );
            assert_eq!(
                crate::create::fixed_intent_for(Some(&p), VG, POOL)
                    .key
                    .node
                    .get(),
                node
            );
            // The mandatory witness fits for a 38-byte UUID.
            assert!(observed_line(U1, &l).is_ok());
        }
    }

    #[test]
    fn pair_and_legacy_records_are_isolated() {
        let legacy = canonical_for(None, "csi42", VG, POOL, BOOT).unwrap();
        assert_eq!(legacy, canonical("csi42", VG, POOL, BOOT).unwrap());
        assert!(legacy.contains(" node=1 "));
        let left = canonical_for(Some(&pl("csi42")), "csi42", VG, POOL, BOOT).unwrap();
        let right = canonical_for(Some(&pl("csi43")), "csi43", VG, POOL, BOOT).unwrap();
        // Swapped members, a changed member or the legacy record never match.
        let swapped = Placement::new("csi42", "csi43", "csi42").unwrap();
        let swapped = canonical_for(Some(&swapped), "csi42", VG, POOL, BOOT).unwrap();
        let changed = Placement::new("csi42", "csi42", "csi44").unwrap();
        let changed = canonical_for(Some(&changed), "csi42", VG, POOL, BOOT).unwrap();
        for other in [&legacy, &right, &swapped, &changed] {
            assert_ne!(other, &left);
        }
        assert!(swapped.contains(" node=1 "));
        // Wrong host for the installed placement refuses.
        assert!(canonical_for(Some(&pl("csi42")), "csi43", VG, POOL, BOOT).is_err());
        assert!(canonical_for(Some(&pl("csi42")), "csi44", VG, POOL, BOOT).is_err());
    }

    #[test]
    fn pair_witness_is_mandatory_and_exact() {
        let p = pl("csi42");
        let l = canonical_for(Some(&p), "csi42", VG, POOL, BOOT).unwrap();
        let good = observed_line(U1, &l).unwrap();
        assert_eq!(witness_binds_for(Some(&p), &wit(&good), U1, &l), Ok(()));
        assert!(witness_binds_for(Some(&p), &None, U1, &l).is_err());
        assert!(witness_binds_for(Some(&p), &wit(&good), U2, &l).is_err());
        // A foreign (legacy or other side) witness never binds.
        let legacy = canonical_for(None, "csi42", VG, POOL, BOOT).unwrap();
        let foreign = observed_line(U1, &legacy).unwrap();
        assert!(witness_binds_for(Some(&p), &wit(&foreign), U1, &l).is_err());
        assert!(witness_binds_for(None, &wit(&good), U1, &legacy).is_err());
    }

    #[test]
    fn single_witness_is_mandatory_and_exact() {
        let l = canonical_for(None, "csi42", VG, POOL, BOOT).unwrap();
        let good = observed_line(U1, &l).unwrap();
        assert_eq!(witness_binds_for(None, &wit(&good), U1, &l), Ok(()));
        // Absent witness (ambiguous lvcreate, lost, or after reboot) refuses
        // with the single-specific error, distinct from the pair error.
        let e = witness_binds_for(None, &None, U1, &l).unwrap_err();
        assert!(e.contains("single create witness missing"), "{e}");
        assert!(
            witness_binds_for(Some(&pl("csi42")), &None, U1, &l)
                .unwrap_err()
                .contains("pair create witness missing")
        );
        // Same name and tag, foreign UUID: the replacement is not bound.
        assert!(witness_binds_for(None, &wit(&good), U2, &l).is_err());
        // A paired witness never binds a single intent.
        let p = pl("csi42");
        let pair = canonical_for(Some(&p), "csi42", VG, POOL, BOOT).unwrap();
        let foreign = observed_line(U1, &pair).unwrap();
        assert!(witness_binds_for(None, &wit(&foreign), U1, &l).is_err());
    }

    #[test]
    fn longest_pair_and_its_witness_fit_the_cap() {
        let (h, r) = (
            format!("csi{}", "1".repeat(16)),
            format!("csi{}", "2".repeat(16)),
        );
        let p = Placement::new(&r, &h, &r).unwrap();
        let l = canonical_for(Some(&p), &r, VG, POOL, BOOT).unwrap();
        assert!(l.len() as u64 + WITNESS_PREFIX <= MAX);
        assert!(observed_line(U1, &l).unwrap().len() as u64 <= MAX);
        assert!(Placement::new(&format!("{h}1"), &format!("{h}1"), &r).is_err());
    }

    const RUN: &str = "0123456789abcdef0123456789abcdef";
    const RUN2: &str = "1123456789abcdef0123456789abcdef";

    fn plr(host: &str, run: &str) -> Placement {
        Placement::with_run(host, "csi42", "csi43", run).unwrap()
    }

    #[test]
    fn run_canonical_is_v4_and_isolated_from_v3() {
        for (host, node) in [("csi42", 0), ("csi43", 1)] {
            let v3 = canonical_for(Some(&pl(host)), host, VG, POOL, BOOT).unwrap();
            let v4 = canonical_for(Some(&plr(host, RUN)), host, VG, POOL, BOOT).unwrap();
            assert_eq!(
                v4,
                v3.replacen(
                    "drbd-csi-intent v3 left=",
                    &format!("drbd-csi-intent v4 run={RUN} left="),
                    1
                )
            );
            assert!(v4.contains(&format!(" node={node} ")));
            let other = canonical_for(Some(&plr(host, RUN2)), host, VG, POOL, BOOT).unwrap();
            assert_ne!(other, v4);
            // Witness embeds the v4 intent; v3, other-run or legacy never bind.
            let p = plr(host, RUN);
            let good = observed_line(U1, &v4).unwrap();
            assert_eq!(witness_binds_for(Some(&p), &wit(&good), U1, &v4), Ok(()));
            assert!(witness_binds_for(Some(&p), &None, U1, &v4).is_err());
            for stale in [&v3, &other] {
                let w = observed_line(U1, stale).unwrap();
                assert!(witness_binds_for(Some(&p), &wit(&w), U1, &v4).is_err());
                assert!(witness_binds_for(Some(&pl(host)), &wit(&good), U1, stale).is_err());
            }
        }
    }

    #[test]
    fn longest_run_pair_and_witness_fit_the_cap() {
        let (h, r) = (
            format!("csi{}", "1".repeat(16)),
            format!("csi{}", "2".repeat(16)),
        );
        let p = Placement::with_run(&r, &h, &r, RUN).unwrap();
        let l = canonical_for(Some(&p), &r, VG, POOL, BOOT).unwrap();
        assert!(l.starts_with("drbd-csi-intent v4 "));
        assert!(l.len() as u64 + WITNESS_PREFIX <= MAX);
        assert!(observed_line(U1, &l).unwrap().len() as u64 <= MAX);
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
