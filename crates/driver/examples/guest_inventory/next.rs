//! `guest_inventory check-next VG_UUID POOL_UUID HOSTNAME`: read-only check,
//! after a reboot and before binding recovery, that the outstanding create
//! commitment still leaves room for the next volume's admission. Lab use in
//! the single-writer, single-intent disposable QEMU fixture only.
//!
//! The guest identity, a changed boot and the exact canonical v2 intent are
//! required, and neither `delete-attempt` nor `binding` may exist. Even if
//! the create is ambiguous (no LV visible, partly or fully allocated), one
//! full outstanding demand (`fixed_size().data_charge_bytes()` data,
//! `META_CHARGE` metadata) is counted as `ReservationId(7)`, regardless of
//! inventory or allocation. This conservatively double counts any space
//! already allocated by `trial`. A distinct `ReservationId(8)` with the same
//! demand models the next volume. One real [`PoolMonitor`] under the create
//! lab policy takes a fresh poll, admits and revalidates 7, admits 8 and
//! revalidates both. The guest, boot and persisted guards are rechecked
//! before success is reported.
//!
//! Nothing is written, released, adopted or created; the observation grants
//! no authority to create. The charges live only in this process.
//!
//! Guards also require no `metadata-plan` or `metadata-attempt` and pin the
//! boot and exact intent bytes read at start.
//!
//! `guest_inventory monitor-next VG_UUID POOL_UUID HOSTNAME SAMPLES` repeats
//! the check periodically with the timing of `monitor-pool`: guards before
//! and after every poll, 7 admitted once (retried only after the next poll)
//! then revalidated and never released, and 8 probed only when 7 fits and
//! released right after both revalidate. Any pressure makes the exit nonzero
//! even after recovery; any other failure stops immediately.
//!
//! Every path here (`check-next`, `monitor-next` and both paired monitors)
//! also runs one invocation-local [`kernel::NextGuard`] immediately before
//! and after each poll (pinning target identity and kernel totals, and
//! requiring both reads to carry exactly that poll's `lvs` totals):
//! a read-only kernel pool veto that resolves the unique `-tpool` UUID by a
//! bounded `/sys/block/dm-N` scan, since a linear `csilab-pool` alias may
//! sit over a hidden `csilab-pool-tpool` while a thin is active, and then
//! requires kernel-reported free space for both charges (twice `LV_BYTES`
//! and twice `META_CHARGE`) plus the policy reserves once. A healthy pool
//! short of that is a terminal kernel veto like a full pool: no sample line
//! and no admission. It only refuses and never relaxes `lvs`.

use crate::create::{META_CHARGE, Mono, POLICY, check_guest, fixed_size};
use crate::intent::{
    BINDING, CREATE_OBSERVED, DELETE_ATTEMPT, INTENT, METADATA_PLAN, Witness, absent,
    check_persisted, pin_witness, read_private, witness_binds_for,
};
use crate::monitor::kernel;
use crate::monitor::{MAX_SAMPLES, parse_samples};
use drbd_csi::lvs::PoolIdentity;
use drbd_csi::poll::monitor::{PoolMonitor, Tick};
use drbd_csi::poll::process::LvsRunner;
use drbd_csi::poll::{Clock, PoolPoller, Runner};
use drbd_csi::pool::status::PoolStatus;
use drbd_csi::pool::{Demand, Millis, Refusal, ReservationId};
use std::fmt;
use std::time::{Duration, Instant};

/// The outstanding create commitment from the persisted intent.
pub const OUTSTANDING: ReservationId = ReservationId(7);
/// The hypothetical next volume.
pub const NEXT: ReservationId = ReservationId(8);
pub const INTERVAL: Millis = 1_000;
pub const POLL_TIMEOUT: Millis = 5_000;

#[derive(Debug, PartialEq)]
pub enum CheckError {
    /// The fresh poll failed or no fresh sample was taken.
    Poll(String),
    /// The outstanding create commitment itself does not fit or no longer holds.
    Outstanding(Refusal),
    /// The outstanding commitment holds but the next volume does not fit.
    Next(Refusal),
}

fn kind(r: &Refusal) -> String {
    match r {
        Refusal::InsufficientData => "insufficient data".into(),
        Refusal::InsufficientMeta => "insufficient metadata".into(),
        other => format!("{other:?}"),
    }
}

impl fmt::Display for CheckError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CheckError::Poll(e) => write!(f, "poll: {e}"),
            CheckError::Outstanding(r) => write!(f, "outstanding create: {}", kind(r)),
            CheckError::Next(r) => write!(f, "next volume: {}", kind(r)),
        }
    }
}

/// Admit and revalidate both charges against the monitor's current sample.
pub fn hold_both<R: Runner, C: Clock>(
    m: &mut PoolMonitor<'_, R, C>,
    demand: Demand,
) -> Result<(), CheckError> {
    m.admit(OUTSTANDING, demand)
        .map_err(CheckError::Outstanding)?;
    m.revalidate(OUTSTANDING, demand)
        .map_err(CheckError::Outstanding)?;
    m.admit(NEXT, demand).map_err(CheckError::Next)?;
    m.revalidate(OUTSTANDING, demand)
        .map_err(CheckError::Outstanding)?;
    m.revalidate(NEXT, demand).map_err(CheckError::Next)
}

/// Kernel veto immediately before and after one fresh poll, then
/// [`hold_both`]. Any non-poll tick or kernel failure is an error and no
/// charge is admitted.
pub fn check<R: Runner, C: Clock>(
    m: &mut PoolMonitor<'_, R, C>,
    demand: Demand,
    mut kernel: impl FnMut() -> Result<PoolStatus, String>,
) -> Result<(), CheckError> {
    let veto = |e: String| CheckError::Poll(format!("kernel: {e}"));
    // One bounded sample from immediately before the first kernel read.
    let start = m.sample_start().map_err(CheckError::Outstanding)?;
    let before = kernel().map_err(veto)?;
    m.check_sample_age(start).map_err(CheckError::Outstanding)?;
    let o = match m.tick() {
        Tick::Polled(Ok(o)) => o,
        Tick::Polled(Err(e)) => return Err(CheckError::Poll(format!("failed: {e:?}"))),
        t => return Err(CheckError::Poll(format!("unexpected tick: {t:?}"))),
    };
    let after = kernel().map_err(veto)?;
    agree(&before, &after, o.data_total, o.meta_total).map_err(veto)?;
    m.check_sample_age(start).map_err(CheckError::Outstanding)?;
    hold_both(m, demand)?;
    // A late result is unusable. Both charges stay held until the
    // one-shot monitor is dropped, as on other terminal errors.
    m.check_sample_age(start).map_err(CheckError::Outstanding)
}

pub const GEOMETRY_MISMATCH: &str = "kernel and lvs pool totals differ";

/// Both kernel reads bracketing one poll must report exactly that poll's
/// `data_total` and `meta_total`. Used counts are not compared (rounding
/// differs between the sources).
fn agree(before: &PoolStatus, after: &PoolStatus, data: u64, meta: u64) -> Result<(), String> {
    for s in [before, after] {
        if s.data_total != data || s.meta_total != meta {
            return Err(GEOMETRY_MISMATCH.into());
        }
    }
    Ok(())
}

/// Current boot and exact intent bytes, after the guest, persisted-intent and
/// marker checks. Any lookup uncertainty on a marker (including a dangling
/// symlink) counts as present and refuses.
fn guards(vg_uuid: &str, pool_uuid: &str, host: &str) -> Result<(String, String), String> {
    let boot = check_guest(vg_uuid, pool_uuid, host)?;
    check_persisted(host, vg_uuid, pool_uuid, &boot)?;
    // Pin the bytes we actually validated, even if a record changed
    // between check_persisted and this read.
    let original = crate::create::saved_line("/root/lifecycle/boot")?;
    let intent = read_private(INTENT)?;
    if boot == original || intent != crate::intent::canonical(host, vg_uuid, pool_uuid, &original)?
    {
        return Err("persisted intent changed".into());
    }
    absent(DELETE_ATTEMPT)?;
    absent(BINDING)?;
    absent(METADATA_PLAN)?;
    absent(crate::initialize::ATTEMPT)?;
    Ok((boot, intent))
}

/// Guards equal to the pinned boot and intent bytes.
fn pinned(
    vg_uuid: &str,
    pool_uuid: &str,
    host: &str,
    pin: &(String, String),
) -> Result<(), String> {
    let now = guards(vg_uuid, pool_uuid, host)?;
    if now.0 != pin.0 {
        return Err("boot changed".into());
    }
    if now.1 != pin.1 {
        return Err("persisted intent changed".into());
    }
    Ok(())
}

fn identity<'a>(vg_uuid: &'a str, pool_uuid: &'a str) -> Result<PoolIdentity<'a>, String> {
    let id = PoolIdentity {
        vg_name: "csilab",
        vg_uuid,
        lv_name: "pool",
        lv_uuid: pool_uuid,
    };
    id.validate().map_err(|_| "invalid identity")?;
    Ok(id)
}

fn fixed_demand() -> Result<Demand, String> {
    Ok(Demand {
        data: fixed_size()?.data_charge_bytes(),
        meta: META_CHARGE,
    })
}

pub fn check_next(vg_uuid: &str, pool_uuid: &str, host: &str) -> Result<(), String> {
    let id = identity(vg_uuid, pool_uuid)?;
    let pin = guards(vg_uuid, pool_uuid, host)?;
    let demand = fixed_demand()?;
    let start = Instant::now();
    let poller = PoolPoller::new(id, LvsRunner, Mono(start), POLL_TIMEOUT).map_err(|_| "poller")?;
    let mut m = PoolMonitor::new(poller, POLICY, INTERVAL).map_err(|_| "monitor")?;
    let mut g = kernel::NextGuard::default();
    check(&mut m, demand, || g.status(vg_uuid, pool_uuid)).map_err(|e| e.to_string())?;
    pinned(vg_uuid, pool_uuid, host, &pin)?;
    // Both charges are dropped with the monitor; nothing is released early.
    drop(m);
    Ok(())
}

/// Run exactly `samples` due polls holding the outstanding charge 7 and
/// probing a hypothetical 8 on each. Returns whether any pressure was seen.
///
/// `guard` runs immediately before and after every poll; a failure after the
/// poll emits no line for that sample. 7 is admitted once (retried only after
/// the next poll if refused) and then revalidated; it is never released. 8 is
/// probed only when 7 fits and released right after both revalidate.
///
/// `kernel` runs right after `guard` on both sides of every poll; both of
/// its statuses must carry exactly that poll's totals before admission,
/// revalidation or output.
#[allow(clippy::too_many_arguments)]
pub fn run<R: Runner, C: Clock>(
    m: &mut PoolMonitor<'_, R, C>,
    samples: u32,
    demand: Demand,
    mut guard: impl FnMut() -> Result<(), String>,
    mut kernel: impl FnMut() -> Result<PoolStatus, String>,
    mut now: impl FnMut() -> Millis,
    mut sleep: impl FnMut(Millis),
    mut out: impl FnMut(String),
) -> Result<bool, String> {
    if samples == 0 || samples > MAX_SAMPLES {
        return Err("invalid sample count".into());
    }
    let mut held = false;
    let mut pressure = false;
    for i in 1..=samples {
        if i > 1 {
            let due = m.next_due().ok_or("monitor halted")?;
            let t = now();
            if t < due {
                sleep(due - t);
            }
        }
        // One bounded sample: clock read immediately before the first guard;
        // guards, kernel reads, `lvs`, admission and the final check must fall
        // within `policy.max_age` of it (inclusive).
        let age = |m: &mut PoolMonitor<'_, R, C>, start| {
            m.check_sample_age(start)
                .map_err(|e| format!("outstanding create: {e:?}"))
        };
        let start = m
            .sample_start()
            .map_err(|e| format!("outstanding create: {e:?}"))?;
        guard()?;
        let before = kernel()?;
        // A slow first guard or kernel read means no poll.
        age(m, start)?;
        let o = match m.tick() {
            Tick::Polled(Ok(o)) => o,
            Tick::Polled(Err(e)) => return Err(format!("poll failed: {e:?}")),
            t => return Err(format!("unexpected tick: {t:?}")),
        };
        guard()?;
        let after = kernel()?;
        agree(&before, &after, o.data_total, o.meta_total)?;
        age(m, start)?;
        let r = if held {
            m.revalidate(OUTSTANDING, demand)
        } else {
            m.admit(OUTSTANDING, demand)
        };
        let status = match r {
            Ok(()) => {
                held = true;
                probe_next(m, demand)?
            }
            Err(Refusal::InsufficientData) => "OutstandingData",
            Err(Refusal::InsufficientMeta) => "OutstandingMeta",
            Err(e) => return Err(format!("outstanding create: {e:?}")),
        };
        // probe_next has released the hypothetical charge. The
        // outstanding charge remains held even on a late result.
        age(m, start)?;
        if status != "NextAdmissible" {
            pressure = true;
        }
        out(format!(
            "sample {i} data_total={} data_used={} meta_total={} meta_used={} {status}",
            o.data_total, o.data_used, o.meta_total, o.meta_used
        ));
    }
    Ok(pressure)
}

/// With 7 held on the current sample: admit 8, revalidate both, release 8.
fn probe_next<R: Runner, C: Clock>(
    m: &mut PoolMonitor<'_, R, C>,
    demand: Demand,
) -> Result<&'static str, String> {
    match m.admit(NEXT, demand) {
        Ok(()) => {}
        Err(Refusal::InsufficientData) => return Ok("NextData"),
        Err(Refusal::InsufficientMeta) => return Ok("NextMeta"),
        Err(e) => return Err(format!("next volume: {e:?}")),
    }
    let both = m
        .revalidate(OUTSTANDING, demand)
        .map_err(|e| format!("outstanding create after next: {e:?}"))
        .and_then(|()| {
            m.revalidate(NEXT, demand)
                .map_err(|e| format!("next volume revalidation: {e:?}"))
        });
    // Never leave the hypothetical charge behind, even on the abort path.
    let released = m.release(NEXT);
    both?;
    if !released {
        return Err("next volume release failed".into());
    }
    Ok("NextAdmissible")
}

pub fn monitor_next(
    vg_uuid: &str,
    pool_uuid: &str,
    host: &str,
    samples: &str,
) -> Result<bool, String> {
    // The single (v2) observer never runs inside a paired process.
    if crate::placement::installed().is_some() {
        return Err("monitor-next refuses an installed pair placement".into());
    }
    let samples = parse_samples(samples)?;
    let id = identity(vg_uuid, pool_uuid)?;
    let pin = guards(vg_uuid, pool_uuid, host)?;
    monitor_common(id, samples, || pinned(vg_uuid, pool_uuid, host, &pin))
}

/// Shared real path: fixed demand, real poller and monitor, `monitor-pool`
/// timing, printed lines. The outstanding charge is dropped with the
/// monitor, never released.
///
/// One invocation-local [`kernel::NextGuard`] runs after `guard` on both
/// sides of every poll, so kernel uncertainty, drift, shortfall or totals
/// differing from the poll stop before any line.
fn monitor_common(
    id: PoolIdentity<'_>,
    samples: u32,
    guard: impl FnMut() -> Result<(), String>,
) -> Result<bool, String> {
    let (vg_uuid, pool_uuid) = (id.vg_uuid, id.lv_uuid);
    let mut g = kernel::NextGuard::default();
    let kernel = move || g.status(vg_uuid, pool_uuid);
    let demand = fixed_demand()?;
    let start = Instant::now();
    let poller = PoolPoller::new(id, LvsRunner, Mono(start), POLL_TIMEOUT).map_err(|_| "poller")?;
    let mut m = PoolMonitor::new(poller, POLICY, INTERVAL).map_err(|_| "monitor")?;
    let mut clock = Mono(start);
    run(
        &mut m,
        samples,
        demand,
        guard,
        kernel,
        || clock.now(),
        |ms| std::thread::sleep(Duration::from_millis(ms)),
        |line| println!("{line}"),
    )
}

/// Pure paired recheck: a pair placement, unchanged boot and intent bytes,
/// a canonical v3 or v4 intent, the exact pinned witness (inode and metadata
/// included) and that witness binding `lv_uuid` to the pinned intent.
fn pair_check(
    placement: Option<&crate::placement::Placement>,
    pin: &(String, String),
    pinned_w: &Option<Witness>,
    now: &(String, String),
    now_w: &Option<Witness>,
    lv_uuid: &str,
) -> Result<(), String> {
    pair_intent(placement, pin, now)?;
    if now_w != pinned_w {
        return Err("create witness changed".into());
    }
    witness_binds_for(placement, pinned_w, lv_uuid, &pin.1)
}

/// Shared paired part: a pair placement, unchanged boot and intent bytes and
/// a canonical v3 or v4 intent for exactly that ordered placement.
fn pair_intent(
    placement: Option<&crate::placement::Placement>,
    pin: &(String, String),
    now: &(String, String),
) -> Result<(), String> {
    let pair = placement.ok_or("pair placement not installed")?;
    if now.0 != pin.0 {
        return Err("boot changed".into());
    }
    if now.1 != pin.1 {
        return Err("persisted intent changed".into());
    }
    let version = match pair.run() {
        Some(run) => format!("v4 run={run}"),
        None => "v3".to_owned(),
    };
    if pair.run().is_none() && !pin.1.starts_with("drbd-csi-intent v3 ") {
        return Err("persisted intent is not v3".into());
    }
    let prefix = format!(
        "drbd-csi-intent {version} left={} right={} host={} ",
        pair.left(),
        pair.right(),
        pair.host()
    );
    if !pin.1.starts_with(&prefix) {
        return Err("pair placement changed".into());
    }
    Ok(())
}

/// Pure pending recheck: [`pair_intent`], then `witness_absent` (the result
/// of `absent(CREATE_OBSERVED)`, where any entry, even dangling or
/// malformed, is present).
fn pending_check(
    placement: Option<&crate::placement::Placement>,
    pin: &(String, String),
    now: &(String, String),
    witness_absent: Result<(), String>,
) -> Result<(), String> {
    pair_intent(placement, pin, now)?;
    witness_absent.map_err(|_| "create witness present".to_string())
}

/// `monitor-pending-pair`: [`monitor_next`] for a paired guest whose v3
/// create stopped without any create witness (for example before dispatch).
/// The full outstanding charge is counted whether or not an LV exists.
/// Read-only; the witnessed `monitor-next-pair` path is separate.
pub fn monitor_pending_pair(
    vg_uuid: &str,
    pool_uuid: &str,
    host: &str,
    samples: &str,
) -> Result<bool, String> {
    let placement = crate::placement::installed();
    if placement.is_none() {
        return Err("pair placement not installed".into());
    }
    let samples = parse_samples(samples)?;
    let id = identity(vg_uuid, pool_uuid)?;
    let pin = guards(vg_uuid, pool_uuid, host)?;
    pending_check(placement, &pin, &pin, absent(CREATE_OBSERVED))?;
    monitor_common(id, samples, || {
        let now = guards(vg_uuid, pool_uuid, host)?;
        pending_check(placement, &pin, &now, absent(CREATE_OBSERVED))
    })
}

/// `monitor-next-pair`: [`monitor_next`] for a paired guest after the
/// placement is installed, additionally pinning the mandatory v3 create
/// witness for the independently supplied `lv_uuid`. Read-only.
pub fn monitor_next_pair(
    vg_uuid: &str,
    pool_uuid: &str,
    host: &str,
    lv_uuid: &str,
    samples: &str,
) -> Result<bool, String> {
    let placement = crate::placement::installed();
    if placement.is_none() {
        return Err("pair placement not installed".into());
    }
    let samples = parse_samples(samples)?;
    let id = identity(vg_uuid, pool_uuid)?;
    let pin = guards(vg_uuid, pool_uuid, host)?;
    PoolIdentity {
        lv_name: "trial",
        lv_uuid,
        ..id
    }
    .validate()
    .map_err(|_| "invalid trial identity")?;
    let w = pin_witness()?;
    pair_check(placement, &pin, &w, &pin, &w, lv_uuid)?;
    monitor_common(id, samples, || {
        let now = guards(vg_uuid, pool_uuid, host)?;
        let now_w = pin_witness()?;
        pair_check(placement, &pin, &w, &now, &now_w, lv_uuid)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use drbd_csi::poll::{ReportBuf, RunError};
    use std::cell::{Cell, RefCell};
    use std::collections::VecDeque;
    use std::rc::Rc;

    const VU: &str = "aaaaaa-bbbb-cccc-dddd-eeee-ffff-gggggg";
    const LU: &str = "AAAAAA-BBBB-CCCC-DDDD-EEEE-FFFF-GGGGGG";
    const TID: PoolIdentity<'static> = PoolIdentity {
        vg_name: "csilab",
        vg_uuid: VU,
        lv_name: "pool",
        lv_uuid: LU,
    };
    const MIB: u64 = 1 << 20;
    const D: Demand = Demand {
        data: 128 * MIB,
        meta: META_CHARGE,
    };

    #[derive(Clone, Default)]
    struct Clk(Rc<Cell<Millis>>);
    impl Clock for Clk {
        fn now(&mut self) -> Millis {
            self.0.get()
        }
    }

    type Script = Rc<RefCell<VecDeque<Result<Vec<u8>, RunError>>>>;

    struct Fake(Script, Clk);
    impl Runner for Fake {
        fn run(
            &mut self,
            _: &[&str],
            _: &[(&str, &str)],
            stdout: &mut ReportBuf,
            _: Millis,
        ) -> Result<usize, RunError> {
            let c = &self.1.0;
            c.set(c.get() + 10);
            let out = self.0.borrow_mut().pop_front().expect("scripted")?;
            stdout[..out.len()].copy_from_slice(&out);
            Ok(out.len())
        }
    }

    fn report(
        data_mib: u64,
        data_pct: &str,
        meta_mib: u64,
        meta_pct: &str,
    ) -> Result<Vec<u8>, RunError> {
        Ok(serde_json::json!({"report": [{"lv": [{
            "vg_name": "csilab", "vg_uuid": VU, "lv_name": "pool", "lv_uuid": LU,
            "lv_attr": "twi-aotz--",
            "lv_size": (data_mib * MIB).to_string(),
            "lv_metadata_size": (meta_mib * MIB).to_string(),
            "data_percent": data_pct, "metadata_percent": meta_pct
        }]}]})
        .to_string()
        .into_bytes())
    }

    fn rig(outs: Vec<Result<Vec<u8>, RunError>>) -> (PoolMonitor<'static, Fake, Clk>, Clk, Script) {
        let clk = Clk::default();
        let script: Script = Rc::new(RefCell::new(outs.into()));
        let p = PoolPoller::new(
            TID,
            Fake(script.clone(), clk.clone()),
            clk.clone(),
            POLL_TIMEOUT,
        )
        .unwrap();
        (PoolMonitor::new(p, POLICY, INTERVAL).unwrap(), clk, script)
    }

    fn status(data: u64, meta: u64) -> PoolStatus {
        PoolStatus {
            transaction_id: 0,
            meta_used: 0,
            meta_total: meta,
            data_used: 0,
            data_total: data,
            metadata_low_water_mark: 0,
        }
    }

    /// Test-only kernel stand-in for the lvs-only tests: each pre-poll call
    /// peeks the next scripted lvs report from this [`rig`] and returns
    /// its exact totals; the post-poll call repeats them. The agreement
    /// check itself still runs.
    fn mirror(input: &Script) -> impl FnMut() -> Result<PoolStatus, String> {
        let script = input.clone();
        let mut n = 0u32;
        let mut last = (0, 0);
        move || {
            n += 1;
            if n % 2 == 1 {
                last = script
                    .borrow()
                    .front()
                    .and_then(|r| r.as_ref().ok())
                    .map(|b| {
                        let v: serde_json::Value = serde_json::from_slice(b).unwrap();
                        let lv = &v["report"][0]["lv"][0];
                        let n = |k: &str| lv[k].as_str().unwrap().parse::<u64>().unwrap();
                        (n("lv_size"), n("lv_metadata_size"))
                    })
                    .unwrap_or((0, 0));
            }
            Ok(status(last.0, last.1))
        }
    }

    #[test]
    fn agreement_requires_exact_totals_on_both_reads() {
        let ok = status(1024 * MIB, 8 * MIB);
        assert_eq!(agree(&ok, &ok, 1024 * MIB, 8 * MIB), Ok(()));
        for bad in [
            status(1024 * MIB + 1, 8 * MIB),
            status(1024 * MIB, 16 * MIB),
        ] {
            for (a, b) in [(&bad, &ok), (&ok, &bad)] {
                assert_eq!(
                    agree(a, b, 1024 * MIB, 8 * MIB),
                    Err(GEOMETRY_MISMATCH.into())
                );
            }
        }
    }

    fn one(out: Result<Vec<u8>, RunError>) -> Result<(), CheckError> {
        let (mut m, _, script) = rig(vec![out]);
        let r = check(&mut m, D, mirror(&script));
        assert!(script.borrow().is_empty());
        r
    }

    #[test]
    fn both_fit() {
        // Data: 921.6 - 64 >= 256 MiB. Meta: 7.92 - 3 >= 2 MiB.
        assert_eq!(one(report(1024, "10.00", 8, "1.00")), Ok(()));
    }

    #[test]
    fn data_boundary_only_outstanding_fits() {
        // 230.4 - 64 = 166.4 MiB: one 128 MiB charge, not two. No LV need
        // be visible; the outstanding charge is counted regardless.
        assert_eq!(
            one(report(256, "10.00", 8, "1.00")),
            Err(CheckError::Next(Refusal::InsufficientData))
        );
    }

    #[test]
    fn meta_boundary_only_outstanding_fits() {
        // 4.95 - 3 = 1.95 MiB: one 1 MiB charge, not two.
        assert_eq!(
            one(report(1024, "10.00", 5, "1.00")),
            Err(CheckError::Next(Refusal::InsufficientMeta))
        );
    }

    #[test]
    fn outstanding_fails_first() {
        assert_eq!(
            one(report(256, "60.00", 8, "1.00")),
            Err(CheckError::Outstanding(Refusal::InsufficientData))
        );
        assert_eq!(
            one(report(1024, "10.00", 4, "1.00")),
            Err(CheckError::Outstanding(Refusal::InsufficientMeta))
        );
    }

    #[test]
    fn failed_poll_refuses() {
        let r = one(Err(RunError::NonZero));
        assert!(matches!(r, Err(CheckError::Poll(_))), "{r:?}");
    }

    #[test]
    fn no_fresh_poll_refuses() {
        let (mut m, _, script) = rig(vec![report(1024, "10.00", 8, "1.00")]);
        assert!(matches!(m.tick(), Tick::Polled(Ok(_))));
        // Not due again: the tick is not a fresh poll.
        let r = check(&mut m, D, mirror(&script));
        assert!(matches!(r, Err(CheckError::Poll(_))), "{r:?}");
        assert!(script.borrow().is_empty());
    }

    #[test]
    fn stale_sample_refuses_outstanding() {
        let (mut m, clk, _) = rig(vec![report(1024, "10.00", 8, "1.00")]);
        assert!(matches!(m.tick(), Tick::Polled(Ok(_))));
        clk.0.set(clk.0.get() + POLICY.max_age + 1);
        let r = hold_both(&mut m, D);
        assert!(matches!(r, Err(CheckError::Outstanding(_))), "{r:?}");
        assert!(!matches!(
            r,
            Err(CheckError::Outstanding(
                Refusal::InsufficientData | Refusal::InsufficientMeta
            ))
        ));
    }

    fn both() -> Result<Vec<u8>, RunError> {
        report(1024, "10.00", 8, "1.00")
    }
    fn next_data() -> Result<Vec<u8>, RunError> {
        report(256, "10.00", 8, "1.00")
    }
    fn next_meta() -> Result<Vec<u8>, RunError> {
        report(1024, "10.00", 5, "1.00")
    }
    fn out_data() -> Result<Vec<u8>, RunError> {
        report(256, "60.00", 8, "1.00")
    }
    fn out_meta() -> Result<Vec<u8>, RunError> {
        report(1024, "10.00", 4, "1.00")
    }

    /// Runs `run` with a guard that fails on call `fail_at` (1-based) and
    /// may advance the clock by `skew` on that call instead. Returns the
    /// result, lines and number of guard calls.
    fn go_with(
        m: &mut PoolMonitor<'static, Fake, Clk>,
        clk: &Clk,
        script: &Script,
        n: u32,
        fail_at: Option<u32>,
        skew: Option<(u32, Millis)>,
    ) -> (Result<bool, String>, Vec<String>, u32) {
        let mut lines = Vec::new();
        let calls = Cell::new(0);
        let (c0, c1, c2) = (clk.0.clone(), clk.0.clone(), clk.0.clone());
        let res = run(
            m,
            n,
            D,
            || {
                calls.set(calls.get() + 1);
                if let Some((at, ms)) = skew {
                    if calls.get() == at {
                        c0.set(c0.get() + ms);
                    }
                }
                if fail_at == Some(calls.get()) {
                    Err("persisted intent changed".into())
                } else {
                    Ok(())
                }
            },
            mirror(script),
            || c1.get(),
            |ms| c2.set(c2.get() + ms),
            |l| lines.push(l),
        );
        (res, lines, calls.get())
    }

    fn statuses(lines: &[String]) -> Vec<&str> {
        lines
            .iter()
            .map(|l| l.rsplit(' ').next().unwrap())
            .collect()
    }

    #[test]
    fn transitions_across_both_charges_and_recovery() {
        let (mut m, clk, script) = rig(vec![
            both(),
            next_data(),
            next_meta(),
            out_data(),
            out_meta(),
            both(),
            next_data(),
        ]);
        let (res, lines, calls) = go_with(&mut m, &clk, &script, 7, None, None);
        assert_eq!(res, Ok(true), "pressure is sticky after recovery");
        assert_eq!(
            statuses(&lines),
            [
                "NextAdmissible",
                "NextData",
                "NextMeta",
                "OutstandingData",
                "OutstandingMeta",
                "NextAdmissible",
                "NextData"
            ]
        );
        assert!(lines[0].starts_with("sample 1 data_total=1073741824 "));
        assert!(lines[6].starts_with("sample 7 data_total=268435456 "));
        assert_eq!(calls, 14, "guards at both boundaries of every poll");
        assert!(script.borrow().is_empty());
        // 7 still held exactly once (the last sample fit one copy, not two);
        // no hypothetical 8 left behind.
        assert_eq!(m.admit(OUTSTANDING, D), Err(Refusal::DuplicateReservation));
        assert!(!m.release(NEXT));
        assert_eq!(m.admit(NEXT, D), Err(Refusal::InsufficientData));
        assert!(m.release(OUTSTANDING));
        assert!(!m.release(OUTSTANDING));
    }

    #[test]
    fn refused_outstanding_admitted_on_later_poll_only() {
        let (mut m, clk, script) = rig(vec![out_data(), out_meta(), next_data(), both()]);
        let (res, lines, _) = go_with(&mut m, &clk, &script, 4, None, None);
        assert_eq!(res, Ok(true));
        assert_eq!(
            statuses(&lines),
            [
                "OutstandingData",
                "OutstandingMeta",
                "NextData",
                "NextAdmissible"
            ]
        );
        assert_eq!(m.admit(OUTSTANDING, D), Err(Refusal::DuplicateReservation));
        assert!(!m.release(NEXT));
    }

    #[test]
    fn steady_headroom_succeeds_on_schedule() {
        let (mut m, clk, script) = rig(vec![both(), both(), both()]);
        let (res, lines, _) = go_with(&mut m, &clk, &script, 3, None, None);
        assert_eq!(res, Ok(false));
        assert_eq!(statuses(&lines), ["NextAdmissible"; 3]);
        assert_eq!(m.next_due(), Some(3_030));
        assert!(!m.release(NEXT));
    }

    #[test]
    fn end_guard_drift_stops_before_output_and_charge() {
        let (mut m, clk, script) = rig(vec![both(), both()]);
        let (res, lines, calls) = go_with(&mut m, &clk, &script, 2, Some(2), None);
        assert_eq!(res, Err("persisted intent changed".into()));
        assert!(lines.is_empty());
        assert_eq!(calls, 2);
        assert_eq!(script.borrow().len(), 1, "no further poll");
        // Nothing was admitted for the failed sample.
        assert_eq!(m.admit(OUTSTANDING, D), Ok(()));
    }

    #[test]
    fn start_guard_drift_stops_before_poll() {
        let (mut m, clk, script) = rig(vec![both(), both()]);
        let (res, lines, _) = go_with(&mut m, &clk, &script, 2, Some(3), None);
        assert!(res.is_err());
        assert_eq!(lines.len(), 1);
        assert_eq!(script.borrow().len(), 1);
    }

    #[test]
    fn poll_error_stops_before_output() {
        let (mut m, clk, script) = rig(vec![both(), Err(RunError::NonZero), both()]);
        let (res, lines, calls) = go_with(&mut m, &clk, &script, 3, None, None);
        assert_eq!(res, Err("poll failed: Run(NonZero)".into()));
        assert_eq!(lines.len(), 1);
        assert_eq!(calls, 3);
        assert_eq!(script.borrow().len(), 1);
    }

    #[test]
    fn both_kernel_guards_share_one_budget() {
        for (pre, post, passes) in [(5001, 0, false), (3000, 1990, true), (3000, 1991, false)] {
            let (mut m, clk, script) = rig(vec![both()]);
            let mut k = mirror(&script);
            let mut delays = [pre, post].into_iter();
            let result = check(&mut m, D, || {
                clk.0.set(clk.0.get() + delays.next().unwrap());
                k()
            });
            assert_eq!(result.is_ok(), passes);
            assert_eq!(script.borrow().len(), usize::from(pre > POLICY.max_age));
            assert_eq!(m.release(OUTSTANDING), passes);
            assert_eq!(m.release(NEXT), passes);

            for prior in 0..=1 {
                let (mut m, clk, script) = rig(vec![both(), both(), both()]);
                let mut lines = vec![];
                let mut k = mirror(&script);
                let mut delays = std::iter::repeat_n(0, 2 * prior).chain([pre, post]);
                let result = run(
                    &mut m,
                    (prior + 1) as u32,
                    D,
                    || Ok(()),
                    || {
                        clk.0.set(clk.0.get() + delays.next().unwrap());
                        k()
                    },
                    || clk.0.get(),
                    |ms| clk.0.set(clk.0.get() + ms),
                    |l| lines.push(l),
                );
                assert_eq!(result.is_ok(), passes);
                assert_eq!(lines.len(), prior + usize::from(passes));
                assert_eq!(
                    script.borrow().len(),
                    3 - prior - usize::from(pre <= POLICY.max_age)
                );
                assert_eq!(m.release(OUTSTANDING), prior > 0 || passes);
                assert!(!m.release(NEXT));
            }
        }
    }

    #[test]
    fn stale_clock_aborts_not_pressure() {
        let (mut m, clk, script) = rig(vec![both()]);
        let (res, lines, _) = go_with(
            &mut m,
            &clk,
            &script,
            1,
            None,
            Some((2, POLICY.max_age + 1)),
        );
        let e = res.unwrap_err();
        assert!(e.starts_with("outstanding create: "), "{e}");
        assert!(lines.is_empty());
    }

    #[test]
    fn early_wakeup_is_an_error() {
        let (mut m, clk, script) = rig(vec![both(), both()]);
        let c = clk.0.clone();
        let res = run(
            &mut m,
            2,
            D,
            || Ok(()),
            mirror(&script),
            || c.get(),
            |_| {},
            |_| {},
        );
        assert_eq!(res, Err("unexpected tick: Idle".into()));
        assert_eq!(script.borrow().len(), 1);
        let (mut m, clk, script) = rig(vec![]);
        assert!(go_with(&mut m, &clk, &script, 0, None, None).0.is_err());
        assert!(go_with(&mut m, &clk, &script, 61, None, None).0.is_err());
    }

    mod pair {
        use super::*;
        use crate::intent::{canonical_for, observed_line, test_witness};
        use crate::placement::Placement;

        const BOOT: &str = "0123abcd-0123-4567-89ab-0123456789ab";
        const NEWBOOT: &str = "fedcba98-0123-4567-89ab-0123456789ab";
        const LV: &str = "HHHHHH-BBBB-CCCC-DDDD-EEEE-FFFF-GGGGGG";
        const OTHER: &str = "IIIIII-BBBB-CCCC-DDDD-EEEE-FFFF-GGGGGG";

        fn fx() -> (Placement, (String, String), Option<Witness>) {
            let p = Placement::new("csi42", "csi42", "csi43").unwrap();
            let intent = canonical_for(Some(&p), "csi42", VU, LU, BOOT).unwrap();
            let w = Some(test_witness(&observed_line(LV, &intent).unwrap(), 9));
            (p, (NEWBOOT.into(), intent), w)
        }

        #[test]
        fn run_is_pinned_before_paired_polls() {
            let (legacy, old, _) = fx();
            let make = |run: &str| Placement::with_run("csi42", "csi42", "csi43", run).unwrap();
            let p = make("0123456789abcdef0123456789abcdef");
            let other = make("1123456789abcdef0123456789abcdef");
            let line = canonical_for(Some(&p), p.host(), VU, LU, BOOT).unwrap();
            let w = Some(test_witness(&observed_line(LV, &line).unwrap(), 9));
            let pin = (NEWBOOT.into(), line);
            pair_check(Some(&p), &pin, &w, &pin, &w, LV).unwrap();
            assert!(pair_intent(Some(&p), &old, &old).is_err());
            for wrong in [&legacy, &other] {
                assert!(pair_check(Some(wrong), &pin, &w, &pin, &w, LV).is_err());
                assert!(pair_intent(Some(wrong), &pin, &pin).is_err());
            }
        }

        #[test]
        fn exact_witness_binds() {
            let (p, pin, w) = fx();
            assert_eq!(pair_check(Some(&p), &pin, &w, &pin, &w, LV), Ok(()));
        }

        #[test]
        fn refusals() {
            let (p, pin, w) = fx();
            let chk = |pl: Option<&Placement>, now: &(String, String), nw: &Option<Witness>, lv| {
                pair_check(pl, &pin, &w, now, nw, lv)
            };
            assert!(chk(None, &pin, &w, LV).is_err(), "no placement");
            assert!(chk(Some(&p), &pin, &None, LV).is_err(), "witness removed");
            assert!(chk(Some(&p), &pin, &w, OTHER).is_err(), "wrong LV uuid");
            // Same bytes, replaced inode.
            let body = observed_line(LV, &pin.1).unwrap();
            let replaced = Some(test_witness(&body, 10));
            assert_eq!(
                chk(Some(&p), &pin, &replaced, LV),
                Err("create witness changed".into())
            );
            let boot = (BOOT.to_owned(), pin.1.clone());
            assert_eq!(chk(Some(&p), &boot, &w, LV), Err("boot changed".into()));
            let changed = (pin.0.clone(), pin.1.replace("csi42", "csi44"));
            assert!(chk(Some(&p), &changed, &w, LV).is_err());
            // Missing witness at pin time.
            assert_eq!(
                pair_check(Some(&p), &pin, &None, &pin, &None, LV),
                Err("pair create witness missing".into())
            );
            // Swapped placement: witness of the right-side intent.
            let swapped = Placement::new("csi42", "csi43", "csi42").unwrap();
            assert!(pair_check(Some(&swapped), &pin, &w, &pin, &w, LV).is_err());
            // v2 intent with a matching v2 witness is refused.
            let v2 = canonical_for(None, "csi42", VU, LU, BOOT).unwrap();
            let v2pin = (NEWBOOT.to_owned(), v2.clone());
            let v2w = Some(test_witness(&observed_line(LV, &v2).unwrap(), 9));
            assert_eq!(
                pair_check(Some(&p), &v2pin, &v2w, &v2pin, &v2w, LV),
                Err("persisted intent is not v3".into())
            );
        }

        #[test]
        fn late_witness_replacement_stops_before_output() {
            let (p, pin, w) = fx();
            let (mut m, clk, script) = rig(vec![both(), both()]);
            let c = clk.0.clone();
            let calls = Cell::new(0);
            let mut lines = Vec::new();
            let body = observed_line(LV, &pin.1).unwrap();
            let res = run(
                &mut m,
                2,
                D,
                || {
                    calls.set(calls.get() + 1);
                    // Replaced after the first sample's opening guard.
                    let nw = if calls.get() >= 2 {
                        Some(test_witness(&body, 11))
                    } else {
                        w.clone()
                    };
                    pair_check(Some(&p), &pin, &w, &pin, &nw, LV)
                },
                mirror(&script),
                || c.get(),
                |ms| c.set(c.get() + ms),
                |l| lines.push(l),
            );
            assert_eq!(res, Err("create witness changed".into()));
            assert!(lines.is_empty());
            assert_eq!(script.borrow().len(), 1);
        }

        #[test]
        fn pressure_sticky_under_pair_guard() {
            let (p, pin, w) = fx();
            let (mut m, clk, script) = rig(vec![next_data(), both()]);
            let c = clk.0.clone();
            let res = run(
                &mut m,
                2,
                D,
                || pair_check(Some(&p), &pin, &w, &pin, &w, LV),
                mirror(&script),
                || c.get(),
                |ms| c.set(c.get() + ms),
                |_| {},
            );
            assert_eq!(res, Ok(true));
            assert_eq!(m.admit(OUTSTANDING, D), Err(Refusal::DuplicateReservation));
            assert!(!m.release(NEXT));
        }
    }

    mod pending {
        use super::*;
        use crate::intent::{canonical_for, observed_line, test_witness};
        use crate::placement::Placement;

        const BOOT: &str = "0123abcd-0123-4567-89ab-0123456789ab";
        const NEWBOOT: &str = "fedcba98-0123-4567-89ab-0123456789ab";
        const LV: &str = "HHHHHH-BBBB-CCCC-DDDD-EEEE-FFFF-GGGGGG";

        fn fx() -> (Placement, (String, String)) {
            let p = Placement::new("csi42", "csi42", "csi43").unwrap();
            let intent = canonical_for(Some(&p), "csi42", VU, LU, BOOT).unwrap();
            (p, (NEWBOOT.into(), intent))
        }

        fn present() -> Result<(), String> {
            Err(format!("{CREATE_OBSERVED} already exists"))
        }

        #[test]
        fn absent_witness_accepted() {
            let (p, pin) = fx();
            assert_eq!(pending_check(Some(&p), &pin, &pin, Ok(())), Ok(()));
        }

        #[test]
        fn refusals() {
            let (p, pin) = fx();
            assert_eq!(
                pending_check(None, &pin, &pin, Ok(())),
                Err("pair placement not installed".into())
            );
            let swapped = Placement::new("csi42", "csi43", "csi42").unwrap();
            assert_eq!(
                pending_check(Some(&swapped), &pin, &pin, Ok(())),
                Err("pair placement changed".into())
            );
            let v2 = canonical_for(None, "csi42", VU, LU, BOOT).unwrap();
            let v2pin = (NEWBOOT.to_owned(), v2);
            assert_eq!(
                pending_check(Some(&p), &v2pin, &v2pin, Ok(())),
                Err("persisted intent is not v3".into())
            );
            let boot = (BOOT.to_owned(), pin.1.clone());
            assert_eq!(
                pending_check(Some(&p), &pin, &boot, Ok(())),
                Err("boot changed".into())
            );
            let changed = (pin.0.clone(), pin.1.replace("csi43", "csi44"));
            assert_eq!(
                pending_check(Some(&p), &pin, &changed, Ok(())),
                Err("persisted intent changed".into())
            );
            // Any witness entry (valid, dangling or malformed) refuses.
            assert_eq!(
                pending_check(Some(&p), &pin, &pin, present()),
                Err("create witness present".into())
            );
        }

        #[test]
        fn separate_from_witnessed_path() {
            let (p, pin) = fx();
            // The witnessed path still refuses a missing witness ...
            assert_eq!(
                pair_check(Some(&p), &pin, &None, &pin, &None, LV),
                Err("pair create witness missing".into())
            );
            // ... and still accepts its exact witness, which pending refuses.
            let w = Some(test_witness(&observed_line(LV, &pin.1).unwrap(), 9));
            assert_eq!(pair_check(Some(&p), &pin, &w, &pin, &w, LV), Ok(()));
            assert!(pending_check(Some(&p), &pin, &pin, present()).is_err());
        }

        /// Runs `run` with the pending guard; `now_at(call)` and
        /// `witness_at(call)` give the live state at each guard call.
        fn go(
            outs: Vec<Result<Vec<u8>, RunError>>,
            n: u32,
            now_at: impl Fn(u32) -> (String, String),
            witness_at: impl Fn(u32) -> bool,
        ) -> (
            Result<bool, String>,
            Vec<String>,
            usize,
            PoolMonitor<'static, Fake, Clk>,
        ) {
            let (p, pin) = fx();
            let (mut m, clk, script) = rig(outs);
            let c = clk.0.clone();
            let calls = Cell::new(0);
            let mut lines = Vec::new();
            let res = run(
                &mut m,
                n,
                D,
                || {
                    calls.set(calls.get() + 1);
                    let k = calls.get();
                    let w = if witness_at(k) { present() } else { Ok(()) };
                    pending_check(Some(&p), &pin, &now_at(k), w)
                },
                mirror(&script),
                || c.get(),
                |ms| c.set(c.get() + ms),
                |l| lines.push(l),
            );
            let left = script.borrow().len();
            (res, lines, left, m)
        }

        #[test]
        fn pressure_and_recovery_sticky() {
            let (_, pin) = fx();
            let (res, lines, left, mut m) = go(
                vec![both(), next_data(), out_meta(), both()],
                4,
                |_| pin.clone(),
                |_| false,
            );
            assert_eq!(res, Ok(true), "pressure is sticky after recovery");
            assert_eq!(
                statuses(&lines),
                [
                    "NextAdmissible",
                    "NextData",
                    "OutstandingMeta",
                    "NextAdmissible"
                ]
            );
            assert_eq!(left, 0);
            // 7 held in full exactly once; no transient 8 left behind.
            assert_eq!(m.admit(OUTSTANDING, D), Err(Refusal::DuplicateReservation));
            assert!(!m.release(NEXT));
        }

        #[test]
        fn witness_appearing_during_poll_suppresses_line() {
            // Appears between the opening and closing guard of sample 2.
            let (_, pin) = fx();
            let (res, lines, left, _) =
                go(vec![both(), both(), both()], 3, |_| pin.clone(), |k| k >= 4);
            assert_eq!(res, Err("create witness present".into()));
            assert_eq!(lines.len(), 1);
            assert_eq!(left, 1, "no further poll");
        }

        #[test]
        fn intent_or_boot_change_during_poll_suppresses_line() {
            let (_, pin) = fx();
            let changed = (pin.0.clone(), pin.1.replace("csi43", "csi44"));
            let (res, lines, _, mut m) = go(
                vec![both(), both()],
                2,
                |k| if k == 2 { changed.clone() } else { pin.clone() },
                |_| false,
            );
            assert_eq!(res, Err("persisted intent changed".into()));
            assert!(lines.is_empty());
            // Nothing admitted for the suppressed sample.
            assert_eq!(m.admit(OUTSTANDING, D), Ok(()));
            let boot = (BOOT.to_owned(), pin.1.clone());
            let (res, lines, _, _) = go(
                vec![both(), both()],
                2,
                |k| if k == 3 { boot.clone() } else { pin.clone() },
                |_| false,
            );
            assert_eq!(res, Err("boot changed".into()));
            assert_eq!(lines.len(), 1);
        }

        #[test]
        fn strict_samples() {
            let (res, _, _, _) = go(vec![], 0, |_| fx().1, |_| false);
            assert!(res.is_err());
            assert!(parse_samples("0").is_err());
            assert!(parse_samples("61").is_err());
            assert!(parse_samples("+1").is_err());
        }
    }

    mod kernel_veto {
        use super::*;
        use crate::monitor::kernel::fake::{
            Fake as KFake, VU as KVU, big_healthy as healthy, big_layout as active_layout,
            big_line, big_raw, two_data_edge, two_meta_edge,
        };
        use crate::monitor::kernel::{NextGuard, TWO_DATA_SHORT, TWO_META_SHORT};

        fn both() -> Result<Vec<u8>, RunError> {
            report(512, "10.00", 8, "1.00")
        }

        fn guarded(k: &RefCell<KFake>) -> impl FnMut() -> Result<PoolStatus, String> {
            let mut pin = NextGuard::default();
            move || pin.status_with(&mut *k.borrow_mut(), VU, LU)
        }

        #[test]
        fn mismatched_lvs_geometry_stops_before_charging_or_reporting() {
            for bad in [
                report(768, "0.00", 8, "0.00"),
                report(512, "0.00", 12, "0.00"),
            ] {
                let k = RefCell::new(active_layout(vec![healthy(); 2]));
                let (mut m, _, _) = rig(vec![bad.clone()]);
                assert_eq!(
                    check(&mut m, D, guarded(&k)),
                    Err(CheckError::Poll(format!("kernel: {GEOMETRY_MISMATCH}")))
                );
                assert!(!m.release(OUTSTANDING));
                assert!(!m.release(NEXT));
                let (res, lines, mut m, script, k) = go(
                    vec![both(), bad, both()],
                    3,
                    active_layout(vec![healthy(); 6]),
                );
                assert_eq!(res, Err(GEOMETRY_MISMATCH.into()));
                assert_eq!(statuses(&lines), ["NextAdmissible"]);
                assert_eq!(script.borrow().len(), 1);
                assert_eq!(k.borrow().status_calls, 4);
                assert!(m.release(OUTSTANDING));
                assert!(!m.release(NEXT));
            }
        }

        fn full_meta() -> Result<Vec<u8>, String> {
            big_raw("7 2048/2048 400/8192 - rw discard_passdown queue_if_no_space - 1024 ")
        }
        fn full_data() -> Result<Vec<u8>, String> {
            big_raw("7 100/2048 8192/8192 - rw discard_passdown queue_if_no_space - 1024 ")
        }
        /// One data chunk or one metadata block short of both charges.
        fn shortfalls() -> [(Result<Vec<u8>, String>, &'static str); 2] {
            [
                (big_line(two_data_edge() + 1, 100), TWO_DATA_SHORT),
                (big_line(400, two_meta_edge() + 1), TWO_META_SHORT),
            ]
        }

        #[test]
        fn equality_on_both_sides_admits() {
            for s in [
                big_line(two_data_edge(), 100),
                big_line(400, two_meta_edge()),
            ] {
                let (res, lines, _, script, k) =
                    go(vec![both(), both()], 2, active_layout(vec![s; 4]));
                assert_eq!(res, Ok(false));
                assert_eq!(statuses(&lines), ["NextAdmissible"; 2]);
                assert!(script.borrow().is_empty());
                assert_eq!(k.borrow().status_calls, 4);
            }
        }

        #[test]
        fn shortfall_before_poll_refuses_without_poll_or_line() {
            for (s, e) in shortfalls() {
                let (res, lines, mut m, script, k) = go(vec![both()], 1, active_layout(vec![s]));
                assert_eq!(res, Err(e.into()));
                assert!(lines.is_empty());
                assert_eq!(script.borrow().len(), 1, "no poll");
                assert_eq!(k.borrow().status_calls, 1, "never retried");
                assert_eq!(m.admit(OUTSTANDING, D), Err(Refusal::Missing));
                assert!(!m.release(OUTSTANDING));
                assert!(!m.release(NEXT));
            }
        }

        #[test]
        fn shortfall_after_poll_or_after_drift_prints_no_further_line() {
            for (s, e) in shortfalls() {
                let (res, lines, mut m, script, k) = go(
                    vec![both(), both()],
                    2,
                    active_layout(vec![healthy(), s.clone()]),
                );
                assert_eq!(res, Err(e.into()));
                assert!(lines.is_empty());
                assert_eq!(script.borrow().len(), 1, "no further poll");
                assert_eq!(k.borrow().status_calls, 2, "never retried");
                assert_eq!(m.admit(OUTSTANDING, D), Ok(()), "nothing charged");
                // A successful line, then drift: no further NextAdmissible.
                let (res, lines, _, _, k) = go(
                    vec![both(), both(), both()],
                    3,
                    active_layout(vec![healthy(), healthy(), healthy(), s]),
                );
                assert_eq!(res, Err(e.into()));
                assert_eq!(statuses(&lines), ["NextAdmissible"]);
                assert_eq!(k.borrow().status_calls, 4);
            }
        }

        #[test]
        fn check_next_refuses_shortfall_on_either_side_of_its_poll() {
            for (s, e) in shortfalls() {
                let k = Rc::new(RefCell::new(active_layout(vec![s.clone()])));
                let (mut m, _, script) = rig(vec![both()]);
                let r = check(&mut m, D, guarded(&k));
                assert_eq!(r, Err(CheckError::Poll(format!("kernel: {e}"))));
                assert_eq!(script.borrow().len(), 1, "no poll");
                let k = Rc::new(RefCell::new(active_layout(vec![healthy(), s])));
                let (mut m, _, script) = rig(vec![both()]);
                let r = check(&mut m, D, guarded(&k));
                assert_eq!(r, Err(CheckError::Poll(format!("kernel: {e}"))));
                assert!(script.borrow().is_empty());
                assert_eq!(k.borrow().status_calls, 2);
                assert_eq!(m.admit(OUTSTANDING, D), Ok(()), "nothing charged");
            }
        }

        #[test]
        fn fixtures_agree() {
            assert_eq!(KVU, VU);
        }

        /// `run` with the composed guard of `monitor_common`: an always-ok
        /// persisted guard, then the kernel veto over scripted IO.
        fn go(
            lvs: Vec<Result<Vec<u8>, RunError>>,
            n: u32,
            k: KFake,
        ) -> (
            Result<bool, String>,
            Vec<String>,
            PoolMonitor<'static, Fake, Clk>,
            Script,
            Rc<RefCell<KFake>>,
        ) {
            let (mut m, clk, script) = rig(lvs);
            let k = Rc::new(RefCell::new(k));
            let kk = k.clone();
            let c = clk.0.clone();
            let mut lines = Vec::new();
            let res = run(
                &mut m,
                n,
                D,
                || Ok(()),
                guarded(&kk),
                || c.get(),
                |ms| c.set(c.get() + ms),
                |l| lines.push(l),
            );
            (res, lines, m, script, k)
        }

        #[test]
        fn healthy_active_alias_layout_runs_on_both_sides() {
            let k = active_layout(vec![healthy(); 4]);
            let (res, lines, _, script, k) = go(vec![both(), both()], 2, k);
            assert_eq!(res, Ok(false));
            assert_eq!(statuses(&lines), ["NextAdmissible"; 2]);
            assert!(script.borrow().is_empty());
            assert_eq!(k.borrow().status_calls, 4);
        }

        #[test]
        fn post_poll_exhaustion_with_healthy_lvs_prints_nothing() {
            for bad in [full_data(), full_meta()] {
                let (res, lines, mut m, script, k) = go(
                    vec![both(), both()],
                    2,
                    active_layout(vec![healthy(), bad.clone()]),
                );
                assert!(res.unwrap_err().starts_with("kernel pool "), "{bad:?}");
                assert!(lines.is_empty());
                assert_eq!(script.borrow().len(), 1, "no further poll");
                assert_eq!(k.borrow().status_calls, 2, "never retried");
                assert_eq!(m.admit(OUTSTANDING, D), Ok(()), "nothing charged");
            }
            // Later exhaustion keeps the earlier line only.
            let (res, lines, _, _, _) = go(
                vec![both(), both(), both()],
                3,
                active_layout(vec![healthy(), healthy(), healthy(), full_data()]),
            );
            assert!(res.is_err());
            assert_eq!(lines.len(), 1);
        }

        #[test]
        fn identity_change_across_poll_stops() {
            // Name flips between allowed names inside the post-poll veto.
            let mut k = active_layout(vec![healthy(); 2]);
            let q = k.drift.entry("/sys/block/dm-4/dm/name".into()).or_default();
            for n in [
                "csilab-pool-tpool\n",
                "csilab-pool-tpool\n",
                "csilab-pool\n",
            ] {
                q.push_back(n.as_bytes().to_vec());
            }
            let (res, lines, _, script, _) = go(vec![both()], 1, k);
            assert!(res.is_err());
            assert!(lines.is_empty());
            assert!(script.borrow().is_empty());
            // Pool missing before the first poll: no poll at all.
            let mut k = active_layout(vec![]);
            k.names.retain(|n| n != "dm-4");
            let (res, lines, _, script, _) = go(vec![both()], 1, k);
            assert_eq!(res, Err("pool mapping not found".into()));
            assert!(lines.is_empty());
            assert_eq!(script.borrow().len(), 1);
        }

        #[test]
        fn check_next_brackets_its_single_poll() {
            let k = Rc::new(RefCell::new(active_layout(vec![healthy(), healthy()])));
            let (mut m, _, script) = rig(vec![both()]);
            assert_eq!(check(&mut m, D, guarded(&k)), Ok(()));
            assert_eq!(k.borrow().status_calls, 2);
            assert!(script.borrow().is_empty());
            // Post-poll exhaustion: no charge, kernel error.
            let k = Rc::new(RefCell::new(active_layout(vec![healthy(), full_meta()])));
            let (mut m, _, _) = rig(vec![both()]);
            let r = check(&mut m, D, guarded(&k));
            assert_eq!(
                r,
                Err(CheckError::Poll("kernel: kernel pool metadata full".into()))
            );
            assert_eq!(m.admit(OUTSTANDING, D), Ok(()));
            // Pre-poll uncertainty: no poll.
            let mut kf = active_layout(vec![]);
            kf.names.push("dm-9".into());
            let k = Rc::new(RefCell::new(kf));
            let (mut m, _, script) = rig(vec![both()]);
            assert!(check(&mut m, D, guarded(&k)).is_err());
            assert_eq!(script.borrow().len(), 1);
        }
    }

    #[test]
    fn errors_name_outstanding_or_next_and_resource() {
        let s = |e: CheckError| e.to_string();
        assert_eq!(
            s(CheckError::Outstanding(Refusal::InsufficientData)),
            "outstanding create: insufficient data"
        );
        assert_eq!(
            s(CheckError::Outstanding(Refusal::InsufficientMeta)),
            "outstanding create: insufficient metadata"
        );
        assert_eq!(
            s(CheckError::Next(Refusal::InsufficientData)),
            "next volume: insufficient data"
        );
        assert_eq!(
            s(CheckError::Next(Refusal::InsufficientMeta)),
            "next volume: insufficient metadata"
        );
    }
}
