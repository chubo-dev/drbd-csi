//! `guest_inventory monitor-pool VG_UUID POOL_UUID HOSTNAME SAMPLES`: a
//! read-only, bounded periodic capacity probe of `csilab/pool`, independent
//! of create and delete. Lab use in one disposable QEMU guest only.
//!
//! One real [`PoolMonitor`] under the create lab policy polls every 1000 ms
//! (5000 ms poll timeout). Before each due poll the guest identity is
//! rechecked with the same boot ID, and again after each successful poll
//! before admission, so a reported sample is bracketed by the same guest,
//! boot and pool. The first tick runs immediately; later
//! ticks sleep until `next_due` measured from the same monotonic start.
//! After each successful poll one hypothetical full create charge
//! (`ReservationId(1)`, 128 MiB data, 1 MiB metadata) is admitted once and
//! thereafter revalidated, never released or charged twice. A refused first
//! admission is retried only after the next successful poll. Any error,
//! identity drift, stale result or unexpected scheduler outcome stops
//! immediately. Any observed pressure makes the final exit nonzero even
//! after recovery. Nothing is written and no LVM action is taken.
//!
//! Each guard also runs the read-only kernel veto in [`kernel`]: one bounded
//! `dmsetup status --noflush` of the `-tpool` mapping under fixed 64 KiB
//! chunk fixture assumptions. Full data or metadata, unhealthy or unknown
//! kernel state, identity drift or command failure stops before the line is
//! printed, even when `lvs` reported headroom. So does kernel free data or
//! metadata on that same read short of the one charge plus policy reserves
//! (metadata reserve counted once), so `Held` is never printed against a
//! kernel shortfall. It never relaxes `lvs`.

#[path = "monitor/kernel.rs"]
pub(crate) mod kernel;

use crate::create::{META_CHARGE, Mono, POLICY, check_guest, fixed_size};
use drbd_csi::lvs::PoolIdentity;
use drbd_csi::poll::monitor::{PoolMonitor, Tick};
use drbd_csi::poll::process::LvsRunner;
use drbd_csi::poll::{Clock, PoolPoller, Runner};
use drbd_csi::pool::{Demand, Millis, Refusal, ReservationId};
use std::time::{Duration, Instant};

/// The single hypothetical charge. Never adopted from or shared with others.
pub const ID: ReservationId = ReservationId(1);
pub const MAX_SAMPLES: u32 = 60;
pub const INTERVAL: Millis = 1_000;
pub const POLL_TIMEOUT: Millis = 5_000;

/// Canonical decimal 1..=60: no sign, padding or leading zero.
pub fn parse_samples(s: &str) -> Result<u32, String> {
    let ok = !s.is_empty()
        && s.len() <= 2
        && s.bytes().all(|b| b.is_ascii_digit())
        && !s.starts_with('0');
    match s.parse::<u32>() {
        Ok(n) if ok && (1..=MAX_SAMPLES).contains(&n) => Ok(n),
        _ => Err("invalid sample count".into()),
    }
}

/// Run exactly `samples` due polls with a guard that reports no kernel
/// geometry. Returns whether any pressure was seen.
#[cfg(test)]
pub fn run<R: Runner, C: Clock>(
    m: &mut PoolMonitor<'_, R, C>,
    samples: u32,
    demand: Demand,
    mut guard: impl FnMut() -> Result<(), String>,
    now: impl FnMut() -> Millis,
    sleep: impl FnMut(Millis),
    out: impl FnMut(String) -> Result<(), String>,
) -> Result<bool, String> {
    run_geom(
        m,
        samples,
        demand,
        false,
        || guard().map(|()| None),
        now,
        sleep,
        out,
    )
}

/// Kernel totals `(data_total, meta_total)` in bytes from one guard.
pub type Totals = Option<(u64, u64)>;

/// Fixed error when the kernel geometry from either guard of a sample
/// differs from the `lvs` observation of that sample.
pub const GEOMETRY_MISMATCH: &str = "kernel pool geometry differs from lvs";
/// Fixed error when kernel geometry is missing on one side, or present
/// when none was expected.
pub const GEOMETRY_MISSING: &str = "kernel pool geometry missing";

/// Run exactly `samples` due polls. Returns whether any pressure was seen.
///
/// `guard` runs before and after each due poll; `now` reads the monitor's
/// monotonic origin; `sleep` waits the given milliseconds; `out` receives
/// each line. With `geom`, both guards of every sample must return kernel
/// totals equal to that sample's `lvs` data and metadata totals before
/// admission, revalidation or output; without it both must return `None`.
/// Used counters are never compared (reserve and rounding differ).
#[allow(clippy::too_many_arguments)]
pub fn run_geom<R: Runner, C: Clock>(
    m: &mut PoolMonitor<'_, R, C>,
    samples: u32,
    demand: Demand,
    geom: bool,
    mut guard: impl FnMut() -> Result<Totals, String>,
    mut now: impl FnMut() -> Millis,
    mut sleep: impl FnMut(Millis),
    mut out: impl FnMut(String) -> Result<(), String>,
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
        // One bounded sample: the clock is read immediately before the first
        // guard, and both guards, `lvs`, admission and the final check must fall
        // within `policy.max_age` of it (inclusive).
        let start = m.sample_start().map_err(|e| format!("capacity: {e:?}"))?;
        let pre = guard()?;
        // A slow first guard means no poll.
        m.check_sample_age(start)
            .map_err(|e| format!("capacity: {e:?}"))?;
        let o = match m.tick() {
            Tick::Polled(Ok(o)) => o,
            Tick::Polled(Err(e)) => return Err(format!("poll failed: {e:?}")),
            t => return Err(format!("unexpected tick: {t:?}")),
        };
        // Bracket the sample: the same guest, boot and pool after `lvs`.
        // Time spent here counts toward freshness in admit/revalidate.
        let post = guard()?;
        for t in [pre, post] {
            match (geom, t) {
                (true, Some(k)) if k == (o.data_total, o.meta_total) => {}
                (true, Some(_)) => return Err(GEOMETRY_MISMATCH.into()),
                (false, None) => {}
                _ => return Err(GEOMETRY_MISSING.into()),
            }
        }
        m.check_sample_age(start)
            .map_err(|e| format!("capacity: {e:?}"))?;
        let r = if held {
            m.revalidate(ID, demand)
        } else {
            m.admit(ID, demand)
        };
        // A late sample cannot be reported. Keep any admitted charge
        // until the monitor is dropped.
        m.check_sample_age(start)
            .map_err(|e| format!("capacity: {e:?}"))?;
        let status = match r {
            Ok(()) => {
                held = true;
                "Held"
            }
            Err(Refusal::InsufficientData) => {
                pressure = true;
                "InsufficientData"
            }
            Err(Refusal::InsufficientMeta) => {
                pressure = true;
                "InsufficientMeta"
            }
            Err(e) => return Err(format!("capacity: {e:?}")),
        };
        out(format!(
            "sample {i} data_total={} data_used={} meta_total={} meta_used={} {status}",
            o.data_total, o.data_used, o.meta_total, o.meta_used
        ))?;
    }
    Ok(pressure)
}

/// Which kernel veto the guards run. Fixed for the whole invocation: never
/// retried or switched on failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// `monitor-pool`: strict `csilab-pool` name lookup
    /// ([`kernel::InactiveGuard`]), pinned to the first verified target and
    /// geometry for the whole invocation.
    Inactive,
    /// `monitor-active`: hidden `csilab-pool-tpool` by exact UUID
    /// ([`kernel::ActiveGuard`]), pinned to the first verified target and
    /// geometry for the whole invocation; the alias is never read.
    Active,
}

impl Mode {
    /// `active` and `inactive` are the invocation-local pins; each mode uses
    /// only its own. Both return the verified exact totals of their one
    /// status read. Active also feeds that same decoded status to `usage`
    /// when present.
    pub fn kernel_check(
        self,
        active: &mut kernel::ActiveGuard,
        inactive: &mut kernel::InactiveGuard,
        usage: Option<&mut Usage>,
        vg_uuid: &str,
        pool_uuid: &str,
    ) -> Result<Totals, String> {
        match self {
            Mode::Inactive => inactive_totals_with(inactive, &mut kernel::Real, vg_uuid, pool_uuid),
            Mode::Active => {
                active_totals_with(active, &mut kernel::Real, usage, vg_uuid, pool_uuid)
            }
        }
    }
}

/// The `monitor-pool` guard path: one pinned verified status read through
/// the strict alias resolver, then its exact totals for the geometry check.
pub(crate) fn inactive_totals_with(
    inactive: &mut kernel::InactiveGuard,
    io: &mut impl kernel::Io,
    vg_uuid: &str,
    pool_uuid: &str,
) -> Result<Totals, String> {
    let s = inactive.status_with(io, vg_uuid, pool_uuid)?;
    Ok(Some((s.data_total, s.meta_total)))
}

/// The one shared active guard path for `monitor-active` and
/// `monitor-usage`: one pinned verified status read, the same decoded status
/// fed to `usage` when present, then its exact totals for the geometry check.
pub(crate) fn active_totals_with(
    active: &mut kernel::ActiveGuard,
    io: &mut impl kernel::Io,
    usage: Option<&mut Usage>,
    vg_uuid: &str,
    pool_uuid: &str,
) -> Result<Totals, String> {
    let s = active.status_with(io, vg_uuid, pool_uuid)?;
    if let Some(u) = usage {
        u.observe(&s)?;
    }
    Ok(Some((s.data_total, s.meta_total)))
}

impl Mode {
    /// Whether this mode's guards must report kernel totals: both modes
    /// compare each guard's totals with the same sample's `lvs` totals.
    pub fn geometry(self) -> bool {
        matches!(self, Mode::Active | Mode::Inactive)
    }
}

pub fn monitor_pool(
    vg_uuid: &str,
    pool_uuid: &str,
    host: &str,
    samples: &str,
) -> Result<bool, String> {
    monitor_mode(Mode::Inactive, vg_uuid, pool_uuid, host, samples, None)
}

/// `inspect-pressure` core: guest check, one fresh strict kernel read
/// (`read`, the shared [`kernel::inspect_layout_with`] path), guest check again
/// with the same boot, all within inclusive [`POLL_TIMEOUT`] measured by
/// checked monotonic `now` from before the first guest check through the
/// final one. Returns the single `pressure-v1` line and whether it reports
/// pressure (any state but `Covered`). Any error, boot change, rollback or
/// lateness returns `Err` and no line. No `lvs`, no admission, no retry.
pub fn inspect_pressure_run<B: PartialEq, T: Copy>(
    mut guest: impl FnMut() -> Result<B, String>,
    read: impl FnOnce() -> Result<(drbd_csi::pool::status::PoolStatus, kernel::Pressure), String>,
    mut now: impl FnMut() -> T,
    elapsed: impl Fn(T, T) -> Option<Duration>,
) -> Result<(String, bool), String> {
    let start = now();
    let boot = guest()?;
    let (s, p) = read()?;
    if guest()? != boot {
        return Err("boot changed".into());
    }
    let took = elapsed(now(), start).ok_or("clock went backwards")?;
    if took > Duration::from_millis(POLL_TIMEOUT) {
        return Err("inspection too late".into());
    }
    let line = format!(
        "pressure-v1 data_used={} data_total={} meta_used={} meta_total={} {}",
        s.data_used,
        s.data_total,
        s.meta_used,
        s.meta_total,
        p.label()
    );
    Ok((line, p != kernel::Pressure::Covered))
}

/// `guest_inventory inspect-pressure VG_UUID POOL_UUID HOSTNAME`
/// ([`Mode::Inactive`]) and `inspect-pressure-active VG_UUID POOL_UUID
/// HOSTNAME` ([`Mode::Active`]): read-only kernel pressure report for the
/// fixed pool fixture under the explicitly named layout
/// ([`kernel::inspect_layout_with`]). Prints the line only on success;
/// `Ok(true)` means a pressure state was printed.
pub fn inspect_pressure(
    mode: Mode,
    vg_uuid: &str,
    pool_uuid: &str,
    host: &str,
) -> Result<bool, String> {
    let id = PoolIdentity {
        vg_name: "csilab",
        vg_uuid,
        lv_name: "pool",
        lv_uuid: pool_uuid,
    };
    id.validate().map_err(|_| "invalid identity")?;
    let (line, pressure) = inspect_pressure_run(
        || {
            id.validate().map_err(|_| "invalid identity")?;
            check_guest(vg_uuid, pool_uuid, host)
        },
        || kernel::inspect(mode, vg_uuid, pool_uuid),
        Instant::now,
        |end, start| end.checked_duration_since(start),
    )?;
    emit(line)?;
    Ok(pressure)
}

/// The only line `inspect-read-only-full` ever prints.
pub const READ_ONLY_FULL_LINE: &str = "refused-v1 ro no-reported-metadata-space";

/// `inspect-read-only-full` core, diagnostic only: guest check, the sole
/// kernel read (`read`, [`kernel::read_only_meta_full_with`]), guest check
/// again with the same boot, all within inclusive [`POLL_TIMEOUT`] by checked
/// monotonic `now`. Returns the line only when the read confirmed strict `ro`
/// with zero reported free metadata; `Ok(None)` otherwise. Any error, boot
/// change, rollback or lateness is `Err`. No extra I/O, retry or admission.
pub fn read_only_full_run<B: PartialEq, T: Copy>(
    mut guest: impl FnMut() -> Result<B, String>,
    read: impl FnOnce() -> Result<bool, String>,
    mut now: impl FnMut() -> T,
    elapsed: impl Fn(T, T) -> Option<Duration>,
) -> Result<Option<&'static str>, String> {
    let start = now();
    let boot = guest()?;
    let confirmed = read()?;
    if guest()? != boot {
        return Err("boot changed".into());
    }
    let took = elapsed(now(), start).ok_or("clock went backwards")?;
    if took > Duration::from_millis(POLL_TIMEOUT) {
        return Err("inspection too late".into());
    }
    Ok(confirmed.then_some(READ_ONLY_FULL_LINE))
}

/// `guest_inventory inspect-read-only-full VG_UUID POOL_UUID HOSTNAME`:
/// active hidden layout only. Prints [`READ_ONLY_FULL_LINE`] only when
/// confirmed and returns `Ok(true)`; the caller exits failure either way.
/// It never diagnoses a cause or authorizes writes, repair or extension.
pub fn inspect_read_only_full(vg_uuid: &str, pool_uuid: &str, host: &str) -> Result<bool, String> {
    let id = PoolIdentity {
        vg_name: "csilab",
        vg_uuid,
        lv_name: "pool",
        lv_uuid: pool_uuid,
    };
    id.validate().map_err(|_| "invalid identity")?;
    let line = read_only_full_run(
        || {
            id.validate().map_err(|_| "invalid identity")?;
            check_guest(vg_uuid, pool_uuid, host)
        },
        || kernel::read_only_meta_full(vg_uuid, pool_uuid),
        Instant::now,
        |end, start| end.checked_duration_since(start),
    )?;
    match line {
        Some(l) => {
            emit(l.to_string())?;
            Ok(true)
        }
        None => Ok(false),
    }
}

#[cfg(test)]
mod read_only_full_tests {
    use super::kernel::fake::*;
    use super::*;
    use std::cell::Cell;

    fn go(
        boots: &[Result<&str, &str>],
        f: &mut Fake,
        times: &[u64],
    ) -> (Result<Option<&'static str>, String>, usize) {
        let g = Cell::new(0);
        let t = Cell::new(0);
        let r = read_only_full_run(
            || {
                let i = g.get();
                g.set(i + 1);
                boots[i].map(String::from).map_err(String::from)
            },
            || kernel::read_only_meta_full_with(f, VU, LU),
            || {
                let i = t.get();
                t.set(i + 1);
                times[i]
            },
            |end: u64, start: u64| end.checked_sub(start).map(Duration::from_millis),
        );
        (r, g.get())
    }

    const OK2: [Result<&str, &str>; 2] = [Ok("b1"), Ok("b1")];

    fn ro(meta: &str, data: &str) -> Result<Vec<u8>, String> {
        line(&format!(
            "7 {meta} {data} - ro discard_passdown queue_if_no_space - 1024 "
        ))
    }

    #[test]
    fn confirmed_prints_exact_line_once() {
        for s in [
            ro("512/512", "400/4096"),
            ro("2048/2048", "400/4096"),
            // dmsetup may strip the trailing space.
            line("7 512/512 400/4096 - ro discard_passdown queue_if_no_space - 1024"),
        ] {
            let mut f = active_layout(vec![s]);
            let (r, n) = go(&OK2, &mut f, &[0, POLL_TIMEOUT]);
            assert_eq!(r, Ok(Some("refused-v1 ro no-reported-metadata-space")));
            assert_eq!((n, f.status_calls), (2, 1));
        }
    }

    #[test]
    fn adverse_status_prints_nothing() {
        for s in [
            // One reported free block: the kernel reserve is already
            // subtracted, so this is not reported exhaustion.
            ro("511/512", "400/4096"),
            ro("512/512", "4096/4096"),
            ro("100/2048", "400/4096"),
            meta_line(2048),
            healthy(),
            line("7 512/512 400/4096 - ro discard_passdown queue_if_no_space needs_check 1024 "),
            line("7 512/512 400/4096 3 ro discard_passdown queue_if_no_space - 1024 "),
            line("7 512/512 400/4096 - ro discard_passdown queue_if_no_space - 1024 x "),
            line("7 512/512 400/4095 - ro discard_passdown queue_if_no_space - 1024 "),
            line(
                "7 512/512 400/18446744073709551616 - ro discard_passdown queue_if_no_space - 1024 ",
            ),
            line("Fail"),
        ] {
            let mut f = active_layout(vec![s.clone()]);
            let (r, n) = go(&OK2, &mut f, &[0, 1]);
            assert_eq!(r, Ok(None), "{s:?}");
            assert_eq!((n, f.status_calls), (2, 1), "{s:?}");
        }
        // Framing or command failure: error, no second guest check.
        for s in [
            Ok(b"0 1 thin-pool 7 512/512 400/4096 - ro discard_passdown queue_if_no_space - 1024 \n".to_vec()),
            Ok(format!(
                "0 {SECTORS} thin-pool 7 512/512 400/4096 - ro discard_passdown queue_if_no_space - 1024 \n0 1 thin-pool x\n"
            ).into_bytes()),
            Err("dmsetup failed".into()),
        ] {
            let mut f = active_layout(vec![s.clone()]);
            let (r, n) = go(&OK2, &mut f, &[0, 1]);
            assert!(r.is_err(), "{s:?}");
            assert_eq!((n, f.status_calls), (1, 1), "{s:?}");
        }
    }

    #[test]
    fn identity_boot_and_clock_faults_print_nothing() {
        let full = || ro("512/512", "400/4096");
        // Guest refused before: no read.
        let mut f = active_layout(vec![full()]);
        let (r, n) = go(&[Err("not root")], &mut f, &[0]);
        assert_eq!((r, n, f.status_calls), (Err("not root".into()), 1, 0));
        // After the read: guest refused or boot changed.
        for b in [[Ok("b1"), Err("not root")], [Ok("b1"), Ok("b2")]] {
            let mut f = active_layout(vec![full()]);
            let (r, n) = go(&b, &mut f, &[0, 1]);
            assert!(r.is_err());
            assert_eq!((n, f.status_calls), (2, 1));
        }
        // Late by one millisecond, or rollback.
        for times in [[0, POLL_TIMEOUT + 1], [10, 9]] {
            let mut f = active_layout(vec![full()]);
            assert!(go(&OK2, &mut f, &times).0.is_err());
            assert_eq!(f.status_calls, 1);
        }
        // Inactive layout: no fallback, no read.
        let mut f = with_mapper(vec![full()]);
        f.names = vec!["dm-4".into()];
        f.files.extend(good_files("/sys/block/dm-4"));
        let (r, n) = go(&OK2, &mut f, &[0, 1]);
        assert_eq!(r, Err("pool mapping not in active layout".into()));
        assert_eq!((n, f.status_calls), (1, 0));
        // Drift across the read.
        for (k, first, second) in [
            ("dm/name", "csilab-pool-tpool\n", "csilab-pool\n"),
            ("dev", "253:4\n", "253:5\n"),
            ("size", "524288\n", "1048576\n"),
        ] {
            let mut f = active_layout(vec![full()]);
            let q = f.drift.entry(format!("/sys/block/dm-4/{k}")).or_default();
            q.push_back(first.as_bytes().to_vec());
            q.push_back(second.as_bytes().to_vec());
            let (r, n) = go(&OK2, &mut f, &[0, 1]);
            assert!(r.is_err(), "{k}");
            assert_eq!((n, f.status_calls), (1, 1), "{k}");
        }
    }

    #[test]
    fn original_guards_still_veto_read_only_full() {
        let mut f = active_layout(vec![ro("512/512", "400/4096")]);
        let r = kernel::inspect_layout_with(Mode::Active, &mut f, VU, LU);
        assert_eq!(r, Err("pool status: NotWritable".into()));
        let mut g = kernel::ActiveGuard::default();
        let mut f = active_layout(vec![ro("512/512", "400/4096")]);
        assert!(active_totals_with(&mut g, &mut f, None, VU, LU).is_err());
    }
}

#[cfg(test)]
mod inspect_tests {
    use super::kernel::fake::*;
    use super::kernel::inspect_with;
    use super::*;
    use std::cell::Cell;

    /// Guest boots in order, a fake kernel and millisecond clock readings.
    fn go(
        boots: &[Result<&str, &str>],
        f: &mut Fake,
        times: &[u64],
    ) -> (Result<(String, bool), String>, usize) {
        let g = Cell::new(0);
        let t = Cell::new(0);
        let r = inspect_pressure_run(
            || {
                let i = g.get();
                g.set(i + 1);
                boots[i].map(String::from).map_err(String::from)
            },
            || inspect_with(f, VU, LU),
            || {
                let i = t.get();
                t.set(i + 1);
                times[i]
            },
            |end: u64, start: u64| end.checked_sub(start).map(Duration::from_millis),
        );
        (r, g.get())
    }

    const OK2: [Result<&str, &str>; 2] = [Ok("b1"), Ok("b1")];

    #[test]
    fn line_and_exit_for_each_state() {
        let (d, m) = (data_edge(), meta_edge());
        for (s, state, pressure) in [
            (meta_line(m), "Covered", false),
            (meta_line(m + 1), "MetaShort", true),
            (meta_line(2048), "MetaFull", true),
            (data_line(d + 1), "DataShort", true),
            (data_line(4096), "DataFull", true),
        ] {
            let mut f = with_mapper(vec![s]);
            let (r, _) = go(&OK2, &mut f, &[0, POLL_TIMEOUT]);
            let (line, p) = r.unwrap();
            assert!(line.starts_with("pressure-v1 data_used="), "{line}");
            assert!(line.ends_with(&format!(" {state}")), "{line}");
            assert_eq!(line.split(' ').count(), 6);
            assert_eq!(p, pressure);
        }
    }

    #[test]
    fn full_metadata_line_reports_free_data() {
        let mut f = with_mapper(vec![meta_line(2048)]);
        let (line, _) = go(&OK2, &mut f, &[0, 1]).0.unwrap();
        // 400 of 4096 data chunks used; metadata used equals its total.
        let used = 400 * kernel::CHUNK_BYTES;
        let total = 4096 * kernel::CHUNK_BYTES;
        assert!(line.contains(&format!("data_used={used} data_total={total} ")));
        let meta: Vec<&str> = line
            .split(' ')
            .filter_map(|w| {
                w.strip_prefix("meta_used=")
                    .or(w.strip_prefix("meta_total="))
            })
            .collect();
        assert_eq!(meta.len(), 2);
        assert_eq!(meta[0], meta[1]);
    }

    #[test]
    fn failures_before_and_after_give_no_line() {
        // Guest refused before: no kernel read.
        let mut f = with_mapper(vec![meta_line(2048)]);
        let (r, n) = go(&[Err("not root")], &mut f, &[0]);
        assert_eq!((r, n, f.status_calls), (Err("not root".into()), 1, 0));
        // Guest refused or boot changed after an exhausted read.
        for b in [[Ok("b1"), Err("not root")], [Ok("b1"), Ok("b2")]] {
            let mut f = with_mapper(vec![meta_line(2048)]);
            let (r, n) = go(&b, &mut f, &[0, 1]);
            assert!(r.is_err());
            assert_eq!((n, f.status_calls), (2, 1));
        }
        // Late by one millisecond, or clock rollback.
        for times in [[0, POLL_TIMEOUT + 1], [10, 9]] {
            let mut f = with_mapper(vec![meta_line(2048)]);
            assert!(go(&OK2, &mut f, &times).0.is_err());
        }
        // Kernel failure: no second guest check, no line.
        for s in [
            line("7 100/2048 400/4096 - ro discard_passdown queue_if_no_space - 1024 "),
            line("7 100/2048 400/4096 - rw discard_passdown queue_if_no_space needs_check 1024 "),
            line("Fail"),
            Err("dmsetup failed".into()),
        ] {
            let mut f = with_mapper(vec![s]);
            let (r, n) = go(&OK2, &mut f, &[0, 1]);
            assert!(r.is_err());
            assert_eq!((n, f.status_calls), (1, 1));
        }
        // Alias drift after the read.
        let mut f = with_mapper(vec![meta_line(2048)]);
        let q = f
            .drift
            .entry("/sys/dev/block/253:4/dm/uuid".into())
            .or_default();
        q.push_back(format!("{}\n", kernel::expected_uuid(VU, LU)).into_bytes());
        q.push_back(b"LVM-other-tpool\n".to_vec());
        assert!(go(&OK2, &mut f, &[0, 1]).0.is_err());
    }

    #[test]
    fn monitor_veto_then_fresh_recovered_run() {
        let m = meta_edge();
        // The monitor-pool guard refuses on the same reads.
        for (s, e) in [
            (meta_line(m + 1), kernel::META_SHORT),
            (meta_line(2048), kernel::META_FULL),
        ] {
            let mut g = kernel::InactiveGuard::default();
            let r = inactive_totals_with(&mut g, &mut with_mapper(vec![s]), VU, LU);
            assert_eq!(r, Err(e.into()));
        }
        // Full, then a fresh invocation on recovered (extended) geometry.
        let mut f = with_mapper(vec![meta_line(2048)]);
        assert!(go(&OK2, &mut f, &[0, 1]).0.unwrap().1);
        let mut f = big_layout_mapper(vec![big_healthy()]);
        let (line, p) = go(&OK2, &mut f, &[0, 1]).0.unwrap();
        assert!(!p && line.ends_with(" Covered"), "{line}");
        let mut g = kernel::InactiveGuard::default();
        let mut f = big_layout_mapper(vec![big_healthy()]);
        assert!(inactive_totals_with(&mut g, &mut f, VU, LU).is_ok());
    }

    /// `inspect-pressure-active` dispatch: the same run helper over the
    /// shared layout read with the explicit [`Mode`].
    fn go_mode(
        mode: Mode,
        boots: &[Result<&str, &str>],
        f: &mut Fake,
        times: &[u64],
    ) -> (Result<(String, bool), String>, usize) {
        let g = Cell::new(0);
        let t = Cell::new(0);
        let r = inspect_pressure_run(
            || {
                let i = g.get();
                g.set(i + 1);
                boots[i].map(String::from).map_err(String::from)
            },
            || kernel::inspect_layout_with(mode, f, VU, LU),
            || {
                let i = t.get();
                t.set(i + 1);
                times[i]
            },
            |end: u64, start: u64| end.checked_sub(start).map(Duration::from_millis),
        );
        (r, g.get())
    }

    #[test]
    fn active_reports_hidden_target_states_and_counts() {
        let (d, m) = (data_edge(), meta_edge());
        for (s, state, pressure) in [
            (healthy(), "Covered", false),
            (meta_line(m), "Covered", false),
            (meta_line(m + 1), "MetaShort", true),
            (meta_line(2048), "MetaFull", true),
            (data_line(d + 1), "DataShort", true),
            (data_line(4096), "DataFull", true),
        ] {
            let mut f = active_layout(vec![s]);
            let (r, n) = go_mode(Mode::Active, &OK2, &mut f, &[0, POLL_TIMEOUT]);
            let (line, p) = r.unwrap();
            assert!(line.starts_with("pressure-v1 data_used="), "{line}");
            assert!(line.ends_with(&format!(" {state}")), "{line}");
            assert_eq!(line.split(' ').count(), 6);
            assert_eq!((p, n, f.status_calls), (pressure, 2, 1));
        }
        // Full metadata with data below total: exhaustion, not a shortfall.
        let mut f = active_layout(vec![meta_line(2048)]);
        let line = go_mode(Mode::Active, &OK2, &mut f, &[0, 1]).0.unwrap().0;
        let used = 400 * kernel::CHUNK_BYTES;
        let total = 4096 * kernel::CHUNK_BYTES;
        assert!(line.contains(&format!("data_used={used} data_total={total} ")));
        // Recovery: a fresh invocation on extended geometry is Covered.
        let mut f = big_layout(vec![big_healthy()]);
        let (line, p) = go_mode(Mode::Active, &OK2, &mut f, &[0, 1]).0.unwrap();
        assert!(!p && line.ends_with(" Covered"), "{line}");
    }

    #[test]
    fn active_unhealthy_or_malformed_gives_no_line() {
        for s in [
            line("7 100/2048 400/4096 - ro discard_passdown queue_if_no_space - 1024 "),
            line("7 100/2048 400/4096 - rw discard_passdown queue_if_no_space needs_check 1024 "),
            line("Fail"),
            Ok(format!(
                "0 {SECTORS} thin-pool 7 1/2 1/4096 - rw discard_passdown queue_if_no_space - 1 \n0 1 thin-pool x\n"
            )
            .into_bytes()),
            Err("dmsetup failed".into()),
        ] {
            let mut f = active_layout(vec![s.clone()]);
            let (r, n) = go_mode(Mode::Active, &OK2, &mut f, &[0, 1]);
            assert!(r.is_err(), "{s:?}");
            assert_eq!((n, f.status_calls), (1, 1), "{s:?}");
        }
    }

    #[test]
    fn wrong_layout_for_either_mode_reads_no_status() {
        // Active asked, inactive layout present (pool named csilab-pool).
        let mut f = with_mapper(vec![healthy()]);
        f.names = vec!["dm-4".into()];
        let files = good_files("/sys/block/dm-4");
        f.files.extend(files);
        let (r, n) = go_mode(Mode::Active, &OK2, &mut f, &[0, 1]);
        assert_eq!(r, Err("pool mapping not in active layout".into()));
        assert_eq!((n, f.status_calls), (1, 0));
        // Inactive asked, active layout present: the alias is refused.
        let mut f = active_layout(vec![healthy()]);
        let (r, n) = go_mode(Mode::Inactive, &OK2, &mut f, &[0, 1]);
        assert!(r.is_err());
        assert_eq!((n, f.status_calls), (1, 0));
    }

    #[test]
    fn active_identity_faults_give_no_line() {
        let tp = format!("{}\n", kernel::expected_uuid(VU, LU));
        // Alias only: hidden target absent.
        let mut f = active_layout(vec![healthy()]);
        f.names.retain(|n| n != "dm-4");
        assert!(go_mode(Mode::Active, &OK2, &mut f, &[0, 1]).0.is_err());
        assert_eq!(f.status_calls, 0);
        // Same hidden name, wrong UUID.
        let mut f = active_layout(vec![healthy()]);
        f.files.insert(
            "/sys/block/dm-4/dm/uuid".into(),
            b"LVM-other-tpool\n".to_vec(),
        );
        assert!(go_mode(Mode::Active, &OK2, &mut f, &[0, 1]).0.is_err());
        assert_eq!(f.status_calls, 0);
        // Duplicate exact UUID.
        let mut f = active_layout(vec![healthy()]);
        f.names.push("dm-9".into());
        f.files
            .insert("/sys/block/dm-9/dm/uuid".into(), tp.clone().into_bytes());
        let (r, _) = go_mode(Mode::Active, &OK2, &mut f, &[0, 1]);
        assert_eq!(r, Err("pool mapping uuid not unique".into()));
        assert_eq!(f.status_calls, 0);
        // Name, dev or size changed across the status read.
        for (k, first, second) in [
            ("dm/name", "csilab-pool-tpool\n", "csilab-pool\n"),
            ("dev", "253:4\n", "253:5\n"),
            ("size", "524288\n", "1048576\n"),
        ] {
            let mut f = active_layout(vec![healthy()]);
            let q = f.drift.entry(format!("/sys/block/dm-4/{k}")).or_default();
            q.push_back(first.as_bytes().to_vec());
            q.push_back(second.as_bytes().to_vec());
            let (r, n) = go_mode(Mode::Active, &OK2, &mut f, &[0, 1]);
            assert!(r.is_err(), "{k}");
            assert_eq!((n, f.status_calls), (1, 1), "{k}");
        }
    }

    #[test]
    fn active_boot_and_time_failures_give_no_line() {
        let mut f = active_layout(vec![meta_line(2048)]);
        let (r, n) = go_mode(Mode::Active, &[Err("not root")], &mut f, &[0]);
        assert_eq!((r, n, f.status_calls), (Err("not root".into()), 1, 0));
        for b in [[Ok("b1"), Err("not root")], [Ok("b1"), Ok("b2")]] {
            let mut f = active_layout(vec![meta_line(2048)]);
            let (r, n) = go_mode(Mode::Active, &b, &mut f, &[0, 1]);
            assert!(r.is_err());
            assert_eq!((n, f.status_calls), (2, 1));
        }
        for times in [[0, POLL_TIMEOUT + 1], [10, 9]] {
            let mut f = active_layout(vec![meta_line(2048)]);
            assert!(go_mode(Mode::Active, &OK2, &mut f, &times).0.is_err());
            assert_eq!(f.status_calls, 1);
        }
    }

    /// Mapper-resolved fixture over the extended 512 MiB pool.
    fn big_layout_mapper(status: Vec<Result<Vec<u8>, String>>) -> Fake {
        let mut f = with_mapper(status);
        f.files.insert(
            "/sys/dev/block/253:4/size".into(),
            format!("{BIG_SECTORS}\n").into_bytes(),
        );
        f
    }
}

/// Growth of kernel data used above the first guard's reading exceeded one
/// full `create::LV_BYTES` charge.
pub const USAGE_DATA_GROWTH: &str = "kernel pool data growth exceeds lab charge";
/// Growth of kernel metadata used above the first guard's reading exceeded
/// `create::META_CHARGE`.
pub const USAGE_META_GROWTH: &str = "kernel pool metadata growth exceeds lab charge";
/// [`Lifetime`] only: absolute kernel data used exceeded one whole
/// `create::LV_BYTES` charge. Assumes the exclusive single-thin fixture.
pub const USAGE_DATA_ABSOLUTE: &str = "kernel pool data used exceeds one lab charge";

/// First, peak and last kernel bytes of one used counter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Track {
    pub first: u64,
    pub peak: u64,
    pub last: u64,
}

impl Track {
    fn new(v: u64) -> Self {
        Track {
            first: v,
            peak: v,
            last: v,
        }
    }
    /// Checked growth above `first`; decreases count as zero growth.
    fn exceeds(&self, v: u64, budget: u64) -> bool {
        v.saturating_sub(self.first) > budget
    }
    fn push(&mut self, v: u64) {
        self.peak = self.peak.max(v);
        self.last = v;
    }
}

/// `monitor-usage` accumulator over every successful active guard, on both
/// sides of every poll. The first successful guard is the baseline and is
/// never reset. Each later reading is refused when data used grew above the
/// baseline by more than `create::LV_BYTES` or metadata used by more than
/// `create::META_CHARGE` (equality passes, decreases pass). A refused
/// reading is not recorded.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Usage {
    pub reads: u32,
    pub data: Option<Track>,
    pub meta: Option<Track>,
}

impl Usage {
    pub fn observe(&mut self, s: &drbd_csi::pool::status::PoolStatus) -> Result<(), String> {
        use crate::create::LV_BYTES;
        match (&mut self.data, &mut self.meta) {
            (Some(d), Some(m)) => {
                if d.exceeds(s.data_used, LV_BYTES) {
                    return Err(USAGE_DATA_GROWTH.into());
                }
                if m.exceeds(s.meta_used, META_CHARGE) {
                    return Err(USAGE_META_GROWTH.into());
                }
                d.push(s.data_used);
                m.push(s.meta_used);
            }
            (None, None) => {
                self.data = Some(Track::new(s.data_used));
                self.meta = Some(Track::new(s.meta_used));
            }
            _ => return Err("usage accounting invalid".into()),
        }
        self.reads = self.reads.checked_add(1).ok_or("usage read overflow")?;
        Ok(())
    }

    /// The single summary line, only with exactly `2 * samples` readings.
    pub fn summary(&self, samples: u32) -> Result<String, String> {
        let (Some(d), Some(m)) = (self.data, self.meta) else {
            return Err("usage observations missing".into());
        };
        if Some(self.reads) != samples.checked_mul(2) {
            return Err("usage observations missing".into());
        }
        Ok(format!(
            "usage reads={} data_first={} data_peak={} data_last={} meta_first={} meta_peak={} meta_last={}",
            self.reads, d.first, d.peak, d.last, m.first, m.peak, m.last
        ))
    }

    /// Last recorded kernel data and metadata used bytes.
    fn last(&self) -> Option<KernelUsage> {
        Some((self.data?.last, self.meta?.last))
    }
}

/// Fixed refusal for any native transfer dump error; raw text is dropped.
pub const TRANSFER_DUMP_FAILED: &str = "transfer dump failed";
/// A guard without exactly one pending pre/post bracket.
pub const TRANSFER_SAMPLE_INVALID: &str = "transfer sample invalid";

type KernelUsage = (u64, u64);
type Seal<'a> = Box<dyn FnMut(KernelUsage, KernelUsage) -> Result<(), String> + 'a>;

struct Bracket {
    before: KernelUsage,
    transfer: String,
    after: Option<KernelUsage>,
}

/// `monitor-transfer` per-invocation state: at most one pending sample,
/// filled by the pre guard (usage last plus one transfer dump) and the post
/// guard (usage last), consumed once by the sample's output line.
struct Transfer<'a> {
    /// Dump returning only fixed static diagnostic codes on failure.
    dump: Box<dyn FnMut() -> Result<String, &'static str> + 'a>,
    pending: Option<Bracket>,
    pub dumps: u32,
    /// Optional typed hook (monitor-copy only) given each completed bracket
    /// before its line is rendered. `None` leaves behavior unchanged.
    seal: Option<Seal<'a>>,
}

impl<'a> Transfer<'a> {
    /// Untyped source: every raw error (whatever its text) becomes
    /// [`TRANSFER_DUMP_FAILED`].
    pub fn new(mut dump: impl FnMut() -> Result<String, String> + 'a) -> Self {
        Self::classified(move || dump().map_err(|_| TRANSFER_DUMP_FAILED))
    }

    /// Source already reporting fixed static diagnostic codes.
    fn classified(dump: impl FnMut() -> Result<String, &'static str> + 'a) -> Self {
        Transfer {
            dump: Box::new(dump),
            pending: None,
            dumps: 0,
            seal: None,
        }
    }

    /// Called after every successful guard with that guard's usage last.
    fn after_guard(&mut self, last: Option<KernelUsage>) -> Result<(), String> {
        let last = last.ok_or(TRANSFER_SAMPLE_INVALID)?;
        match &mut self.pending {
            None => {
                self.dumps = self.dumps.checked_add(1).ok_or(TRANSFER_SAMPLE_INVALID)?;
                let line = (self.dump)()?;
                self.pending = Some(Bracket {
                    before: last,
                    transfer: line,
                    after: None,
                });
            }
            Some(sample) if sample.after.is_none() => sample.after = Some(last),
            Some(_) => return Err(TRANSFER_SAMPLE_INVALID.into()),
        }
        Ok(())
    }

    /// Append the completed bracket to `line`, consuming the pending sample.
    fn decorate(&mut self, line: String) -> Result<String, String> {
        let Some(Bracket {
            before: b,
            transfer: t,
            after: Some(a),
        }) = self.pending.take()
        else {
            return Err(TRANSFER_SAMPLE_INVALID.into());
        };
        if let Some(seal) = self.seal.as_mut() {
            seal(b, a)?;
        }
        Ok(format!(
            "{line} kernel_data_before={} kernel_meta_before={} kernel_data_after={} kernel_meta_after={} {t}",
            b.0, b.1, a.0, a.1
        ))
    }
}

/// Wrap a guard (returning its usage last too) and an output sink for
/// `run_geom`. Without `x` both pass through unchanged.
fn hooked<'a, 'b: 'a>(
    x: Option<&'a std::cell::RefCell<Transfer<'b>>>,
    mut guard: impl FnMut() -> Result<(Totals, Option<KernelUsage>), String> + 'a,
    mut out: impl FnMut(String) -> Result<(), String> + 'a,
) -> (
    impl FnMut() -> Result<Totals, String> + 'a,
    impl FnMut(String) -> Result<(), String> + 'a,
) {
    (
        move || {
            let (t, last) = guard()?;
            if let Some(x) = x {
                x.borrow_mut().after_guard(last)?;
            }
            Ok(t)
        },
        move |l| match x {
            Some(x) => {
                let l = x.borrow_mut().decorate(l)?;
                out(l)
            }
            None => out(l),
        },
    )
}

/// Invocation-owned lifetime veto for the native attach caller: one
/// [`kernel::ActiveGuard`] (active hidden name mandatory, pinned target and
/// geometry) composed with one [`Usage`] fed the very same verified status.
/// Each check is exactly one kernel read with strict charge plus reserve,
/// then growth above the original baseline is bounded by one charge. Never
/// reset: not on idle ticks, decreased usage or teardown. Recovery is by a
/// fresh invocation only. Point checks; this does not prove resync fits.
///
/// `lvs` is the exact `(data_total, meta_total)` byte pair of the very
/// observation the caller's capacity gate just used. It must equal the
/// totals of this check's one kernel read; missing or either total
/// different is terminal [`kernel::LVS_DRIFT`] before `usage` is touched.
/// Used counters are never compared. No additional read is made.
#[derive(Debug, Default)]
pub struct Lifetime {
    pub(crate) active: kernel::ActiveGuard,
    pub(crate) usage: Usage,
    /// Plain init-pair-connect only: the Connect-preflight through
    /// Disconnect-preflight window over the same committed samples.
    pub(crate) interval: Option<Interval>,
}

pub const INTERVAL_ORDER: &str = "connect interval order invalid";
pub const INTERVAL_MISSING: &str = "connect interval samples missing";
pub const INTERVAL_STALE: &str = "connect interval stale";

/// Read-only interval over [`Lifetime`]'s committed samples. `start` and
/// `end` are lifetime read ordinals; `count` includes the baseline (the
/// committed last sample at `start`). Point samples only: no continuous
/// peak and no attribution to resync. Never governs admission.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Interval {
    pub start: u32,
    pub end: Option<u32>,
    pub data: Track,
    pub meta: Track,
    pub count: u32,
}

impl Lifetime {
    pub fn check_with(
        &mut self,
        io: &mut impl kernel::Io,
        vg_uuid: &str,
        pool_uuid: &str,
        lvs: Totals,
    ) -> Result<(), String> {
        let s = self.active.status_with(io, vg_uuid, pool_uuid)?;
        if lvs != Some((s.data_total, s.meta_total)) {
            return Err(kernel::LVS_DRIFT.into());
        }
        // Observe on a clone so a refused sample is never committed. Growth
        // errors keep precedence; then absolute data used must fit one whole
        // LV charge (exclusive single-thin fixture). Metadata stays
        // growth-only: pool overhead makes absolute metadata incomparable.
        let mut next = self.usage.clone();
        next.observe(&s)?;
        if s.data_used > crate::create::LV_BYTES {
            return Err(USAGE_DATA_ABSOLUTE.into());
        }
        // Interval accounting is derived from the committed sample only and
        // never governs admission; a refused sample above never reaches it.
        let mut interval = self.interval;
        if let Some(iv) = interval.as_mut().filter(|iv| iv.end.is_none()) {
            iv.data.push(s.data_used);
            iv.meta.push(s.meta_used);
            iv.count = iv.count.checked_add(1).ok_or("interval count overflow")?;
        }
        self.usage = next;
        self.interval = interval;
        Ok(())
    }

    /// Opens the one connect interval at the committed last sample. Refused
    /// without a committed sample or when an interval already began.
    pub fn begin_interval(&mut self) -> Result<(), String> {
        if self.interval.is_some() {
            return Err(INTERVAL_ORDER.into());
        }
        let (Some(d), Some(m)) = (self.usage.data, self.usage.meta) else {
            return Err(INTERVAL_MISSING.into());
        };
        if self.usage.reads == 0 {
            return Err(INTERVAL_MISSING.into());
        }
        self.interval = Some(Interval {
            start: self.usage.reads,
            end: None,
            data: Track::new(d.last),
            meta: Track::new(m.last),
            count: 1,
        });
        Ok(())
    }

    /// Freezes the open interval at the committed read ordinal. Requires
    /// at least one fresh committed sample after the start and an exact
    /// count of `1 + (end - start)`.
    pub fn end_interval(&mut self) -> Result<(), String> {
        let Some(iv) = self.interval.as_mut() else {
            return Err(INTERVAL_ORDER.into());
        };
        if iv.end.is_some() {
            return Err(INTERVAL_ORDER.into());
        }
        let end = self.usage.reads;
        let fresh = end.checked_sub(iv.start).ok_or(INTERVAL_STALE)?;
        if fresh == 0 {
            return Err(INTERVAL_STALE.into());
        }
        if fresh.checked_add(1) != Some(iv.count) {
            return Err(INTERVAL_MISSING.into());
        }
        iv.end = Some(end);
        Ok(())
    }

    /// The frozen interval's `ConnectUsage` line; refused unless ended.
    pub fn interval_summary(&self) -> Result<String, String> {
        let Some(iv) = self.interval else {
            return Err(INTERVAL_MISSING.into());
        };
        let Some(end) = iv.end else {
            return Err(INTERVAL_ORDER.into());
        };
        if end.checked_sub(iv.start).and_then(|f| f.checked_add(1)) != Some(iv.count)
            || end > self.usage.reads
        {
            return Err(INTERVAL_STALE.into());
        }
        let (d, m) = (iv.data, iv.meta);
        Ok(format!(
            "ConnectUsage start_read={} end_read={end} samples={} data_first={} data_peak={} data_last={} meta_first={} meta_peak={} meta_last={}\n",
            iv.start, iv.count, d.first, d.peak, d.last, m.first, m.peak, m.last
        ))
    }

    pub fn check(&mut self, vg_uuid: &str, pool_uuid: &str, lvs: Totals) -> Result<(), String> {
        self.check_with(&mut kernel::Real, vg_uuid, pool_uuid, lvs)
    }
}

/// After [`run`]: on success without pressure, append the summary through
/// `out` (its failure propagates). Pressure or failure prints nothing more.
pub fn finish(
    res: Result<bool, String>,
    usage: &Usage,
    samples: u32,
    out: impl FnOnce(String) -> Result<(), String>,
) -> Result<bool, String> {
    match res? {
        true => Ok(true),
        false => {
            out(usage.summary(samples)?)?;
            Ok(false)
        }
    }
}

/// `monitor-usage VG_UUID POOL_UUID HOSTNAME SAMPLES`: `monitor-active`
/// that also tracks kernel data and metadata used bytes across every guard
/// via [`Usage`], refuses growth above one lab charge, and on full success
/// without pressure appends one flushed `usage` summary line.
pub fn monitor_usage(
    vg_uuid: &str,
    pool_uuid: &str,
    host: &str,
    samples: &str,
) -> Result<bool, String> {
    let n = parse_samples(samples)?;
    let mut usage = Usage::default();
    let res = monitor_mode(
        Mode::Active,
        vg_uuid,
        pool_uuid,
        host,
        samples,
        Some(&mut usage),
    );
    finish(res, &usage, n, emit)
}

fn emit(line: String) -> Result<(), String> {
    use std::io::Write;
    let mut so = std::io::stdout().lock();
    writeln!(so, "{line}")
        .and_then(|()| so.flush())
        .map_err(|_| "output failed".to_string())
}

/// `monitor-active VG_UUID POOL_UUID HOSTNAME SAMPLES`: `monitor-pool` with
/// the active-layout kernel veto, for a thin LV active in the lab fixture.
pub fn monitor_active(
    vg_uuid: &str,
    pool_uuid: &str,
    host: &str,
    samples: &str,
) -> Result<bool, String> {
    monitor_mode(Mode::Active, vg_uuid, pool_uuid, host, samples, None)
}

/// `usage` is only `Some` for `monitor-usage`, always with [`Mode::Active`].
fn monitor_mode(
    mode: Mode,
    vg_uuid: &str,
    pool_uuid: &str,
    host: &str,
    samples: &str,
    usage: Option<&mut Usage>,
) -> Result<bool, String> {
    monitor_mode_with(mode, vg_uuid, pool_uuid, host, samples, usage, None)
}

/// [`monitor_mode`] with an optional `monitor-transfer` hook, which requires
/// `usage` (and so active mode).
fn monitor_mode_with(
    mode: Mode,
    vg_uuid: &str,
    pool_uuid: &str,
    host: &str,
    samples: &str,
    mut usage: Option<&mut Usage>,
    xfer: Option<&std::cell::RefCell<Transfer<'_>>>,
) -> Result<bool, String> {
    if xfer.is_some() && usage.is_none() {
        return Err("transfer requires usage".into());
    }
    if usage.is_some() && mode != Mode::Active {
        return Err("usage requires active mode".into());
    }
    let samples = parse_samples(samples)?;
    let id = PoolIdentity {
        vg_name: "csilab",
        vg_uuid,
        lv_name: "pool",
        lv_uuid: pool_uuid,
    };
    id.validate().map_err(|_| "invalid identity")?;
    let boot = check_guest(vg_uuid, pool_uuid, host)?;
    let demand = Demand {
        data: fixed_size()?.lv_bytes(),
        meta: META_CHARGE,
    };
    let start = Instant::now();
    let poller = PoolPoller::new(id, LvsRunner, Mono(start), POLL_TIMEOUT).map_err(|_| "poller")?;
    let mut m = PoolMonitor::new(poller, POLICY, INTERVAL).map_err(|_| "monitor")?;
    let mut clock = Mono(start);
    // One pin per invocation: never reset, so drift ends the run.
    let mut active = kernel::ActiveGuard::default();
    let mut inactive = kernel::InactiveGuard::default();
    let (guard, out) = hooked(
        xfer,
        || {
            match check_guest(vg_uuid, pool_uuid, host)? {
                b if b == boot => {}
                _ => return Err("boot changed".into()),
            }
            // Both kernel reads must match this sample's `lvs` geometry.
            let t = mode.kernel_check(
                &mut active,
                &mut inactive,
                usage.as_deref_mut(),
                vg_uuid,
                pool_uuid,
            )?;
            Ok((t, usage.as_deref().and_then(Usage::last)))
        },
        emit,
    );
    run_geom(
        &mut m,
        samples,
        demand,
        mode.geometry(),
        guard,
        || clock.now(),
        |ms| std::thread::sleep(Duration::from_millis(ms)),
        out,
    )
}

/// `monitor-transfer VG_UUID POOL_UUID HOSTNAME SAMPLES` (Linux only):
/// `monitor-usage` where each sample's pre guard also takes one native
/// DRBD 9.3.4 transfer dump, and each sample line carries the bracketing
/// kernel used bytes plus the redacted transfer line. Read-only observer:
/// no first-use or ownership authority, no rebaseline, no retries.
#[cfg(target_os = "linux")]
pub fn monitor_transfer(
    vg_uuid: &str,
    pool_uuid: &str,
    host: &str,
    samples: &str,
) -> Result<bool, String> {
    let n = parse_samples(samples)?;
    let mut usage = Usage::default();
    let x = std::cell::RefCell::new(Transfer::new(|| {
        drbd_csi::genl::dump_drbd_934_transfer().map_err(|_| TRANSFER_DUMP_FAILED.to_string())
    }));
    let res = monitor_mode_with(
        Mode::Active,
        vg_uuid,
        pool_uuid,
        host,
        samples,
        Some(&mut usage),
        Some(&x),
    );
    finish(res, &usage, n, emit)
}

#[path = "monitor/copy.rs"]
mod copy;

/// `monitor-copy VG_UUID POOL_UUID HOSTNAME SAMPLES` (Linux only, 3..=60):
/// `monitor-transfer` from a joined first-use pair through active copy to
/// Established, with one typed copy point per sample and one summary of the
/// lifetime usage plus the copy-window peaks. Measurement only.
#[cfg(target_os = "linux")]
pub fn monitor_copy(
    vg_uuid: &str,
    pool_uuid: &str,
    host: &str,
    samples: &str,
) -> Result<bool, String> {
    let n = copy::parse_copy_samples(samples)?;
    let mut usage = Usage::default();
    let c = std::cell::RefCell::new(copy::Observation::default());
    let x = std::cell::RefCell::new(copy::transfer(&c, || {
        drbd_csi::genl::dump_drbd_934_copy().map_err(|_| TRANSFER_DUMP_FAILED.to_string())
    }));
    let res = monitor_mode_with(
        Mode::Active,
        vg_uuid,
        pool_uuid,
        host,
        samples,
        Some(&mut usage),
        Some(&x),
    );
    drop(x);
    copy::finish_copy(res, &usage, &c.borrow(), n, emit)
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

    /// Each run takes 10 ms of fake time.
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
        report_attr("twi-aotz--", data_mib, data_pct, meta_mib, meta_pct)
    }

    fn report_attr(
        attr: &str,
        data_mib: u64,
        data_pct: &str,
        meta_mib: u64,
        meta_pct: &str,
    ) -> Result<Vec<u8>, RunError> {
        Ok(serde_json::json!({"report": [{"lv": [{
            "vg_name": "csilab", "vg_uuid": VU, "lv_name": "pool", "lv_uuid": LU,
            "lv_attr": attr,
            "lv_size": (data_mib * MIB).to_string(),
            "lv_metadata_size": (meta_mib * MIB).to_string(),
            "data_percent": data_pct, "metadata_percent": meta_pct
        }]}]})
        .to_string()
        .into_bytes())
    }

    /// Room for exactly one full charge (128 + 64 reserve <= 230.4 < 320).
    fn fits() -> Result<Vec<u8>, RunError> {
        report(256, "10.00", 8, "1.00")
    }
    fn short_data() -> Result<Vec<u8>, RunError> {
        report(256, "60.00", 8, "1.00")
    }
    fn short_meta() -> Result<Vec<u8>, RunError> {
        report(256, "10.00", 4, "1.00")
    }

    struct Rig {
        m: PoolMonitor<'static, Fake, Clk>,
        clk: Clk,
        script: Script,
    }

    fn rig(outs: Vec<Result<Vec<u8>, RunError>>) -> Rig {
        let clk = Clk::default();
        let script: Script = Rc::new(RefCell::new(outs.into()));
        let p = PoolPoller::new(
            TID,
            Fake(script.clone(), clk.clone()),
            clk.clone(),
            POLL_TIMEOUT,
        )
        .unwrap();
        let m = PoolMonitor::new(p, POLICY, INTERVAL).unwrap();
        Rig { m, clk, script }
    }

    fn go(r: &mut Rig, n: u32) -> (Result<bool, String>, Vec<String>) {
        go_with(r, n, |_, _| Ok(()))
    }

    /// `guard(call, clock)` sees its 1-based call number: sample `s` checks
    /// at call `2s - 1` before the poll and `2s` after it.
    fn go_with(
        r: &mut Rig,
        n: u32,
        mut guard: impl FnMut(u32, &Cell<Millis>) -> Result<(), String>,
    ) -> (Result<bool, String>, Vec<String>) {
        let mut lines = Vec::new();
        let (c0, c1, c2) = (r.clk.0.clone(), r.clk.0.clone(), r.clk.0.clone());
        let mut k = 0;
        let res = run(
            &mut r.m,
            n,
            D,
            || {
                k += 1;
                guard(k, &c0)
            },
            || c1.get(),
            |ms| c2.set(c2.get() + ms),
            |l| {
                lines.push(l);
                Ok(())
            },
        );
        (res, lines)
    }

    fn fail_at(at: u32) -> impl FnMut(u32, &Cell<Millis>) -> Result<(), String> {
        move |k, _| {
            if k == at {
                Err("boot changed".into())
            } else {
                Ok(())
            }
        }
    }

    fn statuses(lines: &[String]) -> Vec<&str> {
        lines
            .iter()
            .map(|l| l.rsplit(' ').next().unwrap())
            .collect()
    }

    #[test]
    fn sample_counts_are_canonical_and_bounded() {
        assert_eq!(parse_samples("1"), Ok(1));
        assert_eq!(parse_samples("60"), Ok(60));
        for bad in [
            "", "0", "61", "01", "+1", "-1", " 1", "1 ", "1.0", "100", "x",
        ] {
            assert!(parse_samples(bad).is_err(), "{bad:?}");
        }
        let mut r = rig(vec![]);
        assert!(go(&mut r, 0).0.is_err());
        assert!(go(&mut r, 61).0.is_err());
    }

    #[test]
    fn initial_refusal_then_admit_on_next_poll() {
        let mut r = rig(vec![short_data(), short_meta(), fits(), fits()]);
        let (res, lines) = go(&mut r, 4);
        assert_eq!(res, Ok(true));
        assert_eq!(
            statuses(&lines),
            ["InsufficientData", "InsufficientMeta", "Held", "Held"]
        );
        assert!(lines[0].starts_with("sample 1 data_total=268435456 "));
        assert!(r.script.borrow().is_empty());
        // Exactly one charge: a second identical one does not fit.
        assert_eq!(
            r.m.admit(ReservationId(2), D),
            Err(Refusal::InsufficientData)
        );
        assert!(r.m.release(ID));
    }

    #[test]
    fn held_pressure_recovery_without_double_charge() {
        let mut r = rig(vec![fits(), short_data(), short_meta(), fits()]);
        let (res, lines) = go(&mut r, 4);
        assert_eq!(res, Ok(true), "pressure is sticky after recovery");
        assert_eq!(
            statuses(&lines),
            ["Held", "InsufficientData", "InsufficientMeta", "Held"]
        );
        assert_eq!(r.m.admit(ID, D), Err(Refusal::DuplicateReservation));
        assert_eq!(
            r.m.admit(ReservationId(2), D),
            Err(Refusal::InsufficientData)
        );
        assert!(r.m.release(ID));
        assert!(!r.m.release(ID));
    }

    #[test]
    fn steady_headroom_succeeds_on_schedule() {
        let mut r = rig(vec![fits(), fits(), fits()]);
        let (res, lines) = go(&mut r, 3);
        assert_eq!(res, Ok(false));
        assert_eq!(statuses(&lines), ["Held"; 3]);
        // Polls complete at 10, 1020, 2030: completion plus interval.
        assert_eq!(r.m.next_due(), Some(3_030));
    }

    #[test]
    fn poll_failure_stops_without_retry() {
        let mut r = rig(vec![fits(), Err(RunError::NonZero), fits()]);
        let (res, lines) = go(&mut r, 3);
        assert_eq!(res, Err("poll failed: Run(NonZero)".into()));
        assert_eq!(lines.len(), 1);
        assert_eq!(r.script.borrow().len(), 1, "no further LVM action");
    }

    #[test]
    fn guard_failure_stops_before_polling() {
        let mut r = rig(vec![fits(), fits()]);
        // Call 3 is the pre-poll check of sample 2.
        let (res, lines) = go_with(&mut r, 2, fail_at(3));
        assert_eq!(res, Err("boot changed".into()));
        assert_eq!(statuses(&lines), ["Held"]);
        assert_eq!(r.script.borrow().len(), 1);
    }

    #[test]
    fn guard_failure_after_first_poll_reports_nothing_and_charges_nothing() {
        let mut r = rig(vec![fits(), fits()]);
        let (res, lines) = go_with(&mut r, 2, fail_at(2));
        assert_eq!(res, Err("boot changed".into()));
        assert!(lines.is_empty());
        assert_eq!(r.script.borrow().len(), 1, "no next poll");
        // No charge was taken: the single full charge still fits.
        assert_eq!(r.m.admit(ID, D), Ok(()));
    }

    #[test]
    fn guard_failure_after_pressure_sample_reports_nothing() {
        let mut r = rig(vec![fits(), short_data(), fits()]);
        let (res, lines) = go_with(&mut r, 3, fail_at(4));
        assert_eq!(res, Err("boot changed".into()));
        assert_eq!(statuses(&lines), ["Held"]);
        assert_eq!(r.script.borrow().len(), 1, "no next poll");
        assert!(r.m.release(ID));
        assert!(!r.m.release(ID), "exactly one charge");
    }

    #[test]
    fn guard_failure_during_recovery_reports_nothing() {
        let mut r = rig(vec![fits(), short_data(), fits(), fits()]);
        let (res, lines) = go_with(&mut r, 4, fail_at(6));
        assert_eq!(res, Err("boot changed".into()));
        assert_eq!(statuses(&lines), ["Held", "InsufficientData"]);
        assert_eq!(r.script.borrow().len(), 1, "no next poll");
        assert!(r.m.release(ID));
        assert!(!r.m.release(ID), "exactly one charge");
    }

    #[test]
    fn slow_postcheck_makes_the_sample_stale() {
        for at in [2, 4] {
            let mut r = rig(vec![fits(), short_data(), fits()]);
            let (res, lines) = go_with(&mut r, 3, |k, c| {
                if k == at {
                    c.set(c.get() + POLICY.max_age + 1);
                }
                Ok(())
            });
            assert_eq!(res, Err("capacity: Stale".into()), "call {at}");
            assert_eq!(lines.len() as u32, at / 2 - 1);
            assert_eq!(r.script.borrow().len() as u32, 3 - at / 2);
        }
    }

    fn delay_at(plan: Vec<(u32, Millis)>) -> impl FnMut(u32, &Cell<Millis>) -> Result<(), String> {
        move |k, c| {
            for &(at, ms) in &plan {
                if k == at {
                    c.set(c.get() + ms);
                }
            }
            Ok(())
        }
    }

    #[test]
    fn slow_first_guard_means_no_poll() {
        let mut r = rig(vec![fits(), fits()]);
        let (res, lines) = go_with(&mut r, 2, delay_at(vec![(1, POLICY.max_age + 1)]));
        assert_eq!(res, Err("capacity: Stale".into()));
        assert!(lines.is_empty());
        assert_eq!(r.script.borrow().len(), 2, "no poll");
        assert!(!r.m.release(ID), "no charge");
    }

    #[test]
    fn slow_later_first_guard_keeps_held_charge_without_poll() {
        let mut r = rig(vec![fits(), fits(), fits()]);
        let (res, lines) = go_with(&mut r, 3, delay_at(vec![(3, POLICY.max_age + 1)]));
        assert_eq!(res, Err("capacity: Stale".into()));
        assert_eq!(statuses(&lines), ["Held"]);
        assert_eq!(r.script.borrow().len(), 2, "no further polls");
        assert!(r.m.release(ID) && !r.m.release(ID), "exactly one charge");
    }

    #[test]
    fn split_guard_delays_are_cumulative() {
        // The poll itself takes 10 ms of fake time.
        let a = POLICY.max_age / 2;
        for (first, later) in [(1, 2), (3, 4)] {
            // Exact inclusive boundary passes.
            let b = POLICY.max_age - 10 - a;
            let mut r = rig(vec![fits(), fits()]);
            let (res, lines) = go_with(&mut r, 2, delay_at(vec![(first, a), (later, b)]));
            assert_eq!(res, Ok(false));
            assert_eq!(statuses(&lines), ["Held", "Held"]);
            assert!(r.m.release(ID) && !r.m.release(ID));
            // One more millisecond: no admission, no line, no later poll.
            let mut r = rig(vec![fits(), fits(), fits()]);
            let (res, lines) = go_with(&mut r, 3, delay_at(vec![(first, a), (later, b + 1)]));
            assert_eq!(res, Err("capacity: Stale".into()));
            let done = (first / 2) as usize;
            assert_eq!(lines.len(), done);
            assert_eq!(r.script.borrow().len(), 2 - done, "no later poll");
            assert_eq!(r.m.release(ID), done == 1, "no leaked proposed charge");
        }
    }

    #[test]
    fn first_guard_at_exact_boundary_then_poll_is_stale() {
        let mut r = rig(vec![fits(), fits()]);
        let (res, lines) = go_with(&mut r, 2, delay_at(vec![(1, POLICY.max_age)]));
        // Passes the pre-tick check, but the poll's 10 ms ages it out.
        assert_eq!(res, Err("capacity: Stale".into()));
        assert!(lines.is_empty());
        assert_eq!(r.script.borrow().len(), 1);
        assert!(!r.m.release(ID));
    }

    #[test]
    fn regressed_clock_during_postcheck_is_refused() {
        let mut r = rig(vec![fits(), fits()]);
        let (res, lines) = go_with(&mut r, 2, |k, c| {
            if k == 2 {
                c.set(c.get() - 1);
            }
            Ok(())
        });
        assert_eq!(res, Err("capacity: Future".into()));
        assert!(lines.is_empty());
        assert_eq!(r.script.borrow().len(), 1);
    }

    #[test]
    fn output_failure_stops_without_further_polls() {
        let mut r = rig(vec![fits(), fits(), fits()]);
        let c = r.clk.0.clone();
        let res = run(
            &mut r.m,
            3,
            D,
            || Ok(()),
            || c.get(),
            |ms| c.set(c.get() + ms),
            |_| Err("output failed".into()),
        );
        assert_eq!(res, Err("output failed".into()));
        assert_eq!(r.script.borrow().len(), 2, "no later poll");
    }

    #[test]
    fn full_data_then_full_metadata_then_recovery() {
        let mut r = rig(vec![
            fits(),
            report(256, "100.00", 8, "1.00"),
            report(256, "10.00", 8, "100.00"),
            fits(),
        ]);
        let (res, lines) = go(&mut r, 4);
        assert_eq!(res, Ok(true), "pressure is sticky after recovery");
        assert_eq!(
            statuses(&lines),
            ["Held", "InsufficientData", "InsufficientMeta", "Held"]
        );
        assert_eq!(r.m.admit(ID, D), Err(Refusal::DuplicateReservation));
        assert_eq!(
            r.m.admit(ReservationId(2), D),
            Err(Refusal::InsufficientData)
        );
        assert!(r.m.release(ID));
        assert!(!r.m.release(ID), "exactly one charge");
    }

    #[test]
    fn unhealthy_pool_attr_fails_closed() {
        let mut r = rig(vec![
            fits(),
            report_attr("twi-aotzF-", 256, "10.00", 8, "1.00"),
            fits(),
        ]);
        let (res, lines) = go(&mut r, 3);
        let e = res.unwrap_err();
        assert!(e.starts_with("poll failed"), "{e}");
        assert!(!e.contains(VU) && !e.contains(LU), "no UUIDs in errors");
        assert_eq!(statuses(&lines), ["Held"]);
        assert_eq!(r.script.borrow().len(), 1);
    }

    /// Guard = kernel veto over scripted framed status and identity reads.
    fn kernel_guard(
        f: Rc<RefCell<kernel::fake::Fake>>,
    ) -> impl FnMut(u32, &Cell<Millis>) -> Result<(), String> {
        move |_, _| kernel::check_with(&mut *f.borrow_mut(), VU, LU)
    }

    #[test]
    fn kernel_veto_passes_good_status_on_both_sides() {
        use kernel::fake::*;
        let f = Rc::new(RefCell::new(with_mapper(vec![healthy(); 4])));
        let mut r = rig(vec![fits(), fits()]);
        let (res, lines) = go_with(&mut r, 2, kernel_guard(f.clone()));
        assert_eq!(res, Ok(false));
        assert_eq!(statuses(&lines), ["Held", "Held"]);
        assert_eq!(f.borrow().status_calls, 4);
    }

    #[test]
    fn kernel_exhaustion_after_good_lvs_prints_no_held() {
        use kernel::fake::*;
        let bad = [
            line("7 2048/2048 400/4096 - rw discard_passdown queue_if_no_space - 1024 "),
            line("7 100/2048 4096/4096 - rw discard_passdown queue_if_no_space - 1024"),
            line("7 100/2048 400/4096 - rw discard_passdown queue_if_no_space needs_check 1024 "),
            line("Fail"),
            Err("dmsetup failed".into()),
        ];
        for b in bad {
            // Sample 1 good; sample 2 precheck good, postcheck bad.
            let f = Rc::new(RefCell::new(with_mapper(vec![
                healthy(),
                healthy(),
                healthy(),
                b.clone(),
            ])));
            let mut r = rig(vec![fits(), fits(), fits()]);
            let (res, lines) = go_with(&mut r, 3, kernel_guard(f.clone()));
            assert!(res.is_err(), "{b:?}");
            assert_eq!(statuses(&lines), ["Held"], "{b:?}");
            assert_eq!(r.script.borrow().len(), 1, "no next poll");
            assert_eq!(f.borrow().status_calls, 4, "never retried");
        }
    }

    #[test]
    fn kernel_veto_on_first_postcheck_charges_nothing() {
        use kernel::fake::*;
        let f = Rc::new(RefCell::new(with_mapper(vec![
            healthy(),
            line("7 2048/2048 400/4096 - rw discard_passdown queue_if_no_space - 1024 "),
        ])));
        let mut r = rig(vec![fits(), fits()]);
        let (res, lines) = go_with(&mut r, 2, kernel_guard(f));
        assert_eq!(res, Err("kernel pool metadata full".into()));
        assert!(lines.is_empty());
        assert_eq!(r.m.admit(ID, D), Ok(()), "no charge taken");
    }

    #[test]
    fn kernel_equalities_hold_on_every_guard() {
        use kernel::fake::*;
        for s in [data_line(data_edge()), meta_line(meta_edge())] {
            let f = Rc::new(RefCell::new(with_mapper(vec![s.clone(); 6])));
            let mut r = rig(vec![fits(), fits(), fits()]);
            let (res, lines) = go_with(&mut r, 3, kernel_guard(f.clone()));
            assert_eq!(res, Ok(false), "{s:?}");
            assert_eq!(statuses(&lines), ["Held"; 3]);
            assert_eq!(f.borrow().status_calls, 6);
            assert!(r.script.borrow().is_empty());
        }
    }

    #[test]
    fn kernel_shortage_with_ample_lvs_never_reports_held() {
        use kernel::fake::*;
        let shorts = [
            (data_line(data_edge() + 1), kernel::DATA_SHORT),
            (meta_line(meta_edge() + 1), kernel::META_SHORT),
        ];
        for (b, e) in shorts.clone() {
            // First sample precheck short: no poll, no admission.
            let f = Rc::new(RefCell::new(with_mapper(vec![b.clone()])));
            let mut r = rig(vec![fits(), fits()]);
            let (res, lines) = go_with(&mut r, 2, kernel_guard(f.clone()));
            assert_eq!(res, Err(e.into()));
            assert!(lines.is_empty());
            assert_eq!(f.borrow().status_calls, 1);
            assert_eq!(r.script.borrow().len(), 2, "no poll");
            assert_eq!(r.m.admit(ID, D), Err(Refusal::Missing));
            assert!(!r.m.release(ID), "no charge taken");

            // First sample postcheck short: polled, nothing printed or held.
            let f = Rc::new(RefCell::new(with_mapper(vec![healthy(), b.clone()])));
            let mut r = rig(vec![fits(), fits()]);
            let (res, lines) = go_with(&mut r, 2, kernel_guard(f.clone()));
            assert_eq!(res, Err(e.into()));
            assert!(lines.is_empty());
            assert_eq!(f.borrow().status_calls, 2);
            assert_eq!(r.script.borrow().len(), 1);
            assert_eq!(r.m.admit(ID, D), Ok(()), "no charge taken");

            // Later precheck and later postcheck short: earlier charge held.
            for (pre, calls, left) in [(true, 3, 2), (false, 4, 1)] {
                let mut q = vec![healthy(), healthy()];
                if !pre {
                    q.push(healthy());
                }
                q.push(b.clone());
                let f = Rc::new(RefCell::new(with_mapper(q)));
                let mut r = rig(vec![fits(), fits(), fits()]);
                let (res, lines) = go_with(&mut r, 3, kernel_guard(f.clone()));
                assert_eq!(res, Err(e.into()));
                assert_eq!(statuses(&lines), ["Held"]);
                assert_eq!(f.borrow().status_calls, calls, "no further reads");
                assert_eq!(r.script.borrow().len(), left);
                assert_eq!(r.m.admit(ID, D), Err(Refusal::DuplicateReservation));
                assert!(r.m.release(ID));
                assert!(!r.m.release(ID), "exactly one charge");
            }
        }
        // Recovery on a fresh invocation once the kernel covers the charge.
        let f = Rc::new(RefCell::new(with_mapper(vec![healthy(); 4])));
        let mut r = rig(vec![fits(), fits()]);
        let (res, lines) = go_with(&mut r, 2, kernel_guard(f.clone()));
        assert_eq!(res, Ok(false));
        assert_eq!(statuses(&lines), ["Held", "Held"]);
        assert_eq!(f.borrow().status_calls, 4);
        let e = format!("{:?}", shorts.map(|(_, e)| e));
        assert!(!e.contains(VU) && !e.contains(LU) && !e.contains("253"));
    }

    /// The actual `monitor-pool` caller path: [`run_geom`] with
    /// [`Mode::Inactive`] geometry and one invocation-owned
    /// [`kernel::InactiveGuard`] through [`inactive_totals_with`]. `edit`
    /// mutates the kernel fake just before guard call `at` (odd = pre-poll).
    fn go_inactive(
        r: &mut Rig,
        n: u32,
        f: Rc<RefCell<kernel::fake::Fake>>,
        at: u32,
        edit: impl Fn(&mut kernel::fake::Fake),
    ) -> (Result<bool, String>, Vec<String>) {
        let mut g = kernel::InactiveGuard::default();
        let mut lines = Vec::new();
        let mut k = 0;
        let (c1, c2) = (r.clk.0.clone(), r.clk.0.clone());
        let res = run_geom(
            &mut r.m,
            n,
            D,
            Mode::Inactive.geometry(),
            || {
                k += 1;
                if k == at {
                    edit(&mut f.borrow_mut());
                }
                inactive_totals_with(&mut g, &mut *f.borrow_mut(), VU, LU)
            },
            || c1.get(),
            |ms| c2.set(c2.get() + ms),
            |l| {
                lines.push(l);
                Ok(())
            },
        );
        (res, lines)
    }

    /// Mapper-resolved inactive fixture over the 512 MiB pool.
    fn big_mapper(status: Vec<Result<Vec<u8>, String>>) -> kernel::fake::Fake {
        use kernel::fake::*;
        let mut f = with_mapper(status);
        f.files.insert(
            "/sys/dev/block/253:4/size".into(),
            format!("{BIG_SECTORS}\n").into_bytes(),
        );
        f
    }

    #[test]
    fn inactive_rejects_replaced_identity_even_with_matching_arguments() {
        let mut f = kernel::fake::with_mapper(vec![kernel::fake::healthy()]);
        let mut g = kernel::InactiveGuard::default();
        g.status_with(&mut f, VU, LU).unwrap();
        let other = "CCCCCC-bbbb-cccc-dddd-eeee-ffff-gggggg";
        f.files.insert(
            "/sys/dev/block/253:4/dm/uuid".into(),
            format!("{}\n", kernel::expected_uuid(other, LU)).into_bytes(),
        );
        assert_eq!(
            g.status_with(&mut f, other, LU).unwrap_err(),
            kernel::ACTIVE_DRIFT
        );
        assert_eq!(f.status_calls, 1);
    }

    #[test]
    fn inactive_geometry_is_required_and_usage_churn_passes() {
        use kernel::fake::*;
        assert!(Mode::Inactive.geometry() && Mode::Active.geometry());
        let f = Rc::new(RefCell::new(with_mapper(vec![
            data_line(500),
            meta_line(200),
            healthy(),
            data_line(600),
        ])));
        let mut r = rig(vec![fits(), report(256, "20.00", 8, "3.00")]);
        let (res, lines) = go_inactive(&mut r, 2, f.clone(), 0, |_| {});
        assert_eq!(res, Ok(false));
        assert_eq!(statuses(&lines), ["Held", "Held"]);
        assert_eq!(f.borrow().status_calls, 4, "exactly one read per guard");
        assert!(r.script.borrow().is_empty());
    }

    #[test]
    fn inactive_target_or_geometry_drift_stops_without_line() {
        use kernel::fake::Fake;
        use kernel::fake::*;
        let rebind = |g: &mut Fake| {
            // Same UUID, name and size behind another device number.
            for k in ["dev", "dm/name", "dm/uuid", "size"] {
                let v = g.files[&format!("/sys/dev/block/253:4/{k}")].clone();
                g.files.insert(format!("/sys/dev/block/253:5/{k}"), v);
            }
            g.files
                .insert("/sys/dev/block/253:5/dev".into(), b"253:5\n".to_vec());
            g.mapper = Some((253 << 8) | 5);
        };
        let grow = |g: &mut Fake| {
            g.files.insert(
                "/sys/dev/block/253:4/size".into(),
                format!("{BIG_SECTORS}\n").into_bytes(),
            );
        };
        let missing = |g: &mut Fake| {
            g.files.remove("/sys/dev/block/253:4/dm/uuid");
        };
        type Case = (
            &'static str,
            u32,
            Box<dyn Fn(&mut Fake)>,
            Option<&'static str>,
        );
        let cases: Vec<Case> = vec![
            (
                "rebind between ticks",
                3,
                Box::new(rebind),
                Some(kernel::ACTIVE_DRIFT),
            ),
            (
                "rebind within poll",
                4,
                Box::new(rebind),
                Some(kernel::ACTIVE_DRIFT),
            ),
            (
                "sectors between ticks",
                3,
                Box::new(grow),
                Some(kernel::ACTIVE_DRIFT),
            ),
            (
                "sectors within poll",
                4,
                Box::new(grow),
                Some(kernel::ACTIVE_DRIFT),
            ),
            ("missing target", 3, Box::new(missing), None),
            ("missing within poll", 4, Box::new(missing), None),
        ];
        for (what, at, edit, want) in cases {
            let f = Rc::new(RefCell::new(with_mapper(vec![healthy(); 4])));
            let mut r = rig(vec![fits(), fits(), fits()]);
            let (res, lines) = go_inactive(&mut r, 3, f.clone(), at, edit);
            let e = res.unwrap_err();
            if let Some(w) = want {
                assert_eq!(e, w, "{what}");
            }
            assert!(!e.contains(VU) && !e.contains(LU) && !e.contains("253"));
            assert_eq!(statuses(&lines), ["Held"], "{what}: earlier line kept");
            assert_eq!(f.borrow().status_calls, at - 1, "{what}: no status");
            let left = if at == 3 { 2 } else { 1 };
            assert_eq!(r.script.borrow().len(), left, "{what}: no continuation");
            assert!(r.m.release(ID) && !r.m.release(ID), "{what}: one charge");
        }
        // Healthy but enlarged metadata, on the first post-poll (no line,
        // no charge) and between ticks after Held.
        let bigger = || line("7 100/4096 400/4096 - rw discard_passdown queue_if_no_space - 1024 ");
        for (st, held, left) in [
            (vec![healthy(), bigger()], 0, 1),
            (vec![healthy(), healthy(), bigger()], 1, 1),
        ] {
            let n = st.len() as u32;
            let f = Rc::new(RefCell::new(with_mapper(st)));
            let mut r = rig(vec![fits(), fits()]);
            let (res, lines) = go_inactive(&mut r, 2, f.clone(), 0, |_| {});
            assert_eq!(res, Err(kernel::ACTIVE_DRIFT.into()));
            assert_eq!(lines.len(), held, "no Held on drift");
            assert_eq!(f.borrow().status_calls, n, "no extra status");
            assert_eq!(r.script.borrow().len(), left);
        }
        // Failed read after Held: no line, no retry.
        let f = Rc::new(RefCell::new(with_mapper(vec![
            healthy(),
            healthy(),
            healthy(),
            Err("dmsetup failed".into()),
        ])));
        let mut r = rig(vec![fits(), fits(), fits()]);
        let (res, lines) = go_inactive(&mut r, 3, f.clone(), 0, |_| {});
        assert!(res.is_err());
        assert_eq!(statuses(&lines), ["Held"]);
        assert_eq!(f.borrow().status_calls, 4, "never retried");
        assert_eq!(r.script.borrow().len(), 1);
    }

    #[test]
    fn inactive_stale_lvs_geometry_is_refused_before_admission() {
        use kernel::fake::*;
        for stale in [
            report(512, "10.00", 8, "1.00"),
            report(128, "10.00", 8, "1.00"),
            report(256, "10.00", 16, "1.00"),
            report(256, "10.00", 4, "1.00"),
        ] {
            // First sample: nothing printed, nothing charged.
            let f = Rc::new(RefCell::new(with_mapper(vec![healthy(); 2])));
            let mut r = rig(vec![stale.clone(), fits()]);
            let (res, lines) = go_inactive(&mut r, 2, f.clone(), 0, |_| {});
            assert_eq!(res, Err(GEOMETRY_MISMATCH.into()));
            assert!(lines.is_empty());
            assert_eq!(f.borrow().status_calls, 2);
            assert_eq!(r.script.borrow().len(), 1, "no next poll");
            assert!(!r.m.release(ID), "no charge taken");
            // After Held: earlier line kept, no revalidation, no next poll.
            let f = Rc::new(RefCell::new(with_mapper(vec![healthy(); 4])));
            let mut r = rig(vec![fits(), stale, fits()]);
            let (res, lines) = go_inactive(&mut r, 3, f.clone(), 0, |_| {});
            assert_eq!(res, Err(GEOMETRY_MISMATCH.into()));
            assert_eq!(statuses(&lines), ["Held"]);
            assert_eq!(f.borrow().status_calls, 4);
            assert_eq!(r.script.borrow().len(), 1);
        }
    }

    #[test]
    fn inactive_shortage_then_fresh_guard_after_expansion_recovers() {
        use kernel::fake::*;
        for (b, e) in [
            (data_line(data_edge() + 1), kernel::DATA_SHORT),
            (meta_line(meta_edge() + 1), kernel::META_SHORT),
        ] {
            let f = Rc::new(RefCell::new(with_mapper(vec![healthy(), healthy(), b])));
            let mut r = rig(vec![fits(), fits(), fits()]);
            let (res, lines) = go_inactive(&mut r, 3, f.clone(), 0, |_| {});
            assert_eq!(res, Err(e.into()));
            assert_eq!(statuses(&lines), ["Held"], "no Held one block short");
            assert_eq!(f.borrow().status_calls, 3, "never retried");
            assert_eq!(r.script.borrow().len(), 2, "no next poll");
        }
        // The pre-expansion guard refuses the extended pool...
        let f = Rc::new(RefCell::new(with_mapper(vec![healthy(), healthy()])));
        let mut r = rig(vec![fits(), big_fits()]);
        let (res, lines) = go_inactive(&mut r, 2, f.clone(), 3, |g| {
            let b = big_mapper(vec![big_healthy()]);
            g.files = b.files;
            g.status = b.status;
        });
        assert_eq!(res, Err(kernel::ACTIVE_DRIFT.into()));
        assert_eq!(statuses(&lines), ["Held"]);
        assert_eq!(f.borrow().status_calls, 2);
        // ...and a fresh invocation with a fresh guard and matching lvs passes.
        let f = Rc::new(RefCell::new(big_mapper(vec![big_healthy(); 4])));
        let mut r = rig(vec![big_fits(), big_fits()]);
        let (res, lines) = go_inactive(&mut r, 2, f.clone(), 0, |_| {});
        assert_eq!(res, Ok(false));
        assert_eq!(statuses(&lines), ["Held", "Held"]);
        assert_eq!(f.borrow().status_calls, 4);
    }

    fn active_guard(
        f: Rc<RefCell<kernel::fake::Fake>>,
    ) -> impl FnMut(u32, &Cell<Millis>) -> Result<(), String> {
        active_edit(f, 0, |_| {})
    }

    /// The real invocation-local [`kernel::ActiveGuard`] across every guard
    /// call; `edit` mutates the kernel fake just before guard call `at`
    /// (1-based: odd = pre-poll, even = post-poll).
    fn active_edit(
        f: Rc<RefCell<kernel::fake::Fake>>,
        at: u32,
        edit: impl Fn(&mut kernel::fake::Fake),
    ) -> impl FnMut(u32, &Cell<Millis>) -> Result<(), String> {
        let mut g = kernel::ActiveGuard::default();
        move |k, _| {
            if k == at {
                edit(&mut f.borrow_mut());
            }
            g.check_with(&mut *f.borrow_mut(), VU, LU)
        }
    }

    #[test]
    fn active_varying_usage_with_fixed_geometry_stays_held() {
        use kernel::fake::*;
        let f = Rc::new(RefCell::new(active_layout(vec![
            data_line(500),
            data_line(600),
            meta_line(200),
            healthy(),
        ])));
        let mut r = rig(vec![fits(), fits()]);
        let (res, lines) = go_with(&mut r, 2, active_guard(f.clone()));
        assert_eq!(res, Ok(false));
        assert_eq!(statuses(&lines), ["Held", "Held"]);
        assert_eq!(f.borrow().status_calls, 4);
    }

    #[test]
    fn active_target_or_geometry_drift_stops_before_next_sample() {
        use kernel::fake::Fake;
        use kernel::fake::*;
        let grow = |g: &mut Fake| {
            g.files.insert(
                "/sys/block/dm-4/size".into(),
                format!("{BIG_SECTORS}\n").into_bytes(),
            );
        };
        let rebind = |g: &mut Fake| {
            // Same UUID and exact name, other valid minor.
            for k in ["dev", "dm/name", "dm/uuid", "size"] {
                let v = g.files.remove(&format!("/sys/block/dm-4/{k}")).unwrap();
                g.files.insert(format!("/sys/block/dm-5/{k}"), v);
            }
            g.files
                .insert("/sys/block/dm-5/dev".into(), b"253:5\n".to_vec());
            g.names.retain(|n| n != "dm-4");
            g.names.push("dm-5".into());
        };
        let tp = format!("{}\n", kernel::expected_uuid(VU, LU)).into_bytes();
        type Case = (
            &'static str,
            u32,
            Box<dyn Fn(&mut Fake)>,
            Option<&'static str>,
        );
        let cases: Vec<Case> = vec![
            // Between ticks: pre-poll guard of sample 2.
            (
                "grow between ticks",
                3,
                Box::new(grow),
                Some(kernel::ACTIVE_DRIFT),
            ),
            (
                "rebind between ticks",
                3,
                Box::new(rebind),
                Some(kernel::ACTIVE_DRIFT),
            ),
            (
                "missing",
                3,
                Box::new(|g: &mut Fake| g.names.retain(|n| n != "dm-4")),
                None,
            ),
            (
                "duplicate",
                3,
                Box::new(move |g: &mut Fake| {
                    g.files.insert("/sys/block/dm-0/dm/uuid".into(), tp.clone());
                }),
                None,
            ),
            (
                "wrong name",
                3,
                Box::new(|g: &mut Fake| {
                    g.files
                        .insert("/sys/block/dm-4/dm/name".into(), b"csilab-pool\n".to_vec());
                }),
                None,
            ),
            // Within one poll: post-poll guard of sample 2.
            (
                "grow within poll",
                4,
                Box::new(grow),
                Some(kernel::ACTIVE_DRIFT),
            ),
            (
                "rebind within poll",
                4,
                Box::new(rebind),
                Some(kernel::ACTIVE_DRIFT),
            ),
        ];
        for (what, at, edit, want) in cases {
            let f = Rc::new(RefCell::new(active_layout(vec![healthy(); 4])));
            let mut r = rig(vec![fits(), fits(), fits()]);
            let (res, lines) = go_with(&mut r, 3, active_edit(f.clone(), at, edit));
            let e = res.unwrap_err();
            if let Some(w) = want {
                assert_eq!(e, w, "{what}");
            }
            assert_eq!(statuses(&lines), ["Held"], "{what}: no later sample");
            assert_eq!(
                f.borrow().status_calls,
                at - 1,
                "{what}: no status on drift"
            );
            let left = if at == 3 { 2 } else { 1 };
            assert_eq!(r.script.borrow().len(), left, "{what}");
        }
        // Each changed target is individually healthy: a fresh invocation
        // after verified expansion passes.
        let f = Rc::new(RefCell::new(big_layout(vec![big_healthy(); 4])));
        let mut r = rig(vec![fits(), fits()]);
        let (res, lines) = go_with(&mut r, 2, active_guard(f.clone()));
        assert_eq!(res, Ok(false));
        assert_eq!(statuses(&lines), ["Held", "Held"]);
        assert_eq!(f.borrow().status_calls, 4);
    }

    #[test]
    fn active_metadata_growth_with_headroom_is_refused() {
        use kernel::fake::*;
        // Same dev, name and sectors; same data total; larger metadata
        // total with full headroom, first within one poll, then between ticks.
        let bigger = || line("7 100/4096 400/4096 - rw discard_passdown queue_if_no_space - 1024 ");
        for (st, held, polls_left) in [
            (vec![healthy(), bigger()], 0, 1),
            (vec![healthy(), healthy(), bigger()], 1, 1),
        ] {
            let n = st.len() as u32;
            let f = Rc::new(RefCell::new(active_layout(st)));
            let mut r = rig(vec![fits(), fits()]);
            let (res, lines) = go_with(&mut r, 2, active_guard(f.clone()));
            assert_eq!(res, Err(kernel::ACTIVE_DRIFT.into()));
            assert_eq!(lines.len(), held, "no Held on drift");
            assert_eq!(f.borrow().status_calls, n, "no extra status");
            assert_eq!(r.script.borrow().len(), polls_left);
        }
        // A fresh guard accepts the larger geometry on its own.
        let mut f = active_layout(vec![bigger()]);
        assert_eq!(
            kernel::ActiveGuard::default().check_with(&mut f, VU, LU),
            Ok(())
        );
    }

    #[test]
    fn active_mode_reads_hidden_tpool_on_both_sides() {
        use kernel::fake::*;
        let f = Rc::new(RefCell::new(active_layout(vec![healthy(); 4])));
        let mut r = rig(vec![fits(), fits()]);
        let (res, lines) = go_with(&mut r, 2, active_guard(f.clone()));
        assert_eq!(res, Ok(false));
        assert_eq!(statuses(&lines), ["Held", "Held"]);
        assert_eq!(f.borrow().status_calls, 4);
        assert!(r.script.borrow().is_empty());
    }

    #[test]
    fn active_identity_failure_precedes_status_and_poll() {
        use kernel::fake::*;
        let f = Rc::new(RefCell::new(active_layout(vec![healthy()])));
        f.borrow_mut()
            .files
            .insert("/sys/block/dm-4/dm/name".into(), b"csilab-pool\n".to_vec());
        let mut r = rig(vec![fits()]);
        let (res, lines) = go_with(&mut r, 1, active_guard(f.clone()));
        assert!(res.is_err());
        assert!(lines.is_empty());
        assert_eq!(f.borrow().status_calls, 0);
        assert_eq!(r.script.borrow().len(), 1, "no poll");
    }

    #[test]
    fn active_post_poll_pressure_masks_good_lvs_then_fresh_run_recovers() {
        use kernel::fake::*;
        for (b, e) in [
            (data_line(data_edge() + 1), kernel::DATA_SHORT),
            (meta_line(meta_edge() + 1), kernel::META_SHORT),
            (data_line(4096), "kernel pool data full"),
            (meta_line(2048), "kernel pool metadata full"),
        ] {
            let f = Rc::new(RefCell::new(active_layout(vec![
                healthy(),
                healthy(),
                healthy(),
                b,
            ])));
            let mut r = rig(vec![fits(), fits(), fits()]);
            let (res, lines) = go_with(&mut r, 3, active_guard(f.clone()));
            assert_eq!(res, Err(e.into()));
            assert_eq!(statuses(&lines), ["Held"], "no Held for vetoed tick");
            assert_eq!(f.borrow().status_calls, 4, "never retried");
            assert_eq!(r.script.borrow().len(), 1, "no subsequent sample");
        }
        // Fresh invocation after fixture expansion (bigger pool) recovers.
        let f = Rc::new(RefCell::new(big_layout(vec![big_healthy(); 4])));
        let mut r = rig(vec![fits(), fits()]);
        let (res, lines) = go_with(&mut r, 2, active_guard(f.clone()));
        assert_eq!(res, Ok(false));
        assert_eq!(statuses(&lines), ["Held", "Held"]);
    }

    #[test]
    fn active_drift_across_post_poll_status_stops() {
        use kernel::fake::*;
        let f = Rc::new(RefCell::new(active_layout(vec![healthy(); 2])));
        {
            let mut g = f.borrow_mut();
            let q = g.drift.entry("/sys/block/dm-4/dm/name".into()).or_default();
            // Pre-poll guard: two identity reads; post-poll: first ok, then renamed.
            for _ in 0..3 {
                q.push_back(b"csilab-pool-tpool\n".to_vec());
            }
            q.push_back(b"csilab-pool\n".to_vec());
        }
        let mut r = rig(vec![fits(), fits()]);
        let (res, lines) = go_with(&mut r, 2, active_guard(f.clone()));
        assert!(res.unwrap_err().contains("changed"));
        assert!(lines.is_empty());
        assert_eq!(f.borrow().status_calls, 2);
        assert_eq!(r.m.admit(ID, D), Ok(()), "no charge taken");
    }

    /// Actual [`run`] plus [`finish`] with the real pinned guard feeding a
    /// [`Usage`] accumulator, as `monitor-usage` does. `fail_out` makes the
    /// summary write fail.
    fn go_usage(
        r: &mut Rig,
        n: u32,
        f: Rc<RefCell<kernel::fake::Fake>>,
        fail_out: bool,
    ) -> (Result<bool, String>, Vec<String>, Usage) {
        let mut g = kernel::ActiveGuard::default();
        let mut u = Usage::default();
        let mut lines = Vec::new();
        let (c1, c2) = (r.clk.0.clone(), r.clk.0.clone());
        let res = run_geom(
            &mut r.m,
            n,
            D,
            Mode::Active.geometry(),
            || active_totals_with(&mut g, &mut *f.borrow_mut(), Some(&mut u), VU, LU),
            || c1.get(),
            |ms| c2.set(c2.get() + ms),
            |l| {
                lines.push(l);
                Ok(())
            },
        );
        let res = finish(res, &u, n, |l| {
            if fail_out {
                return Err("output failed".into());
            }
            lines.push(l);
            Ok(())
        });
        (res, lines, u)
    }

    /// [`go_usage`] through [`hooked`] with a [`Transfer`] whose injected
    /// dump records the guard read count at each call. `dump_err` fails the
    /// dump at that 1-based call; `fail_out` fails sample output.
    fn go_transfer(
        r: &mut Rig,
        n: u32,
        f: Rc<RefCell<kernel::fake::Fake>>,
        dump_err: Option<u32>,
        fail_out: bool,
    ) -> (Result<bool, String>, Vec<String>, Vec<u32>, u32) {
        let mut g = kernel::ActiveGuard::default();
        let mut u = Usage::default();
        let lines = RefCell::new(Vec::new());
        let seen = RefCell::new(Vec::new());
        let x = RefCell::new(Transfer::new(|| {
            seen.borrow_mut().push(f.borrow().status_calls);
            let k = seen.borrow().len() as u32;
            if Some(k) == dump_err {
                return Err("raw secret".into());
            }
            Ok(format!("transfer k={k}"))
        }));
        let (c1, c2) = (r.clk.0.clone(), r.clk.0.clone());
        let res = {
            let (guard, out) = hooked(
                Some(&x),
                || {
                    let t = active_totals_with(&mut g, &mut *f.borrow_mut(), Some(&mut u), VU, LU)?;
                    Ok((t, u.last()))
                },
                |l| {
                    if fail_out {
                        return Err("output failed".into());
                    }
                    lines.borrow_mut().push(l);
                    Ok(())
                },
            );
            run_geom(
                &mut r.m,
                n,
                D,
                Mode::Active.geometry(),
                guard,
                || c1.get(),
                |ms| c2.set(c2.get() + ms),
                out,
            )
        };
        let res = finish(res, &u, n, |l| {
            lines.borrow_mut().push(l);
            Ok(())
        });
        let dumps = x.into_inner().dumps;
        (res, lines.into_inner(), seen.into_inner(), dumps)
    }

    #[test]
    fn copy_window_uses_real_guards_without_restarting_lifetime() {
        use drbd_csi::genl::{CopyPhase934::*, CopyPoint934};
        use kernel::fake::{big_layout, big_line};
        let sectors = copy::COPY_EFFECTIVE;
        for peer in [0, 1] {
            for fault in [None, Some("pressure"), Some("late"), Some("growth")] {
                let mut runner = rig((0..5)
                    .map(|i| {
                        if i == 2 && fault == Some("pressure") {
                            big_short_data()
                        } else {
                            big_fits()
                        }
                    })
                    .collect());
                let mut kernel = big_layout(
                    [400, 900, 300, 310, 400, 700, 610, 620, 800, 950]
                        .into_iter()
                        .enumerate()
                        .map(|(i, chunks)| {
                            let meta = if i == 9 && fault == Some("growth") {
                                357
                            } else {
                                100 + i as u64
                            };
                            big_line(chunks, meta)
                        })
                        .collect(),
                );
                let mut active = kernel::ActiveGuard::default();
                let mut usage = Usage::default();
                let mut lines = Vec::new();
                let observation = RefCell::new(copy::Observation::default());
                let phase = if peer == 1 { Source } else { Target };
                let mut schedule = [
                    (Joined, 0),
                    (Joined, 0),
                    (phase, 1024),
                    (Established, sectors),
                    (Established, sectors),
                ]
                .into_iter();
                let clock = &runner.clk.0;
                let x = RefCell::new(copy::transfer(&observation, || {
                    let (phase, n) = schedule.next().expect("one dump per sample");
                    if n == 1024 && fault == Some("late") {
                        clock.set(clock.get() + 5001);
                    }
                    Ok(CopyPoint934 {
                        resource: "csi1".into(),
                        peer,
                        phase,
                        quorum: phase == Established,
                        effective: sectors,
                        sent: if peer == 1 { n } else { 0 },
                        received: if peer == 0 { n } else { 0 },
                        out_of_sync: sectors - n,
                    })
                }));
                let res = {
                    let (guard, out) = hooked(
                        Some(&x),
                        || {
                            let t = active_totals_with(
                                &mut active,
                                &mut kernel,
                                Some(&mut usage),
                                VU,
                                LU,
                            )?;
                            Ok((t, usage.last()))
                        },
                        |l| {
                            lines.push(l);
                            Ok(())
                        },
                    );
                    run_geom(
                        &mut runner.m,
                        5,
                        D,
                        true,
                        guard,
                        || clock.get(),
                        |ms| clock.set(clock.get() + ms),
                        out,
                    )
                };
                let dumps = x.into_inner().dumps;
                let res = copy::finish_copy(res, &usage, &observation.borrow(), 5, |l| {
                    lines.push(l);
                    Ok(())
                });
                match fault {
                    None => {
                        assert_eq!(res, Ok(false));
                        assert_eq!((lines.len(), dumps, kernel.status_calls), (6, 5, 10));
                        assert!(
                            lines[5]
                                .contains("usage reads=10 data_first=26214400 data_peak=62259200")
                        );
                        assert!(lines[5].contains("copy_window_first=2 copy_window_last=4 window_data_first=19660800 window_data_peak=45875200 window_data_last=40632320"));
                        assert!(lines[5].ends_with("window_meta_first=417792 window_meta_peak=438272 window_meta_last=438272"));
                    }
                    Some("pressure") => assert_eq!(res, Ok(true)),
                    Some("late") => {
                        assert!(res.is_err());
                        assert_eq!((lines.len(), dumps), (2, 3));
                    }
                    Some("growth") => assert_eq!(res, Err(USAGE_META_GROWTH.into())),
                    _ => unreachable!(),
                }
                if fault.is_some() {
                    assert!(lines.iter().all(|l| !l.contains("usage reads=")));
                }
            }
        }
    }

    /// A high original baseline that falls before the last Joined pre must
    /// not mask window growth above the fixed charge while lifetime passes.
    /// Readings: sample k has pre 2k, post 2k+1; window is samples 2..=4,
    /// readings 2..=7. 65536-byte chunks, 4096-byte meta blocks.
    #[test]
    fn copy_window_charge_catches_growth_hidden_by_lifetime_baseline() {
        use drbd_csi::genl::{CopyPhase934::*, CopyPoint934};
        use kernel::fake::{big_layout, big_line};
        let sectors = copy::COPY_EFFECTIVE;
        let dc = crate::create::LV_BYTES / 65536;
        let mc = crate::create::META_CHARGE / 4096;
        // (case, data chunks, meta blocks, expected window error)
        let base_d = [1000, 900, 0, 10, 20, 30, 40, 50, 60, 70];
        let base_m = [300, 290, 100, 100, 100, 100, 100, 100, 100, 100];
        let with = |a: [u64; 10], i: usize, v: u64| {
            let mut a = a;
            a[i] = v;
            a
        };
        let cases: Vec<(&str, [u64; 10], [u64; 10], Option<&str>)> = vec![
            (
                "exact",
                with(base_d, 5, dc),
                with(base_m, 4, 100 + mc),
                None,
            ),
            (
                "late-peak",
                with(base_d, 9, 1000 + dc),
                with(base_m, 8, 300 + mc),
                None,
            ),
            ("decrease", base_d, with(base_m, 6, 50), None),
            (
                "data-over",
                with(base_d, 5, dc + 1),
                base_m,
                Some(copy::COPY_WINDOW_DATA_GROWTH),
            ),
            (
                "data-pre-recover",
                with(base_d, 4, dc + 1),
                base_m,
                Some(copy::COPY_WINDOW_DATA_GROWTH),
            ),
            (
                "meta-over",
                base_d,
                with(base_m, 7, 100 + mc + 1),
                Some(copy::COPY_WINDOW_META_GROWTH),
            ),
            (
                "meta-post-recover",
                base_d,
                with(base_m, 3, 100 + mc + 1),
                Some(copy::COPY_WINDOW_META_GROWTH),
            ),
        ];
        for peer in [0, 1] {
            for (case, d, m, want) in &cases {
                let mut runner = rig((0..5).map(|_| big_fits()).collect());
                let mut kernel =
                    big_layout(d.iter().zip(m).map(|(&c, &b)| big_line(c, b)).collect());
                let mut active = kernel::ActiveGuard::default();
                let mut usage = Usage::default();
                let mut lines = Vec::new();
                let observation = RefCell::new(copy::Observation::default());
                let phase = if peer == 1 { Source } else { Target };
                let mut schedule = [
                    (Joined, 0),
                    (Joined, 0),
                    (phase, 1024),
                    (Established, sectors),
                    (Established, sectors),
                ]
                .into_iter();
                let clock = &runner.clk.0;
                let x = RefCell::new(copy::transfer(&observation, || {
                    let (phase, n) = schedule.next().expect("one dump per sample");
                    Ok(CopyPoint934 {
                        resource: "csi1".into(),
                        peer,
                        phase,
                        quorum: phase == Established,
                        effective: sectors,
                        sent: if peer == 1 { n } else { 0 },
                        received: if peer == 0 { n } else { 0 },
                        out_of_sync: sectors - n,
                    })
                }));
                let res = {
                    let (guard, out) = hooked(
                        Some(&x),
                        || {
                            let t = active_totals_with(
                                &mut active,
                                &mut kernel,
                                Some(&mut usage),
                                VU,
                                LU,
                            )?;
                            Ok((t, usage.last()))
                        },
                        |l| {
                            lines.push(l);
                            Ok(())
                        },
                    );
                    run_geom(
                        &mut runner.m,
                        5,
                        D,
                        true,
                        guard,
                        || clock.get(),
                        |ms| clock.set(clock.get() + ms),
                        out,
                    )
                };
                assert_eq!(res, Ok(false), "{case} peer={peer}: guard passes");
                // Lifetime charge passes on its own in every case.
                assert!(usage.summary(5).is_ok(), "{case} peer={peer}");
                let res = copy::finish_copy(res, &usage, &observation.borrow(), 5, |l| {
                    lines.push(l);
                    Ok(())
                });
                match want {
                    None => {
                        assert_eq!(res, Ok(false), "{case} peer={peer}");
                        assert_eq!(lines.len(), 6, "{case} peer={peer}");
                        assert!(lines[5].contains("copy_window_first=2 copy_window_last=4"));
                    }
                    Some(e) => {
                        assert_eq!(res, Err((*e).into()), "{case} peer={peer}");
                        assert_eq!(lines.len(), 5, "{case} peer={peer}");
                        assert!(lines.iter().all(|l| !l.contains("usage reads=")));
                    }
                }
            }
        }
    }

    #[test]
    fn transfer_brackets_each_sample_with_one_dump() {
        use kernel::fake::*;
        let st = [
            big_line(400, 100),
            big_line(410, 101),
            big_line(420, 102),
            big_line(405, 100),
        ];
        let w: Vec<_> = st.iter().cloned().map(big_st).collect();
        let f = Rc::new(RefCell::new(big_layout(st.to_vec())));
        let mut r = rig(vec![big_fits(), big_fits()]);
        let (res, lines, seen, dumps) = go_transfer(&mut r, 2, f.clone(), None, false);
        assert_eq!(res, Ok(false));
        assert_eq!(dumps, 2);
        // Each dump follows its pre guard read and precedes the post read.
        assert_eq!(seen, [1, 3]);
        assert_eq!(f.borrow().status_calls, 4);
        assert_eq!(lines.len(), 3);
        for (i, l) in lines[..2].iter().enumerate() {
            let (b, a) = (&w[2 * i], &w[2 * i + 1]);
            assert!(l.starts_with(&format!("sample {}", i + 1)));
            assert!(l.ends_with(&format!(
                "Held kernel_data_before={} kernel_meta_before={} kernel_data_after={} kernel_meta_after={} transfer k={}",
                b.data_used, b.meta_used, a.data_used, a.meta_used, i + 1
            )));
        }
        assert_ne!(w[0].data_used, w[1].data_used, "distinct before/after");
        // Peak after the drop is retained in the unchanged summary.
        assert!(lines[2].contains(&format!(
            "data_peak={} data_last={}",
            w[2].data_used, w[3].data_used
        )));
    }

    #[test]
    fn transfer_dump_failure_stops_before_poll_without_raw_text() {
        use kernel::fake::*;
        let st = [big_line(400, 100), big_line(400, 100), big_line(400, 100)];
        let f = Rc::new(RefCell::new(big_layout(st.to_vec())));
        let mut r = rig(vec![big_fits(), big_fits()]);
        let (res, lines, seen, dumps) = go_transfer(&mut r, 2, f.clone(), Some(2), false);
        assert_eq!(res, Err(TRANSFER_DUMP_FAILED.into()));
        assert_eq!(r.script.borrow().len(), 1, "second lvs poll never ran");
        assert_eq!((dumps, seen.len()), (2, 2));
        assert_eq!(
            f.borrow().status_calls,
            3,
            "no post guard after refused dump"
        );
        assert_eq!(lines.len(), 1, "no partial line, no summary");
    }

    #[test]
    fn transfer_pressure_stays_visible_after_recovery() {
        use kernel::fake::*;
        let f = Rc::new(RefCell::new(big_layout(vec![big_healthy(); 6])));
        let mut r = rig(vec![big_fits(), big_short_data(), big_fits()]);
        let (res, lines, seen, dumps) = go_transfer(&mut r, 3, f, None, false);
        assert_eq!(res, Ok(true));
        assert_eq!(seen, [1, 3, 5]);
        assert_eq!(dumps, 3);
        assert_eq!(lines.len(), 3, "no success summary");
        assert!(lines[0].contains(" Held kernel_data_before="));
        assert!(lines[1].contains(" InsufficientData kernel_data_before="));
        assert!(lines[2].contains(" Held kernel_data_before="));
    }

    #[test]
    fn transfer_overage_and_output_refusal_fail_closed() {
        use kernel::fake::*;
        let (c, _) = budgets();
        let st = [big_line(400, 100), big_line(400 + c + 1, 100)];
        let f = Rc::new(RefCell::new(big_layout(st.to_vec())));
        let mut r = rig(vec![big_fits()]);
        let (res, lines, _, dumps) = go_transfer(&mut r, 1, f, None, false);
        assert_eq!(res, Err(USAGE_DATA_GROWTH.into()));
        assert_eq!((dumps, lines.len()), (1, 0));

        let st = [big_line(400, 100), big_line(400, 100)];
        let f = Rc::new(RefCell::new(big_layout(st.to_vec())));
        let mut r = rig(vec![big_fits(), big_fits()]);
        let (res, lines, _, dumps) = go_transfer(&mut r, 2, f, None, true);
        assert_eq!(res, Err("output failed".into()));
        assert_eq!((dumps, lines.len()), (1, 0));
    }

    #[test]
    fn transfer_refuses_missing_or_double_bracket() {
        let mut x = Transfer::new(|| Ok("t".into()));
        assert_eq!(x.decorate("s".into()), Err(TRANSFER_SAMPLE_INVALID.into()));
        assert_eq!(x.after_guard(None), Err(TRANSFER_SAMPLE_INVALID.into()));
        x.after_guard(Some((1, 2))).unwrap();
        assert_eq!(
            x.decorate("s".into()),
            Err(TRANSFER_SAMPLE_INVALID.into()),
            "no post"
        );
        x.after_guard(Some((1, 2))).unwrap();
        x.after_guard(Some((3, 4))).unwrap();
        assert_eq!(
            x.after_guard(Some((5, 6))),
            Err(TRANSFER_SAMPLE_INVALID.into())
        );
        assert_eq!(x.dumps, 2);
    }

    /// Decoded kernel status of one big-pool line through a fresh guard.
    fn big_st(l: Result<Vec<u8>, String>) -> drbd_csi::pool::status::PoolStatus {
        kernel::ActiveGuard::default()
            .status_with(&mut kernel::fake::big_layout(vec![l]), VU, LU)
            .unwrap()
    }

    /// Data chunks per lab charge and metadata blocks per META_CHARGE.
    fn budgets() -> (u64, u64) {
        use crate::create::LV_BYTES;
        use kernel::fake::*;
        let c = LV_BYTES / kernel::CHUNK_BYTES;
        assert_eq!(c * kernel::CHUNK_BYTES, LV_BYTES);
        let block = big_st(big_line(400, 101)).meta_used - big_st(big_line(400, 100)).meta_used;
        let m = META_CHARGE / block;
        assert_eq!(m * block, META_CHARGE);
        (c, m)
    }

    #[test]
    fn usage_tracks_first_peak_last_and_allows_equality() {
        use kernel::fake::*;
        let (c, m) = budgets();
        // Data peak exactly at budget on a post-poll, metadata peak exactly
        // at budget on a pre-poll; both later drop below the baseline.
        let st4 = [
            big_line(400, 100),
            big_line(400 + 10, 100),
            big_line(400 + 20, 100 + m),
            big_line(400 + c, 100 + 1),
            big_line(500, 99),
            big_line(300, 90),
        ];
        let want: Vec<_> = st4.iter().cloned().map(big_st).collect();
        let f = Rc::new(RefCell::new(big_layout(st4.to_vec())));
        let mut r = rig(vec![big_fits(), big_fits(), big_fits()]);
        let (res, lines, u) = go_usage(&mut r, 3, f.clone(), false);
        assert_eq!(res, Ok(false));
        assert_eq!(lines.len(), 4);
        assert_eq!(statuses(&lines[..3]), ["Held"; 3]);
        assert_eq!(f.borrow().status_calls, 6, "exactly one read per guard");
        assert_eq!(u.reads, 6);
        assert_eq!(
            lines[3],
            format!(
                "usage reads=6 data_first={} data_peak={} data_last={} meta_first={} meta_peak={} meta_last={}",
                want[0].data_used,
                want[3].data_used,
                want[5].data_used,
                want[0].meta_used,
                want[2].meta_used,
                want[5].meta_used
            )
        );
        assert_eq!(
            want[3].data_used - want[0].data_used,
            crate::create::LV_BYTES
        );
        assert_eq!(want[2].meta_used - want[0].meta_used, META_CHARGE);
    }

    #[test]
    fn usage_one_unit_over_budget_fails_before_printing() {
        use kernel::fake::*;
        let (c, m) = budgets();
        for (at, bad, e) in [
            // Data over by one chunk on the post-poll guard of sample 2.
            (4, big_line(400 + c + 1, 100), USAGE_DATA_GROWTH),
            // Metadata over by one block on the pre-poll guard of sample 2.
            (3, big_line(400, 100 + m + 1), USAGE_META_GROWTH),
        ] {
            let mut q = vec![big_healthy(); at - 1];
            q.push(bad.clone());
            // Headroom remains: the full-charge cover alone would pass.
            assert!(
                kernel::ActiveGuard::default()
                    .check_with(&mut big_layout(vec![bad]), VU, LU)
                    .is_ok()
            );
            let f = Rc::new(RefCell::new(big_layout(q)));
            let mut r = rig(vec![big_fits(), big_fits(), big_fits()]);
            let (res, lines, u) = go_usage(&mut r, 3, f.clone(), false);
            assert_eq!(res, Err(e.into()));
            assert_eq!(statuses(&lines), ["Held"], "no summary, no later sample");
            assert_eq!(f.borrow().status_calls, at as u32, "never retried");
            assert_eq!(u.reads, at as u32 - 1, "refused reading not recorded");
            assert!(!e.contains(VU) && !e.contains(LU) && !e.contains("253"));
        }
    }

    #[test]
    fn usage_failures_and_pressure_never_summarize() {
        use kernel::fake::Fake;
        use kernel::fake::*;
        // Pressure from lvs: nonzero, no summary.
        let f = Rc::new(RefCell::new(big_layout(vec![big_healthy(); 4])));
        let mut r = rig(vec![big_fits(), big_short_data()]);
        let (res, lines, _) = go_usage(&mut r, 2, f, false);
        assert_eq!(res, Ok(true));
        assert_eq!(statuses(&lines), ["Held", "InsufficientData"]);
        // Enlarged pool mid-run.
        let f = Rc::new(RefCell::new(big_layout(vec![big_healthy(); 4])));
        let mut r = rig(vec![fits(), fits()]);
        let mut g = kernel::ActiveGuard::default();
        let mut u = Usage::default();
        let mut k = 0;
        let mut lines = Vec::new();
        let (c1, c2) = (r.clk.0.clone(), r.clk.0.clone());
        let res = run(
            &mut r.m,
            2,
            D,
            || {
                k += 1;
                if k == 3 {
                    let g: &mut Fake = &mut f.borrow_mut();
                    g.files
                        .insert("/sys/block/dm-4/size".into(), b"2097152\n".to_vec());
                }
                u.observe(&g.status_with(&mut *f.borrow_mut(), VU, LU)?)
            },
            || c1.get(),
            |ms| c2.set(c2.get() + ms),
            |l| {
                lines.push(l);
                Ok(())
            },
        );
        let res = finish(res, &u, 2, |l| {
            lines.push(l);
            Ok(())
        });
        assert_eq!(res, Err(kernel::ACTIVE_DRIFT.into()));
        assert_eq!(statuses(&lines), ["Held"]);
        // Stale observation.
        let f = Rc::new(RefCell::new(big_layout(vec![big_healthy(); 4])));
        let mut r = rig(vec![fits(), fits()]);
        let (c0, c1, c2) = (r.clk.0.clone(), r.clk.0.clone(), r.clk.0.clone());
        let mut g = kernel::ActiveGuard::default();
        let mut u = Usage::default();
        let mut k = 0;
        let res = run(
            &mut r.m,
            2,
            D,
            || {
                k += 1;
                if k == 2 {
                    c0.set(c0.get() + POLICY.max_age + 1);
                }
                u.observe(&g.status_with(&mut *f.borrow_mut(), VU, LU)?)
            },
            || c1.get(),
            |ms| c2.set(c2.get() + ms),
            |_| Ok(()),
        );
        assert_eq!(
            finish(res, &u, 2, |_| panic!("no summary")),
            Err("capacity: Stale".into())
        );
        // Failed summary output propagates.
        let f = Rc::new(RefCell::new(big_layout(vec![big_healthy(); 2])));
        let mut r = rig(vec![big_fits()]);
        let (res, lines, _) = go_usage(&mut r, 1, f, true);
        assert_eq!(res, Err("output failed".into()));
        assert_eq!(statuses(&lines), ["Held"]);
        // Missing observations: wrong read count or none at all.
        let mut u = Usage::default();
        assert!(u.summary(1).is_err());
        u.observe(&big_st(big_healthy())).unwrap();
        assert!(u.summary(1).is_err(), "one of two readings");
        assert!(finish(Ok(false), &u, 1, |_| panic!("no summary")).is_err());
        u.observe(&big_st(big_healthy())).unwrap();
        assert!(u.summary(1).is_ok());
        assert!(u.summary(2).is_err());
    }

    #[test]
    fn active_mode_unchanged_by_usage_plumbing() {
        use kernel::fake::*;
        // check_with still passes the same over-budget growth that usage refuses.
        let (c, _) = budgets();
        let f = Rc::new(RefCell::new(big_layout(vec![
            big_healthy(),
            big_healthy(),
            big_healthy(),
            big_line(400 + c + 1, 100),
        ])));
        let mut r = rig(vec![fits(), fits()]);
        let (res, lines) = go_with(&mut r, 2, active_guard(f.clone()));
        assert_eq!(res, Ok(false));
        assert_eq!(statuses(&lines), ["Held", "Held"]);
    }

    /// LVM geometry matching `kernel::fake::big_layout` (512 MiB, 8 MiB).
    fn big_fits() -> Result<Vec<u8>, RunError> {
        report(512, "10.00", 8, "1.00")
    }
    /// 153.6 MiB free < 128 MiB charge + 64 MiB reserve.
    fn big_short_data() -> Result<Vec<u8>, RunError> {
        report(512, "70.00", 8, "1.00")
    }

    /// The real shared active path (pinned guard, optional [`Usage`]) under
    /// [`run_geom`] with active geometry required, then [`finish`] when
    /// `usage` is set.
    fn go_active(
        r: &mut Rig,
        n: u32,
        f: Rc<RefCell<kernel::fake::Fake>>,
        usage: bool,
    ) -> (Result<bool, String>, Vec<String>, Usage) {
        let mut g = kernel::ActiveGuard::default();
        let mut u = Usage::default();
        let mut lines = Vec::new();
        let (c1, c2) = (r.clk.0.clone(), r.clk.0.clone());
        let res = run_geom(
            &mut r.m,
            n,
            D,
            Mode::Active.geometry(),
            || {
                let u = if usage { Some(&mut u) } else { None };
                active_totals_with(&mut g, &mut *f.borrow_mut(), u, VU, LU)
            },
            || c1.get(),
            |ms| c2.set(c2.get() + ms),
            |l| {
                lines.push(l);
                Ok(())
            },
        );
        let res = if usage {
            finish(res, &u, n, |l| {
                lines.push(l);
                Ok(())
            })
        } else {
            res
        };
        (res, lines, u)
    }

    #[test]
    fn active_geometry_matching_with_differing_used_counts_passes() {
        use kernel::fake::*;
        for usage in [false, true] {
            // Kernel used counters differ from lvs percentages throughout.
            let f = Rc::new(RefCell::new(active_layout(vec![
                data_line(500),
                data_line(600),
                meta_line(200),
                healthy(),
            ])));
            let mut r = rig(vec![
                report(256, "1.00", 8, "3.00"),
                report(256, "20.00", 8, "9.00"),
            ]);
            let (res, lines, u) = go_active(&mut r, 2, f.clone(), usage);
            assert_eq!(res, Ok(false));
            assert_eq!(statuses(&lines[..2]), ["Held", "Held"]);
            assert_eq!(lines.len(), if usage { 3 } else { 2 });
            assert_eq!(u.reads, if usage { 4 } else { 0 });
            assert_eq!(f.borrow().status_calls, 4, "no extra reads");
            assert!(r.script.borrow().is_empty());
        }
    }

    #[test]
    fn active_ample_but_conflicting_geometry_stops_before_sample() {
        use kernel::fake::*;
        // Kernel 512 MiB / 8 MiB on every guard; lvs ample but different.
        let wrong_data = || report(768, "10.00", 8, "1.00");
        let wrong_meta = || report(512, "10.00", 12, "1.00");
        for bad in [wrong_data, wrong_meta] {
            for usage in [false, true] {
                // First sample.
                let f = Rc::new(RefCell::new(big_layout(vec![big_healthy(); 4])));
                let mut r = rig(vec![bad(), big_fits()]);
                let (res, lines, _) = go_active(&mut r, 2, f.clone(), usage);
                assert_eq!(res, Err(GEOMETRY_MISMATCH.into()));
                assert!(lines.is_empty(), "no Held, no summary");
                assert_eq!(f.borrow().status_calls, 2);
                assert_eq!(r.script.borrow().len(), 1, "no later poll");
                assert_eq!(r.m.admit(ID, D), Ok(()), "no charge taken");

                // Later sample: the prior line stands, nothing after.
                let f = Rc::new(RefCell::new(big_layout(vec![big_healthy(); 6])));
                let mut r = rig(vec![big_fits(), bad(), big_fits()]);
                let (res, lines, _) = go_active(&mut r, 3, f.clone(), usage);
                assert_eq!(res, Err(GEOMETRY_MISMATCH.into()));
                assert_eq!(statuses(&lines), ["Held"]);
                assert_eq!(f.borrow().status_calls, 4);
                assert_eq!(r.script.borrow().len(), 1, "no later poll");
            }
        }
        // Mismatch also masks pressure: no InsufficientData line.
        let f = Rc::new(RefCell::new(big_layout(vec![big_healthy(); 4])));
        let mut r = rig(vec![big_fits(), report(768, "90.00", 8, "1.00")]);
        let (res, lines, _) = go_active(&mut r, 2, f, true);
        assert_eq!(res, Err(GEOMETRY_MISMATCH.into()));
        assert_eq!(statuses(&lines), ["Held"]);
        // Same lvs geometry as a small kernel pool also mismatches.
        let f = Rc::new(RefCell::new(active_layout(vec![healthy(); 2])));
        let mut r = rig(vec![big_fits()]);
        let (res, lines, _) = go_active(&mut r, 1, f, false);
        assert_eq!(res, Err(GEOMETRY_MISMATCH.into()));
        assert!(lines.is_empty());
    }

    /// Bounded scripted totals per guard call, through [`run_geom`].
    fn go_totals(
        r: &mut Rig,
        n: u32,
        geom: bool,
        t: Vec<Totals>,
    ) -> (Result<bool, String>, Vec<String>, usize) {
        let mut q: VecDeque<Totals> = t.into();
        let mut lines = Vec::new();
        let (c1, c2) = (r.clk.0.clone(), r.clk.0.clone());
        let res = run_geom(
            &mut r.m,
            n,
            D,
            geom,
            || Ok(q.pop_front().expect("scripted totals")),
            || c1.get(),
            |ms| c2.set(c2.get() + ms),
            |l| {
                lines.push(l);
                Ok(())
            },
        );
        (res, lines, q.len())
    }

    #[test]
    fn either_side_conflicting_or_missing_totals_refused() {
        let ok = Some((256 * MIB, 8 * MIB));
        let bad_d = Some((768 * MIB, 8 * MIB));
        let bad_m = Some((256 * MIB, 12 * MIB));
        for (bad, e) in [
            (bad_d, GEOMETRY_MISMATCH),
            (bad_m, GEOMETRY_MISMATCH),
            (None, GEOMETRY_MISSING),
        ] {
            // Guard calls 1..=4: sample 1 pre/post, sample 2 pre/post.
            for at in 0..4 {
                let mut t = vec![ok; 4];
                t[at] = bad;
                let mut r = rig(vec![fits(), fits()]);
                let (res, lines, left) = go_totals(&mut r, 2, true, t);
                assert_eq!(res, Err(e.into()), "call {at}");
                assert_eq!(lines.len(), at / 2, "call {at}");
                // Refusal comes after the post guard of that sample.
                let used = (at / 2 + 1) * 2;
                assert_eq!(left, 4 - used, "no later guard");
                assert_eq!(r.script.borrow().len(), 1 - at / 2, "no later poll");
            }
        }
        // Inactive: totals are refused, none passes.
        let mut r = rig(vec![fits()]);
        let (res, _, _) = go_totals(&mut r, 1, false, vec![None, ok]);
        assert_eq!(res, Err(GEOMETRY_MISSING.into()));
        let mut r = rig(vec![fits()]);
        assert_eq!(go_totals(&mut r, 1, false, vec![None, None]).0, Ok(false));
    }

    #[test]
    fn early_or_stale_wakeup_is_an_error() {
        // A sleep that does not advance leaves the tick Idle.
        let mut r = rig(vec![fits(), fits()]);
        let c = r.clk.0.clone();
        let res = run(&mut r.m, 2, D, || Ok(()), || c.get(), |_| {}, |_| Ok(()));
        assert_eq!(res, Err("unexpected tick: Idle".into()));
        assert_eq!(r.script.borrow().len(), 1);
    }
}
