//! Post-teardown thin allocation point for native `init-attach` and pair
//! trials. Reached only at the successful end of the ordinary teardown, on
//! the same stack, `Live`, held identity and outer admission. One
//! single-writer, detached, point-in-time measurement of the thin LV's
//! mapped bytes (including DRBD internal metadata) against the outstanding
//! full data reservation. It proves nothing about live resync or later
//! writes. Read-only: no mutation, retry or restart route.

use super::Effects;

/// Bytes per device-mapper sector.
const SECTOR: u64 = 512;

/// One full detached gate on the same effects: identity, fixture (spent
/// marker and proof), profile, an empty dump, minor absent, capacity,
/// closed-LV evidence, capacity, fixture.
fn gate(g: &mut impl Effects, host: &str) -> Result<(), String> {
    g.identity(host)?;
    g.fixture()?;
    g.profile()?;
    let s = g.state()?;
    if !(s.resources.is_empty()
        && s.devices.is_empty()
        && s.connections.is_empty()
        && s.peer_devices.is_empty())
    {
        return Err("DRBD state not empty".into());
    }
    g.minor_absent()?;
    g.capacity()?;
    g.closed(false)?;
    g.capacity()?;
    g.fixture()
}

/// A checked detached measurement: mapped bytes within the budget.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Measured {
    pub bytes: u64,
    pub budget: u64,
}

/// How a successful measurement is printed. Selected only by the caller's
/// mode; never changes any gate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Style {
    /// Legacy diagnostic `AfterDetach mapped_bytes=N budget_bytes=B`.
    AfterDetach,
    /// `check-allocation-pair`: bare `mapped_bytes=N budget_bytes=B`.
    Bare,
}

/// Pure formatting of an already checked measurement, with one LF.
pub(super) fn format_measured(m: Measured, style: Style) -> String {
    let Measured { bytes, budget } = m;
    match style {
        Style::AfterDetach => format!("AfterDetach mapped_bytes={bytes} budget_bytes={budget}\n"),
        Style::Bare => format!("mapped_bytes={bytes} budget_bytes={budget}\n"),
    }
}

/// Gate, measure, gate and check; no output.
fn measure_checked<G: Effects>(
    g: &mut G,
    host: &str,
    budget: u64,
    sectors: impl FnOnce(&mut G) -> Result<u64, String>,
) -> Result<Measured, String> {
    measure_steps(g, |g| gate(g, host), budget, sectors)
}

/// Sequencing of `measure_checked`: gate, one read, gate, then the pure
/// overflow and budget checks. Any refusal withholds the measurement.
fn measure_steps<S>(
    s: &mut S,
    mut gate: impl FnMut(&mut S) -> Result<(), String>,
    budget: u64,
    sectors: impl FnOnce(&mut S) -> Result<u64, String>,
) -> Result<Measured, String> {
    gate(s)?;
    let mapped = sectors(s).map_err(|e| format!("thin allocation: {e}"))?;
    gate(s)?;
    let bytes = mapped
        .checked_mul(SECTOR)
        .ok_or("thin allocation overflow")?;
    if bytes > budget {
        return Err(format!(
            "thin allocation over budget: mapped_bytes={bytes} budget_bytes={budget}"
        ));
    }
    Ok(Measured { bytes, budget })
}

/// Gate, measure, gate, check and emit exactly one flushed line.
#[cfg(test)]
pub(super) fn measure<G: Effects>(
    g: &mut G,
    host: &str,
    budget: u64,
    sectors: impl FnOnce(&mut G) -> Result<u64, String>,
) -> Result<(), String> {
    measure_styled(g, host, budget, Style::AfterDetach, sectors)
}

/// `measure` with an explicit output style.
pub(super) fn measure_styled<G: Effects>(
    g: &mut G,
    host: &str,
    budget: u64,
    style: Style,
    sectors: impl FnOnce(&mut G) -> Result<u64, String>,
) -> Result<(), String> {
    let m = measure_checked(g, host, budget, sectors)?;
    g.ready(&format_measured(m, style))
}

/// Kernel agreement bracket for the exclusive single-thin fixture: `gate`
/// (one fresh capacity check returning the verified kernel pool data used),
/// exactly one `read` of the held thin's mapped sectors, `gate` again. Both
/// kernel figures must be present and exactly equal to the checked mapped
/// bytes; any discrepancy (even one chunk, even a transient one that
/// returns) fails closed with no retry. Returns the mapped sectors only on
/// agreement. Valid only at quiescent points with no other thins, sharing,
/// snapshots or parallel activity; it proves no identity or continuous
/// exclusion.
///
/// The whole kernel/thin/kernel bracket is also one bounded observation: the
/// monotonic `now` is sampled immediately before the first gate and after
/// each successful gate and read. Every sample must be nondecreasing from the
/// previous one and at most [`crate::monitor::POLL_TIMEOUT`] (inclusive)
/// after the first, else the bracket fails at once with no further IO. This
/// bounds only the observation, not the time to print or later validity.
fn agree_bracket<S>(
    s: &mut S,
    mut now: impl FnMut(&mut S) -> std::time::Duration,
    mut gate: impl FnMut(&mut S) -> Result<u64, String>,
    read: impl FnOnce(&mut S) -> Result<u64, String>,
) -> Result<u64, String> {
    let limit = std::time::Duration::from_millis(crate::monitor::POLL_TIMEOUT);
    let start = now(s);
    let mut prev = start;
    let mut tick = |s: &mut S| -> Result<(), String> {
        let t = now(s);
        if t < prev {
            return Err("thin allocation bracket clock went backwards".into());
        }
        prev = t;
        match t.checked_sub(start) {
            Some(d) if d <= limit => Ok(()),
            _ => Err("thin allocation bracket exceeded poll timeout".into()),
        }
    };
    let before = gate(s)?;
    tick(s)?;
    let sectors = read(s)?;
    tick(s)?;
    let after = gate(s)?;
    tick(s)?;
    let bytes = sectors
        .checked_mul(SECTOR)
        .ok_or("thin allocation overflow")?;
    if before != bytes || after != bytes {
        return Err(format!(
            "thin allocation disagrees with kernel pool: mapped_bytes={bytes} kernel_before={before} kernel_after={after}"
        ));
    }
    Ok(sectors)
}

/// The `NativeUsage` line from the lifetime guard's accumulated samples,
/// exactly as kept (original baseline, sampled peak, last, read count). The
/// peak is the maximum of the discrete guard reads, not a continuous peak,
/// and growth is not attributed to resync. Pure: no reads, no reset.
pub(super) fn native_usage_line(u: &crate::monitor::Usage) -> Result<String, String> {
    let (Some(d), Some(m)) = (u.data, u.meta) else {
        return Err("native usage observations missing".into());
    };
    if u.reads < 4 {
        return Err("native usage observations missing".into());
    }
    let growth = |t: crate::monitor::Track, budget: u64, what: &str| {
        if t.peak < t.first || t.peak < t.last {
            return Err(format!("native usage {what} inverted"));
        }
        let g = t
            .peak
            .checked_sub(t.first)
            .ok_or_else(|| format!("native usage {what} inverted"))?;
        if g > budget {
            return Err(format!("native usage {what} over budget"));
        }
        Ok(g)
    };
    let dg = growth(d, crate::create::LV_BYTES, "data")?;
    let mg = growth(m, crate::create::META_CHARGE, "meta")?;
    Ok(format!(
        "NativeUsage reads={} data_first={} data_peak={} data_last={} data_peak_growth={dg} meta_first={} meta_peak={} meta_last={} meta_peak_growth={mg}\n",
        u.reads, d.first, d.peak, d.last, m.first, m.peak, m.last
    ))
}

/// Kernel data used of the guard sample committed by the capacity gate that
/// just succeeded: the read count must have advanced by exactly one from
/// `before` (otherwise the sample is stale) and the last sample must exist.
fn pool_data_after(before: u32, u: &crate::monitor::Usage) -> Result<u64, String> {
    if before.checked_add(1) != Some(u.reads) {
        return Err("stale kernel pool sample".into());
    }
    u.data
        .map(|d| d.last)
        .ok_or_else(|| "kernel pool sample missing".into())
}

/// Check, then emit exactly one flushed line through `ready`.
pub(super) fn report_usage<G: Effects>(
    g: &mut G,
    usage: impl FnOnce(&G) -> &crate::monitor::Usage,
) -> Result<(), String> {
    let line = native_usage_line(usage(g))?;
    g.ready(&line)
}

/// Plain init-pair-connect only, after a successful `NativeUsage`: one
/// flushed `ConnectUsage` line from the frozen interval. Pure formatting of
/// already committed samples; refused if the interval is absent or open.
pub(super) fn report_connect_usage<G: Effects>(
    g: &mut G,
    guard: impl FnOnce(&G) -> &crate::monitor::Lifetime,
) -> Result<(), String> {
    let line = guard(g).interval_summary()?;
    g.ready(&line)
}

/// Read-only audit sequencing: no identity may be held on entry, the full
/// gate must establish one, and only then does `finish` run.
fn audit_steps<S>(
    s: &mut S,
    held: impl Fn(&S) -> bool,
    gate: impl FnOnce(&mut S) -> Result<(), String>,
    finish: impl FnOnce(&mut S) -> Result<(), String>,
) -> Result<(), String> {
    if held(s) {
        return Err("audit must start without a held identity".into());
    }
    gate(s)?;
    if !held(s) {
        return Err("no held identity".into());
    }
    finish(s)
}

/// `diagnose-pair` sequencing after the audit gate established identity:
/// full gate, read, full gate, then the pure check, and only then `ready`.
/// The read result is dropped on every refusal and never printed.
fn diagnose_steps<S, B>(
    s: &mut S,
    mut gate: impl FnMut(&mut S) -> Result<(), String>,
    read: impl FnOnce(&mut S) -> Result<B, String>,
    check: impl FnOnce(&B) -> Result<&'static str, String>,
    ready: impl FnOnce(&mut S, &str) -> Result<(), String>,
) -> Result<(), String> {
    gate(s)?;
    let data = read(s).map_err(|e| format!("diagnose read: {e}"))?;
    gate(s)?;
    let line = check(&data)?;
    drop(data);
    ready(s, line)
}

impl super::Pair {
    /// Local DRBD node of the checked pair: left 0, right 1.
    pub fn local_node(&self) -> drbd_csi_core::NodeId {
        let n = match self.side {
            super::plan::Side::Left => 0,
            super::plan::Side::Right => 1,
        };
        drbd_csi_core::NodeId::new(n).expect("node 0 and 1 are valid")
    }
}

impl super::Live<'_, '_> {
    /// `diagnose-pair`: the audit gate from no held identity, then gate,
    /// one read-only tail read under the same held identity, gate, and the
    /// pure initialized-log check. Emits only the `InitializedLog` line; no
    /// allocation line, writes or authority.
    pub fn diagnose_log(&mut self, local: drbd_csi_core::NodeId) -> Result<(), String> {
        use drbd_csi::metadata::readback::{LOG_TAIL_BYTES, check_initialized_log};
        audit_steps(
            self,
            |l| l.held.is_some(),
            |l| {
                let host = l.host;
                gate(l, host)
            },
            |l| {
                let held = l.held.clone().ok_or("no held identity")?;
                let bound = l.bound;
                diagnose_steps(
                    l,
                    |l| {
                        let host = l.host;
                        gate(l, host)?;
                        if l.held.as_ref() != Some(&held) {
                            return Err("backing identity changed".into());
                        }
                        Ok(())
                    },
                    |_| crate::initialize::read_log_tail(held.0, &held.2),
                    |tail| {
                        let backing = crate::create::LV_BYTES;
                        let offset = backing.checked_sub(LOG_TAIL_BYTES).ok_or("tail offset")?;
                        check_initialized_log(bound, local, backing, offset, tail)
                            .map(|r| r.line())
                            .map_err(|e| format!("diagnose: {e:?}"))
                    },
                    |l, line| l.ready(line),
                )
            },
        )
    }

    /// `audit-pair`: a fresh process re-establishes the held identity with
    /// one full detached gate, then the ordinary bracketed measurement.
    /// Read-only; emits only the diagnostic `AfterDetach` line.
    pub fn audit_allocation(&mut self) -> Result<(), String> {
        audit_steps(
            self,
            |l| l.held.is_some(),
            |l| {
                let host = l.host;
                gate(l, host)
            },
            |l| l.finish_allocation(),
        )
    }

    /// `check-allocation-pair`: exactly the `audit_allocation` sequence and
    /// gates, emitting only the bare `mapped_bytes=N budget_bytes=B` line.
    pub fn check_allocation_pair(&mut self) -> Result<(), String> {
        audit_steps(
            self,
            |l| l.held.is_some(),
            |l| {
                let host = l.host;
                gate(l, host)
            },
            |l| l.finish_allocation_styled(Style::Bare),
        )
    }

    /// Requires the identity pinned during the trial.
    pub fn finish_allocation(&mut self) -> Result<(), String> {
        self.finish_allocation_styled(Style::AfterDetach)
    }

    fn finish_allocation_styled(&mut self, style: Style) -> Result<(), String> {
        self.held.as_ref().ok_or("no held identity")?;
        let host = self.host;
        let budget = self.size.data_charge_bytes();
        measure_styled(self, host, budget, style, |l| l.agreed_mapped_sectors())
    }

    /// Shared by `joined_allocation` and `finish_allocation`: the held
    /// thin's mapped sectors, bracketed by two fresh `Effects::capacity`
    /// checks on the same pinned identity whose kernel data used must equal
    /// the mapped bytes exactly. Requires the full fixed `LV_BYTES` charge.
    /// The lifetime guard is never reset.
    pub(super) fn agreed_mapped_sectors(&mut self) -> Result<u64, String> {
        use crate::create::LV_BYTES;
        let held = self.held.clone().ok_or("no held identity")?;
        if self.size.lv_bytes() != LV_BYTES || self.size.data_charge_bytes() != LV_BYTES {
            return Err("held charge does not match the fixed profile".into());
        }
        let read_held = held.clone();
        agree_bracket(
            self,
            Effects::now,
            |l| {
                let reads = l.guard.usage.reads;
                l.capacity()?;
                if l.held.as_ref() != Some(&held) {
                    return Err("backing identity changed".into());
                }
                pool_data_after(reads, &l.guard.usage)
            },
            move |_| {
                let (rdev, dm_uuid, size) = read_held;
                crate::users::held_thin_mapped_sectors(rdev, &dm_uuid, &size)
            },
        )
    }

    /// After a successful `finish_allocation` on single and connected
    /// trials only: one `NativeUsage` line from the guard's kept samples.
    pub fn finish_usage(&mut self) -> Result<(), String> {
        report_usage(self, |live| &live.guard.usage)
    }

    /// After a successful `finish_usage` on plain init-pair-connect only.
    pub fn finish_connect_usage(&mut self) -> Result<(), String> {
        report_connect_usage(self, |live| &live.guard)
    }
}

#[cfg(test)]
mod audit_tests {
    use super::audit_steps;
    use super::{Measured, Style, format_measured, measure_steps};

    /// Gate results by call; `read` is the mapped sector result.
    fn steps(
        gates: [Result<(), String>; 2],
        read: Result<u64, String>,
        budget: u64,
    ) -> (Result<Measured, String>, Vec<&'static str>) {
        let mut log: Vec<&'static str> = Vec::new();
        let mut g = gates.into_iter();
        let r = measure_steps(
            &mut log,
            |l| {
                l.push("gate");
                g.next().unwrap()
            },
            budget,
            |l| {
                l.push("read");
                read
            },
        );
        (r, log)
    }

    #[test]
    fn styles_format_the_same_measurement() {
        let (r, log) = steps([Ok(()), Ok(())], Ok(8), 4096);
        assert_eq!(log, ["gate", "read", "gate"]);
        let m = r.unwrap();
        assert_eq!(
            m,
            Measured {
                bytes: 4096,
                budget: 4096
            }
        );
        assert_eq!(
            format_measured(m, Style::AfterDetach),
            "AfterDetach mapped_bytes=4096 budget_bytes=4096\n"
        );
        assert_eq!(
            format_measured(m, Style::Bare),
            "mapped_bytes=4096 budget_bytes=4096\n"
        );
    }

    #[test]
    fn refusals_withhold_the_measurement() {
        // Late second gate.
        let (r, log) = steps([Ok(()), Err("drift".into())], Ok(8), 4096);
        assert_eq!(r, Err("drift".into()));
        assert_eq!(log, ["gate", "read", "gate"]);
        // First gate: never reads.
        let (r, log) = steps([Err("in use".into()), Ok(())], Ok(8), 4096);
        assert!(r.is_err());
        assert_eq!(log, ["gate"]);
        // Thin/kernel disagreement surfaces from the read.
        let (r, _) = steps([Ok(()), Ok(())], Err("kernel disagrees".into()), 4096);
        assert_eq!(r, Err("thin allocation: kernel disagrees".into()));
        // Overflow and over budget.
        let (r, _) = steps([Ok(()), Ok(())], Ok(u64::MAX), u64::MAX);
        assert_eq!(r, Err("thin allocation overflow".into()));
        let (r, _) = steps([Ok(()), Ok(())], Ok(9), 4096);
        assert!(r.is_err());
    }

    #[derive(Default)]
    struct S {
        held: bool,
        log: Vec<&'static str>,
    }

    fn run(start: bool, gate: Result<(), String>, sets: bool) -> (Result<(), String>, S) {
        let mut s = S {
            held: start,
            ..S::default()
        };
        let r = audit_steps(
            &mut s,
            |s| s.held,
            |s| {
                s.log.push("gate");
                s.held |= sets;
                gate
            },
            |s| {
                s.log.push("finish");
                Ok(())
            },
        );
        (r, s)
    }

    #[test]
    fn gate_establishes_identity_before_measurement() {
        let (r, s) = run(false, Ok(()), true);
        assert_eq!(r, Ok(()));
        assert_eq!(s.log, ["gate", "finish"]);
    }

    #[test]
    fn adverse_sequences_never_measure() {
        // Pre-held identity: refused before any gate.
        let (r, s) = run(true, Ok(()), true);
        assert!(r.is_err());
        assert!(s.log.is_empty());
        // Gate failure (even after identity was captured).
        for sets in [true, false] {
            let (r, s) = run(false, Err("closed".into()), sets);
            assert!(r.is_err());
            assert_eq!(s.log, ["gate"]);
        }
        // Gate passing without establishing identity.
        let (r, s) = run(false, Ok(()), false);
        assert_eq!(r, Err("no held identity".into()));
        assert_eq!(s.log, ["gate"]);
    }

    use super::diagnose_steps;

    /// `fail` names the step that fails: "gate1", "read", "gate2", "check".
    fn diag(fail: &'static str) -> (Result<(), String>, Vec<&'static str>) {
        let mut log: Vec<&'static str> = Vec::new();
        let mut gates = 0;
        let r = diagnose_steps(
            &mut log,
            |l| {
                gates += 1;
                let name = if gates == 1 { "gate1" } else { "gate2" };
                l.push(name);
                if fail == name {
                    Err("guard".into())
                } else {
                    Ok(())
                }
            },
            |l| {
                l.push("read");
                if fail == "read" {
                    Err("io".into())
                } else {
                    Ok(7u8)
                }
            },
            |_| {
                if fail == "check" {
                    Err("diagnose: Flags".into())
                } else {
                    Ok("InitializedLog blocks=8 clean=false\n")
                }
            },
            |l, line| {
                assert_eq!(line, "InitializedLog blocks=8 clean=false\n");
                l.push("ready");
                Ok(())
            },
        );
        (r, log)
    }

    #[test]
    fn diagnosis_reads_between_gates_and_reports_last() {
        let (r, log) = diag("");
        assert_eq!(r, Ok(()));
        assert_eq!(log, ["gate1", "read", "gate2", "ready"]);
    }

    use super::{agree_bracket, pool_data_after};
    use crate::create::LV_BYTES;
    use crate::monitor::kernel::CHUNK_BYTES;
    use std::time::Duration;

    const LIMIT: Duration = Duration::from_millis(crate::monitor::POLL_TIMEOUT);
    const NS: Duration = Duration::from_nanos(1);
    const FULL_LOG: [&str; 7] = ["now", "gate", "now", "read", "now", "gate", "now"];

    fn ok_timed(times: [Duration; 4]) -> (Result<u64, String>, Vec<&'static str>) {
        timed(times, [Ok(LV_BYTES), Ok(LV_BYTES)], Ok(LV_BYTES / 512))
    }

    #[test]
    fn bracket_accepts_whole_observation_within_inclusive_timeout() {
        let z = Duration::ZERO;
        let big = Duration::MAX - LIMIT;
        for times in [
            [z, z, z, z],
            [z, z, z, LIMIT],
            [z, LIMIT, LIMIT, LIMIT],
            [z, LIMIT / 3, LIMIT / 3 * 2, LIMIT],
            // Extreme start: no overflow from deadline addition.
            [big, big, big, Duration::MAX],
        ] {
            let (r, log) = ok_timed(times);
            assert_eq!(r, Ok(LV_BYTES / 512), "{times:?}");
            assert_eq!(log, FULL_LOG);
        }
    }

    #[test]
    fn bracket_expiry_stops_before_further_io() {
        let z = Duration::ZERO;
        let step = LIMIT / 2;
        for (times, steps) in [
            // One nanosecond over at each boundary.
            ([z, LIMIT + NS, z, z], 3),
            ([z, z, LIMIT + NS, z], 5),
            ([z, z, z, LIMIT + NS], 7),
            // Individually short delays summing past the timeout.
            ([z, step, step * 2, step * 2 + NS], 7),
            ([z, step + NS, step * 2 + NS, step * 2 + NS], 5),
            // Late second gate after matching data.
            ([z, NS, NS, Duration::MAX], 7),
            ([z, Duration::MAX, Duration::MAX, Duration::MAX], 3),
        ] {
            let (r, log) = ok_timed(times);
            assert_eq!(
                r,
                Err("thin allocation bracket exceeded poll timeout".into()),
                "{times:?}"
            );
            assert_eq!(log, FULL_LOG[..steps], "{times:?}");
        }
    }

    #[test]
    fn bracket_rollback_stops_before_further_io() {
        let s = Duration::from_secs(1);
        for (times, steps) in [
            ([s, s - NS, s, s], 3),
            ([s, s * 2, s * 2 - NS, s * 2], 5),
            ([s, s, s * 2, s * 2 - NS], 7),
            // Back to a point that alone would be valid against the start.
            ([s, s * 3, s * 2, s * 3], 5),
            (
                [Duration::MAX, Duration::ZERO, Duration::MAX, Duration::MAX],
                3,
            ),
        ] {
            let (r, log) = ok_timed(times);
            assert_eq!(
                r,
                Err("thin allocation bracket clock went backwards".into()),
                "{times:?}"
            );
            assert_eq!(log, FULL_LOG[..steps], "{times:?}");
        }
    }

    #[test]
    fn bracket_clock_failures_suppress_both_sequences_output() {
        let z = Duration::ZERO;
        for (times, emitted) in [
            ([z, z, z, LIMIT], 1),
            ([z, z, z, LIMIT + NS], 0),
            ([z, z, NS, z], 0),
        ] {
            // Joined and post-detach both print only after `Ok`.
            for _sequence in ["joined", "after_detach"] {
                let mut lines = Vec::new();
                if let Ok(s) = ok_timed(times).0 {
                    lines.push(format!("mapped_bytes={}", s * 512));
                }
                assert_eq!(lines.len(), emitted, "{times:?}");
            }
        }
    }

    #[test]
    fn bracket_errors_stop_before_clock_sample() {
        let z = Duration::ZERO;
        let (r, log) = timed([z; 4], [Err("stale".into()), Ok(0)], Ok(0));
        assert!(r.is_err());
        assert_eq!(log, ["now", "gate"]);
        let (r, log) = timed([z; 4], [Ok(0), Ok(0)], Err("io".into()));
        assert!(r.is_err());
        assert_eq!(log, ["now", "gate", "now", "read"]);
        // Timely bracket whose bytes disagree is still refused.
        let (r, log) = timed([z; 4], [Ok(0), Ok(0)], Ok(1));
        assert!(r.is_err());
        assert_eq!(log, FULL_LOG);
    }

    /// Gate results in order, one read; logs every step, with a clock that
    /// stays at zero.
    fn bracket(
        gates: [Result<u64, String>; 2],
        read: Result<u64, String>,
    ) -> (Result<u64, String>, Vec<&'static str>) {
        let (r, mut log) = timed([Duration::ZERO; 4], gates, read);
        log.retain(|s| *s != "now");
        (r, log)
    }

    /// As `bracket`, with the four clock samples in order; logs each sample.
    fn timed(
        times: [Duration; 4],
        gates: [Result<u64, String>; 2],
        read: Result<u64, String>,
    ) -> (Result<u64, String>, Vec<&'static str>) {
        let mut log: Vec<&'static str> = Vec::new();
        let mut g = gates.into_iter();
        let mut t = times.into_iter();
        let r = agree_bracket(
            &mut log,
            |l| {
                l.push("now");
                t.next().expect("at most four samples")
            },
            |l| {
                l.push("gate");
                g.next().expect("at most two gates")
            },
            |l| {
                l.push("read");
                read
            },
        );
        (r, log)
    }

    #[test]
    fn bracket_agrees_on_zero_and_exact_full_lv() {
        for bytes in [0, LV_BYTES] {
            let (r, log) = bracket([Ok(bytes), Ok(bytes)], Ok(bytes / 512));
            assert_eq!(r, Ok(bytes / 512));
            assert_eq!(log, ["gate", "read", "gate"]);
        }
    }

    #[test]
    fn bracket_refuses_any_discrepancy_without_retry() {
        let full = LV_BYTES;
        let s = full / 512;
        for (gates, read) in [
            // One chunk either side, before or after.
            ([Ok(full - CHUNK_BYTES), Ok(full)], s),
            ([Ok(full + CHUNK_BYTES), Ok(full)], s),
            ([Ok(full), Ok(full - CHUNK_BYTES)], s),
            ([Ok(full), Ok(full + CHUNK_BYTES)], s),
            // Transient: kernel back to the original, thin differs.
            ([Ok(full), Ok(full)], s - CHUNK_BYTES / 512),
            // Within budget but unrelated pool accounting.
            (
                [Ok(2 * CHUNK_BYTES), Ok(2 * CHUNK_BYTES)],
                CHUNK_BYTES / 512,
            ),
        ] {
            let (r, log) = bracket(gates, Ok(read));
            assert!(r.is_err());
            assert_eq!(log, ["gate", "read", "gate"]);
        }
        // Overflow of the mapped sectors.
        let (r, log) = bracket([Ok(0), Ok(0)], Ok(u64::MAX / 512 + 1));
        assert_eq!(r, Err("thin allocation overflow".into()));
        assert_eq!(log, ["gate", "read", "gate"]);
    }

    #[test]
    fn bracket_failures_stop_in_order() {
        let (r, log) = bracket([Err("stale".into()), Ok(0)], Ok(0));
        assert!(r.is_err());
        assert_eq!(log, ["gate"]);
        let (r, log) = bracket([Ok(0), Ok(0)], Err("io".into()));
        assert!(r.is_err());
        assert_eq!(log, ["gate", "read"]);
        // Late failure after an agreeing read.
        let (r, log) = bracket([Ok(0), Err("identity changed".into())], Ok(0));
        assert!(r.is_err());
        assert_eq!(log, ["gate", "read", "gate"]);
    }

    #[test]
    fn bracket_result_gates_both_sequences_output() {
        // Joined and post-detach both consume the bracket before any line:
        // emit only on agreement, exactly once.
        for (gates, read, emitted) in [
            ([Ok(LV_BYTES), Ok(LV_BYTES)], Ok(LV_BYTES / 512), 1),
            ([Ok(LV_BYTES), Ok(LV_BYTES)], Ok(LV_BYTES / 512 - 1), 0),
            ([Ok(0), Err("late".into())], Ok(0), 0),
        ] {
            let mut lines = Vec::new();
            if let Ok(s) = bracket(gates, read).0 {
                lines.push(format!("mapped_bytes={}", s * 512));
            }
            assert_eq!(lines.len(), emitted);
        }
    }

    fn usage(reads: u32, last: Option<u64>) -> crate::monitor::Usage {
        let t = last.map(|v| crate::monitor::Track {
            first: 0,
            peak: v,
            last: v,
        });
        crate::monitor::Usage {
            reads,
            data: t,
            meta: t,
        }
    }

    #[test]
    fn pool_sample_must_be_fresh_and_present() {
        assert_eq!(pool_data_after(3, &usage(4, Some(LV_BYTES))), Ok(LV_BYTES));
        assert_eq!(pool_data_after(0, &usage(1, Some(0))), Ok(0));
        for (before, u) in [
            (4, usage(4, Some(1))),
            (3, usage(5, Some(1))),
            (u32::MAX, usage(0, Some(1))),
            (3, usage(4, None)),
        ] {
            assert!(pool_data_after(before, &u).is_err());
        }
    }

    #[test]
    fn diagnosis_failures_never_report() {
        for (fail, want) in [
            ("gate1", &["gate1"][..]),
            ("read", &["gate1", "read"][..]),
            ("gate2", &["gate1", "read", "gate2"][..]),
            ("check", &["gate1", "read", "gate2"][..]),
        ] {
            let (r, log) = diag(fail);
            assert!(r.is_err(), "{fail}");
            assert_eq!(log, want, "{fail}");
        }
    }
}
