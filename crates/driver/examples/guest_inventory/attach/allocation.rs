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

/// Gate, measure, gate, check and emit exactly one flushed line.
pub(super) fn measure<G: Effects>(
    g: &mut G,
    host: &str,
    budget: u64,
    sectors: impl FnOnce(&mut G) -> Result<u64, String>,
) -> Result<(), String> {
    gate(g, host)?;
    let mapped = sectors(g).map_err(|e| format!("thin allocation: {e}"))?;
    gate(g, host)?;
    let bytes = mapped
        .checked_mul(SECTOR)
        .ok_or("thin allocation overflow")?;
    if bytes > budget {
        return Err(format!(
            "thin allocation over budget: mapped_bytes={bytes} budget_bytes={budget}"
        ));
    }
    g.ready(&format!(
        "AfterDetach mapped_bytes={bytes} budget_bytes={budget}\n"
    ))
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
fn agree_bracket<S>(
    s: &mut S,
    mut gate: impl FnMut(&mut S) -> Result<u64, String>,
    read: impl FnOnce(&mut S) -> Result<u64, String>,
) -> Result<u64, String> {
    let before = gate(s)?;
    let sectors = read(s)?;
    let after = gate(s)?;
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

    /// Requires the identity pinned during the trial.
    pub fn finish_allocation(&mut self) -> Result<(), String> {
        self.held.as_ref().ok_or("no held identity")?;
        let host = self.host;
        let budget = self.size.data_charge_bytes();
        measure(self, host, budget, |l| l.agreed_mapped_sectors())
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
}

#[cfg(test)]
mod audit_tests {
    use super::audit_steps;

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

    /// Gate results in order, one read; logs every step.
    fn bracket(
        gates: [Result<u64, String>; 2],
        read: Result<u64, String>,
    ) -> (Result<u64, String>, Vec<&'static str>) {
        let mut log: Vec<&'static str> = Vec::new();
        let mut g = gates.into_iter();
        let r = agree_bracket(
            &mut log,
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
