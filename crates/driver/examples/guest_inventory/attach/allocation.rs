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
pub(super) fn measure(
    g: &mut impl Effects,
    host: &str,
    budget: u64,
    sectors: impl FnOnce() -> Result<u64, String>,
) -> Result<(), String> {
    gate(g, host)?;
    let mapped = sectors().map_err(|e| format!("thin allocation: {e}"))?;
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
        let (rdev, dm_uuid, size) = self.held.clone().ok_or("no held identity")?;
        let host = self.host;
        let budget = self.size.data_charge_bytes();
        measure(self, host, budget, move || {
            crate::users::held_thin_mapped_sectors(rdev, &dm_uuid, &size)
        })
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
