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

impl super::Live<'_, '_> {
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
        if self.held.is_none() {
            return Err("no held identity".into());
        }
        let host = self.host;
        let budget = self.size.data_charge_bytes();
        measure(self, host, budget, crate::users::thin_mapped_sectors)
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
}
