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

impl super::Live<'_, '_> {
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
