//! `guest_inventory audit-pair VG_UUID POOL_UUID HOST LEFT RIGHT LV_UUID
//! INIT_BOOT`: read-only revalidation, in a new process or after a reboot, of
//! the detached paired LV left by `init-pair-connect`. Lab use only, in one
//! drained, single-writer, disposable fixture.
//!
//! `LV_UUID` and `INIT_BOOT` are independent caller values: the supplied LV
//! must equal the pinned binding, and `INIT_BOOT` (the boot of the
//! `init-pair-connect` run, not the original create boot) rebuilds the exact
//! `connect1` plan line that the private PLAN and spent ATTEMPT must both
//! equal. The current boot may differ.
//!
//! Nothing here calls init or attach dispatch, any metadata utility or
//! reinitialization; nothing is persisted or mutated, and a spent attempt is
//! never read as success. Success only emits the diagnostic `AfterDetach`
//! line. It cannot establish anti-restore authority, prior success, bitmap
//! or resync state.

use super::{ATTEMPT, CreateProof, LV_BYTES, META_CHARGE, PEER_SLOTS, PLAN, binding_uuid};
use super::{pair_matches, plan_line};
use crate::attach::Pair;
use crate::intent::{self, BINDING, DELETE_ATTEMPT};
use drbd_csi::lv::{Binding, Intent};
use drbd_csi::lvs::PoolIdentity;
use drbd_csi::metadata::sizing::{Profile, capacity_bound};
use drbd_csi_core::BootId;
use std::time::Instant;

/// The exact private plan line expected for the audited run. Pure.
fn expected_plan(
    pair: &Pair,
    host: &str,
    vg: &str,
    pool: &str,
    lv: &str,
    init_boot: &str,
) -> Result<String, String> {
    if !pair.connects() {
        return Err("audit requires the connect pair".into());
    }
    binding_uuid(lv)?;
    if !intent::valid_boot(init_boot) {
        return Err("malformed init boot".into());
    }
    Ok(pair.plan(&plan_line(host, vg, pool, lv, init_boot)))
}

/// Supplied LV must equal both the pinned proof binding and the saved one.
fn check_binding(lv: &str, pinned: &str, saved: &str) -> Result<(), String> {
    if lv != pinned || lv != saved {
        return Err("binding mismatch".into());
    }
    Ok(())
}

/// Exact private PLAN and spent ATTEMPT. Errors carry no contents.
fn check_markers(line: &str, plan: &str, attempt: &str) -> Result<(), String> {
    if plan != line {
        return Err("metadata plan mismatch".into());
    }
    if attempt != line {
        return Err("attempt marker mismatch".into());
    }
    Ok(())
}

pub fn audit_pair(
    vg: &str,
    pool: &str,
    host: &str,
    left: &str,
    right: &str,
    lv: &str,
    init_boot: &str,
) -> Result<(), String> {
    with_live(vg, pool, host, left, right, lv, init_boot, |live, _| {
        live.audit_allocation()
    })
}

/// `diagnose-pair`: the same arguments, setup and admission as
/// `audit-pair`, then a read-only initialized-log diagnostic. Emits only
/// `InitializedLog blocks=8 clean=false`; never the allocation line. It
/// claims nothing about write history, bitmap content or reattach safety.
pub fn diagnose_pair(
    vg: &str,
    pool: &str,
    host: &str,
    left: &str,
    right: &str,
    lv: &str,
    init_boot: &str,
) -> Result<(), String> {
    with_live(vg, pool, host, left, right, lv, init_boot, |live, pair| {
        live.diagnose_log(pair.local_node())
    })
}

/// Shared audit setup: checked pair, placement, plan and attempt, proof,
/// boot, binding and a fresh full outer admission, then `f` on a `Live`
/// with no held identity.
#[allow(clippy::too_many_arguments)]
fn with_live(
    vg: &str,
    pool: &str,
    host: &str,
    left: &str,
    right: &str,
    lv: &str,
    init_boot: &str,
    f: impl FnOnce(&mut crate::attach::Live<'_, '_>, &Pair) -> Result<(), String>,
) -> Result<(), String> {
    let pair = Pair::new_connect(host, left, right)?;
    pair_matches(crate::placement::installed(), host, Some(&pair))?;
    let id = PoolIdentity {
        vg_name: "csilab",
        vg_uuid: vg,
        lv_name: "pool",
        lv_uuid: pool,
    };
    id.validate().map_err(|_| "invalid identity")?;
    let line = expected_plan(&pair, host, vg, pool, lv, init_boot)?;
    let boot = crate::create::check_guest(vg, pool, host)?;
    let proof = CreateProof::pin(host, vg, pool, &boot)?;
    proof.check_init_boot(init_boot)?;
    check_binding(lv, proof.binding(), &crate::create::saved_line(BINDING)?)?;
    check_markers(
        &line,
        &intent::read_private(PLAN)?,
        &intent::read_private(ATTEMPT)?,
    )?;
    intent::absent(DELETE_ATTEMPT)?;
    // Reconstructed process: pin both markers at entry; Live rechecks them.
    let markers = super::MarkerPin::default();
    markers.pin_plan(&line)?;
    markers.pin_attempt(&line)?;

    let mut request = crate::create::fixed_intent(vg, pool);
    request.key.boot = BootId(2);
    let request = Intent {
        binding: Binding::Bound(lv),
        ..request
    };
    let bound = capacity_bound(Profile::Drbd934FlexInternalV09, LV_BYTES, PEER_SLOTS)
        .map_err(|e| format!("sizing: {e:?}"))?;
    let size = crate::create::fixed_size()?;

    // Fresh full outer admission, as in `init`.
    let start = Instant::now();
    let mut outer = crate::create::fresh_reservations(id, start)?;
    let mut unbound = crate::create::fixed_intent(vg, pool);
    unbound.key.boot = BootId(2);
    outer
        .admit(&unbound, &size, META_CHARGE)
        .map_err(|e| format!("outer admit: {e:?}"))?;

    let mut live = crate::attach::Live {
        vg,
        pool,
        host,
        boot: &boot,
        uuid: lv,
        line: &line,
        proof: &proof,
        markers: &markers,
        request: &request,
        bound: &bound,
        start,
        outer: &mut outer,
        size,
        held: None,
    };
    f(&mut live, &pair)
}

#[cfg(test)]
mod tests {
    use super::*;

    const VG: &str = "aaaaaa-bbbb-cccc-dddd-eeee-ffff-gggggg";
    const POOL: &str = "AAAAAA-BBBB-CCCC-DDDD-EEEE-FFFF-GGGGGG";
    const LV: &str = "Lv0123-4567-89ab-cdef-ghij-klmn-opqrst";
    const LV2: &str = "Lv0123-4567-89ab-cdef-ghij-klmn-opqrsT";
    const BOOT: &str = "0123abcd-0123-4567-89ab-0123456789ab";
    const BOOT2: &str = "1123abcd-0123-4567-89ab-0123456789ab";

    fn conn() -> Pair {
        Pair::new_connect("csi42", "csi42", "csi43").unwrap()
    }

    #[test]
    fn plan_is_the_connect_line_for_the_init_boot() {
        let l = expected_plan(&conn(), "csi42", VG, POOL, LV, BOOT).unwrap();
        assert_eq!(l, conn().plan(&plan_line("csi42", VG, POOL, LV, BOOT)));
        assert!(l.starts_with("connect1 csi42 csi43 "));
        assert_ne!(
            expected_plan(&conn(), "csi42", VG, POOL, LV, BOOT2).unwrap(),
            l
        );
    }

    #[test]
    fn malformed_or_wrong_mode_inputs_refused() {
        for b in ["", "0123ABCD-0123-4567-89ab-0123456789ab", &BOOT[1..]] {
            assert!(expected_plan(&conn(), "csi42", VG, POOL, LV, b).is_err());
        }
        for u in ["", "Lv0123456789abcdefghijklmnopqrst", &LV[1..]] {
            assert!(expected_plan(&conn(), "csi42", VG, POOL, u, BOOT).is_err());
        }
        for p in [
            Pair::new("csi42", "csi42", "csi43").unwrap(),
            Pair::new_hold("csi42", "csi42", "csi43").unwrap(),
        ] {
            assert!(expected_plan(&p, "csi42", VG, POOL, LV, BOOT).is_err());
        }
    }

    #[test]
    fn swapped_peers_change_the_plan() {
        let swapped = Pair::new_connect("csi42", "csi43", "csi42").unwrap();
        assert_ne!(
            expected_plan(&swapped, "csi42", VG, POOL, LV, BOOT).unwrap(),
            expected_plan(&conn(), "csi42", VG, POOL, LV, BOOT).unwrap()
        );
    }

    #[test]
    fn binding_must_match_pin_and_saved() {
        assert_eq!(check_binding(LV, LV, LV), Ok(()));
        assert!(check_binding(LV2, LV, LV).is_err());
        assert!(check_binding(LV, LV2, LV).is_err());
        assert!(check_binding(LV, LV, LV2).is_err());
    }

    #[test]
    fn plan_and_attempt_must_both_equal_the_line() {
        let l = expected_plan(&conn(), "csi42", VG, POOL, LV, BOOT).unwrap();
        let other = expected_plan(&conn(), "csi42", VG, POOL, LV, BOOT2).unwrap();
        let single = plan_line("csi42", VG, POOL, LV, BOOT);
        assert_eq!(check_markers(&l, &l, &l), Ok(()));
        for (p, a) in [
            (other.as_str(), l.as_str()),
            (l.as_str(), other.as_str()),
            (l.as_str(), single.as_str()),
            (l.as_str(), ""),
        ] {
            let e = check_markers(&l, p, a).unwrap_err();
            assert!(!e.contains(LV) && !e.contains(BOOT), "{e}");
        }
    }
}
