//! Interruption immediately before `drbdmeta` on the real guest first-use
//! path. The dispatch is a refusal-only closure at the exact `run_tool` site
//! inside every last gate; nothing here can reach the real utility. See
//! `lab/qemu/metadata.md` ("Interruption before drbdmeta").

use super::*;
use std::cell::Cell;

/// Unique fixed refusal returned in place of the utility.
const STOP: &str = "stop-before-drbdmeta: refused by test closure";
const OPT_IN: &str = "DRBD_CSI_STOP_METADATA";

#[derive(Debug, PartialEq, Eq)]
struct Inputs {
    vg: String,
    pool: String,
    host: String,
    lv: String,
}

fn valid_host(h: &str) -> bool {
    h.strip_prefix("csi")
        .is_some_and(|d| (1..=16).contains(&d.len()) && d.bytes().all(|b| b.is_ascii_digit()))
}

/// Pure input check. The opt-in must be exactly `YES`; every UUID must be
/// well formed. Errors never echo values.
fn inputs(get: impl Fn(&str) -> Option<String>) -> Result<Inputs, String> {
    if get(OPT_IN).as_deref() != Some("YES") {
        return Err("explicit opt-in missing".into());
    }
    let need = |k: &str| {
        get(k)
            .filter(|v| !v.is_empty())
            .ok_or(format!("{k} missing"))
    };
    let i = Inputs {
        vg: need("VG_UUID")?,
        pool: need("POOL_UUID")?,
        host: need("HOSTNAME")?,
        lv: need("LV_UUID")?,
    };
    PoolIdentity {
        vg_name: "csilab",
        vg_uuid: &i.vg,
        lv_name: "pool",
        lv_uuid: &i.pool,
    }
    .validate()
    .map_err(|_| "invalid identity")?;
    if !valid_host(&i.host) {
        return Err("invalid hostname".into());
    }
    binding_uuid(&i.lv)?;
    Ok(i)
}

/// The only accepted interruption: the exact propagated spent refusal after
/// exactly one closure call.
fn interrupted(r: &Result<FreshStructure, String>, calls: u32) -> Result<(), String> {
    match r {
        Err(e) if *e == format!("{STOP}; attempt spent, discard guest") && calls == 1 => Ok(()),
        Err(_) if calls == 1 => Err("wrong interruption error".into()),
        Ok(_) => Err("unexpected success".into()),
        _ => Err("dispatch count is not exactly one".into()),
    }
}

/// The only accepted same-boot refusal: `intent::absent(ATTEMPT)` with zero
/// closure calls.
fn refused_spent(r: &Result<FreshStructure, String>, calls: u32) -> Result<(), String> {
    match r {
        Err(e) if *e == format!("{ATTEMPT} already exists") && calls == 0 => Ok(()),
        _ => Err("spent attempt was not refused before dispatch".into()),
    }
}

fn refusal<'a>(calls: &'a Cell<u32>) -> impl FnOnce() -> Result<(), String> + 'a {
    move || {
        calls.set(calls.get() + 1);
        Err(STOP.to_owned())
    }
}

const VG: &str = "aaaaaa-bbbb-cccc-dddd-eeee-ffff-gggggg";
const POOL: &str = "AAAAAA-BBBB-CCCC-DDDD-EEEE-FFFF-GGGGGG";
const LV: &str = "Lv0123-4567-89ab-cdef-ghij-klmn-opqrst";

fn env_of(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
    let v: Vec<(String, String)> = pairs
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    move |k| v.iter().find(|(a, _)| a == k).map(|(_, b)| b.clone())
}

fn good() -> Vec<(&'static str, &'static str)> {
    vec![
        (OPT_IN, "YES"),
        ("VG_UUID", VG),
        ("POOL_UUID", POOL),
        ("HOSTNAME", "csi42"),
        ("LV_UUID", LV),
    ]
}

#[test]
fn opt_in_and_inputs_are_exact() {
    assert!(inputs(env_of(&good())).is_ok());
    for (k, bad) in [
        (OPT_IN, "yes"),
        (OPT_IN, "YES\n"),
        (OPT_IN, "1"),
        ("VG_UUID", "x"),
        ("POOL_UUID", ""),
        ("HOSTNAME", "csi"),
        ("HOSTNAME", "node1"),
        ("HOSTNAME", "csi12345678901234567"),
        ("LV_UUID", "Lv0123456789abcdefghijklmnopqrst"),
    ] {
        let e: Vec<_> = good()
            .into_iter()
            .map(|(a, v)| (a, if a == k { bad } else { v }))
            .collect();
        let err = inputs(env_of(&e)).unwrap_err();
        assert!(bad.is_empty() || !err.contains(bad), "{err}");
    }
    for k in [OPT_IN, "VG_UUID", "POOL_UUID", "HOSTNAME", "LV_UUID"] {
        let e: Vec<_> = good().into_iter().filter(|(a, _)| *a != k).collect();
        assert!(inputs(env_of(&e)).is_err(), "{k}");
    }
}

#[test]
fn refusal_closure_counts_and_never_succeeds() {
    let calls = Cell::new(0);
    assert_eq!(refusal(&calls)(), Err(STOP.to_owned()));
    assert_eq!(calls.get(), 1);
}

#[test]
fn only_the_exact_interruption_is_accepted() {
    let spent = Err(format!("{STOP}; attempt spent, discard guest"));
    assert_eq!(interrupted(&spent, 1), Ok(()));
    assert!(interrupted(&spent, 0).is_err());
    assert!(interrupted(&spent, 2).is_err());
    assert!(interrupted(&Err(STOP.to_owned()), 1).is_err());
    assert!(interrupted(&Err("not dispatched: X".into()), 0).is_err());
    assert!(interrupted(&Err("attempt marker uncertain; discard guest".into()), 0).is_err());
    let refused = Err(format!("{ATTEMPT} already exists"));
    assert_eq!(refused_spent(&refused, 0), Ok(()));
    assert!(refused_spent(&refused, 1).is_err());
    assert!(refused_spent(&spent, 0).is_err());
}

/// Real guest trial. Linux root in one dedicated disposable QEMU guest only,
/// after `recover-binding` and the private plan, with the v2 create witness.
#[test]
#[ignore = "disposable guest only; spends the metadata attempt"]
fn stop_before_drbdmeta() {
    let i = inputs(|k| std::env::var(k).ok()).unwrap();
    let (vg, pool, host) = (i.vg.as_str(), i.pool.as_str(), i.host.as_str());
    // Independent preconditions; every real init guard still runs after.
    assert!(crate::placement::installed().is_none(), "single mode only");
    intent::absent(ATTEMPT).unwrap();
    let boot = crate::create::check_guest(vg, pool, host).unwrap();
    let proof = CreateProof::pin(host, vg, pool, &boot).unwrap();
    assert!(proof.witnessed(), "mandatory v2 create witness missing");
    assert_eq!(proof.binding(), i.lv, "binding differs from LV_UUID");
    assert_eq!(crate::create::saved_line(BINDING).unwrap(), i.lv);
    let line = plan_line(host, vg, pool, &i.lv, &boot);
    assert_eq!(intent::read_private(PLAN).unwrap(), line, "stale plan");

    // The one spend: attach=true, pair=None for the full outer charge.
    let calls = Cell::new(0);
    let r = init_with(vg, pool, host, true, None, refusal(&calls));
    interrupted(&r, calls.get()).unwrap();
    assert_eq!(intent::read_private(ATTEMPT).unwrap(), line);
    assert_eq!(crate::create::saved_line(BINDING).unwrap(), i.lv);
    proof.check(host, vg, pool, &boot).unwrap();
    check_drbd_idle().unwrap();

    // Same-boot refusal with the same non-dispatching closure. No deletion,
    // resume or cleanup.
    let again = Cell::new(0);
    let r = init_with(vg, pool, host, true, None, refusal(&again));
    refused_spent(&r, again.get()).unwrap();
    assert_eq!(intent::read_private(ATTEMPT).unwrap(), line);
    proof.check(host, vg, pool, &boot).unwrap();
    check_drbd_idle().unwrap();
}
