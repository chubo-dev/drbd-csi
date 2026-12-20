//! Observation-only paired `agree2` first-use preflight on the real native
//! caller, stopping before the CAS. `blank_pair_preflight` drives
//! `init_inner` in `Mode::Blank`: every normal pin and gate, the outer
//! admission, one full stage of the 128 MiB read-only scan, then terminal
//! rechecks and a distinct success. It never creates the attempt, never
//! dispatches, never persists anything and is never proof for a later run.
//! See `lab/qemu/initial-binding.md` ("Blank paired preflight").

use super::*;
use std::cell::Cell;

const OPT_IN: &str = "DRBD_CSI_BLANK_PAIR";
/// Fixed refusal in place of the utility; must never be reached.
const NEVER: &str = "blank-pair-preflight: tool refused by test closure";

/// Every pair marker that must be absent at the terminal decision.
pub(super) const PAIR_MARKERS: [&str; 5] = [
    crate::attach::RELEASE,
    crate::attach::ARM,
    crate::attach::DISCONNECT,
    crate::attach::DRAIN,
    crate::attach::INITIAL,
];

#[derive(Debug, PartialEq, Eq)]
struct Inputs {
    host: String,
    vg: String,
    pool: String,
    lv: String,
    left: String,
    right: String,
    run: String,
}

fn valid_host(h: &str) -> bool {
    h.strip_prefix("csi")
        .is_some_and(|d| (1..=16).contains(&d.len()) && d.bytes().all(|b| b.is_ascii_digit()))
}

/// Pure input check. Exact `YES` opt-in; errors never echo values.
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
        host: need("DRBD_CSI_HOSTNAME")?,
        vg: need("DRBD_CSI_VG_UUID")?,
        pool: need("DRBD_CSI_POOL_UUID")?,
        lv: need("DRBD_CSI_LV_UUID")?,
        left: need("DRBD_CSI_LEFT")?,
        right: need("DRBD_CSI_RIGHT")?,
        run: need("DRBD_CSI_RUN")?,
    };
    PoolIdentity {
        vg_name: "csilab",
        vg_uuid: &i.vg,
        lv_name: "pool",
        lv_uuid: &i.pool,
    }
    .validate()
    .map_err(|_| "invalid identity")?;
    binding_uuid(&i.lv)?;
    if i.vg == i.pool || i.vg == i.lv || i.pool == i.lv {
        return Err("duplicate identity".into());
    }
    if !valid_host(&i.host) {
        return Err("invalid hostname".into());
    }
    crate::placement::Placement::with_run(&i.host, &i.left, &i.right, &i.run)
        .map_err(|_| "invalid placement or run")?;
    crate::attach::Pair::new_agree(&i.host, &i.left, &i.right).map_err(|_| "invalid pair")?;
    Ok(i)
}

const PLAN_IN: &str = "DRBD_CSI_PLAN";

/// Pinned expected plan: one ASCII line, exactly one trailing LF, bounded
/// as in `agreement::validate`. Errors never echo the value.
fn expected_plan(get: impl Fn(&str) -> Option<String>) -> Result<String, String> {
    let p = get(PLAN_IN).ok_or("expected plan missing")?;
    let body = p.strip_suffix('\n').ok_or("malformed expected plan")?;
    if p.len() > agreement::LINE_MAX
        || !p.is_ascii()
        || body.is_empty()
        || body.contains(['\n', '\r', '\0'])
    {
        return Err("malformed expected plan".into());
    }
    Ok(p)
}

/// Pure first-use checks of `metadata::first_use_handoff` before its CAS.
/// Never calls the handoff, the CAS or the tool. Fixed errors only.
pub(super) fn pre_cas(plan: &Plan<'_, u64>, b: DeviceBinding) -> Result<(), String> {
    let o = &plan.snapshot.observation;
    if metadata::decide(o) != metadata::Decision::ProposeAttempt(b) {
        return Err("blank preflight: not proposed".into());
    }
    if o.intent != MIntent::InitPlanned(b) {
        return Err("blank preflight: intent not planned".into());
    }
    if *plan.evidence.request != *plan.request {
        return Err("blank preflight: request differs from plan".into());
    }
    preflight::check(plan.evidence, &b, plan.bound)
        .map_err(|_| "blank preflight: evidence refused".to_owned())
}

fn refusal<'a>(calls: &'a Cell<u32>) -> impl FnOnce() -> Result<(), String> + 'a {
    move || {
        calls.set(calls.get() + 1);
        Err(NEVER.to_owned())
    }
}

/// The only accepted outcome: the distinct terminal success with zero tool
/// calls. Any error, normal success or dispatch is rejected.
fn verdict(r: &Result<Outcome, String>, calls: u32) -> Result<(), String> {
    match r {
        _ if calls != 0 => Err("tool was reached".into()),
        Ok(Outcome::Blank) => Ok(()),
        Ok(Outcome::Fresh(_)) => Err("normal outcome in blank mode".into()),
        Err(_) => Err("blank preflight refused".into()),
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
        ("DRBD_CSI_HOSTNAME", "csi42"),
        ("DRBD_CSI_VG_UUID", VG),
        ("DRBD_CSI_POOL_UUID", POOL),
        ("DRBD_CSI_LV_UUID", LV),
        ("DRBD_CSI_LEFT", "csi42"),
        ("DRBD_CSI_RIGHT", "csi43"),
        ("DRBD_CSI_RUN", "0123456789abcdef0123456789abcdef"),
    ]
}

#[test]
fn opt_in_and_inputs_are_exact() {
    assert!(inputs(env_of(&good())).is_ok());
    for (k, bad) in [
        (OPT_IN, "yes"),
        (OPT_IN, "YES\n"),
        (OPT_IN, "1"),
        ("DRBD_CSI_HOSTNAME", "node1"),
        ("DRBD_CSI_HOSTNAME", "csi44"),
        ("DRBD_CSI_VG_UUID", "x"),
        ("DRBD_CSI_POOL_UUID", VG),
        ("DRBD_CSI_LV_UUID", "Lv0123456789abcdefghijklmnopqrst"),
        ("DRBD_CSI_LV_UUID", POOL),
        ("DRBD_CSI_LEFT", "csi43"),
        ("DRBD_CSI_RIGHT", "csi42"),
        ("DRBD_CSI_RUN", "bad run\n"),
    ] {
        let e: Vec<_> = good()
            .into_iter()
            .map(|(a, v)| (a, if a == k { bad } else { v }))
            .collect();
        let err = inputs(env_of(&e)).unwrap_err();
        assert!(!err.contains(bad.trim()), "{err}");
    }
    for k in [
        OPT_IN,
        "DRBD_CSI_HOSTNAME",
        "DRBD_CSI_VG_UUID",
        "DRBD_CSI_POOL_UUID",
        "DRBD_CSI_LV_UUID",
        "DRBD_CSI_LEFT",
        "DRBD_CSI_RIGHT",
        "DRBD_CSI_RUN",
    ] {
        let e: Vec<_> = good().into_iter().filter(|(a, _)| *a != k).collect();
        assert!(inputs(env_of(&e)).is_err(), "{k}");
    }
}

#[test]
fn only_terminal_blank_with_no_dispatch_is_accepted() {
    assert_eq!(verdict(&Ok(Outcome::Blank), 0), Ok(()));
    assert!(verdict(&Ok(Outcome::Blank), 1).is_err());
    assert!(verdict(&Err(NEVER.into()), 1).is_err());
    assert!(verdict(&Err("not dispatched: X".into()), 0).is_err());
    let calls = Cell::new(0);
    assert_eq!(refusal(&calls)(), Err(NEVER.to_owned()));
    assert_eq!(calls.get(), 1);
}

#[test]
fn expected_plan_is_exact_and_never_echoed() {
    let ok = "agree2 a b\n";
    assert_eq!(expected_plan(env_of(&[(PLAN_IN, ok)])).as_deref(), Ok(ok));
    assert!(expected_plan(env_of(&[])).is_err());
    let long = format!("{}\n", "x".repeat(agreement::LINE_MAX));
    for bad in [
        "agree2 a b",
        "agree2 a b\n\n",
        "agree2 a b\r\n",
        "agree2\na b\n",
        "\n",
        "agree2 \u{e9}\n",
        long.as_str(),
    ] {
        let e = expected_plan(env_of(&[(PLAN_IN, bad)])).unwrap_err();
        assert!(!e.contains("agree2"), "{e}");
    }
}

#[test]
fn pre_cas_refuses_mismatches_before_evidence() {
    let b = DeviceBinding {
        lv_uuid: binding_uuid(LV).unwrap(),
        incarnation: Incarnation(42),
    };
    let other = DeviceBinding {
        lv_uuid: binding_uuid(LV).unwrap(),
        incarnation: Incarnation(43),
    };
    let mut req = crate::create::fixed_intent(VG, POOL);
    req.key.boot = BootId(2);
    let req = Intent {
        binding: Binding::Bound(LV),
        ..req
    };
    let mut other_req = req;
    other_req.key.boot = BootId(3);
    let obs = Observation {
        key: req.key,
        settled: true,
        vg_uuid: VG,
        pool_uuid: POOL,
        inventory: None,
        reservation: None,
        users: Users {
            detached: Some(true),
            unmounted: Some(true),
            open: Some(0),
        },
    };
    let bound = capacity_bound(Profile::Drbd934FlexInternalV09, LV_BYTES, PEER_SLOTS).unwrap();
    let run = |snap: &Snapshot<u64>, evreq: &Intent<'_>, want: DeviceBinding| {
        let ev = preflight::Evidence {
            intent: &req,
            request: evreq,
            obs: &obs,
            dm_uuid: b"",
            size: b"",
        };
        pre_cas(
            &Plan {
                snapshot: snap,
                request: &req,
                bound: &bound,
                evidence: &ev,
            },
            want,
        )
    };
    let planned = snapshot(1, MIntent::InitPlanned(b), b);
    // Wrong binding, wrong intent, swapped request: each refused, fixed text.
    for e in [
        run(&planned, &req, other),
        run(&snapshot(1, MIntent::InitAttempted(b), b), &req, b),
        run(&planned, &other_req, b),
        // Empty device evidence never passes the real preflight.
        run(&planned, &req, b),
    ] {
        let e = e.unwrap_err();
        assert!(e.starts_with("blank preflight: ") && !e.contains(LV), "{e}");
    }
}

#[test]
fn markers_cover_all_five_distinct_pair_paths() {
    let mut m = PAIR_MARKERS.to_vec();
    m.sort_unstable();
    m.dedup();
    assert_eq!(m.len(), 5);
    assert!(!m.contains(&ATTEMPT));
}

#[test]
fn normal_mode_never_returns_blank() {
    // Before any IO: a pair without an installed placement is refused in
    // both modes, and the tool closure is never called.
    let calls = Cell::new(0);
    let pair = crate::attach::Pair::new_agree("csi42", "csi42", "csi43").unwrap();
    if crate::placement::installed().is_none() {
        let r = init_inner(
            VG,
            POOL,
            "csi42",
            true,
            Some(&pair),
            Mode::Blank(binding_uuid(LV).unwrap(), "agree2 x\n".into()),
            refusal(&calls),
        );
        assert!(r.is_err());
        let r = init_with(VG, POOL, "csi42", true, Some(&pair), refusal(&calls));
        assert!(r.is_err());
    }
    assert_eq!(calls.get(), 0);
}

/// Real paired guest preflight. Linux root in one fresh isolated disposable
/// QEMU guest only, after paired provisioning, both witnesses and the agree2
/// plan. Spends nothing; leaves the guest unchanged.
#[test]
#[ignore = "fresh isolated paired guest only; observation, never proof"]
fn blank_pair_preflight() {
    let i = inputs(|k| std::env::var(k).ok()).unwrap();
    let plan = expected_plan(|k| std::env::var(k).ok()).unwrap();
    let (vg, pool, host) = (i.vg.as_str(), i.pool.as_str(), i.host.as_str());
    crate::placement::install_run(host, &i.left, &i.right, Some(&i.run)).unwrap();
    let pl = crate::placement::installed().unwrap();
    assert_eq!(pl.run(), Some(i.run.as_str()), "wrong run");
    let pair = crate::attach::Pair::new_agree(host, &i.left, &i.right).unwrap();
    // Independent preconditions; every real guard still runs after.
    intent::absent(ATTEMPT).unwrap();
    let boot = crate::create::check_guest(vg, pool, host).unwrap();
    let proof = CreateProof::pin(host, vg, pool, &boot).unwrap();
    assert!(proof.witnessed(), "mandatory create witness missing");
    assert!(proof.binding() == i.lv, "binding differs from LV_UUID");
    assert!(crate::create::saved_line(BINDING).unwrap() == i.lv);

    let calls = Cell::new(0);
    let r = init_inner(
        vg,
        pool,
        host,
        true,
        Some(&pair),
        Mode::Blank(binding_uuid(&i.lv).unwrap(), plan),
        refusal(&calls),
    );
    verdict(&r, calls.get()).unwrap();
    intent::absent(ATTEMPT).unwrap();
    proof.check(host, vg, pool, &boot).unwrap();
    check_drbd_idle().unwrap();
}
