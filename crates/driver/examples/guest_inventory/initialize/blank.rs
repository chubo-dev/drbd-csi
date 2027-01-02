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
        let r = init_with_expected(VG, POOL, "csi42", true, Some(&pair), None, refusal(&calls));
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

// ---- Blank pair binding: live detached / Ready backing evidence ----------
//
// Observation only. Never writes, never calls `init*`, never authorizes a
// release, connect or sync. See `lab/qemu/initial-binding.md`
// ("Blank pair binding").

const PHASE_IN: &str = "DRBD_CSI_PHASE";
const RDEV_IN: &str = "DRBD_CSI_RDEV";
/// sysfs `size` of the 128 MiB trial LV in 512-byte sectors.
const TRIAL_SIZE: &[u8] = b"262144\n";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Detached,
    Ready,
}

/// Exact phase literal. Errors never echo the value.
fn phase(get: impl Fn(&str) -> Option<String>) -> Result<Phase, String> {
    match get(PHASE_IN).as_deref() {
        Some("detached") => Ok(Phase::Detached),
        Some("ready") => Ok(Phase::Ready),
        Some(_) => Err("unknown phase".into()),
        None => Err("phase missing".into()),
    }
}

/// Canonical decimal positive u64: no sign, no leading zero, no whitespace.
fn rdev(get: impl Fn(&str) -> Option<String>) -> Result<u64, String> {
    let s = get(RDEV_IN).ok_or("rdev missing")?;
    let bad = || "malformed rdev".to_owned();
    if s.is_empty() || s.len() > 20 || !s.bytes().all(|b| b.is_ascii_digit()) || s.starts_with('0')
    {
        return Err(bad());
    }
    let v: u64 = s.parse().map_err(|_| bad())?;
    if v == 0 || v.to_string() != s {
        return Err(bad());
    }
    Ok(v)
}

/// Expected device-mapper UUID line: `LVM-` + dashless VG and LV UUIDs + LF.
fn dm_uuid(vg: &str, lv: &str) -> Result<Vec<u8>, String> {
    let (v, l) = (vg.replace('-', ""), lv.replace('-', ""));
    if v.len() != 32
        || l.len() != 32
        || !(v.bytes().chain(l.bytes())).all(|b| b.is_ascii_alphanumeric())
    {
        return Err("invalid identity".into());
    }
    Ok(format!("LVM-{v}{l}\n").into_bytes())
}

/// Detached user decision on collected evidence: unmounted, zero opens,
/// exact rdev, DM UUID and size.
fn detached_users(e: &crate::users::Evidence, rdev: u64, uuid: &[u8]) -> Result<(), String> {
    if !e.unmounted || e.open != 0 || e.rdev != rdev || e.dm_uuid != uuid || e.size != TRIAL_SIZE {
        return Err("detached users refused".into());
    }
    Ok(())
}

/// Keep the same plan and (at Ready) attempt across both observations.
/// A failed lookup must never be treated as evidence of presence.
fn markers_ok(
    p: Phase,
    pins: &MarkerPin,
    plan: &str,
    read: &dyn Fn(&str) -> Result<Option<intent::Witness>, String>,
    absent: &dyn Fn(&str) -> Result<(), String>,
) -> Result<(), String> {
    match p {
        Phase::Detached => {
            pins.check_stage_with(plan, read, absent)?;
            absent(ATTEMPT)?;
        }
        Phase::Ready => pins.check_both_with(plan, read, absent)?,
    }
    for path in PAIR_MARKERS {
        absent(path)?;
    }
    Ok(())
}

#[test]
fn binding_phase_and_rdev_are_exact() {
    assert_eq!(
        phase(env_of(&[(PHASE_IN, "detached")])),
        Ok(Phase::Detached)
    );
    assert_eq!(phase(env_of(&[(PHASE_IN, "ready")])), Ok(Phase::Ready));
    for bad in [
        "",
        "Ready",
        "ready\n",
        " detached",
        "attached",
        "detached ready",
    ] {
        let e = phase(env_of(&[(PHASE_IN, bad)])).unwrap_err();
        assert_eq!(e, "unknown phase");
    }
    assert!(phase(env_of(&[])).is_err());
    assert_eq!(rdev(env_of(&[(RDEV_IN, "1")])), Ok(1));
    assert_eq!(rdev(env_of(&[(RDEV_IN, "264241153")])), Ok(264241153));
    assert_eq!(
        rdev(env_of(&[(RDEV_IN, "18446744073709551615")])),
        Ok(u64::MAX)
    );
    for bad in [
        "",
        "0",
        "00",
        "01",
        "+1",
        "-1",
        " 1",
        "1 ",
        "1\n",
        "0x10",
        "1e3",
        "18446744073709551616",
        "99999999999999999999",
        "123456789012345678901",
    ] {
        let e = rdev(env_of(&[(RDEV_IN, bad)])).unwrap_err();
        assert_eq!(e, "malformed rdev", "{bad:?}");
    }
    assert!(rdev(env_of(&[])).is_err());
}

#[test]
fn binding_dm_uuid_is_dashless_and_terminated() {
    let u = dm_uuid(VG, LV).unwrap();
    assert_eq!(
        u,
        concat!(
            "LVM-",
            "aaaaaabbbbccccddddeeeeffffgggggg",
            "Lv0123456789abcdefghijklmnopqrst",
            "\n"
        )
        .as_bytes()
    );
    assert!(dm_uuid("x", LV).is_err());
    assert!(dm_uuid(VG, "Lv0123").is_err());
    assert!(dm_uuid(VG, &LV.replace('L', "\n")).is_err());
}

#[test]
fn binding_attempt_decision_per_phase() {
    let plan = "agree2 x\n";
    let pins = MarkerPin::default();
    let attempt = Cell::new(None);
    let read = |path: &str| match path {
        PLAN => Ok(Some(intent::test_witness(plan, 1))),
        ATTEMPT => Ok(attempt.get().map(|ino| intent::test_witness(plan, ino))),
        _ => Err("unexpected path".into()),
    };
    let absent = |path: &str| {
        if path == ATTEMPT && attempt.get().is_some() {
            Err("attempt present".into())
        } else {
            Ok(())
        }
    };
    pins.pin_plan_with(plan, &read).unwrap();
    let check = |phase| markers_ok(phase, &pins, plan, &read, &absent);
    check(Phase::Detached).unwrap();
    assert!(check(Phase::Ready).is_err());
    assert!(pins.pin_attempt_with(plan, &read).is_err());
    attempt.set(Some(2));
    assert!(check(Phase::Detached).is_err());
    pins.pin_attempt_with(plan, &read).unwrap();
    check(Phase::Ready).unwrap();
    for path in PAIR_MARKERS.into_iter().chain([DELETE_ATTEMPT]) {
        assert!(
            markers_ok(Phase::Ready, &pins, plan, &read, &|q| {
                if q == path {
                    Err("unexpected marker".into())
                } else {
                    Ok(())
                }
            })
            .is_err()
        );
    }
    assert!(markers_ok(Phase::Ready, &pins, plan, &|_| Err("I/O".into()), &absent).is_err());
    attempt.set(Some(3));
    assert!(check(Phase::Ready).is_err());
    attempt.set(None);
    assert!(check(Phase::Ready).is_err());
}

#[test]
fn binding_detached_users_are_exact() {
    let uuid = dm_uuid(VG, LV).unwrap();
    let ev = |f: &dyn Fn(&mut crate::users::Evidence)| {
        let mut e = crate::users::Evidence {
            dm_uuid: uuid.clone(),
            size: TRIAL_SIZE.to_vec(),
            unmounted: true,
            open: 0,
            rdev: 7,
        };
        f(&mut e);
        e
    };
    assert!(detached_users(&ev(&|_| {}), 7, &uuid).is_ok());
    assert!(detached_users(&ev(&|_| {}), 8, &uuid).is_err());
    assert!(detached_users(&ev(&|e| e.open = 1), 7, &uuid).is_err());
    assert!(detached_users(&ev(&|e| e.open = 2), 7, &uuid).is_err());
    assert!(detached_users(&ev(&|e| e.unmounted = false), 7, &uuid).is_err());
    assert!(detached_users(&ev(&|e| e.size = b"262144".to_vec()), 7, &uuid).is_err());
    assert!(detached_users(&ev(&|e| e.size = b"262145\n".to_vec()), 7, &uuid).is_err());
    assert!(
        detached_users(
            &ev(&|e| {
                e.dm_uuid.pop();
            }),
            7,
            &uuid
        )
        .is_err()
    );
    let other = dm_uuid(POOL, LV).unwrap();
    assert!(detached_users(&ev(&|_| {}), 7, &other).is_err());
}

/// Real read-only binding check in one fresh isolated disposable QEMU guest,
/// run by the trusted controller once per guest per phase. Writes nothing.
#[test]
#[ignore = "fresh isolated paired guest only; observation, never proof"]
fn blank_pair_binding() {
    let env = |k: &str| std::env::var(k).ok();
    let i = inputs(env).map_err(|_| "binding: invalid inputs").unwrap();
    let plan = expected_plan(env)
        .map_err(|_| "binding: invalid plan")
        .unwrap();
    let p = phase(env).map_err(|_| "binding: invalid phase").unwrap();
    let want = rdev(env).map_err(|_| "binding: invalid rdev").unwrap();
    let uuid = dm_uuid(&i.vg, &i.lv)
        .map_err(|_| "binding: invalid identity")
        .unwrap();
    let (vg, pool, host) = (i.vg.as_str(), i.pool.as_str(), i.host.as_str());
    crate::placement::install_run(host, &i.left, &i.right, Some(&i.run))
        .map_err(|_| "binding: run refused")
        .unwrap();
    let pl = crate::placement::installed().expect("binding: run missing");
    assert!(pl.run() == Some(i.run.as_str()), "binding: foreign run");
    let pair = crate::attach::Pair::new_agree(host, &i.left, &i.right)
        .map_err(|_| "binding: invalid pair")
        .unwrap();
    let boot = crate::create::check_guest(vg, pool, host)
        .map_err(|_| "binding: stale guest")
        .unwrap();
    let proof = CreateProof::pin(host, vg, pool, &boot)
        .map_err(|_| "binding: proof refused")
        .unwrap();
    assert!(proof.witnessed(), "binding: create witness missing");
    assert!(proof.binding() == i.lv, "binding: binding differs");
    proof
        .check_init_boot(&boot)
        .map_err(|_| "binding: boot refused")
        .unwrap();
    let geometry = agreement_geometry(vg, pool, Incarnation(42))
        .map_err(|_| "binding: geometry refused")
        .unwrap();
    let local = agreement::Local {
        node: pair.local_index(),
        host,
        create_boot: proof.original(),
        init_boot: &boot,
        vg,
        pool,
        lv: &i.lv,
        witnessed: proof.witnessed(),
        run: pl.run(),
    };
    agreement::validate(&plan, &geometry, pair.left(), pair.right(), &local)
        .map_err(|_| "binding: plan refused")
        .unwrap();

    let pins = MarkerPin::default();
    pins.pin_plan(&plan)
        .map_err(|_| "binding: plan pin refused")
        .unwrap();
    if p == Phase::Ready {
        pins.pin_attempt(&plan)
            .map_err(|_| "binding: attempt pin refused")
            .unwrap();
    }
    let bracket = || {
        markers_ok(p, &pins, &plan, &intent::read_marker, &intent::absent)
            .map_err(|_| "binding: markers refused")
            .unwrap();
        let b = crate::create::check_guest(vg, pool, host)
            .map_err(|_| "binding: stale guest")
            .unwrap();
        assert!(b == boot, "binding: boot changed");
        proof
            .check(host, vg, pool, &boot)
            .map_err(|_| "binding: proof drift")
            .unwrap();
    };
    bracket();
    match p {
        Phase::Detached => {
            check_drbd_idle()
                .map_err(|_| "binding: drbd not idle")
                .unwrap();
            let ev = crate::users::collect()
                .map_err(|_| "binding: users unavailable")
                .unwrap();
            detached_users(&ev, want, &uuid)
                .map_err(|_| "binding: users refused")
                .unwrap();
            check_drbd_idle()
                .map_err(|_| "binding: drbd not idle")
                .unwrap();
        }
        Phase::Ready => {
            crate::users::attached(want, &uuid, TRIAL_SIZE)
                .map_err(|_| "binding: attached users refused")
                .unwrap();
        }
    }
    bracket();
}
