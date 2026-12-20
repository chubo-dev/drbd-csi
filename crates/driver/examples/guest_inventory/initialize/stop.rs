//! Interruption immediately before `drbdmeta` on the real guest first-use
//! path. The dispatch is a refusal-only closure at the exact `run_tool` site
//! inside every last gate; `stop_before_drbdmeta` cannot reach the real
//! utility. See
//! `lab/qemu/metadata.md` ("Interruption before drbdmeta").
//!
//! A separate ignored test, `lost_drbdmeta_success`, runs the real utility
//! exactly once at the same site and suppresses its success with a fixed
//! error, so the caller never learns of it. See `lab/qemu/metadata.md`
//! ("Lost drbdmeta success").

use super::*;
use std::cell::Cell;

/// Unique fixed refusal returned in place of the utility.
const STOP: &str = "stop-before-drbdmeta: refused by test closure";
const OPT_IN: &str = "DRBD_CSI_STOP_METADATA";
/// Unique fixed error returned in place of a real utility success.
const LOST: &str = "lost-drbdmeta-success: success suppressed by test closure";
const LOST_OPT_IN: &str = "DRBD_CSI_LOST_METADATA";

#[derive(Debug, PartialEq, Eq)]
struct Inputs {
    vg: String,
    pool: String,
    host: String,
    /// Externally retained original create boot (`DRBD_CSI_CREATE_BOOT`).
    create_boot: String,
    lv: String,
}

impl Inputs {
    /// The caller history, borrowed from the exact input strings.
    fn expected(&self) -> Expected<'_> {
        Expected {
            create_boot: &self.create_boot,
            lv: &self.lv,
        }
    }
}

fn valid_host(h: &str) -> bool {
    h.strip_prefix("csi")
        .is_some_and(|d| (1..=16).contains(&d.len()) && d.bytes().all(|b| b.is_ascii_digit()))
}

/// Pure input check. The opt-in must be exactly `YES`; every UUID must be
/// well formed. Errors never echo values.
fn inputs(get: impl Fn(&str) -> Option<String>) -> Result<Inputs, String> {
    inputs_for(OPT_IN, get)
}

/// As `inputs`, gated on one specific opt-in. Each test has its own key; no
/// opt-in enables another test.
fn inputs_for(opt_in: &str, get: impl Fn(&str) -> Option<String>) -> Result<Inputs, String> {
    if get(opt_in).as_deref() != Some("YES") {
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
        create_boot: need("DRBD_CSI_CREATE_BOOT")?,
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
    i.expected().validate()?;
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

/// Runs `run` (the real utility in the guest) exactly once. Only on its
/// success does it count `ok` and return the fixed `LOST` error; a utility
/// failure propagates unchanged and is never counted. Never returns `Ok`.
fn lose_success<'a>(
    calls: &'a Cell<u32>,
    ok: &'a Cell<u32>,
    run: impl FnOnce() -> Result<(), String> + 'a,
) -> impl FnOnce() -> Result<(), String> + 'a {
    move || {
        calls.set(calls.get() + 1);
        run()?;
        ok.set(ok.get() + 1);
        Err(LOST.to_owned())
    }
}

/// The only accepted lost success: the exact propagated spent `LOST` error
/// after exactly one dispatch whose real utility succeeded. A utility
/// failure, preflight refusal, other error or wrong count is rejected.
fn lost(r: &Result<FreshStructure, String>, calls: u32, ok: u32) -> Result<(), String> {
    match r {
        Ok(_) => Err("unexpected success".into()),
        Err(_) if calls != 1 => Err("dispatch count is not exactly one".into()),
        Err(_) if ok != 1 => Err("utility did not succeed".into()),
        Err(e) if *e == format!("{LOST}; attempt spent, discard guest") => Ok(()),
        Err(_) => Err("wrong lost-success error".into()),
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
        ("DRBD_CSI_CREATE_BOOT", BOOT),
        ("LV_UUID", LV),
    ]
}

const BOOT: &str = "0123abcd-0123-4567-89ab-0123456789ab";
const BOOT2: &str = "1123abcd-0123-4567-89ab-0123456789ab";
const BOOT3: &str = "2123abcd-0123-4567-89ab-0123456789ab";
const LV2: &str = "Lv0123-4567-89ab-cdef-ghij-klmn-opqrsT";

/// A coherent saved history (boot, intent, binding, witness all agree).
fn saved(boot: &str, lv: &str) -> CreateProof {
    let intent = intent::canonical("csi42", VG, POOL, boot).unwrap();
    let w = intent::test_witness(&intent::observed_line(lv, &intent).unwrap(), 7);
    let o = super::proof::Observed {
        original: boot.into(),
        intent,
        binding: lv.into(),
        witness: Some(w),
    };
    CreateProof::from_observed("csi42", VG, POOL, o).unwrap()
}

fn with_opt_in(opt_in: &'static str) -> Vec<(&'static str, &'static str)> {
    good()
        .into_iter()
        .map(|(k, v)| (if k == OPT_IN { opt_in } else { k }, v))
        .collect()
}

/// Every stop mode selects caller history from its own inputs and applies
/// the same `check_expected` the trials run right after pinning.
#[test]
fn caller_history_selects_through_each_mode() {
    for mode in [OPT_IN, LOST_OPT_IN, PARTIAL_OPT_IN] {
        let env = with_opt_in(mode);
        let i = inputs_for(mode, env_of(&env)).unwrap();
        assert_eq!((i.create_boot.as_str(), i.lv.as_str()), (BOOT, LV));
        // Matching control.
        saved(BOOT, LV)
            .check_expected(&i.expected(), BOOT3)
            .unwrap();
        // Current boot equal to the create boot, or malformed.
        for cur in [BOOT, "", "x"] {
            assert!(saved(BOOT, LV).check_expected(&i.expected(), cur).is_err());
        }
        // Coherent substitutions of boot, LV or both.
        for (b, l) in [(BOOT2, LV), (BOOT, LV2), (BOOT2, LV2)] {
            let e = saved(b, l)
                .check_expected(&i.expected(), BOOT3)
                .unwrap_err();
            for s in [BOOT, BOOT2, BOOT3, LV, LV2] {
                assert!(!e.contains(s), "{e}");
            }
        }
        // Forged saved boot/intent/witness matching each other but not the
        // caller boot.
        let forged: Vec<_> = env
            .iter()
            .map(|&(k, v)| {
                (
                    k,
                    if k == "DRBD_CSI_CREATE_BOOT" {
                        BOOT2
                    } else {
                        v
                    },
                )
            })
            .collect();
        let f = inputs_for(mode, env_of(&forged)).unwrap();
        assert!(
            saved(BOOT, LV)
                .check_expected(&f.expected(), BOOT3)
                .is_err()
        );
        // Absent, empty, malformed or swapped caller boot refuses up front.
        let absent: Vec<_> = env
            .iter()
            .filter(|(k, _)| *k != "DRBD_CSI_CREATE_BOOT")
            .copied()
            .collect();
        assert!(inputs_for(mode, env_of(&absent)).is_err());
        for bad in ["", "garbage", LV, "0123ABCD-0123-4567-89ab-0123456789ab"] {
            let e: Vec<_> = env
                .iter()
                .map(|&(k, v)| (k, if k == "DRBD_CSI_CREATE_BOOT" { bad } else { v }))
                .collect();
            let err = inputs_for(mode, env_of(&e)).unwrap_err();
            assert!(bad.is_empty() || !err.contains(bad), "{err}");
        }
    }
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
    for k in [
        OPT_IN,
        "VG_UUID",
        "POOL_UUID",
        "HOSTNAME",
        "DRBD_CSI_CREATE_BOOT",
        "LV_UUID",
    ] {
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

fn lost_good() -> Vec<(&'static str, &'static str)> {
    good()
        .into_iter()
        .map(|(k, v)| (if k == OPT_IN { LOST_OPT_IN } else { k }, v))
        .collect()
}

#[test]
fn lost_opt_in_is_exact_and_isolated() {
    assert!(inputs_for(LOST_OPT_IN, env_of(&lost_good())).is_ok());
    // Neither opt-in enables the other test.
    assert!(inputs(env_of(&lost_good())).is_err());
    assert!(inputs_for(LOST_OPT_IN, env_of(&good())).is_err());
    for bad in ["yes", "YES\n", "1", ""] {
        let e: Vec<_> = lost_good()
            .into_iter()
            .map(|(a, v)| (a, if a == LOST_OPT_IN { bad } else { v }))
            .collect();
        assert!(inputs_for(LOST_OPT_IN, env_of(&e)).is_err(), "{bad:?}");
    }
    for (k, bad) in [
        ("VG_UUID", "x"),
        ("POOL_UUID", ""),
        ("HOSTNAME", "node1"),
        ("LV_UUID", "Lv0123456789abcdefghijklmnopqrst"),
    ] {
        let e: Vec<_> = lost_good()
            .into_iter()
            .map(|(a, v)| (a, if a == k { bad } else { v }))
            .collect();
        let err = inputs_for(LOST_OPT_IN, env_of(&e)).unwrap_err();
        assert!(bad.is_empty() || !err.contains(bad), "{err}");
    }
}

#[test]
fn lost_closure_suppresses_only_verified_success() {
    // Successful fake utility: counted once, fixed error, never Ok.
    let (calls, ok, ran) = (Cell::new(0), Cell::new(0), Cell::new(0));
    let r = lose_success(&calls, &ok, || {
        ran.set(ran.get() + 1);
        Ok(())
    })();
    assert_eq!(r, Err(LOST.to_owned()));
    assert_eq!((calls.get(), ok.get(), ran.get()), (1, 1, 1));

    // Failed fake utility: its own error propagates, success not counted.
    let (calls, ok) = (Cell::new(0), Cell::new(0));
    let r = lose_success(&calls, &ok, || Err("utility failed".into()))();
    assert_eq!(r, Err("utility failed".to_owned()));
    assert_eq!((calls.get(), ok.get()), (1, 0));
}

#[test]
fn only_the_exact_lost_success_is_accepted() {
    let spent = Err(format!("{LOST}; attempt spent, discard guest"));
    assert_eq!(lost(&spent, 1, 1), Ok(()));
    // Wrong counts.
    assert!(lost(&spent, 0, 0).is_err());
    assert!(lost(&spent, 1, 0).is_err());
    assert!(lost(&spent, 2, 1).is_err());
    assert!(lost(&spent, 2, 2).is_err());
    // A real failure cannot masquerade as suppressed success.
    let failed = Err("utility failed; attempt spent, discard guest".to_owned());
    assert!(lost(&failed, 1, 0).is_err());
    assert!(lost(&failed, 1, 1).is_err());
    // Unsuffixed, refusal, preflight and ambiguous errors.
    assert!(lost(&Err(LOST.to_owned()), 1, 1).is_err());
    assert!(lost(&Err(format!("{STOP}; attempt spent, discard guest")), 1, 1).is_err());
    assert!(lost(&Err("not dispatched: X".into()), 0, 0).is_err());
    assert!(lost(&Err("attempt marker uncertain; discard guest".into()), 0, 0).is_err());
    let post = Err("post-CAS revalidation failed (guards); attempt spent, discard guest".into());
    assert!(lost(&post, 0, 0).is_err());
    // The stop verdict does not accept a lost success, nor the reverse.
    assert!(interrupted(&spent, 1).is_err());
    let stop = Err(format!("{STOP}; attempt spent, discard guest"));
    assert!(lost(&stop, 1, 0).is_err());
}

/// Real guest trial. Linux root in one dedicated disposable QEMU guest only,
/// after `recover-binding` and the private plan, with the v2 create witness.
#[test]
#[ignore = "disposable guest only; spends the metadata attempt"]
fn stop_before_drbdmeta() {
    let i = inputs(|k| std::env::var(k).ok()).unwrap();
    let (vg, pool, host) = (i.vg.as_str(), i.pool.as_str(), i.host.as_str());
    let expected = i.expected();
    let (boot, proof, line) = prepare_spend(&i);

    // The one spend: attach=true, pair=None for the full outer charge.
    let calls = Cell::new(0);
    let r = init_with_expected(vg, pool, host, true, None, Some(&expected), refusal(&calls));
    interrupted(&r, calls.get()).unwrap();
    assert_eq!(intent::read_private(ATTEMPT).unwrap(), line);
    assert_eq!(crate::create::saved_line(BINDING).unwrap(), i.lv);
    proof.check(host, vg, pool, &boot).unwrap();
    check_drbd_idle().unwrap();

    // Same-boot refusal with the same non-dispatching closure. No deletion,
    // resume or cleanup.
    let again = Cell::new(0);
    let r = init_with_expected(vg, pool, host, true, None, Some(&expected), refusal(&again));
    refused_spent(&r, again.get()).unwrap();
    assert_eq!(intent::read_private(ATTEMPT).unwrap(), line);
    proof.check(host, vg, pool, &boot).unwrap();
    check_drbd_idle().unwrap();
}

/// Strict single-mode preconditions shared by `stop_before_drbdmeta` and
/// `exit_before_drbdmeta`, through the exact plan verification. Every real
/// init guard still runs afterwards. Returns (boot, pinned proof, plan line).
fn prepare_spend(i: &Inputs) -> (String, CreateProof, String) {
    let (vg, pool, host) = (i.vg.as_str(), i.pool.as_str(), i.host.as_str());
    let expected = i.expected();
    assert!(crate::placement::installed().is_none(), "single mode only");
    let boot = crate::create::check_guest(vg, pool, host).unwrap();
    let proof = CreateProof::pin(host, vg, pool, &boot).unwrap();
    // Caller history first, before ATTEMPT is inspected.
    proof.check_expected(&expected, &boot).unwrap();
    intent::absent(ATTEMPT).unwrap();
    assert!(proof.witnessed(), "mandatory v2 create witness missing");
    assert_eq!(proof.binding(), i.lv, "binding differs from LV_UUID");
    assert_eq!(crate::create::saved_line(BINDING).unwrap(), i.lv);
    let line = plan_line(host, vg, pool, &i.lv, &boot);
    assert_eq!(intent::read_private(PLAN).unwrap(), line, "stale plan");
    (boot, proof, line)
}

// Abrupt process exit after the spend, before any utility call (#11). The
// closure terminates the test process with `EXIT_STATUS` directly: no
// panic, no unwinding, no Rust destructors, no utility. This is a process
// exit, not a power failure or SIGKILL. Evidence comes only from the
// supervisor's independent checks and `reboot_spent_attempt` afterwards.

const EXIT_OPT_IN: &str = "DRBD_CSI_EXIT_METADATA";
const EXIT_STATUS: i32 = 86;

#[test]
fn exit_opt_in_is_exact_and_isolated() {
    let exit_good = with_opt_in(EXIT_OPT_IN);
    assert!(inputs_for(EXIT_OPT_IN, env_of(&exit_good)).is_ok());
    // No other opt-in enables this test, nor this one another.
    for other in [OPT_IN, LOST_OPT_IN, PARTIAL_OPT_IN, REBOOT_OPT_IN] {
        assert!(inputs_for(EXIT_OPT_IN, env_of(&with_opt_in(other))).is_err());
        assert!(inputs_for(other, env_of(&exit_good)).is_err());
    }
    assert!(inputs_for(EXIT_OPT_IN, env_of(&reboot_good())).is_err());
    let mut with_init = exit_good.clone();
    with_init.push((INIT_BOOT, BOOT2));
    assert!(reboot_inputs(env_of(&with_init)).is_err());
    for bad in ["yes", "YES\n", "1", "", "NO"] {
        let e: Vec<_> = exit_good
            .iter()
            .map(|&(a, v)| (a, if a == EXIT_OPT_IN { bad } else { v }))
            .collect();
        assert!(inputs_for(EXIT_OPT_IN, env_of(&e)).is_err(), "{bad:?}");
    }
    for (k, bad) in [
        ("VG_UUID", "x"),
        ("POOL_UUID", ""),
        ("HOSTNAME", "node1"),
        ("DRBD_CSI_CREATE_BOOT", "garbage"),
        ("LV_UUID", "Lv0123456789abcdefghijklmnopqrst"),
    ] {
        let e: Vec<_> = exit_good
            .iter()
            .map(|&(a, v)| (a, if a == k { bad } else { v }))
            .collect();
        let err = inputs_for(EXIT_OPT_IN, env_of(&e)).unwrap_err();
        assert!(bad.is_empty() || !err.contains(bad), "{err}");
    }
    // Every existing verdict rejects any result a returning trial could
    // produce, so a normal return is never accepted as proof.
    for r in [
        Err(format!("{STOP}; attempt spent, discard guest")),
        Err(format!("{ATTEMPT} already exists")),
    ] {
        assert!(lost(&r, 1, 1).is_err());
        assert!(partial(&r, 1, &Some(Err(nonzero_exit()))).is_err());
    }
}

/// Real guest trial: abrupt exit of the test process at the final tool
/// closure, after the one-time authorization is spent. Same preparation as
/// `stop_before_drbdmeta`, in a different new disposable guest, run as a
/// single exact filtered test process. Exit status `EXIT_STATUS` is the only
/// acceptable outcome; any return fails. Follow with a reboot and
/// `reboot_spent_attempt`. See `lab/qemu/metadata.md` ("Exit before
/// drbdmeta").
#[cfg(target_os = "linux")]
#[test]
#[ignore = "disposable guest only; spends the metadata attempt and exits the process"]
fn exit_before_drbdmeta() {
    let i = inputs_for(EXIT_OPT_IN, |k| std::env::var(k).ok()).unwrap();
    let (vg, pool, host) = (i.vg.as_str(), i.pool.as_str(), i.host.as_str());
    let expected = i.expected();
    let (_boot, _proof, _line) = prepare_spend(&i);

    // The one spend: attach=true, pair=None, as in `stop_before_drbdmeta`.
    // Only the final tool closure exits; it never calls the utility.
    let _r = init_with_expected(
        vg,
        pool,
        host,
        true,
        None,
        Some(&expected),
        || -> Result<(), String> { std::process::exit(EXIT_STATUS) },
    );
    panic!("init returned instead of exiting; trial invalid, discard guest");
}

// Abrupt process exit after a successful real `drbdmeta` (#11), before any
// readback, attach or acknowledgement to init. The final closure runs the
// real utility exactly once; a failure propagates unchanged, and only a
// success exits the process with `POST_EXIT_STATUS`. This is a process exit,
// not a power failure. Evidence comes only from the supervisor's direct
// exit status, independent checks and `reboot_spent_attempt` afterwards.

const POST_EXIT_OPT_IN: &str = "DRBD_CSI_POST_EXIT_METADATA";
const POST_EXIT_STATUS: i32 = 87;
/// Returned only if an injected exit callback returns; never `Ok`.
const EXIT_RETURNED: &str = "exit-after-drbdmeta: exit returned; trial invalid";

/// Runs `run` (the real utility in the guest) exactly once. A failure
/// propagates unchanged without calling `exit`; only on success is
/// `exit(POST_EXIT_STATUS)` called, once. Never returns `Ok`.
fn exit_on_success<'a>(
    calls: &'a Cell<u32>,
    run: impl FnOnce() -> Result<(), String> + 'a,
    exit: impl FnOnce(i32) + 'a,
) -> impl FnOnce() -> Result<(), String> + 'a {
    move || {
        calls.set(calls.get() + 1);
        run()?;
        exit(POST_EXIT_STATUS);
        Err(EXIT_RETURNED.to_owned())
    }
}

#[test]
fn post_exit_opt_in_is_exact_and_isolated() {
    let post = with_opt_in(POST_EXIT_OPT_IN);
    assert!(inputs_for(POST_EXIT_OPT_IN, env_of(&post)).is_ok());
    for other in [
        OPT_IN,
        LOST_OPT_IN,
        PARTIAL_OPT_IN,
        EXIT_OPT_IN,
        REBOOT_OPT_IN,
    ] {
        assert!(inputs_for(POST_EXIT_OPT_IN, env_of(&with_opt_in(other))).is_err());
        assert!(inputs_for(other, env_of(&post)).is_err());
    }
    assert!(inputs_for(POST_EXIT_OPT_IN, env_of(&reboot_good())).is_err());
    let mut with_init = post.clone();
    with_init.push((INIT_BOOT, BOOT2));
    assert!(reboot_inputs(env_of(&with_init)).is_err());
    for bad in ["yes", "YES\n", "1", "", "NO"] {
        let e: Vec<_> = post
            .iter()
            .map(|&(a, v)| (a, if a == POST_EXIT_OPT_IN { bad } else { v }))
            .collect();
        assert!(inputs_for(POST_EXIT_OPT_IN, env_of(&e)).is_err(), "{bad:?}");
    }
    for (k, bad) in [
        ("VG_UUID", "x"),
        ("POOL_UUID", ""),
        ("HOSTNAME", "node1"),
        ("DRBD_CSI_CREATE_BOOT", "garbage"),
        ("LV_UUID", "Lv0123456789abcdefghijklmnopqrst"),
    ] {
        let e: Vec<_> = post
            .iter()
            .map(|&(a, v)| (a, if a == k { bad } else { v }))
            .collect();
        let err = inputs_for(POST_EXIT_OPT_IN, env_of(&e)).unwrap_err();
        assert!(bad.is_empty() || !err.contains(bad), "{err}");
    }
}

#[test]
fn post_exit_closure_exits_only_after_utility_success() {
    // Success: utility once, exit once with the exact status, never Ok.
    let (calls, ran, exits) = (Cell::new(0), Cell::new(0), std::cell::RefCell::new(vec![]));
    let r = exit_on_success(
        &calls,
        || {
            ran.set(ran.get() + 1);
            Ok(())
        },
        |s| exits.borrow_mut().push(s),
    )();
    assert_eq!(r, Err(EXIT_RETURNED.to_owned()));
    assert_eq!((calls.get(), ran.get()), (1, 1));
    assert_eq!(*exits.borrow(), [87]);

    // Utility failure, timeout or spawn failure: propagated unchanged, no exit.
    for w in [
        format!("{DRBDMETA} failed; outcome unknown, do not retry"),
        format!("{DRBDMETA} timed out; outcome unknown, do not retry"),
        format!("{DRBDMETA} spawn failed"),
    ] {
        let (calls, exits) = (Cell::new(0), Cell::new(0));
        let r = exit_on_success(&calls, || Err(w.clone()), |_| exits.set(exits.get() + 1))();
        assert_eq!(r, Err(w));
        assert_eq!((calls.get(), exits.get()), (1, 0));
    }
    // No verdict accepts the returned error or its spent form as proof.
    for r in [
        Err(EXIT_RETURNED.to_owned()),
        Err(format!("{EXIT_RETURNED}; attempt spent, discard guest")),
    ] {
        assert!(interrupted(&r, 1).is_err());
        assert!(lost(&r, 1, 1).is_err());
        assert!(refused_spent(&r, 0).is_err());
        assert!(partial(&r, 1, &Some(Err(nonzero_exit()))).is_err());
    }
}

/// Real guest trial: the real `drbdmeta` runs exactly once at the final tool
/// closure; on success only, the test process exits with `POST_EXIT_STATUS`
/// before init sees the result. Same preparation as `exit_before_drbdmeta`,
/// in a different new disposable guest, run as a single exact filtered test
/// process. Any return fails. Follow with a reboot and
/// `reboot_spent_attempt`. See `lab/qemu/metadata.md` ("Exit after
/// drbdmeta").
#[cfg(target_os = "linux")]
#[test]
#[ignore = "disposable guest only; spends the metadata attempt, writes metadata and exits the process"]
fn exit_after_drbdmeta() {
    let i = inputs_for(POST_EXIT_OPT_IN, |k| std::env::var(k).ok()).unwrap();
    let (vg, pool, host) = (i.vg.as_str(), i.pool.as_str(), i.host.as_str());
    let expected = i.expected();
    let (_boot, _proof, _line) = prepare_spend(&i);

    // The one spend and the one real utility call: attach=true, pair=None,
    // as in `exit_before_drbdmeta`.
    let calls = Cell::new(0);
    let r = init_with_expected(
        vg,
        pool,
        host,
        true,
        None,
        Some(&expected),
        exit_on_success(
            &calls,
            || crate::create::run_tool(DRBDMETA, &DRBDMETA_ARGS),
            |s| std::process::exit(s),
        ),
    );
    panic!(
        "init returned instead of exiting (calls {}, ok {}); trial invalid, discard guest",
        calls.get(),
        r.is_ok()
    );
}

// A successful create-md on the pinned version leaves the last-known
// backing device file. This is post-effect evidence only. Neither this
// file nor its contents authorize initialization, attachment or a retry.
fn check_lkbd(name: &std::ffi::OsStr, file: bool, uid: u32, links: u64) -> Result<(), String> {
    if name != "drbd-minor-100.lkbd" || !file || uid != 0 || links != 1 {
        return Err("unexpected utility state after create-md".into());
    }
    Ok(())
}

fn idle_after_success() -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;
    intent::absent(DRBD_MINOR)?;
    let bad = "cannot verify single utility file";
    let mut entries = std::fs::read_dir("/var/lib/drbd").map_err(|_| bad)?;
    let entry = entries.next().ok_or(bad)?.map_err(|_| bad)?;
    if entries.next().is_some() {
        return Err(bad.into());
    }
    let m = std::fs::symlink_metadata(entry.path()).map_err(|_| bad)?;
    check_lkbd(&entry.file_name(), m.is_file(), m.uid(), m.nlink())?;
    check_idle_profile()
}

#[test]
fn post_success_requires_our_regular_single_link_utility_file() {
    let name = std::ffi::OsStr::new("drbd-minor-100.lkbd");
    assert!(check_lkbd(name, true, 0, 1).is_ok());
    for other in ["node_id", "drbd-minor-101.lkbd", "drbd-minor-100.lkbd.bak"] {
        assert!(check_lkbd(other.as_ref(), true, 0, 1).is_err());
    }
    assert!(check_lkbd(name, false, 0, 1).is_err());
    assert!(check_lkbd(name, true, 1, 1).is_err());
    assert!(check_lkbd(name, true, 0, 2).is_err());
}

/// Real guest trial of a lost utility success. Same preparation as
/// `stop_before_drbdmeta`, in a different new disposable guest. The real
/// `drbdmeta` runs exactly once; the caller only sees the fixed error.
#[test]
#[ignore = "disposable guest only; spends the metadata attempt and writes metadata"]
fn lost_drbdmeta_success() {
    let i = inputs_for(LOST_OPT_IN, |k| std::env::var(k).ok()).unwrap();
    let (vg, pool, host) = (i.vg.as_str(), i.pool.as_str(), i.host.as_str());
    let expected = i.expected();
    // Independent preconditions; every real init guard still runs after.
    assert!(crate::placement::installed().is_none(), "single mode only");
    let boot = crate::create::check_guest(vg, pool, host).unwrap();
    let proof = CreateProof::pin(host, vg, pool, &boot).unwrap();
    // Caller history first, before ATTEMPT is inspected.
    proof.check_expected(&expected, &boot).unwrap();
    intent::absent(ATTEMPT).unwrap();
    assert!(proof.witnessed(), "mandatory v2 create witness missing");
    assert_eq!(proof.binding(), i.lv, "binding differs from LV_UUID");
    assert_eq!(crate::create::saved_line(BINDING).unwrap(), i.lv);
    let line = plan_line(host, vg, pool, &i.lv, &boot);
    assert_eq!(intent::read_private(PLAN).unwrap(), line, "stale plan");

    // The one spend and the one real utility call: attach=true, pair=None
    // for the full outer charge. Success is suppressed, so no readback or
    // attach follows.
    let (calls, ok) = (Cell::new(0), Cell::new(0));
    let r = init_with_expected(
        vg,
        pool,
        host,
        true,
        None,
        Some(&expected),
        lose_success(&calls, &ok, || {
            crate::create::run_tool(DRBDMETA, &DRBDMETA_ARGS)
        }),
    );
    lost(&r, calls.get(), ok.get()).unwrap();
    assert_eq!(intent::read_private(ATTEMPT).unwrap(), line);
    assert_eq!(crate::create::saved_line(BINDING).unwrap(), i.lv);
    proof.check(host, vg, pool, &boot).unwrap();
    idle_after_success().unwrap();

    // Same-boot refusal with the refusal-only closure; never a second real
    // utility call. No deletion, resume or cleanup.
    let again = Cell::new(0);
    let r = init_with_expected(vg, pool, host, true, None, Some(&expected), refusal(&again));
    refused_spent(&r, again.get()).unwrap();
    assert_eq!(intent::read_private(ATTEMPT).unwrap(), line);
    proof.check(host, vg, pool, &boot).unwrap();
    idle_after_success().unwrap();
}

// Partial drbdmeta write (#11). The real utility runs once under a fixed
// strace fault schedule targeting the second pwritev2 with EIO. The closure
// always returns the fixed PARTIAL refusal, even after unexpected success.
// A tracer failure is indistinguishable from an injected failure here, so a
// passing verdict alone never establishes a partial write; the supervisor's
// independent postchecks do.

const PARTIAL: &str = "partial-drbdmeta-write: fault-injected run refused by test closure";
const PARTIAL_OPT_IN: &str = "DRBD_CSI_PARTIAL_METADATA";
const STRACE: &str = "/usr/bin/strace";
const STRACE_FIXED: [&str; 10] = [
    "--kill-on-exit",
    "-qq",
    "-e",
    "trace=pwritev2",
    "-e",
    "raw=pwritev2",
    "-e",
    "inject=pwritev2:error=EIO:when=2",
    "--",
    DRBDMETA,
];

/// The exact fixed argv: tracer options, utility path, then `DRBDMETA_ARGS`.
fn partial_args() -> Vec<&'static str> {
    STRACE_FIXED
        .iter()
        .chain(DRBDMETA_ARGS.iter())
        .copied()
        .collect()
}

/// The only accepted wait result: a nonzero exit as reported by `run_tool`.
fn nonzero_exit() -> String {
    format!("{STRACE} failed; outcome unknown, do not retry")
}

/// Runs `run(STRACE, partial_args())` exactly once, records its result and
/// always returns the fixed `PARTIAL` refusal. Never returns `Ok`.
fn inject_partial<'a>(
    calls: &'a Cell<u32>,
    seen: &'a std::cell::RefCell<Option<Result<(), String>>>,
    run: impl FnOnce(&str, &[&str]) -> Result<(), String> + 'a,
) -> impl FnOnce() -> Result<(), String> + 'a {
    move || {
        calls.set(calls.get() + 1);
        let args = partial_args();
        *seen.borrow_mut() = Some(run(STRACE, &args));
        Err(PARTIAL.to_owned())
    }
}

/// The only accepted partial attempt: exactly one dispatch, the exact
/// nonzero-exit result from `run_tool` and the exact spent `PARTIAL` error.
/// Success, timeout, spawn failure or any other error is rejected.
fn partial(
    r: &Result<FreshStructure, String>,
    calls: u32,
    seen: &Option<Result<(), String>>,
) -> Result<(), String> {
    match (r, seen) {
        (Ok(_), _) => Err("unexpected success".into()),
        (Err(_), _) if calls != 1 => Err("dispatch count is not exactly one".into()),
        (Err(_), Some(Ok(()))) => Err("utility unexpectedly succeeded; discard guest".into()),
        (Err(_), Some(Err(w))) if *w != nonzero_exit() => {
            Err("utility did not exit nonzero; discard guest".into())
        }
        (Err(_), None) => Err("utility result missing".into()),
        (Err(e), _) if *e == format!("{PARTIAL}; attempt spent, discard guest") => Ok(()),
        (Err(_), _) => Err("wrong partial-write error".into()),
    }
}

fn partial_good() -> Vec<(&'static str, &'static str)> {
    good()
        .into_iter()
        .map(|(k, v)| (if k == OPT_IN { PARTIAL_OPT_IN } else { k }, v))
        .collect()
}

#[test]
fn partial_argv_is_exact() {
    assert_eq!(
        partial_args(),
        [
            "--kill-on-exit",
            "-qq",
            "-e",
            "trace=pwritev2",
            "-e",
            "raw=pwritev2",
            "-e",
            "inject=pwritev2:error=EIO:when=2",
            "--",
            "/usr/sbin/drbdmeta",
            "/dev/drbd100",
            "v09",
            "/dev/csilab/trial",
            "flex-internal",
            "create-md",
            "2",
        ]
    );
    // No output or trace files.
    assert!(
        !partial_args()
            .iter()
            .any(|a| *a == "-o" || a.starts_with("--output"))
    );
}

#[test]
fn partial_opt_in_is_exact_and_isolated() {
    assert!(inputs_for(PARTIAL_OPT_IN, env_of(&partial_good())).is_ok());
    assert!(inputs(env_of(&partial_good())).is_err());
    assert!(inputs_for(LOST_OPT_IN, env_of(&partial_good())).is_err());
    assert!(inputs_for(PARTIAL_OPT_IN, env_of(&good())).is_err());
    assert!(inputs_for(PARTIAL_OPT_IN, env_of(&lost_good())).is_err());
    for bad in ["yes", "YES\n", "1", ""] {
        let e: Vec<_> = partial_good()
            .into_iter()
            .map(|(a, v)| (a, if a == PARTIAL_OPT_IN { bad } else { v }))
            .collect();
        assert!(inputs_for(PARTIAL_OPT_IN, env_of(&e)).is_err(), "{bad:?}");
    }
}

#[test]
fn partial_closure_runs_once_with_exact_argv_and_always_refuses() {
    use std::cell::RefCell;
    let timeout = format!("{STRACE} timed out; outcome unknown, do not retry");
    let spawn = format!("{STRACE} spawn failed");
    for out in [Err(nonzero_exit()), Ok(()), Err(timeout), Err(spawn)] {
        let (calls, seen, ran) = (Cell::new(0), RefCell::new(None), Cell::new(0));
        let r = inject_partial(&calls, &seen, |cmd, args| {
            ran.set(ran.get() + 1);
            assert_eq!(cmd, "/usr/bin/strace");
            assert_eq!(args, partial_args().as_slice());
            out.clone()
        })();
        assert_eq!(r, Err(PARTIAL.to_owned()));
        assert_eq!((calls.get(), ran.get()), (1, 1));
        assert_eq!(seen.into_inner(), Some(out));
    }
}

#[test]
fn only_the_exact_partial_attempt_is_accepted() {
    let spent = Err(format!("{PARTIAL}; attempt spent, discard guest"));
    let exit = Some(Err(nonzero_exit()));
    assert_eq!(partial(&spent, 1, &exit), Ok(()));
    // Count mismatch.
    assert!(partial(&spent, 0, &exit).is_err());
    assert!(partial(&spent, 2, &exit).is_err());
    assert!(partial(&spent, 0, &None).is_err());
    // Unexpected success, timeout, spawn and other utility errors.
    assert!(partial(&spent, 1, &Some(Ok(()))).is_err());
    for w in [
        format!("{STRACE} timed out; outcome unknown, do not retry"),
        format!("{STRACE} spawn failed"),
        format!("{DRBDMETA} failed; outcome unknown, do not retry"),
        String::new(),
    ] {
        assert!(partial(&spent, 1, &Some(Err(w))).is_err());
    }
    assert!(partial(&spent, 1, &None).is_err());
    // Wrong terminal errors.
    assert!(partial(&Err(PARTIAL.to_owned()), 1, &exit).is_err());
    assert!(
        partial(
            &Err(format!("{STOP}; attempt spent, discard guest")),
            1,
            &exit
        )
        .is_err()
    );
    assert!(
        partial(
            &Err(format!("{LOST}; attempt spent, discard guest")),
            1,
            &exit
        )
        .is_err()
    );
    assert!(partial(&Err("not dispatched: X".into()), 0, &None).is_err());
    assert!(
        partial(
            &Err("attempt marker uncertain; discard guest".into()),
            0,
            &None
        )
        .is_err()
    );
    // Other verdicts do not accept a partial attempt.
    assert!(interrupted(&spent, 1).is_err());
    assert!(lost(&spent, 1, 1).is_err());
    assert!(refused_spent(&spent, 0).is_err());
}

/// Real guest trial of a fault-injected partial `drbdmeta` write. Same
/// preparation as `stop_before_drbdmeta`, in a different new disposable
/// guest with `/usr/bin/strace`. One guarded invocation; never attaches,
/// retries, resumes or reinitializes. Any unknown outcome means discard.
#[cfg(target_os = "linux")]
#[test]
#[ignore = "disposable guest only; spends the metadata attempt and may write partial metadata"]
fn partial_drbdmeta_write() {
    use std::cell::RefCell;
    let i = inputs_for(PARTIAL_OPT_IN, |k| std::env::var(k).ok()).unwrap();
    let (vg, pool, host) = (i.vg.as_str(), i.pool.as_str(), i.host.as_str());
    let expected = i.expected();
    // Independent preconditions; every real init guard still runs after.
    assert!(crate::placement::installed().is_none(), "single mode only");
    let boot = crate::create::check_guest(vg, pool, host).unwrap();
    let proof = CreateProof::pin(host, vg, pool, &boot).unwrap();
    // Caller history first, before ATTEMPT is inspected.
    proof.check_expected(&expected, &boot).unwrap();
    intent::absent(ATTEMPT).unwrap();
    assert!(proof.witnessed(), "mandatory v2 create witness missing");
    assert_eq!(proof.binding(), i.lv, "binding differs from LV_UUID");
    assert_eq!(crate::create::saved_line(BINDING).unwrap(), i.lv);
    let line = plan_line(host, vg, pool, &i.lv, &boot);
    assert_eq!(intent::read_private(PLAN).unwrap(), line, "stale plan");

    // The one spend and the one traced utility call: attach=true, pair=None
    // for the full outer charge.
    let (calls, seen) = (Cell::new(0), RefCell::new(None));
    let r = init_with_expected(
        vg,
        pool,
        host,
        true,
        None,
        Some(&expected),
        inject_partial(&calls, &seen, crate::create::run_tool),
    );
    partial(&r, calls.get(), &seen.borrow()).unwrap();
    assert_eq!(intent::read_private(ATTEMPT).unwrap(), line);
    assert_eq!(crate::create::saved_line(BINDING).unwrap(), i.lv);
    proof.check(host, vg, pool, &boot).unwrap();
    check_drbd_idle().unwrap();

    // Same-boot refusal with the refusal-only closure; never a second real
    // utility call. No deletion, resume or cleanup.
    let again = Cell::new(0);
    let r = init_with_expected(vg, pool, host, true, None, Some(&expected), refusal(&again));
    refused_spent(&r, again.get()).unwrap();
    assert_eq!(intent::read_private(ATTEMPT).unwrap(), line);
    assert_eq!(crate::create::saved_line(BINDING).unwrap(), i.lv);
    proof.check(host, vg, pool, &boot).unwrap();
    check_drbd_idle().unwrap();
}

// Spent attempt across another reboot (#11). Negative only: the real caller
// must refuse before dispatch, with zero closure calls. A spent marker is
// never a completion receipt; nothing is recreated, cleaned or attached.

const REBOOT_OPT_IN: &str = "DRBD_CSI_REBOOT_SPENT";
const INIT_BOOT: &str = "DRBD_CSI_INIT_BOOT";

/// Inputs plus the externally retained initialization boot. Errors never
/// echo values.
fn reboot_inputs(get: impl Fn(&str) -> Option<String>) -> Result<(Inputs, String), String> {
    let i = inputs_for(REBOOT_OPT_IN, &get)?;
    let init = get(INIT_BOOT).ok_or("init boot missing")?;
    if !intent::valid_boot(&init) {
        return Err("invalid init boot".into());
    }
    Ok((i, init))
}

/// Create, initialization and current boots: each well formed and all three
/// distinct.
fn three_boots(create: &str, init: &str, current: &str) -> Result<(), String> {
    if ![create, init, current]
        .iter()
        .all(|b| intent::valid_boot(b))
    {
        return Err("invalid boot".into());
    }
    if create == init || init == current || create == current {
        return Err("boots are not distinct".into());
    }
    Ok(())
}

fn reboot_good() -> Vec<(&'static str, &'static str)> {
    let mut v = with_opt_in(REBOOT_OPT_IN);
    v.push((INIT_BOOT, BOOT2));
    v
}

#[test]
fn reboot_opt_in_is_exact_and_isolated() {
    let (i, init) = reboot_inputs(env_of(&reboot_good())).unwrap();
    assert_eq!((i.create_boot.as_str(), init.as_str()), (BOOT, BOOT2));
    // No other opt-in enables this test, nor this one another.
    for other in [OPT_IN, LOST_OPT_IN, PARTIAL_OPT_IN] {
        let mut e = with_opt_in(other);
        e.push((INIT_BOOT, BOOT2));
        assert!(reboot_inputs(env_of(&e)).is_err());
        assert!(inputs_for(other, env_of(&reboot_good())).is_err());
    }
    for bad in ["yes", "YES\n", "1", ""] {
        let e: Vec<_> = reboot_good()
            .into_iter()
            .map(|(a, v)| (a, if a == REBOOT_OPT_IN { bad } else { v }))
            .collect();
        assert!(reboot_inputs(env_of(&e)).is_err(), "{bad:?}");
    }
    // Absent or malformed init boot, without echoing it.
    let absent: Vec<_> = reboot_good()
        .into_iter()
        .filter(|(k, _)| *k != INIT_BOOT)
        .collect();
    assert!(reboot_inputs(env_of(&absent)).is_err());
    for bad in ["", "garbage", LV, "1123ABCD-0123-4567-89ab-0123456789ab"] {
        let e: Vec<_> = reboot_good()
            .into_iter()
            .map(|(a, v)| (a, if a == INIT_BOOT { bad } else { v }))
            .collect();
        let err = reboot_inputs(env_of(&e)).unwrap_err();
        assert!(bad.is_empty() || !err.contains(bad), "{err}");
    }
}

#[test]
fn three_boots_must_be_valid_and_distinct() {
    assert!(three_boots(BOOT, BOOT2, BOOT3).is_ok());
    for (c, i, n) in [
        (BOOT, BOOT, BOOT3),
        (BOOT, BOOT2, BOOT2),
        (BOOT, BOOT2, BOOT),
        (BOOT, BOOT, BOOT),
        ("", BOOT2, BOOT3),
        (BOOT, "x", BOOT3),
        (BOOT, BOOT2, "0123ABCD-0123-4567-89ab-0123456789ab"),
    ] {
        let e = three_boots(c, i, n).unwrap_err();
        for s in [BOOT, BOOT2, BOOT3] {
            assert!(!e.contains(s), "{e}");
        }
    }
}

#[test]
fn reboot_plan_is_canonical_for_the_init_boot() {
    let line = plan_line("csi42", VG, POOL, LV, BOOT2);
    assert_eq!(
        line,
        format!("v1 csi42 {VG} {POOL} {LV} {BOOT2} {LV_BYTES} {PEER_SLOTS}\n")
    );
    // Conflicting histories: create or current boot, or another LV, in place
    // of the init boot never yield the same line.
    for other in [
        plan_line("csi42", VG, POOL, LV, BOOT),
        plan_line("csi42", VG, POOL, LV, BOOT3),
        plan_line("csi42", VG, POOL, LV2, BOOT2),
    ] {
        assert_ne!(line, other);
    }
    // Marker pins accept only the exact line and refuse a delete attempt.
    let read = |l: String| {
        move |_: &str| -> Result<Option<intent::Witness>, String> {
            Ok(Some(intent::test_witness(&l, 7)))
        }
    };
    let none = |_: &str| -> Result<(), String> { Ok(()) };
    let m = MarkerPin::default();
    m.pin_plan_with(&line, &read(line.clone())).unwrap();
    m.pin_attempt_with(&line, &read(line.clone())).unwrap();
    m.check_both_with(&line, &read(line.clone()), &none)
        .unwrap();
    let deleting = |p: &str| -> Result<(), String> {
        if p == DELETE_ATTEMPT {
            Err(format!("{p} already exists"))
        } else {
            Ok(())
        }
    };
    assert!(
        m.check_both_with(&line, &read(line.clone()), &deleting)
            .is_err()
    );
    let wrong = plan_line("csi42", VG, POOL, LV, BOOT);
    assert!(
        MarkerPin::default()
            .pin_plan_with(&line, &read(wrong.clone()))
            .is_err()
    );
    assert!(
        MarkerPin::default()
            .pin_attempt_with(&line, &read(wrong))
            .is_err()
    );
    assert!(
        MarkerPin::default()
            .pin_attempt_with(
                &line,
                &|_: &str| -> Result<Option<intent::Witness>, String> { Ok(None) }
            )
            .is_err()
    );
}

#[test]
fn reboot_verdict_is_exact_including_count() {
    let refused = Err(format!("{ATTEMPT} already exists"));
    assert_eq!(refused_spent(&refused, 0), Ok(()));
    for n in [1, 2] {
        assert!(refused_spent(&refused, n).is_err());
    }
    for e in [
        format!("{STOP}; attempt spent, discard guest"),
        format!("{ATTEMPT} already exists "),
        format!("{DELETE_ATTEMPT} already exists"),
        "attempt marker uncertain; discard guest".into(),
        STOP.into(),
    ] {
        assert!(refused_spent(&Err(e), 0).is_err());
    }
}

/// Real guest check after another reboot of the guest that already spent
/// its attempt. Disposable guest only, markers retained, fixture held
/// exclusively by the supervisor throughout. Never reinitializes, attaches,
/// recreates or deletes anything; the real utility is unreachable.
#[cfg(target_os = "linux")]
#[test]
#[ignore = "disposable guest only; after a reboot with a spent attempt retained"]
fn reboot_spent_attempt() {
    let (i, init_boot) = reboot_inputs(|k| std::env::var(k).ok()).unwrap();
    let (vg, pool, host) = (i.vg.as_str(), i.pool.as_str(), i.host.as_str());
    let expected = i.expected();
    assert!(crate::placement::installed().is_none(), "single mode only");
    let boot = crate::create::check_guest(vg, pool, host).unwrap();
    three_boots(&i.create_boot, &init_boot, &boot).unwrap();
    let proof = CreateProof::pin(host, vg, pool, &boot).unwrap();
    proof.check_expected(&expected, &boot).unwrap();
    assert!(proof.witnessed(), "mandatory v2 create witness missing");
    assert_eq!(proof.binding(), i.lv, "binding differs from LV_UUID");
    assert_eq!(crate::create::saved_line(BINDING).unwrap(), i.lv);
    let line = plan_line(host, vg, pool, &i.lv, &init_boot);
    let markers = MarkerPin::default();
    markers.pin_plan(&line).unwrap();
    markers.pin_attempt(&line).unwrap();
    markers.check_both(&line).unwrap();

    // The one call: attach=false, pair=None, refusal-only closure.
    let calls = Cell::new(0);
    let r = init_with_expected(
        vg,
        pool,
        host,
        false,
        None,
        Some(&expected),
        refusal(&calls),
    );
    refused_spent(&r, calls.get()).unwrap();

    // Same guards after: same live boot, original proof and marker pins.
    assert_eq!(
        crate::create::check_guest(vg, pool, host).unwrap(),
        boot,
        "boot changed"
    );
    three_boots(&i.create_boot, &init_boot, &boot).unwrap();
    proof.check(host, vg, pool, &boot).unwrap();
    proof.check_expected(&expected, &boot).unwrap();
    assert_eq!(crate::create::saved_line(BINDING).unwrap(), i.lv);
    markers.check_both(&line).unwrap();
}
