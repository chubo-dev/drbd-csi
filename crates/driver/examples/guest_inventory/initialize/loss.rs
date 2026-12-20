//! Lost acknowledgement of the final DelResource on the real single-guest
//! diskful `init-attach` path. The scoped `attach::loss` observer replaces a
//! verified successful final reply with `TimedOut` inside the real
//! `uncertain::guarded`, which runs the real recovery resnapshot. This is
//! suppression after verified success, not real packet loss. See
//! `lab/qemu/metadata.md` ("Lost final DelResource acknowledgement").

use super::*;
use crate::attach::loss::{Arm, Record};

const OPT_IN: &str = "DRBD_CSI_LOST_ACK";

/// The exact propagated terminal error after the injected loss.
const TERMINAL: &str = "attach: Admin(DelResource) uncertain (uncertain native exchange \
     (TimedOut); refresh Recovery resources=0 devices=0 connections=0 peer_devices=0; \
     attempt stopped); stopped without recovery; attempt spent, discard guest";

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

/// Pure input check; only `DRBD_CSI_LOST_ACK=YES` opts in. Errors never
/// echo values.
fn inputs(get: impl Fn(&str) -> Option<String>) -> Result<Inputs, String> {
    inputs_for(OPT_IN, get)
}

/// Shared input check for one exact opt-in key (`=YES` only).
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
    let digits = i.host.strip_prefix("csi").unwrap_or("");
    if !(1..=16).contains(&digits.len()) || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err("invalid hostname".into());
    }
    binding_uuid(&i.lv)?;
    i.expected().validate()?;
    Ok(i)
}

/// The only accepted outcome: the exact terminal error and the exact
/// observer record. Unexpected success or any other error fails.
fn verdict(r: &Result<FreshStructure, String>, rec: &Record) -> Result<(), String> {
    match r {
        Ok(_) => return Err("unexpected success".into()),
        Err(e) if e != TERMINAL => return Err("wrong terminal error".into()),
        Err(_) => {}
    }
    rec.exact()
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

/// Both loss modes select caller history from their own inputs and apply
/// the same `check_expected` that `single_guest_trial` runs after pinning.
#[test]
fn caller_history_selects_through_each_mode() {
    for mode in [OPT_IN, UNREAD_OPT_IN] {
        let env: Vec<_> = good()
            .into_iter()
            .map(|(k, v)| (if k == OPT_IN { mode } else { k }, v))
            .collect();
        let i = inputs_for(mode, env_of(&env)).unwrap();
        assert_eq!((i.create_boot.as_str(), i.lv.as_str()), (BOOT, LV));
        // Matching control.
        saved(BOOT, LV)
            .check_expected(&i.expected(), BOOT3)
            .unwrap();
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
        // Forged saved history coherent in itself, different caller boot.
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
fn opt_in_is_separate_and_inputs_are_exact() {
    assert!(inputs(env_of(&good())).is_ok());
    // The metadata interruption opt-in does not enable this trial.
    let other: Vec<_> = good()
        .into_iter()
        .map(|(k, v)| {
            (
                if k == OPT_IN {
                    "DRBD_CSI_STOP_METADATA"
                } else {
                    k
                },
                v,
            )
        })
        .collect();
    assert_eq!(
        inputs(env_of(&other)),
        Err("explicit opt-in missing".into())
    );
    for (k, bad) in [
        (OPT_IN, "yes"),
        (OPT_IN, "YES\n"),
        ("VG_UUID", "x"),
        ("HOSTNAME", "node1"),
        ("LV_UUID", "Lv0123456789abcdefghijklmnopqrst"),
    ] {
        let e: Vec<_> = good()
            .into_iter()
            .map(|(a, v)| (a, if a == k { bad } else { v }))
            .collect();
        let err = inputs(env_of(&e)).unwrap_err();
        assert!(!err.contains(bad.trim()), "{err}");
    }
}

fn exact_record() -> Record {
    use crate::attach::loss::{feed_verified_sequence, recovered};
    let arm = Arm::new().unwrap();
    // Twelve verified successes through the observer; only the 12th is replaced.
    assert_eq!(feed_verified_sequence(), 1);
    let empty = drbd_csi::genl::Drbd934State {
        resources: vec![],
        devices: vec![],
        connections: vec![],
        peer_devices: vec![],
    };
    let _ = recovered(Ok((empty, drbd_csi::genl::Refresh::Recovery)));
    arm.finish()
}

#[test]
fn only_exact_terminal_and_record_pass() {
    let rec = exact_record();
    assert_eq!(rec.exact(), Ok(()));
    assert_eq!(verdict(&Err(TERMINAL.into()), &rec), Ok(()));
    let bads: [String; 6] = [
        "attach: Admin(DelPeer) uncertain (x); stopped without recovery; attempt spent, discard guest".into(),
        "attempt marker uncertain; discard guest".into(),
        TERMINAL.replace("resources=0", "resources=1"),
        TERMINAL.replace("Recovery", "Event"),
        TERMINAL.replace("TimedOut", "InvalidData"),
        TERMINAL.replace("; attempt spent, discard guest", ""),
    ];
    for bad in bads {
        assert!(verdict(&Err(bad.clone()), &rec).is_err(), "{bad}");
    }
    let mut short = rec.clone();
    crate::attach::loss::truncate(&mut short);
    assert!(verdict(&Err(TERMINAL.into()), &short).is_err());
    let mut twice = rec.clone();
    twice.injected = 2;
    assert!(verdict(&Err(TERMINAL.into()), &twice).is_err());
    assert!(verdict(&Err(TERMINAL.into()), &Record::default()).is_err());
}

/// Real guest trial. Linux root in one dedicated disposable QEMU guest only,
/// after `recover-binding` and the private plan, with the v2 create witness.
/// Calls `init_attach` exactly once; never retries, repairs or cleans up.
#[test]
#[ignore = "disposable guest only; spends the metadata attempt"]
fn lost_final_del_resource_ack() {
    let i = inputs(|k| std::env::var(k).ok()).unwrap();
    single_guest_trial(&i, Arm::new, verdict);
}

/// Shared real-guest body: strict preconditions, one armed `init_attach`,
/// the mode's verdict, then full independent postchecks. One spend; no
/// reissue or cleanup.
fn single_guest_trial(
    i: &Inputs,
    arm: fn() -> Result<Arm, String>,
    verdict: fn(&Result<FreshStructure, String>, &Record) -> Result<(), String>,
) {
    let (vg, pool, host) = (i.vg.as_str(), i.pool.as_str(), i.host.as_str());
    // Independent preconditions, all before any dispatch.
    assert!(crate::placement::installed().is_none(), "single mode only");
    let expected = i.expected();
    let boot = crate::create::check_guest(vg, pool, host).unwrap();
    let proof = CreateProof::pin(host, vg, pool, &boot).unwrap();
    // Caller history first, before ATTEMPT is inspected or anything armed.
    proof.check_expected(&expected, &boot).unwrap();
    intent::absent(ATTEMPT).unwrap();
    check_drbd_idle().unwrap();
    assert!(proof.witnessed(), "mandatory v2 create witness missing");
    assert_eq!(proof.binding(), i.lv, "binding differs from LV_UUID");
    assert_eq!(crate::create::saved_line(BINDING).unwrap(), i.lv);
    let line = plan_line(host, vg, pool, &i.lv, &boot);
    assert_eq!(intent::read_private(PLAN).unwrap(), line, "stale plan");

    // The one spend.
    let arm = arm().unwrap();
    // The caller's retained history, never the guest's own pin.
    let r = init_attach(vg, pool, host, &expected);
    let rec = arm.finish();
    verdict(&r, &rec).unwrap();

    // Independent rechecks: empty native state, spent intent and binding.
    let s = drbd_csi::genl::dump_drbd_934_state().expect("genl state");
    assert!(
        s.resources.is_empty()
            && s.devices.is_empty()
            && s.connections.is_empty()
            && s.peer_devices.is_empty(),
        "residual native state"
    );
    intent::absent(DRBD_MINOR).unwrap();
    assert_eq!(intent::read_private(ATTEMPT).unwrap(), line);
    assert_eq!(intent::read_private(PLAN).unwrap(), line);
    assert_eq!(crate::create::saved_line(BINDING).unwrap(), i.lv);
    proof.check(host, vg, pool, &boot).unwrap();
}

// ---- Unread final DelResource reply (application socket abandonment). ----

const UNREAD_OPT_IN: &str = "DRBD_CSI_UNREAD_ACK";

/// Only `DRBD_CSI_UNREAD_ACK=YES` opts in; the lost-ACK opt-in does not.
fn unread_inputs(get: impl Fn(&str) -> Option<String>) -> Result<Inputs, String> {
    inputs_for(UNREAD_OPT_IN, get)
}

/// The exact terminal error (same text as a substitution) plus the
/// unread-mode record. A verified-mode record never passes.
fn unread_verdict(r: &Result<FreshStructure, String>, rec: &Record) -> Result<(), String> {
    match r {
        Ok(_) => return Err("unexpected success".into()),
        Err(e) if e != TERMINAL => return Err("wrong terminal error".into()),
        Err(_) => {}
    }
    rec.exact_unread()
}

fn unread_record() -> Record {
    use crate::attach::loss::{feed_unread_sequence, recovered};
    let arm = Arm::unread().unwrap();
    assert_eq!(feed_unread_sequence(), 1);
    let empty = drbd_csi::genl::Drbd934State {
        resources: vec![],
        devices: vec![],
        connections: vec![],
        peer_devices: vec![],
    };
    let _ = recovered(Ok((empty, drbd_csi::genl::Refresh::Recovery)));
    arm.finish()
}

#[test]
fn unread_opt_in_is_separate() {
    let swap = |from: &str, to: &'static str| -> Vec<(&'static str, &'static str)> {
        good()
            .into_iter()
            .map(|(k, v)| (if k == from { to } else { k }, v))
            .collect()
    };
    let unread = swap(OPT_IN, UNREAD_OPT_IN);
    assert!(unread_inputs(env_of(&unread)).is_ok());
    // Each opt-in enables only its own trial.
    assert_eq!(
        inputs(env_of(&unread)),
        Err("explicit opt-in missing".into())
    );
    assert_eq!(
        unread_inputs(env_of(&good())),
        Err("explicit opt-in missing".into())
    );
    for bad in ["yes", "YES\n", "1", ""] {
        let e: Vec<_> = unread
            .iter()
            .map(|&(k, v)| (k, if k == UNREAD_OPT_IN { bad } else { v }))
            .collect();
        assert!(unread_inputs(env_of(&e)).is_err());
    }
}

#[test]
fn unread_and_verified_verdicts_are_disjoint() {
    let unread = unread_record();
    let verified = exact_record();
    assert_eq!(unread_verdict(&Err(TERMINAL.into()), &unread), Ok(()));
    assert!(unread_verdict(&Err(TERMINAL.into()), &verified).is_err());
    assert!(verdict(&Err(TERMINAL.into()), &unread).is_err());
    assert_eq!(verdict(&Err(TERMINAL.into()), &verified), Ok(()));
    // Never inferred from the dump: success or other errors fail.
    let bads = [
        TERMINAL.replace("resources=0", "resources=1"),
        TERMINAL.replace("Recovery", "Event"),
        TERMINAL.replace("; attempt spent, discard guest", ""),
    ];
    for bad in bads {
        assert!(unread_verdict(&Err(bad.clone()), &unread).is_err(), "{bad}");
    }
    let mut short = unread.clone();
    crate::attach::loss::truncate(&mut short);
    assert!(unread_verdict(&Err(TERMINAL.into()), &short).is_err());
    let mut twice = unread.clone();
    twice.unread = 2;
    assert!(unread_verdict(&Err(TERMINAL.into()), &twice).is_err());
    let mut blocked = unread.clone();
    blocked.blocked = 1;
    assert!(unread_verdict(&Err(TERMINAL.into()), &blocked).is_err());
    assert!(unread_verdict(&Err(TERMINAL.into()), &Record::default()).is_err());
}

/// Real guest trial: the final single-side DelResource request is fully
/// sent, then its reply is abandoned before `recvfrom` (kernel result
/// unknown to the caller). Linux root in one dedicated disposable QEMU guest
/// only, same preconditions as `lost_final_del_resource_ack`. Calls
/// `init_attach` exactly once; never retries, repairs or cleans up.
#[test]
#[ignore = "disposable guest only; spends the metadata attempt"]
fn unread_final_del_resource_ack() {
    let i = unread_inputs(|k| std::env::var(k).ok()).unwrap();
    single_guest_trial(&i, Arm::unread, unread_verdict);
}
