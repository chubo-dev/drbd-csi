//! Simulated loss of the `lvcreate` result after a real success.
//!
//! The ignored test runs the actual v2 [`sequence`] over [`Real`] with every
//! real guard (persisted identity, pinned boot, users, admission,
//! `final_check` and the full held charge). A thin [`Lossy`] wrapper lets the
//! one real `lvcreate` run; only if it succeeds does it record a suppression
//! and return [`INJECTED`] in place of the success. The sequence must then
//! stop uncertain with the intent spent and no verification, witness or
//! binding. Only after that verdict, the test re-proves the post-dispatch
//! guards on `Real`, uses `Real::verify` with the original reservation as
//! read-only evidence that the tagged LV exists, and repeats the guards. It
//! prints no identifiers, never retries and performs no cleanup.
//!
//! This is not an interrupted VG metadata commit: the command really
//! completed and only its result is discarded in process.
//!
//! Run only in a new disposable single-placement guest (see
//! `lab/qemu/lifecycle.md`):
//!
//! ```text
//! DRBD_CSI_DISPOSABLE_HOST=csiNNN DRBD_CSI_VG_UUID=... DRBD_CSI_POOL_UUID=... \
//!   cargo test --example guest_inventory \
//!   create::loss::tests::lost_lvcreate_result -- --ignored --exact
//! ```
//!
//! The paired v3 variant shares the same body, after explicit
//! `DRBD_CSI_PAIR_LEFT`/`DRBD_CSI_PAIR_RIGHT` are validated and the process
//! placement installed before any observation. The global install requires
//! process isolation, so run it alone:
//!
//! ```text
//! DRBD_CSI_DISPOSABLE_HOST=csiNNN DRBD_CSI_VG_UUID=... DRBD_CSI_POOL_UUID=... \
//!   DRBD_CSI_PAIR_LEFT=csiNNN DRBD_CSI_PAIR_RIGHT=csiMMM \
//!   cargo test --example guest_inventory \
//!   create::loss::tests::lost_pair_lvcreate_result -- --ignored --exact
//! ```
//!
//! The v2 test refuses if either pair variable is present.
//!
//! The opposite boundary, `interrupted_pair_before_dispatch`, uses
//! [`Refused`]: after real persist and a successful `final_check` it returns
//! [`BEFORE`] at `lvcreate` entry with no path to the real command. It then
//! rechecks exclusion with the spent v3 intent, `Real::final_check`
//! (pool-only inventory, full reservation) and exclusion again. The stop is
//! in process, so it covers only the spent/no-effect window, never a VG
//! commit crash. Additionally requires `DRBD_CSI_BEFORE_DISPATCH=yes`:
//!
//! ```text
//! DRBD_CSI_BEFORE_DISPATCH=yes \
//!   DRBD_CSI_DISPOSABLE_HOST=csiNNN DRBD_CSI_VG_UUID=... DRBD_CSI_POOL_UUID=... \
//!   DRBD_CSI_PAIR_LEFT=csiNNN DRBD_CSI_PAIR_RIGHT=csiMMM \
//!   cargo test --example guest_inventory \
//!   create::loss::tests::interrupted_pair_before_dispatch -- --ignored --exact
//! ```

use super::*;

/// The unique injected error returned in place of a real success.
pub(super) const INJECTED: &str = "injected lvcreate result loss after success (test only)";

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(super) struct Counts {
    /// `lvcreate` dispatches reaching the wrapper.
    pub attempts: usize,
    /// Suppressions recorded after a real success.
    pub suppressed: usize,
    /// Denied repeated `lvcreate` calls.
    pub repeated: usize,
    /// Denied `verify` calls during the sequence.
    pub late_verify: usize,
    /// Denied `witness` calls during the sequence.
    pub late_witness: usize,
}

/// Delegates every gate to `inner` except the effect and its follow-ups.
pub(super) struct Lossy<G> {
    pub inner: G,
    pub counts: Counts,
}

impl<G: Gates> Gates for Lossy<G> {
    fn guest(&mut self) -> Result<String, String> {
        self.inner.guest()
    }
    fn saved_boot(&mut self) -> Result<String, String> {
        self.inner.saved_boot()
    }
    fn absent(&mut self, path: &'static str) -> Result<(), String> {
        self.inner.absent(path)
    }
    fn read_intent(&mut self) -> Result<String, String> {
        self.inner.read_intent()
    }
    fn detached(&mut self) -> Result<bool, String> {
        self.inner.detached()
    }
    fn dm_name_free(&mut self) -> Result<(), String> {
        self.inner.dm_name_free()
    }
    fn kernel(&mut self) -> Result<(), String> {
        self.inner.kernel()
    }
    fn admit(&mut self) -> Result<(), String> {
        self.inner.admit()
    }
    fn persist(&mut self) -> Result<(), String> {
        self.inner.persist()
    }
    fn final_check(&mut self) -> Result<(), String> {
        self.inner.final_check()
    }
    fn lvcreate(&mut self) -> Result<(), String> {
        if self.counts.attempts > 0 {
            self.counts.repeated += 1;
            return Err("repeated lvcreate denied".into());
        }
        self.counts.attempts += 1;
        // A real failure passes through unchanged and is never counted as
        // a suppressed success.
        self.inner.lvcreate()?;
        self.counts.suppressed += 1;
        Err(INJECTED.into())
    }
    fn verify(&mut self) -> Result<String, String> {
        self.counts.late_verify += 1;
        Err("verify denied after injected loss".into())
    }
    fn witness(&mut self, _body: &str) -> Result<(), String> {
        self.counts.late_witness += 1;
        Err("witness denied after injected loss".into())
    }
}

/// Pure verdict: exactly the injected uncertain error after one dispatch,
/// one suppression and no follow-up effect.
pub(super) fn verdict(result: &Result<(), String>, c: &Counts) -> Result<(), String> {
    if *result != Err(uncertain(INJECTED.into())) {
        return Err("sequence did not stop with the injected uncertain error".into());
    }
    let want = Counts {
        attempts: 1,
        suppressed: 1,
        ..Counts::default()
    };
    if *c != want {
        return Err(format!("unexpected counters: {c:?}"));
    }
    Ok(())
}

/// The unique injected error returned at `lvcreate` entry, before dispatch.
pub(super) const BEFORE: &str = "injected stop before lvcreate dispatch (test only)";

/// Counters for [`Refused`].
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(super) struct RefusedCounts {
    /// `lvcreate` calls reaching the wrapper (all refused).
    pub attempts: usize,
    /// Denied `verify` calls during the sequence.
    pub late_verify: usize,
    /// Denied `witness` calls during the sequence.
    pub late_witness: usize,
}

/// Delegates every gate to `inner` through `final_check`, then stops at
/// `lvcreate` entry. It has no path to `inner.lvcreate`, so the real command
/// cannot run in this mode on any call.
///
/// An in-process stop here covers only the spent/no-effect window: the
/// intent is persisted and the full charge held, but no command was started.
/// It says nothing about an interrupted VG metadata commit.
pub(super) struct Refused<G> {
    pub inner: G,
    pub counts: RefusedCounts,
}

impl<G: Gates> Gates for Refused<G> {
    fn guest(&mut self) -> Result<String, String> {
        self.inner.guest()
    }
    fn saved_boot(&mut self) -> Result<String, String> {
        self.inner.saved_boot()
    }
    fn absent(&mut self, path: &'static str) -> Result<(), String> {
        self.inner.absent(path)
    }
    fn read_intent(&mut self) -> Result<String, String> {
        self.inner.read_intent()
    }
    fn detached(&mut self) -> Result<bool, String> {
        self.inner.detached()
    }
    fn dm_name_free(&mut self) -> Result<(), String> {
        self.inner.dm_name_free()
    }
    fn kernel(&mut self) -> Result<(), String> {
        self.inner.kernel()
    }
    fn admit(&mut self) -> Result<(), String> {
        self.inner.admit()
    }
    fn persist(&mut self) -> Result<(), String> {
        self.inner.persist()
    }
    fn final_check(&mut self) -> Result<(), String> {
        self.inner.final_check()
    }
    fn lvcreate(&mut self) -> Result<(), String> {
        self.counts.attempts += 1;
        Err(BEFORE.into())
    }
    fn verify(&mut self) -> Result<String, String> {
        self.counts.late_verify += 1;
        Err("verify denied after injected stop".into())
    }
    fn witness(&mut self, _body: &str) -> Result<(), String> {
        self.counts.late_witness += 1;
        Err("witness denied after injected stop".into())
    }
}

/// Pure verdict: exactly the injected uncertain error after one refused
/// call and no follow-up.
pub(super) fn before_verdict(result: &Result<(), String>, c: &RefusedCounts) -> Result<(), String> {
    if *result != Err(uncertain(BEFORE.into())) {
        return Err("sequence did not stop with the injected pre-dispatch error".into());
    }
    let want = RefusedCounts {
        attempts: 1,
        ..RefusedCounts::default()
    };
    if *c != want {
        return Err(format!("unexpected counters: {c:?}"));
    }
    Ok(())
}

const BEFORE_DISPATCH: &str = "DRBD_CSI_BEFORE_DISPATCH";

/// Pure check of the pre-dispatch opt-in: exactly `yes`.
pub(super) fn before_dispatch_value(v: Option<&str>) -> Result<(), String> {
    match v {
        Some("yes") => Ok(()),
        _ => Err(format!("{BEFORE_DISPATCH}=yes required; refusing")),
    }
}

/// Explicit opt-in, checked before any guest observation.
pub(super) fn opt_in() -> Result<(String, String, String), String> {
    let get = |k: &str| match std::env::var(k) {
        Ok(v) if !v.is_empty() => Ok(v),
        _ => Err(format!("{k} not set; refusing")),
    };
    let host = get("DRBD_CSI_DISPOSABLE_HOST")?;
    let vg = get("DRBD_CSI_VG_UUID")?;
    let pool = get("DRBD_CSI_POOL_UUID")?;
    if crate::placement::installed().is_some() {
        return Err("single placement only".into());
    }
    Ok((host, vg, pool))
}

const PAIR_LEFT: &str = "DRBD_CSI_PAIR_LEFT";
const PAIR_RIGHT: &str = "DRBD_CSI_PAIR_RIGHT";

/// True if either pair variable is present at all (even empty), so the
/// single-placement test refuses instead of silently running v2.
pub(super) fn pair_env_present() -> bool {
    std::env::var_os(PAIR_LEFT).is_some() || std::env::var_os(PAIR_RIGHT).is_some()
}

/// Pure validation of the explicit pair inputs; never touches the global.
/// Missing, partial, equal or foreign (host not a member) placements refuse.
pub(super) fn pair_placement(
    host: &str,
    left: Option<&str>,
    right: Option<&str>,
) -> Result<crate::placement::Placement, String> {
    let left = left.filter(|v| !v.is_empty());
    let right = right.filter(|v| !v.is_empty());
    let (Some(left), Some(right)) = (left, right) else {
        return Err(format!(
            "{PAIR_LEFT} and {PAIR_RIGHT} both required; refusing"
        ));
    };
    crate::placement::Placement::new(host, left, right)
}

/// Explicit paired opt-in: the single opt-in, then explicit pair members
/// validated and installed, all before any guest observation.
fn pair_opt_in() -> Result<(String, String, String), String> {
    let (host, vg, pool) = opt_in()?;
    let left = std::env::var(PAIR_LEFT).ok();
    let right = std::env::var(PAIR_RIGHT).ok();
    let p = pair_placement(&host, left.as_deref(), right.as_deref())?;
    crate::placement::install(p.host(), p.left(), p.right())?;
    Ok((host, vg, pool))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Fake inner gates: everything passes; `lvcreate` succeeds or fails.
    struct Inner {
        lvcreate_ok: bool,
        lvcreates: usize,
        kernels: usize,
    }
    impl Gates for Inner {
        fn guest(&mut self) -> Result<String, String> {
            Ok("b".into())
        }
        fn saved_boot(&mut self) -> Result<String, String> {
            Ok("b".into())
        }
        fn absent(&mut self, _: &'static str) -> Result<(), String> {
            Ok(())
        }
        fn read_intent(&mut self) -> Result<String, String> {
            Ok("L\n".into())
        }
        fn detached(&mut self) -> Result<bool, String> {
            Ok(true)
        }
        fn dm_name_free(&mut self) -> Result<(), String> {
            Ok(())
        }
        fn kernel(&mut self) -> Result<(), String> {
            self.kernels += 1;
            Ok(())
        }
        fn admit(&mut self) -> Result<(), String> {
            Ok(())
        }
        fn persist(&mut self) -> Result<(), String> {
            Ok(())
        }
        fn final_check(&mut self) -> Result<(), String> {
            Ok(())
        }
        fn lvcreate(&mut self) -> Result<(), String> {
            self.lvcreates += 1;
            if self.lvcreate_ok {
                Ok(())
            } else {
                Err("lvcreate failed; outcome unknown, do not retry".into())
            }
        }
        fn verify(&mut self) -> Result<String, String> {
            panic!("inner verify must not be reached")
        }
        fn witness(&mut self, _: &str) -> Result<(), String> {
            panic!("inner witness must not be reached")
        }
    }

    fn lossy(ok: bool) -> Lossy<Inner> {
        Lossy {
            inner: Inner {
                lvcreate_ok: ok,
                lvcreates: 0,
                kernels: 0,
            },
            counts: Counts::default(),
        }
    }

    fn run(g: &mut Lossy<Inner>) -> Result<(), String> {
        sequence(g, |_| Ok("L\n".into()))
    }

    #[test]
    fn injected_loss_after_success_passes_verdict() {
        let mut g = lossy(true);
        let r = run(&mut g);
        assert_eq!(verdict(&r, &g.counts), Ok(()));
        assert_eq!(g.inner.lvcreates, 1);
        // The three pre-dispatch kernel vetoes are forwarded; the lost reply
        // stops before any post-dispatch check, which is never retried.
        assert_eq!(g.inner.kernels, 3);
    }

    #[test]
    fn real_failure_cannot_count_as_success() {
        let mut g = lossy(false);
        let r = run(&mut g);
        assert!(r.as_ref().unwrap_err().contains("uncertain"));
        assert_eq!(g.counts.suppressed, 0);
        assert!(verdict(&r, &g.counts).is_err());
    }

    #[test]
    fn repeated_dispatch_is_denied() {
        let mut g = lossy(true);
        let _ = g.lvcreate();
        assert!(g.lvcreate().is_err());
        assert_eq!(g.inner.lvcreates, 1);
        assert_eq!(g.counts.repeated, 1);
    }

    #[test]
    fn verdict_rejects_wrong_results_and_counters() {
        let ok = Err(uncertain(INJECTED.into()));
        let good = Counts {
            attempts: 1,
            suppressed: 1,
            ..Counts::default()
        };
        assert_eq!(verdict(&ok, &good), Ok(()));
        for r in [
            Ok(()),
            Err(INJECTED.into()),
            Err(uncertain("lvcreate failed".into())),
            Err("other".into()),
        ] {
            assert!(verdict(&r, &good).is_err(), "{r:?}");
        }
        let bad = [
            Counts::default(),
            Counts {
                attempts: 2,
                ..good.clone()
            },
            Counts {
                suppressed: 0,
                ..good.clone()
            },
            Counts {
                repeated: 1,
                ..good.clone()
            },
            Counts {
                late_verify: 1,
                ..good.clone()
            },
            Counts {
                late_witness: 1,
                ..good.clone()
            },
        ];
        for c in bad {
            assert!(verdict(&ok, &c).is_err(), "{c:?}");
        }
    }

    #[test]
    fn late_verify_or_witness_is_denied_and_counted() {
        let mut g = lossy(true);
        assert!(g.verify().is_err());
        assert!(g.witness("x").is_err());
        assert_eq!((g.counts.late_verify, g.counts.late_witness), (1, 1));
    }

    #[test]
    fn pair_inputs_missing_partial_equal_or_foreign_refuse() {
        for (h, l, r) in [
            ("csi42", None, None),
            ("csi42", Some("csi42"), None),
            ("csi42", None, Some("csi43")),
            ("csi42", Some(""), Some("csi43")),
            ("csi42", Some("csi42"), Some("")),
            ("csi42", Some("csi42"), Some("csi42")),
            ("csi44", Some("csi42"), Some("csi43")),
            ("csi42", Some("csi42"), Some("csi 43")),
        ] {
            assert!(pair_placement(h, l, r).is_err(), "{h} {l:?} {r:?}");
        }
        assert!(crate::placement::installed().is_none());
    }

    #[test]
    fn pair_inputs_set_direction() {
        let l = pair_placement("csi42", Some("csi42"), Some("csi43")).unwrap();
        let r = pair_placement("csi43", Some("csi42"), Some("csi43")).unwrap();
        assert_eq!((l.node(), r.node()), (0, 1));
        assert!(crate::placement::installed().is_none());
    }

    #[test]
    fn both_directions_expect_exact_v3_intent() {
        let vg = "AAAAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAAAA";
        let pool = "BBBBBB-BBBB-BBBB-BBBB-BBBB-BBBB-BBBBBB";
        let boot = "01234567-89ab-cdef-0123-456789abcdef";
        for (host, node) in [("csi42", 0u8), ("csi43", 1u8)] {
            let p = pair_placement(host, Some("csi42"), Some("csi43")).unwrap();
            let line =
                crate::intent::canonical_for(Some(&p), host, vg, pool, boot).expect("v3 intent");
            let head = format!("drbd-csi-intent v3 left=csi42 right=csi43 host={host} ");
            assert!(line.starts_with(&head), "{line}");
            assert!(line.contains(&format!(" node={node} ")), "{line}");
            let v2 = crate::intent::canonical_for(None, host, vg, pool, boot).unwrap();
            assert_ne!(line, v2);
            // The other member's placement never yields this side's line.
            let other = if host == "csi42" { "csi43" } else { "csi42" };
            assert!(crate::intent::canonical_for(Some(&p), other, vg, pool, boot).is_err());
        }
        assert!(crate::placement::installed().is_none());
    }

    fn refused() -> Refused<Inner> {
        Refused {
            inner: Inner {
                lvcreate_ok: true,
                lvcreates: 0,
                kernels: 0,
            },
            counts: RefusedCounts::default(),
        }
    }

    #[test]
    fn stop_before_dispatch_passes_verdict_without_inner_lvcreate() {
        let mut g = refused();
        let r = sequence(&mut g, |_| Ok("L\n".into()));
        assert_eq!(before_verdict(&r, &g.counts), Ok(()));
        assert_eq!(g.inner.lvcreates, 0);
        // A second call is refused too and still never reaches the inner.
        assert_eq!(g.lvcreate(), Err(BEFORE.into()));
        assert_eq!(g.inner.lvcreates, 0);
        assert_eq!(g.counts.attempts, 2);
        assert!(before_verdict(&r, &g.counts).is_err());
    }

    #[test]
    fn early_refusal_cannot_count_as_stop_before_dispatch() {
        // Persisted intent mismatch refuses before `lvcreate` is reached.
        let mut g = refused();
        let r = sequence(&mut g, |_| Ok("X\n".into()));
        assert!(r.is_err());
        assert_eq!(g.counts, RefusedCounts::default());
        assert!(before_verdict(&r, &g.counts).is_err());
        assert_eq!(g.inner.lvcreates, 0);
    }

    /// Records the gate order; everything passes.
    #[derive(Default)]
    struct Log(Vec<&'static str>);
    impl Gates for Log {
        fn guest(&mut self) -> Result<String, String> {
            Ok("b".into())
        }
        fn saved_boot(&mut self) -> Result<String, String> {
            Ok("b".into())
        }
        fn absent(&mut self, _: &'static str) -> Result<(), String> {
            Ok(())
        }
        fn read_intent(&mut self) -> Result<String, String> {
            Ok("L\n".into())
        }
        fn detached(&mut self) -> Result<bool, String> {
            Ok(true)
        }
        fn dm_name_free(&mut self) -> Result<(), String> {
            Ok(())
        }
        fn kernel(&mut self) -> Result<(), String> {
            self.0.push("kernel");
            Ok(())
        }
        fn admit(&mut self) -> Result<(), String> {
            self.0.push("admit");
            Ok(())
        }
        fn persist(&mut self) -> Result<(), String> {
            self.0.push("persist");
            Ok(())
        }
        fn final_check(&mut self) -> Result<(), String> {
            self.0.push("final_check");
            Ok(())
        }
        fn lvcreate(&mut self) -> Result<(), String> {
            panic!("inner lvcreate must not be reached")
        }
        fn verify(&mut self) -> Result<String, String> {
            panic!("inner verify must not be reached")
        }
        fn witness(&mut self, _: &str) -> Result<(), String> {
            panic!("inner witness must not be reached")
        }
    }

    #[test]
    fn stop_follows_persist_and_final_check_with_no_followup() {
        let mut g = Refused {
            inner: Log::default(),
            counts: RefusedCounts::default(),
        };
        let r = sequence(&mut g, |_| Ok("L\n".into()));
        assert_eq!(before_verdict(&r, &g.counts), Ok(()));
        assert_eq!(
            g.inner.0,
            [
                "kernel",
                "admit",
                "kernel",
                "persist",
                "kernel",
                "final_check"
            ]
        );
    }

    #[test]
    fn before_verdict_rejects_wrong_results_and_counters() {
        let ok = Err(uncertain(BEFORE.into()));
        let good = RefusedCounts {
            attempts: 1,
            ..RefusedCounts::default()
        };
        assert_eq!(before_verdict(&ok, &good), Ok(()));
        for r in [
            Ok(()),
            Err(BEFORE.into()),
            Err(uncertain(INJECTED.into())),
            Err(uncertain("lvcreate failed".into())),
            Err("persisted intent mismatch".into()),
        ] {
            assert!(before_verdict(&r, &good).is_err(), "{r:?}");
        }
        for c in [
            RefusedCounts::default(),
            RefusedCounts {
                attempts: 2,
                ..good.clone()
            },
            RefusedCounts {
                late_verify: 1,
                ..good.clone()
            },
            RefusedCounts {
                late_witness: 1,
                ..good.clone()
            },
        ] {
            assert!(before_verdict(&ok, &c).is_err(), "{c:?}");
        }
    }

    #[test]
    fn before_dispatch_opt_in_is_exact() {
        assert_eq!(before_dispatch_value(Some("yes")), Ok(()));
        for v in [None, Some(""), Some("YES"), Some("1"), Some("yes ")] {
            assert!(before_dispatch_value(v).is_err(), "{v:?}");
        }
    }

    #[test]
    #[ignore = "new disposable paired guest only, isolated via --ignored --exact; requires DRBD_CSI_BEFORE_DISPATCH=yes, DRBD_CSI_DISPOSABLE_HOST, DRBD_CSI_VG_UUID, DRBD_CSI_POOL_UUID, DRBD_CSI_PAIR_LEFT and DRBD_CSI_PAIR_RIGHT"]
    fn interrupted_pair_before_dispatch() {
        before_dispatch_value(std::env::var(BEFORE_DISPATCH).ok().as_deref())
            .unwrap_or_else(|e| panic!("refused before any observation: {e}"));
        let (host, vg, pool) =
            pair_opt_in().unwrap_or_else(|e| panic!("refused before any observation: {e}"));
        let id = PoolIdentity {
            vg_name: "csilab",
            vg_uuid: &vg,
            lv_name: "pool",
            lv_uuid: &pool,
        };
        id.validate().expect("invalid identity");
        let mut g = Refused {
            inner: Real {
                id,
                host: &host,
                start: Instant::now(),
                size: fixed_size().expect("sizing"),
                reservations: None,
                boot: None,
                sample: None,
                kguard: Default::default(),
            },
            counts: RefusedCounts::default(),
        };
        // `canonical` yields the exact v3 line for the installed side.
        let r = sequence(&mut g, |b| crate::intent::canonical(&host, &vg, &pool, b));
        // Stop on any other outcome; nothing below runs and nothing is retried.
        before_verdict(&r, &g.counts).unwrap_or_else(|e| panic!("{e}"));

        let mut real = g.inner;
        let boot = real.boot.clone().expect("boot pinned");
        let line = crate::intent::canonical(&host, &vg, &pool, &boot).expect("canonical");
        // Full fresh exclusion: pinned boot, no prior record, exact spent
        // intent, detachment, no trial alias or DM name.
        exclusion(&mut real, &boot, Some(&line)).expect("exclusion before check");
        // Read-only: pool-only inventory and check_create under the same
        // full reservation owner.
        real.final_check().expect("pool-only final check");
        exclusion(&mut real, &boot, Some(&line)).expect("exclusion after check");
        // `real` drops here; no lvcreate, verify, witness, binding or removal.
    }

    /// Shared ignored body for the v2 and v3 variants. The caller has
    /// already passed every opt-in (and, for v3, installed the placement).
    fn lost_result_body(host: String, vg: String, pool: String) {
        let id = PoolIdentity {
            vg_name: "csilab",
            vg_uuid: &vg,
            lv_name: "pool",
            lv_uuid: &pool,
        };
        id.validate().expect("invalid identity");
        let mut g = Lossy {
            inner: Real {
                id,
                host: &host,
                start: Instant::now(),
                size: fixed_size().expect("sizing"),
                reservations: None,
                boot: None,
                sample: None,
                kguard: Default::default(),
            },
            counts: Counts::default(),
        };
        let r = sequence(&mut g, |b| crate::intent::canonical(&host, &vg, &pool, b));
        // Stop on any other outcome; nothing below runs and nothing is retried.
        verdict(&r, &g.counts).unwrap_or_else(|e| panic!("{e}"));

        let mut real = g.inner;
        let boot = real.boot.clone().expect("boot pinned");
        let line = crate::intent::canonical(&host, &vg, &pool, &boot).expect("canonical");
        // Saved pinned boot, spent intent, no witness or binding.
        post_exclusion(&mut real, &boot, &line).expect("post guards before evidence");
        // Independent read-only evidence via the original reservation owner.
        let uuid = real.verify().expect("tagged LV evidence");
        assert!(!uuid.is_empty());
        post_exclusion(&mut real, &boot, &line).expect("post guards after evidence");
        // `real` (and its one-shot reservation) drops here; no witness, no
        // binding, no removal.
    }

    #[test]
    #[ignore = "new disposable single-placement guest only; requires DRBD_CSI_DISPOSABLE_HOST, DRBD_CSI_VG_UUID and DRBD_CSI_POOL_UUID"]
    fn lost_lvcreate_result() {
        if pair_env_present() {
            panic!(
                "refused before any observation: pair variables set; run lost_pair_lvcreate_result"
            );
        }
        let (host, vg, pool) =
            opt_in().unwrap_or_else(|e| panic!("refused before any observation: {e}"));
        lost_result_body(host, vg, pool);
    }

    #[test]
    #[ignore = "new disposable paired guest only, isolated via --ignored --exact; requires DRBD_CSI_DISPOSABLE_HOST, DRBD_CSI_VG_UUID, DRBD_CSI_POOL_UUID, DRBD_CSI_PAIR_LEFT and DRBD_CSI_PAIR_RIGHT"]
    fn lost_pair_lvcreate_result() {
        let (host, vg, pool) =
            pair_opt_in().unwrap_or_else(|e| panic!("refused before any observation: {e}"));
        // `canonical` now yields the exact v3 line for the installed side.
        lost_result_body(host, vg, pool);
    }
}
