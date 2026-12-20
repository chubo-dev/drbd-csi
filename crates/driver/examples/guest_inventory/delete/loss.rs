//! Simulated loss of the `lvremove` result after a real success.
//!
//! The ignored test pins exactly as `apply-delete` does (through
//! [`pin_and_run`] in a test-only probe mode), so every live gate applies:
//! guest identity, changed boot, canonical persisted v2 intent, binding,
//! create witness and every recheck and observation of [`run`]. Before any
//! effect the probe requires no prior attempt, the pinned binding equal to
//! the explicit expected LV UUID and a pinned create witness.
//!
//! Phase one runs [`run`] with `prior = false` over [`Lossy`], which
//! delegates to `Live`. The single UUID-selected `lvremove` really runs;
//! only if it succeeds is its success replaced by [`INJECTED`]. A real
//! failure passes through unchanged; a repeated dispatch or any call after
//! the injection is denied and counted. The result must be exactly the
//! injected error after one dispatch and one suppression.
//!
//! Phase two, under the same original pin, runs [`run`] with `prior = true`
//! over [`Reconcile`], which forbids and counts any persist or removal and
//! requires every recheck to expect the attempt. It must accept only a fresh
//! absent observation, the absence proof and three full rechecks. A present
//! LV, mapping residue or authority change fails; nothing is retried.
//!
//! This is not an interrupted VG metadata commit: the command really
//! completed and only its result is discarded in process. No identifiers
//! are printed and nothing is cleaned up. See `lab/qemu/lifecycle.md`:
//!
//! ```text
//! DRBD_CSI_DISPOSABLE_HOST=csiNNN DRBD_CSI_VG_UUID=... DRBD_CSI_POOL_UUID=... \
//!   DRBD_CSI_CREATE_BOOT=... DRBD_CSI_LV_UUID=... DRBD_CSI_DELETE_LOSS=yes \
//!   cargo test --example guest_inventory \
//!   delete::loss::tests::lost_lvremove_result -- --ignored --exact
//! ```

use super::*;

/// The unique injected error returned in place of a real success.
pub(super) const INJECTED: &str = "injected lvremove result loss after success (test only)";

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(super) struct Counts {
    /// `lvremove` dispatches reaching the wrapper.
    pub attempts: usize,
    /// Suppressions recorded after a real success.
    pub suppressed: usize,
    /// Denied repeated `lvremove` calls.
    pub repeated: usize,
    /// Denied calls of any kind after the injection.
    pub late: usize,
}

/// Phase one: delegates to `inner`; replaces one real `lvremove` success.
pub(super) struct Lossy<'a, E> {
    pub inner: &'a mut E,
    pub counts: Counts,
}

impl<E> Lossy<'_, E> {
    fn after_injection(&mut self) -> Result<(), String> {
        if self.counts.suppressed > 0 {
            self.counts.late += 1;
            return Err("call denied after injected loss".into());
        }
        Ok(())
    }
}

impl<E: Effects> Effects for Lossy<'_, E> {
    fn recheck(&mut self, expected: bool) -> Result<(), String> {
        self.after_injection()?;
        self.inner.recheck(expected)
    }
    fn observe(&mut self) -> Result<Seen, String> {
        self.after_injection()?;
        self.inner.observe()
    }
    fn absence(&mut self) -> Result<(), String> {
        self.after_injection()?;
        self.inner.absence()
    }
    fn persist(&mut self) -> Result<(), String> {
        self.after_injection()?;
        self.inner.persist()
    }
    fn remove(&mut self) -> Result<(), String> {
        if self.counts.attempts > 0 {
            self.counts.repeated += 1;
            return Err("repeated lvremove denied".into());
        }
        self.counts.attempts += 1;
        // A real failure passes through unchanged, never counted as success.
        self.inner.remove()?;
        self.counts.suppressed += 1;
        Err(INJECTED.into())
    }
}

/// Exactly the injected error after one dispatch, one suppression and no
/// later call.
pub(super) fn verdict(result: &Result<(), String>, c: &Counts) -> Result<(), String> {
    if *result != Err(INJECTED.into()) {
        return Err("run did not stop with the injected error".into());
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

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(super) struct Seen2 {
    pub rechecks: usize,
    /// Rechecks that did not expect the attempt present.
    pub wrong_expect: usize,
    pub observes: usize,
    pub absences: usize,
    /// Denied persist or remove calls.
    pub forbidden: usize,
}

/// Phase two: read-only reconciliation; forbids every mutation.
pub(super) struct Reconcile<'a, E> {
    pub inner: &'a mut E,
    pub counts: Seen2,
}

impl<E: Effects> Effects for Reconcile<'_, E> {
    fn recheck(&mut self, expected: bool) -> Result<(), String> {
        self.counts.rechecks += 1;
        if !expected {
            self.counts.wrong_expect += 1;
            return Err("reconciliation recheck without attempt".into());
        }
        self.inner.recheck(expected)
    }
    fn observe(&mut self) -> Result<Seen, String> {
        self.counts.observes += 1;
        self.inner.observe()
    }
    fn absence(&mut self) -> Result<(), String> {
        self.counts.absences += 1;
        self.inner.absence()
    }
    fn persist(&mut self) -> Result<(), String> {
        self.counts.forbidden += 1;
        Err("persist forbidden during reconciliation".into())
    }
    fn remove(&mut self) -> Result<(), String> {
        self.counts.forbidden += 1;
        Err("remove forbidden during reconciliation".into())
    }
}

/// Accepted only with full rechecks, one absent observation and one proof.
pub(super) fn reconcile_verdict(result: &Result<(), String>, c: &Seen2) -> Result<(), String> {
    if let Err(e) = result {
        return Err(format!("reconciliation failed: {e}"));
    }
    let want = Seen2 {
        rechecks: 3,
        observes: 1,
        absences: 1,
        ..Seen2::default()
    };
    if *c != want {
        return Err(format!("unexpected reconciliation counters: {c:?}"));
    }
    Ok(())
}

/// Pure gate before any effect. Messages carry no identifiers.
pub(super) fn preflight(
    prior: bool,
    pinned_uuid: &str,
    has_witness: bool,
    expected: &str,
) -> Result<(), String> {
    if prior {
        return Err("prior delete attempt present; refusing".into());
    }
    if !valid_uuid(expected) || pinned_uuid != expected {
        return Err("binding does not match expected LV; refusing".into());
    }
    if !has_witness {
        return Err("create witness missing; refusing".into());
    }
    Ok(())
}

/// Both phases over one effects value under one pin.
pub(super) fn probe<E: Effects>(
    e: &mut E,
    prior: bool,
    pinned_uuid: &str,
    has_witness: bool,
    expected: &str,
) -> Result<(), String> {
    preflight(prior, pinned_uuid, has_witness, expected)?;
    let mut lossy = Lossy {
        inner: &mut *e,
        counts: Counts::default(),
    };
    let r = run(&mut lossy, false);
    verdict(&r, &lossy.counts)?;
    let mut rec = Reconcile {
        inner: &mut *e,
        counts: Seen2::default(),
    };
    let r = run(&mut rec, true);
    reconcile_verdict(&r, &rec.counts)
}

/// Explicit opt-in, checked before any guest observation.
struct Inputs {
    host: String,
    vg: String,
    pool: String,
    create_boot: String,
    lv: String,
}

fn opt_in() -> Result<Inputs, String> {
    if std::env::var_os("DRBD_CSI_PAIR_LEFT").is_some()
        || std::env::var_os("DRBD_CSI_PAIR_RIGHT").is_some()
    {
        return Err("pair variables set; single placement only".into());
    }
    let get = |k: &str| match std::env::var(k) {
        Ok(v) if !v.is_empty() => Ok(v),
        _ => Err(format!("{k} not set; refusing")),
    };
    if get("DRBD_CSI_DELETE_LOSS")? != "yes" {
        return Err("DRBD_CSI_DELETE_LOSS must be yes; refusing".into());
    }
    let host = get("DRBD_CSI_DISPOSABLE_HOST")?;
    let vg = get("DRBD_CSI_VG_UUID")?;
    let pool = get("DRBD_CSI_POOL_UUID")?;
    let create_boot = get("DRBD_CSI_CREATE_BOOT")?;
    let lv = get("DRBD_CSI_LV_UUID")?;
    if !valid_uuid(&lv) {
        return Err("DRBD_CSI_LV_UUID malformed; refusing".into());
    }
    if crate::placement::installed().is_some() {
        return Err("single placement only".into());
    }
    Ok(Inputs {
        host,
        vg,
        pool,
        create_boot,
        lv,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    const LV: &str = "Lv0123-4567-89ab-cdef-ghij-klmn-opqrst";
    const OTHER: &str = "Nw0123-4567-89ab-cdef-ghij-klmn-opqrst";

    /// Scripted live effects: one LV that `remove` really deletes (or fails).
    struct Fake {
        present: bool,
        remove_ok: bool,
        removes: usize,
        persists: usize,
        log: Vec<&'static str>,
        /// Overrides for observations after the removal (present = residue).
        late_observe: VecDeque<Result<bool, String>>,
        absence_ok: bool,
        fail_recheck_after_remove: bool,
    }

    fn fake(remove_ok: bool) -> Fake {
        Fake {
            present: true,
            remove_ok,
            removes: 0,
            persists: 0,
            log: Vec::new(),
            late_observe: VecDeque::new(),
            absence_ok: true,
            fail_recheck_after_remove: false,
        }
    }

    impl Effects for Fake {
        fn recheck(&mut self, _: bool) -> Result<(), String> {
            self.log.push("recheck");
            if self.fail_recheck_after_remove && self.removes > 0 {
                return Err("binding changed".into());
            }
            Ok(())
        }
        fn observe(&mut self) -> Result<Seen, String> {
            self.log.push("observe");
            let present = if self.removes > 0 {
                self.late_observe.pop_front().unwrap_or(Ok(self.present))?
            } else {
                self.present
            };
            Ok(if present { Seen::Delete } else { Seen::Absent })
        }
        fn absence(&mut self) -> Result<(), String> {
            self.log.push("absence");
            if self.absence_ok {
                Ok(())
            } else {
                Err("device mapping still present".into())
            }
        }
        fn persist(&mut self) -> Result<(), String> {
            self.log.push("persist");
            self.persists += 1;
            Ok(())
        }
        fn remove(&mut self) -> Result<(), String> {
            self.log.push("remove");
            self.removes += 1;
            if !self.remove_ok {
                return Err("lvremove failed".into());
            }
            self.present = false;
            Ok(())
        }
    }

    #[test]
    fn suppressed_success_then_read_only_absence() {
        let mut f = fake(true);
        assert_eq!(probe(&mut f, false, LV, true, LV), Ok(()));
        assert_eq!((f.persists, f.removes), (1, 1));
        assert_eq!(
            f.log,
            [
                "recheck", "observe", "recheck", "persist", "recheck", "observe", "recheck",
                "remove", "recheck", "observe", "recheck", "absence", "recheck"
            ]
        );
    }

    #[test]
    fn real_dispatch_failure_fails_verdict() {
        let mut f = fake(false);
        let mut l = Lossy {
            inner: &mut f,
            counts: Counts::default(),
        };
        let r = run(&mut l, false);
        assert_eq!(l.counts.suppressed, 0);
        assert!(verdict(&r, &l.counts).is_err());
        assert!(probe(&mut fake(false), false, LV, true, LV).is_err());
    }

    #[test]
    fn wrong_identity_prior_or_missing_witness_never_dispatch() {
        for (prior, pinned, witness, expected) in [
            (true, LV, true, LV),
            (false, OTHER, true, LV),
            (false, LV, true, OTHER),
            (false, LV, true, "bad"),
            (false, LV, false, LV),
        ] {
            let mut f = fake(true);
            let e = probe(&mut f, prior, pinned, witness, expected).unwrap_err();
            assert!(!e.contains(LV) && !e.contains(OTHER), "{e}");
            assert!(f.log.is_empty());
        }
    }

    #[test]
    fn second_dispatch_and_late_calls_are_denied() {
        let mut f = fake(true);
        let mut l = Lossy {
            inner: &mut f,
            counts: Counts::default(),
        };
        assert_eq!(l.remove(), Err(INJECTED.into()));
        assert!(l.remove().is_err());
        assert!(l.recheck(true).is_err());
        assert!(l.observe().is_err());
        assert!(l.absence().is_err());
        assert!(l.persist().is_err());
        assert_eq!(l.counts.repeated, 1);
        assert_eq!(l.counts.late, 4);
        assert_eq!(f.removes, 1);
    }

    #[test]
    fn verdict_rejects_other_results_and_counters() {
        let ok = Err(INJECTED.into());
        let good = Counts {
            attempts: 1,
            suppressed: 1,
            ..Counts::default()
        };
        assert_eq!(verdict(&ok, &good), Ok(()));
        for r in [Ok(()), Err(uncertain(INJECTED.into())), Err("x".into())] {
            assert!(verdict(&r, &good).is_err(), "{r:?}");
        }
        for c in [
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
                late: 1,
                ..good.clone()
            },
        ] {
            assert!(verdict(&ok, &c).is_err(), "{c:?}");
        }
    }

    #[test]
    fn stale_or_failed_absence_refuses_without_mutation() {
        // Still present, observation failure, mapping residue, authority change.
        let cases: [fn(&mut Fake); 4] = [
            |f| f.late_observe.push_back(Ok(true)),
            |f| f.late_observe.push_back(Err("poll".into())),
            |f| f.absence_ok = false,
            |f| f.fail_recheck_after_remove = true,
        ];
        for set in cases {
            let mut f = fake(true);
            set(&mut f);
            assert!(probe(&mut f, false, LV, true, LV).is_err());
            assert_eq!((f.persists, f.removes), (1, 1));
        }
    }

    #[test]
    fn reconciliation_forbids_mutation_and_needs_full_rechecks() {
        let mut f = fake(true);
        let mut r = Reconcile {
            inner: &mut f,
            counts: Seen2::default(),
        };
        assert!(r.persist().is_err() && r.remove().is_err());
        assert!(r.recheck(false).is_err());
        assert_eq!((r.counts.forbidden, r.counts.wrong_expect), (2, 1));
        assert_eq!(f.removes, 0);
        // Present LV with a spent attempt: refused, never redispatched.
        let mut f = fake(true);
        let mut r = Reconcile {
            inner: &mut f,
            counts: Seen2::default(),
        };
        let res = run(&mut r, true);
        assert!(reconcile_verdict(&res, &r.counts).is_err());
        assert_eq!((r.counts.forbidden, f.removes), (0, 0));
        let short = Seen2 {
            rechecks: 2,
            observes: 1,
            absences: 1,
            ..Seen2::default()
        };
        assert!(reconcile_verdict(&Ok(()), &short).is_err());
    }

    #[test]
    #[ignore = "dedicated fresh v2 guest only; requires DRBD_CSI_DISPOSABLE_HOST, DRBD_CSI_VG_UUID, DRBD_CSI_POOL_UUID, DRBD_CSI_CREATE_BOOT, DRBD_CSI_LV_UUID and DRBD_CSI_DELETE_LOSS=yes"]
    fn lost_lvremove_result() {
        let i = opt_in().unwrap_or_else(|e| panic!("refused before any observation: {e}"));
        let expected = Expected {
            create_boot: &i.create_boot,
            lv: &i.lv,
        };
        match pin_and_run(&i.vg, &i.pool, &i.host, Mode::Probe(expected)) {
            Ok(Done::Probed) => {}
            Ok(_) => panic!("unexpected mode result"),
            Err(e) => panic!("{e}"),
        }
    }
}
