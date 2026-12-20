//! An actual interruption during the VG metadata transaction of one guarded
//! single-guest (v2) thin create.
//!
//! The ignored test runs the real [`sequence`] over [`Real`] with every
//! existing gate and the one reservation owner. A thin [`Interrupting`]
//! wrapper delegates every gate except: `lvcreate` (counted, capped at one
//! dispatch), `verify` and `witness` (counted and refused). The single
//! dispatch is exactly [`STRACE`] with [`strace_args`]: strace traces only
//! `/dev/vdb`, records `lseek`/`write` syscalls (raw, no decoded buffers) to
//! [`SCHEDULE`], and on the third matching `write` injects `EIO` and sends
//! `SIGKILL` to `lvcreate`, followed by the identical fixed arguments of the
//! normal guest command. No shell and no alternate command.
//!
//! With LVM 2.03.35 and synchronous bcache (`use_aio=0`) the expected write
//! order is PV metadata text, precommit, then the commit header
//! (`format-text.c` `_vg_commit_raw_rlocn`), so the third write is expected
//! to be the commit. That is a hypothesis to be checked externally against
//! the schedule, never inferred from the exit status.
//!
//! The trial is accepted only if the sequence stops uncertain with exactly
//! [`signalled`] (the signal classification of `classify_wait` for strace)
//! after one dispatch, no unexpected success and no verification or witness.
//! Then it re-proves the read-only post-dispatch guards with the original
//! boot and spent intent line. It runs no further LVM command, never retries
//! and performs no cleanup. A signal alone never proves an interruption; see
//! `lab/qemu/lifecycle.md` for the required independent guest proof.
//!
//! ```text
//! DRBD_CSI_VG_INTERRUPT=YES \
//!   DRBD_CSI_DISPOSABLE_HOST=csiNNN DRBD_CSI_VG_UUID=... DRBD_CSI_POOL_UUID=... \
//!   cargo test --example guest_inventory \
//!   create::interrupt::tests::interrupted_vg_commit -- --ignored --exact
//! ```

use super::*;

/// Fixed tracer binary.
pub(super) const STRACE: &str = "/usr/bin/strace";
/// Schedule written by strace inside the private lifecycle fixture.
pub(super) const SCHEDULE: &str = "/root/lifecycle/vg-schedule";
const OPT_IN: &str = "DRBD_CSI_VG_INTERRUPT";

/// strace options before the traced command.
const TRACE_PREFIX: [&str; 14] = [
    "--kill-on-exit",
    "-qq",
    "-P",
    "/dev/vdb",
    "-e",
    "trace=lseek,write",
    "-e",
    "raw=write",
    "-e",
    "inject=write:error=EIO:signal=SIGKILL:when=3",
    "-o",
    SCHEDULE,
    "/sbin/lvcreate",
    "--config",
];
const LVM_CONFIG: &str = "global { use_aio=0 }";

/// The exact strace argv (without the program): the trace prefix, the
/// synchronous LVM config and the identical fixed `lvcreate` arguments.
pub(super) fn strace_args() -> Vec<&'static str> {
    let mut v = TRACE_PREFIX.to_vec();
    v.push(LVM_CONFIG);
    v.extend(LVCREATE_ARGS);
    v
}

/// The only accepted dispatch error: strace itself reported as signalled.
pub(super) fn signalled() -> String {
    classify_wait(STRACE, None, true).unwrap_err()
}

/// Pure check of the opt-in: exactly `YES`.
pub(super) fn opt_in_value(v: Option<&str>) -> Result<(), String> {
    match v {
        Some("YES") => Ok(()),
        _ => Err(format!("{OPT_IN}=YES required; refusing")),
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(super) struct Counts {
    /// `lvcreate` calls reaching the wrapper.
    pub attempts: usize,
    /// Dispatches actually started (after the schedule absence check).
    pub dispatched: usize,
    /// Dispatches that returned success (invalidates the trial).
    pub succeeded: usize,
    /// Denied repeated `lvcreate` calls.
    pub repeated: usize,
    /// Denied `verify` calls.
    pub late_verify: usize,
    /// Denied `witness` calls.
    pub late_witness: usize,
}

/// Delegates every gate to `inner` except `lvcreate`, `verify` and
/// `witness`. `pre` re-checks schedule absence immediately before dispatch;
/// `dispatch` is the single traced command.
pub(super) struct Interrupting<G, P, D> {
    pub inner: G,
    pub pre: P,
    pub dispatch: D,
    pub counts: Counts,
}

impl<G, P, D> Gates for Interrupting<G, P, D>
where
    G: Gates,
    P: FnMut() -> Result<(), String>,
    D: FnMut() -> Result<(), String>,
{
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
        (self.pre)()?;
        self.counts.dispatched += 1;
        (self.dispatch)()?;
        // Never an implicit success: stop before any post-dispatch step.
        self.counts.succeeded += 1;
        Err("traced lvcreate returned success; trial invalid".into())
    }
    fn verify(&mut self) -> Result<String, String> {
        self.counts.late_verify += 1;
        Err("verify denied in interruption trial".into())
    }
    fn witness(&mut self, _body: &str) -> Result<(), String> {
        self.counts.late_witness += 1;
        Err("witness denied in interruption trial".into())
    }
}

/// Pure verdict: exactly the signalled tracer error, uncertain, after one
/// dispatch and nothing else.
pub(super) fn verdict(result: &Result<(), String>, c: &Counts) -> Result<(), String> {
    if *result != Err(uncertain(signalled())) {
        return Err("sequence did not stop with the signalled tracer error".into());
    }
    let want = Counts {
        attempts: 1,
        dispatched: 1,
        ..Counts::default()
    };
    if *c != want {
        return Err(format!("unexpected counters: {c:?}"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct Inner {
        kernels: usize,
        lvcreates: usize,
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
            panic!("inner lvcreate must never be reached")
        }
        fn verify(&mut self) -> Result<String, String> {
            panic!("inner verify must not be reached")
        }
        fn witness(&mut self, _: &str) -> Result<(), String> {
            panic!("inner witness must not be reached")
        }
    }

    type Fn0 = Box<dyn FnMut() -> Result<(), String>>;

    fn wrap(pre: Result<(), String>, out: Result<(), String>) -> Interrupting<Inner, Fn0, Fn0> {
        Interrupting {
            inner: Inner::default(),
            pre: Box::new(move || pre.clone()),
            dispatch: Box::new(move || out.clone()),
            counts: Counts::default(),
        }
    }

    fn run(g: &mut Interrupting<Inner, Fn0, Fn0>) -> Result<(), String> {
        sequence(g, |_| Ok("L\n".into()))
    }

    #[test]
    fn exact_strace_argv() {
        let want = [
            "--kill-on-exit",
            "-qq",
            "-P",
            "/dev/vdb",
            "-e",
            "trace=lseek,write",
            "-e",
            "raw=write",
            "-e",
            "inject=write:error=EIO:signal=SIGKILL:when=3",
            "-o",
            "/root/lifecycle/vg-schedule",
            "/sbin/lvcreate",
            "--config",
            "global { use_aio=0 }",
            "--devices",
            "/dev/vdb",
            "--thinpool",
            "csilab/pool",
            "--virtualsize",
            "128M",
            "--name",
            "trial",
            "--addtag",
            TAG,
        ];
        assert_eq!(strace_args(), want);
        assert_eq!(&strace_args()[15..], &LVCREATE_ARGS[..]);
        assert_eq!(STRACE, "/usr/bin/strace");
    }

    #[test]
    fn opt_in_is_exact() {
        assert_eq!(opt_in_value(Some("YES")), Ok(()));
        for v in [
            None,
            Some(""),
            Some("yes"),
            Some("1"),
            Some("YES "),
            Some("Y"),
        ] {
            assert!(opt_in_value(v).is_err(), "{v:?}");
        }
    }

    #[test]
    fn signalled_tracer_passes_verdict_with_one_dispatch() {
        let mut g = wrap(Ok(()), Err(signalled()));
        let r = run(&mut g);
        assert_eq!(verdict(&r, &g.counts), Ok(()));
        assert_eq!(g.inner.kernels, 3);
        assert_eq!(g.inner.lvcreates, 0);
    }

    #[test]
    fn every_other_outcome_fails_verdict() {
        let late = classify_wait(STRACE, Some(0), false).unwrap_err();
        let failed = classify_wait(STRACE, Some(1), true).unwrap_err();
        let missing = format!("{STRACE} spawn failed");
        let lvm_sig = classify_wait("/sbin/lvcreate", None, true).unwrap_err();
        for out in [Ok(()), Err(late), Err(failed), Err(missing), Err(lvm_sig)] {
            let mut g = wrap(Ok(()), out.clone());
            let r = run(&mut g);
            assert!(r.as_ref().unwrap_err().contains("uncertain"), "{out:?}");
            assert!(verdict(&r, &g.counts).is_err(), "{out:?}");
            assert_eq!(g.counts.dispatched, 1);
            assert_eq!((g.counts.late_verify, g.counts.late_witness), (0, 0));
        }
        // Unexpected success is counted and stops before any follow-up.
        let mut g = wrap(Ok(()), Ok(()));
        let r = run(&mut g);
        assert_eq!(g.counts.succeeded, 1);
        assert_eq!(g.inner.kernels, 3);
        assert!(verdict(&r, &g.counts).is_err());
    }

    #[test]
    fn present_schedule_skips_dispatch_and_fails_verdict() {
        let mut g = wrap(Err(format!("{SCHEDULE} already exists")), Err(signalled()));
        let r = run(&mut g);
        assert_eq!((g.counts.attempts, g.counts.dispatched), (1, 0));
        assert!(verdict(&r, &g.counts).is_err());
    }

    #[test]
    fn early_refusal_never_dispatches() {
        let mut g = wrap(Ok(()), Err(signalled()));
        let r = sequence(&mut g, |_| Ok("X\n".into()));
        assert_eq!(r, Err("persisted intent mismatch".into()));
        assert_eq!(g.counts, Counts::default());
        assert!(verdict(&r, &g.counts).is_err());
    }

    #[test]
    fn second_dispatch_and_follow_ups_are_denied_and_counted() {
        let mut g = wrap(Ok(()), Err(signalled()));
        let r = run(&mut g);
        assert!(g.lvcreate().is_err());
        assert!(g.verify().is_err());
        assert!(g.witness("x").is_err());
        let c = &g.counts;
        assert_eq!(
            (c.dispatched, c.repeated, c.late_verify, c.late_witness),
            (1, 1, 1, 1)
        );
        assert!(verdict(&r, &g.counts).is_err());
    }

    #[test]
    fn verdict_rejects_wrong_results_and_counters() {
        let ok = Err(uncertain(signalled()));
        let good = Counts {
            attempts: 1,
            dispatched: 1,
            ..Counts::default()
        };
        assert_eq!(verdict(&ok, &good), Ok(()));
        for r in [
            Ok(()),
            Err(signalled()),
            Err(uncertain("lvcreate failed".into())),
            Err(uncertain(format!(
                "{STRACE} timed out; outcome unknown, do not retry"
            ))),
        ] {
            assert!(verdict(&r, &good).is_err(), "{r:?}");
        }
        for c in [
            Counts::default(),
            Counts {
                dispatched: 0,
                ..good.clone()
            },
            Counts {
                attempts: 2,
                ..good.clone()
            },
            Counts {
                succeeded: 1,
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
        ] {
            assert!(verdict(&ok, &c).is_err(), "{c:?}");
        }
    }

    #[test]
    #[ignore = "new disposable single-placement guest only; requires DRBD_CSI_VG_INTERRUPT=YES, DRBD_CSI_DISPOSABLE_HOST, DRBD_CSI_VG_UUID and DRBD_CSI_POOL_UUID, no pair variables"]
    fn interrupted_vg_commit() {
        opt_in_value(std::env::var(OPT_IN).ok().as_deref())
            .unwrap_or_else(|e| panic!("refused before any observation: {e}"));
        if super::super::loss::pair_env_present() {
            panic!("refused before any observation: pair variables set");
        }
        let (host, vg, pool) = super::super::loss::opt_in()
            .unwrap_or_else(|e| panic!("refused before any observation: {e}"));
        let id = PoolIdentity {
            vg_name: "csilab",
            vg_uuid: &vg,
            lv_name: "pool",
            lv_uuid: &pool,
        };
        id.validate().expect("invalid identity");
        // Absent as an lstat entry: a symlink or any entry refuses.
        crate::intent::absent(SCHEDULE).expect("schedule absent before sequence");
        let mut g = Interrupting {
            inner: Real {
                id,
                host: &host,
                start: Instant::now(),
                size: fixed_size().expect("sizing"),
                reservations: None,
                boot: None,
                sample: None,
            },
            pre: || crate::intent::absent(SCHEDULE),
            dispatch: || run_tool(STRACE, &strace_args()),
            counts: Counts::default(),
        };
        let r = sequence(&mut g, |b| crate::intent::canonical(&host, &vg, &pool, b));
        // Stop on any other outcome; nothing below runs and nothing is retried.
        verdict(&r, &g.counts).unwrap_or_else(|e| panic!("{e}"));

        let mut real = g.inner;
        let boot = real.boot.clone().expect("boot pinned");
        let line = crate::intent::canonical(&host, &vg, &pool, &boot).expect("canonical");
        // Read-only: original boot, exact spent intent, no witness or
        // binding, detachment. No LVM command, verification or removal.
        post_exclusion(&mut real, &boot, &line).expect("post guards after interruption");
    }
}
