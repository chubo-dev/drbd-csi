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
//! LVM 2.03.35 initializes `use_aio` from `lvm.conf` before `--config`, so
//! `--config` alone left `io_submit` in use. Before any intent the test
//! requires [`LVM_CONF`] to be the exact [`PRIVATE_CONFIG`] (regular,
//! root-owned, 0600, one link, bounded, in a non-group/world-writable
//! [`LVM_DIR`]) and rechecks the same identity and bytes immediately before
//! strace. No fallback or rewrite. The config alone does not prove
//! synchronous I/O; see `lab/qemu/lifecycle.md`.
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

/// The fixed `LVM_SYSTEM_DIR` of [`run_tool`] and its private config.
pub(super) const LVM_DIR: &str = "/run/drbd-csi/lvm";
pub(super) const LVM_CONF: &str = "/run/drbd-csi/lvm/lvm.conf";
/// Exactly the documented step 3 bytes plus the synchronous I/O setting.
/// LVM 2.03.35 reads `use_aio` from `lvm.conf` before `--config`, so the
/// command-line setting alone is not enough.
pub(super) const PRIVATE_CONFIG: &str = "devices {\n    use_devicesfile = 0\n    filter = [ \"a|^/dev/vdb$|\", \"r|.*|\" ]\n    global_filter = [ \"a|^/dev/vdb$|\", \"r|.*|\" ]\n}\nactivation {\n    monitoring = 0\n}\nglobal { use_aio=0 }\n";
const CONFIG_MAX: u64 = 4096;

/// Pure metadata check: regular, owned by `want_uid`, exactly 0600, one
/// link and bounded.
pub(super) fn config_facts(
    is_file: bool,
    uid: u32,
    want_uid: u32,
    mode: u32,
    nlink: u64,
    len: u64,
) -> Result<(), String> {
    if !is_file || uid != want_uid || mode & 0o7777 != 0o600 || nlink != 1 || len > CONFIG_MAX {
        return Err(format!("unsafe {LVM_CONF}; refusing"));
    }
    Ok(())
}

/// Pure content check: byte-exact, no fallback or rewrite.
pub(super) fn config_bytes(s: &str) -> Result<(), String> {
    if s != PRIVATE_CONFIG {
        return Err(format!(
            "{LVM_CONF} is not the exact synchronous config; refusing"
        ));
    }
    Ok(())
}

/// Identity and bytes of the verified config.
#[derive(Debug)]
pub(super) struct PinnedConfig {
    // Hold the original file so unlink and recreation cannot reuse its inode.
    _held: std::fs::File,
    dev: u64,
    ino: u64,
    bytes: String,
}

/// Bounded read of the private config, following the fixture read pattern
/// (lstat, open, same identity, bounded read, same length).
pub(super) fn read_config(dir: &str, path: &str, uid: u32) -> Result<PinnedConfig, String> {
    use std::io::Read as _;
    use std::os::unix::fs::MetadataExt as _;
    let d = std::fs::symlink_metadata(dir).map_err(|_| format!("missing {dir}"))?;
    if !d.file_type().is_dir() || d.uid() != uid || d.mode() & 0o022 != 0 {
        return Err(format!("unsafe {dir}; refusing"));
    }
    let before = std::fs::symlink_metadata(path).map_err(|_| format!("missing {path}"))?;
    config_facts(
        before.file_type().is_file(),
        before.uid(),
        uid,
        before.mode(),
        before.nlink(),
        before.len(),
    )?;
    let f = std::fs::File::open(path).map_err(|_| format!("cannot read {path}"))?;
    let m = f.metadata().map_err(|_| format!("cannot read {path}"))?;
    if m.dev() != before.dev() || m.ino() != before.ino() {
        return Err(format!("{path} changed during read"));
    }
    let mut s = String::new();
    (&f).take(CONFIG_MAX + 1)
        .read_to_string(&mut s)
        .map_err(|_| format!("malformed {path}"))?;
    if s.len() as u64 != before.len() {
        return Err(format!("{path} changed during read"));
    }
    config_bytes(&s)?;
    Ok(PinnedConfig {
        _held: f,
        dev: before.dev(),
        ino: before.ino(),
        bytes: s,
    })
}

/// Re-verify the same identity and bytes as `pin`.
pub(super) fn recheck_config(
    pin: &PinnedConfig,
    dir: &str,
    path: &str,
    uid: u32,
) -> Result<(), String> {
    let now = read_config(dir, path, uid)?;
    if (now.dev, now.ino, &now.bytes) != (pin.dev, pin.ino, &pin.bytes) {
        return Err(format!("{path} replaced after verification; refusing"));
    }
    Ok(())
}

/// The ordered pre-dispatch check: schedule absent, then the config
/// recheck last, immediately before strace.
pub(super) fn preflight(
    schedule: impl FnOnce() -> Result<(), String>,
    config: impl FnOnce() -> Result<(), String>,
) -> Result<(), String> {
    schedule()?;
    config()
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
    fn config_refusal_skips_dispatch_and_fails_verdict() {
        let mut g = wrap(
            Err(format!("{LVM_CONF} replaced after verification; refusing")),
            Err(signalled()),
        );
        let r = run(&mut g);
        assert!(r.as_ref().unwrap_err().contains("uncertain"));
        assert_eq!((g.counts.attempts, g.counts.dispatched), (1, 0));
        assert_eq!(g.inner.lvcreates, 0);
        assert!(verdict(&r, &g.counts).is_err());
    }

    #[test]
    fn preflight_order_and_short_circuit() {
        assert_eq!(preflight(|| Ok(()), || Ok(())), Ok(()));
        let mut config_ran = false;
        let r = preflight(
            || Err("schedule".into()),
            || {
                config_ran = true;
                Ok(())
            },
        );
        assert_eq!(r, Err("schedule".into()));
        assert!(!config_ran);
        assert_eq!(
            preflight(|| Ok(()), || Err("cfg".into())),
            Err("cfg".into())
        );
    }

    #[test]
    fn exact_private_config_bytes() {
        assert_eq!(config_bytes(PRIVATE_CONFIG), Ok(()));
        assert!(PRIVATE_CONFIG.ends_with("}\nglobal { use_aio=0 }\n"));
        assert_eq!(LVM_CONF, format!("{LVM_DIR}/lvm.conf"));
        let base = PRIVATE_CONFIG
            .strip_suffix("global { use_aio=0 }\n")
            .unwrap();
        for bad in [
            String::new(),
            base.to_string(),
            format!("{base}global {{ use_aio=1 }}\n"),
            format!("{base}global {{ use_aio = 0 }}\n"),
            format!("{base}global {{ use_aio=0 }}"),
            format!("{base}global {{ use_aio=0 }}\n\n"),
            format!("{PRIVATE_CONFIG}global {{ use_aio=0 }}\n"),
            format!("{base}global {{ use_aio=0 use_aio=0 }}\n"),
            PRIVATE_CONFIG.replace("use_devicesfile = 0", "use_devicesfile = 1"),
            PRIVATE_CONFIG.replace("monitoring = 0", "monitoring = 1"),
            PRIVATE_CONFIG.replace("    filter = [ \"a|^/dev/vdb$|\", \"r|.*|\" ]\n", ""),
            PRIVATE_CONFIG.replace("/dev/vdb", "/dev/vdc"),
        ] {
            assert!(config_bytes(&bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn config_facts_are_exact() {
        assert_eq!(config_facts(true, 0, 0, 0o100600, 1, 200), Ok(()));
        for (f, uid, mode, nlink, len) in [
            (false, 0, 0o600, 1, 200),
            (true, 1000, 0o600, 1, 200),
            (true, 0, 0o640, 1, 200),
            (true, 0, 0o602, 1, 200),
            (true, 0, 0o4600, 1, 200),
            (true, 0, 0o600, 2, 200),
            (true, 0, 0o600, 1, CONFIG_MAX + 1),
        ] {
            assert!(config_facts(f, uid, 0, mode, nlink, len).is_err());
        }
    }

    /// Private temporary fixture directory owned by the test user.
    fn fixture(name: &str) -> (std::path::PathBuf, u32) {
        use std::os::unix::fs::MetadataExt as _;
        let d = std::env::temp_dir().join(format!("drbd-csi-vgconf-{}-{name}", std::process::id()));
        use std::os::unix::fs::DirBuilderExt as _;
        std::fs::DirBuilder::new().mode(0o700).create(&d).unwrap();
        let uid = std::fs::metadata(&d).unwrap().uid();
        (d, uid)
    }

    fn put(path: &std::path::Path, body: &str, mode: u32) {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::write(path, body).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    fn read_in(d: &std::path::Path, uid: u32) -> Result<PinnedConfig, String> {
        let c = d.join("lvm.conf");
        read_config(d.to_str().unwrap(), c.to_str().unwrap(), uid)
    }

    #[test]
    fn filesystem_config_guard() {
        let (d, uid) = fixture("guard");
        let c = d.join("lvm.conf");
        assert!(read_in(&d, uid).is_err(), "omitted");
        put(&c, PRIVATE_CONFIG, 0o600);
        let pin = read_in(&d, uid).expect("exact config");
        assert!(read_in(&d, uid.wrapping_add(1)).is_err(), "owner");
        put(&c, PRIVATE_CONFIG, 0o644);
        assert!(read_in(&d, uid).is_err(), "mode");
        put(&c, &PRIVATE_CONFIG.replace("use_aio=0", "use_aio=1"), 0o600);
        assert!(read_in(&d, uid).is_err(), "wrong setting");
        put(&c, &"#".repeat(CONFIG_MAX as usize + 1), 0o600);
        assert!(read_in(&d, uid).is_err(), "oversized");
        // Hard link.
        put(&c, PRIVATE_CONFIG, 0o600);
        std::fs::hard_link(&c, d.join("extra")).unwrap();
        assert!(read_in(&d, uid).is_err(), "nlink");
        std::fs::remove_file(d.join("extra")).unwrap();
        // Symlink to an exact config.
        std::fs::remove_file(&c).unwrap();
        put(&d.join("real"), PRIVATE_CONFIG, 0o600);
        std::os::unix::fs::symlink(d.join("real"), &c).unwrap();
        assert!(read_in(&d, uid).is_err(), "symlink");
        std::fs::remove_file(&c).unwrap();
        // Nonregular.
        std::fs::create_dir(&c).unwrap();
        assert!(read_in(&d, uid).is_err(), "directory");
        std::fs::remove_dir(&c).unwrap();
        drop(pin);
        std::fs::remove_file(d.join("real")).unwrap();
        std::fs::remove_dir(&d).unwrap();
    }

    #[test]
    fn filesystem_recheck_detects_replacement() {
        let (d, uid) = fixture("recheck");
        let c = d.join("lvm.conf");
        let (ds, cs) = (d.to_str().unwrap(), c.to_str().unwrap());
        put(&c, PRIVATE_CONFIG, 0o600);
        let pin = read_config(ds, cs, uid).unwrap();
        assert_eq!(recheck_config(&pin, ds, cs, uid), Ok(()));
        // Identical bytes, new inode (old one held open so it is not reused).
        assert!(pin._held.metadata().unwrap().is_file());
        put(&d.join("new"), PRIVATE_CONFIG, 0o600);
        std::fs::rename(d.join("new"), &c).unwrap();
        assert!(recheck_config(&pin, ds, cs, uid).is_err(), "replaced");
        // Same inode, changed bytes.
        let pin = read_config(ds, cs, uid).unwrap();
        put(&c, &PRIVATE_CONFIG.replace("use_aio=0", "use_aio=1"), 0o600);
        assert!(recheck_config(&pin, ds, cs, uid).is_err(), "rewritten");
        // Removed.
        std::fs::remove_file(&c).unwrap();
        assert!(recheck_config(&pin, ds, cs, uid).is_err(), "removed");
        // Unsafe directory.
        put(&c, PRIVATE_CONFIG, 0o600);
        let pin = read_config(ds, cs, uid).unwrap();
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o720)).unwrap();
        }
        assert!(recheck_config(&pin, ds, cs, uid).is_err(), "writable dir");
        std::fs::remove_file(c).unwrap();
        std::fs::remove_dir(&d).unwrap();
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
        // Exact private synchronous config, verified before any intent.
        let pin = read_config(LVM_DIR, LVM_CONF, 0)
            .unwrap_or_else(|e| panic!("refused before intent: {e}"));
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
                kguard: Default::default(),
            },
            pre: || {
                preflight(
                    || crate::intent::absent(SCHEDULE),
                    || recheck_config(&pin, LVM_DIR, LVM_CONF, 0),
                )
            },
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
