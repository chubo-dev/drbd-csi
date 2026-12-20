//! Read-only Chubo host prerequisite check for one preprovisioned thin pool.
//!
//! `chubo_preflight VG VG_UUID POOL POOL_UUID` checks the DRBD 9.3.4 profile,
//! polls the exact pool `VG/POOL` once through the fixed `LvsRunner` and
//! checks the profile again. It prints one fixed line only when everything
//! matched. It reports matches only: it is not a readiness claim and it never
//! selects a disk, activates, initializes, authorizes or writes anything.
//! There are no environment inputs, retries or auto-repair. Any failure
//! prints one fixed redacted line and exits nonzero. Non-Linux always refuses.
//! The opt-in `--single-pv` form is described in `single.rs`.
//! See `docs/design/chubo.md`.

mod check {
    #![cfg_attr(not(target_os = "linux"), allow(dead_code))]

    use drbd_csi::lvs::PoolIdentity;
    use drbd_csi::poll::{Clock, PoolPoller, Runner};
    use drbd_csi::pool::Millis;
    use std::ffi::OsString;

    /// Printed only on success.
    pub const MATCHED: &str = "chubo-preflight-v1 profile-pool-profile matched";
    /// Printed on every failure. Carries no detail.
    pub const REFUSED: &str = "chubo_preflight: refused";
    /// Bound for the single poll.
    pub const POLL_TIMEOUT: Millis = 5_000;

    /// Reason for refusal. Never printed.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Refusal {
        /// Missing, extra, non-UTF-8, invalid or ambiguous arguments.
        Args,
        /// Profile mismatch before the poll.
        Profile,
        /// The pool poll failed or did not match.
        Pool,
        /// Profile changed after the poll.
        Drift,
    }

    /// Exactly four validated arguments.
    #[derive(Debug, PartialEq, Eq)]
    pub struct Args {
        vg: String,
        vg_uuid: String,
        pool: String,
        pool_uuid: String,
    }

    impl Args {
        fn identity(&self) -> PoolIdentity<'_> {
            PoolIdentity {
                vg_name: &self.vg,
                vg_uuid: &self.vg_uuid,
                lv_name: &self.pool,
                lv_uuid: &self.pool_uuid,
            }
        }
    }

    /// Parse the arguments after the program name. No probe happens here.
    pub fn parse(args: impl IntoIterator<Item = OsString>) -> Result<Args, Refusal> {
        let mut it = args.into_iter();
        let mut next = || -> Result<String, Refusal> {
            it.next()
                .ok_or(Refusal::Args)?
                .into_string()
                .map_err(|_| Refusal::Args)
        };
        let parsed = Args {
            vg: next()?,
            vg_uuid: next()?,
            pool: next()?,
            pool_uuid: next()?,
        };
        if it.next().is_some() {
            return Err(Refusal::Args);
        }
        if parsed.identity().validate().is_err() || parsed.vg_uuid == parsed.pool_uuid {
            return Err(Refusal::Args);
        }
        Ok(parsed)
    }

    /// Profile, one exact pool poll, profile again. Nothing else.
    pub fn run<P, R, C>(args: &Args, mut profile: P, runner: R, clock: C) -> Result<(), Refusal>
    where
        P: FnMut() -> Result<(), ()>,
        R: Runner,
        C: Clock,
    {
        profile().map_err(|()| Refusal::Profile)?;
        let mut poller = PoolPoller::new(args.identity(), runner, clock, POLL_TIMEOUT)
            .map_err(|_| Refusal::Args)?;
        poller.poll().map_err(|_| Refusal::Pool)?;
        profile().map_err(|()| Refusal::Drift)
    }
}

#[cfg(target_os = "linux")]
mod live {
    use drbd_csi::poll::Clock;
    use drbd_csi::pool::Millis;
    use std::io::Read;
    use std::time::Instant;

    pub struct Mono(pub Instant);

    impl Clock for Mono {
        fn now(&mut self) -> Millis {
            Millis::try_from(self.0.elapsed().as_millis()).unwrap_or(Millis::MAX)
        }
    }

    /// Bounded read of a fixed path compared byte for byte.
    fn exact(path: &str, want: &[u8]) -> bool {
        let Ok(file) = std::fs::File::open(path) else {
            return false;
        };
        let mut got = Vec::with_capacity(want.len() + 1);
        let limit = u64::try_from(want.len() + 1).unwrap_or(u64::MAX);
        file.take(limit).read_to_end(&mut got).is_ok() && got == want
    }

    fn dir(path: &str) -> bool {
        std::fs::symlink_metadata(path).is_ok_and(|m| m.is_dir())
    }

    pub fn profile() -> Result<(), ()> {
        let ok = exact("/sys/module/drbd/version", b"9.3.4\n")
            && exact("/sys/module/drbd/parameters/usermode_helper", b"disabled\n")
            && dir("/sys/module/drbd_transport_tcp")
            && dir("/sys/module/dm_thin_pool")
            && drbd_csi::genl::check_drbd_934_profile().is_ok();
        if ok { Ok(()) } else { Err(()) }
    }
}

#[path = "chubo_preflight/single.rs"]
mod single;

#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    use drbd_csi::poll::process::LvsRunner;
    let argv: Vec<std::ffi::OsString> = std::env::args_os().skip(1).take(8).collect();
    if single::selected(&argv) {
        let result = single::parse(argv).and_then(|s| {
            single::run(
                &s,
                &single::Roots::live(),
                live::profile,
                LvsRunner,
                live::Mono(std::time::Instant::now()),
            )
        });
        return match result {
            Ok(()) => {
                println!("{}", single::MATCHED);
                std::process::ExitCode::SUCCESS
            }
            Err(_) => {
                eprintln!("{}", check::REFUSED);
                std::process::ExitCode::FAILURE
            }
        };
    }
    let result = check::parse(argv).and_then(|args| {
        check::run(
            &args,
            live::profile,
            LvsRunner,
            live::Mono(std::time::Instant::now()),
        )
    });
    match result {
        Ok(()) => {
            println!("{}", check::MATCHED);
            std::process::ExitCode::SUCCESS
        }
        Err(_) => {
            eprintln!("{}", check::REFUSED);
            std::process::ExitCode::FAILURE
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn main() -> std::process::ExitCode {
    eprintln!("{}", check::REFUSED);
    std::process::ExitCode::FAILURE
}

#[cfg(test)]
mod tests {
    use super::check::{Refusal, parse, run};
    use drbd_csi::poll::{Clock, ReportBuf, RunError, Runner};
    use drbd_csi::pool::Millis;
    use std::cell::Cell;
    use std::collections::VecDeque;
    use std::ffi::OsString;

    const VU: &str = "aaaaaa-bbbb-cccc-dddd-eeee-ffff-gggggg";
    const PU: &str = "AAAAAA-BBBB-CCCC-DDDD-EEEE-FFFF-GGGGGG";
    const OTHER: &str = "hhhhhh-bbbb-cccc-dddd-eeee-ffff-gggggg";

    fn os(v: &[&str]) -> Vec<OsString> {
        v.iter().map(OsString::from).collect()
    }

    fn good() -> Vec<OsString> {
        os(&["vg0", VU, "pool", PU])
    }

    fn report(vg_uuid: &str, lv_uuid: &str, attr: &str) -> Vec<u8> {
        format!(
            r#"{{"report":[{{"lv":[{{"vg_name":"vg0","vg_uuid":"{vg_uuid}","lv_name":"pool","lv_uuid":"{lv_uuid}","lv_attr":"{attr}","lv_size":"1073741824","lv_metadata_size":"8388608","data_percent":"10.00","metadata_percent":"1.00"}}]}}]}}"#
        )
        .into_bytes()
    }

    struct Fake<'a> {
        out: Option<Result<Vec<u8>, RunError>>,
        calls: &'a Cell<usize>,
    }

    impl Runner for Fake<'_> {
        fn run(
            &mut self,
            argv: &[&str],
            env: &[(&str, &str)],
            stdout: &mut ReportBuf,
            timeout: Millis,
        ) -> Result<usize, RunError> {
            self.calls.set(self.calls.get() + 1);
            assert_eq!(argv.first(), Some(&"lvs"));
            assert_eq!(argv.last(), Some(&"vg0/pool"));
            assert_eq!(env, [("LC_ALL", "C")]);
            assert_eq!(timeout, 5_000);
            let out = self.out.take().expect("one run only")?;
            stdout[..out.len()].copy_from_slice(&out);
            Ok(out.len())
        }
    }

    struct T(VecDeque<Millis>);

    impl Clock for T {
        fn now(&mut self) -> Millis {
            self.0.pop_front().expect("time")
        }
    }

    /// Returns (result, profile calls, runner calls).
    fn go(
        profiles: &[bool],
        out: Result<Vec<u8>, RunError>,
        times: &[Millis],
    ) -> (Result<(), Refusal>, usize, usize) {
        let args = parse(good()).unwrap();
        let runs = Cell::new(0);
        let mut script: VecDeque<bool> = profiles.iter().copied().collect();
        let mut checks = 0;
        let r = run(
            &args,
            || {
                checks += 1;
                if script.pop_front().expect("profile scripted") {
                    Ok(())
                } else {
                    Err(())
                }
            },
            Fake {
                out: Some(out),
                calls: &runs,
            },
            T(times.iter().copied().collect()),
        );
        (r, checks, runs.get())
    }

    #[test]
    fn success_checks_profile_twice_and_polls_once() {
        let r = go(&[true, true], Ok(report(VU, PU, "twi-aotz--")), &[1, 2]);
        assert_eq!(r, (Ok(()), 2, 1));
        let r = go(&[true, true], Ok(report(VU, PU, "twi-a-tz--")), &[1, 2]);
        assert_eq!(r, (Ok(()), 2, 1));
    }

    #[test]
    fn bad_args_refused_before_any_probe() {
        let cases = [
            os(&[]),
            os(&["vg0", VU, "pool"]),
            os(&["vg0", VU, "pool", PU, "extra"]),
            os(&["vg0", VU, "pool", VU]),
            os(&["vg0/x", VU, "pool", PU]),
            os(&["vg0", "not-a-uuid", "pool", PU]),
            os(&["", VU, "pool", PU]),
            os(&["vg0", VU, "-pool", PU]),
        ];
        for c in cases {
            assert_eq!(parse(c), Err(Refusal::Args));
        }
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt;
            let mut c = good();
            c[0] = OsString::from_vec(vec![b'v', 0xff]);
            assert_eq!(parse(c), Err(Refusal::Args));
        }
        assert!(parse(good()).is_ok());
    }

    #[test]
    fn profile_failure_skips_poll() {
        let r = go(&[false], Ok(report(VU, PU, "twi-aotz--")), &[]);
        assert_eq!(r, (Err(Refusal::Profile), 1, 0));
    }

    #[test]
    fn pool_mismatch_fails_without_second_profile() {
        let cases = [
            Ok(report(OTHER, PU, "twi-aotz--")),
            Ok(report(VU, OTHER, "twi-aotz--")),
            Ok(report(VU, PU, "twi---tz--")),
            Ok(report(VU, PU, "Vwi-aotz--")),
            Ok(b"{}".to_vec()),
            Ok(Vec::new()),
            Err(RunError::NonZero),
            Err(RunError::Timeout),
            Err(RunError::Spawn),
        ];
        for out in cases {
            assert_eq!(go(&[true], out, &[1, 2]), (Err(Refusal::Pool), 1, 1));
        }
    }

    #[test]
    fn slow_poll_times_out() {
        let r = go(&[true], Ok(report(VU, PU, "twi-aotz--")), &[0, 5_001]);
        assert_eq!(r, (Err(Refusal::Pool), 1, 1));
    }

    #[test]
    fn profile_drift_after_poll_fails() {
        let r = go(&[true, false], Ok(report(VU, PU, "twi-aotz--")), &[1, 2]);
        assert_eq!(r, (Err(Refusal::Drift), 2, 1));
    }

    #[test]
    fn reboot_mismatch_fails_on_rerun() {
        let first = go(&[true, true], Ok(report(VU, PU, "twi-aotz--")), &[1, 2]);
        assert_eq!(first, (Ok(()), 2, 1));
        // After reboot a same-named pool with another UUID must not match.
        let after = go(&[true], Ok(report(VU, OTHER, "twi-aotz--")), &[1, 2]);
        assert_eq!(after, (Err(Refusal::Pool), 1, 1));
        // A reboot that loads another module profile fails first.
        let after = go(&[false], Ok(report(VU, PU, "twi-aotz--")), &[]);
        assert_eq!(after, (Err(Refusal::Profile), 1, 0));
    }

    #[cfg(unix)]
    mod graph {
        use super::*;
        use std::os::unix::fs::symlink;

        use crate::single::{self, Refusal as R2, Roots};
        use std::path::PathBuf;
        use std::sync::atomic::{AtomicUsize, Ordering};

        const BOOT: &str = "0123abcd-0000-4000-8000-00000000beef";
        const BOOT2: &str = "0123abcd-0000-4000-8000-00000000cafe";

        struct Fx(PathBuf);

        impl Drop for Fx {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }

        impl Fx {
            fn new() -> Self {
                static N: AtomicUsize = AtomicUsize::new(0);
                let p = std::env::temp_dir().join(format!(
                    "chubo-preflight-{}-{}",
                    std::process::id(),
                    N.fetch_add(1, Ordering::Relaxed)
                ));
                std::fs::create_dir(&p).expect("exclusive new test directory");
                std::fs::create_dir_all(p.join("block")).unwrap();
                Fx(p)
            }
            fn file(&self, rel: &str, body: &str) {
                let p = self.0.join(rel);
                std::fs::create_dir_all(p.parent().unwrap()).unwrap();
                std::fs::write(p, body).unwrap();
            }
            fn dir(&self, rel: &str) {
                let path = self.0.join(rel);
                if let Some((_, name)) = rel.rsplit_once("/slaves/") {
                    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                    symlink(self.0.join("block").join(name), path).unwrap();
                } else {
                    std::fs::create_dir_all(path).unwrap();
                }
            }
            fn rm(&self, rel: &str) {
                let p = self.0.join(rel);
                if !p.is_symlink() && p.is_dir() {
                    std::fs::remove_dir_all(p).unwrap();
                } else {
                    std::fs::remove_file(p).unwrap();
                }
            }
            fn roots(&self) -> Roots {
                Roots {
                    boot_id: self.0.join("boot_id"),
                    sys_block: self.0.join("block"),
                }
            }
        }

        fn tpool_uuid() -> String {
            format!("LVM-{}{}-tpool", VU.replace('-', ""), PU.replace('-', ""))
        }

        /// Pool dm-3 over tmeta dm-1 and tdata dm-2, both directly on sdb (8:16).
        fn healthy() -> Fx {
            let f = Fx::new();
            f.file("boot_id", &format!("{BOOT}\n"));
            f.file("block/dm-3/dm/uuid", &format!("{}\n", tpool_uuid()));
            f.file("block/dm-3/dev", "253:3\n");
            f.dir("block/dm-3/slaves/dm-1");
            f.dir("block/dm-3/slaves/dm-2");
            for (n, part) in [("dm-1", "tmeta"), ("dm-2", "tdata")] {
                f.file(
                    &format!("block/{n}/dm/uuid"),
                    &format!("{}_{part}\n", tpool_uuid()),
                );
                f.file(&format!("block/{n}/dev"), &format!("253:{}\n", &n[3..]));
                f.dir(&format!("block/{n}/slaves/sdb"));
            }
            f.file("block/sdb/dev", "8:16\n");
            f.dir("block/sdb/slaves");
            f.file("block/sdc/dev", "8:32\n");
            f.dir("block/sdc/slaves");
            f
        }

        fn v2args(boot: &str, dev: &str) -> Vec<OsString> {
            os(&["vg0", VU, "pool", PU, "--single-pv", boot, dev])
        }

        /// Returns (result, profile calls, runner calls). `mutate` runs at the
        /// second profile check, after the poll.
        fn go2(
            f: &Fx,
            profiles: &[bool],
            out: Result<Vec<u8>, RunError>,
            mutate: Option<fn(&Fx)>,
        ) -> (Result<(), R2>, usize, usize) {
            let s = single::parse(v2args(BOOT, "8:16")).unwrap();
            let runs = Cell::new(0);
            let mut script: VecDeque<bool> = profiles.iter().copied().collect();
            let mut checks = 0;
            let r = single::run(
                &s,
                &f.roots(),
                || {
                    checks += 1;
                    if checks == 2
                        && let Some(m) = mutate
                    {
                        m(f);
                    }
                    if script.pop_front().expect("profile scripted") {
                        Ok(())
                    } else {
                        Err(())
                    }
                },
                Fake {
                    out: Some(out),
                    calls: &runs,
                },
                T(VecDeque::from(vec![1, 2])),
            );
            (r, checks, runs.get())
        }

        fn ok_pool() -> Result<Vec<u8>, RunError> {
            Ok(report(VU, PU, "twi-aotz--"))
        }

        #[test]
        fn v2_success_brackets_v1_run() {
            let f = healthy();
            assert_eq!(go2(&f, &[true, true], ok_pool(), None), (Ok(()), 2, 1));
        }

        #[test]
        fn v2_bad_args_refused_and_v1_unchanged() {
            let bad = [
                v2args("0123ABCD-0000-4000-8000-00000000beef", "8:16"),
                v2args("00000000-0000-0000-0000-000000000000", "8:16"),
                v2args("0123abcd00004000800000000000beef", "8:16"),
                v2args("{0123abcd-0000-4000-8000-00000000beef}", "8:16"),
                v2args(BOOT, "0:16"),
                v2args(BOOT, "08:16"),
                v2args(BOOT, "8:016"),
                v2args(BOOT, "8:16:1"),
                v2args(BOOT, "8:4294967296"),
                v2args(BOOT, "+8:16"),
                v2args(BOOT, "8:"),
                v2args(BOOT, "sdb"),
                os(&["vg0", VU, "pool", PU, "--single-pv", BOOT]),
                os(&["vg0", VU, "pool", PU, "--single", BOOT, "8:16"]),
                os(&["vg0", VU, "pool", VU, "--single-pv", BOOT, "8:16"]),
                os(&["vg0/x", VU, "pool", PU, "--single-pv", BOOT, "8:16"]),
            ];
            for c in bad {
                assert_eq!(single::parse(c), Err(R2::Args));
            }
            let mut extra = v2args(BOOT, "8:16");
            extra.push(OsString::from("x"));
            assert_eq!(single::parse(extra), Err(R2::Args));
            assert!(single::parse(v2args(BOOT, "8:0")).is_ok());
            assert!(single::parse(v2args(BOOT, "259:4294967295")).is_ok());
            // v1 never accepts the v2 form, and v2 never accepts the v1 form.
            assert_eq!(parse(v2args(BOOT, "8:16")), Err(Refusal::Args));
            assert_eq!(single::parse(good()), Err(R2::Args));
            assert!(!single::selected(&good()));
            assert!(single::selected(&v2args(BOOT, "8:16")));
        }

        #[test]
        fn v2_graph_mismatch_refuses_before_lvs() {
            let cases: &[fn(&Fx)] = &[
                // Stale boot approval and malformed boot identity.
                |f| f.file("boot_id", &format!("{BOOT2}\n")),
                |f| f.file("boot_id", BOOT),
                |f| f.rm("boot_id"),
                // Absent, foreign and ambiguous pool leaf.
                |f| f.rm("block/dm-3"),
                |f| f.file("block/dm-3/dm/uuid", "LVM-foreign-tpool\n"),
                |f| f.rm("block/dm-3/dm/uuid"),
                |f| {
                    f.file("block/dm-4/dm/uuid", &format!("{}\n", tpool_uuid()));
                    f.file("block/dm-4/dev", "253:4\n");
                },
                // Wrong number or kind of pool slaves.
                |f| f.rm("block/dm-3/slaves/dm-2"),
                |f| f.dir("block/dm-3/slaves/dm-5"),
                |f| {
                    f.rm("block/dm-3/slaves/dm-2");
                    f.dir("block/dm-3/slaves/sdb");
                },
                |f| f.rm("block/dm-3/slaves"),
                // Swapped or split backing.
                |f| {
                    f.rm("block/dm-2/slaves/sdb");
                    f.dir("block/dm-2/slaves/sdc");
                },
                |f| f.dir("block/dm-2/slaves/sdc"),
                |f| f.rm("block/dm-2/slaves/sdb"),
                |f| {
                    let edge = "block/dm-1/slaves/sdb";
                    f.rm(edge);
                    symlink(f.0.join("block/sdc"), f.0.join(edge)).unwrap();
                },
                |f| {
                    let edge = "block/dm-3/slaves/dm-1";
                    f.rm(edge);
                    symlink(f.0.join("block/missing"), f.0.join(edge)).unwrap();
                },
                // No eligible disk: wrong number, partition, stacked, absent.
                |f| f.file("block/sdb/dev", "8:32\n"),
                |f| f.file("block/sdb/dev", "8:16"),
                |f| f.file("block/sdb/partition", "1\n"),
                |f| f.dir("block/sdb/slaves/md0"),
                |f| f.rm("block/sdb"),
                |f| f.rm("block/sdb/slaves"),
                // Intermediate DM disk leaf.
                |f| {
                    for n in ["dm-1", "dm-2"] {
                        f.rm(&format!("block/{n}/slaves/sdb"));
                        f.dir(&format!("block/{n}/slaves/dm-7"));
                    }
                    f.file("block/dm-7/dm/uuid", "CRYPT-x\n");
                    f.file("block/dm-7/dev", "8:16\n");
                    f.dir("block/dm-7/slaves");
                },
                // Malformed or unreadable entries.
                |f| f.dir("block/bad name"),
                |f| f.file("block/dm-1/dev", &format!("{}\n", "9".repeat(300))),
                |f| f.file("block/dm-1/dev", "garbage\n"),
                |f| f.file("block/dm-1/dev", "253:2\n"),
                |f| f.file("block/dm-3/dev", "8:16\n"),
                |f| f.rm("block/dm-1/dev"),
                |f| f.rm("block"),
            ];
            for (i, m) in cases.iter().enumerate() {
                let f = healthy();
                m(&f);
                assert_eq!(
                    go2(&f, &[true, true], ok_pool(), None),
                    (Err(R2::Graph), 0, 0),
                    "case {i}"
                );
            }
        }

        #[test]
        fn v2_graph_drift_and_reboot_refuse_after_run() {
            let cases: &[fn(&Fx)] = &[
                |f| f.file("boot_id", &format!("{BOOT2}\n")),
                |f| f.file("block/dm-1/dev", "253:9\n"),
                |f| f.file("block/dm-3/dev", "253:30\n"),
                |f| {
                    f.rm("block/dm-2");
                    f.file("block/dm-6/dm/uuid", "x\n");
                    f.file("block/dm-6/dev", "253:6\n");
                    f.dir("block/dm-6/slaves/sdb");
                    f.rm("block/dm-3/slaves/dm-2");
                    f.dir("block/dm-3/slaves/dm-6");
                },
                |f| f.rm("block/sdb"),
                |f| f.file("block/sdb/partition", "1\n"),
            ];
            for (i, m) in cases.iter().enumerate() {
                let f = healthy();
                assert_eq!(
                    go2(&f, &[true, true], ok_pool(), Some(*m)),
                    (Err(R2::Drift), 2, 1),
                    "case {i}"
                );
            }
            // A rerun after reboot with the old approval refuses before lvs.
            let f = healthy();
            assert_eq!(go2(&f, &[true, true], ok_pool(), None), (Ok(()), 2, 1));
            f.file("boot_id", &format!("{BOOT2}\n"));
            assert_eq!(
                go2(&f, &[true, true], ok_pool(), None),
                (Err(R2::Graph), 0, 0)
            );
        }

        #[test]
        fn v2_base_refusals_pass_through() {
            let f = healthy();
            let r = go2(&f, &[false], ok_pool(), None);
            assert_eq!(r, (Err(R2::Base(Refusal::Profile)), 1, 0));
            let r = go2(&f, &[true], Ok(report(VU, OTHER, "twi-aotz--")), None);
            assert_eq!(r, (Err(R2::Base(Refusal::Pool)), 1, 1));
            let r = go2(&f, &[true, false], ok_pool(), None);
            assert_eq!(r, (Err(R2::Base(Refusal::Drift)), 2, 1));
        }
    }
}
