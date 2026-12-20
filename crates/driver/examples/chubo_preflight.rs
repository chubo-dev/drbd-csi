//! Read-only Chubo host prerequisite check for one preprovisioned thin pool.
//!
//! `chubo_preflight VG VG_UUID POOL POOL_UUID` checks the DRBD 9.3.4 profile,
//! polls the exact pool `VG/POOL` once through the fixed `LvsRunner` and
//! checks the profile again. It prints one fixed line only when everything
//! matched. It reports matches only: it is not a readiness claim and it never
//! selects a disk, activates, initializes, authorizes or writes anything.
//! There are no environment inputs, retries or auto-repair. Any failure
//! prints one fixed redacted line and exits nonzero. Non-Linux always refuses.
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

#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    use drbd_csi::poll::process::LvsRunner;
    let result = check::parse(std::env::args_os().skip(1)).and_then(|args| {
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
}
