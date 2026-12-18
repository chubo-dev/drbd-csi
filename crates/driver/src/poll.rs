//! Synchronous, single-flight poll adapter for one thin pool.
//!
//! [`PoolPoller`] binds one validated [`PoolIdentity`] to one owned
//! [`PoolModel`] for its lifetime. Polling takes `&mut self`, so at most one
//! poll runs at a time. The caller supplies the monotonic clock and runner.
//! Only the Linux process adapter spawns a command.
//!
//! Any failed poll, including a stale or invalid observation, invalidates the
//! previous capacity through the failed poll. Reservations are kept. Report
//! estimates are conservative but not yet reconciled with usable capacity
//! (see [`crate::lvs`]); do not use them for live admission until usable
//! capacity is verified.

#[cfg(any(target_os = "linux", all(test, unix)))]
pub mod process;

pub mod inventory;
pub mod monitor;

use crate::lvs::{self, LvsError, MAX_REPORT_BYTES, PoolIdentity};
use crate::pool::{Demand, Millis, PoolModel, PoolObservation, PoolPolicy, Refusal, ReservationId};

/// Fixed stdout storage. One byte past the limit detects overflow.
pub type ReportBuf = [u8; MAX_REPORT_BYTES + 1];

/// Columns requested from `lvs`, matching the parser in [`crate::lvs`].
const COLUMNS: &str = "vg_name,vg_uuid,lv_name,lv_uuid,lv_attr,lv_size,lv_metadata_size,data_percent,metadata_percent";

/// Environment applied to the command.
const ENV: [(&str, &str); 1] = [("LC_ALL", "C")];

fn argv(target: &str) -> [&str; 9] {
    [
        "lvs",
        "--reportformat",
        "json",
        "--units",
        "b",
        "--nosuffix",
        "-o",
        COLUMNS,
        target,
    ]
}

/// Sanitized runner failure. Carries no output or OS detail.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RunError {
    /// The invocation was refused or the process could not be started.
    Spawn,
    /// The deadline expired before successful collection and exit.
    Timeout,
    /// The process exited unsuccessfully or was terminated by a signal.
    NonZero,
    /// Output could not be collected completely.
    Incomplete,
}

/// Executes one command without a shell.
///
/// Resolve the fixed program in a trusted location, pass the remaining
/// arguments separately and use the supplied locale in an isolated LVM
/// environment. Discard stderr or drain it with bounded storage. Do not
/// inherit arbitrary configuration, log raw output or retry a failed run.
pub trait Runner {
    /// Write stdout from offset zero. Return its exact length only on EOF
    /// and successful exit. If the buffer fills, stop collection and reject
    /// the report or return the full buffer length to signal overflow.
    /// Bound execution and collection by `timeout` milliseconds. On timeout
    /// or overflow, ensure the child is terminated and reaped.
    fn run(
        &mut self,
        argv: &[&str],
        env: &[(&str, &str)],
        stdout: &mut ReportBuf,
        timeout: Millis,
    ) -> Result<usize, RunError>;
}

/// Monotonic millisecond clock.
pub trait Clock {
    /// Read milliseconds from the same monotonic origin for every call.
    fn now(&mut self) -> Millis;
}

/// Reason a poll failed. Carries no input content.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PollError {
    /// Runner failure.
    Run(RunError),
    /// Completion took longer than the timeout, even if it succeeded.
    Timeout,
    /// The clock went backwards.
    ClockRegression,
    /// Report could not be accepted.
    Report(LvsError),
    /// Model refused the observation.
    Model(Refusal),
}

/// One pool identity bound to its owned model, runner and clock.
pub struct PoolPoller<'a, R, C> {
    identity: PoolIdentity<'a>,
    target: String,
    model: PoolModel,
    runner: R,
    clock: C,
    timeout: Millis,
    last: Millis,
    buf: Box<ReportBuf>,
}

impl<'a, R: Runner, C: Clock> PoolPoller<'a, R, C> {
    /// Bind a validated identity to a fresh model. `timeout` bounds each poll.
    pub fn new(
        identity: PoolIdentity<'a>,
        runner: R,
        clock: C,
        timeout: Millis,
    ) -> Result<Self, LvsError> {
        identity.validate()?;
        Ok(Self {
            target: format!("{}/{}", identity.vg_name, identity.lv_name),
            identity,
            model: PoolModel::new(),
            runner,
            clock,
            timeout,
            last: 0,
            buf: Box::new([0; MAX_REPORT_BYTES + 1]),
        })
    }

    /// Bound identity.
    pub fn identity(&self) -> PoolIdentity<'a> {
        self.identity
    }

    /// Last accepted observation, without checking its age.
    pub fn observation(&self) -> Option<PoolObservation> {
        self.model.observation()
    }

    /// Run one poll. The sample is timestamped at execution start. On any
    /// failure the previous observation is invalidated; reservations remain.
    pub fn poll(&mut self) -> Result<PoolObservation, PollError> {
        let start = self.clock.now();
        let result = self.poll_from(start);
        if result.is_err() {
            self.model.invalidate(self.last);
        }
        result
    }

    fn poll_from(&mut self, start: Millis) -> Result<PoolObservation, PollError> {
        if start < self.last {
            return Err(PollError::ClockRegression);
        }
        self.last = start;
        // A short write with an overstated length must never reuse old JSON.
        self.buf.fill(0);
        let ran = self
            .runner
            .run(&argv(&self.target), &ENV, &mut self.buf, self.timeout);
        let end = self.clock.now();
        if end < start {
            return Err(PollError::ClockRegression);
        }
        self.last = end;
        let n = ran.map_err(PollError::Run)?;
        if end - start > self.timeout {
            return Err(PollError::Timeout);
        }
        let raw = self
            .buf
            .get(..n)
            .ok_or(PollError::Run(RunError::Incomplete))?;
        let obs = lvs::parse(raw, &self.identity, start).map_err(PollError::Report)?;
        self.model.observe(end, obs).map_err(PollError::Model)?;
        Ok(obs)
    }

    fn capacity_time(&mut self) -> Result<Millis, Refusal> {
        let now = self.clock.now();
        if now < self.last {
            self.model.invalidate(self.last);
            return Err(Refusal::Future);
        }
        self.last = now;
        Ok(now)
    }

    /// Admit a reservation against the current observation.
    pub fn admit(
        &mut self,
        policy: &PoolPolicy,
        id: ReservationId,
        demand: Demand,
    ) -> Result<(), Refusal> {
        let now = self.capacity_time()?;
        self.model.admit(now, policy, id, demand)
    }

    /// Recheck a held reservation before a delayed create or resync, without
    /// polling. Clock rollback is handled as in [`Self::admit`]. Charges are
    /// never changed; see [`PoolModel::revalidate`] for the fail-closed scope.
    pub fn revalidate(
        &mut self,
        policy: &PoolPolicy,
        id: ReservationId,
        expected: Demand,
    ) -> Result<(), Refusal> {
        let now = self.capacity_time()?;
        self.model.revalidate(now, policy, id, expected)
    }

    /// Release only after observing the allocation or abandoning the work.
    /// Returns whether the reservation existed.
    pub fn release(&mut self, id: ReservationId) -> bool {
        self.model.release(id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    const VU: &str = "aaaaaa-bbbb-cccc-dddd-eeee-ffff-gggggg";
    const LU: &str = "AAAAAA-BBBB-CCCC-DDDD-EEEE-FFFF-GGGGGG";
    const ID: PoolIdentity<'static> = PoolIdentity {
        vg_name: "vg0",
        vg_uuid: VU,
        lv_name: "pool",
        lv_uuid: LU,
    };
    const POLICY: PoolPolicy = PoolPolicy {
        max_age: 1_000,
        data_reserve: 0,
        meta_reserve: 0,
    };
    const DEMAND: Demand = Demand {
        data: 1 << 20,
        meta: 1 << 10,
    };

    #[derive(Default)]
    struct FakeRunner {
        output: Option<Result<Vec<u8>, RunError>>,
        reported_len: Option<usize>,
        calls: usize,
    }

    impl Runner for FakeRunner {
        fn run(
            &mut self,
            argv: &[&str],
            env: &[(&str, &str)],
            stdout: &mut ReportBuf,
            timeout: Millis,
        ) -> Result<usize, RunError> {
            self.calls += 1;
            assert_eq!(
                argv,
                [
                    "lvs",
                    "--reportformat",
                    "json",
                    "--units",
                    "b",
                    "--nosuffix",
                    "-o",
                    "vg_name,vg_uuid,lv_name,lv_uuid,lv_attr,lv_size,lv_metadata_size,data_percent,metadata_percent",
                    "vg0/pool"
                ]
            );
            assert_eq!(env, [("LC_ALL", "C")]);
            assert_eq!(timeout, 100);
            let out = self.output.take().expect("scripted")?;
            let n = out.len().min(stdout.len());
            stdout[..n].copy_from_slice(&out[..n]);
            Ok(self.reported_len.take().unwrap_or(n))
        }
    }

    #[derive(Default)]
    struct FakeClock(VecDeque<Millis>);

    impl Clock for FakeClock {
        fn now(&mut self) -> Millis {
            self.0.pop_front().expect("time")
        }
    }

    struct Harness {
        p: PoolPoller<'static, FakeRunner, FakeClock>,
    }

    impl Harness {
        fn new() -> Self {
            let p = PoolPoller::new(ID, FakeRunner::default(), FakeClock::default(), 100).unwrap();
            Self { p }
        }

        fn poll(
            &mut self,
            out: Result<Vec<u8>, RunError>,
            t: [Millis; 2],
        ) -> Result<PoolObservation, PollError> {
            self.p.runner.output = Some(out);
            self.p.clock.0.extend(t);
            self.p.poll()
        }

        fn admit(&mut self, at: Millis, id: u64) -> Result<(), Refusal> {
            self.p.clock.0.push_back(at);
            self.p.admit(&POLICY, ReservationId(id), DEMAND)
        }
    }

    fn report(lv_uuid: &str) -> Vec<u8> {
        serde_json::json!({"report": [{"lv": [{
            "vg_name": "vg0", "vg_uuid": VU, "lv_name": "pool", "lv_uuid": lv_uuid,
            "lv_attr": "twi-aotz--", "lv_size": "1073741824", "lv_metadata_size": "8388608",
            "data_percent": "10.00", "metadata_percent": "1.00"
        }]}]})
        .to_string()
        .into_bytes()
    }

    #[test]
    fn short_write_cannot_replay_previous_report() {
        let mut h = Harness::new();
        let data = report(LU);
        let len = data.len();
        h.poll(Ok(data), [1, 2]).unwrap();
        h.p.runner.reported_len = Some(len);
        assert_eq!(
            h.poll(Ok(vec![b'{']), [3, 4]),
            Err(PollError::Report(LvsError::Malformed))
        );
        assert_eq!(h.p.observation(), None);
        h.p.runner.reported_len = Some(usize::MAX);
        assert_eq!(
            h.poll(Ok(report(LU)), [5, 6]),
            Err(PollError::Run(RunError::Incomplete))
        );
    }

    #[test]
    fn failed_poll_requires_a_strictly_newer_start() {
        let mut h = Harness::new();
        h.poll(Ok(report(LU)), [1, 2]).unwrap();
        assert_eq!(
            h.poll(Err(RunError::Incomplete), [3, 4]),
            Err(PollError::Run(RunError::Incomplete))
        );
        assert_eq!(
            h.poll(Ok(report(LU)), [4, 5]),
            Err(PollError::Model(Refusal::Stale))
        );
        assert_eq!(h.admit(5, 1), Err(Refusal::Missing));
        h.poll(Ok(report(LU)), [6, 7]).unwrap();
        assert_eq!(h.admit(1007, 1), Err(Refusal::Stale));
    }

    #[test]
    fn invalid_identity_rejected() {
        let bad = PoolIdentity {
            vg_name: "vg0/x",
            ..ID
        };
        assert!(matches!(
            PoolPoller::new(bad, FakeRunner::default(), FakeClock::default(), 1),
            Err(LvsError::InvalidExpected)
        ));
    }

    #[test]
    fn success_preserves_start_timestamp_and_admits() {
        let mut h = Harness::new();
        let o = h.poll(Ok(report(LU)), [10, 60]).unwrap();
        assert_eq!(o.observed_at, 10);
        assert_eq!(h.p.observation(), Some(o));
        assert_eq!(h.admit(70, 1), Ok(()));
        assert_eq!(h.admit(71, 1), Err(Refusal::DuplicateReservation));
        assert!(h.p.release(ReservationId(1)));
        assert!(!h.p.release(ReservationId(1)));
    }

    #[test]
    fn every_failure_after_success_invalidates() {
        let mut big = report(LU);
        big.resize(MAX_REPORT_BYTES + 1, b' ');
        let mut truncated = report(LU);
        truncated.truncate(truncated.len() / 2);
        let cases = [
            (Ok(big), [0, 1], PollError::Report(LvsError::TooLarge)),
            (
                Ok(truncated),
                [0, 1],
                PollError::Report(LvsError::Malformed),
            ),
            (
                Err(RunError::NonZero),
                [0, 1],
                PollError::Run(RunError::NonZero),
            ),
            (
                Err(RunError::Timeout),
                [0, 1],
                PollError::Run(RunError::Timeout),
            ),
            (
                Err(RunError::Spawn),
                [0, 1],
                PollError::Run(RunError::Spawn),
            ),
            (
                Err(RunError::Incomplete),
                [0, 1],
                PollError::Run(RunError::Incomplete),
            ),
            (Ok(report(LU)), [0, 101], PollError::Timeout),
            (
                Ok(report(VU)),
                [0, 1],
                PollError::Report(LvsError::IdentityMismatch),
            ),
        ];
        for (out, [a, b], err) in cases {
            let mut h = Harness::new();
            h.poll(Ok(report(LU)), [10, 20]).unwrap();
            h.admit(21, 1).unwrap();
            assert_eq!(h.poll(out, [30 + a, 30 + b]), Err(err));
            assert_eq!(h.p.observation(), None);
            assert_eq!(h.admit(140, 2), Err(Refusal::Missing));
            // Reservation kept.
            assert_eq!(h.admit(141, 1), Err(Refusal::DuplicateReservation));
            // A fresh poll restores admission.
            h.poll(Ok(report(LU)), [200, 210]).unwrap();
            assert_eq!(h.admit(211, 2), Ok(()));
        }
    }

    #[test]
    fn late_success_at_exact_bound_is_accepted() {
        let mut h = Harness::new();
        assert!(h.poll(Ok(report(LU)), [0, 100]).is_ok());
        assert_eq!(
            h.poll(Ok(report(LU)), [u64::MAX - 1, u64::MAX])
                .unwrap()
                .observed_at,
            u64::MAX - 1
        );
    }

    #[test]
    fn clock_rollback_invalidates_until_recovery() {
        let mut h = Harness::new();
        h.poll(Ok(report(LU)), [100, 110]).unwrap();
        // Regression during execution.
        assert_eq!(
            h.poll(Ok(report(LU)), [120, 90]),
            Err(PollError::ClockRegression)
        );
        assert_eq!(h.p.observation(), None);
        // Regression before execution: runner not invoked.
        let before = h.p.runner.calls;
        h.p.clock.0.push_back(50);
        assert_eq!(h.p.poll(), Err(PollError::ClockRegression));
        assert_eq!(h.p.runner.calls, before);
        // Recovery once the clock moves past the failed interval.
        h.poll(Ok(report(LU)), [130, 140]).unwrap();
        assert_eq!(h.admit(141, 1), Ok(()));
        // Regression at admission is refused and invalidates.
        assert_eq!(h.admit(100, 2), Err(Refusal::Future));
        assert_eq!(h.p.observation(), None);
    }

    #[test]
    fn revalidate_without_polling_and_rollback_invalidates() {
        let mut h = Harness::new();
        h.poll(Ok(report(LU)), [100, 110]).unwrap();
        h.admit(111, 1).unwrap();
        let calls = h.p.runner.calls;
        let rv = |h: &mut Harness, at: Millis, id: u64, d: Demand| {
            h.p.clock.0.push_back(at);
            h.p.revalidate(&POLICY, ReservationId(id), d)
        };
        assert_eq!(rv(&mut h, 112, 1, DEMAND), Ok(()));
        assert_eq!(rv(&mut h, 113, 2, DEMAND), Err(Refusal::UnknownReservation));
        let other = Demand {
            data: DEMAND.data + 1,
            ..DEMAND
        };
        assert_eq!(rv(&mut h, 114, 1, other), Err(Refusal::ReservationMismatch));
        assert_eq!(rv(&mut h, 1_101, 1, DEMAND), Err(Refusal::Stale));
        assert_eq!(rv(&mut h, 1_000, 1, DEMAND), Err(Refusal::Future));
        assert_eq!(h.p.observation(), None);
        assert_eq!(h.p.runner.calls, calls);
        // Failed poll keeps the charge; recovery restores revalidation.
        assert_eq!(
            h.poll(Err(RunError::NonZero), [1_200, 1_201]),
            Err(PollError::Run(RunError::NonZero))
        );
        assert_eq!(rv(&mut h, 1_202, 1, DEMAND), Err(Refusal::Missing));
        h.poll(Ok(report(LU)), [1_300, 1_301]).unwrap();
        assert_eq!(rv(&mut h, 1_302, 1, DEMAND), Ok(()));
        assert_eq!(h.admit(1_303, 1), Err(Refusal::DuplicateReservation));
    }
}
