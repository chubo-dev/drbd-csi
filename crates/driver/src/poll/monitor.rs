//! Periodic thin-pool monitoring, independent of provisioning.
//!
//! [`PoolMonitor`] owns one [`PoolPoller`] and a fixed [`PoolPolicy`]. It has
//! no timer of its own. An independent timer calls [`PoolMonitor::tick`] at
//! [`PoolMonitor::next_due`] and rearms from the updated deadline after
//! each tick, including errors. A missing deadline means monitoring stopped.
//!
//! With a monotonic clock, the timer follows these rules.
//! - The first tick polls immediately. Early ticks only check the clock.
//! - A due tick runs exactly one poll. The next due time is the poll
//!   completion plus the interval, whether the poll succeeded or failed.
//!   Missed ticks are skipped.
//! - If scheduling arithmetic overflows, the monitor halts permanently with
//!   capacity invalidated, even if the poll just succeeded.
//!
//! A tick or admission that observes the clock going backwards invalidates
//! capacity. When a tick detects rollback and the deadline has already
//! passed, the next interval starts at the last known monotonic time.
//!
//! Failures invalidate capacity but keep reservations. Choose
//! `policy.max_age` to cover the interval, poll timeout and timer jitter
//! if admission should remain available between healthy polls. Admission
//! refuses stale observations even if the timer stops. Before enabling
//! live admission, verify report parsing and usable capacity in a guest.

use super::{Clock, PollError, PoolPoller, Runner};
use crate::lvs::PoolIdentity;
use crate::pool::{Demand, Millis, PoolObservation, PoolPolicy, Refusal, ReservationId};

/// Construction error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MonitorError {
    /// The interval must be nonzero.
    ZeroInterval,
}

/// Outcome of one tick.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tick {
    /// No poll was due.
    Idle,
    /// Exactly one poll ran.
    Polled(Result<PoolObservation, PollError>),
    /// The clock went backwards before polling. Capacity was invalidated.
    Regressed,
    /// Scheduling overflowed. Capacity is invalid and monitoring has stopped.
    Halted,
}

/// Poll scheduler for one pool with a fixed admission policy.
pub struct PoolMonitor<'a, R, C> {
    poller: PoolPoller<'a, R, C>,
    policy: PoolPolicy,
    interval: Millis,
    /// Next due time, or `None` once halted.
    due: Option<Millis>,
}

impl<'a, R: Runner, C: Clock> PoolMonitor<'a, R, C> {
    /// Take ownership of `poller`. Rejects a zero `interval`.
    pub fn new(
        poller: PoolPoller<'a, R, C>,
        policy: PoolPolicy,
        interval: Millis,
    ) -> Result<Self, MonitorError> {
        if interval == 0 {
            return Err(MonitorError::ZeroInterval);
        }
        Ok(Self {
            poller,
            policy,
            interval,
            due: Some(0),
        })
    }

    /// Time at which the next tick will poll, or `None` if halted.
    pub fn next_due(&self) -> Option<Millis> {
        self.due
    }

    /// Pool identity bound by the owned poller.
    pub fn identity(&self) -> PoolIdentity<'a> {
        self.poller.identity()
    }

    /// Fixed admission policy.
    pub fn policy(&self) -> PoolPolicy {
        self.policy
    }

    /// Last accepted observation, without checking its age.
    pub fn observation(&self) -> Option<PoolObservation> {
        self.poller.observation()
    }

    /// Advance the schedule. Polls at most once.
    pub fn tick(&mut self) -> Tick {
        let p = &mut self.poller;
        let Some(due) = self.due else {
            return Tick::Halted;
        };
        let now = p.clock.now();
        let outcome = if now < p.last {
            p.model.invalidate(p.last);
            Tick::Regressed
        } else {
            p.last = now;
            if now < due {
                Tick::Idle
            } else {
                Tick::Polled(p.poll())
            }
        };
        // Admission may have advanced the clock past the timer deadline.
        // Even on rollback, rearming an overdue timer would cause a busy loop.
        if p.last < due {
            return outcome;
        }
        self.due = p.last.checked_add(self.interval);
        if self.due.is_none() {
            p.model.invalidate(p.last);
            return Tick::Halted;
        }
        outcome
    }

    /// Read the capacity clock to start a bounded sample. Rollback
    /// invalidates capacity at the last known time and refuses with
    /// [`Refusal::Future`]. Reservations are kept. This is a veto only.
    pub fn sample_start(&mut self) -> Result<Millis, Refusal> {
        self.poller.capacity_time()
    }

    /// Veto a sample started at `start` once it is older than
    /// `policy.max_age` (inclusive bound passes). Rollback relative to the
    /// last read or to `start` refuses with [`Refusal::Future`]; an aged
    /// sample refuses with [`Refusal::Stale`]. Either refusal invalidates
    /// capacity at the last known time and keeps reservations.
    pub fn check_sample_age(&mut self, start: Millis) -> Result<(), Refusal> {
        let now = self.poller.capacity_time()?;
        let p = &mut self.poller;
        let Some(age) = now.checked_sub(start) else {
            p.model.invalidate(p.last);
            return Err(Refusal::Future);
        };
        if age > self.policy.max_age {
            p.model.invalidate(p.last);
            return Err(Refusal::Stale);
        }
        Ok(())
    }

    /// Admit against the current observation under the fixed policy.
    pub fn admit(&mut self, id: ReservationId, demand: Demand) -> Result<(), Refusal> {
        self.poller.admit(&self.policy, id, demand)
    }

    /// Recheck a held reservation under the fixed policy without polling.
    /// See [`PoolPoller::revalidate`]; charges are never changed.
    pub fn revalidate(&mut self, id: ReservationId, expected: Demand) -> Result<(), Refusal> {
        self.poller.revalidate(&self.policy, id, expected)
    }

    /// Release a reservation. Returns whether it existed.
    pub fn release(&mut self, id: ReservationId) -> bool {
        self.poller.release(id)
    }
}

#[cfg(test)]
mod tests {
    use super::super::{ReportBuf, RunError};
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
        max_age: 2_000,
        data_reserve: 0,
        meta_reserve: 0,
    };
    const D: Demand = Demand {
        data: 1 << 20,
        meta: 1 << 10,
    };

    #[derive(Default)]
    struct Fake {
        out: VecDeque<Result<Vec<u8>, RunError>>,
        calls: usize,
    }

    impl Runner for Fake {
        fn run(
            &mut self,
            _: &[&str],
            _: &[(&str, &str)],
            stdout: &mut ReportBuf,
            _: Millis,
        ) -> Result<usize, RunError> {
            self.calls += 1;
            let out = self.out.pop_front().expect("scripted")?;
            stdout[..out.len()].copy_from_slice(&out);
            Ok(out.len())
        }
    }

    #[derive(Default)]
    struct T(VecDeque<Millis>);

    impl Clock for T {
        fn now(&mut self) -> Millis {
            self.0.pop_front().expect("time")
        }
    }

    type M = PoolMonitor<'static, Fake, T>;

    fn monitor(interval: Millis) -> Result<M, MonitorError> {
        let p = PoolPoller::new(ID, Fake::default(), T::default(), 100).unwrap();
        PoolMonitor::new(p, POLICY, interval)
    }

    fn report() -> Vec<u8> {
        serde_json::json!({"report": [{"lv": [{
            "vg_name": "vg0", "vg_uuid": VU, "lv_name": "pool", "lv_uuid": LU,
            "lv_attr": "twi-aotz--", "lv_size": "1073741824", "lv_metadata_size": "8388608",
            "data_percent": "10.00", "metadata_percent": "1.00"
        }]}]})
        .to_string()
        .into_bytes()
    }

    /// Tick with the given clock readings and optional scripted runner output.
    fn tick(m: &mut M, times: &[Millis], out: Option<Result<Vec<u8>, RunError>>) -> Tick {
        m.poller.clock.0.extend(times);
        m.poller.runner.out.extend(out);
        let t = m.tick();
        assert!(m.poller.clock.0.is_empty() && m.poller.runner.out.is_empty());
        t
    }

    fn admit(m: &mut M, at: Millis, id: u64) -> Result<(), Refusal> {
        m.poller.clock.0.push_back(at);
        m.admit(ReservationId(id), D)
    }

    fn polled_ok(t: Tick) -> PoolObservation {
        match t {
            Tick::Polled(Ok(o)) => o,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn zero_interval_rejected() {
        assert_eq!(monitor(0).err(), Some(MonitorError::ZeroInterval));
    }

    #[test]
    fn cadence_from_completion_and_missed_ticks_skipped() {
        let mut m = monitor(1_000).unwrap();
        assert_eq!(m.next_due(), Some(0));
        let o = polled_ok(tick(&mut m, &[0, 1, 50], Some(Ok(report()))));
        assert_eq!(o.observed_at, 1);
        assert_eq!(m.next_due(), Some(1_050));
        assert_eq!(tick(&mut m, &[1_049], None), Tick::Idle);
        assert_eq!(m.poller.runner.calls, 1);
        // Delayed completion moves the schedule.
        polled_ok(tick(&mut m, &[1_050, 1_060, 1_150], Some(Ok(report()))));
        assert_eq!(m.next_due(), Some(2_150));
        // Long gap: exactly one poll, no catch-up.
        polled_ok(tick(&mut m, &[9_000, 9_001, 9_002], Some(Ok(report()))));
        assert_eq!(m.poller.runner.calls, 3);
        assert_eq!(m.next_due(), Some(10_002));
        assert_eq!(tick(&mut m, &[9_500], None), Tick::Idle);
    }

    #[test]
    fn failure_reschedules_keeps_demand_and_recovers() {
        let mut m = monitor(1_000).unwrap();
        polled_ok(tick(&mut m, &[0, 1, 2], Some(Ok(report()))));
        assert_eq!(admit(&mut m, 3, 1), Ok(()));
        let t = tick(&mut m, &[1_002, 1_003, 1_004], Some(Err(RunError::NonZero)));
        assert_eq!(t, Tick::Polled(Err(PollError::Run(RunError::NonZero))));
        assert_eq!(m.observation(), None);
        assert_eq!(m.next_due(), Some(2_004));
        assert_eq!(admit(&mut m, 1_005, 2), Err(Refusal::Missing));
        // No retry before due.
        assert_eq!(tick(&mut m, &[1_500], None), Tick::Idle);
        polled_ok(tick(&mut m, &[2_004, 2_005, 2_006], Some(Ok(report()))));
        // Reservation held across the failure.
        assert_eq!(admit(&mut m, 2_007, 1), Err(Refusal::DuplicateReservation));
        assert_eq!(admit(&mut m, 2_008, 2), Ok(()));
        assert!(m.release(ReservationId(1)));
    }

    #[test]
    fn admission_goes_stale_without_ticks() {
        let mut m = monitor(1_000).unwrap();
        polled_ok(tick(&mut m, &[0, 1, 2], Some(Ok(report()))));
        assert_eq!(admit(&mut m, 2_002, 1), Err(Refusal::Stale));
        assert_eq!(m.poller.runner.calls, 1);
    }

    #[test]
    fn regression_on_early_tick_invalidates() {
        let mut m = monitor(1_000).unwrap();
        polled_ok(tick(&mut m, &[0, 10, 20], Some(Ok(report()))));
        assert_eq!(tick(&mut m, &[15], None), Tick::Regressed);
        assert_eq!(m.observation(), None);
        assert_eq!(m.poller.runner.calls, 1);
        assert_eq!(m.next_due(), Some(1_020));
        polled_ok(tick(&mut m, &[1_020, 1_021, 1_022], Some(Ok(report()))));
        assert_eq!(admit(&mut m, 1_023, 1), Ok(()));
    }

    #[test]
    fn rollback_after_overdue_admission_rearms_in_the_future() {
        let mut m = monitor(7).unwrap();
        polled_ok(tick(&mut m, &[0, 0, 0], Some(Ok(report()))));
        assert_eq!(admit(&mut m, 10, 1), Ok(()));
        assert_eq!(tick(&mut m, &[9], None), Tick::Regressed);
        assert_eq!(m.next_due(), Some(17));
        assert_eq!(admit(&mut m, 10, 2), Err(Refusal::Missing));
        assert_eq!(tick(&mut m, &[16], None), Tick::Idle);
        polled_ok(tick(&mut m, &[17, 17, 18], Some(Ok(report()))));
        assert_eq!(admit(&mut m, 18, 1), Err(Refusal::DuplicateReservation));
        assert_eq!(m.poller.runner.calls, 2);
    }

    fn revalidate(m: &mut M, at: Millis, id: u64) -> Result<(), Refusal> {
        m.poller.clock.0.push_back(at);
        m.revalidate(ReservationId(id), D)
    }

    #[test]
    fn revalidate_uses_fixed_policy_without_polling() {
        let mut m = monitor(1_000).unwrap();
        polled_ok(tick(&mut m, &[0, 1, 2], Some(Ok(report()))));
        assert_eq!(admit(&mut m, 3, 1), Ok(()));
        assert_eq!(revalidate(&mut m, 4, 1), Ok(()));
        assert_eq!(revalidate(&mut m, 5, 2), Err(Refusal::UnknownReservation));
        assert_eq!(revalidate(&mut m, 2_002, 1), Err(Refusal::Stale));
        assert_eq!(revalidate(&mut m, 10, 1), Err(Refusal::Future));
        assert_eq!(m.observation(), None);
        assert_eq!(m.poller.runner.calls, 1);
        polled_ok(tick(&mut m, &[2_003, 2_004, 2_005], Some(Ok(report()))));
        assert_eq!(revalidate(&mut m, 2_006, 1), Ok(()));
        assert_eq!(admit(&mut m, 2_007, 1), Err(Refusal::DuplicateReservation));
    }

    #[test]
    fn revalidate_refused_after_halt() {
        let mut m = monitor(Millis::MAX - 10).unwrap();
        polled_ok(tick(&mut m, &[0, 1, 2], Some(Ok(report()))));
        assert_eq!(admit(&mut m, 3, 1), Ok(()));
        assert_eq!(revalidate(&mut m, 4, 1), Ok(()));
        let t = [Millis::MAX - 8, Millis::MAX - 7, Millis::MAX - 6];
        assert_eq!(tick(&mut m, &t, Some(Ok(report()))), Tick::Halted);
        assert_eq!(
            revalidate(&mut m, Millis::MAX - 5, 1),
            Err(Refusal::Missing)
        );
        assert_eq!(
            admit(&mut m, Millis::MAX - 4, 1),
            Err(Refusal::DuplicateReservation)
        );
        assert_eq!(m.poller.runner.calls, 2);
    }

    fn start(m: &mut M, at: Millis) -> Result<Millis, Refusal> {
        m.poller.clock.0.push_back(at);
        m.sample_start()
    }

    fn age(m: &mut M, at: Millis, s: Millis) -> Result<(), Refusal> {
        m.poller.clock.0.push_back(at);
        m.check_sample_age(s)
    }

    #[test]
    fn sample_age_inclusive_and_stale_invalidates_keeping_reservations() {
        let mut m = monitor(1_000).unwrap();
        polled_ok(tick(&mut m, &[0, 1, 2], Some(Ok(report()))));
        assert_eq!(admit(&mut m, 3, 1), Ok(()));
        let s = start(&mut m, 10).unwrap();
        assert_eq!(s, 10);
        assert_eq!(age(&mut m, 2_010, s), Ok(()));
        assert!(m.observation().is_some());
        assert_eq!(age(&mut m, 2_011, s), Err(Refusal::Stale));
        assert_eq!(m.observation(), None);
        assert_eq!(m.poller.runner.calls, 1);
        polled_ok(tick(&mut m, &[2_012, 2_013, 2_014], Some(Ok(report()))));
        assert_eq!(admit(&mut m, 2_015, 1), Err(Refusal::DuplicateReservation));
    }

    #[test]
    fn sample_split_delay_is_cumulative() {
        let mut m = monitor(1_000).unwrap();
        polled_ok(tick(&mut m, &[0, 1, 2], Some(Ok(report()))));
        let s = start(&mut m, 2).unwrap();
        assert_eq!(age(&mut m, 1_502, s), Ok(()));
        assert_eq!(age(&mut m, 2_003, s), Err(Refusal::Stale));
        assert_eq!(m.observation(), None);
    }

    #[test]
    fn sample_rollback_invalidates_keeping_reservations() {
        let mut m = monitor(1_000).unwrap();
        polled_ok(tick(&mut m, &[0, 10, 20], Some(Ok(report()))));
        assert_eq!(admit(&mut m, 30, 1), Ok(()));
        assert_eq!(start(&mut m, 25), Err(Refusal::Future));
        assert_eq!(m.observation(), None);
        polled_ok(tick(&mut m, &[1_030, 1_031, 1_032], Some(Ok(report()))));
        // Start ahead of the clock read: checked subtraction refuses.
        assert_eq!(age(&mut m, 1_040, 1_050), Err(Refusal::Future));
        assert_eq!(m.observation(), None);
        assert_eq!(m.poller.last, 1_040);
        polled_ok(tick(&mut m, &[2_040, 2_041, 2_042], Some(Ok(report()))));
        assert_eq!(admit(&mut m, 2_043, 1), Err(Refusal::DuplicateReservation));
    }

    #[test]
    fn schedule_overflow_halts_permanently() {
        let mut m = monitor(Millis::MAX - 10).unwrap();
        assert_eq!(admit(&mut m, 0, 9), Err(Refusal::Missing));
        assert_eq!(tick(&mut m, &[0, 20, 30], Some(Ok(report()))), Tick::Halted);
        assert_eq!(m.next_due(), None);
        assert_eq!(m.observation(), None);
        assert_eq!(tick(&mut m, &[], None), Tick::Halted);
        assert_eq!(admit(&mut m, 40, 1), Err(Refusal::Missing));
        assert_eq!(m.poller.runner.calls, 1);
    }
}
