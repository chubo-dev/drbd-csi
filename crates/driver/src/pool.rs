//! Pure model of thin-pool capacity observation and creation/resync admission.
//!
//! Observations are periodic samples supplied by the caller with a monotonic
//! timestamp. No I/O happens here. Because a resync target was observed to
//! become fully allocated (lab/qemu/baseline.md), every admitted replica is
//! charged its full-copy data and metadata size until sparse resync is proven.

pub mod frame;
pub mod sample;
pub mod status;
pub mod table;

use std::collections::BTreeMap;

/// Monotonic caller-supplied time in milliseconds.
pub type Millis = u64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
/// Usage in bytes from a single identified thin pool.
pub struct PoolObservation {
    /// Monotonic sample time in milliseconds.
    pub observed_at: Millis,
    /// Total capacity of the data device.
    pub data_total: u64,
    /// Allocated data bytes, rounded up.
    pub data_used: u64,
    /// Total capacity of the metadata device.
    pub meta_total: u64,
    /// Allocated metadata bytes, rounded up.
    pub meta_used: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
/// Freshness and free-space bounds set by the caller.
pub struct PoolPolicy {
    /// Observations older than this are stale.
    pub max_age: Millis,
    /// Bytes of data that admission must always leave free.
    pub data_reserve: u64,
    /// Bytes of metadata that admission must always leave free.
    pub meta_reserve: u64,
}

/// Projected full-copy cost of a creation or resync target.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Demand {
    /// Full data budget in bytes.
    pub data: u64,
    /// Worst-case additional metadata budget in bytes.
    pub meta: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
/// Unique for each operation during this model lifetime.
pub struct ReservationId(pub u64);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
/// Reason a measurement or reservation is unusable.
pub enum Refusal {
    /// No usable observation.
    Missing,
    /// Sample expired or arrived out of order.
    Stale,
    /// Clock precedes sample.
    Future,
    /// Missing size or zero budget.
    Invalid,
    /// Conflicting reports for one timestamp.
    Ambiguous,
    /// Usage exceeds capacity.
    Overfull,
    /// Requested capacity cannot be represented.
    Overflow,
    /// Data reserve would be consumed.
    InsufficientData,
    /// Metadata reserve would be consumed.
    InsufficientMeta,
    /// This operation already holds capacity.
    DuplicateReservation,
    /// Per-node bound on concurrent operations reached.
    ReservationLimit,
    /// No reservation is held under this ID.
    UnknownReservation,
    /// The held reservation differs from the expected demand.
    ReservationMismatch,
}

#[derive(Debug, Default)]
/// One pool per model. Reconstruct outstanding charges before admitting after restart.
pub struct PoolModel {
    observation: Option<PoolObservation>,
    invalid_through: Option<Millis>,
    reservations: BTreeMap<ReservationId, Demand>,
}

impl PoolModel {
    /// Create an empty model.
    pub fn new() -> Self {
        Self::default()
    }

    /// Last accepted sample, without checking its age.
    pub fn observation(&self) -> Option<PoolObservation> {
        self.observation
    }

    /// Record a sample. Samples must be internally consistent and strictly
    /// newer than the current one; a conflicting sample at the same instant
    /// is ambiguous, an identical one is idempotent.
    pub fn observe(&mut self, now: Millis, obs: PoolObservation) -> Result<(), Refusal> {
        let outcome = self.accept(now, obs);
        if matches!(
            outcome,
            Err(Refusal::Ambiguous | Refusal::Overfull | Refusal::Invalid | Refusal::Future)
        ) {
            self.invalidate(now);
        }
        outcome
    }

    /// Invalidate a failed poll. Only a newer valid measurement can restore admission.
    pub fn invalidate(&mut self, now: Millis) {
        let last = self
            .observation
            .take()
            .map_or(now, |s| s.observed_at.max(now));
        self.invalid_through = Some(last.max(self.invalid_through.unwrap_or(0)));
    }

    fn accept(&mut self, now: Millis, obs: PoolObservation) -> Result<(), Refusal> {
        if obs.observed_at > now {
            return Err(Refusal::Future);
        }
        if self.invalid_through.is_some_and(|t| obs.observed_at <= t) {
            return Err(Refusal::Stale);
        }
        if obs.data_total == 0 || obs.meta_total == 0 {
            return Err(Refusal::Invalid);
        }
        if obs.data_used > obs.data_total || obs.meta_used > obs.meta_total {
            return Err(Refusal::Overfull);
        }
        if let Some(cur) = self.observation {
            if obs.observed_at < cur.observed_at {
                return Err(Refusal::Stale);
            }
            if obs.observed_at == cur.observed_at && obs != cur {
                return Err(Refusal::Ambiguous);
            }
        }
        self.observation = Some(obs);
        Ok(())
    }

    /// Current observation, refused if missing, stale or from the future.
    pub fn fresh(&self, now: Millis, policy: &PoolPolicy) -> Result<PoolObservation, Refusal> {
        let obs = self.observation.ok_or(Refusal::Missing)?;
        let age = now.checked_sub(obs.observed_at).ok_or(Refusal::Future)?;
        if age > policy.max_age {
            return Err(Refusal::Stale);
        }
        Ok(obs)
    }

    /// Drop the observation once it has expired so callers must re-sample.
    pub fn expire(&mut self, now: Millis, policy: &PoolPolicy) {
        if matches!(self.fresh(now, policy), Err(Refusal::Stale)) {
            self.invalidate(now);
        }
    }

    fn reserved(&self) -> Result<Demand, Refusal> {
        let mut sum = Demand { data: 0, meta: 0 };
        for d in self.reservations.values() {
            sum.data = sum.data.checked_add(d.data).ok_or(Refusal::Overflow)?;
            sum.meta = sum.meta.checked_add(d.meta).ok_or(Refusal::Overflow)?;
        }
        Ok(sum)
    }

    /// Admit a creation or resync target, charging its full-copy demand on
    /// top of observed usage, outstanding reservations and explicit reserves.
    pub fn admit(
        &mut self,
        now: Millis,
        policy: &PoolPolicy,
        id: ReservationId,
        demand: Demand,
    ) -> Result<(), Refusal> {
        if self.reservations.contains_key(&id) {
            return Err(Refusal::DuplicateReservation);
        }
        if self.reservations.len() >= drbd_csi_core::MAX_VOLUMES {
            return Err(Refusal::ReservationLimit);
        }
        if demand.data == 0 || demand.meta == 0 {
            return Err(Refusal::Invalid);
        }
        self.fits(now, policy, demand)?;
        self.reservations.insert(id, demand);
        Ok(())
    }

    /// Shared admission arithmetic: a fresh sample's usage, every held
    /// reservation, `extra` and the policy reserves must fit both totals.
    fn fits(&self, now: Millis, policy: &PoolPolicy, extra: Demand) -> Result<(), Refusal> {
        let obs = self.fresh(now, policy)?;
        let held = self.reserved()?;
        let need = |used: u64, held: u64, want: u64, reserve: u64| -> Option<u64> {
            used.checked_add(held)?
                .checked_add(want)?
                .checked_add(reserve)
        };
        let data = need(obs.data_used, held.data, extra.data, policy.data_reserve)
            .ok_or(Refusal::Overflow)?;
        let meta = need(obs.meta_used, held.meta, extra.meta, policy.meta_reserve)
            .ok_or(Refusal::Overflow)?;
        if data > obs.data_total {
            return Err(Refusal::InsufficientData);
        }
        if meta > obs.meta_total {
            return Err(Refusal::InsufficientMeta);
        }
        Ok(())
    }

    /// Recheck a held full-copy reservation immediately before a delayed
    /// create or resync. Never adds, changes, drops or re-admits a charge.
    ///
    /// The ID must be held with exactly `expected` data and metadata. A
    /// fresh sample must cover all held reservations and policy reserves
    /// after accounting for observed usage. This counts the expected charge
    /// once. Any portion already visible in usage is conservatively counted
    /// again.
    ///
    /// The caller must bind each unique ID to one operation on this pool
    /// and never reuse it. On refusal, stop and retain the charge until safe
    /// to release. Success only checks the model. Live capacity can change.
    pub fn revalidate(
        &self,
        now: Millis,
        policy: &PoolPolicy,
        id: ReservationId,
        expected: Demand,
    ) -> Result<(), Refusal> {
        let held = self
            .reservations
            .get(&id)
            .ok_or(Refusal::UnknownReservation)?;
        if *held != expected {
            return Err(Refusal::ReservationMismatch);
        }
        self.fits(now, policy, Demand { data: 0, meta: 0 })
    }

    /// Release a reservation once its allocation is reflected in observations
    /// or the operation is abandoned. Returns whether it existed.
    pub fn release(&mut self, id: ReservationId) -> bool {
        self.reservations.remove(&id).is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIB: u64 = 1 << 20;
    const POLICY: PoolPolicy = PoolPolicy {
        max_age: 1_000,
        data_reserve: 64 * MIB,
        meta_reserve: MIB,
    };

    fn obs(at: Millis) -> PoolObservation {
        PoolObservation {
            observed_at: at,
            data_total: 768 * MIB,
            data_used: MIB,
            meta_total: 8 * MIB,
            meta_used: MIB,
        }
    }

    fn model() -> PoolModel {
        let mut m = PoolModel::new();
        m.observe(100, obs(100)).unwrap();
        m
    }

    const FULL: Demand = Demand {
        data: 128 * MIB,
        meta: MIB,
    };

    #[test]
    fn missing_observation_refused() {
        let mut m = PoolModel::new();
        assert_eq!(
            m.admit(0, &POLICY, ReservationId(1), FULL),
            Err(Refusal::Missing)
        );
    }

    #[test]
    fn rejects_bad_observations() {
        let mut m = model();
        assert_eq!(model().observe(100, obs(101)), Err(Refusal::Future));
        assert_eq!(m.observe(100, obs(100)), Ok(()));
        assert_eq!(m.observe(200, obs(50)), Err(Refusal::Stale));
        let mut o = obs(100);
        o.data_used += 1;
        assert_eq!(m.observe(200, o), Err(Refusal::Ambiguous));
        assert_eq!(m.observe(200, obs(100)), Err(Refusal::Stale));
        o = obs(150);
        o.data_used = o.data_total + 1;
        assert_eq!(model().observe(200, o), Err(Refusal::Overfull));
        o = obs(150);
        o.meta_total = 0;
        o.meta_used = 0;
        assert_eq!(model().observe(200, o), Err(Refusal::Invalid));
        assert_eq!(m.observation(), None);
    }

    #[test]
    fn stale_and_future_admission_refused_and_expiry() {
        let mut m = model();
        assert_eq!(
            m.admit(1_101, &POLICY, ReservationId(1), FULL),
            Err(Refusal::Stale)
        );
        assert_eq!(
            m.admit(99, &POLICY, ReservationId(1), FULL),
            Err(Refusal::Future)
        );
        m.expire(1_100, &POLICY);
        assert!(m.observation().is_some());
        m.expire(1_101, &POLICY);
        assert_eq!(m.fresh(1_101, &POLICY), Err(Refusal::Missing));
    }

    #[test]
    fn concurrent_reservations_and_reserves_counted() {
        let mut m = model();
        // 768 - 1 used - 64 reserve = 703 MiB available: five 128 MiB copies fit.
        for i in 0..5 {
            m.admit(200, &POLICY, ReservationId(i), FULL).unwrap();
        }
        assert_eq!(
            m.admit(200, &POLICY, ReservationId(9), FULL),
            Err(Refusal::InsufficientData)
        );
        assert_eq!(
            m.admit(200, &POLICY, ReservationId(0), FULL),
            Err(Refusal::DuplicateReservation)
        );
        assert!(m.release(ReservationId(0)));
        assert!(!m.release(ReservationId(0)));
        m.admit(200, &POLICY, ReservationId(9), FULL).unwrap();
    }

    #[test]
    fn metadata_budget_enforced() {
        let mut m = model();
        let d = Demand {
            data: MIB,
            meta: 6 * MIB,
        };
        assert_eq!(m.admit(200, &POLICY, ReservationId(1), d), Ok(()));
        assert_eq!(
            m.admit(
                200,
                &POLICY,
                ReservationId(2),
                Demand { data: MIB, meta: 1 }
            ),
            Err(Refusal::InsufficientMeta)
        );
    }

    #[test]
    fn overflow_and_invalid_demand_refused() {
        let mut m = model();
        let huge = Demand {
            data: u64::MAX,
            meta: 1,
        };
        assert_eq!(
            m.admit(200, &POLICY, ReservationId(1), huge),
            Err(Refusal::Overflow)
        );
        let zero = Demand { data: 0, meta: 0 };
        assert_eq!(
            m.admit(200, &POLICY, ReservationId(2), zero),
            Err(Refusal::Invalid)
        );
    }

    #[test]
    fn ambiguous_sample_blocks_admission_until_newer_measurement() {
        let mut m = model();
        let other = PoolObservation {
            data_used: 700 * MIB,
            ..obs(100)
        };
        assert_eq!(m.observe(100, other), Err(Refusal::Ambiguous));
        assert!(m.admit(100, &POLICY, ReservationId(2), FULL).is_err());
        assert!(m.observe(101, obs(100)).is_err());
        m.observe(101, obs(101)).unwrap();
        m.admit(101, &POLICY, ReservationId(2), FULL).unwrap();
    }
    #[test]
    fn missing_metadata_budget_cannot_be_charged_as_zero() {
        assert_eq!(
            model().admit(100, &POLICY, ReservationId(1), Demand { data: 1, meta: 0 }),
            Err(Refusal::Invalid)
        );
    }

    #[test]
    fn failed_poll_keeps_charges_and_blocks_old_reports() {
        let mut m = model();
        m.admit(100, &POLICY, ReservationId(1), FULL).unwrap();
        m.invalidate(110);
        assert!(m.observe(120, obs(109)).is_err());
        assert_eq!(m.fresh(120, &POLICY), Err(Refusal::Missing));
        m.observe(120, obs(120)).unwrap();
        assert_eq!(m.reserved(), Ok(FULL));
        assert_eq!(
            m.admit(
                120,
                &POLICY,
                ReservationId(2),
                Demand {
                    data: 1,
                    meta: u64::MAX
                }
            ),
            Err(Refusal::Overflow)
        );
    }

    // 703 MiB data and 6 MiB metadata are available; A + B fill both exactly.
    const A: Demand = Demand {
        data: 351 * MIB,
        meta: 3 * MIB,
    };
    const B: Demand = Demand {
        data: 352 * MIB,
        meta: 3 * MIB,
    };

    fn full_model() -> PoolModel {
        let mut m = model();
        m.admit(100, &POLICY, ReservationId(1), A).unwrap();
        m.admit(100, &POLICY, ReservationId(2), B).unwrap();
        m
    }

    fn snapshot(m: &PoolModel) -> Vec<(ReservationId, Demand)> {
        m.reservations.iter().map(|(k, v)| (*k, *v)).collect()
    }

    #[test]
    fn revalidate_exact_fit_counts_each_charge_once() {
        let m = full_model();
        assert_eq!(m.revalidate(100, &POLICY, ReservationId(1), A), Ok(()));
        assert_eq!(m.revalidate(1_100, &POLICY, ReservationId(2), B), Ok(()));
        let mut m2 = full_model();
        assert_eq!(
            m2.admit(100, &POLICY, ReservationId(3), Demand { data: 1, meta: 1 }),
            Err(Refusal::InsufficientData)
        );
    }

    #[test]
    fn revalidate_refuses_growth_shrink_policy_and_overflow() {
        type Case = (fn(&mut PoolObservation), PoolPolicy, Refusal);
        let cases: [Case; 7] = [
            (|o| o.data_used += 1, POLICY, Refusal::InsufficientData),
            (|o| o.meta_used += 1, POLICY, Refusal::InsufficientMeta),
            (|o| o.data_total -= 1, POLICY, Refusal::InsufficientData),
            (|o| o.meta_total -= 1, POLICY, Refusal::InsufficientMeta),
            (
                |_| {},
                PoolPolicy {
                    meta_reserve: MIB + 1,
                    ..POLICY
                },
                Refusal::InsufficientMeta,
            ),
            (
                |_| {},
                PoolPolicy {
                    data_reserve: u64::MAX,
                    ..POLICY
                },
                Refusal::Overflow,
            ),
            (
                |o| {
                    o.data_total = u64::MAX;
                    o.data_used = u64::MAX - 1;
                },
                POLICY,
                Refusal::Overflow,
            ),
        ];
        for (change, policy, err) in cases {
            let mut m = full_model();
            let before = snapshot(&m);
            let mut o = obs(200);
            change(&mut o);
            m.observe(200, o).unwrap();
            assert_eq!(m.revalidate(200, &policy, ReservationId(1), A), Err(err));
            assert_eq!(snapshot(&m), before);
            // Recovery with a newer, unchanged sample.
            m.observe(300, obs(300)).unwrap();
            assert_eq!(m.revalidate(300, &POLICY, ReservationId(1), A), Ok(()));
            assert_eq!(snapshot(&m), before);
        }
    }

    #[test]
    fn revalidate_requires_exact_held_charge() {
        let mut m = full_model();
        let before = snapshot(&m);
        let r = |m: &PoolModel, id, d| m.revalidate(100, &POLICY, ReservationId(id), d);
        assert_eq!(r(&m, 9, A), Err(Refusal::UnknownReservation));
        assert_eq!(r(&m, 1, B), Err(Refusal::ReservationMismatch));
        let more = Demand {
            data: A.data,
            meta: A.meta + 1,
        };
        let less = Demand {
            data: A.data - 1,
            meta: A.meta,
        };
        assert_eq!(r(&m, 1, more), Err(Refusal::ReservationMismatch));
        assert_eq!(r(&m, 1, less), Err(Refusal::ReservationMismatch));
        assert_eq!(snapshot(&m), before);
        assert!(m.release(ReservationId(1)));
        assert_eq!(r(&m, 1, A), Err(Refusal::UnknownReservation));
        assert_eq!(r(&m, 2, B), Ok(()));
    }

    #[test]
    fn revalidate_requires_fresh_sample() {
        let mut m = full_model();
        let before = snapshot(&m);
        let r = |m: &PoolModel, now| m.revalidate(now, &POLICY, ReservationId(1), A);
        assert_eq!(r(&m, 1_101), Err(Refusal::Stale));
        assert_eq!(r(&m, 99), Err(Refusal::Future));
        m.invalidate(150);
        assert_eq!(r(&m, 150), Err(Refusal::Missing));
        assert!(m.observe(160, obs(150)).is_err());
        assert_eq!(r(&m, 160), Err(Refusal::Missing));
        assert_eq!(snapshot(&m), before);
        m.observe(160, obs(160)).unwrap();
        assert_eq!(r(&m, 160), Ok(()));
    }

    #[test]
    fn reservation_limit_is_bounded() {
        let mut m = model();
        let tiny = Demand { data: 1, meta: 1 };
        for id in 0..drbd_csi_core::MAX_VOLUMES as u64 {
            m.admit(100, &POLICY, ReservationId(id), tiny).unwrap();
        }
        assert_eq!(
            m.admit(100, &POLICY, ReservationId(999), tiny),
            Err(Refusal::ReservationLimit)
        );
    }
}
