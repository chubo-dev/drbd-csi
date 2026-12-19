//! In-memory pool reservations for unbound thin LV creates.
//!
//! [`CreateReservations`] owns one [`PoolMonitor`] for its lifetime and
//! binds each active admission to the full [`OpToken`] and the exact
//! unbound create plan: [`Intent`] (operation, full [`ReplicaKey`], name,
//! VG and pool UUID, size, token), the immutable [`LvSize`] and a separately
//! supplied nonzero worst-case thin metadata charge. Reservation IDs are
//! allocated internally, never reused and never exposed.
//!
//! # Caller obligations
//! - Use one owner per pool across all writers. Independent owners would
//!   each admit against the same free space. Start with a fresh monitor.
//! - Never reuse a creation token, even after release.
//! - Drive [`CreateReservations::tick`] from an independent timer at
//!   [`CreateReservations::next_due`], as for [`PoolMonitor`].
//! - Call [`CreateReservations::check_create`] under the volume lock
//!   immediately before every create effect. It only proposes; it is not
//!   live capacity authority, and reported estimates are not yet reconciled
//!   with usable capacity (see [`crate::lvs`]). Call
//!   [`CreateReservations::check_record`] likewise immediately before
//!   recording the binding of an LV an earlier create may have made.
//! - Nothing is released automatically, including on errors, refusals or
//!   timeouts. Drain earlier effects and reconcile the outcome. Keep the
//!   charge through resync until a fresh sample accounts for the allocation,
//!   or until work is abandoned and absence verified. Recording a sparse LV
//!   alone does not account for a full copy.
//!
//! State is in memory only. After a restart, block admission until outstanding
//! charges are reconstructed externally. The monitor enforces the
//! [`drbd_csi_core::MAX_VOLUMES`] limit. No history is kept.

use super::sizing::LvSize;
use super::{Binding, Decision, Intent, Observation, Op, OpToken, Reason, ReplicaKey, decide};
use crate::lvs::{PoolIdentity, valid_lv_name};
use crate::poll::monitor::{PoolMonitor, Tick};
use crate::poll::{Clock, Runner};
use crate::pool::{Demand, Millis, PoolObservation, Refusal, ReservationId};

/// Why an admission, check or release failed closed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReservationError {
    /// The intent is not an unbound create.
    NotUnboundCreate,
    /// The intent's VG or pool UUID is not the monitored pool.
    WrongPool,
    /// Invalid LV name.
    Invalid,
    /// The intent size differs from the supplied sizing.
    StaleSize,
    /// The metadata charge is zero.
    ZeroMeta,
    /// The token already holds an active admission.
    DuplicateToken,
    /// Reservation IDs are exhausted.
    Exhausted,
    /// No active admission for this token.
    Unknown,
    /// The intent, sizing or metadata differ from the admitted plan.
    PlanMismatch,
    /// Capacity refused admission or revalidation.
    Capacity(Refusal),
    /// The retry decision refused.
    Refused(Reason),
    /// The retry decision was something other than create.
    NotCreate,
    /// Users are present or unknown.
    UsersNotClear,
}

use ReservationError as E;

struct Plan {
    key: ReplicaKey,
    name: String,
    vg_uuid: String,
    pool_uuid: String,
    size: LvSize,
    meta: u64,
    token: OpToken,
}

impl Plan {
    fn matches(&self, i: &Intent<'_>, size: &LvSize, meta: u64) -> bool {
        i.op == Op::Create
            && i.binding == Binding::Unbound
            && i.key == self.key
            && i.name == self.name
            && i.vg_uuid == self.vg_uuid
            && i.pool_uuid == self.pool_uuid
            && i.size == self.size.lv_bytes()
            && i.token == self.token
            && *size == self.size
            && meta == self.meta
    }

    fn demand(&self) -> Demand {
        Demand {
            data: self.size.data_charge_bytes(),
            meta: self.meta,
        }
    }
}

struct Admission {
    id: ReservationId,
    plan: Plan,
}

/// Sole owner of one pool monitor's create reservations.
pub struct CreateReservations<'a, R, C> {
    monitor: PoolMonitor<'a, R, C>,
    next: Option<u64>,
    active: Vec<Admission>,
}

impl<'a, R: Runner, C: Clock> CreateReservations<'a, R, C> {
    /// Take ownership of `monitor`. It is never swapped or returned.
    pub fn new(monitor: PoolMonitor<'a, R, C>) -> Self {
        Self {
            monitor,
            next: Some(1),
            active: Vec::new(),
        }
    }

    /// Monitored pool identity.
    pub fn identity(&self) -> PoolIdentity<'a> {
        self.monitor.identity()
    }

    /// See [`PoolMonitor::tick`].
    pub fn tick(&mut self) -> Tick {
        self.monitor.tick()
    }

    /// See [`PoolMonitor::next_due`].
    pub fn next_due(&self) -> Option<Millis> {
        self.monitor.next_due()
    }

    /// See [`PoolMonitor::observation`].
    pub fn observation(&self) -> Option<PoolObservation> {
        self.monitor.observation()
    }

    /// Number of active admissions.
    pub fn active(&self) -> usize {
        self.active.len()
    }

    fn find(&self, token: OpToken) -> Option<usize> {
        self.active.iter().position(|a| a.plan.token == token)
    }

    /// Admit the exact unbound create plan against current capacity.
    pub fn admit(
        &mut self,
        intent: &Intent<'_>,
        size: &LvSize,
        meta: u64,
    ) -> Result<(), ReservationError> {
        if intent.op != Op::Create || intent.binding != Binding::Unbound {
            return Err(E::NotUnboundCreate);
        }
        let pool = self.monitor.identity();
        if intent.vg_uuid != pool.vg_uuid || intent.pool_uuid != pool.lv_uuid {
            return Err(E::WrongPool);
        }
        if !valid_lv_name(intent.name) {
            return Err(E::Invalid);
        }
        size.check_intent(intent.size).map_err(|_| E::StaleSize)?;
        if meta == 0 {
            return Err(E::ZeroMeta);
        }
        if self.find(intent.token).is_some() {
            return Err(E::DuplicateToken);
        }
        // Burn the ID before admission so it is never reused.
        let raw = self.next.ok_or(E::Exhausted)?;
        self.next = raw.checked_add(1);
        let id = ReservationId(raw);
        let plan = Plan {
            key: intent.key,
            name: intent.name.to_owned(),
            vg_uuid: intent.vg_uuid.to_owned(),
            pool_uuid: intent.pool_uuid.to_owned(),
            size: *size,
            meta,
            token: intent.token,
        };
        self.monitor.admit(id, plan.demand()).map_err(E::Capacity)?;
        self.active.push(Admission { id, plan });
        Ok(())
    }

    /// Recheck immediately before a create effect. Requires the same plan,
    /// a [`Decision::Create`] for the current intent and request with the
    /// held reservation, clear users and revalidated capacity. Any
    /// reservation claimed in `obs` is ignored. Never releases.
    pub fn check_create<'b>(
        &mut self,
        intent: &Intent<'b>,
        request: &Intent<'_>,
        obs: &Observation<'b>,
        size: &LvSize,
        meta: u64,
    ) -> Result<(), ReservationError> {
        let (decision, id, demand) = self.recheck(intent, request, obs, size, meta)?;
        match decision {
            Decision::Create => {}
            Decision::Refuse(r) => return Err(E::Refused(r)),
            _ => return Err(E::NotCreate),
        }
        self.monitor.revalidate(id, demand).map_err(E::Capacity)
    }

    /// Recheck immediately before recording the binding of an LV that an
    /// earlier create may have made. Takes the same inputs and performs the
    /// same plan, user and capacity checks as
    /// [`CreateReservations::check_create`], but requires
    /// [`Decision::Record`] and returns the candidate LV UUID from `obs`.
    /// Any other decision reports [`ReservationError::NotCreate`] or
    /// [`ReservationError::Refused`]. Any reservation claimed in `obs` is
    /// ignored; only a held admission counts. Never releases.
    ///
    /// The held charge is the full create demand even when part of it is
    /// already allocated and visible in the sample, so the pool is
    /// conservatively double counted until the caller reconciles it.
    pub fn check_record<'b>(
        &mut self,
        intent: &Intent<'b>,
        request: &Intent<'_>,
        obs: &Observation<'b>,
        size: &LvSize,
        meta: u64,
    ) -> Result<&'b str, ReservationError> {
        let (decision, id, demand) = self.recheck(intent, request, obs, size, meta)?;
        let uuid = match decision {
            Decision::Record(u) => u,
            Decision::Refuse(r) => return Err(E::Refused(r)),
            _ => return Err(E::NotCreate),
        };
        self.monitor.revalidate(id, demand).map_err(E::Capacity)?;
        Ok(uuid)
    }

    /// Shared plan, user and decision checks for an active admission. The
    /// caller must still revalidate capacity.
    fn recheck<'b>(
        &self,
        intent: &Intent<'b>,
        request: &Intent<'_>,
        obs: &Observation<'b>,
        size: &LvSize,
        meta: u64,
    ) -> Result<(Decision<'b>, ReservationId, Demand), ReservationError> {
        let i = self.find(intent.token).ok_or(E::Unknown)?;
        let a = &self.active[i];
        if !a.plan.matches(intent, size, meta) {
            return Err(E::PlanMismatch);
        }
        let (id, demand) = (a.id, a.plan.demand());
        if !obs.users.clear() {
            return Err(E::UsersNotClear);
        }
        let held = Observation {
            reservation: Some(intent.token),
            ..*obs
        };
        Ok((decide(intent, request, &held), id, demand))
    }

    /// Revalidate only the capacity held for the exact active plan. This
    /// grants no permission to modify any device and makes no retry
    /// decision; it neither inspects users nor consumes the admission.
    /// Never releases.
    pub fn revalidate_capacity(
        &mut self,
        intent: &Intent<'_>,
        size: &LvSize,
        meta: u64,
    ) -> Result<(), ReservationError> {
        let i = self.find(intent.token).ok_or(E::Unknown)?;
        let a = &self.active[i];
        if !a.plan.matches(intent, size, meta) {
            return Err(E::PlanMismatch);
        }
        let (id, demand) = (a.id, a.plan.demand());
        self.monitor.revalidate(id, demand).map_err(E::Capacity)
    }

    /// Release the exact plan after draining and reconciling. A repeated
    /// release reports [`ReservationError::Unknown`].
    pub fn release(
        &mut self,
        intent: &Intent<'_>,
        size: &LvSize,
        meta: u64,
    ) -> Result<(), ReservationError> {
        let i = self.find(intent.token).ok_or(E::Unknown)?;
        if !self.active[i].plan.matches(intent, size, meta) {
            return Err(E::PlanMismatch);
        }
        let a = self.active.swap_remove(i);
        // The monitor held it since admission; it is never released elsewhere.
        let existed = self.monitor.release(a.id);
        debug_assert!(existed);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lv::sizing::lv_size;
    use crate::lv::{ObservedLv, Tag, Users};
    use crate::metadata::sizing::Profile;
    use crate::poll::{PoolPoller, ReportBuf, RunError};
    use crate::pool::PoolPolicy;
    use drbd_csi_core::{BootId, Generation, Incarnation, NodeId, VolumeId};
    use std::cell::{Cell, RefCell};
    use std::collections::VecDeque;
    use std::rc::Rc;

    const VG: &str = "aaaaaa-bbbb-cccc-dddd-eeee-ffff-gggggg";
    const POOL: &str = "AAAAAA-BBBB-CCCC-DDDD-EEEE-FFFF-GGGGGG";
    const OTHER: &str = "xxxxxx-bbbb-cccc-dddd-eeee-ffff-gggggg";
    const U: &str = "LLLLLL-BBBB-CCCC-DDDD-EEEE-FFFF-GGGGGG";
    const MIB: u64 = 1 << 20;
    const META: u64 = MIB;
    const POLICY: PoolPolicy = PoolPolicy {
        max_age: 2_000,
        data_reserve: 0,
        meta_reserve: 0,
    };
    const CLEAR: Users = Users {
        detached: Some(true),
        unmounted: Some(true),
        open: Some(0),
    };

    type Out = Rc<RefCell<VecDeque<Result<Vec<u8>, RunError>>>>;

    struct Fake(Out);

    impl Runner for Fake {
        fn run(
            &mut self,
            _: &[&str],
            _: &[(&str, &str)],
            stdout: &mut ReportBuf,
            _: Millis,
        ) -> Result<usize, RunError> {
            let out = self.0.borrow_mut().pop_front().expect("scripted")?;
            stdout[..out.len()].copy_from_slice(&out);
            Ok(out.len())
        }
    }

    struct Clk(Rc<Cell<Millis>>);

    impl Clock for Clk {
        fn now(&mut self) -> Millis {
            self.0.get()
        }
    }

    struct H {
        r: CreateReservations<'static, Fake, Clk>,
        time: Rc<Cell<Millis>>,
        out: Out,
    }

    impl H {
        fn new() -> Self {
            let time = Rc::new(Cell::new(0));
            let out = Out::default();
            let id = PoolIdentity {
                vg_name: "vg0",
                vg_uuid: VG,
                lv_name: "pool",
                lv_uuid: POOL,
            };
            let p = PoolPoller::new(id, Fake(out.clone()), Clk(time.clone()), 100).unwrap();
            let m = PoolMonitor::new(p, POLICY, 1_000).unwrap();
            let mut h = Self {
                r: CreateReservations::new(m),
                time,
                out,
            };
            assert!(matches!(
                h.poll(0, Ok(report("10.00"))),
                Tick::Polled(Ok(_))
            ));
            h
        }

        fn poll(&mut self, at: Millis, out: Result<Vec<u8>, RunError>) -> Tick {
            self.time.set(at);
            self.out.borrow_mut().push_back(out);
            let t = self.r.tick();
            assert!(self.out.borrow().is_empty());
            t
        }
    }

    fn report(data_percent: &str) -> Vec<u8> {
        serde_json::json!({"report": [{"lv": [{
            "vg_name": "vg0", "vg_uuid": VG, "lv_name": "pool", "lv_uuid": POOL,
            "lv_attr": "twi-aotz--", "lv_size": "1073741824", "lv_metadata_size": "8388608",
            "data_percent": data_percent, "metadata_percent": "1.00"
        }]}]})
        .to_string()
        .into_bytes()
    }

    fn size() -> LvSize {
        lv_size(
            Profile::Drbd934FlexInternalV09,
            128 * MIB + 4096,
            4 * MIB,
            64 * 1024,
        )
        .unwrap()
    }

    fn key() -> ReplicaKey {
        ReplicaKey {
            volume: VolumeId::new(1).unwrap(),
            incarnation: Incarnation(42),
            node: NodeId::new(2).unwrap(),
            generation: Generation::FIRST,
            boot: BootId(9),
        }
    }

    fn intent(token: u128) -> Intent<'static> {
        Intent {
            op: Op::Create,
            key: key(),
            vg_uuid: VG,
            pool_uuid: POOL,
            name: "pvc-1",
            size: size().lv_bytes(),
            token: OpToken(token),
            binding: Binding::Unbound,
        }
    }

    fn obs<'a>(rows: &'a [ObservedLv<'a>]) -> Observation<'a> {
        Observation {
            key: key(),
            settled: true,
            vg_uuid: VG,
            pool_uuid: POOL,
            inventory: Some(rows),
            reservation: None,
            users: CLEAR,
        }
    }

    fn check(h: &mut H, i: &Intent<'_>, o: &Observation<'_>) -> Result<(), E> {
        h.r.check_create(i, i, o, &size(), META)
    }

    const ALIAS: u128 = 1 + (1 << 96);

    #[test]
    fn full_token_never_aliases() {
        let mut h = H::new();
        assert_eq!(h.r.identity().lv_uuid, POOL);
        let (a, b) = (intent(1), intent(ALIAS));
        assert_eq!(h.r.admit(&a, &size(), META), Ok(()));
        assert_eq!(h.r.admit(&b, &size(), META), Ok(()));
        assert_eq!(h.r.admit(&a, &size(), META), Err(E::DuplicateToken));
        assert_eq!(h.r.active(), 2);
        assert_eq!(h.r.release(&b, &size(), META), Ok(()));
        assert_eq!(check(&mut h, &b, &obs(&[])), Err(E::Unknown));
        assert_eq!(check(&mut h, &a, &obs(&[])), Ok(()));
        assert_eq!(check(&mut h, &intent(1 << 96), &obs(&[])), Err(E::Unknown));
    }

    #[test]
    fn stale_key_or_boot_refused() {
        let mut h = H::new();
        let i = intent(1);
        h.r.admit(&i, &size(), META).unwrap();
        let mut moved = i;
        moved.key.boot = BootId(10);
        assert_eq!(check(&mut h, &moved, &obs(&[])), Err(E::PlanMismatch));
        let mut o = obs(&[]);
        o.key.generation = Generation::new(2).unwrap();
        assert_eq!(check(&mut h, &i, &o), Err(E::Refused(Reason::StaleRequest)));
        assert_eq!(
            h.r.check_create(&i, &moved, &obs(&[]), &size(), META),
            Err(E::Refused(Reason::StaleRequest))
        );
        assert_eq!(check(&mut h, &i, &obs(&[])), Ok(()));
    }

    #[test]
    fn wrong_pool_and_invalid_admissions_refused() {
        let mut h = H::new();
        let i = intent(1);
        for bad in [
            Intent {
                pool_uuid: OTHER,
                ..i
            },
            Intent {
                vg_uuid: OTHER,
                ..i
            },
        ] {
            assert_eq!(h.r.admit(&bad, &size(), META), Err(E::WrongPool));
        }
        for bad in [
            Intent {
                op: Op::Delete,
                ..i
            },
            Intent {
                binding: Binding::Bound(U),
                ..i
            },
        ] {
            assert_eq!(h.r.admit(&bad, &size(), META), Err(E::NotUnboundCreate));
        }
        assert_eq!(
            h.r.admit(&Intent { name: "-x", ..i }, &size(), META),
            Err(E::Invalid)
        );
        assert_eq!(
            h.r.admit(
                &Intent {
                    size: 128 * MIB,
                    ..i
                },
                &size(),
                META
            ),
            Err(E::StaleSize)
        );
        assert_eq!(h.r.admit(&i, &size(), 0), Err(E::ZeroMeta));
        assert_eq!(h.r.active(), 0);
        // A wrong-pool observation is refused even with a held reservation.
        h.r.admit(&i, &size(), META).unwrap();
        let o = Observation {
            pool_uuid: OTHER,
            ..obs(&[])
        };
        assert_eq!(check(&mut h, &i, &o), Err(E::Refused(Reason::WrongPool)));
    }

    #[test]
    fn altered_plan_with_equal_charge_refused() {
        let mut h = H::new();
        let i = intent(1);
        h.r.admit(&i, &size(), META).unwrap();
        let alt = lv_size(
            Profile::Drbd934FlexInternalV09,
            132 * MIB,
            4 * MIB,
            64 * 1024,
        )
        .unwrap();
        assert_eq!(alt.lv_bytes(), size().lv_bytes());
        assert_eq!(alt.data_charge_bytes(), size().data_charge_bytes());
        assert_ne!(alt, size());
        let o = obs(&[]);
        assert_eq!(
            h.r.check_create(&i, &i, &o, &alt, META),
            Err(E::PlanMismatch)
        );
        assert_eq!(
            h.r.check_create(&i, &i, &o, &size(), META + 1),
            Err(E::PlanMismatch)
        );
        let renamed = Intent { name: "pvc-2", ..i };
        assert_eq!(check(&mut h, &renamed, &o), Err(E::PlanMismatch));
        assert_eq!(h.r.release(&i, &alt, META), Err(E::PlanMismatch));
        assert_eq!(h.r.active(), 1);
    }

    #[test]
    fn users_claims_and_inventory_checked() {
        let mut h = H::new();
        let i = intent(1);
        h.r.admit(&i, &size(), META).unwrap();
        let mut o = obs(&[]);
        o.users.open = Some(1);
        assert_eq!(check(&mut h, &i, &o), Err(E::UsersNotClear));
        o.users = Users::default();
        assert_eq!(check(&mut h, &i, &o), Err(E::UsersNotClear));
        // Caller reservation claims are ignored.
        for claim in [None, Some(OpToken(2)), Some(OpToken(1))] {
            let o = Observation {
                reservation: claim,
                ..obs(&[])
            };
            assert_eq!(check(&mut h, &i, &o), Ok(()));
        }
        let o = Observation {
            settled: false,
            ..obs(&[])
        };
        assert_eq!(check(&mut h, &i, &o), Err(E::Refused(Reason::Unsettled)));
        let o = Observation {
            inventory: None,
            ..obs(&[])
        };
        assert_eq!(check(&mut h, &i, &o), Err(E::Refused(Reason::Unknown)));
        let rows = [ObservedLv {
            name: "pvc-1",
            uuid: U,
            vg_uuid: VG,
            pool_uuid: Some(POOL),
            size: size().lv_bytes(),
            tag: Some(Tag {
                token: OpToken(1),
                incarnation: Incarnation(42),
            }),
        }];
        assert_eq!(check(&mut h, &i, &obs(&rows)), Err(E::NotCreate));
        // A token not admitted here gets no reservation from claims.
        let other = intent(3);
        let o = Observation {
            reservation: Some(OpToken(3)),
            ..obs(&[])
        };
        assert_eq!(check(&mut h, &other, &o), Err(E::Unknown));
    }

    #[test]
    fn failed_poll_keeps_reservation_without_capacity() {
        let mut h = H::new();
        let i = intent(1);
        h.r.admit(&i, &size(), META).unwrap();
        assert_eq!(h.r.next_due(), Some(1_000));
        let t = h.poll(1_000, Err(RunError::NonZero));
        assert!(matches!(t, Tick::Polled(Err(_))));
        assert_eq!(h.r.observation(), None);
        assert_eq!(h.r.next_due(), Some(2_000));
        assert_eq!(
            check(&mut h, &i, &obs(&[])),
            Err(E::Capacity(Refusal::Missing))
        );
        assert_eq!(h.r.admit(&i, &size(), META), Err(E::DuplicateToken));
        assert_eq!(h.r.active(), 1);
        assert!(matches!(
            h.poll(2_000, Ok(report("10.00"))),
            Tick::Polled(Ok(_))
        ));
        assert_eq!(check(&mut h, &i, &obs(&[])), Ok(()));
    }

    #[test]
    fn stale_or_consumed_capacity_refused() {
        let mut h = H::new();
        let i = intent(1);
        h.r.admit(&i, &size(), META).unwrap();
        h.time.set(2_001);
        assert_eq!(
            check(&mut h, &i, &obs(&[])),
            Err(E::Capacity(Refusal::Stale))
        );
        assert!(matches!(
            h.poll(2_001, Ok(report("97.00"))),
            Tick::Polled(Ok(_))
        ));
        assert!(matches!(check(&mut h, &i, &obs(&[])), Err(E::Capacity(_))));
        assert_eq!(h.r.active(), 1);
        // Failed admissions burn no token slot.
        assert!(matches!(
            h.r.admit(&intent(2), &size(), META),
            Err(E::Capacity(_))
        ));
        assert_eq!(h.r.active(), 1);
    }

    #[test]
    fn revalidate_capacity_is_exact_and_capacity_only() {
        let mut h = H::new();
        let i = intent(1);
        assert_eq!(h.r.revalidate_capacity(&i, &size(), META), Err(E::Unknown));
        h.r.admit(&i, &size(), META).unwrap();
        assert_eq!(h.r.revalidate_capacity(&i, &size(), META), Ok(()));
        // Plan mismatches: meta, boot, name, token and equal-charge sizing.
        assert_eq!(
            h.r.revalidate_capacity(&i, &size(), META + 1),
            Err(E::PlanMismatch)
        );
        let mut moved = i;
        moved.key.boot = BootId(10);
        assert_eq!(
            h.r.revalidate_capacity(&moved, &size(), META),
            Err(E::PlanMismatch)
        );
        let renamed = Intent { name: "pvc-2", ..i };
        assert_eq!(
            h.r.revalidate_capacity(&renamed, &size(), META),
            Err(E::PlanMismatch)
        );
        assert_eq!(
            h.r.revalidate_capacity(&intent(ALIAS), &size(), META),
            Err(E::Unknown)
        );
        let alt = lv_size(
            Profile::Drbd934FlexInternalV09,
            132 * MIB,
            4 * MIB,
            64 * 1024,
        )
        .unwrap();
        assert_eq!(
            h.r.revalidate_capacity(&i, &alt, META),
            Err(E::PlanMismatch)
        );
        // Stale, failed and pressured samples refuse; nothing is released.
        h.time.set(2_001);
        assert_eq!(
            h.r.revalidate_capacity(&i, &size(), META),
            Err(E::Capacity(Refusal::Stale))
        );
        assert!(matches!(
            h.poll(2_001, Err(RunError::NonZero)),
            Tick::Polled(Err(_))
        ));
        assert_eq!(
            h.r.revalidate_capacity(&i, &size(), META),
            Err(E::Capacity(Refusal::Missing))
        );
        assert!(matches!(
            h.poll(3_001, Ok(report("97.00"))),
            Tick::Polled(Ok(_))
        ));
        assert!(matches!(
            h.r.revalidate_capacity(&i, &size(), META),
            Err(E::Capacity(_))
        ));
        assert_eq!(h.r.active(), 1);
        assert!(matches!(
            h.poll(4_001, Ok(report("10.00"))),
            Tick::Polled(Ok(_))
        ));
        assert_eq!(h.r.revalidate_capacity(&i, &size(), META), Ok(()));
        // Released plans are unknown.
        h.r.release(&i, &size(), META).unwrap();
        assert_eq!(h.r.revalidate_capacity(&i, &size(), META), Err(E::Unknown));
        assert_eq!(h.r.active(), 0);
    }

    fn row(token: u128) -> [ObservedLv<'static>; 1] {
        [ObservedLv {
            name: "pvc-1",
            uuid: U,
            vg_uuid: VG,
            pool_uuid: Some(POOL),
            size: size().lv_bytes(),
            tag: Some(Tag {
                token: OpToken(token),
                incarnation: Incarnation(42),
            }),
        }]
    }

    fn record<'b>(h: &mut H, i: &Intent<'b>, o: &Observation<'b>) -> Result<&'b str, E> {
        h.r.check_record(i, i, o, &size(), META)
    }

    #[test]
    fn record_requires_held_admission_and_record_decision() {
        let mut h = H::new();
        let i = intent(1);
        let rows = row(1);
        // Missing admission, even with a claimed reservation.
        let claimed = Observation {
            reservation: Some(OpToken(1)),
            ..obs(&rows)
        };
        assert_eq!(record(&mut h, &i, &claimed), Err(E::Unknown));
        h.r.admit(&i, &size(), META).unwrap();
        assert_eq!(record(&mut h, &i, &obs(&rows)), Ok(U));
        // Create (absent LV) is not a Record, and vice versa.
        assert_eq!(record(&mut h, &i, &obs(&[])), Err(E::NotCreate));
        assert_eq!(check(&mut h, &i, &obs(&rows)), Err(E::NotCreate));
        // A bound (Present) intent never matches the unbound plan.
        let bound = Intent {
            binding: Binding::Bound(U),
            ..i
        };
        assert_eq!(record(&mut h, &bound, &obs(&rows)), Err(E::PlanMismatch));
        // A foreign token tag is refused by the decision.
        assert!(matches!(
            record(&mut h, &i, &obs(&row(2))),
            Err(E::Refused(_) | E::NotCreate)
        ));
        assert_eq!(h.r.active(), 1);
    }

    #[test]
    fn record_checks_users_plan_and_capacity() {
        let mut h = H::new();
        let i = intent(1);
        let rows = row(1);
        h.r.admit(&i, &size(), META).unwrap();
        let mut o = obs(&rows);
        o.users.open = Some(1);
        assert_eq!(record(&mut h, &i, &o), Err(E::UsersNotClear));
        o.users = Users::default();
        assert_eq!(record(&mut h, &i, &o), Err(E::UsersNotClear));
        let o = obs(&rows);
        let mut moved = i;
        moved.key.boot = BootId(10);
        assert_eq!(record(&mut h, &moved, &o), Err(E::PlanMismatch));
        assert_eq!(
            h.r.check_record(&i, &i, &o, &size(), META + 1),
            Err(E::PlanMismatch)
        );
        assert_eq!(
            h.r.check_record(&i, &moved, &o, &size(), META),
            Err(E::Refused(Reason::StaleRequest))
        );
        // Stale sample.
        h.time.set(2_001);
        assert_eq!(record(&mut h, &i, &o), Err(E::Capacity(Refusal::Stale)));
        // Failed poll.
        assert!(matches!(
            h.poll(2_001, Err(RunError::NonZero)),
            Tick::Polled(Err(_))
        ));
        assert_eq!(record(&mut h, &i, &o), Err(E::Capacity(Refusal::Missing)));
        // Underfunded after a fresh sample.
        assert!(matches!(
            h.poll(3_001, Ok(report("97.00"))),
            Tick::Polled(Ok(_))
        ));
        assert!(matches!(record(&mut h, &i, &o), Err(E::Capacity(_))));
        // Restored capacity succeeds; nothing was released.
        assert!(matches!(
            h.poll(4_001, Ok(report("10.00"))),
            Tick::Polled(Ok(_))
        ));
        assert_eq!(record(&mut h, &i, &o), Ok(U));
        assert_eq!(h.r.active(), 1);
    }

    #[test]
    fn release_is_exact_and_once() {
        let mut h = H::new();
        let i = intent(1);
        h.r.admit(&i, &size(), META).unwrap();
        let mut moved = i;
        moved.key.boot = BootId(10);
        assert_eq!(h.r.release(&moved, &size(), META), Err(E::PlanMismatch));
        assert_eq!(h.r.release(&i, &size(), META), Ok(()));
        assert_eq!(h.r.release(&i, &size(), META), Err(E::Unknown));
        assert_eq!(check(&mut h, &i, &obs(&[])), Err(E::Unknown));
        assert_eq!(h.r.active(), 0);
    }
}
