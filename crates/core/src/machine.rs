//! Per-node volume state machine.

use crate::types::{
    ACK_TIMEOUT, Action, Command, CommandId, Decision, Desired, Disk, Event, Generation, Hold,
    Input, Lineage, Link, MAX_ATTEMPTS, MAX_RESYNC_SLOTS, MAX_VOLUMES, NodeId, Observed, Outcome,
    RETRY_BACKOFF, Reject, Role, Storage, Target, Tri, VolumeId,
};

type Slots = [Option<VolumeId>; MAX_RESYNC_SLOTS];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct InFlight {
    command: Command,
    deadline: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Next {
    Issue(Action),
    Hold(Hold),
    Converged,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct VolumeState {
    id: VolumeId,
    generation: Generation,
    boot: crate::BootId,
    last_seq: u64,
    barrier: Option<u64>,
    last_now: u64,
    in_flight: Option<InFlight>,
    incarnation: crate::Incarnation,
    last_action: Option<Action>,
    attempts: u8,
    not_before: u64,
    possibly_primary: bool,
    absent: bool,
}

/// Decision core for one node. Holds at most [`MAX_VOLUMES`] volumes and
/// [`MAX_RESYNC_SLOTS`] concurrent resyncs, with at most one command in
/// flight per volume.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Core {
    node: NodeId,
    volumes: [Option<VolumeState>; MAX_VOLUMES],
    resync: Slots,
    next_id: u64,
}

impl Core {
    /// Creates an empty core for `node`.
    #[must_use]
    pub const fn new(node: NodeId) -> Self {
        Self {
            node,
            next_id: 1,
            volumes: [None; MAX_VOLUMES],
            resync: [None; MAX_RESYNC_SLOTS],
        }
    }

    /// Applies one input to `volume`. Returns at most one command. On `Err`
    /// the core is unchanged.
    ///
    /// # Errors
    ///
    /// Returns a [`Reject`] for stale, foreign, inconsistent or unexpected
    /// input, or when no volume slot is free.
    pub fn step(&mut self, volume: VolumeId, input: &Input) -> Result<Decision, Reject> {
        if !input.desired.policy.is_valid() {
            return Err(Reject::InvalidPolicy);
        }
        if input.observed.up_to_date > input.desired.policy.diskful {
            return Err(Reject::InvalidObservation);
        }
        if input.desired.boot != input.observed.boot {
            return Err(Reject::ForeignBoot);
        }
        let index = match self.index(volume) {
            Some(i) => i,
            None => self
                .volumes
                .iter()
                .position(Option::is_none)
                .ok_or(Reject::VolumeCapacity)?,
        };
        let mut state = self.volumes[index].unwrap_or_else(|| VolumeState::new(volume, input));
        let mut resync = self.resync;
        if state.incarnation != input.desired.incarnation {
            return Err(Reject::ForeignIncarnation);
        }
        let decision = state.step(self.node, &mut resync, input, &mut self.next_id)?;
        self.volumes[index] = Some(state);
        self.resync = resync;
        Ok(decision)
    }

    /// The command awaiting acknowledgement for `volume`, if any.
    #[must_use]
    pub fn in_flight(&self, volume: VolumeId) -> Option<Command> {
        self.get(volume)
            .and_then(|v| v.in_flight)
            .map(|f| f.command)
    }

    /// True if an uncertain promote on `volume` has not yet been disproved by
    /// a fresh Secondary observation. Such a node counts as Primary.
    #[must_use]
    pub fn possibly_primary(&self, volume: VolumeId) -> bool {
        self.get(volume).is_some_and(|v| v.possibly_primary)
    }

    /// Drops a volume that converged to absent with nothing in flight.
    /// Returns false and keeps it otherwise.
    pub fn forget(&mut self, volume: VolumeId) -> bool {
        match self.index(volume) {
            Some(i) if self.volumes[i].is_some_and(|v| v.absent && v.in_flight.is_none()) => {
                self.volumes[i] = None;
                release(&mut self.resync, volume);
                true
            }
            _ => false,
        }
    }

    fn index(&self, volume: VolumeId) -> Option<usize> {
        self.volumes
            .iter()
            .position(|v| v.is_some_and(|v| v.id == volume))
    }

    fn get(&self, volume: VolumeId) -> Option<&VolumeState> {
        self.index(volume).and_then(|i| self.volumes[i].as_ref())
    }
}

fn release(slots: &mut Slots, id: VolumeId) {
    for slot in slots.iter_mut().filter(|s| **s == Some(id)) {
        *slot = None;
    }
}

fn acquire(slots: &mut Slots, id: VolumeId) -> bool {
    if slots.contains(&Some(id)) {
        return true;
    }
    match slots.iter_mut().find(|s| s.is_none()) {
        Some(slot) => {
            *slot = Some(id);
            true
        }
        None => false,
    }
}

impl VolumeState {
    fn new(id: VolumeId, input: &Input) -> Self {
        Self {
            id,
            generation: input.desired.generation,
            boot: input.observed.boot,
            last_seq: 0,
            barrier: None,
            last_now: input.now,
            in_flight: None,
            incarnation: input.desired.incarnation,
            last_action: None,
            attempts: 0,
            not_before: 0,
            possibly_primary: false,
            absent: false,
        }
    }

    fn step(
        &mut self,
        node: NodeId,
        slots: &mut Slots,
        input: &Input,
        counter: &mut u64,
    ) -> Result<Decision, Reject> {
        let (d, o, now) = (&input.desired, &input.observed, input.now);
        if d.generation < self.generation {
            return Err(Reject::StaleGeneration);
        }
        if now < self.last_now {
            return Err(Reject::TimeWentBackwards);
        }
        let new_boot = o.boot != self.boot;
        if !new_boot && o.seq < self.last_seq {
            return Err(Reject::StaleObservation);
        }
        if let Event::Completed { id, .. } = input.event {
            match self.in_flight {
                Some(f) if f.command.id == id && !new_boot => {}
                _ => return Err(Reject::UnexpectedAck),
            }
        }

        if !d.store.linearizable {
            return Ok(Decision::Hold(Hold::StoreNotLinearizable));
        }
        if o.after_store_revision != d.store.evidence_revision {
            return Ok(Decision::Hold(Hold::ObservationBeforeEvidence));
        }
        self.absent = false;
        self.generation = d.generation;
        self.last_now = now;
        self.last_seq = o.seq;
        if new_boot {
            // Commands from earlier boots are discarded and their effect is
            // unknown until a fresh observation.
            if let Some(f) = self.in_flight.take() {
                self.possibly_primary |= f.command.action == Action::Promote;
            }
            self.boot = o.boot;
            self.barrier = Some(o.seq);
        }

        match input.event {
            Event::Completed { outcome, .. } => {
                if let Some(f) = self.in_flight.take() {
                    self.settle(f.command.action, outcome, o.seq, now);
                }
            }
            Event::Tick => match self.in_flight {
                Some(f) if now >= f.deadline => {
                    self.in_flight = None;
                    self.settle(f.command.action, Outcome::Unknown, o.seq, now);
                }
                Some(_) => return Ok(Decision::Hold(Hold::InFlight)),
                None => {}
            },
        }

        if !o.commands_drained {
            return Ok(Decision::Hold(Hold::Barrier));
        }
        if let Some(b) = self.barrier {
            if o.seq <= b {
                return Ok(Decision::Hold(Hold::Barrier));
            }
            self.barrier = None;
        }
        if now < self.not_before {
            return Ok(Decision::Hold(Hold::Backoff));
        }
        if o.role == Role::Secondary {
            self.possibly_primary = false;
        }

        let next = self.plan(node, slots, d, o);
        self.absent = next == Next::Converged && d.target == Target::Absent;
        Ok(match next {
            Next::Issue(action) => self.issue(node, action, now, counter),
            Next::Hold(h) => Decision::Hold(h),
            Next::Converged => {
                self.last_action = None;
                self.attempts = 0;
                Decision::Converged
            }
        })
    }

    fn settle(&mut self, action: Action, outcome: Outcome, seq: u64, now: u64) {
        self.barrier = Some(seq);
        if outcome != Outcome::Refused && action == Action::Promote {
            self.possibly_primary = true;
        }
        if outcome != Outcome::Succeeded {
            let wait = RETRY_BACKOFF.saturating_mul(u64::from(self.attempts));
            self.not_before = now.saturating_add(wait);
        }
    }

    fn issue(&mut self, node: NodeId, action: Action, now: u64, counter: &mut u64) -> Decision {
        let attempts = if self.last_action == Some(action) {
            self.attempts.saturating_add(1)
        } else {
            1
        };
        if attempts > MAX_ATTEMPTS {
            return Decision::Hold(Hold::RetriesExhausted);
        }
        let Some(next_id) = counter.checked_add(1) else {
            return Decision::Hold(Hold::CommandIdsExhausted);
        };
        let command = Command {
            id: CommandId(*counter),
            incarnation: self.incarnation,
            volume: self.id,
            generation: self.generation,
            node,
            boot: self.boot,
            action,
        };
        *counter = next_id;
        self.last_action = Some(action);
        self.attempts = attempts;
        self.in_flight = Some(InFlight {
            command,
            deadline: now.saturating_add(ACK_TIMEOUT),
        });
        Decision::Issue(command)
    }

    fn plan(&self, node: NodeId, slots: &mut Slots, d: &Desired, o: &Observed) -> Next {
        if o.storage == Storage::Unknown || o.role == Role::Unknown {
            return Next::Hold(Hold::Unknown);
        }
        if o.storage == Storage::ProvenBlank
            && (o.incarnation != Some(d.incarnation)
                || d.generation != Generation::FIRST
                || !d.former_owners.is_empty())
        {
            return Next::Hold(Hold::Provenance);
        }
        match o.incarnation {
            None if o.storage != Storage::Absent => return Next::Hold(Hold::Unknown),
            Some(i) if i != d.incarnation => return Next::Hold(Hold::IncarnationMismatch),
            _ => {}
        }
        if o.storage == Storage::Absent
            && (o.disk != Disk::Detached
                || o.role != Role::Secondary
                || o.mounted != Tri::No
                || o.published != Tri::No)
        {
            return Next::Hold(Hold::Unknown);
        }
        let writer = d.target == Target::Present && d.owner == Some(node);
        let primary = match o.role {
            Role::Primary => Tri::Yes,
            Role::Secondary if !self.possibly_primary => Tri::No,
            _ => Tri::Unknown,
        };
        let keep = writer
            && primary == Tri::Yes
            && o.disk == Disk::Attached
            && o.storage == Storage::Initialized
            && o.link == Link::Connected
            && promote_guard(d, o).is_ok();

        // Stop publication first, then demote, whenever this node may not write.
        if !keep {
            if o.published == Tri::Yes || o.mounted == Tri::Yes {
                return Next::Issue(Action::Unpublish);
            }
            if o.published == Tri::Unknown || o.mounted == Tri::Unknown {
                return Next::Hold(Hold::Unknown);
            }
            if !writer || primary == Tri::Yes {
                match primary {
                    Tri::Yes => return Next::Issue(Action::Demote),
                    Tri::Unknown => return Next::Hold(Hold::Unknown),
                    Tri::No => {}
                }
            }
        }

        if d.target == Target::Absent {
            return match (o.storage, o.disk) {
                (Storage::Absent, _) => {
                    release(slots, self.id);
                    Next::Converged
                }
                (Storage::Unknown, _) | (_, Disk::Unknown) => Next::Hold(Hold::Unknown),
                (_, Disk::Attached) => Next::Issue(Action::Detach),
                // Reached only with unpublished, unmounted, Secondary and detached.
                (_, Disk::Detached) => Next::Issue(Action::Delete),
            };
        }

        match o.storage {
            Storage::Absent => return Next::Issue(Action::Create),
            Storage::Unknown => return Next::Hold(Hold::Unknown),
            Storage::ProvenBlank => {
                if o.disk != Disk::Detached {
                    return Next::Hold(Hold::Provenance);
                }
                return Next::Issue(Action::Initialize);
            }
            Storage::Initialized => {}
        }
        match o.disk {
            Disk::Detached => return Next::Issue(Action::Attach),
            Disk::Unknown => return Next::Hold(Hold::Unknown),
            Disk::Attached => {}
        }
        match o.link {
            Link::Disconnected if acquire(slots, self.id) => return Next::Issue(Action::Connect),
            Link::Disconnected => return Next::Hold(Hold::ResyncSlots),
            Link::Unknown => return Next::Hold(Hold::Unknown),
            Link::Connected => {}
        }
        if o.local_up_to_date && o.resync_pending == Tri::No {
            release(slots, self.id);
        }

        if !writer {
            return Next::Converged;
        }
        match primary {
            Tri::Unknown => Next::Hold(Hold::Unknown),
            Tri::No => match promote_guard(d, o) {
                Ok(()) => Next::Issue(Action::Promote),
                Err(h) => Next::Hold(h),
            },
            Tri::Yes if o.published == Tri::Yes && o.mounted == Tri::Yes => Next::Converged,
            Tri::Yes if o.published == Tri::Unknown || o.mounted == Tri::Unknown => {
                Next::Hold(Hold::Unknown)
            }
            Tri::Yes => Next::Issue(Action::Publish),
        }
    }
}

fn tri(value: Tri, missing: Hold) -> Result<(), Hold> {
    match value {
        Tri::Yes => Ok(()),
        Tri::No => Err(missing),
        Tri::Unknown => Err(Hold::Unknown),
    }
}

fn not(value: Tri, present: Hold) -> Result<(), Hold> {
    match value {
        Tri::No => Ok(()),
        Tri::Yes => Err(present),
        Tri::Unknown => Err(Hold::Unknown),
    }
}

/// Guards for keeping a Primary published: fresh store, quorum, single
/// primary and matching incarnation.
fn publish_guard(d: &Desired, o: &Observed) -> Result<(), Hold> {
    tri(o.quorum, Hold::NoQuorum)?;
    not(o.peer_primary, Hold::PeerPrimary)?;
    match o.incarnation {
        Some(i) if i == d.incarnation => Ok(()),
        Some(_) => Err(Hold::IncarnationMismatch),
        None => Err(Hold::Unknown),
    }
}

/// Publish guards plus release of every former owner and F1 to F4.
fn promote_guard(d: &Desired, o: &Observed) -> Result<(), Hold> {
    publish_guard(d, o)?;
    if (d.generation == Generation::FIRST) != d.former_owners.is_empty() {
        return Err(Hold::PriorWriterUnreleased);
    }
    let released = d.former_owners.iter().all(|f| {
        f.release.is_some_and(|r| {
            crate::types::release_matches(
                r,
                d.incarnation,
                d.generation,
                f.node,
                f.boot,
                o.connected_secondaries,
                o.held_fences,
            )
        })
    });
    if !released {
        return Err(Hold::PriorWriterUnreleased);
    }
    match o.lineage {
        Lineage::Single => {}
        Lineage::Diverged => return Err(Hold::Lineage),
        Lineage::Unknown => return Err(Hold::Unknown),
    }
    if o.up_to_date < d.policy.coverage_needed() {
        return Err(Hold::Coverage);
    }
    if !o.local_up_to_date {
        return Err(Hold::NotCurrent);
    }
    not(o.resync_pending, Hold::NotCurrent)?;
    if o.up_to_date < d.policy.min_redundancy {
        return Err(Hold::Redundancy);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{
        BootId, FormerOwner, FormerOwners, Incarnation, MAX_FORMER_OWNERS, MAX_GENERATION,
        MAX_NODES, MAX_VOLUME_ID, Policy, Release, ReleaseEvidence, StoreRead,
    };

    const BOOT: BootId = BootId(7);
    const INC: Incarnation = Incarnation(42);

    fn node(n: u8) -> NodeId {
        NodeId::new(n).unwrap()
    }

    fn vol(n: u32) -> VolumeId {
        VolumeId::new(n).unwrap()
    }

    fn gen_(n: u64) -> Generation {
        Generation::new(n).unwrap()
    }

    fn desired() -> Desired {
        Desired {
            generation: Generation::FIRST,
            target: Target::Present,
            owner: Some(node(1)),
            boot: BOOT,
            incarnation: INC,
            store: StoreRead {
                linearizable: true,
                evidence_revision: 5,
            },
            former_owners: FormerOwners::default(),
            policy: Policy {
                diskful: 3,
                min_redundancy: 2,
                verified_write_floor: None,
            },
        }
    }

    /// Attached, connected, synced Secondary ready to promote.
    fn ready() -> Observed {
        Observed {
            seq: 1,
            boot: BOOT,
            after_store_revision: 5,
            commands_drained: true,
            connected_secondaries: 0,
            held_fences: 0,
            incarnation: Some(INC),
            storage: Storage::Initialized,
            disk: Disk::Attached,
            link: Link::Connected,
            role: Role::Secondary,
            quorum: Tri::Yes,
            peer_primary: Tri::No,
            mounted: Tri::No,
            published: Tri::No,
            lineage: Lineage::Single,
            up_to_date: 3,
            local_up_to_date: true,
            resync_pending: Tri::No,
        }
    }

    struct H {
        core: Core,
        vol: VolumeId,
        now: u64,
        d: Desired,
        o: Observed,
    }

    impl H {
        fn new(d: Desired, o: Observed) -> Self {
            Self {
                core: Core::new(node(1)),
                vol: vol(1),
                now: 0,
                d,
                o,
            }
        }
        fn input(&self, event: Event) -> Input {
            Input {
                now: self.now,
                desired: self.d,
                observed: self.o,
                event,
            }
        }
        fn tick(&mut self) -> Result<Decision, Reject> {
            let i = self.input(Event::Tick);
            self.core.step(self.vol, &i)
        }
        fn observe(&mut self, f: impl FnOnce(&mut Observed)) -> Result<Decision, Reject> {
            self.o.seq += 1;
            f(&mut self.o);
            self.tick()
        }
        fn ack(&mut self, outcome: Outcome) -> Result<Decision, Reject> {
            let id = self.core.in_flight(self.vol).unwrap().id;
            let i = self.input(Event::Completed { id, outcome });
            self.core.step(self.vol, &i)
        }
        fn issued(&mut self, d: Result<Decision, Reject>) -> Action {
            match d {
                Ok(Decision::Issue(c)) => c.action,
                other => panic!("expected command, got {other:?}"),
            }
        }
    }

    fn hold(h: Hold) -> Result<Decision, Reject> {
        Ok(Decision::Hold(h))
    }

    #[test]
    fn identifiers_are_bounded() {
        assert!(VolumeId::new(MAX_VOLUME_ID).is_none());
        assert!(VolumeId::new(MAX_VOLUME_ID - 1).is_some());
        assert!(NodeId::new(MAX_NODES).is_none());
        assert!(NodeId::new(MAX_NODES - 1).is_some());
        assert!(Generation::new(0).is_none());
        assert!(Generation::new(MAX_GENERATION + 1).is_none());
        assert!(Generation::new(MAX_GENERATION).is_some());
    }

    #[test]
    fn former_owner_list_is_bounded() {
        let f = FormerOwner {
            node: node(2),
            boot: BOOT,
            release: None,
        };
        assert!(FormerOwners::from_slice(&[f; MAX_FORMER_OWNERS]).is_some());
        assert!(FormerOwners::from_slice(&[f; MAX_FORMER_OWNERS + 1]).is_none());
        assert_eq!(FormerOwners::from_slice(&[f; 3]).unwrap().iter().count(), 3);
    }

    #[test]
    fn full_lifecycle_one_effect_per_step() {
        let mut o = ready();
        o.storage = Storage::Absent;
        o.incarnation = None;
        o.disk = Disk::Detached;
        o.link = Link::Disconnected;
        let mut h = H::new(desired(), o);
        let r = h.tick();
        assert_eq!(h.issued(r), Action::Create);
        assert_eq!(h.tick(), hold(Hold::InFlight));
        assert_eq!(h.ack(Outcome::Succeeded), hold(Hold::Barrier));
        let r = h.observe(|o| {
            o.storage = Storage::ProvenBlank;
            o.incarnation = Some(INC);
        });
        assert_eq!(h.issued(r), Action::Initialize);
        h.ack(Outcome::Succeeded).unwrap();
        let r = h.observe(|o| o.storage = Storage::Initialized);
        assert_eq!(h.issued(r), Action::Attach);
        h.ack(Outcome::Succeeded).unwrap();
        let r = h.observe(|o| o.disk = Disk::Attached);
        assert_eq!(h.issued(r), Action::Connect);
        h.ack(Outcome::Succeeded).unwrap();
        let r = h.observe(|o| o.link = Link::Connected);
        assert_eq!(h.issued(r), Action::Promote);
        h.ack(Outcome::Succeeded).unwrap();
        let r = h.observe(|o| o.role = Role::Primary);
        assert_eq!(h.issued(r), Action::Publish);
        h.ack(Outcome::Succeeded).unwrap();
        let r = h.observe(|o| {
            o.mounted = Tri::Yes;
            o.published = Tri::Yes;
        });
        assert_eq!(r, Ok(Decision::Converged));
    }

    #[test]
    fn initialize_requires_proven_blank_first_use() {
        let mut o = ready();
        o.storage = Storage::ProvenBlank;
        let mut d = desired();
        d.generation = gen_(2);
        assert_eq!(H::new(d, o).tick(), hold(Hold::Provenance));

        let mut d = desired();
        let f = FormerOwner {
            node: node(2),
            boot: BOOT,
            release: None,
        };
        d.former_owners = FormerOwners::from_slice(&[f]).unwrap();
        assert_eq!(H::new(d, o).tick(), hold(Hold::Provenance));

        o.incarnation = Some(Incarnation(1));
        assert_eq!(H::new(desired(), o).tick(), hold(Hold::Provenance));

        o.storage = Storage::Unknown;
        assert_eq!(H::new(desired(), o).tick(), hold(Hold::Unknown));
    }

    #[test]
    fn stale_generation_is_rejected_without_change() {
        let mut d = desired();
        d.generation = gen_(3);
        let mut h = H::new(d, ready());
        h.tick().unwrap();
        let before = h.core.clone();
        h.d.generation = gen_(2);
        assert_eq!(h.tick(), Err(Reject::StaleGeneration));
        assert_eq!(h.core, before);
    }

    #[test]
    fn foreign_boot_and_stale_observation_are_rejected() {
        let mut h = H::new(desired(), ready());
        h.o.seq = 10;
        h.tick().unwrap();
        h.d.boot = BootId(8);
        assert_eq!(h.tick(), Err(Reject::ForeignBoot));
        h.d.boot = BOOT;
        h.o.seq = 9;
        assert_eq!(h.tick(), Err(Reject::StaleObservation));
        h.o.seq = 10;
        h.now = 5;
        h.tick().unwrap();
        h.now = 4;
        assert_eq!(h.tick(), Err(Reject::TimeWentBackwards));
    }

    #[test]
    fn unexpected_and_duplicate_acks_are_rejected() {
        let mut h = H::new(desired(), ready());
        let i = h.input(Event::Completed {
            id: CommandId(1),
            outcome: Outcome::Succeeded,
        });
        assert_eq!(h.core.step(h.vol, &i), Err(Reject::UnexpectedAck));
        let r = h.tick();
        assert_eq!(h.issued(r), Action::Promote);
        let i = h.input(Event::Completed {
            id: CommandId(99),
            outcome: Outcome::Succeeded,
        });
        assert_eq!(h.core.step(h.vol, &i), Err(Reject::UnexpectedAck));
        let i = h.input(Event::Completed {
            id: CommandId(1),
            outcome: Outcome::Succeeded,
        });
        h.core.step(h.vol, &i).unwrap();
        assert_eq!(h.core.step(h.vol, &i), Err(Reject::UnexpectedAck));
    }

    #[test]
    fn lost_ack_times_out_as_unknown_and_retries_are_bounded() {
        let mut o = ready();
        o.disk = Disk::Detached;
        let mut h = H::new(desired(), o);
        for attempt in 1..=MAX_ATTEMPTS {
            let r = h.tick();
            assert_eq!(h.issued(r), Action::Attach, "attempt {attempt}");
            h.now += ACK_TIMEOUT - 1;
            assert_eq!(h.tick(), hold(Hold::InFlight));
            h.now += 1;
            assert_eq!(h.tick(), hold(Hold::Barrier));
            assert!(h.core.in_flight(h.vol).is_none());
            h.o.seq += 1;
            assert_eq!(h.tick(), hold(Hold::Backoff));
            h.now += RETRY_BACKOFF * u64::from(attempt);
        }
        assert_eq!(h.tick(), hold(Hold::RetriesExhausted));
        // Late ack for a timed-out command is rejected.
        let i = h.input(Event::Completed {
            id: CommandId(1),
            outcome: Outcome::Succeeded,
        });
        assert_eq!(h.core.step(h.vol, &i), Err(Reject::UnexpectedAck));
    }

    #[test]
    fn refused_command_is_never_overridden() {
        let mut h = H::new(desired(), ready());
        h.tick().unwrap();
        assert_eq!(h.ack(Outcome::Refused), hold(Hold::Barrier));
        assert!(!h.core.possibly_primary(h.vol));
        h.o.seq += 1;
        assert_eq!(h.tick(), hold(Hold::Backoff));
    }

    #[test]
    fn unknown_promote_counts_as_primary_until_fresh_secondary() {
        let mut h = H::new(desired(), ready());
        h.tick().unwrap();
        h.ack(Outcome::Unknown).unwrap();
        assert!(h.core.possibly_primary(h.vol));
        // Stand down while uncertain: the store moved ownership elsewhere.
        h.d.owner = Some(node(2));
        h.d.generation = gen_(2);
        h.now += RETRY_BACKOFF;
        assert_eq!(h.observe(|o| o.role = Role::Unknown), hold(Hold::Unknown));
        assert!(h.core.possibly_primary(h.vol));
        assert_eq!(
            h.observe(|o| o.role = Role::Secondary),
            Ok(Decision::Converged)
        );
        assert!(!h.core.possibly_primary(h.vol));
    }

    #[test]
    fn new_boot_discards_in_flight_commands() {
        let mut h = H::new(desired(), ready());
        h.tick().unwrap();
        let old = h.core.in_flight(h.vol).unwrap().id;
        h.d.boot = BootId(8);
        h.o.boot = BootId(8);
        h.o.seq = 1;
        assert_eq!(h.tick(), hold(Hold::Barrier));
        assert!(h.core.in_flight(h.vol).is_none());
        assert!(h.core.possibly_primary(h.vol));
        let i = h.input(Event::Completed {
            id: old,
            outcome: Outcome::Succeeded,
        });
        assert_eq!(h.core.step(h.vol, &i), Err(Reject::UnexpectedAck));
        let r = h.observe(|_| {});
        let Ok(Decision::Issue(c)) = r else {
            panic!("{r:?}")
        };
        assert_eq!((c.action, c.boot), (Action::Promote, BootId(8)));
    }

    #[test]
    fn promotion_needs_fresh_quorum_and_single_primary() {
        let mut o = ready();
        o.quorum = Tri::No;
        assert_eq!(H::new(desired(), o).tick(), hold(Hold::NoQuorum));
        o.quorum = Tri::Unknown;
        assert_eq!(H::new(desired(), o).tick(), hold(Hold::Unknown));
        let mut o = ready();
        o.peer_primary = Tri::Yes;
        assert_eq!(H::new(desired(), o).tick(), hold(Hold::PeerPrimary));
        let mut o = ready();
        o.after_store_revision = 4;
        assert_eq!(
            H::new(desired(), o).tick(),
            hold(Hold::ObservationBeforeEvidence)
        );
        let mut d = desired();
        d.store.linearizable = false;
        assert_eq!(H::new(d, ready()).tick(), hold(Hold::StoreNotLinearizable));
        let mut o = ready();
        o.incarnation = Some(Incarnation(1));
        assert_eq!(H::new(desired(), o).tick(), hold(Hold::IncarnationMismatch));
    }

    #[test]
    fn every_former_owner_needs_bound_release() {
        let mut d = desired();
        d.generation = gen_(8);
        let evidence = |generation, boot| ReleaseEvidence {
            kind: Release::Fenced,
            node: node(2),
            incarnation: INC,
            generation,
            boot,
        };
        let released = FormerOwner {
            node: node(2),
            boot: BOOT,
            release: Some(evidence(gen_(8), BOOT)),
        };
        let cases = [
            FormerOwner {
                node: node(3),
                boot: BOOT,
                release: None,
            },
            FormerOwner {
                node: node(3),
                boot: BOOT,
                release: Some(evidence(gen_(7), BOOT)),
            },
            FormerOwner {
                node: node(3),
                boot: BOOT,
                release: Some(evidence(gen_(8), BootId(9))),
            },
        ];
        let mut o = ready();
        o.held_fences = 1 << 2;
        o.connected_secondaries = 1 << 3;
        for pending in cases {
            d.former_owners = FormerOwners::from_slice(&[released, pending]).unwrap();
            assert_eq!(H::new(d, o).tick(), hold(Hold::PriorWriterUnreleased));
        }
        let revoked = FormerOwner {
            node: node(3),
            boot: BOOT,
            release: Some(ReleaseEvidence {
                kind: Release::Revoked,
                node: node(3),
                incarnation: INC,
                generation: gen_(8),
                boot: BOOT,
            }),
        };
        d.former_owners = FormerOwners::from_slice(&[released, revoked]).unwrap();
        for stale in [
            Observed {
                held_fences: 0,
                ..o
            },
            Observed {
                connected_secondaries: 0,
                ..o
            },
        ] {
            assert_eq!(H::new(d, stale).tick(), hold(Hold::PriorWriterUnreleased));
        }
        let mut h = H::new(d, o);
        let r = h.tick();
        assert_eq!(h.issued(r), Action::Promote);

        let mut first = desired();
        first.former_owners = FormerOwners::from_slice(&[released]).unwrap();
        assert_eq!(
            H::new(first, ready()).tick(),
            hold(Hold::PriorWriterUnreleased)
        );
    }

    #[test]
    fn release_must_match_each_transfer_field_even_with_both_masks_set() {
        let mut d = desired();
        d.generation = gen_(8);
        let mut o = ready();
        o.held_fences = u32::MAX;
        o.connected_secondaries = u32::MAX;
        let owner = node(31);
        for kind in [Release::Fenced, Release::Revoked] {
            let exact = ReleaseEvidence {
                kind,
                node: owner,
                incarnation: INC,
                generation: d.generation,
                boot: BOOT,
            };
            let owners = |evidence| {
                FormerOwners::from_slice(&[FormerOwner {
                    node: owner,
                    boot: BOOT,
                    release: Some(evidence),
                }])
                .unwrap()
            };
            for mismatch in [
                ReleaseEvidence {
                    generation: gen_(7),
                    ..exact
                },
                ReleaseEvidence {
                    boot: BootId(9),
                    ..exact
                },
                ReleaseEvidence {
                    incarnation: Incarnation(43),
                    ..exact
                },
                ReleaseEvidence {
                    node: node(30),
                    ..exact
                },
            ] {
                d.former_owners = owners(mismatch);
                assert_eq!(H::new(d, o).tick(), hold(Hold::PriorWriterUnreleased));
            }
            d.former_owners = owners(exact);
            let mut h = H::new(d, o);
            let result = h.tick();
            assert_eq!(h.issued(result), Action::Promote);
        }
    }

    #[test]
    fn freshness_guards_f1_to_f4() {
        let mut o = ready();
        o.lineage = Lineage::Diverged;
        assert_eq!(H::new(desired(), o).tick(), hold(Hold::Lineage));

        // Without a verified floor every original disk is required.
        let mut o = ready();
        o.up_to_date = 2;
        assert_eq!(H::new(desired(), o).tick(), hold(Hold::Coverage));
        let mut d = desired();
        d.policy.verified_write_floor = Some(2);
        let mut h = H::new(d, o);
        let r = h.tick();
        assert_eq!(h.issued(r), Action::Promote);

        let mut o = ready();
        o.local_up_to_date = false;
        assert_eq!(H::new(desired(), o).tick(), hold(Hold::NotCurrent));
        let mut o = ready();
        o.resync_pending = Tri::Yes;
        assert_eq!(H::new(desired(), o).tick(), hold(Hold::NotCurrent));

        let mut d = desired();
        d.policy.verified_write_floor = Some(3);
        let mut o = ready();
        o.up_to_date = 1;
        assert_eq!(H::new(d, o).tick(), hold(Hold::Redundancy));
    }

    #[test]
    fn guard_failure_while_primary_unpublishes_then_demotes() {
        let mut o = ready();
        o.role = Role::Primary;
        o.mounted = Tri::Yes;
        o.published = Tri::Yes;
        let mut h = H::new(desired(), o);
        assert_eq!(h.tick(), Ok(Decision::Converged));
        let r = h.observe(|o| o.quorum = Tri::No);
        assert_eq!(h.issued(r), Action::Unpublish);
        h.ack(Outcome::Succeeded).unwrap();
        let r = h.observe(|o| {
            o.mounted = Tri::No;
            o.published = Tri::No;
        });
        assert_eq!(h.issued(r), Action::Demote);
    }

    #[test]
    fn deletion_requires_unmounted_secondary_and_detached() {
        let mut d = desired();
        d.target = Target::Absent;
        let mut o = ready();
        o.role = Role::Primary;
        o.mounted = Tri::Yes;
        let mut h = H::new(d, o);
        let r = h.tick();
        assert_eq!(h.issued(r), Action::Unpublish);
        h.ack(Outcome::Succeeded).unwrap();
        assert_eq!(h.observe(|o| o.mounted = Tri::Unknown), hold(Hold::Unknown));
        let r = h.observe(|o| o.mounted = Tri::No);
        assert_eq!(h.issued(r), Action::Demote);
        h.ack(Outcome::Succeeded).unwrap();
        let r = h.observe(|o| o.role = Role::Secondary);
        assert_eq!(h.issued(r), Action::Detach);
        h.ack(Outcome::Succeeded).unwrap();
        assert_eq!(h.observe(|o| o.disk = Disk::Unknown), hold(Hold::Unknown));
        let r = h.observe(|o| o.disk = Disk::Detached);
        assert_eq!(h.issued(r), Action::Delete);
        assert!(!h.core.forget(h.vol));
        h.ack(Outcome::Succeeded).unwrap();
        assert_eq!(
            h.observe(|o| o.storage = Storage::Absent),
            Ok(Decision::Converged)
        );
        assert!(h.core.forget(h.vol));
        assert!(h.core.in_flight(h.vol).is_none());
    }

    #[test]
    fn volume_table_overflow_fails_closed() {
        let mut core = Core::new(node(1));
        let input = Input {
            now: 0,
            desired: desired(),
            observed: ready(),
            event: Event::Tick,
        };
        for n in 0..MAX_VOLUMES {
            let id = vol(u32::try_from(n).unwrap());
            assert!(core.step(id, &input).is_ok());
        }
        let extra = vol(u32::try_from(MAX_VOLUMES).unwrap());
        let before = core.clone();
        assert_eq!(core.step(extra, &input), Err(Reject::VolumeCapacity));
        assert_eq!(core, before);
        assert!(core.step(vol(0), &input).is_ok());
    }

    #[test]
    fn resync_slots_are_bounded_and_released() {
        let mut core = Core::new(node(1));
        let mut o = ready();
        o.link = Link::Disconnected;
        let mut input = Input {
            now: 0,
            desired: desired(),
            observed: o,
            event: Event::Tick,
        };
        for n in 0..MAX_RESYNC_SLOTS {
            let id = vol(u32::try_from(n).unwrap());
            let Ok(Decision::Issue(c)) = core.step(id, &input) else {
                panic!()
            };
            assert_eq!(c.action, Action::Connect);
        }
        let extra = vol(u32::try_from(MAX_RESYNC_SLOTS).unwrap());
        assert_eq!(
            core.step(extra, &input),
            Ok(Decision::Hold(Hold::ResyncSlots))
        );

        // Volume 0 finishes resync and frees its slot.
        let id = vol(0);
        let ack = CommandId(1);
        input.event = Event::Completed {
            id: ack,
            outcome: Outcome::Succeeded,
        };
        core.step(id, &input).unwrap();
        input.event = Event::Tick;
        input.observed.seq = 2;
        input.observed.link = Link::Connected;
        input.desired.owner = Some(node(2));
        assert_eq!(core.step(id, &input), Ok(Decision::Converged));
        input.observed.link = Link::Disconnected;
        let Ok(Decision::Issue(c)) = core.step(extra, &input) else {
            panic!()
        };
        assert_eq!(c.action, Action::Connect);
    }

    #[test]
    fn command_id_overflow_fails_closed() {
        let mut h = H::new(desired(), ready());
        h.tick().unwrap();
        h.ack(Outcome::Refused).unwrap();
        h.core.next_id = u64::MAX;
        h.now += RETRY_BACKOFF;
        assert_eq!(h.observe(|_| {}), hold(Hold::CommandIdsExhausted));
        assert!(h.core.in_flight(h.vol).is_none());
    }

    #[test]
    fn invalid_policy_and_observation_are_rejected() {
        let bad = [
            Policy {
                diskful: 0,
                min_redundancy: 1,
                verified_write_floor: None,
            },
            Policy {
                diskful: 9,
                min_redundancy: 1,
                verified_write_floor: None,
            },
            Policy {
                diskful: 3,
                min_redundancy: 0,
                verified_write_floor: None,
            },
            Policy {
                diskful: 3,
                min_redundancy: 4,
                verified_write_floor: None,
            },
            Policy {
                diskful: 3,
                min_redundancy: 2,
                verified_write_floor: Some(0),
            },
            Policy {
                diskful: 3,
                min_redundancy: 2,
                verified_write_floor: Some(4),
            },
        ];
        for policy in bad {
            let mut d = desired();
            d.policy = policy;
            assert_eq!(H::new(d, ready()).tick(), Err(Reject::InvalidPolicy));
        }
        let mut o = ready();
        o.up_to_date = 4;
        assert_eq!(H::new(desired(), o).tick(), Err(Reject::InvalidObservation));
    }

    #[test]
    fn non_writer_stands_down() {
        let mut d = desired();
        d.owner = Some(node(2));
        let mut o = ready();
        o.role = Role::Primary;
        o.published = Tri::Yes;
        let mut h = H::new(d, o);
        let r = h.tick();
        assert_eq!(h.issued(r), Action::Unpublish);
        h.ack(Outcome::Succeeded).unwrap();
        let r = h.observe(|o| o.published = Tri::No);
        assert_eq!(h.issued(r), Action::Demote);
    }

    #[test]
    fn teardown_needs_authority_and_ownership_even_on_an_unmounted_secondary() {
        let mut d = desired();
        d.target = Target::Absent;
        for disk in [Disk::Detached, Disk::Attached] {
            for id in [Some(Incarnation(100)), None] {
                let mut o = ready();
                o.disk = disk;
                o.incarnation = id;
                assert!(matches!(H::new(d, o).tick(), Ok(Decision::Hold(_))));
            }
            let mut o = ready();
            o.disk = disk;
            d.store.linearizable = false;
            assert_eq!(H::new(d, o).tick(), hold(Hold::StoreNotLinearizable));
            d.store.linearizable = true;
        }
    }

    #[test]
    fn never_initialize_an_attached_or_unknown_device() {
        for disk in [Disk::Attached, Disk::Unknown] {
            let mut o = ready();
            o.storage = Storage::ProvenBlank;
            o.disk = disk;
            assert!(matches!(H::new(desired(), o).tick(), Ok(Decision::Hold(_))));
        }
    }

    #[test]
    fn cannot_inherit_a_primary_from_a_failed_transfer() {
        let mut d = desired();
        d.generation = gen_(2);
        let mut o = ready();
        o.role = Role::Primary;
        assert_ne!(
            H::new(d, o).tick().ok().and_then(|v| match v {
                Decision::Issue(c) => Some(c.action),
                _ => None,
            }),
            Some(Action::Publish)
        );
        o.role = Role::Secondary;
        assert_eq!(H::new(d, o).tick(), hold(Hold::PriorWriterUnreleased));
    }

    #[test]
    fn missing_disk_is_not_proof_of_detachment() {
        let mut d = desired();
        d.target = Target::Absent;
        let mut o = ready();
        o.storage = Storage::Absent;
        let mut h = H::new(d, o);
        assert!(matches!(h.tick(), Ok(Decision::Hold(_))));
        assert!(!h.core.forget(h.vol));
    }

    #[test]
    fn replay_late_promotion_after_owner_change() {
        fn trace() -> String {
            let mut h = H::new(desired(), ready());
            let start = h.tick().unwrap();
            let id = h.core.in_flight(h.vol).unwrap().id;
            h.d.owner = Some(node(2));
            h.d.generation = gen_(2);
            h.now += ACK_TIMEOUT;
            let lost = h.tick();
            assert_eq!(lost, hold(Hold::Barrier));
            h.now += RETRY_BACKOFF;
            let wait = h.observe(|o| o.commands_drained = false);
            assert_eq!(wait, hold(Hold::Barrier));
            assert!(h.core.possibly_primary(h.vol));
            let late = h.core.step(
                h.vol,
                &h.input(Event::Completed {
                    id,
                    outcome: Outcome::Succeeded,
                }),
            );
            assert_eq!(late, Err(Reject::UnexpectedAck));
            let stop = h.observe(|o| {
                o.commands_drained = true;
                o.role = Role::Primary;
            });
            assert_eq!(h.issued(stop), Action::Demote);
            format!("{start:?}{lost:?}{wait:?}{late:?}{stop:?}")
        }
        assert_eq!(trace().as_bytes(), trace().as_bytes());
    }
}
