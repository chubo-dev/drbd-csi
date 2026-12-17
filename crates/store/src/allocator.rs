//! Bounded typed model of placement, slot allocation and volume lifecycles.
//!
//! This follows `docs/design/store.md` for v0.1 without wire codecs. [`Model`]
//! is an in-memory single-key CAS store over typed records. [`Controller`]
//! methods only read a [`Model`] and plan at most one conditional single-key
//! [`Effect`]. Callers apply effects separately, so tests can interleave
//! controllers, delay or duplicate writes and crash between any two steps.
//!
//! Retry discipline: a controller re-plans its last volume write unchanged while
//! that write's condition still holds, and sends at most one hold per value and
//! attempt. A controller life must use a seed no earlier life used, because ops
//! and incarnations derive from it. Production seeds are random.

use std::cmp::Reverse;
use std::collections::BTreeMap;

/// Random 128-bit identifier for `op`, `incarnation` and `node_uid`.
pub type Id = u128;
/// Per-key revision. The model draws all revisions from one counter, so a key
/// never returns to an earlier revision.
pub type Rev = u64;

/// Values per slot range.
pub const MAX_SLOT_VALUES: u32 = 4096;
/// Volume keys, tombstones included, before new admissions are refused.
pub const MAX_VOLUMES: usize = 4096;
/// Node keys considered by placement.
pub const MAX_NODES: usize = 256;
/// Attempts before a pending volume enters `deleting`.
pub const MAX_ATTEMPTS: u32 = 16;
/// Time one pending revision must persist before takeover, in milliseconds.
pub const TAKEOVER_MS: u64 = 5 * 60 * 1000;

/// Which slot range a value belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SlotKind {
    /// DRBD minor number.
    Minor,
    /// TCP port.
    Port,
}

/// Store key. Ordering groups volumes, then nodes, then slots.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Key {
    /// `volumes/<name>`.
    Volume(String),
    /// `nodes/<name>`.
    Node(String),
    /// `slots/minor/<n>` or `slots/port/<n>`.
    Slot(SlotKind, u32),
}

/// Volume lifecycle state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VolumeState {
    /// Allocating slots.
    Pending,
    /// Both slots held for the recorded attempt.
    Ready,
    /// Waiting for teardown, then recycling slots.
    Deleting,
    /// Tombstone, reusable with a new incarnation.
    Deleted,
}

/// Replica layout.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Layout {
    /// Three diskful replicas in distinct failure domains.
    ThreeReplicas,
    /// Two diskful replicas plus a diskless witness, all in distinct domains.
    TwoPlusWitness,
}

/// Minor and port recorded for one attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pair {
    /// Minor value.
    pub minor: u32,
    /// Port value.
    pub port: u16,
}

impl Pair {
    /// Value for one slot kind.
    pub fn get(&self, kind: SlotKind) -> u32 {
        match kind {
            SlotKind::Minor => self.minor,
            SlotKind::Port => self.port.into(),
        }
    }
}

/// One placed node, pinned to the node incarnation seen at placement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Member {
    /// Node name.
    pub node: String,
    /// Node incarnation when placed.
    pub incarnation: Id,
}

/// Nodes chosen for one volume incarnation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Placement {
    /// Diskful replicas, best first.
    pub replicas: Vec<Member>,
    /// Diskless witness, if the layout has one.
    pub witness: Option<Member>,
}

impl Placement {
    /// Immutable placement order assigns resource-local node IDs, including the witness.
    pub fn node_id(&self, name: &str) -> Option<drbd_csi_core::NodeId> {
        let index = self.members().position(|m| m.node == name)?;
        drbd_csi_core::NodeId::new(index.try_into().ok()?)
    }

    /// Replicas followed by the witness.
    pub fn members(&self) -> impl Iterator<Item = &Member> {
        self.replicas.iter().chain(self.witness.iter())
    }
}

/// `volumes/<name>` record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Volume {
    /// Write that produced this record.
    pub op: Id,
    /// Key life.
    pub incarnation: Id,
    /// Volume name.
    pub name: String,
    /// Lifecycle state.
    pub state: VolumeState,
    /// Allocation attempt, starting at 1.
    pub attempt: u32,
    /// Pair fixed for `attempt`, once recorded.
    pub pair: Option<Pair>,
    /// Requested size.
    pub size_bytes: u64,
    /// Requested layout.
    pub layout: Layout,
    /// Placement fixed for this incarnation.
    pub placement: Placement,
    /// Members that confirmed teardown.
    pub torn_down: Vec<String>,
}

/// Node state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NodeState {
    /// Eligible for placement.
    Active,
    /// Operator attested the host is wiped or permanently off.
    Retired,
}

/// `nodes/<name>` record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Node {
    /// Write that produced this record.
    pub op: Id,
    /// Key life.
    pub incarnation: Id,
    /// Node name.
    pub name: String,
    /// Node state.
    pub state: NodeState,
    /// Durable host identity.
    pub node_uid: Id,
    /// Failure domain such as a rack.
    pub failure_domain: String,
    /// Topology segment matched against [`Request::zones`].
    pub zone: String,
    /// Capacity available for new replicas.
    pub free_bytes: u64,
}

/// Owner named by a held slot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hold {
    /// Volume name.
    pub volume: String,
    /// Volume incarnation.
    pub incarnation: Id,
    /// Attempt that wrote the hold.
    pub attempt: u32,
}

/// `slots/<kind>/<n>` record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Slot {
    /// Write that produced this record.
    pub op: Id,
    /// `None` when free.
    pub hold: Option<Hold>,
}

/// Typed record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Record {
    /// Volume record.
    Volume(Volume),
    /// Node record.
    Node(Node),
    /// Slot record.
    Slot(Slot),
}

impl Record {
    /// Write that produced this record.
    pub fn op(&self) -> Id {
        match self {
            Record::Volume(v) => v.op,
            Record::Node(n) => n.op,
            Record::Slot(s) => s.op,
        }
    }
}

/// One conditional single-key write. `expected: None` is a create.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Effect {
    /// Target key.
    pub key: Key,
    /// New record.
    pub record: Record,
    /// Required current revision, or `None` for create-if-absent.
    pub expected: Option<Rev>,
}

/// The condition did not hold and nothing was written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Conflict;

/// In-memory single-key CAS store. Keys are never removed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Model {
    entries: BTreeMap<Key, (Record, Rev)>,
    last: Rev,
}

impl Model {
    /// Current revision of `key`.
    pub fn rev(&self, key: &Key) -> Option<Rev> {
        self.entries.get(key).map(|(_, rev)| *rev)
    }

    /// Authoritative read.
    pub fn get(&self, key: &Key) -> Option<(&Record, Rev)> {
        self.entries.get(key).map(|(r, rev)| (r, *rev))
    }

    /// Applies `effect` if its condition holds.
    pub fn apply(&mut self, effect: &Effect) -> Result<Rev, Conflict> {
        if self.rev(&effect.key) != effect.expected {
            return Err(Conflict);
        }
        self.last = self.last.checked_add(1).ok_or(Conflict)?;
        self.entries
            .insert(effect.key.clone(), (effect.record.clone(), self.last));
        Ok(self.last)
    }

    /// Reads a volume record.
    pub fn volume(&self, name: &str) -> Option<(&Volume, Rev)> {
        match self.get(&Key::Volume(name.to_owned())) {
            Some((Record::Volume(v), rev)) => Some((v, rev)),
            _ => None,
        }
    }

    /// Reads a node record.
    pub fn node(&self, name: &str) -> Option<(&Node, Rev)> {
        match self.get(&Key::Node(name.to_owned())) {
            Some((Record::Node(n), rev)) => Some((n, rev)),
            _ => None,
        }
    }

    /// Reads a slot record.
    pub fn slot(&self, kind: SlotKind, value: u32) -> Option<(&Slot, Rev)> {
        match self.get(&Key::Slot(kind, value)) {
            Some((Record::Slot(s), rev)) => Some((s, rev)),
            _ => None,
        }
    }

    /// Lists existing slots of one kind in value order.
    pub fn slots(&self, kind: SlotKind) -> impl Iterator<Item = (u32, &Slot, Rev)> + '_ {
        self.entries
            .range(Key::Slot(kind, 0)..=Key::Slot(kind, u32::MAX))
            .filter_map(|(k, (r, rev))| match (k, r) {
                (Key::Slot(_, v), Record::Slot(s)) => Some((*v, s, *rev)),
                _ => None,
            })
    }

    /// Lists node records in name order.
    pub fn nodes(&self) -> impl Iterator<Item = &Node> + '_ {
        self.entries
            .range(Key::Node(String::new())..Key::Slot(SlotKind::Minor, 0))
            .filter_map(|(_, (r, _))| match r {
                Record::Node(n) => Some(n),
                _ => None,
            })
    }

    /// Number of volume keys, tombstones included.
    pub fn volume_count(&self) -> usize {
        self.entries
            .range(Key::Volume(String::new())..Key::Node(String::new()))
            .count()
    }
}

/// Controller limits.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    /// First minor value.
    pub minor_base: u32,
    /// First port value.
    pub port_base: u32,
    /// Values per range, 1 to [`MAX_SLOT_VALUES`].
    pub range: u32,
    /// Admission cap on volume keys.
    pub max_volumes: usize,
    /// Attempts before entering `deleting`.
    pub max_attempts: u32,
    /// Takeover delay on the local monotonic clock, in milliseconds.
    pub takeover_ms: u64,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            minor_base: 1000,
            port_base: 7000,
            range: MAX_SLOT_VALUES,
            max_volumes: MAX_VOLUMES,
            max_attempts: MAX_ATTEMPTS,
            takeover_ms: TAKEOVER_MS,
        }
    }
}

impl Config {
    /// All candidate values must fit the supported minor and TCP port spaces.
    pub fn valid(&self) -> bool {
        (1..=MAX_SLOT_VALUES).contains(&self.range)
            && self
                .minor_base
                .checked_add(self.range)
                .is_some_and(|end| end <= drbd_csi_core::MAX_VOLUME_ID)
            && self.port_base > 0
            && self
                .port_base
                .checked_add(self.range)
                .is_some_and(|end| end <= 65536)
            && (1..=MAX_VOLUMES).contains(&self.max_volumes)
            && (1..=MAX_ATTEMPTS).contains(&self.max_attempts)
    }

    fn base(&self, kind: SlotKind) -> u32 {
        match kind {
            SlotKind::Minor => self.minor_base,
            SlotKind::Port => self.port_base,
        }
    }
}

/// Provisioning request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    /// Volume name.
    pub name: String,
    /// Size in bytes.
    pub size_bytes: u64,
    /// Layout.
    pub layout: Layout,
    /// Allowed zones for diskful replicas. Empty allows all.
    pub zones: Vec<String>,
}

/// Why a plan cannot progress.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Blocked {
    /// Volume key cap reached for a new name.
    Admission,
    /// Not enough eligible nodes in distinct failure domains.
    NoPlacement,
    /// No eligible minor or port.
    Exhausted,
    /// The volume is being deleted.
    Deleting,
    /// The stored volume differs from the request.
    SpecMismatch,
    /// Members that have neither confirmed teardown nor been retired.
    Teardown(Vec<String>),
    /// A hold names an absent volume. Disable writes.
    LostData,
}

/// Outcome of one planning step.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Plan {
    /// Apply this effect, then plan again.
    Write(Effect),
    /// The volume is ready.
    Ready(Volume),
    /// The volume is deleted or never existed.
    Deleted,
    /// Another controller owns the pending revision. Plan again later.
    Wait,
    /// Nothing to write.
    Idle,
    /// Cannot progress.
    Blocked(Blocked),
}

/// Controller state for one process life. Dropping it models a crash.
#[derive(Clone, Debug)]
pub struct Controller {
    cfg: Config,
    seed: u64,
    counter: u64,
    volume_writes: BTreeMap<String, Effect>,
    hold_writes: BTreeMap<(String, SlotKind), Effect>,
    seen: BTreeMap<String, (Rev, u64)>,
}

impl Controller {
    /// Creates a controller. `seed` must be unique per controller life.
    pub fn new(cfg: Config, seed: u64) -> Self {
        assert!(cfg.valid(), "invalid model configuration");
        Self {
            cfg,
            seed,
            counter: 0,
            volume_writes: BTreeMap::new(),
            hold_writes: BTreeMap::new(),
            seen: BTreeMap::new(),
        }
    }

    fn fresh(&mut self) -> Id {
        self.counter = self
            .counter
            .checked_add(1)
            .expect("exhausted simulation IDs");
        (Id::from(self.seed) << 64) | Id::from(self.counter)
    }

    /// The last volume write, if it has not applied and nothing changed since.
    fn retry(&self, m: &Model, name: &str) -> Option<Effect> {
        self.volume_writes
            .get(name)
            .filter(|e| m.rev(&e.key) == e.expected)
            .cloned()
    }

    fn write_volume(&mut self, mut v: Volume, expected: Option<Rev>) -> Plan {
        v.op = self.fresh();
        let name = v.name.clone();
        let e = Effect {
            key: Key::Volume(name.clone()),
            record: Record::Volume(v),
            expected,
        };
        self.volume_writes.insert(name, e.clone());
        Plan::Write(e)
    }

    fn write_slot(
        &mut self,
        kind: SlotKind,
        value: u32,
        hold: Option<Hold>,
        expected: Option<Rev>,
    ) -> Effect {
        let op = self.fresh();
        Effect {
            key: Key::Slot(kind, value),
            record: Record::Slot(Slot { op, hold }),
            expected,
        }
    }

    /// Plans the next provisioning step. `now` is the local monotonic clock.
    pub fn provision(&mut self, m: &Model, req: &Request, now: u64) -> Plan {
        if let Some(e) = self.retry(m, &req.name) {
            return Plan::Write(e);
        }
        let Some((v, rev)) = m.volume(&req.name) else {
            if m.volume_count() >= self.cfg.max_volumes {
                return Plan::Blocked(Blocked::Admission);
            }
            return self.new_life(m, req, None);
        };
        let v = v.clone();
        match v.state {
            VolumeState::Deleted => self.new_life(m, req, Some(rev)),
            VolumeState::Deleting => Plan::Blocked(Blocked::Deleting),
            _ if v.size_bytes != req.size_bytes
                || v.layout != req.layout
                || (!req.zones.is_empty()
                    && !v.placement.replicas.iter().all(|member| {
                        m.node(&member.node).is_some_and(|(n, _)| {
                            n.incarnation == member.incarnation && req.zones.contains(&n.zone)
                        })
                    })) =>
            {
                Plan::Blocked(Blocked::SpecMismatch)
            }
            VolumeState::Ready => Plan::Ready(v),
            VolumeState::Pending => {
                let ours = self
                    .volume_writes
                    .get(&v.name)
                    .is_some_and(|e| e.record.op() == v.op);
                if ours {
                    self.seen.remove(&v.name);
                    return self.advance(m, v, rev);
                }
                let since = match self.seen.get(&v.name) {
                    Some(&(r, t)) if r == rev => t,
                    _ => {
                        self.seen.insert(v.name.clone(), (rev, now));
                        now
                    }
                };
                if now.saturating_sub(since) < self.cfg.takeover_ms {
                    return Plan::Wait;
                }
                self.seen.remove(&v.name);
                self.next_attempt(m, v, rev)
            }
        }
    }

    fn new_life(&mut self, m: &Model, req: &Request, expected: Option<Rev>) -> Plan {
        let Some(placement) = place(m, req) else {
            return Plan::Blocked(Blocked::NoPlacement);
        };
        let v = Volume {
            op: 0,
            incarnation: self.fresh(),
            name: req.name.clone(),
            state: VolumeState::Pending,
            attempt: 1,
            pair: None,
            size_bytes: req.size_bytes,
            layout: req.layout,
            placement,
            torn_down: Vec::new(),
        };
        self.write_volume(v, expected)
    }

    fn advance(&mut self, m: &Model, v: Volume, rev: Rev) -> Plan {
        let Some(pair) = v.pair else {
            return match self.pick_pair(m, &v, v.attempt) {
                Some(pair) => self.write_volume(
                    Volume {
                        pair: Some(pair),
                        ..v
                    },
                    Some(rev),
                ),
                None => Plan::Blocked(Blocked::Exhausted),
            };
        };
        let want = Hold {
            volume: v.name.clone(),
            incarnation: v.incarnation,
            attempt: v.attempt,
        };
        for kind in [SlotKind::Minor, SlotKind::Port] {
            let value = pair.get(kind);
            let Some((slot, srev)) = m.slot(kind, value) else {
                return Plan::Write(self.write_slot(kind, value, None, None));
            };
            match &slot.hold {
                Some(h) if *h == want => continue,
                Some(h)
                    if !(h.volume == want.volume
                        && h.incarnation == want.incarnation
                        && h.attempt < want.attempt) =>
                {
                    return self.next_attempt(m, v, rev);
                }
                _ => {}
            }
            let tk = (v.name.clone(), kind);
            let sent = self
                .hold_writes
                .get(&tk)
                .filter(|e| matches!(&e.record, Record::Slot(s) if s.hold.as_ref() == Some(&want)))
                .cloned();
            if let Some(e) = sent {
                // One hold per value and attempt: retry the copy or end the attempt.
                if m.rev(&e.key) == e.expected {
                    return Plan::Write(e);
                }
                return self.next_attempt(m, v, rev);
            }
            let e = self.write_slot(kind, value, Some(want), Some(srev));
            self.hold_writes.insert(tk, e.clone());
            return Plan::Write(e);
        }
        self.write_volume(
            Volume {
                state: VolumeState::Ready,
                ..v
            },
            Some(rev),
        )
    }

    fn next_attempt(&mut self, m: &Model, v: Volume, rev: Rev) -> Plan {
        if v.attempt >= self.cfg.max_attempts {
            return self.write_volume(
                Volume {
                    state: VolumeState::Deleting,
                    ..v
                },
                Some(rev),
            );
        }
        let attempt = v.attempt + 1;
        match self.pick_pair(m, &v, attempt) {
            Some(pair) => self.write_volume(
                Volume {
                    attempt,
                    pair: Some(pair),
                    ..v
                },
                Some(rev),
            ),
            None => Plan::Blocked(Blocked::Exhausted),
        }
    }

    fn pick_pair(&self, m: &Model, v: &Volume, attempt: u32) -> Option<Pair> {
        Some(Pair {
            minor: self.pick(m, v, attempt, SlotKind::Minor)?,
            port: self.pick(m, v, attempt, SlotKind::Port)?.try_into().ok()?,
        })
    }

    /// Prefers adopting a hold of an older attempt of this incarnation, else
    /// the first free or absent value from a hashed offset.
    fn pick(&self, m: &Model, v: &Volume, attempt: u32, kind: SlotKind) -> Option<u32> {
        let (base, n) = (self.cfg.base(kind), self.cfg.range);
        let older = |s: &Slot| {
            s.hold.as_ref().is_some_and(|h| {
                h.volume == v.name && h.incarnation == v.incarnation && h.attempt < attempt
            })
        };
        if let Some((value, _, _)) = m
            .slots(kind)
            .find(|(value, s, _)| (base..base + n).contains(value) && older(s))
        {
            return Some(value);
        }
        let parts: [&[u8]; 4] = [
            v.name.as_bytes(),
            &v.incarnation.to_le_bytes(),
            &attempt.to_le_bytes(),
            &[kind as u8],
        ];
        let offset = (fnv(&parts) % u64::from(n)) as u32;
        (0..n)
            .map(|i| base + (offset + i) % n)
            .find(|&value| !matches!(m.slot(kind, value), Some((s, _)) if s.hold.is_some()))
    }

    /// Plans the next deletion step. Slots stay held until every member has
    /// confirmed teardown or been retired or replaced. Callers must also have
    /// drained in-flight operations and verified device release.
    pub fn delete(
        &mut self,
        m: &Model,
        name: &str,
        incarnation: Id,
        writers_drained: bool,
    ) -> Plan {
        let Some((v, rev)) = m.volume(name) else {
            return Plan::Deleted;
        };
        if v.incarnation != incarnation {
            return Plan::Deleted;
        }
        if let Some(e) = self.retry(m, name) {
            return Plan::Write(e);
        }
        let v = v.clone();
        match v.state {
            VolumeState::Deleted => Plan::Deleted,
            VolumeState::Pending | VolumeState::Ready => self.write_volume(
                Volume {
                    state: VolumeState::Deleting,
                    ..v
                },
                Some(rev),
            ),
            VolumeState::Deleting => {
                if !writers_drained {
                    return Plan::Wait;
                }
                let missing: Vec<String> = v
                    .placement
                    .members()
                    .filter(|mb| !v.torn_down.contains(&mb.node) && !released(m, mb))
                    .map(|mb| mb.node.clone())
                    .collect();
                if !missing.is_empty() {
                    return Plan::Blocked(Blocked::Teardown(missing));
                }
                let held = [SlotKind::Minor, SlotKind::Port]
                    .into_iter()
                    .find_map(|kind| {
                        m.slots(kind)
                            .find(|(_, s, _)| {
                                s.hold.as_ref().is_some_and(|h| {
                                    h.volume == v.name && h.incarnation == v.incarnation
                                })
                            })
                            .map(|(value, _, srev)| (kind, value, srev))
                    });
                if let Some((kind, value, srev)) = held {
                    return Plan::Write(self.write_slot(kind, value, None, Some(srev)));
                }
                self.write_volume(
                    Volume {
                        state: VolumeState::Deleted,
                        ..v
                    },
                    Some(rev),
                )
            }
        }
    }

    /// Plans recording that `node` removed its kernel state for `incarnation`.
    pub fn teardown_done(&mut self, m: &Model, name: &str, incarnation: Id, node: &str) -> Plan {
        let Some((v, rev)) = m.volume(name) else {
            return Plan::Idle;
        };
        if v.state != VolumeState::Deleting
            || v.incarnation != incarnation
            || v.torn_down.iter().any(|n| n == node)
            || !v.placement.members().any(|mb| mb.node == node)
        {
            return Plan::Idle;
        }
        if let Some(e) = self.retry(m, name) {
            return Plan::Write(e);
        }
        let mut v = v.clone();
        v.torn_down.push(node.to_owned());
        self.write_volume(v, Some(rev))
    }

    /// Plans freeing one orphaned hold, read before its volume. A hold is
    /// orphaned once the volume shows another incarnation, a later attempt,
    /// a pair for its attempt lacking this value, or `deleted`.
    pub fn sweep(&mut self, m: &Model, kind: SlotKind, value: u32) -> Plan {
        let Some((Slot { hold: Some(h), .. }, srev)) = m.slot(kind, value) else {
            return Plan::Idle;
        };
        let Some((v, _)) = m.volume(&h.volume) else {
            return Plan::Blocked(Blocked::LostData);
        };
        let orphan = v.incarnation != h.incarnation
            || v.attempt > h.attempt
            || v.state == VolumeState::Deleted
            || (v.attempt == h.attempt && v.pair.is_some_and(|p| p.get(kind) != value));
        if !orphan {
            return Plan::Idle;
        }
        Plan::Write(self.write_slot(kind, value, None, Some(srev)))
    }
}

/// A member's kernel state is gone if its node was retired or replaced.
fn released(m: &Model, mb: &Member) -> bool {
    m.node(&mb.node)
        .is_some_and(|(n, _)| n.state == NodeState::Retired || n.incarnation != mb.incarnation)
}

/// Deterministic placement. Diskful replicas need capacity and an allowed
/// zone and are ranked by free bytes, then a per-volume hash, then name. All
/// members, the diskless witness included, sit in distinct failure domains.
pub fn place(m: &Model, req: &Request) -> Option<Placement> {
    if req.size_bytes == 0
        || req.name.is_empty()
        || req.name.len() > 63
        || req.zones.len() > MAX_NODES
        || m.nodes().nth(MAX_NODES).is_some()
    {
        return None;
    }
    let active: Vec<&Node> = m
        .nodes()
        .take(MAX_NODES)
        .filter(|n| n.state == NodeState::Active)
        .collect();
    let rank = |n: &Node| {
        (
            Reverse(n.free_bytes),
            mix(&req.name, &n.name),
            n.name.clone(),
        )
    };
    let mut disk: Vec<&Node> = active
        .iter()
        .copied()
        .filter(|n| n.free_bytes >= req.size_bytes)
        .filter(|n| req.zones.is_empty() || req.zones.contains(&n.zone))
        .collect();
    disk.sort_by_cached_key(|n| rank(n));
    let want = match req.layout {
        Layout::ThreeReplicas => 3,
        Layout::TwoPlusWitness => 2,
    };
    let mut domains: Vec<&str> = Vec::new();
    let mut replicas = Vec::new();
    for n in disk {
        if replicas.len() == want {
            break;
        }
        if !domains.contains(&n.failure_domain.as_str()) {
            domains.push(&n.failure_domain);
            replicas.push(member(n));
        }
    }
    if replicas.len() < want {
        return None;
    }
    let witness = match req.layout {
        Layout::ThreeReplicas => None,
        Layout::TwoPlusWitness => {
            let mut candidates: Vec<&Node> = active
                .into_iter()
                .filter(|n| !domains.contains(&n.failure_domain.as_str()))
                .collect();
            candidates.sort_by_cached_key(|n| (mix(&req.name, &n.name), n.name.clone()));
            Some(member(candidates.first()?))
        }
    };
    Some(Placement { replicas, witness })
}

fn member(n: &Node) -> Member {
    Member {
        node: n.name.clone(),
        incarnation: n.incarnation,
    }
}

fn mix(volume: &str, node: &str) -> u64 {
    fnv(&[volume.as_bytes(), node.as_bytes()])
}

/// FNV-1a over separated parts, stable across builds and platforms.
fn fnv(parts: &[&[u8]]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for part in parts {
        for &b in part.iter().chain(&[0xff]) {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
    }
    h
}

#[cfg(test)]
mod tests {
    use super::*;
    use SlotKind::{Minor, Port};

    const T: u64 = TAKEOVER_MS;

    fn put_node(m: &mut Model, name: &str, domain: &str, zone: &str, free_bytes: u64) {
        let node = Node {
            op: 1,
            incarnation: Id::from(fnv(&[name.as_bytes()])),
            name: name.into(),
            state: NodeState::Active,
            node_uid: 2,
            failure_domain: domain.into(),
            zone: zone.into(),
            free_bytes,
        };
        let e = Effect {
            key: Key::Node(name.into()),
            record: Record::Node(node),
            expected: None,
        };
        m.apply(&e).unwrap();
    }

    fn retire(m: &mut Model, name: &str) {
        let (n, rev) = m.node(name).unwrap();
        let n = Node {
            state: NodeState::Retired,
            ..n.clone()
        };
        let e = Effect {
            key: Key::Node(name.into()),
            record: Record::Node(n),
            expected: Some(rev),
        };
        m.apply(&e).unwrap();
    }

    fn cluster() -> Model {
        let mut m = Model::default();
        for (n, d, z, f) in [
            ("n1", "rack-a", "z1", 100),
            ("n2", "rack-b", "z1", 200),
            ("n3", "rack-c", "z2", 300),
            ("n4", "rack-a", "z2", 50),
        ] {
            put_node(&mut m, n, d, z, f);
        }
        m
    }

    fn req(name: &str, layout: Layout) -> Request {
        Request {
            name: name.into(),
            size_bytes: 10,
            layout,
            zones: Vec::new(),
        }
    }

    fn small(range: u32) -> Config {
        Config {
            range,
            ..Config::default()
        }
    }

    fn drive(c: &mut Controller, m: &mut Model, r: &Request, now: u64) -> Plan {
        for _ in 0..64 {
            match c.provision(m, r, now) {
                Plan::Write(e) => {
                    let _ = m.apply(&e);
                }
                p => return p,
            }
        }
        panic!("provision made no progress");
    }

    fn drive_delete(c: &mut Controller, m: &mut Model, name: &str) -> Plan {
        for _ in 0..64 {
            match c.delete(m, name, m.volume(name).unwrap().0.incarnation, true) {
                Plan::Write(e) => {
                    let _ = m.apply(&e);
                }
                p => return p,
            }
        }
        panic!("delete made no progress");
    }

    fn ready(p: Plan) -> Volume {
        match p {
            Plan::Ready(v) => v,
            p => panic!("expected ready, got {p:?}"),
        }
    }

    fn holds(m: &Model) -> Vec<(SlotKind, u32, Hold)> {
        [Minor, Port]
            .into_iter()
            .flat_map(move |k| {
                m.slots(k)
                    .filter_map(move |(v, s, _)| s.hold.clone().map(|h| (k, v, h)))
            })
            .collect()
    }

    fn current(v: &Volume) -> Vec<(SlotKind, u32, Hold)> {
        let h = Hold {
            volume: v.name.clone(),
            incarnation: v.incarnation,
            attempt: v.attempt,
        };
        let p = v.pair.unwrap();
        vec![(Minor, p.minor, h.clone()), (Port, p.port.into(), h)]
    }

    fn sweep_all(m: &mut Model) {
        let mut s = Controller::new(Config::default(), 99);
        for kind in [Minor, Port] {
            let values: Vec<u32> = m.slots(kind).map(|(v, _, _)| v).collect();
            for v in values {
                if let Plan::Write(e) = s.sweep(m, kind, v) {
                    m.apply(&e).unwrap();
                }
            }
        }
    }

    fn names(p: &Placement) -> Vec<&str> {
        p.replicas.iter().map(|x| x.node.as_str()).collect()
    }

    #[test]
    fn provisions_and_stays_stable() {
        let mut m = cluster();
        let r = req("pg", Layout::TwoPlusWitness);
        let v = ready(drive(
            &mut Controller::new(Config::default(), 1),
            &mut m,
            &r,
            0,
        ));
        assert_eq!(names(&v.placement), ["n3", "n2"]);
        assert_eq!(
            m.node(&v.placement.witness.clone().unwrap().node)
                .unwrap()
                .0
                .failure_domain,
            "rack-a"
        );
        let p = v.pair.unwrap();
        assert!((1000..1000 + MAX_SLOT_VALUES).contains(&p.minor));
        assert!((7000..7000 + MAX_SLOT_VALUES).contains(&u32::from(p.port)));
        assert_eq!(holds(&m), current(&v));
        let again = Controller::new(Config::default(), 2).provision(&m, &r, 0);
        assert_eq!(again, Plan::Ready(v));
        let bigger = Request {
            size_bytes: 20,
            ..r
        };
        assert_eq!(
            Controller::new(Config::default(), 3).provision(&m, &bigger, 0),
            Plan::Blocked(Blocked::SpecMismatch)
        );
    }

    #[test]
    fn placement_respects_capacity_topology_and_domains() {
        let m = cluster();
        let three = place(&m, &req("a", Layout::ThreeReplicas)).unwrap();
        assert_eq!(names(&three), ["n3", "n2", "n1"]);
        assert!(three.witness.is_none());
        let big = Request {
            size_bytes: 150,
            ..req("a", Layout::ThreeReplicas)
        };
        assert_eq!(place(&m, &big), None);
        let zoned = Request {
            zones: vec!["z2".into()],
            ..req("a", Layout::TwoPlusWitness)
        };
        let p = place(&m, &zoned).unwrap();
        assert_eq!(names(&p), ["n3", "n4"]);
        for (i, name) in ["n3", "n4", "n2"].iter().enumerate() {
            assert_eq!(p.node_id(name).unwrap().get() as usize, i);
        }
        assert_eq!(p.witness.as_ref().unwrap().node, "n2");
        assert_eq!(place(&cluster(), &zoned), Some(p));
        let mut m2 = cluster();
        retire(&mut m2, "n3");
        assert_eq!(place(&m2, &req("a", Layout::ThreeReplicas)), None);
    }

    #[test]
    fn interleaved_controllers_never_share_values() {
        let mut m = cluster();
        let (mut a, mut b) = (Controller::new(small(2), 1), Controller::new(small(2), 2));
        let (ra, rb) = (
            req("a", Layout::TwoPlusWitness),
            req("b", Layout::TwoPlusWitness),
        );
        for _ in 0..64 {
            // Both plan from the same snapshot before either write lands.
            let plans = [a.provision(&m, &ra, 0), b.provision(&m, &rb, 0)];
            for p in plans {
                if let Plan::Write(e) = p {
                    let _ = m.apply(&e);
                }
            }
        }
        let (va, vb) = (
            ready(a.provision(&m, &ra, 0)),
            ready(b.provision(&m, &rb, 0)),
        );
        let (pa, pb) = (va.pair.unwrap(), vb.pair.unwrap());
        assert_ne!(pa.minor, pb.minor);
        assert_ne!(pa.port, pb.port);
        for v in [&va, &vb] {
            for (k, value, h) in current(v) {
                assert_eq!(m.slot(k, value).unwrap().0.hold, Some(h));
            }
        }
    }

    #[test]
    fn replayed_writes_conflict() {
        let mut m = cluster();
        let mut c = Controller::new(Config::default(), 1);
        let r = req("pg", Layout::ThreeReplicas);
        let mut log = Vec::new();
        for _ in 0..16 {
            match c.provision(&m, &r, 0) {
                Plan::Write(e) => {
                    m.apply(&e).unwrap();
                    log.push(e);
                }
                p => {
                    ready(p);
                    break;
                }
            }
        }
        let before = m.clone();
        for e in &log {
            assert_eq!(m.apply(e), Err(Conflict));
        }
        assert_eq!(m, before);
    }

    #[test]
    fn crash_after_each_step_then_takeover_and_late_write() {
        for k in 0..8 {
            let mut m = cluster();
            let r = req("pg", Layout::TwoPlusWitness);
            let mut a = Controller::new(Config::default(), 1);
            let mut late = None;
            for i in 0..=k {
                if let Plan::Write(e) = a.provision(&m, &r, 0) {
                    if i == k {
                        late = Some(e);
                    } else {
                        m.apply(&e).unwrap();
                    }
                }
            }
            drop(a);
            let mut c = Controller::new(Config::default(), 2);
            let v = match drive(&mut c, &mut m, &r, 0) {
                Plan::Wait => ready(drive(&mut c, &mut m, &r, T)),
                p => ready(p),
            };
            if let Some(e) = late {
                let _ = m.apply(&e);
            }
            assert_eq!(
                c.provision(&m, &r, T),
                Plan::Ready(v.clone()),
                "crash after {k} writes"
            );
            sweep_all(&mut m);
            assert_eq!(holds(&m), current(&v), "crash after {k} writes");
        }
    }

    #[test]
    fn sweeper_beats_adoption_and_attempt_ends() {
        let mut m = cluster();
        let r = req("pg", Layout::TwoPlusWitness);
        let mut a = Controller::new(Config::default(), 1);
        for _ in 0..16 {
            match a.provision(&m, &r, 0) {
                Plan::Write(Effect {
                    record:
                        Record::Volume(Volume {
                            state: VolumeState::Ready,
                            ..
                        }),
                    ..
                }) => break,
                Plan::Write(e) => {
                    m.apply(&e).unwrap();
                }
                p => panic!("{p:?}"),
            }
        }
        let mut c = Controller::new(Config::default(), 2);
        assert_eq!(c.provision(&m, &r, 0), Plan::Wait);
        let Plan::Write(bump) = c.provision(&m, &r, T) else {
            panic!("no takeover")
        };
        m.apply(&bump).unwrap();
        let Plan::Write(adopt) = c.provision(&m, &r, T) else {
            panic!("no adoption")
        };
        let minor = m.volume("pg").unwrap().0.pair.unwrap().minor;
        let Plan::Write(free) = Controller::new(Config::default(), 3).sweep(&m, Minor, minor)
        else {
            panic!("older hold not orphaned")
        };
        m.apply(&free).unwrap();
        assert_eq!(m.apply(&adopt), Err(Conflict));
        let v = ready(drive(&mut c, &mut m, &r, T));
        assert_eq!(v.attempt, 3);
        sweep_all(&mut m);
        assert_eq!(holds(&m), current(&v));
    }

    #[test]
    fn delete_waits_for_teardown_then_recycles_and_reuses() {
        let mut m = cluster();
        let mut c = Controller::new(small(1), 1);
        let (ra, rb) = (
            req("a", Layout::ThreeReplicas),
            req("b", Layout::ThreeReplicas),
        );
        let va = ready(drive(&mut c, &mut m, &ra, 0));
        assert_eq!(
            drive(&mut c, &mut m, &rb, 0),
            Plan::Blocked(Blocked::Exhausted)
        );
        let missing = |p: Plan| match p {
            Plan::Blocked(Blocked::Teardown(n)) => n,
            p => panic!("{p:?}"),
        };
        assert_eq!(missing(drive_delete(&mut c, &mut m, "a")).len(), 3);
        for node in ["n3", "n2"] {
            if let Plan::Write(e) = c.teardown_done(&m, "a", va.incarnation, node) {
                m.apply(&e).unwrap();
            }
        }
        assert_eq!(missing(drive_delete(&mut c, &mut m, "a")), ["n1"]);
        let Plan::Write(stale) =
            Controller::new(small(1), 9).teardown_done(&m, "a", va.incarnation, "n1")
        else {
            panic!("no teardown write")
        };
        retire(&mut m, "n1");
        assert_eq!(c.delete(&m, "a", va.incarnation, false), Plan::Wait);
        assert_eq!(drive_delete(&mut c, &mut m, "a"), Plan::Deleted);
        assert!(holds(&m).is_empty());
        let vb = ready(drive(&mut c, &mut m, &rb, 0));
        assert_eq!(vb.pair, va.pair);
        assert_eq!(
            drive(&mut c, &mut m, &ra, 0),
            Plan::Blocked(Blocked::Exhausted)
        );
        let (a2, _) = m.volume("a").unwrap();
        assert_ne!(a2.incarnation, va.incarnation);
        assert_eq!((a2.attempt, a2.state), (1, VolumeState::Pending));
        assert_eq!(m.apply(&stale), Err(Conflict));
        assert_eq!(c.delete(&m, "a", va.incarnation, true), Plan::Deleted);
        assert_eq!(holds(&m), current(&vb));
    }

    #[test]
    fn attempt_limit_enters_deleting() {
        let mut m = cluster();
        let mut c = Controller::new(
            Config {
                max_attempts: 1,
                ..Config::default()
            },
            1,
        );
        let r = req("pg", Layout::TwoPlusWitness);
        for _ in 0..2 {
            let Plan::Write(e) = c.provision(&m, &r, 0) else {
                panic!("expected write")
            };
            m.apply(&e).unwrap();
        }
        let minor = m.volume("pg").unwrap().0.pair.unwrap().minor;
        let hold = Hold {
            volume: "other".into(),
            incarnation: 5,
            attempt: 1,
        };
        let foreign = Effect {
            key: Key::Slot(Minor, minor),
            record: Record::Slot(Slot {
                op: 5,
                hold: Some(hold),
            }),
            expected: None,
        };
        m.apply(&foreign).unwrap();
        let Plan::Write(e) = c.provision(&m, &r, 0) else {
            panic!("expected write")
        };
        assert!(matches!(&e.record, Record::Volume(v) if v.state == VolumeState::Deleting));
        m.apply(&e).unwrap();
        assert_eq!(c.provision(&m, &r, 0), Plan::Blocked(Blocked::Deleting));
    }

    #[test]
    fn admission_cap_and_lost_volume() {
        let mut m = cluster();
        let mut c = Controller::new(
            Config {
                max_volumes: 1,
                ..Config::default()
            },
            1,
        );
        ready(drive(&mut c, &mut m, &req("a", Layout::TwoPlusWitness), 0));
        assert_eq!(
            c.provision(&m, &req("b", Layout::TwoPlusWitness), 0),
            Plan::Blocked(Blocked::Admission)
        );
        let hold = Hold {
            volume: "ghost".into(),
            incarnation: 1,
            attempt: 1,
        };
        let ghost = Effect {
            key: Key::Slot(Port, 9000),
            record: Record::Slot(Slot {
                op: 5,
                hold: Some(hold),
            }),
            expected: None,
        };
        m.apply(&ghost).unwrap();
        assert_eq!(c.sweep(&m, Port, 9000), Plan::Blocked(Blocked::LostData));
    }

    #[test]
    fn refuses_wrap_and_preserves_last_tcp_port() {
        let valid = Config {
            port_base: 65535,
            range: 1,
            ..Config::default()
        };
        assert!(valid.valid());
        assert!(!Config { range: 2, ..valid }.valid());
        assert!(
            !Config {
                minor_base: u32::MAX,
                ..valid
            }
            .valid()
        );
        assert!(
            !Config {
                port_base: 0,
                ..valid
            }
            .valid()
        );
        let mut c = Controller::new(valid, 1);
        let mut m = cluster();
        let r = req("a", Layout::ThreeReplicas);
        let v = ready(drive(&mut c, &mut m, &r, 0));
        assert_eq!(v.pair.unwrap().port, 65535);
        assert_eq!(
            c.provision(
                &m,
                &Request {
                    zones: vec!["z1".into()],
                    ..r
                },
                0
            ),
            Plan::Blocked(Blocked::SpecMismatch)
        );
    }

    #[test]
    fn same_name_races_have_one_winning_incarnation() {
        for different in [false, true] {
            let mut m = cluster();
            let mut a = Controller::new(small(2), 1);
            let mut b = Controller::new(small(2), 2);
            let r = req("pg", Layout::TwoPlusWitness);
            let mut other = r.clone();
            if different {
                other.size_bytes += 1;
            }
            let Plan::Write(win) = a.provision(&m, &r, 0) else {
                panic!()
            };
            let Plan::Write(lose) = b.provision(&m, &other, 0) else {
                panic!()
            };
            m.apply(&win).unwrap();
            assert_eq!(m.apply(&lose), Err(Conflict));
            let v = ready(drive(&mut a, &mut m, &r, 0));
            assert_eq!(holds(&m), current(&v));
            let want = if different {
                Plan::Blocked(Blocked::SpecMismatch)
            } else {
                Plan::Ready(v)
            };
            assert_eq!(b.provision(&m, &other, 0), want);
        }
    }
}
