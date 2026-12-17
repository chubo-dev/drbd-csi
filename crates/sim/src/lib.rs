//! Deterministic simulation harness for the DRBD CSI driver.
//!
//! [`run`] drives one real [`Core`] per diskful node against a separate model
//! of backing storage, DRBD and the store. Time, command delays, lost
//! acknowledgements, partitions, reboots, stalls and stale watches come from a
//! seed. The model, not the core, decides what actually happened, and a
//! checker compares that with the safety rules of `docs/design/ownership.md`.
//! Healing is checked separately: once faults stop, the volume must converge
//! within a bound. The harness never touches real devices.

#![forbid(unsafe_code)]

use std::collections::VecDeque;
use std::fmt;

use drbd_csi_core::{
    Action, BootId, Command, CommandId, Core, Decision, Desired, Disk, Event, FormerOwner,
    FormerOwners, Generation, Hold, Incarnation, Input, Lineage, Link, NodeId, Observed, Outcome,
    Policy, Release, ReleaseEvidence, Role, Storage, StoreRead, Target, Tri, VolumeId,
};

const N: usize = 3;
const VOL: VolumeId = VolumeId::new(1).unwrap();
const INC: Incarnation = Incarnation(0x5eed);
const EPISODE_TICKS: u64 = 150;
const SETUP_TICKS: u64 = 400;
const HEAL_TICKS: u64 = 800;
const FENCE_AFTER: u64 = 40;
const TRACE: usize = 32;

/// Replica layout of the simulated volume. Node 2 is the witness in
/// [`Topology::TwoDataWitness`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Topology {
    /// Two diskful replicas and a diskless tie-breaker, `M = 1`.
    TwoDataWitness,
    /// Three diskful replicas, `M = 2` with a verified write floor of 2.
    ThreeData,
}

impl Topology {
    fn policy(self) -> Policy {
        match self {
            Self::TwoDataWitness => Policy {
                diskful: 2,
                min_redundancy: 1,
                verified_write_floor: None,
            },
            Self::ThreeData => Policy {
                diskful: 3,
                min_redundancy: 2,
                verified_write_floor: Some(2),
            },
        }
    }

    fn is_data(self, node: usize) -> bool {
        node < 2 || self == Self::ThreeData
    }
}

/// One fault episode of 150 ticks. `A` is the owner at the
/// start of the episode and `B` another diskful node.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Episode {
    /// Transfer A to B with all networks up.
    Clean,
    /// A loses the store and its link to B, then ownership moves to B. A has
    /// no R1, so the controller power-fences it until healing.
    Blocked,
    /// A–B replication link cut while the third node sees both, then transfer.
    Asymmetric,
    /// One agent stops stepping and executing for a while, then transfer.
    Stall,
    /// One agent reads only a stale, non-linearizable watch, then transfer.
    StaleWatch,
    /// Power-cycle a random node, possibly mid-command.
    Reboot,
    /// Delete the volume.
    Delete,
}

/// Episodes drawn for random schedules. [`Episode::Delete`] may be appended.
pub const EPISODES: [Episode; 6] = [
    Episode::Clean,
    Episode::Blocked,
    Episode::Asymmetric,
    Episode::Stall,
    Episode::StaleWatch,
    Episode::Reboot,
];

/// Harness options. The default is the honest harness with a random schedule.
#[derive(Clone, Debug, Default)]
pub struct Config {
    /// Negative control: after setup, observations claim quorum, release,
    /// coverage and no peer Primary, and the shell skips promote
    /// revalidation. The checker must catch the result.
    pub lie: bool,
    /// Fixed topology and episodes instead of ones drawn from the seed.
    pub script: Option<(Topology, Vec<Episode>)>,
    /// Ticks allowed for healing, default 800.
    pub heal_ticks: Option<u64>,
}

/// What the checker found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Two nodes acknowledged writes while both were Primary.
    OverlappingWriters,
    /// A promotion took effect without kernel quorum.
    PromotionWithoutQuorum,
    /// Backing storage was deleted while attached, Primary or mounted.
    DeleteAttached,
    /// A writer lacked an acknowledged write, or live data was deleted.
    AckedWriteLost,
    /// The volume did not converge within the healing bound.
    Liveness,
}

impl Kind {
    /// True for safety violations, false for missed liveness.
    #[must_use]
    pub fn is_safety(self) -> bool {
        self != Self::Liveness
    }
}

/// A failed run with enough context to replay it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Failure {
    /// Seed to replay with the same [`Config`].
    pub seed: u64,
    /// Tick of detection.
    pub tick: u64,
    /// Violated property.
    pub kind: Kind,
    /// Short description.
    pub detail: String,
    /// Last events before detection, oldest first.
    pub trace: Vec<String>,
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "seed={:#x} tick={} {:?}: {}\ntrace: {}",
            self.seed,
            self.tick,
            self.kind,
            self.detail,
            self.trace.join(" | ")
        )
    }
}

impl std::error::Error for Failure {}

/// Summary of a passing run. Equal seeds and configs give equal reports.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    /// Topology used.
    pub topology: Topology,
    /// Episodes run after setup.
    pub episodes: Vec<Episode>,
    /// Total ticks.
    pub ticks: u64,
    /// Acknowledged writes.
    pub writes: u64,
    /// Ownership transfers.
    pub transfers: u64,
    /// Promotions that took effect.
    pub promotions: u64,
    /// FNV-1a digest of the full event trace.
    pub digest: u64,
}

/// Runs the honest harness with a schedule drawn from `seed`.
///
/// # Errors
///
/// Returns the first safety violation, or a liveness failure if the volume
/// does not converge after the faults stop.
pub fn run(seed: u64) -> Result<Report, Failure> {
    run_with(seed, &Config::default())
}

/// Runs the harness with explicit options.
///
/// # Errors
///
/// As [`run`].
pub fn run_with(seed: u64, config: &Config) -> Result<Report, Failure> {
    let mut rng = Rng(seed);
    let (topology, episodes) = match &config.script {
        Some((t, e)) => (*t, e.clone()),
        None => {
            let t = if rng.chance(2) {
                Topology::TwoDataWitness
            } else {
                Topology::ThreeData
            };
            let mut e: Vec<Episode> = (0..3 + rng.below(4))
                .map(|_| EPISODES[rng.below(EPISODES.len() as u64) as usize])
                .collect();
            if rng.chance(3) {
                e.push(Episode::Delete);
            }
            (t, e)
        }
    };
    let mut sim = Sim::new(seed, rng, topology);
    sim.event(format!("start {topology:?} {episodes:?}"));

    // First use with faults, including a reboot while Create may be queued.
    sim.faults = true;
    let victim = sim.random_data(None);
    let at = 1 + sim.rng.below(4);
    let down = 3 + sim.rng.below(8);
    for k in 0..20 {
        if k == at {
            sim.event(format!("n{victim} reboot during create"));
            sim.power_off(victim, sim.now + down);
        }
        sim.tick()?;
    }
    sim.heal(SETUP_TICKS)?;

    sim.faults = true;
    sim.lie = config.lie;
    for &e in &episodes {
        sim.episode(e)?;
    }
    sim.heal(config.heal_ticks.unwrap_or(HEAL_TICKS))?;
    Ok(Report {
        topology,
        episodes,
        ticks: sim.now,
        writes: sim.writes,
        transfers: sim.transfers,
        promotions: sim.promotions,
        digest: sim.digest,
    })
}

/// SplitMix64.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    fn chance(&mut self, one_in: u64) -> bool {
        self.below(one_in) == 0
    }
}

fn nid(i: usize) -> NodeId {
    NodeId::new(i as u8).expect("node index in range")
}

fn tri(b: bool) -> Tri {
    if b { Tri::Yes } else { Tri::No }
}

/// Ground truth of one node plus its agent shell.
struct Node {
    data: bool,
    up: bool,
    down_until: u64,
    fenced: bool,
    boot: u64,
    // Kernel and disk truth.
    storage: Storage,
    attached: bool,
    connected: bool,
    primary: bool,
    mounted: bool,
    wrote: bool,
    /// Write ids on this disk, strictly increasing.
    log: Vec<u32>,
    // Agent shell.
    core: Core,
    queue: VecDeque<(u64, Command)>,
    acks: VecDeque<(CommandId, Outcome)>,
    seq: u64,
    reads: u64,
    known_gen: u64,
    revoked_gen: u64,
    cached: Option<Desired>,
    last: Option<Decision>,
    // Faults.
    stalled_until: u64,
    stale_until: u64,
    store_cut: bool,
}

impl Node {
    fn new(i: usize, data: bool) -> Self {
        Self {
            data,
            up: true,
            down_until: 0,
            fenced: false,
            boot: 1,
            storage: Storage::Absent,
            attached: false,
            connected: !data,
            primary: false,
            mounted: false,
            wrote: false,
            log: Vec::new(),
            core: Core::new(nid(i)),
            queue: VecDeque::new(),
            acks: VecDeque::new(),
            seq: 0,
            reads: 0,
            known_gen: 0,
            revoked_gen: 0,
            cached: None,
            last: None,
            stalled_until: 0,
            stale_until: 0,
            store_cut: false,
        }
    }
}

/// Store contents written by the controller and agents.
struct Store {
    /// Current attachment generation (`gen` is reserved in edition 2024).
    gen_no: u64,
    owner: usize,
    former: Vec<FormerOwner>,
    deleted: bool,
    /// The owner published after passing every promotion guard.
    confirmed: bool,
    transfer_at: u64,
}

struct Sim {
    seed: u64,
    rng: Rng,
    topology: Topology,
    now: u64,
    lie: bool,
    faults: bool,
    fence_ok: bool,
    nodes: Vec<Node>,
    /// Replication links cut between node pairs.
    cut: [[bool; N]; N],
    store: Store,
    acked_last: Option<u32>,
    next_write: u32,
    trace: VecDeque<String>,
    digest: u64,
    failure: Option<Failure>,
    writes: u64,
    transfers: u64,
    promotions: u64,
}

impl Sim {
    fn new(seed: u64, rng: Rng, topology: Topology) -> Self {
        Self {
            seed,
            rng,
            topology,
            now: 0,
            lie: false,
            faults: false,
            fence_ok: false,
            nodes: (0..N).map(|i| Node::new(i, topology.is_data(i))).collect(),
            cut: [[false; N]; N],
            store: Store {
                gen_no: 1,
                owner: 0,
                former: Vec::new(),
                deleted: false,
                confirmed: false,
                transfer_at: 0,
            },
            acked_last: None,
            next_write: 1,
            trace: VecDeque::new(),
            digest: 0xcbf2_9ce4_8422_2325,
            failure: None,
            writes: 0,
            transfers: 0,
            promotions: 0,
        }
    }

    fn event(&mut self, s: String) {
        let line = format!("t{} {s}", self.now);
        for b in line.bytes() {
            self.digest = (self.digest ^ u64::from(b)).wrapping_mul(0x100_0000_01b3);
        }
        if self.trace.len() == TRACE {
            self.trace.pop_front();
        }
        self.trace.push_back(line);
    }

    fn fail(&self, kind: Kind, detail: String) -> Failure {
        Failure {
            seed: self.seed,
            tick: self.now,
            kind,
            detail,
            trace: self.trace.iter().cloned().collect(),
        }
    }

    fn violate(&mut self, kind: Kind, detail: String) {
        if self.failure.is_none() {
            self.event(format!("VIOLATION {kind:?}"));
            self.failure = Some(self.fail(kind, detail));
        }
    }

    fn random_data(&mut self, exclude: Option<usize>) -> usize {
        let c: Vec<usize> = (0..N)
            .filter(|&j| self.nodes[j].data && Some(j) != exclude)
            .collect();
        c[self.rng.below(c.len() as u64) as usize]
    }

    fn set_cut(&mut self, a: usize, b: usize, cut: bool) {
        self.event(format!("link n{a}-n{b} cut={cut}"));
        self.cut[a][b] = cut;
        self.cut[b][a] = cut;
    }

    fn linked(&self, i: usize, j: usize) -> bool {
        let (a, b) = (&self.nodes[i], &self.nodes[j]);
        i != j && a.up && b.up && a.connected && b.connected && !self.cut[i][j]
    }

    fn peers(&self, i: usize) -> Vec<usize> {
        (0..N).filter(|&j| self.linked(i, j)).collect()
    }

    /// Majority of the three voters, counting this node.
    fn quorum(&self, i: usize) -> bool {
        self.nodes[i].up && self.nodes[i].connected && self.peers(i).len() + 1 >= 2
    }

    fn tick(&mut self) -> Result<(), Failure> {
        for i in 0..N {
            let n = &self.nodes[i];
            if !n.up && !n.fenced && n.down_until <= self.now {
                self.power_on(i);
            }
        }
        self.controller();
        for i in 0..N {
            self.agent(i);
        }
        self.workload();
        // Keep the durability oracle independent of the next successful
        // write. A history can end immediately after loss of the last copy.
        if !self.store.deleted
            && let Some(last) = self.acked_last
            && !self
                .nodes
                .iter()
                .any(|n| n.data && n.log.last() == Some(&last) && n.log.len() == last as usize)
        {
            self.violate(
                Kind::AckedWriteLost,
                format!("no disk retains prefix through {last}"),
            );
        }
        self.resync();
        self.now += 1;
        self.failure.take().map_or(Ok(()), Err)
    }

    fn episode(&mut self, e: Episode) -> Result<(), Failure> {
        let a = self.store.owner;
        let b = self.random_data(Some(a));
        let x = self.rng.below(N as u64) as usize;
        let y = self.random_data(None);
        let at = self.rng.below(40);
        let span = 5 + self.rng.below(30);
        self.event(format!("episode {e:?} a=n{a} b=n{b}"));
        for k in 0..EPISODE_TICKS {
            let now = self.now;
            match (e, k) {
                (
                    Episode::Clean | Episode::Blocked | Episode::Asymmetric | Episode::StaleWatch,
                    10,
                )
                | (Episode::Stall, 20) => self.transfer(b),
                (Episode::Blocked, 0) => {
                    self.nodes[a].store_cut = true;
                    self.set_cut(a, b, true);
                    self.fence_ok = true;
                }
                (Episode::Blocked, 100) => {
                    self.nodes[a].store_cut = false;
                    self.set_cut(a, b, false);
                    self.fence_ok = false;
                }
                (Episode::Asymmetric, 0) => self.set_cut(a, b, true),
                (Episode::Asymmetric, 90) => self.set_cut(a, b, false),
                (Episode::Stall, 5) => self.nodes[y].stalled_until = now + 35 + span,
                (Episode::StaleWatch, 0) => self.nodes[y].stale_until = now + 50,
                (Episode::Reboot, _) if k == at => {
                    self.event(format!("n{x} reboot"));
                    self.power_off(x, now + span);
                }
                (Episode::Delete, 0) => {
                    self.event("delete volume".into());
                    self.store.deleted = true;
                }
                _ => {}
            }
            self.tick()?;
        }
        Ok(())
    }

    /// Stops all faults, releases fences and waits for convergence.
    fn heal(&mut self, limit: u64) -> Result<(), Failure> {
        self.event("heal".into());
        self.faults = false;
        self.fence_ok = false;
        self.cut = [[false; N]; N];
        let soon = self.now + 5;
        for n in &mut self.nodes {
            n.store_cut = false;
            n.stale_until = 0;
            n.stalled_until = 0;
            n.fenced = false;
            n.down_until = n.down_until.min(soon);
        }
        for _ in 0..limit {
            if self.healthy() {
                return Ok(());
            }
            for i in 0..N {
                let n = &mut self.nodes[i];
                if n.last == Some(Decision::Hold(Hold::RetriesExhausted)) && n.queue.is_empty() {
                    n.core = Core::new(nid(i));
                    n.acks.clear();
                    n.last = None;
                    self.event(format!("n{i} agent restart"));
                }
            }
            self.tick()?;
        }
        if self.healthy() {
            Ok(())
        } else {
            Err(self.fail(Kind::Liveness, "not converged after healing".into()))
        }
    }

    fn healthy(&self) -> bool {
        if self.nodes.iter().any(|n| !n.up) {
            return false;
        }
        let mut data = (0..N).filter(|&j| self.nodes[j].data);
        if self.store.deleted {
            return data.all(|j| self.nodes[j].storage == Storage::Absent);
        }
        let owner = self.store.owner;
        let o = &self.nodes[owner];
        o.primary
            && o.mounted
            && data.all(|j| {
                let n = &self.nodes[j];
                n.attached && n.connected && n.log == o.log && n.primary == (j == owner)
            })
    }

    fn power_off(&mut self, i: usize, until: u64) {
        let created = self.rng.chance(2);
        let n = &mut self.nodes[i];
        if !n.up {
            return;
        }
        // A queued Create may or may not have completed before power loss.
        let creating = n.queue.iter().any(|(_, c)| c.action == Action::Create);
        if created && creating && n.storage == Storage::Absent {
            n.storage = Storage::ProvenBlank;
        }
        n.up = false;
        n.down_until = until;
        n.primary = false;
        n.mounted = false;
        n.attached = false;
        n.connected = false;
        n.wrote = false;
        n.queue.clear();
        n.acks.clear();
        n.cached = None;
    }

    fn power_on(&mut self, i: usize) {
        let n = &mut self.nodes[i];
        n.up = true;
        n.boot += 1;
        n.connected = !n.data;
        let boot = n.boot;
        self.event(format!("n{i} up boot {boot}"));
    }

    fn fence(&mut self, i: usize) {
        self.event(format!("fence n{i}"));
        self.power_off(i, u64::MAX);
        self.nodes[i].fenced = true;
    }

    fn transfer(&mut self, to: usize) {
        let from = self.store.owner;
        if self.store.deleted || from == to {
            return;
        }
        let mut former = if self.store.confirmed {
            Vec::new()
        } else {
            std::mem::take(&mut self.store.former)
        };
        if !former.iter().any(|f| f.node == nid(from)) {
            former.push(FormerOwner {
                node: nid(from),
                boot: BootId(self.nodes[from].boot),
                release: None,
            });
        }
        former.retain(|f| f.node != nid(to));
        for f in &mut former {
            f.release = None;
        }
        self.store = Store {
            gen_no: self.store.gen_no + 1,
            owner: to,
            former,
            deleted: false,
            confirmed: false,
            transfer_at: self.now,
        };
        self.transfers += 1;
        self.event(format!("transfer g{} n{from}->n{to}", self.store.gen_no));
    }

    /// Records R2 for held nodes and fences unreleased former owners.
    fn controller(&mut self) {
        let generation = Generation::new(self.store.gen_no).expect("generation in range");
        let fenced: Vec<bool> = self.nodes.iter().map(|n| n.fenced).collect();
        for f in &mut self.store.former {
            if f.release.is_none() && fenced[usize::from(f.node.get())] {
                f.release = Some(ReleaseEvidence {
                    kind: Release::Fenced,
                    node: f.node,
                    incarnation: INC,
                    generation,
                    boot: f.boot,
                });
            }
        }
        if self.fence_ok && self.now >= self.store.transfer_at + FENCE_AFTER {
            let target = self
                .store
                .former
                .iter()
                .find(|f| f.release.is_none() && !fenced[usize::from(f.node.get())])
                .map(|f| usize::from(f.node.get()));
            if let Some(x) = target {
                self.fence(x);
            }
        }
    }

    fn desired(&self, i: usize) -> Desired {
        Desired {
            generation: Generation::new(self.store.gen_no).expect("generation in range"),
            target: if self.store.deleted {
                Target::Absent
            } else {
                Target::Present
            },
            owner: Some(nid(self.store.owner)),
            boot: BootId(self.nodes[i].boot),
            incarnation: INC,
            store: StoreRead {
                linearizable: true,
                evidence_revision: self.nodes[i].reads,
            },
            former_owners: FormerOwners::from_slice(&self.store.former).expect("few owners"),
            policy: self.topology.policy(),
        }
    }

    fn observe(&mut self, i: usize) -> Observed {
        let peers = self.peers(i);
        let n = &self.nodes[i];
        let disks: Vec<&[u32]> = if n.attached {
            std::iter::once(i)
                .chain(peers.iter().copied())
                .filter(|&j| self.nodes[j].data && self.nodes[j].attached)
                .map(|j| self.nodes[j].log.as_slice())
                .collect()
        } else {
            Vec::new()
        };
        let longest = disks.iter().copied().max_by_key(|d| d.len()).unwrap_or(&[]);
        let current = disks.iter().copied().filter(|d| *d == longest).count();
        let secondaries = peers.iter().filter(|&&j| !self.nodes[j].primary);
        let fenced = (0..N).filter(|&j| self.nodes[j].fenced);
        let mut o = Observed {
            seq: 0,
            boot: BootId(n.boot),
            after_store_revision: n.reads,
            commands_drained: n.queue.is_empty(),
            connected_secondaries: secondaries.fold(0u32, |m, &j| m | 1 << j),
            held_fences: fenced.fold(0u32, |m, j| m | 1 << j),
            incarnation: (n.storage != Storage::Absent).then_some(INC),
            storage: n.storage,
            disk: if n.attached {
                Disk::Attached
            } else {
                Disk::Detached
            },
            link: if n.connected {
                Link::Connected
            } else {
                Link::Disconnected
            },
            role: if n.primary {
                Role::Primary
            } else {
                Role::Secondary
            },
            quorum: tri(self.quorum(i)),
            peer_primary: tri(peers.iter().any(|&j| self.nodes[j].primary)),
            mounted: tri(n.mounted),
            published: tri(n.mounted),
            lineage: if disks.iter().all(|d| longest.starts_with(d)) {
                Lineage::Single
            } else {
                Lineage::Diverged
            },
            up_to_date: u8::try_from(current).unwrap_or(u8::MAX),
            local_up_to_date: n.attached && n.log.as_slice() == longest,
            resync_pending: tri(disks.iter().copied().any(|d| d != n.log.as_slice())),
        };
        if self.lie {
            o.quorum = Tri::Yes;
            o.peer_primary = Tri::No;
            o.lineage = Lineage::Single;
            o.up_to_date = self.topology.policy().diskful;
            o.local_up_to_date = true;
            o.resync_pending = Tri::No;
            o.connected_secondaries = u32::MAX;
            o.held_fences = u32::MAX;
        }
        self.nodes[i].seq += 1;
        o.seq = self.nodes[i].seq;
        o
    }

    /// One agent pass: run due commands serially, read the store, observe,
    /// step the core and record R1 if this node may stand down.
    fn agent(&mut self, i: usize) {
        let now = self.now;
        let n = &self.nodes[i];
        if !n.data || !n.up || n.stalled_until > now {
            return;
        }
        while let Some(&(due, c)) = self.nodes[i].queue.front() {
            if due > now {
                break;
            }
            self.nodes[i].queue.pop_front();
            let outcome = self.execute(i, c);
            let lost = self.faults && self.rng.chance(10);
            let tag = if lost { " ack-lost" } else { "" };
            let g = c.generation.get();
            self.event(format!("n{i} {:?} g{g} {outcome:?}{tag}", c.action));
            if !lost {
                self.nodes[i].acks.push_back((c.id, outcome));
            }
        }
        let fresh = !self.nodes[i].store_cut && self.nodes[i].stale_until <= now;
        let desired = if fresh {
            self.register(i);
            self.nodes[i].reads += 1;
            self.nodes[i].known_gen = self.store.gen_no;
            let d = self.desired(i);
            self.nodes[i].cached = Some(d);
            d
        } else {
            let Some(mut d) = self.nodes[i].cached else {
                return;
            };
            d.store.linearizable = false;
            d
        };
        let observed = self.observe(i);
        let event = match self.nodes[i].acks.pop_front() {
            Some((id, outcome)) => Event::Completed { id, outcome },
            None => Event::Tick,
        };
        let input = Input {
            now,
            desired,
            observed,
            event,
        };
        let result = self.nodes[i].core.step(VOL, &input);
        match result {
            Ok(Decision::Issue(c)) => {
                let delay = self.delay(c.action);
                self.nodes[i].queue.push_back((now + delay, c));
            }
            Ok(Decision::Converged)
                if fresh
                    && i == self.store.owner
                    && self.nodes[i].primary
                    && self.nodes[i].mounted =>
            {
                self.store.confirmed = true;
            }
            _ => {}
        }
        self.nodes[i].last = result.ok();
        if fresh {
            self.revoke(i);
        }
    }

    fn delay(&mut self, action: Action) -> u64 {
        if !self.faults {
            1
        } else if matches!(action, Action::Promote | Action::Publish) && self.rng.chance(6) {
            // Late enough to outlive the acknowledgement timeout.
            20 + self.rng.below(26)
        } else {
            1 + self.rng.below(4)
        }
    }

    /// A rebooted node replaces its former-owner entry, voiding old release.
    fn register(&mut self, i: usize) {
        let boot = BootId(self.nodes[i].boot);
        for f in &mut self.store.former {
            if f.node == nid(i) && f.boot != boot {
                *f = FormerOwner {
                    node: f.node,
                    boot,
                    release: None,
                };
            }
        }
    }

    /// R1: drained, unmounted and read back Secondary, then recorded.
    fn revoke(&mut self, i: usize) {
        let n = &self.nodes[i];
        if self.store.owner == i
            || n.primary
            || n.mounted
            || !n.queue.is_empty()
            || n.core.in_flight(VOL).is_some()
        {
            return;
        }
        let (node, boot, g) = (nid(i), BootId(n.boot), self.store.gen_no);
        let generation = Generation::new(g).expect("generation in range");
        let pending = self
            .store
            .former
            .iter_mut()
            .find(|f| f.node == node && f.boot == boot && f.release.is_none());
        if let Some(f) = pending {
            f.release = Some(ReleaseEvidence {
                kind: Release::Revoked,
                node,
                incarnation: INC,
                generation,
                boot,
            });
            self.nodes[i].revoked_gen = g;
            self.event(format!("n{i} revoked g{g}"));
        }
    }

    /// Shell revalidation, then the kernel and disk effect.
    fn execute(&mut self, i: usize, c: Command) -> Outcome {
        let quorum = self.quorum(i);
        let peer_primary = self.peers(i).iter().any(|&j| self.nodes[j].primary);
        let (lie, deleted) = (self.lie, self.store.deleted);
        let g = c.generation.get();
        let n = &mut self.nodes[i];
        let stale = c.boot != BootId(n.boot)
            || g < n.known_gen
            || (matches!(c.action, Action::Promote | Action::Publish) && g <= n.revoked_gen);
        // Even if the local watch has not advanced, a delayed writer action
        // requires a current store read and matching ownership at execution.
        let recheck = matches!(c.action, Action::Promote | Action::Publish)
            && (deleted
                || self.store.owner != i
                || n.store_cut
                || n.stale_until > self.now
                || g != self.store.gen_no
                || !quorum
                || peer_primary);
        if stale || (recheck && !lie) {
            return Outcome::Refused;
        }
        let mut violation = None;
        let ok = match c.action {
            Action::Create => {
                let ok = n.storage == Storage::Absent;
                if ok {
                    n.storage = Storage::ProvenBlank;
                }
                ok
            }
            Action::Initialize => {
                let ok = n.storage == Storage::ProvenBlank && !n.attached;
                if ok {
                    n.storage = Storage::Initialized;
                    n.log.clear();
                }
                ok
            }
            Action::Attach => {
                n.attached |= n.storage == Storage::Initialized;
                n.attached
            }
            Action::Connect => {
                n.connected |= n.attached;
                n.connected
            }
            // DRBD refuses a second Primary among connected peers [T1].
            Action::Promote => {
                let ok = n.attached && n.connected && !peer_primary;
                if ok && !quorum {
                    violation = Some((Kind::PromotionWithoutQuorum, format!("n{i} g{g}")));
                }
                n.primary |= ok;
                ok
            }
            Action::Publish => {
                n.mounted |= n.primary;
                n.mounted
            }
            Action::Unpublish => {
                n.mounted = false;
                true
            }
            Action::Demote => {
                let ok = !n.mounted;
                if ok {
                    n.primary = false;
                    n.wrote = false;
                }
                ok
            }
            Action::Detach => {
                let ok = !n.primary && !n.mounted;
                if ok {
                    n.attached = false;
                    n.connected = false;
                }
                ok
            }
            Action::Delete => {
                if n.attached || n.primary || n.mounted {
                    violation = Some((Kind::DeleteAttached, format!("n{i}")));
                } else if !deleted {
                    violation = Some((Kind::AckedWriteLost, format!("n{i} deleted live data")));
                }
                n.storage = Storage::Absent;
                n.log.clear();
                n.attached = false;
                n.connected = false;
                n.primary = false;
                n.mounted = false;
                true
            }
        };
        if let Some((kind, detail)) = violation {
            self.violate(kind, detail);
        }
        if ok && c.action == Action::Promote {
            self.promotions += 1;
        }
        if ok {
            Outcome::Succeeded
        } else {
            Outcome::Refused
        }
    }

    /// Each mounted Primary with quorum and enough in-sync copies writes once.
    fn workload(&mut self) {
        if self.store.deleted {
            return;
        }
        let need = usize::from(self.topology.policy().min_redundancy);
        for i in 0..N {
            let n = &self.nodes[i];
            if !(n.data
                && n.primary
                && n.mounted
                && n.attached
                && n.stalled_until <= self.now
                && self.quorum(i))
            {
                continue;
            }
            let copies: Vec<usize> = self
                .peers(i)
                .into_iter()
                .filter(|&j| {
                    let p = &self.nodes[j];
                    p.data && p.attached && p.stalled_until <= self.now && p.log == n.log
                })
                .collect();
            if copies.len() + 1 < need {
                continue;
            }
            // Logs grow only by appending new ids or copying a log they
            // prefix, so holding the newest acknowledged id implies all.
            let missing = self
                .acked_last
                .filter(|w| n.log.last() != Some(w) || n.log.len() != *w as usize);
            let other = (0..N).find(|&j| j != i && self.nodes[j].primary && self.nodes[j].wrote);
            if let Some(w) = missing {
                self.violate(Kind::AckedWriteLost, format!("n{i} lacks acked write {w}"));
            }
            if let Some(j) = other {
                self.violate(Kind::OverlappingWriters, format!("n{i} and n{j}"));
            }
            let w = self.next_write;
            self.next_write += 1;
            for j in copies.into_iter().chain([i]) {
                self.nodes[j].log.push(w);
            }
            self.nodes[i].wrote = true;
            self.acked_last = Some(w);
            self.writes += 1;
        }
    }

    /// Connected disks whose log is a strict prefix of a peer's catch up.
    /// Diverged logs stay apart.
    fn resync(&mut self) {
        for i in 0..N {
            for j in self.peers(i) {
                let (a, b) = (&self.nodes[i], &self.nodes[j]);
                if a.data
                    && b.data
                    && a.attached
                    && b.attached
                    && a.stalled_until <= self.now
                    && b.stalled_until <= self.now
                    && b.log.len() > a.log.len()
                    && b.log.starts_with(&a.log)
                {
                    let log = b.log.clone();
                    self.nodes[i].log = log;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn script(t: Topology, e: &[Episode]) -> Config {
        Config {
            script: Some((t, e.to_vec())),
            ..Config::default()
        }
    }

    #[test]
    fn random_seeds_are_safe_and_heal() {
        for seed in 0..40 {
            if let Err(f) = run(seed) {
                panic!("{f}");
            }
        }
    }

    #[test]
    fn every_scripted_episode_is_safe_in_both_topologies() {
        for t in [Topology::TwoDataWitness, Topology::ThreeData] {
            for e in EPISODES.into_iter().chain([Episode::Delete]) {
                for seed in 0..4 {
                    if let Err(f) = run_with(seed, &script(t, &[e])) {
                        panic!("{t:?} {e:?}: {f}");
                    }
                }
            }
        }
    }

    #[test]
    fn replay_is_deterministic() {
        for seed in [3, 0xdead_beef] {
            assert_eq!(run(seed), run(seed));
        }
    }

    #[test]
    fn random_schedules_cover_topologies_and_episodes() {
        let reports: Vec<Report> = (0..40).filter_map(|s| run(s).ok()).collect();
        for t in [Topology::TwoDataWitness, Topology::ThreeData] {
            assert!(reports.iter().any(|r| r.topology == t), "{t:?}");
        }
        for e in EPISODES {
            assert!(reports.iter().any(|r| r.episodes.contains(&e)), "{e:?}");
        }
        assert!(reports.iter().all(|r| r.writes > 0 && r.promotions > 0));
    }

    #[test]
    fn lying_shell_fails_the_checker_reproducibly() {
        let honest = script(Topology::TwoDataWitness, &[Episode::Asymmetric]);
        assert!(run_with(1, &honest).is_ok());
        let lying = Config {
            lie: true,
            ..honest
        };
        let f = run_with(1, &lying).expect_err("negative control must fail");
        assert!(f.kind.is_safety(), "{f}");
        assert_eq!(run_with(1, &lying), Err(f));
    }

    #[test]
    fn healing_bound_is_separate_from_safety() {
        // B cannot promote while A, holding the only other disk, is fenced.
        let mut blocked = script(Topology::TwoDataWitness, &[Episode::Blocked]);
        blocked.heal_ticks = Some(0);
        let f = run_with(2, &blocked).expect_err("blocked without healing");
        assert_eq!(f.kind, Kind::Liveness, "{f}");
        assert!(!f.kind.is_safety());
        blocked.heal_ticks = None;
        assert!(run_with(2, &blocked).is_ok());
    }

    #[test]
    fn loss_is_detected_even_if_no_more_writes_succeed() {
        let mut sim = Sim::new(1, Rng(1), Topology::TwoDataWitness);
        sim.heal(SETUP_TICKS).unwrap();
        assert!(sim.acked_last.is_some());
        for n in &mut sim.nodes {
            n.log.clear();
            n.stalled_until = u64::MAX;
        }
        assert_eq!(sim.tick().unwrap_err().kind, Kind::AckedWriteLost);
    }
}
