//! Strictly fake CSI Identity plus Controller conformance fixture.
//!
//! Nothing here touches devices, DRBD or LVM. By default the ledger
//! lives only in a shared in-memory [`FakeRuntime`]; cloning the runtime and
//! serving it again models a controller restart over the same backend. These
//! services are not registered by any production entry point. The fake
//! Identity uses a distinct plugin name and always reports explicitly
//! unready. ValidateVolumeCapabilities confirms only the single block
//! SINGLE_NODE_WRITER profile for live ledger volumes and implies no
//! attachment. IDs are unique only within this runtime.
//!
//! ControllerPublishVolume records a fake single-writer claim (node and
//! generation) for one of two fixed fake nodes, inside this one runtime
//! only. ControllerUnpublishVolume merely confirms absence; an active claim
//! is cleared only by the test-only [`FakeRuntime::simulate_release`], which
//! models externally completed exclusive release. No real boot, fencing,
//! attachment, durability or storage claim is made.
//!
//! Each claim is bound to the claimant's simulated boot at publish.
//! [`FakeRuntime::simulate_reboot`] advances one fake node's boot by one; a
//! claim bound to an earlier boot is then stranded: no RPC (retry, rival
//! publish, delete, unpublish) and no `simulate_release` can clear, renew or
//! replace it. This only models refusal; it does not detect real reboots,
//! prove writer absence or provide freshness.
//!
//! By default the runtime is volatile. [`FakeRuntime::initialize_journal`]
//! and [`FakeRuntime::reopen_journal`] opt in to recovery across a real
//! process restart from one caller-provided private temporary file (see
//! `journal`). This is a single-writer fixture only: the caller guarantees a
//! fresh exclusive file with no outside access, truncation or rollback; no
//! power-loss, hostile-storage or real ownership claim is made. Any commit
//! failure poisons the runtime permanently (`Unavailable`, including reads).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::File;
use std::sync::{Arc, Mutex};

mod journal;

use tokio::sync::oneshot;
use tonic::{Request, Response, Status};

use crate::MAX_MESSAGE_BYTES;
use crate::v1;
use crate::v1::controller_server::Controller;
use crate::v1::controller_service_capability::{self as csc, rpc::Type as RpcType};
use crate::v1::identity_server::Identity;
use crate::v1::plugin_capability::{self as pc, service::Type as ServiceType};
use crate::v1::volume_capability::{AccessType, access_mode::Mode};

/// Topology key of the single fixed segment.
pub const TOPOLOGY_KEY: &str = "drbd.csi.chubo.dev/zone";
/// Topology value of the single fixed segment.
pub const TOPOLOGY_ZONE: &str = "lab";
/// Fixed size of every fixture volume in bytes (128 MiB).
pub const VOLUME_BYTES: i64 = 128 * 1024 * 1024;
/// Number of volume slots in the fake pool.
pub const SLOTS: usize = 2;
/// Maximum accepted volume name length in bytes.
pub const MAX_NAME_BYTES: usize = 128;

#[derive(Debug, Default)]
struct Ledger {
    /// Volumes keyed by CO-supplied name.
    by_name: BTreeMap<String, v1::Volume>,
    /// Volume ID to name.
    by_id: HashMap<String, String>,
    /// Last issued ID sequence number; never reused.
    last_id: u64,
    /// Armed one-shot pause for the next actual insert.
    create_hook: Option<Hook>,
    /// Armed one-shot pause for the next actual removal.
    delete_hook: Option<Hook>,
    /// Armed one-shot pause for the next actual new claim. Volatile only.
    publish_hook: Option<Hook>,
    /// Single-writer claim bookkeeping for live volume IDs that were ever
    /// published. Removed only when the volume is actually deleted.
    claims: HashMap<String, ClaimState>,
    /// Simulated reboot count per fake node, added to the fixed [`NODES`]
    /// boot. Only [`FakeRuntime::simulate_reboot`] advances it, by one.
    boots: [u64; 2],
    /// Opt-in recovery log; `None` keeps the runtime volatile.
    journal: Option<journal::Journal>,
    /// Set permanently after any journal commit failure.
    poisoned: bool,
}

/// Per-live-ID single-writer state (fake, within one runtime only).
#[derive(Debug, PartialEq, Eq)]
struct ClaimState {
    /// Generation of the most recent claim; starts at 1, kept across release.
    generation: u64,
    /// Node index into [`NODES`] and absolute simulated boot of that node at
    /// publish, holding the active claim, if any. A claim whose boot is no
    /// longer the node's current boot is stranded: nothing in this fixture
    /// can clear, renew or replace it.
    node: Option<(usize, u64)>,
}

impl Ledger {
    /// Current absolute simulated boot of node `n`. Offsets are bounded on
    /// every path that sets them, so the sum is representable.
    fn current_boot(&self, n: usize) -> u64 {
        NODES[n].1.saturating_add(self.boots[n])
    }

    /// Whether `owner` is bound to its node's current boot.
    fn is_current(&self, owner: (usize, u64)) -> bool {
        owner.1 == self.current_boot(owner.0)
    }

    /// Number of new creates admissible now, shared by CreateVolume
    /// admission and GetCapacity: bounded by free slots and remaining
    /// sequential IDs and, for a journal runtime, by the cumulative
    /// canonical snapshot lines of the next creates each charged a
    /// maximum-length name (independent of the request's spelling), plus
    /// the worst immediate release of existing current-boot writers on each
    /// resulting projection. This covers admission only; it does not
    /// reserve space for any later publish, delete or reboot record, nor
    /// for releases of claims made later, which may still fail and
    /// poison the runtime. Call only under the ledger lock.
    fn available_creates(&self) -> Result<usize, Status> {
        let slots = SLOTS.saturating_sub(self.by_name.len());
        let ids = usize::try_from(u64::MAX - self.last_id).unwrap_or(usize::MAX);
        let limit = slots.min(ids);
        Ok(match &self.journal {
            None => limit,
            Some(j) => journal::creates_that_fit(self, limit, j.remaining()),
        })
    }
}

/// Fixed fake nodes and their distinct simulated boot identifiers. These are
/// not real hosts or boot IDs.
pub const NODES: [(&str, u64); 2] = [("lab-a", 0xa1), ("lab-b", 0xb1)];

/// Read-only observation of an active fake single-writer claim. Also the
/// exact evidence required by [`FakeRuntime::simulate_release`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FakeClaim {
    /// Claimed volume ID.
    pub volume_id: String,
    /// Claimant node ID.
    pub node_id: String,
    /// Simulated boot of the claimant node.
    pub boot: u64,
    /// Claim generation.
    pub generation: u64,
}

fn node_index(node_id: &str) -> Option<usize> {
    NODES.iter().position(|(n, _)| *n == node_id)
}

/// Server side of an armed postcommit pause. Taken out of the ledger with
/// the mutation it belongs to and only used after the lock is released.
#[derive(Debug)]
struct Hook {
    reached: oneshot::Sender<String>,
    release: oneshot::Receiver<()>,
}

impl Hook {
    /// Signals the committed ID, then waits for release. Never rolls back:
    /// an abandoned pause fails the RPC with the mutation still committed.
    async fn pass(self, id: &str) -> Result<(), Status> {
        self.reached
            .send(id.to_owned())
            .map_err(|_| Status::unavailable("fixture pause abandoned"))?;
        self.release
            .await
            .map_err(|_| Status::unavailable("fixture pause abandoned"))
    }
}

/// Test-only handle of a one-shot postcommit pause (fake API only).
///
/// `reached` yields the committed volume ID after the ledger mutation is
/// applied and the lock is released; the RPC then waits for `release`.
/// Dropping either end makes the paused RPC fail `Unavailable` without
/// rolling back the mutation.
#[derive(Debug)]
pub struct PostcommitPause {
    /// Receives the committed volume ID.
    pub reached: oneshot::Receiver<String>,
    /// Send to let the paused RPC return success.
    pub release: oneshot::Sender<()>,
}

#[derive(Clone, Copy)]
enum PauseKind {
    Create,
    Delete,
    Publish,
}

/// Cloneable in-memory fake runtime. Clones share one ledger.
#[derive(Debug, Default, Clone)]
pub struct FakeRuntime {
    ledger: Arc<Mutex<Ledger>>,
}

impl FakeRuntime {
    /// Fake API only: a recoverable runtime over a fresh, empty, private
    /// temporary regular file, exclusively locked for the runtime lifetime.
    /// Rejects a nonempty or already locked file.
    pub fn initialize_journal(file: File) -> std::io::Result<Self> {
        let mut ledger = Ledger::default();
        let journal = journal::initialize(file, &ledger)?;
        ledger.journal = Some(journal);
        Ok(Self {
            ledger: Arc::new(Mutex::new(ledger)),
        })
    }

    /// Fake API only: reopens a log written by [`Self::initialize_journal`]
    /// in a new independent open description of the same file. Rejects a
    /// locked, missing-header, empty, torn, malformed or invalid log; never
    /// falls back to an older prefix.
    pub fn reopen_journal(file: File) -> std::io::Result<Self> {
        let (journal, mut ledger) = journal::reopen(file)?;
        ledger.journal = Some(journal);
        Ok(Self {
            ledger: Arc::new(Mutex::new(ledger)),
        })
    }

    /// Fake API only: pauses the next CreateVolume that actually inserts a
    /// volume, after commit. Errors and compatible replays are not paused.
    /// Before returning success the paused RPC requires the exact committed
    /// name and ID to still map to each other and fails `FailedPrecondition`
    /// if the volume was deleted (or its name reused); last observation only.
    /// Fails `FailedPrecondition` while any pause is armed and not yet hit.
    pub fn arm_create(&self) -> Result<PostcommitPause, Status> {
        self.arm(PauseKind::Create)
    }

    /// Fake API only: pauses the next DeleteVolume that actually removes a
    /// volume, after commit. Errors and missing deletes are not paused.
    /// Fails `FailedPrecondition` while any pause is armed and not yet hit.
    pub fn arm_delete(&self) -> Result<PostcommitPause, Status> {
        self.arm(PauseKind::Delete)
    }

    /// Fake API only: pauses the next ControllerPublishVolume that actually
    /// records a new claim (initial or after simulated release), after
    /// commit. Errors and compatible same-node retries are not paused. Before
    /// returning success the paused RPC compares the current claim with the
    /// exact committed identity and fails `FailedPrecondition` if it changed
    /// or was released; that is a last observation only, never authority.
    /// Fails `FailedPrecondition` while any pause is armed and not yet hit.
    pub fn arm_publish(&self) -> Result<PostcommitPause, Status> {
        self.arm(PauseKind::Publish)
    }

    /// Fake API only: the active single-writer claim on `volume_id`, if any.
    pub fn claim(&self, volume_id: &str) -> Result<Option<FakeClaim>, Status> {
        self.with_ledger(|ledger| {
            let state = ledger.claims.get(volume_id)?;
            let (node, boot) = state.node?;
            Some(FakeClaim {
                volume_id: volume_id.to_owned(),
                node_id: NODES[node].0.to_owned(),
                boot,
                generation: state.generation,
            })
        })
    }

    /// Fake API only: simulates one reboot of fake node `node_id` whose
    /// current absolute boot must equal `expected_boot`, advancing only that
    /// node by exactly one and returning the new boot. Unknown node
    /// (`NotFound`), stale expectation (`FailedPrecondition`) or overflow
    /// (`ResourceExhausted`) change nothing. Claims bound to the previous
    /// boot become stranded; they are never released or reauthorized. No
    /// real host, boot ID or fencing is involved.
    pub fn simulate_reboot(&self, node_id: &str, expected_boot: u64) -> Result<u64, Status> {
        let n = node_index(node_id).ok_or_else(|| Status::not_found("unknown node"))?;
        self.with_ledger(|ledger| {
            if ledger.current_boot(n) != expected_boot {
                return Err(Status::failed_precondition("stale expected boot"));
            }
            let exhausted = || Status::resource_exhausted("simulated boots exhausted");
            let offset = ledger.boots[n].checked_add(1).ok_or_else(exhausted)?;
            let boot = expected_boot.checked_add(1).ok_or_else(exhausted)?;
            ledger.boots[n] = offset;
            Ok(boot)
        })?
    }

    /// Fake API only: simulates an externally completed exclusive release of
    /// exactly the claim described by `evidence`. This stands in for out of
    /// band proof that the writer is gone; it is never derived from any CSI
    /// RPC. Volume, node, boot and generation must all match the active claim
    /// atomically under the ledger lock, otherwise `FailedPrecondition` and no
    /// change. The generation is kept so stale evidence cannot be replayed.
    /// A claim bound to an earlier boot of its node is stranded and is never
    /// released, even with its original evidence.
    pub fn simulate_release(&self, evidence: &FakeClaim) -> Result<(), Status> {
        self.with_ledger(|ledger| {
            let owner = ledger
                .claims
                .get(&evidence.volume_id)
                .filter(|s| s.generation == evidence.generation)
                .and_then(|s| s.node)
                .filter(|&(n, b)| NODES[n].0 == evidence.node_id && b == evidence.boot)
                .ok_or_else(|| {
                    Status::failed_precondition("release evidence does not match active claim")
                })?;
            if !ledger.is_current(owner) {
                return Err(Status::failed_precondition(
                    "claim is bound to an earlier boot and is stranded",
                ));
            }
            let state = ledger
                .claims
                .get_mut(&evidence.volume_id)
                .ok_or_else(|| Status::internal("claim vanished"))?;
            state.node = None;
            Ok(())
        })?
    }

    fn arm(&self, kind: PauseKind) -> Result<PostcommitPause, Status> {
        let (reached_tx, reached) = oneshot::channel();
        let (release, release_rx) = oneshot::channel();
        self.with_ledger(|ledger| {
            if ledger.create_hook.is_some()
                || ledger.delete_hook.is_some()
                || ledger.publish_hook.is_some()
            {
                return Err(Status::failed_precondition(
                    "a fixture pause is already armed",
                ));
            }
            let slot = match kind {
                PauseKind::Create => &mut ledger.create_hook,
                PauseKind::Delete => &mut ledger.delete_hook,
                PauseKind::Publish => &mut ledger.publish_hook,
            };
            *slot = Some(Hook {
                reached: reached_tx,
                release: release_rx,
            });
            Ok(())
        })??;
        Ok(PostcommitPause { reached, release })
    }

    fn with_ledger<T>(&self, f: impl FnOnce(&mut Ledger) -> T) -> Result<T, Status> {
        // Fail closed on poisoning; never held across an await.
        let mut guard = self
            .ledger
            .lock()
            .map_err(|_| Status::internal("fixture state unavailable"))?;
        if guard.poisoned {
            return Err(Status::unavailable("fixture journal failed"));
        }
        if guard.journal.is_none() {
            return Ok(f(&mut guard));
        }
        // Journal runtime: persist actual changes before releasing the lock,
        // any hook or success. Failure poisons permanently, no retry.
        let before = journal::snapshot(&guard);
        let out = f(&mut guard);
        let after = journal::snapshot(&guard);
        if before == after && after.is_some() {
            return Ok(out);
        }
        let ledger = &mut *guard;
        let committed = match (after, ledger.journal.as_mut()) {
            (Some(rec), Some(j)) => j.append(&rec).is_ok(),
            _ => false,
        };
        if !committed {
            ledger.poisoned = true;
            return Err(Status::unavailable("fixture journal failed"));
        }
        Ok(out)
    }
}

fn fake_volume(seq: u64) -> v1::Volume {
    v1::Volume {
        capacity_bytes: VOLUME_BYTES,
        volume_id: format!("fake-{seq:016x}"),
        volume_context: HashMap::new(),
        content_source: None,
        accessible_topology: vec![lab_topology()],
    }
}

fn lab_topology() -> v1::Topology {
    v1::Topology {
        segments: HashMap::from([(TOPOLOGY_KEY.to_owned(), TOPOLOGY_ZONE.to_owned())]),
    }
}

/// Incoming topology with validated, canonical keys (lowercase prefix as
/// required, ASCII-lowercased name) and exact, case-sensitive values.
type Canonical<'a> = BTreeMap<String, &'a str>;

/// Whether `t` is exactly the single lab segment. Keys compare case
/// insensitively (already canonical), values exactly.
fn is_lab(t: &Canonical<'_>) -> bool {
    t.len() == 1 && t.get(TOPOLOGY_KEY).copied() == Some(TOPOLOGY_ZONE)
}

/// One name or value segment: 1..63 ASCII bytes, alphanumeric at both
/// edges, interior alphanumeric, '.', '_' or '-'.
fn valid_segment(s: &str) -> bool {
    let b = s.as_bytes();
    (1..=63).contains(&b.len())
        && b[0].is_ascii_alphanumeric()
        && b[b.len() - 1].is_ascii_alphanumeric()
        && b.iter()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
}

/// Key prefix: 1..63 bytes total lowercase DNS subdomain of nonempty
/// dot-separated labels, each lowercase alphanumeric at the edges with
/// only lowercase alphanumeric or '-' inside.
fn valid_prefix(p: &str) -> bool {
    let lower_alnum = |c: &u8| c.is_ascii_lowercase() || c.is_ascii_digit();
    (1..=63).contains(&p.len())
        && p.split('.').all(|label| {
            let b = label.as_bytes();
            !b.is_empty()
                && lower_alnum(&b[0])
                && lower_alnum(&b[b.len() - 1])
                && b.iter().all(|c| lower_alnum(c) || *c == b'-')
        })
}

/// Validates one incoming topology against the supported subset of the
/// pinned CSI v1.11 Topology rules and returns its canonical form, or
/// `None` if it is empty, malformed, or has keys that collide under ASCII
/// case folding. Supported subset: key is `name` or `prefix/name` (one
/// slash); name and values per [`valid_segment`]; prefix per
/// [`valid_prefix`] and lowercase. Linear in the map size.
fn canonical_topology(t: &v1::Topology) -> Option<Canonical<'_>> {
    if t.segments.is_empty() {
        return None;
    }
    let mut out = BTreeMap::new();
    for (k, v) in &t.segments {
        let (prefix, name) = match k.split_once('/') {
            Some((p, n)) => (Some(p), n),
            None => (None, k.as_str()),
        };
        if !valid_segment(name) || !valid_segment(v) || !prefix.is_none_or(valid_prefix) {
            return None;
        }
        // Prefix is already required lowercase; folding the whole key is
        // then equivalent to folding the name.
        if out.insert(k.to_ascii_lowercase(), v.as_str()).is_some() {
            return None;
        }
    }
    Some(out)
}

fn invalid_topology() -> Status {
    Status::invalid_argument("invalid topology segments")
}

fn valid_name(name: &str) -> bool {
    (1..=MAX_NAME_BYTES).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// Whether one capability is well formed; `Ok(true)` if it is the supported
/// profile (block, SINGLE_NODE_WRITER).
fn capability_supported(cap: &v1::VolumeCapability) -> Result<bool, Status> {
    let (Some(access), Some(mode)) = (&cap.access_type, &cap.access_mode) else {
        return Err(Status::invalid_argument(
            "volume capability needs access type and mode",
        ));
    };
    let mode = Mode::try_from(mode.mode).unwrap_or(Mode::Unknown);
    if mode == Mode::Unknown {
        return Err(Status::invalid_argument("unknown access mode"));
    }
    Ok(matches!(access, AccessType::Block(_)) && mode == Mode::SingleNodeWriter)
}

/// Outcome of stateless validation of a well-formed create request.
struct Checked {
    supported: bool,
    fits_size: bool,
    placeable: bool,
}

fn check_create(req: &v1::CreateVolumeRequest) -> Result<Checked, Status> {
    if !valid_name(&req.name) {
        return Err(Status::invalid_argument(
            "name must be 1..128 ASCII alphanumeric, '-', '_' or '.'",
        ));
    }
    if !req.parameters.is_empty() {
        return Err(Status::invalid_argument("parameters are not supported"));
    }
    if !req.secrets.is_empty() {
        return Err(Status::invalid_argument("secrets are not supported"));
    }
    if req.volume_content_source.is_some() {
        return Err(Status::invalid_argument("content source is not supported"));
    }
    if !req.mutable_parameters.is_empty() {
        return Err(Status::invalid_argument(
            "mutable parameters are not supported",
        ));
    }
    if req.volume_capabilities.len() != 1 {
        return Err(Status::invalid_argument(
            "exactly one volume capability is supported",
        ));
    }
    let supported = capability_supported(&req.volume_capabilities[0])?;

    let fits_size = match &req.capacity_range {
        None => true,
        Some(r) => {
            if r.required_bytes < 0 || r.limit_bytes < 0 {
                return Err(Status::invalid_argument("negative capacity range"));
            }
            if r.required_bytes == 0 && r.limit_bytes == 0 {
                return Err(Status::invalid_argument("empty capacity range"));
            }
            if r.limit_bytes != 0 && r.required_bytes > r.limit_bytes {
                return Err(Status::invalid_argument("inverted capacity range"));
            }
            r.required_bytes <= VOLUME_BYTES
                && (r.limit_bytes == 0 || r.limit_bytes >= VOLUME_BYTES)
        }
    };

    let placeable = match &req.accessibility_requirements {
        None => true,
        Some(t) => {
            if t.requisite.is_empty() && t.preferred.is_empty() {
                return Err(Status::invalid_argument(
                    "topology requirement needs requisite or preferred",
                ));
            }
            // Validate every entry, including late preferred ones, before
            // any membership or placement decision.
            let requisite = t
                .requisite
                .iter()
                .map(canonical_topology)
                .collect::<Option<BTreeSet<_>>>()
                .ok_or_else(invalid_topology)?;
            let preferred = t
                .preferred
                .iter()
                .map(canonical_topology)
                .collect::<Option<Vec<_>>>()
                .ok_or_else(invalid_topology)?;
            if !requisite.is_empty() && !preferred.iter().all(|p| requisite.contains(p)) {
                return Err(Status::invalid_argument(
                    "preferred topology must be within requisite",
                ));
            }
            // Preferred is only a hint; requisite must include the lab zone.
            requisite.is_empty() || requisite.iter().any(is_lab)
        }
    };

    Ok(Checked {
        supported,
        fits_size,
        placeable,
    })
}

#[derive(Debug, Clone)]
struct FakeController {
    runtime: FakeRuntime,
}

fn unimplemented<T>() -> Result<Response<T>, Status> {
    Err(Status::unimplemented(
        "not supported by the fake controller",
    ))
}

#[tonic::async_trait]
impl Controller for FakeController {
    async fn create_volume(
        &self,
        request: Request<v1::CreateVolumeRequest>,
    ) -> Result<Response<v1::CreateVolumeResponse>, Status> {
        let req = request.into_inner();
        let checked = check_create(&req)?;
        let name = req.name;
        let (volume, hook) = self.runtime.with_ledger(|ledger| {
            if let Some(existing) = ledger.by_name.get(&name) {
                return if checked.supported && checked.fits_size && checked.placeable {
                    Ok((existing.clone(), None))
                } else {
                    Err(Status::already_exists(
                        "volume name exists with incompatible request",
                    ))
                };
            }
            if !checked.supported {
                return Err(Status::invalid_argument(
                    "only block SINGLE_NODE_WRITER is supported",
                ));
            }
            if !checked.fits_size {
                return Err(Status::out_of_range("fixture volumes are fixed size"));
            }
            if !checked.placeable {
                return Err(Status::resource_exhausted(
                    "requisite topology unsatisfiable",
                ));
            }
            if ledger.by_name.len() >= SLOTS {
                return Err(Status::resource_exhausted("no free slots"));
            }
            // Before touching IDs, hooks or the journal: refuse cleanly when
            // the next create could not be committed.
            if ledger.available_creates()? == 0 {
                return Err(Status::resource_exhausted(
                    "fixture capacity cannot admit another create",
                ));
            }
            let seq = ledger
                .last_id
                .checked_add(1)
                .ok_or_else(|| Status::resource_exhausted("volume ids exhausted"))?;
            ledger.last_id = seq;
            let volume = fake_volume(seq);
            ledger.by_id.insert(volume.volume_id.clone(), name.clone());
            ledger.by_name.insert(name.clone(), volume.clone());
            Ok((volume, ledger.create_hook.take()))
        })??;
        // Lock released: the insert is committed before any pause.
        if let Some(hook) = hook {
            hook.pass(&volume.volume_id).await?;
            // Last observation only, never authority: the committed volume
            // must still be the one bound to this exact name and ID. A delete
            // (and possible reuse of the name) during the pause makes this
            // reply stale; never substitute another ID, retry or undo.
            let current = self.runtime.with_ledger(|ledger| {
                ledger.by_id.get(&volume.volume_id) == Some(&name)
                    && ledger.by_name.get(&name) == Some(&volume)
            })?;
            if !current {
                return Err(Status::failed_precondition(
                    "committed volume was superseded before reply",
                ));
            }
        }
        Ok(Response::new(v1::CreateVolumeResponse {
            volume: Some(volume),
        }))
    }

    async fn delete_volume(
        &self,
        request: Request<v1::DeleteVolumeRequest>,
    ) -> Result<Response<v1::DeleteVolumeResponse>, Status> {
        let req = request.into_inner();
        if !req.secrets.is_empty() {
            return Err(Status::invalid_argument("secrets are not supported"));
        }
        let id = req.volume_id;
        if id.is_empty() {
            return Err(Status::invalid_argument("volume_id is required"));
        }
        let hook = self.runtime.with_ledger(|ledger| {
            if !ledger.by_id.contains_key(&id) {
                return Ok(None);
            }
            // Refuse before touching the hook while a writer may exist.
            if ledger.claims.get(&id).is_some_and(|s| s.node.is_some()) {
                return Err(Status::failed_precondition(
                    "volume has an unreleased writer claim",
                ));
            }
            // An unclaimed delete must not consume another live writer's
            // immediate exact release bytes: preflight the exact post-delete
            // snapshot plus those releases before any mutation or hook.
            if let Some(j) = &ledger.journal
                && journal::has_other_releasable(ledger, &id)
                && !journal::delete_cycle_fits(ledger, &id, j.remaining())
            {
                return Err(Status::resource_exhausted(
                    "delete would consume an active writer's release room",
                ));
            }
            if let Some(name) = ledger.by_id.remove(&id) {
                ledger.by_name.remove(&name);
            }
            ledger.claims.remove(&id);
            Ok(ledger.delete_hook.take())
        })??;
        // Lock released: the removal is committed before any pause.
        if let Some(hook) = hook {
            hook.pass(&id).await?;
        }
        Ok(Response::new(v1::DeleteVolumeResponse {}))
    }

    async fn get_capacity(
        &self,
        request: Request<v1::GetCapacityRequest>,
    ) -> Result<Response<v1::GetCapacityResponse>, Status> {
        let req = request.into_inner();
        if !req.parameters.is_empty() {
            return Err(Status::invalid_argument("parameters are not supported"));
        }
        let mut supported = req.volume_capabilities.len() <= 1;
        for cap in &req.volume_capabilities {
            supported &= capability_supported(cap)?;
        }
        if let Some(t) = &req.accessible_topology {
            let t = canonical_topology(t).ok_or_else(invalid_topology)?;
            supported &= is_lab(&t);
        }
        let free = self
            .runtime
            .with_ledger(|ledger| ledger.available_creates())??;
        let available = if supported {
            i64::try_from(free)
                .ok()
                .and_then(|n| n.checked_mul(VOLUME_BYTES))
                .ok_or_else(|| Status::internal("capacity overflow"))?
        } else {
            0
        };
        Ok(Response::new(v1::GetCapacityResponse {
            available_capacity: available,
            maximum_volume_size: supported.then_some(VOLUME_BYTES),
            minimum_volume_size: supported.then_some(VOLUME_BYTES),
        }))
    }

    async fn controller_get_capabilities(
        &self,
        _: Request<v1::ControllerGetCapabilitiesRequest>,
    ) -> Result<Response<v1::ControllerGetCapabilitiesResponse>, Status> {
        let rpc = |t: RpcType| v1::ControllerServiceCapability {
            r#type: Some(csc::Type::Rpc(csc::Rpc { r#type: t as i32 })),
        };
        Ok(Response::new(v1::ControllerGetCapabilitiesResponse {
            capabilities: vec![
                rpc(RpcType::CreateDeleteVolume),
                rpc(RpcType::PublishUnpublishVolume),
                rpc(RpcType::GetCapacity),
            ],
        }))
    }

    /// Fake single-writer publish: records a generation-bound claim in the
    /// shared ledger only. No device, attachment or boot is touched.
    async fn controller_publish_volume(
        &self,
        request: Request<v1::ControllerPublishVolumeRequest>,
    ) -> Result<Response<v1::ControllerPublishVolumeResponse>, Status> {
        let req = request.into_inner();
        if req.volume_id.is_empty() {
            return Err(Status::invalid_argument("volume_id is required"));
        }
        if req.node_id.is_empty() {
            return Err(Status::invalid_argument("node_id is required"));
        }
        let Some(cap) = &req.volume_capability else {
            return Err(Status::invalid_argument("volume capability is required"));
        };
        if !capability_supported(cap)? {
            return Err(Status::invalid_argument(
                "only block SINGLE_NODE_WRITER is supported",
            ));
        }
        if req.readonly {
            return Err(Status::invalid_argument("readonly is not supported"));
        }
        if !req.secrets.is_empty() {
            return Err(Status::invalid_argument("secrets are not supported"));
        }
        if !req.volume_context.is_empty() {
            return Err(Status::invalid_argument("volume context is not supported"));
        }
        let node = node_index(&req.node_id).ok_or_else(|| Status::not_found("unknown node"))?;
        let committed = self.runtime.with_ledger(|ledger| {
            if !ledger.by_id.contains_key(&req.volume_id) {
                return Err(Status::not_found("volume does not exist"));
            }
            let boot = ledger.current_boot(node);
            let owner = (node, boot);
            // Derive the exact next claim first; nothing changes until it is
            // admitted.
            let generation = match ledger.claims.get(&req.volume_id) {
                None => 1,
                Some(state) => match state.node {
                    // Compatible retry: no new claim, never consumes a pause.
                    Some(current) if current == owner => return Ok(None),
                    Some((n, _)) if n == node => {
                        return Err(Status::failed_precondition(
                            "claim is bound to an earlier boot and is stranded",
                        ));
                    }
                    Some(_) => {
                        return Err(Status::failed_precondition(
                            "volume is claimed by another node",
                        ));
                    }
                    None => state
                        .generation
                        .checked_add(1)
                        .ok_or_else(|| Status::resource_exhausted("claim generations exhausted"))?,
                },
            };
            // Journal runtime: admit only if this claim plus the immediate
            // exact releases of every current-boot active claim (this one
            // and any other live writer), in either order, fit. A new
            // writer can then strand neither itself nor another claimant
            // at the limit. Refusal changes nothing, consumes no pause and
            // never poisons. Not a reservation against intervening
            // mutations.
            if let Some(j) = &ledger.journal
                && !journal::claim_cycle_fits(
                    ledger,
                    &req.volume_id,
                    generation,
                    owner,
                    j.remaining(),
                )
            {
                return Err(Status::resource_exhausted(
                    "fixture journal cannot record this claim and its release",
                ));
            }
            ledger.claims.insert(
                req.volume_id.clone(),
                ClaimState {
                    generation,
                    node: Some(owner),
                },
            );
            // Capture the exact committed identity atomically with the claim.
            Ok(ledger.publish_hook.take().map(|hook| {
                let claim = FakeClaim {
                    volume_id: req.volume_id.clone(),
                    node_id: NODES[node].0.to_owned(),
                    boot,
                    generation,
                };
                (hook, claim)
            }))
        })??;
        // Lock released and the claim synced before any pause.
        if let Some((hook, claim)) = committed {
            hook.pass(&claim.volume_id).await?;
            // Last observation only, never authority: refuse to report a
            // claim that has since changed, been released or whose claimant
            // node has rebooted since the commit.
            let still = self.runtime.with_ledger(|ledger| {
                let current = ledger
                    .claims
                    .get(&claim.volume_id)
                    .filter(|s| s.generation == claim.generation)
                    .and_then(|s| s.node);
                current == Some((node, claim.boot)) && ledger.is_current((node, claim.boot))
            })?;
            if !still {
                return Err(Status::failed_precondition(
                    "committed claim changed before the response",
                ));
            }
        }
        Ok(Response::new(v1::ControllerPublishVolumeResponse {
            publish_context: HashMap::new(),
        }))
    }

    /// Fake unpublish only confirms absence. CSI carries no generation here,
    /// so it can never clear or arm release of an active claim; only
    /// [`FakeRuntime::simulate_release`] can.
    async fn controller_unpublish_volume(
        &self,
        request: Request<v1::ControllerUnpublishVolumeRequest>,
    ) -> Result<Response<v1::ControllerUnpublishVolumeResponse>, Status> {
        let req = request.into_inner();
        if req.volume_id.is_empty() {
            return Err(Status::invalid_argument("volume_id is required"));
        }
        if !req.secrets.is_empty() {
            return Err(Status::invalid_argument("secrets are not supported"));
        }
        let active = self.runtime.with_ledger(|ledger| {
            ledger
                .claims
                .get(&req.volume_id)
                .and_then(|s| s.node)
                .is_some_and(|(n, _)| req.node_id.is_empty() || NODES[n].0 == req.node_id)
        })?;
        if active {
            return Err(Status::failed_precondition(
                "writer claim has not been released",
            ));
        }
        Ok(Response::new(v1::ControllerUnpublishVolumeResponse {}))
    }

    async fn validate_volume_capabilities(
        &self,
        request: Request<v1::ValidateVolumeCapabilitiesRequest>,
    ) -> Result<Response<v1::ValidateVolumeCapabilitiesResponse>, Status> {
        let req = request.into_inner();
        if req.volume_id.is_empty() {
            return Err(Status::invalid_argument("volume_id is required"));
        }
        if req.volume_capabilities.is_empty() {
            return Err(Status::invalid_argument("volume capabilities are required"));
        }
        if !req.secrets.is_empty() {
            return Err(Status::invalid_argument("secrets are not supported"));
        }
        if !req.parameters.is_empty() {
            return Err(Status::invalid_argument("parameters are not supported"));
        }
        if !req.mutable_parameters.is_empty() {
            return Err(Status::invalid_argument(
                "mutable parameters are not supported",
            ));
        }
        if !req.volume_context.is_empty() {
            return Err(Status::invalid_argument("volume context is not supported"));
        }
        // Validate every entry before any lookup so a malformed later entry
        // is rejected even after an unsupported one.
        let mut supported = req.volume_capabilities.len() == 1;
        for cap in &req.volume_capabilities {
            supported &= capability_supported(cap)?;
        }
        let live = self
            .runtime
            .with_ledger(|ledger| ledger.by_id.contains_key(&req.volume_id))?;
        if !live {
            return Err(Status::not_found("volume does not exist"));
        }
        let response = if supported {
            v1::ValidateVolumeCapabilitiesResponse {
                confirmed: Some(v1::validate_volume_capabilities_response::Confirmed {
                    volume_context: HashMap::new(),
                    volume_capabilities: req.volume_capabilities,
                    parameters: HashMap::new(),
                    mutable_parameters: HashMap::new(),
                }),
                message: String::new(),
            }
        } else {
            v1::ValidateVolumeCapabilitiesResponse {
                confirmed: None,
                message: "only a single block SINGLE_NODE_WRITER capability is supported"
                    .to_owned(),
            }
        };
        Ok(Response::new(response))
    }

    async fn list_volumes(
        &self,
        _: Request<v1::ListVolumesRequest>,
    ) -> Result<Response<v1::ListVolumesResponse>, Status> {
        unimplemented()
    }

    async fn create_snapshot(
        &self,
        _: Request<v1::CreateSnapshotRequest>,
    ) -> Result<Response<v1::CreateSnapshotResponse>, Status> {
        unimplemented()
    }

    async fn delete_snapshot(
        &self,
        _: Request<v1::DeleteSnapshotRequest>,
    ) -> Result<Response<v1::DeleteSnapshotResponse>, Status> {
        unimplemented()
    }

    async fn list_snapshots(
        &self,
        _: Request<v1::ListSnapshotsRequest>,
    ) -> Result<Response<v1::ListSnapshotsResponse>, Status> {
        unimplemented()
    }

    async fn controller_expand_volume(
        &self,
        _: Request<v1::ControllerExpandVolumeRequest>,
    ) -> Result<Response<v1::ControllerExpandVolumeResponse>, Status> {
        unimplemented()
    }

    async fn controller_get_volume(
        &self,
        _: Request<v1::ControllerGetVolumeRequest>,
    ) -> Result<Response<v1::ControllerGetVolumeResponse>, Status> {
        unimplemented()
    }

    async fn controller_modify_volume(
        &self,
        _: Request<v1::ControllerModifyVolumeRequest>,
    ) -> Result<Response<v1::ControllerModifyVolumeResponse>, Status> {
        unimplemented()
    }
}

/// Plugin name reported by the fake Identity; distinct from the real one.
const FIXTURE_PLUGIN_NAME: &str = "fixture.drbd.csi.chubo.dev";

#[derive(Debug, Default, Clone, Copy)]
struct FakeIdentity;

#[tonic::async_trait]
impl Identity for FakeIdentity {
    async fn get_plugin_info(
        &self,
        _: Request<v1::GetPluginInfoRequest>,
    ) -> Result<Response<v1::GetPluginInfoResponse>, Status> {
        Ok(Response::new(v1::GetPluginInfoResponse {
            name: FIXTURE_PLUGIN_NAME.to_owned(),
            vendor_version: env!("CARGO_PKG_VERSION").to_owned(),
            manifest: Default::default(),
        }))
    }

    async fn get_plugin_capabilities(
        &self,
        _: Request<v1::GetPluginCapabilitiesRequest>,
    ) -> Result<Response<v1::GetPluginCapabilitiesResponse>, Status> {
        let service = |t: ServiceType| v1::PluginCapability {
            r#type: Some(pc::Type::Service(pc::Service { r#type: t as i32 })),
        };
        Ok(Response::new(v1::GetPluginCapabilitiesResponse {
            capabilities: vec![
                service(ServiceType::ControllerService),
                service(ServiceType::VolumeAccessibilityConstraints),
            ],
        }))
    }

    async fn probe(
        &self,
        _: Request<v1::ProbeRequest>,
    ) -> Result<Response<v1::ProbeResponse>, Status> {
        // Absent `ready` means ready in CSI; the fake is never storage-ready.
        Ok(Response::new(v1::ProbeResponse { ready: Some(false) }))
    }
}

/// Serves the fake CSI Identity and Controller services over `runtime` on
/// one prebound Unix listener until `shutdown` completes, then drains
/// gracefully.
#[cfg(unix)]
pub async fn serve_fake_controller<F>(
    listener: tokio::net::UnixListener,
    runtime: FakeRuntime,
    shutdown: F,
) -> Result<(), tonic::transport::Error>
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    let controller = v1::controller_server::ControllerServer::new(FakeController { runtime })
        .max_decoding_message_size(MAX_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_MESSAGE_BYTES);
    let identity = v1::identity_server::IdentityServer::new(FakeIdentity)
        .max_decoding_message_size(MAX_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_MESSAGE_BYTES);
    tonic::transport::Server::builder()
        .add_service(identity)
        .add_service(controller)
        .serve_with_incoming_shutdown(
            tokio_stream::wrappers::UnixListenerStream::new(listener),
            shutdown,
        )
        .await
}
