//! Redacted DRBD 9.3.4 generation and peer out-of-sync evidence for the
//! joined two-node diskful lab trial. Observation only: it grants no
//! authority, never dispatches and never retries.
//!
//! Reuses the four `dump_drbd_934_state` dumps, but decodes the nested
//! DEVICE_STATS (20) and PEER_DEVICE_STATS (22) strictly: native TLVs in the
//! generated order, every field present at its exact width, no NLA flags,
//! no pad (type 0) TLV and zero alignment bytes. Pinned x86_64 emits no u64
//! pad, so a pad TLV is rejected like any other unknown kind. The same
//! connection dump's CONNECTION_STATS (21) is decoded with the same rules
//! (congested, application and resync in-flight) and, like the I/O
//! counters, kept out of the generic equality and checked only by the
//! first-use gate.
//!
//! Two complete samples must be equal, including the raw exposed, current
//! and history UUIDs, device, peer and UUID flags, the bitmap UUID, the out-of-sync
//! sectors and the resync-failed count. Volatile rate fields are checked for
//! width only and discarded. Raw values are never printed or Debug-formatted;
//! only the classification below leaves this module. A zero out-of-sync
//! count never proves the peers are in sync.

use std::fmt;
use std::io;

use super::peers::{self, ConnectionState, PeerConnection, PeerDevice, ReplicationState};
use super::{
    BackingEvidence, CFG_CONTEXT, DEVICE_CONF, DEVICE_INFO, DEVICE_STATS, DISK_CONF, DeviceState,
    DiskState, Drbd934State, GET_DEVICES, NESTED, ResourceState, Role, device_row, fields, flag,
    header, invalid, join, req, u16_at, u32_field,
};

const PEER_DEVICE_INFO: u16 = 18 | NESTED;
const PEER_DEVICE_STATS: u16 = 22 | NESTED;
const PEER_DEVICE_CONF: u16 = 27 | NESTED;
/// The joined trial minor and volume.
const TRIAL_MINOR: u32 = 100;
const TRIAL_VOLUME: u32 = 0;
const UUID_JUST_CREATED: u64 = 4;
const HISTORY: usize = 256;

/// device_statistics: 1..5 u64, 6..7 u32, 8..10 u8 bool, 11 exposed u64,
/// 12 current u64, 13 flags u32, 14 history.
const DEVICE_LAYOUT: [(u16, usize); 14] = [
    (1, 8),
    (2, 8),
    (3, 8),
    (4, 8),
    (5, 8),
    (6, 4),
    (7, 4),
    (8, 1),
    (9, 1),
    (10, 1),
    (11, 8),
    (12, 8),
    (13, 4),
    (14, HISTORY),
];

/// peer_device_statistics: 1 received, 2 sent (u64, 512-byte sectors); 3,4 u32; 5 out-of-sync; 6 resync
/// failed; 7 bitmap UUID (u64); 8 absent; 9 flags u32; 10..22 u64; 23 u32;
/// 24 u64.
const PEER_LAYOUT: [(u16, usize); 23] = [
    (1, 8),
    (2, 8),
    (3, 4),
    (4, 4),
    (5, 8),
    (6, 8),
    (7, 8),
    (9, 4),
    (10, 8),
    (11, 8),
    (12, 8),
    (13, 8),
    (14, 8),
    (15, 8),
    (16, 8),
    (17, 8),
    (18, 8),
    (19, 8),
    (20, 8),
    (21, 8),
    (22, 8),
    (23, 4),
    (24, 8),
];

/// Redacted UUID classification.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UuidClass {
    /// Exactly 4 (UUID_JUST_CREATED).
    JustCreated,
    /// Exactly 0.
    Unknown,
    /// Any other value; never printed.
    Other,
}

impl UuidClass {
    fn of(uuid: u64) -> Self {
        match uuid {
            UUID_JUST_CREATED => Self::JustCreated,
            0 => Self::Unknown,
            _ => Self::Other,
        }
    }
}

/// Redacted lineage summary of the one joined peer device. Holds no raw
/// UUID or history. Lab observation only; zero out-of-sync never proves sync.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Lineage934 {
    /// Resource name.
    pub resource: String,
    /// Volume number.
    pub volume: u32,
    /// Local minor.
    pub minor: u32,
    /// Peer node ID.
    pub peer_node_id: u32,
    /// Classified current UUID.
    pub current: UuidClass,
    /// Classified exposed UUID.
    pub exposed: UuidClass,
    /// All 256 history bytes are zero.
    pub history_zero: bool,
    /// The peer bitmap UUID is zero.
    pub bitmap_zero: bool,
    /// Peer out-of-sync sectors, equal in both samples.
    pub out_of_sync_sectors: u64,
    /// Peer resync-failed count, equal in both samples.
    pub resync_failed: u64,
    /// Device effective size in 512-byte sectors, equal in both samples.
    pub effective_sectors: u64,
    /// Peer received sectors (field 1; 9.3.4 recv_cnt), equal in both
    /// samples. Quiescent joined baseline observation only, not traffic
    /// proof or authority: the kernel counter is unsigned int and may reset
    /// or wrap, and failed transfers may be counted. Never infer completion
    /// from these counters alone.
    pub received_sectors: u64,
    /// Peer sent sectors (field 2; 9.3.4 send_cnt), equal in both samples.
    /// Same limits as `received_sectors`.
    pub sent_sectors: u64,
}

impl fmt::Display for Lineage934 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "lineage {}/{} minor={} peer={} current={:?} exposed={:?} history_zero={} \
             bitmap_zero={} out_of_sync_sectors={} failed={} effective_sectors={} \
             received_sectors={} sent_sectors={}",
            self.resource,
            self.volume,
            self.minor,
            self.peer_node_id,
            self.current,
            self.exposed,
            self.history_zero,
            self.bitmap_zero,
            self.out_of_sync_sectors,
            self.resync_failed,
            self.effective_sectors,
            self.received_sectors,
            self.sent_sectors
        )
    }
}

/// Raw device lineage. Deliberately not Debug.
#[derive(Clone, Eq, PartialEq)]
struct DeviceRaw {
    /// Field 1: effective size in 512-byte sectors (9.3.4 get_capacity).
    dev_size: u64,
    exposed: u64,
    current: u64,
    flags: u32,
    history: [u8; HISTORY],
}

/// Raw peer lineage. Deliberately not Debug.
#[derive(Clone, Eq, PartialEq)]
struct PeerRaw {
    out_of_sync: u64,
    failed: u64,
    bitmap: u64,
    flags: u32,
    uuid_flags: u64,
}

/// Device data I/O counters (fields 2,3 u64; 6,7 u32). Volatile on an active
/// resource, so excluded from the generic two-sample equality; the first-use
/// gate requires every one to be zero on both samples. AL/bitmap writes
/// (fields 4,5) are distinct from data I/O and not included. A reconnect can
/// reset these, so zeros never prove continuous inactivity.
#[derive(Clone, Default, Eq, PartialEq)]
struct DeviceActivity {
    read_sectors: u64,
    write_sectors: u64,
    upper_pending: u32,
    lower_pending: u32,
}

/// Peer I/O counters. The joined baseline also compares received and sent
/// sectors (fields 1,2 u64). Pending and unacked (3,4 u32) are volatile.
/// First use requires all four counters to be zero on both samples.
#[derive(Clone, Default, Eq, PartialEq)]
struct PeerActivity {
    received_sectors: u64,
    sent_sectors: u64,
    pending: u32,
    unacked: u32,
}

/// connection_statistics (CONNECTION_STATS, 21 nested), generated order:
/// 1 congested u8 bool, 2 ap_in_flight u64, 3 rs_in_flight u64. Native
/// endian, no pad TLV.
const CONNECTION_LAYOUT: [(u16, usize); 3] = [(1, 1), (2, 8), (3, 8)];

/// Connection traffic. Volatile like [`DeviceActivity`]: excluded from the
/// generic equality; the first-use gate requires not congested and zero
/// application and resync in-flight on both samples. Zeros never prove
/// exclusion or rule out a reconnect.
#[derive(Clone, Default, Eq, PartialEq)]
struct ConnectionActivity {
    congested: bool,
    ap_in_flight: u64,
    rs_in_flight: u64,
}

impl ConnectionActivity {
    fn idle(&self) -> bool {
        *self == Self::default()
    }
}

fn connection_stats(stats: &[u8]) -> io::Result<ConnectionActivity> {
    let v = strict(stats, &CONNECTION_LAYOUT)?;
    Ok(ConnectionActivity {
        congested: flag(v[0])?,
        ap_in_flight: u64_of(v[1])?,
        rs_in_flight: u64_of(v[2])?,
    })
}

/// Private, redacted first-use policy evidence: true only when the exact
/// dump showed every required value explicitly. Never Debug; carries no
/// configuration value. Excluded from the generic two-sample equality and
/// enforced only by [`check_initial`].
#[derive(Clone, Copy, Default, Eq, PartialEq)]
struct PolicyEvidence(bool);

type ConnectionRow = (PeerConnection, (ConnectionActivity, PolicyEvidence));

/// All existing validation via [`peers::connection_row`], plus a strict
/// decode of the same row's CONNECTION_STATS and the redacted NET_CONF
/// first-use policy. A missing NET_CONF is no evidence.
fn connection_lineage(payload: &[u8]) -> io::Result<ConnectionRow> {
    let state = peers::connection_row(payload)?;
    let (_, attrs) = header(payload, peers::GET_CONNECTIONS)?;
    let [_, _, net, _, stats] = fields(
        attrs,
        [
            CFG_CONTEXT,
            peers::PATHS,
            peers::NET_CONF,
            peers::CONNECTION_INFO,
            peers::CONNECTION_STATS,
        ],
    )?;
    let policy = match net {
        Some(n) => PolicyEvidence(peers::net_first_use_policy(n)?),
        None => PolicyEvidence(false),
    };
    Ok((state, (connection_stats(req(stats)?)?, policy)))
}

impl DeviceActivity {
    fn idle(&self) -> bool {
        *self == Self::default()
    }
}

impl PeerActivity {
    fn idle(&self) -> bool {
        *self == Self::default()
    }
}

/// MDF_AL_CLEAN (bit 7): the only device flag the first-use gate permits.
/// Everything else, including MDF_CONSISTENT (0), MDF_PRIMARY_IND (1),
/// MDF_WAS_UP_TO_DATE (4), MDF_CRASHED_PRIMARY (6), MDF_AL_DISABLED (8),
/// MDF_PRIMARY_LOST_QUORUM (9), MDF_HAVE_QUORUM (10) and unknown bits, is
/// refused.
const MDF_AL_CLEAN: u32 = 1 << 7;

/// Raw peer-device metadata flags (PEER_DEVICE_STATS field 9, u32). Kept
/// separate from device flags and UUID flags. Source-derived hypothesis for
/// a blank, never-synced, all-secondary joined pair (LINBIT/drbd
/// e59b287b199f7224468af85b68a10e83c68213f5; drbd-headers
/// 778d527bdb01eb2d4fe86aea143b73c3294f119b drbd.h:365), not yet confirmed
/// by an isolated guest observation:
/// - bit 0 MDF_PEER_CONNECTED, bit 1 MDF_PEER_OUTDATED (also set for an
///   Inconsistent peer) and bit 4 MDF_PEER_DEVICE_SEEN: drbd_state.c
///   update_peer_md_flags;
/// - bit 31 MDF_HAVE_BITMAP: drbd_nl.c allocate_bitmap_index.
///
/// Missing bits and all other bits veto this profile, including FENCING,
/// FULL_SYNC, DIVERGENCE_BITMAP, BITMAP_AUTHORITATIVE and NODE_EXISTS.
const MDF_PEER_CONNECTED: u32 = 1 << 0;
const MDF_PEER_OUTDATED: u32 = 1 << 1;
const MDF_PEER_DEVICE_SEEN: u32 = 1 << 4;
const MDF_HAVE_BITMAP: u32 = 1 << 31;
const PEER_FLAGS_FIRST_USE: u32 =
    MDF_HAVE_BITMAP | MDF_PEER_DEVICE_SEEN | MDF_PEER_OUTDATED | MDF_PEER_CONNECTED;

/// Raw UUID flags (PEER_DEVICE_STATS field 24, u64), drbd_protocol.h:491.
/// Expected exactly bit 2 UUID_FLAG_INCONSISTENT and bit 5 UUID_FLAG_STABLE
/// (drbd_main.c drbd_collect_local_uuid_flags, all secondary). Refused, among
/// all others: bit 0 DISCARD_MY_DATA, 1 CRASHED_PRIMARY, 3 SKIP_INITIAL_SYNC,
/// 4 NEW_DATAGEN, 6 GOT_STABLE, 7 RESYNC, 8 RECONNECT, 9 DISKLESS_PRIMARY,
/// 10 PRIMARY_LOST_QUORUM, 11 SYNC_TARGET, 12 HAS_UNALLOC (drbd_main.c
/// :1518-1530, a zero day0 UUID is not advertised) and bit 13
/// BITMAP_AUTHORITATIVE. In drbd_actlog.c:979-1015 a fresh slot with
/// no authority bit, other assigned slots or recorded placeholder source
/// does not decide a reconcile. Reject any high UUID index as well.
const UUID_FLAG_INCONSISTENT: u64 = 1 << 2;
const UUID_FLAG_STABLE: u64 = 1 << 5;
const UUID_FLAGS_FIRST_USE: u64 = UUID_FLAG_STABLE | UUID_FLAG_INCONSISTENT;

/// Exact peer-flag profile for the narrow read-only first-use trial.
fn peer_flags_first_use(p: &PeerRaw) -> bool {
    p.flags == PEER_FLAGS_FIRST_USE && p.uuid_flags == UUID_FLAGS_FIRST_USE
}

/// One complete sample. Deliberately not Debug.
#[derive(Clone)]
struct Sample {
    state: Drbd934State,
    device: DeviceRaw,
    peer: PeerRaw,
    device_activity: DeviceActivity,
    peer_activity: PeerActivity,
    connection_activity: ConnectionActivity,
    /// DISK_CONF first-use policy from the device row of this sample.
    disk_policy: PolicyEvidence,
    /// NET_CONF first-use policy from the connection row of this sample.
    net_policy: PolicyEvidence,
}

/// Joined summaries require stable peer sector totals. Other activity is
/// checked separately at first use.
impl PartialEq for Sample {
    fn eq(&self, other: &Self) -> bool {
        self.state == other.state
            && self.device == other.device
            && self.peer == other.peer
            && self.peer_activity.received_sectors == other.peer_activity.received_sectors
            && self.peer_activity.sent_sectors == other.peer_activity.sent_sectors
    }
}
impl Eq for Sample {}

/// Exactly `layout`, in order: kind (no flags), exact width, zero padding,
/// nothing else. Rejects duplicates, missing, unknown and pad TLVs.
fn strict<'a>(mut data: &'a [u8], layout: &[(u16, usize)]) -> io::Result<Vec<&'a [u8]>> {
    let mut out = Vec::with_capacity(layout.len());
    for &(kind, width) in layout {
        if data.len() < 4 {
            return Err(invalid());
        }
        let len = usize::from(u16_at(data, 0));
        if u16_at(data, 2) != kind || len != 4 + width {
            return Err(invalid());
        }
        let aligned = len.next_multiple_of(4);
        let padding = data.get(len..aligned).ok_or_else(invalid)?;
        if padding.iter().any(|&b| b != 0) {
            return Err(invalid());
        }
        out.push(&data[4..len]);
        data = &data[aligned..];
    }
    if !data.is_empty() {
        return Err(invalid());
    }
    Ok(out)
}

fn u64_of(value: &[u8]) -> io::Result<u64> {
    let bytes: [u8; 8] = value.try_into().map_err(|_| invalid())?;
    Ok(u64::from_ne_bytes(bytes))
}

fn device_stats(stats: &[u8]) -> io::Result<(DeviceRaw, DeviceActivity)> {
    let v = strict(stats, &DEVICE_LAYOUT)?;
    for b in &v[7..10] {
        flag(b)?;
    }
    Ok((
        DeviceRaw {
            dev_size: u64_of(v[0])?,
            exposed: u64_of(v[10])?,
            current: u64_of(v[11])?,
            flags: u32_field(v[12])?,
            history: v[13].try_into().map_err(|_| invalid())?,
        },
        DeviceActivity {
            read_sectors: u64_of(v[1])?,
            write_sectors: u64_of(v[2])?,
            upper_pending: u32_field(v[5])?,
            lower_pending: u32_field(v[6])?,
        },
    ))
}

fn peer_stats(stats: &[u8]) -> io::Result<(PeerRaw, PeerActivity)> {
    let v = strict(stats, &PEER_LAYOUT)?;
    Ok((
        PeerRaw {
            out_of_sync: u64_of(v[4])?,
            failed: u64_of(v[5])?,
            bitmap: u64_of(v[6])?,
            flags: u32_field(v[7])?,
            uuid_flags: u64_of(v[22])?,
        },
        PeerActivity {
            received_sectors: u64_of(v[0])?,
            sent_sectors: u64_of(v[1])?,
            pending: u32_field(v[2])?,
            unacked: u32_field(v[3])?,
        },
    ))
}

type DeviceRow = (DeviceState, (DeviceRaw, DeviceActivity, PolicyEvidence));
type PeerRow = (PeerDevice, (PeerRaw, PeerActivity));

fn device_lineage(payload: &[u8]) -> io::Result<DeviceRow> {
    let state = device_row(payload)?;
    let (_, attrs) = header(payload, GET_DEVICES)?;
    let [_, _, _, stats, disk] = fields(
        attrs,
        [
            CFG_CONTEXT,
            DEVICE_CONF,
            DEVICE_INFO,
            DEVICE_STATS,
            DISK_CONF,
        ],
    )?;
    let policy = match disk {
        Some(d) => PolicyEvidence(super::disk_conf_first_use_policy(d)?),
        None => PolicyEvidence(false),
    };
    let (raw, activity) = device_stats(req(stats)?)?;
    Ok((state, (raw, activity, policy)))
}

fn peer_lineage(payload: &[u8]) -> io::Result<PeerRow> {
    let state = peers::peer_device_row(payload)?;
    let (_, attrs) = header(payload, peers::GET_PEER_DEVICES)?;
    let [_, _, _, stats] = fields(
        attrs,
        [
            CFG_CONTEXT,
            PEER_DEVICE_CONF,
            PEER_DEVICE_INFO,
            PEER_DEVICE_STATS,
        ],
    )?;
    Ok((state, peer_stats(req(stats)?)?))
}

fn valid_host(name: &str) -> bool {
    name.strip_prefix("csi")
        .is_some_and(|d| (1..=16).contains(&d.len()) && d.bytes().all(|c| c.is_ascii_digit()))
}

/// The single row of each kind and the joined pair trial's expected rows.
struct PairRows<'a> {
    r: &'a ResourceState,
    d: &'a DeviceState,
    c: &'a PeerConnection,
    p: &'a PeerDevice,
}

struct PairExpected {
    left: bool,
    peer: u32,
    resource: ResourceState,
    device: DeviceState,
    connection: PeerConnection,
    peer_device: PeerDevice,
}

impl PairExpected {
    fn matches(&self, rows: &PairRows<'_>) -> bool {
        valid_host(&rows.r.name)
            && *rows.r == self.resource
            && *rows.d == self.device
            && *rows.c == self.connection
            && *rows.p == self.peer_device
    }
}

/// Exactly one of each row and an exact lab policy direction; builds the
/// joined pair trial (attach/join.rs `joined_state`) expected rows.
fn pair_expected(s: &Drbd934State) -> io::Result<(PairRows<'_>, PairExpected)> {
    let ([r], [d], [c], [p]) = (
        &s.resources[..],
        &s.devices[..],
        &s.connections[..],
        &s.peer_devices[..],
    ) else {
        return Err(invalid());
    };
    // Left: local node 0, peer 1. Right: local node 1, peer 0.
    let (left, peer) = match (r.lab_policy, r.lab_policy_node1) {
        (true, false) => (true, 1),
        (false, true) => (false, 0),
        _ => return Err(invalid()),
    };
    let resource = ResourceState {
        name: r.name.clone(),
        role: Role::Secondary,
        suspended: false,
        suspended_no_data: false,
        suspended_fencing: false,
        suspended_quorum: false,
        fail_io: false,
        lab_policy: left,
        lab_policy_node1: !left,
    };
    let device = DeviceState {
        resource: r.name.clone(),
        volume: TRIAL_VOLUME,
        minor: TRIAL_MINOR,
        disk: DiskState::Inconsistent,
        intentional_diskless: false,
        quorum: false,
        open: false,
        backing: BackingEvidence::TrialFlexInternal,
    };
    let connection = PeerConnection {
        resource: r.name.clone(),
        peer_node_id: peer,
        state: ConnectionState::Connected,
        peer_role: Some(Role::Secondary),
        standalone_profile: false,
        loopback_profile: false,
        pair_left_profile: left,
        pair_right_profile: !left,
    };
    let peer_device = PeerDevice {
        resource: r.name.clone(),
        peer_node_id: peer,
        volume: TRIAL_VOLUME,
        minor: TRIAL_MINOR,
        replication: ReplicationState::Established,
        peer_disk: Some(DiskState::Inconsistent),
        resync_susp_user: false,
        resync_susp_peer: false,
        resync_susp_dependency: false,
        peer_intentional_diskless: false,
        resync_susp_max_parallel: false,
    };
    Ok((
        PairRows { r, d, c, p },
        PairExpected {
            left,
            peer,
            resource,
            device,
            connection,
            peer_device,
        },
    ))
}

/// Exactly one of each row, matching the joined pair trial (attach/join.rs
/// `joined_state`) for either profile direction. Returns the peer node ID.
fn joined(s: &Drbd934State) -> io::Result<u32> {
    let (rows, e) = pair_expected(s)?;
    if !e.matches(&rows) {
        return Err(invalid());
    }
    Ok(e.peer)
}

/// Read-only transfer profiles only: node 0 SyncSource (local UpToDate, peer
/// Inconsistent), node 1 SyncTarget (local Inconsistent, peer UpToDate), or
/// either node Established with both UpToDate. Local quorum is observed, not
/// required. Everything else must equal the joined pair rows. Returns the
/// peer node ID, the replication state and the observed local quorum.
fn transfer_profile(s: &Drbd934State) -> io::Result<(u32, ReplicationState, bool)> {
    let (rows, mut e) = pair_expected(s)?;
    let replication = rows.p.replication;
    let (local, peer_disk) = match (e.left, replication) {
        (true, ReplicationState::SyncSource) => (DiskState::UpToDate, DiskState::Inconsistent),
        (false, ReplicationState::SyncTarget) => (DiskState::Inconsistent, DiskState::UpToDate),
        (_, ReplicationState::Established) => (DiskState::UpToDate, DiskState::UpToDate),
        _ => return Err(invalid()),
    };
    let quorum = rows.d.quorum;
    e.device.disk = local;
    e.device.quorum = quorum;
    e.peer_device.replication = replication;
    e.peer_device.peer_disk = Some(peer_disk);
    if !e.matches(&rows) {
        return Err(invalid());
    }
    Ok((e.peer, replication, quorum))
}

/// One redacted, non-atomic transfer sample. Not proof of convergence,
/// history, completed IO or authority. Authorizes nothing; never cache it.
#[derive(Clone, Debug, Eq, PartialEq)]
struct Transfer934 {
    resource: String,
    volume: u32,
    minor: u32,
    peer_node_id: u32,
    /// SyncSource, SyncTarget or Established only.
    replication: &'static str,
    quorum: bool,
    effective_sectors: u64,
    received_sectors: u64,
    sent_sectors: u64,
    out_of_sync_sectors: u64,
    failed: u64,
}

impl fmt::Display for Transfer934 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "transfer {}/{} minor={} peer={} replication={} quorum={} \
             effective_sectors={} received_sectors={} sent_sectors={} \
             out_of_sync_sectors={} failed={}",
            self.resource,
            self.volume,
            self.minor,
            self.peer_node_id,
            self.replication,
            self.quorum,
            self.effective_sectors,
            self.received_sectors,
            self.sent_sectors,
            self.out_of_sync_sectors,
            self.failed
        )
    }
}

/// Validate one raw sample against the transfer profiles: nonzero effective
/// size, zero failed count and, when Established, zero out-of-sync.
fn transfer(s: &Sample) -> io::Result<Transfer934> {
    let (peer, replication, quorum) = transfer_profile(&s.state)?;
    let (d, p) = (&s.device, &s.peer);
    if d.dev_size == 0
        || p.failed != 0
        || (replication == ReplicationState::Established && p.out_of_sync != 0)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected DRBD transfer counters",
        ));
    }
    let dev = &s.state.devices[0];
    Ok(Transfer934 {
        resource: dev.resource.clone(),
        volume: dev.volume,
        minor: dev.minor,
        peer_node_id: peer,
        replication: match replication {
            ReplicationState::SyncSource => "SyncSource",
            ReplicationState::SyncTarget => "SyncTarget",
            ReplicationState::Established => "Established",
            _ => return Err(invalid()),
        },
        quorum,
        effective_sectors: d.dev_size,
        received_sectors: s.peer_activity.received_sectors,
        sent_sectors: s.peer_activity.sent_sectors,
        out_of_sync_sectors: p.out_of_sync,
        failed: p.failed,
    })
}

/// Joined pair trial only: raw assembly, then the joined validator.
fn assemble(
    resources: Vec<ResourceState>,
    devices: Vec<DeviceRow>,
    connections: Vec<ConnectionRow>,
    peer_devices: Vec<PeerRow>,
) -> io::Result<Sample> {
    let s = assemble_raw(resources, devices, connections, peer_devices)?;
    joined(&s.state)?;
    Ok(s)
}

/// Transfer profiles only: raw assembly, then the transfer validator.
fn assemble_transfer(
    resources: Vec<ResourceState>,
    devices: Vec<DeviceRow>,
    connections: Vec<ConnectionRow>,
    peer_devices: Vec<PeerRow>,
) -> io::Result<Transfer934> {
    transfer(&assemble_raw(
        resources,
        devices,
        connections,
        peer_devices,
    )?)
}

/// One exact set of rows: joined state and exactly one raw device and peer.
/// Unvalidated; callers must apply a profile validator.
fn assemble_raw(
    resources: Vec<ResourceState>,
    devices: Vec<DeviceRow>,
    connections: Vec<ConnectionRow>,
    peer_devices: Vec<PeerRow>,
) -> io::Result<Sample> {
    let (connections, connection_raw): (Vec<_>, Vec<_>) = connections.into_iter().unzip();
    let (devices, device_raw): (Vec<_>, Vec<_>) = devices.into_iter().unzip();
    let (peer_devices, peer_raw): (Vec<_>, Vec<_>) = peer_devices.into_iter().unzip();
    let state = peers::join_peers(join(resources, devices)?, connections, peer_devices)?;
    let [(device, device_activity, disk_policy)] =
        <[_; 1]>::try_from(device_raw).map_err(|_| invalid())?;
    let [(peer, peer_activity)] = <[_; 1]>::try_from(peer_raw).map_err(|_| invalid())?;
    let [(connection_activity, net_policy)] =
        <[_; 1]>::try_from(connection_raw).map_err(|_| invalid())?;
    Ok(Sample {
        state,
        device,
        peer,
        device_activity,
        peer_activity,
        connection_activity,
        disk_policy,
        net_policy,
    })
}

/// Both samples must be identical, raw lineage included, even when the
/// redacted classification would agree.
fn summary(a: &Sample, b: &Sample) -> io::Result<Lineage934> {
    if a != b {
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "DRBD lineage changed between samples",
        ));
    }
    let peer = joined(&a.state)?;
    let d = &a.state.devices[0];
    Ok(Lineage934 {
        resource: d.resource.clone(),
        volume: d.volume,
        minor: d.minor,
        peer_node_id: peer,
        current: UuidClass::of(a.device.current),
        exposed: UuidClass::of(a.device.exposed),
        history_zero: a.device.history.iter().all(|&b| b == 0),
        bitmap_zero: a.peer.bitmap == 0,
        out_of_sync_sectors: a.peer.out_of_sync,
        resync_failed: a.peer.failed,
        effective_sectors: a.device.dev_size,
        received_sectors: a.peer_activity.received_sectors,
        sent_sectors: a.peer_activity.sent_sectors,
    })
}

/// First-use gate: two equal samples, the exact expected joined state, a
/// nonzero effective size equal to `sectors` and to the peer out-of-sync
/// count, no failed resync, current UUID exactly UUID_JUST_CREATED and
/// exposed, history and bitmap UUID all zero, device flags exactly 0 or
/// MDF_AL_CLEAN, peer flags and UUID flags exactly the first-use profile
/// on both samples, and every device/peer I/O counter zero on both samples.
/// Both samples must also carry positive first-use policy evidence
/// (DISK_CONF rs_discard_granularity 0; NET_CONF csums_alg empty,
/// after-sb-0/1/2pri and rr-conflict disconnect, fencing dont-care), even if
/// both share the same unsafe values; missing evidence refuses.
/// Zero counters never prove continuous inactivity (a reconnect resets
/// them), nor exclude prior-role history. Authorizes nothing.
fn check_initial(a: &Sample, b: &Sample, expected: &Drbd934State, sectors: u64) -> io::Result<()> {
    summary(a, b)?;
    let (d, p) = (&a.device, &a.peer);
    let active = [a, b].iter().any(|s| {
        !s.device_activity.idle() || !s.peer_activity.idle() || !s.connection_activity.idle()
    });
    if active
        || !first_use_policy(a)
        || !first_use_policy(b)
        || [a, b].iter().any(|s| s.device.flags & !MDF_AL_CLEAN != 0)
        || [a, b].iter().any(|s| !peer_flags_first_use(&s.peer))
        || a.state != *expected
        || sectors == 0
        || d.dev_size != sectors
        || p.out_of_sync != sectors
        || p.failed != 0
        || d.current != UUID_JUST_CREATED
        || d.exposed != 0
        || d.history.iter().any(|&x| x != 0)
        || p.bitmap != 0
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected DRBD first-use lineage",
        ));
    }
    Ok(())
}

/// Lab-only: refuse unless the joined pair trial shows exactly the expected
/// first-use generation and effective size `sectors`. Fresh discovery, two
/// complete samples, no mutation, no retry.
#[cfg(target_os = "linux")]
pub fn check_drbd_934_initial(expected: &Drbd934State, sectors: u64) -> io::Result<()> {
    let pin = super::super::fresh_drbd_934_events()?;
    let first = sample(pin)?;
    let second = sample(pin)?;
    check_initial(&first, &second, expected, sectors)
}

// `pin` is (family ID, `events` group); only the family ID goes on the wire.
#[cfg(target_os = "linux")]
fn sample(pin: (u16, u32)) -> io::Result<Sample> {
    retrieve(pin, assemble)
}

#[cfg(target_os = "linux")]
type Assembler<T> =
    fn(Vec<ResourceState>, Vec<DeviceRow>, Vec<ConnectionRow>, Vec<PeerRow>) -> io::Result<T>;

/// One complete sequence of four strict dumps with same_family checks,
/// finished by exactly one validating assembler.
#[cfg(target_os = "linux")]
fn retrieve<T>(pin: (u16, u32), finish: Assembler<T>) -> io::Result<T> {
    use super::{GET_RESOURCES, dump, same_family, state_row};
    let id = pin.0;
    let resources = dump(id, GET_RESOURCES, state_row)?;
    same_family(pin)?;
    let devices = dump(id, GET_DEVICES, device_lineage)?;
    same_family(pin)?;
    let connections = dump(id, peers::GET_CONNECTIONS, connection_lineage)?;
    same_family(pin)?;
    let peer_devices = dump(id, peers::GET_PEER_DEVICES, peer_lineage)?;
    same_family(pin)?;
    finish(resources, devices, connections, peer_devices)
}

/// Lab-only: one redacted transfer line from a fresh family and one complete,
/// non-atomic sequence of four strict dumps. No partial output, mutation or
/// retry. Not proof of convergence, history, completed IO or authority.
#[cfg(target_os = "linux")]
pub fn dump_drbd_934_transfer() -> io::Result<String> {
    let pin = super::super::fresh_drbd_934_events()?;
    Ok(retrieve(pin, assemble_transfer)?.to_string())
}

/// Copy phase of one point sample. Joined is the first-use joined pair (both
/// disks Inconsistent); Source and Target are the active copy directions.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CopyPhase934 {
    /// Both disks Inconsistent with first-use fields in this sample.
    Joined,
    /// Node zero is sending to node one.
    Source,
    /// Node one is receiving from node zero.
    Target,
    /// Both disks UpToDate with no outstanding sectors in this sample.
    Established,
}

/// One typed, redacted, non-atomic copy point sample. No UUIDs. Not proof of
/// full transfer, continuity, lineage, attribution or disk identity.
/// Authorizes nothing; never cache it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CopyPoint934 {
    /// Lab resource name.
    pub resource: String,
    /// Remote diskful node ID.
    pub peer: u32,
    /// Local view of the replication phase.
    pub phase: CopyPhase934,
    /// Observed local kernel quorum.
    pub quorum: bool,
    /// Effective size in 512-byte sectors.
    pub effective: u64,
    /// Peer send counter in sectors. Can reset or wrap.
    pub sent: u64,
    /// Peer receive counter in sectors. Can reset or wrap.
    pub received: u64,
    /// Peer out-of-sync extent in sectors.
    pub out_of_sync: u64,
}

/// Positive first-use policy evidence in one sample: both the redacted
/// DISK_CONF and NET_CONF evidence are present and exactly the first-use
/// profile. Missing or unsafe evidence is false, never a default.
fn first_use_policy(s: &Sample) -> bool {
    s.disk_policy == PolicyEvidence(true) && s.net_policy == PolicyEvidence(true)
}

/// Every phase first requires positive first-use policy evidence in this one
/// sample; a valid earlier sample never covers it. Joined: existing joined
/// validator, then the first-use shape check of the one sample against itself
/// and its own state (shape only), and zero directional counters. Otherwise
/// (no idle-only Joined checks): the existing transfer validator once. The
/// generic transfer observation stays permissive about policy. Sampled policy
/// is not allocation totals, and neither proves quiescent thin mappings.
fn copy_point(s: &Sample) -> io::Result<CopyPoint934> {
    if !first_use_policy(s) {
        return Err(invalid());
    }
    let resource = s
        .state
        .devices
        .first()
        .ok_or_else(invalid)?
        .resource
        .clone();
    if let Ok(peer) = joined(&s.state) {
        check_initial(s, s, &s.state, s.device.dev_size).map_err(|_| invalid())?;
        if s.peer_activity.sent_sectors != 0 || s.peer_activity.received_sectors != 0 {
            return Err(invalid());
        }
        return Ok(CopyPoint934 {
            resource,
            peer,
            phase: CopyPhase934::Joined,
            quorum: s.state.devices[0].quorum,
            effective: s.device.dev_size,
            sent: 0,
            received: 0,
            out_of_sync: s.peer.out_of_sync,
        });
    }
    let t = transfer(s)?;
    let phase = match t.replication {
        "SyncSource" => CopyPhase934::Source,
        "SyncTarget" => CopyPhase934::Target,
        "Established" => CopyPhase934::Established,
        _ => return Err(invalid()),
    };
    Ok(CopyPoint934 {
        resource: t.resource,
        peer: t.peer_node_id,
        phase,
        quorum: t.quorum,
        effective: t.effective_sectors,
        sent: t.sent_sectors,
        received: t.received_sectors,
        out_of_sync: t.out_of_sync_sectors,
    })
}

#[cfg(target_os = "linux")]
fn assemble_copy(
    resources: Vec<ResourceState>,
    devices: Vec<DeviceRow>,
    connections: Vec<ConnectionRow>,
    peer_devices: Vec<PeerRow>,
) -> io::Result<CopyPoint934> {
    copy_point(&assemble_raw(
        resources,
        devices,
        connections,
        peer_devices,
    )?)
}

/// Lab-only: one typed copy point from a fresh family and one complete,
/// non-atomic sequence of four strict dumps. No retry or second dump.
#[cfg(target_os = "linux")]
pub fn dump_drbd_934_copy() -> io::Result<CopyPoint934> {
    let pin = super::super::fresh_drbd_934_events()?;
    retrieve(pin, assemble_copy)
}

/// Lab-only: redacted lineage of the joined diskful pair trial from two
/// complete, equal samples of four non-atomic dumps each. No partial
/// output, no mutation and no retry. Authorizes nothing; never cache it.
#[cfg(target_os = "linux")]
pub fn dump_drbd_934_lineage() -> io::Result<Lineage934> {
    let pin = super::super::fresh_drbd_934_events()?;
    let first = sample(pin)?;
    let second = sample(pin)?;
    summary(&first, &second)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::genl::resources::{CTX_VOLUME, RESOURCE_NAME};

    type E = Vec<(u16, Vec<u8>)>;

    fn attr(kind: u16, value: &[u8]) -> Vec<u8> {
        let len = 4 + value.len();
        let mut v = Vec::new();
        v.extend((len as u16).to_ne_bytes());
        v.extend(kind.to_ne_bytes());
        v.extend(value);
        v.resize(len.next_multiple_of(4), 0);
        v
    }

    fn enc(entries: &[(u16, Vec<u8>)]) -> Vec<u8> {
        entries.iter().flat_map(|(k, v)| attr(*k, v)).collect()
    }

    fn dev_entries(exposed: u64, current: u64, history: u8) -> Vec<(u16, Vec<u8>)> {
        DEVICE_LAYOUT
            .iter()
            .map(|&(k, w)| {
                let v = match k {
                    11 => exposed.to_ne_bytes().to_vec(),
                    12 => current.to_ne_bytes().to_vec(),
                    14 => vec![history; HISTORY],
                    _ => vec![0; w],
                };
                (k, v)
            })
            .collect()
    }

    fn peer_entries(oos: u64, bitmap: u64) -> Vec<(u16, Vec<u8>)> {
        PEER_LAYOUT
            .iter()
            .map(|&(k, w)| {
                let v = match k {
                    5 => oos.to_ne_bytes().to_vec(),
                    7 => bitmap.to_ne_bytes().to_vec(),
                    9 => PEER_FLAGS_FIRST_USE.to_ne_bytes().to_vec(),
                    24 => UUID_FLAGS_FIRST_USE.to_ne_bytes().to_vec(),
                    _ => vec![0; w],
                };
                (k, v)
            })
            .collect()
    }

    fn row(cmd: u8, attrs: Vec<u8>) -> Vec<u8> {
        let mut p = vec![cmd, 2, 0, 0];
        p.extend(TRIAL_MINOR.to_ne_bytes());
        p.extend(101i32.to_ne_bytes());
        p.extend(attrs);
        p
    }

    const PATH: &[u8] = b"/dev/csilab/trial\0";

    /// The valid DISK_CONF first-use policy tail: field 25 explicit zero.
    fn disk_policy() -> Vec<u8> {
        attr(25, &0u32.to_ne_bytes())
    }

    fn device_payload(stats: Vec<u8>) -> Vec<u8> {
        device_payload_with(stats, disk_policy())
    }

    /// `extra` replaces the policy tail of DISK_CONF verbatim.
    fn device_payload_with(stats: Vec<u8>, extra: Vec<u8>) -> Vec<u8> {
        let ctx = [
            attr(CTX_VOLUME, &0u32.to_ne_bytes()),
            attr(RESOURCE_NAME, b"csi1\0"),
        ]
        .concat();
        let info = [
            attr(1, &5u32.to_ne_bytes()),
            attr(2, &[0]),
            attr(3, &[0]),
            attr(4, PATH),
            attr(5, &[0]),
        ]
        .concat();
        let disk = [
            attr(1, PATH),
            attr(2, PATH),
            attr(3, &(-3i32).to_ne_bytes()),
            extra,
        ]
        .concat();
        row(
            GET_DEVICES,
            [
                attr(CFG_CONTEXT, &ctx),
                attr(DEVICE_CONF, &[]),
                attr(DEVICE_INFO, &info),
                attr(DEVICE_STATS, &stats),
                attr(DISK_CONF, &disk),
            ]
            .concat(),
        )
    }

    fn peer_payload(stats: Vec<u8>) -> Vec<u8> {
        let ctx = [
            attr(RESOURCE_NAME, b"csi1\0"),
            attr(6, &1u32.to_ne_bytes()),
            attr(CTX_VOLUME, &0u32.to_ne_bytes()),
        ]
        .concat();
        let mut info = vec![attr(1, &10u32.to_ne_bytes()), attr(2, &5u32.to_ne_bytes())];
        for k in [3, 4, 5] {
            info.push(attr(k, &0u32.to_ne_bytes()));
        }
        info.push(attr(6, &[0]));
        info.push(attr(7, &0u32.to_ne_bytes()));
        row(
            peers::GET_PEER_DEVICES,
            [
                attr(CFG_CONTEXT, &ctx),
                attr(PEER_DEVICE_INFO, &info.concat()),
                attr(PEER_DEVICE_STATS, &stats),
            ]
            .concat(),
        )
    }

    fn resource() -> ResourceState {
        ResourceState {
            name: "csi1".into(),
            role: Role::Secondary,
            suspended: false,
            suspended_no_data: false,
            suspended_fencing: false,
            suspended_quorum: false,
            fail_io: false,
            lab_policy: true,
            lab_policy_node1: false,
        }
    }

    fn connection() -> PeerConnection {
        PeerConnection {
            resource: "csi1".into(),
            peer_node_id: 1,
            state: ConnectionState::Connected,
            peer_role: Some(Role::Secondary),
            standalone_profile: false,
            loopback_profile: false,
            pair_left_profile: true,
            pair_right_profile: false,
        }
    }

    fn conn_entries(congested: bool, ap: u64, rs: u64) -> E {
        vec![
            (1, vec![u8::from(congested)]),
            (2, ap.to_ne_bytes().to_vec()),
            (3, rs.to_ne_bytes().to_vec()),
        ]
    }

    /// A real GET_CONNECTIONS row for the left pair profile.
    fn conn_payload(stats: Vec<u8>) -> Vec<u8> {
        conn_payload_with(stats, net_policy())
    }

    /// The valid NET_CONF first-use policy entries, in wire order.
    fn net_policy_entries() -> E {
        let mut e = vec![(5u16, vec![0u8])];
        for k in [17u16, 18, 19, 20, 30] {
            e.push((k, 0u32.to_ne_bytes().to_vec()));
        }
        e
    }

    fn net_policy() -> Vec<u8> {
        enc(&net_policy_entries())
    }

    /// `extra` replaces the policy tail of NET_CONF verbatim.
    fn conn_payload_with(stats: Vec<u8>, extra: Vec<u8>) -> Vec<u8> {
        let ctx = [
            attr(RESOURCE_NAME, b"csi1\0"),
            attr(peers::CTX_PEER_NODE, &1u32.to_ne_bytes()),
        ]
        .concat();
        let net = [
            attr(peers::NET_PROTOCOL, &3u32.to_ne_bytes()),
            attr(peers::NET_TWO_PRIMARIES, &[0]),
            extra,
        ]
        .concat();
        let info = [attr(1, &9u32.to_ne_bytes()), attr(2, &2u32.to_ne_bytes())].concat();
        let mut p = vec![peers::GET_CONNECTIONS, 2, 0, 0];
        p.extend(crate::genl::resources::MINOR_ANY.to_ne_bytes());
        p.extend(101i32.to_ne_bytes());
        p.extend(
            [
                attr(CFG_CONTEXT, &ctx),
                attr(peers::PATHS, &peers::pair_paths(true)),
                attr(peers::NET_CONF, &net),
                attr(peers::CONNECTION_INFO, &info),
                attr(peers::CONNECTION_STATS, &stats),
            ]
            .concat(),
        );
        p
    }

    fn conn_row(e: &E) -> ConnectionRow {
        connection_lineage(&conn_payload(enc(e))).unwrap()
    }

    fn sample_with(current: u64, oos: u64) -> io::Result<Sample> {
        let d = device_lineage(&device_payload(enc(&dev_entries(0, current, 0))))?;
        let p = peer_lineage(&peer_payload(enc(&peer_entries(oos, 0))))?;
        assemble(
            vec![resource()],
            vec![d],
            vec![conn_row(&conn_entries(false, 0, 0))],
            vec![p],
        )
    }

    #[test]
    fn decodes_joined_rows_and_classifies() {
        let s = sample_with(UUID_JUST_CREATED, 8).unwrap();
        let l = summary(&s, &s.clone()).unwrap();
        assert_eq!(l.current, UuidClass::JustCreated);
        assert_eq!(l.exposed, UuidClass::Unknown);
        assert!(l.history_zero && l.bitmap_zero);
        assert_eq!((l.out_of_sync_sectors, l.resync_failed), (8, 0));
        assert_eq!(
            l.to_string(),
            "lineage csi1/0 minor=100 peer=1 current=JustCreated exposed=Unknown \
             history_zero=true bitmap_zero=true out_of_sync_sectors=8 failed=0 \
             effective_sectors=0 received_sectors=0 sent_sectors=0"
        );
    }

    fn counter_sample(size: u64, received: u64, sent: u64) -> Sample {
        let mut e = dev_entries(0, UUID_JUST_CREATED, 0);
        e[0].1 = size.to_ne_bytes().to_vec();
        let d = device_lineage(&device_payload(enc(&e))).unwrap();
        let mut pe = peer_entries(size, 0);
        pe[0].1 = received.to_ne_bytes().to_vec();
        pe[1].1 = sent.to_ne_bytes().to_vec();
        let p = peer_lineage(&peer_payload(enc(&pe))).unwrap();
        assemble(
            vec![resource()],
            vec![d],
            vec![conn_row(&conn_entries(false, 0, 0))],
            vec![p],
        )
        .unwrap()
    }

    #[test]
    fn transfer_baseline_exact_line() {
        let a = counter_sample(260_000, 1234, 5678);
        let l = summary(&a, &a.clone()).unwrap();
        assert_eq!(
            (l.effective_sectors, l.received_sectors, l.sent_sectors),
            (260_000, 1234, 5678)
        );
        assert_eq!(
            l.to_string(),
            "lineage csi1/0 minor=100 peer=1 current=JustCreated exposed=Unknown \
             history_zero=true bitmap_zero=true out_of_sync_sectors=260000 failed=0 \
             effective_sectors=260000 received_sectors=1234 sent_sectors=5678"
        );
        // Reversed fields are not masked.
        let r = counter_sample(260_000, 5678, 1234);
        let lr = summary(&r, &r.clone()).unwrap();
        assert_eq!((lr.received_sectors, lr.sent_sectors), (5678, 1234));
        assert!(summary(&a, &r).is_err());
    }

    #[test]
    fn transfer_counter_drift_refused() {
        let a = counter_sample(260_000, 1234, 5678);
        // Equal nonzero sector totals describe a baseline but veto first use.
        summary(&a, &a.clone()).unwrap();
        assert!(check_initial(&a, &a.clone(), &a.state, 260_000).is_err());
        for b in [
            counter_sample(260_000, 1235, 5678),
            counter_sample(260_000, 1233, 5678),
            counter_sample(260_000, 1234, 5679),
            counter_sample(260_000, 1234, 5677),
        ] {
            assert!(summary(&a, &b).is_err());
            assert!(summary(&b, &a).is_err());
            assert!(check_initial(&a, &b, &a.state, 260_000).is_err());
            assert!(check_initial(&b, &a, &a.state, 260_000).is_err());
        }
    }

    #[test]
    fn transfer_counter_widths_refused() {
        for i in [0usize, 1] {
            for w in [0usize, 4, 7, 9, 16] {
                let mut e = peer_entries(0, 0);
                e[i].1 = vec![1; w];
                assert!(peer_stats(&enc(&e)).is_err(), "field {i} width {w}");
            }
        }
    }

    #[test]
    fn redacts_raw_uuids() {
        let raw = 0x1234_5678_9abc_def0u64;
        let s = sample_with(raw, 0).unwrap();
        let line = summary(&s, &s.clone()).unwrap();
        let text = format!("{line} {line:?}");
        assert!(text.contains("current=Other"));
        for needle in [format!("{raw}"), format!("{raw:x}"), format!("{raw:X}")] {
            assert!(!text.contains(&needle));
        }
        assert!(!text.contains("123456"));
    }

    #[test]
    fn unstable_raw_rejected_even_with_same_class() {
        let a = sample_with(0x1111_0000, 0).unwrap();
        let b = sample_with(0x2222_0000, 0).unwrap();
        assert_eq!(UuidClass::of(0x1111_0000), UuidClass::of(0x2222_0000));
        assert!(summary(&a, &b).is_err());
        let c = sample_with(0x1111_0000, 1).unwrap();
        assert!(summary(&a, &c).is_err());
        let mut changed = a.clone();
        changed.peer.uuid_flags ^= 1;
        assert!(summary(&a, &changed).is_err());
        let mut changed = a.clone();
        changed.device.history[HISTORY - 1] = 1;
        assert!(summary(&a, &changed).is_err());
    }

    #[test]
    fn volatile_peer_rates_are_ignored() {
        let mut e = peer_entries(0, 0);
        e[8].1 = 77u64.to_ne_bytes().to_vec(); // field 10
        let a = peer_stats(&enc(&peer_entries(0, 0))).unwrap();
        let b = peer_stats(&enc(&e)).unwrap();
        assert!(a == b);
    }

    #[test]
    fn device_stats_adversarial() {
        assert!(device_stats(&enc(&dev_entries(0, 4, 0))).is_ok());
        let cases: Vec<fn(&mut E)> = vec![
            |e: &mut E| {
                let d = e[4].clone();
                e.insert(5, d);
            },
            |e: &mut E| {
                e.pop();
            },
            |e: &mut E| e[10].1.truncate(4),
            |e: &mut E| e.push((15, vec![0; 8])),
            |e: &mut E| e.insert(10, (0, vec![])),
            |e: &mut E| e[0].0 |= NESTED,
            |e: &mut E| e.swap(0, 1),
            |e: &mut E| e[8].1 = vec![2],
            |e: &mut E| e[13].1.push(0),
        ];
        for (i, mutate) in cases.iter().enumerate() {
            let mut e = dev_entries(0, 4, 0);
            mutate(&mut e);
            assert!(device_stats(&enc(&e)).is_err(), "case {i}");
        }
        // Nonzero alignment after the first u8 bool (field 8 at offset 76).
        let mut b = enc(&dev_entries(0, 4, 0));
        assert_eq!(u16_at(&b, 78), 8);
        b[81] = 1;
        assert!(device_stats(&b).is_err());
        // Trailing bytes.
        let mut b = enc(&dev_entries(0, 4, 0));
        b.extend([0; 4]);
        assert!(device_stats(&b).is_err());
    }

    #[test]
    fn peer_stats_adversarial() {
        assert!(peer_stats(&enc(&peer_entries(0, 0))).is_ok());
        let cases: Vec<fn(&mut E)> = vec![
            |e: &mut E| e.insert(7, (8, vec![0; 8])),
            |e: &mut E| e.insert(8, (0, vec![])),
            |e: &mut E| e[4].1.truncate(4),
            |e: &mut E| e[7].1 = vec![0; 8],
            |e: &mut E| {
                e.remove(6);
            },
            |e: &mut E| e.push((25, vec![0; 8])),
            |e: &mut E| e[22].0 |= NESTED,
        ];
        for (i, mutate) in cases.iter().enumerate() {
            let mut e = peer_entries(0, 0);
            mutate(&mut e);
            assert!(peer_stats(&enc(&e)).is_err(), "case {i}");
        }
    }

    #[test]
    fn missing_stats_rejected() {
        let p = device_payload(Vec::new());
        assert!(device_lineage(&p).is_err());
        assert!(peer_lineage(&peer_payload(Vec::new())).is_err());
    }

    #[test]
    fn joined_profile_drift_rejected() {
        let base = sample_with(4, 0).unwrap().state;
        assert_eq!(joined(&base).unwrap(), 1);
        let drifts: Vec<fn(&mut Drbd934State)> = vec![
            |s: &mut Drbd934State| s.devices[0].disk = DiskState::Diskless,
            |s: &mut Drbd934State| s.devices[0].intentional_diskless = true,
            |s: &mut Drbd934State| s.devices[0].quorum = true,
            |s: &mut Drbd934State| s.devices[0].backing = BackingEvidence::NoBacking,
            |s: &mut Drbd934State| s.resources[0].suspended = true,
            |s: &mut Drbd934State| s.resources[0].role = Role::Primary,
            |s: &mut Drbd934State| s.resources[0].lab_policy_node1 = true,
            |s: &mut Drbd934State| s.connections[0].pair_left_profile = false,
            |s: &mut Drbd934State| s.connections[0].pair_right_profile = true,
            |s: &mut Drbd934State| s.connections[0].state = ConnectionState::Connecting,
            |s: &mut Drbd934State| s.peer_devices[0].replication = ReplicationState::SyncSource,
            |s: &mut Drbd934State| s.peer_devices[0].peer_disk = Some(DiskState::UpToDate),
            |s: &mut Drbd934State| s.peer_devices[0].peer_node_id = 0,
            |s: &mut Drbd934State| {
                let p = s.peer_devices[0].clone();
                s.peer_devices.push(p);
            },
            |s: &mut Drbd934State| s.resources[0].name = "lab0".into(),
        ];
        for (i, drift) in drifts.iter().enumerate() {
            let mut s = base.clone();
            drift(&mut s);
            assert!(joined(&s).is_err(), "drift {i}");
        }
    }

    #[test]
    fn right_direction_accepted() {
        let mut s = sample_with(4, 0).unwrap().state;
        s.resources[0].lab_policy = false;
        s.resources[0].lab_policy_node1 = true;
        s.connections[0].peer_node_id = 0;
        s.connections[0].pair_left_profile = false;
        s.connections[0].pair_right_profile = true;
        s.peer_devices[0].peer_node_id = 0;
        assert_eq!(joined(&s).unwrap(), 0);
    }

    fn initial_sample(size: u64, oos: u64) -> Sample {
        let mut e = dev_entries(0, UUID_JUST_CREATED, 0);
        e[0].1 = size.to_ne_bytes().to_vec();
        let d = device_lineage(&device_payload(enc(&e))).unwrap();
        let p = peer_lineage(&peer_payload(enc(&peer_entries(oos, 0)))).unwrap();
        assemble(
            vec![resource()],
            vec![d],
            vec![conn_row(&conn_entries(false, 0, 0))],
            vec![p],
        )
        .unwrap()
    }

    #[test]
    fn initial_check_matches_and_refuses_drift() {
        const N: u64 = 260_000;
        let a = initial_sample(N, N);
        let exp = a.state.clone();
        assert_eq!(a.device.dev_size, N);
        check_initial(&a, &a.clone(), &exp, N).unwrap();
        // Off by one, zero, size or OOS drift.
        assert!(check_initial(&a, &a, &exp, N - 1).is_err());
        assert!(check_initial(&a, &a, &exp, N + 1).is_err());
        let z = initial_sample(0, 0);
        assert!(check_initial(&z, &z, &z.state, 0).is_err());
        let s = initial_sample(N, N - 1);
        assert!(check_initial(&s, &s, &exp, N).is_err());
        let s = initial_sample(N + 1, N);
        assert!(check_initial(&s, &s, &exp, N).is_err());
        // Unstable size across samples.
        let mut b = a.clone();
        b.device.dev_size += 1;
        assert!(check_initial(&a, &b, &exp, N).is_err());
        // Wrong side expected.
        let mut other = exp.clone();
        other.resources[0].lab_policy = false;
        other.resources[0].lab_policy_node1 = true;
        assert!(check_initial(&a, &a, &other, N).is_err());
        let raw: Vec<fn(&mut Sample)> = vec![
            |s: &mut Sample| s.peer.failed = 1,
            |s: &mut Sample| s.peer.bitmap = 1,
            |s: &mut Sample| s.device.current = 5,
            |s: &mut Sample| s.device.current = 0,
            |s: &mut Sample| s.device.exposed = 4,
            |s: &mut Sample| s.device.history[0] = 1,
        ];
        for (i, f) in raw.iter().enumerate() {
            let mut s = a.clone();
            f(&mut s);
            assert!(check_initial(&s, &s.clone(), &exp, N).is_err(), "raw {i}");
        }
    }

    /// An initial sample built through strict TLVs, with one device and one
    /// peer field overridden by wire kind.
    fn initial_with(
        size: u64,
        dev: Option<(u16, Vec<u8>)>,
        peer: Option<(u16, Vec<u8>)>,
    ) -> Sample {
        let mut e = dev_entries(0, UUID_JUST_CREATED, 0);
        e[0].1 = size.to_ne_bytes().to_vec();
        if let Some((k, v)) = dev {
            e.iter_mut().find(|x| x.0 == k).unwrap().1 = v;
        }
        let mut pe = peer_entries(size, 0);
        if let Some((k, v)) = peer {
            pe.iter_mut().find(|x| x.0 == k).unwrap().1 = v;
        }
        let d = device_lineage(&device_payload(enc(&e))).unwrap();
        let p = peer_lineage(&peer_payload(enc(&pe))).unwrap();
        assemble(
            vec![resource()],
            vec![d],
            vec![conn_row(&conn_entries(false, 0, 0))],
            vec![p],
        )
        .unwrap()
    }

    fn values(width: usize) -> Vec<Vec<u8>> {
        if width == 8 {
            [1u64, 1 << 32, 1 << 63, u64::MAX]
                .iter()
                .map(|v| v.to_ne_bytes().to_vec())
                .collect()
        } else {
            [1u32, 1 << 16, 1 << 31, u32::MAX]
                .iter()
                .map(|v| v.to_ne_bytes().to_vec())
                .collect()
        }
    }

    #[test]
    fn initial_refuses_activity_on_either_sample() {
        const N: u64 = 260_000;
        let idle = initial_with(N, None, None);
        let exp = idle.state.clone();
        check_initial(&idle, &idle.clone(), &exp, N).unwrap();
        let dev = [(2u16, 8usize), (3, 8), (6, 4), (7, 4)];
        let peer = [(1u16, 8usize), (2, 8), (3, 4), (4, 4)];
        let mut busy = Vec::new();
        for (k, w) in dev {
            for v in values(w) {
                busy.push(initial_with(N, Some((k, v)), None));
            }
        }
        for (k, w) in peer {
            for v in values(w) {
                busy.push(initial_with(N, None, Some((k, v))));
            }
        }
        for (i, s) in busy.iter().enumerate() {
            let stable = s.peer_activity.received_sectors == 0 && s.peer_activity.sent_sectors == 0;
            assert_eq!(summary(&idle, s).is_ok(), stable, "summary {i}");
            assert_eq!(summary(s, &idle).is_ok(), stable, "reverse {i}");
            assert!(summary(s, s).is_ok(), "equal {i}");
            assert!(check_initial(s, &idle, &exp, N).is_err(), "first {i}");
            assert!(check_initial(&idle, s, &exp, N).is_err(), "second {i}");
            assert!(check_initial(s, s, &exp, N).is_err(), "both {i}");
        }
        // AL/bitmap writes (4, 5) are not data I/O and stay outside the gate.
        let al = initial_with(N, Some((4, 1u64.to_ne_bytes().to_vec())), None);
        check_initial(&al, &al, &exp, N).unwrap();
    }

    fn initial_conn(size: u64, e: &E) -> Sample {
        let mut de = dev_entries(0, UUID_JUST_CREATED, 0);
        de[0].1 = size.to_ne_bytes().to_vec();
        let d = device_lineage(&device_payload(enc(&de))).unwrap();
        let p = peer_lineage(&peer_payload(enc(&peer_entries(size, 0)))).unwrap();
        assemble(vec![resource()], vec![d], vec![conn_row(e)], vec![p]).unwrap()
    }

    /// A first-use sample through the real four-row decoders with the
    /// DISK_CONF and NET_CONF policy tails replaced verbatim.
    fn policy_sample(size: u64, disk: Vec<u8>, net: Vec<u8>) -> io::Result<Sample> {
        let mut de = dev_entries(0, UUID_JUST_CREATED, 0);
        de[0].1 = size.to_ne_bytes().to_vec();
        let d = device_lineage(&device_payload_with(enc(&de), disk))?;
        let p = peer_lineage(&peer_payload(enc(&peer_entries(size, 0))))?;
        let c = connection_lineage(&conn_payload_with(enc(&conn_entries(false, 0, 0)), net))?;
        assemble(vec![resource()], vec![d], vec![c], vec![p])
    }

    fn net_with(f: impl FnOnce(&mut E)) -> Vec<u8> {
        let mut e = net_policy_entries();
        f(&mut e);
        enc(&e)
    }

    fn set(e: &mut E, kind: u16, v: Vec<u8>) {
        e.iter_mut().find(|x| x.0 == kind).unwrap().1 = v;
    }

    #[test]
    fn initial_requires_exact_policy_on_both_samples() {
        const N: u64 = 260_000;
        let u32v = |v: u32| v.to_ne_bytes().to_vec();
        let ok = policy_sample(N, disk_policy(), net_policy()).unwrap();
        let exp = ok.state.clone();
        check_initial(&ok, &ok.clone(), &exp, N).unwrap();

        // Each substitution decodes, keeps the generic equality, and refuses.
        let subs: Vec<(Vec<u8>, Vec<u8>)> = vec![
            (attr(25, &u32v(65536)), net_policy()),
            (disk_policy(), net_with(|e| set(e, 5, b"md5\0".to_vec()))),
            (disk_policy(), net_with(|e| set(e, 17, u32v(5)))),
            (disk_policy(), net_with(|e| set(e, 17, u32v(6)))),
            (disk_policy(), net_with(|e| set(e, 18, u32v(1)))),
            (disk_policy(), net_with(|e| set(e, 19, u32v(2)))),
            (disk_policy(), net_with(|e| set(e, 20, u32v(1)))),
            (disk_policy(), net_with(|e| set(e, 30, u32v(1)))),
            // Missing evidence, never a default.
            (Vec::new(), net_policy()),
            (disk_policy(), Vec::new()),
            (disk_policy(), net_with(|e| e.retain(|x| x.0 != 5))),
            (disk_policy(), net_with(|e| e.retain(|x| x.0 != 30))),
            // Embedded NUL, trailing data, empty csums value.
            (disk_policy(), net_with(|e| set(e, 5, vec![0, 0]))),
            (disk_policy(), net_with(|e| set(e, 5, b"\0a".to_vec()))),
            (disk_policy(), net_with(|e| set(e, 5, Vec::new()))),
            // Flagged alias only.
            (
                disk_policy(),
                net_with(|e| {
                    e.iter_mut().for_each(|x| {
                        if x.0 == 20 {
                            x.0 |= 0x4000;
                        }
                    })
                }),
            ),
        ];
        for (i, (disk, net)) in subs.into_iter().enumerate() {
            let bad = policy_sample(N, disk, net).unwrap();
            assert!(summary(&ok, &bad).is_ok(), "equality {i}");
            assert!(
                check_initial(&ok, &bad, &exp, N).is_err(),
                "baseline then changed {i}"
            );
            assert!(
                check_initial(&bad, &ok, &exp, N).is_err(),
                "changed then baseline {i}"
            );
            assert!(
                check_initial(&bad, &bad, &exp, N).is_err(),
                "unchanged bad {i}"
            );
        }

        // Complementary after-sb-0pri encodings, both directions.
        let five = policy_sample(N, disk_policy(), net_with(|e| set(e, 17, u32v(5)))).unwrap();
        let six = policy_sample(N, disk_policy(), net_with(|e| set(e, 17, u32v(6)))).unwrap();
        assert!(check_initial(&five, &six, &exp, N).is_err());
        assert!(check_initial(&six, &five, &exp, N).is_err());

        // Malformed framing is never evidence: wrong widths, duplicates,
        // and a flagged DISK_CONF alias fail decoding.
        let malformed: Vec<(Vec<u8>, Vec<u8>)> = vec![
            (attr(25, &0u64.to_ne_bytes()), net_policy()),
            (attr(25, &[0u8; 2]), net_policy()),
            ([disk_policy(), disk_policy()].concat(), net_policy()),
            (attr(25 | 0x4000, &u32v(0)), net_policy()),
            (
                disk_policy(),
                net_with(|e| set(e, 20, 0u64.to_ne_bytes().to_vec())),
            ),
            (disk_policy(), net_with(|e| set(e, 30, vec![0]))),
            (disk_policy(), [net_policy(), attr(18, &u32v(0))].concat()),
            (disk_policy(), [net_policy(), attr(5, &[0])].concat()),
        ];
        for (i, (disk, net)) in malformed.into_iter().enumerate() {
            assert!(policy_sample(N, disk, net).is_err(), "malformed {i}");
        }

        // Earlier refusals still apply with valid policy evidence.
        let mut flags = ok.clone();
        flags.peer.flags = 0;
        assert!(check_initial(&flags, &flags, &exp, N).is_err());
        assert!(check_initial(&ok, &ok, &exp, N - 1).is_err());

        // Generic transfer observation ignores policy.
        let bad = policy_sample(N, Vec::new(), Vec::new()).unwrap();
        for mut active in [source(), target(), established(true), established(false)] {
            let expected = transfer(&active).unwrap().to_string();
            active.disk_policy = bad.disk_policy;
            active.net_policy = bad.net_policy;
            assert_eq!(transfer(&active).unwrap().to_string(), expected);
        }
    }

    #[test]
    fn connection_row_matches_shared_validation() {
        let (c, (a, policy)) = conn_row(&conn_entries(false, 0, 0));
        assert!(c == connection() && a.idle() && policy == PolicyEvidence(true));
        let (_, (a, _)) = conn_row(&conn_entries(true, 1 << 40, u64::MAX));
        assert!(a.congested && a.ap_in_flight == 1 << 40 && a.rs_in_flight == u64::MAX);
    }

    #[test]
    fn connection_stats_adversarial() {
        assert!(connection_stats(&enc(&conn_entries(false, 0, 0))).is_ok());
        let cases: Vec<fn(&mut E)> = vec![
            |e: &mut E| e[0].1 = vec![2],
            |e: &mut E| e[0].1 = vec![0xff],
            |e: &mut E| e[0].1 = vec![0; 4],
            |e: &mut E| e[1].1.truncate(4),
            |e: &mut E| e[2].1.push(0),
            |e: &mut E| {
                e.pop();
            },
            |e: &mut E| {
                e.remove(0);
            },
            |e: &mut E| {
                let d = e[1].clone();
                e.insert(2, d);
            },
            |e: &mut E| e.swap(1, 2),
            |e: &mut E| e.push((4, vec![0; 8])),
            |e: &mut E| e.insert(1, (0, vec![])),
            |e: &mut E| e[1].0 |= NESTED,
            |e: &mut E| e.clear(),
        ];
        for (i, mutate) in cases.iter().enumerate() {
            let mut e = conn_entries(false, 0, 0);
            mutate(&mut e);
            assert!(connection_stats(&enc(&e)).is_err(), "case {i}");
            assert!(
                connection_lineage(&conn_payload(enc(&e))).is_err(),
                "row {i}"
            );
        }
        // Nonzero alignment after the congested bool.
        let mut b = enc(&conn_entries(false, 0, 0));
        b[5] = 1;
        assert!(connection_stats(&b).is_err());
        let mut b = enc(&conn_entries(false, 0, 0));
        b.extend([0; 4]);
        assert!(connection_stats(&b).is_err());
    }

    #[test]
    fn initial_refuses_connection_traffic_on_either_sample() {
        const N: u64 = 260_000;
        let idle = initial_conn(N, &conn_entries(false, 0, 0));
        let exp = idle.state.clone();
        check_initial(&idle, &idle.clone(), &exp, N).unwrap();
        let mut busy = vec![initial_conn(N, &conn_entries(true, 0, 0))];
        for v in [1u64, 1 << 32, 1 << 63, u64::MAX] {
            busy.push(initial_conn(N, &conn_entries(false, v, 0)));
            busy.push(initial_conn(N, &conn_entries(false, 0, v)));
        }
        for (i, s) in busy.iter().enumerate() {
            // Diagnostic summary stays observation-only and unaffected.
            assert!(summary(&idle, s).is_ok(), "summary {i}");
            assert!(check_initial(s, &idle, &exp, N).is_err(), "first {i}");
            assert!(check_initial(&idle, s, &exp, N).is_err(), "second {i}");
            assert!(check_initial(s, s, &exp, N).is_err(), "both {i}");
        }
    }

    #[test]
    fn duplicate_or_missing_connection_rows_rejected() {
        let d = device_lineage(&device_payload(enc(&dev_entries(0, 4, 0)))).unwrap();
        let p = peer_lineage(&peer_payload(enc(&peer_entries(0, 0)))).unwrap();
        let c = conn_row(&conn_entries(false, 0, 0));
        assert!(
            assemble(
                vec![resource()],
                vec![d.clone()],
                vec![c.clone(), c],
                vec![p.clone()]
            )
            .is_err()
        );
        assert!(assemble(vec![resource()], vec![d], vec![], vec![p]).is_err());
    }

    #[test]
    fn initial_device_flags_exact() {
        const N: u64 = 260_000;
        let flags = |f: u32| initial_with(N, Some((13, f.to_ne_bytes().to_vec())), None);
        let zero = flags(0);
        let exp = zero.state.clone();
        check_initial(&zero, &zero, &exp, N).unwrap();
        let clean = flags(MDF_AL_CLEAN);
        check_initial(&clean, &clean, &exp, N).unwrap();
        // Flags are stable: a change between samples is refused.
        assert!(check_initial(&zero, &clean, &exp, N).is_err());
        for bit in (0..32).filter(|&b| b != 7) {
            let s = flags(1 << bit);
            assert!(check_initial(&s, &s, &exp, N).is_err(), "bit {bit}");
            let s = flags(MDF_AL_CLEAN | 1 << bit);
            assert!(check_initial(&s, &s, &exp, N).is_err(), "clean+bit {bit}");
        }
        let s = flags(u32::MAX);
        assert!(check_initial(&s, &s, &exp, N).is_err());
    }

    #[test]
    fn peer_flag_constants_match_sources() {
        assert_eq!(PEER_FLAGS_FIRST_USE, 0x8000_0013);
        assert_eq!(UUID_FLAGS_FIRST_USE, 0x24);
    }

    fn peer_flagged(n: u64, flags: u32, uuid_flags: u64) -> Sample {
        let mut s = initial_with(n, None, Some((9, flags.to_ne_bytes().to_vec())));
        let u = initial_with(n, None, Some((24, uuid_flags.to_ne_bytes().to_vec())));
        s.peer.uuid_flags = u.peer.uuid_flags;
        s
    }

    fn assert_vetoed(good: &Sample, bad: &Sample, exp: &Drbd934State, n: u64, what: &str) {
        // Diagnostic summary is unaffected by a stable flag word.
        assert!(summary(bad, &bad.clone()).is_ok(), "summary {what}");
        for (x, y, side) in [
            (bad, good, "first"),
            (good, bad, "second"),
            (bad, bad, "both"),
        ] {
            let e = check_initial(x, y, exp, n).unwrap_err();
            if side == "both" {
                assert_eq!(e.kind(), io::ErrorKind::InvalidData, "{side} {what}");
            }
        }
    }

    #[test]
    fn initial_peer_flags_exact() {
        const N: u64 = 260_000;
        let good = peer_flagged(N, PEER_FLAGS_FIRST_USE, UUID_FLAGS_FIRST_USE);
        let exp = good.state.clone();
        check_initial(&good, &good.clone(), &exp, N).unwrap();
        // Every single-bit deviation of the peer u32 (missing or extra).
        for bit in 0..32 {
            let bad = peer_flagged(N, PEER_FLAGS_FIRST_USE ^ 1 << bit, UUID_FLAGS_FIRST_USE);
            assert_vetoed(&good, &bad, &exp, N, &format!("peer bit {bit}"));
        }
        // Every single-bit deviation of the UUID u64, including bit 31 and
        // the high UUID-index bits.
        for bit in 0..64 {
            let bad = peer_flagged(N, PEER_FLAGS_FIRST_USE, UUID_FLAGS_FIRST_USE ^ 1 << bit);
            assert_vetoed(&good, &bad, &exp, N, &format!("uuid bit {bit}"));
        }
        // Incompatible combinations and zero/full words.
        let combos: [(u32, u64); 12] = [
            (0, 0),
            (0, UUID_FLAGS_FIRST_USE),
            (PEER_FLAGS_FIRST_USE, 0),
            (u32::MAX, UUID_FLAGS_FIRST_USE),
            (PEER_FLAGS_FIRST_USE, u64::MAX),
            (
                PEER_FLAGS_FIRST_USE & !MDF_HAVE_BITMAP,
                UUID_FLAGS_FIRST_USE,
            ),
            (
                PEER_FLAGS_FIRST_USE & !MDF_PEER_CONNECTED,
                UUID_FLAGS_FIRST_USE,
            ),
            // Crashed primary, sync target, discard, skip initial sync, reconnect.
            (PEER_FLAGS_FIRST_USE, UUID_FLAGS_FIRST_USE | 1 << 1),
            (PEER_FLAGS_FIRST_USE, UUID_FLAGS_FIRST_USE | 1 << 11),
            (PEER_FLAGS_FIRST_USE, UUID_FLAGS_FIRST_USE | 1 | 1 << 3),
            (PEER_FLAGS_FIRST_USE, UUID_FLAGS_FIRST_USE | 1 << 8),
            (PEER_FLAGS_FIRST_USE ^ 0x3, UUID_FLAGS_FIRST_USE ^ 0x24),
        ];
        for (i, (f, u)) in combos.iter().enumerate() {
            let bad = peer_flagged(N, *f, *u);
            assert_vetoed(&good, &bad, &exp, N, &format!("combo {i}"));
        }
        // Device flags stay separate: the peer profile in the device word is refused.
        let dev = initial_with(
            N,
            Some((13, PEER_FLAGS_FIRST_USE.to_ne_bytes().to_vec())),
            None,
        );
        assert!(check_initial(&dev, &dev, &exp, N).is_err());
    }

    #[test]
    fn peer_flags_never_printed() {
        let s = peer_flagged(8, PEER_FLAGS_FIRST_USE, UUID_FLAGS_FIRST_USE);
        let l = summary(&s, &s.clone()).unwrap();
        let text = format!("{l} {l:?}");
        for needle in ["2147483667", "80000013", "0x24", "flags"] {
            assert!(!text.contains(needle), "{needle}");
        }
    }

    #[test]
    fn duplicate_rows_rejected_by_assemble() {
        let d = device_lineage(&device_payload(enc(&dev_entries(0, 4, 0)))).unwrap();
        let p = peer_lineage(&peer_payload(enc(&peer_entries(0, 0)))).unwrap();
        assert!(
            assemble(
                vec![resource()],
                vec![d.clone()],
                vec![conn_row(&conn_entries(false, 0, 0))],
                vec![p.clone(), p]
            )
            .is_err()
        );
        assert!(
            assemble(
                vec![resource()],
                vec![d],
                vec![conn_row(&conn_entries(false, 0, 0))],
                vec![]
            )
            .is_err()
        );
    }

    /// A transfer observation built from the joined rows. `left` is node 0.
    fn xfer(left: bool, rep: ReplicationState, local: DiskState, peer_disk: DiskState) -> Sample {
        let mut s = counter_sample(260_000, 1234, 5678);
        s.peer.out_of_sync = if rep == ReplicationState::Established {
            0
        } else {
            4096
        };
        if !left {
            let r = &mut s.state.resources[0];
            r.lab_policy = false;
            r.lab_policy_node1 = true;
            let c = &mut s.state.connections[0];
            c.peer_node_id = 0;
            c.pair_left_profile = false;
            c.pair_right_profile = true;
            s.state.peer_devices[0].peer_node_id = 0;
        }
        s.state.devices[0].disk = local;
        s.state.peer_devices[0].replication = rep;
        s.state.peer_devices[0].peer_disk = Some(peer_disk);
        s
    }

    fn source() -> Sample {
        xfer(
            true,
            ReplicationState::SyncSource,
            DiskState::UpToDate,
            DiskState::Inconsistent,
        )
    }

    fn target() -> Sample {
        xfer(
            false,
            ReplicationState::SyncTarget,
            DiskState::Inconsistent,
            DiskState::UpToDate,
        )
    }

    fn established(left: bool) -> Sample {
        xfer(
            left,
            ReplicationState::Established,
            DiskState::UpToDate,
            DiskState::UpToDate,
        )
    }

    #[test]
    fn copy_point_derivation() {
        const N: u64 = 260_000;
        let j = copy_point(&initial_sample(N, N)).unwrap();
        assert_eq!(j.phase, CopyPhase934::Joined);
        assert_eq!(
            (j.peer, j.effective, j.sent, j.received, j.out_of_sync),
            (1, N, 0, 0, N)
        );
        // Joined shape violations: oos != size, nonzero counters.
        assert!(copy_point(&initial_sample(N, N - 1)).is_err());
        let mut c = initial_sample(N, N);
        c.peer_activity.sent_sectors = 1;
        assert!(copy_point(&c).is_err());
        let mut c = initial_sample(N, N);
        c.peer_activity.received_sectors = 1;
        assert!(copy_point(&c).is_err());
        let s = copy_point(&source()).unwrap();
        assert_eq!(
            (s.phase, s.peer, s.sent, s.received, s.out_of_sync),
            (CopyPhase934::Source, 1, 5678, 1234, 4096)
        );
        let t = copy_point(&target()).unwrap();
        assert_eq!((t.phase, t.peer), (CopyPhase934::Target, 0));
        for left in [true, false] {
            let e = copy_point(&established(left)).unwrap();
            assert_eq!(e.phase, CopyPhase934::Established);
        }
        let mut bad = source();
        bad.peer.failed = 1;
        assert!(copy_point(&bad).is_err());
        assert!(!format!("{s:?}").to_lowercase().contains("uuid"));
    }

    #[test]
    fn copy_point_refuses_lost_policy_in_every_phase() {
        const N: u64 = 260_000;
        let ok = policy_sample(N, disk_policy(), net_policy()).unwrap();
        assert_eq!(copy_point(&ok).unwrap().phase, CopyPhase934::Joined);
        let bads = [
            policy_sample(N, Vec::new(), net_policy()).unwrap(),
            policy_sample(N, disk_policy(), Vec::new()).unwrap(),
            policy_sample(N, Vec::new(), Vec::new()).unwrap(),
            policy_sample(N, attr(25, &65536u32.to_ne_bytes()), net_policy()).unwrap(),
            policy_sample(N, disk_policy(), net_with(|e| set(e, 5, b"md5\0".to_vec()))).unwrap(),
        ];
        let phases: [fn() -> Sample; 4] =
            [source, target, || established(true), || established(false)];
        for (i, bad) in bads.iter().enumerate() {
            // Joined, parsed straight from the wire, refuses.
            assert!(copy_point(bad).is_err(), "joined {i}");
            for (k, phase) in phases.iter().enumerate() {
                let good = phase();
                assert!(copy_point(&good).is_ok(), "control {k}");
                // A valid previous sample never covers a bad one.
                let mut s = phase();
                s.disk_policy = bad.disk_policy;
                s.net_policy = bad.net_policy;
                assert!(copy_point(&s).is_err(), "phase {k} bad {i}");
                // Generic transfer observation stays permissive.
                assert_eq!(
                    transfer(&s).unwrap().to_string(),
                    transfer(&good).unwrap().to_string()
                );
            }
        }
    }

    #[test]
    fn transfer_valid_directions_exact_lines() {
        assert_eq!(
            transfer(&source()).unwrap().to_string(),
            "transfer csi1/0 minor=100 peer=1 replication=SyncSource quorum=false \
             effective_sectors=260000 received_sectors=1234 sent_sectors=5678 \
             out_of_sync_sectors=4096 failed=0"
        );
        let mut t = target();
        t.state.devices[0].quorum = true;
        t.peer_activity.received_sectors = 9;
        t.peer_activity.sent_sectors = 7;
        assert_eq!(
            transfer(&t).unwrap().to_string(),
            "transfer csi1/0 minor=100 peer=0 replication=SyncTarget quorum=true \
             effective_sectors=260000 received_sectors=9 sent_sectors=7 \
             out_of_sync_sectors=4096 failed=0"
        );
        for (left, peer) in [(true, 1), (false, 0)] {
            assert_eq!(
                transfer(&established(left)).unwrap().to_string(),
                format!(
                    "transfer csi1/0 minor=100 peer={peer} replication=Established \
                     quorum=false effective_sectors=260000 received_sectors=1234 \
                     sent_sectors=5678 out_of_sync_sectors=0 failed=0"
                )
            );
        }
        assert!(!transfer(&source()).unwrap().to_string().contains("uuid"));
    }

    #[test]
    fn transfer_direction_swaps_refused() {
        use DiskState::{Inconsistent as I, UpToDate as U};
        use ReplicationState::{Established as E, SyncSource as S, SyncTarget as T};
        for (left, rep, local, peer) in [
            (true, T, I, U),
            (false, S, U, I),
            (true, S, I, U),
            (false, T, U, I),
            (true, S, U, U),
            (false, T, I, I),
            (true, E, I, U),
            (false, E, U, I),
            (true, E, I, I),
            (true, ReplicationState::StartingSyncS, U, I),
            (false, ReplicationState::WfBitmapT, I, U),
            (true, ReplicationState::Off, U, I),
        ] {
            assert!(transfer(&xfer(left, rep, local, peer)).is_err());
        }
    }

    #[test]
    fn transfer_adverse_substitutions_refused() {
        type F = fn(&mut Sample);
        let cases: [F; 21] = [
            |s| s.state.connections[0].state = ConnectionState::Connecting,
            |s| s.state.resources[0].suspended = true,
            |s| s.state.resources[0].suspended_no_data = true,
            |s| s.state.resources[0].suspended_fencing = true,
            |s| s.state.resources[0].suspended_quorum = true,
            |s| s.state.resources[0].fail_io = true,
            |s| s.state.resources[0].role = Role::Primary,
            |s| s.state.resources[0].lab_policy_node1 ^= true,
            |s| s.state.resources[0].lab_policy ^= true,
            |s| s.state.devices[0].open = true,
            |s| s.state.devices[0].intentional_diskless = true,
            |s| s.state.connections[0].peer_role = Some(Role::Primary),
            |s| s.state.connections[0].peer_role = None,
            |s| s.state.peer_devices[0].peer_disk = None,
            |s| s.state.peer_devices[0].resync_susp_user = true,
            |s| s.state.peer_devices[0].resync_susp_peer = true,
            |s| s.state.peer_devices[0].resync_susp_dependency = true,
            |s| s.state.peer_devices[0].resync_susp_max_parallel = true,
            |s| s.device.dev_size = 0,
            |s| s.peer.failed = 1,
            |s| {
                let d = s.state.devices[0].clone();
                s.state.devices.push(d);
            },
        ];
        for base in [source(), target(), established(true), established(false)] {
            transfer(&base).unwrap();
            for (i, f) in cases.iter().enumerate() {
                let mut s = base.clone();
                f(&mut s);
                assert!(transfer(&s).is_err(), "case {i}");
            }
            let mut foreign = base.clone();
            foreign.state.resources[0].name = "other".into();
            foreign.state.devices[0].resource = "other".into();
            foreign.state.connections[0].resource = "other".into();
            foreign.state.peer_devices[0].resource = "other".into();
            assert!(transfer(&foreign).is_err());
        }
        let mut e = established(true);
        e.peer.out_of_sync = 1;
        assert!(transfer(&e).is_err());
        // Joined (first-use) rows are not a transfer profile.
        let d = device_lineage(&device_payload(enc(&dev_entries(0, 4, 0)))).unwrap();
        let p = peer_lineage(&peer_payload(enc(&peer_entries(0, 0)))).unwrap();
        assert!(
            assemble_transfer(
                vec![resource()],
                vec![d],
                vec![conn_row(&conn_entries(false, 0, 0))],
                vec![p]
            )
            .is_err()
        );
    }

    #[test]
    fn joined_summary_initial_never_accept_transfer() {
        for mut s in [source(), target(), established(true), established(false)] {
            for q in [false, true] {
                s.state.devices[0].quorum = q;
                transfer(&s).unwrap();
                assert!(joined(&s.state).is_err());
                assert!(summary(&s, &s.clone()).is_err());
                assert!(check_initial(&s, &s.clone(), &s.state, 260_000).is_err());
                assert!(
                    assemble(
                        s.state.resources.clone(),
                        vec![(
                            s.state.devices[0].clone(),
                            (s.device.clone(), s.device_activity.clone(), s.disk_policy)
                        )],
                        vec![(
                            s.state.connections[0].clone(),
                            (s.connection_activity.clone(), s.net_policy)
                        )],
                        vec![(
                            s.state.peer_devices[0].clone(),
                            (s.peer.clone(), s.peer_activity.clone())
                        )],
                    )
                    .is_err()
                );
            }
        }
    }
}
