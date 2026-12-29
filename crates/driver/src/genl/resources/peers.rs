//! Read-only connection and peer device dumps for the isolated DRBD 9.3.4
//! lab guest: DRBD_ADM_GET_CONNECTIONS (32) and DRBD_ADM_GET_PEER_DEVICES (33).
//!
//! Layout pinned to LINBIT drbd e59b287 drbd_nl.c:6730,6994,7132,7332 and
//! drbd-headers 778d527 (drbd_nl_gen.c:2410). Native endian, exact widths.
//!
//! Limits: these are two more separate, non-atomic dumps after the resource
//! and device dumps; the join only detects inconsistencies it can see. Apart
//! from the two profile fields, network config, stats and peer-device config
//! are checked for TLV framing only and discarded. The connection name and
//! addresses are never kept or printed. An unknown peer role or peer disk is
//! `None` and never grants anything. The whole result authorizes nothing.

use std::collections::{HashMap, HashSet};
use std::io;

use super::{
    CFG_CONTEXT, CTX_VOLUME, DiskState, Drbd934State, MAX_MINOR, MAX_VOLUME, MINOR_ANY, NESTED,
    RESOURCE_NAME, Role, disk_state, fields, flag, framed, header, invalid, req, safe_name, tlvs,
    u32_field,
};

pub(super) const GET_CONNECTIONS: u8 = 32;
pub(super) const GET_PEER_DEVICES: u8 = 33;
const CTX_CONN_NAME: u16 = 5;
pub(super) const CTX_PEER_NODE: u16 = 6;
pub(super) const PATHS: u16 = 28;
const MY_ADDR: u16 = 0x4001;
const PEER_ADDR: u16 = 0x4002;
const MAX_ADDR: usize = 128;
const MAX_CONN_NAME: usize = 128; // including the NUL
const MAX_PEER_NODE: u32 = 31;
pub(super) const NET_CONF: u16 = 5 | NESTED;
pub(super) const NET_PROTOCOL: u16 = 6; // wire_protocol, u32
pub(super) const NET_TWO_PRIMARIES: u16 = 24; // two_primaries, u8 flag
const PROTOCOL_C: u32 = 3;
pub(super) const CONNECTION_INFO: u16 = 17 | NESTED;
pub(super) const CONNECTION_STATS: u16 = 21 | NESTED;
const PEER_DEVICE_INFO: u16 = 18 | NESTED;
const PEER_DEVICE_STATS: u16 = 22 | NESTED;
const PEER_DEVICE_CONF: u16 = 27 | NESTED;

/// Connection state reported by DRBD 9.3.4 (0..=9).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConnectionState {
    /// 0
    StandAlone,
    /// 1
    Disconnecting,
    /// 2
    Unconnected,
    /// 3
    Timeout,
    /// 4
    BrokenPipe,
    /// 5
    NetworkFailure,
    /// 6
    ProtocolError,
    /// 7
    TearDown,
    /// 8
    Connecting,
    /// 9
    Connected,
}

/// Peer replication state reported by DRBD 9.3.4 (9..=23).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReplicationState {
    /// 9
    Off,
    /// 10
    Established,
    /// 11
    StartingSyncS,
    /// 12
    StartingSyncT,
    /// 13
    WfBitmapS,
    /// 14
    WfBitmapT,
    /// 15
    WfSyncUuid,
    /// 16
    SyncSource,
    /// 17
    SyncTarget,
    /// 18
    VerifyS,
    /// 19
    VerifyT,
    /// 20
    PausedSyncS,
    /// 21
    PausedSyncT,
    /// 22
    Ahead,
    /// 23
    Behind,
}

/// One connection row. Name, addresses and network config are discarded.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PeerConnection {
    /// Owning resource name.
    pub resource: String,
    /// Peer node ID (0..=31).
    pub peer_node_id: u32,
    /// Connection state.
    pub state: ConnectionState,
    /// Peer role; `None` is unknown and never permission.
    pub peer_role: Option<Role>,
    /// True only if the connection has no paths and its net_conf reports
    /// exactly protocol C (u32 3) and two_primaries disabled (u8 0). Missing
    /// evidence is `false`. The rest of net_conf is never kept.
    pub standalone_profile: bool,
    /// True only if net_conf reports exactly protocol C with two primaries
    /// disabled AND the paths are exactly one pair: local 127.0.0.1:7788,
    /// then remote 127.0.0.2:7788, each a 16-byte Linux `sockaddr_in`
    /// (native AF_INET, big-endian port, eight zero bytes). Missing or
    /// different evidence is `false`. The addresses are never kept.
    pub loopback_profile: bool,
    /// Lab only: exactly the left pair path 10.99.0.11:7788 ->
    /// 10.99.0.12:7788 with the same net_conf requirement.
    pub pair_left_profile: bool,
    /// Lab only: exactly the right pair path 10.99.0.12:7788 ->
    /// 10.99.0.11:7788 with the same net_conf requirement.
    pub pair_right_profile: bool,
}

/// One peer device row. Lab observation only; authorizes nothing.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PeerDevice {
    /// Owning resource name.
    pub resource: String,
    /// Peer node ID.
    pub peer_node_id: u32,
    /// Volume number.
    pub volume: u32,
    /// Local device minor, equal to the joined local device.
    pub minor: u32,
    /// peer_repl_state
    pub replication: ReplicationState,
    /// peer_disk_state; `None` is unknown and never permission.
    pub peer_disk: Option<DiskState>,
    /// peer_resync_susp_user
    pub resync_susp_user: bool,
    /// peer_resync_susp_peer
    pub resync_susp_peer: bool,
    /// peer_resync_susp_dependency
    pub resync_susp_dependency: bool,
    /// peer_is_intentional_diskless
    pub peer_intentional_diskless: bool,
    /// peer_resync_susp_max_parallel
    pub resync_susp_max_parallel: bool,
}

fn bool32(value: &[u8]) -> io::Result<bool> {
    match u32_field(value)? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(invalid()),
    }
}

/// Bounded NUL-terminated name without internal NUL; empty allowed; discarded.
fn check_conn_name(value: &[u8]) -> io::Result<()> {
    match value.split_last() {
        Some((&0, rest)) if value.len() <= MAX_CONN_NAME && !rest.contains(&0) => Ok(()),
        _ => Err(invalid()),
    }
}

/// Empty, or alternating my/peer address pairs; payloads are discarded.
fn check_paths(value: &[u8]) -> io::Result<()> {
    let mut count = 0usize;
    tlvs(value, |kind, addr| {
        let want = if count.is_multiple_of(2) {
            MY_ADDR
        } else {
            PEER_ADDR
        };
        if kind != want || addr.is_empty() || addr.len() > MAX_ADDR {
            return Err(invalid());
        }
        count += 1;
        Ok(())
    })?;
    if !count.is_multiple_of(2) {
        return Err(invalid());
    }
    Ok(())
}

const AF_INET: u16 = 2;
const LOOPBACK_PORT: u16 = 7788;

/// One 16-byte Linux `sockaddr_in`.
fn sockaddr_in(addr: [u8; 4]) -> [u8; 16] {
    let mut s = [0u8; 16];
    s[0..2].copy_from_slice(&AF_INET.to_ne_bytes());
    s[2..4].copy_from_slice(&LOOPBACK_PORT.to_be_bytes());
    s[4..8].copy_from_slice(&addr);
    s
}

/// Exact PATHS payload for the single lab loopback pair, framing included.
fn loopback_paths() -> [u8; 40] {
    paths_for([127, 0, 0, 1], [127, 0, 0, 2])
}

/// Exact PATHS payload for one of the two reciprocal lab pair profiles:
/// left 10.99.0.11:7788 -> 10.99.0.12:7788, right the reverse.
pub(super) fn pair_paths(left: bool) -> [u8; 40] {
    let (a, b) = ([10, 99, 0, 11], [10, 99, 0, 12]);
    if left {
        paths_for(a, b)
    } else {
        paths_for(b, a)
    }
}

fn paths_for(my: [u8; 4], peer: [u8; 4]) -> [u8; 40] {
    let mut p = [0u8; 40];
    for (i, (kind, addr)) in [(MY_ADDR, my), (PEER_ADDR, peer)].into_iter().enumerate() {
        let o = i * 20;
        p[o..o + 2].copy_from_slice(&20u16.to_ne_bytes());
        p[o + 2..o + 4].copy_from_slice(&kind.to_ne_bytes());
        p[o + 4..o + 20].copy_from_slice(&sockaddr_in(addr));
    }
    p
}

/// Returns (resource, peer node, volume if `with_volume`).
fn context(value: &[u8], with_volume: bool) -> io::Result<(String, u32, Option<u32>)> {
    let [name, peer, conn, volume] = fields(
        value,
        [RESOURCE_NAME, CTX_PEER_NODE, CTX_CONN_NAME, CTX_VOLUME],
    )?;
    let resource = safe_name(req(name)?)?;
    let peer = u32_field(req(peer)?)?;
    if peer > MAX_PEER_NODE {
        return Err(invalid());
    }
    if let Some(c) = conn {
        check_conn_name(c)?;
    }
    let volume = match (with_volume, volume) {
        (true, Some(v)) => {
            let v = u32_field(v)?;
            if v > MAX_VOLUME {
                return Err(invalid());
            }
            Some(v)
        }
        (false, None) => None,
        _ => return Err(invalid()),
    };
    Ok((resource, peer, volume))
}

fn connection_state(value: u32) -> io::Result<ConnectionState> {
    use ConnectionState::*;
    Ok(match value {
        0 => StandAlone,
        1 => Disconnecting,
        2 => Unconnected,
        3 => Timeout,
        4 => BrokenPipe,
        5 => NetworkFailure,
        6 => ProtocolError,
        7 => TearDown,
        8 => Connecting,
        9 => Connected,
        _ => return Err(invalid()),
    })
}

fn peer_role(value: u32) -> io::Result<Option<Role>> {
    Ok(match value {
        0 => None,
        1 => Some(Role::Primary),
        2 => Some(Role::Secondary),
        _ => return Err(invalid()),
    })
}

fn replication_state(value: u32) -> io::Result<ReplicationState> {
    use ReplicationState::*;
    Ok(match value {
        9 => Off,
        10 => Established,
        11 => StartingSyncS,
        12 => StartingSyncT,
        13 => WfBitmapS,
        14 => WfBitmapT,
        15 => WfSyncUuid,
        16 => SyncSource,
        17 => SyncTarget,
        18 => VerifyS,
        19 => VerifyT,
        20 => PausedSyncS,
        21 => PausedSyncT,
        22 => Ahead,
        23 => Behind,
        _ => return Err(invalid()),
    })
}

fn peer_disk(value: u32) -> io::Result<Option<DiskState>> {
    if value == 7 {
        return Ok(None); // D_UNKNOWN
    }
    disk_state(value).map(Some)
}

/// Checks net_conf framing; rejects duplicate, wrong-width or invalid-bool
/// protocol/two_primaries fields; discards every other field. True only for
/// exactly protocol C with two primaries disabled.
fn protocol_c_single_primary(net: &[u8]) -> io::Result<bool> {
    let mut protocol = None;
    let mut two_primaries = None;
    let mut flagged = false;
    tlvs(net, |kind, value| {
        let dup = match kind {
            NET_PROTOCOL => protocol.replace(u32_field(value)?).is_some(),
            NET_TWO_PRIMARIES => two_primaries.replace(flag(value)?).is_some(),
            // Neither profile field carries NLA flags in the pinned ABI.
            // Ignore no alias, even alongside an otherwise valid field.
            _ if matches!(kind & 0x3fff, NET_PROTOCOL | NET_TWO_PRIMARIES) => {
                flagged = true;
                false
            }
            _ => false,
        };
        if dup {
            return Err(invalid());
        }
        Ok(())
    })?;
    Ok(!flagged && protocol == Some(PROTOCOL_C) && two_primaries == Some(false))
}

/// NET_CONF fields of the fixed 9.3.4 first-use policy (net_conf_to_skb).
const NET_CSUMS_ALG: u16 = 5;
const NET_AFTER_SB_0P: u16 = 17;
const NET_AFTER_SB_1P: u16 = 18;
const NET_AFTER_SB_2P: u16 = 19;
const NET_RR_CONFLICT: u16 = 20;
const NET_FENCING_POLICY: u16 = 30;
/// Native u32 fields that must each be explicitly 0: ASB_DISCONNECT for
/// after-sb-0/1/2pri and rr-conflict, FP_DONT_CARE for fencing.
const NET_POLICY_ZERO: [u16; 5] = [
    NET_AFTER_SB_0P,
    NET_AFTER_SB_1P,
    NET_AFTER_SB_2P,
    NET_RR_CONFLICT,
    NET_FENCING_POLICY,
];

/// First-use only. Same framing walk as [`protocol_c_single_primary`] on
/// the same NET_CONF bytes. Duplicates and wrong widths are errors. True only
/// when csums_alg is exactly one NUL byte and every field in
/// [`NET_POLICY_ZERO`] is present, plain and explicitly zero. A flagged
/// alias of any policy field yields false. Absence is never a default.
/// Retains no field value or string.
pub(super) fn net_first_use_policy(net: &[u8]) -> io::Result<bool> {
    let mut csums_empty = None;
    let mut zero = [None; NET_POLICY_ZERO.len()];
    let mut flagged = false;
    tlvs(net, |kind, value| {
        let dup = if kind == NET_CSUMS_ALG {
            csums_empty.replace(value == [0u8]).is_some()
        } else if let Some(i) = NET_POLICY_ZERO.iter().position(|&k| k == kind) {
            zero[i].replace(u32_field(value)? == 0).is_some()
        } else {
            let plain = kind & 0x3fff;
            if plain != kind && (plain == NET_CSUMS_ALG || NET_POLICY_ZERO.contains(&plain)) {
                flagged = true;
            }
            false
        };
        if dup {
            return Err(invalid());
        }
        Ok(())
    })?;
    Ok(!flagged && csums_empty == Some(true) && zero.iter().all(|z| *z == Some(true)))
}

pub(super) fn connection_row(payload: &[u8]) -> io::Result<PeerConnection> {
    let (minor, attrs) = header(payload, GET_CONNECTIONS)?;
    if minor != MINOR_ANY {
        return Err(invalid());
    }
    let [ctx, paths, net, info, stats] = fields(
        attrs,
        [
            CFG_CONTEXT,
            PATHS,
            NET_CONF,
            CONNECTION_INFO,
            CONNECTION_STATS,
        ],
    )?;
    let (resource, peer_node_id, _) = context(req(ctx)?, false)?;
    let paths = req(paths)?;
    check_paths(paths)?;
    let net_ok = match net {
        Some(n) => protocol_c_single_primary(n)?,
        None => false,
    };
    framed(req(stats)?)?;
    let [state, role] = fields(req(info)?, [1, 2])?;
    Ok(PeerConnection {
        resource,
        peer_node_id,
        state: connection_state(u32_field(req(state)?)?)?,
        peer_role: peer_role(u32_field(req(role)?)?)?,
        standalone_profile: paths.is_empty() && net_ok,
        loopback_profile: net_ok && paths == loopback_paths(),
        pair_left_profile: net_ok && paths == pair_paths(true),
        pair_right_profile: net_ok && paths == pair_paths(false),
    })
}

pub(super) fn peer_device_row(payload: &[u8]) -> io::Result<PeerDevice> {
    let (minor, attrs) = header(payload, GET_PEER_DEVICES)?;
    if minor > MAX_MINOR {
        return Err(invalid());
    }
    let [ctx, conf, info, stats] = fields(
        attrs,
        [
            CFG_CONTEXT,
            PEER_DEVICE_CONF,
            PEER_DEVICE_INFO,
            PEER_DEVICE_STATS,
        ],
    )?;
    let (resource, peer_node_id, volume) = context(req(ctx)?, true)?;
    let volume = volume.ok_or_else(invalid)?;
    if let Some(c) = conf {
        framed(c)?;
    }
    framed(req(stats)?)?;
    let [repl, disk, user, peer, dep, diskless, max_parallel] =
        fields(req(info)?, [1, 2, 3, 4, 5, 6, 7])?;
    Ok(PeerDevice {
        resource,
        peer_node_id,
        volume,
        minor,
        replication: replication_state(u32_field(req(repl)?)?)?,
        peer_disk: peer_disk(u32_field(req(disk)?)?)?,
        resync_susp_user: bool32(req(user)?)?,
        resync_susp_peer: bool32(req(peer)?)?,
        resync_susp_dependency: bool32(req(dep)?)?,
        peer_intentional_diskless: flag(req(diskless)?)?,
        resync_susp_max_parallel: bool32(req(max_parallel)?)?,
    })
}

/// Joins connections and peer devices onto the resource/device join:
/// unique (resource, peer) on a known resource; unique (resource, peer,
/// volume) on a known connection and the exact local (resource, volume,
/// minor); and a peer device for every connection x local volume.
pub(super) fn join_peers(
    mut state: Drbd934State,
    connections: Vec<PeerConnection>,
    peer_devices: Vec<PeerDevice>,
) -> io::Result<Drbd934State> {
    {
        let names: HashSet<&str> = state.resources.iter().map(|r| r.name.as_str()).collect();
        let mut locals: HashMap<(&str, u32), u32> = HashMap::new();
        let mut volumes: HashMap<&str, usize> = HashMap::new();
        for d in &state.devices {
            locals.insert((d.resource.as_str(), d.volume), d.minor);
            *volumes.entry(d.resource.as_str()).or_default() += 1;
        }
        let mut links = HashSet::new();
        let mut expected = 0usize;
        for c in &connections {
            if !names.contains(c.resource.as_str())
                || !links.insert((c.resource.as_str(), c.peer_node_id))
            {
                return Err(invalid());
            }
            expected += volumes.get(c.resource.as_str()).copied().unwrap_or(0);
        }
        let mut seen = HashSet::new();
        for p in &peer_devices {
            let r = p.resource.as_str();
            if !links.contains(&(r, p.peer_node_id))
                || locals.get(&(r, p.volume)) != Some(&p.minor)
                || !seen.insert((r, p.peer_node_id, p.volume))
            {
                return Err(invalid());
            }
        }
        // Every row is a distinct member of the expected matrix, so equal
        // counts mean the matrix is complete.
        if seen.len() != expected {
            return Err(invalid());
        }
    }
    state.connections = connections;
    state.peer_devices = peer_devices;
    Ok(state)
}

#[cfg(test)]
mod tests {
    use super::super::{
        BackingEvidence, DeviceState, Dump, FAMILY_VERSION, NLM_F_MULTI, NLMSG_DONE, NO_ERROR,
        ResourceState, SEQ, join,
    };
    use super::*;

    const FAM: u16 = 30;
    const PORT: u32 = 77;

    fn attr(kind: u16, value: &[u8]) -> Vec<u8> {
        let mut b = Vec::from(((value.len() + 4) as u16).to_ne_bytes());
        b.extend(kind.to_ne_bytes());
        b.extend(value);
        b.resize(b.len().next_multiple_of(4), 0);
        b
    }

    fn u32a(kind: u16, v: u32) -> Vec<u8> {
        attr(kind, &v.to_ne_bytes())
    }

    fn nlmsg(flags: u16, kind: u16, body: &[u8]) -> Vec<u8> {
        let mut m = Vec::from(((16 + body.len()) as u32).to_ne_bytes());
        m.extend(kind.to_ne_bytes());
        m.extend(flags.to_ne_bytes());
        m.extend(SEQ.to_ne_bytes());
        m.extend(PORT.to_ne_bytes());
        m.extend(body);
        m
    }

    fn done() -> Vec<u8> {
        nlmsg(NLM_F_MULTI, NLMSG_DONE, &0i32.to_ne_bytes())
    }

    fn msg(cmd: u8, minor: u32, attrs: &[u8]) -> Vec<u8> {
        let mut b = vec![cmd, FAMILY_VERSION, 0, 0];
        b.extend(minor.to_ne_bytes());
        b.extend(NO_ERROR.to_ne_bytes());
        b.extend(attrs);
        nlmsg(NLM_F_MULTI, FAM, &b)
    }

    fn run<R>(decode: fn(&[u8]) -> io::Result<R>, grams: &[Vec<u8>]) -> io::Result<Vec<R>> {
        let mut d = Dump::new(FAM, PORT, decode);
        for g in grams {
            d.feed(g)?;
        }
        d.finish()
    }

    fn ctx(name: &[u8], peer: u32, volume: Option<u32>) -> Vec<u8> {
        let mut c = [
            attr(RESOURCE_NAME, name),
            u32a(CTX_PEER_NODE, peer),
            attr(CTX_CONN_NAME, b"secret-conn\0"),
        ]
        .concat();
        if let Some(v) = volume {
            c.extend(u32a(CTX_VOLUME, v));
        }
        c
    }

    fn real_paths() -> Vec<u8> {
        [
            attr(MY_ADDR, b"secret-addr-a"),
            attr(PEER_ADDR, b"secret-addr-b"),
        ]
        .concat()
    }

    fn cinfo(state: u32, role: u32) -> Vec<u8> {
        [u32a(1, state), u32a(2, role)].concat()
    }

    fn conn_attrs(ctx: &[u8], paths: &[u8], info: &[u8]) -> Vec<u8> {
        [
            attr(CFG_CONTEXT, ctx),
            attr(PATHS, paths),
            attr(NET_CONF, &attr(1, b"secret-key\0")),
            attr(CONNECTION_INFO, info),
            attr(CONNECTION_STATS, &attr(1, &[0; 8])),
        ]
        .concat()
    }

    fn conn(attrs: &[u8]) -> io::Result<Vec<PeerConnection>> {
        run(
            connection_row,
            &[[msg(GET_CONNECTIONS, MINOR_ANY, attrs), done()].concat()],
        )
    }

    fn pinfo(repl: u32, disk: u32, b: [u32; 4], diskless: u8) -> Vec<u8> {
        [
            u32a(1, repl),
            u32a(2, disk),
            u32a(3, b[0]),
            u32a(4, b[1]),
            u32a(5, b[2]),
            attr(6, &[diskless]),
            u32a(7, b[3]),
        ]
        .concat()
    }

    fn pd_attrs(ctx: &[u8], info: &[u8]) -> Vec<u8> {
        [
            attr(CFG_CONTEXT, ctx),
            attr(PEER_DEVICE_CONF, &attr(1, &[0; 4])),
            attr(PEER_DEVICE_INFO, info),
            attr(PEER_DEVICE_STATS, &attr(1, &[0; 8])),
        ]
        .concat()
    }

    fn pd(minor: u32, attrs: &[u8]) -> io::Result<Vec<PeerDevice>> {
        run(
            peer_device_row,
            &[[msg(GET_PEER_DEVICES, minor, attrs), done()].concat()],
        )
    }

    fn base(resources: &[&str], devices: &[(&str, u32, u32)]) -> Drbd934State {
        let resources = resources
            .iter()
            .map(|n| ResourceState {
                name: n.to_string(),
                role: Role::Secondary,
                suspended: false,
                suspended_no_data: false,
                suspended_fencing: false,
                suspended_quorum: false,
                fail_io: false,
                lab_policy: true,
                lab_policy_node1: false,
            })
            .collect();
        let devices = devices
            .iter()
            .map(|&(r, volume, minor)| DeviceState {
                resource: r.into(),
                volume,
                minor,
                disk: DiskState::UpToDate,
                intentional_diskless: false,
                quorum: true,
                open: false,
                // Arbitrary fixture backing; peers never inspect it.
                backing: BackingEvidence::Other,
            })
            .collect();
        join(resources, devices).unwrap()
    }

    fn c(resource: &str, peer: u32) -> PeerConnection {
        PeerConnection {
            resource: resource.into(),
            peer_node_id: peer,
            state: ConnectionState::Connected,
            peer_role: None,
            standalone_profile: false,
            loopback_profile: false,
            pair_left_profile: false,
            pair_right_profile: false,
        }
    }

    fn p(resource: &str, peer: u32, volume: u32, minor: u32) -> PeerDevice {
        PeerDevice {
            resource: resource.into(),
            peer_node_id: peer,
            volume,
            minor,
            replication: ReplicationState::Established,
            peer_disk: None,
            resync_susp_user: false,
            resync_susp_peer: false,
            resync_susp_dependency: false,
            peer_intentional_diskless: false,
            resync_susp_max_parallel: false,
        }
    }

    #[test]
    fn unconnected_without_paths_and_unknown_peer() {
        let rows = conn(&conn_attrs(&ctx(b"r0\0", 1, None), &[], &cinfo(8, 0))).unwrap();
        assert_eq!(
            rows,
            [PeerConnection {
                resource: "r0".into(),
                peer_node_id: 1,
                state: ConnectionState::Connecting,
                peer_role: None,
                standalone_profile: false,
                loopback_profile: false,
                pair_left_profile: false,
                pair_right_profile: false,
            }]
        );
        // Empty connection name, no net_conf.
        let bare = [
            attr(
                CFG_CONTEXT,
                &[
                    attr(RESOURCE_NAME, b"r0\0"),
                    u32a(CTX_PEER_NODE, 0),
                    attr(CTX_CONN_NAME, b"\0"),
                ]
                .concat(),
            ),
            attr(PATHS, &[]),
            attr(CONNECTION_INFO, &cinfo(0, 0)),
            attr(CONNECTION_STATS, &[]),
        ]
        .concat();
        assert_eq!(conn(&bare).unwrap()[0].state, ConnectionState::StandAlone);
        let d = pd(
            100,
            &pd_attrs(&ctx(b"r0\0", 1, Some(0)), &pinfo(9, 7, [0; 4], 0)),
        )
        .unwrap()
        .remove(0);
        assert_eq!(
            (d.replication, d.peer_disk, d.minor, d.volume),
            (ReplicationState::Off, None, 100, 0)
        );
    }

    #[test]
    fn connected_and_replicating() {
        let two_paths = [real_paths(), real_paths()].concat();
        let rows = conn(&conn_attrs(
            &ctx(b"r0\0", 31, None),
            &two_paths,
            &cinfo(9, 1),
        ))
        .unwrap();
        assert_eq!(rows[0].state, ConnectionState::Connected);
        assert_eq!(rows[0].peer_role, Some(Role::Primary));
        assert_eq!(peer_role(2).unwrap(), Some(Role::Secondary));
        let d = pd(
            MAX_MINOR,
            &pd_attrs(
                &ctx(b"r0\0", 31, Some(MAX_VOLUME)),
                &pinfo(16, 5, [1, 0, 1, 1], 1),
            ),
        )
        .unwrap()
        .remove(0);
        assert_eq!(d.replication, ReplicationState::SyncSource);
        assert_eq!(d.peer_disk, Some(DiskState::Inconsistent));
        assert!(d.resync_susp_user && !d.resync_susp_peer && d.resync_susp_dependency);
        assert!(d.peer_intentional_diskless && d.resync_susp_max_parallel);
        for (raw, want) in (0..=9).zip([
            ConnectionState::StandAlone,
            ConnectionState::Disconnecting,
            ConnectionState::Unconnected,
            ConnectionState::Timeout,
            ConnectionState::BrokenPipe,
            ConnectionState::NetworkFailure,
            ConnectionState::ProtocolError,
            ConnectionState::TearDown,
            ConnectionState::Connecting,
            ConnectionState::Connected,
        ]) {
            assert_eq!(connection_state(raw).unwrap(), want);
        }
        for raw in 9..=23 {
            assert!(replication_state(raw).is_ok());
        }
        assert_eq!(replication_state(23).unwrap(), ReplicationState::Behind);
        assert_eq!(peer_disk(9).unwrap(), Some(DiskState::UpToDate));
    }

    #[test]
    fn rejects_bad_connection_rows() {
        let good_ctx = ctx(b"r0\0", 1, None);
        let good = |info: &[u8]| conn_attrs(&good_ctx, &real_paths(), info);
        assert!(conn(&good(&cinfo(9, 2))).is_ok());
        let ctx_with = |extra: Vec<u8>| {
            conn_attrs(
                &[attr(RESOURCE_NAME, b"r0\0"), extra].concat(),
                &[],
                &cinfo(9, 2),
            )
        };
        let long_name = [[b'n'; 128].as_slice(), b"\0"].concat();
        let bad = [
            good(&cinfo(10, 2)),
            good(&cinfo(9, 3)),
            good(&cinfo(9, 2)[8..]),
            good(&cinfo(9, 2)[..8]),
            good(&[cinfo(9, 2), u32a(2, 2)].concat()),
            good(&[cinfo(9, 2), u32a(3, 0)].concat()),
            good(&[attr(1, &[9, 0]), u32a(2, 2)].concat()),
            good(&[u32a(1 | 0x4000, 9), u32a(2, 2)].concat()),
            ctx_with(vec![]),                          // no peer node
            ctx_with(u32a(CTX_PEER_NODE, 32)),         // out of range
            ctx_with(attr(CTX_PEER_NODE, &[1, 0])),    // width
            ctx_with(u32a(CTX_PEER_NODE | 0x4000, 1)), // flagged
            ctx_with([u32a(CTX_PEER_NODE, 1), u32a(CTX_VOLUME, 0)].concat()),
            ctx_with([u32a(CTX_PEER_NODE, 1), attr(CTX_CONN_NAME, b"x")].concat()),
            ctx_with([u32a(CTX_PEER_NODE, 1), attr(CTX_CONN_NAME, b"x\0y\0")].concat()),
            ctx_with([u32a(CTX_PEER_NODE, 1), attr(CTX_CONN_NAME, &long_name)].concat()),
            ctx_with([u32a(CTX_PEER_NODE, 1), attr(CTX_CONN_NAME, b"")].concat()),
            conn_attrs(&ctx(b"r 0\0", 1, None), &[], &cinfo(9, 2)),
            conn_attrs(&good_ctx, &real_paths()[..20], &cinfo(9, 2)), // odd
            conn_attrs(&good_ctx, &attr(PEER_ADDR, b"a"), &cinfo(9, 2)),
            conn_attrs(
                &good_ctx,
                &[attr(MY_ADDR, b"a"), attr(MY_ADDR, b"b")].concat(),
                &cinfo(9, 2),
            ),
            conn_attrs(
                &good_ctx,
                &[attr(MY_ADDR, b""), attr(PEER_ADDR, b"b")].concat(),
                &cinfo(9, 2),
            ),
            conn_attrs(
                &good_ctx,
                &[attr(MY_ADDR, &[1; 129]), attr(PEER_ADDR, b"b")].concat(),
                &cinfo(9, 2),
            ),
            conn_attrs(&good_ctx, &[8, 0, 1, 0x40], &cinfo(9, 2)), // truncated
        ];
        for (i, a) in bad.iter().enumerate() {
            assert!(conn(a).is_err(), "case {i}");
        }
        // Top-level: missing, duplicate, unknown and flagged attributes.
        let ctx_a = attr(CFG_CONTEXT, &good_ctx);
        let paths = attr(PATHS, &[]);
        let info = attr(CONNECTION_INFO, &cinfo(9, 2));
        let stats = attr(CONNECTION_STATS, &[]);
        for a in [
            [paths.clone(), info.clone(), stats.clone()].concat(),
            [ctx_a.clone(), info.clone(), stats.clone()].concat(),
            [ctx_a.clone(), paths.clone(), stats.clone()].concat(),
            [ctx_a.clone(), paths.clone(), info.clone()].concat(),
            [
                ctx_a.clone(),
                paths.clone(),
                paths.clone(),
                info.clone(),
                stats.clone(),
            ]
            .concat(),
            [
                ctx_a.clone(),
                attr(PATHS | NESTED, &[]),
                info.clone(),
                stats.clone(),
            ]
            .concat(),
            [
                ctx_a.clone(),
                paths.clone(),
                info.clone(),
                stats.clone(),
                attr(NET_CONF, &[8, 0]),
            ]
            .concat(),
            [
                ctx_a.clone(),
                paths.clone(),
                info.clone(),
                stats.clone(),
                attr(5, &[]),
            ]
            .concat(),
            [
                ctx_a.clone(),
                paths.clone(),
                info.clone(),
                attr(CONNECTION_STATS, &[8, 0, 1, 0]),
            ]
            .concat(),
        ] {
            assert!(conn(&a).is_err());
        }
        let a = good(&cinfo(9, 2));
        let one = |m: Vec<u8>| run(connection_row, &[[m, done()].concat()]);
        assert!(one(msg(GET_CONNECTIONS, 0, &a)).is_err()); // minor not ANY
        assert!(one(msg(GET_PEER_DEVICES, MINOR_ANY, &a)).is_err());
    }

    #[test]
    fn rejects_bad_peer_device_rows() {
        let good_ctx = ctx(b"r0\0", 1, Some(0));
        let info = pinfo(10, 9, [0; 4], 0);
        assert!(pd(1, &pd_attrs(&good_ctx, &info)).is_ok());
        let bad_infos = [
            pinfo(8, 9, [0; 4], 0),
            pinfo(24, 9, [0; 4], 0),
            pinfo(10, 10, [0; 4], 0),
            pinfo(10, 9, [2, 0, 0, 0], 0),
            pinfo(10, 9, [0, 0, 0, 2], 0),
            pinfo(10, 9, [0; 4], 2),
            info[..48].to_vec(), // missing field 7
            [info.clone(), u32a(8, 0)].concat(),
            [info.clone(), u32a(1, 10)].concat(),
            [info[..40].to_vec(), u32a(6, 0), info[48..].to_vec()].concat(), // u8 as u32
            [info[..16].to_vec(), attr(3, &[0]), info[24..].to_vec()].concat(), // u32 as u8
            [u32a(1 | 0x4000, 10), info[8..].to_vec()].concat(),
        ];
        for (i, b) in bad_infos.iter().enumerate() {
            assert!(pd(1, &pd_attrs(&good_ctx, b)).is_err(), "info {i}");
        }
        for c in [
            ctx(b"r0\0", 1, None),
            ctx(b"r0\0", 1, Some(MAX_VOLUME + 1)),
            ctx(b"r0\0", 32, Some(0)),
            [ctx(b"r0\0", 1, Some(0)), u32a(CTX_VOLUME, 0)].concat(),
        ] {
            assert!(pd(1, &pd_attrs(&c, &info)).is_err());
        }
        assert!(pd(MAX_MINOR + 1, &pd_attrs(&good_ctx, &info)).is_err());
        assert!(pd(MINOR_ANY, &pd_attrs(&good_ctx, &info)).is_err());
        let ctx_a = attr(CFG_CONTEXT, &good_ctx);
        let info_a = attr(PEER_DEVICE_INFO, &info);
        let stats = attr(PEER_DEVICE_STATS, &[]);
        for a in [
            [ctx_a.clone(), info_a.clone()].concat(),
            [ctx_a.clone(), stats.clone()].concat(),
            [info_a.clone(), stats.clone()].concat(),
            [ctx_a.clone(), info_a.clone(), stats.clone(), stats.clone()].concat(),
            [ctx_a.clone(), info_a.clone(), stats.clone(), attr(27, &[])].concat(),
            [
                ctx_a.clone(),
                info_a.clone(),
                stats.clone(),
                attr(PEER_DEVICE_CONF, &[8, 0]),
            ]
            .concat(),
        ] {
            assert!(pd(1, &a).is_err());
        }
        // Without the optional peer device config.
        assert!(pd(1, &[ctx_a, info_a, stats].concat()).is_ok());
    }

    #[test]
    fn truncation_and_interruption() {
        let row = msg(
            GET_CONNECTIONS,
            MINOR_ANY,
            &conn_attrs(&ctx(b"r0\0", 1, None), &real_paths(), &cinfo(9, 2)),
        );
        let whole = [row.clone(), row.clone(), done()].concat();
        assert_eq!(
            run(connection_row, std::slice::from_ref(&whole))
                .unwrap()
                .len(),
            2
        );
        for end in 1..whole.len() {
            if end == 2 * row.len() {
                continue; // a missing DONE is caught below
            }
            assert!(
                run(connection_row, &[whole[..end].to_vec()]).is_err(),
                "{end}"
            );
        }
        assert!(run(connection_row, &[[row.clone(), row.clone()].concat()]).is_err());
        let mut intr = row.clone();
        intr[6..8].copy_from_slice(&(NLM_F_MULTI | 0x10).to_ne_bytes());
        assert!(run(connection_row, &[[intr, done()].concat()]).is_err());
    }

    #[test]
    fn joins_peer_matrix() {
        let s = base(
            &["r0", "r1"],
            &[("r0", 0, 10), ("r0", 1, 11), ("r1", 0, 20)],
        );
        let conns = vec![c("r0", 1), c("r0", 2), c("r1", 1)];
        let full = vec![
            p("r0", 1, 0, 10),
            p("r0", 1, 1, 11),
            p("r0", 2, 0, 10),
            p("r0", 2, 1, 11),
            p("r1", 1, 0, 20),
        ];
        let joined = join_peers(s.clone(), conns.clone(), full.clone()).unwrap();
        assert_eq!(
            (joined.connections.len(), joined.peer_devices.len()),
            (3, 5)
        );
        // A connection on a resource without local devices needs no rows.
        let bare = base(&["r0"], &[]);
        assert!(join_peers(bare.clone(), vec![c("r0", 1)], vec![]).is_ok());
        assert!(join_peers(bare, vec![], vec![]).is_ok());
        let with = |extra: PeerDevice| [full.clone(), vec![extra]].concat();
        let cases = [
            ([conns.clone(), vec![c("r9", 1)]].concat(), full.clone()), // orphan connection
            ([conns.clone(), vec![c("r0", 1)]].concat(), full.clone()), // duplicate connection
            (conns.clone(), full[1..].to_vec()),                        // missing peer device
            (conns.clone(), with(p("r0", 1, 0, 10))),                   // duplicate
            (conns.clone(), with(p("r0", 3, 0, 10))),                   // unknown connection
            (conns.clone(), with(p("r1", 2, 0, 20))),                   // wrong resource link
            (conns.clone(), with(p("r1", 1, 1, 21))),                   // no local volume
            (
                conns.clone(),
                [vec![p("r0", 1, 0, 11)], full[1..].to_vec()].concat(),
            ), // minor mismatch
        ];
        for (i, (cs, ps)) in cases.into_iter().enumerate() {
            assert!(join_peers(s.clone(), cs, ps).is_err(), "case {i}");
        }
    }

    fn profile_row(paths: &[u8], net: Option<&[u8]>) -> io::Result<PeerConnection> {
        let mut a = [
            attr(CFG_CONTEXT, &ctx(b"r0\0", 1, None)),
            attr(PATHS, paths),
        ]
        .concat();
        if let Some(n) = net {
            a.extend(attr(NET_CONF, n));
        }
        a.extend(attr(CONNECTION_INFO, &cinfo(0, 0)));
        a.extend(attr(CONNECTION_STATS, &[]));
        conn(&a).map(|mut r| r.remove(0))
    }

    fn net(protocol: Vec<u8>, two: Vec<u8>) -> Vec<u8> {
        [
            attr(31, b"secret-name\0"),
            protocol,
            attr(1, b"secret-key\0"),
            two,
            u32a(0x4000 | 9, 7),
        ]
        .concat()
    }

    #[test]
    fn standalone_profile_decoding() {
        let good = net(u32a(NET_PROTOCOL, 3), attr(NET_TWO_PRIMARIES, &[0]));
        let row = profile_row(&[], Some(&good)).unwrap();
        assert!(row.standalone_profile);
        assert_eq!(row.state, ConnectionState::StandAlone);
        assert!(!format!("{row:?}").contains("secret"));
        // Missing or different evidence: false.
        for n in [
            None,
            Some(vec![]),
            Some(net(vec![], attr(NET_TWO_PRIMARIES, &[0]))),
            Some(net(u32a(NET_PROTOCOL, 3), vec![])),
            Some(net(u32a(NET_PROTOCOL, 2), attr(NET_TWO_PRIMARIES, &[0]))),
            Some(net(u32a(NET_PROTOCOL, 1), attr(NET_TWO_PRIMARIES, &[0]))),
            Some(net(u32a(NET_PROTOCOL, 3), attr(NET_TWO_PRIMARIES, &[1]))),
            Some(net(
                u32a(NET_PROTOCOL | 0x4000, 3),
                attr(NET_TWO_PRIMARIES, &[0]),
            )),
        ] {
            assert!(!profile_row(&[], n.as_deref()).unwrap().standalone_profile);
        }
        // A flagged alias must not hide contradictory profile evidence.
        for flags in [0x4000, 0x8000, 0xc000] {
            for alias in [
                u32a(NET_PROTOCOL | flags, 1),
                attr(NET_TWO_PRIMARIES | flags, &[1]),
            ] {
                let mixed = [good.clone(), alias].concat();
                assert!(!profile_row(&[], Some(&mixed)).unwrap().standalone_profile);
            }
        }
        // Path present: false.
        assert!(
            !profile_row(&real_paths(), Some(&good))
                .unwrap()
                .standalone_profile
        );
        // Malformed, wrong width, invalid bool or duplicate: rejected.
        for n in [
            net(attr(NET_PROTOCOL, &[3, 0]), attr(NET_TWO_PRIMARIES, &[0])),
            net(
                attr(NET_PROTOCOL, &[3, 0, 0, 0, 0, 0, 0, 0]),
                attr(NET_TWO_PRIMARIES, &[0]),
            ),
            net(u32a(NET_PROTOCOL, 3), attr(NET_TWO_PRIMARIES, &[2])),
            net(u32a(NET_PROTOCOL, 3), u32a(NET_TWO_PRIMARIES, 0)),
            net(u32a(NET_PROTOCOL, 3), attr(NET_TWO_PRIMARIES, &[])),
            net(
                [u32a(NET_PROTOCOL, 3), u32a(NET_PROTOCOL, 3)].concat(),
                attr(NET_TWO_PRIMARIES, &[0]),
            ),
            net(
                u32a(NET_PROTOCOL, 3),
                [attr(NET_TWO_PRIMARIES, &[0]), attr(NET_TWO_PRIMARIES, &[0])].concat(),
            ),
            [good.clone(), vec![8, 0, 1, 0]].concat(), // truncated framing
        ] {
            assert!(profile_row(&[], Some(&n)).is_err());
        }
    }

    fn sa(family: u16, port: u16, addr: [u8; 4], pad: [u8; 8]) -> Vec<u8> {
        [&family.to_ne_bytes()[..], &port.to_be_bytes(), &addr, &pad].concat()
    }

    fn pair(local: Vec<u8>, remote: Vec<u8>) -> Vec<u8> {
        [attr(MY_ADDR, &local), attr(PEER_ADDR, &remote)].concat()
    }

    fn lo() -> Vec<u8> {
        sa(2, 7788, [127, 0, 0, 1], [0; 8])
    }

    fn lo2() -> Vec<u8> {
        sa(2, 7788, [127, 0, 0, 2], [0; 8])
    }

    #[test]
    fn pair_profile_decoding() {
        let good = net(u32a(NET_PROTOCOL, 3), attr(NET_TWO_PRIMARIES, &[0]));
        let a = sa(2, 7788, [10, 99, 0, 11], [0; 8]);
        let b = sa(2, 7788, [10, 99, 0, 12], [0; 8]);
        let left = pair(a.clone(), b.clone());
        let right = pair(b.clone(), a.clone());
        assert_eq!(pair_paths(true).as_slice(), left.as_slice());
        assert_eq!(pair_paths(false).as_slice(), right.as_slice());
        let row = profile_row(&left, Some(&good)).unwrap();
        assert!(row.pair_left_profile && !row.pair_right_profile);
        assert!(!row.loopback_profile && !row.standalone_profile);
        let row = profile_row(&right, Some(&good)).unwrap();
        assert!(row.pair_right_profile && !row.pair_left_profile);
        assert!(!row.loopback_profile && !row.standalone_profile);
        // Loopback and pathless rows carry neither pair profile.
        for p in [pair(lo(), lo2()), vec![]] {
            let row = profile_row(&p, Some(&good)).unwrap();
            assert!(!row.pair_left_profile && !row.pair_right_profile);
        }
        // Wrong port, address or net_conf: neither.
        for p in [
            pair(a.clone(), sa(2, 7789, [10, 99, 0, 12], [0; 8])),
            pair(a.clone(), sa(2, 7788, [10, 99, 0, 13], [0; 8])),
            pair(a.clone(), a.clone()),
        ] {
            let row = profile_row(&p, Some(&good)).unwrap();
            assert!(!row.pair_left_profile && !row.pair_right_profile);
        }
        let row = profile_row(&left, None).unwrap();
        assert!(!row.pair_left_profile && !row.pair_right_profile);
    }

    #[test]
    fn loopback_profile_decoding() {
        let good = net(u32a(NET_PROTOCOL, 3), attr(NET_TWO_PRIMARIES, &[0]));
        let paths = pair(lo(), lo2());
        // Independently spelled bytes.
        let mut want = Vec::new();
        for (kind, last) in [(0x4001u16, 1u8), (0x4002, 2)] {
            want.extend(20u16.to_ne_bytes());
            want.extend(kind.to_ne_bytes());
            want.extend(2u16.to_ne_bytes());
            want.extend([0x1e, 0x6c, 127, 0, 0, last]);
            want.extend([0; 8]);
        }
        assert_eq!(paths, want);
        assert_eq!(loopback_paths().as_slice(), want.as_slice());
        let row = profile_row(&paths, Some(&good)).unwrap();
        assert!(row.loopback_profile && !row.standalone_profile);
        assert!(!format!("{row:?}").contains("127"));
        // Pathless keeps the standalone profile only.
        let row = profile_row(&[], Some(&good)).unwrap();
        assert!(row.standalone_profile && !row.loopback_profile);
        // Structurally valid but different paths: neither profile.
        let mut pad = [0u8; 8];
        pad[7] = 1;
        let other = [
            pair(lo2(), lo()),                                 // swapped
            [paths.clone(), paths.clone()].concat(),           // duplicate
            [paths.clone(), pair(lo(), lo2())].concat(),       // extra
            pair(sa(10, 7788, [127, 0, 0, 1], [0; 8]), lo2()), // family
            pair(lo(), sa(2, 7789, [127, 0, 0, 2], [0; 8])),   // port
            pair(lo(), sa(2, 7788u16.swap_bytes(), [127, 0, 0, 2], [0; 8])),
            pair(sa(2, 7788, [127, 0, 0, 1], pad), lo2()), // padding
            pair(lo(), sa(2, 7788, [127, 0, 0, 3], [0; 8])), // address
            pair(lo()[..15].to_vec(), lo2()),              // short
            pair([lo(), vec![0]].concat(), lo2()),         // long
            pair(lo(), [lo2(), vec![0; 12]].concat()),     // sockaddr_in6 size
        ];
        for (i, p) in other.iter().enumerate() {
            let row = profile_row(p, Some(&good)).unwrap();
            assert!(!row.loopback_profile && !row.standalone_profile, "case {i}");
        }
        // Wrong protocol, two primaries, flagged alias or no net_conf.
        for n in [
            None,
            Some(net(u32a(NET_PROTOCOL, 2), attr(NET_TWO_PRIMARIES, &[0]))),
            Some(net(u32a(NET_PROTOCOL, 3), attr(NET_TWO_PRIMARIES, &[1]))),
            Some([good.clone(), u32a(NET_PROTOCOL | 0x4000, 1)].concat()),
        ] {
            assert!(!profile_row(&paths, n.as_deref()).unwrap().loopback_profile);
        }
        // Malformed: missing half, flagged or wrong-kind children, framing.
        for p in [
            attr(MY_ADDR, &lo()),
            attr(PEER_ADDR, &lo2()),
            [attr(MY_ADDR | 0x8000, &lo()), attr(PEER_ADDR, &lo2())].concat(),
            [attr(1, &lo()), attr(2, &lo2())].concat(),
            [paths.clone(), vec![8, 0]].concat(),
        ] {
            assert!(profile_row(&p, Some(&good)).is_err());
        }
        // Flagged PATHS container is rejected as before.
        let a = [
            attr(CFG_CONTEXT, &ctx(b"r0\0", 1, None)),
            attr(PATHS | NESTED, &paths),
            attr(NET_CONF, &good),
            attr(CONNECTION_INFO, &cinfo(0, 0)),
            attr(CONNECTION_STATS, &[]),
        ]
        .concat();
        assert!(conn(&a).is_err());
    }

    #[test]
    fn no_sensitive_output() {
        let rows = conn(&conn_attrs(
            &ctx(b"r0\0", 1, None),
            &real_paths(),
            &cinfo(9, 1),
        ))
        .unwrap();
        let devs = pd(
            7,
            &pd_attrs(&ctx(b"r0\0", 1, Some(0)), &pinfo(10, 9, [0; 4], 0)),
        )
        .unwrap();
        let text = format!("{rows:?} {devs:?}");
        assert!(!text.contains("secret"), "{text}");
    }
}
