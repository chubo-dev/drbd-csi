//! Read-only resource and local device dumps for the isolated DRBD 9.3.4 lab guest.
//!
//! The names-only query sends one DRBD_ADM_GET_RESOURCES (30) dump request.
//! The result is never authoritative: the kernel walks resources with a
//! cursor, so a resource deleted between datagrams can silently end or skip
//! the walk without NLM_F_DUMP_INTR. The family profile is checked immediately
//! before the send and again afterwards with the same ID, which only narrows
//! (does not exclude) a module reload. Assumes a stable loaded module and no
//! resource churn, which only the lab fixture can arrange. Never cache it.
//!
//! Layout pinned to drbd-headers 778d527 (uapi/linux/drbd_genl.h) and
//! drbd 9.3.4 drbd_nl.c:6787-6844 (drbd_nl_get_resources_dumpit).
//!
//! `dump_drbd_934_state` adds typed resource roles (DRBD_ADM_GET_RESOURCES 30)
//! and local device state (DRBD_ADM_GET_DEVICES 31, drbd_nl.c:6910-6987,
//! drbd_nl_gen.c:2353-2406). The two dumps are separate and not atomic with
//! each other. Quorum and disk state are lab observations; they never grant
//! writes or authorize any action.
//!
//! It then adds connections (DRBD_ADM_GET_CONNECTIONS 32) and peer devices
//! (DRBD_ADM_GET_PEER_DEVICES 33); see `peers`. All four dumps are separate
//! and non-atomic; no output is released until all four complete and join.

use std::collections::HashSet;

use std::io;

use super::invalid;

mod lineage;
mod peers;

pub use lineage::{CopyPhase934, CopyPoint934, Lineage934, UuidClass};
#[cfg(target_os = "linux")]
pub use lineage::{
    check_drbd_934_initial, dump_drbd_934_copy, dump_drbd_934_lineage, dump_drbd_934_transfer,
};
pub use peers::{ConnectionState, PeerConnection, PeerDevice, ReplicationState};

const GET_RESOURCES: u8 = 30;
const GET_DEVICES: u8 = 31;
const FAMILY_VERSION: u8 = 2;
const MINOR_ANY: u32 = u32::MAX;
const NO_ERROR: i32 = 101;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const NLM_F_REQUEST: u16 = 0x1;
const NLM_F_MULTI: u16 = 0x2;
const NLM_F_DUMP: u16 = 0x300;
const NESTED: u16 = 0x8000;
const CFG_CONTEXT: u16 = 2;
const RESOURCE_NAME: u16 = 2;
const CTX_VOLUME: u16 = 1;
// Top-level attributes emitted for each resource row.
const RESOURCE_OPTS: u16 = 4 | NESTED;
const RESOURCE_INFO: u16 = 15 | NESTED;
const RESOURCE_STATS: u16 = 19 | NESTED;
// Top-level attributes emitted for each device row.
const DISK_CONF: u16 = 3 | NESTED;
const DEVICE_CONF: u16 = 14 | NESTED;
const DEVICE_INFO: u16 = 16 | NESTED;
const DEVICE_STATS: u16 = 20 | NESTED;
const HEADER: usize = 16 + 4 + 8;
const SEQ: u32 = 1;
const MAX_NAME: usize = 127;
const MAX_PATH: usize = 128; // including the NUL
const MAX_MINOR: u32 = 1_048_575;
const MAX_VOLUME: u32 = 65_534;
const MAX_DATAGRAM: usize = 65536;
const MAX_DATAGRAMS: usize = 256;
const MAX_RESOURCES: usize = 1024;

/// Resource role reported by DRBD 9.3.4.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Role {
    /// R_PRIMARY (1).
    Primary,
    /// R_SECONDARY (2).
    Secondary,
}

/// Local disk state reported by DRBD 9.3.4.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DiskState {
    /// 0
    Diskless,
    /// 1
    Attaching,
    /// 2
    Detaching,
    /// 3
    Failed,
    /// 4
    Negotiating,
    /// 5
    Inconsistent,
    /// 6
    Outdated,
    /// 8
    Consistent,
    /// 9
    UpToDate,
}

/// One resource row. Lab observation only; authorizes nothing.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResourceState {
    /// Validated resource name.
    pub name: String,
    /// Reported role.
    pub role: Role,
    /// res_susp
    pub suspended: bool,
    /// res_susp_nod
    pub suspended_no_data: bool,
    /// res_susp_fen
    pub suspended_fencing: bool,
    /// res_susp_quorum
    pub suspended_quorum: bool,
    /// res_fail_io
    pub fail_io: bool,
    /// True only if RESOURCE_OPTS carries exactly the lab0.res policy as
    /// plain unique fields: on-no-data (2) u32 0 io-error, auto-promote (3)
    /// u8 0, node-id (4) u32 0, quorum (11) s32 1024 majority, on-no-quorum
    /// (12) u32 0 io-error, quorum-minimum-redundancy (13) s32 1. A readback
    /// only; it does not prove quorum behavior or authorize anything.
    pub lab_policy: bool,
    /// Same lab policy with the local node ID set to 1 instead of 0.
    pub lab_policy_node1: bool,
}

/// Redacted classification of a device's local backing, from DEVICE_INFO
/// backing path (4) and the optional nested DISK_CONF. No path, index or
/// frame is stored. A lab observation: a match never authorizes attachment.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BackingEvidence {
    /// No DISK_CONF and an empty DEVICE_INFO path, whatever the disk state.
    NoBacking,
    /// DISK_CONF backing and meta paths and the DEVICE_INFO path are all
    /// exactly `/dev/csilab/trial`, with meta index -3 (flex-internal).
    TrialFlexInternal,
    /// Any other valid combination, including partial agreement.
    Other,
}

/// One local device row. Backing paths are validated, classified and
/// discarded. Quorum here never grants writes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeviceState {
    /// Owning resource name.
    pub resource: String,
    /// Volume number.
    pub volume: u32,
    /// Device minor.
    pub minor: u32,
    /// Local disk state.
    pub disk: DiskState,
    /// is_intentional_diskless
    pub intentional_diskless: bool,
    /// dev_has_quorum
    pub quorum: bool,
    /// dev_is_open
    pub open: bool,
    /// Redacted backing classification.
    pub backing: BackingEvidence,
}

/// Four consecutive, non-atomic dumps joined by resource, peer and volume.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Drbd934State {
    /// Resources in dump order.
    pub resources: Vec<ResourceState>,
    /// Devices in dump order.
    pub devices: Vec<DeviceState>,
    /// Connections in dump order.
    pub connections: Vec<PeerConnection>,
    /// Peer devices in dump order.
    pub peer_devices: Vec<PeerDevice>,
}

fn request(family: u16, port: u32, cmd: u8) -> Vec<u8> {
    let mut msg = vec![0; HEADER];
    msg[0..4].copy_from_slice(&(HEADER as u32).to_ne_bytes());
    msg[4..6].copy_from_slice(&family.to_ne_bytes());
    msg[6..8].copy_from_slice(&(NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes());
    msg[8..12].copy_from_slice(&SEQ.to_ne_bytes());
    msg[12..16].copy_from_slice(&port.to_ne_bytes());
    msg[16..20].copy_from_slice(&[cmd, FAMILY_VERSION, 0, 0]);
    msg[20..24].copy_from_slice(&MINOR_ANY.to_ne_bytes());
    // flags 0, no attributes
    msg
}

fn u16_at(b: &[u8], i: usize) -> u16 {
    u16::from_ne_bytes([b[i], b[i + 1]])
}

fn u32_at(b: &[u8], i: usize) -> u32 {
    u32::from_ne_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]])
}

// Bounded TLV walk. Each step consumes at least four bytes.
fn tlvs<'a>(
    mut data: &'a [u8],
    mut visit: impl FnMut(u16, &'a [u8]) -> io::Result<()>,
) -> io::Result<()> {
    while !data.is_empty() {
        if data.len() < 4 {
            return Err(invalid());
        }
        let len = usize::from(u16_at(data, 0));
        let kind = u16_at(data, 2);
        let value = data.get(4..len).ok_or_else(invalid)?;
        data = data.get(len.next_multiple_of(4)..).ok_or_else(invalid)?;
        visit(kind, value)?;
    }
    Ok(())
}

fn safe_name(value: &[u8]) -> io::Result<String> {
    let (&0, name) = value.split_last().ok_or_else(invalid)? else {
        return Err(invalid());
    };
    if name.is_empty()
        || name.len() > MAX_NAME
        || name[0] == b'.'
        || name[0] == b'-'
        || !name
            .iter()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.'))
    {
        return Err(invalid());
    }
    String::from_utf8(name.to_vec()).map_err(|_| invalid())
}

/// Each listed kind at most once (exact kind, flags included); others rejected.
fn fields<const N: usize>(data: &[u8], kinds: [u16; N]) -> io::Result<[Option<&[u8]>; N]> {
    let mut out = [None; N];
    tlvs(data, |kind, value| {
        let i = kinds.iter().position(|&k| k == kind).ok_or_else(invalid)?;
        if out[i].replace(value).is_some() {
            return Err(invalid());
        }
        Ok(())
    })?;
    Ok(out)
}

fn req(value: Option<&[u8]>) -> io::Result<&[u8]> {
    value.ok_or_else(invalid)
}

fn u32_field(value: &[u8]) -> io::Result<u32> {
    if value.len() != 4 {
        return Err(invalid());
    }
    Ok(u32_at(value, 0))
}

fn flag(value: &[u8]) -> io::Result<bool> {
    match value {
        [0] => Ok(false),
        [1] => Ok(true),
        _ => Err(invalid()),
    }
}

fn framed(value: &[u8]) -> io::Result<()> {
    tlvs(value, |_, _| Ok(()))
}

/// Checks the DRBD genl header and returns (minor, attributes).
fn header(payload: &[u8], cmd: u8) -> io::Result<(u32, &[u8])> {
    if payload.len() < 12
        || payload[0..4] != [cmd, FAMILY_VERSION, 0, 0]
        || u32_at(payload, 8) as i32 != NO_ERROR
    {
        return Err(invalid());
    }
    Ok((u32_at(payload, 4), &payload[12..]))
}

/// Parses nested RESOURCE_OPTS (drbd-headers 778d527, res_opts_to_skb).
/// Known kinds 1..=16 may each appear once, unflagged; anything else is an
/// error. The six policy fields need exact widths and a valid boolean.
/// Returns true only if all six are present with the lab0.res values.
fn lab_policy(opts: &[u8]) -> io::Result<bool> {
    lab_policy_for(opts, 0)
}

/// The same policy with node-id `node`; any other field difference is false.
fn lab_policy_for(opts: &[u8], node: u32) -> io::Result<bool> {
    let kinds: [u16; 16] = std::array::from_fn(|i| i as u16 + 1);
    let f = fields(opts, kinds)?;
    let u32_opt = |v: Option<&[u8]>| v.map(u32_field).transpose();
    let on_no_data = u32_opt(f[1])?;
    let auto_promote = f[2].map(flag).transpose()?;
    let node_id = u32_opt(f[3])?;
    let quorum = u32_opt(f[10])?.map(|v| v as i32);
    let on_no_quorum = u32_opt(f[11])?;
    let min_redundancy = u32_opt(f[12])?.map(|v| v as i32);
    Ok(on_no_data == Some(0)
        && auto_promote == Some(false)
        && node_id == Some(node)
        && quorum == Some(1024)
        && on_no_quorum == Some(0)
        && min_redundancy == Some(1))
}

fn resource_row(payload: &[u8]) -> io::Result<(String, &[u8], &[u8])> {
    let (minor, attrs) = header(payload, GET_RESOURCES)?;
    if minor != MINOR_ANY {
        return Err(invalid());
    }
    let [ctx, opts, info, stats] = fields(
        attrs,
        [CFG_CONTEXT, RESOURCE_OPTS, RESOURCE_INFO, RESOURCE_STATS],
    )?;
    let [name] = fields(req(ctx)?, [RESOURCE_NAME])?;
    let name = safe_name(req(name)?)?;
    let opts = req(opts)?;
    framed(opts)?;
    framed(req(stats)?)?;
    let info = req(info)?;
    framed(info)?;
    Ok((name, opts, info))
}

fn name_row(payload: &[u8]) -> io::Result<String> {
    Ok(resource_row(payload)?.0)
}

fn state_row(payload: &[u8]) -> io::Result<ResourceState> {
    let (name, opts, info) = resource_row(payload)?;
    let lab_policy = lab_policy(opts)?;
    let [role, susp, nod, fen, quorum, fail_io] = fields(info, [1, 2, 3, 4, 5, 6])?;
    let role = match u32_field(req(role)?)? {
        1 => Role::Primary,
        2 => Role::Secondary,
        _ => return Err(invalid()),
    };
    Ok(ResourceState {
        name,
        role,
        suspended: flag(req(susp)?)?,
        suspended_no_data: flag(req(nod)?)?,
        suspended_fencing: flag(req(fen)?)?,
        suspended_quorum: flag(req(quorum)?)?,
        fail_io: flag(req(fail_io)?)?,
        lab_policy,
        lab_policy_node1: lab_policy_for(opts, 1)?,
    })
}

fn disk_state(value: u32) -> io::Result<DiskState> {
    Ok(match value {
        0 => DiskState::Diskless,
        1 => DiskState::Attaching,
        2 => DiskState::Detaching,
        3 => DiskState::Failed,
        4 => DiskState::Negotiating,
        5 => DiskState::Inconsistent,
        6 => DiskState::Outdated,
        8 => DiskState::Consistent,
        9 => DiskState::UpToDate,
        _ => return Err(invalid()),
    })
}

/// Validates a path shape and returns the bytes before the NUL.
fn check_path(value: &[u8]) -> io::Result<&[u8]> {
    match value.split_last() {
        Some((&0, rest)) if value.len() <= MAX_PATH && !rest.contains(&0) => Ok(rest),
        _ => Err(invalid()),
    }
}

/// The only backing path that may classify as the lab trial.
const TRIAL_PATH: &[u8] = b"/dev/csilab/trial";
/// DRBD_MD_INDEX_FLEX_INT.
const FLEX_INTERNAL: i32 = -3;
const DISK_PAD: u16 = 0;
const DISK_SIZE: u16 = 4;

/// Expected value width (or flag) for each known pinned 9.3.4 disk_conf
/// field (disk_conf_to_skb). None for unknown kinds.
enum Width {
    Path,
    Bytes(usize),
    Flag,
}

fn disk_conf_width(kind: u16) -> Option<Width> {
    Some(match kind {
        1 | 2 => Width::Path,
        3 | 6 | 9 | 10 | 20 | 21 | 22 | 25 => Width::Bytes(4),
        4 => Width::Bytes(8),
        16..=19 | 23 | 24 | 26 | 27 => Width::Flag,
        _ => return None,
    })
}

/// Parses nested DISK_CONF strictly: plain unique known fields, zero
/// alignment padding, and at most one empty type-0 pad that must
/// immediately precede the u64 field 4. Returns whether backing (1), meta
/// (2) and index (3) are exactly the trial flex-internal configuration.
fn trial_disk_conf(data: &[u8]) -> io::Result<bool> {
    parse_disk_conf(data).map(|(trial, _)| trial)
}

/// rs_discard_granularity (DISK_CONF 25, native u32) value required by the
/// fixed 9.3.4 first-use profile.
const DISK_RS_DISCARD_GRANULARITY: u16 = 25;

/// First-use only: the same strict DISK_CONF validation as
/// [`trial_disk_conf`], plus positive evidence that field 25 is present,
/// plain and exactly zero. Absent is not treated as a default. Returns only
/// a boolean; no configuration value is retained.
pub(super) fn disk_conf_first_use_policy(data: &[u8]) -> io::Result<bool> {
    let (_, discard) = parse_disk_conf(data)?;
    Ok(discard == Some(0))
}

/// Shared strict parser: (trial flex-internal, rs_discard_granularity).
fn parse_disk_conf(data: &[u8]) -> io::Result<(bool, Option<u32>)> {
    let mut seen = [false; 28];
    let (mut backing, mut meta, mut index) = (None, None, None);
    let mut discard = None;
    let mut rest = data;
    let mut pad_pending = false;
    let mut pad_used = false;
    while !rest.is_empty() {
        if rest.len() < 4 {
            return Err(invalid());
        }
        let len = usize::from(u16_at(rest, 0));
        let kind = u16_at(rest, 2);
        let value = rest.get(4..len).ok_or_else(invalid)?;
        let aligned = len.next_multiple_of(4);
        let padding = rest.get(len..aligned).ok_or_else(invalid)?;
        if padding.iter().any(|&b| b != 0) {
            return Err(invalid());
        }
        rest = &rest[aligned..];
        if pad_pending && kind != DISK_SIZE {
            return Err(invalid());
        }
        if kind == DISK_PAD {
            if pad_used || !value.is_empty() {
                return Err(invalid());
            }
            pad_used = true;
            pad_pending = true;
            continue;
        }
        pad_pending = false;
        let width = disk_conf_width(kind).ok_or_else(invalid)?;
        let slot = &mut seen[usize::from(kind)];
        if std::mem::replace(slot, true) {
            return Err(invalid());
        }
        match width {
            Width::Path => {
                let p = check_path(value)?;
                if kind == 1 {
                    backing = Some(p);
                } else {
                    meta = Some(p);
                }
            }
            Width::Bytes(n) if value.len() == n => {
                if kind == 3 {
                    index = Some(u32_at(value, 0) as i32);
                } else if kind == DISK_RS_DISCARD_GRANULARITY {
                    discard = Some(u32_at(value, 0));
                }
            }
            Width::Bytes(_) => return Err(invalid()),
            Width::Flag => {
                flag(value)?;
            }
        }
    }
    if pad_pending {
        return Err(invalid());
    }
    let (Some(backing), Some(meta), Some(index)) = (backing, meta, index) else {
        return Err(invalid());
    };
    Ok((
        backing == TRIAL_PATH && meta == TRIAL_PATH && index == FLEX_INTERNAL,
        discard,
    ))
}

fn backing_evidence(info_path: &[u8], disk_conf: Option<&[u8]>) -> io::Result<BackingEvidence> {
    let path = check_path(info_path)?;
    Ok(match disk_conf {
        None if path.is_empty() => BackingEvidence::NoBacking,
        None => BackingEvidence::Other,
        Some(d) => {
            if trial_disk_conf(d)? && path == TRIAL_PATH {
                BackingEvidence::TrialFlexInternal
            } else {
                BackingEvidence::Other
            }
        }
    })
}

fn device_row(payload: &[u8]) -> io::Result<DeviceState> {
    let (minor, attrs) = header(payload, GET_DEVICES)?;
    if minor > MAX_MINOR {
        return Err(invalid());
    }
    let [ctx, conf, info, stats, disk_conf] = fields(
        attrs,
        [
            CFG_CONTEXT,
            DEVICE_CONF,
            DEVICE_INFO,
            DEVICE_STATS,
            DISK_CONF,
        ],
    )?;
    let [volume, name] = fields(req(ctx)?, [CTX_VOLUME, RESOURCE_NAME])?;
    let volume = u32_field(req(volume)?)?;
    if volume > MAX_VOLUME {
        return Err(invalid());
    }
    let resource = safe_name(req(name)?)?;
    framed(req(conf)?)?;
    framed(req(stats)?)?;
    let [disk, intentional, quorum, path, open] = fields(req(info)?, [1, 2, 3, 4, 5])?;
    let backing = backing_evidence(req(path)?, disk_conf)?;
    Ok(DeviceState {
        backing,
        resource,
        volume,
        minor,
        disk: disk_state(u32_field(req(disk)?)?)?,
        intentional_diskless: flag(req(intentional)?)?,
        quorum: flag(req(quorum)?)?,
        open: flag(req(open)?)?,
    })
}

fn unique_names(names: Vec<String>) -> io::Result<Vec<String>> {
    let mut seen = HashSet::new();
    if !names.iter().all(|n| seen.insert(n.as_str())) {
        return Err(invalid());
    }
    Ok(names)
}

/// Joins both dumps: unique names, minors and resource/volume pairs, and
/// every device must belong to a dumped resource.
fn join(resources: Vec<ResourceState>, devices: Vec<DeviceState>) -> io::Result<Drbd934State> {
    let mut names = HashSet::new();
    if !resources.iter().all(|r| names.insert(r.name.as_str())) {
        return Err(invalid());
    }
    let mut minors = HashSet::new();
    let mut pairs = HashSet::new();
    for d in &devices {
        if !names.contains(d.resource.as_str())
            || !minors.insert(d.minor)
            || !pairs.insert((d.resource.as_str(), d.volume))
        {
            return Err(invalid());
        }
    }
    Ok(Drbd934State {
        resources,
        devices,
        connections: Vec::new(),
        peer_devices: Vec::new(),
    })
}

/// Incremental validator for one dump. Output is only released on DONE.
struct Dump<R> {
    family: u16,
    port: u32,
    decode: fn(&[u8]) -> io::Result<R>,
    rows: Vec<R>,
    datagrams: usize,
    done: bool,
}

impl<R> Dump<R> {
    fn new(family: u16, port: u32, decode: fn(&[u8]) -> io::Result<R>) -> Self {
        Self {
            family,
            port,
            decode,
            rows: Vec::new(),
            datagrams: 0,
            done: false,
        }
    }

    /// Feed one whole datagram. Returns true once a valid DONE ends it.
    fn feed(&mut self, mut data: &[u8]) -> io::Result<bool> {
        self.datagrams += 1;
        if self.done
            || data.is_empty()
            || data.len() > MAX_DATAGRAM
            || self.datagrams > MAX_DATAGRAMS
        {
            return Err(invalid());
        }
        while !data.is_empty() {
            if self.done || data.len() < 16 {
                return Err(invalid());
            }
            let len = u32_at(data, 0) as usize;
            let msg = data
                .get(..len)
                .filter(|m| m.len() >= 16)
                .ok_or_else(invalid)?;
            data = data.get(len.next_multiple_of(4)..).ok_or_else(invalid)?;
            if u16_at(msg, 6) != NLM_F_MULTI
                || u32_at(msg, 8) != SEQ
                || u32_at(msg, 12) != self.port
            {
                return Err(invalid());
            }
            match u16_at(msg, 4) {
                NLMSG_DONE if msg.len() == 20 && u32_at(msg, 16) == 0 => self.done = true,
                kind if kind == self.family && kind != NLMSG_DONE && kind != NLMSG_ERROR => {
                    let row = (self.decode)(&msg[16..])?;
                    if self.rows.len() >= MAX_RESOURCES {
                        return Err(invalid());
                    }
                    self.rows.push(row);
                }
                _ => return Err(invalid()),
            }
        }
        Ok(self.done)
    }

    fn finish(self) -> io::Result<Vec<R>> {
        if self.done {
            Ok(self.rows)
        } else {
            Err(invalid())
        }
    }
}

#[cfg(target_os = "linux")]
fn same_family(pin: (u16, u32)) -> io::Result<()> {
    super::same_pin(pin, super::fresh_drbd_934_events()?)
}

/// Lab-only: list DRBD resource names on the isolated 9.3.4 guest.
/// The result is an unauthoritative snapshot and authorizes nothing.
#[cfg(target_os = "linux")]
pub fn dump_drbd_934_resource_names() -> io::Result<Vec<String>> {
    let pin = super::fresh_drbd_934_events()?;
    let names = dump(pin.0, GET_RESOURCES, name_row)?;
    same_family(pin)?;
    unique_names(names)
}

/// Lab-only: typed resource roles and local device state on the isolated
/// 9.3.4 guest, plus connections and peer devices, from four consecutive,
/// non-atomic dumps on fresh sockets. Peer state never grants anything. The
/// family ID is checked before, between and after. The result is an
/// unauthoritative observation; quorum cannot grant writes. Never cache it.
#[cfg(target_os = "linux")]
pub fn dump_drbd_934_state() -> io::Result<Drbd934State> {
    dump_state_pinned(super::fresh_drbd_934_events()?)
}

/// Four dumps with the (family, `events` group) `pin` checked immediately
/// before the first and after each. Only the family ID goes on the wire.
#[cfg(target_os = "linux")]
pub(super) fn dump_state_pinned(pin: (u16, u32)) -> io::Result<Drbd934State> {
    same_family(pin)?;
    let id = pin.0;
    let resources = dump(id, GET_RESOURCES, state_row)?;
    same_family(pin)?;
    let devices = dump(id, GET_DEVICES, device_row)?;
    same_family(pin)?;
    let connections = dump(id, peers::GET_CONNECTIONS, peers::connection_row)?;
    same_family(pin)?;
    let peer_devices = dump(id, peers::GET_PEER_DEVICES, peers::peer_device_row)?;
    same_family(pin)?;
    peers::join_peers(join(resources, devices)?, connections, peer_devices)
}

#[cfg(target_os = "linux")]
fn dump<R>(family: u16, cmd: u8, decode: fn(&[u8]) -> io::Result<R>) -> io::Result<Vec<R>> {
    use nix::sys::socket::{
        self, AddressFamily, MsgFlags, NetlinkAddr, SockFlag, SockProtocol, SockType, sockopt,
    };
    use nix::sys::time::{TimeVal, TimeValLike};
    use std::os::fd::AsRawFd;
    use std::time::{Duration, Instant};
    let deadline = Instant::now() + Duration::from_secs(5);
    let sock = socket::socket(
        AddressFamily::Netlink,
        SockType::Raw,
        SockFlag::SOCK_CLOEXEC,
        SockProtocol::NetlinkGeneric,
    )?;
    let fd = sock.as_raw_fd();
    let kernel = NetlinkAddr::new(0, 0);
    socket::bind(fd, &kernel)?;
    let local: NetlinkAddr = socket::getsockname(fd)?;
    let timeout = TimeVal::seconds(2);
    socket::setsockopt(&sock, sockopt::ReceiveTimeout, &timeout)?;
    socket::setsockopt(&sock, sockopt::SendTimeout, &timeout)?;
    let sent = request(family, local.pid(), cmd);
    if socket::sendto(fd, &sent, &kernel, MsgFlags::empty())? != sent.len() {
        return Err(invalid());
    }
    let mut state = Dump::new(family, local.pid(), decode);
    // The extra byte exposes a datagram larger than the accepted maximum.
    let mut buf = vec![0; MAX_DATAGRAM + 1];
    loop {
        if Instant::now() >= deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        // ENOBUFS (overrun) and timeouts surface as errors here.
        let (n, sender) = socket::recvfrom::<NetlinkAddr>(fd, &mut buf)?;
        if !sender.is_some_and(|s| s.pid() == 0 && s.groups() == 0) {
            return Err(invalid());
        }
        let done = state.feed(&buf[..n])?;
        if Instant::now() >= deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        if done {
            return state.finish();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FAM: u16 = 30;
    const PORT: u32 = 77;
    const IGNORED: [u16; 3] = [4, 15, 19];

    fn attr(kind: u16, value: &[u8]) -> Vec<u8> {
        let mut b = Vec::from(((value.len() + 4) as u16).to_ne_bytes());
        b.extend(kind.to_ne_bytes());
        b.extend(value);
        b.resize(b.len().next_multiple_of(4), 0);
        b
    }

    fn nlmsg(kind: u16, flags: u16, body: &[u8]) -> Vec<u8> {
        let mut m = Vec::from(((16 + body.len()) as u32).to_ne_bytes());
        m.extend(kind.to_ne_bytes());
        m.extend(flags.to_ne_bytes());
        m.extend(SEQ.to_ne_bytes());
        m.extend(PORT.to_ne_bytes());
        m.extend(body);
        m
    }

    fn row_attrs(name: &[u8]) -> Vec<u8> {
        let mut a = attr(CFG_CONTEXT, &attr(RESOURCE_NAME, name));
        for k in IGNORED {
            a.extend(attr(k | NESTED, &attr(1 | 0x4000, &5u32.to_ne_bytes())));
        }
        a
    }

    fn row_body(attrs: &[u8]) -> Vec<u8> {
        let mut b = vec![GET_RESOURCES, FAMILY_VERSION, 0, 0];
        b.extend(MINOR_ANY.to_ne_bytes());
        b.extend(NO_ERROR.to_ne_bytes());
        b.extend(attrs);
        b
    }

    fn row_msg(name: &[u8]) -> Vec<u8> {
        nlmsg(FAM, NLM_F_MULTI, &row_body(&row_attrs(name)))
    }

    fn done() -> Vec<u8> {
        nlmsg(NLMSG_DONE, NLM_F_MULTI, &0i32.to_ne_bytes())
    }

    fn run_with<R>(
        decode: fn(&[u8]) -> io::Result<R>,
        datagrams: &[Vec<u8>],
    ) -> io::Result<Vec<R>> {
        let mut d = Dump::new(FAM, PORT, decode);
        for g in datagrams {
            d.feed(g)?; // feeding after DONE is itself an error
        }
        d.finish()
    }

    fn run(datagrams: &[Vec<u8>]) -> io::Result<Vec<String>> {
        unique_names(run_with(name_row, datagrams)?)
    }

    #[test]
    fn request_layout() {
        let d = request(FAM, PORT, GET_DEVICES);
        assert_eq!(d.len(), 28);
        assert_eq!(&d[16..20], &[31, 2, 0, 0]);
        let mut same = d.clone();
        same[16] = GET_RESOURCES;
        assert_eq!(same, request(FAM, PORT, GET_RESOURCES));
        let r = request(FAM, PORT, GET_RESOURCES);
        assert_eq!(r.len(), 28);
        assert_eq!(u32_at(&r, 0), 28);
        assert_eq!(u16_at(&r, 4), FAM);
        assert_eq!(u16_at(&r, 6), 0x301);
        assert_eq!(u32_at(&r, 8), 1);
        assert_eq!(u32_at(&r, 12), PORT);
        assert_eq!(&r[16..20], &[30, 2, 0, 0]);
        assert_eq!(u32_at(&r, 20), u32::MAX);
        assert_eq!(u32_at(&r, 24), 0);
    }

    #[test]
    fn multi_row_across_datagrams() {
        let first = [row_msg(b"r0\0"), row_msg(b"data-1.a\0")].concat();
        let second = [row_msg(b"r_2\0"), done()].concat();
        assert_eq!(
            run(&[first.clone(), second.clone()]).unwrap(),
            ["r0", "data-1.a", "r_2"]
        );
        assert_eq!(run(&[done()]).unwrap(), Vec::<String>::new());
        // A complete row lost at a boundary is indistinguishable from a
        // shorter dump. Partial messages and missing DONE must fail.
        for end in 0..second.len() {
            assert!(run(&[first.clone(), second[..end].to_vec()]).is_err());
        }
        for end in 1..first.len() {
            let result = run(&[first[..end].to_vec(), second.clone()]);
            if end == row_msg(b"r0\0").len() {
                assert_eq!(result.unwrap(), ["r0", "r_2"]);
            } else {
                assert!(result.is_err(), "prefix {end}");
            }
        }
    }

    #[test]
    fn rejects_header_field_changes() {
        let good = [row_msg(b"r0\0"), done()].concat();
        for i in [
            0, 4, 6, 7, 8, 12, 16, 17, 18, 20, 23, 24, 27, 28, 30, 32, 34,
        ] {
            let mut bad = good.clone();
            bad[i] ^= 1;
            assert!(run(&[bad]).is_err(), "byte {i}");
        }
        let mut intr = row_msg(b"r0\0");
        intr[6..8].copy_from_slice(&(NLM_F_MULTI | 0x10).to_ne_bytes());
        assert!(run(&[[intr, done()].concat()]).is_err());
    }

    #[test]
    fn rejects_bad_done_errors_and_trailers() {
        let bad_status = nlmsg(NLMSG_DONE, NLM_F_MULTI, &(-4i32).to_ne_bytes());
        let unflagged = nlmsg(NLMSG_DONE, 0, &0i32.to_ne_bytes());
        let long = nlmsg(NLMSG_DONE, NLM_F_MULTI, &[0; 8]);
        let error = nlmsg(
            NLMSG_ERROR,
            NLM_F_MULTI,
            &[&(-1i32).to_ne_bytes()[..], &[0; 16]].concat(),
        );
        for g in [bad_status, unflagged, long, error, vec![], vec![0; 3]] {
            assert!(run(&[g]).is_err());
        }
        assert!(run(&[[done(), row_msg(b"r0\0")].concat()]).is_err());
        assert!(run(&[done(), done()]).is_err());
        assert!(run(&[row_msg(b"r0\0")]).is_err()); // missing DONE
    }

    #[test]
    fn rejects_names_and_attribute_shapes() {
        for name in [
            &b"r0"[..],
            b"\0",
            b"r0\0\0",
            b"r 0\0",
            b"r/0\0",
            b"..\0",
            b"-x\0",
            b"\xc3\xa9\0",
            &[[b'a'; 128].as_slice(), b"\0"].concat(),
        ] {
            assert!(run(&[[row_msg(name), done()].concat()]).is_err());
        }
        assert!(
            run(&[[row_msg(&[[b'a'; 127].as_slice(), b"\0"].concat()), done()].concat()]).is_ok()
        );
        assert!(run(&[[row_msg(b"r0\0"), row_msg(b"r0\0"), done()].concat()]).is_err());
        assert!(run(&[row_msg(b"r0\0"), [row_msg(b"r0\0"), done()].concat()]).is_err());
        let ctx = attr(CFG_CONTEXT, &attr(RESOURCE_NAME, b"r0\0"));
        let ign = |k: u16| attr(k | NESTED, &[]);
        let shapes = [
            [ign(4), ign(15), ign(19)].concat(),     // no context
            [ctx.clone(), ign(4), ign(15)].concat(), // missing 19
            [ctx.clone(), ctx.clone(), ign(4), ign(15), ign(19)].concat(), // duplicate ctx
            [ctx.clone(), ign(4), ign(4), ign(15), ign(19)].concat(),
            [ctx.clone(), attr(4, &[]), ign(15), ign(19)].concat(), // unflagged nest
            [ctx.clone(), ign(4), ign(15), ign(19), ign(20)].concat(),
            [ctx.clone(), ign(4), ign(15), ign(19), vec![9, 0]].concat(),
            [
                attr(CFG_CONTEXT | NESTED, &attr(2, b"r0\0")),
                ign(4),
                ign(15),
                ign(19),
            ]
            .concat(),
            [
                attr(CFG_CONTEXT, &[attr(2, b"r0\0"), attr(1, &[0; 4])].concat()),
                ign(4),
                ign(15),
                ign(19),
            ]
            .concat(),
            [
                attr(CFG_CONTEXT, &attr(2 | 0x4000, b"r0\0")),
                ign(4),
                ign(15),
                ign(19),
            ]
            .concat(),
            [attr(CFG_CONTEXT, &[]), ign(4), ign(15), ign(19)].concat(),
            [
                ctx.clone(),
                attr(4 | NESTED, &[8, 0, 1, 0]),
                ign(15),
                ign(19),
            ]
            .concat(), // bad inner framing
        ];
        for a in shapes {
            assert!(run(&[[nlmsg(FAM, NLM_F_MULTI, &row_body(&a)), done()].concat()]).is_err());
        }
        let mut wrong_ret = row_body(&row_attrs(b"r0\0"));
        wrong_ret[8..12].copy_from_slice(&0i32.to_ne_bytes());
        assert!(run(&[[nlmsg(FAM, NLM_F_MULTI, &wrong_ret), done()].concat()]).is_err());
    }

    #[test]
    fn bounds_rows_and_datagrams() {
        // Too many datagrams, even if each is valid.
        let mut d = Dump::new(FAM, PORT, name_row);
        for i in 0..MAX_DATAGRAMS {
            assert!(!d.feed(&row_msg(format!("r{i}\0").as_bytes())).unwrap());
        }
        assert!(d.feed(&done()).is_err());
        // Exactly MAX_RESOURCES rows succeed; one more fails.
        let batch = |range: std::ops::Range<usize>| -> Vec<Vec<u8>> {
            let rows: Vec<Vec<u8>> = range
                .map(|i| row_msg(format!("r{i}\0").as_bytes()))
                .collect();
            rows.chunks(8).map(|c| c.concat()).collect()
        };
        let mut ok = batch(0..MAX_RESOURCES);
        ok.push(done());
        assert_eq!(run(&ok).unwrap().len(), MAX_RESOURCES);
        let mut over = batch(0..MAX_RESOURCES + 1);
        over.push(done());
        assert!(run(&over).is_err());
        assert!(
            Dump::new(FAM, PORT, name_row)
                .feed(&vec![0; MAX_DATAGRAM + 1])
                .is_err()
        );
    }

    // --- state dump fixtures ---

    fn rinfo(role: u32, flags: [u8; 5]) -> Vec<u8> {
        let mut inner = attr(1, &role.to_ne_bytes());
        for (i, f) in flags.iter().enumerate() {
            inner.extend(attr(2 + i as u16, &[*f]));
        }
        inner
    }

    fn res_attrs(name: &[u8], info: &[u8]) -> Vec<u8> {
        [
            attr(CFG_CONTEXT, &attr(RESOURCE_NAME, name)),
            attr(RESOURCE_OPTS, &attr(1, &5u32.to_ne_bytes())),
            attr(RESOURCE_INFO, info),
            attr(RESOURCE_STATS, &attr(1, &[0; 8])),
        ]
        .concat()
    }

    fn res_msg(name: &[u8], info: &[u8]) -> Vec<u8> {
        nlmsg(FAM, NLM_F_MULTI, &row_body(&res_attrs(name, info)))
    }

    struct Dev<'a> {
        minor: u32,
        volume: u32,
        name: &'a [u8],
        info: Vec<u8>,
        disk_conf: Option<Vec<u8>>,
    }

    fn path_attr(kind: u16, p: &[u8]) -> Vec<u8> {
        attr(kind, &[p, b"\0"].concat())
    }

    /// disk_conf as emitted for `disk /dev/csilab/trial; meta-disk internal`,
    /// with the 64-bit pad before disk_size (4) and some optional fields.
    fn trial_conf() -> Vec<u8> {
        [
            path_attr(1, TRIAL_PATH),
            path_attr(2, TRIAL_PATH),
            attr(3, &FLEX_INTERNAL.to_ne_bytes()),
            attr(0, &[]),
            attr(4, &0u64.to_ne_bytes()),
            attr(6, &1u32.to_ne_bytes()),
            attr(9, &(-1i32).to_ne_bytes()),
            attr(16, &[1]),
            attr(27, &[0]),
        ]
        .concat()
    }

    fn trial_dev(info_path: &[u8], conf: Vec<u8>) -> Dev<'static> {
        Dev {
            minor: 100,
            volume: 0,
            name: b"r0\0",
            info: dinfo(5, 0, 1, &[info_path, b"\0"].concat(), 0),
            disk_conf: Some(conf),
        }
    }

    fn backing_of(d: &Dev) -> io::Result<BackingEvidence> {
        Ok(run_with(device_row, &[[dev_msg(d), done()].concat()])?[0].backing)
    }

    #[test]
    fn classifies_backing() {
        // Exact trial, with and without the pad and optional fields.
        assert_eq!(
            backing_of(&trial_dev(TRIAL_PATH, trial_conf())).unwrap(),
            BackingEvidence::TrialFlexInternal
        );
        let minimal = trial_conf()[..trial_conf().len() - 48].to_vec();
        assert_eq!(minimal.len(), 2 * 24 + 8);
        assert_eq!(
            backing_of(&trial_dev(TRIAL_PATH, minimal)).unwrap(),
            BackingEvidence::TrialFlexInternal
        );
        // No config and an empty path is NoBacking for any disk state.
        for disk in [0, 1, 3, 9] {
            let d = Dev {
                info: dinfo(disk, 1, 0, b"\0", 0),
                ..observed(1, 0, b"r0\0")
            };
            assert_eq!(backing_of(&d).unwrap(), BackingEvidence::NoBacking);
        }
        // Foreign or partial agreement is Other.
        let conf = |b: &[u8], m: &[u8], i: i32| {
            [path_attr(1, b), path_attr(2, m), attr(3, &i.to_ne_bytes())].concat()
        };
        let t = TRIAL_PATH;
        for (info, c) in [
            (&b"/dev/vdb"[..], conf(b"/dev/vdb", b"/dev/vdb", -3)),
            (t, conf(t, b"/dev/mapper/csilab-trial", -3)), // meta alias
            (t, conf(b"/dev/mapper/csilab-trial", t, -3)),
            (t, conf(t, t, -1)), // internal, not flex
            (t, conf(t, t, 0)),
            (t, conf(t, t, 3)),
            (&b"/dev/csilab/trial2"[..], conf(t, t, -3)),
            (&b""[..], conf(t, t, -3)),
            (t, conf(b"", b"", -3)),
            (&b"/dev/csilab/Trial"[..], conf(t, t, -3)),
        ] {
            assert_eq!(
                backing_of(&trial_dev(info, c)).unwrap(),
                BackingEvidence::Other
            );
        }
        // A path without config is never NoBacking or a trial match.
        let d = Dev {
            info: dinfo(0, 0, 1, b"/dev/csilab/trial\0", 0),
            ..observed(1, 0, b"r0\0")
        };
        assert_eq!(backing_of(&d).unwrap(), BackingEvidence::Other);
        // The classification is all that Debug shows.
        let rows = run_with(
            device_row,
            &[[dev_msg(&trial_dev(TRIAL_PATH, trial_conf())), done()].concat()],
        )
        .unwrap();
        let shown = format!("{:?}", rows[0]);
        assert!(shown.contains("backing: TrialFlexInternal"));
        assert!(!shown.contains("csilab") && !shown.contains("-3"));
    }

    #[test]
    fn rejects_malformed_disk_conf() {
        let t = TRIAL_PATH;
        let head = [
            path_attr(1, t),
            path_attr(2, t),
            attr(3, &(-3i32).to_ne_bytes()),
        ];
        let with = |extra: &[Vec<u8>]| [head.concat(), extra.concat()].concat();
        let mut nonzero_align = attr(16, &[0]);
        *nonzero_align.last_mut().unwrap() = 1;
        let bad = [
            head[1..].concat(),                          // missing backing
            [head[0].clone(), head[2].clone()].concat(), // missing meta
            head[..2].concat(),                          // missing index
            with(&[path_attr(1, t)]),                    // duplicate
            with(&[attr(3, &(-3i32).to_ne_bytes())]),    // duplicate index
            with(&[attr(6, &1u32.to_ne_bytes()), attr(6, &1u32.to_ne_bytes())]),
            [attr(1 | 0x4000, b"/x\0"), head[1..].concat()].concat(), // flagged
            with(&[attr(6 | 0x4000, &1u32.to_ne_bytes())]),
            with(&[attr(5, &0u32.to_ne_bytes())]), // unknown
            with(&[attr(28, &[0])]),
            with(&[attr(4, &0u32.to_ne_bytes())]), // widths
            with(&[attr(6, &[0; 8])]),
            with(&[attr(9, &[0; 2])]),
            with(&[attr(16, &[2])]),
            with(&[attr(23, &[0; 4])]),
            [path_attr(1, t), path_attr(2, t), attr(3, &[0xfd, 0xff])].concat(),
            [attr(1, t), head[1..].concat()].concat(), // no NUL
            [attr(1, b"/a\0b\0"), head[1..].concat()].concat(),
            [path_attr(1, &[b'p'; 128]), head[1..].concat()].concat(),
            with(&[attr(0, &[])]), // stray pad at end
            with(&[attr(0, &[]), attr(6, &1u32.to_ne_bytes())]), // pad not before 4
            with(&[attr(0, &[]), attr(0, &[]), attr(4, &[0; 8])]), // double pad
            with(&[attr(0, &[0; 4]), attr(4, &[0; 8])]), // nonempty pad
            with(&[attr(0, &[]), attr(4, &[0; 8]), attr(0, &[])]),
            [attr(0, &[]), head.concat()].concat(),
            with(&[nonzero_align]),
            with(&[vec![9, 0]]), // framing
            with(&[vec![8, 0, 1, 0]]),
        ];
        for (i, c) in bad.into_iter().enumerate() {
            assert!(backing_of(&trial_dev(t, c)).is_err(), "bad {i}");
        }
        // Path and malformed padding in DEVICE_INFO still abort.
        let mut d = trial_dev(t, trial_conf());
        d.info = dinfo(5, 0, 1, b"/dev/csilab/trial", 0);
        assert!(backing_of(&d).is_err());
        // An aborted row aborts the whole dump.
        let good = dev_msg(&observed(1, 0, b"r0\0"));
        let broken = dev_msg(&trial_dev(t, with(&[attr(5, &[0; 4])])));
        assert!(run_with(device_row, &[[good, broken, done()].concat()]).is_err());
    }

    fn dinfo(disk: u32, intentional: u8, quorum: u8, path: &[u8], open: u8) -> Vec<u8> {
        [
            attr(1, &disk.to_ne_bytes()),
            attr(2, &[intentional]),
            attr(3, &[quorum]),
            attr(4, path),
            attr(5, &[open]),
        ]
        .concat()
    }

    fn observed(minor: u32, volume: u32, name: &[u8]) -> Dev<'_> {
        Dev {
            minor,
            volume,
            name,
            info: dinfo(0, 0, 1, b"\0", 0),
            disk_conf: None,
        }
    }

    fn dev_body(minor: u32, attrs: &[u8]) -> Vec<u8> {
        let mut b = vec![GET_DEVICES, FAMILY_VERSION, 0, 0];
        b.extend(minor.to_ne_bytes());
        b.extend(NO_ERROR.to_ne_bytes());
        b.extend(attrs);
        b
    }

    fn dev_attrs(d: &Dev) -> Vec<u8> {
        let ctx = [
            attr(CTX_VOLUME, &d.volume.to_ne_bytes()),
            attr(RESOURCE_NAME, d.name),
        ]
        .concat();
        let mut a = [
            attr(CFG_CONTEXT, &ctx),
            attr(DEVICE_CONF, &attr(1, &[0; 4])),
            attr(DEVICE_INFO, &d.info),
            attr(DEVICE_STATS, &attr(1, &[0; 8])),
        ]
        .concat();
        if let Some(c) = &d.disk_conf {
            a.extend(attr(DISK_CONF, c));
        }
        a
    }

    fn dev_msg(d: &Dev) -> Vec<u8> {
        nlmsg(FAM, NLM_F_MULTI, &dev_body(d.minor, &dev_attrs(d)))
    }

    fn state(res: &[Vec<u8>], dev: &[Vec<u8>]) -> io::Result<Drbd934State> {
        let r = run_with(state_row, &[[res.concat(), done()].concat()])?;
        let d = run_with(device_row, &[[dev.concat(), done()].concat()])?;
        join(r, d)
    }

    #[test]
    fn observed_guest_state() {
        let s = state(
            &[res_msg(b"r0\0", &rinfo(2, [0; 5]))],
            &[dev_msg(&observed(100, 0, b"r0\0"))],
        )
        .unwrap();
        assert_eq!(
            s.resources,
            [ResourceState {
                name: "r0".into(),
                role: Role::Secondary,
                suspended: false,
                suspended_no_data: false,
                suspended_fencing: false,
                suspended_quorum: false,
                fail_io: false,
                lab_policy: false,
                lab_policy_node1: false,
            }]
        );
        assert_eq!(
            s.devices,
            [DeviceState {
                resource: "r0".into(),
                volume: 0,
                minor: 100,
                disk: DiskState::Diskless,
                intentional_diskless: false,
                quorum: true,
                open: false,
                backing: BackingEvidence::NoBacking,
            }]
        );
    }

    #[test]
    fn empty_and_attached_state() {
        assert_eq!(
            state(&[], &[]).unwrap(),
            Drbd934State {
                resources: vec![],
                devices: vec![],
                connections: vec![],
                peer_devices: vec![],
            }
        );
        // A resource without devices is fine.
        assert_eq!(
            state(&[res_msg(b"r0\0", &rinfo(1, [1; 5]))], &[])
                .unwrap()
                .resources[0]
                .role,
            Role::Primary
        );
        let path = [[b'p'; 127].as_slice(), b"\0"].concat();
        let attached = Dev {
            minor: MAX_MINOR,
            volume: MAX_VOLUME,
            name: b"r1\0",
            info: dinfo(9, 0, 1, &path, 1),
            // Arbitrary valid foreign backing: classified Other.
            disk_conf: Some(
                [
                    attr(1, b"/dev/x\0"),
                    attr(2, b"/dev/x\0"),
                    attr(3, &(-3i32).to_ne_bytes()),
                ]
                .concat(),
            ),
        };
        let s = state(
            &[
                res_msg(b"r0\0", &rinfo(1, [0, 1, 0, 1, 0])),
                res_msg(b"r1\0", &rinfo(2, [0; 5])),
            ],
            &[dev_msg(&observed(0, 0, b"r0\0")), dev_msg(&attached)],
        )
        .unwrap();
        let r0 = &s.resources[0];
        assert!(!r0.suspended && r0.suspended_no_data && r0.suspended_quorum);
        assert!(!r0.suspended_fencing && !r0.fail_io);
        let d = &s.devices[1];
        assert_eq!(
            (d.minor, d.volume, d.disk),
            (MAX_MINOR, MAX_VOLUME, DiskState::UpToDate)
        );
        assert!(d.open && d.quorum && !d.intentional_diskless);
        assert_eq!(d.backing, BackingEvidence::Other);
        assert_eq!(s.devices[0].backing, BackingEvidence::NoBacking);
        for (raw, want) in [
            (1, DiskState::Attaching),
            (2, DiskState::Detaching),
            (3, DiskState::Failed),
            (4, DiskState::Negotiating),
            (5, DiskState::Inconsistent),
            (6, DiskState::Outdated),
            (8, DiskState::Consistent),
        ] {
            assert_eq!(disk_state(raw).unwrap(), want);
        }
    }

    #[test]
    fn rejects_join_conflicts() {
        let r0 = res_msg(b"r0\0", &rinfo(2, [0; 5]));
        let r1 = res_msg(b"r1\0", &rinfo(2, [0; 5]));
        for (res, dev) in [
            (vec![r0.clone(), r0.clone()], vec![]),
            (vec![r0.clone()], vec![dev_msg(&observed(1, 0, b"r1\0"))]), // orphan
            (
                vec![r0.clone(), r1.clone()],
                vec![
                    dev_msg(&observed(1, 0, b"r0\0")),
                    dev_msg(&observed(1, 0, b"r1\0")),
                ],
            ), // duplicate minor
            (
                vec![r0.clone()],
                vec![
                    dev_msg(&observed(1, 0, b"r0\0")),
                    dev_msg(&observed(2, 0, b"r0\0")),
                ],
            ), // duplicate pair
        ] {
            assert!(state(&res, &dev).is_err());
        }
        assert!(
            state(
                &[r0],
                &[
                    dev_msg(&observed(1, 0, b"r0\0")),
                    dev_msg(&observed(2, 1, b"r0\0"))
                ]
            )
            .is_ok()
        );
    }

    #[test]
    fn rejects_bad_resource_info() {
        let bad_infos = [
            rinfo(0, [0; 5]),
            rinfo(3, [0; 5]),
            rinfo(2, [0, 0, 2, 0, 0]),
            rinfo(2, [0; 5])[8..].to_vec(),             // missing role
            [rinfo(2, [0; 5]), attr(6, &[0])].concat(), // duplicate
            [rinfo(2, [0; 5]), attr(7, &[0])].concat(), // unknown
            [
                attr(1 | 0x4000, &2u32.to_ne_bytes()),
                rinfo(2, [0; 5])[8..].to_vec(),
            ]
            .concat(),
            [attr(1, &[2, 0]), rinfo(2, [0; 5])[8..].to_vec()].concat(),
            [
                rinfo(2, [0; 5])[..40].to_vec(),
                attr(6, &0u32.to_ne_bytes()),
            ]
            .concat(),
        ];
        for info in bad_infos {
            assert!(state(&[res_msg(b"r0\0", &info)], &[]).is_err());
        }
        // The names-only path keeps treating resource_info as framing only.
        assert!(run(&[[res_msg(b"r0\0", &rinfo(7, [9; 5])), done()].concat()]).is_ok());
        // An interrupted second dump yields nothing.
        let r = [res_msg(b"r0\0", &rinfo(2, [0; 5])), done()].concat();
        assert!(run_with(state_row, &[r]).is_ok());
        assert!(run_with(device_row, &[dev_msg(&observed(1, 0, b"r0\0"))]).is_err());
    }

    fn policy_opts() -> Vec<u8> {
        [
            attr(2, &0u32.to_ne_bytes()),
            attr(3, &[0]),
            attr(4, &0u32.to_ne_bytes()),
            attr(11, &1024i32.to_ne_bytes()),
            attr(12, &0u32.to_ne_bytes()),
            attr(13, &1i32.to_ne_bytes()),
        ]
        .concat()
    }

    fn policy_of(opts: &[u8]) -> io::Result<bool> {
        let attrs = [
            attr(CFG_CONTEXT, &attr(RESOURCE_NAME, b"r0\0")),
            attr(RESOURCE_OPTS, opts),
            attr(RESOURCE_INFO, &rinfo(2, [0; 5])),
            attr(RESOURCE_STATS, &attr(1, &[0; 8])),
        ]
        .concat();
        let m = nlmsg(FAM, NLM_F_MULTI, &row_body(&attrs));
        Ok(run_with(state_row, &[[m, done()].concat()])?[0].lab_policy)
    }

    #[test]
    fn lab_policy_readback() {
        let good = policy_opts();
        assert!(policy_of(&good).unwrap());
        // Unrelated known fields are optional and do not change the result.
        let extra = [
            attr(1, b"\0"),
            good.clone(),
            attr(5, &2u32.to_ne_bytes()),
            attr(16, &[0]),
        ]
        .concat();
        assert!(policy_of(&extra).unwrap());
        // Each of the six missing gives false.
        let parts: Vec<Vec<u8>> = good.chunks(8).map(<[u8]>::to_vec).collect();
        assert_eq!(parts.len(), 6);
        for skip in 0..6 {
            let opts: Vec<u8> = parts
                .iter()
                .enumerate()
                .filter(|(i, _)| *i != skip)
                .flat_map(|(_, p)| p.clone())
                .collect();
            assert!(!policy_of(&opts).unwrap(), "missing {skip}");
        }
        assert!(!policy_of(&[]).unwrap());
        // Different values give false.
        let set = |i: usize, value: &[u8]| {
            let mut p = parts.clone();
            p[i] = attr([2, 3, 4, 11, 12, 13][i], value);
            p.concat()
        };
        let right = set(2, &1u32.to_ne_bytes());
        assert!(!lab_policy_for(&good, 1).unwrap());
        assert!(lab_policy_for(&right, 1).unwrap());
        assert!(!policy_of(&right).unwrap());
        for (i, v) in [
            (0, 1u32.to_ne_bytes().to_vec()),    // on-no-data suspend-io
            (1, vec![1]),                        // auto-promote yes
            (2, 1u32.to_ne_bytes().to_vec()),    // node-id 1
            (3, 0i32.to_ne_bytes().to_vec()),    // quorum off
            (3, 1025i32.to_ne_bytes().to_vec()), // quorum all
            (3, 2i32.to_ne_bytes().to_vec()),    // numeric quorum
            (4, 1u32.to_ne_bytes().to_vec()),    // on-no-quorum suspend-io
            (5, 0i32.to_ne_bytes().to_vec()),
            (5, (-1i32).to_ne_bytes().to_vec()),
        ] {
            assert!(!policy_of(&set(i, &v)).unwrap(), "value {i} {v:?}");
        }
        // Malformed: bad widths, invalid boolean, duplicates, flagged
        // aliases (alone or beside a valid field), unknown kinds, framing.
        let bad = [
            set(0, &[0; 2]),
            set(1, &[2]),
            set(1, &0u32.to_ne_bytes()),
            set(1, &[]),
            set(2, &[0; 8]),
            set(3, &1024i64.to_ne_bytes()),
            set(3, &[0, 4]),
            set(5, &[1]),
            [good.clone(), attr(13, &1i32.to_ne_bytes())].concat(),
            [good.clone(), attr(2, &0u32.to_ne_bytes())].concat(),
            [good.clone(), attr(11 | 0x4000, &1024i32.to_ne_bytes())].concat(),
            [good.clone(), attr(3 | 0x4000, &[0])].concat(),
            [good.clone(), attr(5 | NESTED, &[])].concat(),
            [good.clone(), attr(17, &[0; 4])].concat(),
            [good.clone(), attr(0, &[0; 4])].concat(),
            [good.clone(), vec![9, 0]].concat(),
            [good.clone(), attr(1, b"\0"), attr(1, b"\0")].concat(),
        ];
        for (i, opts) in bad.iter().enumerate() {
            assert!(policy_of(opts).is_err(), "bad {i}");
        }
        let mut alias_only = parts.clone();
        alias_only[3] = attr(11 | 0x4000, &1024i32.to_ne_bytes());
        assert!(policy_of(&alias_only.concat()).is_err());
        // The names-only path keeps treating options as framing only.
        let attrs = [
            attr(CFG_CONTEXT, &attr(RESOURCE_NAME, b"r0\0")),
            attr(RESOURCE_OPTS, &[good, attr(17, &[0; 4])].concat()),
            attr(RESOURCE_INFO, &rinfo(2, [0; 5])),
            attr(RESOURCE_STATS, &attr(1, &[0; 8])),
        ]
        .concat();
        let m = nlmsg(FAM, NLM_F_MULTI, &row_body(&attrs));
        assert_eq!(run(&[[m, done()].concat()]).unwrap(), ["r0"]);
    }

    #[test]
    fn rejects_bad_device_rows() {
        let good = observed(100, 0, b"r0\0");
        let one = |m: Vec<u8>| run_with(device_row, &[[m, done()].concat()]);
        assert!(one(dev_msg(&good)).is_ok());
        let infos = [
            dinfo(7, 0, 1, b"\0", 0),
            dinfo(10, 0, 1, b"\0", 0),
            dinfo(0, 2, 1, b"\0", 0),
            dinfo(0, 0, 1, b"", 0),
            dinfo(0, 0, 1, b"/dev", 0),
            dinfo(0, 0, 1, b"/d\0v\0", 0),
            dinfo(0, 0, 1, &[[b'p'; 128].as_slice(), b"\0"].concat(), 0),
            [dinfo(0, 0, 1, b"\0", 0), attr(6, &[0])].concat(),
            [dinfo(0, 0, 1, b"\0", 0), attr(5, &[0])].concat(),
            dinfo(0, 0, 1, b"\0", 0)[..24].to_vec(), // missing path/open
            [
                attr(1 | 0x4000, &0u32.to_ne_bytes()),
                dinfo(0, 0, 1, b"\0", 0)[8..].to_vec(),
            ]
            .concat(),
        ];
        for info in infos {
            assert!(
                one(dev_msg(&Dev {
                    info,
                    ..observed(100, 0, b"r0\0")
                }))
                .is_err()
            );
        }
        assert!(one(dev_msg(&observed(MAX_MINOR + 1, 0, b"r0\0"))).is_err());
        assert!(one(dev_msg(&observed(1, MAX_VOLUME + 1, b"r0\0"))).is_err());
        assert!(one(dev_msg(&observed(1, 0, b"r 0\0"))).is_err());
        // Wrong command, missing/duplicate/unknown/flagged top-level attributes.
        let attrs = dev_attrs(&good);
        let mut wrong_cmd = dev_body(100, &attrs);
        wrong_cmd[0] = GET_RESOURCES;
        let ctx = attr(
            CFG_CONTEXT,
            &[
                attr(CTX_VOLUME, &0u32.to_ne_bytes()),
                attr(RESOURCE_NAME, b"r0\0"),
            ]
            .concat(),
        );
        let rest = &attrs[ctx.len()..];
        let shapes = [
            rest.to_vec(),
            [ctx.clone(), ctx.clone(), rest.to_vec()].concat(),
            [ctx.clone(), rest.to_vec(), attr(DEVICE_STATS, &[])].concat(),
            [ctx.clone(), rest.to_vec(), attr(21 | NESTED, &[])].concat(),
            [ctx.clone(), rest.to_vec(), attr(DISK_CONF, &[8, 0, 1, 0])].concat(),
            [
                ctx.clone(),
                rest.to_vec(),
                attr(DISK_CONF, &[]),
                attr(DISK_CONF, &[]),
            ]
            .concat(),
            [
                attr(CFG_CONTEXT, &attr(RESOURCE_NAME, b"r0\0")),
                rest.to_vec(),
            ]
            .concat(),
            [
                attr(
                    CFG_CONTEXT,
                    &[attr(CTX_VOLUME, &[0; 2]), attr(RESOURCE_NAME, b"r0\0")].concat(),
                ),
                rest.to_vec(),
            ]
            .concat(),
            [attr(CFG_CONTEXT | NESTED, &ctx[4..]), rest.to_vec()].concat(),
        ];
        assert!(one(nlmsg(FAM, NLM_F_MULTI, &wrong_cmd)).is_err());
        for a in shapes {
            assert!(one(nlmsg(FAM, NLM_F_MULTI, &dev_body(100, &a))).is_err());
        }
        let mut wrong_ret = dev_body(100, &attrs);
        wrong_ret[8..12].copy_from_slice(&0i32.to_ne_bytes());
        assert!(one(nlmsg(FAM, NLM_F_MULTI, &wrong_ret)).is_err());
    }
}
