//! Generic Netlink discovery for the two DRBD family names.
//!
//! Only the explicit lab resource dump sends a DRBD command. An advertised operation does not
//! establish DRBD ABI compatibility or authorize a state change. IDs can
//! change after a module reload. Never persist them or use a stale result.
//! A lookup by name can trigger the kernel's module autoload mechanism.
//!
//! Wire format follows Linux v6.18 include/uapi/linux/{netlink,genetlink}.h
//! and net/netlink/genetlink.c (ctrl_fill_info). Integers are native endian.

mod events;
mod profile;
mod resources;

pub use events::Refresh;
pub use resources::{
    BackingEvidence, ConnectionState, DeviceState, DiskState, Drbd934State, PeerConnection,
    PeerDevice, ReplicationState, ResourceState, Role,
};
pub use resources::{CopyPhase934, CopyPoint934, Lineage934, UuidClass};
#[cfg(target_os = "linux")]
pub use resources::{
    check_drbd_934_initial, dump_drbd_934_copy, dump_drbd_934_lineage,
    dump_drbd_934_resource_names, dump_drbd_934_state, dump_drbd_934_transfer,
};

use std::io::{self, ErrorKind};

const CONTROLLER: u16 = 16;
const NLMSG_ERROR: u16 = 2;
const GET_FAMILY: u8 = 3;
const NEW_FAMILY: u8 = 1;
const CTRL_VERSION: u8 = 2;
const NAME: u16 = 2;
const MAX_REPLY: usize = 65536;

/// Family names accepted by the DRBD discovery probe.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Name {
    /// Original DRBD interface.
    Drbd,
    /// Alternative interface, queried independently.
    Drbd2,
}

impl Name {
    fn wire(self) -> &'static [u8] {
        match self {
            Self::Drbd => b"drbd\0",
            Self::Drbd2 => b"drbd2\0",
        }
    }
}

/// One controller observation, with no implied choice between families.
#[derive(Debug, Eq, PartialEq)]
pub struct Family {
    /// Current dynamic family ID.
    pub id: u16,
    /// Family version as advertised by the module.
    pub version: u32,
    /// Family-specific header length, in bytes.
    pub header_size: u32,
    /// Largest attribute number advertised by the family.
    pub max_attr: u32,
    /// (command ID, capability flags), in controller order.
    pub operations: Vec<(u8, u32)>,
}

fn invalid() -> io::Error {
    ErrorKind::InvalidData.into()
}

fn word(bytes: &[u8]) -> io::Result<u32> {
    Ok(u32::from_ne_bytes(bytes.try_into().map_err(|_| invalid())?))
}

// One request per fresh, unsubscribed socket. Nothing else shares sequence 1.
fn request(name: &[u8], port: u32) -> Vec<u8> {
    let len = (24 + name.len()).next_multiple_of(4);
    let mut msg = vec![0; len];
    msg[0..4].copy_from_slice(&(len as u32).to_ne_bytes());
    msg[4..6].copy_from_slice(&CONTROLLER.to_ne_bytes());
    msg[6..8].copy_from_slice(&1u16.to_ne_bytes()); // NLM_F_REQUEST
    msg[8..12].copy_from_slice(&1u32.to_ne_bytes());
    msg[12..16].copy_from_slice(&port.to_ne_bytes());
    msg[16..18].copy_from_slice(&[GET_FAMILY, CTRL_VERSION]);
    msg[20..22].copy_from_slice(&((4 + name.len()) as u16).to_ne_bytes());
    msg[22..24].copy_from_slice(&NAME.to_ne_bytes());
    msg[24..24 + name.len()].copy_from_slice(name);
    msg
}

// Only unflagged native-endian attributes occur in this controller schema.
// Each iteration consumes at least four bytes of the bounded datagram.
fn attrs(mut data: &[u8], mut visit: impl FnMut(u16, &[u8]) -> io::Result<()>) -> io::Result<()> {
    while !data.is_empty() {
        let [a, b, c, d, ..] = *data else {
            return Err(invalid());
        };
        let len = usize::from(u16::from_ne_bytes([a, b]));
        let kind = u16::from_ne_bytes([c, d]);
        if kind & 0xc000 != 0 {
            return Err(invalid());
        }
        let value = data.get(4..len).ok_or_else(invalid)?;
        data = data.get(len.next_multiple_of(4)..).ok_or_else(invalid)?;
        visit(kind, value)?;
    }
    Ok(())
}

fn operations(data: &[u8]) -> io::Result<Vec<(u8, u32)>> {
    let mut commands = Vec::new();
    let mut seen = [false; 256];
    attrs(data, |_, op| {
        let (mut id, mut flags) = (None, None);
        attrs(op, |kind, value| {
            match kind {
                1 if id.is_none() => id = Some(u8::try_from(word(value)?).map_err(|_| invalid())?),
                2 if flags.is_none() => flags = Some(word(value)?),
                _ => return Err(invalid()),
            }
            Ok(())
        })?;
        let id = id.ok_or_else(invalid)?;
        if std::mem::replace(&mut seen[usize::from(id)], true) {
            return Err(invalid());
        }
        commands.push((id, flags.ok_or_else(invalid)?));
        Ok(())
    })?;
    Ok(commands)
}

#[cfg(test)]
fn decode(data: &[u8], sent: &[u8], name: &[u8]) -> io::Result<Option<Family>> {
    Ok(decode_group(data, sent, name, None)?.map(|(family, _)| family))
}

// The pinned DRBD profile advertises just one group. Resolve its
// runtime ID by exact name and reject additional or malformed entries.
fn group(data: &[u8], want: &[u8]) -> io::Result<u32> {
    let mut found = None;
    attrs(data, |ordinal, entry| {
        if ordinal != 1 || found.is_some() {
            return Err(invalid());
        }
        let mut named = false;
        attrs(entry, |kind, value| {
            match kind {
                1 if !named && value == want => named = true,
                2 if found.is_none() => found = Some(word(value)?),
                _ => return Err(invalid()),
            }
            Ok(())
        })?;
        if !named || found.is_none_or(|id| id == 0) {
            return Err(invalid());
        }
        Ok(())
    })?;
    found.ok_or_else(invalid)
}

// Same as `decode`; with `want`, also returns that exactly-once multicast group.
fn decode_group(
    data: &[u8],
    sent: &[u8],
    name: &[u8],
    want: Option<&[u8]>,
) -> io::Result<Option<(Family, Option<u32>)>> {
    let mut mcast = None;
    if !(20..=MAX_REPLY).contains(&data.len())
        || word(&data[..4])? as usize != data.len()
        || data[8..16] != sent[8..16]
        || data[6..8] != [0, 0]
    {
        return Err(invalid());
    }
    let kind = u16::from_ne_bytes([data[4], data[5]]);
    if kind == NLMSG_ERROR {
        // With NETLINK_CAP_ACK disabled an error echoes the entire request.
        let code = i32::from_ne_bytes(data[16..20].try_into().map_err(|_| invalid())?);
        if &data[20..] != sent || !(-4095..0).contains(&code) {
            return Err(invalid());
        }
        return if code == -2 {
            Ok(None)
        } else {
            Err(io::Error::from_raw_os_error(-code))
        };
    }
    if kind != CONTROLLER || data[16..20] != [NEW_FAMILY, CTRL_VERSION, 0, 0] {
        return Err(invalid());
    }
    let mut seen = [false; 8];
    let mut family = Family {
        id: 0,
        version: 0,
        header_size: 0,
        max_attr: 0,
        operations: Vec::new(),
    };
    attrs(&data[20..], |kind, value| {
        let present = seen.get_mut(usize::from(kind)).ok_or_else(invalid)?;
        if std::mem::replace(present, true) {
            return Err(invalid());
        }
        match kind {
            1 => family.id = u16::from_ne_bytes(value.try_into().map_err(|_| invalid())?),
            NAME if value == name => {}
            3 => family.version = word(value)?,
            4 => family.header_size = word(value)?,
            5 => family.max_attr = word(value)?,
            6 => family.operations = operations(value)?,
            7 => {
                if let Some(want) = want {
                    mcast = Some(group(value, want)?);
                }
            }
            _ => return Err(invalid()),
        }
        Ok(())
    })?;
    if !seen[1..=5].iter().all(|v| *v)
        || family.id < CONTROLLER
        || (family.id == CONTROLLER) != (name == b"nlctrl\0")
        || (want.is_some() && mcast.is_none())
    {
        return Err(invalid());
    }
    Ok(Some((family, mcast)))
}

/// Lab-only, read-only: subscribe to the 9.3.4 `events` group, take and
/// discard an initial snapshot, wait once (up to 5 s), then return a fresh,
/// complete snapshot with the invalidation reason. Event bytes are never
/// interpreted. Not atomic; authorizes nothing, including promotion.
#[cfg(target_os = "linux")]
pub fn watch_drbd_934_state() -> io::Result<(Drbd934State, Refresh)> {
    events::watch(&mut events::Live::default())
}

/// Lab-only, read-only two-phase variant of [`watch_drbd_934_state`] whose
/// single subscription spans the caller's guarded interval. `begin`
/// verifies the family and `events` group, subscribes once with a 1024-byte
/// receive buffer on this socket only, and drops a complete baseline
/// bracketed by the profile checks. `finish` consumes the watch, waits once
/// on that exact socket and returns four fresh dumps bracketed by the
/// original group checks. Event bytes are never interpreted; a wake is
/// never an acknowledgement. Not Clone, never resumed; authorizes nothing.
#[cfg(target_os = "linux")]
pub struct Drbd934TrialWatch(events::Trial<events::Live>);

#[cfg(target_os = "linux")]
impl Drbd934TrialWatch {
    /// Subscribe once and discard a complete, profile-checked baseline.
    pub fn begin() -> io::Result<Self> {
        events::Trial::begin(events::Live::starved()).map(Self)
    }

    /// Wait once, then refresh all four dumps against the original profile.
    pub fn finish(self) -> io::Result<(Drbd934State, Refresh)> {
        self.0.finish()
    }
}

/// Lab-only, read-only strict quiet window, separate from
/// [`Drbd934TrialWatch`]. `begin` uses a fresh normal-buffer socket (not
/// starved), pins the family and `events` group, subscribes exactly once
/// and drops a complete profile-checked baseline. `check` verifies the same
/// group and does one nonblocking receive: only EAGAIN passes. Any datagram,
/// ACK, empty or truncated read, overflow, interruption or other error
/// fails and latches permanently. `finish` is the last check and consumes
/// the window. No filtering, wait, retry or resubscription. An invalidation
/// guard only: never proof of historical exclusion, never an authorization.
#[cfg(target_os = "linux")]
pub struct Drbd934QuietWindow(events::QuietWindow<events::Live>);

#[cfg(target_os = "linux")]
impl Drbd934QuietWindow {
    /// Subscribe once and discard a complete, profile-checked baseline.
    pub fn begin() -> io::Result<Self> {
        events::QuietWindow::begin(events::Live::default()).map(Self)
    }

    /// Refuse queued data, loss or group drift and latch any failure.
    pub fn check(&mut self) -> io::Result<()> {
        self.0.check()
    }

    /// Perform one last nonblocking check and consume the subscription.
    pub fn finish(self) -> io::Result<()> {
        self.0.finish()
    }
}

/// Lab-only: full fresh resnapshot after an uncertain command outcome,
/// without waiting. Never issues or replays any command.
#[cfg(target_os = "linux")]
pub fn recover_drbd_934_state() -> io::Result<(Drbd934State, Refresh)> {
    events::recover(&mut events::Live::default())
}

// Fresh `drbd` ID and `events` group, both families matching the profile.
#[cfg(target_os = "linux")]
fn fresh_drbd_934_events() -> io::Result<(u16, u32)> {
    let drbd = query_group(Name::Drbd.wire(), Some(b"events\0"))?;
    let drbd2 = discover(Name::Drbd2)?;
    accept_934(drbd, drbd2.as_ref())
}

// Shared acceptance for every 9.3.4 lookup: exact `events` group, matching
// operation profile and absent `drbd2`. A correct op table never compensates
// for a missing group. Not atomic; a reload reusing both IDs is invisible.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn accept_934(
    drbd: Option<(Family, Option<u32>)>,
    drbd2: Option<&Family>,
) -> io::Result<(u16, u32)> {
    match drbd {
        Some((f, Some(group))) if profile::matches(Some(&f), drbd2) => Ok((f.id, group)),
        _ => Err(io::Error::new(
            ErrorKind::Unsupported,
            "unrecognized DRBD controller profile",
        )),
    }
}

// Every checkpoint compares the full (family, group) tuple.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn same_pin(expected: (u16, u32), fresh: (u16, u32)) -> io::Result<()> {
    if fresh != expected {
        return Err(io::Error::new(
            ErrorKind::Interrupted,
            "DRBD family or events group changed",
        ));
    }
    Ok(())
}

/// Compare both live controller reports with the observed DRBD 9.3.4 profile.
/// This checks advertised operations only. It cannot identify a module build,
/// validate payload layouts or authorize any DRBD request. No ID is retained.
#[cfg(target_os = "linux")]
pub fn check_drbd_934_profile() -> io::Result<()> {
    fresh_drbd_934_id().map(|_| ())
}

/// Fresh lookup of both families, required to match the 9.3.4 profile,
/// including exactly one usable `events` multicast group on `drbd`.
/// Returns the current `drbd` ID for immediate use only; never cache it.
#[cfg(target_os = "linux")]
pub fn fresh_drbd_934_id() -> io::Result<u16> {
    fresh_drbd_934_events().map(|(id, _)| id)
}

/// Look up one family. Only a matching controller ENOENT is absence.
/// All other errors, truncation and unexpected replies fail the query.
#[cfg(target_os = "linux")]
pub fn discover(name: Name) -> io::Result<Option<Family>> {
    query(name.wire())
}

#[cfg(target_os = "linux")]
fn query(name: &[u8]) -> io::Result<Option<Family>> {
    Ok(query_group(name, None)?.map(|(family, _)| family))
}

#[cfg(target_os = "linux")]
fn query_group(name: &[u8], want: Option<&[u8]>) -> io::Result<Option<(Family, Option<u32>)>> {
    use nix::sys::socket::{
        self, AddressFamily, MsgFlags, NetlinkAddr, SockFlag, SockProtocol, SockType, sockopt,
    };
    use nix::sys::time::{TimeVal, TimeValLike};
    use std::os::fd::AsRawFd;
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
    let timeout = TimeVal::seconds(3);
    socket::setsockopt(&sock, sockopt::ReceiveTimeout, &timeout)?;
    socket::setsockopt(&sock, sockopt::SendTimeout, &timeout)?;
    let sent = request(name, local.pid());
    if socket::sendto(fd, &sent, &kernel, MsgFlags::empty())? != sent.len() {
        return Err(invalid());
    }
    // An extra byte distinguishes an oversized/truncated datagram from a valid maximum.
    let mut buf = vec![0; MAX_REPLY + 1];
    let (n, sender) = socket::recvfrom::<NetlinkAddr>(fd, &mut buf)?;
    if !sender.is_some_and(|s| s.pid() == 0 && s.groups() == 0) {
        return Err(invalid());
    }
    decode_group(&buf[..n], &sent, name, want)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn attr(kind: u16, value: &[u8]) -> Vec<u8> {
        let mut bytes = Vec::from(((value.len() + 4) as u16).to_ne_bytes());
        bytes.extend(kind.to_ne_bytes());
        bytes.extend(value);
        bytes.resize(bytes.len().next_multiple_of(4), 0);
        bytes
    }

    fn reply(sent: &[u8], kind: u16, body: &[u8]) -> Vec<u8> {
        let mut msg = Vec::from(((16 + body.len()) as u32).to_ne_bytes());
        msg.extend(kind.to_ne_bytes());
        msg.extend([0, 0]);
        msg.extend(&sent[8..16]);
        msg.extend(body);
        msg
    }

    fn body(name: &[u8]) -> Vec<u8> {
        let mut msg = vec![NEW_FAMILY, CTRL_VERSION, 0, 0];
        msg.extend(attr(2, name));
        msg.extend(attr(1, &35u16.to_ne_bytes()));
        for (kind, n) in [(3, 2u32), (4, 8), (5, 47)] {
            msg.extend(attr(kind, &n.to_ne_bytes()));
        }
        msg
    }

    fn operation(id: u32) -> Vec<u8> {
        let mut op = attr(1, &id.to_ne_bytes());
        op.extend(attr(2, &10u32.to_ne_bytes()));
        op
    }

    // Matches the 9.3.4 profile in `profile.rs`.
    fn observed(id: u16) -> Family {
        let mut operations: Vec<(u8, u32)> = (5..=29)
            .chain(42..=47)
            .chain([49])
            .map(|c| (c, 11))
            .collect();
        operations.extend([30, 31, 32, 33, 38, 50].map(|c| (c, 4)));
        Family {
            id,
            version: 2,
            header_size: 8,
            max_attr: 0,
            operations,
        }
    }

    #[test]
    fn lookup_requires_events_group_despite_valid_ops() {
        assert_eq!(
            accept_934(Some((observed(30), Some(9))), None).unwrap(),
            (30, 9)
        );
        // Missing group (also how decode reports absent/renamed/malformed when
        // not already rejected there) fails even with a correct op table.
        let err = accept_934(Some((observed(30), None)), None).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Unsupported);
        assert!(accept_934(None, None).is_err());
        assert!(accept_934(Some((observed(30), Some(9))), Some(&observed(31))).is_err());
        let mut bad = observed(30);
        bad.operations.pop();
        assert!(accept_934(Some((bad, Some(9))), None).is_err());
    }

    #[test]
    fn pin_compares_family_and_group() {
        same_pin((30, 9), (30, 9)).unwrap();
        for drift in [(30, 10), (31, 9), (31, 10)] {
            let err = same_pin((30, 9), drift).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::Interrupted);
        }
    }

    #[test]
    fn both_names_with_exact_commands() {
        for name in [Name::Drbd, Name::Drbd2] {
            let name = name.wire();
            let sent = request(name, 123);
            assert_eq!(sent.len(), 32);
            assert_eq!(&sent[24..24 + name.len()], name);
            assert_eq!(&sent[16..20], &[3, 2, 0, 0]);
            let mut msg = body(name);
            msg.extend(attr(6, &attr(1, &operation(42))));
            let raw = reply(&sent, CONTROLLER, &msg);
            assert_eq!(
                decode(&raw, &sent, name).unwrap(),
                Some(Family {
                    id: 35,
                    version: 2,
                    header_size: 8,
                    max_attr: 47,
                    operations: vec![(42, 10)]
                })
            );
            for end in 0..raw.len() {
                assert!(decode(&raw[..end], &sent, name).is_err());
            }
            for i in [0, 4, 6, 8, 12, 16, 17, 18, 22, 23, 24] {
                let mut bad = raw.clone();
                bad[i] ^= 1;
                assert!(decode(&bad, &sent, name).is_err());
            }
        }
    }

    #[test]
    fn invalid_identity_framing_and_commands() {
        let name = Name::Drbd.wire();
        let sent = request(name, 42);
        let invalid_body =
            |msg: &[u8]| assert!(decode(&reply(&sent, CONTROLLER, msg), &sent, name).is_err());
        invalid_body(&body(Name::Drbd2.wire()));
        invalid_body(&body(name)[..body(name).len() - 8]);
        let mut duplicate = attr(1, &operation(5));
        duplicate.extend(attr(2, &operation(5)));
        for extra in [
            vec![1],
            vec![0; 4],
            vec![255; 4],
            attr(2, name),
            attr(1, &36u16.to_ne_bytes()),
            attr(6, &duplicate),
            attr(6, &attr(1, &operation(256))),
            attr(6, &attr(1, &attr(1, &[1]))),
            attr(6, &attr(1, &attr(1, &12u32.to_ne_bytes()))),
            attr(6, &attr(1, &[operation(5), operation(6)].concat())),
            attr(6, &[0; 4]),
            attr(0x8006, &[]),
        ] {
            let mut msg = body(name);
            msg.extend(extra);
            invalid_body(&msg);
        }
    }

    #[test]
    fn only_matching_enoent_means_absent() {
        let name = Name::Drbd.wire();
        let sent = request(name, 9);
        let error = |code: i32| {
            reply(
                &sent,
                NLMSG_ERROR,
                &[&code.to_ne_bytes()[..], &sent].concat(),
            )
        };
        assert_eq!(decode(&error(-2), &sent, name).unwrap(), None);
        for code in [0, 2, -1, -105, i32::MIN] {
            assert!(decode(&error(code), &sent, name).is_err());
        }
        let mut mismatch = error(-2);
        mismatch[44] ^= 1;
        assert!(decode(&mismatch, &sent, name).is_err());
    }

    fn mcast(name: &[u8], id: &[u8]) -> Vec<u8> {
        [attr(1, name), attr(2, id)].concat()
    }

    #[test]
    fn exact_events_group_only_when_watching() {
        let name = Name::Drbd.wire();
        let sent = request(name, 7);
        let with = |groups: &[Vec<u8>]| {
            let mut list = Vec::new();
            for (i, g) in groups.iter().enumerate() {
                list.extend(attr(i as u16 + 1, g));
            }
            let mut msg = body(name);
            msg.extend(attr(7, &list));
            reply(&sent, CONTROLLER, &msg)
        };
        let events = mcast(b"events\0", &9u32.to_ne_bytes());
        let other = mcast(b"notify\0", &4u32.to_ne_bytes());
        let raw = with(std::slice::from_ref(&events));
        let (family, group) = decode_group(&raw, &sent, name, Some(b"events\0"))
            .unwrap()
            .unwrap();
        assert_eq!((family.id, group), (35, Some(9)));
        // Plain discovery ignores groups, preserving existing behavior.
        assert_eq!(decode(&raw, &sent, name).unwrap().unwrap().id, 35);
        assert_eq!(
            decode(&reply(&sent, CONTROLLER, &body(name)), &sent, name)
                .unwrap()
                .unwrap()
                .id,
            35
        );
        for bad in [
            with(std::slice::from_ref(&other)),
            with(&[events.clone(), other.clone()]),
            with(&[events.clone(), events.clone()]),
            with(&[mcast(b"events\0", &0u32.to_ne_bytes())]),
            with(&[mcast(b"events\0", &9u16.to_ne_bytes())]),
            with(&[mcast(b"events\0", &9u64.to_ne_bytes())]),
            with(&[mcast(b"events", &9u32.to_ne_bytes())]),
            with(&[attr(1, b"events\0")]),
            with(&[[events.clone(), attr(3, &[0; 4])].concat()]),
            reply(&sent, CONTROLLER, &body(name)),
        ] {
            assert!(decode_group(&bad, &sent, name, Some(b"events\0")).is_err());
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn controller_reports_its_own_get_family() {
        let controller = query(b"nlctrl\0").unwrap().unwrap();
        assert_eq!(controller.id, CONTROLLER);
        assert!(
            controller
                .operations
                .iter()
                .any(|&(id, _)| id == GET_FAMILY)
        );
    }
}
