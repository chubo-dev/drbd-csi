//! Portable sequence, wire encoding and reply checks for `drbd_diskless`.

use drbd_csi::genl::{
    BackingEvidence, ConnectionState, DeviceState, DiskState, Drbd934State, PeerConnection,
    PeerDevice, ReplicationState, ResourceOp, ResourceRequest, ResourceState, Role,
    check_resource_reply,
};
use drbd_csi_core::NodeId;
use std::io::{self, ErrorKind};

pub const MAX_REPLY: usize = 65536;
const MINOR: u32 = 100;
const PEER: u32 = 1;
const NO_ERROR: i32 = 101;
const SS_SUCCESS: i32 = 1;

/// The six DRBD commands, in their only permitted order.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Cmd {
    NewResource = 7,
    NewMinor = 5,
    NewPeer = 44,
    DelPeer = 46,
    DelMinor = 6,
    DelResource = 8,
    /// Loopback path on peer 1; used only by `guest_inventory`, never in
    /// `SEQUENCE`.
    #[allow(dead_code)]
    NewPath = 45,
    /// Removes that path; used only by `guest_inventory`.
    #[allow(dead_code)]
    DelPath = 47,
    /// Connect peer 1 over the loopback path; used only by
    /// `guest_inventory`. Same context as `DelPeer`, no other attributes.
    #[allow(dead_code)]
    Connect = 10,
    /// Ordinary Disconnect of peer 1; used only by `guest_inventory`.
    #[allow(dead_code)]
    Disconnect = 11,
}

impl Cmd {
    /// The only accepted reply code: `SS_SUCCESS` (1) for Connect,
    /// `NO_ERROR` (101) for every other admin command. Never
    /// `SS_NOTHING_TO_DO`.
    fn success(self) -> i32 {
        match self {
            Cmd::Connect => SS_SUCCESS,
            _ => NO_ERROR,
        }
    }
}

/// 16-byte Linux `sockaddr_in`: native AF_INET, port 7788 big endian, the
/// address octets and eight zero bytes. Fixed lab loopback only.
fn loopback_sockaddr(last: u8) -> [u8; 16] {
    let mut s = [0u8; 16];
    s[0..2].copy_from_slice(&2u16.to_ne_bytes());
    s[2..4].copy_from_slice(&7788u16.to_be_bytes());
    s[4..8].copy_from_slice(&[127, 0, 0, last]);
    s
}

pub const SEQUENCE: [Cmd; 6] = [
    Cmd::NewResource,
    Cmd::NewMinor,
    Cmd::NewPeer,
    Cmd::DelPeer,
    Cmd::DelMinor,
    Cmd::DelResource,
];

/// Guest effects and observations. Every method is a fresh observation.
pub trait Guest {
    /// Held proof of the once-marker created by `claim`; kept alive by
    /// `run` until it returns.
    type Claim;
    fn identity(&mut self, host: &str) -> io::Result<()>;
    fn profile(&mut self) -> io::Result<()>;
    fn state(&mut self) -> io::Result<Drbd934State>;
    fn minor_absent(&mut self) -> io::Result<()>;
    fn claim(&mut self) -> io::Result<Self::Claim>;
    /// Fresh check that the held claim is still the marker at its path.
    /// A lab single-writer point check, not fencing or authorization.
    fn check_claim(&mut self, claim: &Self::Claim) -> io::Result<()>;
    fn send(&mut self, cmd: Cmd, host: &str) -> io::Result<()>;
    fn recover(&mut self) -> io::Result<Drbd934State>;
}

fn refuse(what: impl Into<String>) -> io::Error {
    io::Error::new(ErrorKind::PermissionDenied, what.into())
}

/// Exact ASCII `csi` followed by 1..=16 digits.
pub fn valid_host(host: &str) -> bool {
    host.strip_prefix("csi")
        .is_some_and(|d| (1..=16).contains(&d.len()) && d.bytes().all(|b| b.is_ascii_digit()))
}

/// Exact expected state after `done` commands of `SEQUENCE`.
pub fn expected(done: usize, host: &str) -> Drbd934State {
    let resource = ResourceState {
        name: host.into(),
        role: Role::Secondary,
        suspended: false,
        suspended_no_data: false,
        suspended_fencing: false,
        suspended_quorum: false,
        fail_io: false,
        // Required at every resource-bearing stage, so policy drift stops
        // the next effect. A readback; it does not prove quorum behavior.
        lab_policy: true,
        lab_policy_node1: false,
    };
    let device = DeviceState {
        resource: host.into(),
        volume: 0,
        minor: MINOR,
        disk: DiskState::Diskless,
        intentional_diskless: false,
        // With majority and minimum redundancy one, neither the diskless
        // minor alone nor a pathless peer supplies a data replica.
        quorum: false,
        open: false,
        // A diskless minor must carry no disk_conf and an empty path; any
        // backing observation halts before the next effect.
        backing: BackingEvidence::NoBacking,
    };
    let connection = PeerConnection {
        resource: host.into(),
        peer_node_id: PEER,
        state: ConnectionState::StandAlone,
        peer_role: None,
        standalone_profile: true,
        loopback_profile: false,
        pair_left_profile: false,
        pair_right_profile: false,
    };
    let peer_device = PeerDevice {
        resource: host.into(),
        peer_node_id: PEER,
        volume: 0,
        minor: MINOR,
        replication: ReplicationState::Off,
        peer_disk: None,
        resync_susp_user: false,
        resync_susp_peer: false,
        resync_susp_dependency: false,
        peer_intentional_diskless: false,
        resync_susp_max_parallel: false,
    };
    let (resources, devices, connections, peer_devices) = match done {
        1 | 5 => (vec![resource], vec![], vec![], vec![]),
        2 | 4 => (vec![resource], vec![device], vec![], vec![]),
        3 => (
            vec![resource],
            vec![device],
            vec![connection],
            vec![peer_device],
        ),
        _ => (vec![], vec![], vec![], vec![]),
    };
    Drbd934State {
        resources,
        devices,
        connections,
        peer_devices,
    }
}

fn check_state(g: &mut impl Guest, done: usize, host: &str) -> io::Result<()> {
    if g.state()? != expected(done, host) {
        return Err(refuse(format!("unexpected DRBD state at stage {done}")));
    }
    Ok(())
}

fn preflight(g: &mut impl Guest, done: usize, host: &str) -> io::Result<()> {
    g.identity(host)?;
    g.profile()?;
    check_state(g, done, host)?;
    if done == 0 {
        g.minor_absent()?;
    }
    Ok(())
}

/// The whole guarded lifecycle. Stops at the first deviation.
pub fn run(g: &mut impl Guest, host: &str) -> io::Result<()> {
    if !valid_host(host) {
        return Err(refuse("HOST must be csi followed by 1..16 digits"));
    }
    preflight(g, 0, host)?;
    // Held until `run` returns.
    let claim = g.claim()?;
    for (i, &cmd) in SEQUENCE.iter().enumerate() {
        preflight(g, i, host)?;
        // Immediately before the effect: same guest, same marker.
        held(g, &claim, host)?;
        if let Err(e) = g.send(cmd, host) {
            // Outcome unknown: at most one read-only snapshot, then stop.
            let recovered = recovery(g, &claim, i, host);
            return Err(io::Error::new(
                e.kind(),
                format!("{cmd:?} uncertain ({e}); recovered state {recovered}"),
            ));
        }
        check_state(g, i + 1, host)?;
        // The post-state is accepted only for the same guest and marker.
        held(g, &claim, host)?;
    }
    drop(claim);
    Ok(())
}

/// Guest identity, then the held claim. Errors are returned unchanged.
fn held<G: Guest>(g: &mut G, claim: &G::Claim, host: &str) -> io::Result<()> {
    g.identity(host)?;
    g.check_claim(claim)
}

/// Classify an uncertain exchange. Both guards run before the single
/// `recover` (none if they fail) and again before its snapshot is
/// attributed; any guard failure reports `unavailable`.
fn recovery<G: Guest>(g: &mut G, claim: &G::Claim, i: usize, host: &str) -> &'static str {
    if held(g, claim, host).is_err() {
        return "unavailable";
    }
    let snapshot = g.recover();
    if held(g, claim, host).is_err() {
        return "unavailable";
    }
    match snapshot {
        Ok(s) if s == expected(i + 1, host) => "matches next snapshot",
        Ok(s) if s == expected(i, host) => "matches prior snapshot",
        Ok(_) => "unexpected",
        Err(_) => "unavailable",
    }
}

fn attr(kind: u16, value: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::from(((value.len() + 4) as u16).to_ne_bytes());
    bytes.extend(kind.to_ne_bytes());
    bytes.extend(value);
    bytes.resize(bytes.len().next_multiple_of(4), 0);
    bytes
}

/// Local side of a fixed, disconnected lab pair.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[allow(dead_code)]
pub enum Side {
    Left,
    Right,
}

impl Side {
    pub fn local(self) -> u32 {
        u32::from(self == Self::Right)
    }
    pub fn peer(self) -> u32 {
        1 - self.local()
    }
}

/// Check inputs before family lookup. Only the socket IDs remain to be supplied.
pub fn prepare(
    cmd: Cmd,
    host: &str,
    side: Option<Side>,
) -> io::Result<impl FnOnce(u16, u32) -> Vec<u8> + '_> {
    if !valid_host(host) {
        return Err(refuse("invalid lab resource name"));
    }
    let resource = match cmd {
        Cmd::NewResource => {
            let node = u8::try_from(side.map_or(0, Side::local))
                .ok()
                .and_then(NodeId::new)
                .ok_or_else(|| refuse("invalid lab node"))?;
            Some(ResourceRequest::new_resource(host, node)?)
        }
        Cmd::DelResource => Some(ResourceRequest::del_resource(host)?),
        _ => None,
    };
    Ok(move |family, port| match resource {
        Some(r) => r.encode(family, port),
        None => encode_other(cmd, family, port, host, side),
    })
}

#[cfg(test)]
pub fn request_for(cmd: Cmd, family: u16, port: u32, host: &str, side: Option<Side>) -> Vec<u8> {
    prepare(cmd, host, side).unwrap()(family, port)
}

fn encode_other(cmd: Cmd, family: u16, port: u32, host: &str, side: Option<Side>) -> Vec<u8> {
    let local = side.map_or(0, Side::local);
    let peer = side.map_or(PEER, Side::peer);
    let minor_cmd = matches!(cmd, Cmd::NewMinor | Cmd::DelMinor);
    let path_cmd = matches!(cmd, Cmd::NewPath | Cmd::DelPath);
    let peer_cmd = path_cmd
        || matches!(
            cmd,
            Cmd::NewPeer | Cmd::DelPeer | Cmd::Connect | Cmd::Disconnect
        );
    let mut ctx = attr(2, &[host.as_bytes(), &[0]].concat());
    if minor_cmd {
        ctx.extend(attr(1, &0u32.to_ne_bytes()));
    }
    if peer_cmd {
        ctx.extend(attr(6, &peer.to_ne_bytes()));
    }
    let mut body = attr(0x8002, &ctx);
    if cmd == Cmd::NewPeer {
        // net_conf: protocol C, two primaries disabled, fixed peer name.
        let net = [
            attr(6, &3u32.to_ne_bytes()),
            attr(24, &[0]),
            attr(
                31,
                if peer == 1 {
                    b"probepeer1\0"
                } else {
                    b"probepeer0\0"
                },
            ),
        ]
        .concat();
        body.extend(attr(0x8005, &net));
    }
    if path_cmd {
        let endpoint = |node: u32| {
            let mut addr = loopback_sockaddr(1 + node as u8);
            if side.is_some() {
                addr[4..8].copy_from_slice(&[10, 99, 0, 11 + node as u8]);
            }
            addr
        };
        let path = [attr(1, &endpoint(local)), attr(2, &endpoint(peer))].concat();
        body.extend(attr(0x801c, &path));
    }
    let len = 28 + body.len();
    let mut msg = Vec::with_capacity(len);
    msg.extend((len as u32).to_ne_bytes());
    msg.extend(family.to_ne_bytes());
    msg.extend(1u16.to_ne_bytes());
    msg.extend(1u32.to_ne_bytes());
    msg.extend(port.to_ne_bytes());
    msg.extend([cmd as u8, 2, 0, 0]);
    msg.extend((if minor_cmd { MINOR } else { u32::MAX }).to_ne_bytes());
    msg.extend(0u32.to_ne_bytes());
    msg.extend(body);
    msg
}

/// Accept only the family's own reply to `cmd` echoing the request header
/// with the command's single success code (see `Cmd::success`).
/// `NewResource` and `DelResource` use `genl::check_resource_reply`.
pub fn check_reply(cmd: Cmd, data: &[u8], sent: &[u8], family: u16) -> io::Result<()> {
    match cmd {
        Cmd::NewResource => {
            return check_resource_reply(ResourceOp::NewResource, data, sent, family);
        }
        Cmd::DelResource => {
            return check_resource_reply(ResourceOp::DelResource, data, sent, family);
        }
        _ => {}
    }
    let code = drbd_csi::genl::admin_reply_code(cmd as u8, data, sent, family)?;
    if code != cmd.success() {
        return Err(io::Error::other(format!("DRBD {cmd:?} returned {code}")));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOST: &str = "csi42";

    fn request(cmd: Cmd, family: u16, port: u32, host: &str) -> Vec<u8> {
        request_for(cmd, family, port, host, None)
    }

    #[test]
    fn request_refuses_invalid_name_for_every_command() {
        let all = [
            SEQUENCE.as_slice(),
            &[Cmd::NewPath, Cmd::DelPath, Cmd::Connect, Cmd::Disconnect],
        ]
        .concat();
        for cmd in all {
            for side in [None, Some(Side::Left), Some(Side::Right)] {
                assert!(prepare(cmd, "csi4\0", side).is_err());
                assert!(prepare(cmd, "", side).is_err());
            }
        }
    }

    #[derive(Default)]
    struct Fake {
        done: usize,
        calls: Vec<String>,
        lose: Option<usize>,
        lost_applies: bool,
        bad_after: Option<usize>,
        initial: Option<Drbd934State>,
        claimed: bool,
        claim_fails: bool,
        minor_present: bool,
        at_stage3: Option<fn(&mut Drbd934State)>,
        policy_off_at: Option<usize>,
        policy_off_after_reads: Option<usize>,
        /// (stage, reads before it applies, observed backing)
        backing_at: Option<(usize, usize, BackingEvidence)>,
        reads: (usize, usize),
        /// Fail the identity call with this zero-based index.
        identity_fails_at: Option<usize>,
        identities: usize,
        /// Fail the check_claim call with this zero-based index.
        check_fails_at: Option<usize>,
        checks: usize,
        /// Token of the current marker; replaced to simulate swap.
        marker: u32,
    }

    impl Guest for Fake {
        type Claim = u32;
        fn identity(&mut self, _: &str) -> io::Result<()> {
            self.calls.push("identity".into());
            let n = self.identities;
            self.identities += 1;
            if self.identity_fails_at == Some(n) {
                return Err(io::Error::new(ErrorKind::NotFound, "other guest"));
            }
            Ok(())
        }
        fn check_claim(&mut self, claim: &u32) -> io::Result<()> {
            self.calls.push("check".into());
            let n = self.checks;
            self.checks += 1;
            if self.check_fails_at == Some(n) {
                // A replaced marker: a new token at the same path.
                self.marker += 1;
            }
            if *claim != self.marker {
                return Err(io::Error::new(ErrorKind::InvalidData, "marker replaced"));
            }
            Ok(())
        }
        fn profile(&mut self) -> io::Result<()> {
            self.calls.push("profile".into());
            Ok(())
        }
        fn state(&mut self) -> io::Result<Drbd934State> {
            self.calls.push("state".into());
            if self.done == 0
                && let Some(s) = &self.initial
            {
                return Ok(s.clone());
            }
            if self.bad_after == Some(self.done) {
                return Ok(expected(1, "csi1"));
            }
            let mut s = expected(self.done, HOST);
            if self.done == 3
                && let Some(m) = self.at_stage3
            {
                m(&mut s);
            }
            // (stage, reads at that stage before this one)
            if self.reads.0 != self.done {
                self.reads = (self.done, 0);
            }
            let prior = self.reads.1;
            self.reads.1 += 1;
            if self.policy_off_at == Some(self.done)
                && prior >= self.policy_off_after_reads.unwrap_or(0)
            {
                for r in &mut s.resources {
                    r.lab_policy = false;
                }
            }
            if let Some((stage, after, backing)) = self.backing_at
                && stage == self.done
                && prior >= after
            {
                for d in &mut s.devices {
                    d.backing = backing;
                }
            }
            Ok(s)
        }
        fn minor_absent(&mut self) -> io::Result<()> {
            self.calls.push("absent".into());
            if self.minor_present {
                return Err(ErrorKind::AlreadyExists.into());
            }
            Ok(())
        }
        fn claim(&mut self) -> io::Result<u32> {
            self.calls.push("claim".into());
            if self.claim_fails || std::mem::replace(&mut self.claimed, true) {
                return Err(ErrorKind::AlreadyExists.into());
            }
            Ok(self.marker)
        }
        fn send(&mut self, cmd: Cmd, _: &str) -> io::Result<()> {
            self.calls.push(format!("send {}", cmd as u8));
            if self.lose == Some(self.done) {
                if self.lost_applies {
                    self.done += 1;
                }
                return Err(ErrorKind::TimedOut.into());
            }
            self.done += 1;
            Ok(())
        }
        fn recover(&mut self) -> io::Result<Drbd934State> {
            self.calls.push("recover".into());
            Ok(expected(self.done, HOST))
        }
    }

    fn sends(f: &Fake) -> Vec<&str> {
        f.calls
            .iter()
            .filter(|c| c.starts_with("send") || *c == "recover" || *c == "claim")
            .map(String::as_str)
            .collect()
    }

    #[test]
    fn host_names() {
        for ok in ["csi0", "csi1234567890123456"] {
            assert!(valid_host(ok));
        }
        for bad in [
            "csi",
            "csi12345678901234567",
            "CSI1",
            "csi1a",
            "xcsi1",
            "csi١",
            " csi1",
        ] {
            assert!(!valid_host(bad));
        }
    }

    #[test]
    fn full_sequence_checks_before_and_after_each_effect() {
        let mut f = Fake::default();
        run(&mut f, HOST).unwrap();
        assert_eq!(f.done, 6);
        assert_eq!(
            sends(&f),
            [
                "claim", "send 7", "send 5", "send 44", "send 46", "send 6", "send 8"
            ]
        );
        // Each send is preceded by identity, profile and state, then
        // immediately by identity and the held claim; each post-state is
        // followed by identity and the held claim.
        for (i, c) in f.calls.iter().enumerate() {
            if c.starts_with("send") {
                let before = &f.calls[..i];
                let p = before.iter().rposition(|c| c == "profile").unwrap();
                assert_eq!(&before[p - 1..p + 2], ["identity", "profile", "state"]);
                assert_eq!(&before[i - 2..], ["identity", "check"]);
                assert_eq!(&f.calls[i + 1..i + 4], ["state", "identity", "check"]);
            }
        }
        assert_eq!(f.calls.last().unwrap(), "check");
        assert_eq!(f.checks, 12);
        // Running again on the same guest is refused by the marker.
        f.done = 0;
        assert!(run(&mut f, HOST).is_err());
    }

    #[test]
    fn lost_reply_recovers_once_and_stops() {
        for step in 0..6 {
            for applies in [false, true] {
                let mut f = Fake {
                    lose: Some(step),
                    lost_applies: applies,
                    ..Fake::default()
                };
                let err = run(&mut f, HOST).unwrap_err();
                let want = if applies {
                    "matches next snapshot"
                } else {
                    "matches prior snapshot"
                };
                assert!(err.to_string().ends_with(&format!("state {want}")));
                assert_eq!(err.kind(), ErrorKind::TimedOut);
                let s = sends(&f);
                assert_eq!(s.len(), step + 3);
                assert_eq!(s.last(), Some(&"recover"));
                let n = f.calls.len();
                assert_eq!(
                    &f.calls[n - 5..],
                    ["identity", "check", "recover", "identity", "check"]
                );
                assert!(f.calls[n - 6].starts_with("send"));
            }
        }
    }

    /// Fault every identity and every claim check of a full run in turn.
    /// The failing guard's error is returned unchanged and nothing is sent
    /// or recovered after it.
    #[test]
    fn guard_fault_at_every_stage_stops_before_next_effect() {
        for (identity, kind) in [(true, ErrorKind::NotFound), (false, ErrorKind::InvalidData)] {
            let total = if identity { 1 + 6 * 3 } else { 12 };
            for n in 0..total {
                let mut f = Fake::default();
                if identity {
                    f.identity_fails_at = Some(n);
                } else {
                    f.check_fails_at = Some(n);
                }
                let err = run(&mut f, HOST).unwrap_err();
                assert_eq!(err.kind(), kind, "{identity} {n}");
                let name = if identity { "identity" } else { "check" };
                assert_eq!(f.calls.last().unwrap(), name, "{identity} {n}");
                assert!(!f.calls.iter().any(|c| c == "recover"));
                // Sends happen only before the failed guard.
                let sent = f.calls.iter().filter(|c| c.starts_with("send")).count();
                assert_eq!(sent, f.done, "{identity} {n}");
            }
            // One past the last guard: the run completes.
            let mut f = Fake::default();
            if identity {
                f.identity_fails_at = Some(total);
            } else {
                f.check_fails_at = Some(total);
            }
            run(&mut f, HOST).unwrap();
        }
    }

    /// Fault each of the four recovery guards (identity and claim, before
    /// and after the snapshot). The original timeout kind is preserved and
    /// the state is reported unavailable; no recovery dump follows a guard
    /// that failed before it, and no send follows at all.
    #[test]
    fn recovery_guard_faults_report_unavailable() {
        for step in 0..6 {
            // Identity calls: 1 initial, then 3 per stage (preflight,
            // pre-send, post-state); checks: 2 per stage. The first
            // recovery guards follow the uncertain send's preflight and
            // pre-send guards.
            let id0 = 3 + 3 * step;
            let ck0 = 2 * step + 1;
            let cases = [
                (Some(id0), None, vec!["identity"]),
                (None, Some(ck0), vec!["identity", "check"]),
                (
                    Some(id0 + 1),
                    None,
                    vec!["identity", "check", "recover", "identity"],
                ),
                (
                    None,
                    Some(ck0 + 1),
                    vec!["identity", "check", "recover", "identity", "check"],
                ),
            ];
            for (ia, ca, tail) in cases {
                let mut f = Fake {
                    lose: Some(step),
                    lost_applies: true,
                    identity_fails_at: ia,
                    check_fails_at: ca,
                    ..Fake::default()
                };
                let err = run(&mut f, HOST).unwrap_err();
                assert_eq!(err.kind(), ErrorKind::TimedOut);
                assert!(err.to_string().ends_with("state unavailable"));
                let n = f.calls.len();
                assert_eq!(&f.calls[n - tail.len()..], tail.as_slice());
                assert!(f.calls[n - tail.len() - 1].starts_with("send"));
                assert_eq!(
                    f.calls.iter().filter(|c| c.starts_with("send")).count(),
                    step + 1
                );
                let recovers = f.calls.iter().filter(|c| *c == "recover").count();
                assert_eq!(recovers, usize::from(tail.contains(&"recover")));
            }
        }
    }

    #[test]
    fn preexisting_objects_stop_before_claim() {
        let mut r = expected(1, HOST);
        r.resources[0].role = Role::Primary;
        let mut other = expected(0, HOST);
        other.resources.push(ResourceState {
            name: "csi7".into(),
            ..expected(1, HOST).resources[0].clone()
        });
        for initial in [
            expected(1, HOST),
            expected(2, HOST),
            expected(3, HOST),
            r,
            other,
        ] {
            let mut f = Fake {
                initial: Some(initial),
                ..Fake::default()
            };
            assert!(run(&mut f, HOST).is_err());
            assert!(sends(&f).is_empty());
        }
        let mut f = Fake {
            minor_present: true,
            ..Fake::default()
        };
        assert!(run(&mut f, HOST).is_err());
        assert!(sends(&f).is_empty());
        let mut f = Fake {
            claim_fails: true,
            ..Fake::default()
        };
        assert!(run(&mut f, HOST).is_err());
        assert_eq!(sends(&f), ["claim"]);
        let mut f = Fake::default();
        assert!(run(&mut f, "node1").is_err());
        assert!(f.calls.is_empty());
    }

    #[test]
    fn unexpected_state_after_effect_stops() {
        for after in 1..=6 {
            let mut f = Fake {
                bad_after: Some(after),
                ..Fake::default()
            };
            assert!(run(&mut f, HOST).is_err());
            assert_eq!(f.done, after);
            assert!(!f.calls.contains(&"recover".to_string()));
        }
    }

    #[test]
    fn expected_device_shape() {
        let s = expected(2, HOST);
        let d = &s.devices[0];
        assert_eq!((d.volume, d.minor, d.disk), (0, 100, DiskState::Diskless));
        assert!(!d.quorum && !d.open && !d.intentional_diskless);
        assert_eq!(s.resources[0].role, Role::Secondary);
        assert!(s.connections.is_empty() && s.peer_devices.is_empty());
        assert_eq!(expected(6, HOST), expected(0, HOST));
        assert_eq!(expected(5, HOST), expected(1, HOST));
        assert_eq!(expected(4, HOST), expected(2, HOST));
        let p = expected(3, HOST);
        assert_eq!(
            (p.resources.clone(), p.devices.clone()),
            (s.resources, s.devices)
        );
        let c = &p.connections[0];
        assert_eq!(p.connections.len(), 1);
        assert_eq!(
            (c.peer_node_id, c.state, c.peer_role),
            (1, ConnectionState::StandAlone, None)
        );
        assert!(c.standalone_profile && c.resource == HOST);
        let d = &p.peer_devices[0];
        assert_eq!(p.peer_devices.len(), 1);
        assert_eq!(
            (
                d.peer_node_id,
                d.minor,
                d.volume,
                d.replication,
                d.peer_disk
            ),
            (1, 100, 0, ReplicationState::Off, None)
        );
        assert!(
            !d.resync_susp_user
                && !d.resync_susp_peer
                && !d.resync_susp_dependency
                && !d.peer_intentional_diskless
                && !d.resync_susp_max_parallel
        );
    }

    #[test]
    fn peer_stage_mismatch_refuses_deletion() {
        let cases: [fn(&mut Drbd934State); 9] = [
            |s| s.connections[0].peer_node_id = 2,
            |s| s.connections[0].standalone_profile = false,
            |s| s.connections[0].state = ConnectionState::Connecting,
            |s| s.connections[0].peer_role = Some(Role::Secondary),
            |s| s.connections.clear(),
            |s| s.peer_devices.clear(),
            |s| {
                let extra = s.connections[0].clone();
                s.connections.push(PeerConnection {
                    peer_node_id: 2,
                    ..extra
                });
            },
            |s| s.peer_devices[0].replication = ReplicationState::Established,
            |s| s.devices.clear(),
        ];
        for (i, m) in cases.into_iter().enumerate() {
            let mut f = Fake {
                at_stage3: Some(m),
                ..Fake::default()
            };
            assert!(run(&mut f, HOST).is_err(), "case {i}");
            assert_eq!(f.done, 3, "case {i}");
            assert_eq!(sends(&f).last(), Some(&"send 44"), "case {i}");
            assert!(!f.calls.iter().any(|c| c == "recover"), "case {i}");
        }
    }

    #[test]
    fn encodes_peer_commands() {
        let m = request(Cmd::NewPeer, 30, 77, HOST);
        let mut want = Vec::new();
        want.extend(ne32(88));
        want.extend(30u16.to_ne_bytes());
        want.extend(1u16.to_ne_bytes());
        want.extend(ne32(1));
        want.extend(ne32(77));
        want.extend([44, 2, 0, 0]);
        want.extend(ne32(u32::MAX));
        want.extend(ne32(0));
        // context: 4 + 12 + 8
        want.extend(24u16.to_ne_bytes());
        want.extend(0x8002u16.to_ne_bytes());
        want.extend(10u16.to_ne_bytes());
        want.extend(2u16.to_ne_bytes());
        want.extend(b"csi42\0\0\0");
        want.extend(8u16.to_ne_bytes());
        want.extend(6u16.to_ne_bytes());
        want.extend(ne32(1));
        // net_conf: 4 + 8 + 8 + 16
        want.extend(36u16.to_ne_bytes());
        want.extend(0x8005u16.to_ne_bytes());
        want.extend(8u16.to_ne_bytes());
        want.extend(6u16.to_ne_bytes());
        want.extend(ne32(3));
        want.extend(5u16.to_ne_bytes());
        want.extend(24u16.to_ne_bytes());
        want.extend([0, 0, 0, 0]);
        want.extend(15u16.to_ne_bytes());
        want.extend(31u16.to_ne_bytes());
        want.extend(b"probepeer1\0\0");
        assert_eq!(m, want);

        let d = request(Cmd::DelPeer, 30, 77, HOST);
        let mut want_del = want[..52].to_vec();
        want_del[0..4].copy_from_slice(&ne32(52));
        want_del[16] = 46;
        assert_eq!(d, want_del);
    }

    #[test]
    fn encodes_path_commands() {
        for (cmd, code) in [(Cmd::NewPath, 45u8), (Cmd::DelPath, 47)] {
            let m = request(cmd, 30, 77, HOST);
            let mut want = Vec::new();
            want.extend(ne32(96));
            want.extend(30u16.to_ne_bytes());
            want.extend(1u16.to_ne_bytes());
            want.extend(ne32(1));
            want.extend(ne32(77));
            want.extend([code, 2, 0, 0]);
            want.extend(ne32(u32::MAX));
            want.extend(ne32(0));
            // context as DelPeer: 4 + 12 + 8
            want.extend(24u16.to_ne_bytes());
            want.extend(0x8002u16.to_ne_bytes());
            want.extend(10u16.to_ne_bytes());
            want.extend(2u16.to_ne_bytes());
            want.extend(b"csi42\0\0\0");
            want.extend(8u16.to_ne_bytes());
            want.extend(6u16.to_ne_bytes());
            want.extend(ne32(1));
            // path_parms: 4 + 20 + 20
            want.extend(44u16.to_ne_bytes());
            want.extend(0x801cu16.to_ne_bytes());
            for (kind, last) in [(1u16, 1u8), (2, 2)] {
                want.extend(20u16.to_ne_bytes());
                want.extend(kind.to_ne_bytes());
                want.extend(2u16.to_ne_bytes());
                want.extend([0x1e, 0x6c, 127, 0, 0, last]);
                want.extend([0; 8]);
            }
            assert_eq!(m, want);
            // Same context bytes as DelPeer.
            assert_eq!(m[28..52], request(Cmd::DelPeer, 30, 77, HOST)[28..52]);
            let sent = m.clone();
            let mut ok = ne32(28).to_vec();
            ok.extend(30u16.to_ne_bytes());
            ok.extend([0, 0]);
            ok.extend(&sent[8..24]);
            ok.extend(101i32.to_ne_bytes());
            check_reply(cmd, &ok, &sent, 30).unwrap();
        }
        // No other command carries path_parms.
        for cmd in SEQUENCE {
            let r = request(cmd, 30, 77, HOST);
            assert!(!r.windows(2).any(|w| w == 0x801cu16.to_ne_bytes()));
        }
        assert!(!SEQUENCE.contains(&Cmd::NewPath) && !SEQUENCE.contains(&Cmd::DelPath));
    }

    fn ne32(v: u32) -> [u8; 4] {
        v.to_ne_bytes()
    }

    #[test]
    fn encodes_new_resource() {
        let m = request(Cmd::NewResource, 30, 77, HOST);
        let mut want = Vec::new();
        want.extend(ne32(96));
        want.extend(30u16.to_ne_bytes());
        want.extend(1u16.to_ne_bytes());
        want.extend(ne32(1));
        want.extend(ne32(77));
        want.extend([7, 2, 0, 0]);
        want.extend(ne32(u32::MAX));
        want.extend(ne32(0));
        // context: 4 + (4 + 6 -> 12)
        want.extend(16u16.to_ne_bytes());
        want.extend(0x8002u16.to_ne_bytes());
        want.extend(10u16.to_ne_bytes());
        want.extend(2u16.to_ne_bytes());
        want.extend(b"csi42\0\0\0");
        // options: 4 + 6 * 8, in field order 2, 3, 4, 11, 12, 13
        want.extend(52u16.to_ne_bytes());
        want.extend(0x8004u16.to_ne_bytes());
        want.extend(8u16.to_ne_bytes()); // on-no-data
        want.extend(2u16.to_ne_bytes());
        want.extend(ne32(0));
        want.extend(5u16.to_ne_bytes()); // auto-promote u8
        want.extend(3u16.to_ne_bytes());
        want.extend([0, 0, 0, 0]);
        want.extend(8u16.to_ne_bytes()); // node-id
        want.extend(4u16.to_ne_bytes());
        want.extend(ne32(0));
        want.extend(8u16.to_ne_bytes()); // quorum s32 majority
        want.extend(11u16.to_ne_bytes());
        want.extend(1024i32.to_ne_bytes());
        want.extend(8u16.to_ne_bytes()); // on-no-quorum
        want.extend(12u16.to_ne_bytes());
        want.extend(ne32(0));
        want.extend(8u16.to_ne_bytes()); // quorum-minimum-redundancy s32
        want.extend(13u16.to_ne_bytes());
        want.extend(1i32.to_ne_bytes());
        assert_eq!(m, want);
        // Other commands carry no resource options.
        for cmd in [Cmd::NewMinor, Cmd::NewPeer, Cmd::DelResource] {
            let r = request(cmd, 30, 77, HOST);
            assert!(!r.windows(2).any(|w| w == 0x8004u16.to_ne_bytes()));
        }
    }

    #[test]
    fn unexpected_diskless_quorum_stops_before_peer_removal() {
        let mut f = Fake {
            at_stage3: Some(|s| s.devices[0].quorum = true),
            ..Fake::default()
        };
        assert!(run(&mut f, HOST).is_err());
        assert_eq!(sends(&f), ["claim", "send 7", "send 5", "send 44"]);
    }

    #[test]
    fn policy_drift_stops_without_cleanup() {
        // Drift before the first effect: nothing is claimed or sent.
        let mut drift = expected(0, HOST);
        drift.resources.push(ResourceState {
            lab_policy: false,
            lab_policy_node1: false,
            ..expected(1, HOST).resources[0].clone()
        });
        let mut f = Fake {
            initial: Some(drift),
            ..Fake::default()
        };
        assert!(run(&mut f, HOST).is_err());
        assert!(sends(&f).is_empty());
        // Drift right after creation, or at any later resource-bearing
        // stage, stops before the next effect with no recovery or cleanup.
        for stage in 1..=5 {
            let mut f = Fake {
                policy_off_at: Some(stage),
                ..Fake::default()
            };
            assert!(run(&mut f, HOST).is_err(), "stage {stage}");
            assert_eq!(f.done, stage, "stage {stage}");
            assert_eq!(sends(&f).len(), stage + 1, "stage {stage}");
            assert!(!f.calls.iter().any(|c| c == "recover"));
        }
        // Drift between postcheck and the next preflight also stops.
        let mut f = Fake {
            policy_off_at: Some(2),
            policy_off_after_reads: Some(1),
            ..Fake::default()
        };
        assert!(run(&mut f, HOST).is_err());
        assert_eq!(f.done, 2);
        assert_eq!(sends(&f).len(), 3);
        for done in 1..=5 {
            assert!(expected(done, HOST).resources[0].lab_policy);
        }
    }

    #[test]
    fn backing_observation_halts_before_next_effect() {
        for backing in [BackingEvidence::Other, BackingEvidence::TrialFlexInternal] {
            // At the postcheck of every device-bearing stage.
            for stage in 2..=4 {
                let mut f = Fake {
                    backing_at: Some((stage, 0, backing)),
                    ..Fake::default()
                };
                assert!(run(&mut f, HOST).is_err(), "stage {stage}");
                assert_eq!(f.done, stage);
                assert_eq!(sends(&f).len(), stage + 1);
                assert!(!f.calls.iter().any(|c| c == "recover"));
            }
            // Between postcheck and the next preflight: no next send.
            let mut f = Fake {
                backing_at: Some((2, 1, backing)),
                ..Fake::default()
            };
            assert!(run(&mut f, HOST).is_err());
            assert_eq!(f.done, 2);
            assert_eq!(sends(&f), ["claim", "send 7", "send 5"]);
            assert_eq!(f.calls.last().unwrap(), "state");
        }
        for done in 2..=4 {
            assert_eq!(
                expected(done, HOST).devices[0].backing,
                BackingEvidence::NoBacking
            );
        }
    }

    #[test]
    fn encodes_minor_commands_and_delete_resource() {
        for cmd in [Cmd::NewMinor, Cmd::DelMinor] {
            let m = request(cmd, 30, 77, "csi1");
            assert_eq!(m.len(), 52);
            assert_eq!(&m[0..4], ne32(52));
            assert_eq!(&m[16..20], [cmd as u8, 2, 0, 0]);
            assert_eq!(&m[20..24], ne32(100));
            assert_eq!(&m[24..28], ne32(0));
            assert_eq!(
                &m[28..32],
                [&24u16.to_ne_bytes()[..], &0x8002u16.to_ne_bytes()].concat()
            );
            assert_eq!(
                &m[32..36],
                [&9u16.to_ne_bytes()[..], &2u16.to_ne_bytes()].concat()
            );
            assert_eq!(&m[36..44], b"csi1\0\0\0\0");
            assert_eq!(
                &m[44..48],
                [&8u16.to_ne_bytes()[..], &1u16.to_ne_bytes()].concat()
            );
            assert_eq!(&m[48..52], ne32(0));
        }
        let m = request(Cmd::DelResource, 30, 77, "csi1");
        assert_eq!(m.len(), 44);
        assert_eq!(&m[16..24], [&[8u8, 2, 0, 0][..], &ne32(u32::MAX)].concat());
    }

    fn reply(sent: &[u8], family: u16, code: i32, extra: &[u8]) -> Vec<u8> {
        let mut r = ne32((28 + extra.len()) as u32).to_vec();
        r.extend(family.to_ne_bytes());
        r.extend([0, 0]);
        r.extend(&sent[8..24]);
        r.extend(code.to_ne_bytes());
        r.extend(extra);
        r
    }

    #[test]
    fn accepts_only_exact_no_error_reply() {
        let sent = request(Cmd::NewMinor, 30, 77, HOST);
        let nm = Cmd::NewMinor;
        let ok = reply(&sent, 30, 101, &[]);
        check_reply(nm, &ok, &sent, 30).unwrap();
        check_reply(nm, &reply(&sent, 30, 101, &[0; 8]), &sent, 30).unwrap();
        for end in 0..ok.len() {
            assert!(check_reply(nm, &ok[..end], &sent, 30).is_err());
        }
        for i in 0..28 {
            let mut bad = ok.clone();
            bad[i] ^= 1;
            assert!(check_reply(nm, &bad, &sent, 30).is_err(), "byte {i}");
        }
        for code in [0, 1, 2, 100, 102, -1, 162] {
            assert!(check_reply(nm, &reply(&sent, 30, code, &[]), &sent, 30).is_err());
        }
        assert!(check_reply(nm, &ok, &sent, 31).is_err());
        assert!(check_reply(nm, &reply(&sent, 2, 101, &[]), &sent, 30).is_err());
        let big = reply(&sent, 30, 101, &vec![0; MAX_REPLY - 27]);
        assert!(check_reply(nm, &big, &sent, 30).is_err());
        let max = reply(&sent, 30, 101, &vec![0; MAX_REPLY - 28]);
        check_reply(nm, &max, &sent, 30).unwrap();
        let mut short = ok.clone();
        short.extend([0; 4]);
        assert!(check_reply(nm, &short, &sent, 30).is_err());
        // The typed command must match what was sent.
        assert!(check_reply(Cmd::DelMinor, &ok, &sent, 30).is_err());
        assert!(check_reply(nm, &ok, &sent[..27], 30).is_err());
    }

    #[test]
    fn encodes_connect_and_disconnect_like_del_peer() {
        let del = request(Cmd::DelPeer, 30, 77, HOST);
        for (cmd, code) in [(Cmd::Connect, 10u8), (Cmd::Disconnect, 11)] {
            let m = request(cmd, 30, 77, HOST);
            let mut want = del.clone();
            want[16] = code;
            assert_eq!(m, want);
            assert_eq!(m.len(), 52);
            assert_eq!(&m[20..24], ne32(u32::MAX));
        }
        assert!(!SEQUENCE.contains(&Cmd::Connect) && !SEQUENCE.contains(&Cmd::Disconnect));
    }

    #[test]
    fn connect_accepts_only_ss_success_and_disconnect_only_no_error() {
        let c = request(Cmd::Connect, 30, 77, HOST);
        let d = request(Cmd::Disconnect, 30, 77, HOST);
        check_reply(Cmd::Connect, &reply(&c, 30, 1, &[]), &c, 30).unwrap();
        check_reply(Cmd::Disconnect, &reply(&d, 30, 101, &[]), &d, 30).unwrap();
        // Swapped codes.
        assert!(check_reply(Cmd::Connect, &reply(&c, 30, 101, &[]), &c, 30).is_err());
        assert!(check_reply(Cmd::Disconnect, &reply(&d, 30, 1, &[]), &d, 30).is_err());
        // SS_NOTHING_TO_DO, negative and other unexpected codes.
        for code in [0, 2, 3, -1, -2, -11, -15, 100, 102, 125, 162, i32::MIN] {
            assert!(check_reply(Cmd::Connect, &reply(&c, 30, code, &[]), &c, 30).is_err());
            assert!(check_reply(Cmd::Disconnect, &reply(&d, 30, code, &[]), &d, 30).is_err());
        }
        // Swapped commands: header echo and sent command both checked.
        assert!(check_reply(Cmd::Disconnect, &reply(&c, 30, 1, &[]), &c, 30).is_err());
        assert!(check_reply(Cmd::Connect, &reply(&d, 30, 1, &[]), &d, 30).is_err());
        assert!(check_reply(Cmd::Connect, &reply(&d, 30, 1, &[]), &c, 30).is_err());
        let ok = reply(&c, 30, 1, &[]);
        for i in 0..28 {
            let mut bad = ok.clone();
            bad[i] ^= 1;
            assert!(check_reply(Cmd::Connect, &bad, &c, 30).is_err(), "byte {i}");
        }
        assert!(check_reply(Cmd::Connect, &ok, &c, 31).is_err());
    }
}
