//! DRBD 9.3.4 `NEW_RESOURCE` and `DEL_RESOURCE` requests and reply checks.
//!
//! Encoding is pure: it performs no I/O and grants no authority. Callers own
//! the single send, the single bounded receive, the kernel sender check and
//! any stop-on-ambiguity policy. Integers are native endian. The request is
//! the pinned lab form: sequence 1, `NLM_F_REQUEST` only, genl version 2,
//! minor `u32::MAX`, volume 0, and for `NEW_RESOURCE` the resource options
//! of lab/qemu/lab0.res.

use super::{MAX_REPLY, invalid, resources::valid_name, word};
use drbd_csi_core::NodeId;
use std::io::{self, ErrorKind};

const NO_ERROR: i32 = 101;
const HEADER: usize = 28;

/// The two resource lifecycle commands covered by this module.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResourceOp {
    /// `DRBD_ADM_NEW_RESOURCE` (7).
    NewResource,
    /// `DRBD_ADM_DEL_RESOURCE` (8).
    DelResource,
}

impl ResourceOp {
    /// DRBD genl command number.
    fn command(self) -> u8 {
        match self {
            Self::NewResource => 7,
            Self::DelResource => 8,
        }
    }
}

/// A validated resource request. Construction is the only fallible step;
/// encoding cannot fail and sends nothing.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResourceRequest<'a> {
    name: &'a str,
    node: Option<NodeId>,
}

impl<'a> ResourceRequest<'a> {
    /// NEW_RESOURCE with a checked local node index.
    pub fn new_resource(name: &'a str, node: NodeId) -> io::Result<Self> {
        Self::checked(name, Some(node))
    }

    /// DEL_RESOURCE carries only the name.
    pub fn del_resource(name: &'a str) -> io::Result<Self> {
        Self::checked(name, None)
    }

    fn checked(name: &'a str, node: Option<NodeId>) -> io::Result<Self> {
        if !valid_name(name.as_bytes()) {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "invalid DRBD resource name",
            ));
        }
        Ok(Self { name, node })
    }

    /// Which command this request encodes.
    fn op(&self) -> ResourceOp {
        match self.node {
            Some(_) => ResourceOp::NewResource,
            None => ResourceOp::DelResource,
        }
    }

    /// Request bytes for dynamic `family` and local netlink `port`.
    pub fn encode(&self, family: u16, port: u32) -> Vec<u8> {
        let name = [self.name.as_bytes(), &[0]].concat();
        let mut body = attr(0x8002, &attr(2, &name));
        if let Some(node) = self.node {
            // res_opts: on-no-data io-error, auto-promote no, local node-id,
            // quorum majority (1024), on-no-quorum io-error,
            // quorum-minimum-redundancy 1.
            let opts = [
                attr(2, &0u32.to_ne_bytes()),
                attr(3, &[0]),
                attr(4, &u32::from(node.get()).to_ne_bytes()),
                attr(11, &1024i32.to_ne_bytes()),
                attr(12, &0u32.to_ne_bytes()),
                attr(13, &1i32.to_ne_bytes()),
            ]
            .concat();
            body.extend(attr(0x8004, &opts));
        }
        // Name bounded to 127 bytes: well below u32::MAX.
        let len = HEADER + body.len();
        let mut msg = Vec::with_capacity(len);
        msg.extend((len as u32).to_ne_bytes());
        msg.extend(family.to_ne_bytes());
        msg.extend(1u16.to_ne_bytes()); // NLM_F_REQUEST
        msg.extend(1u32.to_ne_bytes());
        msg.extend(port.to_ne_bytes());
        msg.extend([self.op().command(), 2, 0, 0]);
        msg.extend(u32::MAX.to_ne_bytes());
        msg.extend(0u32.to_ne_bytes());
        msg.extend(body);
        msg
    }
}

// Attribute lengths here are bounded by 136, far below u16::MAX.
fn attr(kind: u16, value: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::from(((value.len() + 4) as u16).to_ne_bytes());
    bytes.extend(kind.to_ne_bytes());
    bytes.extend(value);
    bytes.resize(bytes.len().next_multiple_of(4), 0);
    bytes
}

/// Accepts only `family`'s reply to `sent`, a request header for `op`
/// (sequence 1, `NLM_F_REQUEST`, version 2, minor `u32::MAX`), echoing that
/// header with `NO_ERROR` (101). Any other code, including
/// `SS_NOTHING_TO_DO`, is an error carrying the code.
pub fn check_resource_reply(
    op: ResourceOp,
    data: &[u8],
    sent: &[u8],
    family: u16,
) -> io::Result<()> {
    let code = admin_reply_code(op.command(), data, sent, family)?;
    if word(&sent[20..24])? != u32::MAX {
        return Err(invalid());
    }
    if code != NO_ERROR {
        return Err(io::Error::other(format!("DRBD {op:?} returned {code}")));
    }
    Ok(())
}

/// Validate the framing of a DRBD 9.3.4 admin exchange on a fresh socket.
/// The caller still checks the kernel sender and command-specific success code.
pub fn admin_reply_code(command: u8, data: &[u8], sent: &[u8], family: u16) -> io::Result<i32> {
    let sent_ok = sent.len() >= HEADER
        && word(&sent[0..4])? as usize == sent.len()
        && sent[4..6] == family.to_ne_bytes()
        && sent[6..8] == 1u16.to_ne_bytes()
        && word(&sent[8..12])? == 1
        && sent[16..20] == [command, 2, 0, 0]
        && word(&sent[24..28])? == 0;
    if !sent_ok
        || !(HEADER..=MAX_REPLY).contains(&data.len())
        || word(&data[0..4])? as usize != data.len()
        || data[4..6] != family.to_ne_bytes()
        || data[6..8] != [0, 0]
        || data[8..24] != sent[8..24]
    {
        return Err(invalid());
    }
    Ok(i32::from_ne_bytes(
        data[24..28].try_into().map_err(|_| invalid())?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn head(len: u32, cmd: u8) -> Vec<u8> {
        let mut h = len.to_ne_bytes().to_vec();
        h.extend(30u16.to_ne_bytes());
        h.extend(1u16.to_ne_bytes());
        h.extend(1u32.to_ne_bytes());
        h.extend(77u32.to_ne_bytes());
        h.extend([cmd, 2, 0, 0]);
        h.extend(u32::MAX.to_ne_bytes());
        h.extend(0u32.to_ne_bytes());
        h
    }

    fn a(len: u16, kind: u16) -> Vec<u8> {
        [len.to_ne_bytes(), kind.to_ne_bytes()].concat()
    }

    #[test]
    fn encodes_new_resource_with_nonzero_node() {
        let r = ResourceRequest::new_resource("r0", NodeId::new(5).unwrap()).unwrap();
        assert_eq!(r.op(), ResourceOp::NewResource);
        let mut want = head(92, 7);
        want.extend(a(12, 0x8002));
        want.extend(a(7, 2));
        want.extend(b"r0\0\0");
        want.extend(a(52, 0x8004));
        for (kind, v) in [(2u16, 0u32), (3, 0), (4, 5), (11, 1024), (12, 0), (13, 1)] {
            want.extend(a(if kind == 3 { 5 } else { 8 }, kind));
            want.extend(v.to_ne_bytes());
        }
        assert_eq!(r.encode(30, 77), want);
    }

    #[test]
    fn encodes_delete_as_context_only() {
        let name = "x".repeat(127);
        let r = ResourceRequest::del_resource(&name).unwrap();
        assert_eq!(r.op(), ResourceOp::DelResource);
        let m = r.encode(30, 77);
        let mut want = head(164, 8);
        want.extend(a(136, 0x8002));
        want.extend(a(132, 2));
        want.extend(name.as_bytes());
        want.push(0);
        assert_eq!(m, want);
    }

    #[test]
    fn refuses_invalid_input() {
        let node = NodeId::new(31).unwrap();
        for bad in [
            "",
            ".",
            "..",
            ".hidden",
            "-bad",
            "a\0b",
            "a/b",
            "a b",
            "a\n",
            "é",
            "r0\u{7f}",
            &"x".repeat(128),
        ] {
            assert!(ResourceRequest::new_resource(bad, node).is_err(), "{bad:?}");
            assert!(ResourceRequest::del_resource(bad).is_err(), "{bad:?}");
        }
        for good in ["csi1", "r.0", "a-b_c", "_x"] {
            assert!(ResourceRequest::new_resource(good, node).is_ok());
        }
    }

    fn reply(sent: &[u8], code: i32) -> Vec<u8> {
        let mut r = 28u32.to_ne_bytes().to_vec();
        r.extend(30u16.to_ne_bytes());
        r.extend([0, 0]);
        r.extend(&sent[8..24]);
        r.extend(code.to_ne_bytes());
        r
    }

    #[test]
    fn checks_replies() {
        use ResourceOp::{DelResource as D, NewResource as N};
        let new = ResourceRequest::new_resource("r0", NodeId::new(1).unwrap())
            .unwrap()
            .encode(30, 77);
        let del = ResourceRequest::del_resource("r0").unwrap().encode(30, 77);
        let ok = reply(&new, 101);
        check_resource_reply(N, &ok, &new, 30).unwrap();
        check_resource_reply(D, &reply(&del, 101), &del, 30).unwrap();
        // Wrong command, either way round.
        assert!(check_resource_reply(D, &ok, &new, 30).is_err());
        assert!(check_resource_reply(N, &reply(&del, 101), &del, 30).is_err());
        assert!(check_resource_reply(N, &reply(&del, 101), &new, 30).is_err());
        // Short frames and truncated request.
        for end in 0..28 {
            assert!(check_resource_reply(N, &ok[..end], &new, 30).is_err());
        }
        assert!(check_resource_reply(N, &ok, &new[..27], 30).is_err());
        assert!(check_resource_reply(N, &ok, &new[..new.len() - 4], 30).is_err());
        // A matching echo cannot make a malformed request valid.
        for i in (0..12).chain(16..28) {
            let mut bad = new.clone();
            bad[i] ^= 1;
            assert!(
                check_resource_reply(N, &reply(&bad, 101), &bad, 30).is_err(),
                "sent byte {i}"
            );
        }
        // Any other code, with the code reported.
        for code in [0, 1, 4, 100, 102, -1, i32::MIN] {
            let e = check_resource_reply(N, &reply(&new, code), &new, 30).unwrap_err();
            assert!(e.to_string().ends_with(&format!("returned {code}")));
        }
        // Family, header echo, flags and length.
        assert!(check_resource_reply(N, &ok, &new, 31).is_err());
        for i in 0..24 {
            let mut bad = ok.clone();
            bad[i] ^= 1;
            assert!(check_resource_reply(N, &bad, &new, 30).is_err(), "byte {i}");
        }
        let mut big = ok.clone();
        big.resize(MAX_REPLY + 1, 0);
        big[0..4].copy_from_slice(&((MAX_REPLY + 1) as u32).to_ne_bytes());
        assert!(check_resource_reply(N, &big, &new, 30).is_err());
    }
}
