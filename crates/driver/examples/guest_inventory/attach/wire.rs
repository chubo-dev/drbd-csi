//! Native Attach/Detach request encoding and command-specific reply checks
//! for the guarded `init-attach` trial. Portable and effect-free.
//!
//! Not yet wired to any effect: the orchestration that may send these frames
//! is the remaining part of issue #12.

use std::io::{self, ErrorKind};

pub const MAX_REPLY: usize = 65536;
const MINOR: u32 = 100;
/// The only backing and metadata path this trial may name.
pub const FIXTURE_PATH: &str = "/dev/csilab/trial";
/// DRBD_MD_INDEX_FLEX_INT.
pub const MD_INDEX_FLEX_INT: i32 = -3;
/// `NO_ERROR` from `drbd_adm_attach`.
const NO_ERROR: i32 = 101;
/// `SS_SUCCESS` from `adm_detach`; Detach does not report `NO_ERROR`.
const SS_SUCCESS: i32 = 1;

/// The two disk commands; generic netlink command numbers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DiskCmd {
    Attach = 12,
    Detach = 18,
}

impl DiskCmd {
    fn success(self) -> i32 {
        match self {
            DiskCmd::Attach => NO_ERROR,
            DiskCmd::Detach => SS_SUCCESS,
        }
    }
}

fn attr(kind: u16, value: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::from(((value.len() + 4) as u16).to_ne_bytes());
    bytes.extend(kind.to_ne_bytes());
    bytes.extend(value);
    bytes.resize(bytes.len().next_multiple_of(4), 0);
    bytes
}

/// One native-endian request, sequence 1, NLM_F_REQUEST only, header minor
/// 100, resource context with volume 0. Attach carries the exact fixture
/// path as backing and metadata device with a flexible internal index and
/// no force; Detach carries no detach parameters.
pub fn request(cmd: DiskCmd, family: u16, port: u32, host: &str) -> Vec<u8> {
    let mut ctx = attr(2, &[host.as_bytes(), &[0]].concat());
    ctx.extend(attr(1, &0u32.to_ne_bytes()));
    let mut body = attr(0x8002, &ctx);
    if cmd == DiskCmd::Attach {
        let path = [FIXTURE_PATH.as_bytes(), &[0]].concat();
        let disk = [
            attr(1, &path),
            attr(2, &path),
            attr(3, &MD_INDEX_FLEX_INT.to_ne_bytes()),
        ]
        .concat();
        body.extend(attr(0x8003, &disk));
    }
    let len = 28 + body.len();
    let mut msg = Vec::with_capacity(len);
    msg.extend((len as u32).to_ne_bytes());
    msg.extend(family.to_ne_bytes());
    msg.extend(1u16.to_ne_bytes());
    msg.extend(1u32.to_ne_bytes());
    msg.extend(port.to_ne_bytes());
    msg.extend([cmd as u8, 2, 0, 0]);
    msg.extend(MINOR.to_ne_bytes());
    msg.extend(0u32.to_ne_bytes());
    msg.extend(body);
    msg
}

/// Accept only the family's own reply echoing the request header with the
/// command-specific success code. Anything else, including
/// `SS_NOTHING_TO_DO`, is refused. The error never includes frame bytes.
pub fn check_reply(cmd: DiskCmd, data: &[u8], sent: &[u8], family: u16) -> io::Result<()> {
    let bad = || io::Error::from(ErrorKind::InvalidData);
    if sent.len() < 28
        || sent[16] != cmd as u8
        || !(28..=MAX_REPLY).contains(&data.len())
        || u32::from_ne_bytes(data[0..4].try_into().map_err(|_| bad())?) as usize != data.len()
        || data[4..6] != family.to_ne_bytes()
        || data[6..8] != [0, 0]
        || data[8..24] != sent[8..24]
    {
        return Err(bad());
    }
    let code = i32::from_ne_bytes(data[24..28].try_into().map_err(|_| bad())?);
    if code != cmd.success() {
        return Err(io::Error::other(format!("DRBD {cmd:?} returned {code}")));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOST: &str = "csi42";

    fn ne16(v: u16) -> [u8; 2] {
        v.to_ne_bytes()
    }

    fn ne32(v: u32) -> [u8; 4] {
        v.to_ne_bytes()
    }

    fn header(len: u32, cmd: u8) -> Vec<u8> {
        let mut w = Vec::new();
        w.extend(ne32(len));
        w.extend(ne16(30));
        w.extend(ne16(1));
        w.extend(ne32(1));
        w.extend(ne32(77));
        w.extend([cmd, 2, 0, 0]);
        w.extend(ne32(100));
        w.extend(ne32(0));
        // context: 4 + 12 (name) + 8 (volume 0)
        w.extend(ne16(24));
        w.extend(ne16(0x8002));
        w.extend(ne16(10));
        w.extend(ne16(2));
        w.extend(b"csi42\0\0\0");
        w.extend(ne16(8));
        w.extend(ne16(1));
        w.extend(ne32(0));
        w
    }

    #[test]
    fn encodes_attach_independently() {
        // "/dev/csilab/trial\0" is 18 bytes: attr 22, padded 24.
        let mut want = header(28 + 24 + 4 + 24 + 24 + 8, 12);
        want.extend(ne16(4 + 24 + 24 + 8));
        want.extend(ne16(0x8003));
        for field in [1u16, 2] {
            want.extend(ne16(22));
            want.extend(ne16(field));
            want.extend(b"/dev/csilab/trial\0\0\0");
        }
        want.extend(ne16(8));
        want.extend(ne16(3));
        want.extend((-3i32).to_ne_bytes());
        assert_eq!(request(DiskCmd::Attach, 30, 77, HOST), want);
    }

    #[test]
    fn encodes_detach_without_parameters() {
        let want = header(52, 18);
        let got = request(DiskCmd::Detach, 30, 77, HOST);
        assert_eq!(got, want);
        assert!(!got.windows(2).any(|w| w == 0x8003u16.to_ne_bytes()));
        // DETACH_PARMS (13 | NESTED); exact header equality already excludes it.
        assert!(!got.windows(2).any(|w| w == 0x800du16.to_ne_bytes()));
    }

    fn reply(sent: &[u8], family: u16, code: i32) -> Vec<u8> {
        let mut r = ne32(28).to_vec();
        r.extend(family.to_ne_bytes());
        r.extend([0, 0]);
        r.extend(&sent[8..24]);
        r.extend(code.to_ne_bytes());
        r
    }

    #[test]
    fn command_specific_success_codes() {
        let a = request(DiskCmd::Attach, 30, 77, HOST);
        let d = request(DiskCmd::Detach, 30, 77, HOST);
        check_reply(DiskCmd::Attach, &reply(&a, 30, 101), &a, 30).unwrap();
        check_reply(DiskCmd::Detach, &reply(&d, 30, 1), &d, 30).unwrap();
        // Detach-only SS_SUCCESS is not success for Attach, and vice versa.
        assert!(check_reply(DiskCmd::Attach, &reply(&a, 30, 1), &a, 30).is_err());
        assert!(check_reply(DiskCmd::Detach, &reply(&d, 30, 101), &d, 30).is_err());
        // SS_NOTHING_TO_DO and errors are refused.
        for code in [2, 0, -1, -2, 100, 102, 118, 162] {
            assert!(check_reply(DiskCmd::Attach, &reply(&a, 30, code), &a, 30).is_err());
            assert!(check_reply(DiskCmd::Detach, &reply(&d, 30, code), &d, 30).is_err());
        }
        // Mismatched command, echo or family.
        assert!(check_reply(DiskCmd::Detach, &reply(&a, 30, 1), &a, 30).is_err());
        assert!(check_reply(DiskCmd::Attach, &reply(&a, 30, 101), &a, 31).is_err());
        let ok = reply(&d, 30, 1);
        for i in 0..28 {
            let mut bad = ok.clone();
            bad[i] ^= 1;
            assert!(
                check_reply(DiskCmd::Detach, &bad, &d, 30).is_err(),
                "byte {i}"
            );
        }
        for end in 0..ok.len() {
            assert!(check_reply(DiskCmd::Detach, &ok[..end], &d, 30).is_err());
        }
        let msg = check_reply(DiskCmd::Detach, &reply(&d, 30, 2), &d, 30)
            .unwrap_err()
            .to_string();
        assert!(!msg.contains("csilab"));
    }
}
