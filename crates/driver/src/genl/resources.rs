//! Read-only resource-name dump for the isolated DRBD 9.3.4 lab guest.
//!
//! Sends one DRBD_ADM_GET_RESOURCES (30) dump request and returns names only.
//! The result is never authoritative: the kernel walks resources with a
//! cursor, so a resource deleted between datagrams can silently end or skip
//! the walk without NLM_F_DUMP_INTR. The family profile is checked immediately
//! before the send and again afterwards with the same ID, which only narrows
//! (does not exclude) a module reload. Assumes a stable loaded module and no
//! resource churn, which only the lab fixture can arrange. Never cache it.
//!
//! Layout pinned to drbd-headers 778d527 (uapi/linux/drbd_genl.h) and
//! drbd 9.3.4 drbd_nl.c:6787-6844 (drbd_nl_get_resources_dumpit).

use std::collections::HashSet;

use std::io;

use super::invalid;

const GET_RESOURCES: u8 = 30;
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
// Other top-level attributes emitted for each row; content is not interpreted.
const IGNORED: [u16; 3] = [4, 15, 19]; // resource_opts, resource_info, resource_statistics
const HEADER: usize = 16 + 4 + 8;
const SEQ: u32 = 1;
const MAX_NAME: usize = 127;
const MAX_DATAGRAM: usize = 65536;
const MAX_DATAGRAMS: usize = 256;
const MAX_RESOURCES: usize = 1024;

fn request(family: u16, port: u32) -> Vec<u8> {
    let mut msg = vec![0; HEADER];
    msg[0..4].copy_from_slice(&(HEADER as u32).to_ne_bytes());
    msg[4..6].copy_from_slice(&family.to_ne_bytes());
    msg[6..8].copy_from_slice(&(NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes());
    msg[8..12].copy_from_slice(&SEQ.to_ne_bytes());
    msg[12..16].copy_from_slice(&port.to_ne_bytes());
    msg[16..20].copy_from_slice(&[GET_RESOURCES, FAMILY_VERSION, 0, 0]);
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
fn tlvs(mut data: &[u8], mut visit: impl FnMut(u16, &[u8]) -> io::Result<()>) -> io::Result<()> {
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

fn row(payload: &[u8]) -> io::Result<String> {
    if payload.len() < 12
        || payload[0..4] != [GET_RESOURCES, FAMILY_VERSION, 0, 0]
        || u32_at(payload, 4) != MINOR_ANY
        || u32_at(payload, 8) as i32 != NO_ERROR
    {
        return Err(invalid());
    }
    let mut name = None;
    let mut seen = [false; IGNORED.len()];
    tlvs(&payload[12..], |kind, value| {
        if kind == CFG_CONTEXT {
            if name.is_some() {
                return Err(invalid());
            }
            let mut inner = None;
            tlvs(value, |k, v| {
                if k != RESOURCE_NAME || inner.is_some() {
                    return Err(invalid());
                }
                inner = Some(safe_name(v)?);
                Ok(())
            })?;
            name = Some(inner.ok_or_else(invalid)?);
            return Ok(());
        }
        let slot = IGNORED
            .iter()
            .position(|&k| kind == k | NESTED)
            .ok_or_else(invalid)?;
        if std::mem::replace(&mut seen[slot], true) {
            return Err(invalid());
        }
        tlvs(value, |_, _| Ok(())) // framing only
    })?;
    if !seen.iter().all(|s| *s) {
        return Err(invalid());
    }
    name.ok_or_else(invalid)
}

/// Incremental validator for one dump. Output is only released on DONE.
struct Dump {
    family: u16,
    port: u32,
    names: Vec<String>,
    unique: HashSet<String>,
    datagrams: usize,
    done: bool,
}

impl Dump {
    fn new(family: u16, port: u32) -> Self {
        Self {
            family,
            port,
            names: Vec::new(),
            unique: HashSet::new(),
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
                    let name = row(&msg[16..])?;
                    if self.names.len() >= MAX_RESOURCES || !self.unique.insert(name.clone()) {
                        return Err(invalid());
                    }
                    self.names.push(name);
                }
                _ => return Err(invalid()),
            }
        }
        Ok(self.done)
    }

    fn finish(self) -> io::Result<Vec<String>> {
        if self.done {
            Ok(self.names)
        } else {
            Err(invalid())
        }
    }
}

/// Lab-only: list DRBD resource names on the isolated 9.3.4 guest.
/// The result is an unauthoritative snapshot and authorizes nothing.
#[cfg(target_os = "linux")]
pub fn dump_drbd_934_resource_names() -> io::Result<Vec<String>> {
    let id = super::fresh_drbd_934_id()?;
    let names = dump(id)?;
    if super::fresh_drbd_934_id()? != id {
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "DRBD family changed during dump",
        ));
    }
    Ok(names)
}

#[cfg(target_os = "linux")]
fn dump(family: u16) -> io::Result<Vec<String>> {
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
    let sent = request(family, local.pid());
    if socket::sendto(fd, &sent, &kernel, MsgFlags::empty())? != sent.len() {
        return Err(invalid());
    }
    let mut state = Dump::new(family, local.pid());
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

    fn run(datagrams: &[Vec<u8>]) -> io::Result<Vec<String>> {
        let mut d = Dump::new(FAM, PORT);
        for g in datagrams {
            d.feed(g)?; // feeding after DONE is itself an error
        }
        d.finish()
    }

    #[test]
    fn request_layout() {
        let r = request(FAM, PORT);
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
        let mut d = Dump::new(FAM, PORT);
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
            Dump::new(FAM, PORT)
                .feed(&vec![0; MAX_DATAGRAM + 1])
                .is_err()
        );
    }
}
