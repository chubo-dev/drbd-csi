//! Linux transport and guest observations for `drbd_diskless`.

use super::plan::{self, Guest};
use drbd_csi::genl::{self, Drbd934State};
use std::fs;
use std::io::{self, ErrorKind};

const MARKER: &str = "/root/drbd-diskless-once";

pub struct Live;

fn exact(path: &str, want: &str) -> io::Result<()> {
    let got = fs::read(path)?;
    if got.strip_suffix(b"\n").unwrap_or(&got) != want.as_bytes() {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            format!("guest identity mismatch at {path}"),
        ));
    }
    Ok(())
}

impl Guest for Live {
    fn identity(&mut self, host: &str) -> io::Result<()> {
        exact("/sys/class/dmi/id/sys_vendor", "QEMU")?;
        exact("/proc/sys/kernel/hostname", host)?;
        exact("/sys/block/vdb/serial", host)?;
        exact("/sys/block/vdb/dev", "253:16")?;
        exact("/sys/module/drbd/version", "9.3.4")?;
        exact("/sys/module/drbd/parameters/usermode_helper", "disabled")
    }

    fn profile(&mut self) -> io::Result<()> {
        genl::check_drbd_934_profile()
    }

    fn state(&mut self) -> io::Result<Drbd934State> {
        genl::dump_drbd_934_state()
    }

    fn minor_absent(&mut self) -> io::Result<()> {
        match fs::symlink_metadata("/sys/block/drbd100") {
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
            Ok(_) => Err(io::Error::new(
                ErrorKind::AlreadyExists,
                "/sys/block/drbd100 exists",
            )),
        }
    }

    fn claim(&mut self) -> io::Result<()> {
        fs::File::create_new(MARKER).map(drop)
    }

    fn send(&mut self, cmd: plan::Cmd, host: &str) -> io::Result<()> {
        exchange(cmd, host)
    }

    fn recover(&mut self) -> io::Result<Drbd934State> {
        genl::recover_drbd_934_state().map(|(state, _)| state)
    }
}

fn exchange(cmd: plan::Cmd, host: &str) -> io::Result<()> {
    exchange_with(
        |family, port| plan::request(cmd, family, port, host),
        |data, sent, family| plan::check_reply(cmd, data, sent, family),
    )
}

/// One fresh family lookup, one fresh socket, one request datagram built by
/// `build(family, port)`, one reply datagram from the kernel checked by
/// `check(reply, sent, family)`. No retry.
pub fn exchange_with(
    build: impl FnOnce(u16, u32) -> Vec<u8>,
    check: impl FnOnce(&[u8], &[u8], u16) -> io::Result<()>,
) -> io::Result<()> {
    use nix::sys::socket::{
        self, AddressFamily, MsgFlags, NetlinkAddr, SockFlag, SockProtocol, SockType, sockopt,
    };
    use nix::sys::time::{TimeVal, TimeValLike};
    use std::os::fd::AsRawFd;
    let family = genl::fresh_drbd_934_id()?;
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
    datagram(
        family,
        local.pid(),
        build,
        |sent| Ok(socket::sendto(fd, sent, &kernel, MsgFlags::empty())?),
        |buf| Ok(socket::recvfrom::<NetlinkAddr>(fd, buf)?),
        check,
    )
}

/// The one-shot datagram portion of `exchange_with`: build, one full send,
/// one bounded receive into `MAX_REPLY + 1` bytes, kernel unicast sender
/// check, explicit oversize rejection, then `check`. Never retries; nothing
/// is received after a short send and nothing is parsed from a foreign
/// sender or an oversize datagram.
pub(crate) fn datagram(
    family: u16,
    port: u32,
    build: impl FnOnce(u16, u32) -> Vec<u8>,
    send: impl FnOnce(&[u8]) -> io::Result<usize>,
    recv: impl FnOnce(&mut [u8]) -> io::Result<(usize, Option<nix::sys::socket::NetlinkAddr>)>,
    check: impl FnOnce(&[u8], &[u8], u16) -> io::Result<()>,
) -> io::Result<()> {
    let sent = build(family, port);
    if send(&sent)? != sent.len() {
        return Err(ErrorKind::InvalidData.into());
    }
    let mut buf = vec![0; plan::MAX_REPLY + 1];
    let (n, sender) = recv(&mut buf)?;
    if !sender.is_some_and(|s| s.pid() == 0 && s.groups() == 0) {
        return Err(ErrorKind::InvalidData.into());
    }
    if n > plan::MAX_REPLY {
        return Err(ErrorKind::InvalidData.into());
    }
    check(&buf[..n], &sent, family)
}
