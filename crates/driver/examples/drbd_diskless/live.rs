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

    type Claim = fs::File;

    /// Exclusive create (mode 0600, no symlink following), then file and
    /// parent directory sync, then the same check as `check_claim`. The
    /// marker is never removed, even on failure.
    fn claim(&mut self) -> io::Result<fs::File> {
        let file = create_marker(MARKER)?;
        check_marker(MARKER, &file, 0)?;
        Ok(file)
    }

    fn check_claim(&mut self, claim: &fs::File) -> io::Result<()> {
        check_marker(MARKER, claim, 0)
    }

    fn send(&mut self, cmd: plan::Cmd, host: &str) -> io::Result<()> {
        exchange(cmd, host)
    }

    fn recover(&mut self) -> io::Result<Drbd934State> {
        genl::recover_drbd_934_state().map(|(state, _)| state)
    }
}

/// `create_new` refuses an existing path, including a dangling symlink.
fn create_marker(path: &str) -> io::Result<fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    let file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.sync_all()?;
    let parent = std::path::Path::new(path)
        .parent()
        .ok_or(ErrorKind::InvalidInput)?;
    fs::File::open(parent)?.sync_all()?;
    Ok(file)
}

fn marker_refused(why: &str) -> io::Error {
    io::Error::new(
        ErrorKind::PermissionDenied,
        format!("once-marker {why}; refusing"),
    )
}

/// Fresh observation of the path without following symlinks and of the
/// held descriptor; both must satisfy `marker_facts`.
fn check_marker(path: &str, held: &fs::File, uid: u32) -> io::Result<()> {
    let at_path = fs::symlink_metadata(path)?;
    let at_fd = held.metadata()?;
    marker_facts(&at_path, &at_fd, uid)
}

/// Pure comparison: an empty regular single-link file owned by `uid` with
/// permissions exactly 0600, and the path names the held inode.
fn marker_facts(at_path: &fs::Metadata, at_fd: &fs::Metadata, uid: u32) -> io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    if (at_path.dev(), at_path.ino()) != (at_fd.dev(), at_fd.ino()) {
        return Err(marker_refused("was replaced"));
    }
    for m in [at_path, at_fd] {
        if !m.file_type().is_file() {
            return Err(marker_refused("is not a regular file"));
        }
        if m.len() != 0 {
            return Err(marker_refused("is not empty"));
        }
        if m.nlink() != 1 {
            return Err(marker_refused("is linked"));
        }
        if m.uid() != uid {
            return Err(marker_refused("has untrusted ownership"));
        }
        if m.mode() & 0o7777 != 0o600 {
            return Err(marker_refused("has wrong permissions"));
        }
    }
    Ok(())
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
    exchange_with_before_recv(build, check, || Ok(()))
}

/// `exchange_with` with a hook run inside the receive step, only after one
/// full send and immediately before `recvfrom`. A hook error is returned
/// unchanged and nothing is received or checked. Socket, timeouts and
/// validation are identical to `exchange_with`.
pub(crate) fn exchange_with_before_recv(
    build: impl FnOnce(u16, u32) -> Vec<u8>,
    check: impl FnOnce(&[u8], &[u8], u16) -> io::Result<()>,
    before_recv: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    exchange_with_guards(build, check, || Ok(()), before_recv)
}

/// `exchange_with_before_recv` with a second hook run inside the send step,
/// after the family lookup, socket setup and request build and immediately
/// before `sendto`. A `before_send` error is returned unchanged: no
/// datagram is sent, `before_recv` is not run and nothing is received.
#[allow(dead_code)]
pub(crate) fn exchange_with_guards(
    build: impl FnOnce(u16, u32) -> Vec<u8>,
    check: impl FnOnce(&[u8], &[u8], u16) -> io::Result<()>,
    before_send: impl FnOnce() -> io::Result<()>,
    before_recv: impl FnOnce() -> io::Result<()>,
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
        guarded_send(before_send, |sent| {
            Ok(socket::sendto(fd, sent, &kernel, MsgFlags::empty())?)
        }),
        |buf| {
            before_recv()?;
            Ok(socket::recvfrom::<NetlinkAddr>(fd, buf)?)
        },
        check,
    )
}

/// Wraps `send` so `before_send` runs immediately before it. A
/// `before_send` error is returned unchanged and `send` is never invoked.
fn guarded_send(
    before_send: impl FnOnce() -> io::Result<()>,
    send: impl FnOnce(&[u8]) -> io::Result<usize>,
) -> impl FnOnce(&[u8]) -> io::Result<usize> {
    move |sent| {
        before_send()?;
        send(sent)
    }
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

#[cfg(test)]
mod marker_tests {
    use super::*;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::path::PathBuf;

    /// A fresh, test-owned directory under the system temp dir.
    fn scratch(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("drbd-diskless-marker-{tag}-{}", std::process::id()));
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        dir
    }

    fn setup(tag: &str) -> (PathBuf, String, fs::File, u32) {
        let dir = scratch(tag);
        let path = dir.join("once").to_str().unwrap().to_owned();
        let file = create_marker(&path).unwrap();
        let uid = file.metadata().unwrap().uid();
        check_marker(&path, &file, uid).unwrap();
        (dir, path, file, uid)
    }

    #[test]
    fn create_is_exclusive_and_refuses_symlinks() {
        let (dir, path, _file, _) = setup("excl");
        assert_eq!(
            create_marker(&path).unwrap_err().kind(),
            ErrorKind::AlreadyExists
        );
        let link = dir.join("link");
        std::os::unix::fs::symlink(dir.join("absent"), &link).unwrap();
        assert!(create_marker(link.to_str().unwrap()).is_err());
        assert!(!dir.join("absent").exists());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn refuses_every_drift() {
        // Missing.
        let (dir, path, file, uid) = setup("missing");
        fs::remove_file(&path).unwrap();
        assert!(check_marker(&path, &file, uid).is_err());
        fs::remove_dir_all(dir).unwrap();

        // Replaced by an identical empty 0600 file.
        let (dir, path, file, uid) = setup("replaced");
        fs::remove_file(&path).unwrap();
        let _other = create_marker(&path).unwrap();
        assert!(check_marker(&path, &file, uid).is_err());
        fs::remove_dir_all(dir).unwrap();

        // Hard linked.
        let (dir, path, file, uid) = setup("linked");
        fs::hard_link(&path, dir.join("second")).unwrap();
        assert!(check_marker(&path, &file, uid).is_err());
        fs::remove_dir_all(dir).unwrap();

        // Symlink at the path to the held inode.
        let (dir, path, file, uid) = setup("symlink");
        let moved = dir.join("moved");
        fs::rename(&path, &moved).unwrap();
        std::os::unix::fs::symlink(&moved, &path).unwrap();
        assert!(check_marker(&path, &file, uid).is_err());
        fs::remove_dir_all(dir).unwrap();

        // Widened permissions.
        let (dir, path, file, uid) = setup("mode");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(check_marker(&path, &file, uid).is_err());
        fs::remove_dir_all(dir).unwrap();

        // Not empty.
        let (dir, path, file, uid) = setup("bytes");
        fs::write(&path, b"x").unwrap();
        assert!(check_marker(&path, &file, uid).is_err());
        fs::remove_dir_all(dir).unwrap();

        // Untrusted ownership: any uid other than the owner.
        let (dir, path, file, uid) = setup("owner");
        assert!(check_marker(&path, &file, uid.wrapping_add(1)).is_err());
        fs::remove_dir_all(dir).unwrap();

        // Nonregular: a directory named by the path and held.
        let dir = scratch("dir");
        let held = fs::File::open(&dir).unwrap();
        let uid = held.metadata().unwrap().uid();
        assert!(check_marker(dir.to_str().unwrap(), &held, uid).is_err());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn created_marker_is_0600_empty_single_link() {
        let (dir, _path, file, _) = setup("shape");
        let m = file.metadata().unwrap();
        assert_eq!((m.len(), m.nlink(), m.mode() & 0o7777), (0, 1, 0o600));
        fs::remove_dir_all(dir).unwrap();
    }
}

#[cfg(test)]
mod guarded_send_tests {
    use super::*;
    use nix::sys::socket::NetlinkAddr;
    use std::cell::RefCell;

    fn run(guard: io::Result<()>) -> (io::Result<()>, Vec<&'static str>) {
        let log = RefCell::new(Vec::new());
        let r = datagram(
            7,
            9,
            |_, _| {
                log.borrow_mut().push("build");
                vec![1, 2, 3]
            },
            guarded_send(
                || {
                    log.borrow_mut().push("guard");
                    guard
                },
                |sent| {
                    log.borrow_mut().push("send");
                    Ok(sent.len())
                },
            ),
            |_buf| {
                log.borrow_mut().push("recv");
                Ok((0, Some(NetlinkAddr::new(0, 0))))
            },
            |_, _, _| {
                log.borrow_mut().push("check");
                Ok(())
            },
        );
        (r, log.into_inner())
    }

    #[test]
    fn refused_guard_sends_receives_and_checks_nothing() {
        let (r, log) = run(Err(ErrorKind::TimedOut.into()));
        assert_eq!(r.unwrap_err().kind(), ErrorKind::TimedOut);
        assert_eq!(log, ["build", "guard"]);
    }

    #[test]
    fn passing_guard_runs_immediately_before_send() {
        let (r, log) = run(Ok(()));
        r.unwrap();
        assert_eq!(log, ["build", "guard", "send", "recv", "check"]);
    }
}
