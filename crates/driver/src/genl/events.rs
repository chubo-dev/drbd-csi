//! One-shot invalidation for the lab 9.3.4 `events` multicast group.
//!
//! Any wakeup only invalidates. Event bytes, including their content and
//! any truncation, are discarded and never used to infer a change. Every
//! result comes from four fresh dumps with the family and group rechecked
//! before and after. No command is issued or replayed. The result is not
//! atomic and grants no authority, including for promotion.

use std::io::{self, ErrorKind};

/// Why the snapshot was taken again. Carries no state and no authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Refresh {
    /// A datagram arrived (possibly truncated); its bytes were discarded.
    Event,
    /// Nothing arrived within the bound; events may have been lost silently.
    Timeout,
    /// The socket reported ENOBUFS; events were lost.
    Overflow,
    /// A netlink error/ACK message arrived; its meaning is not interpreted.
    AmbiguousAck,
    /// Explicit recovery after an uncertain command outcome.
    Recovery,
}

pub(super) trait Ops {
    type State;
    /// Fresh profile-checked (family ID, `events` group ID).
    fn group(&mut self) -> io::Result<(u16, u32)>;
    fn subscribe(&mut self, group: u32) -> io::Result<()>;
    /// Wait once; socket errors other than timeout/ENOBUFS fail.
    fn wait(&mut self) -> io::Result<Refresh>;
    /// All four dumps on fresh sockets.
    fn dump(&mut self) -> io::Result<Self::State>;
}

fn changed() -> io::Error {
    io::Error::new(
        ErrorKind::Interrupted,
        "DRBD family or events group changed",
    )
}

fn refresh<O: Ops>(ops: &mut O, expected: (u16, u32)) -> io::Result<O::State> {
    if ops.group()? != expected {
        return Err(changed());
    }
    let state = ops.dump()?;
    if ops.group()? != expected {
        return Err(changed());
    }
    Ok(state)
}

pub(super) fn watch<O: Ops>(ops: &mut O) -> io::Result<(O::State, Refresh)> {
    let expected = ops.group()?;
    ops.subscribe(expected.1)?;
    // Taken only so a change can race the subscription; never returned.
    drop(refresh(ops, expected)?);
    let reason = ops.wait()?;
    Ok((refresh(ops, expected)?, reason))
}

pub(super) fn recover<O: Ops>(ops: &mut O) -> io::Result<(O::State, Refresh)> {
    let expected = ops.group()?;
    Ok((refresh(ops, expected)?, Refresh::Recovery))
}

#[cfg(target_os = "linux")]
#[derive(Default)]
pub(super) struct Live {
    socket: Option<netlink_sys::Socket>,
}

#[cfg(target_os = "linux")]
impl Ops for Live {
    type State = super::Drbd934State;

    fn group(&mut self) -> io::Result<(u16, u32)> {
        super::fresh_drbd_934_events()
    }

    fn subscribe(&mut self, group: u32) -> io::Result<()> {
        use nix::sys::socket::{setsockopt, sockopt};
        use nix::sys::time::{TimeVal, TimeValLike};
        let mut socket = netlink_sys::Socket::new(netlink_sys::protocols::NETLINK_GENERIC)?;
        socket.bind_auto()?;
        socket.add_membership(group)?;
        setsockopt(&socket, sockopt::ReceiveTimeout, &TimeVal::seconds(5))?;
        self.socket = Some(socket);
        Ok(())
    }

    fn wait(&mut self) -> io::Result<Refresh> {
        use nix::errno::Errno;
        use nix::sys::socket::{NetlinkAddr, recvfrom};
        use std::os::fd::AsRawFd;
        let socket = self
            .socket
            .as_ref()
            .ok_or_else(|| io::Error::from(ErrorKind::NotConnected))?;
        // Only the netlink message type is read; the rest is discarded.
        let mut buf = [0u8; 64];
        match recvfrom::<NetlinkAddr>(socket.as_raw_fd(), &mut buf) {
            Ok((n, _)) if n >= 6 && u16::from_ne_bytes([buf[4], buf[5]]) == super::NLMSG_ERROR => {
                Ok(Refresh::AmbiguousAck)
            }
            Ok(_) => Ok(Refresh::Event),
            Err(Errno::EAGAIN) => Ok(Refresh::Timeout),
            Err(Errno::ENOBUFS) => Ok(Refresh::Overflow),
            Err(e) => Err(e.into()),
        }
    }

    fn dump(&mut self) -> io::Result<Self::State> {
        super::dump_drbd_934_state()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Mock {
        log: Vec<&'static str>,
        groups: Vec<io::Result<(u16, u32)>>,
        wake: Option<io::Result<Refresh>>,
        dumps: Vec<io::Result<u32>>,
        subscribe: Option<io::Error>,
    }

    impl Mock {
        fn new(groups: usize, wake: io::Result<Refresh>, dumps: Vec<io::Result<u32>>) -> Self {
            Self {
                log: Vec::new(),
                groups: (0..groups).map(|_| Ok((35, 9))).collect(),
                wake: Some(wake),
                dumps,
                subscribe: None,
            }
        }
    }

    impl Ops for Mock {
        type State = u32;
        fn group(&mut self) -> io::Result<(u16, u32)> {
            self.log.push("group");
            self.groups.remove(0)
        }
        fn subscribe(&mut self, group: u32) -> io::Result<()> {
            assert_eq!(group, 9);
            self.log.push("subscribe");
            self.subscribe.take().map_or(Ok(()), Err)
        }
        fn wait(&mut self) -> io::Result<Refresh> {
            self.log.push("wait");
            self.wake.take().unwrap()
        }
        fn dump(&mut self) -> io::Result<u32> {
            self.log.push("dump");
            self.dumps.remove(0)
        }
    }

    const ORDER: [&str; 9] = [
        "group",
        "subscribe",
        "group",
        "dump",
        "group",
        "wait",
        "group",
        "dump",
        "group",
    ];

    #[test]
    fn every_wakeup_only_invalidates_and_redumps() {
        for reason in [
            Refresh::Event,
            Refresh::Timeout,
            Refresh::Overflow,
            Refresh::AmbiguousAck,
        ] {
            let mut ops = Mock::new(5, Ok(reason), vec![Ok(1), Ok(2)]);
            // The initial snapshot (1) is never returned.
            assert_eq!(watch(&mut ops).unwrap(), (2, reason));
            assert_eq!(ops.log, ORDER);
        }
    }

    #[test]
    fn failures_never_fall_back_to_initial_state() {
        let mut ops = Mock::new(
            5,
            Ok(Refresh::Event),
            vec![Ok(1), Err(ErrorKind::Interrupted.into())],
        );
        assert!(watch(&mut ops).is_err());
        assert_eq!(ops.log, ORDER[..8]);

        let mut ops = Mock::new(5, Ok(Refresh::Event), vec![Ok(1), Ok(2)]);
        ops.groups[3] = Ok((36, 9));
        assert!(watch(&mut ops).is_err());
        assert_eq!(ops.log, ORDER[..7]);

        let mut ops = Mock::new(5, Ok(Refresh::Event), vec![Ok(1), Ok(2)]);
        ops.groups[4] = Ok((35, 10));
        assert!(watch(&mut ops).is_err());
        assert_eq!(ops.log, ORDER);

        let mut ops = Mock::new(5, Ok(Refresh::Event), vec![Ok(1), Ok(2)]);
        ops.groups[2] = Ok((36, 9));
        assert!(watch(&mut ops).is_err());
        assert_eq!(ops.log, ORDER[..5]);

        let mut ops = Mock::new(5, Err(ErrorKind::Other.into()), vec![Ok(1), Ok(2)]);
        assert!(watch(&mut ops).is_err());
        assert_eq!(ops.log, ORDER[..6]);

        let mut ops = Mock::new(5, Ok(Refresh::Event), vec![Ok(1), Ok(2)]);
        ops.subscribe = Some(ErrorKind::PermissionDenied.into());
        assert!(watch(&mut ops).is_err());
        assert_eq!(ops.log, ORDER[..2]);

        let mut ops = Mock::new(0, Ok(Refresh::Event), vec![]);
        ops.groups.push(Err(ErrorKind::Unsupported.into()));
        assert!(watch(&mut ops).is_err());
        assert_eq!(ops.log, ["group"]);
    }

    #[test]
    fn overflow_and_ambiguous_ack_require_a_complete_stable_refresh() {
        for reason in [Refresh::Overflow, Refresh::AmbiguousAck] {
            let mut ops = Mock::new(
                5,
                Ok(reason),
                vec![Ok(1), Err(ErrorKind::InvalidData.into())],
            );
            assert_eq!(watch(&mut ops).unwrap_err().kind(), ErrorKind::InvalidData);
            assert_eq!(ops.log, ORDER[..8]);
            for (index, changed, calls) in [(3, (36, 9), 7), (4, (35, 10), 9)] {
                let mut ops = Mock::new(5, Ok(reason), vec![Ok(1), Ok(2)]);
                ops.groups[index] = Ok(changed);
                assert_eq!(watch(&mut ops).unwrap_err().kind(), ErrorKind::Interrupted);
                assert_eq!(ops.log, ORDER[..calls]);
            }
        }
    }

    #[test]
    fn recovery_redumps_without_waiting() {
        let mut ops = Mock::new(3, Ok(Refresh::Event), vec![Ok(7)]);
        assert_eq!(recover(&mut ops).unwrap(), (7, Refresh::Recovery));
        assert_eq!(ops.log, ["group", "group", "dump", "group"]);
        assert!(ops.wake.is_some());

        let mut ops = Mock::new(3, Ok(Refresh::Event), vec![Ok(7)]);
        ops.groups[2] = Ok((35, 10));
        assert!(recover(&mut ops).is_err());
    }
}
