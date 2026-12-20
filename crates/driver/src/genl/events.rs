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
    /// All four dumps on fresh sockets, each checkpoint (including before the
    /// first dump) required to see exactly `pin` = (family ID, group ID).
    fn dump(&mut self, pin: (u16, u32)) -> io::Result<Self::State>;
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
    let state = ops.dump(expected)?;
    if ops.group()? != expected {
        return Err(changed());
    }
    Ok(state)
}

pub(super) fn watch<O: Ops>(ops: &mut O) -> io::Result<(O::State, Refresh)> {
    watch_with(ops, || Ok(()))
}

/// `after_baseline` runs once, only after the initial refresh and its group
/// recheck succeeded, and before the single wait. Its failure stops the
/// watch without waiting and without returning any state.
fn watch_with<O: Ops>(
    ops: &mut O,
    after_baseline: impl FnOnce() -> io::Result<()>,
) -> io::Result<(O::State, Refresh)> {
    let expected = begin(ops)?;
    after_baseline()?;
    finish(ops, expected)
}

/// Phase one: verified group, exactly one subscription, then a complete
/// baseline refresh that is dropped. Returns the pinned (family, group).
fn begin<O: Ops>(ops: &mut O) -> io::Result<(u16, u32)> {
    let expected = ops.group()?;
    ops.subscribe(expected.1)?;
    // Taken only so a change can race the subscription; never returned.
    drop(refresh(ops, expected)?);
    Ok(expected)
}

/// Phase two: one wait on the already subscribed socket, then a complete
/// fresh refresh bracketed by the pinned group, for every reason.
fn finish<O: Ops>(ops: &mut O, expected: (u16, u32)) -> io::Result<(O::State, Refresh)> {
    let reason = ops.wait()?;
    Ok((refresh(ops, expected)?, reason))
}

/// Two-phase watch whose subscription spans the caller's guarded interval.
/// Not Clone; `finish` consumes it, so it waits at most once.
pub(super) struct Trial<O: Ops> {
    ops: O,
    expected: (u16, u32),
}

impl<O: Ops> Trial<O> {
    pub(super) fn begin(mut ops: O) -> io::Result<Self> {
        let expected = begin(&mut ops)?;
        Ok(Self { ops, expected })
    }

    pub(super) fn finish(mut self) -> io::Result<(O::State, Refresh)> {
        finish(&mut self.ops, self.expected)
    }
}

pub(super) fn recover<O: Ops>(ops: &mut O) -> io::Result<(O::State, Refresh)> {
    let expected = ops.group()?;
    Ok((refresh(ops, expected)?, Refresh::Recovery))
}

#[cfg(target_os = "linux")]
#[derive(Default)]
pub(super) struct Live {
    socket: Option<netlink_sys::Socket>,
    /// Trial only: SO_RCVBUF 1024 on this socket, as in `Starved`.
    starved: bool,
}

#[cfg(target_os = "linux")]
impl Live {
    pub(super) fn starved() -> Self {
        Self {
            socket: None,
            starved: true,
        }
    }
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
        if self.starved {
            setsockopt(&socket, sockopt::RcvBuf, &1024)?;
        }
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

    fn dump(&mut self, pin: (u16, u32)) -> io::Result<Self::State> {
        super::resources::dump_state_pinned(pin)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::cell::RefCell;
    use std::rc::Rc;

    struct Mock {
        log: Vec<&'static str>,
        /// Mirrors `log` so a hook can record its position in the order.
        trace: Rc<RefCell<Vec<&'static str>>>,
        groups: Vec<io::Result<(u16, u32)>>,
        wake: Option<io::Result<Refresh>>,
        dumps: Vec<io::Result<u32>>,
        subscribe: Option<io::Error>,
        /// Pins delivered to each dump, in order.
        pins: Vec<(u16, u32)>,
        /// What the dump's inner checkpoints observe; `None` means the pin.
        inner: Option<(u16, u32)>,
    }

    impl Mock {
        fn new(groups: usize, wake: io::Result<Refresh>, dumps: Vec<io::Result<u32>>) -> Self {
            Self {
                log: Vec::new(),
                trace: Rc::default(),
                groups: (0..groups).map(|_| Ok((35, 9))).collect(),
                wake: Some(wake),
                dumps,
                subscribe: None,
                pins: Vec::new(),
                inner: None,
            }
        }

        fn push(&mut self, call: &'static str) {
            self.log.push(call);
            self.trace.borrow_mut().push(call);
        }
    }

    impl Ops for Mock {
        type State = u32;
        fn group(&mut self) -> io::Result<(u16, u32)> {
            self.push("group");
            self.groups.remove(0)
        }
        fn subscribe(&mut self, group: u32) -> io::Result<()> {
            assert_eq!(group, 9);
            self.push("subscribe");
            self.subscribe.take().map_or(Ok(()), Err)
        }
        fn wait(&mut self) -> io::Result<Refresh> {
            self.push("wait");
            self.wake.take().unwrap()
        }
        fn dump(&mut self, pin: (u16, u32)) -> io::Result<u32> {
            self.push("dump");
            self.pins.push(pin);
            // Same shared comparison the real inner checkpoints use.
            super::super::same_pin(pin, self.inner.unwrap_or(pin))?;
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
    fn dump_receives_exact_outer_pin() {
        let mut ops = Mock::new(5, Ok(Refresh::Event), vec![Ok(1), Ok(2)]);
        assert_eq!(watch(&mut ops).unwrap(), (2, Refresh::Event));
        assert_eq!(ops.pins, [(35, 9), (35, 9)]);

        let mut ops = Mock::new(3, Ok(Refresh::Event), vec![Ok(7)]);
        assert_eq!(recover(&mut ops).unwrap(), (7, Refresh::Recovery));
        assert_eq!(ops.pins, [(35, 9)]);
    }

    #[test]
    fn inner_group_drift_discards_despite_matching_outer() {
        // Outer checks always see (35, 9); an inner checkpoint sees a
        // group-only rotation (or family-only drift) under the other ID.
        for inner in [(35, 10), (36, 9)] {
            let mut ops = Mock::new(5, Ok(Refresh::Event), vec![Ok(1), Ok(2)]);
            ops.inner = Some(inner);
            let err = watch(&mut ops).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::Interrupted);
            assert_eq!(ops.log, ["group", "subscribe", "group", "dump"]);
            assert_eq!(ops.dumps.len(), 2, "no second dump");
            assert!(ops.wake.is_some());

            let mut ops = Mock::new(3, Ok(Refresh::Event), vec![Ok(7)]);
            ops.inner = Some(inner);
            assert_eq!(
                recover(&mut ops).unwrap_err().kind(),
                ErrorKind::Interrupted
            );
            assert_eq!(ops.log, ["group", "group", "dump"]);
        }
    }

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

    fn hooked(ops: &mut Mock, hook: io::Result<()>) -> io::Result<(u32, Refresh)> {
        let trace = Rc::clone(&ops.trace);
        watch_with(ops, move || {
            trace.borrow_mut().push("hook");
            hook
        })
    }

    const HOOKED: [&str; 10] = [
        "group",
        "subscribe",
        "group",
        "dump",
        "group",
        "hook",
        "wait",
        "group",
        "dump",
        "group",
    ];

    #[test]
    fn hook_runs_once_after_verified_baseline_and_before_wait() {
        let mut ops = Mock::new(5, Ok(Refresh::Overflow), vec![Ok(1), Ok(2)]);
        assert_eq!(hooked(&mut ops, Ok(())).unwrap(), (2, Refresh::Overflow));
        assert_eq!(*ops.trace.borrow(), HOOKED);
        assert_eq!(ops.log, ORDER);
    }

    #[test]
    fn hook_failure_stops_before_wait_without_state() {
        let mut ops = Mock::new(5, Ok(Refresh::Overflow), vec![Ok(1), Ok(2)]);
        let err = hooked(&mut ops, Err(ErrorKind::PermissionDenied.into())).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::PermissionDenied);
        assert_eq!(*ops.trace.borrow(), HOOKED[..6]);
        assert!(ops.wake.is_some());
    }

    #[test]
    fn hook_never_runs_when_setup_or_baseline_fails() {
        // Subscribe failure, baseline dump failure, baseline group drift.
        let mut ops = Mock::new(5, Ok(Refresh::Overflow), vec![Ok(1), Ok(2)]);
        ops.subscribe = Some(ErrorKind::PermissionDenied.into());
        assert!(hooked(&mut ops, Ok(())).is_err());
        assert_eq!(*ops.trace.borrow(), HOOKED[..2]);

        let mut ops = Mock::new(
            5,
            Ok(Refresh::Overflow),
            vec![Err(ErrorKind::InvalidData.into())],
        );
        assert!(hooked(&mut ops, Ok(())).is_err());
        assert_eq!(*ops.trace.borrow(), HOOKED[..4]);

        for index in [1, 2] {
            let mut ops = Mock::new(5, Ok(Refresh::Overflow), vec![Ok(1), Ok(2)]);
            ops.groups[index] = Ok((35, 10));
            assert!(hooked(&mut ops, Ok(())).is_err());
            assert_eq!(*ops.trace.borrow(), HOOKED[..2 * index + 1]);
            assert!(ops.wake.is_some());
        }
    }

    #[test]
    fn hooked_overflow_never_returns_stale_state() {
        let mut ops = Mock::new(
            5,
            Ok(Refresh::Overflow),
            vec![Ok(1), Err(ErrorKind::InvalidData.into())],
        );
        assert_eq!(
            hooked(&mut ops, Ok(())).unwrap_err().kind(),
            ErrorKind::InvalidData
        );
        assert_eq!(*ops.trace.borrow(), HOOKED[..9]);

        for (index, changed, calls) in [(3, (36, 9), 8), (4, (35, 10), 10)] {
            let mut ops = Mock::new(5, Ok(Refresh::Overflow), vec![Ok(1), Ok(2)]);
            ops.groups[index] = Ok(changed);
            assert_eq!(
                hooked(&mut ops, Ok(())).unwrap_err().kind(),
                ErrorKind::Interrupted
            );
            assert_eq!(*ops.trace.borrow(), HOOKED[..calls]);
        }
    }

    #[test]
    fn trial_splits_the_same_order_across_the_caller_interval() {
        for reason in [
            Refresh::Event,
            Refresh::Timeout,
            Refresh::Overflow,
            Refresh::AmbiguousAck,
        ] {
            let ops = Mock::new(5, Ok(reason), vec![Ok(1), Ok(2)]);
            let trace = Rc::clone(&ops.trace);
            let trial = Trial::begin(ops).unwrap();
            // Begin stops after the verified, dropped baseline.
            assert_eq!(*trace.borrow(), ORDER[..5]);
            trace.borrow_mut().push("caller");
            assert_eq!(trial.finish().unwrap(), (2, reason));
            assert_eq!(
                *trace.borrow(),
                HOOKED.map(|c| if c == "hook" { "caller" } else { c })
            );
        }
    }

    #[test]
    fn trial_rejects_setup_baseline_wait_and_drift() {
        // Setup and baseline failures never yield a trial.
        let mut ops = Mock::new(5, Ok(Refresh::Event), vec![Ok(1), Ok(2)]);
        ops.subscribe = Some(ErrorKind::PermissionDenied.into());
        assert!(Trial::begin(ops).is_err());
        let ops = Mock::new(
            5,
            Ok(Refresh::Event),
            vec![Err(ErrorKind::InvalidData.into())],
        );
        assert!(Trial::begin(ops).is_err());
        for index in [0, 1, 2] {
            let mut ops = Mock::new(5, Ok(Refresh::Event), vec![Ok(1), Ok(2)]);
            ops.groups[index] = if index == 0 {
                Err(ErrorKind::Unsupported.into())
            } else {
                Ok((35, 10))
            };
            assert!(Trial::begin(ops).is_err());
        }
        // Wait, final dump and group drift after begin: no state.
        let ops = Mock::new(5, Err(ErrorKind::Other.into()), vec![Ok(1), Ok(2)]);
        assert!(Trial::begin(ops).unwrap().finish().is_err());
        for reason in [Refresh::Overflow, Refresh::Timeout] {
            let ops = Mock::new(
                5,
                Ok(reason),
                vec![Ok(1), Err(ErrorKind::InvalidData.into())],
            );
            let e = Trial::begin(ops).unwrap().finish().unwrap_err();
            assert_eq!(e.kind(), ErrorKind::InvalidData);
            for (index, changed) in [(3, (36, 9)), (4, (35, 10))] {
                let mut ops = Mock::new(5, Ok(reason), vec![Ok(1), Ok(2)]);
                ops.groups[index] = Ok(changed);
                let e = Trial::begin(ops).unwrap().finish().unwrap_err();
                assert_eq!(e.kind(), ErrorKind::Interrupted);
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

    /// Real `Live` adapter with a tiny receive buffer and a dump counter.
    #[cfg(target_os = "linux")]
    struct Starved {
        live: Live,
        dumps: usize,
    }

    #[cfg(target_os = "linux")]
    impl Ops for Starved {
        type State = super::super::Drbd934State;
        fn group(&mut self) -> io::Result<(u16, u32)> {
            self.live.group()
        }
        fn subscribe(&mut self, group: u32) -> io::Result<()> {
            use nix::sys::socket::{setsockopt, sockopt};
            self.live.subscribe(group)?;
            let socket = self
                .live
                .socket
                .as_ref()
                .ok_or_else(|| io::Error::from(ErrorKind::NotConnected))?;
            setsockopt(socket, sockopt::RcvBuf, &1024)?;
            Ok(())
        }
        fn wait(&mut self) -> io::Result<Refresh> {
            self.live.wait()
        }
        fn dump(&mut self, pin: (u16, u32)) -> io::Result<Self::State> {
            self.dumps += 1;
            self.live.dump(pin)
        }
    }

    /// Read-only probe of real multicast ENOBUFS recovery. Requires a fresh
    /// disposable paired guest with the DRBD 9.3.4 module (usermode helper
    /// disabled) held at paired Ready, while an independent normal driver
    /// lifecycle generates events after `OverflowReady` is printed. Run only
    /// explicitly: `cargo test -p drbd-csi --lib genl::events::tests::overflow_recovery_on_disposable_guest
    /// -- --ignored --exact --nocapture`. Issues no command; no retries.
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "needs a fresh disposable paired DRBD 9.3.4 guest and an independent event source"]
    fn overflow_recovery_on_disposable_guest() {
        use std::io::Write;
        let mut ops = Starved {
            live: Live::default(),
            dumps: 0,
        };
        let result = watch_with(&mut ops, || {
            let mut out = io::stdout().lock();
            writeln!(out)?;
            writeln!(out, "OverflowReady")?;
            out.flush()?;
            std::thread::sleep(std::time::Duration::from_secs(15));
            Ok(())
        });
        // Diagnostics never include state or event contents.
        let (state, reason) = match result {
            Ok(ok) => ok,
            Err(e) => panic!("watch failed: {:?}", e.kind()),
        };
        assert!(
            reason == Refresh::Overflow,
            "expected Overflow, got {reason:?}"
        );
        assert!(ops.dumps == 2, "expected two full dumps, got {}", ops.dumps);
        assert!(
            !state.resources.is_empty(),
            "refreshed state has no resources"
        );
        let fresh = match super::super::dump_drbd_934_state() {
            Ok(fresh) => fresh,
            Err(e) => panic!("independent dump failed: {:?}", e.kind()),
        };
        assert!(
            state == fresh,
            "refreshed state differs from independent dump"
        );
    }
}
