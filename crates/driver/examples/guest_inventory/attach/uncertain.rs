//! Uncertain native diskful exchange: after any exchange error (including
//! errors raised before the request may have been sent) run exactly one
//! fresh full native resnapshot and stop this attempt regardless of what it
//! shows. The diagnostic carries only the original error kind, the refresh
//! reason and record counts; never identities, requests or raw data.

use drbd_csi::genl::{Drbd934State, Refresh};
use std::io;

/// Runs `exchange`; on error calls `resnapshot` exactly once and always
/// returns a terminal error. Never retries, waits for events or cleans up.
pub fn guarded(
    exchange: impl FnOnce() -> io::Result<()>,
    resnapshot: impl FnOnce() -> io::Result<(Drbd934State, Refresh)>,
) -> Result<(), String> {
    let err = match exchange() {
        Ok(()) => return Ok(()),
        Err(e) => e,
    };
    let refresh = match resnapshot() {
        Ok((s, why)) => format!(
            "{why:?} resources={} devices={} connections={} peer_devices={}",
            s.resources.len(),
            s.devices.len(),
            s.connections.len(),
            s.peer_devices.len()
        ),
        Err(e) => format!("unavailable ({:?})", e.kind()),
    };
    Err(format!(
        "uncertain native exchange ({:?}); refresh {refresh}; attempt stopped",
        err.kind()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::io::ErrorKind;

    fn empty() -> Drbd934State {
        Drbd934State {
            resources: vec![],
            devices: vec![],
            connections: vec![],
            peer_devices: vec![],
        }
    }

    /// Fake kernel: a command that applies its effect, then loses the ACK.
    struct Kernel {
        applied: Cell<usize>,
        sends: Cell<usize>,
        dumps: Cell<usize>,
    }

    impl Kernel {
        fn new() -> Self {
            Kernel {
                applied: Cell::new(0),
                sends: Cell::new(0),
                dumps: Cell::new(0),
            }
        }
        fn send(&self, lose: bool) -> io::Result<()> {
            self.sends.set(self.sends.get() + 1);
            self.applied.set(self.applied.get() + 1);
            if lose {
                Err(io::Error::new(ErrorKind::TimedOut, "secret-id raw-frame"))
            } else {
                Ok(())
            }
        }
        fn dump(&self, r: io::Result<Drbd934State>) -> io::Result<(Drbd934State, Refresh)> {
            self.dumps.set(self.dumps.get() + 1);
            r.map(|s| (s, Refresh::Recovery))
        }
    }

    /// Forward sequence that stops at the first error, as run_with does.
    fn sequence(
        k: &Kernel,
        lose_at: Option<usize>,
        dump: fn() -> io::Result<Drbd934State>,
    ) -> Result<(), String> {
        for i in 0..4 {
            guarded(|| k.send(lose_at == Some(i)), || k.dump(dump()))?;
        }
        Ok(())
    }

    #[test]
    fn success_skips_recovery() {
        let k = Kernel::new();
        assert!(sequence(&k, None, || Ok(empty())).is_ok());
        assert_eq!((k.sends.get(), k.dumps.get()), (4, 0));
    }

    #[test]
    fn lost_ack_after_applied_effect_is_terminal_with_one_dump() {
        let k = Kernel::new();
        let e = sequence(&k, Some(1), || Ok(empty())).unwrap_err();
        assert_eq!((k.sends.get(), k.applied.get(), k.dumps.get()), (2, 2, 1));
        assert!(e.contains("TimedOut") && e.contains("Recovery"), "{e}");
        assert!(!e.contains("secret") && !e.contains("raw"), "{e}");
    }

    #[test]
    fn failed_dump_still_terminal() {
        let k = Kernel::new();
        let e = sequence(&k, Some(0), || Err(ErrorKind::InvalidData.into())).unwrap_err();
        assert_eq!((k.sends.get(), k.dumps.get()), (1, 1));
        assert!(e.contains("unavailable (InvalidData)"), "{e}");
    }

    #[test]
    fn expected_and_unexpected_complete_state_both_terminal() {
        // A lost Attach reply may leave the expected backing in place
        // or no resource at all. Neither result permits the next send.
        for (dump, counts) in [
            (
                (|| Ok(super::super::expected(3, "csi42"))) as fn() -> io::Result<Drbd934State>,
                "resources=1 devices=1 connections=0 peer_devices=0",
            ),
            (
                || Ok(empty()),
                "resources=0 devices=0 connections=0 peer_devices=0",
            ),
        ] {
            let k = Kernel::new();
            let error = sequence(&k, Some(2), dump).unwrap_err();
            assert_eq!((k.sends.get(), k.dumps.get()), (3, 1));
            assert!(error.contains(counts) && !error.contains("csi42"));
        }
    }

    mod transport {
        use super::super::super::{live, plan};
        use super::*;
        use nix::errno::Errno;
        use nix::sys::socket::NetlinkAddr;
        use std::cell::RefCell;

        const FAMILY: u16 = 30;
        const PORT: u32 = 77;
        const HOST: &str = "csi42";
        const NO_ERROR: i32 = 101;

        type Reply = io::Result<(Vec<u8>, Option<NetlinkAddr>)>;

        /// Same fixture shape as plan.rs: header echo plus code.
        fn reply(sent: &[u8], family: u16, code: i32, extra: &[u8]) -> Vec<u8> {
            let mut r = ((28 + extra.len()) as u32).to_ne_bytes().to_vec();
            r.extend(family.to_ne_bytes());
            r.extend([0, 0]);
            r.extend(&sent[8..24]);
            r.extend(code.to_ne_bytes());
            r.extend(extra);
            r
        }

        fn kernel() -> Option<NetlinkAddr> {
            Some(NetlinkAddr::new(0, 0))
        }

        #[derive(Debug, Eq, PartialEq)]
        struct Counts {
            sends: usize,
            recvs: usize,
            checks: usize,
            dumps: usize,
        }

        /// The last paired command, DelResource, through the real request,
        /// datagram and reply validation path inside `guarded`. The fake
        /// kernel accepts delivery (or a short send) and then answers via
        /// `answer`. Exactly one send is the no-resend/no-replay evidence.
        fn del_resource(
            short: bool,
            answer: impl FnOnce(&[u8]) -> Reply,
            dump: io::Result<Drbd934State>,
        ) -> (Result<(), String>, Counts) {
            let sent = RefCell::new(Vec::new());
            let (sends, recvs, checks, dumps) =
                (Cell::new(0), Cell::new(0), Cell::new(0), Cell::new(0));
            let mut answer = Some(answer);
            let mut dump = Some(dump);
            let result = guarded(
                || {
                    live::datagram(
                        FAMILY,
                        PORT,
                        |f, p| plan::request_for(plan::Cmd::DelResource, f, p, HOST, None),
                        |d| {
                            sends.set(sends.get() + 1);
                            *sent.borrow_mut() = d.to_vec();
                            Ok(if short { d.len() - 1 } else { d.len() })
                        },
                        |buf| {
                            recvs.set(recvs.get() + 1);
                            let (data, from) = (answer.take().unwrap())(&sent.borrow())?;
                            // Datagram truncation at the buffer size.
                            let n = data.len().min(buf.len());
                            buf[..n].copy_from_slice(&data[..n]);
                            Ok((n, from))
                        },
                        |data, s, f| {
                            checks.set(checks.get() + 1);
                            plan::check_reply(plan::Cmd::DelResource, data, s, f)
                        },
                    )
                },
                || {
                    dumps.set(dumps.get() + 1);
                    dump.take().unwrap().map(|s| (s, Refresh::Recovery))
                },
            );
            let counts = Counts {
                sends: sends.get(),
                recvs: recvs.get(),
                checks: checks.get(),
                dumps: dumps.get(),
            };
            (result, counts)
        }

        fn counts(sends: usize, recvs: usize, checks: usize, dumps: usize) -> Counts {
            Counts {
                sends,
                recvs,
                checks,
                dumps,
            }
        }

        fn terminal(r: Result<(), String>, kind: &str) {
            let e = r.unwrap_err();
            assert!(e.contains(kind) && e.contains("attempt stopped"), "{e}");
            assert!(!e.contains(HOST) && !e.contains("secret"), "{e}");
        }

        #[test]
        fn valid_correlated_reply_succeeds_without_refresh() {
            let (r, c) = del_resource(
                false,
                |s| Ok((reply(s, FAMILY, NO_ERROR, &[]), kernel())),
                Ok(empty()),
            );
            r.unwrap();
            assert_eq!(c, counts(1, 1, 1, 0));
        }

        #[test]
        fn lost_reply_after_delivery_recovers_once_even_if_empty_matches() {
            for (err, kind) in [
                (io::Error::new(ErrorKind::TimedOut, "secret"), "TimedOut"),
                (ErrorKind::WouldBlock.into(), "WouldBlock"),
                (Errno::EAGAIN.into(), "WouldBlock"),
                (Errno::ENOBUFS.into(), "("),
            ] {
                let mut err = Some(err);
                let (r, c) = del_resource(false, |_| Err(err.take().unwrap()), Ok(empty()));
                assert_eq!(c, counts(1, 1, 0, 1));
                let e = r.as_ref().unwrap_err().clone();
                assert!(e.contains("Recovery resources=0 devices=0"), "{e}");
                terminal(r, kind);
            }
        }

        #[test]
        fn short_send_never_receives() {
            let (r, c) = del_resource(true, |_| unreachable!(), Ok(empty()));
            assert_eq!(c, counts(1, 0, 0, 1));
            terminal(r, "InvalidData");
        }

        #[test]
        fn foreign_sender_is_never_parsed() {
            for from in [
                None,
                Some(NetlinkAddr::new(1, 0)),
                Some(NetlinkAddr::new(0, 1)),
            ] {
                let (r, c) = del_resource(
                    false,
                    move |s| Ok((reply(s, FAMILY, NO_ERROR, &[]), from)),
                    Ok(empty()),
                );
                assert_eq!(c, counts(1, 1, 0, 1));
                terminal(r, "InvalidData");
            }
        }

        #[test]
        fn oversize_is_rejected_before_check() {
            let (r, c) = del_resource(
                false,
                |s| {
                    let extra = vec![0; plan::MAX_REPLY - 27];
                    Ok((reply(s, FAMILY, NO_ERROR, &extra), kernel()))
                },
                Ok(empty()),
            );
            assert_eq!(c, counts(1, 1, 0, 1));
            terminal(r, "InvalidData");
        }

        #[test]
        fn malformed_or_foreign_reply_is_terminal() {
            type Make = fn(&[u8]) -> Vec<u8>;
            let cases: [(Make, &str); 6] = [
                (
                    |s| reply(s, FAMILY, NO_ERROR, &[])[..27].to_vec(),
                    "InvalidData",
                ),
                (|s| reply(s, FAMILY + 1, NO_ERROR, &[]), "InvalidData"),
                (
                    |s| {
                        let mut r = reply(s, FAMILY, NO_ERROR, &[]);
                        r[8] ^= 1; // foreign sequence
                        r
                    },
                    "InvalidData",
                ),
                (
                    |s| {
                        let mut r = reply(s, FAMILY, NO_ERROR, &[]);
                        r[12] ^= 1; // foreign port
                        r
                    },
                    "InvalidData",
                ),
                (
                    |s| {
                        let mut r = reply(s, FAMILY, NO_ERROR, &[0; 4]);
                        r[0..4].copy_from_slice(&28u32.to_ne_bytes());
                        r
                    },
                    "InvalidData",
                ),
                (|s| reply(s, FAMILY, 1, &[]), "Other"),
            ];
            for (make, kind) in cases {
                let (r, c) = del_resource(false, |s| Ok((make(s), kernel())), Ok(empty()));
                assert_eq!(c, counts(1, 1, 1, 1));
                terminal(r, kind);
            }
        }

        #[test]
        fn failed_recovery_after_lost_reply_is_terminal() {
            let (r, c) = del_resource(
                false,
                |_| Err(ErrorKind::TimedOut.into()),
                Err(ErrorKind::InvalidData.into()),
            );
            assert_eq!(c, counts(1, 1, 0, 1));
            let e = r.as_ref().unwrap_err().clone();
            assert!(e.contains("unavailable (InvalidData)"), "{e}");
            terminal(r, "TimedOut");
        }
    }

    #[test]
    fn pre_send_error_still_resnapshots_once() {
        let dumps = Cell::new(0);
        let e = guarded(
            || Err(ErrorKind::Unsupported.into()),
            || {
                dumps.set(dumps.get() + 1);
                Err(ErrorKind::Other.into())
            },
        )
        .unwrap_err();
        assert_eq!(dumps.get(), 1);
        assert!(e.contains("Unsupported"), "{e}");
    }
}
