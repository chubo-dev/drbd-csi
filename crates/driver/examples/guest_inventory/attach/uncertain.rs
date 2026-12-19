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
