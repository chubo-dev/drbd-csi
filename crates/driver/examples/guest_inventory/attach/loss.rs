//! Test-only, thread-local fault observer for `Live::send` (compiled only
//! under `cfg(test)`; there is no production switch). Unarmed it is a pure
//! pass-through. Armed by one scoped `Arm`, it records every attempted send,
//! and only after a verified successful final `Admin(DelResource)` with
//! side `None` substitutes `io::ErrorKind::TimedOut` inside
//! `uncertain::guarded`. This suppresses an already verified success; it is
//! not real packet loss. The real `recover_drbd_934_state` result is
//! recorded (reason and record counts only) and returned unchanged. After
//! the injection every further send is blocked before the exchange.

use super::{SEQUENCE, Step, plan};
use drbd_csi::genl::{Drbd934State, Refresh};
use std::cell::RefCell;
use std::io;

/// What the armed observer saw. Never holds bytes, names or identities.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Record {
    pub(super) sends: Vec<Step>,
    pub injected: usize,
    pub blocked: usize,
    /// Per resnapshot: Ok((reason, [resources, devices, connections,
    /// peer_devices])) or the error kind.
    pub recoveries: Vec<Result<(String, [usize; 4]), io::ErrorKind>>,
}

impl Record {
    /// Exactly the 12 ordered steps, one injection, nothing blocked and one
    /// Recovery resnapshot showing four empty tables.
    pub fn exact(&self) -> Result<(), String> {
        if self.sends != SEQUENCE {
            return Err(format!(
                "sent {} steps, not the exact sequence",
                self.sends.len()
            ));
        }
        if self.injected != 1 {
            return Err(format!("{} injections", self.injected));
        }
        if self.blocked != 0 {
            return Err(format!("{} blocked sends", self.blocked));
        }
        match self.recoveries.as_slice() {
            [Ok((why, [0, 0, 0, 0]))] if why == "Recovery" => Ok(()),
            [Ok((why, _))] if why != "Recovery" => Err("wrong recovery reason".into()),
            [Ok(_)] => Err("residual native state".into()),
            [Err(k)] => Err(format!("resnapshot failed ({k:?})")),
            r => Err(format!("{} recoveries", r.len())),
        }
    }
}

thread_local! {
    static ARMED: RefCell<Option<Record>> = const { RefCell::new(None) };
}

/// Scoped arming. Dropping (or `finish`) disarms this thread.
pub struct Arm(());

impl Arm {
    pub fn new() -> Result<Self, String> {
        ARMED.with(|a| {
            let mut a = a.borrow_mut();
            if a.is_some() {
                return Err("observer already armed".into());
            }
            *a = Some(Record::default());
            Ok(Arm(()))
        })
    }
    pub fn finish(self) -> Record {
        ARMED.with(|a| a.borrow_mut().take()).unwrap_or_default()
    }
}

impl Drop for Arm {
    fn drop(&mut self) {
        ARMED.with(|a| a.borrow_mut().take());
    }
}

/// Before the exchange: armed and already injected refuses the send.
pub(super) fn before(_step: Step) -> io::Result<()> {
    ARMED.with(|a| match a.borrow_mut().as_mut() {
        Some(r) if r.injected > 0 => {
            r.blocked += 1;
            Err(io::ErrorKind::PermissionDenied.into())
        }
        _ => Ok(()),
    })
}

/// After the real exchange and reply validation. Only a verified `Ok` of
/// the final DelResource with side `None` is replaced, once.
pub(super) fn after(step: Step, side: Option<plan::Side>, r: io::Result<()>) -> io::Result<()> {
    ARMED.with(|a| {
        let mut a = a.borrow_mut();
        let Some(rec) = a.as_mut() else {
            return r;
        };
        rec.sends.push(step);
        let last = rec.sends.len() == SEQUENCE.len();
        if r.is_ok()
            && last
            && rec.injected == 0
            && side.is_none()
            && step == Step::Admin(plan::Cmd::DelResource)
        {
            rec.injected += 1;
            return Err(io::ErrorKind::TimedOut.into());
        }
        r
    })
}

/// Non-device test aid: feeds the 12 steps as verified successes through
/// `after` on the armed thread; returns how many came back `TimedOut`.
pub fn feed_verified_sequence() -> usize {
    SEQUENCE
        .iter()
        .filter(
            |&&s| matches!(after(s, None, Ok(())), Err(e) if e.kind() == io::ErrorKind::TimedOut),
        )
        .count()
}

/// Drops the last recorded send (tests of truncated records only).
pub fn truncate(rec: &mut Record) {
    rec.sends.pop();
}

/// Records the real resnapshot outcome without altering it.
pub fn recovered(r: io::Result<(Drbd934State, Refresh)>) -> io::Result<(Drbd934State, Refresh)> {
    ARMED.with(|a| {
        if let Some(rec) = a.borrow_mut().as_mut() {
            rec.recoveries.push(match &r {
                Ok((s, why)) => Ok((
                    format!("{why:?}"),
                    [
                        s.resources.len(),
                        s.devices.len(),
                        s.connections.len(),
                        s.peer_devices.len(),
                    ],
                )),
                Err(e) => Err(e.kind()),
            });
        }
    });
    r
}

#[cfg(test)]
mod tests {
    use super::super::uncertain::guarded;
    use super::*;

    fn empty() -> Drbd934State {
        Drbd934State {
            resources: vec![],
            devices: vec![],
            connections: vec![],
            peer_devices: vec![],
        }
    }

    /// Drives `guarded` exactly as `Live::send` does, with a fake exchange.
    fn send(
        step: Step,
        side: Option<plan::Side>,
        ok: bool,
        dump: fn() -> io::Result<Drbd934State>,
    ) -> Result<(), String> {
        guarded(
            || {
                before(step)?;
                let r = if ok {
                    Ok(())
                } else {
                    Err(io::ErrorKind::InvalidData.into())
                };
                after(step, side, r)
            },
            || recovered(dump().map(|s| (s, Refresh::Recovery))),
        )
    }

    fn full(last_ok: bool, dump: fn() -> io::Result<Drbd934State>) -> (Result<(), String>, Record) {
        let arm = Arm::new().unwrap();
        let mut res = Ok(());
        for (i, &s) in SEQUENCE.iter().enumerate() {
            res = send(s, None, i + 1 < SEQUENCE.len() || last_ok, dump);
            if res.is_err() {
                break;
            }
        }
        (res, arm.finish())
    }

    #[test]
    fn unarmed_is_pass_through() {
        for &s in &SEQUENCE {
            assert_eq!(send(s, None, true, || Ok(empty())), Ok(()));
        }
        let e = send(SEQUENCE[11], None, false, || Ok(empty())).unwrap_err();
        assert!(e.contains("InvalidData"), "{e}");
    }

    #[test]
    fn only_verified_final_single_del_resource_is_injected() {
        let (r, rec) = full(true, || Ok(empty()));
        let e = r.unwrap_err();
        assert_eq!(
            e,
            "uncertain native exchange (TimedOut); refresh Recovery resources=0 devices=0 \
             connections=0 peer_devices=0; attempt stopped"
        );
        assert_eq!(rec.exact(), Ok(()));
    }

    #[test]
    fn no_injection_for_failure_side_or_non_final_step() {
        // Real failure of the final step is propagated, not replaced.
        let (r, rec) = full(false, || Ok(empty()));
        assert!(r.unwrap_err().contains("InvalidData"));
        assert_eq!(rec.injected, 0);
        assert!(rec.exact().is_err());
        // Paired side never injects.
        let arm = Arm::new().unwrap();
        for &s in &SEQUENCE {
            send(s, Some(plan::Side::Left), true, || Ok(empty())).unwrap();
        }
        let rec = arm.finish();
        assert_eq!((rec.injected, rec.recoveries.len()), (0, 0));
        // DelResource that is not the 12th send never injects.
        let arm = Arm::new().unwrap();
        send(SEQUENCE[11], None, true, || Ok(empty())).unwrap();
        assert_eq!(arm.finish().injected, 0);
    }

    #[test]
    fn sends_after_injection_are_blocked() {
        let arm = Arm::new().unwrap();
        for &s in &SEQUENCE {
            let _ = send(s, None, true, || Ok(empty()));
        }
        let e = send(SEQUENCE[0], None, true, || Ok(empty())).unwrap_err();
        assert!(e.contains("PermissionDenied"), "{e}");
        let rec = arm.finish();
        assert_eq!((rec.blocked, rec.sends.len()), (1, 12));
        assert!(rec.exact().is_err());
    }

    #[test]
    fn wrong_recovery_outcomes_fail_exact() {
        let (_, rec) = full(true, || Err(io::ErrorKind::InvalidData.into()));
        assert_eq!(rec.exact(), Err("resnapshot failed (InvalidData)".into()));
        let (_, rec) = full(true, || Ok(super::super::expected(11, "csi42")));
        assert_eq!(rec.exact(), Err("residual native state".into()));
        let mut rec = full(true, || Ok(empty())).1;
        rec.recoveries[0] = Ok(("Event".into(), [0; 4]));
        assert_eq!(rec.exact(), Err("wrong recovery reason".into()));
        let mut rec = full(true, || Ok(empty())).1;
        rec.recoveries.push(Ok(("Recovery".into(), [0; 4])));
        assert!(rec.exact().is_err());
        let mut rec = full(true, || Ok(empty())).1;
        rec.sends.pop();
        assert!(rec.exact().is_err());
    }

    #[test]
    fn arming_is_scoped_and_exclusive() {
        let a = Arm::new().unwrap();
        assert!(Arm::new().is_err());
        drop(a);
        let b = Arm::new().unwrap();
        assert_eq!(b.finish(), Record::default());
        assert!(after(SEQUENCE[11], None, Ok(())).is_ok());
    }
}
