//! Test-only, thread-local fault observer for `Live::send` (compiled only
//! under `cfg(test)`; there is no production switch). Unarmed it is a pure
//! pass-through. Armed by one scoped `Arm`, it records every attempted send
//! in one of two separate modes:
//!
//! - `Arm::new` (verified mode): only after a verified successful final
//!   `Admin(DelResource)` with side `None` substitutes
//!   `io::ErrorKind::TimedOut` inside `uncertain::guarded`. This suppresses
//!   an already verified success; it is not real packet loss.
//! - `Arm::unread` (unread mode): through `before_recv`, called by
//!   `live::exchange_with_before_recv` only after one full send and
//!   immediately before `recvfrom`, returns `TimedOut` for the final
//!   single-side `Admin(DelResource)` after the exact 11-step prefix. The
//!   reply is never received or checked, so the kernel result is unknown.
//!   This simulates application socket abandonment, not network loss.
//!   Unread mode never substitutes after the exchange.
//!
//! The two modes count injections separately so one verdict can never be
//! satisfied by the other. The real `recover_drbd_934_state` result is
//! recorded (reason and record counts only) and returned unchanged. After
//! either injection every further send is blocked before the exchange.

use super::{SEQUENCE, Step, plan};
use drbd_csi::genl::{Drbd934State, Refresh};
use std::cell::RefCell;
use std::io;

/// Which injection an `Arm` enables. Exactly one per arming.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Mode {
    /// Replace a verified final success (`after`).
    #[default]
    Verified,
    /// Abandon the final reply before `recvfrom` (`before_recv`).
    Unread,
}

/// What the armed observer saw. Never holds bytes, names or identities.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Record {
    pub mode: Mode,
    pub(super) sends: Vec<Step>,
    /// Verified-mode substitutions only.
    pub injected: usize,
    /// Unread-mode abandonments only.
    pub unread: usize,
    pub blocked: usize,
    /// Per resnapshot: Ok((reason, [resources, devices, connections,
    /// peer_devices])) or the error kind.
    pub recoveries: Vec<Result<(String, [usize; 4]), io::ErrorKind>>,
}

impl Record {
    /// Verified mode: exactly the 12 ordered steps, one substitution, no
    /// unread injection, nothing blocked and one Recovery resnapshot showing
    /// four empty tables.
    pub fn exact(&self) -> Result<(), String> {
        if self.mode != Mode::Verified {
            return Err("wrong observer mode".into());
        }
        if self.unread != 0 {
            return Err(format!("{} unread injections", self.unread));
        }
        if self.injected != 1 {
            return Err(format!("{} injections", self.injected));
        }
        self.common()
    }

    /// Unread mode: exactly the 12 ordered steps, one unread injection, no
    /// substitution, nothing blocked and one empty Recovery resnapshot.
    pub fn exact_unread(&self) -> Result<(), String> {
        if self.mode != Mode::Unread {
            return Err("wrong observer mode".into());
        }
        if self.injected != 0 {
            return Err(format!("{} injections", self.injected));
        }
        if self.unread != 1 {
            return Err(format!("{} unread injections", self.unread));
        }
        self.common()
    }

    fn common(&self) -> Result<(), String> {
        if self.sends != SEQUENCE {
            return Err(format!(
                "sent {} steps, not the exact sequence",
                self.sends.len()
            ));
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
    /// Verified mode (the existing suppression trial).
    pub fn new() -> Result<Self, String> {
        Self::with(Mode::Verified)
    }
    /// Unread mode (abandon the final reply before `recvfrom`).
    pub fn unread() -> Result<Self, String> {
        Self::with(Mode::Unread)
    }
    fn with(mode: Mode) -> Result<Self, String> {
        ARMED.with(|a| {
            let mut a = a.borrow_mut();
            if a.is_some() {
                return Err("observer already armed".into());
            }
            *a = Some(Record {
                mode,
                ..Record::default()
            });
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

/// Before the exchange: armed and already injected (either mode) refuses
/// the send.
pub(super) fn before(_step: Step) -> io::Result<()> {
    ARMED.with(|a| match a.borrow_mut().as_mut() {
        Some(r) if r.injected > 0 || r.unread > 0 => {
            r.blocked += 1;
            Err(io::ErrorKind::PermissionDenied.into())
        }
        _ => Ok(()),
    })
}

/// Unread mode only. Called after one full send, immediately before
/// `recvfrom`. Injects `TimedOut` once, for the final single-side
/// DelResource after exactly the 11 recorded prefix steps; otherwise Ok.
pub(super) fn before_recv(step: Step, side: Option<plan::Side>) -> io::Result<()> {
    ARMED.with(|a| {
        let mut a = a.borrow_mut();
        let Some(rec) = a.as_mut() else {
            return Ok(());
        };
        let last = SEQUENCE.len() - 1;
        if rec.mode == Mode::Unread
            && rec.unread == 0
            && rec.injected == 0
            && side.is_none()
            && step == Step::Admin(plan::Cmd::DelResource)
            && step == SEQUENCE[last]
            && rec.sends == SEQUENCE[..last]
        {
            rec.unread += 1;
            return Err(io::ErrorKind::TimedOut.into());
        }
        Ok(())
    })
}

/// After the real exchange and reply validation. Records the step. In
/// verified mode only, a verified `Ok` of the final DelResource with side
/// `None` is replaced, once. Unread mode never substitutes.
pub(super) fn after(step: Step, side: Option<plan::Side>, r: io::Result<()>) -> io::Result<()> {
    ARMED.with(|a| {
        let mut a = a.borrow_mut();
        let Some(rec) = a.as_mut() else {
            return r;
        };
        rec.sends.push(step);
        let last = rec.sends.len() == SEQUENCE.len();
        if rec.mode == Mode::Verified
            && r.is_ok()
            && last
            && rec.injected == 0
            && rec.unread == 0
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

/// Non-device test aid: feeds the 12 steps as full sends through
/// `before_recv` then `after` (the receive and check are skipped once
/// `before_recv` fails); returns how many came back `TimedOut`.
pub fn feed_unread_sequence() -> usize {
    SEQUENCE
        .iter()
        .filter(|&&s| {
            let r = before_recv(s, None);
            matches!(after(s, None, r), Err(e) if e.kind() == io::ErrorKind::TimedOut)
        })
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
            assert!(before_recv(s, None).is_ok());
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
        assert!(Arm::unread().is_err());
        drop(a);
        let b = Arm::new().unwrap();
        assert_eq!(b.finish(), Record::default());
        assert!(after(SEQUENCE[11], None, Ok(())).is_ok());
        let u = Arm::unread().unwrap();
        assert!(Arm::new().is_err());
        assert_eq!(u.finish().mode, Mode::Unread);
        assert!(before_recv(SEQUENCE[11], None).is_ok());
    }

    // ---- Unread mode, driven through the real `live::datagram`. ----

    #[derive(Default)]
    struct Counts {
        sends: usize,
        recvs: usize,
        checks: usize,
        recoveries: usize,
    }

    /// One `Live::send`-shaped dispatch: `before`, the real `datagram` with
    /// a fake send (full or short), a fake receive that first runs
    /// `before_recv` exactly as `exchange_with_before_recv` does, a fake
    /// check, then `after`, all inside the real `guarded`.
    fn unread_send(
        step: Step,
        side: Option<plan::Side>,
        short: bool,
        dump: fn() -> io::Result<Drbd934State>,
        c: &mut Counts,
    ) -> Result<(), String> {
        let (sends, recvs, checks, recs) =
            (&mut c.sends, &mut c.recvs, &mut c.checks, &mut c.recoveries);
        guarded(
            || {
                before(step)?;
                let r = super::super::live::datagram(
                    7,
                    9,
                    |_, _| vec![1, 2, 3, 4],
                    |b| {
                        *sends += 1;
                        Ok(if short { b.len() - 1 } else { b.len() })
                    },
                    |_buf| {
                        before_recv(step, side)?;
                        *recvs += 1;
                        Ok((0, Some(nix::sys::socket::NetlinkAddr::new(0, 0))))
                    },
                    |_, _, _| {
                        *checks += 1;
                        Ok(())
                    },
                );
                after(step, side, r)
            },
            || {
                *recs += 1;
                recovered(dump().map(|s| (s, Refresh::Recovery)))
            },
        )
    }

    fn unread_full(
        short_last: bool,
        dump: fn() -> io::Result<Drbd934State>,
    ) -> (Result<(), String>, Record, Counts) {
        let arm = Arm::unread().unwrap();
        let mut c = Counts::default();
        let mut res = Ok(());
        for (i, &s) in SEQUENCE.iter().enumerate() {
            let short = short_last && i + 1 == SEQUENCE.len();
            res = unread_send(s, None, short, dump, &mut c);
            if res.is_err() {
                break;
            }
        }
        (res, arm.finish(), c)
    }

    #[test]
    fn unread_full_send_abandons_final_reply_before_recv() {
        let (r, rec, c) = unread_full(false, || Ok(empty()));
        assert_eq!(
            r.unwrap_err(),
            "uncertain native exchange (TimedOut); refresh Recovery resources=0 devices=0 \
             connections=0 peer_devices=0; attempt stopped"
        );
        // 12 full sends; the 12th reply is neither received nor checked.
        assert_eq!((c.sends, c.recvs, c.checks, c.recoveries), (12, 11, 11, 1));
        assert_eq!((rec.unread, rec.injected), (1, 0));
        assert_eq!(rec.exact_unread(), Ok(()));
        // Mode separation: the old verdict refuses this record.
        assert_eq!(rec.exact(), Err("wrong observer mode".into()));
    }

    #[test]
    fn unread_short_send_never_injects() {
        let (r, rec, c) = unread_full(true, || Ok(empty()));
        assert!(r.unwrap_err().contains("InvalidData"));
        assert_eq!((c.sends, c.recvs, c.checks), (12, 11, 11));
        assert_eq!((rec.unread, rec.injected), (0, 0));
        assert!(rec.exact_unread().is_err());
    }

    #[test]
    fn unread_requires_exact_prefix_order_and_side() {
        // Final step alone (no prefix): no injection, the reply is read.
        let arm = Arm::unread().unwrap();
        let mut c = Counts::default();
        unread_send(SEQUENCE[11], None, false, || Ok(empty()), &mut c).unwrap();
        assert_eq!((arm.finish().unread, c.recvs), (0, 1));
        // Paired side: never injects.
        let arm = Arm::unread().unwrap();
        let mut c = Counts::default();
        for &s in &SEQUENCE {
            unread_send(s, Some(plan::Side::Left), false, || Ok(empty()), &mut c).unwrap();
        }
        let rec = arm.finish();
        assert_eq!((rec.unread, c.recvs, c.recoveries), (0, 12, 0));
        // Wrong order (prefix reversed): never injects.
        let arm = Arm::unread().unwrap();
        let mut c = Counts::default();
        for &s in SEQUENCE[..11].iter().rev().chain(&SEQUENCE[11..]) {
            unread_send(s, None, false, || Ok(empty()), &mut c).unwrap();
        }
        assert_eq!(arm.finish().unread, 0);
    }

    #[test]
    fn modes_never_satisfy_each_other() {
        // Verified mode never abandons a reply.
        let arm = Arm::new().unwrap();
        let mut c = Counts::default();
        let mut last = Ok(());
        for &s in &SEQUENCE {
            last = unread_send(s, None, false, || Ok(empty()), &mut c);
        }
        assert!(last.is_err());
        let rec = arm.finish();
        assert_eq!((rec.unread, rec.injected, c.recvs), (0, 1, 12));
        assert_eq!(rec.exact(), Ok(()));
        assert_eq!(rec.exact_unread(), Err("wrong observer mode".into()));
        // Unread mode never substitutes a verified success.
        let arm = Arm::unread().unwrap();
        for &s in &SEQUENCE {
            assert!(after(s, None, Ok(())).is_ok());
        }
        let rec = arm.finish();
        assert_eq!((rec.unread, rec.injected), (0, 0));
        // Forged counts in the wrong mode still fail.
        let (_, mut rec, _) = unread_full(false, || Ok(empty()));
        rec.injected = 1;
        assert!(rec.exact_unread().is_err());
        rec.mode = Mode::Verified;
        assert!(rec.exact().is_err());
    }

    #[test]
    fn unread_recovery_failure_and_residual_state_fail() {
        let (r, rec, c) = unread_full(false, || Err(io::ErrorKind::InvalidData.into()));
        assert!(r.is_err());
        assert_eq!(c.recoveries, 1);
        assert_eq!(
            rec.exact_unread(),
            Err("resnapshot failed (InvalidData)".into())
        );
        let (r, rec, c) = unread_full(false, || Ok(super::super::expected(11, "csi42")));
        assert!(r.is_err());
        assert_eq!(c.recoveries, 1);
        assert_eq!(rec.exact_unread(), Err("residual native state".into()));
    }

    #[test]
    fn unread_blocks_any_replay() {
        let arm = Arm::unread().unwrap();
        let mut c = Counts::default();
        for &s in &SEQUENCE {
            let _ = unread_send(s, None, false, || Ok(empty()), &mut c);
        }
        // Even after an empty Recovery, no further send reaches the socket.
        let e = unread_send(SEQUENCE[11], None, false, || Ok(empty()), &mut c).unwrap_err();
        assert!(e.contains("PermissionDenied"), "{e}");
        assert_eq!((c.sends, c.recvs), (12, 11));
        let rec = arm.finish();
        assert_eq!((rec.blocked, rec.sends.len()), (1, 12));
        assert!(rec.exact_unread().is_err());
    }
}
