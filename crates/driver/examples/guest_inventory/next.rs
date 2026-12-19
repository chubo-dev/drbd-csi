//! `guest_inventory check-next VG_UUID POOL_UUID HOSTNAME`: read-only check,
//! after a reboot and before binding recovery, that the outstanding create
//! commitment still leaves room for the next volume's admission. Lab use in
//! the single-writer, single-intent disposable QEMU fixture only.
//!
//! The guest identity, a changed boot and the exact canonical v2 intent are
//! required, and neither `delete-attempt` nor `binding` may exist. Even if
//! the create is ambiguous (no LV visible, partly or fully allocated), one
//! full outstanding demand (`fixed_size().data_charge_bytes()` data,
//! `META_CHARGE` metadata) is counted as `ReservationId(7)`, regardless of
//! inventory or allocation. This conservatively double counts any space
//! already allocated by `trial`. A distinct `ReservationId(8)` with the same
//! demand models the next volume. One real [`PoolMonitor`] under the create
//! lab policy takes a fresh poll, admits and revalidates 7, admits 8 and
//! revalidates both. The guest, boot and persisted guards are rechecked
//! before success is reported.
//!
//! Nothing is written, released, adopted or created; the observation grants
//! no authority to create. The charges live only in this process.

use crate::create::{META_CHARGE, Mono, POLICY, check_guest, fixed_size};
use crate::intent::{BINDING, DELETE_ATTEMPT, absent, check_persisted};
use drbd_csi::lvs::PoolIdentity;
use drbd_csi::poll::monitor::{PoolMonitor, Tick};
use drbd_csi::poll::process::LvsRunner;
use drbd_csi::poll::{Clock, PoolPoller, Runner};
use drbd_csi::pool::{Demand, Millis, Refusal, ReservationId};
use std::fmt;
use std::time::Instant;

/// The outstanding create commitment from the persisted intent.
pub const OUTSTANDING: ReservationId = ReservationId(7);
/// The hypothetical next volume.
pub const NEXT: ReservationId = ReservationId(8);
pub const INTERVAL: Millis = 1_000;
pub const POLL_TIMEOUT: Millis = 5_000;

#[derive(Debug, PartialEq)]
pub enum CheckError {
    /// The fresh poll failed or no fresh sample was taken.
    Poll(String),
    /// The outstanding create commitment itself does not fit or no longer holds.
    Outstanding(Refusal),
    /// The outstanding commitment holds but the next volume does not fit.
    Next(Refusal),
}

fn kind(r: &Refusal) -> String {
    match r {
        Refusal::InsufficientData => "insufficient data".into(),
        Refusal::InsufficientMeta => "insufficient metadata".into(),
        other => format!("{other:?}"),
    }
}

impl fmt::Display for CheckError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CheckError::Poll(e) => write!(f, "poll: {e}"),
            CheckError::Outstanding(r) => write!(f, "outstanding create: {}", kind(r)),
            CheckError::Next(r) => write!(f, "next volume: {}", kind(r)),
        }
    }
}

/// Admit and revalidate both charges against the monitor's current sample.
pub fn hold_both<R: Runner, C: Clock>(
    m: &mut PoolMonitor<'_, R, C>,
    demand: Demand,
) -> Result<(), CheckError> {
    m.admit(OUTSTANDING, demand)
        .map_err(CheckError::Outstanding)?;
    m.revalidate(OUTSTANDING, demand)
        .map_err(CheckError::Outstanding)?;
    m.admit(NEXT, demand).map_err(CheckError::Next)?;
    m.revalidate(OUTSTANDING, demand)
        .map_err(CheckError::Outstanding)?;
    m.revalidate(NEXT, demand).map_err(CheckError::Next)
}

/// One fresh poll, then [`hold_both`]. Any non-poll tick is an error.
pub fn check<R: Runner, C: Clock>(
    m: &mut PoolMonitor<'_, R, C>,
    demand: Demand,
) -> Result<(), CheckError> {
    match m.tick() {
        Tick::Polled(Ok(_)) => {}
        Tick::Polled(Err(e)) => return Err(CheckError::Poll(format!("failed: {e:?}"))),
        t => return Err(CheckError::Poll(format!("unexpected tick: {t:?}"))),
    }
    hold_both(m, demand)
}

fn guards(vg_uuid: &str, pool_uuid: &str, host: &str) -> Result<String, String> {
    let boot = check_guest(vg_uuid, pool_uuid, host)?;
    check_persisted(host, vg_uuid, pool_uuid, &boot)?;
    absent(DELETE_ATTEMPT)?;
    absent(BINDING)?;
    Ok(boot)
}

pub fn check_next(vg_uuid: &str, pool_uuid: &str, host: &str) -> Result<(), String> {
    let id = PoolIdentity {
        vg_name: "csilab",
        vg_uuid,
        lv_name: "pool",
        lv_uuid: pool_uuid,
    };
    id.validate().map_err(|_| "invalid identity")?;
    let boot = guards(vg_uuid, pool_uuid, host)?;
    let demand = Demand {
        data: fixed_size()?.data_charge_bytes(),
        meta: META_CHARGE,
    };
    let start = Instant::now();
    let poller = PoolPoller::new(id, LvsRunner, Mono(start), POLL_TIMEOUT).map_err(|_| "poller")?;
    let mut m = PoolMonitor::new(poller, POLICY, INTERVAL).map_err(|_| "monitor")?;
    check(&mut m, demand).map_err(|e| e.to_string())?;
    if guards(vg_uuid, pool_uuid, host)? != boot {
        return Err("boot changed".into());
    }
    // Both charges are dropped with the monitor; nothing is released early.
    drop(m);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use drbd_csi::poll::{ReportBuf, RunError};
    use std::cell::{Cell, RefCell};
    use std::collections::VecDeque;
    use std::rc::Rc;

    const VU: &str = "aaaaaa-bbbb-cccc-dddd-eeee-ffff-gggggg";
    const LU: &str = "AAAAAA-BBBB-CCCC-DDDD-EEEE-FFFF-GGGGGG";
    const TID: PoolIdentity<'static> = PoolIdentity {
        vg_name: "csilab",
        vg_uuid: VU,
        lv_name: "pool",
        lv_uuid: LU,
    };
    const MIB: u64 = 1 << 20;
    const D: Demand = Demand {
        data: 128 * MIB,
        meta: META_CHARGE,
    };

    #[derive(Clone, Default)]
    struct Clk(Rc<Cell<Millis>>);
    impl Clock for Clk {
        fn now(&mut self) -> Millis {
            self.0.get()
        }
    }

    type Script = Rc<RefCell<VecDeque<Result<Vec<u8>, RunError>>>>;

    struct Fake(Script, Clk);
    impl Runner for Fake {
        fn run(
            &mut self,
            _: &[&str],
            _: &[(&str, &str)],
            stdout: &mut ReportBuf,
            _: Millis,
        ) -> Result<usize, RunError> {
            let c = &self.1.0;
            c.set(c.get() + 10);
            let out = self.0.borrow_mut().pop_front().expect("scripted")?;
            stdout[..out.len()].copy_from_slice(&out);
            Ok(out.len())
        }
    }

    fn report(
        data_mib: u64,
        data_pct: &str,
        meta_mib: u64,
        meta_pct: &str,
    ) -> Result<Vec<u8>, RunError> {
        Ok(serde_json::json!({"report": [{"lv": [{
            "vg_name": "csilab", "vg_uuid": VU, "lv_name": "pool", "lv_uuid": LU,
            "lv_attr": "twi-aotz--",
            "lv_size": (data_mib * MIB).to_string(),
            "lv_metadata_size": (meta_mib * MIB).to_string(),
            "data_percent": data_pct, "metadata_percent": meta_pct
        }]}]})
        .to_string()
        .into_bytes())
    }

    fn rig(outs: Vec<Result<Vec<u8>, RunError>>) -> (PoolMonitor<'static, Fake, Clk>, Clk, Script) {
        let clk = Clk::default();
        let script: Script = Rc::new(RefCell::new(outs.into()));
        let p = PoolPoller::new(
            TID,
            Fake(script.clone(), clk.clone()),
            clk.clone(),
            POLL_TIMEOUT,
        )
        .unwrap();
        (PoolMonitor::new(p, POLICY, INTERVAL).unwrap(), clk, script)
    }

    fn one(out: Result<Vec<u8>, RunError>) -> Result<(), CheckError> {
        let (mut m, _, script) = rig(vec![out]);
        let r = check(&mut m, D);
        assert!(script.borrow().is_empty());
        r
    }

    #[test]
    fn both_fit() {
        // Data: 921.6 - 64 >= 256 MiB. Meta: 7.92 - 3 >= 2 MiB.
        assert_eq!(one(report(1024, "10.00", 8, "1.00")), Ok(()));
    }

    #[test]
    fn data_boundary_only_outstanding_fits() {
        // 230.4 - 64 = 166.4 MiB: one 128 MiB charge, not two. No LV need
        // be visible; the outstanding charge is counted regardless.
        assert_eq!(
            one(report(256, "10.00", 8, "1.00")),
            Err(CheckError::Next(Refusal::InsufficientData))
        );
    }

    #[test]
    fn meta_boundary_only_outstanding_fits() {
        // 4.95 - 3 = 1.95 MiB: one 1 MiB charge, not two.
        assert_eq!(
            one(report(1024, "10.00", 5, "1.00")),
            Err(CheckError::Next(Refusal::InsufficientMeta))
        );
    }

    #[test]
    fn outstanding_fails_first() {
        assert_eq!(
            one(report(256, "60.00", 8, "1.00")),
            Err(CheckError::Outstanding(Refusal::InsufficientData))
        );
        assert_eq!(
            one(report(1024, "10.00", 4, "1.00")),
            Err(CheckError::Outstanding(Refusal::InsufficientMeta))
        );
    }

    #[test]
    fn failed_poll_refuses() {
        let r = one(Err(RunError::NonZero));
        assert!(matches!(r, Err(CheckError::Poll(_))), "{r:?}");
    }

    #[test]
    fn no_fresh_poll_refuses() {
        let (mut m, _, script) = rig(vec![report(1024, "10.00", 8, "1.00")]);
        assert!(matches!(m.tick(), Tick::Polled(Ok(_))));
        // Not due again: the tick is not a fresh poll.
        let r = check(&mut m, D);
        assert!(matches!(r, Err(CheckError::Poll(_))), "{r:?}");
        assert!(script.borrow().is_empty());
    }

    #[test]
    fn stale_sample_refuses_outstanding() {
        let (mut m, clk, _) = rig(vec![report(1024, "10.00", 8, "1.00")]);
        assert!(matches!(m.tick(), Tick::Polled(Ok(_))));
        clk.0.set(clk.0.get() + POLICY.max_age + 1);
        let r = hold_both(&mut m, D);
        assert!(matches!(r, Err(CheckError::Outstanding(_))), "{r:?}");
        assert!(!matches!(
            r,
            Err(CheckError::Outstanding(
                Refusal::InsufficientData | Refusal::InsufficientMeta
            ))
        ));
    }

    #[test]
    fn errors_name_outstanding_or_next_and_resource() {
        let s = |e: CheckError| e.to_string();
        assert_eq!(
            s(CheckError::Outstanding(Refusal::InsufficientData)),
            "outstanding create: insufficient data"
        );
        assert_eq!(
            s(CheckError::Outstanding(Refusal::InsufficientMeta)),
            "outstanding create: insufficient metadata"
        );
        assert_eq!(
            s(CheckError::Next(Refusal::InsufficientData)),
            "next volume: insufficient data"
        );
        assert_eq!(
            s(CheckError::Next(Refusal::InsufficientMeta)),
            "next volume: insufficient metadata"
        );
    }
}
