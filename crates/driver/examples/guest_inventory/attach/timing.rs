//! Pure, nonblocking send-boundary guard for every native diskful step.
//! Evaluated inside the send closure immediately before `sendto`, after
//! the proof, marker checks, family lookup, socket setup and request build.
//! A refusal means zero datagrams, no receive and no later command.

use std::time::Duration;

/// Hold-clock window `(last, deadline)` as absolute offsets from the clock
/// origin. Required exactly for the paired Connect and Disconnect.
pub(super) type Window = (Duration, Duration);

/// The window must be present iff this is a paired Connect or Disconnect.
pub(super) fn require_window(
    step: super::Step,
    side: Option<super::plan::Side>,
    window: Option<Window>,
) -> Result<(), String> {
    let timed = side.is_some()
        && matches!(
            step,
            super::Step::Admin(super::plan::Cmd::Connect | super::plan::Cmd::Disconnect)
        );
    match (timed, window.is_some()) {
        (true, false) => Err("send window missing".into()),
        (false, true) => Err("unexpected send window".into()),
        _ => Ok(()),
    }
}

/// Final check from one elapsed reading. `floor` is the elapsed time taken
/// at send entry; `sample` is the `observed_at` (ms) of the observation that
/// passed the last full capacity gate, captured at send entry.
pub(super) fn send_guard(
    elapsed: Duration,
    floor: Duration,
    sample: Option<u64>,
    window: Option<Window>,
) -> Result<(), String> {
    if elapsed < floor {
        return Err("clock regressed before send".into());
    }
    let ms = u64::try_from(elapsed.as_millis()).map_err(|_| "clock overflow before send")?;
    crate::intent::require_fresh(sample, ms).map_err(|_| "capacity sample stale before send")?;
    if let Some((last, deadline)) = window
        && !(last <= elapsed && elapsed < deadline)
    {
        return Err("send outside hold window".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::create::POLICY;

    const MS: fn(u64) -> Duration = Duration::from_millis;

    #[test]
    fn policy_is_5000_inclusive() {
        assert_eq!(POLICY.max_age, 5000);
    }

    #[test]
    fn sample_age_boundary() {
        assert!(send_guard(MS(6000), MS(6000), Some(1000), None).is_ok());
        assert!(send_guard(MS(6001), MS(6000), Some(1000), None).is_err());
    }

    #[test]
    fn missing_or_future_sample_refuses() {
        assert!(send_guard(MS(10), MS(0), None, None).is_err());
        assert!(send_guard(MS(10), MS(0), Some(11), None).is_err());
    }

    #[test]
    fn regression_refuses() {
        assert!(send_guard(MS(99), MS(100), Some(99), None).is_err());
    }

    #[test]
    fn overflow_refuses() {
        assert!(send_guard(Duration::MAX, Duration::ZERO, Some(0), None).is_err());
    }

    #[test]
    fn window_bounds() {
        let w = Some((MS(100), MS(200)));
        assert!(send_guard(MS(100), MS(0), Some(100), w).is_ok());
        assert!(send_guard(MS(199), MS(0), Some(199), w).is_ok());
        // Exactly at the deadline with a fresh sample still refuses.
        assert!(send_guard(MS(200), MS(0), Some(200), w).is_err());
        assert!(send_guard(MS(99), MS(0), Some(99), w).is_err());
    }

    #[test]
    fn window_required_iff_paired_connection_step() {
        use super::super::{Step, plan::Cmd, plan::Side, wire::DiskCmd};
        let w = Some((MS(0), MS(1)));
        for side in [Side::Left, Side::Right] {
            for cmd in [Cmd::Connect, Cmd::Disconnect] {
                assert!(require_window(Step::Admin(cmd), Some(side), None).is_err());
                assert!(require_window(Step::Admin(cmd), Some(side), w).is_ok());
                assert!(require_window(Step::Admin(cmd), None, None).is_ok());
                assert!(require_window(Step::Admin(cmd), None, w).is_err());
            }
            assert!(require_window(Step::Admin(Cmd::NewPath), Some(side), None).is_ok());
            assert!(require_window(Step::Admin(Cmd::NewPath), Some(side), w).is_err());
            assert!(require_window(Step::Disk(DiskCmd::Attach), Some(side), None).is_ok());
            assert!(require_window(Step::Disk(DiskCmd::Detach), Some(side), w).is_err());
        }
    }
}
