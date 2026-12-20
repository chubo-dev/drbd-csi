//! Shared-scan guards used by every first-use stage: the per-context pinned
//! device identity, the opened-descriptor identity check and the admission
//! age guard. Pure helpers; the caller supplies observations. Errors never
//! carry values. These rely on continuous external exclusion and infer
//! nothing about transient swaps between observations.

use crate::create::Mono;
use drbd_csi::poll::Clock;
use std::cell::OnceCell;
use std::time::Instant;

/// The first validated `(rdev, raw dm/uuid, raw size)` in this context.
#[derive(Default)]
pub(super) struct IdentityPin(OnceCell<(u64, Vec<u8>, Vec<u8>)>);

impl IdentityPin {
    /// Pins on first call; afterwards requires exact equality.
    pub(super) fn check(&self, rdev: u64, dm_uuid: &[u8], size: &[u8]) -> Result<(), String> {
        let held = self
            .0
            .get_or_init(|| (rdev, dm_uuid.to_vec(), size.to_vec()));
        if held.0 != rdev || held.1 != dm_uuid || held.2 != size {
            return Err("device identity drifted".into());
        }
        Ok(())
    }

    pub(super) fn rdev(&self) -> Result<u64, String> {
        self.0
            .get()
            .map(|h| h.0)
            .ok_or_else(|| "device identity not pinned".into())
    }

    /// The original pin for `Live.held`; missing identity is refused.
    pub(super) fn held(&self) -> Result<(u64, Vec<u8>, Vec<u8>), String> {
        self.0
            .get()
            .cloned()
            .ok_or_else(|| "device identity not pinned".into())
    }

    /// Exact equality with the ORIGINAL pin, which must already be present.
    /// Never pins: a missing pin is refused and the pin stays absent.
    pub(super) fn check_held(&self, rdev: u64, dm_uuid: &[u8], size: &[u8]) -> Result<(), String> {
        let held = self
            .0
            .get()
            .ok_or_else(|| String::from("device identity not pinned"))?;
        if held.0 != rdev || held.1 != dm_uuid || held.2 != size {
            return Err("device identity drifted".into());
        }
        Ok(())
    }
}

/// One users observation against the original pin: present pin, exact rdev,
/// raw dm/uuid and raw size, no openers and unmounted. Point-in-time only;
/// not continuous exclusion.
pub(super) fn check_quiet(
    pin: &IdentityPin,
    rdev: u64,
    dm_uuid: &[u8],
    size: &[u8],
    open: u32,
    unmounted: bool,
) -> Result<(), String> {
    pin.check_held(rdev, dm_uuid, size)?;
    if open != 0 || !unmounted {
        return Err("device is in use".into());
    }
    Ok(())
}

/// A blocking `users::collect()` checked by `check_quiet`.
pub(super) fn check_users(pin: &IdentityPin) -> Result<(), String> {
    // Refuse an absent pin before any observation.
    pin.rdev()?;
    let ev = crate::users::collect().map_err(|e| format!("user evidence: {e}"))?;
    check_quiet(pin, ev.rdev, &ev.dm_uuid, &ev.size, ev.open, ev.unmounted)
}

/// Opened-descriptor identity: a block device with exactly the pinned rdev.
pub(super) fn check_block(is_block: bool, rdev: u64, pinned: u64) -> Result<(), String> {
    if !is_block || rdev != pinned {
        return Err("opened device identity mismatch".into());
    }
    Ok(())
}

pub(super) fn check_descriptor(f: &std::fs::File, pinned: u64) -> Result<(), String> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let m = f.metadata().map_err(|_| "cannot stat opened device")?;
    check_block(m.file_type().is_block_device(), m.rdev(), pinned)
}

/// One admission sample with the stage origin it was measured from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Age {
    pub start: Instant,
    pub observed_at: u64,
}

/// Admission sample immediately after admit and again at the end of the
/// stage. Missing or regressed samples are refused; the earlier (admission)
/// sample is kept, so nothing is renewed by a later read.
pub(super) fn sample(
    start: Instant,
    admitted: Option<u64>,
    last: Option<u64>,
) -> Result<Age, String> {
    match (admitted, last) {
        (Some(a), Some(l)) if l >= a => Ok(Age {
            start,
            observed_at: a,
        }),
        _ => Err("admission sample missing or regressed".into()),
    }
}

/// Pure freshness decision at `now` on the same origin.
pub(super) fn fresh_at(age: Option<Age>, now: u64) -> Result<(), String> {
    crate::intent::require_fresh(age.map(|a| a.observed_at), now)
        .map_err(|_| "admission expired".into())
}

/// Freshness against the sample's own stage origin.
pub(super) fn fresh(age: Option<Age>) -> Result<(), String> {
    let now = match age {
        Some(a) => Mono(a.start).now(),
        None => return Err("admission sample missing".into()),
    };
    fresh_at(age, now)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::create::POLICY;

    #[test]
    fn pin_requires_exact_equality_after_first() {
        let p = IdentityPin::default();
        assert!(p.rdev().is_err());
        assert!(p.held().is_err());
        p.check(7, b"LVM-x", b"262144\n").unwrap();
        p.check(7, b"LVM-x", b"262144\n").unwrap();
        // Same UUID and size, changed rdev: refused at any later point.
        assert!(p.check(8, b"LVM-x", b"262144\n").is_err());
        assert!(p.check(7, b"LVM-y", b"262144\n").is_err());
        assert!(p.check(7, b"LVM-x", b"262143\n").is_err());
        assert!(p.check(7, b"LVM-x", b"262144").is_err());
        // The pin is never replaced by a refused observation.
        assert_eq!(
            p.held().unwrap(),
            (7, b"LVM-x".to_vec(), b"262144\n".to_vec())
        );
        assert_eq!(p.rdev(), Ok(7));
    }

    #[test]
    fn quiet_check_requires_original_pin_and_never_learns() {
        let p = IdentityPin::default();
        // Absent pin: refused, and still absent afterwards.
        assert!(check_quiet(&p, 7, b"LVM-x", b"262144\n", 0, true).is_err());
        assert!(p.check_held(7, b"LVM-x", b"262144\n").is_err());
        assert!(p.held().is_err());
        assert!(check_users(&p).is_err());
        assert!(p.held().is_err());
        p.check(7, b"LVM-x", b"262144\n").unwrap();
        assert_eq!(check_quiet(&p, 7, b"LVM-x", b"262144\n", 0, true), Ok(()));
        for (rdev, uuid, size, open, unmounted) in [
            (8u64, &b"LVM-x"[..], &b"262144\n"[..], 0u32, true),
            (7, b"LVM-y", b"262144\n", 0, true),
            (7, b"LVM-x\n", b"262144\n", 0, true),
            (7, b"LVM-x", b"262143\n", 0, true),
            (7, b"LVM-x", b"262144", 0, true),
            (7, b"LVM-x", b"262144\n", 1, true),
            (7, b"LVM-x", b"262144\n", 0, false),
        ] {
            let e = check_quiet(&p, rdev, uuid, size, open, unmounted).unwrap_err();
            assert!(!e.contains("262144") && !e.contains("LVM"), "{e}");
        }
        // The original pin is retained after every refusal.
        assert_eq!(
            p.held().unwrap(),
            (7, b"LVM-x".to_vec(), b"262144\n".to_vec())
        );
    }

    #[test]
    fn descriptor_must_be_block_with_pinned_rdev() {
        assert!(check_block(true, 7, 7).is_ok());
        assert!(check_block(false, 7, 7).is_err());
        assert!(check_block(true, 8, 7).is_err());
        let e = check_block(true, 12345, 7).unwrap_err();
        assert!(!e.contains("12345"));
    }

    #[test]
    fn sample_refuses_missing_or_regressed() {
        let s = Instant::now();
        assert_eq!(sample(s, Some(3), Some(3)).unwrap().observed_at, 3);
        assert_eq!(sample(s, Some(3), Some(9)).unwrap().observed_at, 3);
        assert!(sample(s, Some(3), Some(2)).is_err());
        assert!(sample(s, None, Some(2)).is_err());
        assert!(sample(s, Some(3), None).is_err());
    }

    #[test]
    fn freshness_is_inclusive_and_one_past_refuses() {
        let a = Some(Age {
            start: Instant::now(),
            observed_at: 0,
        });
        assert!(fresh_at(a, POLICY.max_age).is_ok());
        assert!(fresh_at(a, POLICY.max_age + 1).is_err());
        assert!(fresh_at(a, 5_001).is_err());
        assert!(fresh_at(None, 0).is_err());
        let later = Some(Age {
            start: Instant::now(),
            observed_at: 10,
        });
        // Regressed clock relative to the sample.
        assert!(fresh_at(later, 9).is_err());
        assert!(fresh(None).is_err());
        assert!(fresh(a).is_ok());
    }
}
