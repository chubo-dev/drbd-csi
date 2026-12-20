//! Post-binding identity pin for every `init-*` mode and the live attach
//! continuation. Pinned once at init entry: the saved original boot, the
//! canonical intent for it, the saved binding UUID and the private create
//! witness. Every later revalidation reads them all again
//! and requires exact equality, so a substituted binding or a replaced
//! boot/intent pair is refused even when device, tag, plan and replacement
//! binding agree with each other. Errors carry no file contents.
//!
//! An absent witness prevents pinning even with a matching binding and intent.

use crate::intent::{self, BINDING, INTENT, Witness};

const ORIGINAL_BOOT: &str = "/root/lifecycle/boot";

/// Everything re-read at each revalidation point.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Observed {
    pub original: String,
    pub intent: String,
    pub binding: String,
    pub witness: Option<Witness>,
}

/// The pinned create proof. Fields are private; only `pin` constructs it.
#[derive(Debug)]
pub struct CreateProof {
    original: String,
    canonical: String,
    binding: String,
    witness: Option<Witness>,
}

fn observe() -> Result<Observed, String> {
    Ok(Observed {
        original: crate::create::saved_line(ORIGINAL_BOOT).map_err(|_| "cannot read boot")?,
        intent: intent::read_private(INTENT).map_err(|_| "cannot read intent")?,
        binding: crate::create::saved_line(BINDING).map_err(|_| "cannot read binding")?,
        witness: intent::pin_witness().map_err(|_| "create witness unreadable")?,
    })
}

impl CreateProof {
    /// Pin at init entry, after `check_persisted` for the current boot.
    pub fn pin(host: &str, vg: &str, pool: &str, boot: &str) -> Result<Self, String> {
        intent::check_persisted(host, vg, pool, boot)?;
        Self::from_observed(host, vg, pool, observe()?)
    }

    pub(crate) fn from_observed(
        host: &str,
        vg: &str,
        pool: &str,
        o: Observed,
    ) -> Result<Self, String> {
        let canonical =
            intent::canonical(host, vg, pool, &o.original).map_err(|_| "invalid intent fields")?;
        if o.intent != canonical {
            return Err("persisted intent mismatch".into());
        }
        intent::witness_binds(&o.witness, &o.binding, &canonical)
            .map_err(|_| "create witness does not bind")?;
        Ok(Self {
            original: o.original,
            canonical,
            binding: o.binding,
            witness: o.witness,
        })
    }

    /// Pure exact recheck against a fresh observation.
    pub(crate) fn recheck(
        &self,
        host: &str,
        vg: &str,
        pool: &str,
        o: &Observed,
    ) -> Result<(), String> {
        if o.original != self.original {
            return Err("original boot changed".into());
        }
        if intent::canonical(host, vg, pool, &self.original)
            .ok()
            .as_deref()
            != Some(self.canonical.as_str())
            || o.intent != self.canonical
        {
            return Err("persisted intent changed".into());
        }
        if o.binding != self.binding {
            return Err("binding changed".into());
        }
        if o.witness != self.witness {
            return Err("create witness changed".into());
        }
        intent::witness_binds(&self.witness, &self.binding, &self.canonical)
            .map_err(|_| "create witness does not bind".into())
    }

    /// Binding is possible only after a reboot from the create boot.
    /// This also applies when auditing a plan from an earlier process.
    pub(super) fn check_init_boot(&self, boot: &str) -> Result<(), String> {
        if !intent::valid_boot(boot) || self.original == boot {
            return Err("invalid initialization boot".into());
        }
        Ok(())
    }

    /// Full live revalidation: `check_persisted` for the current boot plus
    /// the exact recheck of every pinned value.
    pub fn check(&self, host: &str, vg: &str, pool: &str, boot: &str) -> Result<(), String> {
        intent::check_persisted(host, vg, pool, boot)?;
        self.recheck(host, vg, pool, &observe()?)
    }

    /// Run `effect` only if `read` yields an observation matching the pin.
    /// Used immediately before every dispatch.
    pub(crate) fn gate<T>(
        &self,
        host: &str,
        vg: &str,
        pool: &str,
        read: impl FnOnce() -> Result<Observed, String>,
        effect: impl FnOnce() -> Result<T, String>,
    ) -> Result<T, String> {
        self.recheck(host, vg, pool, &read()?)?;
        effect()
    }

    pub fn binding(&self) -> &str {
        &self.binding
    }

    /// The saved original (create) boot pinned at entry.
    pub(super) fn original(&self) -> &str {
        &self.original
    }

    /// Whether a binding create witness was pinned.
    pub(super) fn witnessed(&self) -> bool {
        self.witness.is_some()
    }
}

/// Live gate used by the dispatch closure.
pub fn gate_live<T>(
    p: &CreateProof,
    host: &str,
    vg: &str,
    pool: &str,
    boot: &str,
    effect: impl FnOnce() -> Result<T, String>,
) -> Result<T, String> {
    intent::check_persisted(host, vg, pool, boot)?;
    p.gate(host, vg, pool, observe, effect)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    const HOST: &str = "csi1";
    const VG: &str = "aaaaaa-bbbb-cccc-dddd-eeee-ffff-gggggg";
    const POOL: &str = "AAAAAA-BBBB-CCCC-DDDD-EEEE-FFFF-GGGGGG";
    const LV: &str = "Lv0123-4567-89ab-cdef-ghij-klmn-opqrst";
    const LV2: &str = "Lv0123-4567-89ab-cdef-ghij-klmn-opqrsT";
    const BOOT: &str = "0123abcd-0123-4567-89ab-0123456789ab";
    const BOOT2: &str = "1123abcd-0123-4567-89ab-0123456789ab";

    fn obs(boot: &str, uuid: &str, witnessed: Option<u64>) -> Observed {
        let intent = intent::canonical(HOST, VG, POOL, boot).unwrap();
        let witness = witnessed
            .map(|ino| intent::test_witness(&intent::observed_line(uuid, &intent).unwrap(), ino));
        Observed {
            original: boot.into(),
            intent,
            binding: uuid.into(),
            witness,
        }
    }

    fn pinned(w: Option<u64>) -> CreateProof {
        CreateProof::from_observed(HOST, VG, POOL, obs(BOOT, LV, w)).unwrap()
    }

    #[test]
    fn audit_rejects_the_pinned_create_boot_even_for_matching_markers() {
        let p = pinned(Some(7));
        assert!(p.check_init_boot(BOOT).is_err());
        assert!(p.check_init_boot("").is_err());
        p.check_init_boot(BOOT2).unwrap();
    }

    #[test]
    fn exact_proof_requires_a_witness() {
        let missing = CreateProof::from_observed(HOST, VG, POOL, obs(BOOT, LV, None));
        assert_eq!(missing.unwrap_err(), "create witness does not bind");
        for w in [Some(7), Some(10)] {
            let p = pinned(w);
            assert_eq!(p.binding(), LV);
            p.recheck(HOST, VG, POOL, &obs(BOOT, LV, w)).unwrap();
        }
    }

    #[test]
    fn pin_refuses_foreign_or_malformed_witness_and_intent() {
        // Witness naming another UUID.
        let mut o = obs(BOOT, LV, None);
        o.witness = Some(intent::test_witness(
            &intent::observed_line(LV2, &o.intent).unwrap(),
            7,
        ));
        assert!(CreateProof::from_observed(HOST, VG, POOL, o).is_err());
        // Witness for another host's intent.
        let mut o = obs(BOOT, LV, None);
        let foreign = intent::canonical("csi2", VG, POOL, BOOT).unwrap();
        o.witness = Some(intent::test_witness(
            &intent::observed_line(LV, &foreign).unwrap(),
            7,
        ));
        assert!(CreateProof::from_observed(HOST, VG, POOL, o).is_err());
        // Malformed witness body.
        let mut o = obs(BOOT, LV, None);
        o.witness = Some(intent::test_witness("observed-v1 garbage\n", 7));
        assert!(CreateProof::from_observed(HOST, VG, POOL, o).is_err());
        // Intent for a different boot than the saved original.
        let mut o = obs(BOOT, LV, Some(7));
        o.intent = intent::canonical(HOST, VG, POOL, BOOT2).unwrap();
        assert!(CreateProof::from_observed(HOST, VG, POOL, o).is_err());
        // Wrong host for the pinned intent.
        assert!(CreateProof::from_observed("csi2", VG, POOL, obs(BOOT, LV, Some(7))).is_err());
    }

    #[test]
    fn recheck_refuses_every_drift() {
        for w in [Some(7), Some(10)] {
            let p = pinned(w);
            let drifts = [
                // Substituted binding with a self-consistent replacement witness.
                obs(BOOT, LV2, w),
                // Both saved boot and intent replaced consistently.
                obs(BOOT2, LV, w),
                // Same-bytes replacement (new inode).
                obs(BOOT, LV, Some(8)),
                // Witness disappearing.
                obs(BOOT, LV, None),
                // Intent alone replaced.
                Observed {
                    intent: intent::canonical(HOST, VG, POOL, BOOT2).unwrap(),
                    ..obs(BOOT, LV, w)
                },
            ];
            for d in drifts {
                assert!(p.recheck(HOST, VG, POOL, &d).is_err(), "{w:?} {d:?}");
            }
            // Foreign host on recheck.
            assert!(p.recheck("csi2", VG, POOL, &obs(BOOT, LV, w)).is_err());
        }
    }

    #[test]
    fn errors_carry_no_payload() {
        let p = pinned(Some(7));
        let e = p
            .recheck(HOST, VG, POOL, &obs(BOOT2, LV2, Some(8)))
            .unwrap_err();
        for s in [BOOT, BOOT2, LV, LV2, VG, POOL, "observed-v1"] {
            assert!(!e.contains(s), "{e}");
        }
    }

    /// Drift injected before the attempt, after it and immediately before the
    /// effect: the effect never runs, and nothing retries.
    #[test]
    fn gate_never_dispatches_after_drift() {
        for w in [Some(7), Some(10)] {
            let p = pinned(w);
            let ran = Cell::new(0);
            let effect = || {
                ran.set(ran.get() + 1);
                Ok(())
            };
            // Clean: exactly one effect.
            p.gate(HOST, VG, POOL, || Ok(obs(BOOT, LV, w)), effect)
                .unwrap();
            assert_eq!(ran.get(), 1);
            for drift in [
                obs(BOOT, LV2, w),
                obs(BOOT2, LV, w),
                obs(BOOT, LV, Some(9)),
                obs(BOOT, LV, None),
            ] {
                let r = p.gate(HOST, VG, POOL, || Ok(drift.clone()), effect);
                assert!(r.is_err());
            }
            // Unreadable observation also refuses.
            assert!(
                p.gate(HOST, VG, POOL, || Err("cannot read binding".into()), effect)
                    .is_err()
            );
            assert_eq!(ran.get(), 1);
        }
    }
}
