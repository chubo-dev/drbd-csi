//! Decide whether to initialize DRBD metadata or recover existing metadata.
//!
//! No I/O or system commands. Callers supply typed observations. No
//! observation ever authorizes a metadata write. [`decide`] answers at most
//! [`Decision::ProposeAttempt`] when the device is proven new for exactly the
//! bound (LV UUID, incarnation) under a matching `InitPlanned` intent.
//! Only [`first_use_handoff`] can dispatch, and only after its own confirmed
//! compare-and-set to the irreversible `InitAttempted` state.
//!
//! # Store contract (see `docs/design/store.md`)
//!
//! The caller holds one stable per-replica execution lock for the whole
//! handoff, pins the same device and rechecks authority, generation, boot
//! and exclusive access. Revisions are opaque and never reused on one key.
//! Each conditional update stores a fresh operation ID. Only a direct
//! confirmation of this invocation's update can win. Never synthesize
//! confirmation from a read, a cached response or a previous invocation.
//! Reconcile ambiguous store writes before issuing conflicting work.
//!
//! # Liveness cost
//!
//! Once the update applies, keep the attempt durable even if its reply was
//! lost. Never revert to `InitPlanned` or reuse the LV for another attempt.
//! A crash before dispatch can strand a blank replica. Partial writes may
//! precede the header, so even after draining commands, recovery requires
//! independently verified matching identity. Geometry alone is insufficient.
//! A failed update that never applied leaves the original plan intact.
//!
//! [`sizing`] computes a separate local capacity bound for one metadata profile.
//! [`readback`] compares read-back superblock geometry with that bound and
//! checks node assignment, log cleanliness and bitmap indices. Identity
//! must be verified separately.
//! [`recovery`] joins [`decide`], [`preflight::check`] and that structural
//! check on one fresh snapshot before reusing previously attached metadata.

pub mod preflight;
pub mod readback;
pub mod recovery;
pub mod sizing;

/// Typed binding of a backing device to one volume life.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeviceBinding {
    /// Complete canonical LV identifier from the trusted adapter.
    pub lv_uuid: [u8; 32],
    /// Volume life assigned by the store.
    pub incarnation: drbd_csi_core::Incarnation,
}

/// Durable store intent for this replica's metadata.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Intent {
    /// No recorded intent: nothing may be initialized.
    None,
    /// Fresh plan for this binding. No initialization has ever been dispatched.
    InitPlanned(DeviceBinding),
    /// Irreversible: the one permitted write may have started. Partial writes
    /// may precede any header, so absence of identity never rearms first use.
    InitAttempted(DeviceBinding),
    /// Initialization was confirmed durable earlier for this binding.
    Initialized(DeviceBinding),
}

/// Outcome of earlier work by this or a previous agent process.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PriorWork {
    /// No earlier operation can still take effect.
    None,
    /// Previous initialization was acknowledged for this binding.
    Acked(DeviceBinding),
    /// A command was sent but its acknowledgement is unknown (crash, timeout).
    UnknownAck(DeviceBinding),
}

/// What reading the on-device identity yielded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IdentityRead {
    /// Read succeeded and no metadata identity exists.
    Absent,
    /// Read succeeded and found this identity.
    Present(DeviceBinding),
    /// Read failed or was ambiguous.
    Unreadable,
}

/// Explicit evidence that the device is blank. Absence of metadata alone is
/// not proof; the caller must assert provenance for exactly this binding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlankProof {
    /// No trusted first-use evidence.
    NotProven,
    /// The LV was created by us for this binding and never attached since.
    Proven(DeviceBinding),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
/// One authoritative snapshot taken under the per-replica execution lock.
pub struct Observation {
    /// Binding the store expects for this replica.
    pub expected: DeviceBinding,
    /// LV UUID of the device actually present.
    pub device_lv_uuid: [u8; 32],
    /// Authoritative intent read for this decision.
    pub intent: Intent,
    /// In-flight or acknowledged work, including effects from a prior boot.
    pub prior: PriorWork,
    /// Binding established from verified store and device observations.
    pub identity: IdentityRead,
    /// Positive first-use provenance.
    pub blank: BlankProof,
    /// An attach attempt failed. Never by itself justifies initialization.
    pub attach_failed: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
/// Why metadata use must stop.
pub enum Reject {
    /// Device, intent, prior work or proof name a different binding.
    Conflict,
    /// Same LV carries an identity from another incarnation (restored copy).
    Restored,
    /// Identity belongs to another LV.
    Foreign,
    /// A read was unsuccessful or inconclusive.
    Unreadable,
    /// Metadata expected to exist is missing; never re-initialize.
    MetadataLost,
    /// No authoritative claim to this backing volume.
    NoIntent,
    /// Provenance is missing or contradicted by an attachment attempt.
    NotProvenBlank,
    /// First use was already attempted; never retried or rearmed.
    AttemptSpent,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
/// A decision for one observation. Never authorizes a write by itself.
pub enum Decision {
    /// Propose the `InitPlanned -> InitAttempted` CAS via [`first_use_handoff`].
    ProposeAttempt(DeviceBinding),
    /// Reuse existing metadata without modifying it.
    Recover(DeviceBinding),
    /// Outcome of earlier work is unknown: drain commands and reread first.
    DrainThenReread,
    /// Refuse any mutation.
    Reject(Reject),
}

/// Decide only after validating identity, provenance and prior effects.
/// An unknown ACK requires draining first, then a new snapshot. Never clear
/// that uncertainty on a timeout or use an attach failure as blank proof.
pub fn decide(o: &Observation) -> Decision {
    let b = o.expected;
    if o.device_lv_uuid != b.lv_uuid {
        return Decision::Reject(Reject::Conflict);
    }
    let intent_binding = match o.intent {
        Intent::None => None,
        Intent::InitPlanned(x) | Intent::InitAttempted(x) | Intent::Initialized(x) => Some(x),
    };
    if intent_binding.is_some_and(|x| x != b) {
        return Decision::Reject(Reject::Conflict);
    }
    match o.prior {
        PriorWork::None => {}
        PriorWork::Acked(x) if x == b => {}
        PriorWork::UnknownAck(x) if x == b => return Decision::DrainThenReread,
        _ => return Decision::Reject(Reject::Conflict),
    }
    if intent_binding.is_none() {
        return Decision::Reject(Reject::NoIntent);
    }
    match o.identity {
        IdentityRead::Unreadable => Decision::Reject(Reject::Unreadable),
        IdentityRead::Present(x) if x == b => {
            // Recovery reuses metadata only if an authorized write could have
            // produced it. `InitPlanned` means no attempt was ever recorded,
            // so a matching header contradicts the store regardless of a
            // prior ACK (which itself contradicts the plan) or an attach
            // error. Provenance naming another binding contradicts the
            // expected life. Same-binding provenance is neutral here: it
            // neither blocks recovery nor authorizes another initialization.
            if matches!(o.intent, Intent::InitPlanned(_)) {
                return Decision::Reject(Reject::Conflict);
            }
            match o.blank {
                BlankProof::Proven(y) if y != b => Decision::Reject(Reject::Conflict),
                _ => Decision::Recover(b),
            }
        }
        IdentityRead::Present(x) if x.lv_uuid == b.lv_uuid => Decision::Reject(Reject::Restored),
        IdentityRead::Present(_) => Decision::Reject(Reject::Foreign),
        IdentityRead::Absent => {
            if matches!(o.intent, Intent::Initialized(_)) || matches!(o.prior, PriorWork::Acked(_))
            {
                return Decision::Reject(Reject::MetadataLost);
            }
            if matches!(o.intent, Intent::InitAttempted(_)) {
                return Decision::Reject(Reject::AttemptSpent);
            }
            if o.attach_failed {
                return Decision::Reject(Reject::NotProvenBlank);
            }
            match o.blank {
                BlankProof::Proven(x) if x == b => Decision::ProposeAttempt(b),
                BlankProof::Proven(_) => Decision::Reject(Reject::Conflict),
                BlankProof::NotProven => Decision::Reject(Reject::NotProvenBlank),
            }
        }
    }
}

/// An authoritative observation read at one opaque store revision.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Snapshot<R> {
    /// Opaque revision of the replica's authoritative record.
    pub revision: R,
    /// Observation taken with that revision under the execution lock.
    pub observation: Observation,
}

/// Result of the conditional `InitPlanned -> InitAttempted` update.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CasOutcome<R> {
    /// The store confirmed this update applied, producing this new revision.
    Confirmed(R),
    /// The expected revision no longer matched; nothing applied.
    Conflict,
    /// The outcome is unknown (timeout, lost ACK, retry budget exhausted).
    Ambiguous,
    /// The store reported failure. Still treated as possibly spent.
    Failed,
}

/// Outcome of one first-use handoff. Only `Dispatched` ran the write.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Handoff<T> {
    /// The confirmed CAS winner dispatched exactly once; carries its result.
    Dispatched(T),
    /// The planned snapshot did not justify a proposal; no CAS was sent.
    NotProposed(Decision),
    /// The CAS lost; reread and decide again (never a dispatch).
    CasConflict,
    /// The CAS may still apply. Reconcile without dispatching.
    CasAmbiguous,
    /// The CAS reported failure. No dispatch.
    CasFailed,
    /// The confirmed CAS returned an unusable revision; fail closed.
    BadRevision,
    /// Fresh revalidation failed or disagreed; fail closed, no dispatch.
    /// The attempt stays spent.
    RevalidationFailed,
    /// The pre-CAS [`preflight::check`] failed; no CAS was sent.
    PreflightFailed(preflight::Error),
}

/// Everything fixed when first use is planned. Both preflight stages are
/// tied to this exact queued `request` and persisted `bound`.
#[derive(Clone, Copy, Debug)]
pub struct Plan<'p, R> {
    /// Authoritative snapshot deciding [`Decision::ProposeAttempt`].
    pub snapshot: &'p Snapshot<R>,
    /// The original queued LV request (compared in full, incl. generation,
    /// boot and operation).
    pub request: &'p crate::lv::Intent<'p>,
    /// The capacity bound, including peer slots, read with `snapshot`
    /// at the same authoritative revision.
    pub bound: &'p sizing::CapacityBound,
    /// Thin-LV evidence read under the lock just before the CAS.
    pub evidence: &'p preflight::Evidence<'p>,
}

/// Handle for submitting fresh post-CAS evidence. It can only be created by
/// [`first_use_handoff`], is consumed by [`Fresh::submit`] and grants nothing
/// outside that call. Dropping it without submitting fails closed.
pub struct Fresh<'h, R> {
    ok: &'h mut bool,
    rev: &'h R,
    binding: DeviceBinding,
    request: &'h crate::lv::Intent<'h>,
    bound: &'h sizing::CapacityBound,
}

impl<R: Eq> Fresh<'_, R> {
    /// Submit the store record and thin-LV evidence re-read immediately after
    /// the confirmed CAS, plus the capacity bound persisted in that record.
    pub fn submit(
        self,
        snapshot: &Snapshot<R>,
        evidence: &preflight::Evidence<'_>,
        bound: &sizing::CapacityBound,
    ) {
        *self.ok = snapshot.revision == *self.rev
            && attempted_guards_hold(&snapshot.observation, self.binding)
            && bound == self.bound
            && stage(evidence, self.request, self.bound, self.binding).is_ok();
    }
}

/// One preflight stage tied to the original plan.
fn stage(
    ev: &preflight::Evidence<'_>,
    request: &crate::lv::Intent<'_>,
    bound: &sizing::CapacityBound,
    b: DeviceBinding,
) -> Result<(), preflight::Error> {
    if ev.request != request {
        return Err(preflight::Error::Plan);
    }
    preflight::check(ev, &b, bound)
}

/// The one-shot first-use handoff. Call within one stable per-replica lock.
///
/// 1. `plan.snapshot` must decide [`Decision::ProposeAttempt`] and
///    `plan.evidence` must pass [`preflight::check`] for the planned
///    request, binding and bound. Otherwise no CAS is sent.
/// 2. `cas(expected, new_intent)` conditionally writes `InitAttempted` at the
///    planned revision. Only `Confirmed(rev)` with `rev != expected` proceeds.
/// 3. `revalidate(fresh)` must immediately re-read the record and thin-LV
///    evidence and call [`Fresh::submit`]. The record must be at exactly
///    `rev`, name `InitAttempted` for the pinned binding and still satisfy
///    every first-use guard. The evidence must pass [`preflight::check`] for
///    the same original request and exact persisted bound. Any failure leaves
///    the attempt spent without dispatch.
/// 4. `dispatch(binding)` runs once. Nothing here is reusable: every callback
///    is `FnOnce` and no permit escapes. A later snapshot carrying
///    `InitAttempted` never dispatches again.
///
/// The caller still holds the execution lock, pins the same device, supplies
/// genuinely fresh evidence and rechecks provenance and store authority.
/// Keep those protections through dispatch. Submit only as the final step
/// of successful revalidation. On any failure return without submitting.
pub fn first_use_handoff<R, C, V, D, T>(
    plan: &Plan<'_, R>,
    cas: C,
    revalidate: V,
    dispatch: D,
) -> Handoff<T>
where
    R: Eq,
    C: FnOnce(&R, Intent) -> CasOutcome<R>,
    V: FnOnce(Fresh<'_, R>),
    D: FnOnce(DeviceBinding) -> T,
{
    handoff(
        plan.snapshot,
        |b| stage(plan.evidence, plan.request, plan.bound, b),
        cas,
        |rev: &R, binding| {
            let mut ok = false;
            revalidate(Fresh {
                ok: &mut ok,
                rev,
                binding,
                request: plan.request,
                bound: plan.bound,
            });
            ok
        },
        dispatch,
    )
}

/// Shared core: decision, pre-CAS check, CAS, post-CAS check, dispatch.
fn handoff<R, P, C, V, D, T>(
    planned: &Snapshot<R>,
    pre: P,
    cas: C,
    revalidate: V,
    dispatch: D,
) -> Handoff<T>
where
    R: Eq,
    P: FnOnce(DeviceBinding) -> Result<(), preflight::Error>,
    C: FnOnce(&R, Intent) -> CasOutcome<R>,
    V: FnOnce(&R, DeviceBinding) -> bool,
    D: FnOnce(DeviceBinding) -> T,
{
    let b = match decide(&planned.observation) {
        Decision::ProposeAttempt(b) => b,
        d => return Handoff::NotProposed(d),
    };
    if planned.observation.intent != Intent::InitPlanned(b) {
        return Handoff::NotProposed(Decision::Reject(Reject::Conflict));
    }
    if let Err(e) = pre(b) {
        return Handoff::PreflightFailed(e);
    }
    let new_rev = match cas(&planned.revision, Intent::InitAttempted(b)) {
        CasOutcome::Confirmed(r) => r,
        CasOutcome::Conflict => return Handoff::CasConflict,
        CasOutcome::Ambiguous => return Handoff::CasAmbiguous,
        CasOutcome::Failed => return Handoff::CasFailed,
    };
    if new_rev == planned.revision {
        return Handoff::BadRevision;
    }
    if !revalidate(&new_rev, b) {
        return Handoff::RevalidationFailed;
    }
    Handoff::Dispatched(dispatch(b))
}

/// Every first-use guard, rechecked on the post-CAS snapshot.
fn attempted_guards_hold(o: &Observation, b: DeviceBinding) -> bool {
    o.expected == b
        && o.device_lv_uuid == b.lv_uuid
        && o.intent == Intent::InitAttempted(b)
        && o.prior == PriorWork::None
        && o.identity == IdentityRead::Absent
        && o.blank == BlankProof::Proven(b)
        && !o.attach_failed
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Core handoff with the preflight stages stubbed out, so the CAS and
    /// store-revalidation guards can be exercised without LV fixtures.
    fn legacy_handoff<C, V, D, T>(
        planned: &Snapshot<u64>,
        cas: C,
        revalidate: V,
        dispatch: D,
    ) -> Handoff<T>
    where
        C: FnOnce(&u64, Intent) -> CasOutcome<u64>,
        V: FnOnce() -> Option<Snapshot<u64>>,
        D: FnOnce(DeviceBinding) -> T,
    {
        handoff(
            planned,
            |_| Ok(()),
            cas,
            |rev: &u64, b| {
                revalidate()
                    .is_some_and(|s| s.revision == *rev && attempted_guards_hold(&s.observation, b))
            },
            dispatch,
        )
    }

    const B: DeviceBinding = DeviceBinding {
        lv_uuid: [1; 32],
        incarnation: drbd_csi_core::Incarnation(7),
    };

    fn fresh() -> Observation {
        Observation {
            expected: B,
            device_lv_uuid: B.lv_uuid,
            intent: Intent::InitPlanned(B),
            prior: PriorWork::None,
            identity: IdentityRead::Absent,
            blank: BlankProof::Proven(B),
            attach_failed: false,
        }
    }

    #[test]
    fn proven_new_only_proposes() {
        assert_eq!(decide(&fresh()), Decision::ProposeAttempt(B));
    }

    const OTHER: DeviceBinding = DeviceBinding {
        lv_uuid: [1; 32],
        incarnation: drbd_csi_core::Incarnation(8),
    };

    fn planned(rev: u64) -> Snapshot<u64> {
        Snapshot {
            revision: rev,
            observation: fresh(),
        }
    }

    fn attempted(rev: u64) -> Snapshot<u64> {
        Snapshot {
            revision: rev,
            observation: Observation {
                intent: Intent::InitAttempted(B),
                ..fresh()
            },
        }
    }

    /// Minimal model of one store key: opaque, never-reused revisions.
    struct Store {
        rev: u64,
        intent: Intent,
        next: u64,
    }

    impl Store {
        fn new() -> Self {
            Store {
                rev: 1,
                intent: Intent::InitPlanned(B),
                next: 2,
            }
        }
        fn cas(&mut self, expected: &u64, intent: Intent) -> CasOutcome<u64> {
            if *expected != self.rev {
                return CasOutcome::Conflict;
            }
            self.rev = self.next;
            self.next += 1;
            self.intent = intent;
            CasOutcome::Confirmed(self.rev)
        }
        fn snap(&self) -> Snapshot<u64> {
            Snapshot {
                revision: self.rev,
                observation: Observation {
                    intent: self.intent,
                    ..fresh()
                },
            }
        }
    }

    #[test]
    fn confirmed_winner_dispatches_once() {
        let mut store = Store::new();
        let plan = store.snap();
        let mut writes = 0;
        let cas = |e: &u64, i| store.cas(e, i);
        let r = legacy_handoff(
            &plan,
            cas,
            || Some(attempted(2)),
            |b| {
                writes += 1;
                b
            },
        );
        assert_eq!(r, Handoff::Dispatched(B));
        assert_eq!(writes, 1);
        assert_eq!(store.intent, Intent::InitAttempted(B));
    }

    #[test]
    fn competing_stale_plans_have_one_winner() {
        let mut store = Store::new();
        let plan_a = store.snap();
        let plan_b = store.snap();
        let mut writes = 0;
        let r = legacy_handoff(
            &plan_a,
            |e: &u64, i| store.cas(e, i),
            || Some(attempted(2)),
            |_| writes += 1,
        );
        assert_eq!(r, Handoff::Dispatched(()));
        let r = legacy_handoff(
            &plan_b,
            |e: &u64, i| store.cas(e, i),
            || Some(attempted(2)),
            |_| writes += 1,
        );
        assert_eq!(r, Handoff::CasConflict);
        assert_eq!(writes, 1);
        // Rereading the loser yields the spent state, never a new proposal.
        assert_eq!(
            decide(&store.snap().observation),
            Decision::Reject(Reject::AttemptSpent)
        );
    }

    #[test]
    fn cas_ambiguity_failure_and_conflict_never_dispatch() {
        for out in [
            CasOutcome::Conflict,
            CasOutcome::Ambiguous,
            CasOutcome::Failed,
        ] {
            let mut revalidated = false;
            let r = legacy_handoff(
                &planned(1),
                |_: &u64, _| out,
                || {
                    revalidated = true;
                    Some(attempted(2))
                },
                |_| panic!("dispatched on {out:?}"),
            );
            assert!(!matches!(r, Handoff::Dispatched(_)));
            assert!(!revalidated);
        }
    }

    #[test]
    fn reused_revision_fails_closed() {
        let r = legacy_handoff(
            &planned(1),
            |_: &u64, _| CasOutcome::Confirmed(1),
            || Some(attempted(1)),
            |_| panic!("dispatched"),
        );
        assert_eq!(r, Handoff::BadRevision);
    }

    #[test]
    fn changed_revision_binding_or_proofs_after_cas_never_dispatch() {
        let ok = attempted(2);
        let o = ok.observation;
        let changed = |observation| Some(Snapshot { observation, ..ok });
        let cases = [
            None,
            Some(Snapshot { revision: 3, ..ok }),
            Some(Snapshot { revision: 1, ..ok }),
            changed(Observation {
                intent: Intent::InitPlanned(B),
                ..o
            }),
            changed(Observation {
                intent: Intent::InitAttempted(OTHER),
                ..o
            }),
            changed(Observation {
                intent: Intent::Initialized(B),
                ..o
            }),
            changed(Observation {
                expected: OTHER,
                ..o
            }),
            changed(Observation {
                device_lv_uuid: [9; 32],
                ..o
            }),
            changed(Observation {
                prior: PriorWork::UnknownAck(B),
                ..o
            }),
            changed(Observation {
                prior: PriorWork::Acked(B),
                ..o
            }),
            changed(Observation {
                identity: IdentityRead::Present(B),
                ..o
            }),
            changed(Observation {
                identity: IdentityRead::Unreadable,
                ..o
            }),
            changed(Observation {
                blank: BlankProof::NotProven,
                ..o
            }),
            changed(Observation {
                blank: BlankProof::Proven(OTHER),
                ..o
            }),
            changed(Observation {
                attach_failed: true,
                ..o
            }),
        ];
        for fresh_snap in cases {
            let r = legacy_handoff(
                &planned(1),
                |_: &u64, _| CasOutcome::Confirmed(2),
                || fresh_snap,
                |_| panic!("dispatched on {fresh_snap:?}"),
            );
            assert_eq!(r, Handoff::RevalidationFailed, "{fresh_snap:?}");
        }
    }

    #[test]
    fn non_planned_snapshots_never_reach_cas() {
        let o = fresh();
        let cases = [
            Observation {
                intent: Intent::InitAttempted(B),
                ..o
            },
            Observation {
                intent: Intent::Initialized(B),
                ..o
            },
            Observation {
                intent: Intent::None,
                ..o
            },
            Observation {
                prior: PriorWork::UnknownAck(B),
                ..o
            },
            Observation {
                blank: BlankProof::NotProven,
                ..o
            },
        ];
        for observation in cases {
            let r: Handoff<()> = legacy_handoff(
                &Snapshot {
                    revision: 1u64,
                    observation,
                },
                |_: &u64, _| panic!("cas sent for {observation:?}"),
                || panic!("revalidated"),
                |_| panic!("dispatched"),
            );
            assert!(matches!(r, Handoff::NotProposed(_)), "{observation:?}");
        }
    }

    #[test]
    fn crash_pre_dispatch_or_mid_write_never_rearms() {
        // After the CAS the record says InitAttempted, whether the process
        // crashed before dispatch (blank device) or mid-write (no header yet).
        let s = attempted(2);
        assert_eq!(
            decide(&s.observation),
            Decision::Reject(Reject::AttemptSpent)
        );
        let r: Handoff<()> = legacy_handoff(
            &s,
            |_: &u64, _| panic!("cas"),
            || panic!("reval"),
            |_| panic!("dispatch"),
        );
        assert_eq!(
            r,
            Handoff::NotProposed(Decision::Reject(Reject::AttemptSpent))
        );
        // Partial garbage that is unreadable also stays rejected.
        let o = Observation {
            identity: IdentityRead::Unreadable,
            ..s.observation
        };
        assert_eq!(decide(&o), Decision::Reject(Reject::Unreadable));
    }

    #[test]
    fn reboot_and_lost_ack_after_drain_stay_spent() {
        let o = attempted(2).observation;
        let before = Observation {
            prior: PriorWork::UnknownAck(B),
            ..o
        };
        assert_eq!(decide(&before), Decision::DrainThenReread);
        // Drain completed (or reboot cleared in-flight work): proof reused, still spent.
        let after = Observation {
            prior: PriorWork::None,
            ..o
        };
        assert_eq!(decide(&after), Decision::Reject(Reject::AttemptSpent));
        let with_attach_error = Observation {
            attach_failed: true,
            ..after
        };
        assert_eq!(
            decide(&with_attach_error),
            Decision::Reject(Reject::AttemptSpent)
        );
    }

    #[test]
    fn spent_proof_never_proposes_for_any_input() {
        for prior in [
            PriorWork::None,
            PriorWork::Acked(B),
            PriorWork::UnknownAck(B),
        ] {
            for identity in [
                IdentityRead::Absent,
                IdentityRead::Unreadable,
                IdentityRead::Present(OTHER),
            ] {
                for attach_failed in [false, true] {
                    let o = Observation {
                        intent: Intent::InitAttempted(B),
                        prior,
                        identity,
                        attach_failed,
                        ..fresh()
                    };
                    assert!(
                        !matches!(
                            decide(&o),
                            Decision::ProposeAttempt(_) | Decision::Recover(_)
                        ),
                        "{o:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn attempted_recovers_only_verified_matching_identity() {
        let o = Observation {
            identity: IdentityRead::Present(B),
            blank: BlankProof::NotProven,
            ..attempted(2).observation
        };
        assert_eq!(decide(&o), Decision::Recover(B));
        let restored = Observation {
            identity: IdentityRead::Present(OTHER),
            ..o
        };
        assert_eq!(decide(&restored), Decision::Reject(Reject::Restored));
        let foreign = Observation {
            identity: IdentityRead::Present(DeviceBinding {
                lv_uuid: [2; 32],
                ..B
            }),
            ..o
        };
        assert_eq!(decide(&foreign), Decision::Reject(Reject::Foreign));
        let conflict = Observation {
            intent: Intent::InitAttempted(OTHER),
            ..o
        };
        assert_eq!(decide(&conflict), Decision::Reject(Reject::Conflict));
    }

    #[test]
    fn matching_identity_recovers_even_with_attach_error() {
        let o = Observation {
            identity: IdentityRead::Present(B),
            intent: Intent::Initialized(B),
            attach_failed: true,
            ..fresh()
        };
        assert_eq!(decide(&o), Decision::Recover(B));
    }

    #[test]
    fn attach_error_alone_never_initializes() {
        let o = Observation {
            blank: BlankProof::NotProven,
            attach_failed: true,
            ..fresh()
        };
        assert_eq!(decide(&o), Decision::Reject(Reject::NotProvenBlank));
        let o = Observation {
            intent: Intent::Initialized(B),
            attach_failed: true,
            ..fresh()
        };
        assert_eq!(decide(&o), Decision::Reject(Reject::MetadataLost));
    }

    #[test]
    fn unknown_ack_requires_reread_and_drain() {
        for id in [
            IdentityRead::Absent,
            IdentityRead::Present(B),
            IdentityRead::Unreadable,
        ] {
            let o = Observation {
                prior: PriorWork::UnknownAck(B),
                identity: id,
                ..fresh()
            };
            assert_eq!(decide(&o), Decision::DrainThenReread);
        }
    }

    #[test]
    fn acked_prior_with_missing_metadata_is_lost_not_reinit() {
        let o = Observation {
            prior: PriorWork::Acked(B),
            ..fresh()
        };
        assert_eq!(decide(&o), Decision::Reject(Reject::MetadataLost));
    }

    #[test]
    fn restored_and_foreign_identities_rejected() {
        let old = DeviceBinding {
            incarnation: drbd_csi_core::Incarnation(6),
            ..B
        };
        let o = Observation {
            identity: IdentityRead::Present(old),
            ..fresh()
        };
        assert_eq!(decide(&o), Decision::Reject(Reject::Restored));
        let other = DeviceBinding {
            lv_uuid: [2; 32],
            ..B
        };
        let o = Observation {
            identity: IdentityRead::Present(other),
            ..fresh()
        };
        assert_eq!(decide(&o), Decision::Reject(Reject::Foreign));
    }

    #[test]
    fn unreadable_identity_rejected() {
        let o = Observation {
            identity: IdentityRead::Unreadable,
            ..fresh()
        };
        assert_eq!(decide(&o), Decision::Reject(Reject::Unreadable));
    }

    #[test]
    fn conflicts_rejected() {
        let other = DeviceBinding {
            incarnation: drbd_csi_core::Incarnation(8),
            ..B
        };
        let cases = [
            Observation {
                device_lv_uuid: [9; 32],
                ..fresh()
            },
            Observation {
                intent: Intent::InitPlanned(other),
                ..fresh()
            },
            Observation {
                prior: PriorWork::Acked(other),
                ..fresh()
            },
            Observation {
                prior: PriorWork::UnknownAck(other),
                ..fresh()
            },
            Observation {
                blank: BlankProof::Proven(other),
                ..fresh()
            },
        ];
        for o in cases {
            assert_eq!(decide(&o), Decision::Reject(Reject::Conflict), "{o:?}");
        }
    }

    #[test]
    fn no_intent_never_initializes() {
        let o = Observation {
            intent: Intent::None,
            ..fresh()
        };
        assert_eq!(decide(&o), Decision::Reject(Reject::NoIntent));
    }

    #[test]
    fn exhaustive_proposal_only_when_all_proofs_match() {
        let other = DeviceBinding {
            incarnation: drbd_csi_core::Incarnation(8),
            ..B
        };
        let intents = [
            Intent::None,
            Intent::InitPlanned(B),
            Intent::Initialized(B),
            Intent::InitAttempted(B),
            Intent::InitPlanned(other),
        ];
        let priors = [
            PriorWork::None,
            PriorWork::Acked(B),
            PriorWork::UnknownAck(B),
        ];
        let ids = [
            IdentityRead::Absent,
            IdentityRead::Present(B),
            IdentityRead::Present(other),
            IdentityRead::Unreadable,
        ];
        let blanks = [
            BlankProof::NotProven,
            BlankProof::Proven(B),
            BlankProof::Proven(other),
        ];
        for intent in intents {
            for prior in priors {
                for identity in ids {
                    for blank in blanks {
                        for attach_failed in [false, true] {
                            let o = Observation {
                                intent,
                                prior,
                                identity,
                                blank,
                                attach_failed,
                                ..fresh()
                            };
                            let proven = intent == Intent::InitPlanned(B)
                                && prior == PriorWork::None
                                && identity == IdentityRead::Absent
                                && blank == BlankProof::Proven(B)
                                && !attach_failed;
                            assert_eq!(
                                matches!(decide(&o), Decision::ProposeAttempt(_)),
                                proven,
                                "{o:?}"
                            );
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn attach_failure_contradicts_first_use() {
        assert_ne!(
            decide(&Observation {
                attach_failed: true,
                ..fresh()
            }),
            Decision::ProposeAttempt(B)
        );
    }
    #[test]
    fn recovery_cross_product_requires_spent_or_initialized_and_consistent_proof() {
        let other_inc = OTHER;
        let other_lv = DeviceBinding {
            lv_uuid: [2; 32],
            ..B
        };
        let intents = [
            Intent::None,
            Intent::InitPlanned(B),
            Intent::InitAttempted(B),
            Intent::Initialized(B),
            Intent::InitPlanned(other_inc),
            Intent::Initialized(other_lv),
        ];
        let priors = [
            PriorWork::None,
            PriorWork::Acked(B),
            PriorWork::UnknownAck(B),
            PriorWork::Acked(other_inc),
        ];
        let ids = [
            IdentityRead::Absent,
            IdentityRead::Present(B),
            IdentityRead::Present(other_inc),
            IdentityRead::Present(other_lv),
            IdentityRead::Unreadable,
        ];
        let blanks = [
            BlankProof::NotProven,
            BlankProof::Proven(B),
            BlankProof::Proven(other_inc),
            BlankProof::Proven(other_lv),
        ];
        for intent in intents {
            for prior in priors {
                for identity in ids {
                    for blank in blanks {
                        for attach_failed in [false, true] {
                            let o = Observation {
                                intent,
                                prior,
                                identity,
                                blank,
                                attach_failed,
                                ..fresh()
                            };
                            let d = decide(&o);
                            let recover =
                                matches!(intent, Intent::InitAttempted(B) | Intent::Initialized(B))
                                    && matches!(prior, PriorWork::None | PriorWork::Acked(B))
                                    && identity == IdentityRead::Present(B)
                                    && matches!(
                                        blank,
                                        BlankProof::NotProven | BlankProof::Proven(B)
                                    );
                            assert_eq!(d == Decision::Recover(B), recover, "{o:?}");
                            assert!(!matches!(d, Decision::Recover(x) if x != B), "{o:?}");
                            if matches!(identity, IdentityRead::Present(_)) {
                                assert!(!matches!(d, Decision::ProposeAttempt(_)), "{o:?}");
                                let r: Handoff<()> = legacy_handoff(
                                    &Snapshot {
                                        revision: 1,
                                        observation: o,
                                    },
                                    |_: &u64, _| panic!("cas sent for {o:?}"),
                                    || panic!("revalidated {o:?}"),
                                    |_| panic!("dispatched {o:?}"),
                                );
                                assert_eq!(r, Handoff::NotProposed(d), "{o:?}");
                            }
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn planned_with_matching_identity_is_conflict_not_recovery() {
        for prior in [PriorWork::None, PriorWork::Acked(B)] {
            for attach_failed in [false, true] {
                for blank in [BlankProof::NotProven, BlankProof::Proven(B)] {
                    let o = Observation {
                        identity: IdentityRead::Present(B),
                        prior,
                        attach_failed,
                        blank,
                        ..fresh()
                    };
                    assert_eq!(decide(&o), Decision::Reject(Reject::Conflict), "{o:?}");
                }
            }
        }
        // Prior-work drainage still takes precedence.
        let o = Observation {
            identity: IdentityRead::Present(B),
            prior: PriorWork::UnknownAck(B),
            ..fresh()
        };
        assert_eq!(decide(&o), Decision::DrainThenReread);
    }

    #[test]
    fn foreign_provenance_blocks_recovery_same_binding_does_not() {
        for intent in [Intent::InitAttempted(B), Intent::Initialized(B)] {
            for attach_failed in [false, true] {
                let o = Observation {
                    intent,
                    identity: IdentityRead::Present(B),
                    attach_failed,
                    ..fresh()
                };
                assert_eq!(decide(&o), Decision::Recover(B));
                for other in [
                    OTHER,
                    DeviceBinding {
                        lv_uuid: [2; 32],
                        ..B
                    },
                ] {
                    let bad = Observation {
                        blank: BlankProof::Proven(other),
                        ..o
                    };
                    assert_eq!(decide(&bad), Decision::Reject(Reject::Conflict));
                }
            }
        }
    }

    #[test]
    fn matching_disk_without_authority_does_not_grant_recovery() {
        let o = Observation {
            identity: IdentityRead::Present(B),
            intent: Intent::None,
            ..fresh()
        };
        assert_eq!(decide(&o), Decision::Reject(Reject::NoIntent));
    }
}
