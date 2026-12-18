//! Decide whether to initialize DRBD metadata or recover existing metadata.
//!
//! No I/O or system commands. Callers supply typed observations. The gate
//! only answers `Initialize` when the device is proven new for exactly the
//! bound (LV UUID, incarnation) under a matching durable intent.
//!
//! [`sizing`] computes a separate local capacity bound for one metadata profile.
//! [`readback`] compares read-back superblock geometry with that bound only.

pub mod readback;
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
    /// Initialization planned for this binding, not yet confirmed.
    InitPlanned(DeviceBinding),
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
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
/// A decision for one observation. The shell must revalidate before acting.
pub enum Decision {
    /// Initialize proven new storage under durable intent.
    Initialize(DeviceBinding),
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
        Intent::InitPlanned(x) | Intent::Initialized(x) => Some(x),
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
        IdentityRead::Present(x) if x == b => Decision::Recover(b),
        IdentityRead::Present(x) if x.lv_uuid == b.lv_uuid => Decision::Reject(Reject::Restored),
        IdentityRead::Present(_) => Decision::Reject(Reject::Foreign),
        IdentityRead::Absent => {
            if matches!(o.intent, Intent::Initialized(_)) || matches!(o.prior, PriorWork::Acked(_))
            {
                return Decision::Reject(Reject::MetadataLost);
            }
            if o.attach_failed {
                return Decision::Reject(Reject::NotProvenBlank);
            }
            match o.blank {
                BlankProof::Proven(x) if x == b => Decision::Initialize(b),
                BlankProof::Proven(_) => Decision::Reject(Reject::Conflict),
                BlankProof::NotProven => Decision::Reject(Reject::NotProvenBlank),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn proven_new_initializes() {
        assert_eq!(decide(&fresh()), Decision::Initialize(B));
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
    fn exhaustive_initialize_only_when_all_proofs_match() {
        let other = DeviceBinding {
            incarnation: drbd_csi_core::Incarnation(8),
            ..B
        };
        let intents = [
            Intent::None,
            Intent::InitPlanned(B),
            Intent::Initialized(B),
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
                                matches!(decide(&o), Decision::Initialize(_)),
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
            Decision::Initialize(B)
        );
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
