//! Pure first-use preflight joining the thin-LV state with the metadata
//! binding and the persisted capacity bound.
//!
//! No I/O. Passing shows only that the supplied evidence agrees: the current
//! authoritative [`lv::Intent`] and the queued request are identical, bound
//! `Create` decides [`lv::Decision::Present`], a fresh [`lv::Observation`]
//! covers the same replica key (including generation and boot), users are
//! affirmatively clear, [`lv::mapping::check`] accepts the pinned device,
//! the bound LV UUID (case-sensitive, stripped of its six separators) and
//! full incarnation equal the expected [`DeviceBinding`], and the LV size
//! equals the persisted [`CapacityBound::backing_bytes`].
//!
//! It never proves the device blank, never grants dispatch authority and
//! reads no device contents. Only [`super::first_use_handoff`] may dispatch.
//!
//! # Adapter contract
//!
//! [`super::first_use_handoff`] runs [`check`] both before the
//! `InitPlanned -> InitAttempted` CAS and again immediately after a confirmed
//! CAS, before dispatch, tied to the same original request and exact
//! persisted bound. The caller supplies fresh evidence each time. Hold the
//! stable per-replica execution lock throughout, pin the same live block
//! device, and separately revalidate store authority,
//! creation provenance and drainage of earlier effects. Any failure fails
//! closed without dispatch.

use super::DeviceBinding;
use super::sizing::CapacityBound;
use crate::lv::{self, Binding, Op, mapping};

/// Content-free reason the preflight failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// Request, intent and observation keys disagree.
    Stale,
    /// Not a bound `Create` deciding `Present`.
    Decision,
    /// The pinned device does not map the bound LV with the intended size.
    Mapping(mapping::MappingError),
    /// Users are present or unknown.
    InUse,
    /// The bound LV UUID is not the expected binding's UUID.
    Uuid,
    /// The intent incarnation differs from the expected binding.
    Incarnation,
    /// The LV size differs from the persisted backing size.
    Size,
    /// The queued request differs from the original plan
    /// of [`super::first_use_handoff`].
    Plan,
}

/// Thin-LV evidence for one preflight, read under the execution lock.
#[derive(Clone, Copy, Debug)]
pub struct Evidence<'a> {
    /// Current authoritative intent.
    pub intent: &'a lv::Intent<'a>,
    /// Queued request.
    pub request: &'a lv::Intent<'a>,
    /// Fresh observation.
    pub obs: &'a lv::Observation<'a>,
    /// Raw `dm/uuid` attribute of the pinned device.
    pub dm_uuid: &'a [u8],
    /// Raw `size` attribute of the pinned device.
    pub size: &'a [u8],
}

/// Check that the evidence agrees with `expected` and `bound`.
pub fn check(
    ev: &Evidence<'_>,
    expected: &DeviceBinding,
    bound: &CapacityBound,
) -> Result<(), Error> {
    let (intent, request, obs) = (ev.intent, ev.request, ev.obs);
    if request.key != intent.key || obs.key != intent.key {
        return Err(Error::Stale);
    }
    let Binding::Bound(uuid) = intent.binding else {
        return Err(Error::Decision);
    };
    if intent.op != Op::Create || lv::decide(intent, request, obs) != lv::Decision::Present {
        return Err(Error::Decision);
    }
    mapping::check(intent, request, obs, ev.dm_uuid, ev.size).map_err(Error::Mapping)?;
    if !obs.users.clear() {
        return Err(Error::InUse);
    }
    if canonical(uuid) != Some(expected.lv_uuid) {
        return Err(Error::Uuid);
    }
    if intent.key.incarnation != expected.incarnation {
        return Err(Error::Incarnation);
    }
    if intent.size != bound.backing_bytes() {
        return Err(Error::Size);
    }
    Ok(())
}

/// The 32 ID bytes of a validated UUID, exactly six separators removed.
fn canonical(uuid: &str) -> Option<[u8; 32]> {
    if uuid.bytes().filter(|&b| b == b'-').count() != 6 {
        return None;
    }
    let mut out = [0u8; 32];
    let mut n = 0;
    for b in uuid.bytes().filter(|&b| b != b'-') {
        *out.get_mut(n)? = b;
        n += 1;
    }
    (n == out.len()).then_some(out)
}

#[cfg(test)]
mod tests {
    use super::super::sizing::{Profile, capacity_bound};
    use super::*;
    use crate::lv::{ObservedLv, OpToken, ReplicaKey, Tag, Users};
    use drbd_csi_core::{BootId, Generation, Incarnation, NodeId, VolumeId};

    const VG: &str = "aBcDeF-gHiJ-kLmN-oPqR-sTuV-wXyZ-012345";
    const POOL: &str = "PPPPPP-PPPP-PPPP-PPPP-PPPP-PPPP-PPPPPP";
    const LV: &str = "Lv0123-4567-89ab-cdef-ghij-klmn-opqrst";
    const DM: &[u8] = b"LVM-aBcDeFgHiJkLmNoPqRsTuVwXyZ012345Lv0123456789abcdefghijklmnopqrst\n";
    const SIZE: u64 = 1 << 30;
    const SECTORS: &[u8] = b"2097152\n";
    const TOK: OpToken = OpToken(7);
    const INC: Incarnation = Incarnation(42);
    const EXPECTED: DeviceBinding = DeviceBinding {
        lv_uuid: *b"Lv0123456789abcdefghijklmnopqrst",
        incarnation: INC,
    };
    const CLEAR: Users = Users {
        detached: Some(true),
        unmounted: Some(true),
        open: Some(0),
    };

    fn intent() -> lv::Intent<'static> {
        lv::Intent {
            op: Op::Create,
            key: ReplicaKey {
                volume: VolumeId::new(1).unwrap(),
                incarnation: INC,
                node: NodeId::new(2).unwrap(),
                generation: Generation::FIRST,
                boot: BootId(9),
            },
            vg_uuid: VG,
            pool_uuid: POOL,
            name: "pvc-1",
            size: SIZE,
            token: TOK,
            binding: Binding::Bound(LV),
        }
    }

    const ROWS: [ObservedLv<'static>; 1] = [ObservedLv {
        name: "pvc-1",
        uuid: LV,
        vg_uuid: VG,
        pool_uuid: Some(POOL),
        size: SIZE,
        tag: Some(Tag {
            token: TOK,
            incarnation: INC,
        }),
    }];

    fn obs(i: &lv::Intent<'_>) -> lv::Observation<'static> {
        lv::Observation {
            key: i.key,
            settled: true,
            vg_uuid: VG,
            pool_uuid: POOL,
            inventory: Some(&ROWS),
            reservation: Some(TOK),
            users: CLEAR,
        }
    }

    fn bound(bytes: u64) -> CapacityBound {
        capacity_bound(Profile::Drbd934FlexInternalV09, bytes, 1).unwrap()
    }

    fn run(
        i: &lv::Intent<'_>,
        r: &lv::Intent<'_>,
        o: &lv::Observation<'_>,
        dm: &[u8],
        expected: &DeviceBinding,
        b: &CapacityBound,
    ) -> Result<(), Error> {
        let ev = Evidence {
            intent: i,
            request: r,
            obs: o,
            dm_uuid: dm,
            size: SECTORS,
        };
        check(&ev, expected, b)
    }

    fn simple(i: &lv::Intent<'_>, o: &lv::Observation<'_>) -> Result<(), Error> {
        run(i, i, o, DM, &EXPECTED, &bound(SIZE))
    }

    #[test]
    fn good_evidence_passes() {
        let i = intent();
        assert_eq!(simple(&i, &obs(&i)), Ok(()));
    }

    #[test]
    fn uuid_differing_by_case_rejected() {
        let i = intent();
        let mut e = EXPECTED;
        e.lv_uuid[0] = b'l';
        assert_eq!(
            run(&i, &i, &obs(&i), DM, &e, &bound(SIZE)),
            Err(Error::Uuid)
        );
    }

    #[test]
    fn different_incarnation_rejected() {
        let i = intent();
        let e = DeviceBinding {
            incarnation: Incarnation(43),
            ..EXPECTED
        };
        assert_eq!(
            run(&i, &i, &obs(&i), DM, &e, &bound(SIZE)),
            Err(Error::Incarnation)
        );
    }

    #[test]
    fn unknown_mounted_open_or_attached_users_rejected() {
        let i = intent();
        for users in [
            Users {
                open: None,
                ..CLEAR
            },
            Users {
                unmounted: None,
                ..CLEAR
            },
            Users {
                detached: None,
                ..CLEAR
            },
            Users {
                unmounted: Some(false),
                ..CLEAR
            },
            Users {
                open: Some(1),
                ..CLEAR
            },
            Users {
                detached: Some(false),
                ..CLEAR
            },
        ] {
            let o = lv::Observation { users, ..obs(&i) };
            assert_eq!(simple(&i, &o), Err(Error::InUse), "{users:?}");
        }
    }

    #[test]
    fn delete_and_unbound_rejected() {
        let del = lv::Intent {
            op: Op::Delete,
            ..intent()
        };
        assert_eq!(simple(&del, &obs(&del)), Err(Error::Decision));
        let unbound = lv::Intent {
            binding: Binding::Unbound,
            ..intent()
        };
        assert_eq!(simple(&unbound, &obs(&unbound)), Err(Error::Decision));
    }

    #[test]
    fn wrong_mapping_rejected() {
        let i = intent();
        let wrong = b"LVM-aBcDeFgHiJkLmNoPqRsTuVwXyZ012345Lv0123456789abcdefghijklmnopqrsT\n";
        assert_eq!(
            run(&i, &i, &obs(&i), wrong, &EXPECTED, &bound(SIZE)),
            Err(Error::Mapping(mapping::MappingError::Uuid))
        );
    }

    #[test]
    fn size_differing_from_bound_rejected() {
        let i = intent();
        assert_eq!(
            run(&i, &i, &obs(&i), DM, &EXPECTED, &bound(SIZE / 2)),
            Err(Error::Size)
        );
    }

    #[test]
    fn stale_generation_and_changed_boot_rejected() {
        let i = intent();
        let mut o = obs(&i);
        o.key.generation = Generation::new(2).unwrap();
        assert_eq!(simple(&i, &o), Err(Error::Stale));
        let mut o = obs(&i);
        o.key.boot = BootId(10);
        assert_eq!(simple(&i, &o), Err(Error::Stale));
        let mut r = i;
        r.key.boot = BootId(10);
        assert_eq!(
            run(&i, &r, &obs(&i), DM, &EXPECTED, &bound(SIZE)),
            Err(Error::Stale)
        );
        let mut r = i;
        r.key.generation = Generation::new(2).unwrap();
        assert_eq!(
            run(&i, &r, &obs(&i), DM, &EXPECTED, &bound(SIZE)),
            Err(Error::Stale)
        );
    }

    #[test]
    fn canonical_strips_exactly_six_separators() {
        assert_eq!(canonical(LV), Some(EXPECTED.lv_uuid));
        assert_eq!(canonical("Lv0123456789abcdefghijklmnopqrst"), None);
        assert_eq!(canonical("Lv0123-4567-89ab-cdef-ghij-klmn-opqrstu"), None);
    }

    /// Public `first_use_handoff` path with both preflight stages.
    mod handoff {
        use super::*;
        use crate::metadata::{
            BlankProof, CasOutcome, Decision, Fresh, Handoff, IdentityRead, Intent as MIntent,
            Observation as MObs, Plan, PriorWork, Reject, Snapshot, first_use_handoff,
        };

        fn snap(revision: u64, intent: MIntent) -> Snapshot<u64> {
            Snapshot {
                revision,
                observation: MObs {
                    expected: EXPECTED,
                    device_lv_uuid: EXPECTED.lv_uuid,
                    intent,
                    prior: PriorWork::None,
                    identity: IdentityRead::Absent,
                    blank: BlankProof::Proven(EXPECTED),
                    attach_failed: false,
                },
            }
        }

        fn ev<'a>(i: &'a lv::Intent<'a>, o: &'a lv::Observation<'a>, dm: &'a [u8]) -> Evidence<'a> {
            Evidence {
                intent: i,
                request: i,
                obs: o,
                dm_uuid: dm,
                size: SECTORS,
            }
        }

        type Post<'a> = Option<(Snapshot<u64>, &'a Evidence<'a>, CapacityBound)>;

        /// Returns the outcome, whether a CAS was sent, and dispatch count.
        fn go(
            planned: &Snapshot<u64>,
            pre: &Evidence<'_>,
            cas: CasOutcome<u64>,
            post: Post<'_>,
        ) -> (Handoff<()>, bool, u32) {
            let i = intent();
            let b = bound(SIZE);
            let plan = Plan {
                snapshot: planned,
                request: &i,
                bound: &b,
                evidence: pre,
            };
            let (mut sent, mut writes) = (false, 0);
            let r = first_use_handoff(
                &plan,
                |e: &u64, n| {
                    assert_eq!((*e, n), (1, MIntent::InitAttempted(EXPECTED)));
                    sent = true;
                    cas
                },
                |f: Fresh<'_, u64>| {
                    if let Some((s, e, bb)) = post {
                        f.submit(&s, e, &bb);
                    }
                },
                |b| {
                    assert_eq!(b, EXPECTED);
                    writes += 1;
                },
            );
            (r, sent, writes)
        }

        fn planned() -> Snapshot<u64> {
            snap(1, MIntent::InitPlanned(EXPECTED))
        }

        fn attempted() -> Snapshot<u64> {
            snap(2, MIntent::InitAttempted(EXPECTED))
        }

        #[test]
        fn good_evidence_dispatches_once() {
            let i = intent();
            let o = obs(&i);
            let e = ev(&i, &o, DM);
            let r = go(
                &planned(),
                &e,
                CasOutcome::Confirmed(2),
                Some((attempted(), &e, bound(SIZE))),
            );
            assert_eq!(r, (Handoff::Dispatched(()), true, 1));
        }

        #[test]
        fn bad_pre_cas_evidence_sends_no_cas() {
            let i = intent();
            let good_o = obs(&i);
            // Coherent evidence for another boot / another request.
            let mut boot = intent();
            boot.key.boot = drbd_csi_core::BootId(10);
            let boot_o = obs(&boot);
            let mut other = intent();
            other.token = OpToken(8);
            let mut other_rows = ROWS;
            other_rows[0].tag.as_mut().unwrap().token = other.token;
            let other_o = lv::Observation {
                inventory: Some(&other_rows),
                ..obs(&other)
            };
            assert_eq!(simple(&other, &other_o), Ok(()));
            let busy = lv::Observation {
                users: Users {
                    detached: Some(false),
                    ..CLEAR
                },
                ..obs(&i)
            };
            let open = lv::Observation {
                users: Users {
                    open: Some(1),
                    ..CLEAR
                },
                ..obs(&i)
            };
            let mounted = lv::Observation {
                users: Users {
                    unmounted: Some(false),
                    ..CLEAR
                },
                ..obs(&i)
            };
            let wrong_dm =
                b"LVM-aBcDeFgHiJkLmNoPqRsTuVwXyZ012345Lv0123456789abcdefghijklmnopqrsT\n";
            let cases = [
                (ev(&boot, &boot_o, DM), Error::Plan),
                (ev(&other, &other_o, DM), Error::Plan),
                (
                    ev(&i, &good_o, wrong_dm),
                    Error::Mapping(mapping::MappingError::Uuid),
                ),
                (ev(&i, &busy, DM), Error::InUse),
                (ev(&i, &open, DM), Error::InUse),
                (ev(&i, &mounted, DM), Error::InUse),
            ];
            for (e, err) in cases {
                let r = go(
                    &planned(),
                    &e,
                    CasOutcome::Confirmed(2),
                    Some((attempted(), &e, bound(SIZE))),
                );
                assert_eq!(r, (Handoff::PreflightFailed(err), false, 0), "{e:?}");
            }
        }

        #[test]
        fn stale_or_swapped_post_cas_evidence_stays_spent() {
            let i = intent();
            let o = obs(&i);
            let good = ev(&i, &o, DM);
            let mut boot = intent();
            boot.key.boot = drbd_csi_core::BootId(10);
            let boot_o = obs(&boot);
            let mut other = intent();
            other.token = OpToken(8);
            let mut other_rows = ROWS;
            other_rows[0].tag.as_mut().unwrap().token = other.token;
            let other_o = lv::Observation {
                inventory: Some(&other_rows),
                ..obs(&other)
            };
            assert_eq!(simple(&other, &other_o), Ok(()));
            let attached = lv::Observation {
                users: Users {
                    detached: Some(false),
                    ..CLEAR
                },
                ..obs(&i)
            };
            let open = lv::Observation {
                users: Users {
                    open: Some(1),
                    ..CLEAR
                },
                ..obs(&i)
            };
            let mounted = lv::Observation {
                users: Users {
                    unmounted: Some(false),
                    ..CLEAR
                },
                ..obs(&i)
            };
            let wrong_dm =
                b"LVM-aBcDeFgHiJkLmNoPqRsTuVwXyZ012345Lv0123456789abcdefghijklmnopqrsT\n";
            let (e_boot, e_other, e_att, e_open, e_mnt, e_map) = (
                ev(&boot, &boot_o, DM),
                ev(&other, &other_o, DM),
                ev(&i, &attached, DM),
                ev(&i, &open, DM),
                ev(&i, &mounted, DM),
                ev(&i, &o, wrong_dm),
            );
            // Same backing bytes, different peer slots.
            let swapped = capacity_bound(Profile::Drbd934FlexInternalV09, SIZE, 2).unwrap();
            assert_eq!(swapped.backing_bytes(), bound(SIZE).backing_bytes());
            let cases: [Post<'_>; 10] = [
                None,
                Some((attempted(), &e_boot, bound(SIZE))),
                Some((attempted(), &e_other, bound(SIZE))),
                Some((attempted(), &good, swapped)),
                Some((attempted(), &e_map, bound(SIZE))),
                Some((attempted(), &e_att, bound(SIZE))),
                Some((attempted(), &e_open, bound(SIZE))),
                Some((attempted(), &e_mnt, bound(SIZE))),
                Some((
                    snap(3, MIntent::InitAttempted(EXPECTED)),
                    &good,
                    bound(SIZE),
                )),
                Some((planned(), &good, bound(SIZE))),
            ];
            for post in cases {
                let r = go(&planned(), &good, CasOutcome::Confirmed(2), post);
                assert_eq!(r, (Handoff::RevalidationFailed, true, 0), "{post:?}");
            }
        }

        #[test]
        fn ambiguous_bad_revision_and_replay_never_dispatch() {
            let i = intent();
            let o = obs(&i);
            let good = ev(&i, &o, DM);
            let post = || Some((attempted(), &good, bound(SIZE)));
            assert_eq!(
                go(&planned(), &good, CasOutcome::Ambiguous, post()),
                (Handoff::CasAmbiguous, true, 0)
            );
            assert_eq!(
                go(&planned(), &good, CasOutcome::Confirmed(1), post()),
                (Handoff::BadRevision, true, 0)
            );
            // Replaying with the spent record never reaches the CAS.
            assert_eq!(
                go(&attempted(), &good, CasOutcome::Confirmed(3), post()),
                (
                    Handoff::NotProposed(Decision::Reject(Reject::AttemptSpent)),
                    false,
                    0
                )
            );
        }
    }
}
