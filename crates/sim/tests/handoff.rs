//! Exhaustive single-step transfer check over a fixed three-node cluster.
//! The oracle enumerates possible last-write sets, independently of the
//! implementation's arithmetic coverage rule.

use drbd_csi_core::*;

fn intersects_all(disks: u8, copies: u8, floor: Option<u8>) -> bool {
    let visible = (1_u32 << copies) - 1;
    (1..(1_u32 << disks))
        .filter(|set| set.count_ones() >= u32::from(floor.unwrap_or(1)))
        .all(|set| set & visible != 0)
}

#[test]
fn enumerate_transfers() {
    let old = NodeId::new(0).unwrap();
    let next = NodeId::new(1).unwrap();
    let incarnation = Incarnation(99);
    let generation = Generation::new(2).unwrap();
    let boot = BootId(11);
    let mut cases = 0;
    let mut granted = 0;
    for disks in 2..=3 {
        for minimum in 1..=disks {
            for historical in 0..=disks {
                let floor = (historical != 0).then_some(historical);
                for copies in 1..=disks {
                    let covered = intersects_all(disks, copies, floor);
                    for release in [None, Some(Release::Revoked), Some(Release::Fenced)] {
                        let owner = FormerOwner {
                            node: old,
                            boot,
                            release: release.map(|kind| ReleaseEvidence {
                                kind,
                                node: old,
                                generation,
                                boot,
                                incarnation,
                            }),
                        };
                        let desired = Desired {
                            generation,
                            target: Target::Present,
                            owner: Some(next),
                            boot,
                            incarnation,
                            former_owners: FormerOwners::from_slice(&[owner]).unwrap(),
                            store: StoreRead {
                                linearizable: true,
                                evidence_revision: 2,
                            },
                            policy: Policy {
                                diskful: disks,
                                min_redundancy: minimum,
                                verified_write_floor: floor,
                            },
                        };
                        for mask in 0..256_u32 {
                            let enabled = |bit: u32| mask & (1 << bit) != 0;
                            let observed = Observed {
                                seq: 1,
                                boot,
                                after_store_revision: 2,
                                commands_drained: enabled(0),
                                connected_secondaries: u32::from(enabled(1)),
                                held_fences: u32::from(enabled(2)),
                                incarnation: Some(incarnation),
                                storage: Storage::Initialized,
                                disk: Disk::Attached,
                                link: Link::Connected,
                                role: Role::Secondary,
                                quorum: if enabled(3) { Tri::Yes } else { Tri::No },
                                peer_primary: if enabled(4) { Tri::No } else { Tri::Yes },
                                mounted: Tri::No,
                                published: Tri::No,
                                lineage: if enabled(5) {
                                    Lineage::Single
                                } else {
                                    Lineage::Diverged
                                },
                                up_to_date: copies,
                                local_up_to_date: enabled(6),
                                resync_pending: if enabled(7) { Tri::No } else { Tri::Yes },
                            };
                            let released = match release {
                                None => false,
                                Some(Release::Revoked) => enabled(1),
                                Some(Release::Fenced) => enabled(2),
                            };
                            let allowed = covered
                                && copies >= minimum
                                && released
                                && enabled(0)
                                && (3..=7).all(enabled);
                            let mut core = Core::new(next);
                            let decision = core
                                .step(
                                    VolumeId::new(0).unwrap(),
                                    &Input {
                                        now: 1,
                                        desired,
                                        observed,
                                        event: Event::Tick,
                                    },
                                )
                                .unwrap();
                            let promoted = matches!(
                                decision,
                                Decision::Issue(Command {
                                    action: Action::Promote,
                                    ..
                                })
                            );
                            assert_eq!(promoted, allowed, "{desired:?} {observed:?} {decision:?}");
                            if allowed {
                                check_uncertainty(next, owner, desired, observed);
                            }
                            cases += 1;
                            granted += usize::from(promoted);
                        }
                    }
                }
            }
        }
    }
    assert_eq!(cases, 36_864);
    assert!(granted > 0);
}

#[test]
fn enumerate_teardown() {
    let node = NodeId::new(0).unwrap();
    let boot = BootId(1);
    let incarnation = Incarnation(1);
    let mut cases = 0;
    let mut deletes = 0;
    for disk in [Disk::Attached, Disk::Detached, Disk::Unknown] {
        for role in [Role::Secondary, Role::Primary, Role::Unknown] {
            for id in [None, Some(incarnation), Some(Incarnation(2))] {
                for mounted in [Tri::No, Tri::Yes, Tri::Unknown] {
                    for published in [Tri::No, Tri::Yes, Tri::Unknown] {
                        for mask in 0..8 {
                            let desired = Desired {
                                generation: Generation::FIRST,
                                target: Target::Absent,
                                owner: None,
                                boot,
                                incarnation,
                                former_owners: FormerOwners::default(),
                                store: StoreRead {
                                    linearizable: mask & 1 != 0,
                                    evidence_revision: 2,
                                },
                                policy: Policy {
                                    diskful: 2,
                                    min_redundancy: 1,
                                    verified_write_floor: None,
                                },
                            };
                            let observed = Observed {
                                seq: 1,
                                boot,
                                after_store_revision: if mask & 2 != 0 { 2 } else { 1 },
                                commands_drained: mask & 4 != 0,
                                connected_secondaries: 0,
                                held_fences: 0,
                                incarnation: id,
                                storage: Storage::Initialized,
                                disk,
                                link: Link::Disconnected,
                                role,
                                quorum: Tri::No,
                                peer_primary: Tri::Unknown,
                                mounted,
                                published,
                                lineage: Lineage::Unknown,
                                up_to_date: 0,
                                local_up_to_date: false,
                                resync_pending: Tri::Unknown,
                            };
                            let mut core = Core::new(node);
                            let result = core
                                .step(
                                    VolumeId::new(0).unwrap(),
                                    &Input {
                                        now: 0,
                                        desired,
                                        observed,
                                        event: Event::Tick,
                                    },
                                )
                                .unwrap();
                            let delete = matches!(
                                result,
                                Decision::Issue(Command {
                                    action: Action::Delete,
                                    ..
                                })
                            );
                            let safe = mask == 7
                                && disk == Disk::Detached
                                && role == Role::Secondary
                                && mounted == Tri::No
                                && published == Tri::No
                                && id == Some(incarnation);
                            assert_eq!(delete, safe, "{desired:?} {observed:?} {result:?}");
                            cases += 1;
                            deletes += usize::from(delete);
                        }
                    }
                }
            }
        }
    }
    assert_eq!((cases, deletes), (1944, 1));
}

// Perturb each granting input independently. Dropping evidence must
// never change a positive assertion into an implicit assumption.
fn check_uncertainty(node: NodeId, owner: FormerOwner, desired: Desired, observed: Observed) {
    let refuse = |d: Desired, o: Observed| {
        let decision = Core::new(node)
            .step(
                VolumeId::new(0).unwrap(),
                &Input {
                    now: 1,
                    desired: d,
                    observed: o,
                    event: Event::Tick,
                },
            )
            .unwrap();
        assert!(
            matches!(decision, Decision::Hold(_)),
            "{d:?} {o:?} {decision:?}"
        );
    };
    for uncertain in [
        Observed {
            quorum: Tri::Unknown,
            ..observed
        },
        Observed {
            peer_primary: Tri::Unknown,
            ..observed
        },
        Observed {
            lineage: Lineage::Unknown,
            ..observed
        },
        Observed {
            resync_pending: Tri::Unknown,
            ..observed
        },
        Observed {
            after_store_revision: 1,
            ..observed
        },
        Observed {
            incarnation: None,
            ..observed
        },
    ] {
        refuse(desired, uncertain);
    }
    let record = owner.release.unwrap();
    for invalid in [
        ReleaseEvidence {
            generation: Generation::FIRST,
            ..record
        },
        ReleaseEvidence {
            incarnation: Incarnation(100),
            ..record
        },
        ReleaseEvidence { node, ..record },
        ReleaseEvidence {
            boot: BootId(12),
            ..record
        },
    ] {
        let mismatched = FormerOwner {
            release: Some(invalid),
            ..owner
        };
        let owners = FormerOwners::from_slice(&[mismatched]).unwrap();
        refuse(
            Desired {
                former_owners: owners,
                ..desired
            },
            observed,
        );
    }
}
