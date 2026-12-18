//! Retry decisions for one owned thin LV.
//!
//! The executor holds the volume lock, drains prior effects (including
//! uncertain commands and store writes), reads the current intent
//! authoritatively and collects fresh inventory and user evidence. After a
//! timeout or reboot, keep `settled` false until those steps succeed. A
//! reboot needs a request for the new boot, retaining the creation token.
//!
//! The store allocates a unique token per replica creation. Never recycle
//! it or revert a bound intent to unbound. The adapter must establish that
//! ownership tags are trustworthy and were applied atomically at creation.
//! If tags could have been copied or forged, report unknown inventory.
//! Recording an LV UUID does not prove blank storage.
//!
//! Decisions are proposals. Revalidate intent, identity, reservation and
//! users under the lock immediately before each effect. Create with the
//! specified pool, name, size and tag. Record by compare-and-swap against
//! the unbound revision. Delete only by the bound UUID in the verified VG.
//! After every outcome, drain and observe again before retrying.

pub mod mapping;
pub mod reservation;
pub mod sizing;

use crate::lvs::{valid_lv_name, valid_name, valid_uuid};
use drbd_csi_core::{BootId, Generation, Incarnation, NodeId, VolumeId};

/// Unique durable operation token carried by an owned thin LV.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct OpToken(pub u128);

/// Replica identity that an intent and a request must agree on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReplicaKey {
    /// Volume.
    pub volume: VolumeId,
    /// Volume incarnation.
    pub incarnation: Incarnation,
    /// Node holding the replica.
    pub node: NodeId,
    /// Attachment generation.
    pub generation: Generation,
    /// Boot of the node.
    pub boot: BootId,
}

/// Ownership tag read from an LV.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tag {
    /// Creation token.
    pub token: OpToken,
    /// Volume incarnation.
    pub incarnation: Incarnation,
}

/// Binding state of the durable intent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Binding<'a> {
    /// Creation intended, no LV UUID recorded yet.
    Unbound,
    /// LV UUID recorded.
    Bound(&'a str),
}

/// Current durable replica intent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Intent<'a> {
    /// Operation authorized by the store.
    pub op: Op,
    /// Replica identity.
    pub key: ReplicaKey,
    /// Provisioned VG UUID.
    pub vg_uuid: &'a str,
    /// Provisioned thin-pool UUID.
    pub pool_uuid: &'a str,
    /// Expected LV name.
    pub name: &'a str,
    /// Expected size in bytes, as LVM reports it.
    pub size: u64,
    /// Creation token.
    pub token: OpToken,
    /// Binding state.
    pub binding: Binding<'a>,
}

/// Requested operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    /// Ensure the LV exists.
    Create,
    /// Ensure the LV is gone.
    Delete,
}

/// An LV as reported by LVM.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ObservedLv<'a> {
    /// LV name.
    pub name: &'a str,
    /// LV UUID.
    pub uuid: &'a str,
    /// VG UUID.
    pub vg_uuid: &'a str,
    /// Pool UUID only for a verified ordinary thin LV that LVM reports
    /// closed. Exclude snapshots and open LVs: a reported open count makes
    /// the row ineligible even if [`Users::open`] reads zero. Keep the row so
    /// it still conflicts by name, UUID or tag. A closed report alone does
    /// not prove the absence of users.
    pub pool_uuid: Option<&'a str>,
    /// Size in bytes.
    pub size: u64,
    /// Ownership tag, if any parsed unambiguously.
    pub tag: Option<Tag>,
}

/// Affirmative user facts. `None` means unknown.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Users {
    /// The DRBD backing device is detached.
    pub detached: Option<bool>,
    /// Nothing on the host mounts the device.
    pub unmounted: Option<bool>,
    /// Open count of the device.
    pub open: Option<u32>,
}

impl Users {
    /// Whether every fact affirmatively shows no users.
    pub fn clear(self) -> bool {
        self.detached == Some(true) && self.unmounted == Some(true) && self.open == Some(0)
    }
}

/// One authoritative observation taken under the volume lock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Observation<'a> {
    /// Replica this evidence covers. Take node and boot from the running
    /// agent, independently of the queued request and durable intent.
    pub key: ReplicaKey,
    /// Earlier effects drained and the report read afterwards.
    pub settled: bool,
    /// Provisioned VG UUID as reported.
    pub vg_uuid: &'a str,
    /// Thin-pool UUID as reported.
    pub pool_uuid: &'a str,
    /// Complete, bounded inventory of visible LVs in the provisioned VG.
    /// Use `None` on incomplete reads, ambiguous tags or uncertain provenance.
    /// A lookup by name alone cannot establish absence after a rename.
    pub inventory: Option<&'a [ObservedLv<'a>]>,
    /// Creation token holding a full-copy reservation for this size and pool.
    /// The caller tracks the association with the pool reservation ID.
    pub reservation: Option<OpToken>,
    /// User facts for this replica, including after apparent removal.
    pub users: Users,
}

/// Proposed action.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision<'a> {
    /// Create the LV with the intent's name, size, pool and tag.
    Create,
    /// Record this UUID by compare-and-swap against the unbound intent.
    Record(&'a str),
    /// The bound LV exists as intended.
    Present,
    /// Delete the LV with this UUID.
    Delete(&'a str),
    /// The bound LV is gone and users are clear.
    Deleted,
    /// Fail closed.
    Refuse(Reason),
}

/// Why a decision failed closed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    /// The request or local evidence does not match the current intent.
    StaleRequest,
    /// The reported VG or pool is not the provisioned one.
    WrongPool,
    /// Effects may be outstanding or the report predates them.
    Unsettled,
    /// Invalid name, UUID or size.
    Invalid,
    /// The LV state is unknown or ambiguous.
    Unknown,
    /// No affirmative pool reservation.
    Unreserved,
    /// An LV matches only part of the expected identity.
    Foreign,
    /// The bound LV is missing. It is never recreated silently.
    BoundMissing,
    /// Delete requires a bound UUID.
    Unbound,
    /// Users are present or unknown.
    InUse,
}

/// Compare the complete queued request with the current durable intent.
/// A changed binding or operation invalidates even a same-generation request.
pub fn decide<'a>(
    intent: &Intent<'a>,
    request: &Intent<'_>,
    obs: &Observation<'a>,
) -> Decision<'a> {
    use Decision::Refuse;
    if request != intent || obs.key != intent.key {
        return Refuse(Reason::StaleRequest);
    }
    if !valid_lv_name(intent.name)
        || !valid_uuid(intent.vg_uuid)
        || !valid_uuid(intent.pool_uuid)
        || intent.size == 0
        || matches!(intent.binding, Binding::Bound(u) if !valid_uuid(u) || u == intent.pool_uuid)
    {
        return Refuse(Reason::Invalid);
    }
    if obs.vg_uuid != intent.vg_uuid || obs.pool_uuid != intent.pool_uuid {
        return Refuse(Reason::WrongPool);
    }
    if !obs.settled {
        return Refuse(Reason::Unsettled);
    }
    let Some(rows) = obs.inventory else {
        return Refuse(Reason::Unknown);
    };
    let found = match lookup(intent, rows) {
        Ok(found) => found,
        Err(reason) => return Refuse(reason),
    };
    match (intent.op, intent.binding, found) {
        (Op::Delete, Binding::Unbound, _) => Refuse(Reason::Unbound),
        (Op::Create, Binding::Bound(_), None) => Refuse(Reason::BoundMissing),
        (Op::Create, Binding::Bound(_), Some(_)) => Decision::Present,
        _ if !obs.users.clear() => Refuse(Reason::InUse),
        (Op::Create, Binding::Unbound, None) if obs.reservation == Some(intent.token) => {
            Decision::Create
        }
        (Op::Create, Binding::Unbound, None) => Refuse(Reason::Unreserved),
        (Op::Create, Binding::Unbound, Some(uuid)) => Decision::Record(uuid),
        (Op::Delete, Binding::Bound(_), None) => Decision::Deleted,
        (Op::Delete, Binding::Bound(uuid), Some(_)) => Decision::Delete(uuid),
    }
}

// At most one LV can match any part of the identity. Its other fields
// must match too. Only a complete scan can establish absence.
fn lookup<'a>(intent: &Intent<'_>, rows: &[ObservedLv<'a>]) -> Result<Option<&'a str>, Reason> {
    let tag = Tag {
        token: intent.token,
        incarnation: intent.key.incarnation,
    };
    let mut found = None;
    for lv in rows {
        if lv.vg_uuid != intent.vg_uuid
            || !valid_name(lv.name)
            || !valid_uuid(lv.uuid)
            || lv.size == 0
            || lv.pool_uuid.is_some_and(|p| !valid_uuid(p))
        {
            return Err(Reason::Invalid);
        }
        // A renamed or relabelled LV must not disappear from the lookup.
        if lv.name != intent.name
            && intent.binding != Binding::Bound(lv.uuid)
            && !lv
                .tag
                .is_some_and(|t| t.token == tag.token || t.incarnation == tag.incarnation)
        {
            continue;
        }
        if lv.name != intent.name
            || lv.uuid == intent.pool_uuid
            || lv.pool_uuid != Some(intent.pool_uuid)
            || lv.size != intent.size
            || lv.tag != Some(tag)
            || matches!(intent.binding, Binding::Bound(u) if u != lv.uuid)
        {
            return Err(Reason::Foreign);
        }
        if found.replace(lv.uuid).is_some() {
            return Err(Reason::Unknown);
        }
    }
    // Before binding, a second row may share just the newly discovered UUID.
    if let Some(uuid) = found
        && rows.iter().filter(|lv| lv.uuid == uuid).count() != 1
    {
        return Err(Reason::Unknown);
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;
    use Decision::*;
    use Reason::*;

    const VG: &str = "aaaaaa-bbbb-cccc-dddd-eeee-ffff-gggggg";
    const POOL: &str = "AAAAAA-BBBB-CCCC-DDDD-EEEE-FFFF-GGGGGG";
    const U: &str = "LLLLLL-BBBB-CCCC-DDDD-EEEE-FFFF-GGGGGG";
    const SIZE: u64 = 1 << 30;
    const TOK: OpToken = OpToken(7);
    const INC: Incarnation = Incarnation(42);

    fn key() -> ReplicaKey {
        ReplicaKey {
            volume: VolumeId::new(1).unwrap(),
            incarnation: INC,
            node: NodeId::new(2).unwrap(),
            generation: Generation::FIRST,
            boot: BootId(9),
        }
    }

    fn intent(binding: Binding<'static>) -> Intent<'static> {
        Intent {
            op: Op::Create,
            key: key(),
            vg_uuid: VG,
            pool_uuid: POOL,
            name: "pvc-1",
            size: SIZE,
            token: TOK,
            binding,
        }
    }

    fn lv() -> ObservedLv<'static> {
        ObservedLv {
            name: "pvc-1",
            uuid: U,
            vg_uuid: VG,
            pool_uuid: Some(POOL),
            size: SIZE,
            tag: Some(Tag {
                token: TOK,
                incarnation: INC,
            }),
        }
    }

    const CLEAR: Users = Users {
        detached: Some(true),
        unmounted: Some(true),
        open: Some(0),
    };

    fn obs<'a>(rows: &'a [ObservedLv<'a>]) -> Observation<'a> {
        Observation {
            key: key(),
            settled: true,
            vg_uuid: VG,
            pool_uuid: POOL,
            inventory: Some(rows),
            reservation: Some(TOK),
            users: CLEAR,
        }
    }

    fn deleting() -> Intent<'static> {
        Intent {
            op: Op::Delete,
            ..intent(Binding::Bound(U))
        }
    }

    #[test]
    fn create_timeout_reboot_and_record_retry() {
        let mut i = intent(Binding::Unbound);
        let mut o = obs(&[]);
        for wrong in [None, Some(OpToken(8))] {
            o.reservation = wrong;
            assert_eq!(decide(&i, &i, &o), Refuse(Unreserved));
        }
        o.reservation = Some(TOK);
        assert_eq!(decide(&i, &i, &o), Create);
        let old = i;
        i.key.boot = BootId(10);
        o.key.boot = BootId(10);
        assert_eq!(decide(&old, &old, &o), Refuse(StaleRequest));
        assert_eq!(decide(&i, &old, &o), Refuse(StaleRequest));
        o.settled = false;
        assert_eq!(decide(&i, &i, &o), Refuse(Unsettled));
        let rows = [lv()];
        o.inventory = Some(&rows);
        assert_eq!(decide(&i, &i, &o), Refuse(Unsettled));
        o.settled = true;
        assert_eq!(decide(&i, &i, &o), Record(U));
        let bound = Intent {
            binding: Binding::Bound(U),
            ..i
        };
        assert_eq!(decide(&bound, &i, &o), Refuse(StaleRequest));
        assert_eq!(decide(&bound, &bound, &o), Present);
        o.inventory = Some(&[]);
        assert_eq!(decide(&bound, &bound, &o), Refuse(BoundMissing));
    }

    #[test]
    fn delete_requires_binding_and_observed_completion() {
        let i = deleting();
        let unbound = Intent {
            binding: Binding::Unbound,
            ..i
        };
        let rows = [lv()];
        let mut o = obs(&rows);
        o.key.boot = BootId(10);
        assert_eq!(decide(&i, &i, &o), Refuse(StaleRequest));
        o.key.boot = i.key.boot;
        assert_eq!(decide(&unbound, &unbound, &o), Refuse(Unbound));
        assert_eq!(decide(&i, &i, &o), Delete(U));
        o.settled = false;
        assert_eq!(decide(&i, &i, &o), Refuse(Unsettled));
        o.inventory = Some(&[]);
        assert_eq!(decide(&i, &i, &o), Refuse(Unsettled));
        o.settled = true;
        assert_eq!(decide(&i, &i, &o), Deleted);
    }

    #[test]
    fn stale_delete_cannot_target_a_current_replica() {
        let r = deleting();
        let k = r.key;
        for key in [
            ReplicaKey {
                volume: VolumeId::new(0).unwrap(),
                ..k
            },
            ReplicaKey {
                incarnation: Incarnation(43),
                ..k
            },
            ReplicaKey {
                node: NodeId::new(3).unwrap(),
                ..k
            },
            ReplicaKey {
                generation: Generation::new(2).unwrap(),
                ..k
            },
            ReplicaKey {
                boot: BootId(10),
                ..k
            },
        ] {
            assert_eq!(
                decide(&r, &Intent { key, ..r }, &obs(&[lv()])),
                Refuse(StaleRequest)
            );
        }
        for current in [
            Intent {
                op: Op::Create,
                ..r
            },
            Intent {
                token: OpToken(8),
                ..r
            },
            Intent {
                binding: Binding::Bound(OTHER),
                ..r
            },
        ] {
            assert_eq!(decide(&current, &r, &obs(&[lv()])), Refuse(StaleRequest));
        }
    }

    const OTHER: &str = "xxxxxx-bbbb-cccc-dddd-eeee-ffff-gggggg";

    #[test]
    fn reused_names_renames_and_conflicting_tags_refused() {
        let create = intent(Binding::Unbound);
        let delete = deleting();
        for row in [
            ObservedLv { tag: None, ..lv() },
            ObservedLv {
                tag: Some(Tag {
                    token: OpToken(8),
                    incarnation: INC,
                }),
                ..lv()
            },
            ObservedLv {
                tag: Some(Tag {
                    token: TOK,
                    incarnation: Incarnation(41),
                }),
                ..lv()
            },
            ObservedLv {
                name: "renamed",
                ..lv()
            },
            ObservedLv {
                pool_uuid: None,
                ..lv()
            },
            ObservedLv {
                pool_uuid: Some(OTHER),
                ..lv()
            },
            ObservedLv {
                size: SIZE + 1,
                ..lv()
            },
        ] {
            for i in [create, delete] {
                assert_eq!(decide(&i, &i, &obs(&[row])), Refuse(Foreign));
            }
        }
        let reused = ObservedLv {
            uuid: OTHER,
            ..lv()
        };
        for i in [intent(Binding::Bound(U)), delete] {
            assert_eq!(decide(&i, &i, &obs(&[reused])), Refuse(Foreign));
        }
        let renamed = ObservedLv {
            name: "other",
            tag: None,
            ..lv()
        };
        assert_eq!(decide(&delete, &delete, &obs(&[renamed])), Refuse(Foreign));
        for rows in [
            [lv(), renamed],
            [renamed, lv()],
            [lv(), reused],
            [lv(), lv()],
        ] {
            assert_eq!(decide(&create, &create, &obs(&rows)), Refuse(Unknown));
        }
        let foreign = ObservedLv {
            uuid: OTHER,
            ..renamed
        };
        assert_eq!(decide(&create, &create, &obs(&[foreign])), Create);
        assert_eq!(decide(&delete, &delete, &obs(&[foreign, lv()])), Delete(U));
    }

    #[test]
    fn missing_reports_bad_identifiers_and_reprovisioning() {
        for i in [intent(Binding::Unbound), deleting()] {
            let o = obs(&[]);
            assert_eq!(
                decide(
                    &i,
                    &i,
                    &Observation {
                        inventory: None,
                        ..o
                    }
                ),
                Refuse(Unknown)
            );
            assert_eq!(
                decide(
                    &i,
                    &i,
                    &Observation {
                        vg_uuid: OTHER,
                        ..o
                    }
                ),
                Refuse(WrongPool)
            );
            assert_eq!(
                decide(
                    &i,
                    &i,
                    &Observation {
                        pool_uuid: OTHER,
                        ..o
                    }
                ),
                Refuse(WrongPool)
            );
            for bad in [
                Intent { name: "-x", ..i },
                Intent { size: 0, ..i },
                Intent {
                    binding: Binding::Bound(""),
                    ..i
                },
                Intent {
                    binding: Binding::Bound(POOL),
                    ..i
                },
            ] {
                assert_eq!(decide(&bad, &bad, &o), Refuse(Invalid));
            }
            for bad in [
                ObservedLv { uuid: "", ..lv() },
                ObservedLv {
                    vg_uuid: OTHER,
                    ..lv()
                },
            ] {
                assert_eq!(decide(&i, &i, &obs(&[bad])), Refuse(Invalid));
            }
        }
    }

    #[test]
    fn any_possible_user_blocks_mutations_and_delete_completion() {
        for users in [
            Users {
                detached: None,
                ..CLEAR
            },
            Users {
                detached: Some(false),
                ..CLEAR
            },
            Users {
                unmounted: None,
                ..CLEAR
            },
            Users {
                unmounted: Some(false),
                ..CLEAR
            },
            Users {
                open: None,
                ..CLEAR
            },
            Users {
                open: Some(1),
                ..CLEAR
            },
        ] {
            for i in [intent(Binding::Unbound), deleting()] {
                let rows = [lv()];
                for mut o in [obs(&rows), obs(&[])] {
                    o.users = users;
                    assert_eq!(decide(&i, &i, &o), Refuse(InUse));
                }
            }
        }
    }
}
