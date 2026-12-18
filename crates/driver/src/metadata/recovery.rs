//! Pure preflight for recovering previously attached DRBD metadata.
//!
//! [`check`] joins the existing checks on one fresh snapshot:
//!
//! 1. [`super::decide`] must answer exactly [`Decision::Recover`] for the
//!    snapshot. That requires independently verified matching identity,
//!    an `InitAttempted` or `Initialized` intent and no unknown ACK. Every
//!    rejection and [`Decision::DrainThenReread`] is preserved. Proof of
//!    no prior attachment contradicts this path even for the same LV.
//! 2. [`preflight::check`] must accept the current bound LV evidence with
//!    that exact binding and the persisted [`CapacityBound`].
//! 3. [`readback::check_attached_structure`] must accept the borrowed block
//!    with the same bound, the actual backing size and the absolute read
//!    offset. The local node is taken only from the authoritative LV intent
//!    key already checked in step 2. There is no separate node argument.
//!
//! No I/O, commands, initialization or attach. Passing grants no dispatch
//! authority and never establishes identity: the superblock is a shape check
//! and identity must come from [`super::IdentityRead`] verified independently.
//! Metadata that was never attached (unassigned node -1) is out of scope and
//! refused.
//!
//! # Caller obligations
//!
//! Hold the stable per-replica execution lock for the whole recovery. Read
//! the snapshot, LV evidence, bound and block freshly under that lock from
//! current store authority, at the current generation and boot. Pin the same
//! live block device for the read and any later use. Supply an independent
//! anti-restore proof: a matching header on a restored copy of the same LV
//! is indistinguishable here. Passing says nothing about data or peer
//! synchronization. Initial synchronization remains a separate obligation.

use super::readback::{self, AttachedStructure, StructureError};
use super::sizing::CapacityBound;
use super::{BlankProof, Decision, DeviceBinding, Observation, Reject, decide, preflight};

/// Inputs from one fresh snapshot taken under the execution lock.
#[derive(Clone, Copy)]
pub struct Input<'a> {
    /// Authoritative metadata observation.
    pub observation: &'a Observation,
    /// Current thin-LV evidence; its intent key names the local node.
    pub evidence: &'a preflight::Evidence<'a>,
    /// Capacity bound persisted with the authoritative record.
    pub bound: &'a CapacityBound,
    /// Backing size observed for the pinned device.
    pub actual_backing_bytes: u64,
    /// Absolute byte offset the block was read from.
    pub read_offset: u64,
    /// Borrowed superblock; never copied or retained.
    pub block: &'a [u8],
}

/// Content-free reason recovery preflight failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// Earlier effects must drain before a new observation.
    DrainThenReread,
    /// The metadata decision rejected the observation.
    Rejected(Reject),
    /// A proposal to initialize cannot establish previous attachment.
    FirstUse,
    /// The device is proven never attached.
    NeverAttached,
    /// [`preflight::check`] rejected the LV evidence.
    Preflight(preflight::Error),
    /// [`readback::check_attached_structure`] rejected the block.
    Structure(StructureError),
}

/// Every recovery check agreed. Grants no dispatch or attach authority.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Recoverable {
    binding: DeviceBinding,
    structure: AttachedStructure,
}

impl Recoverable {
    /// Binding chosen by [`super::decide`].
    pub fn binding(&self) -> DeviceBinding {
        self.binding
    }

    /// Structural agreement of the superblock. Not identity.
    pub fn structure(&self) -> AttachedStructure {
        self.structure
    }
}

/// Run the recovery preflight. Fails closed on any contradiction.
pub fn check(input: &Input<'_>) -> Result<Recoverable, Error> {
    let binding = match decide(input.observation) {
        Decision::Recover(b) => b,
        Decision::DrainThenReread => return Err(Error::DrainThenReread),
        Decision::Reject(reason) => return Err(Error::Rejected(reason)),
        Decision::ProposeAttempt(_) => return Err(Error::FirstUse),
    };
    if input.observation.blank != BlankProof::NotProven {
        return Err(Error::NeverAttached);
    }
    preflight::check(input.evidence, &binding, input.bound).map_err(Error::Preflight)?;
    let structure = readback::check_attached_structure(
        input.bound,
        input.evidence.intent.key.node,
        input.actual_backing_bytes,
        input.read_offset,
        input.block,
    )
    .map_err(Error::Structure)?;
    Ok(Recoverable { binding, structure })
}

#[cfg(test)]
mod tests {
    use super::super::readback::{MAGIC_09, ReadbackError};
    use super::super::sizing::{Profile, capacity_bound};
    use super::super::{IdentityRead, Intent as MIntent, PriorWork};
    use super::*;
    use crate::lv::{
        self, Binding, ObservedLv, Op, OpToken, ReplicaKey, Tag, Users, mapping::MappingError,
    };
    use drbd_csi_core::{BootId, Generation, Incarnation, NodeId, VolumeId};

    const VG: &str = "aBcDeF-gHiJ-kLmN-oPqR-sTuV-wXyZ-012345";
    const POOL: &str = "PPPPPP-PPPP-PPPP-PPPP-PPPP-PPPP-PPPPPP";
    const LV: &str = "Lv0123-4567-89ab-cdef-ghij-klmn-opqrst";
    const DM: &[u8] = b"LVM-aBcDeFgHiJkLmNoPqRsTuVwXyZ012345Lv0123456789abcdefghijklmnopqrst\n";
    const SIZE: u64 = 1 << 30;
    const SECTORS: &[u8] = b"2097152\n";
    const OFF: u64 = SIZE - 4096;
    const TOK: OpToken = OpToken(7);
    const INC: Incarnation = Incarnation(42);
    const LOCAL: u8 = 2;
    const B: DeviceBinding = DeviceBinding {
        lv_uuid: *b"Lv0123456789abcdefghijklmnopqrst",
        incarnation: INC,
    };
    const CLEAR: Users = Users {
        detached: Some(true),
        unmounted: Some(true),
        open: Some(0),
    };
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

    fn intent(node: u8) -> lv::Intent<'static> {
        lv::Intent {
            op: Op::Create,
            key: ReplicaKey {
                volume: VolumeId::new(1).unwrap(),
                incarnation: INC,
                node: NodeId::new(node).unwrap(),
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

    fn ev<'a>(i: &'a lv::Intent<'a>, o: &'a lv::Observation<'a>) -> preflight::Evidence<'a> {
        preflight::Evidence {
            intent: i,
            request: i,
            obs: o,
            dm_uuid: DM,
            size: SECTORS,
        }
    }

    fn bound(slots: u8) -> CapacityBound {
        capacity_bound(Profile::Drbd934FlexInternalV09, SIZE, slots).unwrap()
    }

    fn snapshot(intent: MIntent, identity: IdentityRead) -> Observation {
        Observation {
            expected: B,
            device_lv_uuid: B.lv_uuid,
            intent,
            prior: PriorWork::None,
            identity,
            blank: BlankProof::NotProven,
            attach_failed: false,
        }
    }

    fn attempted() -> Observation {
        snapshot(MIntent::InitAttempted(B), IdentityRead::Present(B))
    }

    fn put(v: &mut [u8], off: usize, x: [u8; 4]) {
        v[off..off + 4].copy_from_slice(&x);
    }

    fn bmi(v: &mut [u8], rec: usize, x: i32) {
        put(v, 112 + 32 * rec + 20, x.to_be_bytes());
    }

    /// Previously attached one-slot superblock for `node`.
    fn block(node: i32) -> Vec<u8> {
        let md = u32::try_from(bound(1).metadata_bytes() / 512).unwrap();
        let mut v = vec![0u8; 4096];
        put(&mut v, 56, 0x80u32.to_be_bytes());
        put(&mut v, 60, MAGIC_09.to_be_bytes());
        put(&mut v, 64, md.to_be_bytes());
        put(&mut v, 68, (-64i32).to_be_bytes());
        put(&mut v, 76, (8 - i32::try_from(md).unwrap()).to_be_bytes());
        put(&mut v, 80, 4096u32.to_be_bytes());
        put(&mut v, 88, 1u32.to_be_bytes());
        put(&mut v, 92, node.to_be_bytes());
        put(&mut v, 96, 1u32.to_be_bytes());
        put(&mut v, 100, 8u32.to_be_bytes());
        for r in 0..32 {
            bmi(&mut v, r, -1);
        }
        v
    }

    fn input<'a>(
        observation: &'a Observation,
        evidence: &'a preflight::Evidence<'a>,
        bound: &'a CapacityBound,
        block: &'a [u8],
    ) -> Input<'a> {
        Input {
            observation,
            evidence,
            bound,
            actual_backing_bytes: SIZE,
            read_offset: OFF,
            block,
        }
    }

    /// Good snapshot, evidence and bound; varies only the block and node.
    fn run_node(node: u8, blk: &[u8]) -> Result<Recoverable, Error> {
        let (o, i, b) = (attempted(), intent(node), bound(1));
        let lo = obs(&i);
        check(&input(&o, &ev(&i, &lo), &b, blk))
    }

    /// Good evidence, bound and block; varies only the snapshot.
    fn run_snap(o: &Observation) -> Result<Recoverable, Error> {
        let (i, b, blk) = (intent(LOCAL), bound(1), block(LOCAL.into()));
        let lo = obs(&i);
        check(&input(o, &ev(&i, &lo), &b, &blk))
    }

    /// Good snapshot, bound and block; varies only the LV evidence.
    fn run_ev(e: &preflight::Evidence<'_>) -> Result<Recoverable, Error> {
        let (o, b, blk) = (attempted(), bound(1), block(LOCAL.into()));
        check(&input(&o, e, &b, &blk))
    }

    #[test]
    fn attempted_and_initialized_recover() {
        let r = run_node(LOCAL, &block(LOCAL.into())).unwrap();
        assert_eq!(r.binding(), B);
        assert_eq!(r.structure().geometry().effective_sectors(), 0);
        let o = snapshot(MIntent::Initialized(B), IdentityRead::Present(B));
        assert_eq!(run_snap(&o).map(|r| r.binding()), Ok(B));
        for n in [0u8, 31] {
            assert!(run_node(n, &block(n.into())).is_ok(), "{n}");
        }
    }

    #[test]
    fn wrong_node_combinations_rejected() {
        let e = Err(Error::Structure(StructureError::NodeId));
        assert_eq!(run_node(LOCAL, &block(3)), e);
        assert_eq!(run_node(3, &block(LOCAL.into())), e);
        assert_eq!(run_node(LOCAL, &block(i32::from(LOCAL) + 256)), e);
        // Never-attached metadata is out of scope.
        assert_eq!(run_node(LOCAL, &block(-1)), e);
        assert_eq!(run_node(0, &block(-1)), e);
    }

    #[test]
    fn first_use_evidence_cannot_establish_previous_attachment() {
        let mut o = Observation {
            blank: BlankProof::Proven(B),
            ..snapshot(MIntent::InitPlanned(B), IdentityRead::Absent)
        };
        assert_eq!(decide(&o), Decision::ProposeAttempt(B));
        assert_eq!(run_snap(&o), Err(Error::FirstUse));
        o.identity = IdentityRead::Present(B);
        for intent in [MIntent::InitAttempted(B), MIntent::Initialized(B)] {
            o.intent = intent;
            assert_eq!(decide(&o), Decision::Recover(B));
            assert_eq!(run_snap(&o), Err(Error::NeverAttached));
        }
        o.prior = PriorWork::UnknownAck(B);
        assert_eq!(run_snap(&o), Err(Error::DrainThenReread));
    }

    #[test]
    fn every_decide_refusal_preserved() {
        let other_inc = DeviceBinding {
            incarnation: Incarnation(41),
            ..B
        };
        let other_lv = DeviceBinding {
            lv_uuid: [b'x'; 32],
            ..B
        };
        let cases = [
            (
                Observation {
                    prior: PriorWork::UnknownAck(B),
                    ..attempted()
                },
                Error::DrainThenReread,
            ),
            (
                snapshot(MIntent::InitPlanned(B), IdentityRead::Present(B)),
                Error::Rejected(Reject::Conflict),
            ),
            (
                snapshot(MIntent::None, IdentityRead::Present(B)),
                Error::Rejected(Reject::NoIntent),
            ),
            (
                snapshot(MIntent::InitAttempted(B), IdentityRead::Present(other_inc)),
                Error::Rejected(Reject::Restored),
            ),
            (
                snapshot(MIntent::InitAttempted(B), IdentityRead::Present(other_lv)),
                Error::Rejected(Reject::Foreign),
            ),
            (
                snapshot(MIntent::InitAttempted(B), IdentityRead::Absent),
                Error::Rejected(Reject::AttemptSpent),
            ),
            (
                snapshot(MIntent::Initialized(B), IdentityRead::Absent),
                Error::Rejected(Reject::MetadataLost),
            ),
            (
                snapshot(MIntent::InitAttempted(B), IdentityRead::Unreadable),
                Error::Rejected(Reject::Unreadable),
            ),
            (
                Observation {
                    blank: BlankProof::Proven(other_inc),
                    ..attempted()
                },
                Error::Rejected(Reject::Conflict),
            ),
        ];
        for (o, d) in cases {
            assert_eq!(run_snap(&o), Err(d), "{o:?}");
        }
    }

    #[test]
    fn binding_must_match_bound_lv() {
        let wrong_inc = Observation {
            expected: DeviceBinding {
                incarnation: Incarnation(43),
                ..B
            },
            intent: MIntent::InitAttempted(DeviceBinding {
                incarnation: Incarnation(43),
                ..B
            }),
            identity: IdentityRead::Present(DeviceBinding {
                incarnation: Incarnation(43),
                ..B
            }),
            ..attempted()
        };
        assert_eq!(
            run_snap(&wrong_inc),
            Err(Error::Preflight(preflight::Error::Incarnation))
        );
        let other = DeviceBinding {
            lv_uuid: [b'y'; 32],
            ..B
        };
        let wrong_lv = Observation {
            expected: other,
            device_lv_uuid: other.lv_uuid,
            intent: MIntent::Initialized(other),
            identity: IdentityRead::Present(other),
            ..attempted()
        };
        assert_eq!(
            run_snap(&wrong_lv),
            Err(Error::Preflight(preflight::Error::Uuid))
        );
    }

    #[test]
    fn stale_unbound_mapping_and_users_rejected() {
        let i = intent(LOCAL);
        let mut boot = obs(&i);
        boot.key.boot = BootId(10);
        assert_eq!(
            run_ev(&ev(&i, &boot)),
            Err(Error::Preflight(preflight::Error::Stale))
        );
        let lo = obs(&i);
        let mut req = i;
        req.key.generation = Generation::new(2).unwrap();
        let stale_req = preflight::Evidence {
            request: &req,
            ..ev(&i, &lo)
        };
        assert_eq!(
            run_ev(&stale_req),
            Err(Error::Preflight(preflight::Error::Stale))
        );
        let unbound = lv::Intent {
            binding: Binding::Unbound,
            ..i
        };
        let uo = obs(&unbound);
        assert_eq!(
            run_ev(&ev(&unbound, &uo)),
            Err(Error::Preflight(preflight::Error::Decision))
        );
        let wrong_dm = preflight::Evidence {
            dm_uuid: b"LVM-aBcDeFgHiJkLmNoPqRsTuVwXyZ012345Lv0123456789abcdefghijklmnopqrsT\n",
            ..ev(&i, &lo)
        };
        assert_eq!(
            run_ev(&wrong_dm),
            Err(Error::Preflight(preflight::Error::Mapping(
                MappingError::Uuid
            )))
        );
        let busy = lv::Observation {
            users: Users {
                detached: Some(false),
                ..CLEAR
            },
            ..obs(&i)
        };
        assert_eq!(
            run_ev(&ev(&i, &busy)),
            Err(Error::Preflight(preflight::Error::InUse))
        );
    }

    #[test]
    fn geometry_mismatch_rejected() {
        let (o, i, blk) = (attempted(), intent(LOCAL), block(LOCAL.into()));
        let lo = obs(&i);
        let e = ev(&i, &lo);
        let b = bound(1);
        let geo = |g| Err(Error::Structure(StructureError::Geometry(g)));
        let base = input(&o, &e, &b, &blk);
        let size = Input {
            actual_backing_bytes: SIZE + 4096,
            ..base
        };
        assert_eq!(check(&size), geo(ReadbackError::BackingMismatch));
        let off = Input {
            read_offset: OFF - 4096,
            ..base
        };
        assert_eq!(check(&off), geo(ReadbackError::OffsetMismatch));
        let short = Input {
            block: &blk[..4095],
            ..base
        };
        assert_eq!(check(&short), geo(ReadbackError::LengthMismatch));
        // Same backing size, different persisted slots.
        let b2 = bound(2);
        assert_eq!(
            check(&input(&o, &e, &b2, &blk)),
            geo(ReadbackError::MetadataSize)
        );
        let small = capacity_bound(Profile::Drbd934FlexInternalV09, SIZE / 2, 1).unwrap();
        assert_eq!(
            check(&input(&o, &e, &small, &blk)),
            Err(Error::Preflight(preflight::Error::Size))
        );
    }

    #[test]
    fn missing_clean_bit_and_invalid_slots_rejected() {
        let s = |e| Err(Error::Structure(e));
        let mut v = block(LOCAL.into());
        put(&mut v, 56, 0u32.to_be_bytes());
        assert_eq!(run_node(LOCAL, &v), s(StructureError::AlNotClean));
        let mut v = block(LOCAL.into());
        bmi(&mut v, LOCAL.into(), 0);
        assert_eq!(run_node(LOCAL, &v), s(StructureError::LocalBitmapIndex));
        let mut v = block(LOCAL.into());
        bmi(&mut v, 5, 1);
        assert_eq!(run_node(LOCAL, &v), s(StructureError::BitmapIndexRange));
        let mut v = block(LOCAL.into());
        bmi(&mut v, 4, 0);
        bmi(&mut v, 5, 0);
        assert_eq!(run_node(LOCAL, &v), s(StructureError::BitmapIndexDuplicate));
        let mut v = block(LOCAL.into());
        bmi(&mut v, 4, 0);
        assert!(run_node(LOCAL, &v).is_ok());
    }
}
