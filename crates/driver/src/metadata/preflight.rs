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
//! Run [`check`] both before the `InitPlanned -> InitAttempted` CAS and again
//! immediately after a confirmed CAS, before dispatch, with fresh evidence
//! each time. Throughout, hold the stable per-replica execution lock, pin the
//! same live block device, and separately revalidate store authority,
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
}
