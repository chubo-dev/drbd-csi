//! Pure comparison of a bound ordinary visible thin LV with the sysfs
//! `dm/uuid` and `size` attributes of one block device.
//!
//! Scope: the trusted caller pins the same live block device for both reads
//! and throughout, prevents mapping changes, and revalidates inventory,
//! provenance, users and authority separately. Agreement only shows that the
//! device names the bound LV with the intended size. It cannot establish that
//! the mapping table is valid, that the device is exclusive or owned, nor
//! does it authorize any action.
//!
//! Formats, per LVM2 v2_03_35 `lib/uuid/uuid.c:31` (32-character IDs,
//! hyphens for display only), `lib/misc/lvm-string.c:247` (DM UUID is
//! `LVM-` + VG ID + LV ID, optional suffix not accepted here) and
//! `libdm/libdm-string.c:372`, and Linux v6.18 `drivers/md/dm-sysfs.c:78`
//! (`dm/uuid` ends with one LF) and `block/genhd.c:1056` (`size` is the
//! decimal count of 512-byte sectors and one LF).

use super::{Binding, Decision, Intent, Observation, decide};
use crate::lvs::valid_uuid;

const PREFIX: &[u8] = b"LVM-";
const ID: usize = 32;
const UUID_LEN: usize = PREFIX.len() + 2 * ID + 1;
/// `u64::MAX` has 20 digits.
const SIZE_MAX_LEN: usize = 21;
const SECTOR: u64 = 512;

/// Content-free reason the evidence does not match.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MappingError {
    /// The decision is not `Present` or `Delete` of the bound UUID.
    Decision,
    /// The DM UUID attribute does not name the bound LV in the intended VG.
    Uuid,
    /// The size attribute does not equal the intended size.
    Size,
}

/// Check that a pinned device maps the bound LV of the current intent.
pub fn check(
    intent: &Intent<'_>,
    request: &Intent<'_>,
    obs: &Observation<'_>,
    dm_uuid: &[u8],
    size: &[u8],
) -> Result<(), MappingError> {
    let Binding::Bound(lv) = intent.binding else {
        return Err(MappingError::Decision);
    };
    match decide(intent, request, obs) {
        Decision::Present => {}
        Decision::Delete(u) if u == lv => {}
        _ => return Err(MappingError::Decision),
    }
    // `decide` validated both UUIDs; recheck to stay self-contained.
    if !valid_uuid(intent.vg_uuid) || !valid_uuid(lv) {
        return Err(MappingError::Uuid);
    }
    let mut want = [0u8; UUID_LEN];
    let ids = intent
        .vg_uuid
        .bytes()
        .chain(lv.bytes())
        .filter(|&b| b != b'-');
    for (slot, b) in want
        .iter_mut()
        .zip(PREFIX.iter().copied().chain(ids).chain([b'\n']))
    {
        *slot = b;
    }
    if dm_uuid != want {
        return Err(MappingError::Uuid);
    }
    if !intent.size.is_multiple_of(SECTOR) || sectors(size) != Some(intent.size / SECTOR) {
        return Err(MappingError::Size);
    }
    Ok(())
}

/// Exact positive decimal without leading zero or sign, then one LF.
fn sectors(raw: &[u8]) -> Option<u64> {
    if raw.len() > SIZE_MAX_LEN {
        return None;
    }
    let digits = raw.strip_suffix(b"\n")?;
    if digits.first().is_none_or(|&b| b == b'0') {
        return None;
    }
    digits.iter().try_fold(0u64, |n, &b| {
        b.is_ascii_digit().then_some(())?;
        n.checked_mul(10)?.checked_add(u64::from(b - b'0'))
    })
}

#[cfg(test)]
mod tests {
    use super::super::{ObservedLv, Op, OpToken, ReplicaKey, Tag, Users};
    use super::*;
    use MappingError as E;
    use drbd_csi_core::{BootId, Generation, Incarnation, NodeId, VolumeId};

    const VG: &str = "aBcDeF-gHiJ-kLmN-oPqR-sTuV-wXyZ-012345";
    const POOL: &str = "PPPPPP-PPPP-PPPP-PPPP-PPPP-PPPP-PPPPPP";
    const LV: &str = "Lv0123-4567-89ab-cdef-ghij-klmn-opqrst";
    const OTHER: &str = "Lv0123-4567-89ab-cdef-ghij-klmn-opqrsT";
    const DM: &[u8] = b"LVM-aBcDeFgHiJkLmNoPqRsTuVwXyZ012345Lv0123456789abcdefghijklmnopqrst\n";
    const SIZE: u64 = 1 << 30;
    const SECTORS: &[u8] = b"2097152\n";
    const TOK: OpToken = OpToken(7);
    const INC: Incarnation = Incarnation(42);

    fn intent(op: Op, binding: Binding<'static>) -> Intent<'static> {
        Intent {
            op,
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
            binding,
        }
    }

    fn row(name: &'static str, uuid: &'static str) -> ObservedLv<'static> {
        ObservedLv {
            name,
            uuid,
            vg_uuid: VG,
            pool_uuid: Some(POOL),
            size: SIZE,
            tag: Some(Tag {
                token: TOK,
                incarnation: INC,
            }),
        }
    }

    fn obs<'a>(i: &Intent<'_>, rows: Option<&'a [ObservedLv<'a>]>) -> Observation<'a> {
        Observation {
            key: i.key,
            settled: true,
            vg_uuid: VG,
            pool_uuid: POOL,
            inventory: rows,
            reservation: Some(TOK),
            users: Users {
                detached: Some(true),
                unmounted: Some(true),
                open: Some(0),
            },
        }
    }

    fn run(i: &Intent<'_>, uuid: &[u8], size: &[u8]) -> Result<(), MappingError> {
        let rows = [row("pvc-1", LV)];
        check(i, i, &obs(i, Some(&rows)), uuid, size)
    }

    #[test]
    fn matches_present_and_delete() {
        for op in [Op::Create, Op::Delete] {
            assert_eq!(run(&intent(op, Binding::Bound(LV)), DM, SECTORS), Ok(()));
        }
        let mut i = intent(Op::Create, Binding::Bound(LV));
        i.size = 512;
        let rows = [ObservedLv {
            size: 512,
            ..row("pvc-1", LV)
        }];
        assert_eq!(check(&i, &i, &obs(&i, Some(&rows)), DM, b"1\n"), Ok(()));
        i.size = u64::MAX - 511;
        let rows = [ObservedLv {
            size: i.size,
            ..row("pvc-1", LV)
        }];
        let max = format!("{}\n", i.size / 512);
        assert_eq!(
            check(&i, &i, &obs(&i, Some(&rows)), DM, max.as_bytes()),
            Ok(())
        );
    }

    #[test]
    fn rejects_bad_uuid_bytes() {
        let i = intent(Op::Create, Binding::Bound(LV));
        let swapped = b"LVM-Lv0123456789abcdefghijklmnopqrstaBcDeFgHiJkLmNoPqRsTuVwXyZ012345\n";
        let case = b"LVM-abcdefghijklmnopqrstuvwxyz012345Lv0123456789abcdefghijklmnopqrst\n";
        let wrong_vg = b"LVM-aBcDeFgHiJkLmNoPqRsTuVwXyZ012346Lv0123456789abcdefghijklmnopqrst\n";
        let mut bad: Vec<Vec<u8>> = vec![
            swapped.to_vec(),
            case.to_vec(),
            wrong_vg.to_vec(),
            b"LVM-aBcDeF-gHiJ-kLmN-oPqR-sTuV-wXyZ-012345Lv0123456789abcdefghijklmnopqrst\n"
                .to_vec(),
            [&DM[..DM.len() - 1], b"-pool\n"].concat(),
            [&DM[..DM.len() - 1], b"\n\n"].concat(),
            DM[..DM.len() - 1].to_vec(),
            [&DM[..DM.len() - 1], b" \n"].concat(),
            [b"LVM\0".as_slice(), &DM[4..]].concat(),
            [b"lvm-".as_slice(), &DM[4..]].concat(),
            [b" ".as_slice(), DM].concat(),
            vec![b'x'; 1 << 20],
            Vec::new(),
        ];
        let mut nul = DM.to_vec();
        nul[40] = 0;
        bad.push(nul);
        for b in &bad {
            assert_eq!(run(&i, b, SECTORS), Err(E::Uuid));
        }
        let other = intent(Op::Create, Binding::Bound(OTHER));
        let rows = [row("pvc-1", OTHER)];
        assert_eq!(
            check(&other, &other, &obs(&other, Some(&rows)), DM, SECTORS),
            Err(E::Uuid)
        );
    }

    #[test]
    fn rejects_bad_sizes() {
        let i = intent(Op::Create, Binding::Bound(LV));
        for b in [
            &b"2097151\n"[..],
            b"2097153\n",
            b"2097152",
            b"02097152\n",
            b"+2097152\n",
            b"-2097152\n",
            b"2097152\n\n",
            b" 2097152\n",
            b"2097152 \n",
            b"2097152\0\n",
            b"0\n",
            b"\n",
            b"",
            b"18446744073709551616\n",
            b"99999999999999999999\n",
            b"000000000000000000002097152\n",
        ] {
            assert_eq!(run(&i, DM, b), Err(E::Size));
        }
        assert_eq!(run(&i, DM, &vec![b'1'; 1 << 20]), Err(E::Size));
        let mut odd = intent(Op::Create, Binding::Bound(LV));
        odd.size = SIZE + 1;
        let rows = [ObservedLv {
            size: SIZE + 1,
            ..row("pvc-1", LV)
        }];
        assert_eq!(
            check(&odd, &odd, &obs(&odd, Some(&rows)), DM, SECTORS),
            Err(E::Size)
        );
    }

    #[test]
    fn rejects_other_decisions_and_stale_evidence() {
        let bound = intent(Op::Create, Binding::Bound(LV));
        let unbound = intent(Op::Create, Binding::Unbound);
        let rows = [row("pvc-1", LV)];
        // Unbound Record is never accepted.
        assert_eq!(
            check(&unbound, &unbound, &obs(&unbound, Some(&rows)), DM, SECTORS),
            Err(E::Decision)
        );
        let mut o = obs(&bound, Some(&rows));
        o.key.generation = Generation::new(2).unwrap();
        assert_eq!(check(&bound, &bound, &o, DM, SECTORS), Err(E::Decision));
        o.key = bound.key;
        o.key.boot = BootId(10);
        assert_eq!(check(&bound, &bound, &o, DM, SECTORS), Err(E::Decision));
        let mut req = bound;
        req.key.boot = BootId(10);
        assert_eq!(
            check(&bound, &req, &obs(&bound, Some(&rows)), DM, SECTORS),
            Err(E::Decision)
        );
        let dup = [row("pvc-1", LV), row("pvc-1", LV)];
        let reused = [row("pvc-1", OTHER)];
        for (i, inv) in [
            (bound, None),
            (bound, Some(&[][..])),
            (bound, Some(&dup[..])),
            (bound, Some(&reused[..])),
            (intent(Op::Delete, Binding::Bound(LV)), Some(&[][..])),
        ] {
            assert_eq!(check(&i, &i, &obs(&i, inv), DM, SECTORS), Err(E::Decision));
        }
    }
}
