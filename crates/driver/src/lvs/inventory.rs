//! Pure parser for the complete visible-LV inventory of one VG, produced by
//!
//! ```text
//! LC_ALL=C lvs --reportformat json --units b --nosuffix \
//!   -o vg_name,vg_uuid,lv_name,lv_uuid,lv_attr,lv_size,pool_lv_uuid,origin_uuid,lv_tags VG
//! ```
//!
//! Request all visible LVs without filters or `-a`. Pin the list item
//! separator to `,` in the private LVM configuration.
//!
//! The result feeds [`crate::lv::Observation::inventory`]. Keep every row,
//! including foreign LVs, snapshots and the pool, so [`crate::lv::decide`]
//! sees renames and conflicts. Only ordinary active writable closed thin
//! LVs in the provisioned pool with no reported origin get a `pool_uuid`.
//! If the target is open, drain prior effects and collect a fresh, complete
//! report under continuous exclusion through execution. Never subtract a
//! presumed self-open. A closed flag alone cannot establish exclusive access.
//! Check [`crate::lv::Users`] separately before any effect.
//! A reference to a hidden or missing LV makes this inventory unusable.
//!
//! The caller must collect complete, bounded stdout after prior effects
//! drain and check command success. Report `inventory: None` on any error.
//! Establish tag provenance separately, including atomic creation and
//! protection against copying or forgery. The report cannot establish
//! snapshot history, blank storage or the absence of users.
//!
//! No I/O happens here. String values borrow from the input, so escaped
//! values are rejected. Errors never carry raw input.

use super::{HEALTHY_ATTRS, Object, PoolIdentity, size, valid_lv_name, valid_uuid};
use crate::lv::{ObservedLv, OpToken, Tag};
use drbd_csi_core::Incarnation;
use serde::Deserialize;
use std::collections::{HashMap, HashSet};

/// Largest accepted report, checked before decoding.
pub const MAX_INVENTORY_BYTES: usize = 1024 * 1024;
/// Largest accepted number of rows.
pub const MAX_ROWS: usize = 4096;

/// Active writable ordinary thin LV attributes, closed only. Column 6 is the
/// open flag (LVM 2.03.35 `lib/metadata/lv.c`); `o` reports a nonzero open
/// count. An open thin LV keeps its row and conflict evidence but never gets
/// a `pool_uuid`, so it cannot be recorded, reported ready, deleted or pass
/// a first-use or recovery preflight, whatever [`crate::lv::Users`] says.
/// The provisioned pool may itself be open and is checked separately.
const THIN_ATTRS: [&str; 1] = ["Vwi-a-tz--"];
/// Reserved ownership tag prefix, matched case-insensitively.
const PREFIX: &str = "drbdcsi";

/// Reason an inventory is unusable. Carries no input content.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InventoryError {
    /// Input exceeds [`MAX_INVENTORY_BYTES`].
    TooLarge,
    /// More than [`MAX_ROWS`] rows.
    TooManyRows,
    /// Expected pool identity is invalid.
    InvalidExpected,
    /// Invalid JSON or schema, escaped strings, or duplicate fields.
    Malformed,
    /// A row belongs to a different VG name or UUID.
    VgMismatch,
    /// Invalid LV name or UUID, pool or origin reference.
    Invalid,
    /// Size not a positive decimal byte count.
    Size,
    /// Duplicate LV name, LV UUID or ownership token.
    Duplicate,
    /// Malformed, duplicated or invalid tag.
    Tag,
    /// Expected pool row absent.
    PoolMissing,
    /// Pool name and UUID do not both match.
    IdentityMismatch,
    /// Invalid attributes or unhealthy provisioned pool.
    Attr,
}

/// Parse a complete inventory for the VG containing `pool`.
pub fn parse<'a>(
    raw: &'a [u8],
    pool: &PoolIdentity<'_>,
) -> Result<Vec<ObservedLv<'a>>, InventoryError> {
    use InventoryError as E;
    if raw.len() > MAX_INVENTORY_BYTES {
        return Err(E::TooLarge);
    }
    pool.validate().map_err(|_| E::InvalidExpected)?;
    let Object(doc): Object<Report<'a>> = serde_json::from_slice(raw).map_err(|_| E::Malformed)?;
    let [Object(report)] = doc.report;
    if report.lv.len() > MAX_ROWS {
        return Err(E::TooManyRows);
    }
    let mut names = HashSet::new();
    let mut attrs = HashMap::new();
    let mut tokens = HashSet::new();
    let mut out = Vec::with_capacity(report.lv.len());
    for Object(r) in &report.lv {
        if r.vg_name != pool.vg_name || r.vg_uuid != pool.vg_uuid {
            return Err(E::VgMismatch);
        }
        if !valid_lv_name(r.lv_name) || !valid_uuid(r.lv_uuid) {
            return Err(E::Invalid);
        }
        if !names.insert(r.lv_name) || attrs.insert(r.lv_uuid, r.lv_attr).is_some() {
            return Err(E::Duplicate);
        }
        if r.lv_attr.len() != 10
            || !r
                .lv_attr
                .bytes()
                .all(|b| b.is_ascii_alphabetic() || b == b'-')
        {
            return Err(E::Attr);
        }
        let size = size(r.lv_size).map_err(|_| E::Size)?;
        let tag = parse_tags(r.lv_tags)?;
        if let Some(t) = tag
            && !tokens.insert(t.token)
        {
            return Err(E::Duplicate);
        }
        if r.lv_name == pool.lv_name || r.lv_uuid == pool.lv_uuid {
            if r.lv_name != pool.lv_name || r.lv_uuid != pool.lv_uuid {
                return Err(E::IdentityMismatch);
            }
            if !HEALTHY_ATTRS.contains(&r.lv_attr) {
                return Err(E::Attr);
            }
            if tag.is_some() {
                return Err(E::Tag);
            }
        }
        let thin = THIN_ATTRS.contains(&r.lv_attr)
            && r.origin_uuid.is_empty()
            && r.pool_lv_uuid == pool.lv_uuid;
        out.push(ObservedLv {
            name: r.lv_name,
            uuid: r.lv_uuid,
            vg_uuid: r.vg_uuid,
            pool_uuid: thin.then_some(r.pool_lv_uuid),
            size,
            tag,
        });
    }
    if !attrs.contains_key(pool.lv_uuid) {
        return Err(E::PoolMissing);
    }

    // Check links after indexing every UUID. Even a foreign snapshot can
    // contradict apparent absence if it names a missing origin.
    for Object(r) in &report.lv {
        for id in [r.pool_lv_uuid, r.origin_uuid] {
            if !id.is_empty() && (id == r.lv_uuid || !attrs.contains_key(id)) {
                return Err(E::Invalid);
            }
        }
        if r.lv_attr.starts_with('t') && (!r.pool_lv_uuid.is_empty() || !r.origin_uuid.is_empty()) {
            return Err(E::Invalid);
        }
        if r.lv_attr.starts_with('V')
            && !attrs
                .get(r.pool_lv_uuid)
                .is_some_and(|attr| attr.starts_with('t'))
        {
            return Err(E::Invalid);
        }
    }
    Ok(out)
}

/// Canonical ownership tag `drbdcsi.<token>.<incarnation>` in 32-digit
/// lowercase hex.
pub fn format_tag(tag: Tag) -> String {
    format!("{PREFIX}.{:032x}.{:032x}", tag.token.0, tag.incarnation.0)
}

// Comma-separated LVM tags. At most one ownership tag; others must be valid
// LVM tags without the reserved prefix.
fn parse_tags(s: &str) -> Result<Option<Tag>, InventoryError> {
    if s.is_empty() {
        return Ok(None);
    }
    let mut owned = None;
    let mut seen = HashSet::new();
    for t in s.split(',') {
        if !valid_tag(t) || !seen.insert(t) {
            return Err(InventoryError::Tag);
        }
        if t.get(..PREFIX.len())
            .is_some_and(|p| p.eq_ignore_ascii_case(PREFIX))
        {
            if owned.is_some() {
                return Err(InventoryError::Tag);
            }
            owned = Some(ownership(t)?);
        }
    }
    Ok(owned)
}

fn ownership(t: &str) -> Result<Tag, InventoryError> {
    let hex = |h: &str| {
        (h.len() == 32 && h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
            .then(|| u128::from_str_radix(h, 16).ok())
            .flatten()
    };
    t.strip_prefix("drbdcsi.")
        .and_then(|rest| rest.split_once('.'))
        .and_then(|(tok, inc)| {
            Some(Tag {
                token: OpToken(hex(tok)?),
                incarnation: Incarnation(hex(inc)?),
            })
        })
        .ok_or(InventoryError::Tag)
}

/// Accepted tag subset: `[A-Za-z0-9_+.\-/=!:&#]{1,1024}`.
fn valid_tag(t: &str) -> bool {
    !t.is_empty()
        && t.len() <= 1024
        && t.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'_' | b'+' | b'.' | b'-' | b'/' | b'=' | b'!' | b':' | b'&' | b'#'
                )
        })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Report<'a> {
    #[serde(borrow)]
    report: [Object<Lvs<'a>>; 1],
    // LVM 2.03.35 emits this even on success. Never ignore diagnostics.
    #[serde(default, rename = "log")]
    _empty_log: [(); 0],
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Lvs<'a> {
    #[serde(borrow)]
    lv: Vec<Object<Row<'a>>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Row<'a> {
    vg_name: &'a str,
    vg_uuid: &'a str,
    lv_name: &'a str,
    lv_uuid: &'a str,
    lv_attr: &'a str,
    lv_size: &'a str,
    pool_lv_uuid: &'a str,
    origin_uuid: &'a str,
    lv_tags: &'a str,
}

#[cfg(test)]
mod tests {
    use super::InventoryError as E;
    use super::*;
    use crate::lv::{
        Binding, Decision, Intent, Observation, Op, Reason, ReplicaKey, Users, decide,
    };
    use drbd_csi_core::{BootId, Generation, NodeId, VolumeId};
    use serde_json::{Value, json};

    const VG: &str = "aaaaaa-bbbb-cccc-dddd-eeee-ffff-gggggg";
    const POOL: &str = "AAAAAA-BBBB-CCCC-DDDD-EEEE-FFFF-GGGGGG";
    const U: &str = "LLLLLL-BBBB-CCCC-DDDD-EEEE-FFFF-GGGGGG";
    const U2: &str = "MMMMMM-BBBB-CCCC-DDDD-EEEE-FFFF-GGGGGG";
    const ID: PoolIdentity<'static> = PoolIdentity {
        vg_name: "vg0",
        vg_uuid: VG,
        lv_name: "pool",
        lv_uuid: POOL,
    };
    const TAG: Tag = Tag {
        token: OpToken(7),
        incarnation: Incarnation(42),
    };

    fn pool_row() -> Value {
        json!({"vg_name": "vg0", "vg_uuid": VG, "lv_name": "pool", "lv_uuid": POOL,
            "lv_attr": "twi-aotz--", "lv_size": "4294967296", "pool_lv_uuid": "",
            "origin_uuid": "", "lv_tags": ""})
    }

    fn thin(overrides: &[(&str, &str)]) -> Value {
        let mut r = pool_row();
        r["lv_tags"] = format_tag(TAG).into();
        for (k, v) in [
            ("lv_name", "pvc-1"),
            ("lv_uuid", U),
            ("lv_attr", "Vwi-a-tz--"),
            ("lv_size", "1073741824"),
            ("pool_lv_uuid", POOL),
        ]
        .iter()
        .chain(overrides)
        {
            r[*k] = (*v).into();
        }
        r
    }

    fn doc(rows: &[Value]) -> String {
        json!({"report": [{"lv": rows}]}).to_string()
    }

    fn p(s: &str) -> Result<Vec<ObservedLv<'_>>, E> {
        parse(s.as_bytes(), &ID)
    }

    #[test]
    fn only_empty_command_log_is_accepted() {
        let raw = doc(&[pool_row(), thin(&[])]);
        let with_log = |value: &str| format!(r#"{{"log":{value},{}"#, &raw[1..]);
        assert_eq!(p(&with_log("[]")).unwrap(), p(&raw).unwrap());
        for value in [
            "null",
            "{}",
            "0",
            "[null]",
            r#"[{"log_type":"error"}]"#,
            r#"[],"log":[]"#,
        ] {
            assert_eq!(p(&with_log(value)), Err(E::Malformed));
        }
    }

    #[test]
    fn keeps_all_rows_and_marks_only_ordinary_thin() {
        let raw = doc(&[
            pool_row(),
            thin(&[]),
            thin(&[
                ("lv_name", "snap"),
                ("lv_uuid", U2),
                ("origin_uuid", U),
                ("lv_tags", ""),
            ]),
        ]);
        let rows = p(&raw).unwrap();
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0].pool_uuid, None);
        assert_eq!(rows[1].pool_uuid, Some(POOL));
        assert_eq!(rows[1].tag, Some(TAG));
        assert_eq!(rows[1].size, 1 << 30);
        assert_eq!(rows[2].pool_uuid, None);
        for attr in [
            "Vwi-a-tz-k",
            "Vri-a-tz--",
            "Vwi---tz--",
            "-wi-a-----",
            "Vwi-aotzp-",
            "Vwi-aotz--",
        ] {
            let raw = doc(&[pool_row(), thin(&[("lv_attr", attr)])]);
            assert_eq!(p(&raw).unwrap()[1].pool_uuid, None, "{attr}");
        }
    }

    #[test]
    fn contradictory_links_invalidate_the_whole_inventory() {
        for field in ["pool_lv_uuid", "origin_uuid"] {
            for id in [POOL, U] {
                let mut pool = pool_row();
                pool[field] = id.into();
                assert_eq!(p(&doc(&[pool, thin(&[])])), Err(E::Invalid));
            }
            for id in [U, U2] {
                let foreign = thin(&[("lv_name", "other"), ("lv_tags", ""), (field, id)]);
                assert_eq!(p(&doc(&[foreign, pool_row()])), Err(E::Invalid));
            }
        }
        let mut tagged = pool_row();
        tagged["lv_tags"] = format_tag(TAG).into();
        assert_eq!(p(&doc(&[tagged])), Err(E::Tag));
        let other = thin(&[("lv_name", "other"), ("lv_uuid", U2), ("lv_tags", "")]);
        for id in ["", U2] {
            let bad = thin(&[("pool_lv_uuid", id)]);
            assert_eq!(p(&doc(&[bad, pool_row(), other.clone()])), Err(E::Invalid));
        }
    }

    #[test]
    fn pool_identity_and_health_required() {
        assert_eq!(p(&doc(&[])), Err(E::PoolMissing));
        assert_eq!(p(&doc(&[thin(&[])])), Err(E::PoolMissing));
        let mut renamed = pool_row();
        renamed["lv_name"] = "pool2".into();
        assert_eq!(p(&doc(&[renamed])), Err(E::IdentityMismatch));
        let mut recreated = pool_row();
        recreated["lv_uuid"] = U2.into();
        assert_eq!(p(&doc(&[recreated])), Err(E::IdentityMismatch));
        let mut bad = pool_row();
        bad["lv_attr"] = "twi-a-tzM-".into();
        assert_eq!(p(&doc(&[bad])), Err(E::Attr));
        for (k, v) in [("vg_name", "vg1"), ("vg_uuid", U2)] {
            let mut r = thin(&[]);
            r[k] = v.into();
            assert_eq!(p(&doc(&[pool_row(), r])), Err(E::VgMismatch));
        }
        let wrong = PoolIdentity { lv_uuid: "x", ..ID };
        assert_eq!(
            parse(doc(&[pool_row()]).as_bytes(), &wrong),
            Err(E::InvalidExpected)
        );
    }

    #[test]
    fn truncation_duplicates_and_schema() {
        let full = doc(&[pool_row(), thin(&[])]);
        assert_eq!(p(&full[..full.len() - 1]), Err(E::Malformed));
        assert_eq!(p("{}"), Err(E::Malformed));
        assert_eq!(p(r#"{"report":[{"lv":[]},{"lv":[]}]}"#), Err(E::Malformed));
        let dup_field = full.replacen("\"lv_size\":", "\"lv_size\":\"1\",\"lv_size\":", 1);
        assert_ne!(dup_field, full);
        assert_eq!(p(&dup_field), Err(E::Malformed));
        let escaped = full.replacen("pvc-1", "pvc\\u002d1", 1);
        assert_eq!(p(&escaped), Err(E::Malformed));
        let mut extra = thin(&[]);
        extra["x"] = "1".into();
        assert_eq!(p(&doc(&[pool_row(), extra])), Err(E::Malformed));
        let mut missing = thin(&[]);
        missing.as_object_mut().unwrap().remove("origin_uuid");
        assert_eq!(p(&doc(&[pool_row(), missing])), Err(E::Malformed));
        let by_name = thin(&[("lv_uuid", U2), ("lv_tags", "")]);
        assert_eq!(
            p(&doc(&[pool_row(), thin(&[]), by_name])),
            Err(E::Duplicate)
        );
        let by_uuid = thin(&[("lv_name", "pvc-2"), ("lv_tags", "")]);
        assert_eq!(
            p(&doc(&[pool_row(), thin(&[]), by_uuid])),
            Err(E::Duplicate)
        );
        let same_token = thin(&[("lv_name", "pvc-2"), ("lv_uuid", U2)]);
        assert_eq!(
            p(&doc(&[pool_row(), thin(&[]), same_token])),
            Err(E::Duplicate)
        );
        for (k, v, e) in [
            ("lv_name", "a_tmeta", E::Invalid),
            ("lv_uuid", "bad", E::Invalid),
            ("origin_uuid", "bad", E::Invalid),
            ("pool_lv_uuid", "bad", E::Invalid),
            ("lv_size", "0", E::Size),
            ("lv_size", "1.5", E::Size),
            ("lv_size", "18446744073709551616", E::Size),
            ("lv_attr", "", E::Attr),
            ("lv_attr", "Vwi-a-tz--x", E::Attr),
        ] {
            assert_eq!(p(&doc(&[pool_row(), thin(&[(k, v)])])), Err(e), "{k}");
        }
    }

    #[test]
    fn oversize_and_row_limit() {
        let mut raw = doc(&[pool_row()]).into_bytes();
        raw.resize(MAX_INVENTORY_BYTES, b' ');
        assert!(parse(&raw, &ID).is_ok());
        raw.push(b' ');
        assert_eq!(parse(&raw, &ID), Err(E::TooLarge));
        let mut rows = vec![pool_row()];
        for n in 1..=MAX_ROWS {
            let mut r = pool_row();
            r["lv_name"] = format!("v{n}").into();
            r["lv_uuid"] = format!("{n:06}-BBBB-CCCC-DDDD-EEEE-FFFF-GGGGGG").into();
            r["lv_attr"] = "-wi-a-----".into();
            rows.push(r);
        }
        assert_eq!(p(&doc(&rows[..MAX_ROWS])).unwrap().len(), MAX_ROWS);
        assert_eq!(p(&doc(&rows)), Err(E::TooManyRows));
    }

    #[test]
    fn tags_round_trip_and_reject_malformed() {
        let max = Tag {
            token: OpToken(u128::MAX),
            incarnation: Incarnation(0),
        };
        assert_eq!(parse_tags(&format_tag(max)), Ok(Some(max)));
        assert_eq!(parse_tags(""), Ok(None));
        let ok = format!("backup,{},k=v/x", format_tag(TAG));
        assert_eq!(parse_tags(&ok), Ok(Some(TAG)));
        let good = format_tag(TAG);
        assert_eq!(
            good,
            "drbdcsi.00000000000000000000000000000007.0000000000000000000000000000002a"
        );
        for bad in [
            format!("{good},{good}"),
            format!("{good},{}", format_tag(max)),
            good.to_uppercase(),
            good.replacen("drbdcsi", "DRBDCSI", 1),
            good[..good.len() - 1].to_string(),
            format!("{good}0"),
            format!("{good}.0"),
            good.replacen('.', "-", 1),
            "drbdcsi".into(),
            "drbdcsi-other".into(),
            format!("drbdcsi.+{}", &good[9..]),
            "a,,b".into(),
            ",".into(),
            "a,a".into(),
            "sp ace".into(),
        ] {
            assert_eq!(parse_tags(&bad), Err(E::Tag), "{bad}");
        }
        let raw = doc(&[pool_row(), thin(&[("lv_tags", "drbdcsi.x")])]);
        assert_eq!(p(&raw), Err(E::Tag));
    }

    fn key() -> ReplicaKey {
        ReplicaKey {
            volume: VolumeId::new(1).unwrap(),
            incarnation: TAG.incarnation,
            node: NodeId::new(2).unwrap(),
            generation: Generation::FIRST,
            boot: BootId(9),
        }
    }

    fn check(raw: &str, op: Op, binding: Binding<'_>, expected: Decision<'_>) {
        let intent = Intent {
            op,
            key: key(),
            vg_uuid: VG,
            pool_uuid: POOL,
            name: "pvc-1",
            size: 1 << 30,
            token: TAG.token,
            binding,
        };
        let rows = p(raw).ok();
        let obs = Observation {
            key: key(),
            settled: true,
            vg_uuid: VG,
            pool_uuid: POOL,
            inventory: rows.as_deref(),
            reservation: Some(TAG.token),
            users: Users {
                detached: Some(true),
                unmounted: Some(true),
                open: Some(0),
            },
        };
        assert_eq!(decide(&intent, &intent, &obs), expected);
    }

    #[test]
    fn feeds_decide() {
        use Binding::*;
        use Decision::*;
        let foreign = thin(&[("lv_name", "other"), ("lv_uuid", U2), ("lv_tags", "x")]);
        let absent = doc(&[pool_row(), foreign.clone()]);
        check(&absent, Op::Create, Unbound, Create);
        check(&absent, Op::Delete, Bound(U), Deleted);

        let found = doc(&[thin(&[]), foreign.clone(), pool_row()]);
        check(&found, Op::Create, Unbound, Record(U));
        check(&found, Op::Create, Bound(U), Present);
        check(&found, Op::Delete, Bound(U), Delete(U));

        let renamed = doc(&[pool_row(), thin(&[("lv_name", "moved")])]);
        check(&renamed, Op::Create, Unbound, Refuse(Reason::Foreign));
        check(&renamed, Op::Delete, Bound(U), Refuse(Reason::Foreign));

        // A missing origin makes absence uncertain, even for an untagged snapshot.
        let dangling = doc(&[
            pool_row(),
            thin(&[
                ("lv_name", "snap"),
                ("lv_uuid", U2),
                ("origin_uuid", U),
                ("lv_tags", ""),
            ]),
        ]);
        check(&dangling, Op::Create, Unbound, Refuse(Reason::Unknown));
        check(&dangling, Op::Delete, Bound(U), Refuse(Reason::Unknown));

        let snap = doc(&[pool_row(), thin(&[("origin_uuid", U2)]), foreign]);
        check(&snap, Op::Create, Unbound, Refuse(Reason::Foreign));
        check(&snap, Op::Delete, Bound(U), Refuse(Reason::Foreign));
        let other_pool = doc(&[
            pool_row(),
            thin(&[
                ("lv_name", "p2"),
                ("lv_uuid", U2),
                ("lv_attr", "twi-aotz--"),
                ("pool_lv_uuid", ""),
                ("lv_tags", ""),
            ]),
            thin(&[("pool_lv_uuid", U2)]),
        ]);
        check(&other_pool, Op::Create, Unbound, Refuse(Reason::Foreign));
        check(&other_pool, Op::Delete, Bound(U), Refuse(Reason::Foreign));
    }

    #[test]
    fn open_target_never_qualifies() {
        use Binding::*;
        use Decision::*;
        const OPEN: (&str, &str) = ("lv_attr", "Vwi-aotz--");
        // `check` reports Users.open == Some(0); the LVM open flag still wins.
        let open = doc(&[pool_row(), thin(&[OPEN])]);
        let rows = p(&open).unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[1].pool_uuid, None);
        assert_eq!(rows[1].tag, Some(TAG));
        assert_eq!(rows[1].uuid, U);
        check(&open, Op::Create, Unbound, Refuse(Reason::Foreign));
        check(&open, Op::Create, Bound(U), Refuse(Reason::Foreign));
        check(&open, Op::Delete, Bound(U), Refuse(Reason::Foreign));

        // Renamed open target still conflicts by bound UUID or by token.
        let moved = doc(&[pool_row(), thin(&[OPEN, ("lv_name", "moved")])]);
        check(&moved, Op::Create, Unbound, Refuse(Reason::Foreign));
        check(&moved, Op::Create, Bound(U), Refuse(Reason::Foreign));
        check(&moved, Op::Delete, Bound(U), Refuse(Reason::Foreign));
        let untagged = doc(&[
            pool_row(),
            thin(&[OPEN, ("lv_name", "moved"), ("lv_tags", "")]),
        ]);
        check(&untagged, Op::Create, Bound(U), Refuse(Reason::Foreign));
        check(&untagged, Op::Delete, Bound(U), Refuse(Reason::Foreign));

        // An older delayed request cannot slip past the open target either.
        let intent = Intent {
            op: Op::Delete,
            key: key(),
            vg_uuid: VG,
            pool_uuid: POOL,
            name: "pvc-1",
            size: 1 << 30,
            token: TAG.token,
            binding: Bound(U),
        };
        let old = Intent {
            op: Op::Create,
            binding: Unbound,
            ..intent
        };
        let obs = Observation {
            key: key(),
            settled: true,
            vg_uuid: VG,
            pool_uuid: POOL,
            inventory: Some(&rows),
            reservation: Some(TAG.token),
            users: Users {
                detached: Some(true),
                unmounted: Some(true),
                open: Some(0),
            },
        };
        assert_eq!(decide(&intent, &old, &obs), Refuse(Reason::StaleRequest));
        assert_eq!(decide(&intent, &intent, &obs), Refuse(Reason::Foreign));

        // Unrelated busy LVs and the open pool do not block the target.
        let busy = thin(&[OPEN, ("lv_name", "other"), ("lv_uuid", U2), ("lv_tags", "")]);
        let rows = doc(&[pool_row(), busy.clone()]);
        assert_eq!(p(&rows).unwrap()[1].pool_uuid, None);
        check(&rows, Op::Create, Unbound, Create);
        check(&rows, Op::Delete, Bound(U), Deleted);
        let closed = doc(&[pool_row(), thin(&[]), busy]);
        check(&closed, Op::Create, Unbound, Record(U));
        check(&closed, Op::Create, Bound(U), Present);
        check(&closed, Op::Delete, Bound(U), Delete(U));

        // Re-poll: a fresh report showing the target closed proceeds.
        let fresh = doc(&[pool_row(), thin(&[])]);
        check(&fresh, Op::Create, Unbound, Record(U));
        check(&fresh, Op::Delete, Bound(U), Delete(U));
    }

    #[test]
    fn errors_do_not_echo_input() {
        let e = p(&doc(&[pool_row(), thin(&[("lv_name", "secret_tmeta")])])).unwrap_err();
        assert!(!format!("{e:?}").contains("secret"));
    }
}
