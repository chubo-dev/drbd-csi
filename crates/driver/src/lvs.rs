//! Pure parser for one thin-pool report produced by
//!
//! ```text
//! LC_ALL=C lvs --reportformat json --units b --nosuffix \
//!   -o vg_name,vg_uuid,lv_name,lv_uuid,lv_attr,lv_size,lv_metadata_size,data_percent,metadata_percent VG/LV
//! ```
//!
//! No I/O happens here. The caller supplies the raw stdout, the expected pool
//! identity and a monotonic sample time. Usage estimates allow one extra
//! basis point for display rounding, capped at 100%, then round up to bytes.
//! LVM reports LV sizes but derives percentages from kernel block counts.
//! Before using these estimates for live admission, verify usable capacity
//! and account for any difference (e.g. reserved metadata blocks).
//!
//! Accept only the requested columns, one report and one row. Errors never
//! carry raw input.

pub mod inventory;

use crate::pool::{Millis, PoolObservation};
use serde::de::{MapAccess, Visitor, value::MapAccessDeserializer};
use serde::{Deserialize, Deserializer};
use std::{fmt, marker::PhantomData};

/// Largest accepted report, checked before decoding.
pub const MAX_REPORT_BYTES: usize = 16 * 1024;

/// Healthy, active, writable thin pool attributes (closed or open).
const HEALTHY_ATTRS: [&str; 2] = ["twi-a-tz--", "twi-aotz--"];

/// Identity the report must match exactly.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PoolIdentity<'a> {
    /// Provisioned volume group name.
    pub vg_name: &'a str,
    /// Volume group UUID in LVM display format.
    pub vg_uuid: &'a str,
    /// Thin pool LV name within the group.
    pub lv_name: &'a str,
    /// Thin pool LV UUID in LVM display format.
    pub lv_uuid: &'a str,
}

impl PoolIdentity<'_> {
    /// Check names and UUIDs are valid LVM names and canonical UUIDs, so
    /// `VG/LV` is safe to pass as a single command argument.
    pub fn validate(&self) -> Result<(), LvsError> {
        if valid_name(self.vg_name)
            && valid_lv_name(self.lv_name)
            && valid_uuid(self.vg_uuid)
            && valid_uuid(self.lv_uuid)
        {
            Ok(())
        } else {
            Err(LvsError::InvalidExpected)
        }
    }
}

/// Reason a report is unusable. Carries no input content.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LvsError {
    /// Input exceeds [`MAX_REPORT_BYTES`].
    TooLarge,
    /// Expected identity is not a valid LVM name or canonical UUID.
    InvalidExpected,
    /// Invalid JSON or unexpected schema, including duplicate fields or rows.
    Malformed,
    /// Name or UUID differs from the expected pool (e.g. reused name).
    IdentityMismatch,
    /// Not a healthy, active, writable thin pool.
    Attr,
    /// Size not a positive decimal byte count.
    Size,
    /// Percentage not exactly `0.00`..=`100.00` with two decimals.
    Percent,
}

/// Parse complete stdout from a successful poll. Pass the original sample
/// time through to [`crate::pool::PoolModel::observe`]. The caller must bound
/// collection, check command success and call [`crate::pool::PoolModel::invalidate`]
/// on poll or parse failure so a prior observation cannot authorize admission.
pub fn parse(
    raw: &[u8],
    expected: &PoolIdentity<'_>,
    observed_at: Millis,
) -> Result<PoolObservation, LvsError> {
    if raw.len() > MAX_REPORT_BYTES {
        return Err(LvsError::TooLarge);
    }
    expected.validate()?;
    let Object(doc): Object<Report> =
        serde_json::from_slice(raw).map_err(|_| LvsError::Malformed)?;
    let [Object(report)] = doc.report;
    let [Object(row)] = report.lv;
    if row.vg_name != expected.vg_name
        || row.vg_uuid != expected.vg_uuid
        || row.lv_name != expected.lv_name
        || row.lv_uuid != expected.lv_uuid
    {
        return Err(LvsError::IdentityMismatch);
    }
    if !HEALTHY_ATTRS.contains(&row.lv_attr.as_str()) {
        return Err(LvsError::Attr);
    }
    let data_total = size(&row.lv_size)?;
    let meta_total = size(&row.lv_metadata_size)?;
    Ok(PoolObservation {
        observed_at,
        data_total,
        data_used: estimate(data_total, basis_points(&row.data_percent)?),
        meta_total,
        meta_used: estimate(meta_total, basis_points(&row.metadata_percent)?),
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Report {
    report: [Object<Lvs>; 1],
    // LVM 2.03.35 emits this even on success. Never ignore diagnostics.
    #[serde(default, rename = "log")]
    _empty_log: [(); 0],
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Lvs {
    lv: [Object<Row>; 1],
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Row {
    vg_name: String,
    vg_uuid: String,
    lv_name: String,
    lv_uuid: String,
    lv_attr: String,
    lv_size: String,
    lv_metadata_size: String,
    data_percent: String,
    metadata_percent: String,
}

// Derived structs also accept positional arrays. Require an object at each
// level while passing keys directly to Serde so duplicates remain visible.
struct Object<T>(T);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Object<T> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct ObjectVisitor<T>(PhantomData<T>);

        impl<'de, T: Deserialize<'de>> Visitor<'de> for ObjectVisitor<T> {
            type Value = Object<T>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an LVM report object")
            }

            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
                T::deserialize(MapAccessDeserializer::new(map)).map(Object)
            }
        }

        d.deserialize_map(ObjectVisitor(PhantomData))
    }
}

/// LVM VG/LV name: `[A-Za-z0-9+_.-]{1,127}`, not starting with `-`, not `.`/`..`.
pub(crate) fn valid_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 127
        && !s.starts_with('-')
        && s != "."
        && s != ".."
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'_' | b'.' | b'-'))
}

// Reject reserved LV names, including internal components. See LVM 2.03.35
// lib/misc/lvm-string.c, apply_lvname_restrictions.
pub(crate) fn valid_lv_name(s: &str) -> bool {
    valid_name(s)
        && !s.starts_with("pvmove")
        && !s.starts_with("snapshot")
        && ![
            "_cdata", "_cmeta", "_corig", "_cpool", "_cvol", "_wcorig", "_mimage", "_mlog",
            "_rimage", "_rmeta", "_tdata", "_tmeta", "_vdata", "_imeta", "_iorig", "_pmspare",
            "_vorigin",
        ]
        .iter()
        .any(|reserved| s.contains(reserved))
}

/// Modern LVM UUID with alphanumeric groups of length 6-4-4-4-4-4-6.
pub(crate) fn valid_uuid(s: &str) -> bool {
    s.len() == 38
        && s.bytes().enumerate().all(|(i, b)| match i {
            6 | 11 | 16 | 21 | 26 | 31 => b == b'-',
            _ => b.is_ascii_alphanumeric(),
        })
}

/// Positive decimal byte count without sign or leading zero.
fn size(s: &str) -> Result<u64, LvsError> {
    if s.is_empty() || s.len() > 20 || s.starts_with('0') || !s.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(LvsError::Size);
    }
    s.parse().map_err(|_| LvsError::Size)
}

/// Exact `D{1,3}.DD` in 0.00..=100.00, as basis points.
fn basis_points(s: &str) -> Result<u64, LvsError> {
    let (int, frac) = s.split_once('.').ok_or(LvsError::Percent)?;
    let digits = |p: &str| p.bytes().all(|b| b.is_ascii_digit());
    if int.is_empty()
        || int.len() > 3
        || (int.len() > 1 && int.starts_with('0'))
        || frac.len() != 2
        || !digits(int)
        || !digits(frac)
    {
        return Err(LvsError::Percent);
    }
    let bp = int.parse::<u64>().map_err(|_| LvsError::Percent)? * 100
        + frac.parse::<u64>().map_err(|_| LvsError::Percent)?;
    if bp > 10_000 {
        return Err(LvsError::Percent);
    }
    Ok(bp)
}

/// ceil(total * min(bp + 1, 10000) / 10000), exact in u128, never above total.
fn estimate(total: u64, bp: u64) -> u64 {
    let bp = (bp + 1).min(10_000) as u128;
    (total as u128 * bp).div_ceil(10_000) as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    const VU: &str = "aaaaaa-bbbb-cccc-dddd-eeee-ffff-gggggg";
    const LU: &str = "AAAAAA-BBBB-CCCC-DDDD-EEEE-FFFF-GGGGGG";
    const ID: PoolIdentity<'static> = PoolIdentity {
        vg_name: "vg0",
        vg_uuid: VU,
        lv_name: "pool",
        lv_uuid: LU,
    };

    fn row_with(overrides: &[(&str, &str)]) -> String {
        let mut row = serde_json::json!({
            "vg_name": "vg0", "vg_uuid": VU, "lv_name": "pool", "lv_uuid": LU,
            "lv_attr": "twi-aotz--", "lv_size": "1073741824", "lv_metadata_size": "8388608",
            "data_percent": "12.34", "metadata_percent": "0.00"
        });
        for &(key, value) in overrides {
            row[key] = value.into();
        }
        row.to_string()
    }

    fn doc(rows: &str) -> String {
        format!("{{\"report\":[{{\"lv\":[{rows}]}}]}}")
    }

    fn p(s: &str) -> Result<PoolObservation, LvsError> {
        parse(s.as_bytes(), &ID, 42)
    }

    #[test]
    fn only_empty_command_log_is_accepted() {
        let raw = doc(&row_with(&[]));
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
            assert_eq!(p(&with_log(value)), Err(LvsError::Malformed));
        }
    }

    #[test]
    fn healthy_report_is_conservative() {
        let o = p(&doc(&row_with(&[]))).unwrap();
        assert_eq!(o.observed_at, 42);
        assert_eq!(o.data_total, 1 << 30);
        // 12.35% of 1 GiB, rounded up.
        assert_eq!(o.data_used, ((1u128 << 30) * 1235).div_ceil(10_000) as u64);
        // 0.00% still charges one basis point.
        assert_eq!(o.meta_used, 839);
        assert!(p(&doc(&row_with(&[("lv_attr", "twi-a-tz--")]))).is_ok());
    }

    #[test]
    fn timestamp_passed_through() {
        let raw = doc(&row_with(&[]));
        assert_eq!(parse(raw.as_bytes(), &ID, 0).unwrap().observed_at, 0);
        assert_eq!(
            parse(raw.as_bytes(), &ID, u64::MAX).unwrap().observed_at,
            u64::MAX
        );
    }

    #[test]
    fn duplicates_and_ambiguity_rejected() {
        let r = row_with(&[]);
        assert_eq!(p(&doc(&format!("{r},{r}"))), Err(LvsError::Malformed));
        assert_eq!(p(&doc("")), Err(LvsError::Malformed));
        let dup = r.replacen("{", "{\"lv_size\":\"1\",", 1);
        assert_eq!(p(&doc(&dup)), Err(LvsError::Malformed));
        let two = format!("{{\"report\":[{{\"lv\":[{r}]}},{{\"lv\":[{r}]}}]}}");
        assert_eq!(p(&two), Err(LvsError::Malformed));
        let dup_top = format!("{{\"report\":[],\"report\":[{{\"lv\":[{r}]}}]}}");
        assert_eq!(p(&dup_top), Err(LvsError::Malformed));
    }

    #[test]
    fn wrong_or_reused_identity_rejected() {
        let other = "zzzzzz-bbbb-cccc-dddd-eeee-ffff-gggggg";
        for (k, v) in [
            ("vg_name", "vg1"),
            ("lv_name", "pool2"),
            ("vg_uuid", other),
            ("lv_uuid", other), // same name, recreated pool
        ] {
            assert_eq!(
                p(&doc(&row_with(&[(k, v)]))),
                Err(LvsError::IdentityMismatch)
            );
        }
        let bad = PoolIdentity {
            lv_uuid: "not-a-uuid",
            ..ID
        };
        assert_eq!(
            parse(doc(&row_with(&[])).as_bytes(), &bad, 0),
            Err(LvsError::InvalidExpected)
        );
        for name in ["pool_tdata", "snapshot0", "pool/t", ".."] {
            let bad = PoolIdentity {
                lv_name: name,
                ..ID
            };
            assert_eq!(parse(b"{}", &bad, 0), Err(LvsError::InvalidExpected));
        }
        let bad = PoolIdentity {
            vg_name: "-vg",
            ..ID
        };
        assert_eq!(parse(b"{}", &bad, 0), Err(LvsError::InvalidExpected));
    }

    #[test]
    fn incomplete_and_invalid_rejected() {
        assert_eq!(p("{"), Err(LvsError::Malformed));
        assert_eq!(
            p(&format!("{} x", doc(&row_with(&[])))),
            Err(LvsError::Malformed)
        );
        assert_eq!(p("{}"), Err(LvsError::Malformed));
        // Positional arrays in place of objects.
        assert_eq!(p("[[[\"vg0\"]]]"), Err(LvsError::Malformed));
        let vals = format!(
            "[\"vg0\",\"{VU}\",\"pool\",\"{LU}\",\"twi-aotz--\",\"1\",\"1\",\"0.00\",\"0.00\"]"
        );
        assert_eq!(p(&doc(&vals)), Err(LvsError::Malformed));
        let missing = row_with(&[]).replace("\"metadata_percent\":\"0.00\",", "");
        assert!(!missing.contains("metadata_percent"));
        assert_eq!(p(&doc(&missing)), Err(LvsError::Malformed));
        let extra = row_with(&[]).replacen("{", "{\"x\":\"1\",", 1);
        assert_eq!(p(&doc(&extra)), Err(LvsError::Malformed));
        let num = row_with(&[]).replace("\"lv_size\":\"1073741824\"", "\"lv_size\":1073741824");
        assert_eq!(p(&doc(&num)), Err(LvsError::Malformed));
        assert_eq!(
            p(&doc(&row_with(&[("lv_metadata_size", "0")]))),
            Err(LvsError::Size)
        );
        assert_eq!(
            p(&doc(&row_with(&[("metadata_percent", "")]))),
            Err(LvsError::Percent)
        );
        for a in [
            "twi-a-tzM-",
            "twi---tz--",
            "twr-aotz--",
            "Vwi-aotz--",
            "twi-aotzp-",
            "",
        ] {
            assert_eq!(p(&doc(&row_with(&[("lv_attr", a)]))), Err(LvsError::Attr));
        }
    }

    #[test]
    fn sizes_bounded_and_overflow_rejected() {
        for s in [
            "0",
            "",
            "-1",
            "+1",
            "01",
            "1.0",
            "1B",
            "18446744073709551616",
        ] {
            assert_eq!(p(&doc(&row_with(&[("lv_size", s)]))), Err(LvsError::Size));
        }
        let o = p(&doc(&row_with(&[
            ("lv_size", "18446744073709551615"),
            ("data_percent", "99.99"),
        ])))
        .unwrap();
        assert_eq!(o.data_used, u64::MAX);
        let o = p(&doc(&row_with(&[
            ("lv_size", "1"),
            ("data_percent", "0.00"),
        ])))
        .unwrap();
        assert_eq!(o.data_used, 1);
    }

    #[test]
    fn percent_precision_and_bounds() {
        for s in [
            "100.01", "101.00", "1.2", "1.234", "01.00", "-0.00", ".50", "5.", "1e2", "nan",
            "1000.00",
        ] {
            assert_eq!(
                p(&doc(&row_with(&[("data_percent", s)]))),
                Err(LvsError::Percent),
                "{s}"
            );
        }
        let o = p(&doc(&row_with(&[
            ("lv_size", "10000"),
            ("data_percent", "100.00"),
        ])))
        .unwrap();
        assert_eq!(o.data_used, 10_000);
        let o = p(&doc(&row_with(&[
            ("lv_size", "10000"),
            ("data_percent", "50.00"),
        ])))
        .unwrap();
        assert_eq!(o.data_used, 5_001);
    }

    #[test]
    fn oversize_rejected_before_decoding() {
        let mut raw = doc(&row_with(&[])).into_bytes();
        raw.resize(MAX_REPORT_BYTES, b' ');
        assert!(parse(&raw, &ID, 42).is_ok());
        raw.push(b' ');
        assert_eq!(parse(&raw, &ID, 42), Err(LvsError::TooLarge));
    }

    #[test]
    fn escaped_duplicate_identity_cannot_hide_a_recreated_pool() {
        let row = row_with(&[]).replacen('{', r#"{"lv_\u0075uid":"stale","#, 1);
        assert_eq!(p(&doc(&row)), Err(LvsError::Malformed));
    }

    #[test]
    fn old_sample_cannot_restore_admission_after_identity_failure() {
        use crate::pool::{PoolModel, Refusal};

        let mut model = PoolModel::new();
        let sample = p(&doc(&row_with(&[]))).unwrap();
        model.observe(42, sample).unwrap();
        let replaced = doc(&row_with(&[("vg_uuid", LU)]));
        let result = parse(replaced.as_bytes(), &ID, 43).inspect_err(|_| model.invalidate(43));
        assert_eq!(result, Err(LvsError::IdentityMismatch));
        assert_eq!(model.observe(44, sample), Err(Refusal::Stale));
        assert_eq!(model.observation(), None);
    }

    #[test]
    fn errors_do_not_echo_input() {
        let e = p(&doc(&row_with(&[("vg_name", "secretvg")]))).unwrap_err();
        assert!(!format!("{e:?}").contains("secretvg"));
    }
}
