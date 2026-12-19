//! `init-pair-agree`: the private two-sided first-use plan. Lab use only.
//!
//! One canonical ASCII line ending in a single LF, single spaces:
//! `agree1 VOLUME INCARNATION GENERATION LV_BYTES PEER_SLOTS SECTORS` then
//! two ordered tuples `NODE HOST CREATE_BOOT INIT_BOOT VG POOL LV` for node
//! 0 (left) and node 1 (right). Only the local tuple is checked against local
//! evidence; the peer tuple is checked externally by the supervisor and is
//! never treated as proof. Errors carry no values.

use crate::intent;

/// Longest approval prefix, `disconnect-v2 N `.
const APPROVAL_PREFIX_MAX: usize = "disconnect-v2 0 ".len();
/// Every derived approval must fit in 512 bytes.
pub(super) const LINE_MAX: usize = 512 - APPROVAL_PREFIX_MAX;

/// Local evidence the local tuple must equal exactly.
pub(super) struct Local<'a> {
    pub node: u32,
    pub host: &'a str,
    pub create_boot: &'a str,
    pub init_boot: &'a str,
    pub vg: &'a str,
    pub pool: &'a str,
    pub lv: &'a str,
    pub witnessed: bool,
    /// The installed `--run RUN`, if any: selects `agree2` exclusively.
    pub run: Option<&'a str>,
}

/// The actual fixed header fields, `VOLUME INCARNATION GENERATION LV_BYTES
/// PEER_SLOTS SECTORS`.
pub(super) fn geometry(
    volume: u64,
    incarnation: u128,
    generation: u64,
    lv_bytes: u64,
    peer_slots: u8,
    data_bytes: u64,
) -> Result<String, String> {
    if data_bytes == 0 || !data_bytes.is_multiple_of(512) {
        return Err("invalid agreement geometry".into());
    }
    Ok(format!(
        "{volume} {incarnation} {generation} {lv_bytes} {peer_slots} {}",
        data_bytes / 512
    ))
}

fn nonzero_boot(b: &str) -> bool {
    intent::valid_boot(b) && b.bytes().any(|c| c != b'0' && c != b'-')
}

/// Validate `line` completely before any effect.
pub(super) fn validate(
    line: &str,
    geometry: &str,
    left: &str,
    right: &str,
    local: &Local<'_>,
) -> Result<(), String> {
    let bad = || "invalid agreement plan".to_owned();
    if !local.witnessed {
        return Err("agreement requires a create witness".into());
    }
    if line.len() > LINE_MAX || !line.is_ascii() {
        return Err(bad());
    }
    let body = line.strip_suffix('\n').ok_or_else(bad)?;
    if body.bytes().any(|b| b.is_ascii_control()) {
        return Err(bad());
    }
    let all: Vec<&str> = body.split(' ').collect();
    // `agree2 RUN` then exactly the `agree1` header and tuples, only for the
    // exact installed run; a legacy process accepts only `agree1`. One run
    // binds both tuples. No downgrade or upgrade in either direction.
    let f: Vec<&str> = match (local.run, all.first().copied()) {
        (None, Some("agree1")) => all.clone(),
        (Some(run), Some("agree2")) if all.get(1) == Some(&run) => std::iter::once("agree1")
            .chain(all[2..].iter().copied())
            .collect(),
        (Some(_), Some("agree2")) => return Err("agreement run mismatch".into()),
        _ => return Err(bad()),
    };
    if f.len() != 21 || all.iter().any(|s| s.is_empty()) {
        return Err(bad());
    }
    if f[1..7].join(" ") != geometry {
        return Err("agreement geometry mismatch".into());
    }
    let mut boots = Vec::new();
    let mut ids = Vec::new();
    for (i, t) in f[7..].chunks(7).enumerate() {
        let [node, host, cb, ib, vg, pool, lv] = t else {
            return Err(bad());
        };
        if *node != i.to_string() || *host != [left, right][i] {
            return Err("agreement tuples out of order".into());
        }
        if !nonzero_boot(cb) || !nonzero_boot(ib) {
            return Err(bad());
        }
        for id in [vg, pool, lv] {
            crate::initialize::binding_uuid(id).map_err(|_| bad())?;
        }
        boots.extend([*cb, *ib]);
        ids.extend([*vg, *pool, *lv]);
    }
    let distinct = |v: &[&str]| (1..v.len()).all(|i| !v[..i].contains(&v[i]));
    if !distinct(&boots) || !distinct(&ids) {
        return Err("agreement identities not distinct".into());
    }
    let n = usize::try_from(local.node).map_err(|_| bad())?;
    let t = f.get(7 + 7 * n..14 + 7 * n).ok_or_else(bad)?;
    if t[1..]
        != [
            local.host,
            local.create_boot,
            local.init_boot,
            local.vg,
            local.pool,
            local.lv,
        ]
    {
        return Err("agreement local tuple mismatch".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const GEO: &str = "1 42 1 134217728 2 262056";
    const B: [&str; 4] = [
        "0123abcd-0123-4567-89ab-0123456789ab",
        "1123abcd-0123-4567-89ab-0123456789ab",
        "2123abcd-0123-4567-89ab-0123456789ab",
        "3123abcd-0123-4567-89ab-0123456789ab",
    ];
    fn id(c: char) -> String {
        format!("{c}aaaaa-bbbb-cccc-dddd-eeee-ffff-gggggg")
    }
    fn line(l: &str, r: &str) -> String {
        format!(
            "agree1 {GEO} 0 {l} {} {} {} {} {} 1 {r} {} {} {} {} {}\n",
            B[0],
            B[1],
            id('a'),
            id('b'),
            id('c'),
            B[2],
            B[3],
            id('d'),
            id('e'),
            id('f')
        )
    }
    fn local<'a>(node: u32, host: &'a str, ids: &'a [String; 6]) -> Local<'a> {
        let k = (node as usize).min(1);
        Local {
            node,
            host,
            create_boot: B[2 * k],
            init_boot: B[2 * k + 1],
            vg: &ids[3 * k],
            pool: &ids[3 * k + 1],
            lv: &ids[3 * k + 2],
            witnessed: true,
            run: None,
        }
    }

    const RUN: &str = "0123456789abcdef0123456789abcdef";
    const RUN2: &str = "1123456789abcdef0123456789abcdef";

    fn line2(run: &str, l: &str, r: &str) -> String {
        line(l, r).replacen("agree1 ", &format!("agree2 {run} "), 1)
    }

    #[test]
    fn agree2_binds_one_run_on_both_sides() {
        let ids = ids();
        let l = line2(RUN, "csi42", "csi43");
        for (n, h) in [(0, "csi42"), (1, "csi43")] {
            let mut lo = local(n, h, &ids);
            lo.run = Some(RUN);
            validate(&l, GEO, "csi42", "csi43", &lo).unwrap();
            // Downgrade to agree1, another run, swapped order or a drifted
            // header under the same identities all refuse.
            for bad in [
                line("csi42", "csi43"),
                line2(RUN2, "csi42", "csi43"),
                line2(RUN, "csi43", "csi42"),
                line2(&RUN.to_uppercase(), "csi42", "csi43"),
                line2(&"0".repeat(32), "csi42", "csi43"),
                l.replacen(&format!("agree2 {RUN} "), "agree2 ", 1),
                l.replacen(
                    &format!("agree2 {RUN} "),
                    &format!("agree2 {RUN} {RUN} "),
                    1,
                ),
                l.replacen("agree2", "agree1", 1),
                l.replace(" 262056 ", " 262057 "),
            ] {
                assert!(
                    validate(&bad, GEO, "csi42", "csi43", &lo).is_err(),
                    "{bad:?}"
                );
            }
            // A legacy process never consumes agree2.
            assert!(validate(&l, GEO, "csi42", "csi43", &local(n, h, &ids)).is_err());
        }
        let mut lo = local(0, "csi42", &ids);
        lo.run = Some(RUN);
        let e = validate(&line2(RUN2, "csi42", "csi43"), GEO, "csi42", "csi43", &lo).unwrap_err();
        assert!(!e.contains(RUN) && !e.contains(RUN2));
    }

    #[test]
    fn longest_supported_agree2_fits() {
        let ids = ids();
        let (ln, rn) = (
            format!("csi{}", "1".repeat(16)),
            format!("csi{}", "2".repeat(16)),
        );
        let l = line2(RUN, &ln, &rn);
        assert!(l.len() <= LINE_MAX);
        let mut lo = local(1, &rn, &ids);
        lo.run = Some(RUN);
        validate(&l, GEO, &ln, &rn, &lo).unwrap();
    }
    fn ids() -> [String; 6] {
        ['a', 'b', 'c', 'd', 'e', 'f'].map(id)
    }

    #[test]
    fn geometry_is_the_fixed_header() {
        assert_eq!(geometry(1, 42, 1, 134217728, 2, 262056 * 512).unwrap(), GEO);
        assert!(geometry(1, 42, 1, 134217728, 2, 513).is_err());
    }

    #[test]
    fn both_sides_accept_the_same_line() {
        let ids = ids();
        let l = line("csi42", "csi43");
        validate(&l, GEO, "csi42", "csi43", &local(0, "csi42", &ids)).unwrap();
        validate(&l, GEO, "csi42", "csi43", &local(1, "csi43", &ids)).unwrap();
        // Wrong side claimed for a host.
        assert!(validate(&l, GEO, "csi42", "csi43", &local(1, "csi42", &ids)).is_err());
        assert!(validate(&l, GEO, "csi42", "csi43", &local(2, "csi42", &ids)).is_err());
    }

    #[test]
    fn rejects_swapped_malformed_and_drift() {
        let ids = ids();
        let lo = local(0, "csi42", &ids);
        let l = line("csi42", "csi43");
        let swapped = line("csi43", "csi42");
        let nodes = l.replacen(" 0 csi42", " 1 csi42", 1);
        let bads = [
            swapped,
            nodes,
            l.replacen("agree1", "connect1", 1),
            l.replace(" 262056 ", " 262057 "),
            l.replace(" 42 ", " 43 "),
            l.trim_end().to_owned(),
            format!("{l}\n"),
            l.replace('\n', "\r\n"),
            l.replacen(' ', "  ", 1),
            format!(" {l}"),
            l.replace(&id('f'), &id('a')),
            l.replace(B[3], B[0]),
            l.replace(B[1], "00000000-0000-0000-0000-000000000000"),
            l.replace(&id('c'), "short"),
            l.replace("csi43", "csi44"),
            l.replace(B[0], &B[0].to_uppercase().replace('A', "Ä")),
        ];
        for b in &bads {
            assert!(validate(b, GEO, "csi42", "csi43", &lo).is_err(), "{b:?}");
        }
        // Local drift in every field.
        let other = id('z');
        for k in 0..6 {
            let mut d = local(0, "csi42", &ids);
            match k {
                0 => d.host = "csi43",
                1 => d.create_boot = B[2],
                2 => d.init_boot = B[3],
                3 => d.vg = &other,
                4 => d.pool = &other,
                _ => d.lv = &other,
            }
            assert!(validate(&l, GEO, "csi42", "csi43", &d).is_err());
        }
        let mut nw = local(0, "csi42", &ids);
        nw.witnessed = false;
        assert!(validate(&l, GEO, "csi42", "csi43", &nw).is_err());
        let e = validate(&l.replace(B[1], B[2]), GEO, "csi42", "csi43", &lo).unwrap_err();
        for s in B.iter().copied().chain(["csi42", "csi43"]) {
            assert!(!e.contains(s));
        }
    }

    #[test]
    fn length_is_bounded_with_long_hosts() {
        let ids = ids();
        // Longest pair that still fits LINE_MAX.
        let base = line("a", "b").len() - 2;
        let room = LINE_MAX - base;
        let (ln, rn) = ("l".repeat(room / 2), "r".repeat(room - room / 2));
        let l = line(&ln, &rn);
        assert_eq!(l.len(), LINE_MAX);
        validate(&l, GEO, &ln, &rn, &local(1, &rn, &ids)).unwrap();
        let rn2 = format!("{rn}x");
        let l2 = line(&ln, &rn2);
        assert!(validate(&l2, GEO, &ln, &rn2, &local(1, &rn2, &ids)).is_err());
    }
}
