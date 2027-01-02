//! Immutable per-process pair placement for the one-shot paired modes.
//!
//! The paired CLI modes (`apply-create-pair`, `recover-binding-pair` and
//! the three `init-pair-*` modes) install exactly one [`Placement`] at the
//! top of `main`, from their own `HOST LEFT RIGHT` arguments, before any
//! paired operation. Nothing is detected from the environment or disk. The
//! left member persists node 0 and the right member node 1. Single modes
//! never install a placement and keep the v2 records unchanged.

use std::sync::OnceLock;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Placement {
    host: String,
    left: String,
    right: String,
    node: u8,
    /// Opt-in external attempt identity (`--run RUN`), validated before I/O.
    run: Option<String>,
}

/// `RUN`: exactly 32 lowercase hex digits, not all zero. Supplied once by the
/// supervisor outside both guests; never generated or inferred here.
pub fn valid_run(r: &str) -> bool {
    r.len() == 32
        && r.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
        && r.bytes().any(|c| c != b'0')
}

impl Placement {
    /// Same validation as `attach::Pair::new`; local node 0 if `host` is the
    /// left member, otherwise 1.
    pub fn new(host: &str, left: &str, right: &str) -> Result<Self, String> {
        crate::attach::Pair::new(host, left, right)?;
        Ok(Self {
            host: host.into(),
            left: left.into(),
            right: right.into(),
            node: if host == left { 0 } else { 1 },
            run: None,
        })
    }
    /// As [`Placement::new`], bound to one validated external run identity.
    pub fn with_run(host: &str, left: &str, right: &str, run: &str) -> Result<Self, String> {
        if !valid_run(run) {
            return Err("invalid run identity".into());
        }
        Ok(Self {
            run: Some(run.into()),
            ..Self::new(host, left, right)?
        })
    }
    pub fn run(&self) -> Option<&str> {
        self.run.as_deref()
    }
    pub fn host(&self) -> &str {
        &self.host
    }
    pub fn left(&self) -> &str {
        &self.left
    }
    pub fn right(&self) -> &str {
        &self.right
    }
    pub fn node(&self) -> u8 {
        self.node
    }
}

static PLACEMENT: OnceLock<Placement> = OnceLock::new();

/// Installs the process placement once. A second install refuses.
#[cfg(test)]
pub fn install(host: &str, left: &str, right: &str) -> Result<(), String> {
    install_run(host, left, right, None)
}

/// Install with an optional `--run RUN`; the run is validated first.
pub fn install_run(host: &str, left: &str, right: &str, run: Option<&str>) -> Result<(), String> {
    let p = match run {
        None => Placement::new(host, left, right)?,
        Some(r) => Placement::with_run(host, left, right, r)?,
    };
    PLACEMENT
        .set(p)
        .map_err(|_| "pair placement already installed".into())
}

/// Modes that accept the opt-in leading `--run RUN`.
pub const RUN_MODES: [&str; 9] = [
    "apply-create-pair",
    "recover-binding-pair",
    "monitor-next-pair",
    "monitor-pending-pair",
    "init-pair-agree",
    "init-pair-stop",
    "audit-pair-agree",
    "diagnose-pair-agree",
    "check-allocation-pair",
];

/// Splits a leading `--run RUN` off paired-mode arguments. Absent: legacy.
/// Present: the mode must support it and RUN must be valid, before any I/O.
pub fn split_run<'a>(
    mode: &str,
    args: &'a [String],
) -> Result<(Option<&'a str>, &'a [String]), String> {
    match args {
        [flag, ..] if flag == "--run" => {
            let [_, run, rest @ ..] = args else {
                return Err("--run requires RUN".into());
            };
            if !RUN_MODES.contains(&mode) {
                return Err("--run is not supported by this mode".into());
            }
            if !valid_run(run) {
                return Err("invalid run identity".into());
            }
            Ok((Some(run.as_str()), rest))
        }
        _ => Ok((None, args)),
    }
}

/// The installed placement, if this process runs a paired mode.
pub fn installed() -> Option<&'static Placement> {
    PLACEMENT.get()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn left_is_node_zero_and_right_is_node_one() {
        let l = Placement::new("csi42", "csi42", "csi43").unwrap();
        assert_eq!(
            (l.host(), l.left(), l.right(), l.node()),
            ("csi42", "csi42", "csi43", 0)
        );
        let r = Placement::new("csi43", "csi42", "csi43").unwrap();
        assert_eq!(r.node(), 1);
        // Swapping members flips the local node for the same host.
        assert_eq!(Placement::new("csi42", "csi43", "csi42").unwrap().node(), 1);
    }

    #[test]
    fn invalid_pairs_refuse() {
        for (h, l, r) in [
            ("csi44", "csi42", "csi43"),
            ("csi42", "csi42", "csi42"),
            ("csi42", "", "csi43"),
            ("csi42", "csi42", "csi 43"),
            ("host", "host", "csi43"),
        ] {
            assert!(Placement::new(h, l, r).is_err(), "{h} {l} {r}");
        }
    }

    const RUN: &str = "0123456789abcdef0123456789abcdef";

    #[test]
    fn run_identity_is_exact() {
        let p = Placement::with_run("csi42", "csi42", "csi43", RUN).unwrap();
        assert_eq!(p.run(), Some(RUN));
        assert_eq!(
            Placement::new("csi42", "csi42", "csi43").unwrap().run(),
            None
        );
        assert_ne!(p, Placement::new("csi42", "csi42", "csi43").unwrap());
        for bad in [
            "",
            &"0".repeat(32),
            &RUN.to_uppercase(),
            &RUN[1..],
            &format!("{RUN}0"),
            "0123456789abcdef0123456789abcdeg",
            " 123456789abcdef0123456789abcdef",
        ] {
            assert!(!valid_run(bad), "{bad:?}");
            assert!(Placement::with_run("csi42", "csi42", "csi43", bad).is_err());
        }
    }

    #[test]
    fn run_flag_splits_only_for_supported_modes() {
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        let a = s(&["--run", RUN, "vg", "pool"]);
        for m in RUN_MODES {
            let (r, rest) = split_run(m, &a).unwrap();
            assert_eq!((r, rest), (Some(RUN), &a[2..]));
        }
        for m in [
            "audit-pair",
            "diagnose-pair",
            "init-pair-connect",
            "init-pair-hold",
        ] {
            assert!(split_run(m, &a).is_err());
        }
        let legacy = s(&["vg", "pool"]);
        assert_eq!(
            split_run("init-pair-agree", &legacy).unwrap(),
            (None, &legacy[..])
        );
        assert!(split_run("init-pair-agree", &s(&["--run"])).is_err());
        assert!(split_run("init-pair-agree", &s(&["--run", "00", "vg"])).is_err());
        // Only leading: a later --run is a positional argument for the mode.
        let late = s(&["vg", "--run", RUN]);
        assert_eq!(split_run("init-pair-agree", &late).unwrap().0, None);
    }

    #[test]
    fn tests_never_install_the_global() {
        assert!(installed().is_none());
    }
}
