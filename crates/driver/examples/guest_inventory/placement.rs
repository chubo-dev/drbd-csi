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
        })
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
pub fn install(host: &str, left: &str, right: &str) -> Result<(), String> {
    PLACEMENT
        .set(Placement::new(host, left, right)?)
        .map_err(|_| "pair placement already installed".into())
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

    #[test]
    fn tests_never_install_the_global() {
        assert!(installed().is_none());
    }
}
