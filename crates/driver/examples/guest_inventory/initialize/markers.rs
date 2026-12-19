//! Process-local pins of the metadata plan and attempt markers. The plan is
//! pinned once before the first stage; the attempt immediately after its own
//! successful exclusive create. From then on every check requires a fresh
//! snapshot equal to the pin (inode, metadata and exact bytes), so even a
//! same-byte replacement is refused. Nothing is retried or undone. Errors
//! name only paths, never contents.

use super::{ATTEMPT, PLAN};
use crate::intent::{self, DELETE_ATTEMPT, Witness};
use std::cell::OnceCell;

type Read<'r> = &'r dyn Fn(&str) -> Result<Option<Witness>, String>;
type Absent<'r> = &'r dyn Fn(&str) -> Result<(), String>;

/// Borrowed by `Ctx` and `attach::Live`. Each pin is set at most once.
#[derive(Debug, Default)]
pub struct MarkerPin {
    plan: OnceCell<Witness>,
    attempt: OnceCell<Witness>,
}

fn pin(cell: &OnceCell<Witness>, path: &str, line: &str, read: Read<'_>) -> Result<(), String> {
    if cell.get().is_some() {
        return Err(format!("{path} already pinned"));
    }
    let w = intent::pin_exact_with(path, line, read)?;
    cell.set(w).map_err(|_| format!("{path} already pinned"))
}

fn same(cell: &OnceCell<Witness>, path: &str, line: &str, read: Read<'_>) -> Result<(), String> {
    let pinned = cell.get().ok_or_else(|| format!("{path} not pinned"))?;
    if intent::pin_exact_with(path, line, read)? != *pinned {
        return Err(format!("{path} replaced"));
    }
    Ok(())
}

impl MarkerPin {
    pub(crate) fn pin_plan_with(&self, line: &str, read: Read<'_>) -> Result<(), String> {
        pin(&self.plan, PLAN, line, read)
    }

    pub(crate) fn pin_attempt_with(&self, line: &str, read: Read<'_>) -> Result<(), String> {
        pin(&self.attempt, ATTEMPT, line, read)
    }

    /// Stage check: the plan pin is mandatory; the attempt pin is checked
    /// once it exists, so the pre-attempt preflight stays legal.
    pub(crate) fn check_stage_with(
        &self,
        line: &str,
        read: Read<'_>,
        absent: Absent<'_>,
    ) -> Result<(), String> {
        same(&self.plan, PLAN, line, read)?;
        if self.attempt.get().is_some() {
            same(&self.attempt, ATTEMPT, line, read)?;
        }
        absent(DELETE_ATTEMPT)
    }

    /// Both pins mandatory and matching fresh reads; no delete attempt.
    pub(crate) fn check_both_with(
        &self,
        line: &str,
        read: Read<'_>,
        absent: Absent<'_>,
    ) -> Result<(), String> {
        same(&self.plan, PLAN, line, read)?;
        same(&self.attempt, ATTEMPT, line, read)?;
        absent(DELETE_ATTEMPT)
    }

    /// Run `effect` only after [`Self::check_both_with`] passes.
    pub(crate) fn gate_with<T>(
        &self,
        line: &str,
        read: Read<'_>,
        absent: Absent<'_>,
        effect: impl FnOnce() -> Result<T, String>,
    ) -> Result<T, String> {
        self.check_both_with(line, read, absent)?;
        effect()
    }

    pub fn pin_plan(&self, line: &str) -> Result<(), String> {
        self.pin_plan_with(line, &intent::read_marker)
    }

    pub fn pin_attempt(&self, line: &str) -> Result<(), String> {
        self.pin_attempt_with(line, &intent::read_marker)
    }

    pub fn check_stage(&self, line: &str) -> Result<(), String> {
        self.check_stage_with(line, &intent::read_marker, &intent::absent)
    }

    pub fn check_both(&self, line: &str) -> Result<(), String> {
        self.check_both_with(line, &intent::read_marker, &intent::absent)
    }

    pub fn gate<T>(
        &self,
        line: &str,
        effect: impl FnOnce() -> Result<T, String>,
    ) -> Result<T, String> {
        self.gate_with(line, &intent::read_marker, &intent::absent, effect)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};
    use std::collections::HashMap;

    const LINE: &str = "v1 csi1 vg pool lv boot 134217728 2\n";

    struct Fs {
        files: RefCell<HashMap<&'static str, Option<Witness>>>,
        deleting: Cell<bool>,
    }

    impl Fs {
        fn new() -> Self {
            let mut m = HashMap::new();
            m.insert(PLAN, Some(intent::test_witness(LINE, 1)));
            m.insert(ATTEMPT, None);
            Self {
                files: RefCell::new(m),
                deleting: Cell::new(false),
            }
        }
        fn set(&self, p: &'static str, w: Option<Witness>) {
            self.files.borrow_mut().insert(p, w);
        }
        fn read(&self, p: &str) -> Result<Option<Witness>, String> {
            match self.files.borrow().get(p) {
                Some(w) => Ok(w.clone()),
                None => Err(format!("cannot inspect {p}")),
            }
        }
        fn absent(&self, p: &str) -> Result<(), String> {
            if p == DELETE_ATTEMPT && self.deleting.get() {
                return Err(format!("{p} already exists"));
            }
            Ok(())
        }
    }

    /// Pin plan, then attempt after its create, as `init` does.
    fn admitted(fs: &Fs) -> MarkerPin {
        let m = MarkerPin::default();
        m.pin_plan_with(LINE, &|p| fs.read(p)).unwrap();
        m.check_stage_with(LINE, &|p| fs.read(p), &|p| fs.absent(p))
            .unwrap();
        fs.set(ATTEMPT, Some(intent::test_witness(LINE, 2)));
        m.pin_attempt_with(LINE, &|p| fs.read(p)).unwrap();
        m
    }

    fn dispatch(m: &MarkerPin, fs: &Fs, n: &Cell<u32>) -> Result<(), String> {
        m.gate_with(LINE, &|p| fs.read(p), &|p| fs.absent(p), || {
            n.set(n.get() + 1);
            Ok(())
        })
    }

    #[test]
    fn unchanged_markers_dispatch_once_per_gate() {
        let fs = Fs::new();
        let m = admitted(&fs);
        let n = Cell::new(0);
        dispatch(&m, &fs, &n).unwrap();
        m.check_stage_with(LINE, &|p| fs.read(p), &|p| fs.absent(p))
            .unwrap();
        dispatch(&m, &fs, &n).unwrap();
        assert_eq!(n.get(), 2);
    }

    #[test]
    fn same_byte_substitution_of_either_marker_refused() {
        for (path, ino) in [(PLAN, 9), (ATTEMPT, 10)] {
            let fs = Fs::new();
            let m = admitted(&fs);
            fs.set(path, Some(intent::test_witness(LINE, ino)));
            let n = Cell::new(0);
            assert!(dispatch(&m, &fs, &n).is_err());
            assert!(
                m.check_stage_with(LINE, &|p| fs.read(p), &|p| fs.absent(p))
                    .is_err()
            );
            assert_eq!(n.get(), 0);
        }
    }

    #[test]
    fn changed_missing_malformed_or_deleting_refused_before_effect() {
        let cases: [&dyn Fn(&Fs); 6] = [
            &|fs| fs.set(PLAN, None),
            &|fs| fs.set(ATTEMPT, None),
            &|fs| fs.set(PLAN, Some(intent::test_witness("v1 other\n", 1))),
            &|fs| fs.set(ATTEMPT, Some(intent::test_witness("garbage", 2))),
            &|fs| {
                fs.files.borrow_mut().remove(PLAN);
            },
            &|fs| fs.deleting.set(true),
        ];
        for drift in cases {
            let fs = Fs::new();
            let m = admitted(&fs);
            drift(&fs);
            let n = Cell::new(0);
            let e = dispatch(&m, &fs, &n).unwrap_err();
            assert!(!e.contains(LINE.trim_end()), "{e}");
            assert_eq!(n.get(), 0);
        }
    }

    #[test]
    fn missing_pin_refuses_even_with_matching_files() {
        let fs = Fs::new();
        fs.set(ATTEMPT, Some(intent::test_witness(LINE, 2)));
        let n = Cell::new(0);
        let none = MarkerPin::default();
        assert!(dispatch(&none, &fs, &n).is_err());
        assert!(
            none.check_stage_with(LINE, &|p| fs.read(p), &|p| fs.absent(p))
                .is_err()
        );
        let plan_only = MarkerPin::default();
        plan_only.pin_plan_with(LINE, &|p| fs.read(p)).unwrap();
        assert!(dispatch(&plan_only, &fs, &n).is_err());
        assert_eq!(n.get(), 0);
    }

    #[test]
    fn failed_or_repeated_pin_refuses() {
        let fs = Fs::new();
        let m = MarkerPin::default();
        // Attempt missing after create: pin fails, no dispatch possible.
        m.pin_plan_with(LINE, &|p| fs.read(p)).unwrap();
        assert!(m.pin_attempt_with(LINE, &|p| fs.read(p)).is_err());
        let n = Cell::new(0);
        assert!(dispatch(&m, &fs, &n).is_err());
        // A second pin never overwrites the first.
        assert!(m.pin_plan_with(LINE, &|p| fs.read(p)).is_err());
        let fs = Fs::new();
        let m = admitted(&fs);
        fs.set(ATTEMPT, Some(intent::test_witness(LINE, 11)));
        assert!(m.pin_attempt_with(LINE, &|p| fs.read(p)).is_err());
        assert!(dispatch(&m, &fs, &n).is_err());
        assert_eq!(n.get(), 0);
    }

    #[test]
    fn late_drift_between_gates_stops_the_next_dispatch() {
        let fs = Fs::new();
        let m = admitted(&fs);
        let n = Cell::new(0);
        dispatch(&m, &fs, &n).unwrap();
        fs.set(PLAN, Some(intent::test_witness(LINE, 12)));
        assert!(dispatch(&m, &fs, &n).is_err());
        // Restoring the original snapshot does not matter here; the pin is
        // unchanged and nothing was undone.
        assert_eq!(n.get(), 1);
    }

    #[test]
    fn pre_attempt_stage_is_legal_with_attempt_absent() {
        let fs = Fs::new();
        let m = MarkerPin::default();
        m.pin_plan_with(LINE, &|p| fs.read(p)).unwrap();
        m.check_stage_with(LINE, &|p| fs.read(p), &|p| fs.absent(p))
            .unwrap();
        let n = Cell::new(0);
        assert!(dispatch(&m, &fs, &n).is_err());
        assert_eq!(n.get(), 0);
    }
}
