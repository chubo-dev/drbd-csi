//! Controller profile observed with DRBD 9.3.4 on Linux 6.18.68.
//! See lab/qemu/README.md for the pinned UAPI and guest evidence.

use super::Family;

// DRBD_ADM_* in uapi/linux/drbd_genl.h and drbd_nl_ops in linux/drbd_nl_gen.c.
// These six commands have dumpit only. Notification IDs are not operations.
const DUMPS: [u8; 6] = [30, 31, 32, 33, 38, 50];
const DUMP: u32 = 0x04; // GENL_CMD_CAP_DUMP
const ADMIN: u32 = 0x01 | 0x02 | 0x08; // ADMIN_PERM, CAP_DO, CAP_HASPOL

pub(super) fn matches(drbd: Option<&Family>, drbd2: Option<&Family>) -> bool {
    let Some(f) = drbd else { return false };
    if drbd2.is_some() || (f.version, f.header_size, f.max_attr) != (2, 8, 0) {
        return false;
    }
    // Require exactly one of each command, independent of controller order.
    let mut expected = [0; 256];
    for cmd in (5..=29).chain(42..=47).chain([49]) {
        expected[cmd] = ADMIN;
    }
    for cmd in DUMPS {
        expected[usize::from(cmd)] = DUMP;
    }
    for &(cmd, flags) in &f.operations {
        if flags == 0 || std::mem::take(&mut expected[usize::from(cmd)]) != flags {
            return false;
        }
    }
    expected == [0; 256]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn observed() -> Family {
        Family {
            id: 30,
            version: 2,
            header_size: 8,
            max_attr: 0,
            operations: vec![
                (5, 11),
                (6, 11),
                (7, 11),
                (8, 11),
                (9, 11),
                (10, 11),
                (11, 11),
                (12, 11),
                (13, 11),
                (14, 11),
                (15, 11),
                (16, 11),
                (17, 11),
                (18, 11),
                (19, 11),
                (20, 11),
                (21, 11),
                (22, 11),
                (23, 11),
                (24, 11),
                (25, 11),
                (26, 11),
                (27, 11),
                (28, 11),
                (29, 11),
                (30, 4),
                (31, 4),
                (32, 4),
                (33, 4),
                (38, 4),
                (42, 11),
                (43, 11),
                (44, 11),
                (45, 11),
                (46, 11),
                (47, 11),
                (49, 11),
                (50, 4),
            ],
        }
    }

    #[test]
    fn only_the_observed_family_pair_and_layout() {
        let mut f = observed();
        assert!(matches(Some(&f), None));
        f.id = 73;
        f.operations.reverse();
        assert!(matches(Some(&f), None));
        assert!(!matches(None, None));
        assert!(!matches(None, Some(&f)));
        assert!(!matches(Some(&f), Some(&f)));
        for bad in [
            Family {
                version: 1,
                ..observed()
            },
            Family {
                header_size: 4,
                ..observed()
            },
            Family {
                max_attr: 34,
                ..observed()
            },
        ] {
            assert!(!matches(Some(&bad), None));
        }
    }

    #[test]
    fn rejects_missing_extra_duplicate_and_changed_operations() {
        let mut f = observed();
        for index in 0..f.operations.len() {
            let item = f.operations.remove(index);
            assert!(!matches(Some(&f), None));
            f.operations.insert(index, item);
            f.operations.push(item);
            assert!(!matches(Some(&f), None));
            f.operations.pop();
            for bit in 0..32 {
                f.operations[index].1 = item.1 ^ (1 << bit);
                assert!(!matches(Some(&f), None));
            }
            f.operations[index] = item;
        }
        for extra in [(34, 4), (0, 0), (255, 11)] {
            f.operations.push(extra);
            assert!(!matches(Some(&f), None));
            f.operations.pop();
        }
    }
}
