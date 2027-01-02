//! Read-only whole-disk blank check for the fixed fixture disk (issue #10).
//!
//! `check-blank HOST` reads all of `/dev/vdb` and prints
//! `blank-v1 HOST 2147483648` only if every byte is zero. It runs on the
//! trusted, exclusive, disposable QEMU guest before `vgcreate`. It proves
//! nothing about prior history or authorization. No other device is read,
//! nothing is written and there is no retry.

use crate::initialize;
use std::fs::{File, Metadata};
use std::os::unix::fs::{FileTypeExt, MetadataExt};

const DEVICE: &str = "/dev/vdb";
const SYSFS: &str = "/sys/block/vdb";
pub const SIZE: u64 = 2_147_483_648;
const SECTORS: &str = "4194304";
const MAJ_MIN: &str = "253:16";
const RDEV: u64 = 253 * 256 + 16;

/// `csi` followed by one or more ASCII digits, at most 19 bytes in total.
pub fn valid_host(host: &str) -> bool {
    host.len() <= 19
        && host
            .strip_prefix("csi")
            .is_some_and(|d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()))
}

/// Exactly one argument after the mode, a valid host.
pub fn parse(args: &[String]) -> Result<&str, String> {
    match args {
        [host] if valid_host(host) => Ok(host),
        [_] => Err("invalid host".into()),
        _ => Err("usage: check-blank HOST".into()),
    }
}

fn expect(path: &str, want: &str) -> Result<(), String> {
    if initialize::sys_line(path)? != want {
        return Err(format!("unexpected {path}"));
    }
    Ok(())
}

/// Guest, disk and node identity, empty holders. Returns the node metadata.
fn identity(host: &str) -> Result<Metadata, String> {
    expect("/sys/class/dmi/id/sys_vendor", "QEMU")?;
    expect("/proc/sys/kernel/hostname", host)?;
    expect(&format!("{SYSFS}/serial"), host)?;
    expect(&format!("{SYSFS}/dev"), MAJ_MIN)?;
    expect(&format!("{SYSFS}/size"), SECTORS)?;
    let mut holders =
        std::fs::read_dir(format!("{SYSFS}/holders")).map_err(|_| "cannot read holders")?;
    if holders.next().is_some() {
        return Err("device has holders".into());
    }
    let m = std::fs::symlink_metadata(DEVICE).map_err(|_| "cannot stat device")?;
    if m.file_type().is_symlink() || !m.file_type().is_block_device() || m.rdev() != RDEV {
        return Err("unexpected device node".into());
    }
    Ok(m)
}

fn same(a: &Metadata, b: &Metadata) -> bool {
    a.dev() == b.dev() && a.ino() == b.ino() && a.rdev() == b.rdev()
}

fn check_fd(file: &File, node: &Metadata) -> Result<(), String> {
    let m = file.metadata().map_err(|_| "cannot stat descriptor")?;
    if !m.file_type().is_block_device() || m.rdev() != RDEV || !same(&m, node) {
        return Err("descriptor does not match device".into());
    }
    let now = std::fs::symlink_metadata(DEVICE).map_err(|_| "cannot stat device")?;
    if now.file_type().is_symlink() || !same(&now, node) {
        return Err("device path changed".into());
    }
    Ok(())
}

const CHUNK: usize = 1 << 20;
const ALIGN: usize = 4096;
const CHUNKS: usize = (SIZE / CHUNK as u64) as usize;
const _: () = assert!(CHUNKS == 2048 && CHUNKS as u64 * CHUNK as u64 == SIZE);
const _: () = assert!(CHUNK.is_multiple_of(ALIGN));

/// Exactly `chunks` complete sequential `CHUNK` reads, then one aligned
/// `CHUNK` read that must return 0 (EOF). Every read targets the same
/// 4096-byte-aligned subslice of one zeroed buffer. Any error, interrupt,
/// short or overlong count, nonzero byte or trailing data fails at once.
/// No seek, skip, sample or retry. Success grants no authority.
fn scan_zero<R: std::io::Read>(mut r: R, chunks: usize) -> Result<(), String> {
    const FAIL: &str = "whole-disk read failed";
    let mut buf = vec![0u8; CHUNK + ALIGN - 1];
    let off = (ALIGN - buf.as_ptr() as usize % ALIGN) % ALIGN;
    let chunk = &mut buf[off..off + CHUNK];
    for _ in 0..chunks {
        match r.read(chunk) {
            Ok(n) if n == CHUNK => {}
            _ => return Err(FAIL.into()),
        }
        // OR-fold every byte (vectorizable; no bcmp byte loop). Any set bit refuses.
        if chunk.iter().copied().fold(0u8, |acc, byte| acc | byte) != 0 {
            return Err("device is not blank".into());
        }
    }
    match r.read(chunk) {
        Ok(0) => Ok(()),
        _ => Err(FAIL.into()),
    }
}

#[cfg(target_arch = "x86_64")]
fn open(path: &str) -> Result<File, String> {
    use std::fs::OpenOptions;
    use std::os::unix::fs::OpenOptionsExt;
    // O_NOFOLLOW | O_EXCL | O_DIRECT on Linux x86_64. No buffered fallback.
    OpenOptions::new()
        .read(true)
        .custom_flags(0x20000 | 0x80 | 0x4000)
        .open(path)
        .map_err(|_| "cannot open device".into())
}

#[cfg(not(target_arch = "x86_64"))]
fn open(_path: &str) -> Result<File, String> {
    Err("unsupported architecture".into())
}

pub fn check_blank(host: &str) -> Result<(), String> {
    if !valid_host(host) {
        return Err("invalid host".into());
    }
    let node = identity(host)?;
    let file = open(DEVICE)?;
    check_fd(&file, &node)?;
    scan_zero(&file, CHUNKS)?;
    check_fd(&file, &node)?;
    let again = identity(host)?;
    if !same(&again, &node) {
        return Err("device identity changed".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_validation() {
        for ok in ["csi0", "csi1", "csi1234567890123456"] {
            assert!(valid_host(ok), "{ok}");
        }
        for bad in [
            "",
            "csi",
            "csi-1",
            "csi1a",
            "CSI1",
            "xcsi1",
            "csi 1",
            "csi1\n",
            "csi12345678901234567",
            "csi١",
        ] {
            assert!(!valid_host(bad), "{bad:?}");
        }
    }

    #[test]
    fn argument_count() {
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        assert_eq!(parse(&s(&["csi1"])), Ok("csi1"));
        assert!(parse(&s(&[])).is_err());
        assert!(parse(&s(&["csi1", "csi1"])).is_err());
        assert!(parse(&s(&["csi1", ""])).is_err());
        assert!(parse(&s(&["/dev/vdb"])).is_err());
    }

    #[test]
    fn shared_lv_check_zero_predicate_is_distinct_and_unchanged() {
        // Covers initialize::check_zero (LV path); whole-disk scan uses scan_zero.
        assert!(initialize::check_zero(&[0u8; 4][..], 4).is_ok());
        assert!(initialize::check_zero(&[0, 0, 0, 1u8][..], 4).is_err());
        assert!(initialize::check_zero(&[0u8; 3][..], 4).is_err());
        assert!(initialize::check_zero(&[0u8; 5][..], 4).is_err());
    }

    use std::io::{self, Read};

    /// Scripted reader: each step is a returned count (filled with zero, or
    /// with `poke` applied) or an error kind. Records every request.
    enum Step {
        Count(usize),
        Poke(usize, usize, u8),
        Fail(io::ErrorKind),
    }

    struct Fake {
        steps: Vec<Step>,
        calls: Vec<(usize, usize)>,
    }

    impl Read for Fake {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.calls.push((buf.as_ptr() as usize % ALIGN, buf.len()));
            if self.steps.is_empty() {
                panic!("read past refusal or EOF");
            }
            match self.steps.remove(0) {
                Step::Count(n) => {
                    let k = n.min(buf.len());
                    buf[..k].fill(0);
                    Ok(n)
                }
                Step::Poke(n, at, v) => {
                    buf[..n].fill(0);
                    buf[at] = v;
                    Ok(n)
                }
                Step::Fail(k) => Err(io::Error::from(k)),
            }
        }
    }

    fn run(steps: Vec<Step>, chunks: usize) -> (Result<(), String>, Vec<(usize, usize)>) {
        let mut f = Fake {
            steps,
            calls: Vec::new(),
        };
        let r = scan_zero(&mut f, chunks);
        assert!(f.steps.is_empty(), "unconsumed steps");
        (r, f.calls)
    }

    #[test]
    fn production_coverage() {
        assert_eq!(CHUNKS, 2048);
        assert_eq!(CHUNKS as u64 * CHUNK as u64, SIZE);
    }

    #[test]
    fn scan_ok_requests_aligned_exact() {
        let (r, calls) = run(
            vec![Step::Count(CHUNK), Step::Count(CHUNK), Step::Count(0)],
            2,
        );
        assert!(r.is_ok());
        assert_eq!(calls, vec![(0, CHUNK); 3]);
    }

    #[test]
    fn scan_nonzero_bytes_fail() {
        for at in [0, 1, ALIGN - 1, ALIGN, CHUNK - 1] {
            let (r, calls) = run(vec![Step::Count(CHUNK), Step::Poke(CHUNK, at, 1)], 2);
            assert!(r.is_err(), "{at}");
            assert_eq!(calls.len(), 2);
        }
        let (r, _) = run(vec![Step::Poke(CHUNK, 0, 0x80)], 2);
        assert!(r.is_err());
    }

    const BLANK: &str = "device is not blank";

    #[test]
    fn scan_every_bit_refuses_at_edges() {
        // Every bit at first byte and last byte of the last (second) chunk.
        for bit in 0..8 {
            let v = 1u8 << bit;
            for at in [0, CHUNK - 1] {
                let (r, calls) = run(vec![Step::Count(CHUNK), Step::Poke(CHUNK, at, v)], 2);
                assert_eq!(r, Err(BLANK.into()), "bit {bit} at {at}");
                assert_eq!(calls, vec![(0, CHUNK); 2]);
            }
            let (r, calls) = run(vec![Step::Poke(CHUNK, CHUNK - 1, v)], 1);
            assert_eq!(r, Err(BLANK.into()), "tail bit {bit}");
            assert_eq!(calls.len(), 1);
        }
    }

    #[test]
    fn scan_vector_alignment_boundaries_refuse() {
        let mut pos = vec![CHUNK / 2, CHUNK - ALIGN, CHUNK - ALIGN - 1];
        for b in [8, 16, 32, 64, ALIGN] {
            pos.extend([b - 1, b, b + 1, CHUNK - b, CHUNK - b - 1]);
        }
        for at in pos {
            for v in [0x01u8, 0x80] {
                let (r, calls) = run(vec![Step::Poke(CHUNK, at, v)], 1);
                assert_eq!(r, Err(BLANK.into()), "{at} {v}");
                assert_eq!(calls.len(), 1);
            }
        }
        // Second chunk, after a clean first chunk, at a vector boundary.
        let (r, calls) = run(vec![Step::Count(CHUNK), Step::Poke(CHUNK, 64, 0x40)], 3);
        assert_eq!(r, Err(BLANK.into()));
        assert_eq!(calls.len(), 2);
    }

    #[test]
    fn scan_odd_short_counts_fail() {
        for n in [1, 3, 63, 65, ALIGN - 1, ALIGN + 1, CHUNK - 1] {
            let (r, calls) = run(vec![Step::Count(n)], 2);
            assert_eq!(r, Err("whole-disk read failed".into()), "{n}");
            assert_eq!(calls.len(), 1);
            let (r, calls) = run(vec![Step::Count(CHUNK), Step::Count(n)], 2);
            assert_eq!(r, Err("whole-disk read failed".into()), "second {n}");
            assert_eq!(calls.len(), 2);
            let (r, calls) = run(vec![Step::Count(CHUNK), Step::Count(n)], 1);
            assert_eq!(r, Err("whole-disk read failed".into()), "suffix {n}");
            assert_eq!(calls.len(), 2);
        }
    }

    #[test]
    fn scan_short_overrun_and_errors_fail() {
        // Short read midstream, even if more data would follow.
        let (r, calls) = run(vec![Step::Count(CHUNK - ALIGN)], 2);
        assert!(r.is_err());
        assert_eq!(calls.len(), 1);
        let (r, _) = run(vec![Step::Count(CHUNK), Step::Count(1)], 2);
        assert!(r.is_err());
        let (r, _) = run(vec![Step::Count(0)], 2);
        assert!(r.is_err());
        let (r, _) = run(vec![Step::Count(CHUNK + 1)], 2);
        assert!(r.is_err());
        for k in [
            io::ErrorKind::Interrupted,
            io::ErrorKind::InvalidInput,
            io::ErrorKind::Other,
        ] {
            let (r, calls) = run(vec![Step::Fail(k)], 2);
            assert_eq!(r, Err("whole-disk read failed".into()));
            assert_eq!(calls.len(), 1);
        }
    }

    #[test]
    fn scan_eof_failures() {
        // Trailing data, any size, after the exact count.
        for n in [1, ALIGN, CHUNK] {
            let (r, calls) = run(vec![Step::Count(CHUNK), Step::Count(n)], 1);
            assert!(r.is_err(), "{n}");
            assert_eq!(calls, vec![(0, CHUNK); 2]);
        }
        let (r, _) = run(
            vec![Step::Count(CHUNK), Step::Fail(io::ErrorKind::Interrupted)],
            1,
        );
        assert!(r.is_err());
        let (r, _) = run(
            vec![Step::Count(CHUNK), Step::Fail(io::ErrorKind::Other)],
            1,
        );
        assert!(r.is_err());
    }
}
