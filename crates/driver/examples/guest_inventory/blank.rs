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

#[cfg(target_arch = "x86_64")]
fn open(path: &str) -> Result<File, String> {
    use std::fs::OpenOptions;
    use std::os::unix::fs::OpenOptionsExt;
    // O_NOFOLLOW | O_EXCL on Linux x86_64.
    OpenOptions::new()
        .read(true)
        .custom_flags(0x20000 | 0x80)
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
    initialize::check_zero(&file, SIZE)?;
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
    fn whole_disk_reuses_zero_check() {
        assert!(initialize::check_zero(&[0u8; 4][..], 4).is_ok());
        assert!(initialize::check_zero(&[0, 0, 0, 1u8][..], 4).is_err());
        assert!(initialize::check_zero(&[0u8; 3][..], 4).is_err());
        assert!(initialize::check_zero(&[0u8; 5][..], 4).is_err());
    }
}
