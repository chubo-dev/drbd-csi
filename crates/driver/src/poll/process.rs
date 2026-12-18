//! Unix process runner for the fixed `lvs` pool poll and VG inventory.
//!
//! [`LvsRunner`] accepts only the poller's exact invocation with a
//! validated `vg/lv` target, or the fixed read-only inventory report from
//! [`super::inventory`] for a validated bare VG name. It runs the absolute [`LVS`] path
//! without a shell, with a cleared environment, `LC_ALL=C` and a fixed private
//! [`LVM_SYSTEM_DIR`], working directory `/`, null stdin and null stderr.
//! Output is never logged.
//!
//! The host must provide a trusted [`LVS`], libraries and `/run`, and keep
//! configuration stable throughout each poll. The runner checks ownership,
//! file types and permissions below `/run` before starting. The host must
//! provision a root-owned [`LVM_SYSTEM_DIR`] (0700) with an `lvm.conf` restricting
//! scans to the intended PVs and isolating writable state. Verify these
//! settings, locking, runtime paths and report format in a disposable guest
//! before enabling polling. This adapter does not validate config contents.
//!
//! Only the direct child is killed and reaped. Require a non-forking tool.
//! A descendant holding stdout open prevents success but can outlive the poll.
//! Synchronous OS operations including spawn and wait after kill can exceed
//! the deadline, e.g. during uninterruptible I/O. Late results are refused.

use std::fs::symlink_metadata;
use std::io::{ErrorKind, Read};
use std::os::fd::OwnedFd;
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant};

use super::inventory::{self, InventoryRunner};
use super::{ENV, ReportBuf, RunError, Runner, argv};
use crate::lvs::inventory::MAX_INVENTORY_BYTES;
use crate::lvs::{valid_lv_name, valid_name};
use crate::pool::Millis;

/// Trusted absolute path of the `lvs` binary.
pub const LVS: &str = "/usr/sbin/lvs";

/// Private, preprovisioned LVM configuration directory.
pub const LVM_SYSTEM_DIR: &str = "/run/drbd-csi/lvm";

/// Poll interval while waiting for output or exit.
const TICK: Duration = Duration::from_millis(2);

/// Runner restricted to the fixed `lvs` pool and VG inventory reports.
#[derive(Clone, Copy, Debug, Default)]
pub struct LvsRunner;

impl Runner for LvsRunner {
    fn run(
        &mut self,
        argv: &[&str],
        env: &[(&str, &str)],
        stdout: &mut ReportBuf,
        timeout: Millis,
    ) -> Result<usize, RunError> {
        let deadline = deadline(timeout)?;
        let args = checked(argv, env).ok_or(RunError::Spawn)?;
        if !private_config(Path::new(LVM_SYSTEM_DIR), 0) {
            return Err(RunError::Spawn);
        }
        exec(Path::new(LVS), args, stdout, deadline)
    }
}

impl InventoryRunner for LvsRunner {
    /// Accept only the fixed full-visible inventory for a bare valid VG name
    /// and a buffer of exactly `MAX_INVENTORY_BYTES + 1` bytes.
    fn run(
        &mut self,
        argv: &[&str],
        env: &[(&str, &str)],
        stdout: &mut [u8],
        timeout: Millis,
    ) -> Result<usize, RunError> {
        if timeout == 0 || stdout.len() != MAX_INVENTORY_BYTES + 1 {
            return Err(RunError::Spawn);
        }
        let deadline = deadline(timeout)?;
        let args = checked_inventory(argv, env).ok_or(RunError::Spawn)?;
        if !private_config(Path::new(LVM_SYSTEM_DIR), 0) {
            return Err(RunError::Spawn);
        }
        exec(Path::new(LVS), args, stdout, deadline)
    }
}

/// Return the arguments after the program name if the invocation is exactly
/// the fixed inventory report for a valid bare VG name.
fn checked_inventory<'a, 'b>(given: &'b [&'a str], env: &[(&str, &str)]) -> Option<&'b [&'a str]> {
    let vg = *given.last()?;
    (vg.len() <= 127 && valid_name(vg) && given == inventory::argv(vg) && env == ENV)
        .then(|| &given[1..])
}

// Check each component below the trusted runtime root. Reject symlinks,
// writable ancestors and missing or empty configuration before spawning.
fn private_config(dir: &Path, owner: u32) -> bool {
    let Some(parent) = dir.parent() else {
        return false;
    };
    let trusted = |m: &std::fs::Metadata| m.uid() == owner && m.mode() & 0o022 == 0;
    symlink_metadata(parent).is_ok_and(|m| m.is_dir() && trusted(&m))
        && symlink_metadata(dir).is_ok_and(|m| m.is_dir() && trusted(&m) && m.mode() & 0o077 == 0)
        && symlink_metadata(dir.join("lvm.conf"))
            .is_ok_and(|m| m.is_file() && trusted(&m) && m.len() > 0 && m.mode() & 0o400 != 0)
}

fn deadline(timeout: Millis) -> Result<Instant, RunError> {
    Instant::now()
        .checked_add(Duration::from_millis(timeout))
        .ok_or(RunError::Spawn)
}

/// Return the arguments after the program name if the invocation is exactly
/// the fixed pool report for a valid `vg/lv` target.
fn checked<'a, 'b>(given: &'b [&'a str], env: &[(&str, &str)]) -> Option<&'b [&'a str]> {
    let target = *given.last()?;
    if target.len() > 2 * 127 + 1 || given != argv(target) || env != ENV {
        return None;
    }
    let (vg, lv) = target.split_once('/')?;
    (valid_name(vg) && valid_lv_name(lv)).then(|| &given[1..])
}

/// Run `program` with `args` under the fixed environment. One monotonic
/// deadline covers spawn, collection and exit. On any failure the direct
/// child is killed and reaped.
fn exec(
    program: &Path,
    args: &[&str],
    out: &mut [u8],
    deadline: Instant,
) -> Result<usize, RunError> {
    let (mut reader, writer) = UnixStream::pair().map_err(|_| RunError::Spawn)?;
    reader.set_nonblocking(true).map_err(|_| RunError::Spawn)?;
    let mut cmd = Command::new(program);
    cmd.args(args)
        .env_clear()
        .envs(ENV)
        .env("LVM_SYSTEM_DIR", LVM_SYSTEM_DIR)
        .current_dir("/")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .stdout(Stdio::from(OwnedFd::from(writer)));
    if Instant::now() >= deadline {
        return Err(RunError::Timeout);
    }
    let spawned = cmd.spawn();
    // Close the parent's copy of the write end so EOF is observable.
    drop(cmd);
    let mut child = spawned.map_err(|_| RunError::Spawn)?;
    let result = collect(&mut child, &mut reader, out, deadline);
    if result.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    result
}

fn collect(
    child: &mut Child,
    reader: &mut UnixStream,
    out: &mut [u8],
    deadline: Instant,
) -> Result<usize, RunError> {
    let mut len = 0;
    let mut eof = false;
    let mut status = None;
    loop {
        while !eof {
            if Instant::now() >= deadline {
                return Err(RunError::Timeout);
            }
            // Both reports reserve one extra byte to detect overflow.
            let Some(rest) = out.get_mut(len..).filter(|r| !r.is_empty()) else {
                return Err(RunError::Incomplete);
            };
            match reader.read(rest) {
                Ok(0) => eof = true,
                Ok(n) => len += n,
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(_) => return Err(RunError::Incomplete),
            }
        }
        if status.is_none() {
            status = child.try_wait().map_err(|_| RunError::Incomplete)?;
        }
        let now = Instant::now();
        if now >= deadline {
            return Err(RunError::Timeout);
        }
        match status {
            Some(s) if !s.success() => return Err(RunError::NonZero),
            Some(_) if eof => return Ok(len),
            _ => {}
        }
        sleep(TICK.min(deadline - now));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lvs::MAX_REPORT_BYTES;

    fn buf() -> Box<ReportBuf> {
        Box::new([0; MAX_REPORT_BYTES + 1])
    }

    fn run(program: &str, args: &[&str], timeout: Millis) -> (Result<usize, RunError>, Vec<u8>) {
        let mut b = buf();
        let r = deadline(timeout).and_then(|end| exec(Path::new(program), args, &mut b[..], end));
        let n = r.unwrap_or(0);
        (r, b[..n].to_vec())
    }

    #[test]
    fn eof_and_exit() {
        assert_eq!(
            run("/usr/bin/printf", &["hello"], 5_000),
            (Ok(5), b"hello".to_vec())
        );
        assert_eq!(run("/usr/bin/printf", &[""], 5_000), (Ok(0), vec![]));
    }

    #[test]
    fn config_must_be_private_and_present() {
        use std::fs::{self, DirBuilder};
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt, symlink};

        let root = std::env::temp_dir().join(format!("drbd-csi-config-{}", std::process::id()));
        DirBuilder::new().mode(0o700).create(&root).unwrap();
        let owner = symlink_metadata(&root).unwrap().uid();
        let dir = root.join("lvm");
        let file = dir.join("lvm.conf");
        assert!(!private_config(&dir, owner));
        DirBuilder::new().mode(0o700).create(&dir).unwrap();
        assert!(!private_config(&dir, owner));
        fs::write(&file, []).unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(!private_config(&dir, owner));
        fs::write(&file, b"fixture").unwrap();
        assert!(private_config(&dir, owner));
        assert!(!private_config(&dir, owner ^ 1));
        fs::set_permissions(&file, fs::Permissions::from_mode(0o620)).unwrap();
        assert!(!private_config(&dir, owner));
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
        symlink(&dir, root.join("alias")).unwrap();
        assert!(!private_config(&root.join("alias"), owner));
        fs::rename(&file, dir.join("real")).unwrap();
        symlink("real", &file).unwrap();
        assert!(!private_config(&dir, owner));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn completed_child_after_deadline_is_refused() {
        let (mut reader, writer) = UnixStream::pair().unwrap();
        reader.set_nonblocking(true).unwrap();
        let mut child = Command::new("/usr/bin/printf")
            .arg("ok")
            .env_clear()
            .stdout(Stdio::from(OwnedFd::from(writer)))
            .spawn()
            .unwrap();
        let expired = Instant::now();
        assert!(child.wait().unwrap().success());
        assert_eq!(
            collect(&mut child, &mut reader, &mut buf()[..], expired),
            Err(RunError::Timeout)
        );
    }

    #[test]
    fn exact_report_limit_is_accepted() {
        let data = "x".repeat(MAX_REPORT_BYTES);
        assert_eq!(
            run("/usr/bin/printf", &["%s", &data], 5_000).0,
            Ok(MAX_REPORT_BYTES)
        );
        let oversized = format!("{data}x");
        assert_eq!(
            run("/usr/bin/printf", &["%s", &oversized], 5_000).0,
            Err(RunError::Incomplete)
        );
    }

    #[test]
    fn environment_is_cleared() {
        let (r, out) = run("/usr/bin/env", &[], 5_000);
        assert!(r.is_ok());
        // Avoid dumping inherited values if the isolation regresses.
        assert!(out == b"LC_ALL=C\nLVM_SYSTEM_DIR=/run/drbd-csi/lvm\n");
    }

    #[test]
    fn overflow_is_killed() {
        let start = Instant::now();
        assert_eq!(run("/usr/bin/yes", &[], 5_000).0, Err(RunError::Incomplete));
        assert!(start.elapsed() < Duration::from_secs(4));
    }

    #[test]
    fn timeout_is_killed() {
        let start = Instant::now();
        assert_eq!(run("/bin/sleep", &["10"], 100).0, Err(RunError::Timeout));
        assert!(start.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn nonzero_and_spawn_failures() {
        assert_eq!(run("/usr/bin/false", &[], 5_000).0, Err(RunError::NonZero));
        assert_eq!(
            run("/nonexistent/drbd-csi", &[], 5_000).0,
            Err(RunError::Spawn)
        );
        assert_eq!(
            run("/nonexistent/drbd-csi", &[], 0).0,
            Err(RunError::Timeout)
        );
    }

    #[test]
    fn only_fixed_invocation_accepted() {
        let good = argv("vg0/pool");
        assert_eq!(checked(&good, &ENV), Some(&good[1..]));
        let mut cases: Vec<Vec<&str>> = Vec::new();
        for target in [
            "vg0",
            "vg0/pool/x",
            "-vg/pool",
            "vg0/pool_tmeta",
            "vg0/",
            "/pool",
            "vg 0/pool",
        ] {
            cases.push(argv(target).to_vec());
        }
        let mut extra = good.to_vec();
        extra.push("--config");
        cases.push(extra);
        let mut opt = good.to_vec();
        opt[2] = "--config=x";
        cases.push(opt);
        cases.push(good[..8].to_vec());
        cases.push(vec![]);
        for c in &cases {
            assert_eq!(checked(c, &ENV), None, "{c:?}");
        }
        assert_eq!(checked(&good, &[]), None);
        assert_eq!(
            checked(&good, &[("LC_ALL", "C"), ("LVM_SYSTEM_DIR", "/tmp")]),
            None
        );
        assert_eq!(checked(&good, &[("LANG", "C")]), None);
        // Rejected before spawn: never reaches the real binary.
        let mut b = buf();
        assert_eq!(
            Runner::run(&mut LvsRunner, &argv("vg0/pool_tdata"), &ENV, &mut b, 100),
            Err(RunError::Spawn)
        );
        assert_eq!(
            Runner::run(&mut LvsRunner, &good, &[], &mut b, 100),
            Err(RunError::Spawn)
        );
    }

    #[test]
    fn only_fixed_inventory_accepted() {
        let good = inventory::argv("vg0");
        assert_eq!(good[1], "--config");
        assert_eq!(good[2], "report/list_item_separator=\",\"");
        assert!(!good.contains(&"-a") && !good.iter().any(|a| a.starts_with("--select")));
        assert_eq!(checked_inventory(&good, &ENV), Some(&good[1..]));
        let long = "v".repeat(128);
        let mut cases: Vec<Vec<&str>> = Vec::new();
        for vg in ["vg0/pool", "-vg", "", "vg 0", "vg0;x", long.as_str()] {
            cases.push(inventory::argv(vg).to_vec());
        }
        let mut extra = good.to_vec();
        extra.insert(1, "-a");
        cases.push(extra);
        let mut opt = good.to_vec();
        opt[2] = "report/list_item_separator=,";
        cases.push(opt);
        cases.push(good[..10].to_vec());
        cases.push(argv("vg0/pool").to_vec());
        cases.push(vec![]);
        for c in &cases {
            assert_eq!(checked_inventory(c, &ENV), None, "{c:?}");
        }
        assert_eq!(checked_inventory(&good, &[]), None);
        assert_eq!(checked_inventory(&good, &[("LANG", "C")]), None);
        // Rejected before spawn: never reaches the real binary.
        let mut b = vec![0; MAX_INVENTORY_BYTES + 1];
        fn run(a: &[&str], e: &[(&str, &str)], b: &mut [u8], t: Millis) -> Result<usize, RunError> {
            InventoryRunner::run(&mut LvsRunner, a, e, b, t)
        }
        assert_eq!(
            run(&inventory::argv("vg0/x"), &ENV, &mut b, 100),
            Err(RunError::Spawn)
        );
        assert_eq!(run(&good, &[], &mut b, 100), Err(RunError::Spawn));
        assert_eq!(run(&good, &ENV, &mut b, 0), Err(RunError::Spawn));
        assert_eq!(
            run(&good, &ENV, &mut b[..MAX_INVENTORY_BYTES], 100),
            Err(RunError::Spawn)
        );
    }
}
