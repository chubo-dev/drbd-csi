//! Lab-only: one guarded diskless Secondary lifecycle in a disposable
//! DRBD 9.3.4 guest. `drbd_diskless HOST` runs, exactly once per guest:
//! new resource (7) -> new minor 100 (5) -> new peer 1 (44, protocol C, two
//! primaries disabled) -> delete peer (46) -> delete minor (6) -> delete
//! resource (8) for resource `HOST`, volume 0. Single writer, dedicated
//! guest only. No path, connect, disk attach, role or backing operations.
//! The peer stays StandAlone; replication and quorum are not exercised.
//! Not a production dispatch path.
//!
//! New resource sets the lab0.res resource options: on-no-data io-error,
//! auto-promote no, node-id 0, quorum majority, on-no-quorum io-error and
//! quorum-minimum-redundancy 1. Every resource-bearing stage requires the
//! dump to read back exactly that policy (`lab_policy`); drift stops before
//! the next effect with no cleanup. The readback does not prove quorum
//! behavior and authorizes nothing outside this lab.
//!
//! Before every effect the guest identity, the 9.3.4 controller profile and
//! a full state dump are checked against the exact expected shape. The
//! once-marker `/root/drbd-diskless-once` is created exclusively (mode 0600,
//! no symlink following, file and `/root` synced) before the first effect,
//! held open for the whole run and never removed. Immediately before every
//! send and before accepting every post-state, guest identity and the held
//! marker are rechecked: the path must name the held inode (same dev/ino,
//! not a symlink), an empty regular file, one link, uid 0, mode 0600.
//! Missing, replaced (even by identical bytes), linked or widened markers
//! stop before the next effect with the guard's original error and no
//! cleanup. An uncertain exchange rechecks identity then marker, takes at
//! most one read-only recovery snapshot, rechecks both again and stops; any
//! guard failure reports the snapshot `unavailable` with the original error
//! kind. No adoption, retries or cleanup. These are lab single-writer point
//! checks, not fencing or authorization.
//! Raw frames are never printed.

#[cfg(target_os = "linux")]
#[path = "drbd_diskless/plan.rs"]
mod plan;

#[cfg(target_os = "linux")]
#[path = "drbd_diskless/live.rs"]
mod live;

/// #12 lost final `DelResource` acknowledgement evidence; test-only, ignored.
#[cfg(all(test, target_os = "linux"))]
#[path = "drbd_diskless/loss.rs"]
mod loss;

#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [host] = args.as_slice() else {
        eprintln!("drbd_diskless: usage: drbd_diskless HOST");
        return std::process::ExitCode::FAILURE;
    };
    match plan::run(&mut live::Live, host) {
        Ok(()) => {
            println!("Diskless lifecycle completed");
            std::process::ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("drbd_diskless: stopped: {e}");
            std::process::ExitCode::FAILURE
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn main() -> std::process::ExitCode {
    eprintln!("drbd_diskless: Linux only");
    std::process::ExitCode::FAILURE
}
