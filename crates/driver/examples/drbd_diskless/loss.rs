//! Lab-only recovery evidence for #12: loss of the final native
//! `DelResource` acknowledgement on a fresh, isolated diskless guest,
//! driven through the real `plan::run`.
//!
//! This is injected application reply loss after a real, validated kernel
//! acknowledgement, not actual packet loss. Every command, including
//! `DelResource`, really reaches the kernel; only the caller's view of the
//! final success is replaced with `TimedOut`, so `plan::run` takes its one
//! read-only recovery snapshot and stops. `plan::run` checks guest identity
//! and the held once-marker before and after that snapshot, so it is only
//! attributed to the same guest and marker; a guard failure would report
//! `unavailable` and fail this test's verdict.
//!
//! Invocation (inside the disposable guest only, as root, never on a shared
//! or production host):
//!
//! ```text
//! DRBD_CSI_DISPOSABLE_HOST=csiNNN cargo test --example drbd_diskless \
//!     loss::tests::lost_final_del_resource_ack -- --ignored --exact
//! ```
//!
//! Without `DRBD_CSI_DISPOSABLE_HOST` the test refuses before any guest
//! observation or effect. It additionally requires a valid `HOST`, uid 0,
//! the exact fresh fixture data disk `vdb` of 4194304 sectors, an absent
//! once-marker, and then all ordinary `Live` guards via `plan::run`.
//!
//! Isolation and teardown: one fresh guest per run, single writer, no
//! concurrent fixtures on the same guest. The lifecycle consumes the
//! once-marker `/root/drbd-diskless-once`, which is never removed; a second
//! run on the same guest is refused. The test performs no cleanup commands
//! on any failure: discard the guest instead. No disk, backing, role,
//! connect or CLI operations. No guest disk data is read or copied and no
//! netlink frames are printed.

use super::live::{self, Live};
use super::plan::{self, Cmd, Guest, SEQUENCE};
use drbd_csi::genl::Drbd934State;
use std::io::{self, ErrorKind};

/// Same path as the once-marker in `live.rs` (private there).
const MARKER: &str = "/root/drbd-diskless-once";

/// Delegates to `Live`, but enforces `SEQUENCE` order and once-only dispatch
/// itself, and suppresses the validated final `DelResource` success.
#[derive(Default)]
struct Lossy {
    host: String,
    dispatches: usize,
    suppressed: usize,
    recovers: usize,
    /// `Some(true)` when a recovery succeeded and equalled `expected(6)`.
    recovered_empty: Option<bool>,
}

impl Guest for Lossy {
    fn identity(&mut self, host: &str) -> io::Result<()> {
        Live.identity(host)
    }
    fn profile(&mut self) -> io::Result<()> {
        Live.profile()
    }
    fn state(&mut self) -> io::Result<Drbd934State> {
        Live.state()
    }
    fn minor_absent(&mut self) -> io::Result<()> {
        Live.minor_absent()
    }
    type Claim = <Live as Guest>::Claim;
    fn claim(&mut self) -> io::Result<Self::Claim> {
        Live.claim()
    }
    fn check_claim(&mut self, claim: &Self::Claim) -> io::Result<()> {
        Live.check_claim(claim)
    }
    fn send(&mut self, cmd: Cmd, host: &str) -> io::Result<()> {
        // Order and once-only are enforced here, before any delegation,
        // even if the caller regresses.
        if host != self.host || SEQUENCE.get(self.dispatches) != Some(&cmd) {
            return Err(io::Error::new(
                ErrorKind::PermissionDenied,
                "out-of-sequence or repeated dispatch refused",
            ));
        }
        self.dispatches += 1;
        if cmd != Cmd::DelResource {
            return Live.send(cmd, host);
        }
        // Real exchange; the kernel reply is validated before anything is
        // suppressed. A timeout or failure here propagates unchanged.
        live::exchange_with(
            |family, port| plan::request(cmd, family, port, host),
            |data, sent, family| plan::check_reply(cmd, data, sent, family),
        )?;
        self.suppressed += 1;
        Err(io::Error::new(
            ErrorKind::TimedOut,
            "validated acknowledgement suppressed",
        ))
    }
    fn recover(&mut self) -> io::Result<Drbd934State> {
        self.recovers += 1;
        let r = Live.recover();
        self.recovered_empty = Some(matches!(&r, Ok(s) if *s == plan::expected(6, &self.host)));
        r
    }
}

/// Everything the verdict depends on.
#[derive(Clone, Debug)]
struct Evidence {
    /// `None` when the lifecycle reported success.
    error_kind: Option<ErrorKind>,
    next_snapshot_text: bool,
    dispatches: usize,
    suppressed: usize,
    recovers: usize,
    recovered_empty: Option<bool>,
    fresh_dump_empty: bool,
    minor_absent: bool,
    marker_regular_single_link: bool,
}

/// Pure verdict over all counters and outcomes.
fn verdict(e: &Evidence) -> Result<(), &'static str> {
    match e.error_kind {
        None => return Err("lifecycle reported success"),
        Some(ErrorKind::TimedOut) => {}
        Some(_) => return Err("terminal error is not TimedOut"),
    }
    if !e.next_snapshot_text {
        return Err("terminal error does not report matches next snapshot");
    }
    if e.dispatches != SEQUENCE.len() {
        return Err("dispatch count is not six");
    }
    if e.suppressed != 1 {
        return Err("not exactly one validated suppression");
    }
    if e.recovers != 1 {
        return Err("not exactly one recovery");
    }
    if e.recovered_empty != Some(true) {
        return Err("recovery failed or was not empty");
    }
    if !e.fresh_dump_empty {
        return Err("independent dump is not empty");
    }
    if !e.minor_absent {
        return Err("minor 100 present");
    }
    if !e.marker_regular_single_link {
        return Err("once-marker missing or not a regular single-link file");
    }
    Ok(())
}

fn marker_regular_single_link() -> bool {
    use std::os::unix::fs::MetadataExt;
    std::fs::symlink_metadata(MARKER).is_ok_and(|m| m.file_type().is_file() && m.nlink() == 1)
}

fn trimmed(path: &str) -> Result<String, String> {
    std::fs::read_to_string(path)
        .map(|s| s.trim_end_matches('\n').to_owned())
        .map_err(|_| format!("cannot read {path}"))
}

/// Read-only opt-in and fixture guards. Returns the host.
fn guards() -> Result<String, String> {
    let host = std::env::var("DRBD_CSI_DISPOSABLE_HOST")
        .map_err(|_| "DRBD_CSI_DISPOSABLE_HOST not set; refusing".to_owned())?;
    if !plan::valid_host(&host) {
        return Err("DRBD_CSI_DISPOSABLE_HOST is not a valid HOST".into());
    }
    let uid = trimmed("/proc/self/status")?
        .lines()
        .find_map(|l| l.strip_prefix("Uid:").map(str::to_owned))
        .ok_or("no uid")?;
    if !uid.split_whitespace().eq(["0"; 4]) {
        return Err("not root".into());
    }
    if trimmed("/sys/block/vdb/size")? != "4194304" {
        return Err("vdb is not the fresh fixture size".into());
    }
    match std::fs::symlink_metadata(MARKER) {
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        _ => return Err("once-marker already present; guest is not fresh".into()),
    }
    Ok(host)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "disposable DRBD guest only; requires DRBD_CSI_DISPOSABLE_HOST"]
    fn lost_final_del_resource_ack() {
        let host = guards().unwrap_or_else(|e| panic!("refused before any effect: {e}"));
        let mut g = Lossy {
            host: host.clone(),
            ..Lossy::default()
        };
        let result = plan::run(&mut g, &host);
        // A preflight refusal must not trigger a new family lookup.
        // Even a read-only lookup can cause a module to load.
        assert_eq!(g.suppressed, 1, "no validated final acknowledgement");
        let mut live = Live;
        live.identity(&host).expect("fixture identity changed");
        let evidence = Evidence {
            error_kind: result.as_ref().err().map(io::Error::kind),
            next_snapshot_text: result
                .as_ref()
                .err()
                .is_some_and(|e| e.to_string().contains("matches next snapshot")),
            dispatches: g.dispatches,
            suppressed: g.suppressed,
            recovers: g.recovers,
            recovered_empty: g.recovered_empty,
            fresh_dump_empty: live.state().is_ok_and(|s| s == plan::expected(6, &host)),
            minor_absent: live.minor_absent().is_ok(),
            marker_regular_single_link: marker_regular_single_link(),
        };
        // No retry and no cleanup on failure; the guest is discarded.
        if let Err(why) = verdict(&evidence) {
            panic!("{why}: {evidence:?}");
        }
    }

    fn good() -> Evidence {
        Evidence {
            error_kind: Some(ErrorKind::TimedOut),
            next_snapshot_text: true,
            dispatches: 6,
            suppressed: 1,
            recovers: 1,
            recovered_empty: Some(true),
            fresh_dump_empty: true,
            minor_absent: true,
            marker_regular_single_link: true,
        }
    }

    #[test]
    fn verdict_accepts_only_complete_evidence() {
        verdict(&good()).unwrap();
        let cases: [fn(&mut Evidence); 17] = [
            |e| e.error_kind = None,
            |e| e.error_kind = Some(ErrorKind::WouldBlock),
            |e| e.error_kind = Some(ErrorKind::InvalidData),
            |e| e.next_snapshot_text = false,
            |e| e.dispatches = 5,
            |e| e.dispatches = 7,
            |e| e.suppressed = 0,
            |e| e.suppressed = 2,
            |e| e.recovers = 0,
            |e| e.recovers = 2,
            |e| e.recovered_empty = None,
            |e| e.recovered_empty = Some(false),
            |e| e.fresh_dump_empty = false,
            |e| e.minor_absent = false,
            |e| e.marker_regular_single_link = false,
            // A timeout before validation: nothing suppressed.
            |e| {
                e.suppressed = 0;
                e.next_snapshot_text = false;
            },
            // Failed recovery.
            |e| {
                e.recovered_empty = None;
                e.next_snapshot_text = false;
            },
        ];
        for (i, m) in cases.into_iter().enumerate() {
            let mut e = good();
            m(&mut e);
            assert!(verdict(&e).is_err(), "case {i}");
        }
    }
}
