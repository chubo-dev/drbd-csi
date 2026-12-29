//! The guarded native Attach and Detach continuation of `init-attach`.
//! Lab use only, in one dedicated disposable single-writer QEMU guest.
//! Reached only from `initialize::init_attach` on the same stack, after a
//! successful `drbdmeta` dispatch and readback, under the original context
//! and outer reservation. Never resumed from a file, marker or later run.
//!
//! Sequence for resource `HOST`, minor 100, volume 0: NewResource,
//! NewMinor, Attach (`/dev/csilab/trial`, flex-internal), NewPeer (peer 1,
//! `probepeer1`, protocol C, two primaries off), NewPath (one fixed
//! loopback pair 127.0.0.1:7788 -> 127.0.0.2:7788), Connect, Disconnect,
//! DelPath, DelPeer, Detach, DelMinor, DelResource. The one native Connect
//! targets the fixed absent loopback peer and must reach exactly
//! Connecting; the ordinary Disconnect must return it to StandAlone before
//! the path is removed. The peer keeps unknown role and disk, replication
//! Off and no quorum throughout; the path must be absent again before
//! DelPeer. Before Connect both loopback addresses must be bindable on port
//! 7788 at the same time (listeners are dropped at once, nothing accepted);
//! this proves nothing about later binds, so the guest must be dedicated,
//! with no other service on those ports and no concurrent changes. After
//! Connect, and after Disconnect, a bounded fresh observation loop (at most
//! 20 full samples 50 ms apart) tolerates only the otherwise exact
//! Unconnected, respectively Disconnecting, transient; every preflight is
//! exact. Connect may dirty the bitmap even when it fails. No force,
//! discard, tentative or recovery sends are made, and no replication or
//! promotion is attempted. Every phase has a fresh preflight and postcheck: guest boot,
//! persisted intent, binding, plan and attempt, no delete attempt, only the
//! utility files under `/var/lib/drbd`, helper disabled, the 9.3.4 profile
//! and the exact state. Closed-LV evidence under the outer reservation is
//! required before the first send, before Attach (with readback and a
//! capacity recheck), after Detach and at the end. Before NewPeer, NewPath,
//! Connect, Disconnect, DelPath, DelPeer and Detach the attached LV must be
//! held only by `drbd100`. Any uncertain reply or
//! unexpected observation stops with no further effect, retry, recovery
//! dispatch or cleanup. Errors carry no frames or dump contents.

#[allow(dead_code)]
#[path = "../drbd_diskless/plan.rs"]
mod plan;

#[path = "../drbd_diskless/live.rs"]
mod live;

#[path = "attach/wire.rs"]
mod wire;

#[path = "attach/join.rs"]
mod join;

#[path = "attach/uncertain.rs"]
mod uncertain;

#[path = "attach/timing.rs"]
mod timing;

/// Test-only lost-ACK observer; see `attach/loss.rs`.
#[cfg(test)]
#[path = "attach/loss.rs"]
pub mod loss;

use drbd_csi::genl::{BackingEvidence, ConnectionState, DiskState, Drbd934State};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Step {
    Admin(plan::Cmd),
    Disk(wire::DiskCmd),
}

const SEQUENCE: [Step; 12] = [
    Step::Admin(plan::Cmd::NewResource),
    Step::Admin(plan::Cmd::NewMinor),
    Step::Disk(wire::DiskCmd::Attach),
    Step::Admin(plan::Cmd::NewPeer),
    Step::Admin(plan::Cmd::NewPath),
    Step::Admin(plan::Cmd::Connect),
    Step::Admin(plan::Cmd::Disconnect),
    Step::Admin(plan::Cmd::DelPath),
    Step::Admin(plan::Cmd::DelPeer),
    Step::Disk(wire::DiskCmd::Detach),
    Step::Admin(plan::Cmd::DelMinor),
    Step::Admin(plan::Cmd::DelResource),
];

/// `plan::expected` stage for each of our `done` counts.
const PLAN_STAGE: [usize; 13] = [0, 1, 2, 2, 3, 3, 3, 3, 3, 2, 4, 5, 6];

/// Index in `SEQUENCE` of Connect; the port check precedes only this send.
const CONNECT: usize = 5;

/// Bounded post-send observation: samples and the pause between them.
const MAX_SAMPLES: usize = 20;
const SAMPLE_GAP: std::time::Duration = std::time::Duration::from_millis(50);

/// Exact state after `done` steps: the diskless shape, including the single
/// StandAlone peer after NewPeer, except that while attached (done 3..=9)
/// the device is Inconsistent on the trial flex-internal backing, while the
/// loopback path is configured (done 5..=7) the peer carries the loopback
/// profile instead of the pathless one, and after Connect (done 6) the peer
/// is Connecting.
fn expected(done: usize, host: &str) -> Drbd934State {
    let mut s = plan::expected(PLAN_STAGE[done], host);
    if (3..=9).contains(&done) {
        for d in &mut s.devices {
            d.disk = DiskState::Inconsistent;
            d.backing = BackingEvidence::TrialFlexInternal;
        }
    }
    if (5..=7).contains(&done) {
        for c in &mut s.connections {
            c.standalone_profile = false;
            c.loopback_profile = true;
        }
    }
    if done == 6 {
        for c in &mut s.connections {
            c.state = ConnectionState::Connecting;
        }
    }
    s
}

/// The only tolerated post-send transient: the exact state for `done` with
/// the peer Unconnected after Connect or Disconnecting after Disconnect.
fn transient(done: usize, host: &str) -> Option<Drbd934State> {
    let state = match done {
        6 => ConnectionState::Unconnected,
        7 => ConnectionState::Disconnecting,
        _ => return None,
    };
    let mut s = expected(done, host);
    for c in &mut s.connections {
        c.state = state;
    }
    Some(s)
}

/// Guest effects and observations. Every method is a fresh observation.
trait Effects {
    fn identity(&mut self, host: &str) -> Result<(), String>;
    fn profile(&mut self) -> Result<(), String>;
    fn state(&mut self) -> Result<Drbd934State, String>;
    fn minor_absent(&mut self) -> Result<(), String>;
    /// Persisted fixture, `/var/lib/drbd` and helper guards.
    fn fixture(&mut self) -> Result<(), String>;
    /// Closed-LV evidence under the outer reservation; `before_attach` adds
    /// the readback and a capacity tick and recheck.
    fn closed(&mut self, before_attach: bool) -> Result<(), String>;
    /// The LV is held only by `drbd100` with the held identity.
    fn attached(&mut self) -> Result<(), String>;
    /// Once, after the first attached check: the actual read-only deletion
    /// preflight must refuse with the exact metadata-plan veto. No effect.
    fn delete_refusal(&mut self) -> Result<(), String>;
    /// 127.0.0.1:7788 and 127.0.0.2:7788 bind together, then are dropped.
    fn ports_free(&mut self) -> Result<(), String>;
    /// Wait `SAMPLE_GAP` before the next post-send sample.
    fn pause(&mut self);
    /// `window`: the hold clock's `(last, deadline)`, required exactly for
    /// the paired Connect and Disconnect (see `attach/timing.rs`).
    fn send(
        &mut self,
        step: Step,
        host: &str,
        side: Option<plan::Side>,
        window: Option<timing::Window>,
    ) -> Result<(), String> {
        timing::require_window(step, side, window)?;
        self.dispatch(step, host, side, window)
    }
    /// Only the standalone reverse steps, always under the original hold.
    fn send_stop(
        &mut self,
        step: Step,
        host: &str,
        side: plan::Side,
        window: timing::Window,
    ) -> Result<(), String> {
        if !SEQUENCE[7..].contains(&step) {
            return Err("invalid terminal step".into());
        }
        self.dispatch(step, host, Some(side), Some(window))
    }
    /// Common exchange. Both entry paths above validate the step and window.
    fn dispatch(
        &mut self,
        step: Step,
        host: &str,
        side: Option<plan::Side>,
        window: Option<timing::Window>,
    ) -> Result<(), String>;
    /// Hold mode only. `None` only when the release file is absent;
    /// otherwise its exact private contents and (dev, ino).
    fn release(&mut self) -> Result<Option<Release>, String>;
    /// Every native diskful trial: outer tick (Idle or Polled(Ok)) and
    /// capacity-only revalidation of the held admission, before every
    /// dispatch and in hold/join waits. Grants no device authority.
    fn capacity(&mut self) -> Result<(), String>;
    /// Hold mode only. Write the one Ready line to stdout and flush.
    fn ready(&mut self, line: &str) -> Result<(), String>;
    /// Hold mode only. Monotonic time since the clock origin.
    fn now(&mut self) -> std::time::Duration;
    /// Hold mode only. Wait `HOLD_GAP` before the next hold sample.
    fn hold_pause(&mut self);
    /// Connect mode only. Like `release`, for the `DISCONNECT` file.
    fn disconnect(&mut self) -> Result<Option<Release>, String>;
    /// Connect mode only. The local side's 10.99.0.11 or .12 port 7788
    /// binds, then is dropped at once. Nothing is accepted or sent.
    fn side_free(&mut self, side: plan::Side) -> Result<(), String>;
    /// Connect mode only. Like `release`, for the `ARM` file.
    fn arm(&mut self) -> Result<Option<Release>, String>;
    /// Connect mode only. Like `release`, for the `DRAIN` file.
    fn drain(&mut self) -> Result<Option<Release>, String>;
    /// Connect mode only, between the two exact joined gates. Requires the
    /// held identity; one bounded thin status read of the held LV. Returns
    /// (mapped sectors, data budget bytes). Read-only, no authority.
    fn joined_allocation(&mut self) -> Result<(u64, u64), String>;
    /// Connect mode only, between the two exact joined gates and before
    /// `joined_allocation`. Requires the held identity; refuses unless the
    /// joined device shows exactly `expected` with first-use generation and
    /// the fixed profile's effective size. Read-only, no authority.
    fn joined_initial(&mut self, expected: &Drbd934State) -> Result<(), String>;
    /// Plain connect only, at Connect preflight after the final capacity:
    /// opens the read-only usage interval at the committed last sample.
    fn begin_interval(&mut self) -> Result<(), String>;
    /// Plain connect only, at Disconnect preflight after the final state
    /// gate: freezes the interval. No read, no mutation.
    fn end_interval(&mut self) -> Result<(), String>;
    /// Agreement mode only. Like `release`, for the `INITIAL` file. Never
    /// read by the legacy connect flow.
    fn initial(&mut self) -> Result<Option<Release>, String>;
    /// Agreement mode only, once, after the stage-5 hold and before Ready.
    /// Subscribes the trial watch (verified family/group, one subscription,
    /// small receive buffer, dropped complete baseline) and keeps it
    /// pending. A second begin is refused. Errors carry only the kind.
    fn begin_watch(&mut self) -> Result<(), String>;
    /// Agreement mode only, once, after the accepted `pair-initial` and
    /// before Initial. Consumes the watch pending since `begin_watch` (no
    /// fallback subscription; missing is an error), waits once (bounded,
    /// up to 5s) on that socket, rechecks the pinned profile and returns
    /// four fresh dumps with the wake reason. A wake is never a command
    /// acknowledgement and grants no authority. Errors carry only the kind.
    fn watch(&mut self) -> Result<(Drbd934State, drbd_csi::genl::Refresh), String>;
    /// Agreement mode only, once per run, when the join first sees an
    /// exact joined candidate. Begins the strict quiet window (normal
    /// buffer, one subscription, dropped baseline). Reuse is refused.
    fn begin_quiet(&mut self) -> Result<(), String>;
    /// One strict nonblocking checkpoint of the pending quiet window;
    /// missing window is an error. Veto only, never authority.
    fn quiet_check(&mut self) -> Result<(), String>;
    /// Last checkpoint; consumes the pending quiet window.
    fn quiet_finish(&mut self) -> Result<(), String>;
}

/// Agreement-only watches held by `Live`. The trial watch (begun before
/// Ready) and the strict quiet window (begun at the first joined
/// candidate) are independent; neither substitutes for the other.
#[derive(Default)]
pub struct Watches {
    trial: Option<drbd_csi::genl::Drbd934TrialWatch>,
    quiet: Option<drbd_csi::genl::Drbd934QuietWindow>,
    quiet_used: bool,
}

/// Agreement-only relay, written by the trusted harness only after it saw
/// both exact Joined lines from the current still-running processes and
/// validated their common externally built plan. Contents
/// `initial-v1 PEER PLAN` (PEER is the opposite node, 0 or 1). It is
/// sequential evidence for a second local lineage observation only: no
/// authorization, no atomicity or remote liveness proof, and it cannot
/// select a source, promote, clear or sync.
pub const INITIAL: &str = "/root/lifecycle/pair-initial";

/// Fixture-only approval for the right only, written by the harness only
/// after both sides emitted Joined. Contents `arm-v1 PLAN`.
pub const ARM: &str = "/root/lifecycle/pair-arm";
/// Disconnect approval: left after right's Armed; right after left's
/// Disconnected and right's Waiting. Contents `disconnect-v1 PLAN`.
pub const DISCONNECT: &str = "/root/lifecycle/pair-disconnect";
/// Final approval after both sides emitted Disconnected. Contents
/// `drain-v1 PLAN`.
pub const DRAIN: &str = "/root/lifecycle/pair-drain";

/// Fixture-only release written by the exclusive pair harness.
pub const RELEASE: &str = "/root/lifecycle/pair-release";
/// Absolute hold bound, nominal pause and iteration bound.
const HOLD_LIMIT: std::time::Duration = std::time::Duration::from_secs(60);
const HOLD_GAP: std::time::Duration = std::time::Duration::from_millis(250);
const HOLD_SAMPLES: usize = 240;

/// Release contents and the file's (dev, ino).
type Release = (String, (u64, u64));

/// One full fresh sample: fixture, identity, profile and joined state.
fn sample(g: &mut impl Effects, done: usize, host: &str) -> Result<Drbd934State, String> {
    g.fixture().map_err(|e| format!("stage {done}: {e}"))?;
    g.identity(host)?;
    g.profile()?;
    g.state()
}

/// Exact observation; used for every preflight and ordinary postcheck.
fn observe(g: &mut impl Effects, done: usize, host: &str) -> Result<(), String> {
    if sample(g, done, host)? != expected(done, host) {
        return Err(format!("unexpected DRBD state at stage {done}"));
    }
    Ok(())
}

/// Postcheck after a send: exact, except that after Connect or Disconnect
/// at most `MAX_SAMPLES` fresh samples may show only the exact transient.
fn settle(g: &mut impl Effects, done: usize, host: &str) -> Result<(), String> {
    let Some(interim) = transient(done, host) else {
        return observe(g, done, host);
    };
    let want = expected(done, host);
    for n in 0..MAX_SAMPLES {
        if n > 0 {
            g.pause();
        }
        let s = sample(g, done, host)?;
        if s == want {
            return Ok(());
        }
        if s != interim {
            return Err(format!("unexpected DRBD state at stage {done}"));
        }
    }
    Err(format!(
        "stage {done} still transient after {MAX_SAMPLES} samples"
    ))
}

fn run_with(g: &mut impl Effects, host: &str) -> Result<(), String> {
    if !plan::valid_host(host) {
        return Err("HOST must be csi followed by 1..16 digits".into());
    }
    g.minor_absent()?;
    for (i, &step) in SEQUENCE.iter().enumerate() {
        observe(g, i, host)?;
        match i {
            0 => g.closed(false)?,
            2 => g.closed(true)?,
            3..=9 => g.attached()?,
            _ => {}
        }
        if i == 3 {
            // Between Attach and NewPeer: the real deletion preflight must
            // refuse, then everything is re-observed before any dispatch.
            g.delete_refusal()?;
            observe(g, i, host)?;
            g.attached()?;
        }
        // Held full pool reservation, revalidated before every dispatch.
        g.capacity()?;
        if i == CONNECT {
            g.ports_free()?;
        }
        g.send(step, host, None, None)
            .map_err(|e| format!("{step:?} uncertain ({e}); stopped without recovery"))?;
        settle(g, i + 1, host)?;
        if matches!(i + 1, 10 | 12) {
            g.closed(false)?;
        }
    }
    Ok(())
}

pub fn run(live: &mut Live<'_, '_>, host: &str) -> Result<(), String> {
    run_with(live, host)
}

/// The fixture supplies both names out of band. The left name is also the
/// shared resource. Neither a peer's presence nor its storage is inferred.
pub struct Pair {
    left: String,
    right: String,
    side: plan::Side,
    hold: bool,
    connect: bool,
    agree: bool,
    stop: bool,
}

impl Pair {
    /// `init-pair-agree`: the connect flow with the private `agree1` plan
    /// and `-v2` approvals naming the local node.
    pub fn new_agree(host: &str, left: &str, right: &str) -> Result<Self, String> {
        Ok(Self {
            agree: true,
            ..Self::new_connect(host, left, right)?
        })
    }
    pub fn new_stop(host: &str, left: &str, right: &str) -> Result<Self, String> {
        Ok(Self {
            stop: true,
            ..Self::new_agree(host, left, right)?
        })
    }
    pub fn stops(&self) -> bool {
        self.stop
    }
    pub fn agrees(&self) -> bool {
        self.agree
    }
    pub fn left(&self) -> &str {
        &self.left
    }
    pub fn right(&self) -> &str {
        &self.right
    }
    pub fn local_index(&self) -> u32 {
        self.side.local()
    }
    /// `init-pair-connect`: same identities, `connect1` plan prefix.
    pub fn new_connect(host: &str, left: &str, right: &str) -> Result<Self, String> {
        Ok(Self {
            connect: true,
            ..Self::new(host, left, right)?
        })
    }
    pub fn connects(&self) -> bool {
        self.connect
    }
    /// `init-pair-hold`: same identities, `hold1` plan prefix.
    pub fn new_hold(host: &str, left: &str, right: &str) -> Result<Self, String> {
        Ok(Self {
            hold: true,
            ..Self::new(host, left, right)?
        })
    }
    pub fn holds(&self) -> bool {
        self.hold
    }
    pub fn new(host: &str, left: &str, right: &str) -> Result<Self, String> {
        if !plan::valid_host(left) || !plan::valid_host(right) || left == right {
            return Err("invalid pair identities".into());
        }
        let side = if host == left {
            plan::Side::Left
        } else if host == right {
            plan::Side::Right
        } else {
            return Err("guest outside pair".into());
        };
        Ok(Self {
            left: left.into(),
            right: right.into(),
            side,
            hold: false,
            connect: false,
            agree: false,
            stop: false,
        })
    }
    pub fn plan(&self, local: &str) -> String {
        format!(
            "{} {} {} {} {local}",
            if self.agree {
                "agree1"
            } else if self.connect {
                "connect1"
            } else if self.hold {
                "hold1"
            } else {
                "pair1"
            },
            self.left,
            self.right,
            self.side.local()
        )
    }
    fn state(&self, stage: usize) -> Drbd934State {
        let mut s = expected(stage, &self.left);
        for r in &mut s.resources {
            r.lab_policy = self.side == plan::Side::Left;
            r.lab_policy_node1 = self.side == plan::Side::Right;
        }
        for c in &mut s.connections {
            c.peer_node_id = self.side.peer();
            c.loopback_profile = false;
            c.pair_left_profile = !c.standalone_profile && self.side == plan::Side::Left;
            c.pair_right_profile = !c.standalone_profile && self.side == plan::Side::Right;
        }
        for d in &mut s.peer_devices {
            d.peer_node_id = self.side.peer();
        }
        s
    }
}

// Stages 5 and 7 are identical, with the path present and StandAlone.
// Skip the loopback Connect and Disconnect entirely. Preserve all original
// observation and exclusion gates on both sides of the skipped interval.
pub fn run_pair(g: &mut Live<'_, '_>, host: &str, pair: &Pair) -> Result<(), String> {
    paired(g, host, pair)
}

fn paired(g: &mut impl Effects, host: &str, pair: &Pair) -> Result<(), String> {
    if pair.hold || pair.connect || Pair::new(host, &pair.left, &pair.right)?.side != pair.side {
        return Err("pair direction changed".into());
    }
    g.minor_absent()?;
    let check = |g: &mut _, stage| -> Result<(), String> {
        if sample(g, stage, host)? != pair.state(stage) {
            return Err(format!("unexpected pair state at stage {stage}"));
        }
        Ok(())
    };
    for i in [0, 1, 2, 3, 4, 7, 8, 9, 10, 11] {
        let step = SEQUENCE[i];
        if matches!(
            step,
            Step::Admin(plan::Cmd::Connect | plan::Cmd::Disconnect)
        ) {
            return Err("connection forbidden".into());
        }
        check(g, i)?;
        match i {
            0 => g.closed(false)?,
            2 => g.closed(true)?,
            3..=9 => g.attached()?,
            _ => {}
        }
        g.capacity()?;
        g.send(step, &pair.left, Some(pair.side), None)
            .map_err(|e| format!("{step:?} uncertain ({e}); stopped without recovery"))?;
        check(g, i + 1)?;
        if matches!(i + 1, 10 | 12) {
            g.closed(false)?;
        }
    }
    Ok(())
}

/// `init-pair-hold`: the paired forward stages up to the checked NewPath,
/// one flushed Ready line, a bounded wait for the exact out-of-band
/// release, then the ordinary reverse stages from 7. Never Connect.
pub fn run_hold(g: &mut Live<'_, '_>, host: &str, pair: &Pair) -> Result<(), String> {
    let line = g.line.to_owned();
    held(g, host, pair, &line)
}

/// `init-pair-connect`: see `attach/join.rs` and `lab/qemu/metadata.md`.
pub fn run_connect(g: &mut Live<'_, '_>, host: &str, pair: &Pair) -> Result<(), String> {
    let line = g.line.to_owned();
    join::connected(g, host, pair, &line)
}

pub use join::stop::require_stdin_pipe;

pub fn run_stop(g: &mut Live<'_, '_>, host: &str, pair: &Pair) -> Result<(), String> {
    let line = g.line.to_owned();
    let run = crate::placement::installed().and_then(|p| p.run());
    join::stop::stopped(g, host, pair, &line, run, join::stop::stdin_wait)
}

fn pair_check(g: &mut impl Effects, host: &str, pair: &Pair, stage: usize) -> Result<(), String> {
    if sample(g, stage, host)? != pair.state(stage) {
        return Err(format!("unexpected pair state at stage {stage}"));
    }
    // Coordinated join only: the forward checks before Ready also
    // revalidate the held reservation (conservatively, postchecks too).
    if pair.connects() && stage < CONNECT {
        g.capacity()?;
    }
    Ok(())
}

/// One complete hold sample: exact stage 5, attached holder, capacity.
fn hold_gate(g: &mut impl Effects, host: &str, pair: &Pair) -> Result<(), String> {
    pair_check(g, host, pair, 5)?;
    g.attached()?;
    g.capacity()
}

fn no_release(g: &mut impl Effects) -> Result<(), String> {
    match g.release()? {
        None => Ok(()),
        Some(_) => Err("release present before ready".into()),
    }
}

/// Time after a blocking operation: never backwards, never at the deadline.
fn hold_clock(
    g: &mut impl Effects,
    last: &mut std::time::Duration,
    deadline: std::time::Duration,
) -> Result<(), String> {
    let t = g.now();
    if t < *last {
        return Err("clock regressed".into());
    }
    if t >= deadline {
        return Err("hold timed out".into());
    }
    *last = t;
    Ok(())
}

fn held(g: &mut impl Effects, host: &str, pair: &Pair, line: &str) -> Result<(), String> {
    if !pair.hold || Pair::new(host, &pair.left, &pair.right)?.side != pair.side {
        return Err("pair direction changed".into());
    }
    if !line.starts_with("hold1 ") || !line.ends_with('\n') {
        return Err("not a hold plan".into());
    }
    let want = format!("release-v1 {line}");
    no_release(g)?;
    g.minor_absent()?;
    for (i, &step) in SEQUENCE[..CONNECT].iter().enumerate() {
        pair_check(g, host, pair, i)?;
        match i {
            0 => g.closed(false)?,
            2 => g.closed(true)?,
            3.. => g.attached()?,
            _ => {}
        }
        g.capacity()?;
        no_release(g)?;
        g.send(step, &pair.left, Some(pair.side), None)
            .map_err(|e| format!("{step:?} uncertain ({e}); stopped without recovery"))?;
        pair_check(g, host, pair, i + 1)?;
    }
    hold_gate(g, host, pair)?;
    no_release(g)?;
    let mut last = g.now();
    let deadline = last.checked_add(HOLD_LIMIT).ok_or("clock overflow")?;
    g.ready(&format!(
        "Ready {} {} {}\n",
        pair.left,
        pair.right,
        pair.side.local()
    ))?;
    hold_clock(g, &mut last, deadline)?;
    let mut accepted = None;
    for _ in 0..HOLD_SAMPLES {
        g.hold_pause();
        hold_clock(g, &mut last, deadline)?;
        hold_gate(g, host, pair)?;
        hold_clock(g, &mut last, deadline)?;
        let release = g.release()?;
        hold_clock(g, &mut last, deadline)?;
        let Some((body, id)) = release else {
            continue;
        };
        if body != want {
            return Err("foreign release".into());
        }
        // Second identical complete good sample, no pause and no retry.
        hold_gate(g, host, pair)?;
        hold_clock(g, &mut last, deadline)?;
        match g.release()? {
            Some((b, i)) if b == want && i == id => {}
            _ => return Err("release changed".into()),
        }
        hold_clock(g, &mut last, deadline)?;
        accepted = Some(id);
        break;
    }
    let id = accepted.ok_or("hold samples exhausted")?;
    for i in [7, 8, 9, 10, 11] {
        let step = SEQUENCE[i];
        if matches!(
            step,
            Step::Admin(plan::Cmd::Connect | plan::Cmd::Disconnect)
        ) {
            return Err("connection forbidden".into());
        }
        pair_check(g, host, pair, i)?;
        if (7..=9).contains(&i) {
            g.attached()?;
        }
        g.capacity()?;
        match g.release()? {
            Some((b, i)) if b == want && i == id => {}
            _ => return Err("release changed".into()),
        }
        g.send(step, &pair.left, Some(pair.side), None)
            .map_err(|e| format!("{step:?} uncertain ({e}); stopped without recovery"))?;
        pair_check(g, host, pair, i + 1)?;
        if matches!(i + 1, 10 | 12) {
            g.closed(false)?;
        }
    }
    Ok(())
}

/// Live effects bound to the original `init-attach` context.
pub struct Live<'a, 'r> {
    pub vg: &'a str,
    /// Lifetime kernel veto (pin + usage); `Default` at entry, never reset.
    pub guard: crate::monitor::Lifetime,
    pub pool: &'a str,
    pub host: &'a str,
    pub boot: &'a str,
    pub uuid: &'a str,
    pub line: &'a str,
    /// Create proof pinned at init entry; rechecked before every dispatch.
    pub proof: &'a crate::initialize::CreateProof,
    /// Plan and attempt marker pins; rechecked before every dispatch.
    pub markers: &'a crate::initialize::MarkerPin,
    pub request: &'a drbd_csi::lv::Intent<'a>,
    pub bound: &'a drbd_csi::metadata::sizing::CapacityBound,
    pub start: std::time::Instant,
    pub outer: &'a mut drbd_csi::lv::reservation::CreateReservations<
        'r,
        drbd_csi::poll::process::LvsRunner,
        crate::create::Mono,
    >,
    pub size: drbd_csi::lv::sizing::LvSize,
    /// Original (rdev, raw dm/uuid, raw size), held across observations.
    pub held: Option<(u64, Vec<u8>, Vec<u8>)>,
    /// Agreement only: the trial watch begun before Ready, consumed once
    /// before Initial, and the strict quiet window. Initialized `None`.
    pub watch: Option<Watches>,
}

fn check_var_lib() -> Result<(), String> {
    let dir = std::fs::read_dir("/var/lib/drbd").map_err(|_| "cannot read /var/lib/drbd")?;
    for e in dir {
        let e = e.map_err(|_| "cannot read /var/lib/drbd")?;
        if !matches!(
            e.file_name().to_str(),
            Some("drbd-minor-100.lkbd" | "node_id")
        ) {
            return Err("unexpected /var/lib/drbd entry".into());
        }
        let m = std::fs::symlink_metadata(e.path()).map_err(|_| "cannot stat /var/lib/drbd")?;
        if !m.file_type().is_file() {
            return Err("irregular /var/lib/drbd entry".into());
        }
    }
    Ok(())
}

/// The outer admission's unbound intent, as admitted by `init_attach`.
fn unbound<'x>(vg: &'x str, pool: &'x str) -> drbd_csi::lv::Intent<'x> {
    let mut unbound = crate::create::fixed_intent(vg, pool);
    unbound.key.boot = drbd_csi_core::BootId(2);
    unbound
}

#[path = "attach/allocation.rs"]
mod allocation;

/// Test-only access to the real `check-allocation-pair` formatter (Bare) for
/// the cross-language wire conformance test; no production visibility change.
#[cfg(test)]
pub(crate) fn format_bare_for_test(bytes: u64, budget: u64) -> String {
    allocation::format_measured(
        allocation::Measured { bytes, budget },
        allocation::Style::Bare,
    )
}

impl Live<'_, '_> {
    fn evidence(&mut self, rows: &[drbd_csi::lv::ObservedLv<'_>]) -> Result<(), String> {
        use drbd_csi::lv::{self, Decision, Observation, Users};
        let unbound = unbound(self.vg, self.pool);
        let ev = crate::users::collect().map_err(|e| format!("user evidence: {e}"))?;
        let obs = Observation {
            key: unbound.key,
            settled: true,
            vg_uuid: self.vg,
            pool_uuid: self.pool,
            inventory: Some(rows),
            reservation: None,
            users: Users {
                detached: Some(true),
                unmounted: Some(ev.unmounted),
                open: Some(ev.open),
            },
        };
        if !obs.users.clear() {
            return Err("device is in use".into());
        }
        let size = self.size;
        let uuid = self
            .outer
            .check_record(&unbound, &unbound, &obs, &size, crate::create::META_CHARGE)
            .map_err(|e| format!("check_record: {e:?}"))?;
        if uuid != self.uuid {
            return Err("record does not match binding".into());
        }
        if lv::decide(self.request, self.request, &obs) != Decision::Present {
            return Err("binding not present".into());
        }
        lv::mapping::check(self.request, self.request, &obs, &ev.dm_uuid, &ev.size)
            .map_err(|e| format!("mapping evidence: {e:?}"))?;
        let now = (ev.rdev, ev.dm_uuid, ev.size);
        match &self.held {
            None => self.held = Some(now),
            Some(h) if *h == now => {}
            Some(_) => return Err("backing identity changed".into()),
        }
        Ok(())
    }
}

impl Effects for Live<'_, '_> {
    fn identity(&mut self, host: &str) -> Result<(), String> {
        plan::Guest::identity(&mut live::Live, host).map_err(|e| format!("identity: {e}"))
    }

    fn profile(&mut self) -> Result<(), String> {
        plan::Guest::profile(&mut live::Live).map_err(|e| format!("profile: {:?}", e.kind()))
    }

    fn state(&mut self) -> Result<Drbd934State, String> {
        plan::Guest::state(&mut live::Live).map_err(|e| format!("state: {:?}", e.kind()))
    }

    fn minor_absent(&mut self) -> Result<(), String> {
        plan::Guest::minor_absent(&mut live::Live).map_err(|_| "minor 100 present".into())
    }

    fn fixture(&mut self) -> Result<(), String> {
        let boot = crate::create::check_guest(self.vg, self.pool, self.host)?;
        if boot != self.boot {
            return Err("boot changed".into());
        }
        crate::intent::check_persisted(self.host, self.vg, self.pool, &boot)?;
        if self.proof.binding() != self.uuid {
            return Err("binding changed".into());
        }
        self.proof.check(self.host, self.vg, self.pool, self.boot)?;
        if crate::create::saved_line(crate::intent::BINDING)? != self.uuid {
            return Err("binding changed".into());
        }
        if crate::intent::read_private(crate::initialize::PLAN)? != self.line {
            return Err("metadata plan mismatch".into());
        }
        if crate::intent::read_private(crate::initialize::ATTEMPT)? != self.line {
            return Err("attempt marker mismatch".into());
        }
        self.markers.check_both(self.line)?;
        crate::intent::absent(crate::intent::DELETE_ATTEMPT)?;
        check_var_lib()?;
        if crate::initialize::sys_line("/sys/module/drbd/parameters/usermode_helper")? != "disabled"
        {
            return Err("usermode_helper not disabled".into());
        }
        Ok(())
    }

    fn closed(&mut self, before_attach: bool) -> Result<(), String> {
        let id = drbd_csi::lvs::PoolIdentity {
            vg_name: "csilab",
            vg_uuid: self.vg,
            lv_name: "pool",
            lv_uuid: self.pool,
        };
        let mut reader = drbd_csi::poll::inventory::InventoryReader::new(
            id,
            drbd_csi::poll::process::LvsRunner,
            crate::create::Mono(self.start),
            5_000,
        )
        .map_err(|_| "reader")?;
        let rows = reader.read().map_err(|e| format!("read failed: {e:?}"))?;
        if rows.len() != 2
            || !rows.iter().any(|r| r.name == "pool" && r.uuid == self.pool)
            || !rows
                .iter()
                .any(|r| r.name == "trial" && r.uuid == self.uuid)
        {
            return Err("unexpected VG inventory".into());
        }
        self.evidence(&rows)?;
        if before_attach {
            // The original held rdev; never learned from the readback.
            let pinned = self.held.as_ref().ok_or("no held identity")?.0;
            crate::initialize::readback(self.bound, pinned)?;
            match self.outer.tick() {
                drbd_csi::poll::monitor::Tick::Idle
                | drbd_csi::poll::monitor::Tick::Polled(Ok(_)) => {}
                t => return Err(format!("tick: {t:?}")),
            }
            self.evidence(&rows)?;
        }
        Ok(())
    }

    fn attached(&mut self) -> Result<(), String> {
        let (rdev, dm_uuid, size) = self.held.as_ref().ok_or("no held identity")?;
        crate::users::attached(*rdev, dm_uuid, size)?;
        // Exercise the same read-only exclusion gates used for deletion.
        // An unrelated read error is not proof that the holder was seen.
        if crate::users::collect().err().as_deref() != Some("device has holders")
            || crate::delete::kernel_detached().err().as_deref()
                != Some("DRBD block device present")
        {
            return Err("attached exclusion checks disagreed".into());
        }
        Ok(())
    }

    fn delete_refusal(&mut self) -> Result<(), String> {
        crate::delete::check_attached_refusal(
            self.vg,
            self.pool,
            self.host,
            crate::initialize::Expected {
                create_boot: self.proof.original(),
                lv: self.uuid,
            },
        )
    }

    fn ports_free(&mut self) -> Result<(), String> {
        use std::net::{SocketAddr, TcpListener};
        let bind = |ip: [u8; 4]| {
            TcpListener::bind(SocketAddr::from((ip, 7788)))
                .map_err(|e| format!("loopback port 7788 unavailable: {:?}", e.kind()))
        };
        // Both held at once, never accepted on, dropped immediately.
        let a = bind([127, 0, 0, 1])?;
        let b = bind([127, 0, 0, 2])?;
        drop((a, b));
        Ok(())
    }

    fn pause(&mut self) {
        std::thread::sleep(SAMPLE_GAP);
    }

    // Without cfg(test) the observer lines vanish and `r` is returned as is.
    #[cfg_attr(not(test), allow(clippy::let_and_return))]
    fn dispatch(
        &mut self,
        step: Step,
        host: &str,
        side: Option<plan::Side>,
        window: Option<timing::Window>,
    ) -> Result<(), String> {
        // The sample that passed the last full capacity gate; nothing
        // ticks between that gate and here. Original origin, lower bound.
        let sample = self.outer.observation().map(|o| o.observed_at);
        let origin = self.start;
        let floor = origin.elapsed();
        // Pure, nonblocking; runs inside the send closure just before
        // sendto. A refusal sends nothing and receives nothing.
        let before_send = move || {
            timing::send_guard(origin.elapsed(), floor, sample, window)
                .map_err(std::io::Error::other)
        };
        // Immediately before each dispatch; any drift refuses (spent).
        self.proof.check(self.host, self.vg, self.pool, self.boot)?;
        self.markers.check_both(self.line)?;
        // Any exchange error: one fresh full resnapshot, then stop (spent).
        // Under cfg(test) only, the scoped `loss` observer may block a send
        // after its injection and may replace a verified final DelResource
        // success; unarmed it is a pass-through. Production is unchanged.
        uncertain::guarded(
            || {
                #[cfg(test)]
                loss::before(step)?;
                let r = match step {
                    Step::Admin(cmd) => live::exchange_with_guards(
                        |family, port| plan::request_for(cmd, family, port, host, side),
                        |data, sent, family| plan::check_reply(cmd, data, sent, family),
                        before_send,
                        // After one full send, immediately before recvfrom.
                        // Test-only unread mode may abandon the reply here.
                        || {
                            #[cfg(test)]
                            loss::before_recv(step, side)?;
                            Ok(())
                        },
                    ),
                    Step::Disk(cmd) => live::exchange_with_guards(
                        |family, port| wire::request(cmd, family, port, host),
                        |data, sent, family| wire::check_reply(cmd, data, sent, family),
                        before_send,
                        || Ok(()),
                    ),
                };
                #[cfg(test)]
                let r = loss::after(step, side, r);
                r
            },
            || {
                let r = drbd_csi::genl::recover_drbd_934_state();
                #[cfg(test)]
                let r = loss::recovered(r);
                r
            },
        )
    }

    fn release(&mut self) -> Result<Option<Release>, String> {
        use std::os::unix::fs::MetadataExt;
        let before = match std::fs::symlink_metadata(RELEASE) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err("cannot inspect release".into()),
            Ok(m) => m,
        };
        // read_private refuses symlinks, links, wrong owner or mode.
        let body = crate::intent::read_private(RELEASE)?;
        let after = std::fs::symlink_metadata(RELEASE).map_err(|_| "release changed")?;
        if (before.dev(), before.ino()) != (after.dev(), after.ino()) {
            return Err("release replaced".into());
        }
        Ok(Some((body, (after.dev(), after.ino()))))
    }

    fn begin_interval(&mut self) -> Result<(), String> {
        self.guard.begin_interval()
    }

    fn end_interval(&mut self) -> Result<(), String> {
        self.guard.end_interval()
    }

    fn capacity(&mut self) -> Result<(), String> {
        match self.outer.tick() {
            drbd_csi::poll::monitor::Tick::Idle | drbd_csi::poll::monitor::Tick::Polled(Ok(_)) => {}
            t => return Err(format!("tick: {t:?}")),
        }
        let unbound = unbound(self.vg, self.pool);
        let size = self.size;
        let lvm = self
            .outer
            .revalidate_capacity(&unbound, &size, crate::create::META_CHARGE)
            .map_err(|e| format!("capacity: {e:?}"));
        let (vg, pool) = (self.vg, self.pool);
        // Captured after tick and revalidation, checked after the
        // independent kernel veto: the sample must still be fresh. The
        // time and the exact lvs totals come from this one observation.
        let (sample, totals) = match self.outer.observation() {
            Some(o) => (Some(o.observed_at), Some((o.data_total, o.meta_total))),
            None => (None, None),
        };
        let guard = &mut self.guard;
        kernel_gate(lvm, || guard.check(vg, pool, totals))?;
        let now = drbd_csi::poll::Clock::now(&mut crate::create::Mono(self.start));
        crate::intent::require_fresh(sample, now)
    }

    fn ready(&mut self, line: &str) -> Result<(), String> {
        use std::io::Write;
        let mut out = std::io::stdout().lock();
        out.write_all(line.as_bytes())
            .and_then(|()| out.flush())
            .map_err(|_| "ready not delivered".into())
    }

    fn now(&mut self) -> std::time::Duration {
        self.start.elapsed()
    }

    fn hold_pause(&mut self) {
        std::thread::sleep(HOLD_GAP);
    }

    fn disconnect(&mut self) -> Result<Option<Release>, String> {
        private_marker(DISCONNECT)
    }

    fn side_free(&mut self, side: plan::Side) -> Result<(), String> {
        let ip = match side {
            plan::Side::Left => [10, 99, 0, 11],
            plan::Side::Right => [10, 99, 0, 12],
        };
        let l = std::net::TcpListener::bind(std::net::SocketAddr::from((ip, 7788)))
            .map_err(|e| format!("pair port 7788 unavailable: {:?}", e.kind()))?;
        drop(l);
        Ok(())
    }

    fn arm(&mut self) -> Result<Option<Release>, String> {
        private_marker(ARM)
    }

    fn drain(&mut self) -> Result<Option<Release>, String> {
        private_marker(DRAIN)
    }

    fn initial(&mut self) -> Result<Option<Release>, String> {
        private_marker(INITIAL)
    }

    fn begin_watch(&mut self) -> Result<(), String> {
        let ws = self.watch.get_or_insert_with(Watches::default);
        if ws.trial.is_some() {
            return Err("duplicate watch begin".into());
        }
        let w =
            drbd_csi::genl::Drbd934TrialWatch::begin().map_err(|e| format!("{:?}", e.kind()))?;
        ws.trial = Some(w);
        Ok(())
    }

    fn watch(&mut self) -> Result<(Drbd934State, drbd_csi::genl::Refresh), String> {
        let w = self
            .watch
            .as_mut()
            .and_then(|ws| ws.trial.take())
            .ok_or("no pending watch")?;
        w.finish().map_err(|e| format!("{:?}", e.kind()))
    }

    fn begin_quiet(&mut self) -> Result<(), String> {
        let ws = self.watch.get_or_insert_with(Watches::default);
        if ws.quiet_used {
            return Err("quiet window reused".into());
        }
        ws.quiet_used = true;
        let w =
            drbd_csi::genl::Drbd934QuietWindow::begin().map_err(|e| format!("{:?}", e.kind()))?;
        ws.quiet = Some(w);
        Ok(())
    }

    fn quiet_check(&mut self) -> Result<(), String> {
        let w = self
            .watch
            .as_mut()
            .and_then(|ws| ws.quiet.as_mut())
            .ok_or("no pending quiet window")?;
        w.check().map_err(|e| format!("{:?}", e.kind()))
    }

    fn quiet_finish(&mut self) -> Result<(), String> {
        let w = self
            .watch
            .as_mut()
            .and_then(|ws| ws.quiet.take())
            .ok_or("no pending quiet window")?;
        w.finish().map_err(|e| format!("{:?}", e.kind()))
    }

    fn joined_allocation(&mut self) -> Result<(u64, u64), String> {
        let sectors = self.agreed_mapped_sectors()?;
        Ok((sectors, self.size.data_charge_bytes()))
    }

    fn joined_initial(&mut self, expected: &Drbd934State) -> Result<(), String> {
        use crate::create::LV_BYTES;
        use crate::initialize::PEER_SLOTS;
        use drbd_csi::metadata::sizing::{Profile, capacity_bound};
        self.held.as_ref().ok_or("no held identity")?;
        if self.size.lv_bytes() != LV_BYTES || self.size.data_charge_bytes() != LV_BYTES {
            return Err("held charge does not match the fixed profile".into());
        }
        let bound = capacity_bound(Profile::Drbd934FlexInternalV09, LV_BYTES, PEER_SLOTS)
            .map_err(|e| format!("sizing: {e:?}"))?;
        let bytes = bound.data_upper_bound_bytes();
        if bytes == 0 || bytes % 512 != 0 {
            return Err("unexpected profile capacity".into());
        }
        drbd_csi::genl::check_drbd_934_initial(expected, bytes / 512)
            .map_err(|e| format!("first-use lineage: {:?}", e.kind()))
    }
}

/// Shared tail of every `Effects::capacity` gate (live and test): an LVM
/// failure stops first and is never waived; otherwise exactly one fresh
/// kernel full-charge veto runs (no caching, no retry) and its refusal
/// stops before the next dispatch with the attempt spent.
fn kernel_gate(
    lvm: Result<(), String>,
    kernel: impl FnOnce() -> Result<(), String>,
) -> Result<(), String> {
    lvm?;
    kernel().map_err(|e| format!("kernel capacity: {e}"))
}

/// Exact private contents and (dev, ino); `None` only when absent.
fn private_marker(path: &str) -> Result<Option<Release>, String> {
    use std::os::unix::fs::MetadataExt;
    let before = match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err("cannot inspect approval".into()),
        Ok(m) => m,
    };
    let body = crate::intent::read_private(path)?;
    let after = std::fs::symlink_metadata(path).map_err(|_| "approval changed")?;
    if (before.dev(), before.ino()) != (after.dev(), after.ino()) {
        return Err("approval replaced".into());
    }
    Ok(Some((body, (after.dev(), after.ino()))))
}

#[cfg(test)]
mod tests {
    use super::*;
    use drbd_csi::genl::{ConnectionState, ReplicationState, ResourceState, Role};

    const HOST: &str = "csi42";

    type Drift = (usize, fn(&mut Drbd934State));

    #[derive(Default)]
    struct Fake {
        side: Option<plan::Side>,
        done: usize,
        calls: Vec<&'static str>,
        sent: Vec<Step>,
        fail_at: Option<usize>,
        applies: bool,
        // Exercise the same terminal exchange guard as Live::send.
        lose_reply: Option<usize>,
        recoveries: usize,
        minor_present: bool,
        drift: Option<Drift>,
        /// (stage, state reads at that stage, peer state shown on them)
        transient: Option<(usize, std::ops::Range<usize>, ConnectionState)>,
        reads: (usize, usize),
        ports_taken: bool,
        /// Hold: release visible from the start (preexisting).
        pre_release: bool,
        /// Hold: (hold pauses before visible, body).
        release_after: Option<(usize, String)>,
        /// Simulate a blocking read on the second release sample.
        slow_confirmation: bool,
        /// Hold: inode changes after this many release checks.
        replace_at: Option<usize>,
        /// Hold: fail the nth (0-based) call with this name.
        fail_named: Option<(&'static str, usize)>,
        clock_ms: u64,
        step_ms: u64,
        /// Hold: `now` goes back to zero after this many reads.
        regress_after: Option<usize>,
        nows: usize,
        hold_pauses: usize,
        readies: Vec<String>,
        /// Connect: no stage-5 skip; joined after this many stage-6 reads.
        connect_mode: bool,
        join_after: usize,
        /// Connect: (hold pauses before visible, body) of the second file.
        disconnect_after: Option<(usize, String)>,
        /// Connect: disconnect inode changes after this many reads.
        dis_replace_at: Option<usize>,
        side_taken: bool,
        /// Connect: (hold pauses before visible, body) of `pair-arm`.
        arm_after: Option<(usize, String)>,
        /// Connect: (hold pauses before visible, body) of `pair-drain`.
        drain_after: Option<(usize, String)>,
        /// Connect: stage-6 connection states shown after Armed, one per
        /// read, the last repeating.
        retreat: Vec<ConnectionState>,
        armed_reads: usize,
        /// Connect: replaces the retained peer disk after Armed and at 7, 8.
        peer_disk: Option<Option<DiskState>>,
        /// Connect: (mapped sectors, budget) from `joined_allocation`;
        /// `None` means (8, FAKE_BUDGET).
        allocation: Option<(u64, u64)>,
        /// `now` reads before the measurement.
        alloc_nows: usize,
        /// Agree: (hold pauses before visible, body) of `pair-initial`.
        initial_after: Option<(usize, String)>,
        /// Agree: `pair-initial` inode changes after this many reads.
        initial_replace_at: Option<usize>,
        /// Agree: budget returned by the second allocation, if different.
        second_budget: Option<u64>,
        /// Agree: watch wake reason; `None` means Event.
        watch_reason: Option<drbd_csi::genl::Refresh>,
        /// Agree: the watch read fails with this error kind.
        watch_fail: Option<std::io::ErrorKind>,
        /// Agree: applied to the joined state the watch returns.
        watch_drift: Option<fn(&mut Drbd934State)>,
        /// Agree: clock advance while the watch blocks.
        watch_ms: u64,
        /// Agree: a trial watch is begun and not yet consumed.
        pending_watch: bool,
        /// Agree: quiet window state (pending, ever begun).
        pending_quiet: bool,
        quiet_used: bool,
        /// Agree: the nth (0-based) quiet checkpoint (checks then finish)
        /// reports this arrival/loss and latches.
        quiet_loss: Option<usize>,
        quiet_failed: bool,
        /// Kernel veto: when set, every passing LVM capacity gate runs the
        /// real `check_charge_with` against this scripted kernel once.
        kernel: Option<crate::monitor::kernel::fake::Fake>,
        /// When set, `kernel` is routed through `guard` (the same composite
        /// lifetime veto as `Live::capacity`) instead of `check_charge_with`.
        lifetime: bool,
        guard: crate::monitor::Lifetime,
        /// Lifetime only: (0-based capacity ordinal, lvs totals injected at
        /// that call). Every other call injects [`big_totals`], the exact
        /// geometry of the `big_layout` kernel fixtures.
        lvs_at: Option<(usize, crate::monitor::Totals)>,
        /// Dispatch delay: (sends already recorded, ms spent between send
        /// entry and the final guard). `None` keeps the default timing.
        dispatch_ms: Option<(usize, u64)>,
        /// (send position, pre-delay clock ms, window) seen at each send entry.
        windows: Vec<(usize, u64, Option<timing::Window>)>,
        /// Interval marks in order, kept apart from `calls` so existing
        /// exact call sequences are unchanged.
        marks: Vec<&'static str>,
    }

    const FAKE_BUDGET: u64 = 1 << 20;

    /// Every capacity call in a successful trace with the number of sends
    /// that precede it: a veto at that ordinal must stop with exactly that
    /// prefix and nothing after the failing call.
    fn capacity_vetoes(ok: &Fake) -> Vec<(usize, usize)> {
        let mut sends = 0;
        let mut k = 0;
        let mut out = Vec::new();
        for c in &ok.calls {
            match *c {
                "send" => sends += 1,
                "capacity" => {
                    out.push((k, sends));
                    k += 1;
                }
                _ => {}
            }
        }
        out
    }

    impl Fake {
        fn hit(&mut self, name: &'static str) -> Result<(), String> {
            self.calls.push(name);
            if self.fail_at == Some(self.calls.len() - 1) {
                return Err("injected".into());
            }
            if let Some((n, k)) = self.fail_named
                && n == name
                && count(self, name) == k + 1
            {
                return Err("injected".into());
            }
            Ok(())
        }

        /// One strict checkpoint: missing window, latched failure or the
        /// scripted arrival/loss refuses; identical state never helps.
        fn quiet_point(&mut self) -> Result<(), String> {
            if !self.pending_quiet {
                return Err("no pending quiet window".into());
            }
            if self.quiet_failed {
                return Err("quiet window already failed".into());
            }
            let n = count(self, "quiet-check") + count(self, "quiet-finish") - 1;
            if self.quiet_loss == Some(n) {
                self.quiet_failed = true;
                return Err("InvalidData".into());
            }
            Ok(())
        }
    }

    impl Effects for Fake {
        fn identity(&mut self, _: &str) -> Result<(), String> {
            self.hit("identity")
        }
        fn profile(&mut self) -> Result<(), String> {
            self.hit("profile")
        }
        fn state(&mut self) -> Result<Drbd934State, String> {
            self.hit("state")?;
            let mut s = match self.side {
                Some(side) => Pair {
                    side,
                    left: HOST.into(),
                    right: "csi43".into(),
                    hold: false,
                    connect: false,
                    agree: false,
                    stop: false,
                }
                .state(self.done),
                None => expected(self.done, HOST),
            };
            // The second sample with the path present is the preflight
            // for DelPath. The pair has no intermediate connection steps.
            if !self.connect_mode && self.side.is_some() && self.done == 5 && self.reads.0 == 5 {
                self.done = 7;
            }
            let seen = if self.reads.0 == self.done {
                self.reads.1
            } else {
                0
            };
            if self.connect_mode
                && self.done == 6
                && seen >= self.join_after
                && let Some(side) = self.side
            {
                s = join::joined_state(
                    &Pair::new_connect(
                        if side == plan::Side::Left {
                            HOST
                        } else {
                            "csi43"
                        },
                        HOST,
                        "csi43",
                    )
                    .unwrap(),
                );
            }
            let disk = self.peer_disk.unwrap_or(Some(DiskState::Inconsistent));
            if self.connect_mode
                && self.done == 6
                && self.readies.iter().any(|r| r.starts_with("Armed "))
            {
                let k = self.armed_reads.min(self.retreat.len().saturating_sub(1));
                self.armed_reads += 1;
                for c in &mut s.connections {
                    c.state = self.retreat[k];
                    c.peer_role = None;
                }
                for d in &mut s.peer_devices {
                    d.replication = ReplicationState::Off;
                    d.peer_disk = disk;
                }
            }
            if self.connect_mode && matches!(self.done, 7 | 8) {
                for d in &mut s.peer_devices {
                    d.peer_disk = disk;
                }
            }
            if let Some((stage, m)) = self.drift
                && stage == self.done
            {
                m(&mut s);
            }
            if self.reads.0 != self.done {
                self.reads = (self.done, 0);
            }
            let prior = self.reads.1;
            self.reads.1 += 1;
            if let Some((stage, reads, state)) = &self.transient
                && *stage == self.done
                && reads.contains(&prior)
            {
                for c in &mut s.connections {
                    c.state = *state;
                }
            }
            Ok(s)
        }
        fn ports_free(&mut self) -> Result<(), String> {
            self.hit("ports")?;
            if self.ports_taken {
                return Err("taken".into());
            }
            Ok(())
        }
        fn pause(&mut self) {
            self.calls.push("pause");
        }
        fn minor_absent(&mut self) -> Result<(), String> {
            self.hit("absent")?;
            if self.minor_present {
                return Err("present".into());
            }
            Ok(())
        }
        fn fixture(&mut self) -> Result<(), String> {
            self.hit("fixture")
        }
        fn closed(&mut self, before_attach: bool) -> Result<(), String> {
            self.hit(if before_attach {
                "closed+readback"
            } else {
                "closed"
            })
        }
        fn attached(&mut self) -> Result<(), String> {
            self.hit("attached")
        }
        fn delete_refusal(&mut self) -> Result<(), String> {
            self.hit("delete_refusal")
        }
        fn dispatch(
            &mut self,
            step: Step,
            resource: &str,
            side: Option<plan::Side>,
            window: Option<timing::Window>,
        ) -> Result<(), String> {
            assert_eq!(side, self.side);
            assert_eq!(resource, HOST);
            // Same pure send-boundary checks as Live::send, on the fake
            // clock without advancing it; a refusal records no send.

            // Pre-delay sample and floor; the guard reads the elapsed time
            // after any scripted dispatch delay.
            let sample = self.clock_ms;
            self.windows.push((self.sent.len(), sample, window));
            let floor = std::time::Duration::from_millis(sample);
            let delay = match self.dispatch_ms {
                Some((at, ms)) if at == self.sent.len() => ms,
                _ => 0,
            };
            let elapsed = std::time::Duration::from_millis(sample + delay);
            timing::send_guard(elapsed, floor, Some(sample), window)?;
            self.sent.push(step);
            if let Err(e) = self.hit("send") {
                if self.applies {
                    self.done += 1;
                }
                return Err(e);
            }
            self.done += 1;
            if self.lose_reply == Some(self.done) {
                return uncertain::guarded(
                    || Err(std::io::ErrorKind::TimedOut.into()),
                    || {
                        self.recoveries += 1;
                        let state = self.state().map_err(std::io::Error::other)?;
                        Ok((state, drbd_csi::genl::Refresh::Recovery))
                    },
                );
            }
            Ok(())
        }
        fn release(&mut self) -> Result<Option<Release>, String> {
            self.hit("release")?;
            if self.slow_confirmation && count(self, "release") == 9 {
                self.clock_ms += 60_000;
            }
            let ino = if self.replace_at.is_some_and(|n| count(self, "release") > n) {
                2
            } else {
                1
            };
            let line = Pair::new_hold(HOST, HOST, "csi43")
                .unwrap()
                .plan("v1 local\n");
            if self.pre_release {
                return Ok(Some((format!("release-v1 {line}"), (0, ino))));
            }
            Ok(match &self.release_after {
                Some((n, body)) if self.hold_pauses >= *n => Some((body.clone(), (0, ino))),
                _ => None,
            })
        }
        fn capacity(&mut self) -> Result<(), String> {
            use crate::monitor::kernel::{check_charge_with, fake};
            let lvm = self.hit("capacity");
            let k = count(self, "capacity") - 1;
            let lvs = match self.lvs_at {
                Some((at, t)) if at == k => t,
                _ => Some(big_totals()),
            };
            let (kernel, guard, lifetime) = (&mut self.kernel, &mut self.guard, self.lifetime);
            kernel_gate(lvm, || match kernel {
                Some(k) if lifetime => guard.check_with(k, fake::VU, fake::LU, lvs),
                Some(k) => check_charge_with(k, fake::VU, fake::LU),
                None => Ok(()),
            })
        }
        fn begin_interval(&mut self) -> Result<(), String> {
            self.marks.push("begin_interval");
            match self.lifetime {
                true => self.guard.begin_interval(),
                false => Ok(()),
            }
        }
        fn end_interval(&mut self) -> Result<(), String> {
            self.marks.push("end_interval");
            match self.lifetime {
                true => self.guard.end_interval(),
                false => Ok(()),
            }
        }
        fn ready(&mut self, line: &str) -> Result<(), String> {
            self.readies.push(line.into());
            self.hit("ready")
        }
        fn now(&mut self) -> std::time::Duration {
            self.nows += 1;
            self.clock_ms += self.step_ms;
            if self.regress_after.is_some_and(|n| self.nows > n) {
                return std::time::Duration::ZERO;
            }
            std::time::Duration::from_millis(self.clock_ms)
        }
        fn hold_pause(&mut self) {
            self.hold_pauses += 1;
            self.calls.push("hold-pause");
        }
        fn disconnect(&mut self) -> Result<Option<Release>, String> {
            self.hit("disconnect")?;
            let ino = if self
                .dis_replace_at
                .is_some_and(|n| count(self, "disconnect") > n)
            {
                2
            } else {
                1
            };
            Ok(match &self.disconnect_after {
                Some((n, body)) if self.hold_pauses >= *n => Some((body.clone(), (0, ino))),
                _ => None,
            })
        }
        fn side_free(&mut self, side: plan::Side) -> Result<(), String> {
            assert_eq!(Some(side), self.side);
            self.hit("side")?;
            if self.side_taken {
                return Err("taken".into());
            }
            Ok(())
        }
        fn arm(&mut self) -> Result<Option<Release>, String> {
            self.hit("arm")?;
            Ok(match &self.arm_after {
                Some((n, body)) if self.hold_pauses >= *n => Some((body.clone(), (0, 1))),
                _ => None,
            })
        }
        fn drain(&mut self) -> Result<Option<Release>, String> {
            self.hit("drain")?;
            Ok(match &self.drain_after {
                Some((n, body)) if self.hold_pauses >= *n => Some((body.clone(), (0, 1))),
                _ => None,
            })
        }
        fn joined_allocation(&mut self) -> Result<(u64, u64), String> {
            self.alloc_nows = self.nows;
            self.hit("allocation")?;
            let (s, b) = self.allocation.unwrap_or((8, FAKE_BUDGET));
            if count(self, "allocation") > 1
                && let Some(b2) = self.second_budget
            {
                return Ok((s, b2));
            }
            Ok((s, b))
        }
        fn joined_initial(&mut self, _expected: &Drbd934State) -> Result<(), String> {
            self.hit("initial")
        }
        fn begin_quiet(&mut self) -> Result<(), String> {
            self.hit("begin-quiet")?;
            if self.quiet_used {
                return Err("quiet window reused".into());
            }
            self.quiet_used = true;
            self.pending_quiet = true;
            Ok(())
        }
        fn quiet_check(&mut self) -> Result<(), String> {
            self.hit("quiet-check")?;
            self.quiet_point()
        }
        fn quiet_finish(&mut self) -> Result<(), String> {
            self.hit("quiet-finish")?;
            let r = self.quiet_point();
            self.pending_quiet = false;
            r
        }
        fn initial(&mut self) -> Result<Option<Release>, String> {
            self.hit("pair-initial")?;
            let ino = if self
                .initial_replace_at
                .is_some_and(|n| count(self, "pair-initial") > n)
            {
                2
            } else {
                1
            };
            Ok(match &self.initial_after {
                Some((n, body)) if self.hold_pauses >= *n => Some((body.clone(), (0, ino))),
                _ => None,
            })
        }
        fn begin_watch(&mut self) -> Result<(), String> {
            self.hit("begin-watch")?;
            if self.pending_watch {
                return Err("duplicate watch begin".into());
            }
            self.pending_watch = true;
            Ok(())
        }
        fn watch(&mut self) -> Result<(Drbd934State, drbd_csi::genl::Refresh), String> {
            self.hit("watch")?;
            if !std::mem::take(&mut self.pending_watch) {
                return Err("no pending watch".into());
            }
            self.clock_ms += self.watch_ms;
            if let Some(k) = self.watch_fail {
                return Err(format!("{k:?}"));
            }
            let side = self.side.expect("pair only");
            let mut s = join::joined_state(
                &Pair::new_connect(
                    if side == plan::Side::Left {
                        HOST
                    } else {
                        "csi43"
                    },
                    HOST,
                    "csi43",
                )
                .unwrap(),
            );
            if let Some(m) = self.watch_drift {
                m(&mut s);
            }
            Ok((
                s,
                self.watch_reason.unwrap_or(drbd_csi::genl::Refresh::Event),
            ))
        }
    }

    fn connect_line(host: &str) -> String {
        Pair::new_connect(host, HOST, "csi43")
            .unwrap()
            .plan("v1 local\n")
    }

    /// Release after 1 pause, joined after 2 Connecting samples (4 join
    /// pauses, 5 in total). Left: disconnect on the 6th pause, drain on
    /// the 7th, never arm. Right: arm on the 6th, TearDown, Unconnected and
    /// two Connecting samples (pauses 7..=10), disconnect on the 11th,
    /// drain on the 12th.
    fn connect_fake(host: &str) -> Fake {
        let line = connect_line(host);
        let left = host == HOST;
        Fake {
            side: Some(if left {
                plan::Side::Left
            } else {
                plan::Side::Right
            }),
            connect_mode: true,
            join_after: 2,
            release_after: Some((1, format!("connect-v1 {line}"))),
            arm_after: (!left).then(|| (6, format!("arm-v1 {line}"))),
            disconnect_after: Some((if left { 6 } else { 11 }, format!("disconnect-v1 {line}"))),
            drain_after: Some((if left { 7 } else { 12 }, format!("drain-v1 {line}"))),
            retreat: vec![
                ConnectionState::TearDown,
                ConnectionState::Unconnected,
                ConnectionState::Connecting,
            ],
            step_ms: 100,
            ..Fake::default()
        }
    }

    fn run_connect_fake(f: &mut Fake, host: &str) -> Result<(), String> {
        let p = Pair::new_connect(host, HOST, "csi43").unwrap();
        join::connected(f, host, &p, &connect_line(host))
    }

    fn nth_call(f: &Fake, name: &str, n: usize) -> usize {
        f.calls
            .iter()
            .enumerate()
            .filter(|c| *c.1 == name)
            .nth(n)
            .unwrap()
            .0
    }

    #[test]
    fn connect_joins_then_disconnects_in_both_directions() {
        for host in [HOST, "csi43"] {
            let n = u8::from(host != HOST);
            assert_eq!(
                connect_line(host),
                format!("connect1 csi42 csi43 {n} v1 local\n")
            );
            let mut f = connect_fake(host);
            run_connect_fake(&mut f, host).unwrap();
            assert_eq!(f.sent, SEQUENCE);
            let tag = format!("csi42 csi43 {n}\n");
            let lines: &[&str] = if n == 0 {
                &["Ready", "WhileJoined", "Joined", "Disconnected"]
            } else {
                &[
                    "Ready",
                    "WhileJoined",
                    "Joined",
                    "Armed",
                    "Waiting",
                    "Disconnected",
                ]
            };
            let want: Vec<String> = lines
                .iter()
                .map(|l| match *l {
                    "WhileJoined" => {
                        format!("WhileJoined mapped_bytes=4096 budget_bytes={FAKE_BUDGET}\n")
                    }
                    l => format!("{l} {tag}"),
                })
                .collect();
            assert_eq!(f.readies, want);
            // Exactly one measurement, strictly between the two exact
            // joined gates (the last two stage-6 samples before it and
            // after it), and the line follows the second gate.
            assert_eq!(count(&f, "allocation"), 1);
            let a = nth_call(&f, "allocation", 0);
            let while_joined = nth_call(&f, "ready", 1);
            assert!(f.calls[a + 1..while_joined].contains(&"state"));
            assert!(f.calls[a + 1..while_joined].contains(&"capacity"));
            assert!(f.calls[a + 1..while_joined].contains(&"attached"));
            assert!(!f.calls[a + 1..while_joined].contains(&"send"));
            assert_eq!(nth_call(&f, "ready", 2), while_joined + 1);
            assert_eq!(count(&f, "side"), 2);
            assert_eq!(f.hold_pauses, if n == 0 { 7 } else { 12 });
            // Nothing sent between Ready and Connect; Connect follows the
            // second bind check; Disconnect only after Joined (and, on the
            // right, after Waiting); nothing between Disconnected and the
            // first reverse send.
            let ready = nth_call(&f, "ready", 0);
            let joined = nth_call(&f, "ready", 1);
            let connect = nth_call(&f, "send", CONNECT);
            let disconnect = nth_call(&f, "send", CONNECT + 1);
            let last_ready = nth_call(&f, "ready", lines.len() - 1);
            assert!(f.calls[ready..connect].contains(&"side"));
            assert!(nth_call(&f, "send", CONNECT - 1) < ready);
            assert!(!f.calls[connect + 1..joined].contains(&"send"));
            assert!(disconnect > joined);
            assert!(nth_call(&f, "send", CONNECT + 2) > last_ready);
            if n == 1 {
                assert!(disconnect > nth_call(&f, "ready", 4));
            }
            // The other modes are unchanged and refuse this pair.
            let p = Pair::new_connect(host, HOST, "csi43").unwrap();
            assert!(paired(&mut Fake::default(), host, &p).is_err());
            assert!(held(&mut Fake::default(), host, &p, &connect_line(host)).is_err());
        }
        // A tolerated Disconnecting transient settles.
        let mut f = connect_fake(HOST);
        f.transient = Some((7, 0..2, ConnectionState::Disconnecting));
        run_connect_fake(&mut f, HOST).unwrap();
        assert_eq!(count(&f, "pause"), 2);
    }

    fn agree_line(host: &str) -> String {
        Pair::new_agree(host, HOST, "csi43")
            .unwrap()
            .plan("v1 local\n")
    }

    /// `connect_fake` with `-v2` bodies and `pair-initial` on the 6th
    /// pause; every later approval one pause later.
    fn agree_fake(host: &str) -> Fake {
        let line = agree_line(host);
        let left = host == HOST;
        let (n, peer) = if left { (0, 1) } else { (1, 0) };
        Fake {
            release_after: Some((1, format!("connect-v2 {n} {line}"))),
            initial_after: Some((6, format!("initial-v1 {peer} {line}"))),
            arm_after: (!left).then(|| (7, format!("arm-v2 {n} {line}"))),
            disconnect_after: Some((
                if left { 7 } else { 12 },
                format!("disconnect-v2 {n} {line}"),
            )),
            drain_after: Some((if left { 8 } else { 13 }, format!("drain-v2 {n} {line}"))),
            ..connect_fake(host)
        }
    }

    fn run_agree_fake(f: &mut Fake, host: &str) -> Result<(), String> {
        let p = Pair::new_agree(host, HOST, "csi43").unwrap();
        join::connected(f, host, &p, &agree_line(host))
    }

    fn terminal(f: &mut Fake, host: &str, edit: impl FnOnce(&mut Vec<u8>)) -> Result<(), String> {
        let p = Pair::new_stop(host, HOST, "csi43")?;
        let run = "0123456789abcdef0123456789abcdef";
        let line = format!("agree2 {run} simulated-plan\n");
        join::stop::stopped(f, host, &p, &line, Some(run), |remaining, limit| {
            assert!(remaining <= HOLD_LIMIT);
            let mut input = format!("Stop-v1 {} {line}", p.local_index()).into_bytes();
            assert_eq!(limit, input.len() + 1);
            edit(&mut input);
            Ok(input)
        })
    }

    #[test]
    fn terminal_only_reverses_under_the_original_window() {
        for host in [HOST, "csi43"] {
            let pair = Pair::new_stop(host, HOST, "csi43").unwrap();
            let fresh = || Fake {
                side: Some(pair.side),
                step_ms: 10,
                ..Fake::default()
            };
            let mut ok = fresh();
            assert!(join::connected(&mut ok, host, &pair, "agree1 bad\n").is_err());
            assert!(
                join::stop::stopped(
                    &mut ok,
                    host,
                    &pair,
                    "agree1 bad\n",
                    None,
                    |_, _| unreachable!()
                )
                .is_err()
            );
            assert!(ok.calls.is_empty());
            terminal(&mut ok, host, |_| {}).unwrap();
            assert_eq!(ok.sent, [&SEQUENCE[..5], &SEQUENCE[7..]].concat());
            assert_eq!(
                ok.readies,
                [format!("Ready {HOST} csi43 {}\n", pair.local_index())]
            );
            assert_eq!(ok.hold_pauses, 0);
            assert!(ok.pending_watch && ok.quiet_used && !ok.pending_quiet);
            for (i, _, w) in &ok.windows {
                assert_eq!(w.is_some(), *i >= 5);
            }
            for i in 5..10 {
                let mut late = Fake {
                    dispatch_ms: Some((i, 60_000)),
                    ..fresh()
                };
                assert!(terminal(&mut late, host, |_| {}).is_err());
                assert_eq!(late.sent, ok.sent[..i]);
                let mut lost = Fake {
                    lose_reply: Some(i + 3),
                    ..fresh()
                };
                assert!(terminal(&mut lost, host, |_| {}).is_err());
                assert_eq!(lost.sent, ok.sent[..=i]);
                assert_eq!(lost.recoveries, 1);
            }
            // Every fallible observation and send, including postchecks.
            for i in 0..ok.calls.len() {
                let mut fail = Fake {
                    fail_at: Some(i),
                    ..fresh()
                };
                assert!(terminal(&mut fail, host, |_| {}).is_err(), "{i}");
                assert_eq!(fail.calls, ok.calls[..=i]);
            }
        }
    }

    #[test]
    fn terminal_rejects_bad_input_or_activity_before_reversing() {
        for host in [HOST, "csi43"] {
            let pair = Pair::new_stop(host, HOST, "csi43").unwrap();
            let fresh = || Fake {
                side: Some(pair.side),
                ..Fake::default()
            };
            for edit in 0..6 {
                let mut f = fresh();
                assert!(
                    terminal(&mut f, host, |v| match edit {
                        0 => v.clear(),
                        1 => v.push(0),
                        2 => v[8] ^= 1,
                        3 => v[17] ^= 1,
                        4 => {
                            v.pop();
                        }
                        _ => *v = b"connect-v2 0 stale\n".to_vec(),
                    })
                    .is_err()
                );
                assert_eq!(f.sent, SEQUENCE[..5]);
            }
            let mut marker = Fake {
                pre_release: true,
                ..fresh()
            };
            assert!(terminal(&mut marker, host, |_| unreachable!()).is_err());
            assert!(marker.sent.is_empty());
            for n in 0..5 {
                let mut f = Fake {
                    quiet_loss: Some(n),
                    ..fresh()
                };
                assert!(terminal(&mut f, host, |_| {}).is_err());
                assert_eq!(f.sent, SEQUENCE[..5]);
            }
        }
    }

    #[test]
    fn late_dispatch_stops_at_the_exact_send() {
        for host in [HOST, "csi43"] {
            let mut ok = agree_fake(host);
            run_agree_fake(&mut ok, host).unwrap();
            assert_eq!(ok.sent, SEQUENCE);
            let late = |at: usize, ms: u64| {
                let mut f = agree_fake(host);
                f.dispatch_ms = Some((at, ms));
                let r = run_agree_fake(&mut f, host);
                (r, f)
            };
            let stopped = |f: &Fake, at: usize, what: &str| {
                assert_eq!(f.sent[..], SEQUENCE[..at], "{host} {at} {what}");
                assert_eq!(count(f, "send"), at, "{host} {at} {what}");
                // Refused at entry to send `at`: no call after the guard.
                assert_eq!(f.windows.last().unwrap().0, at, "{host} {at} {what}");
                // Identical to the successful trace up to that send; no
                // earlier check refused and nothing ran afterwards.
                let s = nth_call(&ok, "send", at);
                assert_eq!(f.calls[..], ok.calls[..s], "{host} {at} {what}");
            };
            use std::time::Duration;
            for at in 0..SEQUENCE.len() {
                let (_, _, window) = ok.windows[at];
                // One millisecond past the freshness policy: refused here.
                let (r, f) = late(at, 5001);
                assert!(r.is_err(), "{host} {at} 5001");
                stopped(&f, at, "5001");
                // Exactly 5000 is fresh; legal unless the window forbids it.
                let (r, f) = late(at, 5000);
                match window {
                    None => {
                        r.unwrap();
                        assert_eq!(f.sent, SEQUENCE, "{host} {at} 5000");
                    }
                    Some((_, deadline)) => {
                        let sample = Duration::from_millis(ok.windows[at].1);
                        if sample + Duration::from_millis(5000) < deadline {
                            r.unwrap();
                            assert_eq!(f.sent, SEQUENCE, "{host} {at} 5000");
                        } else {
                            assert!(r.is_err(), "{host} {at} 5000");
                            stopped(&f, at, "5000 window");
                        }
                    }
                }
            }
            // Exact hold deadline with a fresh sample, Connect and Disconnect.
            let mut timed = 0;
            for &(at, clock, window) in &ok.windows {
                let Some((last, deadline)) = window else {
                    continue;
                };
                timed += 1;
                let now = Duration::from_millis(clock);
                assert!(last <= now && now < deadline, "{host} {at}");
                // A full hold can outlast the freshness policy. Isolate
                // the deadline with a fresh sample in the actual window.
                let fresh = deadline - Duration::from_millis(1);
                let ms = u64::try_from(fresh.as_millis()).unwrap();
                assert!(timing::send_guard(deadline, fresh, Some(ms), window).is_err());
                timing::send_guard(fresh, fresh, Some(ms), window).unwrap();
            }
            assert_eq!(timed, 2, "{host}: Connect and Disconnect");
        }
    }

    #[test]
    fn agree_observes_initial_twice_then_tears_down_both_sides() {
        for host in [HOST, "csi43"] {
            let n = u8::from(host != HOST);
            let mut f = agree_fake(host);
            run_agree_fake(&mut f, host).unwrap();
            assert_eq!(f.sent, SEQUENCE);
            let tag = format!("csi42 csi43 {n}\n");
            let joined = f.readies.iter().position(|r| *r == format!("Joined {tag}"));
            let initial = f
                .readies
                .iter()
                .position(|r| *r == format!("Initial {tag}"));
            assert_eq!(initial, joined.map(|j| j + 1));
            // The fake must see two lineage checks and two allocations.
            assert_eq!(count(&f, "initial"), 2);
            assert_eq!(count(&f, "allocation"), 2);
            // Nothing sent between Joined and Initial; the second lineage
            // sample follows the accepted relay.
            let j = nth_call(&f, "ready", joined.unwrap());
            let i = nth_call(&f, "ready", initial.unwrap());
            assert!(!f.calls[j..i].contains(&"send"));
            let second = nth_call(&f, "initial", 1);
            assert!(j < second && second < i);
            assert!(
                f.calls[j..second]
                    .iter()
                    .filter(|&&c| c == "pair-initial")
                    .count()
                    >= 2
            );
            assert!(nth_call(&f, "send", CONNECT + 1) > i);
            if n == 1 {
                assert!(nth_call(&f, "ready", initial.unwrap() + 1) > i);
                assert!(f.readies[initial.unwrap() + 1].starts_with("Armed "));
            }
            assert_eq!(f.hold_pauses, if n == 0 { 8 } else { 13 });
        }
        // Legacy connect never reads the relay.
        let mut f = connect_fake(HOST);
        run_connect_fake(&mut f, HOST).unwrap();
        assert_eq!(count(&f, "pair-initial"), 0);
    }

    #[test]
    fn agree_watch_begins_before_ready_and_is_consumed_once_before_initial() {
        use drbd_csi::genl::Refresh;
        for host in [HOST, "csi43"] {
            for reason in [
                Refresh::Timeout,
                Refresh::Event,
                Refresh::Overflow,
                Refresh::AmbiguousAck,
            ] {
                let mut f = Fake {
                    watch_reason: Some(reason),
                    ..agree_fake(host)
                };
                run_agree_fake(&mut f, host).unwrap();
                assert_eq!(f.sent, SEQUENCE);
                assert_eq!(count(&f, "begin-watch"), 1);
                assert_eq!(count(&f, "watch"), 1);
                assert!(!f.pending_watch);
                let b = nth_call(&f, "begin-watch", 0);
                let ready = nth_call(&f, "ready", 0);
                assert!(f.readies[0].starts_with("Ready "));
                // After the last forward send and the stage-5 hold; the
                // Ready gates are repeated after begin.
                assert!(nth_call(&f, "send", CONNECT - 1) < b && b < ready);
                for gate in ["state", "attached", "capacity", "side", "release"] {
                    assert!(f.calls[b..ready].contains(&gate), "{gate}");
                }
                // The watch is consumed after both Joined relays, before Initial.
                let joined = f
                    .readies
                    .iter()
                    .position(|r| r.starts_with("Joined "))
                    .unwrap();
                let initial = f
                    .readies
                    .iter()
                    .position(|r| r.starts_with("Initial "))
                    .unwrap();
                let w = nth_call(&f, "watch", 0);
                assert!(nth_call(&f, "ready", joined) < w && w < nth_call(&f, "ready", initial));
                assert!(nth_call(&f, "send", CONNECT) > ready);
            }
        }
        // Legacy connect never begins or consumes a watch.
        let mut f = connect_fake(HOST);
        run_connect_fake(&mut f, HOST).unwrap();
        assert_eq!(count(&f, "begin-watch"), 0);
        assert_eq!(count(&f, "watch"), 0);
    }

    #[test]
    fn agree_watch_begin_refusals_stop_before_ready_and_connect() {
        for host in [HOST, "csi43"] {
            // Begin (setup, baseline or drift) failure, and duplicate begin.
            let mut a = Fake {
                fail_named: Some(("begin-watch", 0)),
                ..agree_fake(host)
            };
            let mut b = Fake {
                pending_watch: true,
                ..agree_fake(host)
            };
            for (f, want) in [(&mut a, "injected"), (&mut b, "duplicate watch begin")] {
                let e = run_agree_fake(f, host).unwrap_err();
                assert!(
                    e.contains("joined watch begin failed") && e.contains(want),
                    "{e}"
                );
                assert_eq!(f.sent, SEQUENCE[..CONNECT]);
                assert!(f.readies.is_empty());
                assert_eq!(count(f, "watch"), 0);
            }
            // A failing repeated Ready gate after begin: no Ready, no Connect.
            let ok = {
                let mut f = agree_fake(host);
                run_agree_fake(&mut f, host).unwrap();
                f
            };
            let b = nth_call(&ok, "begin-watch", 0);
            for name in ["state", "attached", "capacity", "side", "release"] {
                let k = ok.calls[..b].iter().filter(|&&c| c == name).count();
                let mut f = agree_fake(host);
                f.fail_named = Some((name, k));
                assert!(run_agree_fake(&mut f, host).is_err());
                assert_eq!(f.sent, SEQUENCE[..CONNECT]);
                assert!(f.readies.is_empty());
            }
        }
        // Missing pending watch: no fallback subscription.
        let mut f = agree_fake(HOST);
        assert_eq!(f.watch().unwrap_err(), "no pending watch");
    }

    #[test]
    fn agree_quiet_window_spans_retained_joined_observations() {
        for host in [HOST, "csi43"] {
            let mut f = agree_fake(host);
            run_agree_fake(&mut f, host).unwrap();
            assert_eq!(f.sent, SEQUENCE);
            assert_eq!(count(&f, "begin-quiet"), 1);
            assert_eq!(count(&f, "quiet-check"), 2);
            assert_eq!(count(&f, "quiet-finish"), 1);
            assert!(!f.pending_quiet);
            assert!(f.readies[1].starts_with("WhileJoined "));
            assert!(f.readies[2].starts_with("Joined "));
            assert!(f.readies[3].starts_with("Initial "));
            let b = nth_call(&f, "begin-quiet", 0);
            let first = nth_call(&f, "initial", 0);
            // After Connect, before the first retained joined_initial, with
            // the state gate reconfirmed after subscription.
            assert!(nth_call(&f, "send", CONNECT) < b && b < first);
            assert!(f.calls[b..first].contains(&"state"));
            assert!(nth_call(&f, "quiet-check", 0) < nth_call(&f, "ready", 1));
            assert!(nth_call(&f, "ready", 1) < nth_call(&f, "quiet-check", 1));
            assert!(nth_call(&f, "quiet-check", 1) < nth_call(&f, "ready", 2));
            let fin = nth_call(&f, "quiet-finish", 0);
            assert!(nth_call(&f, "initial", 1) < fin && nth_call(&f, "watch", 0) < fin);
            assert!(nth_call(&f, "allocation", 1) < fin);
            assert!(fin < nth_call(&f, "ready", 3));
            assert!(!f.calls[fin..nth_call(&f, "ready", 3)].contains(&"send"));
            // The pre-Ready trial watch stays independent.
            assert_eq!(count(&f, "begin-watch"), 1);
            assert!(nth_call(&f, "begin-watch", 0) < nth_call(&f, "ready", 0));
        }
        // Non-agreement callers keep existing behavior.
        let mut f = connect_fake(HOST);
        run_connect_fake(&mut f, HOST).unwrap();
        for name in ["begin-quiet", "quiet-check", "quiet-finish"] {
            assert_eq!(count(&f, name), 0, "{name}");
        }
        // Missing window: no fallback.
        let mut f = agree_fake(HOST);
        assert_eq!(f.quiet_check().unwrap_err(), "no pending quiet window");
        assert_eq!(f.quiet_finish().unwrap_err(), "no pending quiet window");
    }

    #[test]
    fn agree_quiet_window_failures_stop_the_spent_trial() {
        for host in [HOST, "csi43"] {
            // Begin failure and reused window: before any retained sample.
            let mut a = Fake {
                fail_named: Some(("begin-quiet", 0)),
                ..agree_fake(host)
            };
            let mut b = Fake {
                quiet_used: true,
                ..agree_fake(host)
            };
            for (f, want) in [(&mut a, "injected"), (&mut b, "quiet window reused")] {
                let e = run_agree_fake(f, host).unwrap_err();
                assert!(
                    e.contains("quiet window begin failed") && e.contains(want),
                    "{e}"
                );
                assert_eq!(f.sent, SEQUENCE[..=CONNECT]);
                assert_eq!(f.readies.len(), 1);
                assert_eq!(count(f, "initial"), 0);
                assert_eq!(count(f, "allocation"), 0);
            }
            // Arrival or loss at each checkpoint, first through last, even
            // though every snapshot stays identical.
            for (n, lines) in [(0, 1), (1, 2), (2, 3)] {
                let mut f = Fake {
                    quiet_loss: Some(n),
                    ..agree_fake(host)
                };
                let e = run_agree_fake(&mut f, host).unwrap_err();
                assert!(e.contains("quiet window: InvalidData"), "{e}");
                assert_eq!(f.sent, SEQUENCE[..=CONNECT]);
                assert_eq!(f.readies.len(), lines);
                assert!(!f.readies.iter().any(|r| r.starts_with("Initial ")));
                let last = *f.calls.last().unwrap();
                assert!(last == "quiet-check" || last == "quiet-finish", "{last}");
                if n == 2 {
                    stopped_after_joined(&f, &e, "quiet window");
                }
            }
            // A failing post-subscription state gate stops before any
            // retained sample.
            let ok = {
                let mut f = agree_fake(host);
                run_agree_fake(&mut f, host).unwrap();
                f
            };
            let k = nth_call(&ok, "begin-quiet", 0);
            let first = nth_call(&ok, "initial", 0);
            let mut f = agree_fake(host);
            f.fail_named = Some((
                "state",
                ok.calls[..k].iter().filter(|&&c| c == "state").count(),
            ));
            assert!(run_agree_fake(&mut f, host).is_err());
            assert_eq!(count(&f, "initial"), 0, "reconfirm gate {k} {first}");
            assert_eq!(f.sent, SEQUENCE[..=CONNECT]);
        }
    }

    /// The run stopped after Joined: Connect was the last send and no
    /// Initial line was flushed.
    fn stopped_after_joined(f: &Fake, err: &str, want: &str) {
        assert!(err.contains(want), "{err}");
        assert_eq!(f.sent, SEQUENCE[..=CONNECT]);
        assert!(!f.readies.iter().any(|r| r.starts_with("Initial ")));
        assert!(f.readies.iter().any(|r| r.starts_with("Joined ")));
    }

    #[test]
    fn agree_initial_refusals_spend_nothing_further() {
        for host in [HOST, "csi43"] {
            let line = agree_line(host);
            let (n, peer) = if host == HOST { (0, 1) } else { (1, 0) };
            // Missing relay (peer exited or never joined).
            let mut f = Fake {
                initial_after: None,
                arm_after: None,
                disconnect_after: None,
                drain_after: None,
                step_ms: 1,
                ..agree_fake(host)
            };
            let e = run_agree_fake(&mut f, host).unwrap_err();
            stopped_after_joined(&f, &e, "initial approval samples exhausted");
            // Malformed, own-side, legacy-shaped, unterminated or for
            // another plan.
            for body in [
                format!("initial-v1 {n} {line}"),
                format!("initial-v1 {peer} {}", line.trim_end()),
                format!("initial-v2 {peer} {line}"),
                format!("connect-v2 {n} {line}"),
                format!(
                    "initial-v1 {peer} {}",
                    agree_line(if n == 0 { "csi43" } else { HOST })
                ),
            ] {
                let mut f = Fake {
                    initial_after: Some((6, body)),
                    ..agree_fake(host)
                };
                let e = run_agree_fake(&mut f, host).unwrap_err();
                stopped_after_joined(&f, &e, "foreign initial approval");
            }
            // Early: present before Ready.
            let mut f = Fake {
                initial_after: Some((0, format!("initial-v1 {peer} {line}"))),
                ..agree_fake(host)
            };
            let e = run_agree_fake(&mut f, host).unwrap_err();
            assert!(e.contains("initial present early"), "{e}");
            assert!(f.sent.is_empty());
            // Early during the join wait.
            let mut f = Fake {
                initial_after: Some((3, format!("initial-v1 {peer} {line}"))),
                ..agree_fake(host)
            };
            let e = run_agree_fake(&mut f, host).unwrap_err();
            assert!(e.contains("initial present early"), "{e}");
            assert_eq!(f.sent, SEQUENCE[..=CONNECT]);
            assert!(!f.readies.iter().any(|r| r.starts_with("Joined ")));
            // Second lineage sample refused.
            let mut f = Fake {
                fail_named: Some(("initial", 1)),
                ..agree_fake(host)
            };
            let e = run_agree_fake(&mut f, host).unwrap_err();
            stopped_after_joined(&f, &e, "second joined initial");
            // Charge drift between the two allocations.
            let mut f = Fake {
                second_budget: Some(FAKE_BUDGET + 1),
                ..agree_fake(host)
            };
            let e = run_agree_fake(&mut f, host).unwrap_err();
            stopped_after_joined(&f, &e, "joined charge drifted");
            // Output failure on the Initial line.
            let mut f = agree_fake(host);
            f.fail_named = Some(("ready", 3));
            let e = run_agree_fake(&mut f, host).unwrap_err();
            assert_eq!(e, "injected");
            assert!(f.readies[3].starts_with("Initial "));
            assert_eq!(f.sent, SEQUENCE[..=CONNECT]);
            // Disconnect visible before the observation.
            let mut f = Fake {
                initial_after: Some((7, format!("initial-v1 {peer} {line}"))),
                disconnect_after: Some((6, format!("disconnect-v2 {n} {line}"))),
                ..agree_fake(host)
            };
            let e = run_agree_fake(&mut f, host).unwrap_err();
            assert!(e.contains("disconnect present early"), "{e}");
            assert_eq!(f.sent, SEQUENCE[..=CONNECT]);
            // Substituted after acceptance: the last relay read differs.
            let mut ok = agree_fake(host);
            run_agree_fake(&mut ok, host).unwrap();
            let reads = count(&ok, "pair-initial");
            let mut f = Fake {
                initial_replace_at: Some(reads - 1),
                ..agree_fake(host)
            };
            let e = run_agree_fake(&mut f, host).unwrap_err();
            assert!(e.contains("initial changed"), "{e}");
            assert_ne!(f.sent, SEQUENCE);
            assert!(f.readies.iter().any(|r| r.starts_with("Initial ")));
        }
        // Right only: arm visible before the relay is refused.
        let line = agree_line("csi43");
        let mut f = Fake {
            arm_after: Some((6, format!("arm-v2 1 {line}"))),
            initial_after: Some((7, format!("initial-v1 0 {line}"))),
            ..agree_fake("csi43")
        };
        let e = run_agree_fake(&mut f, "csi43").unwrap_err();
        assert!(e.contains("arm present early"), "{e}");
        assert_eq!(f.sent, SEQUENCE[..=CONNECT]);
    }

    #[test]
    fn agree_watch_once_between_relay_and_second_lineage() {
        use drbd_csi::genl::Refresh;
        for host in [HOST, "csi43"] {
            for reason in [
                Refresh::Event,
                Refresh::Overflow,
                Refresh::Timeout,
                Refresh::AmbiguousAck,
            ] {
                let mut f = Fake {
                    watch_reason: Some(reason),
                    ..agree_fake(host)
                };
                run_agree_fake(&mut f, host).unwrap();
                assert_eq!(f.sent, SEQUENCE);
                assert_eq!(count(&f, "watch"), 1);
                let w = nth_call(&f, "watch", 0);
                // After the accepted relay (two reads), before the second
                // lineage sample, allocation and Initial; nothing sent.
                assert!(
                    f.calls[..w]
                        .iter()
                        .filter(|&&c| c == "pair-initial")
                        .count()
                        >= 2
                );
                assert!(w < nth_call(&f, "initial", 1));
                assert!(w > nth_call(&f, "initial", 0));
                assert!(w > nth_call(&f, "allocation", 0));
                assert!(w < nth_call(&f, "allocation", 1));
                assert!(w > nth_call(&f, "send", CONNECT));
                assert!(w < nth_call(&f, "send", CONNECT + 1));
                // Full gate rechecked between the watch and lineage.
                let second = nth_call(&f, "initial", 1);
                for c in ["state", "attached", "capacity", "pair-initial", "release"] {
                    assert!(f.calls[w..second].contains(&c), "{c}");
                }
                // Protocol lines unchanged.
                assert!(!f.readies.iter().any(|r| r.contains("watch")));
            }
        }
        // Legacy connect never watches.
        let mut f = connect_fake(HOST);
        run_connect_fake(&mut f, HOST).unwrap();
        assert_eq!(count(&f, "watch"), 0);
    }

    #[test]
    fn agree_watch_refusals_stop_spent_before_initial() {
        use drbd_csi::genl::Refresh;
        for host in [HOST, "csi43"] {
            let refused = |f: &mut Fake, want: &str| {
                let e = run_agree_fake(f, host).unwrap_err();
                stopped_after_joined(f, &e, want);
                assert_eq!(count(f, "watch"), 1);
                // No second lineage sample or allocation after refusal.
                assert_eq!(count(f, "initial"), 1);
                assert_eq!(count(f, "allocation"), 1);
            };
            // Recovery is never an accepted wake.
            let mut f = Fake {
                watch_reason: Some(Refresh::Recovery),
                ..agree_fake(host)
            };
            refused(&mut f, "unexpected recovery");
            // Read failures carry only the error kind.
            for k in [
                std::io::ErrorKind::TimedOut,
                std::io::ErrorKind::Interrupted,
                std::io::ErrorKind::InvalidData,
            ] {
                let mut f = Fake {
                    watch_fail: Some(k),
                    ..agree_fake(host)
                };
                refused(&mut f, &format!("joined watch failed: {k:?}"));
            }
            // Drift in each table, lost rows, wrong snapshot.
            let drifts: [fn(&mut Drbd934State); 6] = [
                |s| s.resources[0].role = Role::Primary,
                |s| s.devices[0].quorum = true,
                |s| s.connections[0].state = ConnectionState::Connecting,
                |s| s.peer_devices[0].replication = ReplicationState::Off,
                |s| s.peer_devices.clear(),
                |s| {
                    s.resources.clear();
                    s.devices.clear();
                    s.connections.clear();
                    s.peer_devices.clear();
                },
            ];
            for d in drifts {
                for reason in [Refresh::Event, Refresh::Timeout] {
                    let mut f = Fake {
                        watch_drift: Some(d),
                        watch_reason: Some(reason),
                        ..agree_fake(host)
                    };
                    refused(&mut f, "drifted during joined watch");
                }
            }
            // Deadline elapsed while blocked: a timeout is not success.
            let mut f = Fake {
                watch_ms: 60_000,
                watch_reason: Some(Refresh::Timeout),
                ..agree_fake(host)
            };
            let e = run_agree_fake(&mut f, host).unwrap_err();
            stopped_after_joined(&f, &e, "");
            assert_eq!(count(&f, "initial"), 1);
            // Clock regressed across the watch.
            let mut ok = agree_fake(host);
            run_agree_fake(&mut ok, host).unwrap();
            let w = nth_call(&ok, "watch", 0);
            let nows_before = {
                let mut g = agree_fake(host);
                g.fail_named = Some(("watch", 0));
                let _ = run_agree_fake(&mut g, host);
                g.nows
            };
            let mut f = Fake {
                regress_after: Some(nows_before),
                ..agree_fake(host)
            };
            let e = run_agree_fake(&mut f, host).unwrap_err();
            stopped_after_joined(&f, &e, "");
            assert_eq!(count(&f, "watch"), 1);
            // After-watch gate failures: the first such call after the watch.
            for name in ["state", "attached", "capacity", "pair-initial", "release"] {
                let k = ok.calls[..w].iter().filter(|&&c| c == name).count();
                let mut f = agree_fake(host);
                f.fail_named = Some((name, k));
                refused(&mut f, "injected");
            }
        }
    }

    /// Runs a refused join and checks it stopped at the offending sample:
    /// Connect was the last send, only Ready was flushed, `pauses` hold
    /// pauses and `gates` joined gates (initial/allocation) were spent.
    fn refused_join(host: &str, f: &mut Fake, pauses: usize, gates: usize) -> String {
        let e = run_connect_fake(f, host).unwrap_err();
        assert!(e.starts_with(join::JOIN_PREFIX), "{e}");
        assert!(e.len() <= join::JOIN_DIAG_MAX, "{e}");
        assert_eq!(f.sent, SEQUENCE[..=CONNECT]);
        assert_eq!(f.readies.len(), 1);
        assert!(f.readies[0].starts_with("Ready "));
        assert_eq!(f.hold_pauses, pauses);
        assert_eq!(count(f, "initial"), gates);
        assert_eq!(count(f, "allocation"), gates);
        assert_eq!(f.calls.last(), Some(&"state"));
        assert!(!e.contains(HOST) && !e.contains("csi43"), "{e}");
        e
    }

    #[test]
    fn join_refusals_are_diagnosed_in_both_directions() {
        for host in [HOST, "csi43"] {
            // Mixed dump: Connected while the peer device is still Off and
            // the peer role unknown, on the first join sample.
            let mut f = connect_fake(host);
            f.drift = Some((6, |s| {
                for c in &mut s.connections {
                    c.state = ConnectionState::Connected;
                    c.peer_role = None;
                }
            }));
            let e = refused_join(host, &mut f, 2, 0);
            for want in [
                "(attempt 1, prior_joined=false; rows r=1 d=1 c=1 p=1",
                "role=Secondary",
                "conn=Connected",
                "peer_role=None",
                "repl=Off",
                "open=false",
                "quorum=false",
                "susp=false",
                "fail_io=false",
                "rs_user=false",
                "peer_diskless=false",
                "match name=true minor=true volume=true peer_id=true policy=true \
                 policy1=true standalone=true loopback=true left=true right=true)",
            ] {
                assert!(e.contains(want), "{want}: {e}");
            }

            // Unknown peer role with an otherwise joined dump.
            let mut f = connect_fake(host);
            f.drift = Some((6, |s| {
                for c in &mut s.connections {
                    c.state = ConnectionState::Connected;
                    c.peer_role = None;
                }
                for p in &mut s.peer_devices {
                    p.replication = ReplicationState::Established;
                    p.peer_disk = Some(DiskState::Inconsistent);
                }
            }));
            let e = refused_join(host, &mut f, 2, 0);
            assert!(e.contains("peer_role=None"), "{e}");
            assert!(e.contains("repl=Established"), "{e}");
            assert!(e.contains("peer_disk=Some(Inconsistent)"), "{e}");

            // Regression after one exact joined sample (stage-6 reads 0, 1
            // Connecting, 2 joined, 3 regressed): the first gate was spent.
            let mut f = connect_fake(host);
            f.transient = Some((6, 3..4, ConnectionState::Connecting));
            let e = refused_join(host, &mut f, 5, 1);
            assert!(e.contains("(attempt 4, prior_joined=true;"), "{e}");
            assert!(e.contains("conn=Connecting"), "{e}");
            assert!(e.contains("peer_role=Some(Secondary)"), "{e}");
            assert!(e.contains("repl=Established"), "{e}");

            // Profile flag flip is explained by a match boolean.
            let mut f = connect_fake(host);
            f.drift = Some((6, |s| {
                for c in &mut s.connections {
                    c.pair_left_profile = !c.pair_left_profile;
                    c.pair_right_profile = !c.pair_right_profile;
                }
            }));
            let e = refused_join(host, &mut f, 2, 0);
            assert!(e.contains("left=false right=false)"), "{e}");
            assert!(e.contains("standalone=true loopback=true"), "{e}");
        }
    }

    #[test]
    fn join_shape_refusals_show_only_cardinalities() {
        for host in [HOST, "csi43"] {
            let mut f = connect_fake(host);
            f.drift = Some((6, |s| {
                let p = s.peer_devices[0].clone();
                s.peer_devices.push(p);
            }));
            let e = refused_join(host, &mut f, 2, 0);
            assert!(e.contains("rows r=1 d=1 c=1 p=2)"), "{e}");
            assert!(!e.contains("conn=") && !e.contains("match"), "{e}");

            let mut f = connect_fake(host);
            f.drift = Some((6, |s| s.connections.clear()));
            let e = refused_join(host, &mut f, 2, 0);
            assert!(e.contains("rows r=1 d=1 c=0 p=1)"), "{e}");
            assert!(!e.contains("conn="), "{e}");

            let mut f = connect_fake(host);
            f.drift = Some((6, |s| {
                s.resources.clear();
                s.devices.clear();
                s.connections.clear();
                s.peer_devices.clear();
            }));
            let e = refused_join(host, &mut f, 2, 0);
            assert!(e.ends_with("rows r=0 d=0 c=0 p=0)"), "{e}");
        }
    }

    #[test]
    fn join_refusal_redacts_foreign_identity_and_is_bounded() {
        for host in [HOST, "csi43"] {
            // Foreign resource (long canary) and minor/peer id, with the
            // otherwise exact joined fields after the second sample.
            let mut f = connect_fake(host);
            f.drift = Some((6, |s| {
                const CANARY: &str = "canary-7f3e-secret";
                for r in &mut s.resources {
                    r.name = CANARY.repeat(256);
                }
                for d in &mut s.devices {
                    d.resource = CANARY.repeat(256);
                    d.minor = 987_654;
                }
                for c in &mut s.connections {
                    c.resource = CANARY.into();
                    c.peer_node_id = 987_655;
                }
                for p in &mut s.peer_devices {
                    p.resource = CANARY.into();
                    p.minor = 987_656;
                    p.peer_node_id = 987_655;
                }
            }));
            let e = refused_join(host, &mut f, 2, 0);
            assert!(!e.contains("canary") && !e.contains("98765"), "{e}");
            assert!(
                e.contains("match name=false minor=false volume=true peer_id=false"),
                "{e}"
            );
            // Only a foreign minor.
            let mut f = connect_fake(host);
            f.drift = Some((6, |s| {
                for d in &mut s.devices {
                    d.minor = 987_654;
                }
            }));
            let e = refused_join(host, &mut f, 2, 0);
            assert!(!e.contains("98765"), "{e}");
            assert!(e.contains("match name=true minor=false volume=true"), "{e}");
        }
    }

    #[test]
    fn lost_reply_at_each_paired_step_stops_even_after_matching_refresh() {
        for host in [HOST, "csi43"] {
            for done in 1..=SEQUENCE.len() {
                let mut f = connect_fake(host);
                f.lose_reply = Some(done);
                let error = run_connect_fake(&mut f, host).unwrap_err();
                assert_eq!(f.sent, SEQUENCE[..done]);
                assert_eq!(f.recoveries, 1);
                assert!(f.calls.ends_with(&["send", "state"]));
                assert!(error.contains("TimedOut") && error.contains("Recovery"));
                assert!(!error.contains(HOST) && !error.contains("csi43"));
                // After NewPeer all four dumps are populated. Even the
                // empty result after DelResource cannot certify success.
                if done == 4 {
                    assert!(error.contains("resources=1 devices=1 connections=1 peer_devices=1"));
                } else if done == SEQUENCE.len() {
                    assert!(error.contains("resources=0 devices=0 connections=0 peer_devices=0"));
                }
            }
        }
    }

    #[test]
    fn connect_refuses_before_next_effect() {
        let check = |f: &mut Fake, sent: usize, what: &str| {
            assert!(run_connect_fake(f, HOST).is_err(), "{what}");
            assert_eq!(f.sent.len(), sent, "{what}");
            let last_send = f.calls.iter().rposition(|c| *c == "send");
            assert!(
                last_send.is_none_or(|s| s < f.calls.len() - 1) || what == "send",
                "{what}"
            );
        };
        let line = connect_line(HOST);
        // Precreated approvals: no effect at all.
        let mut f = connect_fake(HOST);
        f.disconnect_after = Some((0, format!("disconnect-v1 {line}")));
        check(&mut f, 0, "pre disconnect");
        let mut f = connect_fake(HOST);
        f.release_after = Some((0, format!("connect-v1 {line}")));
        check(&mut f, 0, "pre release");
        // Wrong first marker (hold format, other direction, truncated).
        for body in [
            format!("release-v1 {line}"),
            format!("connect-v1 {}", connect_line("csi43")),
            format!("connect-v1 {}", line.trim_end()),
        ] {
            let mut f = connect_fake(HOST);
            f.release_after = Some((1, body));
            check(&mut f, CONNECT, "release body");
        }
        // Occupied local address: no Ready, no Connect.
        let mut f = connect_fake(HOST);
        f.side_taken = true;
        check(&mut f, CONNECT, "side");
        assert!(f.readies.is_empty());
        // Slow blocking reads past the deadline.
        let mut f = connect_fake(HOST);
        f.step_ms = 61_000;
        check(&mut f, CONNECT, "slow");
        // Early disconnect approval (before Joined).
        let mut f = connect_fake(HOST);
        f.disconnect_after = Some((2, format!("disconnect-v1 {line}")));
        check(&mut f, CONNECT + 1, "early disconnect");
        assert_eq!(f.readies.len(), 1);
        // Wrong second marker.
        let mut f = connect_fake(HOST);
        f.disconnect_after = Some((6, format!("connect-v1 {line}")));
        check(&mut f, CONNECT + 1, "disconnect body");
        // Second marker replaced between its two confirmations.
        let first = {
            let mut ok = connect_fake(HOST);
            run_connect_fake(&mut ok, HOST).unwrap();
            let joined = nth_call(&ok, "ready", 2);
            ok.calls[..joined]
                .iter()
                .filter(|c| **c == "disconnect")
                .count()
        };
        let mut f = connect_fake(HOST);
        f.dis_replace_at = Some(first + 1);
        check(&mut f, CONNECT + 1, "disconnect replaced");
        // Never joins: bounded, no Disconnect.
        let mut f = connect_fake(HOST);
        f.join_after = usize::MAX;
        f.step_ms = 0;
        check(&mut f, CONNECT + 1, "no join");
        // Adverse joined states: connected drift, unknown or primary role,
        // resync, quorum, foreign disk, open, profile.
        let adverse: [fn(&mut Drbd934State); 7] = [
            |s| s.connections[0].peer_role = Some(Role::Primary),
            |s| s.peer_devices[0].replication = ReplicationState::StartingSyncS,
            |s| s.devices[0].quorum = true,
            |s| s.peer_devices[0].peer_disk = Some(DiskState::UpToDate),
            |s| s.devices[0].open = true,
            |s| s.connections[0].pair_left_profile ^= true,
            |s| s.peer_devices[0].resync_susp_user = true,
        ];
        for (i, m) in adverse.into_iter().enumerate() {
            let mut f = connect_fake(HOST);
            f.drift = Some((6, m));
            check(&mut f, CONNECT + 1, &format!("adverse {i}"));
            assert_eq!(*f.calls.last().unwrap(), "state");
        }
        // Ambiguous Connect send.
        let mut f = connect_fake(HOST);
        f.applies = true;
        f.fail_named = Some(("send", CONNECT));
        check(&mut f, CONNECT + 1, "send");
        // Capacity failure while held joined.
        let mut f = connect_fake(HOST);
        let mut ok = connect_fake(HOST);
        run_connect_fake(&mut ok, HOST).unwrap();
        let joined = nth_call(&ok, "ready", 1);
        let before = ok.calls[..joined]
            .iter()
            .filter(|c| **c == "capacity")
            .count();
        f.fail_named = Some(("capacity", before));
        check(&mut f, CONNECT + 1, "capacity");
        // Forward capacity failure: every gate before the Connect send,
        // derived from a successful trace (pre-send, postcheck and both
        // stage-2 vetoes); exact prefix and nothing after it.
        for host in [HOST, "csi43"] {
            let mut ok = connect_fake(host);
            run_connect_fake(&mut ok, host).unwrap();
            let vetoes = capacity_vetoes(&ok);
            assert_eq!(
                vetoes.iter().filter(|v| v.1 == 2).count(),
                3,
                "{host}: postcheck of stage 1 and both stage-2 vetoes"
            );
            for (k, n) in vetoes.into_iter().filter(|v| v.1 < CONNECT) {
                let mut f = connect_fake(host);
                f.fail_named = Some(("capacity", k));
                assert!(run_connect_fake(&mut f, host).is_err(), "forward {k}");
                assert_eq!(f.sent[..], SEQUENCE[..n], "forward {k}");
                assert_eq!(*f.calls.last().unwrap(), "capacity", "forward {k}");
                assert!(f.readies.is_empty(), "forward {k}");
            }
        }
        // Disconnect race: any other state after Disconnect halts.
        for state in [ConnectionState::Connected, ConnectionState::Connecting] {
            let mut f = connect_fake(HOST);
            f.transient = Some((7, 0..1, state));
            check(&mut f, CONNECT + 2, "race");
        }
    }

    #[test]
    fn connect_ordering_approvals_and_retained_disk() {
        const RIGHT: &str = "csi43";
        let line = |h| connect_line(h);
        let fails = |f: &mut Fake, host: &str, sent: usize, readies: usize, what: &str| {
            assert!(run_connect_fake(f, host).is_err(), "{what}");
            assert_eq!(f.sent.len(), sent, "{what}");
            assert_eq!(f.readies.len(), readies, "{what}");
        };
        // Any early marker before init: no effect at all.
        for (host, which) in [(HOST, 0), (RIGHT, 0), (HOST, 1), (RIGHT, 1)] {
            let mut f = connect_fake(host);
            let body = format!("{}-v1 {}", ["arm", "drain"][which], line(host));
            if which == 0 {
                f.arm_after = Some((0, body));
            } else {
                f.drain_after = Some((0, body));
            }
            fails(&mut f, host, 0, 0, "pre marker");
        }
        // Left: arm is always absent, even after Joined.
        let mut f = connect_fake(HOST);
        f.arm_after = Some((6, format!("arm-v1 {}", line(HOST))));
        fails(&mut f, HOST, CONNECT + 1, 3, "left arm");
        // Right: disconnect before Armed or before Waiting; drain early.
        for at in [6, 8] {
            let mut f = connect_fake(RIGHT);
            f.disconnect_after = Some((at, format!("disconnect-v1 {}", line(RIGHT))));
            fails(
                &mut f,
                RIGHT,
                CONNECT + 1,
                if at == 6 { 3 } else { 4 },
                "early dis",
            );
        }
        let mut f = connect_fake(RIGHT);
        f.drain_after = Some((9, format!("drain-v1 {}", line(RIGHT))));
        fails(&mut f, RIGHT, CONNECT + 1, 4, "early drain");
        // Right: missing, foreign or replaced arm; never sends Disconnect.
        let mut f = connect_fake(RIGHT);
        f.arm_after = None;
        f.step_ms = 0;
        fails(&mut f, RIGHT, CONNECT + 1, 3, "no arm");
        let mut f = connect_fake(RIGHT);
        f.arm_after = Some((6, format!("arm-v1 {}", line(HOST))));
        fails(&mut f, RIGHT, CONNECT + 1, 3, "foreign arm");
        // Right: backwards, skipped-to-joined or unknown transitions.
        for script in [
            vec![ConnectionState::Unconnected, ConnectionState::TearDown],
            vec![ConnectionState::Connecting, ConnectionState::Unconnected],
            vec![ConnectionState::TearDown, ConnectionState::Disconnecting],
            vec![ConnectionState::StandAlone],
        ] {
            let mut f = connect_fake(RIGHT);
            f.retreat = script;
            fails(&mut f, RIGHT, CONNECT + 1, 4, "retreat");
        }
        // Right: Connected without the joined role and replication halts.
        let mut f = connect_fake(RIGHT);
        f.retreat = vec![ConnectionState::Connected];
        fails(&mut f, RIGHT, CONNECT + 1, 4, "mixed joined");
        // Right: the peer never retreats (stays exactly joined); bounded
        // by the deadline, no Waiting and no Disconnect.
        let mut f = connect_fake(RIGHT);
        f.retreat = vec![ConnectionState::Connected];
        f.drift = Some((6, |s| {
            if s.connections[0].state == ConnectionState::Connected
                && s.connections[0].peer_role.is_none()
            {
                s.connections[0].peer_role = Some(Role::Secondary);
                s.peer_devices[0].replication = ReplicationState::Established;
            }
        }));
        f.disconnect_after = None;
        f.drain_after = None;
        assert!(
            run_connect_fake(&mut f, RIGHT)
                .unwrap_err()
                .contains("timed out")
        );
        assert_eq!((f.sent.len(), f.readies.len()), (CONNECT + 1, 4));
        // Right: unexpected peer disk after the join.
        for disk in [None, Some(DiskState::UpToDate), Some(DiskState::Outdated)] {
            let mut f = connect_fake(RIGHT);
            f.peer_disk = Some(disk);
            fails(&mut f, RIGHT, CONNECT + 1, 4, "retreat disk");
        }
        // Stage 7 without the retained Inconsistent peer disk halts on
        // both sides before Disconnected.
        for host in [HOST, RIGHT] {
            let mut f = connect_fake(host);
            f.drift = Some((7, |s| s.peer_devices[0].peer_disk = None));
            let n = if host == HOST { 3 } else { 5 };
            fails(&mut f, host, CONNECT + 2, n, "stage 7 disk");
            // Missing drain: bounded, no reverse send.
            let mut f = connect_fake(host);
            f.drain_after = None;
            f.step_ms = 0;
            fails(&mut f, host, CONNECT + 2, n + 1, "no drain");
            // Lost capacity while draining.
            let mut f = connect_fake(host);
            let before = {
                let mut ok = connect_fake(host);
                run_connect_fake(&mut ok, host).unwrap();
                let at = nth_call(&ok, "ready", n);
                ok.calls[..at].iter().filter(|c| **c == "capacity").count()
            };
            f.fail_named = Some(("capacity", before));
            fails(&mut f, host, CONNECT + 2, n + 1, "drain capacity");
            // Stage 8 must keep the retained disk too.
            let mut f = connect_fake(host);
            f.drift = Some((8, |s| s.peer_devices[0].peer_disk = None));
            fails(&mut f, host, CONNECT + 3, n + 1, "stage 8 disk");
        }
    }

    #[test]
    fn joined_allocation_is_bracketed_and_fails_closed() {
        for host in [HOST, "csi43"] {
            // Spent before WhileJoined/Joined: one measurement at most, no
            // Disconnect, nothing after the failing call.
            let stops = |f: &mut Fake, measured: usize, last: &str, what: &str| {
                assert!(run_connect_fake(f, host).is_err(), "{what}");
                assert_eq!(f.sent.len(), CONNECT + 1, "{what}");
                assert_eq!(count(f, "allocation"), measured, "{what}");
                assert!(
                    !f.readies.iter().any(|r| r.starts_with("Joined ")),
                    "{what}"
                );
                assert_eq!(*f.calls.last().unwrap(), last, "{what}");
            };
            let ok = {
                let mut ok = connect_fake(host);
                run_connect_fake(&mut ok, host).unwrap();
                ok
            };
            let a = nth_call(&ok, "allocation", 0);
            let caps = ok.calls[..a].iter().filter(|c| **c == "capacity").count();
            let states = ok.calls[..a].iter().filter(|c| **c == "state").count();
            // First-use check runs once, immediately before the measurement.
            assert_eq!(count(&ok, "initial"), 1);
            assert_eq!(ok.calls[a - 1], "initial");
            // First-use refusal: spent, no allocation, no joined output.
            let mut f = connect_fake(host);
            f.fail_named = Some(("initial", 0));
            stops(&mut f, 0, "initial", "initial");
            assert_eq!(f.readies.len(), 1);
            // Read failure.
            let mut f = connect_fake(host);
            f.fail_named = Some(("allocation", 0));
            stops(&mut f, 1, "allocation", "read");
            assert_eq!(f.readies.len(), 1);
            // Overflow and excess; exactly the budget passes.
            for (sectors, pass) in [
                (u64::MAX, false),
                (FAKE_BUDGET / 512 + 1, false),
                (FAKE_BUDGET / 512, true),
            ] {
                let mut f = connect_fake(host);
                f.allocation = Some((sectors, FAKE_BUDGET));
                if pass {
                    run_connect_fake(&mut f, host).unwrap();
                    let b = FAKE_BUDGET;
                    let want = format!("WhileJoined mapped_bytes={b} budget_bytes={b}\n");
                    assert_eq!(f.readies[1], want);
                } else {
                    stops(&mut f, 1, "allocation", "bound");
                    assert_eq!(f.readies.len(), 1);
                }
            }
            // Clock regresses on the tick right after the measurement.
            let mut f = connect_fake(host);
            f.regress_after = Some(ok.alloc_nows);
            stops(&mut f, 1, "allocation", "clock");
            assert_eq!(f.readies.len(), 1);
            // Late second gate: capacity, state drift, approval.
            let mut f = connect_fake(host);
            f.fail_named = Some(("capacity", caps));
            stops(&mut f, 1, "capacity", "late capacity");
            assert_eq!(f.readies.len(), 1);
            let mut f = connect_fake(host);
            f.fail_named = Some(("state", states));
            stops(&mut f, 1, "state", "late state");
            assert_eq!(f.readies.len(), 1);
            let mut f = connect_fake(host);
            let held = ok.calls[..a].iter().filter(|c| **c == "attached").count();
            f.fail_named = Some(("attached", held));
            stops(&mut f, 1, "attached", "late holder");
            assert_eq!(f.readies.len(), 1);
            let mut f = connect_fake(host);
            let late = ok.hold_pauses_at_alloc() + 1;
            f.disconnect_after = Some((late, format!("disconnect-v1 {}", connect_line(host))));
            stops(&mut f, 1, "disconnect", "late approval");
            assert_eq!(f.readies.len(), 1);
            // Output failure of the extra line.
            let mut f = connect_fake(host);
            f.fail_named = Some(("ready", 1));
            stops(&mut f, 1, "ready", "output");
            assert!(f.readies[1].starts_with("WhileJoined "));
        }
    }

    impl Fake {
        /// Hold pauses before the (single) measurement in a passing run.
        fn hold_pauses_at_alloc(&self) -> usize {
            let a = nth_call(self, "allocation", 0);
            self.calls[..a]
                .iter()
                .filter(|c| **c == "hold-pause")
                .count()
        }
    }

    #[test]
    fn both_sides_are_disconnected_and_exclusive() {
        for host in ["csi42", "csi43"] {
            let p = Pair::new(host, "csi42", "csi43").unwrap();
            let right = host == "csi43";
            assert_eq!(
                p.plan("v1 local\n"),
                format!("pair1 csi42 csi43 {} v1 local\n", u8::from(right))
            );
            let mut f = Fake {
                side: Some(p.side),
                ..Fake::default()
            };
            paired(&mut f, host, &p).unwrap();
            assert_eq!(f.sent, [&SEQUENCE[..5], &SEQUENCE[7..]].concat());
            assert_eq!(count(&f, "attached"), 5);
            assert_eq!(count(&f, "closed+readback"), 1);
            assert_eq!(count(&f, "fixture"), 20);
            assert_eq!(count(&f, "ports"), 0);
            let req = |cmd| plan::request_for(cmd, 31, 42, "csi42", Some(p.side));
            // csi42 gives a 16-byte resource context. The third option
            // (after on-no-data and auto-promote) is the local node ID.
            assert_eq!(
                &req(plan::Cmd::NewResource)[68..72],
                &u32::from(right).to_ne_bytes()
            );
            for cmd in [
                plan::Cmd::NewPeer,
                plan::Cmd::NewPath,
                plan::Cmd::DelPath,
                plan::Cmd::DelPeer,
            ] {
                assert_eq!(&req(cmd)[48..52], &u32::from(!right).to_ne_bytes());
            }
            let path = req(plan::Cmd::NewPath);
            let endpoints: Vec<_> = path
                .windows(4)
                .filter(|w| w[..3] == [10, 99, 0])
                .map(|w| w[3])
                .collect();
            assert_eq!(endpoints, if right { [12, 11] } else { [11, 12] });
            assert!(
                req(plan::Cmd::NewPeer)
                    .windows(10)
                    .any(|s| s == if right { b"probepeer0" } else { b"probepeer1" })
            );
            for (stage, change) in [
                (
                    1,
                    (|s: &mut Drbd934State| s.resources[0].lab_policy_node1 ^= true)
                        as fn(&mut Drbd934State),
                ),
                (4, |s| s.connections[0].peer_node_id ^= 1),
                (5, |s| s.connections[0].pair_right_profile ^= true),
                (7, |s| s.devices[0].open = true),
            ] {
                let mut bad = Fake {
                    side: Some(p.side),
                    drift: Some((stage, change)),
                    ..Fake::default()
                };
                assert!(paired(&mut bad, host, &p).is_err());
                assert_eq!(bad.sent.len(), stage.min(5));
            }
        }
        for (h, l, r) in [
            ("csi1", "csi1", "csi1"),
            ("csi2", "csi1", "bad"),
            ("csi3", "csi1", "csi2"),
        ] {
            assert!(Pair::new(h, l, r).is_err());
        }
    }

    fn hold_line() -> String {
        Pair::new_hold(HOST, HOST, "csi43")
            .unwrap()
            .plan("v1 local\n")
    }

    fn hold_fake(after: usize, body: String) -> Fake {
        Fake {
            side: Some(plan::Side::Left),
            release_after: Some((after, body)),
            step_ms: 250,
            ..Fake::default()
        }
    }

    fn run_hold_fake(f: &mut Fake) -> Result<(), String> {
        let p = Pair::new_hold(HOST, HOST, "csi43").unwrap();
        held(f, HOST, &p, &hold_line())
    }

    const FORWARD: usize = 5;

    #[test]
    fn hold_waits_then_tears_down_without_connect() {
        assert_eq!(hold_line(), "hold1 csi42 csi43 0 v1 local\n");
        let right = Pair::new_hold("csi43", "csi42", "csi43").unwrap();
        assert!(right.plan("x\n").starts_with("hold1 csi42 csi43 1 "));
        // The init-pair-path line is unchanged.
        let p = Pair::new(HOST, HOST, "csi43").unwrap();
        assert!(p.plan("x\n").starts_with("pair1 "));
        let hold = Pair::new_hold(HOST, HOST, "csi43").unwrap();
        assert!(paired(&mut Fake::default(), HOST, &hold).is_err());
        let mut f = hold_fake(4, format!("release-v1 {}", hold_line()));
        run_hold_fake(&mut f).unwrap();
        assert_eq!(f.sent, [&SEQUENCE[..5], &SEQUENCE[7..]].concat());
        assert!(!f.sent.contains(&SEQUENCE[CONNECT]));
        assert_eq!(f.readies, ["Ready csi42 csi43 0\n"]);
        assert_eq!(f.hold_pauses, 4);
        // Capacity before each of the five forward sends, on Ready gate,
        // every wait sample, the confirming sample and before each of the
        // five reverse sends.
        assert_eq!(count(&f, "capacity"), 5 + 1 + 4 + 1 + 5);
        for n in 0..FORWARD {
            let s = nth_call(&f, "send", n);
            assert_eq!(f.calls[s - 2..s], ["capacity", "release"]);
        }
        assert_eq!(count(&f, "ports"), 0);
        // Nothing is sent between Ready and the accepted release.
        let ready = f.calls.iter().position(|c| *c == "ready").unwrap();
        let first_reverse = f
            .calls
            .iter()
            .enumerate()
            .filter(|(_, c)| **c == "send")
            .nth(FORWARD)
            .unwrap()
            .0;
        assert!(f.calls[ready..first_reverse].iter().all(|c| *c != "send"));
    }

    #[test]
    fn hold_refuses_bad_releases_and_drift_with_no_later_send() {
        let good = format!("release-v1 {}", hold_line());
        let pair_line = Pair::new(HOST, HOST, "csi43").unwrap().plan("v1 local\n");
        // Preexisting release: nothing sent, no Ready.
        let mut f = hold_fake(0, good.clone());
        f.pre_release = true;
        assert!(run_hold_fake(&mut f).is_err());
        assert!(f.sent.is_empty() && f.readies.is_empty());
        // Wrong, truncated, other-direction or pair1 releases halt.
        let other = Pair::new_hold("csi43", HOST, "csi43")
            .unwrap()
            .plan("v1 local\n");
        for body in [
            format!("release-v1 {pair_line}"),
            format!("release-v1 {other}"),
            good.trim_end().to_owned(),
            format!("release-v2 {}", hold_line()),
            hold_line(),
        ] {
            let mut f = hold_fake(2, body);
            assert!(run_hold_fake(&mut f).is_err());
            assert_eq!(f.sent.len(), FORWARD);
        }
        // Release reads: preflight, 5 forward, pre-Ready, first seen (8th),
        // confirming (9th), then one before each reverse send.
        // Replaced between the two accepting samples: nothing reversed.
        let mut f = hold_fake(1, good.clone());
        f.replace_at = Some(8);
        assert!(run_hold_fake(&mut f).is_err());
        assert_eq!(f.sent.len(), FORWARD);
        // Replaced mid-teardown: stops before the third reverse send.
        let mut f = hold_fake(1, good.clone());
        f.replace_at = Some(11);
        assert!(run_hold_fake(&mut f).is_err());
        assert_eq!(f.sent.len(), FORWARD + 2);
        // Never released: bounded by the deadline.
        let mut f = hold_fake(usize::MAX, good.clone());
        assert!(run_hold_fake(&mut f).unwrap_err().contains("timed out"));
        assert_eq!(f.sent.len(), FORWARD);
        assert!(f.hold_pauses <= HOLD_SAMPLES);
        // A slow clock still stops after bounded iterations.
        let mut f = hold_fake(usize::MAX, good.clone());
        f.step_ms = 0;
        assert!(run_hold_fake(&mut f).unwrap_err().contains("exhausted"));
        assert_eq!(f.hold_pauses, HOLD_SAMPLES);
        assert_eq!(f.sent.len(), FORWARD);
        // Time overrun across one blocking step.
        let mut f = hold_fake(3, good.clone());
        f.step_ms = 61_000;
        assert!(run_hold_fake(&mut f).is_err());
        assert_eq!(f.sent.len(), FORWARD);
        // The confirmation read itself can complete past the deadline.
        let mut f = hold_fake(1, good.clone());
        f.slow_confirmation = true;
        assert!(run_hold_fake(&mut f).unwrap_err().contains("timed out"));
        assert_eq!(f.sent.len(), FORWARD);
        // Regressed clock.
        let mut f = hold_fake(3, good.clone());
        f.regress_after = Some(3);
        assert!(run_hold_fake(&mut f).unwrap_err().contains("regressed"));
        assert_eq!(f.sent.len(), FORWARD);
        // Holder drift, capacity (poll or pressure) or sample failure while
        // waiting, on Ready or on the confirming sample.
        for (name, nth) in [
            ("attached", 3),
            ("attached", 5),
            ("capacity", FORWARD),
            ("capacity", FORWARD + 2),
            ("capacity", FORWARD + 5),
            ("state", 12),
            ("ready", 0),
            ("release", 9),
        ] {
            let mut f = hold_fake(4, good.clone());
            f.fail_named = Some((name, nth));
            assert!(run_hold_fake(&mut f).is_err(), "{name} {nth}");
            assert!(f.sent.len() <= FORWARD, "{name} {nth}");
            let last_send = f.calls.iter().rposition(|c| *c == "send");
            let failed = f.calls.len() - 1;
            assert!(last_send.is_none_or(|s| s < failed));
        }
        // Capacity failure before a reverse send stops that send.
        let mut f = hold_fake(1, good.clone());
        f.fail_named = Some(("capacity", FORWARD + 1 + 1 + 1 + 2));
        assert!(run_hold_fake(&mut f).is_err());
        assert_eq!(f.sent.len(), FORWARD + 2);
        // Capacity failure before each forward send: exact prefix, no
        // Ready, no further call.
        for n in 0..FORWARD {
            let mut f = hold_fake(1, good.clone());
            f.fail_named = Some(("capacity", n));
            assert!(run_hold_fake(&mut f).is_err(), "forward {n}");
            assert_eq!(f.sent[..], SEQUENCE[..n], "forward {n}");
            assert_eq!(*f.calls.last().unwrap(), "capacity", "forward {n}");
            assert!(f.readies.is_empty(), "forward {n}");
        }
    }

    fn count(f: &Fake, name: &str) -> usize {
        f.calls.iter().filter(|c| **c == name).count()
    }

    #[test]
    fn full_sequence_with_observations() {
        let mut f = Fake::default();
        run_with(&mut f, HOST).unwrap();
        assert_eq!(f.sent, SEQUENCE);
        assert_eq!(f.done, 12);
        assert_eq!(count(&f, "absent"), 1);
        assert_eq!(count(&f, "fixture"), 25);
        assert_eq!(count(&f, "state"), 25);
        assert_eq!(count(&f, "closed"), 3);
        assert_eq!(count(&f, "closed+readback"), 1);
        assert_eq!(count(&f, "attached"), 8);
        // Exactly one deletion-refusal probe, after Attach and before
        // NewPeer, between two attached checks with a full re-observation.
        assert_eq!(count(&f, "delete_refusal"), 1);
        let probe = f.calls.iter().position(|c| *c == "delete_refusal").unwrap();
        let before_newpeer = f
            .calls
            .iter()
            .enumerate()
            .filter(|c| *c.1 == "send")
            .nth(3)
            .unwrap()
            .0;
        let after_attach = f
            .calls
            .iter()
            .enumerate()
            .filter(|c| *c.1 == "send")
            .nth(2)
            .unwrap()
            .0;
        assert!(after_attach < probe && probe < before_newpeer);
        assert_eq!(f.calls[probe - 1], "attached");
        let rest = &f.calls[probe + 1..before_newpeer];
        assert_eq!(rest.first().copied(), Some("fixture"));
        assert!(rest.contains(&"state"));
        assert_eq!(rest[rest.len() - 2], "attached");
        assert_eq!(rest[rest.len() - 1], "capacity");
        assert_eq!(count(&f, "ports"), 1);
        assert_eq!(count(&f, "pause"), 0);
        // The path lives strictly between NewPeer and DelPeer, and the one
        // Connect and Disconnect strictly between NewPath and DelPath.
        assert_eq!(
            f.sent[3..9],
            [
                Step::Admin(plan::Cmd::NewPeer),
                Step::Admin(plan::Cmd::NewPath),
                Step::Admin(plan::Cmd::Connect),
                Step::Admin(plan::Cmd::Disconnect),
                Step::Admin(plan::Cmd::DelPath),
                Step::Admin(plan::Cmd::DelPeer),
            ]
        );
        let send = |n: usize| {
            f.calls
                .iter()
                .enumerate()
                .filter(|c| *c.1 == "send")
                .nth(n)
                .unwrap()
                .0
        };
        // Before the first send, Attach, NewPeer, NewPath, Connect (then the
        // port check), Disconnect, DelPath, DelPeer and Detach.
        // Every send directly follows the capacity gate (Connect: then
        // the port check), which follows the step's own guards.
        assert_eq!(count(&f, "capacity"), 12);
        for i in 0..12 {
            let k = if i == CONNECT { 2 } else { 1 };
            assert_eq!(f.calls[send(i) - k], "capacity", "send {i}");
        }
        assert_eq!(f.calls[send(0) - 2], "closed");
        assert_eq!(f.calls[send(2) - 2], "closed+readback");
        for i in 3..=9 {
            let k = if i == CONNECT { 3 } else { 2 };
            assert_eq!(f.calls[send(i) - k], "attached", "send {i}");
        }
        assert_eq!(f.calls[send(CONNECT) - 1], "ports");
        // After Detach (before DelMinor's preflight) and at the end.
        assert_eq!(f.calls[send(10) - 6], "closed");
        assert_eq!(f.calls[send(10) - 7], "state");
        assert_eq!(*f.calls.last().unwrap(), "closed");
        // Every send is preceded by fixture, identity, profile and state.
        for i in 0..12 {
            let s = send(i);
            let last = f.calls[..s].iter().rposition(|c| *c == "fixture").unwrap();
            assert_eq!(
                &f.calls[last..last + 4],
                ["fixture", "identity", "profile", "state"]
            );
        }
    }

    #[test]
    fn any_failure_stops_with_no_next_call() {
        let total = {
            let mut f = Fake::default();
            run_with(&mut f, HOST).unwrap();
            f.calls.len()
        };
        for k in 0..total {
            for applies in [false, true] {
                let mut f = Fake {
                    fail_at: Some(k),
                    applies,
                    ..Fake::default()
                };
                assert!(run_with(&mut f, HOST).is_err(), "call {k}");
                assert_eq!(f.calls.len(), k + 1, "call {k}");
                assert_eq!(f.sent.len(), count(&f, "send"), "call {k}");
                assert_eq!(f.sent[..], SEQUENCE[..f.sent.len()], "call {k}");
            }
        }
    }

    #[test]
    fn drift_at_any_stage_stops_before_next_effect() {
        let cases: [fn(&mut Drbd934State); 4] = [
            |s| s.resources[0].lab_policy = false,
            |s| s.resources[0].role = Role::Primary,
            |s| {
                s.resources.push(ResourceState {
                    name: "csi7".into(),
                    ..s.resources[0].clone()
                })
            },
            |s| s.resources.clear(),
        ];
        // A peer appearing where none is expected (never applied at stages
        // 4..=8, where a peer is expected).
        let unexpected_peer: [fn(&mut Drbd934State); 2] = [
            |s| s.connections = plan::expected(3, HOST).connections,
            |s| s.peer_devices = plan::expected(3, HOST).peer_devices,
        ];
        let device: [fn(&mut Drbd934State); 4] = [
            |s| s.devices[0].quorum = true,
            |s| s.devices[0].open = true,
            |s| s.devices[0].backing = BackingEvidence::Other,
            |s| s.devices[0].disk = DiskState::UpToDate,
        ];
        let peer: [fn(&mut Drbd934State); 18] = [
            |s| s.connections[0].state = ConnectionState::Connected,
            |s| s.devices[0].quorum = true,
            |s| {
                s.connections[0].state = match s.connections[0].state {
                    ConnectionState::Connecting => ConnectionState::StandAlone,
                    _ => ConnectionState::Connecting,
                }
            },
            |s| s.connections.clear(),
            |s| s.peer_devices.clear(),
            |s| s.connections.push(s.connections[0].clone()),
            |s| s.peer_devices.push(s.peer_devices[0].clone()),
            |s| s.connections[0].peer_node_id = 2,
            |s| s.peer_devices[0].peer_node_id = 2,
            // Path present before NewPath or still present after DelPath,
            // or missing/different after NewPath.
            |s| s.connections[0].standalone_profile ^= true,
            |s| s.connections[0].loopback_profile ^= true,
            |s| {
                let c = &mut s.connections[0];
                c.standalone_profile = false;
                c.loopback_profile = false;
            },
            |s| s.connections[0].peer_role = Some(Role::Secondary),
            |s| s.peer_devices[0].replication = ReplicationState::Established,
            |s| s.peer_devices[0].peer_disk = Some(DiskState::Inconsistent),
            |s| s.peer_devices[0].resync_susp_user = true,
            |s| s.peer_devices[0].resync_susp_dependency = true,
            |s| s.devices[0].disk = DiskState::Diskless,
        ];
        for stage in 1..=11 {
            let mut all: Vec<fn(&mut Drbd934State)> = cases.to_vec();
            if (4..=8).contains(&stage) {
                all.extend(peer);
            } else {
                all.extend(unexpected_peer);
            }
            if (2..=10).contains(&stage) {
                all.extend(device);
            }
            for (i, m) in all.into_iter().enumerate() {
                let mut f = Fake {
                    drift: Some((stage, m)),
                    ..Fake::default()
                };
                assert!(run_with(&mut f, HOST).is_err(), "stage {stage} case {i}");
                assert_eq!(f.done, stage);
                assert_eq!(f.sent.len(), stage);
                assert_eq!(*f.calls.last().unwrap(), "state");
            }
        }
    }

    #[test]
    fn refuses_before_any_effect() {
        let mut f = Fake::default();
        assert!(run_with(&mut f, "node1").is_err());
        assert!(f.calls.is_empty());
        let mut f = Fake {
            minor_present: true,
            ..Fake::default()
        };
        assert!(run_with(&mut f, HOST).is_err());
        assert_eq!(f.calls, ["absent"]);
        let mut f = Fake {
            drift: Some((0, |s| s.resources = plan::expected(1, HOST).resources)),
            ..Fake::default()
        };
        assert!(run_with(&mut f, HOST).is_err());
        assert!(f.sent.is_empty());
    }

    #[test]
    fn expected_states_have_one_standalone_peer_only_while_joined() {
        assert_eq!(PLAN_STAGE, [0, 1, 2, 2, 3, 3, 3, 3, 3, 2, 4, 5, 6]);
        for done in 0..=12 {
            let s = expected(done, HOST);
            if !(4..=8).contains(&done) {
                assert!(s.connections.is_empty() && s.peer_devices.is_empty());
            }
            assert!(s.devices.iter().all(|d| !d.quorum && !d.open));
            assert!(
                s.resources
                    .iter()
                    .all(|r| r.lab_policy && r.role == Role::Secondary)
            );
        }
        // Independently spelled joined-peer state at stage 4.
        let s = expected(4, HOST);
        assert_eq!(s.connections.len(), 1);
        let c = &s.connections[0];
        assert_eq!(
            (c.resource.as_str(), c.peer_node_id, c.state, c.peer_role),
            (HOST, 1, ConnectionState::StandAlone, None)
        );
        assert!(c.standalone_profile && !c.loopback_profile);
        // Only the path profile differs while the loopback path exists, and
        // the pathless profile is required again before DelPeer.
        let lp = expected(5, HOST);
        let lc = &lp.connections[0];
        assert!(!lc.standalone_profile && lc.loopback_profile);
        let mut back = lp.clone();
        back.connections[0].standalone_profile = true;
        back.connections[0].loopback_profile = false;
        assert_eq!(back, s);
        assert_eq!(expected(7, HOST), lp);
        // Only the connection state differs after Connect.
        let mut connecting = lp.clone();
        connecting.connections[0].state = ConnectionState::Connecting;
        assert_eq!(expected(6, HOST), connecting);
        assert_eq!(expected(8, HOST), s);
        // The transients differ from the exact state only in that field.
        let mut un = expected(6, HOST);
        un.connections[0].state = ConnectionState::Unconnected;
        assert_eq!(transient(6, HOST), Some(un));
        let mut dis = expected(7, HOST);
        dis.connections[0].state = ConnectionState::Disconnecting;
        assert_eq!(transient(7, HOST), Some(dis));
        for done in (0..=12).filter(|d| !matches!(d, 6 | 7)) {
            assert_eq!(transient(done, HOST), None);
        }
        for done in 0..=12 {
            let s = expected(done, HOST);
            assert!(
                s.peer_devices
                    .iter()
                    .all(|p| p.replication == ReplicationState::Off && p.peer_disk.is_none())
            );
            assert!(s.connections.iter().all(|c| c.peer_role.is_none()));
            let connecting = s
                .connections
                .iter()
                .any(|c| c.state == ConnectionState::Connecting);
            assert_eq!(connecting, done == 6);
            let looped = s.connections.iter().any(|c| c.loopback_profile);
            assert_eq!(looped, (5..=7).contains(&done));
        }
        assert_eq!(s.peer_devices.len(), 1);
        let p = &s.peer_devices[0];
        assert_eq!(
            (
                p.peer_node_id,
                p.volume,
                p.minor,
                p.replication,
                p.peer_disk
            ),
            (1, 0, 100, ReplicationState::Off, None)
        );
        assert!(
            !p.resync_susp_user
                && !p.resync_susp_peer
                && !p.resync_susp_dependency
                && !p.resync_susp_max_parallel
                && !p.peer_intentional_diskless
        );
        for done in 3..=9 {
            let s = expected(done, HOST);
            assert_eq!(s.devices.len(), 1);
            assert_eq!(s.devices[0].disk, DiskState::Inconsistent);
            assert_eq!(s.devices[0].backing, BackingEvidence::TrialFlexInternal);
            let mut d = plan::expected(PLAN_STAGE[done], HOST);
            d.devices[0].disk = DiskState::Inconsistent;
            d.devices[0].backing = BackingEvidence::TrialFlexInternal;
            if (5..=7).contains(&done) {
                d.connections[0].standalone_profile = false;
                d.connections[0].loopback_profile = true;
            }
            if done == 6 {
                d.connections[0].state = ConnectionState::Connecting;
            }
            assert_eq!(s, d);
        }
        assert_eq!(expected(3, HOST), expected(9, HOST));
        assert_eq!(expected(4, HOST), expected(8, HOST));
        assert_eq!(expected(5, HOST), expected(7, HOST));
        for (done, stage) in [(0, 0), (1, 1), (2, 2), (10, 2), (11, 5), (12, 6)] {
            assert_eq!(expected(done, HOST), plan::expected(stage, HOST));
        }
        assert_eq!(expected(12, HOST), expected(0, HOST));
    }

    fn run_transient(
        stage: usize,
        reads: std::ops::Range<usize>,
        state: ConnectionState,
    ) -> (Result<(), String>, Fake) {
        let mut f = Fake {
            transient: Some((stage, reads, state)),
            ..Fake::default()
        };
        let r = run_with(&mut f, HOST);
        (r, f)
    }

    #[test]
    fn bounded_transient_after_connect_and_disconnect() {
        for (stage, state) in [
            (6, ConnectionState::Unconnected),
            (7, ConnectionState::Disconnecting),
        ] {
            // Up to 19 transient samples settle; each sample is a full
            // fresh observation with a pause before it.
            for n in [1, 5, 19] {
                let (r, f) = run_transient(stage, 0..n, state);
                r.unwrap();
                assert_eq!(f.sent, SEQUENCE, "stage {stage} n {n}");
                assert_eq!(count(&f, "pause"), n);
                assert_eq!(count(&f, "fixture"), 25 + n);
                assert_eq!(count(&f, "state"), 25 + n);
                for (i, _) in f.calls.iter().enumerate().filter(|c| *c.1 == "pause") {
                    assert_eq!(
                        f.calls[i + 1..i + 5],
                        ["fixture", "identity", "profile", "state"]
                    );
                }
            }
            // Timeout: 20 transient samples stop with no further effect.
            let (r, f) = run_transient(stage, 0..MAX_SAMPLES, state);
            assert!(r.unwrap_err().contains("still transient"));
            assert_eq!(f.sent.len(), stage);
            assert_eq!(count(&f, "pause"), MAX_SAMPLES - 1);
            assert_eq!(*f.calls.last().unwrap(), "state");
            // The transient is refused at the exact preflight.
            let (r, f) = run_transient(stage, 1..2, state);
            assert!(r.is_err());
            assert_eq!(f.sent.len(), stage);
            assert_eq!(count(&f, "pause"), 0);
        }
        // Swapped transients, Connected and StandAlone after Connect, and
        // Connecting or Unconnected after Disconnect, stop at once.
        for (stage, state) in [
            (6, ConnectionState::Disconnecting),
            (6, ConnectionState::Connected),
            (6, ConnectionState::StandAlone),
            (7, ConnectionState::Unconnected),
            (7, ConnectionState::Connecting),
            (7, ConnectionState::Connected),
        ] {
            let (r, f) = run_transient(stage, 0..1, state);
            assert!(r.is_err(), "stage {stage} {state:?}");
            assert_eq!(f.sent.len(), stage);
            assert_eq!(count(&f, "pause"), 0);
        }
        // No transient is tolerated after any other send.
        for stage in [5, 8] {
            let (r, f) = run_transient(stage, 0..1, ConnectionState::Unconnected);
            assert!(r.is_err());
            assert_eq!(f.sent.len(), stage);
        }
        // Drift during the transient also stops at once.
        let mut f = Fake {
            transient: Some((6, 0..3, ConnectionState::Unconnected)),
            drift: Some((6, |s| {
                s.peer_devices[0].replication = ReplicationState::Established
            })),
            ..Fake::default()
        };
        assert!(run_with(&mut f, HOST).is_err());
        assert_eq!((f.sent.len(), count(&f, "pause")), (6, 0));
        let mut f = Fake {
            transient: Some((7, 0..3, ConnectionState::Disconnecting)),
            drift: Some((7, |s| s.connections[0].loopback_profile = false)),
            ..Fake::default()
        };
        assert!(run_with(&mut f, HOST).is_err());
        assert_eq!((f.sent.len(), count(&f, "pause")), (7, 0));
    }

    #[test]
    fn occupied_ports_refuse_connect() {
        let mut f = Fake {
            ports_taken: true,
            ..Fake::default()
        };
        assert!(run_with(&mut f, HOST).is_err());
        assert_eq!(f.sent[..], SEQUENCE[..CONNECT]);
        assert_eq!(*f.calls.last().unwrap(), "ports");
        assert_eq!(f.done, CONNECT);
    }

    #[test]
    fn capacity_failure_stops_before_each_dispatch() {
        // Ordinary: one gate before each of the twelve sends.
        for n in 0..SEQUENCE.len() {
            let mut f = Fake {
                fail_named: Some(("capacity", n)),
                ..Fake::default()
            };
            assert!(run_with(&mut f, HOST).is_err(), "ordinary {n}");
            assert_eq!(f.sent[..], SEQUENCE[..n], "ordinary {n}");
            assert_eq!(f.done, n, "ordinary {n}");
            assert_eq!(*f.calls.last().unwrap(), "capacity", "ordinary {n}");
            assert_eq!(count(&f, "ports"), usize::from(n > CONNECT), "ordinary {n}");
        }
        // Disconnected pair: one gate before each of the ten sends.
        let stages = [0, 1, 2, 3, 4, 7, 8, 9, 10, 11];
        for host in ["csi42", "csi43"] {
            let p = Pair::new(host, "csi42", "csi43").unwrap();
            let mut ok = Fake {
                side: Some(p.side),
                ..Fake::default()
            };
            paired(&mut ok, host, &p).unwrap();
            assert_eq!(count(&ok, "capacity"), stages.len());
            for n in 0..stages.len() {
                let s = nth_call(&ok, "send", n);
                assert_eq!(ok.calls[s - 1], "capacity", "{host} {n}");
                let mut f = Fake {
                    side: Some(p.side),
                    fail_named: Some(("capacity", n)),
                    ..Fake::default()
                };
                assert!(paired(&mut f, host, &p).is_err(), "{host} {n}");
                let want: Vec<_> = stages[..n].iter().map(|&i| SEQUENCE[i]).collect();
                assert_eq!(f.sent, want, "{host} {n}");
                assert_eq!(*f.calls.last().unwrap(), "capacity", "{host} {n}");
            }
        }
    }

    /// Scripted kernel: `ok` statuses alternating at the exact data and
    /// metadata edges (equality passes), then `last` if given. An exhausted
    /// queue panics, so any extra or retried read fails the test.
    fn kernel(
        ok: usize,
        last: Option<Result<Vec<u8>, String>>,
    ) -> crate::monitor::kernel::fake::Fake {
        use crate::monitor::kernel::fake::{
            active_layout, data_edge, data_line, meta_edge, meta_line,
        };
        let mut s: Vec<_> = (0..ok)
            .map(|i| {
                if i % 2 == 0 {
                    data_line(data_edge())
                } else {
                    meta_line(meta_edge())
                }
            })
            .collect();
        s.extend(last);
        active_layout(s)
    }

    fn kernel_shorts() -> Vec<(Result<Vec<u8>, String>, &'static str)> {
        use crate::monitor::kernel::fake::{data_edge, data_line, meta_edge, meta_line};
        vec![
            (data_line(data_edge() + 1), "data"),
            (meta_line(meta_edge() + 1), "metadata"),
            (Err("dmsetup failed".into()), "dmsetup"),
        ]
    }

    /// Data chunks in one full lab charge.
    fn charge_chunks() -> u64 {
        use crate::monitor::kernel::CHUNK_BYTES;
        assert_eq!(crate::create::LV_BYTES % CHUNK_BYTES, 0);
        crate::create::LV_BYTES / CHUNK_BYTES
    }

    /// Native caller with the lifetime guard over a scripted big pool.
    fn guarded(st: Vec<Result<Vec<u8>, String>>, side: Option<plan::Side>) -> Fake {
        Fake {
            side,
            kernel: Some(crate::monitor::kernel::fake::big_layout(st)),
            lifetime: true,
            ..Fake::default()
        }
    }

    /// Exact `(data_total, meta_total)` of the `big_layout` fixtures:
    /// 8192 chunks of 64 KiB data, 2048 metadata blocks.
    fn big_totals() -> (u64, u64) {
        (
            8192 * crate::monitor::kernel::CHUNK_BYTES,
            2048 * drbd_csi::pool::status::META_BLOCK_BYTES,
        )
    }

    fn status_calls(f: &Fake) -> usize {
        f.kernel.as_ref().unwrap().status_calls as usize
    }

    /// Plain connect over the lifetime guard with scripted data chunks per
    /// kernel read (metadata fixed at 100 blocks).
    fn interval_run(host: &'static str, chunks: &[u64]) -> (Fake, Result<(), String>) {
        use crate::monitor::kernel::fake::{big_layout, big_line};
        let mut f = connect_fake(host);
        f.lifetime = true;
        f.kernel = Some(big_layout(
            chunks.iter().map(|c| big_line(*c, 100)).collect(),
        ));
        let r = run_connect_fake(&mut f, host).map(|_| ());
        (f, r)
    }

    /// Learns the window's lifetime read ordinals from an all-zero run.
    fn interval_bounds(host: &'static str) -> (u32, u32, u32) {
        let (f, r) = interval_run(host, &[0; 128]);
        r.unwrap();
        assert_eq!(f.marks, ["begin_interval", "end_interval"], "{host}");
        let iv = f.guard.interval.unwrap();
        (iv.start, iv.end.unwrap(), f.guard.usage.reads)
    }

    #[test]
    fn connect_interval_excludes_out_of_window_peaks() {
        use crate::monitor::kernel::CHUNK_BYTES;
        use drbd_csi::pool::status::META_BLOCK_BYTES;
        let c = charge_chunks();
        for host in [HOST, "csi43"] {
            let (start, end, reads) = interval_bounds(host);
            // Baseline is the committed read with ordinal `start` (index
            // start-1). Need an early read before it, at least two fresh
            // reads in the window and a teardown read after `end`.
            assert!(start >= 2 && end >= start + 2 && reads > end, "{host}");
            let (s, e) = (start as usize, end as usize);
            let mut st = vec![0u64; 128];
            st[s - 2] = c; // early attach peak, excluded
            st[s - 1] = 10; // interval baseline
            st[s] = 300; // middle high
            for x in &mut st[s + 1..e - 1] {
                *x = 20;
            }
            st[e - 1] = 5; // lower last, at Disconnect preflight
            st[e] = c; // late teardown peak, excluded
            let (mut f, r) = interval_run(host, &st);
            r.unwrap();
            let iv = f.guard.interval.unwrap();
            assert_eq!((iv.start, iv.end), (start, Some(end)), "{host}");
            assert_eq!(iv.count, end - start + 1, "{host}");
            assert_eq!(f.guard.usage.data.unwrap().peak, c * CHUNK_BYTES);
            let m = 100 * META_BLOCK_BYTES;
            let line = format!(
                "ConnectUsage start_read={start} end_read={end} samples={} data_first={} data_peak={} data_last={} meta_first={m} meta_peak={m} meta_last={m}\n",
                end - start + 1,
                10 * CHUNK_BYTES,
                300 * CHUNK_BYTES,
                5 * CHUNK_BYTES
            );
            assert_eq!(f.guard.interval_summary().unwrap(), line, "{host}");
            let before = f.readies.len();
            super::allocation::report_connect_usage(&mut f, |f| &f.guard).unwrap();
            assert_eq!(f.readies[before..], [line], "{host}");
        }
    }

    #[test]
    fn connect_interval_gate_refusal_never_summarizes() {
        let c = charge_chunks();
        for host in [HOST, "csi43"] {
            let (start, _, _) = interval_bounds(host);
            let mut st = vec![0u64; 128];
            st[start as usize] = c + 1; // refused growth inside the window
            let (f, r) = interval_run(host, &st);
            assert!(r.is_err(), "{host}");
            assert_eq!(f.marks, ["begin_interval"], "{host}");
            let iv = f.guard.interval.unwrap();
            assert_eq!((iv.end, iv.count), (None, 1), "{host}");
            assert_eq!(
                f.guard.interval_summary().unwrap_err(),
                crate::monitor::INTERVAL_ORDER
            );
        }
    }

    #[test]
    fn connect_interval_order_and_staleness_fail_closed() {
        use crate::monitor::{INTERVAL_MISSING, INTERVAL_ORDER, INTERVAL_STALE, Lifetime};
        let mut l = Lifetime::default();
        assert_eq!(l.begin_interval().unwrap_err(), INTERVAL_MISSING);
        assert_eq!(l.end_interval().unwrap_err(), INTERVAL_ORDER);
        assert_eq!(l.interval_summary().unwrap_err(), INTERVAL_MISSING);
        let (f, r) = interval_run(HOST, &[0; 128]);
        r.unwrap();
        // Duplicate marks after a finished window.
        let mut l = Lifetime {
            usage: f.guard.usage.clone(),
            interval: f.guard.interval,
            ..Lifetime::default()
        };
        assert_eq!(l.begin_interval().unwrap_err(), INTERVAL_ORDER);
        assert_eq!(l.end_interval().unwrap_err(), INTERVAL_ORDER);
        // No fresh sample after the start.
        let mut l = Lifetime {
            usage: f.guard.usage.clone(),
            ..Lifetime::default()
        };
        l.begin_interval().unwrap();
        assert_eq!(l.end_interval().unwrap_err(), INTERVAL_STALE);
        // Backwards ordinal: start beyond the committed reads.
        let mut iv = f.guard.interval.unwrap();
        iv.end = None;
        iv.start = f.guard.usage.reads + 1;
        l.interval = Some(iv);
        assert_eq!(l.end_interval().unwrap_err(), INTERVAL_STALE);
        // Missing sample: count disagrees with the ordinals.
        let mut iv = f.guard.interval.unwrap();
        iv.end = None;
        iv.count -= 1;
        l.interval = Some(iv);
        assert_eq!(l.end_interval().unwrap_err(), INTERVAL_MISSING);
        // Frozen end beyond the committed reads is stale.
        let mut iv = f.guard.interval.unwrap();
        iv.end = Some(f.guard.usage.reads + 1);
        iv.count = iv.end.unwrap() - iv.start + 1;
        l.interval = Some(iv);
        assert_eq!(l.interval_summary().unwrap_err(), INTERVAL_STALE);
    }

    #[test]
    fn connect_interval_write_error_propagates() {
        let (f, r) = interval_run(HOST, &[0; 128]);
        r.unwrap();
        let mut w = Fake {
            fail_at: Some(0),
            ..Fake::default()
        };
        w.guard.usage = f.guard.usage.clone();
        w.guard.interval = f.guard.interval;
        assert!(super::allocation::report_connect_usage(&mut w, |w| &w.guard).is_err());
        assert_eq!(w.calls, ["ready"]);
        assert_eq!(w.readies.len(), 1);
    }

    #[test]
    fn lifetime_guard_success_holds_baseline() {
        use crate::monitor::kernel::fake::big_line;
        let c = charge_chunks();
        // From a zero baseline: exact growth (== one whole LV absolute), a
        // decrease, exact growth again: all pass.
        let mut st = vec![big_line(0, 100)];
        for i in 1..SEQUENCE.len() {
            st.push(if i % 2 == 1 {
                big_line(c, 100)
            } else {
                big_line(300, 100)
            });
        }
        let mut f = guarded(st, None);
        run_with(&mut f, HOST).unwrap();
        assert_eq!(f.sent[..], SEQUENCE[..]);
        assert_eq!(status_calls(&f), SEQUENCE.len());
        let u = &f.guard.usage;
        assert_eq!(u.reads as usize, SEQUENCE.len());
        assert_eq!(u.data.unwrap().first, 0);
        assert_eq!(
            u.data.unwrap().peak,
            c * crate::monitor::kernel::CHUNK_BYTES
        );
        assert_eq!(u.data.unwrap().peak, crate::create::LV_BYTES);
        assert_eq!(
            u.meta.unwrap().first,
            100 * drbd_csi::pool::status::META_BLOCK_BYTES
        );
    }

    #[test]
    fn lifetime_guard_late_growth_stops_before_next_send() {
        use crate::monitor::USAGE_DATA_GROWTH;
        use crate::monitor::kernel::fake::{big_healthy, big_line};
        let c = charge_chunks();
        for n in 1..SEQUENCE.len() {
            // Baseline, a decrease (no reset), then one chunk over budget.
            let mut st = vec![big_healthy(); n];
            if n > 1 {
                st[n - 1] = big_line(10, 100);
            }
            st.push(big_line(400 + c + 1, 100));
            let mut f = guarded(st, None);
            let e = run_with(&mut f, HOST).unwrap_err();
            assert!(e.contains(USAGE_DATA_GROWTH), "{n}: {e}");
            assert_eq!(f.sent[..], SEQUENCE[..n], "{n}");
            assert_eq!(f.done, n, "{n}");
            assert_eq!(*f.calls.last().unwrap(), "capacity", "{n}");
            assert_eq!(status_calls(&f), n + 1, "{n}");
            assert_eq!(f.guard.usage.reads as usize, n, "{n}");
            assert_eq!(
                f.guard.usage.data.unwrap().first,
                400 * crate::monitor::kernel::CHUNK_BYTES,
                "{n}"
            );
        }
    }

    #[test]
    fn lifetime_guard_metadata_growth_is_one_block_strict() {
        use crate::monitor::USAGE_META_GROWTH;
        use crate::monitor::kernel::fake::{big_healthy, big_line};
        use drbd_csi::pool::status::META_BLOCK_BYTES;
        let over = 100 + crate::create::META_CHARGE / META_BLOCK_BYTES + 1;
        for n in 1..SEQUENCE.len() {
            let mut st = vec![big_line(400, over - 1); n];
            st[0] = big_healthy();
            st.push(big_line(400, over));
            let mut f = guarded(st, None);
            let e = run_with(&mut f, HOST).unwrap_err();
            assert!(e.contains(USAGE_META_GROWTH), "{n}: {e}");
            assert_eq!(f.sent[..], SEQUENCE[..n], "{n}");
            assert_eq!(status_calls(&f), n + 1, "{n}");
        }
    }

    #[test]
    fn lifetime_guard_geometry_drift_between_good_samples() {
        use crate::monitor::kernel::ACTIVE_DRIFT;
        use crate::monitor::kernel::fake::{big_healthy, big_raw};
        // Metadata device enlarged between otherwise healthy samples.
        let grown = big_raw("7 100/4096 400/8192 - rw discard_passdown queue_if_no_space - 1024 ");
        for n in 1..SEQUENCE.len() {
            let mut st = vec![big_healthy(); n];
            st.push(grown.clone());
            let mut f = guarded(st, None);
            let e = run_with(&mut f, HOST).unwrap_err();
            assert!(e.contains(ACTIVE_DRIFT), "{n}: {e}");
            assert_eq!(f.sent[..], SEQUENCE[..n], "{n}");
            assert_eq!(status_calls(&f), n + 1, "{n}");
        }
    }

    #[test]
    fn lifetime_guard_refuses_lvs_geometry_mismatch_at_first_middle_last() {
        use crate::monitor::kernel::fake::{big_healthy, big_line};
        use crate::monitor::kernel::{CHUNK_BYTES, LVS_DRIFT};
        use drbd_csi::pool::status::META_BLOCK_BYTES;
        let c = charge_chunks();
        // Varying used counters, matching totals: the full sequence passes.
        let used = |n: usize| -> Vec<_> {
            (0..n)
                .map(|i| {
                    if i % 2 == 1 {
                        big_line(c, 100)
                    } else {
                        big_healthy()
                    }
                })
                .collect()
        };
        let mut ok = guarded(used(SEQUENCE.len()), None);
        run_with(&mut ok, HOST).unwrap();
        assert_eq!(ok.sent[..], SEQUENCE[..]);
        let gates = capacity_vetoes(&ok);
        assert_eq!(gates.len(), SEQUENCE.len());
        let (d, m) = big_totals();
        // Each alternative still has ample room on both sources.
        let bad = [
            Some((d - CHUNK_BYTES, m)),
            Some((d + CHUNK_BYTES, m)),
            Some((d, m - META_BLOCK_BYTES)),
            Some((d, m + META_BLOCK_BYTES)),
            Some((2 * d, 2 * m)),
            None,
        ];
        // First (before any send), middle, last (final detached check).
        let picks = [gates[0], gates[gates.len() / 2], gates[gates.len() - 1]];
        for (k, sends) in picks {
            for t in bad {
                let mut f = guarded(used(SEQUENCE.len()), None);
                f.lvs_at = Some((k, t));
                let e = run_with(&mut f, HOST).unwrap_err();
                assert!(e.contains(LVS_DRIFT), "{k} {t:?}: {e}");
                assert_eq!(f.sent[..], ok.sent[..sends], "{k} {t:?}");
                assert_eq!(f.done, sends, "{k} {t:?}");
                assert_eq!(*f.calls.last().unwrap(), "capacity", "{k} {t:?}");
                assert_eq!(count(&f, "capacity"), k + 1, "{k} {t:?}: never retried");
                assert_eq!(status_calls(&f), k + 1, "{k} {t:?}: no extra read");
                assert_eq!(f.guard.usage.reads as usize, k, "{k} {t:?}: usage kept");
                let readies = ok.readies.len().min(f.readies.len());
                assert_eq!(f.readies[..], ok.readies[..readies], "{k} {t:?}");
            }
        }
        // First-check refusal leaves usage untouched entirely.
        let mut f = guarded(used(1), None);
        f.lvs_at = Some((0, None));
        assert!(run_with(&mut f, HOST).is_err());
        assert!(f.sent.is_empty());
        assert_eq!(f.guard.usage, crate::monitor::Usage::default());
    }

    #[test]
    fn lifetime_guard_refuses_wrong_alias_before_any_send() {
        use crate::monitor::kernel::fake::big_healthy;
        let mut f = guarded(vec![big_healthy()], None);
        let k = f.kernel.as_mut().unwrap();
        k.files
            .insert("/sys/block/dm-4/dm/name".into(), b"csilab-pool\n".to_vec());
        assert!(run_with(&mut f, HOST).is_err());
        assert!(f.sent.is_empty());
        assert_eq!(*f.calls.last().unwrap(), "capacity");
        assert_eq!(f.guard.usage.reads, 0);
    }

    #[test]
    fn lifetime_guard_stops_at_every_connected_capacity_gate() {
        use crate::monitor::kernel::fake::{big_healthy, big_layout, big_line};
        for host in [HOST, "csi43"] {
            for agree in [false, true] {
                let build = if agree { agree_fake } else { connect_fake };
                let run = if agree {
                    run_agree_fake
                } else {
                    run_connect_fake
                };
                let mut ok = build(host);
                run(&mut ok, host).unwrap();
                for (n, sends) in capacity_vetoes(&ok).into_iter().skip(1) {
                    let mut st = vec![big_healthy(); n];
                    st.push(big_line(400 + charge_chunks() + 1, 100));
                    let mut f = build(host);
                    f.kernel = Some(big_layout(st));
                    f.lifetime = true;
                    let e = run(&mut f, host).unwrap_err();
                    assert!(
                        e.contains(crate::monitor::USAGE_DATA_GROWTH),
                        "{host} {agree} {n}: {e}"
                    );
                    assert_eq!(f.sent, ok.sent[..sends]);
                    assert_eq!(*f.calls.last().unwrap(), "capacity");
                    assert_eq!(status_calls(&f), n + 1);
                }
            }
        }
    }

    #[test]
    fn lifetime_guard_veto_in_disconnected_pair() {
        use crate::monitor::USAGE_DATA_GROWTH;
        use crate::monitor::kernel::fake::{big_healthy, big_line};
        let c = charge_chunks();
        let stages = [0, 1, 2, 3, 4, 7, 8, 9, 10, 11];
        for host in ["csi42", "csi43"] {
            let p = Pair::new(host, "csi42", "csi43").unwrap();
            let mut ok = guarded(vec![big_healthy(); stages.len()], Some(p.side));
            paired(&mut ok, host, &p).unwrap();
            assert_eq!(status_calls(&ok), stages.len(), "{host}");
            assert_eq!(ok.guard.usage.reads as usize, stages.len(), "{host}");
            for n in 1..stages.len() {
                let mut st = vec![big_healthy(); n];
                st.push(big_line(400 + c + 1, 100));
                let mut f = guarded(st, Some(p.side));
                let e = paired(&mut f, host, &p).unwrap_err();
                assert!(e.contains(USAGE_DATA_GROWTH), "{host} {n}: {e}");
                let want: Vec<_> = stages[..n].iter().map(|&i| SEQUENCE[i]).collect();
                assert_eq!(f.sent, want, "{host} {n}");
                assert_eq!(*f.calls.last().unwrap(), "capacity", "{host} {n}");
                assert_eq!(status_calls(&f), n + 1, "{host} {n}");
            }
        }
    }

    /// Absolute data used above one whole LV is refused even when growth
    /// from the first nonzero sample fits exactly (1 chunk then c + 1).
    #[test]
    fn lifetime_guard_absolute_data_refused_when_growth_fits() {
        use crate::monitor::USAGE_DATA_ABSOLUTE;
        use crate::monitor::kernel::CHUNK_BYTES;
        use crate::monitor::kernel::fake::big_line;
        let c = charge_chunks();
        // Equality at the absolute limit passes from a nonzero baseline.
        let mut st = vec![big_line(1, 100)];
        st.extend((1..SEQUENCE.len()).map(|_| big_line(c, 100)));
        let mut ok = guarded(st, None);
        run_with(&mut ok, HOST).unwrap();
        assert_eq!(ok.sent[..], SEQUENCE[..]);
        assert_eq!(ok.guard.usage.data.unwrap().peak, crate::create::LV_BYTES);
        // First status already beyond one LV: nothing sent, nothing kept.
        let mut f = guarded(vec![big_line(c + 1, 100)], None);
        let e = run_with(&mut f, HOST).unwrap_err();
        assert!(e.contains(USAGE_DATA_ABSOLUTE), "{e}");
        assert!(f.sent.is_empty());
        assert_eq!(*f.calls.last().unwrap(), "capacity");
        assert_eq!(status_calls(&f), 1);
        assert_eq!(f.guard.usage, crate::monitor::Usage::default());
        // Late: growth is exactly c (fits), absolute is c + 1; with and
        // without a decrease then rebound before it.
        for rebound in [false, true] {
            for n in 1..SEQUENCE.len() {
                let mut st = vec![big_line(1, 100); n];
                if rebound && n > 1 {
                    st[n - 1] = big_line(0, 100);
                }
                st.push(big_line(c + 1, 100));
                let mut f = guarded(st, None);
                let e = run_with(&mut f, HOST).unwrap_err();
                assert!(e.contains(USAGE_DATA_ABSOLUTE), "{rebound} {n}: {e}");
                assert_eq!(f.sent[..], SEQUENCE[..n], "{rebound} {n}");
                assert_eq!(f.done, n, "{rebound} {n}");
                assert_eq!(*f.calls.last().unwrap(), "capacity", "{rebound} {n}");
                assert_eq!(status_calls(&f), n + 1, "{rebound} {n}");
                let u = &f.guard.usage;
                assert_eq!(u.reads as usize, n, "{rebound} {n}: rejected not kept");
                let d = u.data.unwrap();
                assert_eq!(d.first, CHUNK_BYTES, "{rebound} {n}");
                assert!(d.peak <= CHUNK_BYTES, "{rebound} {n}");
            }
        }
    }

    #[test]
    fn lifetime_guard_absolute_data_stops_connected_and_trial_gates() {
        use crate::monitor::USAGE_DATA_ABSOLUTE;
        use crate::monitor::kernel::fake::{big_layout, big_line};
        let c = charge_chunks();
        for host in [HOST, "csi43"] {
            for agree in [false, true] {
                let build = if agree { agree_fake } else { connect_fake };
                let run = if agree {
                    run_agree_fake
                } else {
                    run_connect_fake
                };
                let mut ok = build(host);
                run(&mut ok, host).unwrap();
                for (n, sends) in capacity_vetoes(&ok) {
                    let mut st = vec![big_line(1, 100); n];
                    st.push(big_line(c + 1, 100));
                    let mut f = build(host);
                    f.kernel = Some(big_layout(st));
                    f.lifetime = true;
                    let e = run(&mut f, host).unwrap_err();
                    assert!(e.contains(USAGE_DATA_ABSOLUTE), "{host} {agree} {n}: {e}");
                    assert_eq!(f.sent, ok.sent[..sends], "{host} {agree} {n}");
                    assert_eq!(*f.calls.last().unwrap(), "capacity");
                    assert_eq!(status_calls(&f), n + 1);
                    assert_eq!(f.guard.usage.reads as usize, n);
                }
            }
        }
    }

    #[test]
    fn kernel_veto_stops_before_each_dispatch() {
        // Healthy at the exact edges on every gate: one read per gate.
        let mut ok = Fake {
            kernel: Some(kernel(SEQUENCE.len(), None)),
            ..Fake::default()
        };
        run_with(&mut ok, HOST).unwrap();
        assert_eq!(count(&ok, "capacity"), SEQUENCE.len());
        assert_eq!(
            ok.kernel.as_ref().unwrap().status_calls as usize,
            SEQUENCE.len()
        );
        // One chunk, one metadata block short, or a failed read: stop
        // before that send, spent, no extra read and no retry.
        for (short, what) in kernel_shorts() {
            for n in 0..SEQUENCE.len() {
                let mut f = Fake {
                    kernel: Some(kernel(n, Some(short.clone()))),
                    ..Fake::default()
                };
                let e = run_with(&mut f, HOST).unwrap_err();
                assert!(e.contains(what) || what == "dmsetup", "{what} {n}: {e}");
                assert_eq!(f.sent[..], SEQUENCE[..n], "{what} {n}");
                assert_eq!(f.done, n, "{what} {n}");
                assert_eq!(*f.calls.last().unwrap(), "capacity", "{what} {n}");
                assert_eq!(f.kernel.as_ref().unwrap().status_calls as usize, n + 1);
            }
        }
        // Disconnected pair, including every teardown send.
        let stages = [0, 1, 2, 3, 4, 7, 8, 9, 10, 11];
        for host in ["csi42", "csi43"] {
            let p = Pair::new(host, "csi42", "csi43").unwrap();
            for (short, what) in kernel_shorts() {
                for n in 0..stages.len() {
                    let mut f = Fake {
                        side: Some(p.side),
                        kernel: Some(kernel(n, Some(short.clone()))),
                        ..Fake::default()
                    };
                    assert!(paired(&mut f, host, &p).is_err(), "{host} {what} {n}");
                    let want: Vec<_> = stages[..n].iter().map(|&i| SEQUENCE[i]).collect();
                    assert_eq!(f.sent, want, "{host} {what} {n}");
                    assert_eq!(*f.calls.last().unwrap(), "capacity", "{host} {what} {n}");
                    assert_eq!(f.kernel.as_ref().unwrap().status_calls as usize, n + 1);
                }
            }
        }
    }

    #[test]
    fn kernel_identity_failures_stop_before_dispatch() {
        let missing = |k: &mut crate::monitor::kernel::fake::Fake| {
            k.names.retain(|n| n != "dm-4");
        };
        let foreign = |k: &mut crate::monitor::kernel::fake::Fake| {
            k.files.insert(
                "/sys/block/dm-4/dm/uuid".into(),
                b"LVM-foreign-tpool\n".to_vec(),
            );
        };
        let drift = |k: &mut crate::monitor::kernel::fake::Fake| {
            // First identity read sees the real size, the next a changed one.
            let good = k.files["/sys/block/dm-4/size"].clone();
            k.drift.insert(
                "/sys/block/dm-4/size".into(),
                [good, b"1048576\n".to_vec()].into(),
            );
        };
        let cases: [(&str, fn(&mut crate::monitor::kernel::fake::Fake)); 3] =
            [("missing", missing), ("foreign", foreign), ("drift", drift)];
        for (what, spoil) in cases {
            let mut k = kernel(1, None);
            spoil(&mut k);
            let mut f = Fake {
                kernel: Some(k),
                ..Fake::default()
            };
            assert!(run_with(&mut f, HOST).is_err(), "{what}");
            assert!(f.sent.is_empty(), "{what}");
            assert_eq!(f.done, 0, "{what}");
            assert_eq!(*f.calls.last().unwrap(), "capacity", "{what}");
            assert!(f.kernel.as_ref().unwrap().status_calls <= 1, "{what}");
        }
    }

    #[test]
    fn lvm_failure_is_never_waived_by_kernel_headroom() {
        for n in 0..SEQUENCE.len() {
            // Ample kernel headroom is scripted for every gate; only the
            // passing LVM gates may read it.
            let mut f = Fake {
                fail_named: Some(("capacity", n)),
                kernel: Some(kernel(SEQUENCE.len(), None)),
                ..Fake::default()
            };
            assert!(run_with(&mut f, HOST).is_err(), "{n}");
            assert_eq!(f.sent[..], SEQUENCE[..n], "{n}");
            assert_eq!(*f.calls.last().unwrap(), "capacity", "{n}");
            assert_eq!(f.kernel.as_ref().unwrap().status_calls as usize, n, "{n}");
        }
    }

    #[test]
    fn kernel_veto_on_late_joined_and_drain_gates() {
        for host in [HOST, "csi43"] {
            let mut ok = connect_fake(host);
            run_connect_fake(&mut ok, host).unwrap();
            let caps_total = count(&ok, "capacity");
            // Healthy kernel on every gate leaves the run unchanged.
            let mut h = connect_fake(host);
            h.kernel = Some(kernel(caps_total, None));
            run_connect_fake(&mut h, host).unwrap();
            assert_eq!(
                (h.sent.clone(), h.readies.clone()),
                (ok.sent.clone(), ok.readies.clone())
            );
            assert_eq!(h.kernel.as_ref().unwrap().status_calls as usize, caps_total);
            // Late gate after the joined measurement.
            let a = nth_call(&ok, "allocation", 0);
            let caps = ok.calls[..a].iter().filter(|c| **c == "capacity").count();
            for (short, what) in kernel_shorts() {
                let mut f = connect_fake(host);
                f.kernel = Some(kernel(caps, Some(short)));
                assert!(run_connect_fake(&mut f, host).is_err(), "{host} {what}");
                assert_eq!(f.sent.len(), CONNECT + 1, "{host} {what}");
                assert_eq!(count(&f, "allocation"), 1, "{host} {what}");
                assert!(!f.readies.iter().any(|r| r.starts_with("Joined ")));
                assert_eq!(f.readies.len(), 1, "{host} {what}");
                assert_eq!(*f.calls.last().unwrap(), "capacity", "{host} {what}");
                assert_eq!(f.kernel.as_ref().unwrap().status_calls as usize, caps + 1);
            }
            // While waiting for drain approval, after earlier healthy gates.
            let n = if host == HOST { 3 } else { 5 };
            let at = nth_call(&ok, "ready", n);
            let before = ok.calls[..at].iter().filter(|c| **c == "capacity").count();
            let mut f = connect_fake(host);
            f.kernel = Some(kernel(before, Some(kernel_shorts().remove(0).0)));
            assert!(run_connect_fake(&mut f, host).is_err(), "{host} drain");
            assert_eq!(f.sent.len(), CONNECT + 2, "{host} drain");
            assert_eq!(*f.calls.last().unwrap(), "capacity", "{host} drain");
            assert_eq!(f.kernel.as_ref().unwrap().status_calls as usize, before + 1);
        }
    }

    mod allocation_tests {
        use super::super::allocation::measure;
        use super::{Fake, HOST};
        const GATE: [&str; 9] = [
            "identity", "fixture", "profile", "state", "absent", "capacity", "closed", "capacity",
            "fixture",
        ];

        use super::super::allocation::{native_usage_line, report_usage};
        use crate::create::{LV_BYTES, META_CHARGE};
        use crate::monitor::{Track, Usage};

        fn track(first: u64, peak: u64, last: u64) -> Option<Track> {
            Some(Track { first, peak, last })
        }

        fn usage(reads: u32, d: Option<Track>, m: Option<Track>) -> Usage {
            Usage {
                reads,
                data: d,
                meta: m,
            }
        }

        #[test]
        fn native_usage_reports_raw_counters_and_growth() {
            // Growth then fall keeps the sampled peak; equality passes.
            let u = usage(
                4,
                track(10, 10 + LV_BYTES, 12),
                track(5, 5 + META_CHARGE, 5),
            );
            assert_eq!(
                native_usage_line(&u).unwrap(),
                format!(
                    "NativeUsage reads=4 data_first=10 data_peak={} data_last=12 data_peak_growth={LV_BYTES} meta_first=5 meta_peak={} meta_last=5 meta_peak_growth={META_CHARGE}\n",
                    10 + LV_BYTES,
                    5 + META_CHARGE
                )
            );
        }

        #[test]
        fn native_usage_refusals_never_emit() {
            let ok = track(1, 2, 2);
            for u in [
                Usage::default(),
                usage(3, ok, ok),
                usage(4, None, ok),
                usage(4, ok, None),
                usage(4, track(3, 2, 2), ok),
                usage(4, ok, track(1, 2, 3)),
                usage(4, track(0, LV_BYTES + 1, 0), ok),
                usage(4, ok, track(0, META_CHARGE + 1, 0)),
            ] {
                assert!(native_usage_line(&u).is_err(), "{u:?}");
                let mut f = Fake::default();
                f.guard.usage = u;
                assert!(report_usage(&mut f, |f| &f.guard.usage).is_err());
                assert!(f.calls.is_empty() && f.readies.is_empty());
            }
        }

        #[test]
        fn native_usage_write_error_propagates() {
            let ok = track(1, 2, 2);
            let mut f = Fake {
                fail_at: Some(0),
                ..Fake::default()
            };
            f.guard.usage = usage(4, ok, ok);
            assert!(report_usage(&mut f, |f| &f.guard.usage).is_err());
            assert_eq!(f.calls, ["ready"]);
            assert_eq!(f.readies.len(), 1);
        }

        /// Full single and connected sequences, the real bracketed
        /// measurement, then the summary from the guard's kept samples.
        #[test]
        fn native_usage_after_full_sequences_and_detached_gates() {
            use super::{connect_fake, guarded, run_connect_fake, run_with, status_calls};
            use crate::monitor::kernel::fake::{big_healthy, big_layout};
            let single = || {
                let mut f = guarded(vec![big_healthy(); 64], None);
                run_with(&mut f, HOST).map(|_| f)
            };
            let connected = |host: &'static str| {
                let mut f = connect_fake(host);
                f.lifetime = true;
                f.kernel = Some(big_layout(vec![big_healthy(); 128]));
                run_connect_fake(&mut f, host).map(|_| f)
            };
            let mut runs = vec![(HOST, single().unwrap())];
            for host in [HOST, "csi43"] {
                runs.push((host, connected(host).unwrap()));
            }
            for (host, mut f) in runs {
                let before = f.readies.len();
                measure(&mut f, host, 4096, |_| Ok(1)).unwrap();
                let u = &f.guard.usage;
                assert_eq!(u.reads as usize, status_calls(&f), "{host}");
                let line = native_usage_line(u).unwrap();
                report_usage(&mut f, |f| &f.guard.usage).unwrap();
                assert_eq!(f.readies.len(), before + 2, "{host}");
                assert!(f.readies[before].starts_with("AfterDetach "), "{host}");
                assert_eq!(f.readies[before + 1], line, "{host}");
                assert_eq!(count_ready(&f), f.readies.len(), "{host}");
            }
        }

        fn count_ready(f: &Fake) -> usize {
            f.calls.iter().filter(|c| **c == "ready").count()
        }

        #[test]
        fn success_brackets_measurement_and_emits_one_line() {
            let mut f = Fake::default();
            let mut measured = false;
            measure(&mut f, HOST, 4096, |_| {
                measured = true;
                Ok(8)
            })
            .unwrap();
            assert!(measured);
            let mut want: Vec<&str> = GATE.to_vec();
            want.extend_from_slice(&GATE);
            want.push("ready");
            assert_eq!(f.calls, want);
            assert_eq!(
                f.readies,
                ["AfterDetach mapped_bytes=4096 budget_bytes=4096\n"]
            );
        }

        #[test]
        fn every_guard_failure_on_either_side_stops_silently() {
            for i in 0..18 {
                let mut f = Fake {
                    fail_at: Some(i),
                    ..Fake::default()
                };
                let mut measured = false;
                assert!(
                    measure(&mut f, HOST, 4096, |_| {
                        measured = true;
                        Ok(1)
                    })
                    .is_err()
                );
                assert_eq!(f.calls.len(), i + 1);
                assert_eq!(measured, i >= 9);
                assert!(f.readies.is_empty());
            }
        }

        #[test]
        fn nonempty_dump_stops_before_measurement() {
            let mut f = Fake {
                done: 1,
                ..Fake::default()
            };
            assert!(measure(&mut f, HOST, 4096, |_| panic!("measured")).is_err());
            assert!(f.readies.is_empty());
        }

        #[test]
        fn measurement_error_stops_without_second_gate() {
            let mut f = Fake::default();
            assert!(measure(&mut f, HOST, 4096, |_| Err("malformed".into())).is_err());
            assert_eq!(f.calls.len(), 9);
            assert!(f.readies.is_empty());
        }

        #[test]
        fn overflow_and_over_budget_stop_without_output() {
            for (sectors, budget) in [
                (u64::MAX, u64::MAX),
                (u64::MAX / 512 + 1, u64::MAX),
                (9, 4096),
            ] {
                let mut f = Fake::default();
                assert!(measure(&mut f, HOST, budget, |_| Ok(sectors)).is_err());
                assert!(!f.calls.contains(&"ready"));
                assert!(f.readies.is_empty());
            }
        }

        #[test]
        fn output_error_is_reported() {
            let mut f = Fake {
                fail_at: Some(18),
                ..Fake::default()
            };
            assert!(measure(&mut f, HOST, 4096, |_| Ok(0)).is_err());
            assert_eq!(f.calls.last(), Some(&"ready"));
        }
    }
}
