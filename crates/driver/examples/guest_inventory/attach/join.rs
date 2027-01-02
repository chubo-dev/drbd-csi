//! `init-pair-connect`: the hold stages through Ready and the first exact
//! approval, then one native Connect, a bounded wait for the exact joined
//! state and one flushed Joined line. `agree1` only: then waits (exact
//! joined gates) for `pair-initial` = `initial-v1 PEER PLAN`, takes a
//! fresh second lineage sample and allocation within the held budget and
//! flushes Initial. That observation authorizes and mutates nothing; the
//! relay must be absent before it and keep its body and inode after.
//! Then the sides diverge so that real
//! DRBD 9.3.4 disconnects in order:
//!
//! - right: waits for `pair-arm`, flushes Armed, sends nothing while the
//!   left disconnects, follows only joined -> TearDown -> Unconnected ->
//!   Connecting (monotonic subset), flushes Waiting after two stable
//!   Connecting gates, then waits for `pair-disconnect` and sends one
//!   ordinary Disconnect.
//! - left: `pair-arm` stays absent; waits for `pair-disconnect` while
//!   joined and sends one ordinary Disconnect.
//!
//! Both then require stage 7 with the retained Inconsistent peer disk,
//! flush Disconnected, wait for `pair-drain` and run the ordinary reverse
//! stages (stage 8 also retains the peer disk). One clock bounds Ready
//! through the final approval. No promotion, sync authorization, retry,
//! recovery or forced cleanup.

use super::{
    CONNECT, Effects, HOLD_LIMIT, HOLD_SAMPLES, MAX_SAMPLES, Pair, Release, SEQUENCE, hold_clock,
    hold_gate, pair_check, sample,
};
use drbd_csi::genl::{ConnectionState, DiskState, Drbd934State, ReplicationState, Role};
use std::time::Duration;

type Id = (u64, u64);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Which {
    Release,
    Arm,
    Disconnect,
    Drain,
    Initial,
}

const ALL: [Which; 5] = [
    Which::Release,
    Which::Arm,
    Which::Disconnect,
    Which::Drain,
    Which::Initial,
];

impl Which {
    fn name(self) -> &'static str {
        match self {
            Which::Release => "release",
            Which::Arm => "arm",
            Which::Disconnect => "disconnect",
            Which::Drain => "drain",
            Which::Initial => "initial",
        }
    }
    fn read(self, g: &mut impl Effects) -> Result<Option<Release>, String> {
        match self {
            Which::Release => g.release(),
            Which::Arm => g.arm(),
            Which::Disconnect => g.disconnect(),
            Which::Drain => g.drain(),
            Which::Initial => g.initial(),
        }
    }
}

/// The exact approval bodies for this invocation's plan line.
struct Approvals {
    release: String,
    arm: String,
    disconnect: String,
    drain: String,
    /// Agreement only: `initial-v1 PEER PLAN`. `None` (legacy) means the
    /// file is never read.
    initial: Option<String>,
}

impl Approvals {
    fn body(&self, w: Which) -> &str {
        match w {
            Which::Release => &self.release,
            Which::Arm => &self.arm,
            Which::Disconnect => &self.disconnect,
            Which::Drain => &self.drain,
            Which::Initial => self.initial.as_deref().unwrap_or(""),
        }
    }
    fn uses(&self, w: Which) -> bool {
        w != Which::Initial || self.initial.is_some()
    }
}

/// Accepted approvals; `None` means the file must be absent.
#[derive(Clone, Copy, Default)]
struct Marks {
    release: Option<Id>,
    arm: Option<Id>,
    disconnect: Option<Id>,
    drain: Option<Id>,
    initial: Option<Id>,
}

impl Marks {
    fn get(&self, w: Which) -> Option<Id> {
        match w {
            Which::Release => self.release,
            Which::Arm => self.arm,
            Which::Disconnect => self.disconnect,
            Which::Drain => self.drain,
            Which::Initial => self.initial,
        }
    }
    fn set(&mut self, w: Which, id: Id) {
        let slot = match w {
            Which::Release => &mut self.release,
            Which::Arm => &mut self.arm,
            Which::Disconnect => &mut self.disconnect,
            Which::Drain => &mut self.drain,
            Which::Initial => &mut self.initial,
        };
        *slot = Some(id);
    }
}

/// Monotonic clock origin and absolute deadline from Ready.
struct Clock {
    last: Duration,
    deadline: Duration,
}

impl Clock {
    fn tick(&mut self, g: &mut impl Effects) -> Result<(), String> {
        hold_clock(g, &mut self.last, self.deadline)
    }
}

/// Exact joined: stage 6 except Connected, peer Secondary, replication
/// Established and peer disk Inconsistent. Local disk stays Inconsistent,
/// no quorum, not open, no suspension, same directional profile.
pub(super) fn joined_state(pair: &Pair) -> Drbd934State {
    let mut s = with_conn(pair.state(6), ConnectionState::Connected);
    for c in &mut s.connections {
        c.peer_role = Some(Role::Secondary);
    }
    for d in &mut s.peer_devices {
        d.replication = ReplicationState::Established;
        d.peer_disk = Some(DiskState::Inconsistent);
    }
    s
}

/// The real kernel keeps the peer disk Inconsistent after Established.
/// Join-local only; the general expectations are unchanged.
pub(super) fn retained(mut s: Drbd934State) -> Drbd934State {
    for d in &mut s.peer_devices {
        d.peer_disk = Some(DiskState::Inconsistent);
    }
    s
}

/// Armed right after the left's Disconnect: exact stage 6 profile with
/// this connection state, unknown peer role, replication Off and the
/// retained Inconsistent peer disk.
pub(super) fn retreat_state(pair: &Pair, state: ConnectionState) -> Drbd934State {
    let mut s = with_conn(pair.state(6), state);
    for c in &mut s.connections {
        c.peer_role = None;
    }
    for d in &mut s.peer_devices {
        d.replication = ReplicationState::Off;
    }
    retained(s)
}

/// Reverse-stage expectation: stages 7 and 8 retain the peer disk.
fn reverse_state(pair: &Pair, stage: usize) -> Drbd934State {
    if matches!(stage, 7 | 8) {
        retained(pair.state(stage))
    } else {
        pair.state(stage)
    }
}

fn with_conn(mut s: Drbd934State, state: ConnectionState) -> Drbd934State {
    for c in &mut s.connections {
        c.state = state;
    }
    s
}

/// `None` id: the file must be absent. `Some(id)`: exact body and inode.
fn marker(got: Option<Release>, want: &str, id: Option<Id>, what: &str) -> Result<(), String> {
    match (got, id) {
        (None, None) => Ok(()),
        (Some((b, i)), Some(id)) if b == want && i == id => Ok(()),
        (Some(_), None) => Err(format!("{what} present early")),
        _ => Err(format!("{what} changed")),
    }
}

/// Every marker except `skip` matches its accepted body and inode, or is
/// absent when not yet accepted.
fn approvals_except(
    g: &mut impl Effects,
    ap: &Approvals,
    m: &Marks,
    skip: Option<Which>,
) -> Result<(), String> {
    for w in ALL {
        if Some(w) != skip && ap.uses(w) {
            marker(w.read(g)?, ap.body(w), m.get(w), w.name())?;
        }
    }
    Ok(())
}

fn approvals(g: &mut impl Effects, ap: &Approvals, m: &Marks) -> Result<(), String> {
    approvals_except(g, ap, m, None)
}

/// `window` is `Some((last, deadline))` from the hold clock exactly for the
/// paired Connect and Disconnect, `None` outside the hold interval.
fn send(
    g: &mut impl Effects,
    pair: &Pair,
    i: usize,
    window: Option<(Duration, Duration)>,
) -> Result<(), String> {
    let step = SEQUENCE[i];
    g.send(step, &pair.left, Some(pair.side), window)
        .map_err(|e| format!("{step:?} uncertain ({e}); stopped without recovery"))
}

/// One complete exact sample, holder where applicable, and capacity.
fn state_gate(
    g: &mut impl Effects,
    host: &str,
    stage: usize,
    want: &Drbd934State,
    attached: bool,
) -> Result<(), String> {
    if sample(g, stage, host)? != *want {
        return Err(format!("pair state drifted at stage {stage}"));
    }
    if attached {
        g.attached()?;
    }
    g.capacity()
}

/// Bounded wait for one approval, then a second identical complete good
/// sample with the same body and inode. Every other marker is checked on
/// both gates. No retry.
fn await_approval<G: Effects>(
    g: &mut G,
    clock: &mut Clock,
    ap: &Approvals,
    m: &mut Marks,
    w: Which,
    gate: impl Fn(&mut G) -> Result<(), String>,
) -> Result<(), String> {
    let want = ap.body(w);
    let fixed = *m;
    for _ in 0..HOLD_SAMPLES {
        g.hold_pause();
        clock.tick(g)?;
        gate(g)?;
        approvals_except(g, ap, &fixed, Some(w))?;
        clock.tick(g)?;
        let got = w.read(g)?;
        clock.tick(g)?;
        let Some((body, id)) = got else {
            continue;
        };
        if body != want {
            return Err(format!("foreign {} approval", w.name()));
        }
        gate(g)?;
        approvals_except(g, ap, &fixed, Some(w))?;
        clock.tick(g)?;
        match w.read(g)? {
            Some((b, i)) if b == want && i == id => {}
            _ => return Err(format!("{} approval changed", w.name())),
        }
        clock.tick(g)?;
        m.set(w, id);
        return Ok(());
    }
    Err(format!("{} approval samples exhausted", w.name()))
}

/// Agreement only: one strict quiet checkpoint bracketed by the deadline.
/// A veto only; passing proves nothing and authorizes nothing.
fn quiet_check(g: &mut impl Effects, clock: &mut Clock, last: bool) -> Result<(), String> {
    clock.tick(g)?;
    let r = if last {
        g.quiet_finish()
    } else {
        g.quiet_check()
    };
    r.map_err(|e| format!("quiet window: {e}"))?;
    clock.tick(g)
}

/// After Connect: only the exact Connecting (or Unconnected) stage 6 may
/// precede the join; then two consecutive exact joined samples. With
/// `quiet` (agreement only) the strict quiet window begins at the first
/// exact joined candidate, before its retained `joined_initial`, the state
/// gate is reconfirmed after subscription, and it is checked before
/// WhileJoined.
fn await_join(
    g: &mut impl Effects,
    host: &str,
    pair: &Pair,
    ap: &Approvals,
    m: &Marks,
    clock: &mut Clock,
    quiet: bool,
) -> Result<u64, String> {
    let joined = joined_state(pair);
    let waiting = [
        pair.state(6),
        with_conn(pair.state(6), ConnectionState::Unconnected),
    ];
    let mut good = 0;
    let mut measured: Option<(u64, u64)> = None;
    for n in 0..HOLD_SAMPLES {
        g.hold_pause();
        clock.tick(g)?;
        let s = sample(g, 6, host)?;
        clock.tick(g)?;
        if s == joined {
            good += 1;
        } else if good > 0 || !waiting.contains(&s) {
            return Err(join_diag(&joined, &s, n + 1, good > 0));
        }
        g.attached()?;
        g.capacity()?;
        approvals(g, ap, m)?;
        clock.tick(g)?;
        if good == 1 {
            if quiet {
                clock.tick(g)?;
                let begun = g.begin_quiet();
                clock.tick(g)?;
                begun.map_err(|e| format!("quiet window begin failed: {e}"))?;
                // Reconfirmed after subscription, before any retained sample.
                state_gate(g, host, 6, &joined, true)?;
                approvals(g, ap, m)?;
                clock.tick(g)?;
            }
            // Bracketed by the two consecutive exact joined gates. First-use
            // generation and effective size are refused before any read.
            g.joined_initial(&joined)
                .map_err(|e| format!("joined initial: {e}"))?;
            measured = Some(joined_allocation(g)?);
            clock.tick(g)?;
        }
        if good == 2 {
            let (bytes, budget) = measured.ok_or("joined allocation missing")?;
            if quiet {
                quiet_check(g, clock, false)?;
            }
            g.ready(&format!(
                "WhileJoined mapped_bytes={bytes} budget_bytes={budget}\n"
            ))?;
            clock.tick(g)?;
            return Ok(budget);
        }
    }
    Err("join samples exhausted".into())
}

pub(super) const JOIN_PREFIX: &str = "unexpected pair state while joining";
/// Upper bound on the whole join rejection message.
pub(super) const JOIN_DIAG_MAX: usize = 1024;

/// Built only after the join decision refused `s` and never feeds back.
/// 1-based attempt, whether an exact joined sample already passed, row
/// counts and, only with exactly one row per table, allowlisted fieldless
/// enums, booleans and boolean identity/profile matches against `joined`.
/// No names, ids, minors, volumes, paths or whole-row Debug.
fn join_diag(joined: &Drbd934State, s: &Drbd934State, attempt: usize, prior: bool) -> String {
    let mut out = format!(
        "{JOIN_PREFIX} (attempt {attempt}, prior_joined={prior}; rows r={} d={} c={} p={}",
        s.resources.len(),
        s.devices.len(),
        s.connections.len(),
        s.peer_devices.len()
    );
    if let (([r], [d], [c], [p]), ([jr], [jd], [jc], [jp])) = (
        (
            s.resources.as_slice(),
            s.devices.as_slice(),
            s.connections.as_slice(),
            s.peer_devices.as_slice(),
        ),
        (
            joined.resources.as_slice(),
            joined.devices.as_slice(),
            joined.connections.as_slice(),
            joined.peer_devices.as_slice(),
        ),
    ) {
        out.push_str(&format!(
            "; role={:?} susp={} susp_nod={} susp_fen={} susp_quo={} fail_io={} \
             disk={:?} diskless={} open={} quorum={} backing={:?} \
             conn={:?} peer_role={:?} repl={:?} peer_disk={:?} \
             rs_user={} rs_peer={} rs_dep={} rs_maxp={} peer_diskless={}",
            r.role,
            r.suspended,
            r.suspended_no_data,
            r.suspended_fencing,
            r.suspended_quorum,
            r.fail_io,
            d.disk,
            d.intentional_diskless,
            d.open,
            d.quorum,
            d.backing,
            c.state,
            c.peer_role,
            p.replication,
            p.peer_disk,
            p.resync_susp_user,
            p.resync_susp_peer,
            p.resync_susp_dependency,
            p.resync_susp_max_parallel,
            p.peer_intentional_diskless,
        ));
        out.push_str(&format!(
            "; match name={} minor={} volume={} peer_id={} policy={} policy1={} \
             standalone={} loopback={} left={} right={}",
            r.name == jr.name
                && d.resource == jd.resource
                && c.resource == jc.resource
                && p.resource == jp.resource,
            d.minor == jd.minor && p.minor == jp.minor,
            d.volume == jd.volume && p.volume == jp.volume,
            c.peer_node_id == jc.peer_node_id && p.peer_node_id == jp.peer_node_id,
            r.lab_policy == jr.lab_policy,
            r.lab_policy_node1 == jr.lab_policy_node1,
            c.standalone_profile == jc.standalone_profile,
            c.loopback_profile == jc.loopback_profile,
            c.pair_left_profile == jc.pair_left_profile,
            c.pair_right_profile == jc.pair_right_profile,
        ));
    }
    out.push(')');
    if out.len() > JOIN_DIAG_MAX {
        let mut cut = JOIN_DIAG_MAX;
        while !out.is_char_boundary(cut) {
            cut -= 1;
        }
        out.truncate(cut);
    }
    out
}

pub(super) const WATCH_DIAG: &str = "joined watch accepted";

/// Agreement only, once, after the accepted relay and before the second
/// lineage sample. Consumes the single watch begun before Ready (no later
/// or fallback subscription). The same clock is ticked immediately before
/// and after the blocking watch. Only the four invalidation reasons are accepted and
/// only with the exact joined state; Recovery is unexpected. The wake is
/// never a command acknowledgement and no event content is inferred. Then
/// the full state gate (holder, exclusion, capacity), every approval and
/// the clock are rechecked before the caller's existing gates.
fn watch_joined(
    g: &mut impl Effects,
    host: &str,
    joined: &Drbd934State,
    ap: &Approvals,
    m: &Marks,
    clock: &mut Clock,
) -> Result<drbd_csi::genl::Refresh, String> {
    use drbd_csi::genl::Refresh;
    clock.tick(g)?;
    let watched = g.watch();
    clock.tick(g)?;
    let (s, reason) = watched.map_err(|e| format!("joined watch failed: {e}"))?;
    match reason {
        Refresh::Event | Refresh::Overflow | Refresh::Timeout | Refresh::AmbiguousAck => {}
        Refresh::Recovery => return Err("joined watch: unexpected recovery".into()),
    }
    if s != *joined {
        return Err("pair state drifted during joined watch".into());
    }
    state_gate(g, host, 6, joined, true)?;
    approvals(g, ap, m)?;
    clock.tick(g)?;
    Ok(reason)
}

/// One point-in-time thin measurement while Established: mapped bytes of
/// the held backing LV (not resync progress, not pool exhaustion) against
/// the full data reservation. Only the checked pair is kept.
fn joined_allocation(g: &mut impl Effects) -> Result<(u64, u64), String> {
    let (sectors, budget) = g
        .joined_allocation()
        .map_err(|e| format!("joined allocation: {e}"))?;
    let bytes = sectors
        .checked_mul(512)
        .ok_or("joined allocation overflow")?;
    if bytes > budget {
        return Err("joined allocation over budget".into());
    }
    Ok((bytes, budget))
}

/// Armed right, sending nothing: joined, then a monotonic subset of
/// TearDown -> Unconnected -> Connecting, ending in two consecutive exact
/// Connecting gates.
fn await_retreat(
    g: &mut impl Effects,
    host: &str,
    pair: &Pair,
    ap: &Approvals,
    m: &Marks,
    clock: &mut Clock,
) -> Result<(), String> {
    let order = [
        joined_state(pair),
        retreat_state(pair, ConnectionState::TearDown),
        retreat_state(pair, ConnectionState::Unconnected),
        retreat_state(pair, ConnectionState::Connecting),
    ];
    let mut at = 0;
    let mut good = 0;
    for _ in 0..HOLD_SAMPLES {
        g.hold_pause();
        clock.tick(g)?;
        let s = sample(g, 6, host)?;
        clock.tick(g)?;
        at = retreat_step(&order, at, &s)?;
        if at == 3 {
            good += 1;
        }
        g.attached()?;
        g.capacity()?;
        approvals(g, ap, m)?;
        clock.tick(g)?;
        if good == 2 {
            return Ok(());
        }
    }
    Err("retreat samples exhausted".into())
}

const RETREAT_PREFIX: &str = "unexpected pair state while the peer disconnects";
const RETREAT_PHASES: [&str; 4] = ["joined", "teardown", "unconnected", "connecting"];
/// Upper bound on the whole rejection message.
const RETREAT_DIAG_MAX: usize = 512;

/// Pure retreat decision: the next accepted index when `s` exactly equals
/// an `order` entry at or after `at`; otherwise the original error prefix
/// with a bounded, redacted diagnostic. The diagnostic is built only after
/// the decision and never feeds back into it.
fn retreat_step(order: &[Drbd934State; 4], at: usize, s: &Drbd934State) -> Result<usize, String> {
    match order.iter().position(|o| o == s) {
        Some(i) if i >= at => Ok(i),
        found => Err(retreat_diag(order, at, s, found)),
    }
}

/// Counts, the four row-group differences against the previous accepted
/// sample and, only with exactly one row of each kind, fieldless enum
/// states and booleans. No names, ids, minors or whole-state Debug.
fn retreat_diag(
    order: &[Drbd934State; 4],
    at: usize,
    s: &Drbd934State,
    found: Option<usize>,
) -> String {
    let prev_name = RETREAT_PHASES.get(at).copied().unwrap_or("?");
    let kind = match found {
        Some(i) => format!(
            "backwards to {}",
            RETREAT_PHASES.get(i).copied().unwrap_or("?")
        ),
        None => "unmatched".to_string(),
    };
    let mut out = format!(
        "{RETREAT_PREFIX} (after {prev_name}, {kind}; rows r={} d={} c={} p={}",
        s.resources.len(),
        s.devices.len(),
        s.connections.len(),
        s.peer_devices.len()
    );
    if let Some(prev) = order.get(at) {
        out.push_str(&format!(
            "; differs r={} d={} c={} p={}",
            prev.resources != s.resources,
            prev.devices != s.devices,
            prev.connections != s.connections,
            prev.peer_devices != s.peer_devices
        ));
    }
    if let ([r], [d], [c], [p]) = (
        s.resources.as_slice(),
        s.devices.as_slice(),
        s.connections.as_slice(),
        s.peer_devices.as_slice(),
    ) {
        out.push_str(&format!(
            "; conn={:?} peer_role={:?} repl={:?} disk={:?} peer_disk={:?} role={:?} quorum={} open={}",
            c.state, c.peer_role, p.replication, d.disk, p.peer_disk, r.role, d.quorum, d.open
        ));
    }
    out.push(')');
    if out.len() > RETREAT_DIAG_MAX {
        let mut cut = RETREAT_DIAG_MAX;
        while !out.is_char_boundary(cut) {
            cut -= 1;
        }
        out.truncate(cut);
    }
    out
}

/// After Disconnect: exact stage 7 with the retained peer disk, tolerating
/// only its exact Disconnecting transient for at most `MAX_SAMPLES`
/// samples. Then holder, capacity and markers.
fn await_disconnected(
    g: &mut impl Effects,
    host: &str,
    pair: &Pair,
    ap: &Approvals,
    m: &Marks,
) -> Result<(), String> {
    let want = reverse_state(pair, 7);
    let interim = with_conn(want.clone(), ConnectionState::Disconnecting);
    for n in 0..MAX_SAMPLES {
        if n > 0 {
            g.pause();
        }
        let s = sample(g, 7, host)?;
        if s == want {
            g.attached()?;
            g.capacity()?;
            return approvals(g, ap, m);
        }
        if s != interim {
            return Err("unexpected pair state at stage 7".into());
        }
    }
    Err(format!(
        "stage 7 still transient after {MAX_SAMPLES} samples"
    ))
}

/// The exact approval bodies: `connect1` keeps the legacy `-v1` bodies;
/// `agree1` or `agree2 RUN` in agreement mode, with `-v2 N` naming the local node.
fn approvals_for(pair: &Pair, line: &str) -> Result<Approvals, String> {
    if !pair.agree {
        if !line.starts_with("connect1 ") || !line.ends_with('\n') {
            return Err("not a connect plan".into());
        }
        return Ok(Approvals {
            release: format!("connect-v1 {line}"),
            arm: format!("arm-v1 {line}"),
            disconnect: format!("disconnect-v1 {line}"),
            drain: format!("drain-v1 {line}"),
            initial: None,
        });
    }
    agreement_approvals(
        pair,
        line,
        crate::placement::installed().and_then(|p| p.run()),
    )
}

fn agreement_approvals(pair: &Pair, line: &str, run: Option<&str>) -> Result<Approvals, String> {
    agree_head(run, line)?;
    let n = pair.side.local();
    let peer = match pair.side {
        super::plan::Side::Left => 1,
        super::plan::Side::Right => 0,
    };
    let ap = Approvals {
        release: format!("connect-v2 {n} {line}"),
        arm: format!("arm-v2 {n} {line}"),
        disconnect: format!("disconnect-v2 {n} {line}"),
        drain: format!("drain-v2 {n} {line}"),
        initial: Some(format!("initial-v1 {peer} {line}")),
    };
    for w in ALL {
        if ap.body(w).len() > 512 {
            return Err("agreement approval too long".into());
        }
    }
    Ok(ap)
}

/// The approved line's head for the installed run: `agree1 ` without a run,
/// exactly `agree2 RUN ` with one. Every approval, `Initial` included,
/// carries the whole line, so the run is bound through all of them.
fn agree_head(run: Option<&str>, line: &str) -> Result<(), String> {
    let ok = match run {
        None => line.starts_with("agree1 "),
        Some(r) => line
            .strip_prefix("agree2 ")
            .and_then(|t| t.strip_prefix(r))
            .is_some_and(|t| t.starts_with(' ')),
    };
    if !ok || !line.ends_with('\n') {
        return Err("not an agreement plan".into());
    }
    Ok(())
}

#[cfg(test)]
mod agree_run_tests {
    use super::*;

    const RUN: &str = "0123456789abcdef0123456789abcdef";
    const L2: &str =
        "agree2 0123456789abcdef0123456789abcdef 1 42 1 134217728 2 262056 0 a x 1 b y\n";
    const L1: &str = "agree1 1 42 1 134217728 2 262056 0 a x 1 b y\n";

    #[test]
    fn approvals_carry_the_exact_run() {
        agree_head(Some(RUN), L2).unwrap();
        agree_head(None, L1).unwrap();
        // No downgrade or upgrade; another run or a truncated run refuses.
        assert!(agree_head(Some(RUN), L1).is_err());
        assert!(agree_head(None, L2).is_err());
        assert!(agree_head(Some("1123456789abcdef0123456789abcdef"), L2).is_err());
        assert!(agree_head(Some(&RUN[..31]), L2).is_err());
        assert!(agree_head(Some(RUN), L2.trim_end()).is_err());
        let agree = Pair::new_agree("csi42", "csi42", "csi43").unwrap();
        assert!(approvals_for(&agree, L2).is_err());
        let ap = agreement_approvals(&agree, L2, Some(RUN)).unwrap();
        assert_eq!(ap.initial, Some(format!("initial-v1 1 {L2}")));
        let other = "1123456789abcdef0123456789abcdef";
        let stale = agreement_approvals(&agree, &L2.replace(RUN, other), Some(other)).unwrap();
        for w in ALL {
            assert!(ap.body(w).ends_with(L2));
            assert_ne!(ap.body(w), stale.body(w));
        }
    }

    #[test]
    fn longest_agree2_approval_fits_512() {
        // Longest supported hosts (19 bytes) and 38-byte identities.
        let id = "x".repeat(38);
        let boot = "b".repeat(36);
        let h = "h".repeat(19);
        let tuple = |n: u8| format!("{n} {h} {boot} {boot} {id} {id} {id}");
        let line = format!(
            "agree2 {RUN} 1 42 1 134217728 2 262056 {} {}\n",
            tuple(0),
            tuple(1)
        );
        agree_head(Some(RUN), &line).unwrap();
        assert!(format!("disconnect-v2 0 {line}").len() <= 512);
    }
}

#[cfg(test)]
mod agree_approval_tests {
    use super::*;

    const L: &str = "agree1 1 42 1 134217728 2 262056 0 a x 1 b y\n";

    #[test]
    fn agreement_approvals_name_the_local_node_and_whole_line() {
        let left = Pair::new_agree("csi42", "csi42", "csi43").unwrap();
        let right = Pair::new_agree("csi43", "csi42", "csi43").unwrap();
        let l = approvals_for(&left, L).unwrap();
        let r = approvals_for(&right, L).unwrap();
        assert_eq!(l.release, format!("connect-v2 0 {L}"));
        assert_eq!(l.arm, format!("arm-v2 0 {L}"));
        assert_eq!(l.disconnect, format!("disconnect-v2 0 {L}"));
        assert_eq!(l.drain, format!("drain-v2 0 {L}"));
        assert_eq!(r.release, format!("connect-v2 1 {L}"));
        for w in [Which::Release, Which::Arm, Which::Disconnect, Which::Drain] {
            // The other side's and legacy bodies never match.
            assert_ne!(l.body(w), r.body(w));
            assert!(!l.body(w).contains("-v1 "));
        }
    }

    #[test]
    fn modes_do_not_cross() {
        let agree = Pair::new_agree("csi42", "csi42", "csi43").unwrap();
        let connect = Pair::new_connect("csi42", "csi42", "csi43").unwrap();
        let legacy = "connect1 a b 0 v1 rest\n";
        assert!(approvals_for(&agree, legacy).is_err());
        assert!(approvals_for(&connect, L).is_err());
        assert!(approvals_for(&agree, L.trim_end()).is_err());
        let c = approvals_for(&connect, legacy).unwrap();
        assert_eq!(c.release, format!("connect-v1 {legacy}"));
    }

    #[test]
    fn oversized_approval_is_refused() {
        let agree = Pair::new_agree("csi42", "csi42", "csi43").unwrap();
        let fits = format!("agree1 {}\n", "x".repeat(512 - 16 - 8));
        assert_eq!(format!("disconnect-v2 0 {fits}").len(), 512);
        approvals_for(&agree, &fits).unwrap();
        let over = format!("agree1 {}\n", "x".repeat(512 - 16 - 7));
        assert!(approvals_for(&agree, &over).is_err());
    }
}

#[path = "stop.rs"]
pub(super) mod stop;

/// Shared through the last clock check after Ready. A terminal caller
/// additionally holds a strict invalidation window across the wait.
fn ready_prefix(
    g: &mut impl Effects,
    host: &str,
    pair: &Pair,
    ap: &Approvals,
) -> Result<Clock, String> {
    let m = Marks::default();
    approvals(g, ap, &m)?;
    g.minor_absent()?;
    for i in 0..CONNECT {
        pair_check(g, host, pair, i)?;
        match i {
            0 => g.closed(false)?,
            // closed(true) may tick again after pair_check: repeat the
            // complete capacity gate so any new sample passes the kernel
            // veto and freshness check too. Nothing ticks after this.
            2 => {
                g.closed(true)?;
                g.capacity()?;
            }
            3.. => g.attached()?,
            _ => {}
        }
        approvals(g, ap, &m)?;
        send(g, pair, i, None)?;
        pair_check(g, host, pair, i + 1)?;
    }
    hold_gate(g, host, pair)?;
    approvals(g, ap, &m)?;
    g.side_free(pair.side)?;
    let last = g.now();
    let deadline = last.checked_add(HOLD_LIMIT).ok_or("clock overflow")?;
    let mut clock = Clock { last, deadline };
    if ap.initial.is_some() {
        // Agreement only: subscribe now so notifications queued during the
        // guarded Connect and join stay on this one socket until the single
        // wait before Initial. The subscription interval is therefore Ready
        // through Initial (previously only the stable joined pair). Any
        // begin error, including drift of its bracketed baseline, stops
        // here before Ready and Connect. Every Ready gate is then repeated.
        if pair.stop {
            g.begin_quiet()?;
        }
        g.begin_watch()
            .map_err(|e| format!("joined watch begin failed: {e}"))?;
        clock.tick(g)?;
        hold_gate(g, host, pair)?;
        approvals(g, ap, &m)?;
        g.side_free(pair.side)?;
        clock.tick(g)?;
    }
    if pair.stop {
        quiet_check(g, &mut clock, false)?;
    }
    let tag = format!("{} {} {}\n", pair.left, pair.right, pair.side.local());
    g.ready(&format!("Ready {tag}"))?;
    clock.tick(g)?;
    Ok(clock)
}

pub(super) fn connected(
    g: &mut impl Effects,
    host: &str,
    pair: &Pair,
    line: &str,
) -> Result<(), String> {
    if pair.stop
        || !pair.connect
        || pair.hold
        || Pair::new(host, &pair.left, &pair.right)?.side != pair.side
    {
        return Err("pair direction changed".into());
    }
    let ap = approvals_for(pair, line)?;
    let mut m = Marks::default();
    let mut clock = ready_prefix(g, host, pair, &ap)?;
    let tag = format!("{} {} {}\n", pair.left, pair.right, pair.side.local());
    await_approval(g, &mut clock, &ap, &mut m, Which::Release, |g| {
        hold_gate(g, host, pair)
    })?;
    // Connect preflight: exact stage 5, holder, capacity, markers, address.
    pair_check(g, host, pair, CONNECT)?;
    g.attached()?;
    g.capacity()?;
    if ap.initial.is_none() {
        // Plain connect only: read-only interval from this committed sample.
        g.begin_interval()?;
    }
    approvals(g, &ap, &m)?;
    g.side_free(pair.side)?;
    clock.tick(g)?;
    send(g, pair, CONNECT, Some((clock.last, clock.deadline)))?;
    let quiet = ap.initial.is_some();
    let budget = await_join(g, host, pair, &ap, &m, &mut clock, quiet)?;
    if quiet {
        quiet_check(g, &mut clock, false)?;
    }
    g.ready(&format!("Joined {tag}"))?;
    clock.tick(g)?;
    let joined = joined_state(pair);
    if ap.initial.is_some() {
        // Agreement only: after the harness relays that it saw both exact
        // Joined lines, a distinct second lineage observation. Sequential
        // evidence only; it authorizes and mutates nothing.
        await_approval(g, &mut clock, &ap, &mut m, Which::Initial, |g| {
            state_gate(g, host, 6, &joined, true)
        })?;
        let reason = watch_joined(g, host, &joined, &ap, &m, &mut clock)?;
        g.joined_initial(&joined)
            .map_err(|e| format!("second joined initial: {e}"))?;
        if joined_allocation(g)?.1 != budget {
            return Err("joined charge drifted".into());
        }
        state_gate(g, host, 6, &joined, true)?;
        approvals(g, &ap, &m)?;
        clock.tick(g)?;
        // The quiet window retained since the first joined candidate is
        // consumed immediately before Initial. Veto only.
        quiet_check(g, &mut clock, true)?;
        g.ready(&format!("Initial {tag}"))?;
        clock.tick(g)?;
        // Guest evidence only: reason, no state, never a protocol line.
        eprintln!("{WATCH_DIAG} reason={reason:?}");
    }
    let preflight = match pair.side {
        super::plan::Side::Right => {
            await_approval(g, &mut clock, &ap, &mut m, Which::Arm, |g| {
                state_gate(g, host, 6, &joined, true)
            })?;
            g.ready(&format!("Armed {tag}"))?;
            clock.tick(g)?;
            await_retreat(g, host, pair, &ap, &m, &mut clock)?;
            g.ready(&format!("Waiting {tag}"))?;
            clock.tick(g)?;
            retreat_state(pair, ConnectionState::Connecting)
        }
        super::plan::Side::Left => joined,
    };
    await_approval(g, &mut clock, &ap, &mut m, Which::Disconnect, |g| {
        state_gate(g, host, 6, &preflight, true)
    })?;
    // Disconnect preflight.
    state_gate(g, host, 6, &preflight, true)?;
    if ap.initial.is_none() {
        // Plain connect only: freeze the interval (includes right retreat).
        g.end_interval()?;
    }
    approvals(g, &ap, &m)?;
    clock.tick(g)?;
    send(g, pair, CONNECT + 1, Some((clock.last, clock.deadline)))?;
    await_disconnected(g, host, pair, &ap, &m)?;
    g.ready(&format!("Disconnected {tag}"))?;
    clock.tick(g)?;
    let stage7 = reverse_state(pair, 7);
    await_approval(g, &mut clock, &ap, &mut m, Which::Drain, |g| {
        state_gate(g, host, 7, &stage7, true)
    })?;
    // The deadline covers everything up to the final approval.
    for i in [7, 8, 9, 10, 11] {
        state_gate(g, host, i, &reverse_state(pair, i), (7..=9).contains(&i))?;
        approvals(g, &ap, &m)?;
        send(g, pair, i, None)?;
        if sample(g, i + 1, host)? != reverse_state(pair, i + 1) {
            return Err(format!("unexpected pair state at stage {}", i + 1));
        }
        if matches!(i + 1, 10 | 12) {
            g.closed(false)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn order() -> [Drbd934State; 4] {
        let p = Pair::new("csi42", "csi42", "csi43").unwrap();
        [
            joined_state(&p),
            retreat_state(&p, ConnectionState::TearDown),
            retreat_state(&p, ConnectionState::Unconnected),
            retreat_state(&p, ConnectionState::Connecting),
        ]
    }

    fn rejected(at: usize, s: &Drbd934State) -> String {
        let e = retreat_step(&order(), at, s).unwrap_err();
        assert!(e.starts_with(RETREAT_PREFIX), "{e}");
        assert!(e.len() <= RETREAT_DIAG_MAX);
        e
    }

    #[test]
    fn forward_skipped_and_repeats_accepted() {
        let o = order();
        for at in 0..4 {
            for i in at..4 {
                assert_eq!(retreat_step(&o, at, &o[i]), Ok(i));
            }
        }
        // Skip straight from joined to Connecting, then repeat.
        assert_eq!(retreat_step(&o, 0, &o[3]), Ok(3));
        assert_eq!(retreat_step(&o, 3, &o[3]), Ok(3));
    }

    #[test]
    fn backwards_rejected_and_reported() {
        let o = order();
        for at in 1..4 {
            for i in 0..at {
                let e = rejected(at, &o[i]);
                assert!(e.contains(&format!("after {}", RETREAT_PHASES[at])), "{e}");
                assert!(
                    e.contains(&format!("backwards to {}", RETREAT_PHASES[i])),
                    "{e}"
                );
            }
        }
        let e = rejected(3, &o[0]);
        assert!(e.contains("conn=Connected"), "{e}");
        assert!(e.contains("differs r=false d=false c=true p=true"), "{e}");
    }

    #[test]
    fn crossed_rows_rejected() {
        let o = order();
        // Connection already Connecting while peer device still Established.
        let mut s = o[0].clone();
        s.connections = o[3].connections.clone();
        let e = rejected(0, &s);
        assert!(e.contains("unmatched"), "{e}");
        assert!(e.contains("differs r=false d=false c=true p=false"), "{e}");
        assert!(e.contains("conn=Connecting"), "{e}");
        assert!(e.contains("repl=Established"), "{e}");
        // Peer device Off while connection is still Connected.
        let mut s = o[0].clone();
        s.peer_devices = o[1].peer_devices.clone();
        let e = rejected(0, &s);
        assert!(e.contains("differs r=false d=false c=false p=true"), "{e}");
        assert!(e.contains("conn=Connected"), "{e}");
        assert!(e.contains("repl=Off"), "{e}");
    }

    #[test]
    fn profile_primary_quorum_drift_rejected() {
        let o = order();
        let mut s = o[3].clone();
        s.resources[0].role = Role::Primary;
        let e = rejected(3, &s);
        assert!(e.contains("role=Primary"), "{e}");
        assert!(e.contains("differs r=true d=false c=false p=false"), "{e}");
        let mut s = o[3].clone();
        s.devices[0].quorum = true;
        let e = rejected(3, &s);
        assert!(e.contains("quorum=true"), "{e}");
        let mut s = o[3].clone();
        s.connections[0].pair_left_profile = !s.connections[0].pair_left_profile;
        let e = rejected(3, &s);
        assert!(e.contains("differs r=false d=false c=true p=false"), "{e}");
    }

    #[test]
    fn cardinality_drift_rejected_without_states() {
        let o = order();
        let mut extra = o[2].clone();
        extra.peer_devices.push(extra.peer_devices[0].clone());
        let e = rejected(2, &extra);
        assert!(e.contains("p=2"), "{e}");
        assert!(!e.contains("conn="), "{e}");
        let mut missing = o[2].clone();
        missing.connections.clear();
        let e = rejected(2, &missing);
        assert!(e.contains("c=0"), "{e}");
        assert!(!e.contains("conn="), "{e}");
        let mut empty = o[2].clone();
        empty.resources.clear();
        empty.devices.clear();
        empty.connections.clear();
        empty.peer_devices.clear();
        let e = rejected(2, &empty);
        assert!(e.contains("r=0 d=0 c=0 p=0"), "{e}");
    }

    #[test]
    fn foreign_names_redacted_and_bounded() {
        const CANARY: &str = "canary-7f3e-secret";
        let o = order();
        let mut s = o[3].clone();
        for r in &mut s.resources {
            r.name = CANARY.repeat(64);
        }
        for d in &mut s.devices {
            d.resource = CANARY.into();
            d.minor = 987_654;
        }
        for c in &mut s.connections {
            c.resource = CANARY.into();
            c.peer_node_id = 987_655;
        }
        for p in &mut s.peer_devices {
            p.resource = CANARY.into();
            p.minor = 987_656;
        }
        for rows in [1, 40] {
            let mut t = s.clone();
            t.peer_devices = vec![s.peer_devices[0].clone(); rows];
            let e = rejected(3, &t);
            assert!(!e.contains("canary"), "{e}");
            assert!(!e.contains("98765"), "{e}");
            assert!(!e.contains("csi4"), "{e}");
        }
    }
}
