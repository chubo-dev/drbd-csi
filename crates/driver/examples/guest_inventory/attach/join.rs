//! `init-pair-connect`: the hold stages through Ready and the first exact
//! approval, then one native Connect, a bounded wait for the exact joined
//! state, one flushed Joined line, a bounded wait for the second exact
//! approval, one ordinary Disconnect and the ordinary reverse stages.
//! No promotion, sync authorization, retry, recovery or forced cleanup.

use super::{
    CONNECT, Effects, HOLD_LIMIT, HOLD_SAMPLES, MAX_SAMPLES, Pair, Release, SEQUENCE, hold_clock,
    hold_gate, pair_check, sample,
};
use drbd_csi::genl::{ConnectionState, DiskState, Drbd934State, ReplicationState, Role};
use std::time::Duration;

type Id = (u64, u64);

/// The exact approval bodies for this invocation's plan line.
struct Approvals {
    release: String,
    disconnect: String,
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

fn approvals(
    g: &mut impl Effects,
    ap: &Approvals,
    rel: Option<Id>,
    dis: Option<Id>,
) -> Result<(), String> {
    marker(g.release()?, &ap.release, rel, "release")?;
    marker(g.disconnect()?, &ap.disconnect, dis, "disconnect")
}

fn send(g: &mut impl Effects, pair: &Pair, i: usize) -> Result<(), String> {
    let step = SEQUENCE[i];
    g.send(step, &pair.left, Some(pair.side))
        .map_err(|e| format!("{step:?} uncertain ({e}); stopped without recovery"))
}

/// One complete joined sample with holder, capacity and first approval.
fn joined_gate(
    g: &mut impl Effects,
    host: &str,
    pair: &Pair,
    ap: &Approvals,
    rel: Id,
) -> Result<(), String> {
    if sample(g, 6, host)? != joined_state(pair) {
        return Err("joined state drifted".into());
    }
    g.attached()?;
    g.capacity()?;
    marker(g.release()?, &ap.release, Some(rel), "release")
}

/// Bounded wait for one approval, then a second identical complete good
/// sample with the same body and inode. No retry.
fn await_approval<G: Effects>(
    g: &mut G,
    clock: &mut Clock,
    want: &str,
    second: bool,
    gate: impl Fn(&mut G) -> Result<(), String>,
) -> Result<Id, String> {
    let read = |g: &mut G| if second { g.disconnect() } else { g.release() };
    for _ in 0..HOLD_SAMPLES {
        g.hold_pause();
        clock.tick(g)?;
        gate(g)?;
        clock.tick(g)?;
        let got = read(g)?;
        clock.tick(g)?;
        let Some((body, id)) = got else {
            continue;
        };
        if body != want {
            return Err("foreign approval".into());
        }
        gate(g)?;
        clock.tick(g)?;
        match read(g)? {
            Some((b, i)) if b == want && i == id => {}
            _ => return Err("approval changed".into()),
        }
        clock.tick(g)?;
        return Ok(id);
    }
    Err("approval samples exhausted".into())
}

/// After Connect: only the exact Connecting (or Unconnected) stage 6 may
/// precede the join; then two consecutive exact joined samples.
fn await_join(
    g: &mut impl Effects,
    host: &str,
    pair: &Pair,
    ap: &Approvals,
    rel: Id,
    clock: &mut Clock,
) -> Result<(), String> {
    let joined = joined_state(pair);
    let waiting = [
        pair.state(6),
        with_conn(pair.state(6), ConnectionState::Unconnected),
    ];
    let mut good = 0;
    for _ in 0..HOLD_SAMPLES {
        g.hold_pause();
        clock.tick(g)?;
        let s = sample(g, 6, host)?;
        clock.tick(g)?;
        if s == joined {
            good += 1;
        } else if good > 0 || !waiting.contains(&s) {
            return Err("unexpected pair state while joining".into());
        }
        g.attached()?;
        g.capacity()?;
        approvals(g, ap, Some(rel), None)?;
        clock.tick(g)?;
        if good == 2 {
            return Ok(());
        }
    }
    Err("join samples exhausted".into())
}

/// After Disconnect: exact stage 7, tolerating only its exact
/// Disconnecting transient for at most `MAX_SAMPLES` samples.
fn await_disconnected(g: &mut impl Effects, host: &str, pair: &Pair) -> Result<(), String> {
    let want = pair.state(7);
    let interim = with_conn(want.clone(), ConnectionState::Disconnecting);
    for n in 0..MAX_SAMPLES {
        if n > 0 {
            g.pause();
        }
        let s = sample(g, 7, host)?;
        if s == want {
            return Ok(());
        }
        if s != interim {
            return Err("unexpected pair state at stage 7".into());
        }
    }
    Err(format!(
        "stage 7 still transient after {MAX_SAMPLES} samples"
    ))
}

pub(super) fn connected(
    g: &mut impl Effects,
    host: &str,
    pair: &Pair,
    line: &str,
) -> Result<(), String> {
    if !pair.connect || pair.hold || Pair::new(host, &pair.left, &pair.right)?.side != pair.side {
        return Err("pair direction changed".into());
    }
    if !line.starts_with("connect1 ") || !line.ends_with('\n') {
        return Err("not a connect plan".into());
    }
    let ap = Approvals {
        release: format!("connect-v1 {line}"),
        disconnect: format!("disconnect-v1 {line}"),
    };
    approvals(g, &ap, None, None)?;
    g.minor_absent()?;
    for i in 0..CONNECT {
        pair_check(g, host, pair, i)?;
        match i {
            0 => g.closed(false)?,
            2 => g.closed(true)?,
            3.. => g.attached()?,
            _ => {}
        }
        approvals(g, &ap, None, None)?;
        send(g, pair, i)?;
        pair_check(g, host, pair, i + 1)?;
    }
    hold_gate(g, host, pair)?;
    approvals(g, &ap, None, None)?;
    g.side_free(pair.side)?;
    let last = g.now();
    let deadline = last.checked_add(HOLD_LIMIT).ok_or("clock overflow")?;
    let mut clock = Clock { last, deadline };
    let tag = format!("{} {} {}\n", pair.left, pair.right, pair.side.local());
    g.ready(&format!("Ready {tag}"))?;
    clock.tick(g)?;
    let rel = await_approval(g, &mut clock, &ap.release, false, |g| {
        hold_gate(g, host, pair)?;
        marker(g.disconnect()?, &ap.disconnect, None, "disconnect")
    })?;
    // Connect preflight: exact stage 5, holder, capacity, markers, address.
    pair_check(g, host, pair, CONNECT)?;
    g.attached()?;
    g.capacity()?;
    approvals(g, &ap, Some(rel), None)?;
    g.side_free(pair.side)?;
    clock.tick(g)?;
    send(g, pair, CONNECT)?;
    await_join(g, host, pair, &ap, rel, &mut clock)?;
    g.ready(&format!("Joined {tag}"))?;
    clock.tick(g)?;
    let dis = await_approval(g, &mut clock, &ap.disconnect, true, |g| {
        joined_gate(g, host, pair, &ap, rel)
    })?;
    // Disconnect preflight; the deadline covers everything up to here.
    joined_gate(g, host, pair, &ap, rel)?;
    marker(g.disconnect()?, &ap.disconnect, Some(dis), "disconnect")?;
    clock.tick(g)?;
    send(g, pair, CONNECT + 1)?;
    await_disconnected(g, host, pair)?;
    for i in [7, 8, 9, 10, 11] {
        pair_check(g, host, pair, i)?;
        if (7..=9).contains(&i) {
            g.attached()?;
        }
        g.capacity()?;
        approvals(g, &ap, Some(rel), Some(dis))?;
        send(g, pair, i)?;
        pair_check(g, host, pair, i + 1)?;
        if matches!(i + 1, 10 | 12) {
            g.closed(false)?;
        }
    }
    Ok(())
}
