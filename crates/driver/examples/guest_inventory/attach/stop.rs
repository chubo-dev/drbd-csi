//! `init-pair-stop`: the `agree2` (run-bound) guarded prefix through the
//! flushed Ready, with the trial watch and a strict quiet window begun
//! before Ready, then one bounded wait for the exact private stdin line
//! `Stop-v1 NODE PLAN` (NODE the local index, PLAN the whole `agree2` line
//! including its LF) followed by EOF, then ONLY the checked standalone
//! reverse stages 7..=11 (no Connect, no Disconnect, no retained peer).
//!
//! The line is trusted only because the exclusive authenticated supervisor
//! holds the one pipe and writes it after observing both callers; the line
//! itself proves nothing. No marker is ever accepted: every approval file
//! must stay absent. Any uncertainty stops with no later send, retry or
//! recovery dispatch. The Release wait is never entered.

use super::super::join;
use super::super::{Effects, Pair, SEQUENCE, hold_gate, pair_check};
use super::Clock;
use std::time::Duration;

/// Upper bound on the whole expected stop line.
pub(super) const STOP_MAX: usize = 600;

/// Fixed, content-free refusal texts.
pub(super) const STOP_REFUSED: &str = "stop line refused";
pub(super) const STOP_TIMEOUT: &str = "stop wait timed out";
pub(super) const STOP_READ: &str = "stop read failed";

/// The exact expected stop bytes for this invocation.
pub(in crate::attach) fn stop_line(pair: &Pair, line: &str) -> Result<String, String> {
    let want = format!("Stop-v1 {} {line}", pair.side.local());
    if want.len() > STOP_MAX || !want.is_ascii() || !line.ends_with('\n') {
        return Err("stop line too long or malformed".into());
    }
    Ok(want)
}

/// Full post-Ready gate: exact stage 5, holder, capacity, every approval
/// absent, local address free, a strict quiet checkpoint, the clock.
fn stop_gate(
    g: &mut impl Effects,
    host: &str,
    pair: &Pair,
    ap: &join::Approvals,
    clock: &mut Clock,
) -> Result<(), String> {
    hold_gate(g, host, pair)?;
    join::approvals(g, ap, &join::Marks::default())?;
    g.side_free(pair.side)?;
    join::quiet_check(g, clock, false)
}

/// `wait(remaining)` reads at most `limit` bytes until EOF and must return
/// within `remaining`; it is called exactly once.
pub(in crate::attach) fn stopped(
    g: &mut impl Effects,
    host: &str,
    pair: &Pair,
    line: &str,
    run: Option<&str>,
    wait: impl FnOnce(Duration, usize) -> Result<Vec<u8>, String>,
) -> Result<(), String> {
    if !pair.stop
        || !pair.agree
        || !pair.connect
        || pair.hold
        || Pair::new(host, &pair.left, &pair.right)?.side != pair.side
    {
        return Err("pair direction changed".into());
    }
    if run.is_none() {
        return Err("stop requires --run".into());
    }
    let ap = join::agreement_approvals(pair, line, run)?;
    let want = stop_line(pair, line)?;
    let mut clock = join::ready_prefix(g, host, pair, &ap)?;
    stop_gate(g, host, pair, &ap, &mut clock)?;
    let remaining = clock
        .deadline
        .checked_sub(clock.last)
        .filter(|d| !d.is_zero())
        .ok_or("hold timed out")?;
    let got = wait(remaining, want.len() + 1);
    clock.tick(g)?;
    if got? != want.as_bytes() {
        return Err(STOP_REFUSED.into());
    }
    stop_gate(g, host, pair, &ap, &mut clock)?;
    stop_gate(g, host, pair, &ap, &mut clock)?;
    for i in [7, 8, 9, 10, 11] {
        let step = SEQUENCE[i];
        pair_check(g, host, pair, i)?;
        if (7..=9).contains(&i) {
            g.attached()?;
        }
        g.capacity()?;
        join::approvals(g, &ap, &join::Marks::default())?;
        clock.tick(g)?;
        if i == 7 {
            join::quiet_check(g, &mut clock, true)?;
        }
        g.send_stop(step, &pair.left, pair.side, (clock.last, clock.deadline))
            .map_err(|e| format!("{step:?} uncertain ({e}); stopped without recovery"))?;
        pair_check(g, host, pair, i + 1)?;
        if matches!(i + 1, 10 | 12) {
            g.closed(false)?;
        }
        join::approvals(g, &ap, &join::Marks::default())?;
        clock.tick(g)?;
    }
    Ok(())
}

/// Before initialization: stdin must be a pipe (FIFO).
pub fn require_stdin_pipe() -> Result<(), String> {
    use std::os::fd::AsFd;
    use std::os::unix::fs::FileTypeExt;
    let fd = std::io::stdin()
        .as_fd()
        .try_clone_to_owned()
        .map_err(|_| "stdin not a pipe")?;
    let m = std::fs::File::from(fd)
        .metadata()
        .map_err(|_| "stdin not a pipe")?;
    if !m.file_type().is_fifo() {
        return Err("stdin not a pipe".into());
    }
    Ok(())
}

/// Live stop source: one thread reads stdin until EOF or `limit` bytes;
/// the caller waits at most `remaining`. A timed-out reader is abandoned.
pub(in crate::attach) fn stdin_wait(remaining: Duration, limit: usize) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    std::thread::Builder::new()
        .spawn(move || {
            let mut buf = Vec::with_capacity(limit);
            let r = std::io::stdin()
                .lock()
                .take(limit as u64)
                .read_to_end(&mut buf)
                .map(|_| buf);
            let _ = tx.send(r);
        })
        .map_err(|_| STOP_READ)?;
    match rx.recv_timeout(remaining) {
        Ok(Ok(b)) => Ok(b),
        Ok(Err(_)) => Err(STOP_READ.into()),
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => Err(STOP_TIMEOUT.into()),
        Err(_) => Err(STOP_READ.into()),
    }
}
