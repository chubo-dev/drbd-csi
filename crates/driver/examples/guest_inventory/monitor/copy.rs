//! `monitor-copy` private adapter: typed DRBD copy points bracketed by the
//! existing [`Transfer`] pre/post usage readings. Measurement only: no
//! authority, orchestration, retries or rebaseline. Not proof of full
//! transfer, continuity, lineage, attribution or actual disk identity.

use super::{KernelUsage, TRANSFER_DUMP_FAILED, Transfer, Usage, parse_samples};
use drbd_csi::genl::{CopyPhase934, CopyPoint934};
use std::cell::RefCell;

/// Fixed lab effective size in sectors.
pub const COPY_EFFECTIVE: u64 = 262_056;
pub const MIN_COPY_SAMPLES: u32 = 3;
/// Fixed refusal for any copy sequence violation; no raw input is echoed.
pub const COPY_SEQUENCE_INVALID: &str = "copy sequence invalid";
pub const COPY_INCOMPLETE: &str = "copy observation incomplete";
/// Fixed refusals when sampled window growth exceeds the fixed charge.
pub const COPY_WINDOW_DATA_GROWTH: &str = "copy window data growth exceeds charge";
pub const COPY_WINDOW_META_GROWTH: &str = "copy window meta growth exceeds charge";

/// [`parse_samples`] restricted to 3..=60.
pub fn parse_copy_samples(s: &str) -> Result<u32, String> {
    match parse_samples(s)? {
        n if n >= MIN_COPY_SAMPLES => Ok(n),
        _ => Err("invalid sample count".into()),
    }
}

type Point = (CopyPoint934, Option<(KernelUsage, KernelUsage)>);

/// Recorded points, each sealed once with its (before, after) bracket.
#[derive(Default)]
pub struct Observation {
    points: Vec<Point>,
}

/// (directional, reverse) sectors for the pinned peer: peer 1 means this
/// node is the source (sent), peer 0 the target (received).
fn dir(p: &CopyPoint934) -> Option<(u64, u64)> {
    match p.peer {
        1 => Some((p.sent, p.received)),
        0 => Some((p.received, p.sent)),
        _ => None,
    }
}

fn check(prev: Option<&CopyPoint934>, p: &CopyPoint934) -> bool {
    let Some((d, r)) = dir(p) else { return false };
    let shape = p.effective == COPY_EFFECTIVE
        && p.out_of_sync <= p.effective
        && d <= p.effective
        && r == 0
        && match p.phase {
            CopyPhase934::Joined => d == 0 && p.out_of_sync == p.effective,
            CopyPhase934::Source => p.peer == 1,
            CopyPhase934::Target => p.peer == 0,
            CopyPhase934::Established => p.quorum && p.out_of_sync == 0 && d == p.effective,
        };
    if !shape {
        return false;
    }
    let Some(q) = prev else {
        return p.phase == CopyPhase934::Joined;
    };
    let Some((qd, _)) = dir(q) else { return false };
    let step = match (q.phase, p.phase) {
        (a, b) if a == b => true,
        (CopyPhase934::Joined, CopyPhase934::Source | CopyPhase934::Target) => true,
        (CopyPhase934::Source | CopyPhase934::Target, CopyPhase934::Established) => true,
        _ => false,
    };
    step && p.resource == q.resource
        && p.peer == q.peer
        && p.effective == q.effective
        && p.out_of_sync <= q.out_of_sync
        && d >= qd
}

impl Observation {
    /// Validate one point against the sequence so far and record it. Returns
    /// the redacted copy fields for this sample's line.
    pub fn record(&mut self, p: CopyPoint934) -> Result<String, String> {
        if self.points.last().is_some_and(|x| x.1.is_none()) {
            return Err(COPY_SEQUENCE_INVALID.into());
        }
        if !check(self.points.last().map(|x| &x.0), &p) {
            return Err(COPY_SEQUENCE_INVALID.into());
        }
        let line = format!(
            "copy {} peer={} phase={} quorum={} effective_sectors={} sent_sectors={} \
             received_sectors={} out_of_sync_sectors={}",
            p.resource,
            p.peer,
            match p.phase {
                CopyPhase934::Joined => "Joined",
                CopyPhase934::Source => "SyncSource",
                CopyPhase934::Target => "SyncTarget",
                CopyPhase934::Established => "Established",
            },
            p.quorum,
            p.effective,
            p.sent,
            p.received,
            p.out_of_sync
        );
        self.points.push((p, None));
        Ok(line)
    }

    /// Attach the completed bracket to the one unsealed point.
    pub fn seal(&mut self, before: KernelUsage, after: KernelUsage) -> Result<(), String> {
        match self.points.last_mut() {
            Some((_, b @ None)) => {
                *b = Some((before, after));
                Ok(())
            }
            _ => Err(COPY_SEQUENCE_INVALID.into()),
        }
    }

    /// Window fields: every sealed sample from the last Joined (inclusive)
    /// through the first Established (inclusive), both kernel readings each.
    /// Ordinals are 1-based sample numbers.
    pub fn window(&self, samples: u32) -> Result<String, String> {
        if u32::try_from(self.points.len()).ok() != Some(samples) {
            return Err(COPY_INCOMPLETE.into());
        }
        let mut brackets = Vec::with_capacity(self.points.len());
        for (_, b) in &self.points {
            brackets.push(b.ok_or(COPY_INCOMPLETE)?);
        }
        let ph = |i: usize| self.points[i].0.phase;
        let first = (0..self.points.len())
            .rev()
            .find(|&i| ph(i) == CopyPhase934::Joined)
            .ok_or(COPY_INCOMPLETE)?;
        let last = (0..self.points.len())
            .find(|&i| ph(i) == CopyPhase934::Established)
            .ok_or(COPY_INCOMPLETE)?;
        // At least one active copy sample strictly between them.
        if last < first + 2 {
            return Err(COPY_INCOMPLETE.into());
        }
        let w = &brackets[first..=last];
        let peak = |f: fn(&KernelUsage) -> u64| {
            w.iter().flat_map(|(b, a)| [f(b), f(a)]).max().unwrap_or(0)
        };
        // Retrospective sampled budget against this window's first pre
        // reading: decreases count zero, exact equality passes. Independent
        // evidence only, not continuous or binding authority.
        let (d0, m0) = (w[0].0.0, w[0].0.1);
        if peak(|u| u.0).saturating_sub(d0) > crate::create::LV_BYTES {
            return Err(COPY_WINDOW_DATA_GROWTH.into());
        }
        if peak(|u| u.1).saturating_sub(m0) > crate::create::META_CHARGE {
            return Err(COPY_WINDOW_META_GROWTH.into());
        }
        Ok(format!(
            "copy_window_first={} copy_window_last={} window_data_first={} \
             window_data_peak={} window_data_last={} window_meta_first={} \
             window_meta_peak={} window_meta_last={}",
            first + 1,
            last + 1,
            w[0].0.0,
            peak(|u| u.0),
            w[w.len() - 1].1.0,
            w[0].0.1,
            peak(|u| u.1),
            w[w.len() - 1].1.1,
        ))
    }
}

/// Build the `monitor-copy` [`Transfer`]: the pre guard takes exactly one
/// typed dump and records it; decorate seals that point with its bracket.
pub(super) fn transfer<'a>(
    c: &'a RefCell<Observation>,
    mut dump: impl FnMut() -> Result<CopyPoint934, String> + 'a,
) -> Transfer<'a> {
    let mut t = Transfer::classified(move || {
        let p = dump().map_err(|_| TRANSFER_DUMP_FAILED)?;
        c.borrow_mut().record(p).map_err(|_| COPY_SEQUENCE_INVALID)
    });
    t.seal = Some(Box::new(move |b, a| c.borrow_mut().seal(b, a)));
    t
}

/// Single flushed summary only on complete, pressure-free success: the
/// original usage fields plus the copy-window fields.
pub fn finish_copy(
    res: Result<bool, String>,
    usage: &Usage,
    c: &Observation,
    samples: u32,
    out: impl FnOnce(String) -> Result<(), String>,
) -> Result<bool, String> {
    match res? {
        true => Ok(true),
        false => {
            let u = usage.summary(samples)?;
            let w = c.window(samples)?;
            out(format!("{u} {w}"))?;
            Ok(false)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::{TRANSFER_DUMP_FAILED, Track};
    use super::*;
    use std::cell::Cell;

    const E: u64 = COPY_EFFECTIVE;

    fn pt(peer: u32, phase: CopyPhase934, d: u64, oos: u64) -> CopyPoint934 {
        let (sent, received) = if peer == 1 { (d, 0) } else { (0, d) };
        CopyPoint934 {
            resource: "csi1".into(),
            peer,
            phase,
            quorum: phase == CopyPhase934::Established,
            effective: E,
            sent,
            received,
            out_of_sync: oos,
        }
    }

    fn seq(peer: u32) -> Vec<CopyPoint934> {
        let a = if peer == 1 {
            CopyPhase934::Source
        } else {
            CopyPhase934::Target
        };
        vec![
            pt(peer, CopyPhase934::Joined, 0, E),
            pt(peer, CopyPhase934::Joined, 0, E),
            pt(peer, a, 1000, E - 1000),
            pt(peer, a, 200_000, E - 200_000),
            pt(peer, CopyPhase934::Established, E, 0),
            pt(peer, CopyPhase934::Established, E, 0),
        ]
    }

    /// Lifetime pre-copy peak 900 at sample 1, drop before copy, window peak
    /// 700, then post-copy increase to 950 after the window.
    const BR: [(KernelUsage, KernelUsage); 6] = [
        ((500, 10), (900, 11)),
        ((300, 12), (310, 12)),
        ((400, 13), (700, 14)),
        ((650, 15), (600, 16)),
        ((610, 17), (620, 18)),
        ((800, 19), (950, 20)),
    ];

    /// Drive the real Transfer pre/post bracket and decorate path with
    /// injected points and kernel readings; returns lines, window and dumps.
    fn drive(points: Vec<CopyPoint934>) -> Result<(Vec<String>, String, u32), String> {
        let c = RefCell::new(Observation::default());
        let i = Cell::new(0);
        let n = points.len();
        let mut lines = Vec::new();
        let dumps;
        {
            let mut x = transfer(&c, || {
                let k = i.get();
                i.set(k + 1);
                points
                    .get(k)
                    .cloned()
                    .ok_or(TRANSFER_DUMP_FAILED.to_string())
            });
            for (k, (b, a)) in BR.iter().take(n).enumerate() {
                x.after_guard(Some(*b))?;
                x.after_guard(Some(*a))?;
                lines.push(x.decorate(format!("sample {}", k + 1))?);
            }
            dumps = x.dumps;
        }
        let w = c.borrow().window(n as u32)?;
        Ok((lines, w, dumps))
    }

    #[test]
    fn both_directions_window_distinct_from_lifetime() {
        for peer in [1, 0] {
            let (lines, w, dumps) = drive(seq(peer)).unwrap();
            assert_eq!(dumps, 6);
            assert_eq!(lines.len(), 6);
            assert!(lines[2].starts_with(
                "sample 3 kernel_data_before=400 kernel_meta_before=13 \
                 kernel_data_after=700 kernel_meta_after=14 copy csi1"
            ));
            assert!(!lines.concat().to_lowercase().contains("uuid"));
            // Window: last Joined (2) .. first Established (5).
            assert_eq!(
                w,
                "copy_window_first=2 copy_window_last=5 window_data_first=300 \
                 window_data_peak=700 window_data_last=620 window_meta_first=12 \
                 window_meta_peak=18 window_meta_last=18"
            );
        }
    }

    #[test]
    fn finish_copy_single_summary_only_on_success() {
        let (_, _, _) = drive(seq(1)).unwrap();
        let c = RefCell::new(Observation::default());
        for (p, (b, a)) in seq(1).into_iter().zip(BR) {
            c.borrow_mut().record(p).unwrap();
            c.borrow_mut().seal(b, a).unwrap();
        }
        let usage = Usage {
            reads: 12,
            data: Some(Track {
                first: 500,
                peak: 950,
                last: 950,
            }),
            meta: Some(Track {
                first: 10,
                peak: 20,
                last: 20,
            }),
        };
        let mut got = Vec::new();
        assert_eq!(
            finish_copy(Ok(false), &usage, &c.borrow(), 6, |l| {
                got.push(l);
                Ok(())
            }),
            Ok(false)
        );
        assert_eq!(got.len(), 1);
        assert!(got[0].starts_with("usage reads=12 data_first=500 data_peak=950 data_last=950"));
        assert!(got[0].contains("window_data_peak=700"));
        let never = |_: String| -> Result<(), String> { panic!("no summary") };
        assert_eq!(
            finish_copy(Ok(true), &usage, &c.borrow(), 6, never),
            Ok(true)
        );
        assert!(finish_copy(Err("x".into()), &usage, &c.borrow(), 6, never).is_err());
        assert!(finish_copy(Ok(false), &usage, &c.borrow(), 5, never).is_err());
        assert!(
            finish_copy(Ok(false), &usage, &c.borrow(), 6, |_| Err(
                "output failed".into()
            ))
            .is_err()
        );
    }

    #[test]
    fn adverse_sequences_refused() {
        let s = seq(1);
        let mut cases: Vec<Vec<CopyPoint934>> = Vec::new();
        // Missing active copy (early completion / skip).
        cases.push(vec![s[0].clone(), s[4].clone(), s[5].clone()]);
        // Starts mid-copy.
        cases.push(s[2..].to_vec());
        // Never established.
        cases.push(s[..4].to_vec());
        // Wrong direction: Target with peer 1.
        let mut v = s.clone();
        v[2].phase = CopyPhase934::Target;
        cases.push(v);
        // Peer / resource drift.
        let mut v = s.clone();
        v[3].peer = 0;
        cases.push(v);
        let mut v = s.clone();
        v[3].resource = "csi2".into();
        cases.push(v);
        // Counter reset and OOS increase.
        let mut v = s.clone();
        v[3].sent = 10;
        cases.push(v);
        let mut v = s.clone();
        v[3].out_of_sync = E;
        cases.push(v);
        // Overcount, reverse traffic, geometry drift.
        let mut v = s.clone();
        v[3].sent = E + 1;
        cases.push(v);
        let mut v = s.clone();
        v[3].received = 1;
        cases.push(v);
        let mut v = s.clone();
        v[0].effective = E - 1;
        cases.push(v);
        // Established without quorum, inexact total, reversal to copy.
        let mut v = s.clone();
        v[4].quorum = false;
        cases.push(v);
        let mut v = s.clone();
        v[4].sent = E - 1;
        cases.push(v);
        let mut v = s.clone();
        v[5] = s[3].clone();
        cases.push(v);
        // Joined after copy began.
        let mut v = s.clone();
        v[3] = s[0].clone();
        cases.push(v);
        // Unknown peer.
        let mut v = s.clone();
        v[3].peer = 7;
        cases.push(v);
        for (k, v) in cases.into_iter().enumerate() {
            // Only "never established" (case 2) reaches the window check.
            let want = if k == 2 {
                COPY_INCOMPLETE
            } else {
                COPY_SEQUENCE_INVALID
            };
            assert_eq!(drive(v).unwrap_err(), want, "case {k}");
        }
    }

    #[test]
    fn minimal_three_sample_run_each_direction() {
        for peer in [1, 0] {
            let a = if peer == 1 {
                CopyPhase934::Source
            } else {
                CopyPhase934::Target
            };
            let v = vec![
                pt(peer, CopyPhase934::Joined, 0, E),
                // First active sample: nothing copied yet, OOS == effective.
                pt(peer, a, 0, E),
                pt(peer, CopyPhase934::Established, E, 0),
            ];
            let (lines, w, dumps) = drive(v).unwrap();
            assert_eq!((lines.len(), dumps), (3, 3));
            assert!(lines[1].ends_with(&format!("out_of_sync_sectors={E}")));
            assert_eq!(
                w,
                "copy_window_first=1 copy_window_last=3 window_data_first=500 \
                 window_data_peak=900 window_data_last=700 window_meta_first=10 \
                 window_meta_peak=14 window_meta_last=14"
            );
        }
    }

    #[test]
    fn unknown_peer_and_reverse_traffic_exact_refusal() {
        let mut v = seq(1);
        v[0].peer = 2;
        assert_eq!(drive(v).unwrap_err(), COPY_SEQUENCE_INVALID);
        let mut v = seq(0);
        v[2].sent = 1;
        assert_eq!(drive(v).unwrap_err(), COPY_SEQUENCE_INVALID);
        // Repeated joined baselines remain valid.
        let mut v = seq(1);
        v.insert(1, v[0].clone());
        v.pop();
        assert!(drive(v).is_ok());
    }

    #[test]
    fn repeated_record_before_seal_refused() {
        let mut o = Observation::default();
        o.record(seq(1)[0].clone()).unwrap();
        assert_eq!(
            o.record(seq(1)[1].clone()),
            Err(COPY_SEQUENCE_INVALID.into())
        );
        // Through Transfer: a sequence refusal at the pre guard is reported
        // as such, not as a dump failure, and leaves nothing pending.
        let c = RefCell::new(Observation::default());
        let mut x = transfer(&c, || Ok(seq(1)[2].clone()));
        assert_eq!(
            x.after_guard(Some((1, 1))),
            Err(COPY_SEQUENCE_INVALID.into())
        );
        assert_eq!(x.dumps, 1);
        assert!(x.decorate("s".into()).is_err());
        assert_eq!(c.borrow().window(1), Err(COPY_INCOMPLETE.into()));
    }

    #[test]
    fn raw_dump_error_redacted_in_both_adapters() {
        for raw in [
            COPY_SEQUENCE_INVALID,
            "copy sequence invalid secret=hunter2",
        ] {
            let c = RefCell::new(Observation::default());
            let mut x = transfer(&c, || Err(raw.to_string()));
            assert_eq!(
                x.after_guard(Some((1, 1))),
                Err(TRANSFER_DUMP_FAILED.into())
            );
            assert!(c.borrow().points.is_empty());
            let mut y = Transfer::new(|| Err(raw.to_string()));
            assert_eq!(
                y.after_guard(Some((1, 1))),
                Err(TRANSFER_DUMP_FAILED.into())
            );
            assert!(y.decorate("s".into()).is_err());
        }
    }

    #[test]
    fn dump_failure_stops_with_exact_dump_count() {
        let c = RefCell::new(Observation::default());
        let calls = Cell::new(0);
        let mut x = transfer(&c, || {
            calls.set(calls.get() + 1);
            Err("raw secret".into())
        });
        let e = x.after_guard(Some((1, 1))).unwrap_err();
        assert_eq!(e, TRANSFER_DUMP_FAILED);
        assert_eq!((calls.get(), x.dumps), (1, 1));
        // Partial bracket: decorate without post reading is refused.
        let c = RefCell::new(Observation::default());
        let mut x = transfer(&c, || Ok(seq(1)[0].clone()));
        x.after_guard(Some((1, 1))).unwrap();
        assert!(x.decorate("s".into()).is_err());
        assert!(c.borrow().window(1).is_err());
    }

    #[test]
    fn copy_samples_bounds() {
        assert!(parse_copy_samples("2").is_err());
        assert_eq!(parse_copy_samples("3"), Ok(3));
        assert_eq!(parse_copy_samples("60"), Ok(60));
        assert!(parse_copy_samples("61").is_err());
    }
}
