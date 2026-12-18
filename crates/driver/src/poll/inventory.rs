//! Synchronous, read-only reader for the complete visible-LV inventory of
//! one VG.
//!
//! [`InventoryReader`] binds one validated [`PoolIdentity`] for its lifetime
//! and runs the fixed report described in [`crate::lvs::inventory`] through
//! an injected [`InventoryRunner`]. Each [`InventoryReader::read`] zeroes the
//! private heap buffer, runs once and parses only the exact successful
//! length. Rows borrow that buffer until the next read.
//!
//! Drain prior LVM effects before reading. Treat any error as unknown
//! inventory (`None`). Discard earlier rows and decisions. A retry requires
//! a new decision with fresh evidence.
//!
//! Supply a monotonic [`Clock`], provision the private LVM configuration
//! described in `poll::process` on Linux and verify tag provenance separately.

use super::{Clock, ENV, RunError};
use crate::lv::ObservedLv;
use crate::lvs::PoolIdentity;
use crate::lvs::inventory::{InventoryError, MAX_INVENTORY_BYTES, parse};
use crate::pool::Millis;

/// Columns requested from `lvs`, matching [`crate::lvs::inventory::parse`].
const COLUMNS: &str =
    "vg_name,vg_uuid,lv_name,lv_uuid,lv_attr,lv_size,pool_lv_uuid,origin_uuid,lv_tags";

/// Pins the tag list separator. Passed as one argument after `--config`.
const SEPARATOR: &str = "report/list_item_separator=\",\"";

/// Fixed full-visible inventory invocation for `vg`: no filters, no `-a`.
pub(super) fn argv(vg: &str) -> [&str; 11] {
    [
        "lvs",
        "--config",
        SEPARATOR,
        "--reportformat",
        "json",
        "--units",
        "b",
        "--nosuffix",
        "-o",
        COLUMNS,
        vg,
    ]
}

/// Executes the fixed inventory command without a shell.
///
/// Same obligations as [`super::Runner`]: fixed trusted program, separate
/// arguments, the supplied environment only, no logging of raw output and
/// no retry.
pub trait InventoryRunner {
    /// Write stdout from offset zero into `stdout`, whose length is
    /// `MAX_INVENTORY_BYTES + 1`. Return the exact length only on EOF and
    /// successful exit. Reject overflow or return the full buffer length.
    /// Bound execution by `timeout` milliseconds; on timeout or overflow
    /// terminate and reap the child.
    fn run(
        &mut self,
        argv: &[&str],
        env: &[(&str, &str)],
        stdout: &mut [u8],
        timeout: Millis,
    ) -> Result<usize, RunError>;
}

/// Reason an inventory read failed. Carries no output content.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadError {
    /// The timeout is zero.
    InvalidTimeout,
    /// Runner failure.
    Run(RunError),
    /// Completion took longer than the timeout, even if it succeeded.
    Timeout,
    /// The clock went backwards, within or across reads.
    ClockRegression,
    /// Report could not be accepted.
    Report(InventoryError),
}

/// One validated pool identity bound to its runner, clock and buffer.
pub struct InventoryReader<'a, R, C> {
    identity: PoolIdentity<'a>,
    runner: R,
    clock: C,
    timeout: Millis,
    last: Millis,
    buf: Box<[u8]>,
}

impl<'a, R: InventoryRunner, C: Clock> InventoryReader<'a, R, C> {
    /// Bind a validated identity. The positive `timeout` bounds report
    /// collection through process exit. Parsing follows that check.
    pub fn new(
        identity: PoolIdentity<'a>,
        runner: R,
        clock: C,
        timeout: Millis,
    ) -> Result<Self, ReadError> {
        identity
            .validate()
            .map_err(|_| ReadError::Report(InventoryError::InvalidExpected))?;
        if timeout == 0 {
            return Err(ReadError::InvalidTimeout);
        }
        Ok(Self {
            identity,
            runner,
            clock,
            timeout,
            last: 0,
            buf: vec![0; MAX_INVENTORY_BYTES + 1].into_boxed_slice(),
        })
    }

    /// Bound identity.
    pub fn identity(&self) -> PoolIdentity<'a> {
        self.identity
    }

    /// Run one inventory report and parse it. Rows borrow the fresh buffer.
    pub fn read(&mut self) -> Result<Vec<ObservedLv<'_>>, ReadError> {
        let start = self.clock.now();
        if start < self.last {
            return Err(ReadError::ClockRegression);
        }
        self.last = start;
        // An overstated length must never expose bytes from a prior read.
        self.buf.fill(0);
        let ran = self.runner.run(
            &argv(self.identity.vg_name),
            &ENV,
            &mut self.buf,
            self.timeout,
        );
        let end = self.clock.now();
        if end < start {
            return Err(ReadError::ClockRegression);
        }
        self.last = end;
        let n = ran.map_err(ReadError::Run)?;
        if end - start > self.timeout {
            return Err(ReadError::Timeout);
        }
        let raw = self
            .buf
            .get(..n)
            .ok_or(ReadError::Run(RunError::Incomplete))?;
        parse(raw, &self.identity).map_err(ReadError::Report)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    const VU: &str = "aaaaaa-bbbb-cccc-dddd-eeee-ffff-gggggg";
    const LU: &str = "AAAAAA-BBBB-CCCC-DDDD-EEEE-FFFF-GGGGGG";
    const ID: PoolIdentity<'static> = PoolIdentity {
        vg_name: "vg0",
        vg_uuid: VU,
        lv_name: "pool",
        lv_uuid: LU,
    };

    #[derive(Default)]
    struct FakeRunner {
        output: Option<Result<Vec<u8>, RunError>>,
        reported_len: Option<usize>,
        calls: usize,
    }

    impl InventoryRunner for FakeRunner {
        fn run(
            &mut self,
            argv: &[&str],
            env: &[(&str, &str)],
            stdout: &mut [u8],
            timeout: Millis,
        ) -> Result<usize, RunError> {
            self.calls += 1;
            assert_eq!(
                argv,
                [
                    "lvs",
                    "--config",
                    "report/list_item_separator=\",\"",
                    "--reportformat",
                    "json",
                    "--units",
                    "b",
                    "--nosuffix",
                    "-o",
                    "vg_name,vg_uuid,lv_name,lv_uuid,lv_attr,lv_size,pool_lv_uuid,origin_uuid,lv_tags",
                    "vg0",
                ]
            );
            assert_eq!(env, [("LC_ALL", "C")]);
            assert_eq!(timeout, 100);
            assert_eq!(stdout.len(), MAX_INVENTORY_BYTES + 1);
            assert!(stdout.iter().all(|&b| b == 0));
            let out = self.output.take().expect("scripted")?;
            let n = out.len().min(stdout.len());
            stdout[..n].copy_from_slice(&out[..n]);
            Ok(self.reported_len.take().unwrap_or(n))
        }
    }

    #[derive(Default)]
    struct FakeClock(VecDeque<Millis>);

    impl Clock for FakeClock {
        fn now(&mut self) -> Millis {
            self.0.pop_front().expect("time")
        }
    }

    type Reader = InventoryReader<'static, FakeRunner, FakeClock>;

    fn reader() -> Reader {
        InventoryReader::new(ID, FakeRunner::default(), FakeClock::default(), 100).unwrap()
    }

    fn script(r: &mut Reader, out: Result<Vec<u8>, RunError>, t: [Millis; 2]) {
        r.runner.output = Some(out);
        r.clock.0.extend(t);
    }

    fn report() -> Vec<u8> {
        serde_json::json!({"report": [{"lv": [{
            "vg_name": "vg0", "vg_uuid": VU, "lv_name": "pool", "lv_uuid": LU,
            "lv_attr": "twi-aotz--", "lv_size": "1073741824", "pool_lv_uuid": "",
            "origin_uuid": "", "lv_tags": ""
        }]}]})
        .to_string()
        .into_bytes()
    }

    #[test]
    fn valid_report_is_parsed() {
        let mut r = reader();
        script(&mut r, Ok(report()), [10, 20]);
        let rows = r.read().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].name, "pool");
        assert_eq!(rows[0].uuid, LU);
    }

    #[test]
    fn stale_bytes_and_failures_are_never_reused() {
        let mut r = reader();
        let len = report().len();
        script(&mut r, Ok(report()), [1, 2]);
        assert!(r.read().is_ok());
        r.runner.reported_len = Some(len);
        script(&mut r, Ok(b"{".to_vec()), [3, 4]);
        assert_eq!(
            r.read().unwrap_err(),
            ReadError::Report(InventoryError::Malformed)
        );
        for e in [
            RunError::Spawn,
            RunError::Timeout,
            RunError::NonZero,
            RunError::Incomplete,
        ] {
            script(&mut r, Err(e), [5, 5]);
            assert_eq!(r.read().unwrap_err(), ReadError::Run(e));
        }
        let mut half = report();
        half.truncate(half.len() / 2);
        script(&mut r, Ok(half), [7, 8]);
        assert_eq!(
            r.read().unwrap_err(),
            ReadError::Report(InventoryError::Malformed)
        );
        r.runner.reported_len = Some(usize::MAX);
        script(&mut r, Ok(report()), [9, 10]);
        assert_eq!(r.read().unwrap_err(), ReadError::Run(RunError::Incomplete));
    }

    #[test]
    fn overflow_is_rejected() {
        let mut r = reader();
        let mut big = report();
        big.resize(MAX_INVENTORY_BYTES + 1, b' ');
        script(&mut r, Ok(big), [1, 2]);
        assert_eq!(
            r.read().unwrap_err(),
            ReadError::Report(InventoryError::TooLarge)
        );
        let mut exact = report();
        exact.resize(MAX_INVENTORY_BYTES, b' ');
        script(&mut r, Ok(exact), [3, 4]);
        assert!(r.read().is_ok());
    }

    #[test]
    fn deadlines_and_clock_regression() {
        let mut r = reader();
        script(&mut r, Ok(report()), [0, 101]);
        assert_eq!(r.read().unwrap_err(), ReadError::Timeout);
        script(&mut r, Ok(report()), [101, 201]);
        assert!(r.read().is_ok());
        script(&mut r, Ok(report()), [300, 299]);
        assert_eq!(r.read().unwrap_err(), ReadError::ClockRegression);
        // Regression across reads: runner not invoked.
        let calls = r.runner.calls;
        r.clock.0.push_back(250);
        assert_eq!(r.read().unwrap_err(), ReadError::ClockRegression);
        assert_eq!(r.runner.calls, calls);
        script(&mut r, Ok(report()), [300, 300]);
        assert!(r.read().is_ok());
    }

    #[test]
    fn invalid_identity_and_timeout_rejected() {
        let bad = PoolIdentity {
            vg_name: "vg0/x",
            ..ID
        };
        assert!(matches!(
            InventoryReader::new(bad, FakeRunner::default(), FakeClock::default(), 1),
            Err(ReadError::Report(InventoryError::InvalidExpected))
        ));
        assert!(matches!(
            InventoryReader::new(ID, FakeRunner::default(), FakeClock::default(), 0),
            Err(ReadError::InvalidTimeout)
        ));
    }
}
