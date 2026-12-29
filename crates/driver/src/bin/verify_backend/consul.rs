//! Read-only `--backend=consul --scratch-watch` fixture check.
//!
//! Drives the real [`Kv`] caller through one [`Kv::observe`] and one
//! [`Kv::wait`] of the fixed scratch key `vol/probe` under one run read from
//! stdin. The private transport only sends bodiless consistent `GET`s of that
//! exact key, at most [`MAX_EXCHANGES`] times, over the loopback HTTP/1.0
//! exchange shared with the Wonton check. No writes, credentials or DNS.

use std::io::{BufRead, Read, Write};
use std::time::Instant;

use drbd_csi::gyoza::{Kv, Transport, Wake};
use drbd_csi::wonton::bootstrap::Refused;
use drbd_csi_store::Unavailable;

use crate::http::{self, Connect, EXCHANGE_TIMEOUT};

/// Exact backend selection for this mode.
pub const SELECTION: &str = "--backend=consul";
/// Exact final argument selecting the scratch watch.
pub const WATCH_FLAG: &str = "--scratch-watch";
/// Fixed relative key under the run.
const KEY: &str = "vol/probe";
/// Network bound for the whole run: observe, wait, confirm or resnapshot.
pub const MAX_EXCHANGES: usize = 3;
/// 32 hex characters plus LF.
const RUN_LINE: usize = 33;

/// Validates the exact `--backend=consul --port=N --scratch-watch` form.
pub fn parse(args: &[String]) -> Option<Result<u16, Refused>> {
    match args.first() {
        Some(s) if s == SELECTION => {}
        _ => return None,
    }
    Some(match args {
        [_, port, flag] if flag == WATCH_FLAG => crate::parse_port(port),
        _ => Err(Refused),
    })
}

fn valid_run(run: &[u8]) -> bool {
    run.len() == 32
        && run.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        && run.iter().any(|b| *b != b'0')
}

/// Reads exactly one `<run>\n` line followed by EOF.
pub fn read_run(input: &mut impl BufRead) -> Result<String, Refused> {
    let mut buf = Vec::with_capacity(RUN_LINE + 1);
    input
        .take(RUN_LINE as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|_| Refused)?;
    match buf.split_last() {
        Some((b'\n', run)) if buf.len() == RUN_LINE && valid_run(run) => {
            String::from_utf8(run.to_vec()).map_err(|_| Refused)
        }
        _ => Err(Refused),
    }
}

/// Private transport restricted to the one scratch key of one run.
pub struct ScratchTransport<C> {
    connect: C,
    port: u16,
    snapshot: String,
    sent: usize,
}

impl<C: Connect> ScratchTransport<C> {
    /// `run` must already be validated; `connect` targets `127.0.0.1:port`.
    pub fn new(connect: C, port: u16, run: &str) -> Self {
        Self {
            connect,
            port,
            snapshot: format!("/v1/kv/drbd-csi-scratch/{run}/{KEY}?consistent"),
            sent: 0,
        }
    }

    fn allowed(&self, path: &str) -> bool {
        let Some(rest) = path.strip_prefix(self.snapshot.as_str()) else {
            return false;
        };
        if rest.is_empty() {
            return true;
        }
        let Some(index) = rest
            .strip_prefix("&index=")
            .and_then(|r| r.strip_suffix("&wait=1s"))
        else {
            return false;
        };
        !index.is_empty()
            && !index.starts_with('0')
            && index.bytes().all(|c| c.is_ascii_digit())
            && index.parse::<u64>().is_ok_and(|n| n != 0)
    }

    /// Exact request bytes, or `None` for anything outside the allowance.
    fn encode(&self, method: &str, path: &str, body: &[u8]) -> Option<Vec<u8>> {
        if method != "GET" || !body.is_empty() || !self.allowed(path) {
            return None;
        }
        Some(
            format!(
                "GET {path} HTTP/1.0\r\nHost: 127.0.0.1:{}\r\nAccept: application/json\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n",
                self.port
            )
            .into_bytes(),
        )
    }
}

impl<C: Connect> Transport for ScratchTransport<C> {
    fn send(
        &mut self,
        method: &str,
        path: &str,
        body: &[u8],
    ) -> Result<(u16, Vec<u8>), Unavailable> {
        let wire = self.encode(method, path, body).ok_or(Unavailable)?;
        if self.sent >= MAX_EXCHANGES {
            return Err(Unavailable);
        }
        self.sent += 1;
        let deadline = Instant::now() + EXCHANGE_TIMEOUT;
        http::send_wire(&self.connect, &wire, deadline)
            .map(|b| (200, b))
            .map_err(|_| Unavailable)
    }
}

fn say(output: &mut impl Write, line: &[u8]) -> Result<(), Refused> {
    output
        .write_all(line)
        .and_then(|()| output.flush())
        .map_err(|_| Refused)
}

/// Reads the run, observes, flushes `observed`, waits once and flushes
/// `unchanged` or `changed`. A gap or any failure is an opaque refusal.
pub fn run_watch<C: Connect>(
    connect: C,
    port: u16,
    input: &mut impl BufRead,
    output: &mut impl Write,
) -> Result<(), Refused> {
    let run = read_run(input)?;
    let transport = ScratchTransport::new(connect, port, &run);
    let mut kv = Kv::new(&run, transport).map_err(|_| Refused)?;
    let prior = kv.observe(KEY).map_err(|_| Refused)?;
    say(output, b"observed\n")?;
    match kv.wait(KEY, prior) {
        Ok(Wake::Unchanged(_)) => say(output, b"unchanged\n"),
        Ok(Wake::Changed(_)) => say(output, b"changed\n"),
        Ok(Wake::Gap) | Err(_) => Err(Refused),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::Stream;
    use std::cell::RefCell;
    use std::collections::VecDeque;
    use std::io::{self, Cursor};
    use std::rc::Rc;
    use std::time::Duration;

    const RUN: &str = "0123456789abcdef0123456789abcdef";

    #[derive(Clone, Default)]
    struct Script {
        replies: Rc<RefCell<VecDeque<Vec<u8>>>>,
        requests: Rc<RefCell<Vec<Vec<u8>>>>,
    }

    struct Mock {
        reply: Cursor<Vec<u8>>,
        requests: Rc<RefCell<Vec<Vec<u8>>>>,
    }

    impl Read for Mock {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.reply.read(buf)
        }
    }
    impl Write for Mock {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.requests
                .borrow_mut()
                .last_mut()
                .unwrap()
                .extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    impl Stream for Mock {
        fn set_timeouts(&self, _: Duration) -> io::Result<()> {
            Ok(())
        }
    }
    impl Connect for Script {
        type Stream = Mock;
        fn connect(&self, _: Duration) -> io::Result<Mock> {
            self.requests.borrow_mut().push(Vec::new());
            let reply = self
                .replies
                .borrow_mut()
                .pop_front()
                .ok_or_else(|| io::Error::other("refused"))?;
            Ok(Mock {
                reply: Cursor::new(reply),
                requests: self.requests.clone(),
            })
        }
    }

    fn ok(body: &str) -> Vec<u8> {
        format!(
            "HTTP/1.0 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .into_bytes()
    }

    /// One entry; value `\x01` + `a` is `AWE=`, `\x01` + `b` is `AWI=`.
    fn entry(create: u64, modify: u64, flags: u64, value: &str) -> Vec<u8> {
        ok(&format!(
            r#"[{{"Key":"drbd-csi-scratch/{RUN}/vol/probe","CreateIndex":{create},"ModifyIndex":{modify},"LockIndex":0,"Flags":{flags},"Value":"{value}"}}]"#
        ))
    }

    fn drive(stdin: &[u8], replies: Vec<Vec<u8>>) -> (Result<(), Refused>, String, Vec<String>) {
        let script = Script::default();
        script.replies.borrow_mut().extend(replies);
        let mut out = Vec::new();
        let r = run_watch(
            script.clone(),
            8500,
            &mut Cursor::new(stdin.to_vec()),
            &mut out,
        );
        let reqs = script
            .requests
            .borrow()
            .iter()
            .map(|r| String::from_utf8(r.clone()).unwrap())
            .collect();
        (r, String::from_utf8(out).unwrap(), reqs)
    }

    fn line() -> Vec<u8> {
        format!("{RUN}\n").into_bytes()
    }

    fn wire(query: &str) -> String {
        format!(
            "GET /v1/kv/drbd-csi-scratch/{RUN}/vol/probe?consistent{query} HTTP/1.0\r\nHost: 127.0.0.1:8500\r\nAccept: application/json\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n"
        )
    }

    #[test]
    fn unchanged_is_two_canonical_exchanges() {
        let (r, out, reqs) = drive(
            &line(),
            vec![entry(5, 7, 5, "AWE="), entry(5, 7, 5, "AWE=")],
        );
        assert_eq!(r, Ok(()));
        assert_eq!(out, "observed\nunchanged\n");
        assert_eq!(reqs, vec![wire(""), wire("&index=7&wait=1s")]);
    }

    #[test]
    fn changed_is_confirmed_once() {
        let (r, out, reqs) = drive(
            &line(),
            vec![
                entry(5, 7, 5, "AWE="),
                entry(5, 9, 7, "AWI="),
                entry(5, 9, 7, "AWI="),
            ],
        );
        assert_eq!(r, Ok(()));
        assert_eq!(out, "observed\nchanged\n");
        assert_eq!(reqs, vec![wire(""), wire("&index=7&wait=1s"), wire("")]);
    }

    #[test]
    fn failed_wake_is_gap_after_discarded_resnapshot() {
        let (r, out, reqs) = drive(
            &line(),
            vec![
                entry(5, 7, 5, "AWE="),
                b"HTTP/1.0 500 x\r\n\r\n".to_vec(),
                entry(5, 7, 5, "AWE="),
            ],
        );
        assert_eq!(r, Err(Refused));
        assert_eq!(out, "observed\n");
        assert_eq!(reqs, vec![wire(""), wire("&index=7&wait=1s"), wire("")]);
    }

    #[test]
    fn recreated_key_is_gap() {
        let (r, out, reqs) = drive(
            &line(),
            vec![
                entry(5, 7, 5, "AWE="),
                entry(8, 8, 0, "AWE="),
                entry(8, 8, 0, "AWE="),
            ],
        );
        assert_eq!(r, Err(Refused));
        assert_eq!(out, "observed\n");
        assert_eq!(reqs.len(), 3);
    }

    #[test]
    fn failed_confirmation_is_gap_without_further_call() {
        let (r, out, reqs) = drive(
            &line(),
            vec![
                entry(5, 7, 5, "AWE="),
                entry(5, 9, 7, "AWI="),
                entry(5, 8, 7, "AWI="),
            ],
        );
        assert_eq!(r, Err(Refused));
        assert_eq!(out, "observed\n");
        assert_eq!(reqs.len(), 3);
    }

    #[test]
    fn denial_redirect_and_truncation_fail_observe() {
        for bad in [
            b"HTTP/1.0 403 Forbidden\r\n\r\nACL not found".to_vec(),
            b"HTTP/1.0 301 Moved\r\nLocation: http://x/\r\n\r\n".to_vec(),
            {
                let mut v = entry(5, 7, 5, "AWE=");
                v.truncate(v.len() - 3);
                v
            },
            ok(&"x".repeat(crate::http::MAX_HEADER_BYTES + 64 * 1024 + 1)),
        ] {
            let (r, out, reqs) = drive(&line(), vec![bad]);
            assert_eq!(r, Err(Refused));
            assert_eq!(out, "");
            assert_eq!(reqs.len(), 1);
        }
    }

    #[test]
    fn invalid_input_refused_before_io() {
        for stdin in [
            b"".to_vec(),
            RUN.as_bytes().to_vec(),
            format!("{RUN}\nx").into_bytes(),
            format!("{RUN}\r\n").into_bytes(),
            format!("{}\n", RUN.to_uppercase()).into_bytes(),
            format!("{}\n", "0".repeat(32)).into_bytes(),
            format!("{RUN}0\n").into_bytes(),
        ] {
            let (r, out, reqs) = drive(&stdin, vec![entry(5, 7, 5, "AWE=")]);
            assert_eq!(r, Err(Refused));
            assert_eq!(out, "");
            assert!(reqs.is_empty());
        }
    }

    #[test]
    fn transport_rejects_other_requests_and_caps_exchanges() {
        let script = Script::default();
        let mut t = ScratchTransport::new(script.clone(), 8500, RUN);
        let base = format!("/v1/kv/drbd-csi-scratch/{RUN}/vol/probe?consistent");
        for (m, p, b) in [
            ("PUT", base.clone(), &b""[..]),
            ("GET", base.clone(), &b"x"[..]),
            ("GET", format!("{base}&index=0&wait=1s"), &b""[..]),
            ("GET", format!("{base}&index=07&wait=1s"), &b""[..]),
            (
                "GET",
                format!("{base}&index=18446744073709551616&wait=1s"),
                &b""[..],
            ),
            ("GET", format!("{base}&index=7"), &b""[..]),
            ("GET", format!("{base}&recurse"), &b""[..]),
            ("GET", base.replace("vol/probe", "vol/other"), &b""[..]),
        ] {
            assert!(t.send(m, &p, b).is_err());
        }
        assert!(script.requests.borrow().is_empty());
        script
            .replies
            .borrow_mut()
            .extend((0..4).map(|_| entry(5, 7, 5, "AWE=")));
        for _ in 0..MAX_EXCHANGES {
            assert!(t.send("GET", &base, b"").is_ok());
        }
        assert!(t.send("GET", &base, b"").is_err());
        assert_eq!(script.requests.borrow().len(), MAX_EXCHANGES);
    }

    #[test]
    fn selector_parsing_is_exact() {
        let a = |v: &[&str]| v.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        assert_eq!(parse(&a(&["--backend=wonton", "--port=8500"])), None);
        assert_eq!(
            parse(&a(&[SELECTION, "--port=8500", WATCH_FLAG])),
            Some(Ok(8500))
        );
        for bad in [
            a(&[SELECTION, "--port=8500"]),
            a(&[SELECTION, "--port=08500", WATCH_FLAG]),
            a(&[SELECTION, "--port=80", WATCH_FLAG]),
            a(&[SELECTION, WATCH_FLAG, "--port=8500"]),
            a(&[SELECTION, "--port=8500", WATCH_FLAG, "x"]),
            a(&[SELECTION, "--port=8500", "--checkpoint"]),
        ] {
            assert_eq!(parse(&bad), Some(Err(Refused)));
        }
    }
}
