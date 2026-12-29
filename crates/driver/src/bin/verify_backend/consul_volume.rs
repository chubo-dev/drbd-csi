//! Read-only `--backend=consul --port=N --verify-volume` receipt check.
//!
//! Reads one bounded receipt line from stdin and hands it to
//! [`verify_volume`] with a GET-only callback: bodiless consistent `GET`s
//! under `/v1/kv/drbd-csi/`, at most [`MAX_EXCHANGES`], over the loopback
//! HTTP/1.0 exchange shared with the scratch watch. Separate from the scratch
//! watch; no writes, credentials or DNS. Prints `matched` only on success.

use std::io::{BufRead, Read, Write};
use std::time::Instant;

use drbd_csi::gyoza::{MAX_RECEIPT, verify_volume};
use drbd_csi::wonton::bootstrap::Refused;
use drbd_csi_store::Unavailable;

use crate::consul::SELECTION;
use crate::http::{self, Connect, EXCHANGE_TIMEOUT};

/// Exact final argument selecting the volume receipt check.
pub const VOLUME_FLAG: &str = "--verify-volume";
/// Epoch, volume, epoch.
pub const MAX_EXCHANGES: usize = 3;

/// Validates the exact `--backend=consul --port=N --verify-volume` form.
/// Returns `None` unless the selection is first and the flag is last.
pub fn parse(args: &[String]) -> Option<Result<u16, Refused>> {
    match (args.first(), args.last()) {
        (Some(s), Some(f)) if s == SELECTION && f == VOLUME_FLAG => {}
        _ => return None,
    }
    Some(match args {
        [_, port, _] => crate::parse_port(port),
        _ => Err(Refused),
    })
}

fn allowed(path: &str) -> bool {
    path.strip_prefix("/v1/kv/drbd-csi/")
        .and_then(|p| p.strip_suffix("?consistent"))
        .is_some_and(|k| {
            !k.is_empty()
                && k.bytes()
                    .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-' | b'/'))
                && k.split('/').all(|s| !s.is_empty())
        })
}

fn encode(port: u16, path: &str) -> Option<Vec<u8>> {
    allowed(path).then(|| {
        format!(
            "GET {path} HTTP/1.0\r\nHost: 127.0.0.1:{port}\r\nAccept: application/json\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n"
        )
        .into_bytes()
    })
}

/// Reads at most [`MAX_RECEIPT`] + 1 bytes, runs the check and flushes
/// `matched` only on full success. Every failure is an opaque refusal.
pub fn run_volume<C: Connect>(
    connect: C,
    port: u16,
    input: &mut impl BufRead,
    output: &mut impl Write,
) -> Result<(), Refused> {
    let mut buf = Vec::with_capacity(MAX_RECEIPT + 1);
    input
        .take(MAX_RECEIPT as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|_| Refused)?;
    let mut sent = 0;
    verify_volume(&buf, |path| {
        let wire = encode(port, path).ok_or(Unavailable)?;
        if sent >= MAX_EXCHANGES {
            return Err(Unavailable);
        }
        sent += 1;
        let deadline = Instant::now() + EXCHANGE_TIMEOUT;
        http::send_wire(&connect, &wire, deadline).map_err(|_| Unavailable)
    })
    .map_err(|_| Refused)?;
    output
        .write_all(b"matched\n")
        .and_then(|()| output.flush())
        .map_err(|_| Refused)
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

    const EPOCH: &str = "00112233445566778899aabbccddeeff";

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

    fn reply(status: &str, body: &str) -> Vec<u8> {
        format!(
            "HTTP/1.0 {status}\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .into_bytes()
    }

    /// `AQARIjNEVWZ3iJmqu8zd7v8=` is `\x01` + the raw epoch; `AWFi` is `\x01ab`.
    fn epoch() -> Vec<u8> {
        reply(
            "200 OK",
            &format!(
                r#"[{{"Key":"drbd-csi/{EPOCH}/meta/epoch","CreateIndex":7,"ModifyIndex":7,"LockIndex":0,"Flags":0,"Value":"AQARIjNEVWZ3iJmqu8zd7v8="}}]"#
            ),
        )
    }

    fn volume() -> Vec<u8> {
        reply(
            "200 OK",
            &format!(
                r#"[{{"Key":"drbd-csi/{EPOCH}/volumes/pv-1","CreateIndex":10,"ModifyIndex":20,"LockIndex":0,"Flags":15,"Value":"AWFi"}}]"#
            ),
        )
    }

    fn receipt() -> Vec<u8> {
        format!("{EPOCH} 7 pv-1 10 20 15 6162\n").into_bytes()
    }

    fn drive(stdin: &[u8], replies: Vec<Vec<u8>>) -> (Result<(), Refused>, String, Vec<String>) {
        let script = Script::default();
        script.replies.borrow_mut().extend(replies);
        let mut out = Vec::new();
        let r = run_volume(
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

    fn get(key: &str) -> String {
        format!(
            "GET /v1/kv/drbd-csi/{EPOCH}/{key}?consistent HTTP/1.0\r\nHost: 127.0.0.1:8500\r\nAccept: application/json\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n"
        )
    }

    #[test]
    fn matched_with_exact_wire_sequence() {
        let (r, out, reqs) = drive(&receipt(), vec![epoch(), volume(), epoch()]);
        assert_eq!(r, Ok(()));
        assert_eq!(out, "matched\n");
        assert_eq!(
            reqs,
            vec![get("meta/epoch"), get("volumes/pv-1"), get("meta/epoch")]
        );
    }

    #[test]
    fn refusals_are_silent_and_bounded() {
        let mut bad_input = receipt();
        bad_input.extend_from_slice(b"x");
        for (stdin, replies, n) in [
            (bad_input, vec![], 0),
            (b"\n".to_vec(), vec![], 0),
            (vec![b'0'; MAX_RECEIPT + 5], vec![], 0),
            (receipt(), vec![reply("404 Not Found", "")], 1),
            (receipt(), vec![epoch(), reply("500 Internal", "")], 2),
            (receipt(), vec![epoch(), volume(), volume()], 3),
            (receipt(), vec![epoch(), volume()], 3),
            (receipt(), vec![epoch(), epoch(), epoch()], 2),
        ] {
            let (r, out, reqs) = drive(&stdin, replies);
            assert_eq!(r, Err(Refused));
            assert!(out.is_empty());
            assert_eq!(reqs.len(), n);
        }
    }

    #[test]
    fn allowance_is_get_only_under_root() {
        assert!(allowed(&format!(
            "/v1/kv/drbd-csi/{EPOCH}/meta/epoch?consistent"
        )));
        for p in [
            "/v1/kv/drbd-csi-scratch/x/vol/probe?consistent",
            "/v1/kv/drbd-csi/../x?consistent",
            "/v1/kv/drbd-csi/a//b?consistent",
            "/v1/kv/drbd-csi/a?recurse&consistent",
            "/v1/kv/drbd-csi/a?consistent&index=1",
            "/v1/kv/drbd-csi/?consistent",
        ] {
            assert!(!allowed(p), "{p}");
        }
    }

    #[test]
    fn parse_exact_form() {
        let a = |v: &[&str]| v.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        assert_eq!(
            parse(&a(&[SELECTION, "--port=8500", "--scratch-watch"])),
            None
        );
        assert_eq!(
            parse(&a(&["--backend=wonton", "--port=8500", VOLUME_FLAG])),
            None
        );
        assert_eq!(
            parse(&a(&[SELECTION, "--port=8500", VOLUME_FLAG])),
            Some(Ok(8500))
        );
        for bad in [
            a(&[SELECTION, VOLUME_FLAG]),
            a(&[SELECTION, "--port=8500", "--x", VOLUME_FLAG]),
            a(&[SELECTION, "--port=0850", VOLUME_FLAG]),
        ] {
            assert_eq!(parse(&bad), Some(Err(Refused)));
        }
    }
}
