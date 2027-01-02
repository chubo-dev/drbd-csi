//! Read-only `--backend=consul --port=N --verify-volume` receipt check.
//!
//! Reads one bounded receipt line from stdin and hands it to
//! [`verify_volume`] with a GET-only callback: bodiless consistent `GET`s
//! under `/v1/kv/drbd-csi/`, at most [`MAX_EXCHANGES`], over the loopback
//! HTTP/1.0 exchange shared with the scratch watch. Separate from the scratch
//! watch; no writes, credentials or DNS. Prints `matched` only on success.

use std::io::{BufRead, Read, Write};
use std::time::Instant;

use drbd_csi::gyoza::{
    MAX_BODY, MAX_RECEIPT, MAX_RECEIPTS, verify_snapshot, verify_volume, verify_volumes,
    watch_snapshot, watch_volume,
};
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
        .is_some_and(key_ok)
}

fn key_ok(k: &str) -> bool {
    !k.is_empty()
        && k.bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-' | b'/'))
        && k.split('/').all(|s| !s.is_empty())
}

/// Watch mode only: the strict form, or exactly
/// `?consistent&index=N&wait=1s` with canonical nonzero u64 `N`.
fn allowed_indexed(path: &str) -> bool {
    allowed(path)
        || path
            .strip_prefix("/v1/kv/drbd-csi/")
            .and_then(|p| p.strip_suffix("&wait=1s"))
            .and_then(|p| p.split_once("?consistent&index="))
            .is_some_and(|(k, n)| {
                key_ok(k)
                    && !n.is_empty()
                    && !n.starts_with('0')
                    && n.bytes().all(|b| b.is_ascii_digit())
                    && n.parse::<u64>().is_ok()
            })
}

/// Exact final argument selecting the bounded volume watch.
pub const WATCH_FLAG: &str = "--watch-volume";
/// Epoch, volume, epoch, indexed volume, volume, epoch.
pub const MAX_WATCH_EXCHANGES: usize = 6;

/// Validates the exact `--backend=consul --port=N --watch-volume` form.
pub fn parse_watch(args: &[String]) -> Option<Result<u16, Refused>> {
    match (args.first(), args.last()) {
        (Some(s), Some(f)) if s == SELECTION && f == WATCH_FLAG => {}
        _ => return None,
    }
    Some(match args {
        [_, port, _] => crate::parse_port(port),
        _ => Err(Refused),
    })
}

/// Reads at most [`MAX_RECEIPT`] + 1 bytes and runs [`watch_volume`].
/// Flushes `observed` only at the callback, then `changed` or `unchanged`
/// only on full success. Every failure is an opaque refusal.
pub fn run_watch_volume<C: Connect>(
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
    let changed = watch_volume(
        &buf,
        |path| {
            if !allowed_indexed(path) || sent >= MAX_WATCH_EXCHANGES {
                return Err(Unavailable);
            }
            let wire = wire(port, path);
            sent += 1;
            let deadline = Instant::now() + EXCHANGE_TIMEOUT;
            http::send_indexed(&connect, &wire, deadline).map_err(|_| Unavailable)
        },
        || {
            output
                .write_all(b"observed\n")
                .and_then(|()| output.flush())
                .map_err(|_| Unavailable)
        },
    )
    .map_err(|_| Refused)?;
    let line: &[u8] = if changed {
        b"changed\n"
    } else {
        b"unchanged\n"
    };
    output
        .write_all(line)
        .and_then(|()| output.flush())
        .map_err(|_| Refused)
}

fn wire(port: u16, path: &str) -> Vec<u8> {
    format!(
        "GET {path} HTTP/1.0\r\nHost: 127.0.0.1:{port}\r\nAccept: application/json\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n"
    )
    .into_bytes()
}

fn encode(port: u16, path: &str) -> Option<Vec<u8>> {
    allowed(path).then(|| wire(port, path))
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
        http::send_indexed(&connect, &wire, deadline).map_err(|_| Unavailable)
    })
    .map_err(|_| Refused)?;
    output
        .write_all(b"matched\n")
        .and_then(|()| output.flush())
        .map_err(|_| Refused)
}

/// Exact final argument selecting the bounded receipt-set check.
pub const VOLUMES_FLAG: &str = "--verify-volumes";
/// Epoch, up to eight volumes, epoch.
pub const MAX_SET_EXCHANGES: usize = MAX_RECEIPTS + 2;

/// Validates the exact `--backend=consul --port=N --verify-volumes` form.
pub fn parse_volumes(args: &[String]) -> Option<Result<u16, Refused>> {
    match (args.first(), args.last()) {
        (Some(s), Some(f)) if s == SELECTION && f == VOLUMES_FLAG => {}
        _ => return None,
    }
    Some(match args {
        [_, port, _] => crate::parse_port(port),
        _ => Err(Refused),
    })
}

/// Reads at most the set cap + 1 bytes, runs [`verify_volumes`] and flushes
/// `matched` only on full success. Every failure is an opaque refusal.
pub fn run_volumes<C: Connect>(
    connect: C,
    port: u16,
    input: &mut impl BufRead,
    output: &mut impl Write,
) -> Result<(), Refused> {
    let cap = 2 + MAX_RECEIPTS * MAX_RECEIPT;
    let mut buf = Vec::with_capacity(cap + 1);
    input
        .take(cap as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|_| Refused)?;
    let mut sent = 0;
    verify_volumes(&buf, |path| {
        let wire = encode(port, path).ok_or(Unavailable)?;
        if sent >= MAX_SET_EXCHANGES {
            return Err(Unavailable);
        }
        sent += 1;
        let deadline = Instant::now() + EXCHANGE_TIMEOUT;
        http::send_indexed(&connect, &wire, deadline).map_err(|_| Unavailable)
    })
    .map_err(|_| Refused)?;
    output
        .write_all(b"matched\n")
        .and_then(|()| output.flush())
        .map_err(|_| Refused)
}

/// Exact final argument selecting the single-transaction set check.
pub const SNAPSHOT_FLAG: &str = "--snapshot-volumes";

/// Validates the exact `--backend=consul --port=N --snapshot-volumes` form.
pub fn parse_snapshot(args: &[String]) -> Option<Result<u16, Refused>> {
    match (args.first(), args.last()) {
        (Some(s), Some(f)) if s == SELECTION && f == SNAPSHOT_FLAG => {}
        _ => return None,
    }
    Some(match args {
        [_, port, _] => crate::parse_port(port),
        _ => Err(Refused),
    })
}

/// Body must be a `get`-only operation array: every `"Verb":` names `get`.
fn get_only(body: &[u8]) -> bool {
    let s = match std::str::from_utf8(body) {
        Ok(s) => s,
        Err(_) => return false,
    };
    s.starts_with(r#"[{"KV":{"Verb":"get","Key":"drbd-csi/"#)
        && s.ends_with("\"}}]")
        && s.match_indices("\"Verb\":")
            .all(|(i, m)| s[i + m.len()..].starts_with("\"get\""))
        && !s.contains("\"Value\"")
}

fn txn_wire(port: u16, body: &[u8]) -> Vec<u8> {
    let mut w = format!(
        "PUT /v1/txn?consistent HTTP/1.0\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nAccept: application/json\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    w.extend_from_slice(body);
    w
}

/// Reads at most the set cap + 1 bytes, runs [`verify_snapshot`] over one
/// exchange bounded by one absolute [`EXCHANGE_TIMEOUT`] and flushes
/// `matched` only on full success. Every failure is an opaque refusal.
pub fn run_snapshot<C: Connect>(
    connect: C,
    port: u16,
    input: &mut impl BufRead,
    output: &mut impl Write,
) -> Result<(), Refused> {
    let cap = 2 + MAX_RECEIPTS * MAX_RECEIPT;
    let mut buf = Vec::with_capacity(cap + 1);
    input
        .take(cap as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|_| Refused)?;
    verify_snapshot(&buf, |body| {
        if body.len() > MAX_BODY || !get_only(body) {
            return Err(Unavailable);
        }
        let deadline = Instant::now() + EXCHANGE_TIMEOUT;
        http::send_wire(&connect, &txn_wire(port, body), deadline).map_err(|_| Unavailable)
    })
    .map_err(|_| Refused)?;
    output
        .write_all(b"matched\n")
        .and_then(|()| output.flush())
        .map_err(|_| Refused)
}

/// Flag selecting [`run_watch_snapshot`].
pub const WATCH_SNAPSHOT_FLAG: &str = "--watch-snapshot";

/// Validates the exact `--backend=consul --port=N --watch-snapshot` form.
pub fn parse_watch_snapshot(args: &[String]) -> Option<Result<u16, Refused>> {
    match (args.first(), args.last()) {
        (Some(s), Some(f)) if s == SELECTION && f == WATCH_SNAPSHOT_FLAG => {}
        _ => return None,
    }
    Some(match args {
        [_, port, _] => crate::parse_port(port),
        _ => Err(Refused),
    })
}

/// Reads at most the set cap + 1 bytes and runs [`watch_snapshot`] with the
/// same transport limits as [`run_snapshot`] and [`run_watch_volume`], each
/// exchange under its own absolute [`EXCHANGE_TIMEOUT`]. Flushes `observed`
/// at the callback, then `changed` or `unchanged` only on full confirmation.
pub fn run_watch_snapshot<C: Connect>(
    connect: C,
    port: u16,
    input: &mut impl BufRead,
    output: &mut impl Write,
) -> Result<(), Refused> {
    let cap = 2 + MAX_RECEIPTS * MAX_RECEIPT;
    let mut buf = Vec::with_capacity(cap + 1);
    input
        .take(cap as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|_| Refused)?;
    let changed = watch_snapshot(
        &buf,
        |body| {
            if body.len() > MAX_BODY || !get_only(body) {
                return Err(Unavailable);
            }
            let deadline = Instant::now() + EXCHANGE_TIMEOUT;
            http::send_wire(&connect, &txn_wire(port, body), deadline).map_err(|_| Unavailable)
        },
        |path| {
            if !allowed_indexed(path) {
                return Err(Unavailable);
            }
            let deadline = Instant::now() + EXCHANGE_TIMEOUT;
            http::send_indexed(&connect, &wire(port, path), deadline).map_err(|_| Unavailable)
        },
        || {
            output
                .write_all(b"observed\n")
                .and_then(|()| output.flush())
                .map_err(|_| Unavailable)
        },
    )
    .map_err(|_| Refused)?;
    let line: &[u8] = if changed {
        b"changed\n"
    } else {
        b"unchanged\n"
    };
    output
        .write_all(line)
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
    /// Pinned OpenGyoza single-key `GET`: `X-Consul-Index` is the entry's
    /// own `ModifyIndex`.
    fn kv(index: u64, body: &str) -> Vec<u8> {
        format!(
            "HTTP/1.0 200 OK\r\nX-Consul-Index: {index}\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .into_bytes()
    }

    fn epoch_bare() -> Vec<u8> {
        reply(
            "200 OK",
            &format!(
                r#"[{{"Key":"drbd-csi/{EPOCH}/meta/epoch","CreateIndex":7,"ModifyIndex":7,"LockIndex":0,"Flags":0,"Value":"AQARIjNEVWZ3iJmqu8zd7v8="}}]"#
            ),
        )
    }

    fn volume_bare() -> Vec<u8> {
        reply(
            "200 OK",
            &format!(
                r#"[{{"Key":"drbd-csi/{EPOCH}/volumes/pv-1","CreateIndex":10,"ModifyIndex":20,"LockIndex":0,"Flags":15,"Value":"AWFi"}}]"#
            ),
        )
    }

    fn epoch() -> Vec<u8> {
        with_headers(epoch_bare(), &["X-Consul-Index: 7"])
    }

    fn volume() -> Vec<u8> {
        with_headers(volume_bare(), &["X-Consul-Index: 20"])
    }

    /// Every malformed or drifted index for an entry whose `ModifyIndex` is `m`.
    fn bad_indices(m: u64) -> Vec<Vec<String>> {
        vec![
            vec![],
            vec![format!("X-Consul-Index: {}", m - 1)],
            vec![format!("X-Consul-Index: {}", m + 1)],
            vec![
                format!("X-Consul-Index: {m}"),
                format!("X-Consul-Index: {m}"),
            ],
            vec!["X-Consul-Index: abc".to_owned()],
            vec!["X-Consul-Index:".to_owned()],
            vec![format!("X-Consul-Index: 0{m}")],
        ]
    }

    fn hdr(reply: Vec<u8>, lines: &[String]) -> Vec<u8> {
        let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
        with_headers(reply, &refs)
    }

    #[test]
    fn volume_refuses_bad_index_at_each_get() {
        for i in 0..3 {
            let m = if i == 1 { 20 } else { 7 };
            for bad in bad_indices(m) {
                let mut r = vec![epoch(), volume(), epoch()];
                r[i] = hdr(if i == 1 { volume_bare() } else { epoch_bare() }, &bad);
                let (res, out, reqs) = drive(&receipt(), r);
                assert!(res.is_err(), "get {i} {bad:?}");
                assert_eq!(out, "");
                assert_eq!(reqs.len(), i + 1, "no request after drift");
            }
        }
    }

    #[test]
    fn volumes_refuses_bad_index_at_each_get() {
        let names = ["a", "b", "c"];
        for i in 0..5 {
            let m = if i == 0 || i == 4 { 7 } else { 20 };
            for bad in bad_indices(m) {
                let mut r = set_replies(&names);
                let s = String::from_utf8(r[i].clone()).unwrap();
                let bare = s.replacen(&format!("X-Consul-Index: {m}\r\n"), "", 1);
                r[i] = hdr(bare.into_bytes(), &bad);
                let (res, out, reqs) = drive_set(&set_input(&names), r);
                assert!(res.is_err(), "get {i} {bad:?}");
                assert_eq!(out, "");
                assert_eq!(reqs.len(), i + 1, "no request after drift");
            }
        }
    }

    #[test]
    fn watch_refuses_bad_index_at_each_get() {
        // Unchanged sequence: epoch 7, volume 20, epoch 7, wait 20, vol 20, epoch 7.
        let ms = [7, 20, 7, 20, 20, 7];
        for (i, m) in ms.into_iter().enumerate() {
            for bad in bad_indices(m) {
                let mut r = vec![epoch(), volume(), epoch(), volume(), volume(), epoch()];
                r[i] = hdr(if m == 20 { volume_bare() } else { epoch_bare() }, &bad);
                let (res, out, reqs) = watch(&receipt(), r);
                assert!(res.is_err(), "get {i} {bad:?}");
                let expect = if i >= 3 { "observed\n" } else { "" };
                assert_eq!(out, expect);
                assert_eq!(reqs.len(), i + 1, "no request after drift");
            }
        }
    }

    #[test]
    fn unrelated_keys_with_different_indices_are_accepted() {
        let (res, out, _) = drive(&receipt(), vec![epoch(), volume(), epoch()]);
        assert!(res.is_ok());
        assert_eq!(out, "matched\n");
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

    fn named_volume(name: &str) -> Vec<u8> {
        reply(
            "200 OK",
            &format!(
                r#"[{{"Key":"drbd-csi/{EPOCH}/volumes/{name}","CreateIndex":10,"ModifyIndex":20,"LockIndex":0,"Flags":15,"Value":"AWFi"}}]"#
            ),
        )
    }

    fn set_input(names: &[&str]) -> Vec<u8> {
        let mut v = format!("{}\n", names.len()).into_bytes();
        for n in names {
            v.extend(format!("{EPOCH} 7 {n} 10 20 15 6162\n").into_bytes());
        }
        v
    }

    fn set_replies(names: &[&str]) -> Vec<Vec<u8>> {
        let mut r = vec![epoch()];
        r.extend(names.iter().map(|n| idx(named_volume(n), 20)));
        r.push(epoch());
        r
    }

    fn drive_set(
        stdin: &[u8],
        replies: Vec<Vec<u8>>,
    ) -> (Result<(), Refused>, String, Vec<String>) {
        let script = Script::default();
        script.replies.borrow_mut().extend(replies);
        let mut out = Vec::new();
        let r = run_volumes(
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

    const NAMES: [&str; 8] = ["a", "b", "c", "d", "e", "f", "g", "h"];

    #[test]
    fn set_matched_with_exact_wire_sequence() {
        for names in [&NAMES[..2], &NAMES[..]] {
            let (r, out, reqs) = drive_set(&set_input(names), set_replies(names));
            assert_eq!(r, Ok(()));
            assert_eq!(out, "matched\n");
            let mut want = vec![get("meta/epoch")];
            want.extend(names.iter().map(|n| get(&format!("volumes/{n}"))));
            want.push(get("meta/epoch"));
            assert_eq!(reqs, want);
        }
    }

    #[test]
    fn set_refusals_are_silent_and_bounded() {
        let names = ["a", "b", "c"];
        let mut cases = vec![
            (b"0\n".to_vec(), set_replies(&names), 0),
            (set_input(&["b", "a"]), set_replies(&names), 0),
            (set_input(&["a", "a"]), set_replies(&names), 0),
            (vec![b'1'; 2 + 8 * MAX_RECEIPT + 5], vec![], 0),
        ];
        for at in 0..names.len() + 2 {
            let mut denied = set_replies(&names);
            denied[at] = reply("403 Forbidden", "");
            cases.push((set_input(&names), denied, at + 1));
            let mut drift = set_replies(&names);
            drift[at] = if at == 0 || at == names.len() + 1 {
                idx(named_volume("a"), 20)
            } else {
                epoch()
            };
            cases.push((set_input(&names), drift, at + 1));
        }
        for (stdin, replies, n) in cases {
            let (r, out, reqs) = drive_set(&stdin, replies);
            assert_eq!(r, Err(Refused));
            assert!(out.is_empty());
            assert_eq!(reqs.len(), n);
        }
    }

    #[test]
    fn set_parse_is_exact() {
        let a = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert!(parse_volumes(&a(&[SELECTION, "--port=8500", VOLUMES_FLAG])).is_some());
        assert_eq!(
            parse_volumes(&a(&[SELECTION, "--port=8500", "x", VOLUMES_FLAG])),
            Some(Err(Refused))
        );
        assert!(parse_volumes(&a(&[SELECTION, "--port=8500", VOLUME_FLAG])).is_none());
        assert!(parse(&a(&[SELECTION, "--port=8500", VOLUMES_FLAG])).is_none());
    }

    fn next_volume() -> Vec<u8> {
        kv(
            30,
            &format!(
                r#"[{{"Key":"drbd-csi/{EPOCH}/volumes/pv-1","CreateIndex":10,"ModifyIndex":30,"LockIndex":0,"Flags":20,"Value":"AWFi"}}]"#
            ),
        )
    }

    fn watch(stdin: &[u8], replies: Vec<Vec<u8>>) -> (Result<(), Refused>, String, Vec<String>) {
        let script = Script::default();
        script.replies.borrow_mut().extend(replies);
        let mut out = Vec::new();
        let r = run_watch_volume(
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

    fn six() -> Vec<String> {
        vec![
            get("meta/epoch"),
            get("volumes/pv-1"),
            get("meta/epoch"),
            get("volumes/pv-1").replacen("?consistent", "?consistent&index=20&wait=1s", 1),
            get("volumes/pv-1"),
            get("meta/epoch"),
        ]
    }

    #[test]
    fn watch_unchanged_and_changed_with_exact_wire_sequence() {
        let (r, out, reqs) = watch(
            &receipt(),
            vec![epoch(), volume(), epoch(), volume(), volume(), epoch()],
        );
        assert_eq!(r, Ok(()));
        assert_eq!(out, "observed\nunchanged\n");
        assert_eq!(reqs, six());
        let (r, out, reqs) = watch(
            &receipt(),
            vec![
                epoch(),
                volume(),
                epoch(),
                next_volume(),
                next_volume(),
                epoch(),
            ],
        );
        assert_eq!(r, Ok(()));
        assert_eq!(out, "observed\nchanged\n");
        assert_eq!(reqs, six());
    }

    #[test]
    fn watch_refusals_are_bounded_and_print_no_result() {
        for (replies, n, out) in [
            (vec![epoch(), volume()], 3, ""),
            (vec![epoch(), volume(), epoch()], 4, "observed\n"),
            (
                vec![epoch(), volume(), epoch(), reply("500 Internal", "")],
                4,
                "observed\n",
            ),
            (vec![epoch(), volume(), epoch(), epoch()], 4, "observed\n"),
            (
                vec![epoch(), volume(), epoch(), next_volume(), volume()],
                5,
                "observed\n",
            ),
            (
                vec![epoch(), volume(), epoch(), volume(), volume(), volume()],
                6,
                "observed\n",
            ),
            (
                vec![
                    epoch(),
                    volume(),
                    epoch(),
                    volume(),
                    volume(),
                    epoch(),
                    epoch(),
                ],
                6,
                "observed\nunchanged\n",
            ),
        ] {
            let (r, o, reqs) = watch(&receipt(), replies);
            assert_eq!(reqs.len(), n);
            assert_eq!(o, out);
            // Only the final case (a surplus reply never requested) succeeds.
            assert_eq!(r.is_ok(), out.ends_with("unchanged\n"));
        }
    }

    #[test]
    fn watch_failed_observed_flush_sends_nothing_more() {
        struct Broken;
        impl Write for Broken {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                Err(io::Error::other("closed"))
            }
            fn flush(&mut self) -> io::Result<()> {
                Err(io::Error::other("closed"))
            }
        }
        let script = Script::default();
        script.replies.borrow_mut().extend([
            epoch(),
            volume(),
            epoch(),
            volume(),
            volume(),
            epoch(),
        ]);
        let r = run_watch_volume(
            script.clone(),
            8500,
            &mut Cursor::new(receipt()),
            &mut Broken,
        );
        assert_eq!(r, Err(Refused));
        assert_eq!(script.requests.borrow().len(), 3);
    }

    #[test]
    fn indexed_allowance_is_watch_only_and_canonical() {
        let base = format!("/v1/kv/drbd-csi/{EPOCH}/volumes/pv-1?consistent");
        assert!(allowed_indexed(&base));
        assert!(allowed_indexed(&format!("{base}&index=20&wait=1s")));
        assert!(!allowed(&format!("{base}&index=20&wait=1s")));
        for s in [
            "&index=0&wait=1s",
            "&index=020&wait=1s",
            "&index=&wait=1s",
            "&index=+1&wait=1s",
            "&index=18446744073709551616&wait=1s",
            "&index=20&wait=2s",
            "&index=20",
            "&wait=1s&index=20",
        ] {
            assert!(!allowed_indexed(&format!("{base}{s}")), "{s}");
        }
        assert!(!allowed_indexed(
            "/v1/kv/drbd-csi/a//b?consistent&index=1&wait=1s"
        ));
    }

    #[test]
    fn parse_watch_exact_form() {
        let a = |v: &[&str]| v.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        assert_eq!(
            parse_watch(&a(&[SELECTION, "--port=8500", VOLUME_FLAG])),
            None
        );
        assert_eq!(parse(&a(&[SELECTION, "--port=8500", WATCH_FLAG])), None);
        assert_eq!(
            parse_watch(&a(&[SELECTION, "--port=8500", WATCH_FLAG])),
            Some(Ok(8500))
        );
        for bad in [
            a(&[SELECTION, WATCH_FLAG]),
            a(&[SELECTION, "--port=8500", "--x", WATCH_FLAG]),
            a(&[SELECTION, "--port=0850", WATCH_FLAG]),
        ] {
            assert_eq!(parse_watch(&bad), Some(Err(Refused)));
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

    fn snap_reply(names: &[&str], meta: &str) -> Vec<u8> {
        let mut r = vec![format!(
            r#"{{"KV":{{"LockIndex":0,"Key":"drbd-csi/{EPOCH}/meta/epoch","Flags":0,"Value":"AQARIjNEVWZ3iJmqu8zd7v8=","CreateIndex":7,"ModifyIndex":7}}}}"#
        )];
        r.extend(names.iter().map(|n| {
            format!(
                r#"{{"KV":{{"LockIndex":0,"Key":"drbd-csi/{EPOCH}/volumes/{n}","Flags":15,"Value":"AWFi","CreateIndex":10,"ModifyIndex":20}}}}"#
            )
        }));
        reply(
            "200 OK",
            &format!(r#"{{"Results":[{}],{meta}}}"#, r.join(",")),
        )
    }

    const SNAP_META: &str =
        r#""Errors":null,"Index":0,"LastContact":0,"KnownLeader":true,"ConsistencyLevel":"""#;

    fn drive_snap(
        stdin: &[u8],
        replies: Vec<Vec<u8>>,
    ) -> (Result<(), Refused>, String, Vec<String>) {
        let script = Script::default();
        script.replies.borrow_mut().extend(replies);
        let mut out = Vec::new();
        let r = run_snapshot(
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

    #[test]
    fn snapshot_matched_with_one_exact_txn() {
        let names = ["a", "b"];
        let (r, out, reqs) = drive_snap(&set_input(&names), vec![snap_reply(&names, SNAP_META)]);
        assert_eq!(r, Ok(()));
        assert_eq!(out, "matched\n");
        let body = format!(
            r#"[{{"KV":{{"Verb":"get","Key":"drbd-csi/{EPOCH}/meta/epoch"}}}},{{"KV":{{"Verb":"get","Key":"drbd-csi/{EPOCH}/volumes/a"}}}},{{"KV":{{"Verb":"get","Key":"drbd-csi/{EPOCH}/volumes/b"}}}}]"#
        );
        let want = format!(
            "PUT /v1/txn?consistent HTTP/1.0\r\nHost: 127.0.0.1:8500\r\nContent-Type: application/json\r\nContent-Length: {}\r\nAccept: application/json\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        assert_eq!(reqs, vec![want]);
    }

    fn drive_watch_snap(
        stdin: &[u8],
        replies: Vec<Vec<u8>>,
    ) -> (Result<(), Refused>, String, Vec<String>) {
        let script = Script::default();
        script.replies.borrow_mut().extend(replies);
        let mut out = Vec::new();
        let r = run_watch_snapshot(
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

    /// Snapshot reply with volume `a` moved to its direct successor.
    fn snap_next(names: &[&str]) -> Vec<u8> {
        let s = String::from_utf8(snap_reply(names, SNAP_META)).unwrap();
        s.replacen(
            r#"volumes/a","Flags":15,"Value":"AWFi","CreateIndex":10,"ModifyIndex":20"#,
            r#"volumes/a","Flags":20,"Value":"AWFi","CreateIndex":10,"ModifyIndex":30"#,
            1,
        )
        .into_bytes()
    }

    fn a_next() -> Vec<u8> {
        String::from_utf8(named_volume("a"))
            .unwrap()
            .replacen(
                r#""ModifyIndex":20,"LockIndex":0,"Flags":15"#,
                r#""ModifyIndex":30,"LockIndex":0,"Flags":20"#,
                1,
            )
            .into_bytes()
    }

    /// Inserts raw header lines right after the status line.
    fn with_headers(reply: Vec<u8>, lines: &[&str]) -> Vec<u8> {
        let s = String::from_utf8(reply).unwrap();
        let (status, rest) = s.split_once("\r\n").unwrap();
        let mut out = format!("{status}\r\n");
        for l in lines {
            out.push_str(l);
            out.push_str("\r\n");
        }
        out.push_str(rest);
        out.into_bytes()
    }

    fn idx(reply: Vec<u8>, n: u64) -> Vec<u8> {
        with_headers(reply, &[&format!("X-Consul-Index: {n}")])
    }

    fn assert_order(reqs: &[String], n: usize) {
        assert_eq!(reqs.len(), n);
        let wait = format!(
            "GET /v1/kv/drbd-csi/{EPOCH}/volumes/a?consistent&index=20&wait=1s HTTP/1.0\r\n"
        );
        for (i, r) in reqs.iter().enumerate() {
            if i == 1 {
                assert!(r.starts_with(&wait), "{r}");
            } else {
                assert!(r.starts_with("PUT /v1/txn?consistent HTTP/1.0\r\n"), "{r}");
            }
        }
        if n == 3 {
            assert_eq!(reqs[0], reqs[2]);
        }
    }

    #[test]
    fn watch_snapshot_unchanged_and_changed_in_txn_get_txn_order() {
        let names = ["a", "b"];
        let snap = || snap_reply(&names, SNAP_META);
        let (r, out, reqs) = drive_watch_snap(
            &set_input(&names),
            vec![snap(), idx(named_volume("a"), 20), snap()],
        );
        assert_eq!(r, Ok(()));
        assert_eq!(out, "observed\nunchanged\n");
        assert_order(&reqs, 3);
        let (r, out, reqs) = drive_watch_snap(
            &set_input(&names),
            vec![snap(), idx(a_next(), 30), snap_next(&names)],
        );
        assert_eq!(r, Ok(()));
        assert_eq!(out, "observed\nchanged\n");
        assert_order(&reqs, 3);
        // Mixed-case name and OWS around the value are accepted.
        let (r, out, _) = drive_watch_snap(
            &set_input(&names),
            vec![
                snap(),
                with_headers(named_volume("a"), &["x-CONSUL-index:\t 20 \t"]),
                snap(),
            ],
        );
        assert_eq!((r, out.as_str()), (Ok(()), "observed\nunchanged\n"));
    }

    /// Moves sibling `b` to modify index `m` (two digits, length preserved)
    /// in both the receipt set and a txn reply.
    fn b_at(stdin: Vec<u8>, txn: Vec<u8>, m: u64) -> (Vec<u8>, Vec<u8>) {
        let s = String::from_utf8(stdin).unwrap();
        let t = String::from_utf8(txn).unwrap();
        let from = r#"volumes/b","Flags":15,"Value":"AWFi","CreateIndex":10,"ModifyIndex":20"#;
        let to =
            format!(r#"volumes/b","Flags":15,"Value":"AWFi","CreateIndex":10,"ModifyIndex":{m}"#);
        assert!(s.contains(" b 10 20 ") && t.contains(from));
        (
            s.replacen(" b 10 20 ", &format!(" b 10 {m} "), 1)
                .into_bytes(),
            t.replacen(from, &to, 1).into_bytes(),
        )
    }

    /// A changed `a@30` with predecessor 20 cannot follow a baseline that
    /// already showed `b@40` (or `b@30`): refused after `observed` with no
    /// confirming txn. A newer sibling under an unchanged `a`, or `a@30`
    /// above every baseline index, still succeeds.
    #[test]
    fn watch_snapshot_orders_changed_successor_after_baseline() {
        for names in [&["a", "b"][..], &["a", "b", "c"][..]] {
            for m in [40, 30] {
                let (stdin, snap) = b_at(set_input(names), snap_reply(names, SNAP_META), m);
                let (r, out, reqs) =
                    drive_watch_snap(&stdin, vec![snap.clone(), idx(a_next(), 30), snap]);
                assert!(r.is_err(), "{names:?} b@{m}");
                assert_eq!(out, "observed\n");
                assert_order(&reqs, 2);
            }
            let (stdin, snap) = b_at(set_input(names), snap_reply(names, SNAP_META), 40);
            let (r, out, reqs) =
                drive_watch_snap(&stdin, vec![snap.clone(), idx(named_volume("a"), 20), snap]);
            assert_eq!((r, out.as_str()), (Ok(()), "observed\nunchanged\n"));
            assert_order(&reqs, 3);
            let (stdin, snap) = b_at(set_input(names), snap_reply(names, SNAP_META), 25);
            let (_, next) = b_at(set_input(names), snap_next(names), 25);
            let (r, out, reqs) = drive_watch_snap(&stdin, vec![snap, idx(a_next(), 30), next]);
            assert_eq!((r, out.as_str()), (Ok(()), "observed\nchanged\n"));
            assert_order(&reqs, 3);
        }
    }

    /// Upper boundary: `u64::MAX` is accepted as an index by the transport and
    /// confirms when it equals the decoded candidate modify index.
    #[test]
    fn watch_snapshot_accepts_max_index_boundary() {
        let names = ["a", "b"];
        let max = u64::MAX.to_string();
        let lift = |v: Vec<u8>| {
            String::from_utf8(v)
                .unwrap()
                .replace(r#""ModifyIndex":30"#, &format!(r#""ModifyIndex":{max}"#))
                .into_bytes()
        };
        // The txn reply is unframed-length sensitive; rebuild it via reply().
        let snap_max = {
            let s = String::from_utf8(snap_next(&names)).unwrap();
            let body = s.split_once("\r\n\r\n").unwrap().1.to_string();
            reply(
                "200 OK",
                &String::from_utf8(lift(body.into_bytes())).unwrap(),
            )
        };
        let get_max = {
            let s = String::from_utf8(a_next()).unwrap();
            let body = s.split_once("\r\n\r\n").unwrap().1.to_string();
            reply(
                "200 OK",
                &String::from_utf8(lift(body.into_bytes())).unwrap(),
            )
        };
        let (r, out, reqs) = drive_watch_snap(
            &set_input(&names),
            vec![
                snap_reply(&names, SNAP_META),
                idx(get_max, u64::MAX),
                snap_max,
            ],
        );
        assert_eq!((r, out.as_str()), (Ok(()), "observed\nchanged\n"));
        assert_order(&reqs, 3);
    }

    /// Valid equal body with a bad blocking index refuses after `observed`
    /// with no confirming txn and no retry: exactly two requests.
    #[test]
    fn watch_snapshot_refuses_bad_blocking_index() {
        let names = ["a", "b"];
        let snap = || snap_reply(&names, SNAP_META);
        let over = "X-Consul-Index: 18446744073709551616";
        let bad: Vec<(Vec<u8>, Vec<&str>)> = [
            (false, vec!["X-Consul-Index: 19"]),
            (false, vec!["X-Consul-Index: 21"]),
            (false, vec![]),
            (false, vec!["X-Consul-Index: abc"]),
            (false, vec!["X-Consul-Index:"]),
            (false, vec!["X-Consul-Index: 20", "X-Consul-Index: 20"]),
            (false, vec!["X-Consul-Index: 20", "x-consul-INDEX: 20"]),
            (false, vec!["X-Consul-Index: 20", "X-Consul-Index: 30"]),
            (false, vec!["X-Consul-Index: 0"]),
            (false, vec!["X-Consul-Index: +20"]),
            (false, vec!["X-Consul-Index: -20"]),
            (false, vec!["X-Consul-Index: 020"]),
            (false, vec!["X-Consul-Index: 2 0"]),
            (false, vec!["X-Consul-Index: 20\u{a0}"]),
            (false, vec![over]),
            // Changed body, index of the old modify.
            (true, vec!["X-Consul-Index: 20"]),
            (true, vec!["X-Consul-Index: 31"]),
        ]
        .into_iter()
        .map(|(next, h)| (if next { a_next() } else { named_volume("a") }, h))
        .collect();
        for (body, headers) in bad {
            let get = with_headers(body, &headers);
            let confirm = snap();
            let (r, out, reqs) = drive_watch_snap(
                &set_input(&names),
                vec![snap(), get, confirm.clone(), snap(), confirm],
            );
            assert_eq!(r, Err(Refused), "{headers:?}");
            assert_eq!(out, "observed\n", "{headers:?}");
            assert_order(&reqs, 2);
        }
    }

    #[test]
    fn watch_snapshot_refuses_torn_or_bad_observations() {
        let names = ["a", "b"];
        let snap = || snap_reply(&names, SNAP_META);
        let drifted = || {
            String::from_utf8(snap())
                .unwrap()
                .replacen(
                    r#"volumes/b","Flags":15,"Value":"AWFi","CreateIndex":10,"ModifyIndex":20"#,
                    r#"volumes/b","Flags":15,"Value":"AWFi","CreateIndex":10,"ModifyIndex":21"#,
                    1,
                )
                .into_bytes()
        };
        let epoch_drift = || {
            String::from_utf8(snap())
                .unwrap()
                .replacen(
                    r#""CreateIndex":7,"ModifyIndex":7"#,
                    r#""CreateIndex":7,"ModifyIndex":8"#,
                    1,
                )
                .into_bytes()
        };
        let gap = String::from_utf8(a_next())
            .unwrap()
            .replacen(r#""Flags":20"#, r#""Flags":19"#, 1)
            .into_bytes();
        let replaced = String::from_utf8(a_next())
            .unwrap()
            .replacen(r#""CreateIndex":10"#, r#""CreateIndex":11"#, 1)
            .into_bytes();
        let cases: Vec<(Vec<Vec<u8>>, &str, usize)> = vec![
            // Sibling drift during the wait, first unchanged.
            (vec![snap(), idx(named_volume("a"), 20), drifted()], "observed\n", 3),
            // Sibling drift with the direct successor.
            (vec![snap(), idx(a_next(), 30), String::from_utf8(drifted()).unwrap().replacen(
                r#"volumes/a","Flags":15,"Value":"AWFi","CreateIndex":10,"ModifyIndex":20"#,
                r#"volumes/a","Flags":20,"Value":"AWFi","CreateIndex":10,"ModifyIndex":30"#, 1).into_bytes()], "observed\n", 3),
            // Candidate lost before confirmation.
            (vec![snap(), idx(a_next(), 30), snap()], "observed\n", 3),
            (vec![snap(), idx(named_volume("a"), 20), epoch_drift()], "observed\n", 3),
            (vec![snap(), idx(gap, 30), snap_next(&names)], "observed\n", 2),
            (vec![snap(), idx(replaced, 30), snap_next(&names)], "observed\n", 2),
            (vec![snap(), idx(reply("200 OK", "[]"), 20), snap()], "observed\n", 2),
            (vec![snap(), idx(named_volume("a"), 20), reply("500 Internal Server Error", "")], "observed\n", 3),
            (vec![drifted(), named_volume("a"), snap()], "", 1),
            (vec![], "", 1),
        ];
        for (replies, want, sent) in cases {
            let (r, out, reqs) = drive_watch_snap(&set_input(&names), replies);
            assert_eq!(r, Err(Refused));
            assert_eq!(out, want);
            assert_eq!(reqs.len(), sent);
        }
        // Bad input: nothing sent.
        for bad in [
            b"".to_vec(),
            set_input(&["b", "a"]),
            set_input(&["a", "b", "c", "d", "e"]),
        ] {
            let (r, out, reqs) = drive_watch_snap(&bad, vec![snap()]);
            assert_eq!((r, out.as_str(), reqs.len()), (Err(Refused), "", 0));
        }
    }

    #[test]
    fn parse_watch_snapshot_exact_form() {
        let a = |v: &[&str]| v.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        assert_eq!(
            parse_watch_snapshot(&a(&[SELECTION, "--port=8500", WATCH_SNAPSHOT_FLAG])),
            Some(Ok(8500))
        );
        assert_eq!(
            parse_watch_snapshot(&a(&[SELECTION, WATCH_SNAPSHOT_FLAG])),
            Some(Err(Refused))
        );
        assert!(parse_watch_snapshot(&a(&[SELECTION, "--port=8500", SNAPSHOT_FLAG])).is_none());
        assert!(parse_snapshot(&a(&[SELECTION, "--port=8500", WATCH_SNAPSHOT_FLAG])).is_none());
    }

    #[test]
    fn snapshot_refusals_are_silent_and_single() {
        let names = ["a", "b"];
        for (stdin, replies, n) in [
            (
                set_input(&NAMES[..5]),
                vec![snap_reply(&NAMES[..5], SNAP_META)],
                0,
            ),
            (
                set_input(&["b", "a"]),
                vec![snap_reply(&names, SNAP_META)],
                0,
            ),
            (set_input(&names), vec![reply("409 Conflict", "")], 1),
            (
                set_input(&names),
                vec![snap_reply(&names[..1], SNAP_META)],
                1,
            ),
            (
                set_input(&names),
                vec![snap_reply(&["b", "a"], SNAP_META)],
                1,
            ),
            (
                set_input(&names),
                vec![snap_reply(&names, &SNAP_META.replace("true", "false"))],
                1,
            ),
            (set_input(&names), vec![], 1),
        ] {
            let (r, out, reqs) = drive_snap(&stdin, replies);
            assert_eq!(r, Err(Refused));
            assert!(out.is_empty());
            assert_eq!(reqs.len(), n);
        }
    }

    #[test]
    fn snapshot_body_is_get_only() {
        assert!(get_only(br#"[{"KV":{"Verb":"get","Key":"drbd-csi/a"}}]"#));
        for b in [
            &br#"[{"KV":{"Verb":"set","Key":"drbd-csi/a","Value":"AA=="}}]"#[..],
            br#"[{"KV":{"Verb":"get","Key":"drbd-csi/a"}},{"KV":{"Verb":"delete","Key":"drbd-csi/a"}}]"#,
            br#"[{"KV":{"Verb":"get","Key":"other/a"}}]"#,
        ] {
            assert!(!get_only(b));
        }
        let a = |v: &[&str]| v.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        assert_eq!(
            parse_snapshot(&a(&[SELECTION, "--port=8500", SNAPSHOT_FLAG])),
            Some(Ok(8500))
        );
        assert_eq!(
            parse_snapshot(&a(&[SELECTION, "--port=8500", VOLUMES_FLAG])),
            None
        );
    }
}
