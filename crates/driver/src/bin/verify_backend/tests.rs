use std::cell::RefCell;
use std::collections::VecDeque;
use std::io::{self, Cursor, Read, Write};
use std::rc::Rc;
use std::time::{Duration, Instant};

use drbd_csi::wonton::MAX_REPLY_BYTES;

use super::http::{self, Connect, HttpTransport, MAX_HEADER_BYTES, Stream};
use super::*;

const NS: &str = "boot-ns";
const PORT: u16 = 4646;
const EPOCH: [u8; 16] = [7; 16];

fn hex(b: &[u8]) -> String {
    b.iter().map(|c| format!("{c:02x}")).collect()
}

#[derive(Default)]
struct Log {
    replies: VecDeque<Vec<u8>>,
    connects: usize,
    written: Vec<Vec<u8>>,
}

#[derive(Clone, Default)]
struct Mock(Rc<RefCell<Log>>);

struct MockStream {
    log: Rc<RefCell<Log>>,
    reply: Cursor<Vec<u8>>,
}

impl Read for MockStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.reply.read(buf)
    }
}

impl Write for MockStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if let Some(last) = self.log.borrow_mut().written.last_mut() {
            last.extend_from_slice(buf);
        }
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Stream for MockStream {
    fn set_timeouts(&self, t: Duration) -> io::Result<()> {
        assert!(t <= http::EXCHANGE_TIMEOUT && !t.is_zero());
        Ok(())
    }
}

impl Connect for Mock {
    type Stream = MockStream;
    fn connect(&self, _: Duration) -> io::Result<MockStream> {
        let mut log = self.0.borrow_mut();
        log.connects += 1;
        log.written.push(Vec::new());
        let reply = log
            .replies
            .pop_front()
            .ok_or(io::ErrorKind::ConnectionRefused)?;
        Ok(MockStream {
            log: self.0.clone(),
            reply: Cursor::new(reply),
        })
    }
}

fn var_body(key: &str, create: u64, modify: u64, record: &[u8]) -> String {
    format!(
        r#"{{"Namespace":"{NS}","Path":"drbd-csi/{key}","CreateIndex":{create},"ModifyIndex":{modify},"Items":{{"record":"{}"}}}}"#,
        hex(record)
    )
}

/// OpenWonton epoch reply: Content-Length and repeated Vary.
fn epoch_reply() -> Vec<u8> {
    let body = var_body("meta/epoch", 5, 5, &EPOCH);
    format!(
        "HTTP/1.0 200 OK\r\nContent-Type: application/json\r\nVary: Accept-Encoding\r\nVary: Origin\r\nX-Nomad-Index: 5\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

/// Large record reply framed only by EOF, indexed at its `ModifyIndex`.
fn eof_reply(key: &str, create: u64, modify: u64, record: &[u8]) -> Vec<u8> {
    indexed_reply(
        &format!("X-Nomad-Index: {modify}\r\n"),
        &var_body(key, create, modify, record),
    )
}

/// EOF-framed 200 reply with caller-chosen index header lines.
fn indexed_reply(headers: &str, body: &str) -> Vec<u8> {
    format!("HTTP/1.0 200 OK\r\nVary: Accept-Encoding\r\nVary: Origin\r\n{headers}\r\n{body}")
        .into_bytes()
}

/// Invalid or contradictory headers for a known positive revision.
fn bad_index_headers(index: u64) -> Vec<String> {
    let bad = [
        "0".to_owned(),
        format!("+{index}"),
        format!("-{index}"),
        format!("0{index}"),
        format!("{index}x"),
        format!("{index} {index}"),
        String::new(),
        "18446744073709551616".to_owned(),
        (index + 1).to_string(),
        (index - 1).to_string(),
        format!("{index}\r\nX-Nomad-Index: {index}"),
        format!("{index}\r\nx-nomad-index: {}", index + 1),
        format!("\u{a0}{index}"),
    ];
    let mut headers = vec![String::new(), format!("X-Consul-Index: {index}\r\n")];
    headers.extend(
        bad.into_iter()
            .map(|value| format!("X-Nomad-Index: {value}\r\n")),
    );
    headers
}

/// Epoch reply at index 5 with the given index header lines.
fn epoch_with(headers: &str) -> Vec<u8> {
    indexed_reply(headers, &var_body("meta/epoch", 5, 5, &EPOCH))
}

/// Replies for `run`/`run_checkpoint` on manifest slot `("a", 1, 5, "x")`
/// with the fault at position `at` (0 first epoch, 1 slot, 2 final epoch).
fn faulted(at: usize, headers: &str) -> Vec<Vec<u8>> {
    let mut v = vec![
        epoch_reply(),
        indexed_reply("X-Nomad-Index: 5\r\n", &var_body("a", 1, 5, b"x")),
        epoch_reply(),
    ];
    v[at] = if at == 1 {
        indexed_reply(headers, &var_body("a", 1, 5, b"x"))
    } else {
        epoch_with(headers)
    };
    v
}

#[test]
fn nomad_index_accepts_case_and_ows_with_differing_key_indices() {
    let rec = big();
    let m = mock(vec![
        epoch_with("x-nomad-index:\t5 \r\nX-Consul-Index: 77\r\n"),
        eof_reply("a/b", 7, 9, &rec),
        epoch_with("X-NOMAD-INDEX: 5\r\n"),
    ]);
    let g = gen_line(NS, &EPOCH);
    let stdin = format!("{}{g}{g}", manifest_line(&[("a/b", 7, 9, &rec)]));
    let (r, out, left) = go(&m, &stdin);
    assert_eq!(r, Ok(()));
    assert_eq!(out, "current\ncurrent\n");
    assert_eq!(left, 0);
    assert_eq!(m.0.borrow().connects, 3);
}

#[test]
fn nomad_index_faults_refuse_run_at_every_position() {
    let g = gen_line(NS, &EPOCH);
    let stdin = format!("{}{g}{g}", manifest_line(&[("a", 1, 5, b"x")]));
    for at in 0..3 {
        for h in bad_index_headers(5) {
            let m = mock(faulted(at, &h));
            let (r, out, _) = go(&m, &stdin);
            assert_eq!(r, Err(Refused), "{at} {h:?}");
            // Stops at the faulty read: no further GET.
            assert_eq!(m.0.borrow().connects, at + 1, "{at} {h:?}");
            // The final prompt follows the entire successful scan.
            assert_eq!(out, "current\n", "{at} {h:?}");
        }
    }
}

#[test]
fn nomad_index_faults_refuse_checkpoint_at_every_position() {
    let man = manifest_line(&[("a", 1, 5, b"x")]);
    let a = att(&ID, &HOLD);
    let stdin = format!("{man}{a}{man}{a}{man}");
    for at in 0..3 {
        for h in bad_index_headers(5) {
            let m = mock(faulted(at, &h));
            let (r, out, _) = go_cp(&m, &stdin);
            assert_eq!(out, "checkpoint\n");
            assert_eq!(r, Err(Refused), "{at} {h:?}");
            assert_eq!(m.0.borrow().connects, at + 1, "{at} {h:?}");
        }
    }
}

#[test]
fn nomad_index_faults_refuse_seed_checkpoint_at_every_position() {
    let (seeds, man) = seed_lines();
    let a = att(&ID, &HOLD);
    let stdin = format!("{seeds}{man}{a}{man}{a}{man}");
    for (at, index) in [5, 9, 7, 5].into_iter().enumerate() {
        for h in bad_index_headers(index) {
            let mut v = vec![
                epoch_reply(),
                eof_reply("a", 6, 9, b"x"),
                eof_reply("b", 7, 7, b""),
                epoch_reply(),
            ];
            v[at] = match at {
                1 => indexed_reply(&h, &var_body("a", 6, 9, b"x")),
                2 => indexed_reply(&h, &var_body("b", 7, 7, b"")),
                _ => epoch_with(&h),
            };
            let m = mock(v);
            let (r, out, _) = go_seed(&m, &stdin);
            assert_eq!(out, "checkpoint\n");
            assert_eq!(r, Err(Refused), "{at} {h:?}");
            assert_eq!(m.0.borrow().connects, at + 1, "{at} {h:?}");
        }
    }
}

#[test]
fn nomad_index_bad_bodies_refuse_without_panic() {
    let ok = var_body("a", 1, 5, b"x");
    let bodies = [
        ok.replace("\"ModifyIndex\":5,", ""),
        ok.replace("\"ModifyIndex\":5,", "\"ModifyIndex\":5,\"ModifyIndex\":5,"),
        ok.replace("\"ModifyIndex\":5,", "\"ModifyIndex\":\"5\","),
        ok.replace("\"ModifyIndex\":5,", "\"ModifyIndex\":-5,"),
        ok.replace("\"ModifyIndex\":5,", "\"ModifyIndex\":5.0,"),
        ok.replace(
            "\"ModifyIndex\":5,",
            "\"ModifyIndex\":18446744073709551616,",
        ),
        ok.replace("\"ModifyIndex\":5,", "\"modifyindex\":5,"),
        "[]".to_owned(),
        "null".to_owned(),
        String::new(),
        "\u{0}\u{ff}".to_owned(),
        ok[..ok.len() - 1].to_owned(),
    ];
    let g = gen_line(NS, &EPOCH);
    let stdin = format!("{}{g}{g}", manifest_line(&[("a", 1, 5, b"x")]));
    for b in bodies {
        let m = mock(vec![
            epoch_reply(),
            indexed_reply("X-Nomad-Index: 5\r\n", &b),
            epoch_reply(),
        ]);
        let (r, out, _) = go(&m, &stdin);
        assert_eq!(r, Err(Refused), "{b:.80}");
        assert_eq!(out, "current\n");
        assert_eq!(m.0.borrow().connects, 2);
    }
}

fn big() -> Vec<u8> {
    (0..8192).map(|i| (i % 251) as u8).collect()
}

fn gen_line(ns: &str, epoch: &[u8]) -> String {
    format!("{{\"namespace\":\"{ns}\",\"epoch\":\"{}\"}}\n", hex(epoch))
}

fn manifest_line(slots: &[(&str, u64, u64, &[u8])]) -> String {
    let slots: Vec<String> = slots
        .iter()
        .map(|(k, c, m, r)| {
            format!(
                r#"{{"key":"{k}","created":{c},"modified":{m},"record":"{}"}}"#,
                hex(r)
            )
        })
        .collect();
    format!(
        "{{\"generation\":{},\"epoch_index\":5,\"slots\":[{}]}}\n",
        gen_line(NS, &EPOCH).trim_end(),
        slots.join(",")
    )
}

fn go(mock: &Mock, stdin: &str) -> (Result<(), Refused>, String, usize) {
    let transport = HttpTransport::new(mock.clone(), PORT);
    let mut input = Cursor::new(stdin.as_bytes().to_vec());
    let mut out = Vec::new();
    let r = run(BACKEND_SELECTION, &transport, &mut input, &mut out);
    let left = stdin.len() - input.position() as usize;
    (r, String::from_utf8(out).unwrap_or_default(), left)
}

fn mock(replies: Vec<Vec<u8>>) -> Mock {
    let m = Mock::default();
    m.0.borrow_mut().replies = replies.into();
    m
}

fn wire(key: &str) -> Vec<u8> {
    format!(
        "GET /v1/var/drbd-csi/{key}?namespace={NS} HTTP/1.0\r\nHost: 127.0.0.1:{PORT}\r\nAccept: application/json\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n"
    )
    .into_bytes()
}

#[test]
fn matches_with_exact_wire_and_on_demand_generations() {
    let rec = big();
    let m = mock(vec![
        epoch_reply(),
        eof_reply("a/b", 7, 9, &rec),
        epoch_reply(),
    ]);
    let g = gen_line(NS, &EPOCH);
    let stdin = format!("{}{g}{g}", manifest_line(&[("a/b", 7, 9, &rec)]));
    let (r, out, left) = go(&m, &stdin);
    assert_eq!(r, Ok(()));
    assert_eq!(out, "current\ncurrent\n");
    assert_eq!(left, 0);
    let log = m.0.borrow();
    assert_eq!(log.connects, 3);
    assert_eq!(
        log.written,
        vec![wire("meta/epoch"), wire("a/b"), wire("meta/epoch")]
    );
}

#[test]
fn stale_first_generation_sends_nothing() {
    let m = mock(vec![]);
    let stdin = format!(
        "{}{}",
        manifest_line(&[("a", 1, 2, b"x")]),
        gen_line("other", &EPOCH)
    );
    let (r, out, _) = go(&m, &stdin);
    assert_eq!(r, Err(Refused));
    assert_eq!(out, "current\n");
    assert_eq!(m.0.borrow().connects, 0);
}

#[test]
fn stale_last_generation_refuses() {
    let m = mock(vec![
        epoch_reply(),
        eof_reply("a", 1, 2, b"x"),
        epoch_reply(),
    ]);
    let stdin = format!(
        "{}{}{}",
        manifest_line(&[("a", 1, 2, b"x")]),
        gen_line(NS, &EPOCH),
        gen_line(NS, &[8; 16])
    );
    let (r, out, _) = go(&m, &stdin);
    assert_eq!(r, Err(Refused));
    assert_eq!(out, "current\ncurrent\n");
    assert_eq!(m.0.borrow().connects, 3);
}

#[test]
fn malformed_late_slot_stops_without_further_io() {
    let mut bad = eof_reply("b", 3, 4, b"y");
    bad.pop();
    let m = mock(vec![
        epoch_reply(),
        eof_reply("a", 1, 2, b"x"),
        bad,
        epoch_reply(),
    ]);
    let g = gen_line(NS, &EPOCH);
    let stdin = format!(
        "{}{g}{g}",
        manifest_line(&[("a", 1, 2, b"x"), ("b", 3, 4, b"y")])
    );
    let (r, out, left) = go(&m, &stdin);
    assert_eq!(r, Err(Refused));
    assert_eq!(out, "current\n");
    assert_eq!(left, g.len());
    assert_eq!(m.0.borrow().connects, 3);
}

#[test]
fn missing_reply_refuses() {
    let m = mock(vec![epoch_reply()]);
    let g = gen_line(NS, &EPOCH);
    let stdin = format!("{}{g}{g}", manifest_line(&[("a", 1, 2, b"x")]));
    assert_eq!(go(&m, &stdin).0, Err(Refused));
}

#[test]
fn rejects_malformed_replies() {
    let body = var_body("a", 1, 2, b"x");
    let len = body.len();
    let cases = [
        format!("HTTP/1.0 404 Not Found\r\n\r\n{body}"),
        format!("HTTP/1.0 301 Moved\r\nLocation: /x\r\n\r\n{body}"),
        format!("HTTP/1.0 200 OK\nTransfer-Encoding: chunked\r\n\r\n{body}"),
        format!("HTTP/1.0 200 OK\rContent-Length: 0\r\n\r\n{body}"),
        format!("HTTP/1.1 200 OK\r\n\r\n{body}"),
        format!("HTTP/1.0 2000 OK\r\n\r\n{body}"),
        format!("HTTP/2 200 OK\r\n\r\n{body}"),
        format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{body}"),
        format!("HTTP/1.0 200 OK\r\nContent-Encoding: gzip\r\n\r\n{body}"),
        format!("HTTP/1.0 200 OK\r\nX-Nomad-NextToken: n\r\n\r\n{body}"),
        format!("HTTP/1.0 200 OK\r\nContent-Length: {len}\r\nContent-Length: {len}\r\n\r\n{body}"),
        format!("HTTP/1.0 200 OK\r\nContent-Length: +{len}\r\n\r\n{body}"),
        format!(
            "HTTP/1.0 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
            len + 1
        ),
        format!(
            "HTTP/1.0 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
            len - 1
        ),
        format!("HTTP/1.0 200 OK\r\n folded\r\n\r\n{body}"),
        format!("HTTP/1.0 200 OK\nVary: x\n\n{body}"),
        format!("HTTP/1.0 200 OK\r\nBad\rHeader: x\r\n\r\n{body}"),
        format!(
            "HTTP/1.0 200 OK\r\nX: {}\r\n\r\n{body}",
            "a".repeat(MAX_HEADER_BYTES)
        ),
        format!("HTTP/1.0 200 OK\r\n\r\n{}", " ".repeat(MAX_REPLY_BYTES + 1)),
        "HTTP/1.0 200 OK\r\nVary: x\r\n".to_owned(),
        format!("HTTP/1.0 200 OK\r\ntRaNsFeR-eNcOdInG: chunked\r\n\r\n{body}"),
        format!(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: {len}\r\n\r\n{body}"
        ),
        format!("HTTP/1.0 200 OK\r\nlOcAtIoN: /x\r\n\r\n{body}"),
    ];
    for case in cases {
        assert!(http::parse(case.as_bytes()).is_err(), "{case:.60}");
    }
    let ok =
        format!("HTTP/1.1 200 OK\r\nVary: a\r\nVary: b\r\nContent-Length: {len}\r\n\r\n{body}");
    assert!(http::parse(ok.as_bytes()).is_ok());
}

#[test]
fn oversized_stream_and_expired_deadline_fail() {
    let log = Rc::new(RefCell::new(Log::default()));
    log.borrow_mut().written.push(Vec::new());
    let mut s = MockStream {
        log: log.clone(),
        reply: Cursor::new(vec![b' '; MAX_HEADER_BYTES + MAX_REPLY_BYTES + 1]),
    };
    let deadline = Instant::now() + Duration::from_secs(5);
    assert!(http::exchange(&mut s, b"x", deadline).is_err());
    let mut s = MockStream {
        log: log.clone(),
        reply: Cursor::new(epoch_reply()),
    };
    assert!(http::exchange(&mut s, b"y", Instant::now()).is_err());
    assert_eq!(log.borrow().written, vec![b"x".to_vec()]);
}

#[test]
fn rejects_non_strict_input() {
    let g = gen_line(NS, &EPOCH);
    let good = manifest_line(&[("a", 1, 2, b"x")]);
    let bad = [
        "[]\n".to_owned(),
        good.replace(g.trim_end(), &format!("[\"{NS}\",\"{}\"]", hex(&EPOCH))),
        good.replace(
            r#"{"key":"a","created":1,"modified":2,"record":"78"}"#,
            r#"["a",1,2,"78"]"#,
        ),
        good.replace("\"epoch_index\":5", "\"epoch_index\":5,\"epoch_index\":5"),
        good.replace("\"epoch_index\":5", "\"epoch_index\":5,\"extra\":1"),
        good.replace("\"78\"", "\"7A\""),
        good.replace("\"78\"", "\"7\""),
        good.trim_end().to_owned(),
    ];
    for case in bad {
        let m = mock(vec![]);
        let (r, out, _) = go(&m, &format!("{case}{g}{g}"));
        assert_eq!(r, Err(Refused), "{case:.80}");
        assert!(out.is_empty());
        assert_eq!(m.0.borrow().connects, 0);
    }
    let long = format!(
        "{{\"namespace\":\"{NS}\",\"epoch\":\"{}\"{}}}\n",
        hex(&EPOCH),
        " ".repeat(256)
    );
    for generation in [
        long,
        format!("[\"{NS}\",\"{}\"]\n", hex(&EPOCH)),
        g.trim_end().to_owned(),
    ] {
        let m = mock(vec![]);
        let (r, _, _) = go(&m, &format!("{good}{generation}"));
        assert_eq!(r, Err(Refused));
        assert_eq!(m.0.borrow().connects, 0);
    }
}

#[test]
fn arguments_are_exact() {
    let ok = |a: &[&str]| {
        parse_args(&a.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>())
            .ok()
            .map(|(s, p)| (s.to_owned(), p))
    };
    assert_eq!(
        ok(&["--backend=wonton", "--port=4646"]),
        Some(("--backend=wonton".to_owned(), 4646))
    );
    assert_eq!(
        ok(&["--backend=wonton", "--port=1024"]).map(|v| v.1),
        Some(1024)
    );
    assert_eq!(
        ok(&["--backend=wonton", "--port=65535"]).map(|v| v.1),
        Some(65535)
    );
    for bad in [
        &["--backend=wonton"][..],
        &["--port=4646", "--backend=wonton"],
        &["--backend=wonton", "--port=1023"],
        &["--backend=wonton", "--port=65536"],
        &["--backend=wonton", "--port=04646"],
        &["--backend=wonton", "--port=+4646"],
        &["--backend=wonton", "--port="],
        &["--backend=consul", "--port=4646"],
        &["--backend=wonton", "--port=4646", "--x"],
    ] {
        assert_eq!(ok(bad), None);
    }
}

#[test]
fn checkpoint_argument_is_exact_and_final() {
    let mode = |a: &[&str]| {
        parse_mode(&a.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>())
            .ok()
            .map(|(s, p, c)| (s.to_owned(), p, c))
    };
    assert_eq!(
        mode(&["--backend=wonton", "--port=4646"]),
        Some(("--backend=wonton".to_owned(), 4646, false))
    );
    assert_eq!(
        mode(&["--backend=wonton", "--port=4646", "--checkpoint"]),
        Some(("--backend=wonton".to_owned(), 4646, true))
    );
    for bad in [
        &["--checkpoint", "--backend=wonton", "--port=4646"][..],
        &["--backend=wonton", "--checkpoint", "--port=4646"],
        &[
            "--backend=wonton",
            "--port=4646",
            "--checkpoint",
            "--checkpoint",
        ],
        &["--backend=wonton", "--port=4646", "--checkpoint="],
        &["--backend=wonton", "--port=4646", "--Checkpoint"],
        &["--backend=wonton", "--checkpoint"],
        &["--backend=wonton", "--port=1023", "--checkpoint"],
    ] {
        assert_eq!(mode(bad), None, "{bad:?}");
    }
}

const ID: [u8; 16] = [0xab; 16];
const HOLD: [u8; 16] = [0x22; 16];

fn att(id: &[u8], hold: &[u8]) -> String {
    format!(
        "{{\"id\":\"{}\",\"hold\":\"{}\",\"clean\":true,\"exclusive\":true,\"drained\":true}}\n",
        hex(id),
        hex(hold)
    )
}

fn go_cp(mock: &Mock, stdin: &str) -> (Result<(), Refused>, String, usize) {
    let transport = HttpTransport::new(mock.clone(), PORT);
    let mut input = Cursor::new(stdin.as_bytes().to_vec());
    let mut out = Vec::new();
    let r = run_checkpoint(BACKEND_SELECTION, &transport, &mut input, &mut out);
    let left = stdin.len() - input.position() as usize;
    (r, String::from_utf8(out).unwrap_or_default(), left)
}

fn full_mock() -> Mock {
    mock(vec![
        epoch_reply(),
        eof_reply("a", 1, 2, b"x"),
        epoch_reply(),
    ])
}

fn go_seed(mock: &Mock, stdin: &str) -> (Result<(), Refused>, String, usize) {
    let transport = HttpTransport::new(mock.clone(), PORT);
    let mut input = Cursor::new(stdin.as_bytes().to_vec());
    let mut out = Vec::new();
    let r = run_seed_checkpoint(BACKEND_SELECTION, &transport, &mut input, &mut out);
    let left = stdin.len() - input.position() as usize;
    (r, String::from_utf8(out).unwrap_or_default(), left)
}

fn seed_mock(b_modify: u64) -> Mock {
    mock(vec![
        epoch_reply(),
        eof_reply("a", 6, 9, b"x"),
        eof_reply("b", 7, b_modify, b""),
        epoch_reply(),
    ])
}

/// Seeds `a`, `b` created serially after epoch index 5; `a` updated after
/// the whole set existed, `b` untouched.
fn seed_lines() -> (String, String) {
    (
        manifest_line(&[("a", 6, 6, b""), ("b", 7, 7, b"")]),
        manifest_line(&[("a", 6, 9, b"x"), ("b", 7, 7, b"")]),
    )
}

#[test]
fn seed_checkpoint_matches_with_exact_prompts_and_wire() {
    let (seeds, man) = seed_lines();
    let a = att(&ID, &HOLD);
    let m = seed_mock(7);
    let (r, out, left) = go_seed(&m, &format!("{seeds}{man}{a}{man}{a}{man}"));
    assert_eq!(r, Ok(()));
    assert_eq!(out, "checkpoint\ncheckpoint\n");
    assert_eq!(left, 0);
    let log = m.0.borrow();
    assert_eq!(log.connects, 4);
    assert_eq!(
        log.written,
        vec![wire("meta/epoch"), wire("a"), wire("b"), wire("meta/epoch")]
    );
}

#[test]
fn seed_mismatch_refuses_before_prompt_or_get() {
    let (good_seeds, good_man) = seed_lines();
    let cases = [
        // Truncated receipts with a complete current inventory.
        (manifest_line(&[("a", 6, 6, b"")]), good_man.clone()),
        // Extra seed.
        (
            manifest_line(&[("a", 6, 6, b""), ("b", 7, 7, b""), ("c", 8, 8, b"")]),
            good_man.clone(),
        ),
        // Reordered.
        (
            manifest_line(&[("b", 7, 7, b""), ("a", 6, 6, b"")]),
            good_man.clone(),
        ),
        // Stale created index.
        (
            manifest_line(&[("a", 6, 6, b""), ("b", 8, 8, b"")]),
            good_man.clone(),
        ),
        // Pre-epoch seed, current agreeing.
        (
            manifest_line(&[("a", 5, 5, b""), ("b", 7, 7, b"")]),
            manifest_line(&[("a", 5, 9, b"x"), ("b", 7, 7, b"")]),
        ),
        // Not strictly increasing.
        (
            manifest_line(&[("a", 7, 7, b""), ("b", 7, 7, b"")]),
            manifest_line(&[("a", 7, 9, b"x"), ("b", 7, 7, b"")]),
        ),
        // Seed already modified (same-byte update is not a seed).
        (
            manifest_line(&[("a", 6, 8, b""), ("b", 7, 7, b"")]),
            good_man.clone(),
        ),
        // Non-empty seed.
        (
            manifest_line(&[("a", 6, 6, b"x"), ("b", 7, 7, b"")]),
            good_man.clone(),
        ),
        // Recreated current slot.
        (
            good_seeds.clone(),
            manifest_line(&[("a", 8, 9, b"x"), ("b", 7, 7, b"")]),
        ),
        // Update overlapping provisioning.
        (
            good_seeds.clone(),
            manifest_line(&[("a", 6, 7, b"x"), ("b", 7, 7, b"")]),
        ),
        // Different epoch index.
        (
            good_seeds.replace("\"epoch_index\":5", "\"epoch_index\":4"),
            good_man.clone(),
        ),
        // Different generation.
        (
            good_seeds.replace(&hex(&EPOCH), &hex(&[8; 16])),
            good_man.clone(),
        ),
        // Malformed or missing seed line.
        ("{}\n".to_owned(), good_man.clone()),
        (String::new(), String::new()),
    ];
    let a = att(&ID, &HOLD);
    for (seeds, man) in cases {
        let m = seed_mock(7);
        let (r, out, _) = go_seed(&m, &format!("{seeds}{man}{a}{man}{a}{man}"));
        assert_eq!(r, Err(Refused), "{seeds:.80} {man:.80}");
        assert_eq!(out, "");
        assert_eq!(m.0.borrow().connects, 0);
    }
}

#[test]
fn seed_checkpoint_refuses_changed_live_state_and_hold_loss() {
    let (seeds, man) = seed_lines();
    let a = att(&ID, &HOLD);
    // Untouched seed changed live at the same bytes.
    let m = seed_mock(8);
    let (r, out, _) = go_seed(&m, &format!("{seeds}{man}{a}{man}{a}{man}"));
    assert_eq!(r, Err(Refused));
    assert_eq!(out, "checkpoint\n");
    assert_eq!(m.0.borrow().connects, 3);
    // Hold lost after all reads.
    let m = seed_mock(7);
    let lost = att(&ID, &[0x33; 16]);
    let (r, out, _) = go_seed(&m, &format!("{seeds}{man}{a}{man}{lost}{man}"));
    assert_eq!(r, Err(Refused));
    assert_eq!(out, "checkpoint\ncheckpoint\n");
    assert_eq!(m.0.borrow().connects, 4);
    // 404 on a slot.
    let m = mock(vec![
        epoch_reply(),
        b"HTTP/1.0 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_vec(),
        eof_reply("b", 7, 7, b""),
        epoch_reply(),
    ]);
    let (r, out, _) = go_seed(&m, &format!("{seeds}{man}{a}{man}{a}{man}"));
    assert_eq!(r, Err(Refused));
    assert_eq!(out, "checkpoint\n");
    assert_eq!(m.0.borrow().connects, 2);
}

#[test]
fn seed_checkpoint_argument_is_exact_and_final() {
    let seed = |a: &[&str]| {
        parse_seed(&a.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>())
            .map(|r| r.ok().map(|(s, p)| (s.to_owned(), p)))
    };
    assert_eq!(
        seed(&["--backend=wonton", "--port=4646", "--seed-checkpoint"]),
        Some(Some(("--backend=wonton".to_owned(), 4646)))
    );
    assert_eq!(seed(&["--backend=wonton", "--port=4646"]), None);
    assert_eq!(
        seed(&["--backend=wonton", "--port=4646", "--checkpoint"]),
        None
    );
    assert_eq!(
        seed(&["--backend=consul", "--port=4646", "--seed-checkpoint"]),
        Some(None)
    );
    for bad in [
        &["--seed-checkpoint", "--backend=wonton", "--port=4646"][..],
        &["--backend=wonton", "--port=4646", "--seed-checkpoint="],
        &["--backend=wonton", "--seed-checkpoint"],
    ] {
        assert_eq!(seed(bad), None, "{bad:?}");
    }
    let args = ["--backend=wonton", "--port=4646", "--seed-checkpoint"].map(str::to_owned);
    assert!(parse_mode(&args).is_err());
}

#[test]
fn checkpoint_matches_with_exact_prompts_and_wire() {
    let man = manifest_line(&[("a", 1, 2, b"x")]);
    let a = att(&ID, &HOLD);
    let m = full_mock();
    let padded = format!("{}{a}", " ".repeat(input::MAX_CHECKPOINT_LINE - a.len()));
    let (r, out, left) = go_cp(&m, &format!("{man}{padded}{man}{a}{man}"));
    assert_eq!(r, Ok(()));
    assert_eq!(out, "checkpoint\ncheckpoint\n");
    assert_eq!(left, 0);
    let log = m.0.borrow();
    assert_eq!(log.connects, 3);
    assert_eq!(
        log.written,
        vec![wire("meta/epoch"), wire("a"), wire("meta/epoch")]
    );
}

/// Stale comparison input and stale service in the same generation, fresh
/// provider: refused before any GET.
#[test]
fn checkpoint_stale_input_stops_before_get() {
    let stale = manifest_line(&[("a", 1, 2, b"x")]);
    let fresh = manifest_line(&[("a", 1, 3, b"y")]);
    let m = full_mock();
    let (r, out, _) = go_cp(&m, &format!("{stale}{}{fresh}", att(&ID, &HOLD)));
    assert_eq!(r, Err(Refused));
    assert_eq!(out, "checkpoint\n");
    assert_eq!(m.0.borrow().connects, 0);
}

#[test]
fn checkpoint_bad_first_answer_sends_nothing() {
    let man = manifest_line(&[("a", 1, 2, b"x")]);
    let good = att(&ID, &HOLD);
    let cases = [
        att(&[0; 16], &HOLD),
        att(&ID, &[0; 16]),
        att(&ID[..15], &HOLD),
        good.replace(&hex(&ID), &hex(&ID).to_uppercase()),
        good.replace("\"clean\":true", "\"clean\":false"),
        good.replace("\"exclusive\":true", "\"exclusive\":false"),
        good.replace("\"drained\":true", "\"drained\":false"),
        good.replace(",\"drained\":true", ""),
        good.replace("\"drained\":true", "\"drained\":true,\"drained\":true"),
        good.replace("\"drained\":true", "\"drained\":true,\"extra\":1"),
        good.replace("\"clean\":true", "\"clean\":\"true\""),
        // A syntactically valid line one byte past the cap, LF included.
        format!(
            "{}{good}",
            " ".repeat(input::MAX_CHECKPOINT_LINE + 1 - good.len())
        ),
        format!("[\"{}\",\"{}\",true,true,true]\n", hex(&ID), hex(&HOLD)),
        good.trim_end().to_owned(),
        // Old generation format is not accepted in checkpoint mode.
        gen_line(NS, &EPOCH),
        String::new(),
    ];
    let missing = full_mock();
    let (r, out, _) = go_cp(&missing, &format!("{man}{good}"));
    assert_eq!(r, Err(Refused));
    assert_eq!(out, "checkpoint\n");
    assert_eq!(missing.0.borrow().connects, 0);
    for case in cases {
        let m = full_mock();
        assert_ne!(case, good);
        let tail = &man;
        let (r, out, _) = go_cp(&m, &format!("{man}{case}{tail}"));
        assert_eq!(r, Err(Refused), "{case:.80}");
        assert_eq!(out, "checkpoint\n");
        assert_eq!(m.0.borrow().connects, 0);
    }
}

#[test]
fn checkpoint_final_drift_refuses_after_scan() {
    let man = manifest_line(&[("a", 1, 2, b"x")]);
    let a = att(&ID, &HOLD);
    let lasts = [
        // Changed bytes at the same indexes.
        format!("{a}{}", manifest_line(&[("a", 1, 2, b"z")])),
        // Seed omitted / extra slot.
        format!(
            "{a}{}",
            manifest_line(&[("s", 3, 3, b""), ("a", 1, 2, b"x")])
        ),
        // Hold replaced, or new checkpoint with identical inventory.
        format!("{}{man}", att(&ID, &[0x33; 16])),
        format!("{}{man}", att(&[0x44; 16], &HOLD)),
        // Dirty or undrained, hold lost.
        format!("{}{man}", a.replace("\"clean\":true", "\"clean\":false")),
        format!(
            "{}{man}",
            a.replace("\"drained\":true", "\"drained\":false")
        ),
        format!(
            "{}{man}",
            a.replace("\"exclusive\":true", "\"exclusive\":false")
        ),
        // EOF.
        String::new(),
    ];
    for last in lasts {
        let m = full_mock();
        let (r, out, _) = go_cp(&m, &format!("{man}{a}{man}{last}"));
        assert_eq!(r, Err(Refused), "{last:.80}");
        assert_eq!(out, "checkpoint\ncheckpoint\n");
        assert_eq!(m.0.borrow().connects, 3);
    }
}
