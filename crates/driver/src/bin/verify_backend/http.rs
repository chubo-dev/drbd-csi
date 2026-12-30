//! Minimal loopback HTTP/1.0 transport for the read-only backend check.
//!
//! One `GET` per call, `Connection: close`, no body, no DNS, proxy,
//! redirects, credentials, retries or writes. The whole exchange is bound
//! by one absolute deadline that is rechecked before every socket operation.

use std::io::{self, ErrorKind, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::time::{Duration, Instant};

use drbd_csi::wonton::{MAX_REPLY_BYTES, Method, Reply, Request, Transport, TransportFailure};

/// Whole-exchange bound: connect, request and complete reply.
pub const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(5);
/// Status line plus headers plus the blank line.
pub const MAX_HEADER_BYTES: usize = 8 * 1024;
/// Only variable reads under the real backend prefix are sent.
const PATH_PREFIX: &str = "/v1/var/drbd-csi/";
use drbd_csi::wonton::MAX_NAMESPACE_BYTES;

/// Socket with per-operation timeouts.
pub trait Stream: Read + Write {
    /// Sets both read and write timeouts.
    fn set_timeouts(&self, timeout: Duration) -> io::Result<()>;
}

impl Stream for TcpStream {
    fn set_timeouts(&self, timeout: Duration) -> io::Result<()> {
        self.set_read_timeout(Some(timeout))?;
        self.set_write_timeout(Some(timeout))
    }
}

/// Opens one connection within `timeout`.
pub trait Connect {
    /// Connected stream type.
    type Stream: Stream;
    /// Opens a fresh connection.
    fn connect(&self, timeout: Duration) -> io::Result<Self::Stream>;
}

/// `127.0.0.1:<port>` over TCP only.
pub struct Loopback {
    /// Validated port.
    pub port: u16,
}

impl Connect for Loopback {
    type Stream = TcpStream;
    fn connect(&self, timeout: Duration) -> io::Result<TcpStream> {
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, self.port));
        TcpStream::connect_timeout(&addr, timeout)
    }
}

/// Private single-shot transport.
pub struct HttpTransport<C> {
    connect: C,
    port: u16,
}

impl<C: Connect> HttpTransport<C> {
    /// Transport for `port`; `connect` must target `127.0.0.1:port`.
    pub fn new(connect: C, port: u16) -> Self {
        Self { connect, port }
    }
}

impl<C: Connect> Transport for HttpTransport<C> {
    fn send(&self, request: &Request) -> Result<Reply, TransportFailure> {
        let wire = encode(request, self.port).ok_or(TransportFailure)?;
        let deadline = Instant::now() + EXCHANGE_TIMEOUT;
        let mut stream = self
            .connect
            .connect(remaining(deadline)?)
            .map_err(|_| TransportFailure)?;
        let raw = exchange_raw(&mut stream, &wire, deadline)?;
        let (body, index) = parse_reply(&raw, IndexPolicy::Nomad)?;
        let index = index.ok_or(TransportFailure)?;
        if modify_index(&body)? != index {
            return Err(TransportFailure);
        }
        remaining(deadline)?;
        Ok(Reply::new(200, body))
    }
}

/// Private projection of a positive variable body's `ModifyIndex`. Derived
/// deserialization rejects duplicates; strict body checks stay downstream.
#[derive(serde::Deserialize)]
struct ModifyIndexOnly {
    #[serde(rename = "ModifyIndex")]
    modify_index: u64,
}

/// `ModifyIndex` of a variable body; absent, malformed or duplicate refuses.
fn modify_index(body: &[u8]) -> Result<u64, TransportFailure> {
    serde_json::from_slice::<ModifyIndexOnly>(body)
        .map(|p| p.modify_index)
        .map_err(|_| TransportFailure)
}

/// Which index header, if any, the shared parser must require.
#[derive(Clone, Copy, PartialEq, Eq)]
enum IndexPolicy {
    None,
    Consul,
    Nomad,
}

/// Connects within `deadline` and performs one exchange, returning the
/// validated 200 body. Shared by every loopback transport.
pub(crate) fn send_wire(
    connect: &impl Connect,
    wire: &[u8],
    deadline: Instant,
) -> Result<Vec<u8>, TransportFailure> {
    let mut stream = connect
        .connect(remaining(deadline)?)
        .map_err(|_| TransportFailure)?;
    exchange_body(&mut stream, wire, deadline)
}

/// [`send_wire`] that also requires exactly one canonical positive decimal
/// `X-Consul-Index` header, returned with the body. Same deadline, cap,
/// status and framing rules; for indexed OpenGyoza single-key reads.
pub(crate) fn send_indexed(
    connect: &impl Connect,
    wire: &[u8],
    deadline: Instant,
) -> Result<(u64, Vec<u8>), TransportFailure> {
    let mut stream = connect
        .connect(remaining(deadline)?)
        .map_err(|_| TransportFailure)?;
    let raw = exchange_raw(&mut stream, wire, deadline)?;
    let (body, index) = parse_reply(&raw, IndexPolicy::Consul)?;
    remaining(deadline)?;
    Ok((index.ok_or(TransportFailure)?, body))
}

fn remaining(deadline: Instant) -> Result<Duration, TransportFailure> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        Err(TransportFailure)
    } else {
        Ok(left)
    }
}

fn valid_namespace(ns: &str) -> bool {
    let b = ns.as_bytes();
    let edge = |c: &u8| c.is_ascii_lowercase() || c.is_ascii_digit();
    !b.is_empty()
        && b.len() <= MAX_NAMESPACE_BYTES
        && b.first().is_some_and(edge)
        && b.last().is_some_and(edge)
        && b.iter().all(|c| edge(c) || *c == b'-')
}

fn valid_path(path: &str) -> bool {
    let Some(key) = path.strip_prefix(PATH_PREFIX) else {
        return false;
    };
    !key.is_empty()
        && key.split('/').all(|s| {
            !s.is_empty()
                && s.bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-' || c == b'_')
        })
}

/// Builds the exact request bytes, or `None` for anything but a bodiless
/// `GET` of a validated backend path with exactly one valid namespace.
pub fn encode(request: &Request, port: u16) -> Option<Vec<u8>> {
    if request.method() != Method::Get || request.body().is_some() || !valid_path(request.path()) {
        return None;
    }
    let [(name, ns)] = request.query() else {
        return None;
    };
    if *name != "namespace" || !valid_namespace(ns) {
        return None;
    }
    Some(
        format!(
            "GET {}?namespace={ns} HTTP/1.0\r\nHost: 127.0.0.1:{port}\r\nAccept: application/json\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n",
            request.path()
        )
        .into_bytes(),
    )
}

/// Writes `wire` and reads one complete reply before `deadline`.
#[cfg(test)]
pub fn exchange(
    stream: &mut impl Stream,
    wire: &[u8],
    deadline: Instant,
) -> Result<Reply, TransportFailure> {
    exchange_body(stream, wire, deadline).map(|body| Reply::new(200, body))
}

/// [`exchange`] returning the raw validated body.
pub(crate) fn exchange_body(
    stream: &mut impl Stream,
    wire: &[u8],
    deadline: Instant,
) -> Result<Vec<u8>, TransportFailure> {
    let raw = exchange_raw(stream, wire, deadline)?;
    let body = parse_body(&raw)?;
    remaining(deadline)?;
    Ok(body)
}

/// Writes `wire` and reads the raw bounded reply until EOF before `deadline`.
fn exchange_raw(
    stream: &mut impl Stream,
    wire: &[u8],
    deadline: Instant,
) -> Result<Vec<u8>, TransportFailure> {
    let mut sent = 0;
    while sent < wire.len() {
        stream
            .set_timeouts(remaining(deadline)?)
            .map_err(|_| TransportFailure)?;
        match stream.write(&wire[sent..]) {
            Ok(0) => return Err(TransportFailure),
            Ok(n) => sent += n,
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(_) => return Err(TransportFailure),
        }
    }
    stream
        .set_timeouts(remaining(deadline)?)
        .map_err(|_| TransportFailure)?;
    stream.flush().map_err(|_| TransportFailure)?;

    let cap = MAX_HEADER_BYTES + MAX_REPLY_BYTES;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        stream
            .set_timeouts(remaining(deadline)?)
            .map_err(|_| TransportFailure)?;
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if buf.len() > cap {
                    return Err(TransportFailure);
                }
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(_) => return Err(TransportFailure),
        }
    }
    remaining(deadline)?;
    Ok(buf)
}

/// Parses one complete, EOF-terminated reply.
#[cfg(test)]
pub fn parse(raw: &[u8]) -> Result<Reply, TransportFailure> {
    parse_body(raw).map(|body| Reply::new(200, body))
}

/// [`parse`] returning the raw validated 200 body.
pub(crate) fn parse_body(raw: &[u8]) -> Result<Vec<u8>, TransportFailure> {
    parse_reply(raw, IndexPolicy::None).map(|(body, _)| body)
}

/// Canonical positive ASCII decimal `u64`: no sign, padding or leading zero.
fn canonical_index(value: &str) -> Option<u64> {
    let b = value.as_bytes();
    if b.is_empty() || b[0] == b'0' || !b.iter().all(u8::is_ascii_digit) {
        return None;
    }
    value.parse::<u64>().ok()
}

/// Shared parser. The header selected by `policy` (`X-Consul-Index` or
/// `X-Nomad-Index`) must be a [`canonical_index`] and appear at most once;
/// the other one, and both under [`IndexPolicy::None`], are ignored.
fn parse_reply(
    raw: &[u8],
    policy: IndexPolicy,
) -> Result<(Vec<u8>, Option<u64>), TransportFailure> {
    let mut index = None;
    let head_len = raw
        .windows(4)
        .take(MAX_HEADER_BYTES - 3)
        .position(|w| w == b"\r\n\r\n")
        .ok_or(TransportFailure)?;
    let head = std::str::from_utf8(&raw[..head_len]).map_err(|_| TransportFailure)?;
    let body = &raw[head_len + 4..];
    let mut lines = head.split("\r\n");
    let status = lines.next().ok_or(TransportFailure)?;
    let rest = status
        .strip_prefix("HTTP/1.0 ")
        .or_else(|| status.strip_prefix("HTTP/1.1 "))
        .ok_or(TransportFailure)?;
    if !rest.starts_with("200 ") || !rest.bytes().all(|b| (0x20..=0x7e).contains(&b)) {
        return Err(TransportFailure);
    }
    let mut length = None;
    for line in lines {
        if line
            .bytes()
            .any(|c| c == b'\r' || c == b'\n' || (c < 0x20 && c != b'\t') || c == 0x7f)
        {
            return Err(TransportFailure);
        }
        let (name, value) = line.split_once(':').ok_or(TransportFailure)?;
        if name.is_empty() || !name.bytes().all(token) {
            return Err(TransportFailure);
        }
        let value = value.trim_matches(|c| c == ' ' || c == '\t');
        match name.to_ascii_lowercase().as_str() {
            "transfer-encoding" | "content-encoding" | "x-nomad-nexttoken" | "location" => {
                return Err(TransportFailure);
            }
            "content-length" => {
                if length.is_some()
                    || value.is_empty()
                    || value.len() > 6
                    || !value.bytes().all(|c| c.is_ascii_digit())
                {
                    return Err(TransportFailure);
                }
                length = Some(value.parse::<usize>().map_err(|_| TransportFailure)?);
            }
            "x-consul-index" if policy == IndexPolicy::Consul => {
                if index.is_some() {
                    return Err(TransportFailure);
                }
                index = Some(canonical_index(value).ok_or(TransportFailure)?);
            }
            "x-nomad-index" if policy == IndexPolicy::Nomad => {
                if index.is_some() {
                    return Err(TransportFailure);
                }
                index = Some(canonical_index(value).ok_or(TransportFailure)?);
            }
            _ => {}
        }
    }
    if (length.is_none() && !status.starts_with("HTTP/1.0 "))
        || body.len() > MAX_REPLY_BYTES
        || length.is_some_and(|n| n != body.len())
    {
        return Err(TransportFailure);
    }
    Ok((body.to_vec(), index))
}

fn token(c: u8) -> bool {
    c.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&c)
}
