//! Shared list-to-watch handoff for one scratch reader.
//!
//! [`HintStream`] consumes one unpoisoned [`ScanSession`] and serves a
//! literal relative key prefix as `drbd_csi_store` [`Page`]s followed by
//! [`Changes`]. Pages read values of the session's held scan; watches call
//! [`ScanSession::poll_dirty`] against that same scan, so anything written
//! while the pages were read is reported by the first watch.
//!
//! Cursors and tokens are sequential positions bound to the caller's stream
//! id. They are not secrets and grant nothing. Hints only: no StateStore,
//! no authority and no proof of absence.

use std::fmt;

use drbd_csi_store::{Changes, Cursor, Item, ListError, Page, WatchError, WatchToken};

use super::super::super::MAX_KEY_BYTES;
use super::{Gap, READ_BATCH_ROWS, ScanSession, Transport, read_at, read_epoch};

const CURSOR_DOMAIN: [u8; 4] = *b"hsc1";
const TOKEN_DOMAIN: [u8; 4] = *b"hst1";

/// `domain || stream id || big-endian position`.
fn encode(domain: [u8; 4], id: &[u8; 16], position: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(28);
    out.extend_from_slice(&domain);
    out.extend_from_slice(id);
    out.extend_from_slice(&position.to_be_bytes());
    out
}

enum Phase {
    /// Nothing listed yet; only `list(None)` is accepted.
    Fresh,
    /// Next page number expected in the cursor and its first entry offset.
    Listing { page: u64, offset: usize },
    /// Listing done; only the token at `seq` is accepted.
    Watching { seq: u64 },
    /// Terminated by a failure. No further I/O.
    Dead,
}

/// One reader's list-then-watch stream over a literal relative prefix.
///
/// Single reader per stream: cursors and tokens are accepted only at the
/// exact held position, so a second reader just gets
/// [`ListError::Expired`] / [`WatchError::Gap`]. Foreign, repeated,
/// out-of-order or premature calls fail without I/O and without changing
/// the stream. Any I/O or continuity failure terminates the stream; later
/// calls fail without I/O. Nothing is retried. Opaque and redacted.
pub struct HintStream<'a, T> {
    session: ScanSession<'a, T>,
    prefix: String,
    id: [u8; 16],
    /// Matching entries of the held scan: `start..end`.
    start: usize,
    end: usize,
    phase: Phase,
}

impl<T> fmt::Debug for HintStream<'_, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let phase = match self.phase {
            Phase::Fresh => "fresh",
            Phase::Listing { .. } => "listing",
            Phase::Watching { .. } => "watching",
            Phase::Dead => "dead",
        };
        f.debug_struct("HintStream")
            .field("phase", &phase)
            .finish_non_exhaustive()
    }
}

impl<'a, T: Transport> HintStream<'a, T> {
    /// Takes over an unpoisoned `session`. Sends nothing.
    ///
    /// `prefix` is matched literally with `starts_with` against relative
    /// keys (pass a directory ending in `/` to exclude siblings), may be
    /// empty, is at most [`MAX_KEY_BYTES`] and is never sent.
    ///
    /// `stream_id` must be nonzero and caller-guaranteed fresh and unique
    /// per stream, including across process restarts, so that cursors and
    /// tokens of any other stream are rejected. It is not a secret and
    /// grants nothing.
    ///
    /// [`Gap::Invalid`] for a poisoned session, zero id or long prefix.
    pub fn new(
        session: ScanSession<'a, T>,
        prefix: &str,
        stream_id: [u8; 16],
    ) -> Result<Self, Gap> {
        if session.poisoned || stream_id == [0; 16] || prefix.len() > MAX_KEY_BYTES {
            return Err(Gap::Invalid);
        }
        let entries = &session.scan.entries;
        // Keys sharing a literal prefix are contiguous in sorted order.
        let start = entries.partition_point(|(k, _)| k.as_str() < prefix);
        let end = start
            + entries[start..]
                .iter()
                .take_while(|(k, _)| k.starts_with(prefix))
                .count();
        Ok(Self {
            session,
            prefix: prefix.to_owned(),
            id: stream_id,
            start,
            end,
            phase: Phase::Fresh,
        })
    }

    /// Returns the next page of matching values in key order.
    ///
    /// Starts exactly once with `None`; afterwards only the exact `next`
    /// cursor of the previous page is accepted, else [`ListError::Expired`]
    /// without I/O or advancing. Each page holds up to [`READ_BATCH_ROWS`]
    /// matching entries of the held scan, read with a pinned epoch `get`,
    /// one `get` per key (never for non-matching keys) and a closing pinned
    /// epoch `get`. An empty first page is sent without I/O. Only the first
    /// page carries a token, tied to the initial scan.
    ///
    /// Any read failure, value drift or epoch change returns
    /// [`ListError::Unavailable`], no partial page, and terminates the
    /// stream; later calls return [`ListError::Expired`] without I/O.
    pub fn list(&mut self, cursor: Option<&Cursor>) -> Result<Page, ListError> {
        let (page, offset) = match (&self.phase, cursor) {
            (Phase::Fresh, None) => (0, self.start),
            (Phase::Listing { page, offset }, Some(c))
                if c.as_bytes() == encode(CURSOR_DOMAIN, &self.id, *page).as_slice() =>
            {
                (*page, *offset)
            }
            _ => return Err(ListError::Expired),
        };
        self.phase = Phase::Dead;
        let end = self.end.min(offset.saturating_add(READ_BATCH_ROWS));
        let items = if offset < end {
            self.read(offset, end).map_err(|_| ListError::Unavailable)?
        } else {
            Vec::new()
        };
        let token = (page == 0).then(|| WatchToken::from_bytes(encode(TOKEN_DOMAIN, &self.id, 0)));
        let next = if end < self.end {
            let n = page.checked_add(1).ok_or(ListError::Unavailable)?;
            self.phase = Phase::Listing {
                page: n,
                offset: end,
            };
            Some(Cursor::from_bytes(encode(CURSOR_DOMAIN, &self.id, n)))
        } else {
            self.phase = Phase::Watching { seq: 0 };
            None
        };
        Ok(Page { items, next, token })
    }

    /// Reports matching keys changed since `token`.
    ///
    /// Accepted only after the final page and only for the exact held token,
    /// else [`WatchError::Gap`] without I/O or advancing. Runs one
    /// [`ScanSession::poll_dirty`] (nonblocking) and keeps the keys under
    /// this stream's prefix, sorted and unique. Every success returns a new
    /// token; the old one is then rejected.
    ///
    /// Any poll failure, including interruption, returns
    /// [`WatchError::Gap`] and terminates the stream. Never infers absence.
    pub fn watch(&mut self, token: &WatchToken) -> Result<Changes, WatchError> {
        let Phase::Watching { seq } = self.phase else {
            return Err(WatchError::Gap);
        };
        if token.as_bytes() != encode(TOKEN_DOMAIN, &self.id, seq).as_slice() {
            return Err(WatchError::Gap);
        }
        self.phase = Phase::Dead;
        let next = seq.checked_add(1).ok_or(WatchError::Gap)?;
        let changes = self.session.poll_dirty().map_err(|_| WatchError::Gap)?;
        let dirty = changes.under(&self.prefix).map(str::to_owned).collect();
        self.phase = Phase::Watching { seq: next };
        Ok(Changes {
            dirty,
            token: WatchToken::from_bytes(encode(TOKEN_DOMAIN, &self.id, next)),
        })
    }

    /// Reads entries `from..to` of the held scan, bracketed by pinned epoch
    /// reads. Poisons the session on any error.
    fn read(&mut self, from: usize, to: usize) -> Result<Vec<Item>, Gap> {
        let s = &mut self.session;
        if s.poisoned {
            return Err(Gap::Invalid);
        }
        s.poisoned = true;
        read_epoch(s.vars, &s.expected, Some(&s.revision))?;
        let mut out = Vec::with_capacity(to - from);
        for (key, want) in &s.scan.entries[from..to] {
            let r = read_at(s.vars, key, want)?;
            out.push(Item {
                key: r.key().to_owned(),
                record: r.record().to_vec(),
                revision: r.revision().clone(),
            });
        }
        read_epoch(s.vars, &s.expected, Some(&s.revision))?;
        s.poisoned = false;
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::VecDeque;
    use std::num::NonZeroU64;

    use super::super::super::super::{
        Reply, Request, TransportFailure, Variables, encode_revision, hex_encode,
    };
    use super::super::EPOCH_PATH;
    use super::*;

    const NS: &str = "scratch";
    const EPOCH: [u8; 16] = *b"epoch-CANARY-000";
    const ID: [u8; 16] = *b"stream-CANARY-01";
    const OTHER: [u8; 16] = *b"stream-OTHER-001";

    type R = Result<Reply, TransportFailure>;

    #[derive(Default)]
    struct Script {
        replies: RefCell<VecDeque<R>>,
        sent: RefCell<Vec<Request>>,
    }

    impl Script {
        fn push(&self, r: R) {
            self.replies.borrow_mut().push_back(r);
        }
        fn count(&self) -> usize {
            self.sent.borrow().len()
        }
    }

    impl Transport for Script {
        fn send(&self, request: &Request) -> R {
            self.sent.borrow_mut().push(request.clone());
            self.replies
                .borrow_mut()
                .pop_front()
                .expect("unscripted send")
        }
    }

    fn epoch_at(create: u64, modify: u64) -> R {
        Ok(Reply::indexed(
            200,
            format!(
                r#"{{"Namespace":"{NS}","Path":"{EPOCH_PATH}","CreateIndex":{create},"ModifyIndex":{modify},"Items":{{"record":"{}"}}}}"#,
                hex_encode(&EPOCH)
            )
            .into_bytes(),
            modify,
        ))
    }

    fn epoch() -> R {
        epoch_at(5, 5)
    }

    fn var_at(key: &str, record: &[u8], modify: u64) -> R {
        Ok(Reply::indexed(
            200,
            format!(
                r#"{{"Namespace":"{NS}","Path":"{}","CreateIndex":3,"ModifyIndex":{modify},"Items":{{"record":"{}"}}}}"#,
                full(key),
                hex_encode(record)
            )
            .into_bytes(),
            modify,
        ))
    }

    fn full(key: &str) -> String {
        format!("drbd-csi-scratch/{key}")
    }

    fn dk(i: usize) -> String {
        format!("d/k{i:05}")
    }

    /// 101 keys under `d/` plus siblings `c`, `dx` and `e/k`, all (3,7).
    fn base() -> Vec<(String, u64, u64)> {
        let mut v: Vec<_> = (0..101).map(|i| (full(&dk(i)), 3, 7)).collect();
        for s in ["c", "dx", "e/k"] {
            v.push((full(s), 3, 7));
        }
        v
    }

    /// Epoch get, nonblocking pages of 100 with observed tokens, epoch get.
    fn listing(rows: &[(String, u64, u64)], index: u64) -> Vec<R> {
        let mut all = rows.to_vec();
        all.push((EPOCH_PATH.to_owned(), 5, 5));
        all.sort();
        let chunks: Vec<_> = all.chunks(100).collect();
        let mut out = vec![epoch()];
        for (i, c) in chunks.iter().enumerate() {
            let body = c
                .iter()
                .map(|(p, cr, m)| {
                    format!(
                        r#"{{"Namespace":"{NS}","Path":"{p}","CreateIndex":{cr},"ModifyIndex":{m}}}"#
                    )
                })
                .collect::<Vec<_>>()
                .join(",");
            let next = chunks.get(i + 1).map(|n| format!("{NS}.{}", n[0].0));
            out.push(Ok(Reply::paged(
                200,
                format!("[{body}]").into_bytes(),
                index,
                next,
            )));
        }
        out.push(epoch());
        out
    }

    fn push_all(s: &Script, rs: Vec<R>) {
        rs.into_iter().for_each(|r| s.push(r));
    }

    fn push_batch(s: &Script, from: usize, to: usize) {
        s.push(epoch());
        for i in from..to {
            s.push(var_at(&dk(i), format!("v{i}").as_bytes(), 7));
        }
        s.push(epoch());
    }

    fn open<'v, 's>(
        vars: &'v Variables<&'s Script>,
        s: &Script,
        prefix: &str,
    ) -> HintStream<'v, &'s Script> {
        push_all(s, listing(&base(), 40));
        let sess = vars.scan_session(EPOCH).expect("open");
        HintStream::new(sess, prefix, ID).expect("stream")
    }

    fn tok(id: &[u8; 16], seq: u64) -> WatchToken {
        WatchToken::from_bytes(encode(TOKEN_DOMAIN, id, seq))
    }

    fn cur(id: &[u8; 16], page: u64) -> Cursor {
        Cursor::from_bytes(encode(CURSOR_DOMAIN, id, page))
    }

    #[test]
    fn list_then_watch_through_101_values() {
        let s = Script::default();
        let vars = Variables::new(NS, &s).unwrap();
        let mut hs = open(&vars, &s, "d/");

        // Premature calls: no I/O, no advance.
        let n = s.count();
        assert_eq!(hs.watch(&tok(&ID, 0)), Err(WatchError::Gap));
        assert_eq!(hs.list(Some(&cur(&ID, 1))), Err(ListError::Expired));
        assert_eq!(s.count(), n);

        push_batch(&s, 0, 100);
        let p1 = hs.list(None).expect("first page");
        assert_eq!(p1.items.len(), 100);
        for (i, it) in p1.items.iter().enumerate() {
            assert_eq!(it.key, dk(i));
            assert_eq!(it.record, format!("v{i}").into_bytes());
            assert_eq!(
                it.revision,
                encode_revision(NS, &full(&dk(i)), NonZeroU64::new(7).unwrap())
            );
        }
        {
            let sent = s.sent.borrow();
            let paths: Vec<&str> = sent[n..].iter().map(|r| r.path()).collect();
            assert_eq!(paths.len(), 102);
            assert_eq!(paths[0], format!("/v1/var/{EPOCH_PATH}"));
            assert_eq!(paths[101], format!("/v1/var/{EPOCH_PATH}"));
            for (i, p) in paths[1..101].iter().enumerate() {
                assert_eq!(*p, format!("/v1/var/{}", full(&dk(i))));
            }
        }
        let token = p1.token.clone().expect("first-page token");
        let next = p1.next.clone().expect("cursor");

        // Wrong stream, repeated start, wrong domain, out of order, premature watch.
        let n = s.count();
        assert_eq!(hs.list(Some(&cur(&OTHER, 1))), Err(ListError::Expired));
        assert_eq!(hs.list(None), Err(ListError::Expired));
        assert_eq!(
            hs.list(Some(&Cursor::from_bytes(encode(TOKEN_DOMAIN, &ID, 1)))),
            Err(ListError::Expired)
        );
        assert_eq!(hs.list(Some(&cur(&ID, 2))), Err(ListError::Expired));
        assert_eq!(hs.list(Some(&cur(&ID, 0))), Err(ListError::Expired));
        assert_eq!(hs.watch(&token), Err(WatchError::Gap));
        assert_eq!(s.count(), n);

        push_batch(&s, 100, 101);
        let p2 = hs.list(Some(&next)).expect("final page");
        assert_eq!(p2.items.len(), 1);
        assert_eq!(p2.items[0].key, dk(100));
        assert_eq!(p2.next, None);
        assert_eq!(p2.token, None);
        assert_eq!(hs.list(Some(&next)), Err(ListError::Expired));
        assert_eq!(hs.watch(&tok(&OTHER, 0)), Err(WatchError::Gap));
        assert_eq!(hs.watch(&tok(&ID, 1)), Err(WatchError::Gap));
        assert_eq!(s.count(), n + 3);

        // Rewrite of the first listed key and an insertion sorting before
        // the page boundary, plus a sibling change outside the filter.
        let mut rows = base();
        rows[0].2 = 45;
        rows[101].2 = 47;
        rows.push((full("d/a"), 46, 46));
        push_all(&s, listing(&rows, 50));
        let c1 = hs.watch(&token).expect("first watch");
        let mut dirty = c1.dirty.clone();
        dirty.sort();
        assert_eq!(dirty, vec!["d/a".to_owned(), dk(0)]);

        let n = s.count();
        assert_eq!(hs.watch(&token), Err(WatchError::Gap));
        assert_eq!(s.count(), n);

        push_all(&s, listing(&rows, 50));
        let c2 = hs.watch(&c1.token).expect("quiet");
        assert!(c2.dirty.is_empty());
        assert_ne!(c2.token, c1.token);

        // Interrupted poll poisons and terminates.
        s.push(epoch());
        s.push(Err(TransportFailure));
        assert_eq!(hs.watch(&c2.token), Err(WatchError::Gap));
        let n = s.count();
        assert_eq!(hs.watch(&c2.token), Err(WatchError::Gap));
        assert_eq!(hs.list(None), Err(ListError::Expired));
        assert_eq!(s.count(), n);
        assert!(s.replies.borrow().is_empty());

        let dbg = format!("{hs:?} {:?} {:?}", c2.token, next);
        let own = format!("{hs:?}");
        for needle in ["CANARY", "d/", "stream-", NS] {
            assert!(!own.contains(needle), "{needle} leaked: {dbg}");
        }
    }

    /// Opens a `d/` stream and expects `list(None)` to fail on `replies`.
    fn first_list_fails(replies: Vec<R>) {
        let s = Script::default();
        let vars = Variables::new(NS, &s).unwrap();
        let mut hs = open(&vars, &s, "d/");
        let n = s.count() + replies.len();
        push_all(&s, replies);
        assert_eq!(hs.list(None), Err(ListError::Unavailable));
        assert_eq!(s.count(), n);
        assert!(s.replies.borrow().is_empty());
        assert_eq!(hs.list(None), Err(ListError::Expired));
        assert_eq!(hs.watch(&tok(&ID, 0)), Err(WatchError::Gap));
        assert_eq!(s.count(), n);
    }

    #[test]
    fn interrupted_or_changed_reads_terminate() {
        first_list_fails(vec![
            epoch(),
            var_at(&dk(0), b"v0", 7),
            Err(TransportFailure),
        ]);
        // Value drift.
        first_list_fails(vec![epoch(), var_at(&dk(0), b"v0", 8)]);
        // Epoch recreated at the opening or closing read.
        first_list_fails(vec![epoch_at(10, 10)]);
        let mut r = vec![epoch()];
        r.extend((0..100).map(|i| var_at(&dk(i), b"v", 7)));
        r.push(epoch_at(10, 10));
        first_list_fails(r);

        // Failure on the continuation page.
        let s = Script::default();
        let vars = Variables::new(NS, &s).unwrap();
        let mut hs = open(&vars, &s, "d/");
        push_batch(&s, 0, 100);
        let p1 = hs.list(None).unwrap();
        s.push(epoch());
        s.push(Err(TransportFailure));
        let next = p1.next.unwrap();
        assert_eq!(hs.list(Some(&next)), Err(ListError::Unavailable));
        let n = s.count();
        assert_eq!(hs.list(Some(&next)), Err(ListError::Expired));
        assert_eq!(hs.watch(&p1.token.unwrap()), Err(WatchError::Gap));
        assert_eq!(s.count(), n);
    }

    #[test]
    fn construction_and_empty_match() {
        let s = Script::default();
        let vars = Variables::new(NS, &s).unwrap();
        for (prefix, id) in [
            ("d/".to_owned(), [0; 16]),
            ("a".repeat(MAX_KEY_BYTES + 1), ID),
        ] {
            push_all(&s, listing(&base(), 40));
            let sess = vars.scan_session(EPOCH).unwrap();
            assert_eq!(HintStream::new(sess, &prefix, id).err(), Some(Gap::Invalid));
        }
        push_all(&s, listing(&base(), 40));
        let sess = vars.scan_session(EPOCH).unwrap();
        assert!(HintStream::new(sess, &"a".repeat(MAX_KEY_BYTES), ID).is_ok());

        // No matching keys: empty first page without I/O, then watch.
        let mut hs = open(&vars, &s, "zz/");
        let n = s.count();
        let p = hs.list(None).expect("empty");
        assert!(p.items.is_empty() && p.next.is_none());
        assert_eq!(s.count(), n);
        push_all(&s, listing(&base(), 40));
        let c = hs.watch(&p.token.unwrap()).expect("quiet");
        assert!(c.dirty.is_empty());
        assert!(s.replies.borrow().is_empty());
    }
}
