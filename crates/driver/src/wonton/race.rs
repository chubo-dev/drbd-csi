//! Single-slot race probe for test fixtures only.
//!
//! Runs [`drbd_csi_store::conformance::single_slot_race`] against one fixed
//! never-deleted scratch key. Assumptions, none established here: the
//! namespace is a fresh disposable test namespace used by nothing else, the
//! key has never been created there, and the service is a single
//! linearizable server. A pass is synthetic contention evidence only; it is
//! never slot authority and never wired into production.

use drbd_csi_store::WriteError as StoreWriteError;
use drbd_csi_store::conformance::{SlotProbeFailed, single_slot_race};

use super::{Observation, Transport, Variables, WriteError};

/// Fixed probe key, relative to [`super::SCRATCH_PREFIX`].
pub const RACE_KEY: &str = "slots/minor/1000";

impl<T: Transport + Sync> Variables<T> {
    /// Creates [`RACE_KEY`] as free exactly once, then races conditional
    /// updates on it. A preexisting key, any non-conflict write failure, a
    /// missing or denied read, or any unexpected outcome fails. A 404 is
    /// never treated as absence. No cleanup or retry is attempted.
    pub fn probe_slot_race(&self) -> Result<(), SlotProbeFailed> {
        let free = self
            .create(RACE_KEY, b"free")
            .map_err(|_| SlotProbeFailed)?;
        single_slot_race(
            &free,
            |record, expected| match self.update(RACE_KEY, record, expected) {
                Ok(revision) => Ok(revision),
                Err(WriteError::Conflict) => Err(StoreWriteError::Conflict),
                Err(_) => Err(StoreWriteError::Ambiguous),
            },
            || match self.get(RACE_KEY) {
                Ok(Observation::Found { record, revision }) => Some((record, revision)),
                _ => None,
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use serde_json::{Value, json};

    use super::super::{Method, Reply, Request, TransportFailure};
    use super::*;

    const NS: &str = "race-test";
    const PATH: &str = "drbd-csi-scratch/slots/minor/1000";

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Fault {
        None,
        /// First applied update loses its reply.
        LoseFirstAppliedReply,
        /// Reads report a different record.
        WrongReadback,
    }

    struct State {
        var: Option<(String, u64)>,
        next: u64,
        requests: Vec<(Method, u64)>,
        lost: bool,
    }

    /// Thread-safe single-key Variables service.
    struct Sync1 {
        fault: Fault,
        state: Mutex<State>,
    }

    impl Sync1 {
        fn new(fault: Fault) -> Self {
            Self {
                fault,
                state: Mutex::new(State {
                    var: None,
                    next: 100,
                    requests: Vec::new(),
                    lost: false,
                }),
            }
        }

        fn requests(&self) -> Vec<(Method, u64)> {
            self.state.lock().unwrap().requests.clone()
        }
    }

    fn var(hex: &str, index: u64) -> Vec<u8> {
        serde_json::to_vec(&json!({
            "Namespace": NS,
            "Path": PATH,
            "ModifyIndex": index,
            "Items": { "record": hex },
        }))
        .unwrap()
    }

    impl Transport for Sync1 {
        fn send(&self, request: &Request) -> Result<Reply, TransportFailure> {
            assert_eq!(request.path(), format!("/v1/var/{PATH}"));
            assert_eq!(request.query()[0], ("namespace", NS.to_owned()));
            let mut s = self.state.lock().unwrap();
            match request.method() {
                Method::Get => {
                    s.requests.push((Method::Get, 0));
                    Ok(match &s.var {
                        Some((_, index)) if self.fault == Fault::WrongReadback => {
                            Reply::new(200, var("00", *index))
                        }
                        Some((hex, index)) => Reply::new(200, var(hex, *index)),
                        None => Reply::new(404, Vec::new()),
                    })
                }
                Method::Put => {
                    let cas: u64 = request.query()[1].1.parse().unwrap();
                    s.requests.push((Method::Put, cas));
                    let body: Value = serde_json::from_slice(request.body().unwrap()).unwrap();
                    let hex = body["Items"]["record"].as_str().unwrap().to_owned();
                    let applies = match &s.var {
                        None => cas == 0,
                        Some((_, index)) => cas == *index,
                    };
                    if !applies {
                        return Ok(Reply::new(409, Vec::new()));
                    }
                    s.next += 1;
                    let index = s.next;
                    s.var = Some((hex.clone(), index));
                    if cas != 0 && self.fault == Fault::LoseFirstAppliedReply && !s.lost {
                        s.lost = true;
                        return Err(TransportFailure);
                    }
                    Ok(Reply::new(200, var(&hex, index)))
                }
            }
        }
    }

    fn puts(requests: &[(Method, u64)]) -> usize {
        requests.iter().filter(|(m, _)| *m == Method::Put).count()
    }

    #[test]
    fn clean_race_passes_then_second_invocation_fails() {
        let v = Variables::new(NS, Sync1::new(Fault::None)).unwrap();
        assert_eq!(v.probe_slot_race(), Ok(()));
        let first = v.transport().requests();
        // create + 8 contenders + stale check, then one read.
        assert_eq!(puts(&first), 10);
        assert_eq!(first.last().unwrap().0, Method::Get);
        assert_eq!(v.probe_slot_race(), Err(SlotProbeFailed));
        // Only the refused create was sent; no follow-up.
        assert_eq!(v.transport().requests().len(), first.len() + 1);
    }

    #[test]
    fn preexisting_slot_fails_without_follow_up() {
        let v = Variables::new(NS, Sync1::new(Fault::None)).unwrap();
        v.create(RACE_KEY, b"other").unwrap();
        assert_eq!(v.probe_slot_race(), Err(SlotProbeFailed));
        assert_eq!(
            v.transport().requests(),
            vec![(Method::Put, 0), (Method::Put, 0)]
        );
    }

    #[test]
    fn lost_applied_reply_fails_without_stale_write_or_read() {
        let v = Variables::new(NS, Sync1::new(Fault::LoseFirstAppliedReply)).unwrap();
        assert_eq!(v.probe_slot_race(), Err(SlotProbeFailed));
        let requests = v.transport().requests();
        assert_eq!(requests.len(), 1 + 8);
        assert!(requests.iter().all(|(m, _)| *m == Method::Put));
    }

    #[test]
    fn wrong_readback_fails() {
        let v = Variables::new(NS, Sync1::new(Fault::WrongReadback)).unwrap();
        assert_eq!(v.probe_slot_race(), Err(SlotProbeFailed));
        assert_eq!(puts(&v.transport().requests()), 10);
    }
}
