//! Single-slot race probe for test fixtures only.
//!
//! Runs [`drbd_csi_store::conformance::single_slot_race`] against one fixed
//! never-deleted scratch key. Assumptions, none established here: the
//! namespace is a fresh disposable test namespace used by nothing else, the
//! key has never been created there, and the service is a single
//! linearizable server. A pass is synthetic contention evidence only; it is
//! never slot authority and never wired into production.

use drbd_csi_store::WriteError as StoreWriteError;
use drbd_csi_store::conformance::{
    AdoptionOutcome, SlotProbeFailed, adoption_race, pair_race, pair_takeover, single_slot_race,
};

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

    /// Runs [`drbd_csi_store::conformance::pair_race`] on its fixed keys,
    /// relative to [`super::SCRATCH_PREFIX`]. Same assumptions as
    /// [`Self::probe_slot_race`]: a fresh exclusive disposable namespace,
    /// never-created keys, a single linearizable server. Only a true
    /// conflict maps to `Conflict`; every other write failure is ambiguous.
    /// Unreadable, denied or 404 reads fail; absence is never inferred.
    pub fn probe_pair_race(&self) -> Result<(), SlotProbeFailed> {
        let map = |result: Result<_, WriteError>| match result {
            Ok(revision) => Ok(revision),
            Err(WriteError::Conflict) => Err(StoreWriteError::Conflict),
            Err(_) => Err(StoreWriteError::Ambiguous),
        };
        pair_race(
            |key, record| map(self.create(key, record)),
            |key, record, expected| map(self.update(key, record, expected)),
            |key| match self.get(key) {
                Ok(Observation::Found { record, revision }) => Some((record, revision)),
                _ => None,
            },
        )
    }

    /// Runs [`drbd_csi_store::conformance::pair_takeover`] on its fixed keys,
    /// relative to [`super::SCRATCH_PREFIX`], with the same assumptions and
    /// error mapping as [`Self::probe_pair_race`]. The interrupted publisher
    /// and elapsed takeover timeout are simulated by the fixed interleaving;
    /// no real timer, epoch authority or ACL is involved.
    pub fn probe_pair_takeover(&self) -> Result<(), SlotProbeFailed> {
        let map = |result: Result<_, WriteError>| match result {
            Ok(revision) => Ok(revision),
            Err(WriteError::Conflict) => Err(StoreWriteError::Conflict),
            Err(_) => Err(StoreWriteError::Ambiguous),
        };
        pair_takeover(
            |key, record| map(self.create(key, record)),
            |key, record, expected| map(self.update(key, record, expected)),
            |key| match self.get(key) {
                Ok(Observation::Found { record, revision }) => Some((record, revision)),
                _ => None,
            },
        )
    }

    /// Runs [`drbd_csi_store::conformance::adoption_race`] on its fixed keys,
    /// relative to [`super::SCRATCH_PREFIX`], with the same assumptions and
    /// error mapping as [`Self::probe_pair_takeover`]. Its keys overlap that
    /// probe's, so it needs its own fresh namespace. The orphan timeout is
    /// simulated; no real timer, allocator authority or ACL is involved.
    pub fn probe_adoption_race(&self) -> Result<AdoptionOutcome, SlotProbeFailed> {
        let map = |result: Result<_, WriteError>| match result {
            Ok(revision) => Ok(revision),
            Err(WriteError::Conflict) => Err(StoreWriteError::Conflict),
            Err(_) => Err(StoreWriteError::Ambiguous),
        };
        adoption_race(
            |key, record| map(self.create(key, record)),
            |key, record, expected| map(self.update(key, record, expected)),
            |key| match self.get(key) {
                Ok(Observation::Found { record, revision }) => Some((record, revision)),
                _ => None,
            },
        )
    }
}

#[cfg(test)]
mod pair_tests {
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    use serde_json::{Value, json};

    use super::super::{Method, Reply, Request, TransportFailure};
    use super::*;

    const NS: &str = "pair-test";

    #[derive(Default)]
    struct State {
        vars: BTreeMap<String, (String, u64)>,
        next: u64,
        puts: usize,
        gets: usize,
    }

    /// Thread-safe multi-key Variables service.
    #[derive(Default)]
    struct Multi(Mutex<State>);

    impl Transport for Multi {
        fn send(&self, request: &Request) -> Result<Reply, TransportFailure> {
            let path = request.path().strip_prefix("/v1/var/").unwrap().to_owned();
            assert_eq!(request.query()[0], ("namespace", NS.to_owned()));
            let mut s = self.0.lock().unwrap();
            let body = |hex: &str, index: u64| {
                serde_json::to_vec(&json!({
                    "Namespace": NS,
                    "Path": path,
                    "ModifyIndex": index,
                    "Items": { "record": hex },
                }))
                .unwrap()
            };
            match request.method() {
                Method::Get => {
                    s.gets += 1;
                    Ok(match s.vars.get(&path) {
                        Some((hex, index)) => Reply::new(200, body(hex, *index)),
                        None => Reply::new(404, Vec::new()),
                    })
                }
                Method::Put => {
                    s.puts += 1;
                    let cas: u64 = request.query()[1].1.parse().unwrap();
                    let sent: Value = serde_json::from_slice(request.body().unwrap()).unwrap();
                    let hex = sent["Items"]["record"].as_str().unwrap().to_owned();
                    let applies = match s.vars.get(&path) {
                        None => cas == 0,
                        Some((_, index)) => cas == *index,
                    };
                    if !applies {
                        return Ok(Reply::new(409, Vec::new()));
                    }
                    s.next += 1;
                    let index = s.next + 100;
                    s.vars.insert(path.clone(), (hex.clone(), index));
                    Ok(Reply::new(200, body(&hex, index)))
                }
            }
        }
    }

    #[test]
    fn pair_race_passes_then_reuse_is_rejected() {
        let v = Variables::new(NS, Multi::default()).unwrap();
        assert_eq!(v.probe_pair_race(), Ok(()));
        let (puts, gets) = {
            let s = v.transport().0.lock().unwrap();
            (s.puts, s.gets)
        };
        // 4 creates, 2 contenders, port hold, ready; 3 pre-reads, 4 final.
        assert_eq!((puts, gets), (8, 7));
        assert_eq!(v.probe_pair_race(), Err(SlotProbeFailed));
        let s = v.transport().0.lock().unwrap();
        // Only the refused first create was sent.
        assert_eq!((s.puts, s.gets), (puts + 1, gets));
    }

    #[test]
    fn pair_takeover_passes_then_reuse_is_rejected() {
        let v = Variables::new(NS, Multi::default()).unwrap();
        assert_eq!(v.probe_pair_takeover(), Ok(()));
        let (puts, gets) = {
            let s = v.transport().0.lock().unwrap();
            (s.puts, s.gets)
        };
        // 3 creates, 2 holds, pending2, stale ready, 2 adoptions, 2 stale
        // sweeps, ready2; 2 pins, sweeper reread, 3 pre-ready, 3 final.
        assert_eq!((puts, gets), (12, 9));
        assert_eq!(v.probe_pair_takeover(), Err(SlotProbeFailed));
        let s = v.transport().0.lock().unwrap();
        assert_eq!((s.puts, s.gets), (puts + 1, gets));
    }

    #[test]
    fn adoption_race_has_one_winner_then_reuse_is_rejected() {
        let v = Variables::new(NS, Multi::default()).unwrap();
        let outcome = v.probe_adoption_race().expect("clean race");
        let (puts, gets) = {
            let s = v.transport().0.lock().unwrap();
            (s.puts, s.gets)
        };
        // Prefix: 3 creates, 2 holds, pending2, stale ready, minor adoption;
        // 2 racers. Reads: 2 pins, sweeper reread, 2 orphan observations,
        // 3 post-race. Adoption adds ready2 and 3 final reads.
        let expected = match outcome {
            AdoptionOutcome::Adopted => (11, 11),
            AdoptionOutcome::Swept => (10, 8),
        };
        assert_eq!((puts, gets), expected);
        {
            let s = v.transport().0.lock().unwrap();
            let volume = &s.vars["drbd-csi-scratch/volumes/takeover"].0;
            let ready = volume.contains(&hex("state=ready"));
            assert_eq!(ready, outcome == AdoptionOutcome::Adopted);
        }
        assert_eq!(v.probe_adoption_race(), Err(SlotProbeFailed));
        let s = v.transport().0.lock().unwrap();
        assert_eq!((s.puts, s.gets), (puts + 1, gets));
    }

    fn hex(text: &str) -> String {
        text.bytes().map(|b| format!("{b:02x}")).collect()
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
