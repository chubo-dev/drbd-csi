//! Shared store conformance probes run through the real [`Kv`] adapter on one
//! disposable OpenGyoza scratch run.
//!
//! Precondition (caller's, not checked): `run` names a fresh, exclusive,
//! empty scratch prefix that is never restored, cleaned or shared. Transport
//! timing, no redirects and endpoint identity are also caller prerequisites.
//! Every call goes through a fresh [`Kv`] on a fresh `connect()` transport,
//! so concurrent contenders never share a lock over requests.

use std::sync::Mutex;

use drbd_csi_store::conformance::{
    SlotProbeFailed, adoption_race, create_get_update_probe, pair_race, pair_takeover,
    revisions_probe, single_slot_race, size_probe,
};
use drbd_csi_store::{Revision, WriteError};

use super::{Error, Kv, MAX_VALUE, Transport, Version};

/// Most distinct versions one run may hand out as revision tokens.
const INTERN_CAP: usize = 256;
const TOKEN_LEN: usize = 2;

/// Bounded per-run interner: equal versions map to equal tokens, distinct
/// versions never alias. Refuses on overflow, malformed tokens and poison.
struct Interner(Mutex<Vec<Version>>);

impl Interner {
    fn new() -> Self {
        Self(Mutex::new(Vec::new()))
    }

    fn token(&self, v: Version) -> Option<Revision> {
        let mut seen = self.0.lock().ok()?;
        let idx = match seen.iter().position(|s| *s == v) {
            Some(i) => i,
            None if seen.len() < INTERN_CAP => {
                seen.push(v);
                seen.len() - 1
            }
            None => return None,
        };
        let idx = u16::try_from(idx).ok()?;
        Some(Revision::from_bytes(idx.to_be_bytes().to_vec()))
    }

    fn version(&self, r: &Revision) -> Option<Version> {
        let b: [u8; TOKEN_LEN] = r.as_bytes().try_into().ok()?;
        let idx = usize::from(u16::from_be_bytes(b));
        self.0.lock().ok()?.get(idx).cloned()
    }
}

/// One scope (`one/` or `two/`) of the run, as shared-probe closures.
struct Scope<'a, F> {
    run: &'a str,
    scope: &'a str,
    connect: &'a F,
    tokens: &'a Interner,
}

impl<T: Transport, F: Fn() -> T + Sync> Scope<'_, F> {
    fn kv(&self) -> Option<Kv<T>> {
        Kv::new(self.run, (self.connect)()).ok()
    }

    fn key(&self, key: &str) -> String {
        format!("{}/{key}", self.scope)
    }

    fn map(
        &self,
        kv: &Kv<T>,
        key: &str,
        bytes: &[u8],
        prev: Option<&Version>,
        e: Error,
    ) -> WriteError {
        match e {
            Error::Conflict => WriteError::Conflict,
            Error::Invalid if bytes.len() > MAX_VALUE => match kv.full(key) {
                Ok(full) if prev.is_none_or(|v| v.key == full) => WriteError::TooLarge,
                _ => WriteError::Ambiguous,
            },
            _ => WriteError::Ambiguous,
        }
    }

    fn create(&self, key: &str, bytes: &[u8]) -> Result<Revision, WriteError> {
        let mut kv = self.kv().ok_or(WriteError::Ambiguous)?;
        let key = self.key(key);
        match kv.create(&key, bytes) {
            Ok(v) => self.tokens.token(v).ok_or(WriteError::Ambiguous),
            Err(e) => Err(self.map(&kv, &key, bytes, None, e)),
        }
    }

    fn update(&self, key: &str, bytes: &[u8], rev: &Revision) -> Result<Revision, WriteError> {
        let prev = self.tokens.version(rev).ok_or(WriteError::Ambiguous)?;
        let mut kv = self.kv().ok_or(WriteError::Ambiguous)?;
        let key = self.key(key);
        match kv.update(&key, bytes, &prev) {
            Ok(v) => self.tokens.token(v).ok_or(WriteError::Ambiguous),
            Err(e) => Err(self.map(&kv, &key, bytes, Some(&prev), e)),
        }
    }

    /// Never establishes absence: any refusal is just `None`.
    fn get(&self, key: &str) -> Option<(Vec<u8>, Revision)> {
        let (bytes, v) = self.kv()?.get(&self.key(key)).ok()?;
        Some((bytes, self.tokens.token(v)?))
    }
}

const SLOT: &str = "slot";
const SENTINEL: &[u8] = b"sentinel";

/// Runs seven shared conformance probes on scratch run `run`: under `one/`
/// basic, revisions, size, single-slot race, pair race and pair takeover;
/// under `two/` the adoption race. Stops at the first refusal with no retry
/// or cleanup. `run` must be fresh, exclusive and empty (see module docs).
pub fn probe_scratch<T: Transport>(
    run: &str,
    connect: impl Fn() -> T + Sync,
) -> Result<(), SlotProbeFailed> {
    let tokens = Interner::new();
    let one = Scope {
        run,
        scope: "one",
        connect: &connect,
        tokens: &tokens,
    };
    let two = Scope {
        run,
        scope: "two",
        connect: &connect,
        tokens: &tokens,
    };

    create_get_update_probe("basic/", one.c(), one.u(), one.g())?;
    revisions_probe("rev/", one.c(), one.u(), one.g())?;
    // No absence inference: the rejected key must accept a sentinel create.
    size_probe("size/", one.c(), one.u(), one.g(), |k| {
        one.create(k, SENTINEL)
            .map(|_| ())
            .map_err(|_| SlotProbeFailed)
    })?;
    let free = one.create(SLOT, b"free").map_err(|_| SlotProbeFailed)?;
    single_slot_race(&free, |b, r| one.update(SLOT, b, r), || one.get(SLOT))?;
    pair_race(one.c(), one.u(), one.g())?;
    pair_takeover(one.c(), one.u(), one.g())?;
    adoption_race(two.c(), two.u(), two.g()).map(|_| ())
}

impl<T: Transport, F: Fn() -> T + Sync> Scope<'_, F> {
    fn c(&self) -> impl Fn(&str, &[u8]) -> Result<Revision, WriteError> + '_ {
        move |k, b| self.create(k, b)
    }

    fn u(&self) -> impl Fn(&str, &[u8], &Revision) -> Result<Revision, WriteError> + Sync + '_ {
        move |k, b, r| self.update(k, b, r)
    }

    fn g(&self) -> impl Fn(&str) -> Option<(Vec<u8>, Revision)> + '_ {
        move |k| self.get(k)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Arc;

    use drbd_csi_store::Unavailable;
    use serde_json::{Value, json};

    use super::*;

    const RUN: &str = "0123456789abcdef0123456789abcdef";

    #[derive(Default)]
    struct State {
        index: u64,
        // full key -> (flags, encoded value, create, modify)
        kv: BTreeMap<String, (u64, String, u64, u64)>,
        calls: usize,
        drop_first_put: bool,
    }

    /// In-memory OpenGyoza: per-key CAS, same-value updates still advance,
    /// exact consistent GETs only.
    #[derive(Clone, Default)]
    struct Mem(Arc<Mutex<State>>);

    fn entry(k: &str, e: &(u64, String, u64, u64), value: bool) -> Value {
        json!({"LockIndex":0,"Key":k,"Flags":e.0,
            "Value": if value { json!(e.1) } else { Value::Null },
            "CreateIndex":e.2,"ModifyIndex":e.3})
    }

    impl Transport for Mem {
        fn send(
            &mut self,
            method: &str,
            path: &str,
            body: &[u8],
        ) -> Result<(u16, Vec<u8>), Unavailable> {
            let mut s = self.0.lock().unwrap();
            s.calls += 1;
            let ok = |v: Value| Ok((200, v.to_string().into_bytes()));
            match method {
                "GET" => {
                    let full = path
                        .strip_prefix("/v1/kv/")
                        .and_then(|p| p.strip_suffix("?consistent"));
                    match full.and_then(|f| s.kv.get(f).map(|e| (f, e))) {
                        Some((f, e)) => ok(json!([entry(f, e, true)])),
                        None => Ok((404, Vec::new())),
                    }
                }
                "PUT" if path == "/v1/txn" => {
                    let ops: Value = serde_json::from_slice(body).unwrap();
                    let cas = &ops[0]["KV"];
                    assert_eq!(cas["Verb"], "cas");
                    assert_eq!(ops[1]["KV"]["Verb"], "get");
                    let full = cas["Key"].as_str().unwrap().to_owned();
                    assert!(full.starts_with(&format!("drbd-csi-scratch/{RUN}/")));
                    let idx = cas["Index"].as_u64().unwrap();
                    let cur = s.kv.get(&full).map(|e| e.3);
                    if (idx == 0 && cur.is_some()) || (idx != 0 && cur != Some(idx)) {
                        let what = format!("failed to set key \"{full}\", index is stale");
                        let b = json!({"Results":null,"Errors":[{"OpIndex":0,"What":what}]});
                        return Ok((409, b.to_string().into_bytes()));
                    }
                    s.index += 1;
                    let m = s.index;
                    let create = s.kv.get(&full).map_or(m, |e| e.2);
                    let e = (
                        cas["Flags"].as_u64().unwrap(),
                        cas["Value"].as_str().unwrap().to_owned(),
                        create,
                        m,
                    );
                    s.kv.insert(full.clone(), e.clone());
                    if std::mem::take(&mut s.drop_first_put) {
                        return Err(Unavailable);
                    }
                    ok(
                        json!({"Results":[{"KV":entry(&full, &e, false)},{"KV":entry(&full, &e, true)}],"Errors":null}),
                    )
                }
                _ => panic!("unexpected request"),
            }
        }
    }

    #[test]
    fn all_seven_probes_pass_on_one_run() {
        let mem = Mem::default();
        assert_eq!(probe_scratch(RUN, || mem.clone()), Ok(()));
        let s = mem.0.lock().unwrap();
        let scoped = |p: &str| {
            s.kv.keys()
                .filter(|k| k.contains(&format!("/{RUN}/{p}/")))
                .count()
        };
        assert!(scoped("one") > 0 && scoped("two") > 0);
        assert_eq!(scoped("one") + scoped("two"), s.kv.len());
        assert!(s.kv.contains_key(&format!("drbd-csi-scratch/{RUN}/one/size/over")));
    }

    #[test]
    fn lost_first_reply_stops_without_another_call() {
        let mem = Mem::default();
        mem.0.lock().unwrap().drop_first_put = true;
        assert_eq!(probe_scratch(RUN, || mem.clone()), Err(SlotProbeFailed));
        assert_eq!(mem.0.lock().unwrap().calls, 1);
    }

    #[test]
    fn reused_run_is_refused() {
        let mem = Mem::default();
        assert_eq!(probe_scratch(RUN, || mem.clone()), Ok(()));
        let before = mem.0.lock().unwrap().calls;
        assert_eq!(probe_scratch(RUN, || mem.clone()), Err(SlotProbeFailed));
        assert_eq!(mem.0.lock().unwrap().calls, before + 1);
    }

    #[test]
    fn invalid_run_does_no_io() {
        let mem = Mem::default();
        assert_eq!(
            probe_scratch("not-a-run", || mem.clone()),
            Err(SlotProbeFailed)
        );
        assert_eq!(mem.0.lock().unwrap().calls, 0);
    }

    fn version(modify: u64) -> Version {
        Version {
            key: format!("drbd-csi-scratch/{RUN}/one/a"),
            create: 1,
            modify,
        }
    }

    #[test]
    fn tokens_are_stable_distinct_bounded_and_checked() {
        let t = Interner::new();
        let a = t.token(version(1)).unwrap();
        assert_eq!(t.token(version(1)), Some(a.clone()));
        assert_ne!(t.token(version(2)), Some(a.clone()));
        assert_eq!(t.version(&a), Some(version(1)));
        for bad in [vec![], vec![0], vec![0, 0, 0], vec![0, 9], vec![0xff, 0xff]] {
            assert_eq!(t.version(&Revision::from_bytes(bad)), None);
        }
        for m in 3..=INTERN_CAP as u64 {
            assert!(t.token(version(m)).is_some());
        }
        assert_eq!(t.token(version(INTERN_CAP as u64 + 1)), None);
        assert_eq!(t.token(version(1)), Some(a));
    }

    #[test]
    fn poisoned_interner_refuses() {
        let t = Interner::new();
        let a = t.token(version(1)).unwrap();
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _g = t.0.lock().unwrap();
            panic!("poison");
        }));
        assert_eq!(t.token(version(1)), None);
        assert_eq!(t.version(&a), None);
    }

    #[test]
    fn oversize_maps_to_too_large_only_for_a_valid_key() {
        let mem = Mem::default();
        let tokens = Interner::new();
        let connect = || mem.clone();
        let s = Scope {
            run: RUN,
            scope: "one",
            connect: &connect,
            tokens: &tokens,
        };
        let big = vec![0u8; MAX_VALUE + 1];
        assert_eq!(s.create("a", &big), Err(WriteError::TooLarge));
        assert_eq!(s.create("BAD", &big), Err(WriteError::Ambiguous));
        assert_eq!(s.create("BAD", b"x"), Err(WriteError::Ambiguous));
        let r = s.create("a", b"x").unwrap();
        assert_eq!(s.update("b", b"y", &r), Err(WriteError::Ambiguous));
        assert_eq!(s.update("b", &big, &r), Err(WriteError::Ambiguous));
        assert_eq!(s.update("a", &big, &r), Err(WriteError::TooLarge));
        assert_eq!(s.get("missing"), None);
        assert_eq!(mem.0.lock().unwrap().calls, 2);
    }
}
