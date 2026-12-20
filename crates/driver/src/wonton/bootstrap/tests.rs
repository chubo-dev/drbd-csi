use std::cell::{Cell, RefCell};
use std::collections::VecDeque;

use super::*;
use crate::wonton::{Reply, TransportFailure, hex_encode};

const NS: &str = "boot-ns";
const EPOCH: [u8; 16] = [7; 16];
const EPOCH_INDEX: u64 = 5;

type Seen = (Method, String, Vec<(&'static str, String)>, bool);
type Answer = Result<Reply, TransportFailure>;

/// Scripted transport. Records every request, answers in order and panics
/// on any request beyond the script.
struct Script {
    answers: RefCell<VecDeque<Answer>>,
    seen: RefCell<Vec<Seen>>,
}

impl Script {
    fn new(answers: Vec<Answer>) -> Self {
        Self {
            answers: RefCell::new(answers.into()),
            seen: RefCell::new(Vec::new()),
        }
    }

    fn paths(&self) -> Vec<String> {
        self.seen.borrow().iter().map(|s| s.1.clone()).collect()
    }
}

impl Transport for Script {
    fn send(&self, request: &Request) -> Result<Reply, TransportFailure> {
        self.seen.borrow_mut().push((
            request.method(),
            request.path().to_owned(),
            request.query().to_vec(),
            request.body().is_some(),
        ));
        self.answers
            .borrow_mut()
            .pop_front()
            .expect("unexpected extra request")
    }
}

fn body(ns: &str, key: &str, create: u64, modify: u64, record: &[u8]) -> Vec<u8> {
    format!(
        r#"{{"Namespace":"{ns}","Path":"drbd-csi/{key}","CreateIndex":{create},"ModifyIndex":{modify},"Items":{{"record":"{}"}}}}"#,
        hex_encode(record)
    )
    .into_bytes()
}

fn ok(key: &str, create: u64, modify: u64, record: &[u8]) -> Answer {
    Ok(Reply::new(200, body(NS, key, create, modify, record)))
}

fn epoch_ok() -> Answer {
    ok(EPOCH_KEY, EPOCH_INDEX, EPOCH_INDEX, &EPOCH)
}

fn generation() -> Generation {
    Generation {
        namespace: NS.to_owned(),
        epoch: EPOCH,
    }
}

fn pin(key: &str, created: u64, modified: u64, record: &[u8]) -> Pin {
    Pin {
        key: key.to_owned(),
        created,
        modified,
        record: record.to_vec(),
    }
}

/// One untouched seed, one later value and one later empty value.
fn manifest() -> Manifest {
    Manifest {
        generation: generation(),
        epoch_index: EPOCH_INDEX,
        slots: vec![
            pin("slots/a", 10, 10, b""),
            pin("slots/b", 11, 20, b"value"),
            pin("slots/c", 12, 21, b""),
        ],
    }
}

fn good_slots() -> Vec<Answer> {
    vec![
        ok("slots/a", 10, 10, b""),
        ok("slots/b", 11, 20, b"value"),
        ok("slots/c", 12, 21, b""),
    ]
}

fn full(slots: Vec<Answer>) -> Vec<Answer> {
    let mut all = vec![epoch_ok()];
    all.extend(slots);
    all.push(epoch_ok());
    all
}

fn run(
    manifest: &Manifest,
    script: &Script,
    gens: Vec<Generation>,
) -> (Result<(), Refused>, usize) {
    let gens = RefCell::new(VecDeque::from(gens));
    let calls = Cell::new(0);
    let result = verify_backend(BACKEND_SELECTION, script, manifest, || {
        calls.set(calls.get() + 1);
        gens.borrow_mut().pop_front().ok_or(Refused)
    });
    (result, calls.get())
}

fn twice() -> Vec<Generation> {
    vec![generation(), generation()]
}

#[test]
fn accepts_exact_inventory_in_order() {
    let script = Script::new(full(good_slots()));
    let (result, calls) = run(&manifest(), &script, twice());
    assert_eq!(result, Ok(()));
    assert_eq!(calls, 2);
    assert_eq!(
        script.paths(),
        [
            "/v1/var/drbd-csi/meta/epoch",
            "/v1/var/drbd-csi/slots/a",
            "/v1/var/drbd-csi/slots/b",
            "/v1/var/drbd-csi/slots/c",
            "/v1/var/drbd-csi/meta/epoch",
        ]
    );
    for (method, _, query, has_body) in script.seen.borrow().iter() {
        assert_eq!(*method, Method::Get);
        assert_eq!(query.as_slice(), [("namespace", NS.to_owned())]);
        assert!(!has_body);
    }
}

#[test]
fn accepts_boundaries() {
    let big = vec![0xab; MAX_RECORD_BYTES];
    let slots: Vec<Pin> = (0..MAX_MANIFEST_SLOTS)
        .map(|i| pin(&format!("s/{i}"), 1, 2, &big))
        .collect();
    let mut answers = vec![epoch_ok()];
    answers.extend((0..MAX_MANIFEST_SLOTS).map(|i| ok(&format!("s/{i}"), 1, 2, &big)));
    answers.push(epoch_ok());
    let m = Manifest {
        slots,
        ..manifest()
    };
    let script = Script::new(answers);
    assert_eq!(run(&m, &script, twice()).0, Ok(()));
}

fn refused_with(slots: Vec<Answer>) {
    let script = Script::new(full(slots));
    let (result, _) = run(&manifest(), &script, twice());
    assert_eq!(result, Err(Refused));
}

/// Refusal stops at the first bad slot reply; no retry or further I/O.
fn refused_at_b(answer: Answer) {
    let script = Script::new(vec![epoch_ok(), ok("slots/a", 10, 10, b""), answer]);
    let (result, calls) = run(&manifest(), &script, twice());
    assert_eq!(result, Err(Refused));
    assert_eq!(calls, 1);
    assert_eq!(script.seen.borrow().len(), 3);
    assert!(script.seen.borrow().iter().all(|s| s.0 == Method::Get));
}

#[test]
fn refuses_same_revision_changed_bytes() {
    refused_at_b(ok("slots/b", 11, 20, b"valuf"));
}

#[test]
fn refuses_seed_with_bytes() {
    let script = Script::new(vec![epoch_ok(), ok("slots/a", 10, 10, b"x")]);
    assert_eq!(run(&manifest(), &script, twice()).0, Err(Refused));
}

#[test]
fn refuses_replaced_rolled_back_and_advanced() {
    refused_at_b(ok("slots/b", 30, 30, b"value"));
    refused_at_b(ok("slots/b", 11, 19, b"value"));
    refused_at_b(ok("slots/b", 11, 22, b"value"));
}

#[test]
fn refuses_missing_denied_and_failed_without_retry() {
    refused_at_b(Ok(Reply::new(404, Vec::new())));
    refused_at_b(Ok(Reply::new(403, Vec::new())));
    refused_at_b(Err(TransportFailure));
}

#[test]
fn refuses_wrong_identity_and_shape() {
    refused_at_b(Ok(Reply::new(
        200,
        body("other", "slots/b", 11, 20, b"value"),
    )));
    refused_at_b(Ok(Reply::new(200, body(NS, "slots/c", 11, 20, b"value"))));
    refused_at_b(Ok(Reply::paged(
        200,
        body(NS, "slots/b", 11, 20, b"value"),
        20,
        None,
    )));
}

#[test]
fn refuses_stale_epoch_before_scan() {
    let script = Script::new(vec![ok(EPOCH_KEY, EPOCH_INDEX, EPOCH_INDEX, &[8; 16])]);
    assert_eq!(run(&manifest(), &script, twice()).0, Err(Refused));
    let script = Script::new(vec![ok(EPOCH_KEY, EPOCH_INDEX, EPOCH_INDEX + 1, &EPOCH)]);
    assert_eq!(run(&manifest(), &script, twice()).0, Err(Refused));
}

#[test]
fn refuses_postscan_epoch_drift() {
    let mut answers = vec![epoch_ok()];
    answers.extend(good_slots());
    answers.push(ok(EPOCH_KEY, EPOCH_INDEX, EPOCH_INDEX + 1, &EPOCH));
    let script = Script::new(answers);
    let (result, calls) = run(&manifest(), &script, twice());
    assert_eq!(result, Err(Refused));
    assert_eq!(calls, 1);
}

#[test]
fn refuses_stale_generation_at_either_end() {
    let revoked = Generation {
        namespace: NS.to_owned(),
        epoch: [9; 16],
    };
    let script = Script::new(Vec::new());
    let (result, _) = run(&manifest(), &script, vec![revoked.clone()]);
    assert_eq!(result, Err(Refused));
    assert!(script.seen.borrow().is_empty());

    let script = Script::new(full(good_slots()));
    let (result, calls) = run(&manifest(), &script, vec![generation(), revoked]);
    assert_eq!(result, Err(Refused));
    assert_eq!(calls, 2);

    let script = Script::new(full(good_slots()));
    assert_eq!(
        run(&manifest(), &script, vec![generation()]).0,
        Err(Refused)
    );
}

#[test]
fn rejects_invalid_inputs_before_any_io() {
    let mut cases: Vec<Manifest> = Vec::new();
    let with = |f: &dyn Fn(&mut Manifest)| {
        let mut m = manifest();
        f(&mut m);
        m
    };
    cases.push(with(&|m| m.generation.namespace = "Bad_NS".into()));
    cases.push(with(&|m| m.generation.epoch = [0; 16]));
    cases.push(with(&|m| m.epoch_index = 0));
    cases.push(with(&|m| m.slots.clear()));
    cases.push(with(&|m| {
        m.slots = (0..=MAX_MANIFEST_SLOTS)
            .map(|i| pin(&format!("s/{i}"), 1, 1, b""))
            .collect()
    }));
    // Invalid entries placed last so validation must precede all I/O.
    cases.push(with(&|m| m.slots.push(pin("slots/a", 40, 40, b""))));
    cases.push(with(&|m| m.slots.push(pin(EPOCH_KEY, 40, 40, b""))));
    cases.push(with(&|m| m.slots.push(pin("../x", 40, 40, b""))));
    cases.push(with(&|m| m.slots.push(pin("", 40, 40, b""))));
    cases.push(with(&|m| m.slots.push(pin("z", 0, 0, b""))));
    cases.push(with(&|m| m.slots.push(pin("z", 41, 40, b"x"))));
    cases.push(with(&|m| m.slots.push(pin("z", 40, 40, b"x"))));
    cases.push(with(&|m| {
        m.slots
            .push(pin("z", 40, 41, &vec![0; MAX_RECORD_BYTES + 1]))
    }));
    for m in &cases {
        let script = Script::new(Vec::new());
        let (result, calls) = run(m, &script, twice());
        assert_eq!(result, Err(Refused));
        assert_eq!(calls, 0);
        assert!(script.seen.borrow().is_empty());
    }
}

#[test]
fn rejects_other_selections_before_any_io() {
    for selection in [
        "",
        "--backend=fixture",
        "--backend=wonton ",
        "--backend=WONTON",
        "wonton",
    ] {
        let script = Script::new(Vec::new());
        let calls = Cell::new(0);
        let result = verify_backend(selection, &script, &manifest(), || {
            calls.set(calls.get() + 1);
            Ok(generation())
        });
        assert_eq!(result, Err(Refused));
        assert_eq!(calls.get(), 0);
        assert!(script.seen.borrow().is_empty());
    }
}

#[test]
fn refusal_carries_no_data() {
    assert_eq!(format!("{Refused:?}"), "Refused");
}

#[test]
fn refuses_modified_seed() {
    refused_with(vec![ok("slots/a", 10, 11, b"")]);
}

const ID: [u8; 16] = [1; 16];
const HOLD: [u8; 16] = [2; 16];

fn cp(id: [u8; 16], hold: [u8; 16], manifest: Manifest) -> Checkpoint {
    Checkpoint { id, hold, manifest }
}

fn run_cp(
    manifest: &Manifest,
    script: &Script,
    cps: Vec<Checkpoint>,
) -> (Result<(), Refused>, usize) {
    let cps = RefCell::new(VecDeque::from(cps));
    let calls = Cell::new(0);
    let result = verify_checkpoint(BACKEND_SELECTION, script, manifest, || {
        calls.set(calls.get() + 1);
        cps.borrow_mut().pop_front().ok_or(Refused)
    });
    (result, calls.get())
}

#[test]
fn checkpoint_accepts_exact_pinned_twice() {
    let script = Script::new(full(good_slots()));
    let (result, calls) = run_cp(
        &manifest(),
        &script,
        vec![cp(ID, HOLD, manifest()), cp(ID, HOLD, manifest())],
    );
    assert_eq!(result, Ok(()));
    assert_eq!(calls, 2);
    assert_eq!(script.seen.borrow().len(), 5);
}

/// Same generation, stale comparison input and matching stale service, but
/// the fresh provider reports newer bytes: refused before any GET.
#[test]
fn checkpoint_stale_input_same_generation_stops_before_get() {
    let mut fresh = manifest();
    fresh.slots[1] = pin("slots/b", 11, 22, b"newer");
    let script = Script::new(Vec::new());
    let (result, calls) = run_cp(&manifest(), &script, vec![cp(ID, HOLD, fresh)]);
    assert_eq!(result, Err(Refused));
    assert_eq!(calls, 1);
    assert!(script.seen.borrow().is_empty());
}

#[test]
fn checkpoint_first_answer_refusals_send_nothing() {
    let mut reordered = manifest();
    reordered.slots.swap(0, 1);
    let mut seedless = manifest();
    seedless.slots.remove(0);
    for first in [
        cp([0; 16], HOLD, manifest()),
        cp(ID, [0; 16], manifest()),
        cp(ID, HOLD, reordered),
        cp(ID, HOLD, seedless),
    ] {
        let script = Script::new(Vec::new());
        let (result, calls) = run_cp(&manifest(), &script, vec![first]);
        assert_eq!(result, Err(Refused));
        assert_eq!(calls, 1);
        assert!(script.seen.borrow().is_empty());
    }
    let script = Script::new(Vec::new());
    assert_eq!(run_cp(&manifest(), &script, Vec::new()).0, Err(Refused));
    assert!(script.seen.borrow().is_empty());
}

#[test]
fn checkpoint_final_drift_refuses() {
    let mut changed = manifest();
    changed.slots[1].record = b"valuf".to_vec();
    let mut seedless = manifest();
    seedless.slots.remove(0);
    for last in [
        cp(ID, HOLD, changed),
        cp(ID, HOLD, seedless),
        cp(ID, [0; 16], manifest()),
        cp(ID, [3; 16], manifest()),
        cp([4; 16], HOLD, manifest()),
    ] {
        let script = Script::new(full(good_slots()));
        let (result, calls) = run_cp(&manifest(), &script, vec![cp(ID, HOLD, manifest()), last]);
        assert_eq!(result, Err(Refused));
        assert_eq!(calls, 2);
        assert_eq!(script.seen.borrow().len(), 5);
    }
    // Hold lost: the provider refuses at the last callback.
    let script = Script::new(full(good_slots()));
    let (result, calls) = run_cp(&manifest(), &script, vec![cp(ID, HOLD, manifest())]);
    assert_eq!(result, Err(Refused));
    assert_eq!(calls, 2);
}

#[test]
fn checkpoint_rejects_selection_before_callback() {
    let script = Script::new(Vec::new());
    let (result, calls) = {
        let calls = Cell::new(0);
        let r = verify_checkpoint("--backend=fixture", &script, &manifest(), || {
            calls.set(calls.get() + 1);
            Ok(cp(ID, HOLD, manifest()))
        });
        (r, calls.get())
    };
    assert_eq!(result, Err(Refused));
    assert_eq!(calls, 0);
    assert!(script.seen.borrow().is_empty());
}
