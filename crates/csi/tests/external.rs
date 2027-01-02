//! Opt-in external CSI wire conformance of the fake controller across a
//! journal reopen, using an independent `grpcurl` client and the checked-in
//! CSI proto. Fake runtime only: no real release, fencing or production
//! server, and no claim of full upstream conformance.
//!
//! Requires an external `grpcurl` on `PATH`. Run with:
//! `cargo test -p drbd-csi-rpc --test external -- --ignored`
#![cfg(unix)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::Duration;

use drbd_csi_rpc::fixture::{FakeClaim, FakeRuntime, serve_fake_controller};
use tokio::net::UnixListener;
use tokio::task::JoinHandle;

const BOUND: Duration = Duration::from_secs(10);
const ID: &str = "fake-0000000000000001";
const CREATE: &str = r#"{"name":"ext-vol","volumeCapabilities":[{"block":{},"accessMode":{"mode":"SINGLE_NODE_WRITER"}}]}"#;
const PUBLISH_A: &str = r#"{"volumeId":"fake-0000000000000001","nodeId":"lab-a","volumeCapability":{"block":{},"accessMode":{"mode":"SINGLE_NODE_WRITER"}}}"#;
const PUBLISH_B: &str = r#"{"volumeId":"fake-0000000000000001","nodeId":"lab-b","volumeCapability":{"block":{},"accessMode":{"mode":"SINGLE_NODE_WRITER"}}}"#;
const UNPUBLISH_A: &str = r#"{"volumeId":"fake-0000000000000001","nodeId":"lab-a"}"#;
const UNPUBLISH_B: &str = r#"{"volumeId":"fake-0000000000000001","nodeId":"lab-b"}"#;
const UNPUBLISH_ANY: &str = r#"{"volumeId":"fake-0000000000000001"}"#;
const DELETE: &str = r#"{"volumeId":"fake-0000000000000001"}"#;
/// gRPC `FAILED_PRECONDITION`; grpcurl exits with 64 + code.
const FAILED_PRECONDITION: i32 = 9;
const ALREADY_EXISTS: i32 = 6;
const RESOURCE_EXHAUSTED: i32 = 8;
const CREATE_LAB: &str = r#"{"name":"ext-vol","volumeCapabilities":[{"block":{},"accessMode":{"mode":"SINGLE_NODE_WRITER"}}],"accessibilityRequirements":{"requisite":[{"segments":{"drbd.csi.chubo.dev/zone":"lab"}}]}}"#;
const CREATE_TOO_BIG: &str = r#"{"name":"ext-vol","capacityRange":{"requiredBytes":"134217729"},"volumeCapabilities":[{"block":{},"accessMode":{"mode":"SINGLE_NODE_WRITER"}}]}"#;
const CREATE_WRONG_ZONE: &str = r#"{"name":"ext-other","volumeCapabilities":[{"block":{},"accessMode":{"mode":"SINGLE_NODE_WRITER"}}],"accessibilityRequirements":{"requisite":[{"segments":{"drbd.csi.chubo.dev/zone":"elsewhere"}}]}}"#;
const CAPACITY_LAB: &str = r#"{"volumeCapabilities":[{"block":{},"accessMode":{"mode":"SINGLE_NODE_WRITER"}}],"accessibleTopology":{"segments":{"drbd.csi.chubo.dev/zone":"lab"}}}"#;

struct Server {
    sock: PathBuf,
    stop: tokio::sync::oneshot::Sender<()>,
    task: JoinHandle<Result<(), tonic::transport::Error>>,
}

impl Server {
    fn start(dir: &Path, sock: &str, runtime: FakeRuntime) -> Self {
        let sock = dir.join(sock);
        let listener = UnixListener::bind(&sock).expect("bind");
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let task = tokio::spawn(serve_fake_controller(listener, runtime, async {
            let _ = stopped.await;
        }));
        Self { sock, stop, task }
    }

    async fn shutdown(self) {
        self.stop.send(()).expect("server alive");
        tokio::time::timeout(BOUND, self.task)
            .await
            .expect("graceful shutdown within bound")
            .expect("join")
            .expect("serve");
    }

    async fn call(&self, method: &str, json: &'static str) -> Output {
        self.call_within(method, json, "5").await
    }

    async fn call_within(
        &self,
        method: &str,
        json: &'static str,
        max_time: &'static str,
    ) -> Output {
        self.call_service("csi.v1.Controller", method, json, max_time)
            .await
    }

    async fn call_service(
        &self,
        service: &'static str,
        method: &str,
        json: &'static str,
        max_time: &'static str,
    ) -> Output {
        let sock = self.sock.clone();
        let method = format!("{service}/{method}");
        let proto = concat!(env!("CARGO_MANIFEST_DIR"), "/proto");
        tokio::task::spawn_blocking(move || {
            Command::new("grpcurl")
                .args(["-plaintext", "-unix", "-max-time", max_time, "-import-path"])
                .arg(proto)
                .args(["-proto", "csi.proto", "-d", json])
                .arg(&sock)
                .arg(method)
                .output()
                .expect("grpcurl must be installed")
        })
        .await
        .expect("join grpcurl")
    }

    async fn ok(&self, method: &str, json: &'static str) -> String {
        let out = self.call(method, json).await;
        assert!(
            out.status.success(),
            "{method} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).expect("utf8 stdout")
    }

    async fn refused(&self, method: &str, json: &'static str) {
        let out = self.call(method, json).await;
        assert_status(method, &out, FAILED_PRECONDITION, "FailedPrecondition");
    }
}

/// Requires both grpcurl's exact exit (64 + gRPC code) and the status name
/// on stderr; any other failure is rejected.
fn assert_status(method: &str, out: &Output, code: i32, name: &str) {
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(64 + code),
        "{method} unexpected status: {stderr}"
    );
    assert!(
        stderr.contains(&format!("Code: {name}")),
        "{method} stderr: {stderr}"
    );
}

// grpcurl and tonic race the same RPC deadline. If the server wins,
// tonic 0.14.11 maps TimeoutExpired to Cancelled (grpcurl spells it
// Canceled). Neither an arbitrary cancellation nor a client error counts.
fn deadline_reply(code: Option<i32>, stderr: &[u8]) -> bool {
    matches!(
        (code, stderr),
        (
            Some(68),
            b"ERROR:\n  Code: DeadlineExceeded\n  Message: context deadline exceeded\n"
        ) | (
            Some(65),
            b"ERROR:\n  Code: Canceled\n  Message: Timeout expired\n"
        )
    )
}

fn assert_deadline(method: &str, out: &Output) {
    assert!(
        out.stdout.is_empty() && deadline_reply(out.status.code(), &out.stderr),
        "{method} expected an RPC timeout, got {:?}: {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn deadline_requires_matching_exit_status_and_message() {
    let client = b"ERROR:\n  Code: DeadlineExceeded\n  Message: context deadline exceeded\n";
    let server = b"ERROR:\n  Code: Canceled\n  Message: Timeout expired\n";
    for code in [None, Some(0), Some(65), Some(68), Some(69)] {
        assert_eq!(deadline_reply(code, client), code == Some(68));
        assert_eq!(deadline_reply(code, server), code == Some(65));
        assert!(!deadline_reply(
            code,
            b"ERROR:\n  Code: Canceled\n  Message: context canceled\n"
        ));
        assert!(!deadline_reply(code, &server[..server.len() - 2]));
    }
}

fn journal(path: &Path, fresh: bool) -> std::fs::File {
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(fresh)
        .open(path)
        .expect("open journal")
}

fn assert_created(out: &str) {
    assert!(
        out.contains(&format!("\"volumeId\": \"{ID}\"")),
        "create: {out}"
    );
}

const ID2: &str = "fake-0000000000000002";
const INVALID_ARGUMENT: i32 = 3;
const NOT_FOUND: i32 = 5;
const UNIMPLEMENTED: i32 = 12;
const EMPTY: &str = "{}";
const VALIDATE_BLOCK: &str = r#"{"volumeId":"fake-0000000000000001","volumeCapabilities":[{"block":{},"accessMode":{"mode":"SINGLE_NODE_WRITER"}}]}"#;
const VALIDATE_BLOCK_2: &str = r#"{"volumeId":"fake-0000000000000002","volumeCapabilities":[{"block":{},"accessMode":{"mode":"SINGLE_NODE_WRITER"}}]}"#;
const VALIDATE_MOUNT: &str = r#"{"volumeId":"fake-0000000000000001","volumeCapabilities":[{"mount":{},"accessMode":{"mode":"SINGLE_NODE_WRITER"}}]}"#;
const VALIDATE_MALFORMED_SUFFIX: &str = r#"{"volumeId":"fake-0000000000000001","volumeCapabilities":[{"mount":{},"accessMode":{"mode":"SINGLE_NODE_WRITER"}},{"accessMode":{"mode":"SINGLE_NODE_WRITER"}}]}"#;
const CONFIRMED_BLOCK: &str = r#"{"confirmed":{"volumeCapabilities":[{"block":{},"accessMode":{"mode":"SINGLE_NODE_WRITER"}}]}}"#;

/// Removes JSON whitespace between tokens, preserving quoted contents and
/// escapes, so replies compare exactly against fixed expectations.
fn compact(json: &str) -> String {
    let mut out = String::with_capacity(json.len());
    let (mut quoted, mut escaped) = (false, false);
    for c in json.chars() {
        if quoted {
            out.push(c);
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                quoted = false;
            }
        } else if c == '"' {
            quoted = true;
            out.push(c);
        } else if !matches!(c, ' ' | '\t' | '\n' | '\r') {
            out.push(c);
        }
    }
    out
}

#[test]
fn compact_preserves_quoted_contents() {
    assert_eq!(
        compact("{\n  \"a b\": \"x \\\" y\",\n  \"c\": [ 1, 2 ]\n}\n"),
        r#"{"a b":"x \" y","c":[1,2]}"#
    );
}

fn assert_json(method: &str, out: &Output, expected: &str) {
    assert!(
        out.status.success(),
        "{method} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let got = compact(std::str::from_utf8(&out.stdout).expect("utf8 stdout"));
    assert_eq!(got, expected, "{method} reply");
}

/// Exact exit, matching status name and no reply body.
fn assert_error(method: &str, out: &Output, code: i32, name: &str) {
    assert_status(method, out, code, name);
    assert!(
        out.stdout.is_empty(),
        "{method} stdout: {}",
        String::from_utf8_lossy(&out.stdout)
    );
}

impl Server {
    async fn identity(&self, method: &str) -> Output {
        self.call_service("csi.v1.Identity", method, EMPTY, "5")
            .await
    }
}

/// Advertised Identity and Controller capabilities against actual
/// Controller replies, through delete and name reuse across a journal
/// reopen. Protocol behavior of the fake only; says nothing about live
/// fencing or production readiness.
#[tokio::test(flavor = "current_thread")]
#[ignore = "requires external grpcurl"]
async fn grpcurl_advertised_capabilities_match_controller_replies() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("journal");
    let read = || std::fs::read(&path).expect("read journal");

    let runtime = FakeRuntime::initialize_journal(journal(&path, true)).expect("init");
    let s = Server::start(dir.path(), "a.sock", runtime.clone());

    // Absent `ready` would mean ready; require an explicit false.
    assert_json("Probe", &s.identity("Probe").await, r#"{"ready":false}"#);
    assert_json(
        "GetPluginCapabilities",
        &s.identity("GetPluginCapabilities").await,
        r#"{"capabilities":[{"service":{"type":"CONTROLLER_SERVICE"}},{"service":{"type":"VOLUME_ACCESSIBILITY_CONSTRAINTS"}}]}"#,
    );
    assert_json(
        "ControllerGetCapabilities",
        &s.call("ControllerGetCapabilities", EMPTY).await,
        r#"{"capabilities":[{"rpc":{"type":"CREATE_DELETE_VOLUME"}},{"rpc":{"type":"PUBLISH_UNPUBLISH_VOLUME"}},{"rpc":{"type":"GET_CAPACITY"}}]}"#,
    );
    let out = s.call("ListVolumes", EMPTY).await;
    assert_error("ListVolumes", &out, UNIMPLEMENTED, "Unimplemented");

    let first = s.ok("CreateVolume", CREATE).await;
    assert_eq!(volume_id(&first), ID);
    assert_json(
        "ValidateVolumeCapabilities",
        &s.call("ValidateVolumeCapabilities", VALIDATE_BLOCK).await,
        CONFIRMED_BLOCK,
    );
    assert_json(
        "ValidateVolumeCapabilities",
        &s.call("ValidateVolumeCapabilities", VALIDATE_MOUNT).await,
        r#"{"message":"only a single block SINGLE_NODE_WRITER capability is supported"}"#,
    );
    let out = s
        .call("ValidateVolumeCapabilities", VALIDATE_MALFORMED_SUFFIX)
        .await;
    assert_error(
        "ValidateVolumeCapabilities",
        &out,
        INVALID_ARGUMENT,
        "InvalidArgument",
    );

    s.ok("DeleteVolume", DELETE).await;
    let second = s.ok("CreateVolume", CREATE).await;
    assert_eq!(volume_id(&second), ID2);
    s.shutdown().await;
    drop(runtime);

    let runtime = FakeRuntime::reopen_journal(journal(&path, false)).expect("reopen");
    let s = Server::start(dir.path(), "b.sock", runtime.clone());
    let before = read();
    let out = s.call("ValidateVolumeCapabilities", VALIDATE_BLOCK).await;
    assert_error("ValidateVolumeCapabilities", &out, NOT_FOUND, "NotFound");
    assert_json(
        "ValidateVolumeCapabilities",
        &s.call("ValidateVolumeCapabilities", VALIDATE_BLOCK_2).await,
        CONFIRMED_BLOCK,
    );
    // One live volume out of two slots leaves exactly one free slot.
    assert_json(
        "GetCapacity",
        &s.call("GetCapacity", CAPACITY_LAB).await,
        r#"{"availableCapacity":"134217728","maximumVolumeSize":"134217728","minimumVolumeSize":"134217728"}"#,
    );
    let out = s.call("ListVolumes", EMPTY).await;
    assert_error("ListVolumes", &out, UNIMPLEMENTED, "Unimplemented");
    assert_eq!(read(), before, "read-only calls must not grow the journal");
    s.shutdown().await;
}

const CAPACITY_MIXED_LAB: &str = r#"{"volumeCapabilities":[{"block":{},"accessMode":{"mode":"SINGLE_NODE_WRITER"}}],"accessibleTopology":{"segments":{"drbd.csi.chubo.dev/ZoNe":"lab"}}}"#;
const CAPACITY_UPPER_VALUE: &str = r#"{"volumeCapabilities":[{"block":{},"accessMode":{"mode":"SINGLE_NODE_WRITER"}}],"accessibleTopology":{"segments":{"drbd.csi.chubo.dev/zone":"LAB"}}}"#;
const CAPACITY_COLLISION: &str = r#"{"volumeCapabilities":[{"block":{},"accessMode":{"mode":"SINGLE_NODE_WRITER"}}],"accessibleTopology":{"segments":{"drbd.csi.chubo.dev/zone":"lab","drbd.csi.chubo.dev/Zone":"lab"}}}"#;
const CAPACITY_TWO: &str = r#"{"availableCapacity":"268435456","maximumVolumeSize":"134217728","minimumVolumeSize":"134217728"}"#;
const CAPACITY_ONE: &str = r#"{"availableCapacity":"134217728","maximumVolumeSize":"134217728","minimumVolumeSize":"134217728"}"#;
/// Preferred `elsewhere`, requisite `elsewhere` or `lab`; one key mixed case.
const CREATE_PREFER_ELSEWHERE: &str = r#"{"name":"ext-vol","volumeCapabilities":[{"block":{},"accessMode":{"mode":"SINGLE_NODE_WRITER"}}],"accessibilityRequirements":{"requisite":[{"segments":{"drbd.csi.chubo.dev/zone":"elsewhere"}},{"segments":{"drbd.csi.chubo.dev/Zone":"lab"}}],"preferred":[{"segments":{"drbd.csi.chubo.dev/zone":"elsewhere"}}]}}"#;
const CREATE_PREFERRED_ONLY: &str = r#"{"name":"ext-vol","volumeCapabilities":[{"block":{},"accessMode":{"mode":"SINGLE_NODE_WRITER"}}],"accessibilityRequirements":{"preferred":[{"segments":{"drbd.csi.chubo.dev/zone":"elsewhere"}}]}}"#;
const CREATE_REORDERED: &str = r#"{"name":"ext-vol","volumeCapabilities":[{"block":{},"accessMode":{"mode":"SINGLE_NODE_WRITER"}}],"accessibilityRequirements":{"requisite":[{"segments":{"drbd.csi.chubo.dev/zone":"lab"}},{"segments":{"drbd.csi.chubo.dev/ZONE":"elsewhere"}}],"preferred":[{"segments":{"drbd.csi.chubo.dev/zone":"elsewhere"}}]}}"#;
const CREATE_SAME_UPPER: &str = r#"{"name":"ext-vol","volumeCapabilities":[{"block":{},"accessMode":{"mode":"SINGLE_NODE_WRITER"}}],"accessibilityRequirements":{"requisite":[{"segments":{"drbd.csi.chubo.dev/zone":"LAB"}}]}}"#;
const CREATE_NEW_UPPER: &str = r#"{"name":"ext-new","volumeCapabilities":[{"block":{},"accessMode":{"mode":"SINGLE_NODE_WRITER"}}],"accessibilityRequirements":{"requisite":[{"segments":{"drbd.csi.chubo.dev/zone":"LAB"}}]}}"#;
const CREATE_PREFERRED_OUTSIDE: &str = r#"{"name":"ext-vol","volumeCapabilities":[{"block":{},"accessMode":{"mode":"SINGLE_NODE_WRITER"}}],"accessibilityRequirements":{"requisite":[{"segments":{"drbd.csi.chubo.dev/zone":"lab"}}],"preferred":[{"segments":{"drbd.csi.chubo.dev/zone":"elsewhere"}}]}}"#;
const CREATE_LATE_MALFORMED: &str = r#"{"name":"ext-vol","volumeCapabilities":[{"block":{},"accessMode":{"mode":"SINGLE_NODE_WRITER"}}],"accessibilityRequirements":{"requisite":[{"segments":{"drbd.csi.chubo.dev/zone":"lab"}}],"preferred":[{"segments":{"drbd.csi.chubo.dev/zone":"lab"}},{"segments":{"drbd.csi.chubo.dev/zone":"-bad-"}}]}}"#;
/// Canonical reply: fixed ID, fixed size, only the exact lab segment.
const CREATED_LAB: &str = r#"{"volume":{"capacityBytes":"134217728","volumeId":"fake-0000000000000001","accessibleTopology":[{"segments":{"drbd.csi.chubo.dev/zone":"lab"}}]}}"#;

/// Topology predictions an external client can make from GetCapacity and
/// CreateVolume when preferred and requisite differ, across a journal
/// reopen. Simulated protocol evidence only: no live release, freshness,
/// fencing or full CSI conformance claim.
#[tokio::test(flavor = "current_thread")]
#[ignore = "requires external grpcurl"]
async fn grpcurl_topology_predictions_and_retries_across_journal_reopen() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("journal");
    let read = || std::fs::read(&path).expect("read journal");

    let runtime = FakeRuntime::initialize_journal(journal(&path, true)).expect("init");
    let s = Server::start(dir.path(), "a.sock", runtime.clone());
    // Key names fold case; values are exact.
    assert_json(
        "GetCapacity",
        &s.call("GetCapacity", CAPACITY_MIXED_LAB).await,
        CAPACITY_TWO,
    );
    assert_json(
        "GetCapacity",
        &s.call("GetCapacity", CAPACITY_UPPER_VALUE).await,
        EMPTY,
    );
    let out = s.call("GetCapacity", CAPACITY_COLLISION).await;
    assert_error("GetCapacity", &out, INVALID_ARGUMENT, "InvalidArgument");

    assert_json(
        "CreateVolume",
        &s.call("CreateVolume", CREATE_PREFER_ELSEWHERE).await,
        CREATED_LAB,
    );
    s.shutdown().await;
    drop(runtime);

    let runtime = FakeRuntime::reopen_journal(journal(&path, false)).expect("reopen");
    let s = Server::start(dir.path(), "b.sock", runtime.clone());
    let before = read();
    for retry in [
        CREATE_PREFERRED_ONLY,
        CREATE_REORDERED,
        CREATE_PREFER_ELSEWHERE,
    ] {
        assert_json(
            "CreateVolume",
            &s.call("CreateVolume", retry).await,
            CREATED_LAB,
        );
    }
    let out = s.call("CreateVolume", CREATE_SAME_UPPER).await;
    assert_error("CreateVolume", &out, ALREADY_EXISTS, "AlreadyExists");
    let out = s.call("CreateVolume", CREATE_NEW_UPPER).await;
    assert_error(
        "CreateVolume",
        &out,
        RESOURCE_EXHAUSTED,
        "ResourceExhausted",
    );
    for bad in [CREATE_PREFERRED_OUTSIDE, CREATE_LATE_MALFORMED] {
        let out = s.call("CreateVolume", bad).await;
        assert_error("CreateVolume", &out, INVALID_ARGUMENT, "InvalidArgument");
    }
    assert_json(
        "GetCapacity",
        &s.call("GetCapacity", CAPACITY_LAB).await,
        CAPACITY_ONE,
    );
    assert_eq!(read(), before, "rejections and retries must not write");
    s.shutdown().await;
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires external grpcurl"]
async fn grpcurl_observes_claim_semantics_across_journal_reopen() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("journal");

    let runtime = FakeRuntime::initialize_journal(journal(&path, true)).expect("init");
    let s = Server::start(dir.path(), "a.sock", runtime.clone());
    assert_created(&s.ok("CreateVolume", CREATE).await);
    assert_created(&s.ok("CreateVolume", CREATE).await);
    s.ok("ControllerPublishVolume", PUBLISH_A).await;
    let saved: FakeClaim = runtime.claim(ID).expect("claim").expect("active");
    assert_eq!(saved.node_id, "lab-a");
    s.shutdown().await;
    drop(runtime);

    let runtime = FakeRuntime::reopen_journal(journal(&path, false)).expect("reopen");
    assert_eq!(runtime.claim(ID).expect("claim"), Some(saved.clone()));
    let s = Server::start(dir.path(), "b.sock", runtime.clone());
    assert_created(&s.ok("CreateVolume", CREATE).await);
    s.ok("ControllerPublishVolume", PUBLISH_A).await;
    s.refused("ControllerPublishVolume", PUBLISH_B).await;
    s.refused("ControllerUnpublishVolume", UNPUBLISH_A).await;
    assert_eq!(runtime.claim(ID).expect("claim"), Some(saved.clone()));

    // Transfer: exact simulated release, then lab-b takes the claim.
    runtime.simulate_release(&saved).expect("exact release");
    s.ok("ControllerPublishVolume", PUBLISH_B).await;
    let current = runtime.claim(ID).expect("claim").expect("active");
    assert_eq!(current.node_id, "lab-b");
    assert_ne!(current.generation, saved.generation);

    // Delayed lab-a unpublish succeeds but must not clear lab-b's claim.
    s.ok("ControllerUnpublishVolume", UNPUBLISH_A).await;
    assert_eq!(runtime.claim(ID).expect("claim"), Some(current.clone()));
    s.refused("ControllerUnpublishVolume", UNPUBLISH_ANY).await;
    assert!(runtime.simulate_release(&saved).is_err(), "stale release");
    assert_eq!(runtime.claim(ID).expect("claim"), Some(current.clone()));

    runtime.simulate_release(&current).expect("exact release");
    assert_eq!(runtime.claim(ID).expect("claim"), None);
    s.ok("ControllerUnpublishVolume", UNPUBLISH_B).await;
    s.ok("ControllerUnpublishVolume", UNPUBLISH_B).await;
    s.ok("DeleteVolume", DELETE).await;
    s.ok("DeleteVolume", DELETE).await;
    s.shutdown().await;
}

/// Snapshot lines in the journal.
fn snaps(bytes: &[u8]) -> usize {
    std::str::from_utf8(bytes)
        .expect("utf8 journal")
        .lines()
        .filter(|l| l.starts_with("snap "))
        .count()
}

/// Exactly one empty success and one exact FailedPrecondition from two
/// racing first-writer publishes; returns the winning node ID.
fn race_winner(a: &Output, b: &Output) -> &'static str {
    let (win, lose, node) = match (a.status.success(), b.status.success()) {
        (true, false) => (a, b, "lab-a"),
        (false, true) => (b, a, "lab-b"),
        _ => panic!(
            "expected exactly one winner: a {:?} {}, b {:?} {}",
            a.status.code(),
            String::from_utf8_lossy(&a.stderr),
            b.status.code(),
            String::from_utf8_lossy(&b.stderr)
        ),
    };
    assert_json("ControllerPublishVolume", win, "{}");
    assert_error(
        "ControllerPublishVolume",
        lose,
        FAILED_PRECONDITION,
        "FailedPrecondition",
    );
    node
}

/// Two external clients race the first publish of an unclaimed volume with
/// no preselected winner, across a journal reopen and again from released
/// state. Fake runtime only: says nothing about physical release, fencing
/// or whether the server actually ran the handlers simultaneously.
#[tokio::test(flavor = "current_thread")]
#[ignore = "requires external grpcurl"]
async fn grpcurl_concurrent_first_writer_selects_one_across_journal_reopen() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("journal");
    let read = || std::fs::read(&path).expect("read journal");
    let rival = |node: &str| {
        if node == "lab-a" {
            PUBLISH_B
        } else {
            PUBLISH_A
        }
    };
    let own = |node: &str| {
        if node == "lab-a" {
            PUBLISH_A
        } else {
            PUBLISH_B
        }
    };
    let own_unpublish = |node: &str| {
        if node == "lab-a" {
            UNPUBLISH_A
        } else {
            UNPUBLISH_B
        }
    };

    // Round 1: race from a fresh, never-claimed volume.
    let runtime = FakeRuntime::initialize_journal(journal(&path, true)).expect("init");
    let s = Server::start(dir.path(), "a.sock", runtime.clone());
    assert_created(&s.ok("CreateVolume", CREATE).await);
    assert_eq!(runtime.claim(ID).expect("claim"), None);
    let created = read();
    let (a, b) = tokio::join!(
        s.call("ControllerPublishVolume", PUBLISH_A),
        s.call("ControllerPublishVolume", PUBLISH_B),
    );
    let node = race_winner(&a, &b);
    let first = runtime.claim(ID).expect("claim").expect("active");
    assert_eq!(first.volume_id, ID);
    assert_eq!(first.node_id, node);
    assert_eq!(first.generation, 1);
    let claimed = read();
    assert!(claimed.starts_with(&created), "journal is append-only");
    assert_eq!(snaps(&claimed), snaps(&created) + 1, "one claim snapshot");
    s.shutdown().await;
    drop(runtime);

    let runtime = FakeRuntime::reopen_journal(journal(&path, false)).expect("reopen");
    assert_eq!(runtime.claim(ID).expect("claim"), Some(first.clone()));
    let s = Server::start(dir.path(), "b.sock", runtime.clone());
    assert_json(
        "ControllerPublishVolume",
        &s.call("ControllerPublishVolume", own(node)).await,
        "{}",
    );
    s.refused("ControllerPublishVolume", rival(node)).await;
    s.refused("ControllerUnpublishVolume", own_unpublish(node))
        .await;
    s.refused("ControllerUnpublishVolume", UNPUBLISH_ANY).await;
    assert_eq!(runtime.claim(ID).expect("claim"), Some(first.clone()));
    assert_eq!(read(), claimed, "retry and refusals must not write");

    // Round 2: exact simulated release, then race again from unclaimed.
    runtime.simulate_release(&first).expect("exact release");
    assert_eq!(runtime.claim(ID).expect("claim"), None);
    let released = read();
    let (a, b) = tokio::join!(
        s.call("ControllerPublishVolume", PUBLISH_A),
        s.call("ControllerPublishVolume", PUBLISH_B),
    );
    let node2 = race_winner(&a, &b);
    let second = runtime.claim(ID).expect("claim").expect("active");
    assert_eq!(second.volume_id, ID);
    assert_eq!(second.node_id, node2);
    assert_eq!(second.generation, 2, "generation must not be reused");
    if node2 == node {
        assert_eq!(second.boot, first.boot);
    }
    let reclaimed = read();
    assert!(reclaimed.starts_with(&released), "journal is append-only");
    assert_eq!(
        snaps(&reclaimed),
        snaps(&released) + 1,
        "one claim snapshot"
    );
    assert_eq!(
        runtime
            .simulate_release(&first)
            .expect_err("stale release")
            .code(),
        tonic::Code::FailedPrecondition
    );
    assert_eq!(runtime.claim(ID).expect("claim"), Some(second.clone()));
    assert_eq!(read(), reclaimed, "stale release must not write");
    s.shutdown().await;
    drop(runtime);

    let runtime = FakeRuntime::reopen_journal(journal(&path, false)).expect("reopen");
    assert_eq!(runtime.claim(ID).expect("claim"), Some(second.clone()));
    assert_eq!(read(), reclaimed, "reopen must not write");
    let s = Server::start(dir.path(), "c.sock", runtime.clone());
    s.refused("ControllerPublishVolume", rival(node2)).await;
    assert_eq!(read(), reclaimed, "refusal must not write");
    runtime.simulate_release(&second).expect("exact release");
    assert_eq!(runtime.claim(ID).expect("claim"), None);
    s.ok("ControllerUnpublishVolume", own_unpublish(node2))
        .await;
    s.ok("DeleteVolume", DELETE).await;
    s.shutdown().await;
}

/// gRPC `UNAVAILABLE`.
const UNAVAILABLE: i32 = 14;

/// Exact Unavailable from the poisoned journal: exit 64 + 14, the status
/// name, the fixture message and no reply body. Any other failure fails.
fn assert_journal_failed(method: &str, out: &Output) {
    assert_error(method, out, UNAVAILABLE, "Unavailable");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("Message: fixture journal failed"),
        "{method} stderr: {stderr}"
    );
}

/// Issue #17: a simulated release whose journal append actually fails must
/// not look like a detach to an independent client, and must not let lab-b
/// take over after restart. Fake release only.
#[tokio::test(flavor = "current_thread")]
#[ignore = "requires external grpcurl"]
async fn grpcurl_failed_release_append_is_not_a_detach_across_restart() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("journal");
    let read = || std::fs::read(&path).expect("read journal");

    // Committed: volume created and published to lab-a.
    let runtime = FakeRuntime::initialize_journal(journal(&path, true)).expect("init");
    let s = Server::start(dir.path(), "a.sock", runtime.clone());
    assert_created(&s.ok("CreateVolume", CREATE).await);
    s.ok("ControllerPublishVolume", PUBLISH_A).await;
    let saved: FakeClaim = runtime.claim(ID).expect("claim").expect("active");
    assert_eq!(saved.node_id, "lab-a");
    s.shutdown().await;
    drop(runtime);
    let committed = read();

    // Read-only open description: any append actually fails.
    let read_only = std::fs::File::open(&path).expect("read-only");
    let runtime = FakeRuntime::reopen_journal(read_only).expect("reopen read-only");
    assert_eq!(runtime.claim(ID).expect("claim"), Some(saved.clone()));
    let s = Server::start(dir.path(), "ro.sock", runtime.clone());
    s.refused("ControllerUnpublishVolume", UNPUBLISH_A).await;
    s.refused("ControllerUnpublishVolume", UNPUBLISH_ANY).await;
    s.refused("ControllerPublishVolume", PUBLISH_B).await;
    s.refused("DeleteVolume", DELETE).await;
    assert_eq!(runtime.claim(ID).expect("claim"), Some(saved.clone()));
    assert_eq!(read(), committed, "refusals must not write");

    // Exact evidence, but the append fails: Unavailable, never success.
    let err = runtime
        .simulate_release(&saved)
        .expect_err("release must not succeed without a durable append");
    assert_eq!(err.code(), tonic::Code::Unavailable, "release: {err:?}");
    assert_eq!(err.message(), "fixture journal failed");
    assert_eq!(read(), committed, "failed release must not change disk");

    // Poisoned: in-memory state may have changed, so every RPC that touches
    // the ledger, including reads, is Unavailable. No retry, no second write.
    let poisoned = runtime.claim(ID).expect_err("poisoned claim read");
    assert_eq!(poisoned.code(), tonic::Code::Unavailable, "{poisoned:?}");
    assert_journal_failed(
        "ValidateVolumeCapabilities",
        &s.call("ValidateVolumeCapabilities", VALIDATE_BLOCK).await,
    );
    for (method, json) in [
        ("ControllerPublishVolume", PUBLISH_A),
        ("ControllerPublishVolume", PUBLISH_B),
        ("ControllerUnpublishVolume", UNPUBLISH_A),
        ("ControllerUnpublishVolume", UNPUBLISH_ANY),
        ("DeleteVolume", DELETE),
    ] {
        assert_journal_failed(method, &s.call(method, json).await);
    }
    let again = runtime.simulate_release(&saved).expect_err("no retry");
    assert_eq!(again.code(), tonic::Code::Unavailable, "{again:?}");
    assert_eq!(read(), committed, "poisoned runtime must not write");
    s.shutdown().await;
    drop(runtime);
    assert_eq!(read(), committed, "restart must see committed bytes");

    // Restart read-write: the lab-a claim survives exactly (generation, boot).
    let runtime = FakeRuntime::reopen_journal(journal(&path, false)).expect("reopen");
    assert_eq!(runtime.claim(ID).expect("claim"), Some(saved.clone()));
    let s = Server::start(dir.path(), "b.sock", runtime.clone());
    s.ok("ControllerPublishVolume", PUBLISH_A).await;
    assert_eq!(read(), committed, "retried publish A is a no-op");
    s.refused("ControllerPublishVolume", PUBLISH_B).await;
    s.refused("ControllerUnpublishVolume", UNPUBLISH_A).await;
    s.refused("ControllerUnpublishVolume", UNPUBLISH_ANY).await;
    s.refused("DeleteVolume", DELETE).await;
    assert_eq!(runtime.claim(ID).expect("claim"), Some(saved.clone()));
    assert_eq!(read(), committed, "refusals after restart must not write");

    // Exact durable release, then lab-b acquires the next generation.
    runtime.simulate_release(&saved).expect("exact release");
    assert_eq!(runtime.claim(ID).expect("claim"), None);
    s.ok("ControllerPublishVolume", PUBLISH_B).await;
    let current = runtime.claim(ID).expect("claim").expect("active");
    assert_eq!(current.node_id, "lab-b");
    assert!(
        current.generation > saved.generation,
        "next generation: {current:?} after {saved:?}"
    );
    let err = runtime.simulate_release(&saved).expect_err("stale release");
    assert_eq!(err.code(), tonic::Code::FailedPrecondition, "{err:?}");
    s.ok("ControllerUnpublishVolume", UNPUBLISH_A).await;
    s.refused("ControllerUnpublishVolume", UNPUBLISH_B).await;
    s.refused("ControllerPublishVolume", PUBLISH_A).await;
    assert_eq!(runtime.claim(ID).expect("claim"), Some(current.clone()));
    s.shutdown().await;
    drop(runtime);

    // Final reopen: lab-b's claim persists; stale lab-a evidence stays inert.
    let runtime = FakeRuntime::reopen_journal(journal(&path, false)).expect("final reopen");
    assert_eq!(runtime.claim(ID).expect("claim"), Some(current.clone()));
    assert!(
        runtime.simulate_release(&saved).is_err(),
        "stale after reopen"
    );
    assert_eq!(runtime.claim(ID).expect("claim"), Some(current));
}

fn assert_capacity(out: &str, bytes: &str) {
    assert!(
        out.contains(&format!("\"availableCapacity\": \"{bytes}\"")),
        "capacity: {out}"
    );
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires external grpcurl"]
async fn grpcurl_lost_create_reply_retries_across_journal_reopen() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("journal");

    let runtime = FakeRuntime::initialize_journal(journal(&path, true)).expect("init");
    let pause = runtime.arm_create().expect("arm create");
    let s = Server::start(dir.path(), "a.sock", runtime.clone());
    let reached = pause.reached;
    let release = pause.release;
    // First client's reply is held past its 2s deadline; a second,
    // independent client retries while the first is still held.
    let (lost, retried) = tokio::join!(s.call_within("CreateVolume", CREATE, "2"), async {
        let id = tokio::time::timeout(BOUND, reached)
            .await
            .expect("pause reached within bound")
            .expect("committed id");
        assert_eq!(id, ID);
        s.ok("CreateVolume", CREATE).await
    });
    assert_created(&retried);
    assert_deadline("CreateVolume", &lost);
    drop(release);
    s.shutdown().await;
    drop(runtime);

    let runtime = FakeRuntime::reopen_journal(journal(&path, false)).expect("reopen");
    let s = Server::start(dir.path(), "b.sock", runtime.clone());
    assert_created(&s.ok("CreateVolume", CREATE_LAB).await);
    let out = s.call("CreateVolume", CREATE_TOO_BIG).await;
    assert_status("CreateVolume", &out, ALREADY_EXISTS, "AlreadyExists");
    let out = s.call("CreateVolume", CREATE_WRONG_ZONE).await;
    assert_status(
        "CreateVolume",
        &out,
        RESOURCE_EXHAUSTED,
        "ResourceExhausted",
    );
    // One volume charged once out of two slots.
    assert_capacity(&s.ok("GetCapacity", CAPACITY_LAB).await, "134217728");
    s.ok("DeleteVolume", DELETE).await;
    assert_capacity(&s.ok("GetCapacity", CAPACITY_LAB).await, "268435456");
    s.shutdown().await;
}

/// Holds a committed RPC past its 2s grpcurl deadline at the fixture's
/// post-commit pause, running `during` once the exact committed ID is seen.
async fn time_out_at_pause<F: std::future::Future>(
    s: &Server,
    method: &str,
    json: &'static str,
    pause: drbd_csi_rpc::fixture::PostcommitPause,
    during: impl FnOnce() -> F,
) -> F::Output {
    let reached = pause.reached;
    let release = pause.release;
    let (lost, got) = tokio::join!(s.call_within(method, json, "2"), async {
        let id = tokio::time::timeout(BOUND, reached)
            .await
            .expect("pause reached within bound")
            .expect("committed id");
        assert_eq!(id, ID);
        during().await
    });
    assert_deadline(method, &lost);
    drop(release);
    got
}

const ID3: &str = "fake-0000000000000003";
const CREATE_2: &str = r#"{"name":"ext-vol-2","volumeCapabilities":[{"block":{},"accessMode":{"mode":"SINGLE_NODE_WRITER"}}]}"#;
const CREATE_2_TOO_BIG: &str = r#"{"name":"ext-vol-2","capacityRange":{"requiredBytes":"134217729"},"volumeCapabilities":[{"block":{},"accessMode":{"mode":"SINGLE_NODE_WRITER"}}]}"#;
const CREATE_RIVAL: &str = r#"{"name":"ext-vol-3","volumeCapabilities":[{"block":{},"accessMode":{"mode":"SINGLE_NODE_WRITER"}}]}"#;
/// Zero `availableCapacity` is a proto3 default that grpcurl omits (no
/// `-emit-defaults`); the explicit sizes are wrapper fields and stay.
const CAPACITY_FULL: &str = r#"{"maximumVolumeSize":"134217728","minimumVolumeSize":"134217728"}"#;

fn assert_exhausted(out: &Output) {
    assert_error("CreateVolume", out, RESOURCE_EXHAUSTED, "ResourceExhausted");
}

/// Contention for the last of two slots while the committing create is
/// held at its postcommit pause, then durable retry identity across a
/// journal reopen. Simulated slots only: no physical allocation, release,
/// failover or fencing is shown.
#[tokio::test(flavor = "current_thread")]
#[ignore = "requires external grpcurl"]
async fn grpcurl_last_slot_contention_across_journal_reopen() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("journal");
    let read = || std::fs::read(&path).expect("read journal");

    let runtime = FakeRuntime::initialize_journal(journal(&path, true)).expect("init");
    let s = Server::start(dir.path(), "a.sock", runtime.clone());
    let first = s.ok("CreateVolume", CREATE).await;
    assert_eq!(volume_id(&first), ID);

    let pause = runtime.arm_create().expect("arm create");
    let reached = pause.reached;
    let release = pause.release;
    // The held client's deadline exceeds BOUND so only the release ends it.
    let (held, (committed, retry, too_big, rival, capacity)) =
        tokio::join!(s.call_within("CreateVolume", CREATE_2, "30"), async {
            let id = tokio::time::timeout(BOUND, reached)
                .await
                .expect("pause reached within bound")
                .expect("committed id");
            assert_eq!(id, ID2);
            let committed = read();
            // No order is assumed among these racing clients.
            let (retry, too_big, rival, capacity) = tokio::join!(
                s.call("CreateVolume", CREATE_2),
                s.call("CreateVolume", CREATE_2_TOO_BIG),
                s.call("CreateVolume", CREATE_RIVAL),
                s.call("GetCapacity", CAPACITY_LAB),
            );
            assert_eq!(read(), committed, "racing calls must not touch the journal");
            release.send(()).expect("held create still paused");
            (committed, retry, too_big, rival, capacity)
        });
    assert!(
        retry.status.success(),
        "retry: {}",
        String::from_utf8_lossy(&retry.stderr)
    );
    let retry = String::from_utf8(retry.stdout).expect("utf8 stdout");
    assert_eq!(volume_id(&retry), ID2);
    assert_error("CreateVolume", &too_big, ALREADY_EXISTS, "AlreadyExists");
    assert_exhausted(&rival);
    assert_json("GetCapacity", &capacity, CAPACITY_FULL);
    // The released original reply is exactly the retried one.
    assert!(
        held.status.success(),
        "held: {}",
        String::from_utf8_lossy(&held.stderr)
    );
    let held = String::from_utf8(held.stdout).expect("utf8 stdout");
    assert_eq!(compact(&held), compact(&retry), "held reply");
    assert_eq!(read(), committed, "release must not touch the journal");
    s.shutdown().await;
    drop(runtime);

    let runtime = FakeRuntime::reopen_journal(journal(&path, false)).expect("reopen");
    let s = Server::start(dir.path(), "b.sock", runtime.clone());
    assert_eq!(read(), committed, "reopen must not touch the journal");
    assert_eq!(
        compact(&s.ok("CreateVolume", CREATE).await),
        compact(&first)
    );
    assert_eq!(
        compact(&s.ok("CreateVolume", CREATE_2).await),
        compact(&held)
    );
    assert_exhausted(&s.call("CreateVolume", CREATE_RIVAL).await);
    assert_json(
        "GetCapacity",
        &s.call("GetCapacity", CAPACITY_LAB).await,
        CAPACITY_FULL,
    );
    assert_eq!(read(), committed, "retries must not touch the journal");

    s.ok("DeleteVolume", DELETE).await;
    let third = s.ok("CreateVolume", CREATE_RIVAL).await;
    assert_eq!(volume_id(&third), ID3);
    let full = read();
    // A repeated delete of the gone ID frees nothing.
    s.ok("DeleteVolume", DELETE).await;
    assert_eq!(read(), full, "repeated delete must not touch the journal");
    assert_json(
        "GetCapacity",
        &s.call("GetCapacity", CAPACITY_LAB).await,
        CAPACITY_FULL,
    );
    assert_exhausted(&s.call("CreateVolume", CREATE).await);
    assert_eq!(
        compact(&s.ok("CreateVolume", CREATE_2).await),
        compact(&held)
    );
    assert_eq!(
        compact(&s.ok("CreateVolume", CREATE_RIVAL).await),
        compact(&third)
    );
    assert_eq!(read(), full, "full retries must not touch the journal");
    s.shutdown().await;
}

/// Two independent clients on separate listeners sharing one journal race
/// distinct fresh names for the final free slot, with no pause and no
/// chosen winner; the winner and loser are derived from the actual replies.
/// No server-side overlap, physical allocation or fencing is assumed.
#[tokio::test(flavor = "current_thread")]
#[ignore = "requires external grpcurl"]
async fn grpcurl_two_client_final_slot_race_across_journal_reopen() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("journal");
    let read = || std::fs::read(&path).expect("read journal");

    let runtime = FakeRuntime::initialize_journal(journal(&path, true)).expect("init");
    let a = Server::start(dir.path(), "a.sock", runtime.clone());
    let b = Server::start(dir.path(), "b.sock", runtime.clone());
    let first = a.ok("CreateVolume", CREATE).await;
    assert_eq!(volume_id(&first), ID);
    let before = read();

    let (out_2, out_rival) = tokio::join!(
        a.call("CreateVolume", CREATE_2),
        b.call("CreateVolume", CREATE_RIVAL),
    );
    let (won, lost, win_req, lose_req) = match (out_2.status.success(), out_rival.status.success())
    {
        (true, false) => (&out_2, &out_rival, CREATE_2, CREATE_RIVAL),
        (false, true) => (&out_rival, &out_2, CREATE_RIVAL, CREATE_2),
        _ => panic!(
            "expected exactly one winner: ext-vol-2 {:?} {}, ext-vol-3 {:?} {}",
            out_2.status.code(),
            String::from_utf8_lossy(&out_2.stderr),
            out_rival.status.code(),
            String::from_utf8_lossy(&out_rival.stderr)
        ),
    };
    assert_exhausted(lost);
    let won = String::from_utf8(won.stdout.clone()).expect("utf8 stdout");
    assert_eq!(volume_id(&won), ID2);
    // Same capacity and topology as the original occupant, only the ID differs.
    assert_eq!(
        compact(&won),
        compact(&first).replace(ID, ID2),
        "winner reply"
    );
    assert!(compact(&won).contains(r#""capacityBytes":"134217728""#));
    assert_json(
        "GetCapacity",
        &b.call("GetCapacity", CAPACITY_LAB).await,
        CAPACITY_FULL,
    );
    let committed = read();
    assert_eq!(
        snaps(&committed),
        snaps(&before) + 1,
        "one appended snapshot"
    );
    assert!(committed.starts_with(&before), "append only");
    a.shutdown().await;
    b.shutdown().await;
    drop(runtime);

    let runtime = FakeRuntime::reopen_journal(journal(&path, false)).expect("reopen");
    let s = Server::start(dir.path(), "c.sock", runtime.clone());
    assert_eq!(read(), committed, "reopen must not touch the journal");
    assert_eq!(compact(&s.ok("CreateVolume", win_req).await), compact(&won));
    assert_exhausted(&s.call("CreateVolume", lose_req).await);
    assert_eq!(
        compact(&s.ok("CreateVolume", CREATE).await),
        compact(&first)
    );
    assert_json(
        "GetCapacity",
        &s.call("GetCapacity", CAPACITY_LAB).await,
        CAPACITY_FULL,
    );
    assert_eq!(read(), committed, "retries must not touch the journal");

    // Free the winner only through the wire; the loser now fits as ID3.
    s.ok("DeleteVolume", DELETE_2).await;
    let freed = read();
    assert_eq!(snaps(&freed), snaps(&committed) + 1, "one delete snapshot");
    let third = s.ok("CreateVolume", lose_req).await;
    assert_eq!(volume_id(&third), ID3);
    assert_eq!(
        compact(&third),
        compact(&first).replace(ID, ID3),
        "third reply"
    );
    let full = read();
    assert_eq!(snaps(&full), snaps(&freed) + 1, "one create snapshot");
    assert_json(
        "GetCapacity",
        &s.call("GetCapacity", CAPACITY_LAB).await,
        CAPACITY_FULL,
    );

    // A stale delete of the old winner must not free the replacement.
    s.ok("DeleteVolume", DELETE_2).await;
    assert_eq!(read(), full, "stale delete must not touch the journal");
    assert_eq!(
        compact(&s.ok("CreateVolume", lose_req).await),
        compact(&third)
    );
    assert_eq!(
        compact(&s.ok("CreateVolume", CREATE).await),
        compact(&first)
    );
    assert_exhausted(&s.call("CreateVolume", win_req).await);
    assert_json(
        "GetCapacity",
        &s.call("GetCapacity", CAPACITY_LAB).await,
        CAPACITY_FULL,
    );
    assert_eq!(read(), full, "full retries must not touch the journal");
    s.shutdown().await;
}

fn volume_id(out: &str) -> String {
    let key = "\"volumeId\": \"";
    let start = out.find(key).expect("volumeId in create") + key.len();
    let len = out[start..].find('"').expect("volumeId end");
    out[start..start + len].to_owned()
}

const OUT_OF_RANGE: i32 = 11;
/// All on `ext-vol` with the exact lab requisite; only the range differs.
const CB_LIMIT_BELOW: &str = r#"{"name":"ext-vol","capacityRange":{"limitBytes":"134217727"},"volumeCapabilities":[{"block":{},"accessMode":{"mode":"SINGLE_NODE_WRITER"}}],"accessibilityRequirements":{"requisite":[{"segments":{"drbd.csi.chubo.dev/zone":"lab"}}]}}"#;
const CB_REQUIRED_ABOVE: &str = r#"{"name":"ext-vol","capacityRange":{"requiredBytes":"134217729"},"volumeCapabilities":[{"block":{},"accessMode":{"mode":"SINGLE_NODE_WRITER"}}],"accessibilityRequirements":{"requisite":[{"segments":{"drbd.csi.chubo.dev/zone":"lab"}}]}}"#;
const CB_NEGATIVE: &str = r#"{"name":"ext-vol","capacityRange":{"requiredBytes":"-1"},"volumeCapabilities":[{"block":{},"accessMode":{"mode":"SINGLE_NODE_WRITER"}}],"accessibilityRequirements":{"requisite":[{"segments":{"drbd.csi.chubo.dev/zone":"lab"}}]}}"#;
const CB_EMPTY: &str = r#"{"name":"ext-vol","capacityRange":{},"volumeCapabilities":[{"block":{},"accessMode":{"mode":"SINGLE_NODE_WRITER"}}],"accessibilityRequirements":{"requisite":[{"segments":{"drbd.csi.chubo.dev/zone":"lab"}}]}}"#;
const CB_INVERTED: &str = r#"{"name":"ext-vol","capacityRange":{"requiredBytes":"134217729","limitBytes":"134217728"},"volumeCapabilities":[{"block":{},"accessMode":{"mode":"SINGLE_NODE_WRITER"}}],"accessibilityRequirements":{"requisite":[{"segments":{"drbd.csi.chubo.dev/zone":"lab"}}]}}"#;
const CB_EXACT: &str = r#"{"name":"ext-vol","capacityRange":{"requiredBytes":"134217728","limitBytes":"134217728"},"volumeCapabilities":[{"block":{},"accessMode":{"mode":"SINGLE_NODE_WRITER"}}],"accessibilityRequirements":{"requisite":[{"segments":{"drbd.csi.chubo.dev/zone":"lab"}}]}}"#;
const CB_LIMIT_EQUAL: &str = r#"{"name":"ext-vol","capacityRange":{"limitBytes":"134217728"},"volumeCapabilities":[{"block":{},"accessMode":{"mode":"SINGLE_NODE_WRITER"}}],"accessibilityRequirements":{"requisite":[{"segments":{"drbd.csi.chubo.dev/zone":"lab"}}]}}"#;
const CB_REQUIRED_EQUAL: &str = r#"{"name":"ext-vol","capacityRange":{"requiredBytes":"134217728"},"volumeCapabilities":[{"block":{},"accessMode":{"mode":"SINGLE_NODE_WRITER"}}],"accessibilityRequirements":{"requisite":[{"segments":{"drbd.csi.chubo.dev/zone":"lab"}}]}}"#;
const CB_WIDER: &str = r#"{"name":"ext-vol","capacityRange":{"requiredBytes":"1","limitBytes":"268435456"},"volumeCapabilities":[{"block":{},"accessMode":{"mode":"SINGLE_NODE_WRITER"}}],"accessibilityRequirements":{"requisite":[{"segments":{"drbd.csi.chubo.dev/zone":"lab"}}]}}"#;
/// Second slot, then a new name that would fit and one that cannot.
const CB_SECOND: &str = r#"{"name":"ext-two","capacityRange":{"requiredBytes":"134217728","limitBytes":"134217728"},"volumeCapabilities":[{"block":{},"accessMode":{"mode":"SINGLE_NODE_WRITER"}}],"accessibilityRequirements":{"requisite":[{"segments":{"drbd.csi.chubo.dev/zone":"lab"}}]}}"#;
const CB_NEW_FITS: &str = r#"{"name":"ext-new","capacityRange":{"requiredBytes":"134217728"},"volumeCapabilities":[{"block":{},"accessMode":{"mode":"SINGLE_NODE_WRITER"}}],"accessibilityRequirements":{"requisite":[{"segments":{"drbd.csi.chubo.dev/zone":"lab"}}]}}"#;
const CB_NEW_BELOW: &str = r#"{"name":"ext-new","capacityRange":{"limitBytes":"134217727"},"volumeCapabilities":[{"block":{},"accessMode":{"mode":"SINGLE_NODE_WRITER"}}],"accessibilityRequirements":{"requisite":[{"segments":{"drbd.csi.chubo.dev/zone":"lab"}}]}}"#;

fn created_lab_as(id: &str) -> String {
    CREATED_LAB.replace(ID, id)
}

/// CreateVolume capacity bounds and status precedence on the external
/// socket across a lost reply and journal reopen, with DeleteVolume
/// idempotence and GetCapacity consistency. Fixed-size simulated slots
/// only: no physical allocation, resize or release is shown.
#[tokio::test(flavor = "current_thread")]
#[ignore = "requires external grpcurl"]
async fn grpcurl_capacity_bounds_and_status_precedence_across_journal_reopen() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("journal");
    let read = || std::fs::read(&path).expect("read journal");
    let malformed = [CB_NEGATIVE, CB_EMPTY, CB_INVERTED];
    let exclusions = [CB_LIMIT_BELOW, CB_REQUIRED_ABOVE];

    let runtime = FakeRuntime::initialize_journal(journal(&path, true)).expect("init");
    let s = Server::start(dir.path(), "a.sock", runtime.clone());
    let empty = read();
    // Before any create: no clamping to the fixed size, nothing charged.
    for bad in exclusions {
        let out = s.call("CreateVolume", bad).await;
        assert_error("CreateVolume", &out, OUT_OF_RANGE, "OutOfRange");
    }
    for bad in malformed {
        let out = s.call("CreateVolume", bad).await;
        assert_error("CreateVolume", &out, INVALID_ARGUMENT, "InvalidArgument");
    }
    assert_json(
        "GetCapacity",
        &s.call("GetCapacity", CAPACITY_LAB).await,
        CAPACITY_TWO,
    );
    assert_eq!(read(), empty, "pre-create refusals must not write");

    // Exact inclusive bounds commit; the original reply is lost at the
    // postcommit pause while an independent retry sees the committed ID.
    let pause = runtime.arm_create().expect("arm create");
    let (committed, during) = time_out_at_pause(&s, "CreateVolume", CB_EXACT, pause, || async {
        (read(), s.call("CreateVolume", CB_EXACT).await)
    })
    .await;
    assert_json("CreateVolume", &during, CREATED_LAB);
    assert_ne!(committed, empty, "exact create must commit");
    assert_eq!(read(), committed, "retry during pause must not write");
    s.shutdown().await;
    drop(runtime);

    let runtime = FakeRuntime::reopen_journal(journal(&path, false)).expect("reopen");
    let s = Server::start(dir.path(), "b.sock", runtime.clone());
    assert_eq!(read(), committed, "reopen must not write");
    for retry in [
        CB_EXACT,
        CB_LIMIT_EQUAL,
        CB_REQUIRED_EQUAL,
        CB_WIDER,
        CREATE_LAB,
    ] {
        assert_json(
            "CreateVolume",
            &s.call("CreateVolume", retry).await,
            CREATED_LAB,
        );
    }
    // Name lookup now precedes the range check for valid exclusions.
    for bad in exclusions {
        let out = s.call("CreateVolume", bad).await;
        assert_error("CreateVolume", &out, ALREADY_EXISTS, "AlreadyExists");
    }
    for bad in malformed {
        let out = s.call("CreateVolume", bad).await;
        assert_error("CreateVolume", &out, INVALID_ARGUMENT, "InvalidArgument");
    }
    assert_json(
        "GetCapacity",
        &s.call("GetCapacity", CAPACITY_LAB).await,
        CAPACITY_ONE,
    );
    assert_eq!(read(), committed, "retries and refusals must not write");

    // Fill the second slot.
    let second = created_lab_as(ID2);
    assert_json(
        "CreateVolume",
        &s.call("CreateVolume", CB_SECOND).await,
        &second,
    );
    let full = read();
    assert_ne!(full, committed, "second create must commit");
    for retry in [CB_LIMIT_EQUAL, CB_WIDER] {
        assert_json(
            "CreateVolume",
            &s.call("CreateVolume", retry).await,
            CREATED_LAB,
        );
    }
    for bad in exclusions {
        let out = s.call("CreateVolume", bad).await;
        assert_error("CreateVolume", &out, ALREADY_EXISTS, "AlreadyExists");
    }
    assert_exhausted(&s.call("CreateVolume", CB_NEW_FITS).await);
    let out = s.call("CreateVolume", CB_NEW_BELOW).await;
    assert_error("CreateVolume", &out, OUT_OF_RANGE, "OutOfRange");
    for bad in malformed {
        let out = s.call("CreateVolume", bad).await;
        assert_error("CreateVolume", &out, INVALID_ARGUMENT, "InvalidArgument");
    }
    assert_json(
        "GetCapacity",
        &s.call("GetCapacity", CAPACITY_LAB).await,
        CAPACITY_FULL,
    );
    assert_eq!(read(), full, "full refusals and retries must not write");

    // Release one slot; a repeated delete charges and frees nothing.
    assert_json("DeleteVolume", &s.call("DeleteVolume", DELETE).await, EMPTY);
    let deleted = read();
    assert_ne!(deleted, full, "delete must commit");
    assert_json("DeleteVolume", &s.call("DeleteVolume", DELETE).await, EMPTY);
    assert_eq!(read(), deleted, "repeated delete must not write");
    assert_json(
        "GetCapacity",
        &s.call("GetCapacity", CAPACITY_LAB).await,
        CAPACITY_ONE,
    );
    assert_json(
        "CreateVolume",
        &s.call("CreateVolume", CB_SECOND).await,
        &second,
    );
    assert_eq!(read(), deleted, "remaining retry must not write");

    // Replacement takes the exact next ID, never the deleted one.
    assert_json(
        "CreateVolume",
        &s.call("CreateVolume", CB_NEW_FITS).await,
        &created_lab_as(ID3),
    );
    let replaced = read();
    assert_json("DeleteVolume", &s.call("DeleteVolume", DELETE).await, EMPTY);
    assert_json(
        "GetCapacity",
        &s.call("GetCapacity", CAPACITY_LAB).await,
        CAPACITY_FULL,
    );
    assert_exhausted(&s.call("CreateVolume", CB_EXACT).await);
    assert_eq!(read(), replaced, "final refusals must not write");
    s.shutdown().await;
}

/// Publish and delete replies lost to real grpcurl deadlines after commit,
/// with competing claims and name reuse across journal reopens. Simulated
/// claims only; no real fencing is shown.
#[tokio::test(flavor = "current_thread")]
#[ignore = "requires external grpcurl"]
async fn grpcurl_lost_publish_and_delete_replies_across_journal_reopen() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("journal");
    let read = || std::fs::read(&path).expect("read journal");

    // Phase 1: publish to lab-a commits, its reply is held past the deadline
    // while a compatible retry and a lab-b rival race on other clients.
    let runtime = FakeRuntime::initialize_journal(journal(&path, true)).expect("init");
    let s = Server::start(dir.path(), "a.sock", runtime.clone());
    assert_created(&s.ok("CreateVolume", CREATE).await);
    let pause = runtime.arm_publish().expect("arm publish");
    let (same, rival) =
        time_out_at_pause(&s, "ControllerPublishVolume", PUBLISH_A, pause, || async {
            tokio::join!(
                s.call("ControllerPublishVolume", PUBLISH_A),
                s.call("ControllerPublishVolume", PUBLISH_B),
            )
        })
        .await;
    assert!(
        same.status.success(),
        "compatible retry: {}",
        String::from_utf8_lossy(&same.stderr)
    );
    assert_status(
        "ControllerPublishVolume",
        &rival,
        FAILED_PRECONDITION,
        "FailedPrecondition",
    );
    let claim = runtime.claim(ID).expect("claim").expect("active");
    assert_eq!(claim.node_id, "lab-a");
    assert_eq!(claim.generation, 1);
    s.shutdown().await;
    drop(runtime);

    let runtime = FakeRuntime::reopen_journal(journal(&path, false)).expect("reopen");
    assert_eq!(runtime.claim(ID).expect("claim"), Some(claim.clone()));
    let s = Server::start(dir.path(), "b.sock", runtime.clone());
    let before = read();
    s.ok("ControllerPublishVolume", PUBLISH_A).await;
    s.refused("ControllerPublishVolume", PUBLISH_B).await;
    s.refused("ControllerUnpublishVolume", UNPUBLISH_A).await;
    s.refused("DeleteVolume", DELETE).await;
    let stale_gen = FakeClaim {
        generation: 0,
        ..claim.clone()
    };
    let wrong_node = FakeClaim {
        node_id: "lab-b".to_owned(),
        ..claim.clone()
    };
    for stale in [stale_gen, wrong_node] {
        assert_eq!(
            runtime
                .simulate_release(&stale)
                .expect_err("stale release")
                .code(),
            tonic::Code::FailedPrecondition
        );
    }
    assert_eq!(runtime.claim(ID).expect("claim"), Some(claim.clone()));
    assert_eq!(read(), before, "refusals must not mutate the journal");

    runtime.simulate_release(&claim).expect("exact release");
    s.ok("ControllerUnpublishVolume", UNPUBLISH_A).await;

    // Phase 2: delete commits, its reply is held past the deadline.
    let pause = runtime.arm_delete().expect("arm delete");
    time_out_at_pause(&s, "DeleteVolume", DELETE, pause, || async {}).await;
    s.shutdown().await;
    drop(runtime);

    let runtime = FakeRuntime::reopen_journal(journal(&path, false)).expect("reopen");
    let s = Server::start(dir.path(), "c.sock", runtime.clone());
    assert_eq!(runtime.claim(ID).expect("claim"), None);
    assert_capacity(&s.ok("GetCapacity", CAPACITY_LAB).await, "268435456");
    let before = read();
    s.ok("DeleteVolume", DELETE).await;
    assert_eq!(read(), before, "missing delete must not mutate the journal");

    // Name reuse: the old delete retry must not touch the replacement.
    let replacement = volume_id(&s.ok("CreateVolume", CREATE).await);
    assert_eq!(replacement, "fake-0000000000000002");
    let before = read();
    s.ok("DeleteVolume", DELETE).await;
    assert_eq!(volume_id(&s.ok("CreateVolume", CREATE).await), replacement);
    assert_eq!(read(), before, "old delete and replay must not mutate");
    assert_capacity(&s.ok("GetCapacity", CAPACITY_LAB).await, "134217728");

    s.ok("DeleteVolume", r#"{"volumeId":"fake-0000000000000002"}"#)
        .await;
    assert_capacity(&s.ok("GetCapacity", CAPACITY_LAB).await, "268435456");
    s.shutdown().await;
}

/// Issue #17: concurrent claimants on two external clients, and an old
/// publish reply refused even after the claim returns to the SAME node and
/// boot via a complete transfer. Simulated claims only; no real fencing.
#[tokio::test(flavor = "current_thread")]
#[ignore = "requires external grpcurl"]
async fn grpcurl_stale_publish_refused_after_same_node_and_boot_reclaim() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("journal");
    let read = || std::fs::read(&path).expect("read journal");

    let runtime = FakeRuntime::initialize_journal(journal(&path, true)).expect("init");
    let s1 = Server::start(dir.path(), "a.sock", runtime.clone());
    let s2 = Server::start(dir.path(), "b.sock", runtime.clone());
    assert_created(&s1.ok("CreateVolume", CREATE).await);
    let pause = runtime.arm_publish().expect("arm publish");
    let reached = pause.reached;
    let release = pause.release;

    // The held call gets a generous deadline: it must end FailedPrecondition
    // from the recheck, never a deadline.
    let (held, (a3, before)) = tokio::join!(
        s1.call_within("ControllerPublishVolume", PUBLISH_A, "60"),
        async {
            let id = tokio::time::timeout(BOUND, reached)
                .await
                .expect("pause reached within bound")
                .expect("committed id");
            assert_eq!(id, ID);
            let a1 = runtime.claim(ID).expect("claim").expect("active");
            assert_eq!(a1.node_id, "lab-a");

            // Concurrent claimants on the other listener.
            s2.ok("ControllerPublishVolume", PUBLISH_A).await;
            s2.refused("ControllerPublishVolume", PUBLISH_B).await;
            assert_eq!(runtime.claim(ID).expect("claim"), Some(a1.clone()));

            // Complete transfer to lab-b and back to lab-a on the same boot.
            runtime.simulate_release(&a1).expect("exact release A1");
            s2.ok("ControllerPublishVolume", PUBLISH_B).await;
            let b2 = runtime.claim(ID).expect("claim").expect("active");
            assert_eq!(b2.node_id, "lab-b");
            assert!(b2.generation > a1.generation);
            runtime.simulate_release(&b2).expect("exact release B2");
            s2.ok("ControllerPublishVolume", PUBLISH_A).await;
            let a3 = runtime.claim(ID).expect("claim").expect("active");
            assert_eq!(a3.volume_id, ID);
            assert_eq!(a3.node_id, "lab-a");
            assert_eq!(a3.boot, a1.boot, "same boot");
            assert!(a3.generation > b2.generation);
            assert_ne!(a3, a1);

            let before = read();
            release.send(()).expect("held publish still waiting");
            (a3, before)
        }
    );
    // Same node and boot, but a newer generation: the old reply is refused.
    assert_eq!(held.status.code(), Some(64 + FAILED_PRECONDITION));
    assert_status(
        "ControllerPublishVolume",
        &held,
        FAILED_PRECONDITION,
        "FailedPrecondition",
    );
    assert!(held.stdout.is_empty(), "stale publish stdout");
    assert!(
        !deadline_reply(held.status.code(), &held.stderr),
        "stale publish must not end in a deadline"
    );
    assert_eq!(runtime.claim(ID).expect("claim"), Some(a3.clone()));
    assert_eq!(read(), before, "stale reply must not mutate the journal");
    s1.shutdown().await;
    s2.shutdown().await;
    drop(runtime);

    let runtime = FakeRuntime::reopen_journal(journal(&path, false)).expect("reopen");
    assert_eq!(runtime.claim(ID).expect("claim"), Some(a3.clone()));
    let s = Server::start(dir.path(), "c.sock", runtime.clone());
    let before = read();
    let a1 = FakeClaim {
        generation: 1,
        ..a3.clone()
    };
    assert_eq!(
        runtime
            .simulate_release(&a1)
            .expect_err("stale release A1")
            .code(),
        tonic::Code::FailedPrecondition
    );
    s.refused("ControllerUnpublishVolume", UNPUBLISH_A).await;
    s.refused("ControllerPublishVolume", PUBLISH_B).await;
    s.ok("ControllerPublishVolume", PUBLISH_A).await;
    assert_eq!(runtime.claim(ID).expect("claim"), Some(a3));
    assert_eq!(
        read(),
        before,
        "refusals and retry must not mutate the journal"
    );
    s.shutdown().await;
}

/// A claimant reboot while a committed publish reply is held strands the
/// claim: the reply fails, and neither exact original evidence nor new-boot
/// evidence releases it, even across a durable controller restart.
/// Simulated reboot only; it is not a real release or fencing.
#[tokio::test(flavor = "current_thread")]
#[ignore = "requires external grpcurl"]
async fn grpcurl_reboot_during_held_publish_strands_claim_across_journal_reopen() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("journal");
    let read = || std::fs::read(&path).expect("read journal");

    let runtime = FakeRuntime::initialize_journal(journal(&path, true)).expect("init");
    let s = Server::start(dir.path(), "a.sock", runtime.clone());
    assert_created(&s.ok("CreateVolume", CREATE).await);
    let pause = runtime.arm_publish().expect("arm publish");
    let reached = pause.reached;
    let release = pause.release;

    let (held, (stranded, before)) = tokio::join!(
        s.call_within("ControllerPublishVolume", PUBLISH_A, "60"),
        async {
            let id = tokio::time::timeout(BOUND, reached)
                .await
                .expect("pause reached within bound")
                .expect("committed id");
            assert_eq!(id, ID);
            let claim = runtime.claim(ID).expect("claim").expect("active");
            assert_eq!(
                claim,
                FakeClaim {
                    volume_id: ID.to_owned(),
                    node_id: "lab-a".to_owned(),
                    boot: 161,
                    generation: 1,
                }
            );
            assert_eq!(runtime.simulate_reboot("lab-a", 161).expect("reboot"), 162);
            let before = read();
            release.send(()).expect("held publish still waiting");
            (claim, before)
        }
    );
    assert_status(
        "ControllerPublishVolume",
        &held,
        FAILED_PRECONDITION,
        "FailedPrecondition",
    );
    assert!(held.stdout.is_empty(), "stranded publish stdout");
    assert!(
        !deadline_reply(held.status.code(), &held.stderr),
        "stranded publish must not end in a deadline"
    );
    assert_eq!(runtime.claim(ID).expect("claim"), Some(stranded.clone()));
    assert_eq!(read(), before, "failed reply must not mutate the journal");
    s.shutdown().await;
    drop(runtime);

    let runtime = FakeRuntime::reopen_journal(journal(&path, false)).expect("reopen");
    assert_eq!(runtime.claim(ID).expect("claim"), Some(stranded.clone()));
    assert_eq!(read(), before, "reopen must not mutate the journal");
    let s = Server::start(dir.path(), "b.sock", runtime.clone());

    let (retry, rival) = tokio::join!(
        s.call("ControllerPublishVolume", PUBLISH_A),
        s.call("ControllerPublishVolume", PUBLISH_B)
    );
    for out in [&retry, &rival] {
        assert_status(
            "ControllerPublishVolume",
            out,
            FAILED_PRECONDITION,
            "FailedPrecondition",
        );
        assert!(out.stdout.is_empty(), "refused publish stdout");
    }

    let new_boot = FakeClaim {
        boot: 162,
        ..stranded.clone()
    };
    for evidence in [&stranded, &new_boot] {
        assert_eq!(
            runtime
                .simulate_release(evidence)
                .expect_err("stranded claim must not release")
                .code(),
            tonic::Code::FailedPrecondition
        );
    }
    s.refused("ControllerUnpublishVolume", UNPUBLISH_A).await;
    s.refused("ControllerUnpublishVolume", UNPUBLISH_ANY).await;
    s.refused("DeleteVolume", DELETE).await;
    // Lab-b never held this claim. Its unpublish must succeed as a no-op.
    s.ok("ControllerUnpublishVolume", UNPUBLISH_B).await;
    assert_eq!(runtime.claim(ID).expect("claim"), Some(stranded));
    assert_eq!(read(), before, "refusals must not mutate the journal");
    s.shutdown().await;
}

const PUBLISH_2_B: &str = r#"{"volumeId":"fake-0000000000000002","nodeId":"lab-b","volumeCapability":{"block":{},"accessMode":{"mode":"SINGLE_NODE_WRITER"}}}"#;
const UNPUBLISH_2_B: &str = r#"{"volumeId":"fake-0000000000000002","nodeId":"lab-b"}"#;
const DELETE_2: &str = r#"{"volumeId":"fake-0000000000000002"}"#;
const PUBLISH_2_A: &str = r#"{"volumeId":"fake-0000000000000002","nodeId":"lab-a","volumeCapability":{"block":{},"accessMode":{"mode":"SINGLE_NODE_WRITER"}}}"#;
const UNPUBLISH_2_A: &str = r#"{"volumeId":"fake-0000000000000002","nodeId":"lab-a"}"#;

/// Issue #17: a CreateVolume reply held past delete and same-name
/// recreation, whose new incarnation has an active writer with the same
/// generation and boot as the old one, must be refused rather than
/// substituted. Old release evidence and the old delete must not touch the
/// replacement across a journal reopen. Simulated claims only; no physical
/// allocation, release or fencing authority is shown.
#[tokio::test(flavor = "current_thread")]
#[ignore = "requires external grpcurl"]
async fn grpcurl_stale_create_reply_refused_after_recreate_with_active_writer() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("journal");
    let read = || std::fs::read(&path).expect("read journal");

    let runtime = FakeRuntime::initialize_journal(journal(&path, true)).expect("init");
    let s = Server::start(dir.path(), "a.sock", runtime.clone());
    let pause = runtime.arm_create().expect("arm create");
    let reached = pause.reached;
    let release = pause.release;
    // The held client's deadline exceeds BOUND so only the release ends it.
    let (held, (old, new, before)) =
        tokio::join!(s.call_within("CreateVolume", CREATE, "30"), async {
            let id = tokio::time::timeout(BOUND, reached)
                .await
                .expect("pause reached within bound")
                .expect("committed id");
            assert_eq!(id, ID);
            assert_eq!(volume_id(&s.ok("CreateVolume", CREATE).await), ID);

            s.ok("ControllerPublishVolume", PUBLISH_A).await;
            let old = runtime.claim(ID).expect("claim").expect("active");
            assert_eq!(old.node_id, "lab-a");
            runtime.simulate_release(&old).expect("exact release");
            s.ok("DeleteVolume", DELETE).await;
            assert_eq!(runtime.claim(ID).expect("claim"), None);

            assert_eq!(volume_id(&s.ok("CreateVolume", CREATE).await), ID2);
            s.ok("ControllerPublishVolume", PUBLISH_2_A).await;
            let new = runtime.claim(ID2).expect("claim").expect("active");
            assert_eq!(new.node_id, "lab-a");
            // Generation collision across incarnations: only the ID differs.
            assert_eq!(new.generation, old.generation, "same generation");
            assert_eq!(new.boot, old.boot, "same boot");
            assert_ne!(new.volume_id, old.volume_id);
            assert_eq!(
                FakeClaim {
                    volume_id: ID2.to_owned(),
                    ..old.clone()
                },
                new
            );

            let before = read();
            release.send(()).expect("held create still paused");
            (old, new, before)
        });
    // The held reply must neither succeed nor name the replacement.
    assert_error(
        "CreateVolume",
        &held,
        FAILED_PRECONDITION,
        "FailedPrecondition",
    );
    assert_eq!(read(), before, "stale reply must not mutate the journal");
    assert_eq!(runtime.claim(ID2).expect("claim"), Some(new.clone()));
    s.shutdown().await;
    drop(runtime);

    let runtime = FakeRuntime::reopen_journal(journal(&path, false)).expect("reopen");
    assert_eq!(read(), before, "reopen must not mutate the journal");
    assert_eq!(runtime.claim(ID).expect("claim"), None);
    assert_eq!(runtime.claim(ID2).expect("claim"), Some(new.clone()));
    let s = Server::start(dir.path(), "b.sock", runtime.clone());

    assert_eq!(
        runtime
            .simulate_release(&old)
            .expect_err("old evidence must not release the replacement")
            .code(),
        tonic::Code::FailedPrecondition
    );
    let out = s.call("DeleteVolume", DELETE).await;
    assert_json("DeleteVolume", &out, EMPTY);
    s.refused("DeleteVolume", DELETE_2).await;
    s.refused("ControllerUnpublishVolume", UNPUBLISH_2_A).await;
    assert_eq!(runtime.claim(ID2).expect("claim"), Some(new.clone()));
    assert_eq!(volume_id(&s.ok("CreateVolume", CREATE).await), ID2);
    assert_capacity(&s.ok("GetCapacity", CAPACITY_LAB).await, "134217728");
    assert_eq!(
        read(),
        before,
        "stale evidence and refusals must not mutate"
    );

    runtime.simulate_release(&new).expect("exact release");
    assert_eq!(runtime.claim(ID2).expect("claim"), None);
    s.ok("ControllerUnpublishVolume", UNPUBLISH_2_A).await;
    s.ok("DeleteVolume", DELETE_2).await;
    assert_capacity(&s.ok("GetCapacity", CAPACITY_LAB).await, "268435456");
    s.shutdown().await;
}

/// A committed ControllerPublishVolume reply held across same-name volume
/// replacement: the replacement's writer collides on boot, node and
/// generation, differing only in the immutable volume ID. The late reply
/// must be refused, and old-ID evidence must not touch the replacement
/// across a journal reopen. Simulated claims only; no real release,
/// freshness or fencing claim.
#[tokio::test(flavor = "current_thread")]
#[ignore = "requires external grpcurl"]
async fn grpcurl_stale_publish_refused_after_same_name_replacement() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("journal");
    let read = || std::fs::read(&path).expect("read journal");

    let runtime = FakeRuntime::initialize_journal(journal(&path, true)).expect("init");
    let s1 = Server::start(dir.path(), "a.sock", runtime.clone());
    let s2 = Server::start(dir.path(), "b.sock", runtime.clone());
    assert_created(&s1.ok("CreateVolume", CREATE).await);
    let pause = runtime.arm_publish().expect("arm publish");
    let reached = pause.reached;
    let release = pause.release;

    // The held deadline exceeds BOUND so only the release ends it.
    let (held, (old, new, before)) = tokio::join!(
        s1.call_within("ControllerPublishVolume", PUBLISH_A, "60"),
        async {
            let id = tokio::time::timeout(BOUND, reached)
                .await
                .expect("pause reached within bound")
                .expect("committed id");
            assert_eq!(id, ID);
            let old = runtime.claim(ID).expect("claim").expect("active");
            assert_eq!(old.node_id, "lab-a");

            s2.refused("DeleteVolume", DELETE).await;
            assert_eq!(runtime.claim(ID).expect("claim"), Some(old.clone()));
            runtime.simulate_release(&old).expect("exact release");
            s2.ok("DeleteVolume", DELETE).await;
            assert_eq!(runtime.claim(ID).expect("claim"), None);

            assert_eq!(volume_id(&s2.ok("CreateVolume", CREATE).await), ID2);
            s2.ok("ControllerPublishVolume", PUBLISH_2_A).await;
            let new = runtime.claim(ID2).expect("claim").expect("active");
            assert_ne!(new.volume_id, old.volume_id);
            assert_eq!(new.boot, old.boot, "same boot");
            assert_eq!(new.node_id, old.node_id, "same node");
            assert_eq!(new.generation, old.generation, "same generation");
            assert_eq!(
                FakeClaim {
                    volume_id: ID2.to_owned(),
                    ..old.clone()
                },
                new
            );

            let before = read();
            release.send(()).expect("held publish still waiting");
            (old, new, before)
        }
    );
    assert_error(
        "ControllerPublishVolume",
        &held,
        FAILED_PRECONDITION,
        "FailedPrecondition",
    );
    assert!(
        !deadline_reply(held.status.code(), &held.stderr),
        "stale publish must not end in a deadline"
    );
    assert_eq!(read(), before, "stale reply must not mutate the journal");
    assert_eq!(runtime.claim(ID).expect("claim"), None);
    assert_eq!(runtime.claim(ID2).expect("claim"), Some(new.clone()));
    s1.shutdown().await;
    s2.shutdown().await;
    drop(runtime);

    let runtime = FakeRuntime::reopen_journal(journal(&path, false)).expect("reopen");
    assert_eq!(read(), before, "reopen must not mutate the journal");
    assert_eq!(runtime.claim(ID).expect("claim"), None);
    assert_eq!(runtime.claim(ID2).expect("claim"), Some(new.clone()));
    let s = Server::start(dir.path(), "c.sock", runtime.clone());

    let out = s.call("ControllerPublishVolume", PUBLISH_A).await;
    assert_error("ControllerPublishVolume", &out, NOT_FOUND, "NotFound");
    assert_eq!(
        runtime
            .simulate_release(&old)
            .expect_err("old evidence must not release the replacement")
            .code(),
        tonic::Code::FailedPrecondition
    );
    let out = s.call("ControllerUnpublishVolume", UNPUBLISH_A).await;
    assert_json("ControllerUnpublishVolume", &out, EMPTY);
    s.refused("ControllerUnpublishVolume", UNPUBLISH_2_A).await;
    s.refused("DeleteVolume", DELETE_2).await;
    assert_eq!(runtime.claim(ID2).expect("claim"), Some(new.clone()));
    assert_capacity(&s.ok("GetCapacity", CAPACITY_LAB).await, "134217728");
    assert_eq!(read(), before, "refusals must not mutate the journal");

    runtime.simulate_release(&new).expect("exact release");
    assert_eq!(runtime.claim(ID2).expect("claim"), None);
    s.ok("ControllerUnpublishVolume", UNPUBLISH_2_A).await;
    s.ok("DeleteVolume", DELETE_2).await;
    assert_capacity(&s.ok("GetCapacity", CAPACITY_LAB).await, "268435456");
    s.shutdown().await;
}

fn assert_refused(runtime: &FakeRuntime, evidence: &FakeClaim) {
    assert_eq!(
        runtime
            .simulate_release(evidence)
            .expect_err("stranded claim must not release")
            .code(),
        tonic::Code::FailedPrecondition
    );
}

/// A reboot of lab-a while lab-b's committed publish of a second volume is
/// held strands only lab-a's claim. Lab-b's reply and full lifecycle still
/// complete across journal reopens. Simulated claims only; no real release
/// or fencing.
#[tokio::test(flavor = "current_thread")]
#[ignore = "requires external grpcurl"]
async fn grpcurl_unaffected_volume_completes_while_other_writer_is_stranded() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("journal");
    let read = || std::fs::read(&path).expect("read journal");

    let runtime = FakeRuntime::initialize_journal(journal(&path, true)).expect("init");
    let s = Server::start(dir.path(), "a.sock", runtime.clone());
    assert_created(&s.ok("CreateVolume", CREATE).await);
    assert_eq!(volume_id(&s.ok("CreateVolume", CREATE_2).await), ID2);
    assert_json(
        "ControllerPublishVolume",
        &s.call("ControllerPublishVolume", PUBLISH_A).await,
        EMPTY,
    );
    let stranded = runtime.claim(ID).expect("claim").expect("active");
    assert_eq!((stranded.node_id.as_str(), stranded.boot), ("lab-a", 161));

    let pause = runtime.arm_publish().expect("arm publish");
    let reached = pause.reached;
    let release = pause.release;
    let (held, (claim_b, before)) = tokio::join!(
        s.call_within("ControllerPublishVolume", PUBLISH_2_B, "60"),
        async {
            let id = tokio::time::timeout(BOUND, reached)
                .await
                .expect("pause reached within bound")
                .expect("committed id");
            assert_eq!(id, ID2);
            let claim = runtime.claim(ID2).expect("claim").expect("active");
            assert_eq!(claim.node_id, "lab-b");
            assert_eq!(runtime.simulate_reboot("lab-a", 161).expect("reboot"), 162);
            let before = read();
            release.send(()).expect("held publish still waiting");
            (claim, before)
        }
    );
    assert_json("ControllerPublishVolume", &held, EMPTY);
    assert_eq!(
        read(),
        before,
        "unaffected reply must not mutate the journal"
    );
    assert_eq!(runtime.claim(ID).expect("claim"), Some(stranded.clone()));
    assert_eq!(runtime.claim(ID2).expect("claim"), Some(claim_b.clone()));
    s.shutdown().await;
    drop(runtime);

    let runtime = FakeRuntime::reopen_journal(journal(&path, false)).expect("reopen");
    assert_eq!(read(), before, "reopen must not mutate the journal");
    assert_eq!(runtime.claim(ID).expect("claim"), Some(stranded.clone()));
    assert_eq!(runtime.claim(ID2).expect("claim"), Some(claim_b.clone()));
    let new_boot = FakeClaim {
        boot: 162,
        ..stranded.clone()
    };
    assert_refused(&runtime, &stranded);
    assert_refused(&runtime, &new_boot);
    assert_eq!(
        read(),
        before,
        "refused release must not mutate the journal"
    );
    let s = Server::start(dir.path(), "b.sock", runtime.clone());

    assert_json(
        "ControllerPublishVolume",
        &s.call("ControllerPublishVolume", PUBLISH_2_B).await,
        EMPTY,
    );
    assert_eq!(
        read(),
        before,
        "idempotent retry must not mutate the journal"
    );
    assert_eq!(runtime.claim(ID2).expect("claim"), Some(claim_b.clone()));
    runtime.simulate_release(&claim_b).expect("release lab-b");
    assert_eq!(runtime.claim(ID2).expect("claim"), None);
    assert_eq!(runtime.claim(ID).expect("claim"), Some(stranded.clone()));
    assert_json(
        "ControllerUnpublishVolume",
        &s.call("ControllerUnpublishVolume", UNPUBLISH_2_B).await,
        EMPTY,
    );
    assert_json(
        "DeleteVolume",
        &s.call("DeleteVolume", DELETE_2).await,
        EMPTY,
    );
    assert_capacity(&s.ok("GetCapacity", CAPACITY_LAB).await, "134217728");
    assert_eq!(runtime.claim(ID).expect("claim"), Some(stranded.clone()));
    s.shutdown().await;
    drop(runtime);

    let after = read();
    let runtime = FakeRuntime::reopen_journal(journal(&path, false)).expect("reopen");
    assert_eq!(read(), after, "reopen must not mutate the journal");
    assert_eq!(runtime.claim(ID).expect("claim"), Some(stranded.clone()));
    assert_eq!(runtime.claim(ID2).expect("claim"), None);
    assert_refused(&runtime, &stranded);
    assert_refused(&runtime, &new_boot);
    let s = Server::start(dir.path(), "c.sock", runtime.clone());
    for (method, json) in [
        ("ControllerPublishVolume", PUBLISH_B),
        ("ControllerUnpublishVolume", UNPUBLISH_ANY),
        ("DeleteVolume", DELETE),
    ] {
        let out = s.call(method, json).await;
        assert_error(method, &out, FAILED_PRECONDITION, "FailedPrecondition");
    }
    assert_capacity(&s.ok("GetCapacity", CAPACITY_LAB).await, "134217728");
    assert_eq!(runtime.claim(ID).expect("claim"), Some(stranded));
    assert_eq!(read(), after, "refusals must not mutate the journal");
    s.shutdown().await;
}

/// Issue #17: DeleteVolume races the first ControllerPublishVolume of the
/// same unclaimed ID on two external clients with no preselected winner.
/// Neither a deleted volume may gain a writer nor a claimed volume be
/// deleted, across a journal reopen. Fake runtime only: says nothing about
/// fencing or whether the server ran the handlers simultaneously.
#[tokio::test(flavor = "current_thread")]
#[ignore = "requires external grpcurl"]
async fn grpcurl_delete_races_first_publish_across_journal_reopen() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("journal");
    let read = || std::fs::read(&path).expect("read journal");

    let runtime = FakeRuntime::initialize_journal(journal(&path, true)).expect("init");
    let s = Server::start(dir.path(), "a.sock", runtime.clone());
    assert_created(&s.ok("CreateVolume", CREATE).await);
    assert_eq!(runtime.claim(ID).expect("claim"), None);
    let created = read();
    let (del, publ) = tokio::join!(
        s.call("DeleteVolume", DELETE),
        s.call("ControllerPublishVolume", PUBLISH_A),
    );
    let publish_won = match (del.status.success(), publ.status.success()) {
        (false, true) => true,
        (true, false) => false,
        _ => panic!(
            "expected exactly one success: delete {:?} {}, publish {:?} {}",
            del.status.code(),
            String::from_utf8_lossy(&del.stderr),
            publ.status.code(),
            String::from_utf8_lossy(&publ.stderr)
        ),
    };
    // Checks one outcome pair; returns the expected persisted claim.
    let check = |del: &Output, publ: &Output, runtime: &FakeRuntime| {
        if publish_won {
            assert_json("ControllerPublishVolume", publ, EMPTY);
            assert_error(
                "DeleteVolume",
                del,
                FAILED_PRECONDITION,
                "FailedPrecondition",
            );
            let claim = runtime.claim(ID).expect("claim").expect("active");
            assert_eq!(claim.volume_id, ID);
            assert_eq!(claim.node_id, "lab-a");
            assert_eq!(claim.generation, 1);
            Some(claim)
        } else {
            assert_json("DeleteVolume", del, EMPTY);
            assert_error("ControllerPublishVolume", publ, NOT_FOUND, "NotFound");
            assert_eq!(runtime.claim(ID).expect("claim"), None);
            None
        }
    };
    let expected = check(&del, &publ, &runtime);
    let raced = read();
    assert!(raced.starts_with(&created), "journal is append-only");
    assert_eq!(snaps(&raced), snaps(&created) + 1, "one winner snapshot");
    s.shutdown().await;
    drop(runtime);

    let runtime = FakeRuntime::reopen_journal(journal(&path, false)).expect("reopen");
    assert_eq!(read(), raced, "reopen must not mutate the journal");
    assert_eq!(runtime.claim(ID).expect("claim"), expected);
    let s = Server::start(dir.path(), "b.sock", runtime.clone());
    // Serial retries: loser first, then winner.
    let (del, publ) = if publish_won {
        let del = s.call("DeleteVolume", DELETE).await;
        (del, s.call("ControllerPublishVolume", PUBLISH_A).await)
    } else {
        let publ = s.call("ControllerPublishVolume", PUBLISH_A).await;
        (s.call("DeleteVolume", DELETE).await, publ)
    };
    assert_eq!(check(&del, &publ, &runtime), expected);
    if publish_won {
        s.refused("ControllerPublishVolume", PUBLISH_B).await;
        s.refused("ControllerUnpublishVolume", UNPUBLISH_ANY).await;
    } else {
        let out = s.call("ValidateVolumeCapabilities", VALIDATE_BLOCK).await;
        assert_error("ValidateVolumeCapabilities", &out, NOT_FOUND, "NotFound");
    }
    assert_eq!(runtime.claim(ID).expect("claim"), expected);
    assert_eq!(read(), raced, "retries and refusals must not write");
    s.shutdown().await;
}
