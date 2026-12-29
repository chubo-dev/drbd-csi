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
        let sock = self.sock.clone();
        let method = format!("csi.v1.Controller/{method}");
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

fn volume_id(out: &str) -> String {
    let key = "\"volumeId\": \"";
    let start = out.find(key).expect("volumeId in create") + key.len();
    let len = out[start..].find('"').expect("volumeId end");
    out[start..start + len].to_owned()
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
