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
const DEADLINE_EXCEEDED: i32 = 4;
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
    assert_status("CreateVolume", &lost, DEADLINE_EXCEEDED, "DeadlineExceeded");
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
