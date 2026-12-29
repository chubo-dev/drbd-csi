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
        let sock = self.sock.clone();
        let method = format!("csi.v1.Controller/{method}");
        let proto = concat!(env!("CARGO_MANIFEST_DIR"), "/proto");
        tokio::task::spawn_blocking(move || {
            Command::new("grpcurl")
                .args(["-plaintext", "-unix", "-max-time", "5", "-import-path"])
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
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(
            out.status.code(),
            Some(64 + FAILED_PRECONDITION),
            "{method} unexpected status: {stderr}"
        );
        assert!(
            stderr.contains("Code: FailedPrecondition"),
            "{method} stderr: {stderr}"
        );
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
