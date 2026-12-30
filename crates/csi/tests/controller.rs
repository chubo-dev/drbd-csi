//! Fake Controller RPCs over a real Unix socket with generated clients.
#![cfg(unix)]

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use drbd_csi_rpc::fixture::{
    FakeClaim, FakeRuntime, NODES, PostcommitPause, VOLUME_BYTES, serve_fake_controller,
};
use drbd_csi_rpc::v1::{
    CapacityRange, ControllerGetCapabilitiesRequest, ControllerGetVolumeRequest,
    ControllerPublishVolumeRequest, ControllerUnpublishVolumeRequest, CreateVolumeRequest,
    DeleteVolumeRequest, GetCapacityRequest, GetPluginCapabilitiesRequest, GetPluginInfoRequest,
    ProbeRequest, Topology, TopologyRequirement, ValidateVolumeCapabilitiesRequest,
    ValidateVolumeCapabilitiesResponse, Volume, VolumeCapability,
    controller_client::ControllerClient,
    controller_service_capability::{Type as CapType, rpc::Type as RpcType},
    identity_client::IdentityClient,
    plugin_capability::{Type as PluginCapType, service::Type as ServiceType},
    volume_capability::{AccessMode, AccessType, BlockVolume, MountVolume, access_mode::Mode},
};
use hyper_util::rt::TokioIo;
use tokio::net::{UnixListener, UnixStream};
use tokio::task::JoinHandle;
use tonic::{Code, transport::Channel, transport::Endpoint};

const BOUND: Duration = Duration::from_secs(10);
const SECRET: &str = "s3cr3t-value-must-not-echo";

struct Server {
    stop: tokio::sync::oneshot::Sender<()>,
    task: JoinHandle<Result<(), tonic::transport::Error>>,
    client: ControllerClient<Channel>,
    identity: IdentityClient<Channel>,
}

impl Server {
    async fn start(dir: impl AsRef<Path>, sock: &str, runtime: FakeRuntime) -> Self {
        let path: PathBuf = dir.as_ref().join(sock);
        let listener = UnixListener::bind(&path).expect("bind");
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let task = tokio::spawn(serve_fake_controller(listener, runtime, async {
            let _ = stopped.await;
        }));
        let channel = tokio::time::timeout(
            BOUND,
            Endpoint::try_from("http://[::]:50051")
                .expect("endpoint")
                .connect_with_connector(tower::service_fn(move |_| {
                    let path = path.clone();
                    async move {
                        Ok::<_, std::io::Error>(TokioIo::new(UnixStream::connect(path).await?))
                    }
                })),
        )
        .await
        .expect("connect within bound")
        .expect("connect");
        Self {
            stop,
            task,
            identity: IdentityClient::new(channel.clone()),
            client: ControllerClient::new(channel),
        }
    }

    async fn shutdown(self) {
        drop(self.client);
        drop(self.identity);
        self.stop.send(()).expect("server alive");
        tokio::time::timeout(BOUND, self.task)
            .await
            .expect("graceful shutdown within bound")
            .expect("join")
            .expect("serve");
    }
}

fn lab() -> Topology {
    Topology {
        segments: HashMap::from([("drbd.csi.chubo.dev/zone".to_owned(), "lab".to_owned())]),
    }
}

fn other() -> Topology {
    Topology {
        segments: HashMap::from([("drbd.csi.chubo.dev/zone".to_owned(), "elsewhere".to_owned())]),
    }
}

fn block_rwo() -> VolumeCapability {
    VolumeCapability {
        access_type: Some(AccessType::Block(BlockVolume {})),
        access_mode: Some(AccessMode {
            mode: Mode::SingleNodeWriter as i32,
        }),
    }
}

fn req(name: &str) -> CreateVolumeRequest {
    CreateVolumeRequest {
        name: name.to_owned(),
        volume_capabilities: vec![block_rwo()],
        ..Default::default()
    }
}

fn range(required: i64, limit: i64) -> Option<CapacityRange> {
    Some(CapacityRange {
        required_bytes: required,
        limit_bytes: limit,
    })
}

async fn create(c: &mut ControllerClient<Channel>, r: CreateVolumeRequest) -> Result<Volume, Code> {
    c.create_volume(r)
        .await
        .map(|resp| resp.into_inner().volume.expect("volume"))
        .map_err(|s| {
            assert!(!s.message().contains(SECRET), "secret echoed");
            s.code()
        })
}

async fn available(c: &mut ControllerClient<Channel>, r: GetCapacityRequest) -> i64 {
    c.get_capacity(r)
        .await
        .expect("capacity")
        .into_inner()
        .available_capacity
}

async fn free(c: &mut ControllerClient<Channel>) -> i64 {
    available(c, GetCapacityRequest::default()).await
}

#[tokio::test(flavor = "current_thread")]
async fn capabilities_advertise_create_delete_publish_and_capacity() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut s = Server::start(&dir, "csi.sock", FakeRuntime::default()).await;
    tokio::time::timeout(BOUND, async {
        let caps = s
            .client
            .controller_get_capabilities(ControllerGetCapabilitiesRequest {})
            .await
            .expect("caps")
            .into_inner();
        let mut types: Vec<i32> = caps
            .capabilities
            .iter()
            .map(|c| match c.r#type {
                Some(CapType::Rpc(ref r)) => r.r#type,
                None => panic!("empty capability"),
            })
            .collect();
        types.sort_unstable();
        assert_eq!(
            types,
            vec![
                RpcType::CreateDeleteVolume as i32,
                RpcType::PublishUnpublishVolume as i32,
                RpcType::GetCapacity as i32
            ]
        );
        let err = s
            .client
            .controller_get_volume(ControllerGetVolumeRequest::default())
            .await
            .expect_err("get volume unsupported");
        assert_eq!(err.code(), Code::Unimplemented);
    })
    .await
    .expect("rpcs within bound");
    s.shutdown().await;
}

#[tokio::test(flavor = "current_thread")]
async fn invalid_and_unsupported_requests_consume_nothing() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut s = Server::start(&dir, "csi.sock", FakeRuntime::default()).await;
    tokio::time::timeout(BOUND, async {
        let c = &mut s.client;
        let full = 2 * VOLUME_BYTES;
        assert_eq!(free(c).await, full);

        let mut cases = vec![
            req(""),
            req(&"a".repeat(129)),
            req("bad/name"),
            req("ünicode"),
        ];
        let mut r = req("v");
        r.volume_capabilities.clear();
        cases.push(r);
        let mut r = req("v");
        r.volume_capabilities.push(block_rwo());
        cases.push(r);
        let mut r = req("v");
        r.volume_capabilities[0].access_type = Some(AccessType::Mount(MountVolume::default()));
        cases.push(r);
        let mut r = req("v");
        r.volume_capabilities[0].access_mode = Some(AccessMode {
            mode: Mode::MultiNodeMultiWriter as i32,
        });
        cases.push(r);
        let mut r = req("v");
        r.volume_capabilities[0].access_mode = None;
        cases.push(r);
        let mut r = req("v");
        r.secrets.insert("token".to_owned(), SECRET.to_owned());
        cases.push(r);
        let mut r = req("v");
        r.parameters.insert("k".to_owned(), SECRET.to_owned());
        cases.push(r);
        let mut r = req("v");
        r.mutable_parameters.insert("k".to_owned(), "x".to_owned());
        cases.push(r);
        for cr in [range(-1, 0), range(0, -1), range(0, 0), range(2, 1)] {
            let mut r = req("v");
            r.capacity_range = cr;
            cases.push(r);
        }
        let mut r = req("v");
        r.accessibility_requirements = Some(TopologyRequirement::default());
        cases.push(r);
        let mut r = req("v");
        r.accessibility_requirements = Some(TopologyRequirement {
            requisite: vec![Topology::default()],
            preferred: vec![],
        });
        cases.push(r);
        let mut r = req("v");
        r.accessibility_requirements = Some(TopologyRequirement {
            requisite: vec![lab()],
            preferred: vec![other()],
        });
        cases.push(r);

        for r in cases {
            assert_eq!(create(c, r).await, Err(Code::InvalidArgument));
        }
        assert_eq!(free(c).await, full);

        // Well formed but unsatisfiable on a fresh name.
        let mut r = req("v");
        r.capacity_range = range(VOLUME_BYTES + 1, 0);
        assert_eq!(create(c, r).await, Err(Code::OutOfRange));
        let mut r = req("v");
        r.capacity_range = range(0, VOLUME_BYTES - 1);
        assert_eq!(create(c, r).await, Err(Code::OutOfRange));
        let mut r = req("v");
        r.accessibility_requirements = Some(TopologyRequirement {
            requisite: vec![other()],
            preferred: vec![],
        });
        assert_eq!(create(c, r).await, Err(Code::ResourceExhausted));
        assert_eq!(free(c).await, full);

        let err = c
            .delete_volume(DeleteVolumeRequest::default())
            .await
            .expect_err("empty id");
        assert_eq!(err.code(), Code::InvalidArgument);
    })
    .await
    .expect("rpcs within bound");
    s.shutdown().await;
}

#[tokio::test(flavor = "current_thread")]
async fn retries_topology_capacity_and_restart_share_one_ledger() {
    let dir = tempfile::tempdir().expect("tempdir");
    let runtime = FakeRuntime::default();
    let mut s = Server::start(&dir, "a.sock", runtime.clone()).await;

    let (first, racer) = tokio::time::timeout(BOUND, async {
        let c = &mut s.client;
        // Concurrent claims of one name yield exactly one volume.
        let mut c2 = c.clone();
        let (a, b) = tokio::join!(create(c, req("pvc-a")), create(&mut c2, req("pvc-a")));
        let a = a.expect("create a");
        assert_eq!(a, b.expect("create a race"));
        assert_eq!(a.capacity_bytes, VOLUME_BYTES);
        assert_eq!(a.accessible_topology, vec![lab()]);
        assert_eq!(free(c).await, VOLUME_BYTES);

        // Compatible retries with different bounds and topology hints.
        for (cr, topo) in [
            (range(1, 0), None),
            (range(0, VOLUME_BYTES), None),
            (range(VOLUME_BYTES, VOLUME_BYTES), None),
            (
                None,
                Some(TopologyRequirement {
                    requisite: vec![other(), lab()],
                    preferred: vec![other()],
                }),
            ),
            (
                None,
                Some(TopologyRequirement {
                    requisite: vec![],
                    preferred: vec![other()],
                }),
            ),
        ] {
            let mut r = req("pvc-a");
            r.capacity_range = cr;
            r.accessibility_requirements = topo;
            assert_eq!(create(c, r).await.expect("retry"), a);
        }

        // Incompatible same-name retries leave state unchanged.
        let mut r = req("pvc-a");
        r.capacity_range = range(VOLUME_BYTES + 1, 0);
        assert_eq!(create(c, r).await, Err(Code::AlreadyExists));
        let mut r = req("pvc-a");
        r.accessibility_requirements = Some(TopologyRequirement {
            requisite: vec![other()],
            preferred: vec![],
        });
        assert_eq!(create(c, r).await, Err(Code::AlreadyExists));
        let mut r = req("pvc-a");
        r.volume_capabilities[0].access_type = Some(AccessType::Mount(MountVolume::default()));
        assert_eq!(create(c, r).await, Err(Code::AlreadyExists));
        assert_eq!(free(c).await, VOLUME_BYTES);

        // Capacity by topology and capability.
        let lab_cap = GetCapacityRequest {
            accessible_topology: Some(lab()),
            volume_capabilities: vec![block_rwo()],
            ..Default::default()
        };
        assert_eq!(available(c, lab_cap.clone()).await, VOLUME_BYTES);
        let mut duplicate = lab_cap.clone();
        duplicate.volume_capabilities.push(block_rwo());
        let reply = c
            .get_capacity(duplicate)
            .await
            .expect("duplicate")
            .into_inner();
        assert_eq!(reply.available_capacity, 0);
        assert_eq!(reply.maximum_volume_size, None);
        assert_eq!(reply.minimum_volume_size, None);
        let away = GetCapacityRequest {
            accessible_topology: Some(other()),
            ..Default::default()
        };
        assert_eq!(available(c, away).await, 0);
        let mut mount = block_rwo();
        mount.access_type = Some(AccessType::Mount(MountVolume::default()));
        let mount_cap = GetCapacityRequest {
            volume_capabilities: vec![mount],
            ..Default::default()
        };
        assert_eq!(available(c, mount_cap).await, 0);
        let err = c
            .get_capacity(GetCapacityRequest {
                accessible_topology: Some(Topology::default()),
                ..Default::default()
            })
            .await
            .expect_err("empty segments");
        assert_eq!(err.code(), Code::InvalidArgument);

        let b = create(c, req("pvc-b")).await.expect("create b");
        assert_ne!(a.volume_id, b.volume_id);
        assert_eq!(free(c).await, 0);
        assert_eq!(available(c, lab_cap).await, 0);
        // Full pool: new names exhausted, existing names still retry.
        assert_eq!(create(c, req("pvc-c")).await, Err(Code::ResourceExhausted));
        assert_eq!(create(c, req("pvc-a")).await.expect("retry when full"), a);
        (a, b)
    })
    .await
    .expect("rpcs within bound");
    s.shutdown().await;

    // Restart over the same runtime: replay after a lost response.
    let mut s = Server::start(&dir, "b.sock", runtime).await;
    tokio::time::timeout(BOUND, async {
        let c = &mut s.client;
        assert_eq!(free(c).await, 0);
        assert_eq!(create(c, req("pvc-a")).await.expect("replay"), first);
        assert_eq!(create(c, req("pvc-b")).await.expect("replay b"), racer);

        // Delete, absent delete, recreate, stale delete cannot free successor.
        let del = |id: &str| DeleteVolumeRequest {
            volume_id: id.to_owned(),
            ..Default::default()
        };
        c.delete_volume(del(&first.volume_id))
            .await
            .expect("delete");
        assert_eq!(free(c).await, VOLUME_BYTES);
        c.delete_volume(del(&first.volume_id))
            .await
            .expect("absent delete ok");
        c.delete_volume(del("fake-unknown"))
            .await
            .expect("unknown delete ok");
        let mut d = del(&racer.volume_id);
        d.secrets.insert("token".to_owned(), SECRET.to_owned());
        let e = c.delete_volume(d).await.expect_err("unexpected secrets");
        assert_eq!(e.code(), Code::InvalidArgument);
        assert!(!e.message().contains(SECRET));
        assert_eq!(free(c).await, VOLUME_BYTES);
        c.delete_volume(del(&racer.volume_id))
            .await
            .expect("delete b");
        assert_eq!(free(c).await, 2 * VOLUME_BYTES);

        let again = create(c, req("pvc-a")).await.expect("recreate");
        assert_ne!(again.volume_id, first.volume_id);
        assert_ne!(again.volume_id, racer.volume_id);
        c.delete_volume(del(&first.volume_id))
            .await
            .expect("stale delete ok");
        assert_eq!(free(c).await, VOLUME_BYTES);
        assert_eq!(
            create(c, req("pvc-a")).await.expect("successor kept"),
            again
        );
    })
    .await
    .expect("rpcs within bound");
    s.shutdown().await;
}

fn topo(pairs: &[(&str, &str)]) -> Topology {
    Topology {
        segments: pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect(),
    }
}

fn reqs(requisite: Vec<Topology>, preferred: Vec<Topology>) -> Option<TopologyRequirement> {
    Some(TopologyRequirement {
        requisite,
        preferred,
    })
}

async fn capacity_code(c: &mut ControllerClient<Channel>, t: Topology) -> Result<i64, Code> {
    c.get_capacity(GetCapacityRequest {
        accessible_topology: Some(t),
        ..Default::default()
    })
    .await
    .map(|r| r.into_inner().available_capacity)
    .map_err(|s| {
        assert!(!s.message().contains(SECRET), "field echoed");
        s.code()
    })
}

/// Malformed segments; every one must be rejected everywhere.
fn malformed() -> Vec<Topology> {
    let k = "drbd.csi.chubo.dev/zone";
    let n63 = "a".repeat(63);
    let n64_owned = "a".repeat(64);
    let n64 = n64_owned.as_str();
    let p64_key_owned = format!("{}.dev/zone", "a".repeat(60));
    let p64_key = p64_key_owned.as_str();
    let n64_key_owned = format!("drbd.csi.chubo.dev/{n64}");
    let n64_key = n64_key_owned.as_str();
    let secret_owned = format!("{SECRET}{n63}");
    let secret_value = secret_owned.as_str();
    let mut v = vec![
        Topology::default(),
        topo(&[("", "lab")]),
        topo(&[(k, "")]),
        // Prefix: uppercase, empty label, bad edges, bad chars, empty, length.
        topo(&[("DRBD.csi.chubo.dev/zone", "lab")]),
        topo(&[("drbd..chubo.dev/zone", "lab")]),
        topo(&[(".drbd.csi.chubo.dev/zone", "lab")]),
        topo(&[("drbd.csi.chubo.dev./zone", "lab")]),
        topo(&[("-drbd.csi.chubo.dev/zone", "lab")]),
        topo(&[("drbd-.csi.chubo.dev/zone", "lab")]),
        topo(&[("drbd_csi.chubo.dev/zone", "lab")]),
        topo(&[("/zone", "lab")]),
        topo(&[(p64_key, "lab")]),
        // Delimiter: extra slash, trailing slash.
        topo(&[("drbd.csi.chubo.dev/zone/x", "lab")]),
        topo(&[("drbd.csi.chubo.dev/", "lab")]),
        // Name edges, characters, Unicode, length.
        topo(&[("drbd.csi.chubo.dev/-zone", "lab")]),
        topo(&[("drbd.csi.chubo.dev/zone.", "lab")]),
        topo(&[("drbd.csi.chubo.dev/zo ne", "lab")]),
        topo(&[("drbd.csi.chubo.dev/zöne", "lab")]),
        topo(&[(n64_key, "lab")]),
        // Value edges, characters, Unicode, length.
        topo(&[(k, "-lab")]),
        topo(&[(k, "lab_")]),
        topo(&[(k, "la/b")]),
        topo(&[(k, "läb")]),
        topo(&[(k, n64)]),
        // Distinct-case duplicate keys.
        topo(&[(k, "lab"), ("drbd.csi.chubo.dev/Zone", "lab")]),
        topo(&[("zone", "lab"), ("ZONE", "lab")]),
    ];
    // Unicode prefix.
    v.push(topo(&[("dübd.csi.chubo.dev/zone", "lab")]));
    // Values over the limit carrying a sentinel must not be echoed.
    v.push(topo(&[(k, secret_value)]));
    v
}

#[tokio::test(flavor = "current_thread")]
async fn topology_keys_are_validated_and_compared_canonically() {
    let dir = tempfile::tempdir().expect("tempdir");
    let runtime = FakeRuntime::default();
    let mut s = Server::start(&dir, "a.sock", runtime.clone()).await;
    let k = "drbd.csi.chubo.dev/zone";
    let upper = || topo(&[("drbd.csi.chubo.dev/ZONE", "lab")]);
    let mixed = || topo(&[("drbd.csi.chubo.dev/Zone", "lab")]);
    let full = 2 * VOLUME_BYTES;

    let first = tokio::time::timeout(BOUND, async {
        let c = &mut s.client;

        // Well formed edge cases: 63-byte name/value/prefix, bare key.
        let n63_owned = "a".repeat(63);
        let n63 = n63_owned.as_str();
        let n63_key_owned = format!("drbd.csi.chubo.dev/{n63}");
        let n63_key = n63_key_owned.as_str();
        let p63_key_owned = format!("{}.dev/zone", "a".repeat(59));
        let p63_key = p63_key_owned.as_str();
        for t in [
            topo(&[(n63_key, "x")]),
            topo(&[(k, n63)]),
            topo(&[(p63_key, "lab")]),
            topo(&[("zone", "lab")]),
            topo(&[(k, "LAB")]),
        ] {
            assert_eq!(capacity_code(c, t).await, Ok(0));
        }

        // Malformed anywhere: InvalidArgument, nothing consumed.
        for bad in malformed() {
            for r in [
                reqs(vec![bad.clone()], vec![]),
                reqs(vec![], vec![bad.clone()]),
                reqs(vec![lab(), bad.clone()], vec![]),
                reqs(vec![lab()], vec![lab(), bad.clone()]),
                reqs(vec![], vec![lab(), bad.clone()]),
            ] {
                let mut q = req("fresh");
                q.accessibility_requirements = r;
                assert_eq!(create(c, q).await, Err(Code::InvalidArgument));
            }
            assert_eq!(capacity_code(c, bad).await, Err(Code::InvalidArgument));
        }
        assert_eq!(free(c).await, full);

        // Case-varied lab key creates; returned topology stays canonical.
        let mut q = req("pvc-a");
        q.accessibility_requirements = reqs(vec![upper()], vec![mixed()]);
        let a = create(c, q).await.expect("case-varied create");
        assert_eq!(a.accessible_topology, vec![lab()]);
        assert_eq!(free(c).await, VOLUME_BYTES);
        assert_eq!(capacity_code(c, upper()).await, Ok(VOLUME_BYTES));
        assert_eq!(capacity_code(c, mixed()).await, Ok(VOLUME_BYTES));

        // Preferred matches requisite case-insensitively on keys only.
        for r in [
            reqs(vec![lab()], vec![upper()]),
            reqs(vec![mixed(), other()], vec![lab()]),
            reqs(vec![], vec![upper()]),
            reqs(vec![], vec![other()]),
        ] {
            let mut q = req("pvc-a");
            q.accessibility_requirements = r;
            assert_eq!(create(c, q).await.expect("compatible retry"), a);
        }
        let mut q = req("pvc-a");
        q.accessibility_requirements = reqs(vec![lab()], vec![topo(&[(k, "LAB")])]);
        assert_eq!(create(c, q).await, Err(Code::InvalidArgument));

        // Malformed on retry of an existing name.
        for bad in malformed() {
            let mut q = req("pvc-a");
            q.accessibility_requirements = reqs(vec![lab()], vec![bad]);
            assert_eq!(create(c, q).await, Err(Code::InvalidArgument));
        }

        // Value case must not authorize placement.
        let mut q = req("pvc-b");
        q.accessibility_requirements = reqs(vec![topo(&[(k, "LAB")])], vec![]);
        assert_eq!(create(c, q).await, Err(Code::ResourceExhausted));
        let mut q = req("pvc-a");
        q.accessibility_requirements =
            reqs(vec![topo(&[("drbd.csi.chubo.dev/ZONE", "Lab")])], vec![]);
        assert_eq!(create(c, q).await, Err(Code::AlreadyExists));
        // Valid non-lab key unavailable; preferred-only stays a hint.
        let mut q = req("pvc-b");
        q.accessibility_requirements = reqs(vec![topo(&[("zone", "lab")])], vec![]);
        assert_eq!(create(c, q).await, Err(Code::ResourceExhausted));
        assert_eq!(free(c).await, VOLUME_BYTES);
        a
    })
    .await
    .expect("rpcs within bound");
    s.shutdown().await;

    // Restart over the same runtime: case-varied retries replay.
    let mut s = Server::start(&dir, "b.sock", runtime).await;
    tokio::time::timeout(BOUND, async {
        let c = &mut s.client;
        assert_eq!(free(c).await, VOLUME_BYTES);
        let mut q = req("pvc-a");
        q.accessibility_requirements = reqs(vec![mixed()], vec![upper()]);
        assert_eq!(create(c, q).await.expect("replay"), first);
        for bad in malformed() {
            let mut q = req("pvc-a");
            q.accessibility_requirements = reqs(vec![upper()], vec![upper(), bad]);
            assert_eq!(create(c, q).await, Err(Code::InvalidArgument));
        }
        // A new create still gets the next ID: no slot or ID was consumed.
        let mut q = req("pvc-b");
        q.accessibility_requirements = reqs(vec![upper()], vec![]);
        let b = create(c, q).await.expect("create b");
        assert_eq!(b.volume_id, "fake-0000000000000002");
        assert_eq!(b.accessible_topology, vec![lab()]);
        assert_eq!(free(c).await, 0);
    })
    .await
    .expect("rpcs within bound");
    s.shutdown().await;
}

fn del(id: &str) -> DeleteVolumeRequest {
    DeleteVolumeRequest {
        volume_id: id.to_owned(),
        ..Default::default()
    }
}

async fn delete(c: &mut ControllerClient<Channel>, id: &str) -> Result<(), Code> {
    c.delete_volume(del(id))
        .await
        .map(|_| ())
        .map_err(|s| s.code())
}

/// Cancelling a client task after commit is not a transport disconnect,
/// process restart or durability claim; it proves only that the cancelled
/// caller sees no success while the shared in-memory ledger keeps the commit.
#[tokio::test(flavor = "current_thread")]
async fn cancelled_committed_calls_retry_on_rebound_controller() {
    let dir = tempfile::tempdir().expect("tempdir");
    let runtime = FakeRuntime::default();
    let mut observer = Server::start(&dir, "observer.sock", runtime.clone()).await;
    let full = 2 * VOLUME_BYTES;

    // Create: commit, observe while paused, cancel, then release.
    let a = Server::start(&dir, "a.sock", runtime.clone()).await;
    let id = tokio::time::timeout(BOUND, async {
        let o = &mut observer.client;
        let pause = runtime.arm_create().expect("arm create");
        assert_eq!(
            runtime.arm_create().expect_err("overlap").code(),
            Code::FailedPrecondition
        );
        assert_eq!(
            runtime.arm_delete().expect_err("overlap").code(),
            Code::FailedPrecondition
        );
        // Errors, reads and missing deletes do not consume the pause.
        assert_eq!(create(o, req("")).await, Err(Code::InvalidArgument));
        assert_eq!(free(o).await, full);
        assert_eq!(delete(o, "fake-unknown").await, Ok(()));

        let mut c = a.client.clone();
        let call = tokio::spawn(async move { create(&mut c, req("pvc-x")).await });
        let id = pause.reached.await.expect("reached after commit");
        // Lock is free and the commit is visible from another listener.
        assert_eq!(free(o).await, VOLUME_BYTES);
        let mut bad = req("pvc-x");
        bad.capacity_range = range(VOLUME_BYTES + 1, 0);
        assert_eq!(create(o, bad).await, Err(Code::AlreadyExists));
        assert_eq!(create(o, req("pvc-x")).await.expect("replay").volume_id, id);

        call.abort();
        let cancelled = call.await.expect_err("client got no success");
        assert!(cancelled.is_cancelled());
        // The server handler may already be gone; either way release is safe.
        let _ = pause.release.send(());
        assert_eq!(free(o).await, VOLUME_BYTES);
        id
    })
    .await
    .expect("create phase within bound");
    a.shutdown().await;

    // Retry on a newly bound listener: original ID, one charge.
    let mut b = Server::start(&dir, "b.sock", runtime.clone()).await;
    tokio::time::timeout(BOUND, async {
        let c = &mut b.client;
        let again = create(c, req("pvc-x")).await.expect("retry");
        assert_eq!(again.volume_id, id);
        assert_eq!(free(c).await, VOLUME_BYTES);

        // Delete: commit, observe while paused, cancel, then release.
        let pause = runtime.arm_delete().expect("arm delete");
        let mut d = c.clone();
        let target = id.clone();
        let call = tokio::spawn(async move { delete(&mut d, &target).await });
        assert_eq!(pause.reached.await.expect("reached after removal"), id);
        let o = &mut observer.client;
        assert_eq!(free(o).await, full);
        call.abort();
        assert!(call.await.expect_err("no success").is_cancelled());
        let _ = pause.release.send(());
        assert_eq!(free(o).await, full);
    })
    .await
    .expect("delete phase within bound");
    b.shutdown().await;

    let mut s = Server::start(&dir, "c.sock", runtime.clone()).await;
    tokio::time::timeout(BOUND, async {
        let c = &mut s.client;
        // Lost delete released exactly one charge; retry is a no-op.
        assert_eq!(delete(c, &id).await, Ok(()));
        assert_eq!(free(c).await, full);

        // Missing delete does not fire an armed pause.
        let pause = runtime.arm_delete().expect("arm delete");
        assert_eq!(delete(c, &id).await, Ok(()));
        // Same-name replacement gets a distinct ID; stale delete cannot remove it.
        let next = create(c, req("pvc-x")).await.expect("replacement");
        assert_ne!(next.volume_id, id);
        assert_eq!(delete(c, &id).await, Ok(()));
        assert_eq!(free(c).await, VOLUME_BYTES);
        assert_eq!(create(c, req("pvc-x")).await.expect("kept"), next);

        // Missing release must not hang: Unavailable, no rollback.
        let PostcommitPause { reached, release } = pause;
        let mut d = c.clone();
        let target = next.volume_id.clone();
        let call = tokio::spawn(async move { delete(&mut d, &target).await });
        assert_eq!(reached.await.expect("reached"), next.volume_id);
        drop(release);
        assert_eq!(call.await.expect("join"), Err(Code::Unavailable));
        assert_eq!(free(c).await, full);

        // Compatible replay and errors do not fire; dropped release fails.
        let z = create(c, req("pvc-z")).await.expect("z");
        let PostcommitPause { reached, release } = runtime.arm_create().expect("arm");
        assert_eq!(create(c, req("pvc-z")).await.expect("replay"), z);
        let mut mount = req("pvc-w");
        mount.volume_capabilities[0].access_type = Some(AccessType::Mount(MountVolume::default()));
        assert_eq!(create(c, mount).await, Err(Code::InvalidArgument));
        let mut w = c.clone();
        let call = tokio::spawn(async move { create(&mut w, req("pvc-w")).await });
        let w_id = reached.await.expect("reached");
        drop(release);
        assert_eq!(call.await.expect("join"), Err(Code::Unavailable));
        assert_eq!(free(c).await, 0);
        assert_eq!(
            create(c, req("pvc-w")).await.expect("committed").volume_id,
            w_id
        );

        // Vanished reached receiver: Unavailable immediately, no rollback.
        assert_eq!(delete(c, &w_id).await, Ok(()));
        let PostcommitPause { reached, release } = runtime.arm_create().expect("arm");
        drop(reached);
        assert_eq!(create(c, req("pvc-v")).await, Err(Code::Unavailable));
        drop(release);
        assert_eq!(free(c).await, 0);
        let v = create(c, req("pvc-v")).await.expect("committed v");
        assert_ne!(v.volume_id, w_id);
    })
    .await
    .expect("adverse phase within bound");
    s.shutdown().await;
    observer.shutdown().await;
}

/// Issue #17: a paused committed create must not report an ID that was
/// deleted (and whose name may have been reused) before its reply, and a
/// stale delete by immutable ID must never touch the replacement, including
/// across journal reopen on a fresh runtime and listener.
#[tokio::test(flavor = "current_thread")]
async fn paused_create_rechecks_name_and_id_across_delete_and_recreate() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("journal");
    let runtime = FakeRuntime::initialize_journal(fresh_journal(&path)).expect("init");
    let mut observer = Server::start(&dir, "race-observer.sock", runtime.clone()).await;
    let a = Server::start(&dir, "race-a.sock", runtime.clone()).await;
    let full = 2 * VOLUME_BYTES;

    let (id1, id2, id3, id4, c2, c4) = tokio::time::timeout(BOUND, async {
        let o = &mut observer.client;

        // Delete only: superseded commit fails, no substitute, no charge.
        let pause = runtime.arm_create().expect("arm");
        let mut c = a.client.clone();
        let call = tokio::spawn(async move { create(&mut c, req("pvc-a")).await });
        let id0 = pause.reached.await.expect("reached");
        assert_eq!(delete(o, &id0).await, Ok(()));
        pause.release.send(()).expect("handler waiting");
        assert_eq!(call.await.expect("join"), Err(Code::FailedPrecondition));
        assert_eq!(free(o).await, full);
        assert_eq!(delete(o, &id0).await, Ok(()));

        // Delete and recreate with the same name: replacement is published.
        let pause = runtime.arm_create().expect("arm");
        let mut c = a.client.clone();
        let call = tokio::spawn(async move { create(&mut c, req("pvc-b")).await });
        let id1 = pause.reached.await.expect("reached");
        assert_eq!(delete(o, &id1).await, Ok(()));
        let id2 = create(o, req("pvc-b"))
            .await
            .expect("replacement")
            .volume_id;
        assert_ne!(id2, id1);
        assert_eq!(publish(o, preq(&id2, "lab-a")).await, Ok(()));
        let c2 = runtime.claim(&id2).expect("claim").expect("claimed");
        pause.release.send(()).expect("handler waiting");
        assert_eq!(call.await.expect("join"), Err(Code::FailedPrecondition));
        // Old ID cannot claim or delete the replacement.
        assert!(publish(o, preq(&id1, "lab-b")).await.is_err());
        assert_eq!(delete(o, &id1).await, Ok(()));
        assert_eq!(runtime.claim(&id2).expect("claim"), Some(c2.clone()));
        assert_eq!(free(o).await, VOLUME_BYTES);
        assert_eq!(
            create(o, req("pvc-b")).await.expect("by name").volume_id,
            id2
        );

        // Unchanged ID: compatible retry and a new claim still allow success.
        let pause = runtime.arm_create().expect("arm");
        let mut c = a.client.clone();
        let call = tokio::spawn(async move { create(&mut c, req("pvc-c")).await });
        let id3 = pause.reached.await.expect("reached");
        assert_eq!(
            create(o, req("pvc-c")).await.expect("replay").volume_id,
            id3
        );
        assert_eq!(publish(o, preq(&id3, "lab-b")).await, Ok(()));
        pause.release.send(()).expect("handler waiting");
        assert_eq!(call.await.expect("join").expect("success").volume_id, id3);
        assert_eq!(free(o).await, 0);

        // Reverse race: paused delete across same-name replacement succeeds
        // by immutable ID and leaves the replacement and its claim intact.
        let c3 = runtime.claim(&id3).expect("claim").expect("claimed");
        runtime.simulate_release(&c3).expect("release");
        let pause = runtime.arm_delete().expect("arm delete");
        let mut d = a.client.clone();
        let target = id3.clone();
        let call = tokio::spawn(async move { delete(&mut d, &target).await });
        assert_eq!(pause.reached.await.expect("reached"), id3);
        let id4 = create(o, req("pvc-c"))
            .await
            .expect("replacement")
            .volume_id;
        assert_ne!(id4, id3);
        assert_eq!(publish(o, preq(&id4, "lab-a")).await, Ok(()));
        let c4 = runtime.claim(&id4).expect("claim").expect("claimed");
        pause.release.send(()).expect("handler waiting");
        assert_eq!(call.await.expect("join"), Ok(()));
        assert_eq!(delete(o, &id3).await, Ok(()));
        assert_eq!(runtime.claim(&id4).expect("claim"), Some(c4.clone()));
        assert_eq!(free(o).await, 0);
        (id1, id2, id3, id4, c2, c4)
    })
    .await
    .expect("race phase within bound");
    a.shutdown().await;
    observer.shutdown().await;
    drop(runtime);

    // Fresh runtime and listener: no resurrection, no double charge.
    let runtime = FakeRuntime::reopen_journal(open_rw(&path)).expect("reopen");
    let mut s = Server::start(&dir, "race-reopen.sock", runtime.clone()).await;
    tokio::time::timeout(BOUND, async {
        let c = &mut s.client;
        assert_eq!(free(c).await, 0);
        assert_eq!(runtime.claim(&id2).expect("claim"), Some(c2.clone()));
        assert_eq!(runtime.claim(&id4).expect("claim"), Some(c4.clone()));
        assert_eq!(runtime.claim(&id1).expect("claim"), None);
        assert_eq!(runtime.claim(&id3).expect("claim"), None);
        assert_eq!(create(c, req("pvc-b")).await.expect("b").volume_id, id2);
        assert_eq!(create(c, req("pvc-c")).await.expect("c").volume_id, id4);
        assert_eq!(delete(c, &id1).await, Ok(()));
        assert_eq!(delete(c, &id3).await, Ok(()));
        assert!(publish(c, preq(&id1, "lab-b")).await.is_err());
        assert_eq!(runtime.claim(&id2).expect("claim"), Some(c2));
        assert_eq!(runtime.claim(&id4).expect("claim"), Some(c4));
        assert_eq!(free(c).await, 0);
    })
    .await
    .expect("reopen phase within bound");
    s.shutdown().await;
}

fn vreq(id: &str, caps: Vec<VolumeCapability>) -> ValidateVolumeCapabilitiesRequest {
    ValidateVolumeCapabilitiesRequest {
        volume_id: id.to_owned(),
        volume_capabilities: caps,
        ..Default::default()
    }
}

async fn validate(
    c: &mut ControllerClient<Channel>,
    r: ValidateVolumeCapabilitiesRequest,
) -> Result<ValidateVolumeCapabilitiesResponse, Code> {
    c.validate_volume_capabilities(r)
        .await
        .map(|resp| {
            let resp = resp.into_inner();
            assert!(!format!("{resp:?}").contains(SECRET), "secret echoed");
            resp
        })
        .map_err(|s| {
            assert!(!s.message().contains(SECRET), "secret echoed");
            s.code()
        })
}

#[tokio::test(flavor = "current_thread")]
async fn identity_and_validation_share_one_endpoint() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut s = Server::start(&dir, "csi.sock", FakeRuntime::default()).await;
    tokio::time::timeout(BOUND, async {
        let id = &mut s.identity;
        let info = id
            .get_plugin_info(GetPluginInfoRequest {})
            .await
            .expect("info")
            .into_inner();
        assert_eq!(info.name, "fixture.drbd.csi.chubo.dev");
        assert_ne!(info.name, drbd_csi_rpc::PLUGIN_NAME);
        assert_eq!(info.vendor_version, env!("CARGO_PKG_VERSION"));
        assert!(info.manifest.is_empty());
        let caps = id
            .get_plugin_capabilities(GetPluginCapabilitiesRequest {})
            .await
            .expect("plugin caps")
            .into_inner();
        let mut types: Vec<i32> = caps
            .capabilities
            .iter()
            .map(|c| match c.r#type {
                Some(PluginCapType::Service(ref svc)) => svc.r#type,
                ref other => panic!("unexpected plugin capability {other:?}"),
            })
            .collect();
        types.sort_unstable();
        assert_eq!(
            types,
            vec![
                ServiceType::ControllerService as i32,
                ServiceType::VolumeAccessibilityConstraints as i32
            ]
        );
        let probe = id.probe(ProbeRequest {}).await.expect("probe").into_inner();
        assert_eq!(probe.ready, Some(false));

        let c = &mut s.client;
        let full = 2 * VOLUME_BYTES;
        let vol = create(c, req("pvc-v")).await.expect("create");
        assert_eq!(free(c).await, VOLUME_BYTES);

        // Supported profile confirms and echoes exactly.
        let ok = validate(c, vreq(&vol.volume_id, vec![block_rwo()]))
            .await
            .expect("validate");
        let confirmed = ok.confirmed.expect("confirmed");
        assert_eq!(confirmed.volume_capabilities, vec![block_rwo()]);
        assert!(confirmed.volume_context.is_empty());
        assert!(confirmed.parameters.is_empty());
        assert!(confirmed.mutable_parameters.is_empty());

        // Well-formed but unsupported: OK with no confirmation.
        let mut mount = block_rwo();
        mount.access_type = Some(AccessType::Mount(MountVolume::default()));
        let mut multi = block_rwo();
        multi.access_mode = Some(AccessMode {
            mode: Mode::MultiNodeMultiWriter as i32,
        });
        let mut ro = block_rwo();
        ro.access_mode = Some(AccessMode {
            mode: Mode::SingleNodeReaderOnly as i32,
        });
        let mut msgs = Vec::new();
        for caps in [
            vec![mount.clone()],
            vec![multi],
            vec![ro],
            vec![block_rwo(), block_rwo()],
            vec![block_rwo(), mount.clone()],
        ] {
            let r = validate(c, vreq(&vol.volume_id, caps))
                .await
                .expect("unsupported is ok");
            assert!(r.confirmed.is_none());
            assert!(!r.message.is_empty());
            msgs.push(r.message);
        }
        assert!(msgs.windows(2).all(|w| w[0] == w[1]), "constant message");

        // Malformed input, including a malformed entry after an unsupported one.
        let mut no_mode = block_rwo();
        no_mode.access_mode = None;
        let mut unknown = block_rwo();
        unknown.access_mode = Some(AccessMode {
            mode: Mode::Unknown as i32,
        });
        let mut cases = vec![
            vreq("", vec![block_rwo()]),
            vreq(&vol.volume_id, vec![]),
            vreq(&vol.volume_id, vec![mount.clone(), no_mode.clone()]),
            vreq(&vol.volume_id, vec![block_rwo(), unknown]),
            // Malformed beats unknown ID.
            vreq("fake-unknown", vec![no_mode]),
        ];
        let mut r = vreq(&vol.volume_id, vec![block_rwo()]);
        r.secrets.insert("token".to_owned(), SECRET.to_owned());
        cases.push(r);
        let mut r = vreq(&vol.volume_id, vec![block_rwo()]);
        r.parameters.insert("k".to_owned(), SECRET.to_owned());
        cases.push(r);
        let mut r = vreq(&vol.volume_id, vec![block_rwo()]);
        r.mutable_parameters
            .insert("k".to_owned(), SECRET.to_owned());
        cases.push(r);
        let mut r = vreq(&vol.volume_id, vec![block_rwo()]);
        r.volume_context
            .insert("foreign".to_owned(), SECRET.to_owned());
        cases.push(r);
        for r in cases {
            assert_eq!(validate(c, r).await.err(), Some(Code::InvalidArgument));
        }

        // Unknown IDs never confirm.
        assert_eq!(
            validate(c, vreq("fake-unknown", vec![block_rwo()]))
                .await
                .err(),
            Some(Code::NotFound)
        );
        assert_eq!(
            validate(c, vreq(SECRET, vec![block_rwo()])).await.err(),
            Some(Code::NotFound)
        );

        // Validation has no ledger side effects.
        assert_eq!(free(c).await, VOLUME_BYTES);
        assert_eq!(create(c, req("pvc-v")).await.expect("retry"), vol);

        // Delete, then same-name replacement: the stale ID must not validate.
        c.delete_volume(DeleteVolumeRequest {
            volume_id: vol.volume_id.clone(),
            ..Default::default()
        })
        .await
        .expect("delete");
        assert_eq!(free(c).await, full);
        assert_eq!(
            validate(c, vreq(&vol.volume_id, vec![block_rwo()]))
                .await
                .err(),
            Some(Code::NotFound)
        );
        let next = create(c, req("pvc-v")).await.expect("recreate");
        assert_ne!(next.volume_id, vol.volume_id);
        assert_eq!(
            validate(c, vreq(&vol.volume_id, vec![block_rwo()]))
                .await
                .err(),
            Some(Code::NotFound)
        );
        let ok = validate(c, vreq(&next.volume_id, vec![block_rwo()]))
            .await
            .expect("validate successor");
        assert!(ok.confirmed.is_some());
        assert_eq!(free(c).await, VOLUME_BYTES);
    })
    .await
    .expect("rpcs within bound");
    s.shutdown().await;
}

fn preq(id: &str, node: &str) -> ControllerPublishVolumeRequest {
    ControllerPublishVolumeRequest {
        volume_id: id.to_owned(),
        node_id: node.to_owned(),
        volume_capability: Some(block_rwo()),
        ..Default::default()
    }
}

async fn publish(
    c: &mut ControllerClient<Channel>,
    r: ControllerPublishVolumeRequest,
) -> Result<(), Code> {
    c.controller_publish_volume(r)
        .await
        .map(|resp| assert!(resp.into_inner().publish_context.is_empty()))
        .map_err(|s| {
            assert!(!s.message().contains(SECRET), "secret echoed");
            s.code()
        })
}

fn ureq(id: &str, node: &str) -> ControllerUnpublishVolumeRequest {
    ControllerUnpublishVolumeRequest {
        volume_id: id.to_owned(),
        node_id: node.to_owned(),
        ..Default::default()
    }
}

async fn unpublish(
    c: &mut ControllerClient<Channel>,
    r: ControllerUnpublishVolumeRequest,
) -> Result<(), Code> {
    c.controller_unpublish_volume(r)
        .await
        .map(|_| ())
        .map_err(|s| {
            assert!(!s.message().contains(SECRET), "secret echoed");
            s.code()
        })
}

fn evidence(id: &str, node: &str, generation: u64) -> FakeClaim {
    let boot = NODES
        .iter()
        .find(|(n, _)| *n == node)
        .expect("fixture node")
        .1;
    FakeClaim {
        volume_id: id.to_owned(),
        node_id: node.to_owned(),
        boot,
        generation,
    }
}

const CHILD_MODE_ENV: &str = "DRBD_CSI_FIXTURE_JOURNAL_CHILD";
const CHILD_DIR_ENV: &str = "DRBD_CSI_FIXTURE_JOURNAL_DIR";
const CHILD_ID_ENV: &str = "DRBD_CSI_FIXTURE_JOURNAL_ID";
const CRASH_EXIT: i32 = 42;
const DONE_EXIT: i32 = 43;
const JOURNAL_HEADER: &str = "drbd-csi-fake-journal v1\n";

fn open_rw(path: &Path) -> std::fs::File {
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .expect("open journal")
}

fn fresh_journal(path: &Path) -> std::fs::File {
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(path)
        .expect("fresh journal")
}

/// Request carrying a real `grpc-timeout` deadline.
fn timed<T>(message: T) -> tonic::Request<T> {
    let mut r = tonic::Request::new(message);
    r.set_timeout(Duration::from_secs(1));
    r
}

/// Drives `call` until it fails with tonic's own deadline status while the
/// handler is held after commit. The release sender stays alive until the
/// call has failed; the handler may be gone afterwards, so a closed release
/// receiver is tolerated. Returns the committed ID.
async fn time_out_at_pause<T: std::fmt::Debug>(
    call: impl std::future::Future<Output = Result<tonic::Response<T>, tonic::Status>>,
    pause: PostcommitPause,
) -> String {
    let PostcommitPause { reached, release } = pause;
    let (result, id) = tokio::join!(call, reached);
    let id = id.expect("reached after commit");
    let status = result.expect_err("no success after timeout");
    // tonic 0.14.11 status.rs: Cancelled with "Timeout expired".
    assert_eq!(status.code(), Code::Cancelled, "{status:?}");
    assert!(status.message().contains("Timeout expired"), "{status:?}");
    let _ = release.send(());
    id
}

/// Actual gRPC timeouts after create, publish and delete commits, each
/// followed by graceful shutdown and an independent journal reopen on a
/// fresh socket. Claims are fake; no real fencing is shown.
#[tokio::test(flavor = "current_thread")]
async fn timed_out_committed_calls_retry_after_journal_reopen() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("journal");
    let full = 2 * VOLUME_BYTES;
    let reopen = || FakeRuntime::reopen_journal(open_rw(&path)).expect("reopen");
    let read = || std::fs::read(&path).expect("read journal");

    // Phase 1: CreateVolume times out after commit.
    let runtime = FakeRuntime::initialize_journal(fresh_journal(&path)).expect("init");
    let s = Server::start(&dir, "t1.sock", runtime.clone()).await;
    let id = tokio::time::timeout(BOUND, async {
        let pause = runtime.arm_create().expect("arm create");
        let mut c = s.client.clone();
        time_out_at_pause(c.create_volume(timed(req("pvc-t"))), pause).await
    })
    .await
    .expect("create timeout phase within bound");
    s.shutdown().await;
    drop(runtime);

    let runtime = reopen();
    let mut s = Server::start(&dir, "t2.sock", runtime.clone()).await;
    tokio::time::timeout(BOUND, async {
        let c = &mut s.client;
        assert_eq!(free(c).await, VOLUME_BYTES, "one charge");
        let before = read();
        assert_eq!(create(c, req("pvc-t")).await.expect("retry").volume_id, id);
        assert_eq!(read(), before);
        let mut bad = req("pvc-t");
        bad.capacity_range = range(VOLUME_BYTES + 1, 0);
        assert_eq!(create(c, bad).await, Err(Code::AlreadyExists));
        assert_eq!(read(), before);
        assert_eq!(free(c).await, VOLUME_BYTES, "still one charge");

        // Phase 2: ControllerPublishVolume times out after commit.
        let pause = runtime.arm_publish().expect("arm publish");
        let mut c2 = c.clone();
        let got = time_out_at_pause(
            c2.controller_publish_volume(timed(preq(&id, "lab-a"))),
            pause,
        )
        .await;
        assert_eq!(got, id);
    })
    .await
    .expect("publish timeout phase within bound");
    s.shutdown().await;
    drop(runtime);

    let runtime = reopen();
    let mut s = Server::start(&dir, "t3.sock", runtime.clone()).await;
    let claim = evidence(&id, "lab-a", 1);
    tokio::time::timeout(BOUND, async {
        let c = &mut s.client;
        assert_eq!(runtime.claim(&id).expect("claim"), Some(claim.clone()));
        let before = read();
        // Same-node retry races a second-node writer on cloned clients.
        let (mut c1, mut c2) = (c.clone(), c.clone());
        let (same, second) = tokio::join!(
            publish(&mut c1, preq(&id, "lab-a")),
            publish(&mut c2, preq(&id, "lab-b")),
        );
        assert_eq!(same, Ok(()));
        assert_eq!(second, Err(Code::FailedPrecondition));
        assert_eq!(runtime.claim(&id).expect("claim"), Some(claim.clone()));
        assert_eq!(read(), before);

        assert_eq!(
            unpublish(c, ureq(&id, "lab-a")).await,
            Err(Code::FailedPrecondition)
        );
        assert_eq!(delete(c, &id).await, Err(Code::FailedPrecondition));
        for stale in [evidence(&id, "lab-a", 0), evidence(&id, "lab-b", 1)] {
            assert_eq!(
                runtime.simulate_release(&stale).expect_err("stale").code(),
                Code::FailedPrecondition
            );
        }
        assert_eq!(runtime.claim(&id).expect("claim"), Some(claim.clone()));
        assert_eq!(read(), before);

        // Only the exact simulated release lets unpublish proceed.
        runtime.simulate_release(&claim).expect("exact release");
        assert_eq!(unpublish(c, ureq(&id, "lab-a")).await, Ok(()));

        // Phase 3: DeleteVolume times out after commit.
        let pause = runtime.arm_delete().expect("arm delete");
        let mut c3 = c.clone();
        let got = time_out_at_pause(c3.delete_volume(timed(del(&id))), pause).await;
        assert_eq!(got, id);
    })
    .await
    .expect("delete timeout phase within bound");
    s.shutdown().await;
    drop(runtime);

    let runtime = reopen();
    let mut s = Server::start(&dir, "t4.sock", runtime.clone()).await;
    tokio::time::timeout(BOUND, async {
        let c = &mut s.client;
        assert_eq!(free(c).await, full, "capacity freed");
        assert_eq!(runtime.claim(&id).expect("claim"), None);
        let before = read();
        assert_eq!(delete(c, &id).await, Ok(()));
        assert_eq!(read(), before);
        let recreated = create(c, req("pvc-t")).await.expect("recreate").volume_id;
        assert_ne!(recreated, id);
        assert_eq!(delete(c, &id).await, Ok(()), "old delete harmless");
        assert_eq!(
            create(c, req("pvc-t")).await.expect("replay").volume_id,
            recreated
        );
        assert_eq!(free(c).await, VOLUME_BYTES);
    })
    .await
    .expect("reopened delete retry within bound");
    s.shutdown().await;
    drop(runtime);
}

/// Runs `journal_restart_child` in a separate process with a bounded wait.
async fn run_child(dir: &Path, mode: &str, id: &str) -> i32 {
    let mut child = std::process::Command::new(std::env::current_exe().expect("test exe"))
        .args([
            "--exact",
            "journal_restart_child",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(CHILD_MODE_ENV, mode)
        .env(CHILD_DIR_ENV, dir)
        .env(CHILD_ID_ENV, id)
        .stdin(std::process::Stdio::null())
        .spawn()
        .expect("spawn child");
    let deadline = std::time::Instant::now() + BOUND;
    loop {
        if let Some(status) = child.try_wait().expect("wait child") {
            return status.code().expect("child exit code");
        }
        if std::time::Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("child exceeded bound");
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Helper child process. Inert unless the parent sets the fixture env.
#[tokio::test(flavor = "current_thread")]
async fn journal_restart_child() {
    let Ok(mode) = std::env::var(CHILD_MODE_ENV) else {
        return;
    };
    let dir = PathBuf::from(std::env::var_os(CHILD_DIR_ENV).expect("child dir"));
    let path = dir.join("journal");
    match mode.as_str() {
        "init" => {
            let runtime =
                FakeRuntime::initialize_journal(fresh_journal(&path)).expect("initialize");
            let server = Server::start(&dir, "child-init.sock", runtime.clone()).await;
            let PostcommitPause { reached, release } = runtime.arm_create().expect("arm create");
            let mut c = server.client.clone();
            let call = tokio::spawn(async move { create(&mut c, req("pvc-a")).await });
            let id = tokio::time::timeout(BOUND, reached)
                .await
                .expect("commit within bound")
                .expect("reached");
            assert_eq!(id, "fake-0000000000000001");
            assert!(!call.is_finished(), "reply sent before exit");
            // Committed and persisted; the reply is still held. Exit now.
            let _hold = (release, server);
            std::process::exit(CRASH_EXIT);
        }
        "claims" => {
            let id = std::env::var(CHILD_ID_ENV).expect("child id");
            let runtime = FakeRuntime::reopen_journal(open_rw(&path)).expect("reopen");
            let server = Server::start(&dir, "child-claims.sock", runtime.clone()).await;
            let mut c = server.client.clone();
            tokio::time::timeout(BOUND, async {
                assert_eq!(
                    runtime.claim(&id).expect("claim"),
                    Some(evidence(&id, "lab-a", 1))
                );
                assert_eq!(
                    publish(&mut c, preq(&id, "lab-b")).await,
                    Err(Code::FailedPrecondition)
                );
                assert_eq!(publish(&mut c, preq(&id, "lab-a")).await, Ok(()));
                runtime
                    .simulate_release(&evidence(&id, "lab-a", 1))
                    .expect("release gen 1");
                assert_eq!(publish(&mut c, preq(&id, "lab-b")).await, Ok(()));
                assert_eq!(
                    runtime.claim(&id).expect("claim"),
                    Some(evidence(&id, "lab-b", 2))
                );
            })
            .await
            .expect("claims within bound");
            std::process::exit(DONE_EXIT);
        }
        "publish" => {
            let runtime =
                FakeRuntime::initialize_journal(fresh_journal(&path)).expect("initialize");
            let server = Server::start(&dir, "child-publish.sock", runtime.clone()).await;
            let mut c = server.client.clone();
            let id = tokio::time::timeout(BOUND, create(&mut c, req("pvc-a")))
                .await
                .expect("create within bound")
                .expect("create");
            let id = id.volume_id;
            let PostcommitPause { reached, release } = runtime.arm_publish().expect("arm publish");
            let call = tokio::spawn(async move { publish(&mut c, preq(&id, "lab-a")).await });
            let reached_id = tokio::time::timeout(BOUND, reached)
                .await
                .expect("commit within bound")
                .expect("reached");
            assert_eq!(reached_id, "fake-0000000000000001");
            assert!(!call.is_finished(), "reply sent before exit");
            // Claim committed and persisted; the reply is still held. Exit.
            let _hold = (release, server);
            std::process::exit(CRASH_EXIT);
        }
        "delete" => {
            let runtime =
                FakeRuntime::initialize_journal(fresh_journal(&path)).expect("initialize");
            let server = Server::start(&dir, "cd.sock", runtime.clone()).await;
            let mut c = server.client.clone();
            let (a, b) = tokio::time::timeout(BOUND, async {
                let a = create(&mut c, req("pvc-a")).await.expect("a").volume_id;
                let b = create(&mut c, req("pvc-b")).await.expect("b").volume_id;
                assert_eq!(a, "fake-0000000000000001");
                assert_eq!(b, "fake-0000000000000002");
                assert_eq!(publish(&mut c, preq(&b, "lab-a")).await, Ok(()));
                (a, b)
            })
            .await
            .expect("setup within bound");
            let PostcommitPause { reached, release } = runtime.arm_delete().expect("arm delete");
            let mut d = c.clone();
            let target = a.clone();
            let call = tokio::spawn(async move { delete(&mut d, &target).await });
            let reached_id = tokio::time::timeout(BOUND, reached)
                .await
                .expect("commit within bound")
                .expect("reached");
            assert_eq!(reached_id, a);
            assert!(!call.is_finished(), "reply sent before exit");
            assert_eq!(runtime.claim(&a).expect("claim"), None);
            assert_eq!(
                runtime.claim(&b).expect("claim"),
                Some(evidence(&b, "lab-a", 1))
            );
            let _hold = (release, server, call);
            std::process::exit(CRASH_EXIT);
        }
        "contend" => {
            let err = FakeRuntime::reopen_journal(open_rw(&path)).expect_err("lock held");
            assert_eq!(err.kind(), std::io::ErrorKind::WouldBlock, "{err}");
            std::process::exit(DONE_EXIT);
        }
        other => panic!("unknown child mode {other}"),
    }
}

/// Real process exit after a persisted commit and before the reply, then
/// recovery in other processes. Single-writer fixture only: no real
/// ownership, attachment, power-loss or durability claim.
#[tokio::test(flavor = "current_thread")]
async fn journal_survives_process_exit_after_commit_before_reply() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("journal");
    assert_eq!(run_child(dir.path(), "init", "").await, CRASH_EXIT);

    // Restart 1 (this process): retry, single charge, publish.
    let runtime = FakeRuntime::reopen_journal(open_rw(&path)).expect("reopen");
    assert!(
        FakeRuntime::reopen_journal(open_rw(&path)).is_err(),
        "second open"
    );
    let mut s = Server::start(&dir, "p1.sock", runtime.clone()).await;
    let id = tokio::time::timeout(BOUND, async {
        let c = &mut s.client;
        let v = create(c, req("pvc-a")).await.expect("compatible retry");
        assert_eq!(v.volume_id, "fake-0000000000000001");
        assert_eq!(free(c).await, VOLUME_BYTES);
        assert_eq!(publish(c, preq(&v.volume_id, "lab-a")).await, Ok(()));
        v.volume_id
    })
    .await
    .expect("restart 1 within bound");
    s.shutdown().await;
    drop(runtime);

    // Restart 2 (child process): competing refusal, release, reclaim gen 2.
    assert_eq!(run_child(dir.path(), "claims", &id).await, DONE_EXIT);

    // Restart 3: claim handoff kept, stale release refused, delete.
    let runtime = FakeRuntime::reopen_journal(open_rw(&path)).expect("reopen");
    let mut s = Server::start(&dir, "p3.sock", runtime.clone()).await;
    tokio::time::timeout(BOUND, async {
        let c = &mut s.client;
        assert_eq!(
            runtime.claim(&id).expect("claim"),
            Some(evidence(&id, "lab-b", 2))
        );
        assert_eq!(
            publish(c, preq(&id, "lab-a")).await,
            Err(Code::FailedPrecondition)
        );
        assert_eq!(
            runtime
                .simulate_release(&evidence(&id, "lab-a", 1))
                .expect_err("stale")
                .code(),
            Code::FailedPrecondition
        );
        assert_eq!(delete(c, &id).await, Err(Code::FailedPrecondition));
        runtime
            .simulate_release(&evidence(&id, "lab-b", 2))
            .expect("release gen 2");
        assert_eq!(
            runtime
                .simulate_release(&evidence(&id, "lab-b", 2))
                .expect_err("replayed")
                .code(),
            Code::FailedPrecondition
        );
        assert_eq!(delete(c, &id).await, Ok(()));
        assert_eq!(free(c).await, 2 * VOLUME_BYTES);
    })
    .await
    .expect("restart 3 within bound");
    s.shutdown().await;
    drop(runtime);

    // Restart 4: deleted ID is not reused.
    let runtime = FakeRuntime::reopen_journal(open_rw(&path)).expect("reopen");
    let mut s = Server::start(&dir, "p4.sock", runtime.clone()).await;
    tokio::time::timeout(BOUND, async {
        let c = &mut s.client;
        assert_eq!(runtime.claim(&id).expect("claim"), None);
        let v = create(c, req("pvc-a")).await.expect("recreate");
        assert_eq!(v.volume_id, "fake-0000000000000002");
    })
    .await
    .expect("restart 4 within bound");
    s.shutdown().await;
}

/// #17: real process exit after the publish claim commits and before the
/// reply. The fresh runtime keeps the exact claim; retries never grant a
/// rival or bump the generation. Fixture only: no real fencing.
#[tokio::test(flavor = "current_thread")]
async fn publish_claim_survives_process_exit_before_reply() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("journal");
    assert_eq!(run_child(dir.path(), "publish", "").await, CRASH_EXIT);

    let runtime = FakeRuntime::reopen_journal(open_rw(&path)).expect("reopen");
    let mut s = Server::start(&dir, "pub.sock", runtime.clone()).await;
    tokio::time::timeout(BOUND, async {
        let c = &mut s.client;
        let id = "fake-0000000000000001";
        let gen1 = evidence(id, "lab-a", 1);
        assert_eq!(runtime.claim(id).expect("claim"), Some(gen1.clone()));
        // Same-node retry succeeds at the original generation.
        assert_eq!(publish(c, preq(id, "lab-a")).await, Ok(()));
        assert_eq!(runtime.claim(id).expect("claim"), Some(gen1.clone()));
        // Rival, delete and unpublish are vetoed.
        assert_eq!(
            publish(c, preq(id, "lab-b")).await,
            Err(Code::FailedPrecondition)
        );
        assert_eq!(delete(c, id).await, Err(Code::FailedPrecondition));
        assert_eq!(
            unpublish(c, ureq(id, "lab-a")).await,
            Err(Code::FailedPrecondition)
        );
        assert_eq!(
            unpublish(c, ureq(id, "")).await,
            Err(Code::FailedPrecondition)
        );
        // Missing, stale, rival or generation-free evidence never releases.
        for bad in [
            evidence("fake-0000000000000009", "lab-a", 1),
            evidence(id, "lab-a", 0),
            evidence(id, "lab-a", 2),
            evidence(id, "lab-b", 1),
        ] {
            assert_eq!(
                runtime.simulate_release(&bad).expect_err("bad").code(),
                Code::FailedPrecondition
            );
        }
        assert_eq!(runtime.claim(id).expect("claim"), Some(gen1.clone()));
        // Exact release, then the next generation.
        runtime.simulate_release(&gen1).expect("release gen 1");
        assert_eq!(publish(c, preq(id, "lab-b")).await, Ok(()));
        assert_eq!(
            runtime.claim(id).expect("claim"),
            Some(evidence(id, "lab-b", 2))
        );
    })
    .await
    .expect("recovery within bound");
    s.shutdown().await;
}

/// #17: real process exit after a delete commits and before its reply,
/// then an independent process is refused the reopened lock. A fresh
/// runtime keeps the other claim, reuses the name under a new ID, and
/// concurrent stale deletes neither grow the log nor touch the replacement.
/// Fixture only: no physical effect, durability or conformance claim.
#[tokio::test(flavor = "current_thread")]
async fn delete_survives_process_exit_with_competing_process_and_reused_name() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("journal");
    assert_eq!(run_child(dir.path(), "delete", "").await, CRASH_EXIT);
    let a = "fake-0000000000000001";
    let b = "fake-0000000000000002";
    let cb = evidence(b, "lab-a", 1);

    let runtime = FakeRuntime::reopen_journal(open_rw(&path)).expect("reopen");
    // Another independent process is refused while this runtime holds it.
    assert_eq!(run_child(dir.path(), "contend", "").await, DONE_EXIT);
    let mut s = Server::start(&dir, "dr1.sock", runtime.clone()).await;
    let s2 = Server::start(&dir, "dr2.sock", runtime.clone()).await;
    let (a2, ca2) = tokio::time::timeout(BOUND, async {
        let c = &mut s.client;
        assert_eq!(runtime.claim(b).expect("claim"), Some(cb.clone()));
        assert_eq!(runtime.claim(a).expect("claim"), None);
        assert_eq!(free(c).await, VOLUME_BYTES, "exactly one free slot");
        assert_eq!(publish(c, preq(a, "lab-b")).await, Err(Code::NotFound));
        let a2 = create(c, req("pvc-a")).await.expect("recreate").volume_id;
        assert_eq!(a2, "fake-0000000000000003");
        assert_eq!(publish(c, preq(&a2, "lab-b")).await, Ok(()));
        let ca2 = evidence(&a2, "lab-b", 1);
        assert_eq!(runtime.claim(&a2).expect("claim"), Some(ca2.clone()));
        assert_eq!(free(c).await, 0);

        let before = std::fs::read(&path).expect("read journal");
        // Concurrent stale deletes from independent connections.
        let mut c1 = c.clone();
        let mut c2 = s2.client.clone();
        let (r1, r2) = tokio::join!(delete(&mut c1, a), delete(&mut c2, a));
        assert_eq!((r1, r2), (Ok(()), Ok(())));
        assert_eq!(publish(c, preq(a, "lab-a")).await, Err(Code::NotFound));
        assert_eq!(delete(c, &a2).await, Err(Code::FailedPrecondition));
        assert_eq!(delete(c, b).await, Err(Code::FailedPrecondition));
        assert_eq!(
            create(c, req("pvc-c")).await,
            Err(Code::ResourceExhausted),
            "full capacity admits no third volume"
        );
        assert_eq!(std::fs::read(&path).expect("read journal"), before);
        assert_eq!(runtime.claim(b).expect("claim"), Some(cb.clone()));
        assert_eq!(runtime.claim(&a2).expect("claim"), Some(ca2.clone()));
        assert_eq!(free(c).await, 0);
        (a2, ca2)
    })
    .await
    .expect("restart within bound");
    s2.shutdown().await;
    s.shutdown().await;
    drop(runtime);

    // Reopen once more: both claims, no double free, no resurrection.
    let runtime = FakeRuntime::reopen_journal(open_rw(&path)).expect("reopen");
    let mut s = Server::start(&dir, "dr3.sock", runtime.clone()).await;
    tokio::time::timeout(BOUND, async {
        let c = &mut s.client;
        assert_eq!(runtime.claim(b).expect("claim"), Some(cb));
        assert_eq!(runtime.claim(&a2).expect("claim"), Some(ca2));
        assert_eq!(runtime.claim(a).expect("claim"), None);
        assert_eq!(free(c).await, 0);
        assert_eq!(create(c, req("pvc-a")).await.expect("a").volume_id, a2);
        assert_eq!(create(c, req("pvc-b")).await.expect("b").volume_id, b);
        assert_eq!(publish(c, preq(a, "lab-a")).await, Err(Code::NotFound));
        assert_eq!(free(c).await, 0);
    })
    .await
    .expect("final reopen within bound");
    s.shutdown().await;
}

/// #17: publish pause exclusivity, non-consuming retries, abandoned pause
/// and ABA (release then same-node reacquire) while a response is held.
#[tokio::test(flavor = "current_thread")]
async fn paused_publish_response_rechecks_exact_claim() {
    let dir = tempfile::tempdir().expect("tempdir");
    let runtime = FakeRuntime::default();
    let mut s = Server::start(&dir, "aba.sock", runtime.clone()).await;
    tokio::time::timeout(BOUND, async {
        let c = &mut s.client;
        let v1 = create(c, req("pvc-a")).await.expect("create a").volume_id;
        let v2 = create(c, req("pvc-b")).await.expect("create b").volume_id;
        assert_eq!(publish(c, preq(&v1, "lab-a")).await, Ok(()));

        let mut pause = runtime.arm_publish().expect("arm publish");
        for overlap in [
            runtime.arm_publish(),
            runtime.arm_create(),
            runtime.arm_delete(),
        ] {
            assert_eq!(
                overlap.expect_err("overlap").code(),
                Code::FailedPrecondition
            );
        }
        // Compatible and rejected publishes do not consume the pause.
        assert_eq!(publish(c, preq(&v1, "lab-a")).await, Ok(()));
        assert_eq!(
            publish(c, preq(&v1, "lab-b")).await,
            Err(Code::FailedPrecondition)
        );
        assert_eq!(
            publish(c, preq("fake-0000000000000009", "lab-a")).await,
            Err(Code::NotFound)
        );
        assert_eq!(publish(c, preq(&v2, "lab-x")).await, Err(Code::NotFound));
        assert!(pause.reached.try_recv().is_err(), "pause consumed early");
        assert_eq!(
            runtime.arm_create().expect_err("still armed").code(),
            Code::FailedPrecondition
        );

        // New claim on v2 pauses after commit.
        let mut c2 = c.clone();
        let id2 = v2.clone();
        let call = tokio::spawn(async move { publish(&mut c2, preq(&id2, "lab-a")).await });
        assert_eq!(pause.reached.await.expect("reached"), v2);
        assert!(!call.is_finished(), "reply before release");
        let gen1 = evidence(&v2, "lab-a", 1);
        assert_eq!(runtime.claim(&v2).expect("claim"), Some(gen1.clone()));
        // ABA: release and reacquire on the same node while paused.
        runtime.simulate_release(&gen1).expect("release gen 1");
        assert_eq!(publish(c, preq(&v2, "lab-a")).await, Ok(()));
        let gen2 = evidence(&v2, "lab-a", 2);
        assert_eq!(runtime.claim(&v2).expect("claim"), Some(gen2.clone()));
        pause.release.send(()).expect("release pause");
        assert_eq!(
            call.await.expect("join"),
            Err(Code::FailedPrecondition),
            "stale response must fail"
        );
        assert_eq!(runtime.claim(&v2).expect("claim"), Some(gen2));

        // Abandoned pause: Unavailable, claim stays committed.
        runtime
            .simulate_release(&evidence(&v1, "lab-a", 1))
            .expect("release v1");
        let pause = runtime.arm_publish().expect("rearm");
        let mut c3 = c.clone();
        let id1 = v1.clone();
        let call = tokio::spawn(async move { publish(&mut c3, preq(&id1, "lab-b")).await });
        assert_eq!(pause.reached.await.expect("reached"), v1);
        drop(pause.release);
        assert_eq!(call.await.expect("join"), Err(Code::Unavailable));
        assert_eq!(
            runtime.claim(&v1).expect("claim"),
            Some(evidence(&v1, "lab-b", 2))
        );
    })
    .await
    .expect("rpcs within bound");
    s.shutdown().await;
}

#[test]
fn journal_initialize_requires_fresh_exclusive_file() {
    let dir = tempfile::tempdir().expect("tempdir");
    let full = dir.path().join("full");
    std::fs::write(&full, "x").expect("write");
    assert!(FakeRuntime::initialize_journal(open_rw(&full)).is_err());

    let path = dir.path().join("journal");
    // A caller can seek past EOF without changing the length of an
    // empty file. Never acknowledge a snapshot behind a sparse prefix.
    use std::io::{Seek, SeekFrom};
    let mut fresh = fresh_journal(&path);
    fresh.seek(SeekFrom::Start(123)).expect("seek before init");
    let runtime = FakeRuntime::initialize_journal(fresh).expect("initialize");
    assert!(FakeRuntime::initialize_journal(open_rw(&path)).is_err());
    assert!(FakeRuntime::reopen_journal(open_rw(&path)).is_err());
    drop(runtime);
    assert!(
        FakeRuntime::initialize_journal(open_rw(&path)).is_err(),
        "nonempty"
    );
    FakeRuntime::reopen_journal(open_rw(&path)).expect("reopen after release");
}

/// An inert duplicate descriptor (as inherited by a child forked before
/// exec) must not keep the lock after the last runtime clone drops.
#[test]
fn journal_release_ignores_inert_duplicate_descriptors() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("journal");
    let would_block = |r: Result<FakeRuntime, std::io::Error>| {
        r.expect_err("lock held").kind() == std::io::ErrorKind::WouldBlock
    };

    // Initialize path.
    let fresh = fresh_journal(&path);
    let dup_init = fresh.try_clone().expect("dup");
    let runtime = FakeRuntime::initialize_journal(fresh).expect("initialize");
    let clone = runtime.clone();
    let before = std::fs::read(&path).expect("read");
    drop(runtime);
    assert!(would_block(FakeRuntime::reopen_journal(open_rw(&path))));
    assert!(would_block(FakeRuntime::reopen_journal(open_rw(&path))));
    assert_eq!(std::fs::read(&path).expect("read"), before);
    drop(clone);
    let file = open_rw(&path);
    let dup_reopen = file.try_clone().expect("dup");
    let runtime = FakeRuntime::reopen_journal(file).expect("reopen with dup alive");

    // Reopen path.
    let clone = runtime.clone();
    drop(runtime);
    assert!(would_block(FakeRuntime::reopen_journal(open_rw(&path))));
    assert!(would_block(FakeRuntime::reopen_journal(open_rw(&path))));
    assert_eq!(std::fs::read(&path).expect("read"), before);
    drop(clone);
    FakeRuntime::reopen_journal(open_rw(&path)).expect("reopen after release");
    assert_eq!(std::fs::read(&path).expect("read"), before);
    drop((dup_init, dup_reopen));
}

/// Failed validation releases its own successful acquisition, even with an
/// inert duplicate alive, and leaves the bytes untouched.
#[test]
fn journal_failed_validation_releases_lock() {
    let dir = tempfile::tempdir().expect("tempdir");

    // Initialize on a nonempty file.
    let path = dir.path().join("nonempty");
    std::fs::write(&path, "x").expect("write");
    let file = open_rw(&path);
    let dup = file.try_clone().expect("dup");
    assert_eq!(
        FakeRuntime::initialize_journal(file)
            .expect_err("nonempty")
            .kind(),
        std::io::ErrorKind::InvalidData
    );
    assert_eq!(
        FakeRuntime::reopen_journal(open_rw(&path))
            .expect_err("invalid")
            .kind(),
        std::io::ErrorKind::InvalidData,
        "lock released after failed initialize"
    );
    assert_eq!(std::fs::read(&path).expect("read"), b"x");
    drop(dup);

    // Reopen on an invalid log.
    let path = dir.path().join("invalid");
    let body = format!("{JOURNAL_HEADER}garbage\n");
    std::fs::write(&path, &body).expect("write");
    let file = open_rw(&path);
    let dup = file.try_clone().expect("dup");
    for _ in 0..2 {
        assert_eq!(
            FakeRuntime::reopen_journal(open_rw(&path))
                .expect_err("invalid")
                .kind(),
            std::io::ErrorKind::InvalidData
        );
    }
    assert_eq!(
        FakeRuntime::reopen_journal(file)
            .expect_err("invalid")
            .kind(),
        std::io::ErrorKind::InvalidData
    );
    assert_eq!(
        FakeRuntime::reopen_journal(open_rw(&path))
            .expect_err("invalid")
            .kind(),
        std::io::ErrorKind::InvalidData,
        "lock released after failed reopen"
    );
    assert_eq!(std::fs::read(&path).expect("read"), body.as_bytes());
    drop(dup);
}

#[test]
fn journal_rejects_empty_torn_and_invalid_files() {
    let dir = tempfile::tempdir().expect("tempdir");
    let write = |name: &str, body: &str| {
        let path = dir.path().join(name);
        std::fs::write(&path, body).expect("write");
        open_rw(&path)
    };
    let h = JOURNAL_HEADER;
    let ok = format!("{h}snap 0 0\nsnap 1 1 pvc-a 1 0 none\n");
    FakeRuntime::reopen_journal(write("ok", &ok)).expect("valid log");
    let bad = [
        String::new(),
        h.to_owned(),
        format!("{h}snap 0 0"),
        format!("{ok}snap 2 2 pvc-a 1 0 none pvc-b 2 0 no"),
        format!("{ok}\n"),
        format!("{ok}garbage\n"),
        format!("{h}snap 1 1 a 1 0 none extra\n"),
        format!("{h}snap 01 1 a 1 0 none\n"),
        format!("{h}snap 1 1  a 1 0 none\n"),
        format!("{h}snap 3 3 a 1 0 none b 2 0 none c 3 0 none\n"),
        format!("{h}snap 2 2 a 1 0 none a 2 0 none\n"),
        format!("{h}snap 2 2 a 1 0 none b 1 0 none\n"),
        format!("{h}snap 2 2 b 1 0 none a 2 0 none\n"),
        format!("{h}snap 1 1 a 2 0 none\n"),
        format!("{h}snap 1 1 a 0 0 none\n"),
        format!("{h}snap 1 1 a 1 1 lab-z\n"),
        format!("{h}snap 1 1 a 1 0 lab-a\n"),
        format!("{h}snap 1 1 bad/name 1 0 none\n"),
        "drbd-csi-fake-journal v2\nsnap 0 0\n".to_owned(),
    ];
    for (i, body) in bad.iter().enumerate() {
        assert!(
            FakeRuntime::reopen_journal(write(&format!("bad{i}"), body)).is_err(),
            "case {i} accepted"
        );
    }
}

#[test]
fn journal_requires_one_legal_transition_per_record() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("journal");
    let reopen = |records: &str| {
        std::fs::write(&path, format!("{JOURNAL_HEADER}{records}")).expect("write");
        FakeRuntime::reopen_journal(open_rw(&path))
    };
    let created = "snap 0 0\nsnap 1 1 a 1 0 none\n";
    let active = format!("{created}snap 1 1 a 1 1 lab-a\n");
    let released = format!("{active}snap 1 1 a 1 1 none\n");
    let other = format!("{released}snap 2 2 a 1 1 none b 2 0 none\n");
    let deleted = format!("{other}snap 2 1 b 2 0 none\n");
    reopen(&format!("{deleted}snap 3 2 a 3 0 none b 2 0 none\n")).expect("recreate");
    for bad in [
        "snap 1 1 a 1 0 none\n".to_owned(),
        format!("{created}snap 1 1 a 1 0 none\n"),
        format!("{created}snap 1 1 b 1 0 none\n"),
        format!("{created}snap 2 1 a 2 0 none\n"),
        format!("{created}snap 3 2 a 1 0 none b 3 0 none\n"),
        format!("{created}snap 2 2 a 1 0 none b 2 1 lab-b\n"),
        format!("{active}snap 1 0\n"),
        format!("{active}snap 1 1 a 1 0 none\n"),
        format!("{active}snap 1 1 a 1 1 lab-b\n"),
        format!("{active}snap 1 1 a 1 2 none\n"),
        format!("{released}snap 1 1 a 1 1 lab-a\n"),
        format!("{released}snap 1 1 a 1 3 lab-a\n"),
        format!("{other}snap 2 2 a 1 2 lab-a b 2 1 lab-b\n"),
        format!("{other}snap 1 1 a 1 1 none\n"),
        format!("{deleted}snap 2 2 a 1 0 none b 2 0 none\n"),
        format!("{active}snap 0 0\n{active}"),
    ] {
        assert!(reopen(&bad).is_err(), "accepted {bad:?}");
    }
}

fn booted(id: &str, node: &str, boot: u64, generation: u64) -> FakeClaim {
    FakeClaim {
        boot,
        ..evidence(id, node, generation)
    }
}

/// Simulated reboots strand an earlier writer's claim across journal reopen
/// (controller restart); current-boot claims keep working. Fixture only.
#[tokio::test(flavor = "current_thread")]
async fn reboot_strands_earlier_claim_across_journal_reopen() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("journal");
    let runtime = FakeRuntime::initialize_journal(fresh_journal(&path)).expect("initialize");
    let mut s = Server::start(&dir, "reboot1.sock", runtime.clone()).await;
    let (v1, v2) = tokio::time::timeout(BOUND, async {
        let c = &mut s.client;
        let v1 = create(c, req("pvc-a")).await.expect("create a").volume_id;
        let v2 = create(c, req("pvc-b")).await.expect("create b").volume_id;
        assert_eq!(publish(c, preq(&v1, "lab-a")).await, Ok(()));
        let code = |r: Result<u64, tonic::Status>| r.expect_err("refused").code();
        assert_eq!(
            code(runtime.simulate_reboot("lab-a", 160)),
            Code::FailedPrecondition
        );
        assert_eq!(
            code(runtime.simulate_reboot("lab-a", 162)),
            Code::FailedPrecondition
        );
        assert_eq!(code(runtime.simulate_reboot("lab-x", 161)), Code::NotFound);
        assert_eq!(runtime.simulate_reboot("lab-a", 161).expect("reboot"), 162);
        assert_eq!(
            code(runtime.simulate_reboot("lab-a", 161)),
            Code::FailedPrecondition
        );
        // New independent claim on the current boot.
        assert_eq!(publish(c, preq(&v2, "lab-a")).await, Ok(()));
        // Unrelated reboot leaves the current-boot claimant intact.
        assert_eq!(runtime.simulate_reboot("lab-b", 177).expect("reboot"), 178);
        (v1, v2)
    })
    .await
    .expect("rpcs within bound");
    s.shutdown().await;
    drop(runtime);

    let text = std::fs::read_to_string(&path).expect("read journal");
    assert!(text.contains(" lab-a@162 boots 162 178\n"), "{text}");

    let runtime = FakeRuntime::reopen_journal(open_rw(&path)).expect("reopen");
    let mut s = Server::start(&dir, "reboot2.sock", runtime.clone()).await;
    tokio::time::timeout(BOUND, async {
        let c = &mut s.client;
        let stranded = booted(&v1, "lab-a", 161, 1);
        assert_eq!(runtime.claim(&v1).expect("claim"), Some(stranded.clone()));
        for node in ["lab-a", "lab-b"] {
            assert_eq!(
                publish(c, preq(&v1, node)).await,
                Err(Code::FailedPrecondition),
                "{node}"
            );
        }
        assert_eq!(delete(c, &v1).await, Err(Code::FailedPrecondition));
        for node in ["lab-a", ""] {
            assert_eq!(
                unpublish(c, ureq(&v1, node)).await,
                Err(Code::FailedPrecondition)
            );
        }
        for ev in [stranded.clone(), booted(&v1, "lab-a", 162, 1)] {
            assert_eq!(
                runtime.simulate_release(&ev).expect_err("stranded").code(),
                Code::FailedPrecondition
            );
        }
        assert_eq!(runtime.claim(&v1).expect("claim"), Some(stranded));

        let current = booted(&v2, "lab-a", 162, 1);
        assert_eq!(runtime.claim(&v2).expect("claim"), Some(current.clone()));
        assert_eq!(publish(c, preq(&v2, "lab-a")).await, Ok(()));
        assert_eq!(
            runtime
                .simulate_release(&booted(&v2, "lab-a", 161, 1))
                .expect_err("old boot evidence")
                .code(),
            Code::FailedPrecondition
        );
        runtime.simulate_release(&current).expect("release current");
        assert_eq!(unpublish(c, ureq(&v2, "lab-a")).await, Ok(()));
        assert_eq!(publish(c, preq(&v2, "lab-b")).await, Ok(()));
    })
    .await
    .expect("rpcs within bound");
    s.shutdown().await;
    drop(runtime);

    let runtime = FakeRuntime::reopen_journal(open_rw(&path)).expect("reopen again");
    assert_eq!(
        runtime.claim(&v1).expect("claim"),
        Some(booted(&v1, "lab-a", 161, 1))
    );
    assert_eq!(
        runtime.claim(&v2).expect("claim"),
        Some(booted(&v2, "lab-b", 178, 2))
    );
}

/// A claimant reboot while a publish response is paused fails the response
/// and strands the committed claim.
#[tokio::test(flavor = "current_thread")]
async fn reboot_during_paused_publish_refuses_response() {
    let dir = tempfile::tempdir().expect("tempdir");
    let runtime = FakeRuntime::default();
    let mut s = Server::start(&dir, "reboot3.sock", runtime.clone()).await;
    tokio::time::timeout(BOUND, async {
        let c = &mut s.client;
        let v = create(c, req("pvc-a")).await.expect("create").volume_id;
        let pause = runtime.arm_publish().expect("arm");
        let mut c2 = c.clone();
        let id = v.clone();
        let call = tokio::spawn(async move { publish(&mut c2, preq(&id, "lab-a")).await });
        assert_eq!(pause.reached.await.expect("reached"), v);
        assert_eq!(runtime.simulate_reboot("lab-a", 161).expect("reboot"), 162);
        pause.release.send(()).expect("release pause");
        assert_eq!(call.await.expect("join"), Err(Code::FailedPrecondition));
        let stranded = booted(&v, "lab-a", 161, 1);
        assert_eq!(runtime.claim(&v).expect("claim"), Some(stranded.clone()));
        assert_eq!(
            runtime
                .simulate_release(&stranded)
                .expect_err("stranded")
                .code(),
            Code::FailedPrecondition
        );
        assert_eq!(
            publish(c, preq(&v, "lab-a")).await,
            Err(Code::FailedPrecondition)
        );
        assert_eq!(runtime.claim(&v).expect("claim"), Some(stranded));
    })
    .await
    .expect("rpcs within bound");
    s.shutdown().await;
}

#[test]
fn journal_rejects_forged_reboot_transitions() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("journal");
    let reopen = |records: &str| {
        std::fs::write(&path, format!("{JOURNAL_HEADER}{records}")).expect("write");
        FakeRuntime::reopen_journal(open_rw(&path))
    };
    let created = "snap 0 0\nsnap 1 1 a 1 0 none\n";
    let active = format!("{created}snap 1 1 a 1 1 lab-a\n");
    let rebooted = format!("{active}snap 1 1 a 1 1 lab-a boots 162 177\n");
    let idle = format!("{created}snap 1 1 a 1 0 none boots 162 177\n");
    let current = format!(
        "{rebooted}snap 2 2 a 1 1 lab-a b 2 0 none boots 162 177\n\
         snap 2 2 a 1 1 lab-a b 2 1 lab-a@162 boots 162 177\n\
         snap 2 2 a 1 1 lab-a b 2 1 none boots 162 177\n"
    );
    reopen(&rebooted).expect("reboot record");
    reopen(&current).expect("current-boot claim and release");
    reopen(&format!("{idle}snap 1 1 a 1 1 lab-a@162 boots 162 177\n")).expect("claim");
    for bad in [
        format!("{rebooted}snap 1 1 a 1 1 none boots 162 177\n"),
        format!("{rebooted}snap 1 1 a 1 1 lab-a@162 boots 162 177\n"),
        format!("{rebooted}snap 1 1 a 1 1 lab-a\n"),
        format!("{rebooted}snap 1 0 boots 162 177\n"),
        format!("{active}snap 1 1 a 1 1 none boots 162 177\n"),
        format!("{active}snap 1 1 a 1 1 lab-a boots 163 177\n"),
        format!("{active}snap 1 1 a 1 1 lab-a boots 162 178\n"),
        format!("{created}snap 1 1 a 1 1 lab-a@162 boots 162 177\n"),
        format!("{created}snap 2 2 a 1 0 none b 2 0 none boots 162 177\n"),
        format!("{idle}snap 1 1 a 1 1 lab-a boots 162 177\n"),
        format!("{idle}snap 1 1 a 1 1 lab-a@163 boots 162 177\n"),
        format!("{idle}snap 1 1 a 1 1 lab-a@163 boots 163 177\n"),
        format!("{created}snap 1 1 a 1 0 none boots 161 177\n"),
        format!("{created}snap 1 1 a 1 0 none boots 160 177\n"),
        format!("{created}snap 1 1 a 1 0 none boots 0162 177\n"),
        format!("{created}snap 1 1 a 1 0 none boots 162\n"),
        format!("{created}snap 1 1 a 1 0 none boots 162 177 x\n"),
        format!("{created}snap 1 1 a 1 1 lab-a@161\n"),
        format!("{created}snap 1 1 a 1 1 lab-a@\n"),
        format!("{created}snap 1 1 a 1 1 lab-a@160\n"),
    ] {
        assert!(reopen(&bad).is_err(), "accepted {bad:?}");
    }
}

/// A commit failure (read-only descriptor) yields no success and poisons
/// the runtime permanently, including reads.
#[tokio::test(flavor = "current_thread")]
async fn journal_commit_failure_poisons_runtime() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("journal");
    drop(FakeRuntime::initialize_journal(fresh_journal(&path)).expect("initialize"));

    let read_only = std::fs::File::open(&path).expect("read-only");
    let runtime = FakeRuntime::reopen_journal(read_only).expect("reopen read-only");
    let mut s = Server::start(&dir, "ro.sock", runtime.clone()).await;
    tokio::time::timeout(BOUND, async {
        let c = &mut s.client;
        assert_eq!(free(c).await, 2 * VOLUME_BYTES);
        assert_eq!(create(c, req("pvc-a")).await, Err(Code::Unavailable));
        assert_eq!(create(c, req("pvc-a")).await, Err(Code::Unavailable));
        let read = c.get_capacity(GetCapacityRequest::default()).await;
        assert_eq!(read.expect_err("poisoned read").code(), Code::Unavailable);
        assert_eq!(
            runtime
                .claim("fake-0000000000000001")
                .expect_err("poisoned")
                .code(),
            Code::Unavailable
        );
    })
    .await
    .expect("poison within bound");
    s.shutdown().await;
    drop(runtime);

    let runtime = FakeRuntime::reopen_journal(open_rw(&path)).expect("reopen");
    let mut s = Server::start(&dir, "rw.sock", runtime.clone()).await;
    let left = tokio::time::timeout(BOUND, free(&mut s.client))
        .await
        .expect("bounded");
    assert_eq!(left, 2 * VOLUME_BYTES);
    s.shutdown().await;
}

/// Fake single-writer claims within one in-memory runtime only: no real
/// attachment, boot identity, fencing, I/O or durable restart is exercised.
#[tokio::test(flavor = "current_thread")]
async fn single_writer_claims_are_generation_bound() {
    let dir = tempfile::tempdir().expect("tempdir");
    let runtime = FakeRuntime::default();
    let mut a = Server::start(&dir, "a.sock", runtime.clone()).await;
    let mut b = Server::start(&dir, "b.sock", runtime.clone()).await;
    let full = 2 * VOLUME_BYTES;
    let (na, nb) = (NODES[0].0, NODES[1].0);
    assert_ne!(NODES[0].1, NODES[1].1);

    let vol = tokio::time::timeout(BOUND, async {
        let c = &mut a.client;
        let vol = create(c, req("pvc-p")).await.expect("create");
        let id = vol.volume_id.clone();

        // Malformed or unsupported requests change nothing.
        let mut cases = vec![preq("", na), preq(&id, "")];
        let mut r = preq(&id, na);
        r.volume_capability = None;
        cases.push(r);
        let mut r = preq(&id, na);
        r.volume_capability = Some(VolumeCapability {
            access_type: Some(AccessType::Mount(MountVolume::default())),
            ..block_rwo()
        });
        cases.push(r);
        let mut r = preq(&id, na);
        r.volume_capability = Some(VolumeCapability {
            access_mode: Some(AccessMode {
                mode: Mode::MultiNodeMultiWriter as i32,
            }),
            ..block_rwo()
        });
        cases.push(r);
        let mut r = preq(&id, na);
        r.volume_capability = Some(VolumeCapability {
            access_mode: None,
            ..block_rwo()
        });
        cases.push(r);
        let mut r = preq(&id, na);
        r.readonly = true;
        cases.push(r);
        let mut r = preq(&id, na);
        r.secrets.insert("token".to_owned(), SECRET.to_owned());
        cases.push(r);
        let mut r = preq(&id, na);
        r.volume_context.insert("k".to_owned(), SECRET.to_owned());
        cases.push(r);
        for r in cases {
            assert_eq!(publish(c, r).await, Err(Code::InvalidArgument));
        }
        assert_eq!(publish(c, preq(&id, "lab-c")).await, Err(Code::NotFound));
        assert_eq!(publish(c, preq(&id, SECRET)).await, Err(Code::NotFound));
        assert_eq!(
            publish(c, preq("fake-unknown", na)).await,
            Err(Code::NotFound)
        );
        assert_eq!(runtime.claim(&id).expect("claim"), None);

        // Unpublish validation and absence confirmation.
        assert_eq!(unpublish(c, ureq("", na)).await, Err(Code::InvalidArgument));
        let mut u = ureq(&id, na);
        u.secrets.insert("token".to_owned(), SECRET.to_owned());
        assert_eq!(unpublish(c, u).await, Err(Code::InvalidArgument));
        assert_eq!(unpublish(c, ureq(&id, na)).await, Ok(()));
        assert_eq!(unpublish(c, ureq(&id, "")).await, Ok(()));
        assert_eq!(unpublish(c, ureq("fake-unknown", "")).await, Ok(()));

        // Two listeners race for one volume: exactly one winner.
        let mut cb = b.client.clone();
        let (ra, rb) = tokio::join!(publish(c, preq(&id, na)), publish(&mut cb, preq(&id, nb)));
        let (w, l) = match (ra, rb) {
            (Ok(()), Err(Code::FailedPrecondition)) => (na, nb),
            (Err(Code::FailedPrecondition), Ok(())) => (nb, na),
            other => panic!("expected one winner, got {other:?}"),
        };
        let g1 = evidence(&id, w, 1);
        assert_eq!(runtime.claim(&id).expect("claim"), Some(g1.clone()));

        // Same-node retries succeed without advancing; other node refused.
        assert_eq!(publish(c, preq(&id, w)).await, Ok(()));
        assert_eq!(publish(&mut cb, preq(&id, w)).await, Ok(()));
        assert_eq!(
            publish(c, preq(&id, l)).await,
            Err(Code::FailedPrecondition)
        );
        assert_eq!(runtime.claim(&id).expect("claim"), Some(g1.clone()));

        // Unpublish cannot clear an active claim; other node absent is ok.
        assert_eq!(
            unpublish(c, ureq(&id, w)).await,
            Err(Code::FailedPrecondition)
        );
        assert_eq!(
            unpublish(c, ureq(&id, "")).await,
            Err(Code::FailedPrecondition)
        );
        assert_eq!(unpublish(c, ureq(&id, l)).await, Ok(()));
        assert_eq!(runtime.claim(&id).expect("claim"), Some(g1.clone()));

        // Delete refused while active, before consuming an armed pause.
        let mut pause = runtime.arm_delete().expect("arm delete");
        assert_eq!(delete(c, &id).await, Err(Code::FailedPrecondition));
        assert!(pause.reached.try_recv().is_err(), "pause untouched");
        assert_eq!(free(c).await, VOLUME_BYTES);

        // Wrong evidence refuses without change.
        let other = runtime.claim(&id).expect("claim").expect("active");
        for bad in [
            FakeClaim {
                volume_id: "fake-unknown".to_owned(),
                ..other.clone()
            },
            evidence(&id, l, 1),
            FakeClaim {
                boot: other.boot ^ 1,
                ..other.clone()
            },
            FakeClaim {
                generation: 2,
                ..other.clone()
            },
            FakeClaim {
                generation: 0,
                ..other.clone()
            },
        ] {
            assert_eq!(
                runtime.simulate_release(&bad).expect_err("bad").code(),
                Code::FailedPrecondition
            );
        }
        assert_eq!(runtime.claim(&id).expect("claim"), Some(g1.clone()));

        // Positive simulated release; replay refused.
        runtime.simulate_release(&g1).expect("release g1");
        assert_eq!(runtime.claim(&id).expect("claim"), None);
        assert_eq!(
            runtime.simulate_release(&g1).expect_err("replay").code(),
            Code::FailedPrecondition
        );
        assert_eq!(unpublish(c, ureq(&id, w)).await, Ok(()));

        // W -> L -> W: generation advances and is kept through release.
        assert_eq!(publish(&mut cb, preq(&id, l)).await, Ok(()));
        let g2 = evidence(&id, l, 2);
        assert_eq!(runtime.claim(&id).expect("claim"), Some(g2.clone()));
        assert_eq!(
            runtime.simulate_release(&g1).expect_err("old").code(),
            Code::FailedPrecondition
        );
        assert_eq!(
            publish(c, preq(&id, w)).await,
            Err(Code::FailedPrecondition)
        );
        runtime.simulate_release(&g2).expect("release g2");
        assert_eq!(publish(c, preq(&id, w)).await, Ok(()));
        let g3 = evidence(&id, w, 3);
        assert_eq!(runtime.claim(&id).expect("claim"), Some(g3.clone()));

        // Stale same-node unpublish and release cannot free the newer writer.
        assert_eq!(
            unpublish(c, ureq(&id, w)).await,
            Err(Code::FailedPrecondition)
        );
        for stale in [&g1, &g2] {
            assert_eq!(
                runtime.simulate_release(stale).expect_err("stale").code(),
                Code::FailedPrecondition
            );
        }
        assert_eq!(delete(c, &id).await, Err(Code::FailedPrecondition));
        assert_eq!(runtime.claim(&id).expect("claim"), Some(g3.clone()));
        assert_eq!(free(c).await, VOLUME_BYTES);

        // Release, then actual delete consumes the pause.
        runtime.simulate_release(&g3).expect("release g3");
        let mut d = c.clone();
        let target = id.clone();
        let call = tokio::spawn(async move { delete(&mut d, &target).await });
        assert_eq!(pause.reached.await.expect("reached"), id);
        let _ = pause.release.send(());
        assert_eq!(call.await.expect("join"), Ok(()));
        assert_eq!(free(c).await, full);
        assert_eq!(runtime.claim(&id).expect("claim"), None);
        vol
    })
    .await
    .expect("claim phase within bound");
    a.shutdown().await;

    // Rebound listener over the same runtime: stale ID after recreation.
    let mut s = Server::start(&dir, "c.sock", runtime.clone()).await;
    tokio::time::timeout(BOUND, async {
        let c = &mut s.client;
        let old = vol.volume_id;
        assert_eq!(publish(c, preq(&old, na)).await, Err(Code::NotFound));
        let next = create(c, req("pvc-p")).await.expect("recreate");
        assert_ne!(next.volume_id, old);
        assert_eq!(publish(c, preq(&old, na)).await, Err(Code::NotFound));
        assert_eq!(unpublish(c, ureq(&old, "")).await, Ok(()));
        for g in 1..=3 {
            assert_eq!(
                runtime
                    .simulate_release(&evidence(&old, na, g))
                    .expect_err("stale id")
                    .code(),
                Code::FailedPrecondition
            );
        }
        assert_eq!(publish(c, preq(&next.volume_id, nb)).await, Ok(()));
        let g = evidence(&next.volume_id, nb, 1);
        assert_eq!(
            runtime.claim(&next.volume_id).expect("claim"),
            Some(g.clone())
        );
        let o = &mut b.client;
        assert_eq!(
            publish(o, preq(&next.volume_id, na)).await,
            Err(Code::FailedPrecondition)
        );
        assert_eq!(free(o).await, VOLUME_BYTES);
        runtime.simulate_release(&g).expect("release");
        assert_eq!(delete(o, &next.volume_id).await, Ok(()));
        assert_eq!(free(o).await, full);
    })
    .await
    .expect("rebound phase within bound");
    s.shutdown().await;
    b.shutdown().await;
}

/// Mirrors the fixture journal's private 1 MiB cap.
const JOURNAL_MAX_BYTES: usize = 1024 * 1024;

fn full_pub(name: &str, generation: u64) -> String {
    format!("snap 1 1 {name} 1 {generation} lab-a\n")
}

fn full_rel(name: &str, generation: u64) -> String {
    format!("snap 1 1 {name} 1 {generation} none\n")
}

/// Projected record of one further create with a maximum-length (128 byte)
/// name next to the existing volume; tuple order does not change length.
fn full_create(name: &str, generation: u64, node: &str) -> String {
    let dummy = "0".repeat(128);
    format!("snap 2 2 {name} 1 {generation} {node} {dummy} 2 0 none\n")
}

/// Canonical v1 history of one volume alternating legal lab-a publishes and
/// releases, ending unclaimed at generation `G`, such that exactly one more
/// publish (generation `G + 1`) fits within the cap and its release does
/// not. Returns `(name, seed, G)`.
fn near_full_seed() -> (String, String, u64) {
    for pad in 0..=120 {
        let name = format!("pvc-{}", "x".repeat(pad));
        let mut seed = format!("{JOURNAL_HEADER}snap 0 0\nsnap 1 1 {name} 1 0 none\n");
        let mut g = 0u64;
        while seed.len()
            + full_pub(&name, g + 1).len()
            + full_rel(&name, g + 1).len()
            + full_pub(&name, g + 2).len()
            <= JOURNAL_MAX_BYTES
        {
            g += 1;
            seed.push_str(&full_pub(&name, g));
            seed.push_str(&full_rel(&name, g));
        }
        let fits = seed.len() + full_pub(&name, g + 1).len();
        if fits <= JOURNAL_MAX_BYTES && fits + full_rel(&name, g + 1).len() > JOURNAL_MAX_BYTES {
            return (name, seed, g);
        }
    }
    panic!("no near-capacity seed");
}

fn write_journal(path: &Path, body: &str) {
    use std::io::Write;
    let mut f = fresh_journal(path);
    f.write_all(body.as_bytes()).expect("write seed");
    f.sync_all().expect("sync seed");
}

/// Two legal extra records make byte tuning independent of generation
/// widths. With a 128-byte first name, 3489 complete cycles and a
/// 116-byte temporary second name, the final release ends at the cap.
/// The deleted second ID stays spent in all following snapshots.
fn cycle_seed(padding: usize) -> (String, String, u64) {
    let name = "a".repeat(128);
    let temp = "z".repeat(padding);
    let mut seed = format!(
        "{JOURNAL_HEADER}snap 0 0\nsnap 1 1 {name} 1 0 none\nsnap 2 2 {name} 1 0 none {temp} 2 0 none\nsnap 2 1 {name} 1 0 none\n"
    );
    for g in 1..=3488 {
        seed.push_str(&format!(
            "snap 2 1 {name} 1 {g} lab-a\nsnap 2 1 {name} 1 {g} none\n"
        ));
    }
    (name, seed, 3488)
}

#[tokio::test(flavor = "current_thread")]
async fn intervening_reboot_consumes_release_room_during_paused_publish() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("journal");
    // 32 spare bytes let the other node reboot before release.
    let (_, seed, g) = cycle_seed(84);
    write_journal(&path, &seed);
    let id = "fake-0000000000000001";
    let runtime = FakeRuntime::reopen_journal(open_rw(&path)).expect("valid seed");
    let s = Server::start(&dir, "intervening.sock", runtime.clone()).await;
    tokio::time::timeout(BOUND, async {
        let pause = runtime.arm_publish().expect("arm publish");
        let mut c = s.client.clone();
        let call = tokio::spawn(async move { publish(&mut c, preq(id, "lab-a")).await });
        assert_eq!(pause.reached.await.expect("published"), id);
        runtime
            .simulate_reboot("lab-b", NODES[1].1)
            .expect("other boot fits");
        let committed = std::fs::read(&path).unwrap();
        let claim = evidence(id, "lab-a", g + 1);
        assert_eq!(
            runtime.simulate_release(&claim).unwrap_err().code(),
            Code::Unavailable
        );
        pause.release.send(()).expect("release pause");
        assert_eq!(call.await.unwrap(), Err(Code::Unavailable));
        assert_eq!(std::fs::read(&path).unwrap(), committed);
    })
    .await
    .expect("bounded publish");
    s.shutdown().await;
    drop(runtime);
    let reopened = FakeRuntime::reopen_journal(open_rw(&path)).unwrap();
    assert_eq!(
        reopened.claim(id).unwrap(),
        Some(evidence(id, "lab-a", g + 1))
    );
}

/// #17: a new claim whose publish alone fits but whose immediate exact
/// release would exceed the actual fixture journal cap is refused through
/// the generated client with `ResourceExhausted`: no claim, no bytes, no
/// consumed pause, no poison, unchanged after reopen.
#[tokio::test(flavor = "current_thread")]
async fn publish_refused_when_its_release_would_not_fit() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("journal");
    let (name, seed, g) = near_full_seed();
    let next = g + 1;
    assert!(seed.len() + full_pub(&name, next).len() <= JOURNAL_MAX_BYTES);
    assert!(
        seed.len() + full_pub(&name, next).len() + full_rel(&name, next).len() > JOURNAL_MAX_BYTES
    );
    write_journal(&path, &seed);
    let id = "fake-0000000000000001";
    let bytes = || std::fs::read(&path).expect("read journal");
    let runtime = FakeRuntime::reopen_journal(open_rw(&path)).expect("valid seed");
    let mut a = Server::start(&dir, "near-a.sock", runtime.clone()).await;
    tokio::time::timeout(BOUND, async {
        let pause = runtime.arm_publish().expect("arm publish");
        let c = &mut a.client;
        for node in ["lab-a", "lab-a", "lab-b"] {
            assert_eq!(
                publish(c, preq(id, node)).await,
                Err(Code::ResourceExhausted),
                "{node}"
            );
            assert_eq!(bytes(), seed.as_bytes());
            assert_eq!(runtime.claim(id).expect("not poisoned"), None);
        }
        // The pause was not consumed by any refusal.
        assert_eq!(
            runtime.arm_publish().expect_err("still armed").code(),
            Code::FailedPrecondition
        );
        drop(pause);
        // Stale generation evidence stays refused, unpoisoned.
        assert_eq!(
            runtime
                .simulate_release(&evidence(id, "lab-a", g))
                .expect_err("no active claim")
                .code(),
            Code::FailedPrecondition
        );
        let v = create(c, req(&name))
            .await
            .expect("compatible create retry");
        assert_eq!(v.volume_id, id);
        assert_eq!(bytes(), seed.as_bytes());
    })
    .await
    .expect("refusal phase within bound");
    a.shutdown().await;
    drop(runtime);

    let runtime = FakeRuntime::reopen_journal(open_rw(&path)).expect("reopen");
    assert_eq!(runtime.claim(id).expect("claim"), None);
    assert_eq!(bytes(), seed.as_bytes());
}

/// #17: with exactly publish plus release bytes left, the claim is admitted
/// and its exact release succeeds, filling the actual cap to the byte; the
/// compatible retry writes nothing; the next new claim is then refused
/// without poisoning, also after reopen.
#[tokio::test(flavor = "current_thread")]
async fn publish_admitted_at_exact_fit_and_released_exactly() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("journal");
    let (name, seed, g) = cycle_seed(116);
    let next = g + 1;
    write_journal(&path, &seed);
    let id = "fake-0000000000000001";
    let published = format!("{seed}snap 2 1 {name} 1 {next} lab-a\n");
    let full = format!("{published}snap 2 1 {name} 1 {next} none\n");
    assert_eq!(full.len(), JOURNAL_MAX_BYTES);
    let bytes = || std::fs::read(&path).expect("read journal");
    let runtime = FakeRuntime::reopen_journal(open_rw(&path)).expect("valid seed");
    let mut a = Server::start(&dir, "exact-a.sock", runtime.clone()).await;
    tokio::time::timeout(BOUND, async {
        let c = &mut a.client;
        assert_eq!(publish(c, preq(id, "lab-a")).await, Ok(()));
        assert_eq!(bytes(), published.as_bytes());
        // Duplicate passive retries write nothing; the rival is refused.
        for _ in 0..2 {
            assert_eq!(publish(c, preq(id, "lab-a")).await, Ok(()));
        }
        assert_eq!(
            publish(c, preq(id, "lab-b")).await,
            Err(Code::FailedPrecondition)
        );
        assert_eq!(bytes(), published.as_bytes());
        runtime
            .simulate_release(&evidence(id, "lab-a", next))
            .expect("exact release fits");
        assert_eq!(bytes(), full.as_bytes());
        assert_eq!(runtime.claim(id).expect("claim"), None);
        assert_eq!(
            publish(c, preq(id, "lab-a")).await,
            Err(Code::ResourceExhausted)
        );
        assert_eq!(bytes(), full.as_bytes());
        assert_eq!(free(c).await, 0);
    })
    .await
    .expect("exact phase within bound");
    a.shutdown().await;
    drop(runtime);

    let runtime = FakeRuntime::reopen_journal(open_rw(&path)).expect("reopen");
    assert_eq!(runtime.claim(id).expect("claim"), None);
    let mut s = Server::start(&dir, "exact-b.sock", runtime.clone()).await;
    tokio::time::timeout(BOUND, async {
        assert_eq!(
            publish(&mut s.client, preq(id, "lab-b")).await,
            Err(Code::ResourceExhausted)
        );
        assert_eq!(runtime.claim(id).expect("not poisoned"), None);
    })
    .await
    .expect("reopen phase within bound");
    s.shutdown().await;
    assert_eq!(bytes(), full.as_bytes());
}

const TWO_V1: &str = "fake-0000000000000001";
const TWO_V3: &str = "fake-0000000000000003";

/// Journal with `a` (fake-1) claimed by lab-b at generation 1, a spent
/// temporary ID 2 whose name length tunes bytes, and `b` (fake-3) after
/// `k` lab-a publish/release cycles. Returns the seed, the next `b`
/// generation and the exact bytes of: the new lab-a publish of `b`, the
/// release of `a` first, the release of `b` first, and the final line.
/// The seed leaves exactly `need - short` bytes, `need` = publish plus the
/// worst release order.
fn two_claim_seed(short: usize) -> (String, u64, [String; 4]) {
    let lines = |n: u64| {
        [
            format!("snap 3 2 a 1 1 lab-b b 3 {n} lab-a\n"),
            format!("snap 3 2 a 1 1 none b 3 {n} lab-a\n"),
            format!("snap 3 2 a 1 1 lab-b b 3 {n} none\n"),
            format!("snap 3 2 a 1 1 none b 3 {n} none\n"),
        ]
    };
    let need = |l: &[String; 4]| l[0].len() + l[1].len().max(l[2].len()) + l[3].len();
    let head = |t: usize| {
        format!(
            "{JOURNAL_HEADER}snap 0 0\nsnap 1 1 a 1 0 none\nsnap 1 1 a 1 1 lab-b\nsnap 2 2 a 1 1 lab-b {} 2 0 none\nsnap 2 1 a 1 1 lab-b\nsnap 3 2 a 1 1 lab-b b 3 0 none\n",
            "t".repeat(t)
        )
    };
    // A shortfall means the seed plus the projected records exceeds the cap.
    let target = JOURNAL_MAX_BYTES + short;
    let mut cycles = String::new();
    let mut k: u64 = 0;
    loop {
        let l = lines(k + 1);
        let base = head(1).len() + cycles.len() + need(&l);
        assert!(base <= target, "tuning overshot");
        let d = target - base;
        if d < 128 {
            let seed = format!("{}{cycles}", head(1 + d));
            assert_eq!(seed.len() + need(&l), target);
            return (seed, k + 1, l);
        }
        k += 1;
        cycles.push_str(&format!(
            "snap 3 2 a 1 1 lab-b b 3 {k} lab-a\nsnap 3 2 a 1 1 lab-b b 3 {k} none\n"
        ));
    }
}

/// #17 two writers, one byte short: the new claim's own single cycle would
/// fit, but both exact releases in the worst order would not. Refused with
/// `ResourceExhausted` before any mutation; the first claimant stays
/// releasable; compatible retry succeeds; rival refused; reopen agrees.
/// Fixture only: admission is not a reservation against later mutations.
#[tokio::test(flavor = "current_thread")]
async fn second_claim_refused_when_both_releases_would_not_fit() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("journal");
    let (seed, n, l) = two_claim_seed(1);
    let remaining = JOURNAL_MAX_BYTES - seed.len();
    assert_eq!(
        l[0].len() + l[1].len().max(l[2].len()) + l[3].len(),
        remaining + 1
    );
    // The old single-cycle admission would have accepted this claim.
    assert!(l[0].len() + l[2].len() <= remaining);
    write_journal(&path, &seed);
    let bytes = || std::fs::read(&path).expect("read journal");
    let runtime = FakeRuntime::reopen_journal(open_rw(&path)).expect("valid seed");
    let mut a = Server::start(&dir, "two-short.sock", runtime.clone()).await;
    tokio::time::timeout(BOUND, async {
        let c = &mut a.client;
        let pause = runtime.arm_publish().expect("arm publish");
        assert_eq!(
            publish(c, preq(TWO_V3, "lab-a")).await,
            Err(Code::ResourceExhausted)
        );
        assert_eq!(bytes(), seed.as_bytes());
        assert_eq!(runtime.claim(TWO_V3).expect("not poisoned"), None);
        assert_eq!(
            runtime.arm_publish().expect_err("still armed").code(),
            Code::FailedPrecondition
        );
        drop(pause);
        // Compatible retry of the live claim writes nothing; rival refused.
        assert_eq!(publish(c, preq(TWO_V1, "lab-b")).await, Ok(()));
        assert_eq!(
            publish(c, preq(TWO_V1, "lab-a")).await,
            Err(Code::FailedPrecondition)
        );
        assert_eq!(bytes(), seed.as_bytes());
        // Stale evidence of the refused claim cannot release.
        assert_eq!(
            runtime
                .simulate_release(&evidence(TWO_V3, "lab-a", n))
                .expect_err("no active claim")
                .code(),
            Code::FailedPrecondition
        );
        runtime
            .simulate_release(&evidence(TWO_V1, "lab-b", 1))
            .expect("first claimant still releasable");
        assert_eq!(runtime.claim(TWO_V1).expect("claim"), None);
    })
    .await
    .expect("short phase within bound");
    a.shutdown().await;
    drop(runtime);
    let runtime = FakeRuntime::reopen_journal(open_rw(&path)).expect("reopen");
    assert_eq!(runtime.claim(TWO_V1).expect("claim"), None);
    assert_eq!(runtime.claim(TWO_V3).expect("claim"), None);
}

/// Keep V1 claimed. For the create case, delete the temporary V3 first
/// so the new volume can use slot two. Tune the history to the byte.
fn writer_seed(short: usize, create_case: bool) -> String {
    let head = |t: usize| {
        format!(
            "{JOURNAL_HEADER}snap 0 0\nsnap 1 1 a 1 0 none\nsnap 1 1 a 1 1 lab-b\nsnap 2 2 a 1 1 lab-b {} 2 0 none\nsnap 2 1 a 1 1 lab-b\nsnap 3 2 a 1 1 lab-b b 3 0 none\n",
            "t".repeat(t)
        )
    };
    let deleted = "snap 3 1 a 1 1 lab-b\n";
    let (tail, need) = if create_case {
        let n = "c".repeat(128);
        (
            deleted,
            format!("snap 4 2 a 1 1 lab-b {n} 4 0 none\nsnap 4 2 a 1 1 none {n} 4 0 none\n").len(),
        )
    } else {
        ("", deleted.len() + "snap 3 1 a 1 1 none\n".len())
    };
    let target = JOURNAL_MAX_BYTES + short;
    let mut cycles = String::new();
    for k in 1..=JOURNAL_MAX_BYTES {
        let base = head(1).len() + cycles.len() + tail.len() + need;
        let d = target.checked_sub(base).expect("tuning overshot");
        if d < 128 {
            let seed = format!("{}{cycles}{tail}", head(1 + d));
            assert_eq!(seed.len() + need, target);
            return seed;
        }
        cycles.push_str(&format!(
            "snap 3 2 a 1 1 lab-b b 3 {k} lab-a\nsnap 3 2 a 1 1 lab-b b 3 {k} none\n"
        ));
    }
    panic!("no fitting seed")
}

/// #17: GetCapacity and CreateVolume must not consume an active writer's
/// immediate release bytes. One short: capacity 0, create refused with no
/// mutation; the writer still releases at the cap edge; reopen agrees.
#[tokio::test(flavor = "current_thread")]
async fn create_refused_when_it_would_consume_live_release_room() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("journal");
    let seed = writer_seed(1, true);
    write_journal(&path, &seed);
    let bytes = || std::fs::read(&path).expect("read journal");
    let runtime = FakeRuntime::reopen_journal(open_rw(&path)).expect("valid seed");
    let mut s = Server::start(&dir, "create-short.sock", runtime.clone()).await;
    tokio::time::timeout(BOUND, async {
        let c = &mut s.client;
        assert_eq!(capacity_code(c, lab()).await, Ok(0));
        assert_eq!(
            create(c, req("c")).await.err(),
            Some(Code::ResourceExhausted)
        );
        assert_eq!(bytes(), seed.as_bytes());
        assert_eq!(
            runtime.claim(TWO_V1).expect("not poisoned"),
            Some(evidence(TWO_V1, "lab-b", 1))
        );
        // Foreign evidence refused; exact release still fits.
        assert!(
            runtime
                .simulate_release(&evidence(TWO_V1, "lab-a", 1))
                .is_err()
        );
        runtime
            .simulate_release(&evidence(TWO_V1, "lab-b", 1))
            .expect("exact release fits");
    })
    .await
    .expect("bounded");
    s.shutdown().await;
    drop(runtime);
    let runtime = FakeRuntime::reopen_journal(open_rw(&path)).expect("reopen");
    assert_eq!(runtime.claim(TWO_V1).expect("claim"), None);
}

/// #17 equality: the create plus the writer's release fit exactly.
#[tokio::test(flavor = "current_thread")]
async fn create_admitted_at_exact_live_release_room() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("journal");
    let seed = writer_seed(0, true);
    write_journal(&path, &seed);
    let runtime = FakeRuntime::reopen_journal(open_rw(&path)).expect("valid seed");
    let mut s = Server::start(&dir, "create-eq.sock", runtime.clone()).await;
    tokio::time::timeout(BOUND, async {
        let c = &mut s.client;
        assert!(capacity_code(c, lab()).await.expect("capacity") > 0);
        create(c, req(&"c".repeat(128))).await.expect("fits");
        runtime
            .simulate_release(&evidence(TWO_V1, "lab-b", 1))
            .expect("release fits at the cap");
        assert_eq!(std::fs::read(&path).unwrap().len(), JOURNAL_MAX_BYTES);
    })
    .await
    .expect("bounded");
    s.shutdown().await;
    drop(runtime);
    let runtime = FakeRuntime::reopen_journal(open_rw(&path)).expect("reopen");
    assert_eq!(runtime.claim(TWO_V1).expect("claim"), None);
}

/// #17: an unrelated unclaimed delete that would strand the active writer's
/// release is refused (`ResourceExhausted`, no mutation, no hook); absent
/// delete stays a no-op; at equality the delete and release both succeed.
#[tokio::test(flavor = "current_thread")]
async fn unclaimed_delete_cannot_consume_live_release_room() {
    for short in [1usize, 0] {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("journal");
        let seed = writer_seed(short, false);
        write_journal(&path, &seed);
        let bytes = || std::fs::read(&path).expect("read journal");
        let runtime = FakeRuntime::reopen_journal(open_rw(&path)).expect("valid seed");
        let mut s = Server::start(&dir, "delete-room.sock", runtime.clone()).await;
        tokio::time::timeout(BOUND, async {
            let c = &mut s.client;
            assert_eq!(delete(c, "fake-0000000000000009").await, Ok(()));
            assert_eq!(bytes(), seed.as_bytes());
            if short == 1 {
                assert_eq!(delete(c, TWO_V3).await, Err(Code::ResourceExhausted));
                assert_eq!(bytes(), seed.as_bytes());
            } else {
                assert_eq!(delete(c, TWO_V3).await, Ok(()));
                assert_eq!(delete(c, TWO_V3).await, Ok(()));
            }
            runtime
                .simulate_release(&evidence(TWO_V1, "lab-b", 1))
                .expect("active writer still releasable");
            if short == 0 {
                assert_eq!(bytes().len(), JOURNAL_MAX_BYTES);
            }
        })
        .await
        .expect("bounded");
        s.shutdown().await;
        drop(runtime);
        let runtime = FakeRuntime::reopen_journal(open_rw(&path)).expect("reopen");
        assert_eq!(runtime.claim(TWO_V1).expect("claim"), None);
    }
}

/// #17 two writers at exact equality: the second claim is admitted and both
/// exact releases succeed in either order, the worst order ending at the
/// cap; reopen resurrects no claim and stale evidence cannot release.
#[tokio::test(flavor = "current_thread")]
async fn second_claim_admitted_at_equality_releases_in_either_order() {
    for v1_first in [true, false] {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("journal");
        let (seed, n, l) = two_claim_seed(0);
        write_journal(&path, &seed);
        let bytes = || std::fs::read(&path).expect("read journal");
        let runtime = FakeRuntime::reopen_journal(open_rw(&path)).expect("valid seed");
        let mut a = Server::start(&dir, "two-eq.sock", runtime.clone()).await;
        let mid = if v1_first { &l[1] } else { &l[2] };
        let full = format!("{seed}{}{mid}{}", l[0], l[3]);
        assert!(full.len() <= JOURNAL_MAX_BYTES);
        if l[1].len() == l[2].len() {
            assert_eq!(full.len(), JOURNAL_MAX_BYTES);
        }
        let v1 = evidence(TWO_V1, "lab-b", 1);
        let v3 = evidence(TWO_V3, "lab-a", n);
        tokio::time::timeout(BOUND, async {
            let c = &mut a.client;
            assert_eq!(publish(c, preq(TWO_V3, "lab-a")).await, Ok(()));
            assert_eq!(publish(c, preq(TWO_V3, "lab-a")).await, Ok(()));
            assert_eq!(bytes(), format!("{seed}{}", l[0]).as_bytes());
            let order = if v1_first { [&v1, &v3] } else { [&v3, &v1] };
            for claim in order {
                runtime.simulate_release(claim).expect("exact release fits");
            }
            assert_eq!(bytes(), full.as_bytes());
        })
        .await
        .expect("equality phase within bound");
        a.shutdown().await;
        drop(runtime);
        let runtime = FakeRuntime::reopen_journal(open_rw(&path)).expect("reopen");
        assert_eq!(runtime.claim(TWO_V1).expect("claim"), None);
        assert_eq!(runtime.claim(TWO_V3).expect("claim"), None);
        for stale in [&v1, &v3] {
            assert_eq!(
                runtime.simulate_release(stale).expect_err("stale").code(),
                Code::FailedPrecondition
            );
        }
        assert_eq!(bytes(), full.as_bytes());
    }
}

/// #17 historical journal: a log written before the claim-and-release
/// admission may already hold a claim whose release cannot fit. Reopen
/// preserves it; compatible retry works; rivals and stale evidence are
/// refused; the actual failed release still poisons; reopen keeps the
/// claim. Fixture only: no real fencing, power loss, durability, freshness
/// or conformance claim.
#[tokio::test(flavor = "current_thread")]
async fn historical_claim_without_release_room_fails_closed_across_reopen() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("journal");
    let (name, seed, g) = near_full_seed();
    assert!(g > 1000, "seed spans many transitions");
    let id = "fake-0000000000000001";
    let next = g + 1;
    let committed = format!("{seed}{}", full_pub(&name, next));
    assert!(committed.len() <= JOURNAL_MAX_BYTES);
    assert!(committed.len() + full_rel(&name, next).len() > JOURNAL_MAX_BYTES);
    write_journal(&path, &committed);
    let bytes = || std::fs::read(&path).expect("read journal");

    let runtime = FakeRuntime::reopen_journal(open_rw(&path)).expect("historical claim");
    let mut a = Server::start(&dir, "full-a.sock", runtime.clone()).await;
    let mut b = Server::start(&dir, "full-b.sock", runtime.clone()).await;
    tokio::time::timeout(BOUND, async {
        assert_eq!(bytes(), committed.as_bytes());
        assert_eq!(publish(&mut a.client, preq(id, "lab-a")).await, Ok(()));
        let claim = evidence(id, "lab-a", next);
        assert_eq!(runtime.claim(id).expect("claim"), Some(claim.clone()));
        let o = &mut b.client;
        // No maximum-name create fits after the last publish: zero
        // capacity, a clean nonpoisoning refusal (even for a short name)
        // and a working compatible retry, all writing nothing.
        assert!(committed.len() + full_create(&name, next, "lab-a").len() > JOURNAL_MAX_BYTES);
        assert_eq!(free(o).await, 0);
        assert_eq!(create(o, req("z")).await, Err(Code::ResourceExhausted));
        assert_eq!(create(o, req("pvc-z")).await, Err(Code::ResourceExhausted));
        let v = create(o, req(&name)).await.expect("compatible retry");
        assert_eq!(v.volume_id, id);
        assert_eq!(bytes(), committed.as_bytes());
        assert_eq!(free(o).await, 0);

        // Unpoisoned refusals fail for their own reason and write nothing.
        assert_eq!(
            publish(o, preq(id, "lab-b")).await,
            Err(Code::FailedPrecondition)
        );
        assert_eq!(delete(o, id).await, Err(Code::FailedPrecondition));
        assert_eq!(
            unpublish(o, ureq(id, "lab-a")).await,
            Err(Code::FailedPrecondition)
        );
        assert_eq!(
            runtime
                .simulate_release(&evidence(id, "lab-a", g))
                .expect_err("stale generation")
                .code(),
            Code::FailedPrecondition
        );
        assert_eq!(publish(o, preq(id, "lab-a")).await, Ok(()));
        assert_eq!(bytes(), committed.as_bytes());

        // The exact release does not fit: Unavailable, no tail, poisoned.
        assert_eq!(
            runtime
                .simulate_release(&claim)
                .expect_err("journal full")
                .code(),
            Code::Unavailable
        );
        assert_eq!(bytes(), committed.as_bytes(), "partial tail");

        // Poisoned: no rival, delete, capacity or claim read on either listener.
        for s in [&mut a, &mut b] {
            let c = &mut s.client;
            assert_eq!(publish(c, preq(id, "lab-b")).await, Err(Code::Unavailable));
            assert_eq!(publish(c, preq(id, "lab-a")).await, Err(Code::Unavailable));
            assert_eq!(delete(c, id).await, Err(Code::Unavailable));
            let read = c.get_capacity(GetCapacityRequest::default()).await;
            assert_eq!(read.expect_err("poisoned read").code(), Code::Unavailable);
        }
        assert_eq!(
            runtime.claim(id).expect_err("poisoned").code(),
            Code::Unavailable
        );
        assert_eq!(
            runtime
                .simulate_release(&claim)
                .expect_err("poisoned")
                .code(),
            Code::Unavailable
        );
        assert_eq!(bytes(), committed.as_bytes());
    })
    .await
    .expect("full phase within bound");
    a.shutdown().await;
    b.shutdown().await;
    drop(runtime);

    // Reopen: original committed claim, no next generation, no rival.
    let runtime = FakeRuntime::reopen_journal(open_rw(&path)).expect("reopen");
    let mut s = Server::start(&dir, "full-c.sock", runtime.clone()).await;
    let mut r = Server::start(&dir, "full-d.sock", runtime.clone()).await;
    tokio::time::timeout(BOUND, async {
        let claim = evidence(id, "lab-a", next);
        assert_eq!(runtime.claim(id).expect("claim"), Some(claim.clone()));
        let c = &mut s.client;
        assert_eq!(free(c).await, 0, "capacity stays zero across reopen");
        let v = create(c, req(&name))
            .await
            .expect("compatible create retry");
        assert_eq!(v.volume_id, id);
        assert_eq!(create(c, req("pvc-z")).await, Err(Code::ResourceExhausted));
        assert_eq!(bytes(), committed.as_bytes());
        assert_eq!(publish(c, preq(id, "lab-a")).await, Ok(()));
        let o = &mut r.client;
        assert_eq!(
            publish(o, preq(id, "lab-b")).await,
            Err(Code::FailedPrecondition)
        );
        assert_eq!(delete(o, id).await, Err(Code::FailedPrecondition));
        for node in ["lab-a", ""] {
            assert_eq!(
                unpublish(o, ureq(id, node)).await,
                Err(Code::FailedPrecondition),
                "{node}"
            );
        }
        assert_eq!(
            runtime
                .simulate_release(&evidence(id, "lab-a", g))
                .expect_err("stale generation")
                .code(),
            Code::FailedPrecondition
        );
        assert_eq!(free(o).await, 0);
        assert_eq!(runtime.claim(id).expect("claim"), Some(claim));
        assert_eq!(bytes(), committed.as_bytes());
    })
    .await
    .expect("reopen phase within bound");
    s.shutdown().await;
    r.shutdown().await;
    drop(runtime);
    assert_eq!(bytes(), committed.as_bytes(), "journal unchanged");
}
