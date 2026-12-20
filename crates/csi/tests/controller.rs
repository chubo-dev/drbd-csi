//! Fake Controller RPCs over a real Unix socket with generated clients.
#![cfg(unix)]

use std::collections::HashMap;
use std::path::PathBuf;
use std::time::Duration;

use drbd_csi_rpc::fixture::{FakeRuntime, VOLUME_BYTES, serve_fake_controller};
use drbd_csi_rpc::v1::{
    CapacityRange, ControllerGetCapabilitiesRequest, ControllerPublishVolumeRequest,
    CreateVolumeRequest, DeleteVolumeRequest, GetCapacityRequest, GetPluginCapabilitiesRequest,
    GetPluginInfoRequest, ProbeRequest, Topology, TopologyRequirement,
    ValidateVolumeCapabilitiesRequest, ValidateVolumeCapabilitiesResponse, Volume,
    VolumeCapability,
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
    async fn start(dir: &tempfile::TempDir, sock: &str, runtime: FakeRuntime) -> Self {
        let path: PathBuf = dir.path().join(sock);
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
async fn capabilities_advertise_only_create_delete_and_capacity() {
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
                RpcType::GetCapacity as i32
            ]
        );
        let err = s
            .client
            .controller_publish_volume(ControllerPublishVolumeRequest::default())
            .await
            .expect_err("publish unsupported");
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
