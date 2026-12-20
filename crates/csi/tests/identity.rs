//! Identity RPCs over a real Unix socket with generated clients.
#![cfg(unix)]

use std::time::Duration;

use drbd_csi_rpc::v1::{
    ControllerGetCapabilitiesRequest, GetPluginCapabilitiesRequest, GetPluginInfoRequest,
    ProbeRequest, controller_client::ControllerClient, identity_client::IdentityClient,
};
use hyper_util::rt::TokioIo;
use tokio::net::{UnixListener, UnixStream};
use tonic::{Code, transport::Endpoint};

const BOUND: Duration = Duration::from_secs(10);

#[tokio::test(flavor = "current_thread")]
async fn identity_is_explicitly_unready_and_claims_nothing() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("csi.sock");
    let listener = UnixListener::bind(&path).expect("bind");
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(drbd_csi_rpc::serve_identity(listener, async {
        let _ = stopped.await;
    }));

    tokio::time::timeout(BOUND, async {
        let channel =
            Endpoint::try_from("http://[::]:50051")
                .expect("endpoint")
                .connect_with_connector(tower::service_fn(move |_| {
                    let path = path.clone();
                    async move {
                        Ok::<_, std::io::Error>(TokioIo::new(UnixStream::connect(path).await?))
                    }
                }))
                .await
                .expect("connect");
        let mut identity = IdentityClient::new(channel.clone());

        let info = identity
            .get_plugin_info(GetPluginInfoRequest {})
            .await
            .expect("info")
            .into_inner();
        assert_eq!(info.name, "drbd.csi.chubo.dev");
        assert_eq!(info.vendor_version, env!("CARGO_PKG_VERSION"));
        assert!(info.manifest.is_empty());

        let caps = identity
            .get_plugin_capabilities(GetPluginCapabilitiesRequest {})
            .await
            .expect("caps")
            .into_inner();
        assert!(caps.capabilities.is_empty());

        for _ in 0..2 {
            let probe = identity
                .probe(ProbeRequest {})
                .await
                .expect("probe")
                .into_inner();
            assert_eq!(probe.ready, Some(false));
        }

        let err = ControllerClient::new(channel)
            .controller_get_capabilities(ControllerGetCapabilitiesRequest {})
            .await
            .expect_err("controller must be unregistered");
        assert_eq!(err.code(), Code::Unimplemented);
        drop(identity);
    })
    .await
    .expect("rpcs within bound");

    stop.send(()).expect("server alive");
    tokio::time::timeout(BOUND, server)
        .await
        .expect("graceful shutdown within bound")
        .expect("join")
        .expect("serve");
}
