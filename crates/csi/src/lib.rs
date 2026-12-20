//! CSI v1.11.0 gRPC bindings and an explicitly unready Identity service.
//!
//! No controller or node service is registered and no capability is
//! advertised. Callers supply an already bound Unix listener.

/// Generated CSI v1 messages, clients and servers.
#[allow(missing_docs, clippy::all)]
pub mod v1 {
    tonic::include_proto!("csi.v1");
}

/// Strictly fake Controller conformance fixture; never production.
pub mod fixture;

/// CSI plugin name reported by `GetPluginInfo`.
pub const PLUGIN_NAME: &str = "drbd.csi.chubo.dev";

/// Maximum encoded or decoded RPC message size in bytes.
pub const MAX_MESSAGE_BYTES: usize = 64 * 1024;

use tonic::{Request, Response, Status};
use v1::identity_server::Identity;

#[derive(Debug, Default, Clone, Copy)]
struct UnreadyIdentity;

#[tonic::async_trait]
impl Identity for UnreadyIdentity {
    async fn get_plugin_info(
        &self,
        _: Request<v1::GetPluginInfoRequest>,
    ) -> Result<Response<v1::GetPluginInfoResponse>, Status> {
        Ok(Response::new(v1::GetPluginInfoResponse {
            name: PLUGIN_NAME.to_owned(),
            vendor_version: env!("CARGO_PKG_VERSION").to_owned(),
            manifest: Default::default(),
        }))
    }

    async fn get_plugin_capabilities(
        &self,
        _: Request<v1::GetPluginCapabilitiesRequest>,
    ) -> Result<Response<v1::GetPluginCapabilitiesResponse>, Status> {
        Ok(Response::new(v1::GetPluginCapabilitiesResponse {
            capabilities: Vec::new(),
        }))
    }

    async fn probe(
        &self,
        _: Request<v1::ProbeRequest>,
    ) -> Result<Response<v1::ProbeResponse>, Status> {
        // An absent `ready` means ready in CSI, so report false explicitly:
        // no runtime is initialized.
        Ok(Response::new(v1::ProbeResponse { ready: Some(false) }))
    }
}

/// Serves only the CSI Identity service on a prebound Unix listener until
/// `shutdown` completes, then drains gracefully.
#[cfg(unix)]
pub async fn serve_identity<F>(
    listener: tokio::net::UnixListener,
    shutdown: F,
) -> Result<(), tonic::transport::Error>
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    let identity = v1::identity_server::IdentityServer::new(UnreadyIdentity)
        .max_decoding_message_size(MAX_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_MESSAGE_BYTES);
    tonic::transport::Server::builder()
        .add_service(identity)
        .serve_with_incoming_shutdown(
            tokio_stream::wrappers::UnixListenerStream::new(listener),
            shutdown,
        )
        .await
}
