//! Strictly fake CSI Controller conformance fixture.
//!
//! Nothing here touches devices, DRBD, LVM or persistent storage. The ledger
//! lives only in a shared in-memory [`FakeRuntime`]; cloning the runtime and
//! serving it again models a controller restart over the same backend. This
//! service is not registered by any production entry point. The test
//! client supplies the assumed topology support. This Controller-only
//! harness omits Identity and ValidateVolumeCapabilities and cannot
//! serve as a CSI plugin. IDs are unique only within this runtime.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};

use tonic::{Request, Response, Status};

use crate::MAX_MESSAGE_BYTES;
use crate::v1;
use crate::v1::controller_server::Controller;
use crate::v1::controller_service_capability::{self as csc, rpc::Type as RpcType};
use crate::v1::volume_capability::{AccessType, access_mode::Mode};

/// Topology key of the single fixed segment.
pub const TOPOLOGY_KEY: &str = "drbd.csi.chubo.dev/zone";
/// Topology value of the single fixed segment.
pub const TOPOLOGY_ZONE: &str = "lab";
/// Fixed size of every fixture volume in bytes (128 MiB).
pub const VOLUME_BYTES: i64 = 128 * 1024 * 1024;
/// Number of volume slots in the fake pool.
pub const SLOTS: usize = 2;
/// Maximum accepted volume name length in bytes.
pub const MAX_NAME_BYTES: usize = 128;

#[derive(Debug, Default)]
struct Ledger {
    /// Volumes keyed by CO-supplied name.
    by_name: BTreeMap<String, v1::Volume>,
    /// Volume ID to name.
    by_id: HashMap<String, String>,
    /// Last issued ID sequence number; never reused.
    last_id: u64,
}

/// Cloneable in-memory fake runtime. Clones share one ledger.
#[derive(Debug, Default, Clone)]
pub struct FakeRuntime {
    ledger: Arc<Mutex<Ledger>>,
}

impl FakeRuntime {
    fn with_ledger<T>(&self, f: impl FnOnce(&mut Ledger) -> T) -> Result<T, Status> {
        // Fail closed on poisoning; never held across an await.
        let mut guard = self
            .ledger
            .lock()
            .map_err(|_| Status::internal("fixture state unavailable"))?;
        Ok(f(&mut guard))
    }
}

fn lab_topology() -> v1::Topology {
    v1::Topology {
        segments: HashMap::from([(TOPOLOGY_KEY.to_owned(), TOPOLOGY_ZONE.to_owned())]),
    }
}

fn is_lab(t: &v1::Topology) -> bool {
    t.segments.len() == 1 && t.segments.get(TOPOLOGY_KEY).map(String::as_str) == Some(TOPOLOGY_ZONE)
}

fn valid_name(name: &str) -> bool {
    (1..=MAX_NAME_BYTES).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn valid_topology(t: &v1::Topology) -> bool {
    !t.segments.is_empty()
        && t.segments
            .iter()
            .all(|(k, v)| !k.is_empty() && !v.is_empty())
}

/// Whether one capability is well formed; `Ok(true)` if it is the supported
/// profile (block, SINGLE_NODE_WRITER).
fn capability_supported(cap: &v1::VolumeCapability) -> Result<bool, Status> {
    let (Some(access), Some(mode)) = (&cap.access_type, &cap.access_mode) else {
        return Err(Status::invalid_argument(
            "volume capability needs access type and mode",
        ));
    };
    let mode = Mode::try_from(mode.mode).unwrap_or(Mode::Unknown);
    if mode == Mode::Unknown {
        return Err(Status::invalid_argument("unknown access mode"));
    }
    Ok(matches!(access, AccessType::Block(_)) && mode == Mode::SingleNodeWriter)
}

/// Outcome of stateless validation of a well-formed create request.
struct Checked {
    supported: bool,
    fits_size: bool,
    placeable: bool,
}

fn check_create(req: &v1::CreateVolumeRequest) -> Result<Checked, Status> {
    if !valid_name(&req.name) {
        return Err(Status::invalid_argument(
            "name must be 1..128 ASCII alphanumeric, '-', '_' or '.'",
        ));
    }
    if !req.parameters.is_empty() {
        return Err(Status::invalid_argument("parameters are not supported"));
    }
    if !req.secrets.is_empty() {
        return Err(Status::invalid_argument("secrets are not supported"));
    }
    if req.volume_content_source.is_some() {
        return Err(Status::invalid_argument("content source is not supported"));
    }
    if !req.mutable_parameters.is_empty() {
        return Err(Status::invalid_argument(
            "mutable parameters are not supported",
        ));
    }
    if req.volume_capabilities.len() != 1 {
        return Err(Status::invalid_argument(
            "exactly one volume capability is supported",
        ));
    }
    let supported = capability_supported(&req.volume_capabilities[0])?;

    let fits_size = match &req.capacity_range {
        None => true,
        Some(r) => {
            if r.required_bytes < 0 || r.limit_bytes < 0 {
                return Err(Status::invalid_argument("negative capacity range"));
            }
            if r.required_bytes == 0 && r.limit_bytes == 0 {
                return Err(Status::invalid_argument("empty capacity range"));
            }
            if r.limit_bytes != 0 && r.required_bytes > r.limit_bytes {
                return Err(Status::invalid_argument("inverted capacity range"));
            }
            r.required_bytes <= VOLUME_BYTES
                && (r.limit_bytes == 0 || r.limit_bytes >= VOLUME_BYTES)
        }
    };

    let placeable = match &req.accessibility_requirements {
        None => true,
        Some(t) => {
            if t.requisite.is_empty() && t.preferred.is_empty() {
                return Err(Status::invalid_argument(
                    "topology requirement needs requisite or preferred",
                ));
            }
            if !t.requisite.iter().chain(&t.preferred).all(valid_topology) {
                return Err(Status::invalid_argument("invalid topology segments"));
            }
            if !t.requisite.is_empty() && !t.preferred.iter().all(|p| t.requisite.contains(p)) {
                return Err(Status::invalid_argument(
                    "preferred topology must be within requisite",
                ));
            }
            // Preferred is only a hint; requisite must include the lab zone.
            t.requisite.is_empty() || t.requisite.iter().any(is_lab)
        }
    };

    Ok(Checked {
        supported,
        fits_size,
        placeable,
    })
}

#[derive(Debug, Clone)]
struct FakeController {
    runtime: FakeRuntime,
}

fn unimplemented<T>() -> Result<Response<T>, Status> {
    Err(Status::unimplemented(
        "not supported by the fake controller",
    ))
}

#[tonic::async_trait]
impl Controller for FakeController {
    async fn create_volume(
        &self,
        request: Request<v1::CreateVolumeRequest>,
    ) -> Result<Response<v1::CreateVolumeResponse>, Status> {
        let req = request.into_inner();
        let checked = check_create(&req)?;
        let name = req.name;
        let volume = self.runtime.with_ledger(|ledger| {
            if let Some(existing) = ledger.by_name.get(&name) {
                return if checked.supported && checked.fits_size && checked.placeable {
                    Ok(existing.clone())
                } else {
                    Err(Status::already_exists(
                        "volume name exists with incompatible request",
                    ))
                };
            }
            if !checked.supported {
                return Err(Status::invalid_argument(
                    "only block SINGLE_NODE_WRITER is supported",
                ));
            }
            if !checked.fits_size {
                return Err(Status::out_of_range("fixture volumes are fixed size"));
            }
            if !checked.placeable {
                return Err(Status::resource_exhausted(
                    "requisite topology unsatisfiable",
                ));
            }
            if ledger.by_name.len() >= SLOTS {
                return Err(Status::resource_exhausted("no free slots"));
            }
            let seq = ledger
                .last_id
                .checked_add(1)
                .ok_or_else(|| Status::resource_exhausted("volume ids exhausted"))?;
            ledger.last_id = seq;
            let volume = v1::Volume {
                capacity_bytes: VOLUME_BYTES,
                volume_id: format!("fake-{seq:016x}"),
                volume_context: HashMap::new(),
                content_source: None,
                accessible_topology: vec![lab_topology()],
            };
            ledger.by_id.insert(volume.volume_id.clone(), name.clone());
            ledger.by_name.insert(name, volume.clone());
            Ok(volume)
        })??;
        Ok(Response::new(v1::CreateVolumeResponse {
            volume: Some(volume),
        }))
    }

    async fn delete_volume(
        &self,
        request: Request<v1::DeleteVolumeRequest>,
    ) -> Result<Response<v1::DeleteVolumeResponse>, Status> {
        let req = request.into_inner();
        if !req.secrets.is_empty() {
            return Err(Status::invalid_argument("secrets are not supported"));
        }
        let id = req.volume_id;
        if id.is_empty() {
            return Err(Status::invalid_argument("volume_id is required"));
        }
        self.runtime.with_ledger(|ledger| {
            if let Some(name) = ledger.by_id.remove(&id) {
                ledger.by_name.remove(&name);
            }
        })?;
        Ok(Response::new(v1::DeleteVolumeResponse {}))
    }

    async fn get_capacity(
        &self,
        request: Request<v1::GetCapacityRequest>,
    ) -> Result<Response<v1::GetCapacityResponse>, Status> {
        let req = request.into_inner();
        if !req.parameters.is_empty() {
            return Err(Status::invalid_argument("parameters are not supported"));
        }
        let mut supported = req.volume_capabilities.len() <= 1;
        for cap in &req.volume_capabilities {
            supported &= capability_supported(cap)?;
        }
        if let Some(t) = &req.accessible_topology {
            if !valid_topology(t) {
                return Err(Status::invalid_argument("invalid topology segments"));
            }
            supported &= is_lab(t);
        }
        let free = self
            .runtime
            .with_ledger(|ledger| SLOTS.saturating_sub(ledger.by_name.len()))?;
        let available = if supported {
            i64::try_from(free)
                .ok()
                .and_then(|n| n.checked_mul(VOLUME_BYTES))
                .ok_or_else(|| Status::internal("capacity overflow"))?
        } else {
            0
        };
        Ok(Response::new(v1::GetCapacityResponse {
            available_capacity: available,
            maximum_volume_size: supported.then_some(VOLUME_BYTES),
            minimum_volume_size: supported.then_some(VOLUME_BYTES),
        }))
    }

    async fn controller_get_capabilities(
        &self,
        _: Request<v1::ControllerGetCapabilitiesRequest>,
    ) -> Result<Response<v1::ControllerGetCapabilitiesResponse>, Status> {
        let rpc = |t: RpcType| v1::ControllerServiceCapability {
            r#type: Some(csc::Type::Rpc(csc::Rpc { r#type: t as i32 })),
        };
        Ok(Response::new(v1::ControllerGetCapabilitiesResponse {
            capabilities: vec![rpc(RpcType::CreateDeleteVolume), rpc(RpcType::GetCapacity)],
        }))
    }

    async fn controller_publish_volume(
        &self,
        _: Request<v1::ControllerPublishVolumeRequest>,
    ) -> Result<Response<v1::ControllerPublishVolumeResponse>, Status> {
        unimplemented()
    }

    async fn controller_unpublish_volume(
        &self,
        _: Request<v1::ControllerUnpublishVolumeRequest>,
    ) -> Result<Response<v1::ControllerUnpublishVolumeResponse>, Status> {
        unimplemented()
    }

    async fn validate_volume_capabilities(
        &self,
        _: Request<v1::ValidateVolumeCapabilitiesRequest>,
    ) -> Result<Response<v1::ValidateVolumeCapabilitiesResponse>, Status> {
        unimplemented()
    }

    async fn list_volumes(
        &self,
        _: Request<v1::ListVolumesRequest>,
    ) -> Result<Response<v1::ListVolumesResponse>, Status> {
        unimplemented()
    }

    async fn create_snapshot(
        &self,
        _: Request<v1::CreateSnapshotRequest>,
    ) -> Result<Response<v1::CreateSnapshotResponse>, Status> {
        unimplemented()
    }

    async fn delete_snapshot(
        &self,
        _: Request<v1::DeleteSnapshotRequest>,
    ) -> Result<Response<v1::DeleteSnapshotResponse>, Status> {
        unimplemented()
    }

    async fn list_snapshots(
        &self,
        _: Request<v1::ListSnapshotsRequest>,
    ) -> Result<Response<v1::ListSnapshotsResponse>, Status> {
        unimplemented()
    }

    async fn controller_expand_volume(
        &self,
        _: Request<v1::ControllerExpandVolumeRequest>,
    ) -> Result<Response<v1::ControllerExpandVolumeResponse>, Status> {
        unimplemented()
    }

    async fn controller_get_volume(
        &self,
        _: Request<v1::ControllerGetVolumeRequest>,
    ) -> Result<Response<v1::ControllerGetVolumeResponse>, Status> {
        unimplemented()
    }

    async fn controller_modify_volume(
        &self,
        _: Request<v1::ControllerModifyVolumeRequest>,
    ) -> Result<Response<v1::ControllerModifyVolumeResponse>, Status> {
        unimplemented()
    }
}

/// Serves only the fake CSI Controller service over `runtime` on a prebound
/// Unix listener until `shutdown` completes, then drains gracefully.
#[cfg(unix)]
pub async fn serve_fake_controller<F>(
    listener: tokio::net::UnixListener,
    runtime: FakeRuntime,
    shutdown: F,
) -> Result<(), tonic::transport::Error>
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    let controller = v1::controller_server::ControllerServer::new(FakeController { runtime })
        .max_decoding_message_size(MAX_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_MESSAGE_BYTES);
    tonic::transport::Server::builder()
        .add_service(controller)
        .serve_with_incoming_shutdown(
            tokio_stream::wrappers::UnixListenerStream::new(listener),
            shutdown,
        )
        .await
}
