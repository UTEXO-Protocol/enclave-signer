//! Internal readiness endpoint: `GET /health`, with `GET /live` for liveness
//! and the gRPC `Health` answer. `docs/operations.md` shows how a deploy uses it.
//!
//! This is an operations probe, not part of the signing API. It binds to
//! loopback by default, on a port separate from gRPC. Do not expose it
//! off-host.
//!
//! Every failure returns `503`. To a waiting poller, "not ready" and
//! "cannot tell" are the same answer.

use std::net::SocketAddr;
use std::time::Duration;

use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::get;
use axum::{Json, Router};
use serde_json::json;
use tokio::sync::watch;

use crate::enclave_proto::{enclave_request, enclave_response, EnclaveRequest, HealthResponse};
use crate::grpc_proto;
use crate::grpc_server::ParentAdapterService;
use crate::header_sync::SyncStatus;

/// Time to wait before the answer is "cannot tell". It is shorter than the
/// enclave request timeout, so a probe answers within its poll interval.
///
/// It limits the answer, not the enclave work: the request runs on a blocking
/// thread that cannot be cancelled.
const PROBE_TIMEOUT: Duration = Duration::from_secs(5);

/// Build the router. Public so tests can serve the real HTTP path on an
/// ephemeral port.
pub fn router(service: ParentAdapterService, sync: watch::Receiver<SyncStatus>) -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/live", get(live))
        .with_state((service, sync))
}

/// Bind the readiness port. Separate from [`serve`] so a bad `HEALTH_PORT`
/// fails at boot, not as a deploy poll timeout.
pub async fn bind(addr: SocketAddr) -> std::io::Result<tokio::net::TcpListener> {
    tokio::net::TcpListener::bind(addr).await.map_err(|e| {
        std::io::Error::new(
            e.kind(),
            format!("cannot bind health endpoint on {addr} (check HEALTH_HOST/HEALTH_PORT): {e}"),
        )
    })
}

/// Serve the readiness endpoint on an already-bound listener.
pub async fn serve(
    listener: tokio::net::TcpListener,
    service: ParentAdapterService,
    sync: watch::Receiver<SyncStatus>,
) -> std::io::Result<()> {
    tracing::info!(addr = ?listener.local_addr(), "starting health server");
    axum::serve(listener, router(service, sync)).await
}

/// Liveness: the parent process serves. It does not ask the enclave.
async fn live() -> StatusCode {
    StatusCode::OK
}

async fn health(
    State((service, sync)): State<(ParentAdapterService, watch::Receiver<SyncStatus>)>,
) -> (StatusCode, Json<serde_json::Value>) {
    let probed = probe(&service).await;
    let header_sync = sync.borrow().clone();
    match probed {
        Ok(h) => {
            let code = if h.ready {
                StatusCode::OK
            } else {
                StatusCode::SERVICE_UNAVAILABLE
            };
            (
                code,
                Json(json!({
                    "ready": h.ready,
                    "endpoints_set": h.endpoints_set,
                    "key_loaded": h.key_loaded,
                    "spv_synced": h.spv_synced,
                    "phase": h.phase,
                    "spv_tip_height": h.spv_tip_height,
                    "spv_tip_time": h.spv_tip_time,
                    "spv_tip_age_secs": h.spv_tip_age_secs,
                    "spv_max_tip_age_secs": h.spv_max_tip_age_secs,
                    "header_sync": header_sync,
                })),
            )
        }
        Err(e) => {
            tracing::warn!(error = %e, "health probe failed");
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({ "ready": false, "error": e, "header_sync": header_sync })),
            )
        }
    }
}

/// Ask the enclave for health. On failure, return a readable reason.
pub(crate) async fn probe(service: &ParentAdapterService) -> Result<HealthResponse, String> {
    let req = EnclaveRequest {
        request: Some(enclave_request::Request::Health(Default::default())),
    };

    let resp = tokio::time::timeout(PROBE_TIMEOUT, service.send_to_enclave(req))
        .await
        .map_err(|_| format!("enclave did not answer within {:?}", PROBE_TIMEOUT))?
        .map_err(|s| format!("enclave request failed: {}", s.message()))?;

    match resp.response {
        Some(enclave_response::Response::Health(h)) => Ok(h),
        Some(enclave_response::Response::Error(e)) => {
            Err(format!("enclave error (code {}): {}", e.code, e.message))
        }
        // An enclave without Health drops the unknown oneof and sends no
        // variant. Report it as not ready.
        other => Err(format!("unexpected enclave response variant: {other:?}")),
    }
}

/// The answer of the gRPC `Health`: the same probe as `GET /health`, with the
/// reason when the parent is not ready.
pub(crate) async fn report(
    service: &ParentAdapterService,
    sync: &SyncStatus,
) -> grpc_proto::HealthResponse {
    let header_sync = sync_state_name(sync);
    match probe(service).await {
        Ok(h) => grpc_proto::HealthResponse {
            ready: h.ready,
            reason: if h.ready {
                String::new()
            } else {
                not_ready_reason(&h)
            },
            endpoints_set: h.endpoints_set,
            key_loaded: h.key_loaded,
            spv_synced: h.spv_synced,
            phase: h.phase,
            spv_tip_age_secs: h.spv_tip_age_secs,
            spv_max_tip_age_secs: h.spv_max_tip_age_secs,
            header_sync,
        },
        Err(reason) => grpc_proto::HealthResponse {
            ready: false,
            reason,
            header_sync,
            ..Default::default()
        },
    }
}

/// The header sync state as `/health` names it.
fn sync_state_name(sync: &SyncStatus) -> String {
    match serde_json::to_value(sync.state) {
        Ok(serde_json::Value::String(name)) => name,
        _ => String::new(),
    }
}

/// What the enclave's own answer says is missing.
fn not_ready_reason(h: &HealthResponse) -> String {
    let mut missing = Vec::new();
    if !h.endpoints_set {
        missing.push("endpoints not set".to_string());
    }
    if !h.key_loaded {
        missing.push(format!("key not loaded (phase {})", h.phase));
    }
    if !h.spv_synced {
        missing.push(format!(
            "SPV header chain not ready (tip age {} s, max {} s)",
            h.spv_tip_age_secs, h.spv_max_tip_age_secs
        ));
    }
    if missing.is_empty() {
        return "enclave reports not ready".to_string();
    }
    format!("enclave not ready: {}", missing.join("; "))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn health(endpoints_set: bool, key_loaded: bool, spv_synced: bool) -> HealthResponse {
        HealthResponse {
            ready: false,
            endpoints_set,
            key_loaded,
            spv_synced,
            phase: "initial".into(),
            spv_tip_age_secs: 9000,
            spv_max_tip_age_secs: 7200,
            ..Default::default()
        }
    }

    #[test]
    fn not_ready_reason_names_every_missing_part() {
        assert_eq!(
            not_ready_reason(&health(false, false, false)),
            "enclave not ready: endpoints not set; key not loaded (phase initial); \
             SPV header chain not ready (tip age 9000 s, max 7200 s)"
        );
        assert_eq!(
            not_ready_reason(&health(true, true, false)),
            "enclave not ready: SPV header chain not ready (tip age 9000 s, max 7200 s)"
        );
    }

    #[test]
    fn not_ready_reason_with_nothing_missing_still_says_not_ready() {
        assert_eq!(
            not_ready_reason(&health(true, true, true)),
            "enclave reports not ready"
        );
    }
}
