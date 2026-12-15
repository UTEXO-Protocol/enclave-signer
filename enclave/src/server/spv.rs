//! SPV header-sync requests: `SubmitHeaders` and `GetLastSavedBlock`.
//!
//! `server/mod.rs` gates this module on `rgb-validation`.

use std::time::UNIX_EPOCH;

use super::context::ServerContext;
use crate::error::{EnclaveError, Result};
use crate::proto::enclave_response::Response;
use crate::proto::*;

// A poisoned mutex is recovered, not left to block the enclave.
// All chain mutations are atomic, so the chain stays consistent.
pub(super) fn handle_submit_headers(
    ctx: &ServerContext,
    req: SubmitHeadersRequest,
) -> Result<EnclaveResponse> {
    // Total rate limit across calls. `submit_headers` has the per-call cap.
    let now = ctx.submit_rate_limiter.admit(req.headers.len() as u64)?;
    let now_unix = now
        .duration_since(UNIX_EPOCH)
        .map_err(|e| EnclaveError::Internal(format!("system clock is before UNIX_EPOCH: {e}")))?
        .as_secs();

    // The validator child decodes the batch first, so a panic in the decoder
    // ends the child and not the enclave. The shape check keeps the batch it
    // gets within the memory model. It runs before the chain lock: other
    // requests read the chain meanwhile.
    crate::networks::rgb::spv::chain::check_batch_shape(&req.headers)?;
    if !req.headers.is_empty() {
        crate::networks::rgb::validation::decode_first(
            crate::networks::rgb::validation::DecodeInput::Headers(&req.headers),
        )?;
    }

    let mut chain = ctx
        .header_chain
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());

    let outcome = chain.submit_headers(req.start_height, &req.headers, now_unix)?;

    tracing::info!(
        last_block_height = outcome.last_block_height,
        headers_accepted = outcome.headers_accepted,
        reorg_depth = outcome.reorg_depth,
        "SubmitHeaders outcome"
    );

    Ok(EnclaveResponse {
        response: Some(Response::SubmitHeaders(SubmitHeadersResponse {
            last_block_height: outcome.last_block_height,
            last_block_hash: outcome.last_block_hash.to_vec(),
            headers_accepted: outcome.headers_accepted,
        })),
    })
}

#[cfg(test)]
mod tests;

pub(super) fn handle_get_last_saved_block(
    ctx: &ServerContext,
    _req: GetLastSavedBlockRequest,
) -> Result<EnclaveResponse> {
    let chain = ctx
        .header_chain
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());

    let height = chain.tip_height();
    let hash = chain.tip_hash();

    tracing::debug!(
        block_height = height,
        block_hash = %hex::encode(hash),
        "GetLastSavedBlock"
    );

    Ok(EnclaveResponse {
        response: Some(Response::GetLastSavedBlock(GetLastSavedBlockResponse {
            block_height: height,
            block_hash: hash.to_vec(),
        })),
    })
}
