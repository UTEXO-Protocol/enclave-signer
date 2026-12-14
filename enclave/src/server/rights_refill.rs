//! `SignRightsRefill`: the mint wallet sends one of its mint rights to its own
//! outputs, from [`psbt_validation::MIN_REFILL_RIGHTS`] to
//! [`psbt_validation::MAX_REFILL_RIGHTS`] of them. No source and no deposit
//! back it, so the rule is shape only: the rights and every sat stay ours, and
//! no units move.
//!
//! Cheapest first, since the listener gRPC has no auth: a PSBT-only gate and
//! the rate limit, then the committed transition, then key ownership of each
//! new right. No network. rgb-lib's inspection of the fascia runs in a
//! validator child, which the enclave ends before the request deadline.

use super::context::ServerContext;
use super::signers::sign_colored_psbt;
use crate::error::Result;
use crate::networks::rgb::psbt_validation;
use crate::proto::{EnclaveResponse, SignRightsRefillRequest};

/// Signs a refill PSBT that passes every rule, or refuses.
pub(super) fn handle_sign_rights_refill(
    ctx: &ServerContext,
    req: SignRightsRefillRequest,
    deadline: std::time::Instant,
) -> Result<EnclaveResponse> {
    let psbt = psbt_validation::parse_psbt_shape(&req.psbt_bytes)?;
    ctx.state
        .with_keys(|keys| psbt_validation::refill_gate(&psbt, keys))?;
    // RR15 counts only requests past the gate, so junk cannot use it up.
    ctx.state.refill_rate.admit()?;
    let own_colored_vout = |psbt: &bitcoin::psbt::Psbt, vout: u32| {
        ctx.state
            .with_keys(|keys| {
                Ok(crate::networks::rgb::btc_ownership::output_is_self_derived(
                    psbt,
                    vout as usize,
                    keys,
                    Some(crate::keys::AccountType::Colored),
                ))
            })
            .unwrap_or(false)
    };
    let inspect =
        crate::networks::rgb::psbt_commit::in_child(ctx.launch()?.rgb_validator.as_ref(), deadline);
    let rights = crate::networks::rgb::validate_rights_refill(
        &req,
        &psbt,
        &ctx.bridge_config,
        &own_colored_vout,
        &inspect,
    )?;
    ctx.state
        .with_keys(|keys| psbt_validation::assert_refill_rights_owned(&psbt, &rights, keys))?;
    tracing::info!(
        rights = rights.len(),
        txid = %psbt.unsigned_tx.compute_txid(),
        "rights refill validated"
    );
    // The signer parses the bytes again. Only one parsed copy is alive at a
    // time (`memory.rs`).
    drop(psbt);
    sign_colored_psbt(ctx, &req.psbt_bytes)
}

#[cfg(test)]
mod tests;
