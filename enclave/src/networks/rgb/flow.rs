//! Mint/burn flow rules. The bridge owns the mint right of the contract. A
//! deposit mints with a BFA `mint`. A withdrawal destroys units with a BFA
//! `burn`.
//!
//! The checks here authorize value to move. Shared code that is not
//! flow-specific: consignment parsing ([`super::validation`]), SPV anchoring,
//! and the PSBT mechanics in [`super::psbt_validation`].

use rgb_lib::TypeOfTransition;

use crate::error::{EnclaveError, Result};
#[cfg(rgb_to_evm)]
use crate::networks::rgb::validation::TransitionSummary;

/// Flow name for rejection messages. It lets an operator tell "wrong shape"
/// from "wrong enclave".
pub const FLOW_NAME: &str = "mint/burn";

/// Returns true if a deposit PSBT can finalize this transition type.
///
/// The signing shape of this flow is the mint shape, and in BFA only a `mint`
/// creates units.
pub fn is_signing_transition(ty: TypeOfTransition) -> bool {
    ty == TypeOfTransition::Mint
}

/// The minted units equal the net deposit (M5).
///
/// This is exact equality, not a lower bound. A mint has no
/// prior allocation to return as change, so the credit must cover every
/// minted unit. A surplus is an over-mint: supply with no deposit.
#[cfg(evm_to_rgb)]
pub(crate) fn assert_group_amount(
    minted: u64,
    source_amount: u64,
    source_commission: u64,
) -> Result<()> {
    let net_credited = source_amount.saturating_sub(source_commission);
    if minted != net_credited {
        return Err(EnclaveError::CrossCheck(format!(
            "mint-RGB amount mismatch: the mint issues {minted} != net credited (source_amount \
             {source_amount} - source_commission {source_commission} = {net_credited})"
        )));
    }
    Ok(())
}

/// Returns the asset amount that a withdrawal (`fundsOut`) consignment
/// destroys, after a check of the transition type.
///
/// The amount is the burn's `burnedAsset` global. A burn has no outputs: its
/// change is in a split transfer of the same bundle. A burn without the global
/// destroys no asset units, so it cannot back a release.
#[cfg(rgb_to_evm)]
pub(crate) fn funds_out_source_amount(last: &TransitionSummary) -> Result<u64> {
    if last.transition_type != TypeOfTransition::Burn {
        return Err(EnclaveError::CrossCheck(format!(
            "fundsOut requires a burn transition (the settling transition is a {:?}) - this \
             enclave is \
             built for the {FLOW_NAME} flow",
            last.transition_type
        )));
    }
    last.burned_asset_amount.ok_or_else(|| {
        EnclaveError::CrossCheck(
            "burn transition carries no burnedAsset global - it destroys no asset units".into(),
        )
    })
}

/// Binds the EVM release amount to the amount that the consignment proves.
///
/// This is exact equality. `fundsOut.amount` is gross: the contract takes the
/// commission on-chain. A release below the burn strands units. A release
/// above it is unbacked.
#[cfg(rgb_to_evm)]
pub(crate) fn assert_funds_out_amount(source_amount: u64, calldata_amount: u64) -> Result<()> {
    if source_amount != calldata_amount {
        return Err(EnclaveError::CrossCheck(format!(
            "fundsOut amount mismatch: consignment proves {source_amount} asset units were \
             burned, calldata amount is {calldata_amount} - the {FLOW_NAME} flow requires \
             exact equality"
        )));
    }
    Ok(())
}
