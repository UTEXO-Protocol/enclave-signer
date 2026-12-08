//! Reads rgb-lib's inspection of the consignment that validation accepted.
//!
//! rgb-lib's `validate_consignment_with_resolver` inspects the consignment it
//! validated and reports the inspection with the validation, so the file is
//! decoded once and the inspection is of the validated consignment. The
//! inspection is the only reading. It indexes every transition of the
//! consignment to resolve inputs from, and refuses a transition that two
//! bundles commit. For each bundle it is asked for it reverifies the witness
//! commitment,
//! resolves every transition input to the outpoint its witness spends, and
//! refuses an input it cannot resolve, a transition the bundle does not commit
//! under its own id, and any type the pinned BFA schema does not define. It
//! becomes the shapes in [`super::types`], failing closed on data that cannot
//! be read exactly. The summary keeps of each transition what a signing check
//! reads: its OpId, its type and the two burn globals. It keeps no output, so
//! the enclave reads no seal and no amount of an assignment.

use bitcoin::hashes::Hash;
use rgb_lib::no_wallet::{
    BundleFilter, ConsignmentInspection, RgbInspection, RgbTransitionInfo, TransitionGlobal,
};

use super::bfa::decode_opid;
use super::types::TransitionSummary;
use crate::error::{EnclaveError, Result};

/// The bundles the validation is asked to inspect: the terminal ones.
///
/// A terminal operation is one that nothing in the consignment builds on:
/// rgb-lib selects the bundles holding one, and skips the rest. A burn has no
/// assignments, so nothing can spend its state and it is always terminal, which
/// is what makes this filter sound for the burn path: the settling burn is
/// always read, wherever its bundle sits. The history behind it is what
/// validation covers, and reading it again would prove nothing. An ancestor is
/// not terminal, since the operation that spends its state is in the same
/// consignment.
///
/// An export may end in more than one terminal operation, so this can select
/// several bundles; `super::consensus::settling_summary` is what requires one
/// burn among them. The group of a terminal bundle holds every transition the
/// bundle discloses, terminal or not.
pub(super) const INSPECTED_BUNDLES: BundleFilter = BundleFilter::Terminals;

/// The flat transition summary of `inspection`: the transitions of the bundles
/// it holds, grouped by witness tx.
pub(super) fn transition_summary_of(
    inspection: &ConsignmentInspection,
) -> Result<Vec<(bitcoin::Txid, Vec<TransitionSummary>)>> {
    // One tx can commit many transitions, so the summary keeps them grouped
    // by witness tx.
    inspection.witnesses.iter().map(witness_summary).collect()
}

/// The summary of the bundles `filter` selects in the file at `path`, without
/// validation, for the tests that compare each bundle with their own reading
/// of the rgbstd types and of the bridge's parser. Production reads the
/// inspection of [`INSPECTED_BUNDLES`] that validation reports.
#[cfg(test)]
pub(super) fn summary_of_file(
    path: &str,
    filter: BundleFilter,
) -> Result<Vec<(bitcoin::Txid, Vec<TransitionSummary>)>> {
    let inspection =
        rgb_lib::no_wallet::inspect_consignment(path.to_string(), filter).map_err(|e| {
            EnclaveError::CrossCheck(format!("rgb-lib inspect_consignment failed: {e}"))
        })?;
    transition_summary_of(&inspection)
}

/// No rule here counts the transitions a bundle discloses against the ones it
/// commits. The export builds each bundle with `to_concealed_except` and
/// reveals only what the history needs, so a bundle that commits more than it
/// carries is the normal shape, at any point of a history and in the bundle of
/// the burn itself. Consensus refuses a consignment that conceals a transition
/// the burned units descend from, so what a bundle may conceal is a transition
/// no release pays for. The fascia of the mint signer is the other way round:
/// see [`super::super::psbt_commit`].
pub(super) fn witness_summary(
    witness: &RgbInspection,
) -> Result<(bitcoin::Txid, Vec<TransitionSummary>)> {
    let [operation] = witness.operations.as_slice() else {
        return Err(EnclaveError::CrossCheck(format!(
            "rgb-lib inspected {} operations in witness {}, expected one",
            witness.operations.len(),
            witness.txid
        )));
    };
    let summaries = operation
        .transitions
        .iter()
        .map(transition_summary)
        .collect::<Result<_>>()?;
    Ok((txid_from_display_hex(&witness.txid)?, summaries))
}

/// The OpId, the type and the burn globals of `t`. No signing check reads an
/// output of a consignment: the release amount of a burn is its `burnedAsset`,
/// and a burn has no assignments.
pub(super) fn transition_summary(t: &RgbTransitionInfo) -> Result<TransitionSummary> {
    let (burned_asset_amount, burn_reason) = burn_globals(t)?;
    Ok(TransitionSummary {
        op_id: decode_opid(&t.opid)?,
        transition_type: t.r#type,
        burned_asset_amount,
        burn_reason,
    })
}

/// The `burnedAsset` and `burnReason` of a transition that carries them. A
/// burn sets the EVM release amount with the first and its destination with
/// the second. The pinned BFA schema allows a burn at most one of each, and
/// consensus validated the file against it, so neither is counted here.
fn burn_globals(t: &RgbTransitionInfo) -> Result<(Option<u64>, Option<[u8; 32]>)> {
    let mut burned = None;
    let mut reason = None;
    for global in &t.globals {
        match global {
            TransitionGlobal::BurnedAsset(amount) => burned = Some(*amount),
            TransitionGlobal::BurnReason(hex) => {
                let bytes = hex::decode(hex)
                    .ok()
                    .and_then(|b| <[u8; 32]>::try_from(b).ok());
                reason = Some(bytes.ok_or_else(|| {
                    EnclaveError::CrossCheck(format!(
                        "transition {} carries a burnReason that is not 32 bytes of hex: {hex:?}",
                        t.opid
                    ))
                })?);
            }
            _ => {}
        }
    }
    Ok((burned, reason))
}

/// Parses a display-order (big-endian) txid hex string into a `bitcoin::Txid`.
///
/// rgb-lib writes txids in display order, and `bitcoin::Txid` stores them
/// reversed. The reversal is here, not at each comparison.
fn txid_from_display_hex(display_hex: &str) -> Result<bitcoin::Txid> {
    let bytes = hex::decode(display_hex).map_err(|e| {
        EnclaveError::CrossCheck(format!(
            "witness txid hex decode failed: {e} (got {display_hex:?})"
        ))
    })?;
    let mut raw: [u8; 32] = bytes.as_slice().try_into().map_err(|_| {
        EnclaveError::CrossCheck(format!(
            "witness txid is not 32 bytes (got {} bytes from {display_hex:?})",
            bytes.len()
        ))
    })?;
    raw.reverse();
    Ok(bitcoin::Txid::from_byte_array(raw))
}
