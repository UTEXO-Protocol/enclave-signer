//! The PSBT rules of a rights refill (`SignRightsRefill`): one `mintRight` in,
//! [`MIN_REFILL_RIGHTS`]..=[`MAX_REFILL_RIGHTS`] rights out to the enclave's
//! own Colored outputs, no units moved. The rules read the committed
//! transition from rgb-lib's inspection of the fascia, with no consignment.
//! The rule ids (RR*) are those of `docs/mint-flow.md` section 8.

use std::collections::BTreeSet;

use bitcoin::psbt::Psbt;
use rgb_lib::no_wallet::{RgbOutputInfo, RgbTransitionInfo};
use rgb_lib::TypeOfTransition;

use super::super::btc_ownership;
use super::super::psbt_commit::{witness_vout, Committed};
use super::super::signing::taproot::find_controlled_taproot_inputs;
use super::{assert_keeps_all_sats, assert_only_colored_inputs, fee_key_path_inputs_of};
use crate::error::{EnclaveError, Result};
use crate::keys::{AccountType, KeyManager};

/// Most fee inputs a refill may spend beside its right (RR0). Each input can
/// destroy the state it carries (`docs/mint-flow.md`, section 8).
pub(crate) const MAX_REFILL_FEE_INPUTS: usize = 1;

/// Fewest rights a refill makes (RR8): more than the one it closes.
pub(crate) const MIN_REFILL_RIGHTS: usize = 2;

/// Our own cap: rgb-lib sets no limit. RR9, RR12 and RR13 carry the security.
pub(crate) const MAX_REFILL_RIGHTS: usize = 255;

/// The gate (RR0, RR10, RR12, RR13): PSBT and keys only, so it runs before the
/// rate limit and the RGB checks.
pub(crate) fn refill_gate(psbt: &Psbt, keys: &KeyManager) -> Result<()> {
    assert_refill_input_count(psbt)?;
    let colored = refill_colored_inputs(psbt, keys)?;
    assert_keeps_all_sats(psbt, keys, "rights-refill")?;
    super::check_psbt_fee(psbt, &colored, "rights-refill")
}

/// RR0: at most 1 + [`MAX_REFILL_FEE_INPUTS`] inputs. It checks the count only.
fn assert_refill_input_count(psbt: &Psbt) -> Result<()> {
    let inputs = psbt.unsigned_tx.input.len();
    if inputs > 1 + MAX_REFILL_FEE_INPUTS {
        return Err(EnclaveError::CrossCheck(format!(
            "rights-refill PSBT spends {inputs} inputs - a refill spends its right and at most \
             {MAX_REFILL_FEE_INPUTS} fee input"
        )));
    }
    Ok(())
}

/// RR10: every input is a Colored key-path input of this enclave, so RR12 and
/// RR13 see all the value. Returns those inputs.
fn refill_colored_inputs(psbt: &Psbt, keys: &KeyManager) -> Result<Vec<usize>> {
    let jobs = find_controlled_taproot_inputs(psbt, keys.master_fingerprint(), keys);
    let colored = fee_key_path_inputs_of(&jobs, AccountType::Colored);
    assert_only_colored_inputs(psbt, &colored, "rights-refill")?;
    Ok(colored)
}

/// RR6-RR8: one propagate that closes one right and makes rights only, on its
/// own tx. Returns the new rights' vouts (RR9).
///
/// RR7 is rgb-lib's: `inspect_fascia` checks every transition of the pinned
/// asset against the BFA schema, which gives a propagate exactly one
/// `mintRight` input, `mintRight` assignments only, and no global or metadata.
pub(crate) fn refill_rights(committed: &Committed) -> Result<Vec<u32>> {
    let transition = &committed.transition;
    assert_propagate(transition)?;
    assert_refill_rights(&transition.outputs, committed.txid)
}

/// RR6: rights move only by propagate; a transfer, a burn or a mint is not a refill.
fn assert_propagate(transition: &RgbTransitionInfo) -> Result<()> {
    if transition.r#type != TypeOfTransition::Propagate {
        return Err(EnclaveError::CrossCheck(format!(
            "rights refill requires a propagate transition, not a {:?}",
            transition.r#type
        )));
    }
    Ok(())
}

/// RR8: [`MIN_REFILL_RIGHTS`]..=[`MAX_REFILL_RIGHTS`] rights, each revealed on
/// its own output of the signed tx. Returns their vouts.
pub(crate) fn assert_refill_rights(
    rights: &[RgbOutputInfo],
    txid: bitcoin::Txid,
) -> Result<Vec<u32>> {
    if !(MIN_REFILL_RIGHTS..=MAX_REFILL_RIGHTS).contains(&rights.len()) {
        return Err(EnclaveError::CrossCheck(format!(
            "rights refill makes {} right(s) - a refill makes {MIN_REFILL_RIGHTS} to \
             {MAX_REFILL_RIGHTS}",
            rights.len()
        )));
    }
    let mut vouts = BTreeSet::new();
    for seal in rights {
        let vout = witness_vout(seal, txid, "a refill right")?;
        // One right per UTXO, so a later mint closes all a UTXO holds.
        if !vouts.insert(vout) {
            return Err(EnclaveError::CrossCheck(format!(
                "rights refill puts two rights on vout {vout} - one right per output"
            )));
        }
    }
    Ok(vouts.into_iter().collect())
}

/// RR9: each new right is on a key-path output the enclave derives on the
/// Colored account, at child path `[0, i]`, the keychain rgb-lib scans. Else the host
/// could take the right, or park it where the wallet cannot find it.
pub(crate) fn assert_refill_rights_owned(
    psbt: &Psbt,
    vouts: &[u32],
    keys: &KeyManager,
) -> Result<()> {
    for &vout in vouts {
        let index = vout as usize;
        if !btc_ownership::output_is_self_derived(psbt, index, keys, Some(AccountType::Colored)) {
            return Err(EnclaveError::CrossCheck(format!(
                "rights refill puts a right on vout {vout}, which is not a Colored key-path \
                 output of this enclave at child path [0, i] - refusing to give a right away"
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
