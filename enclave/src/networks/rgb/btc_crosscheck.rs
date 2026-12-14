//! Plain-BTC (`SignBtc`) signing cross-check.
//!
//! Authorization gate for plain-BTC bridge ops: no RGB consignment and no EVM
//! correlation (`create_utxo`). It is a separate request type from `Sign` with
//! an RGB destination. A request without bridge fields cannot reach this path.
//!
//! Funds-safety layers:
//!
//!   * Account scope, in the signer: the handler calls
//!     `sign_psbt_scoped(.., Some(Vanilla))`. Only Vanilla inputs are
//!     co-signed, never a Colored (RGB-allocated) one.
//!   * Output self-ownership ([`crate::networks::rgb::btc_ownership`]): every
//!     output that carries sats must be one the enclave derives, proven from
//!     the PSBT and our own derivation. Both BIP-86 accounts count, because
//!     `create_utxo` funds Colored UTXOs from vanilla inputs.
//!   * Fee policy ([`crate::networks::rgb::psbt_validation::check_psbt_fee`]):
//!     the pinned maximum fee rate and absolute fee of the mint path. These
//!     bound one transaction; the handler admits at most
//!     `MAX_BTC_SIGNS_PER_HOUR` signed PSBT requests past them. Every input
//!     must be sizeable: a P2TR input with no Taproot spend metadata or a
//!     non-CHECKMULTISIG P2WSH input fails the whole request.
//!   * Amount cap (`BTC_MAX_TOTAL_SATS`) on total input value, not output
//!     value, so it also bounds value sent to miner fees.
//!
//! This path funds enclave outputs only. It cannot pay an address outside the
//! enclave's wallet.
//!
//! Fail-closed: the ownership rule, the fee policy and the witness_utxo rule
//! need no config and run in every build. The amount cap is an operator value.
//! Non-test builds with `rgb-validation`, and every release build, require a
//! non-zero total-input cap. Unit tests and debug builds without
//! `rgb-validation` skip the cap.

use crate::config::BridgeConfig;
use crate::error::{EnclaveError, Result};
use crate::keys::{AccountType, KeyManager};
use crate::networks::rgb::btc_ownership::unowned_output_sats;
use crate::networks::rgb::psbt_validation;
use crate::networks::rgb::signing::taproot::find_controlled_taproot_inputs;
use bitcoin::psbt::Psbt;

#[cfg(test)]
use crate::proto::SignBtcRequest;

/// Validates the PSBT of a plain-BTC `SignBtcRequest` before signing: output
/// self-ownership, the pinned fee policy, and the value-spent cap. The signer
/// applies the account scope (see module docs). `psbt` passed
/// [`psbt_validation::parse_psbt_shape`], the shape allowlist of the bridge
/// path. The handler parses it before it takes the key lock, as the
/// validator child decodes it first.
///
/// Returns `Ok(())` when authorized, a `CrossCheck` error otherwise.
pub(crate) fn validate_btc_psbt(psbt: &Psbt, cfg: &BridgeConfig, keys: &KeyManager) -> Result<()> {
    // 1. Sum the value spent (for the cap). Every input needs witness_utxo,
    //    else the value has no bound.
    let mut total_in_sat: u64 = 0;
    for (i, input) in psbt.inputs.iter().enumerate() {
        let Some(witness_utxo) = input.witness_utxo.as_ref() else {
            return Err(EnclaveError::CrossCheck(format!(
                "plain-BTC input {i} is missing witness_utxo - cannot bound the value spent; \
                 refusing (the bridge populates witness_utxo on every segwit input it spends)"
            )));
        };
        total_in_sat = total_in_sat
            .checked_add(witness_utxo.value.to_sat())
            .ok_or_else(|| {
                EnclaveError::CrossCheck("plain-BTC total input value overflow".into())
            })?;
    }

    // 2. No outputs: all input value would go to fees.
    if psbt.unsigned_tx.output.is_empty() {
        return Err(EnclaveError::CrossCheck(
            "plain-BTC PSBT has no outputs - refusing (would route all input value to fees)".into(),
        ));
    }

    // 3. Every sat stays on outputs the enclave derives. The check reads the
    //    unsigned tx outputs, which the segwit sighash commits to.
    let unowned_sat = unowned_output_sats(psbt, keys).ok_or_else(|| {
        EnclaveError::CrossCheck("plain-BTC unowned output value overflow".into())
    })?;
    if unowned_sat > 0 {
        return Err(EnclaveError::CrossCheck(format!(
            "plain-BTC PSBT pays {unowned_sat} sats to outputs the enclave cannot prove its own \
             - refusing to sign. An output is proven when it is a BIP-86 key-path output of one \
             of the enclave's own accounts and the PSBT names its key path; a redirect is not."
        )));
    }

    // 4. Pinned fee policy (same as the mint path). It runs before the amount cap,
    //    because the cap's dev fallback returns early. Key-path sizing uses the
    //    Vanilla account, which the signer co-signs on this path.
    let jobs = find_controlled_taproot_inputs(psbt, keys.master_fingerprint(), keys);
    let key_path_inputs = psbt_validation::fee_key_path_inputs_of(&jobs, AccountType::Vanilla);
    psbt_validation::check_psbt_fee(psbt, &key_path_inputs, "plain-BTC")?;

    // 5. Amount cap on the sum of input values. It also bounds fees.
    if cfg.btc_max_total_sats == 0 {
        // Production must not sign without the cap. Nothing else bounds what
        // a host can send to miner fees.
        #[cfg(all(any(feature = "rgb-validation", not(debug_assertions)), not(test)))]
        {
            return Err(EnclaveError::CrossCheck(
                "plain-BTC signing requires BTC_MAX_TOTAL_SATS to be pinned - refusing to sign \
                 without a bound on the value a single plain-BTC transaction can spend"
                    .into(),
            ));
        }
        // Debug builds without rgb-validation, and test builds: dev path only.
        // A release build always refuses.
        #[cfg(not(all(any(feature = "rgb-validation", not(debug_assertions)), not(test))))]
        {
            tracing::warn!(
                "plain-BTC signing: no BTC_MAX_TOTAL_SATS pinned (non-production build) - \
                 skipping the value-spent cap"
            );
            return Ok(());
        }
    }

    if total_in_sat > cfg.btc_max_total_sats {
        return Err(EnclaveError::CrossCheck(format!(
            "plain-BTC total input value {total_in_sat} sats exceeds pinned cap {} sats",
            cfg.btc_max_total_sats
        )));
    }

    Ok(())
}

/// Parses the PSBT of `req` and validates it ([`validate_btc_psbt`]).
#[cfg(test)]
pub(crate) fn validate_btc_request(
    req: &SignBtcRequest,
    cfg: &BridgeConfig,
    keys: &KeyManager,
) -> Result<()> {
    validate_btc_psbt(
        &psbt_validation::parse_psbt_shape(&req.psbt_bytes)?,
        cfg,
        keys,
    )
}

#[cfg(test)]
pub(crate) mod tests;
