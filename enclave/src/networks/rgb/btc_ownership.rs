//! Proof that a PSBT output pays back to keys this enclave controls.
//!
//! The proof uses no operator-pinned script list. Such scripts derive from a
//! seed that exists only after boot, and putting them in the image changes
//! PCR0.
//!
//! An output is the enclave's own when it is a BIP-86 key-path output of one
//! of its accounts: the claimed internal key derives from the seed at the
//! claimed path, the output has no script tree, and the key tweaked with an
//! empty tree gives the script. The metadata only names the path. A forged
//! claim cannot match the script. Only the enclave can spend such an output.
//! This covers change and `create_utxo` allocations.
//!
//! The script of a spent input is no such proof: an output that pays back to
//! it without this metadata is not counted as owned. A taproot leaf that names
//! our key proves nothing about the rest of the tree or its internal key, so
//! an output with a tree is refused too.

use bitcoin::key::TapTweak;
use bitcoin::psbt::Psbt;
use bitcoin::secp256k1::{Keypair, Secp256k1};
use bitcoin::{ScriptBuf, XOnlyPublicKey};

use crate::keys::{AccountType, KeyManager};

/// True when output `index` is the enclave's own: the claimed internal key is
/// ours at the claimed BIP-86 path, there is no script tree, and the empty-tree
/// tweak of that key is the script. It is the key-path sign job check, applied
/// to an output. The path must be a wallet path, so the wallet can find the
/// output again.
/// `allowed_account` is `Some(_)` for one BIP-86 account, `None` for either.
pub(crate) fn output_is_self_derived(
    psbt: &Psbt,
    index: usize,
    keys: &KeyManager,
    allowed_account: Option<AccountType>,
) -> bool {
    let (Some(output), Some(txout)) = (psbt.outputs.get(index), psbt.unsigned_tx.output.get(index))
    else {
        return false;
    };
    if output.tap_tree.is_some() {
        return false;
    }
    let Some(internal_key) = output.tap_internal_key else {
        return false;
    };
    let Some((leaf_hashes, (fingerprint, derivation_path))) =
        output.tap_key_origins.get(&internal_key)
    else {
        return false;
    };
    if !leaf_hashes.is_empty() || fingerprint != keys.master_fingerprint() {
        return false;
    }
    let Some((account_type, child_path)) = keys.resolve_account_and_child_path(derivation_path)
    else {
        return false;
    };
    if allowed_account.is_some_and(|want| account_type != want) {
        return false;
    }
    if !crate::keys::is_wallet_child_path(account_type, &child_path) {
        return false;
    }
    let Ok(child_secret) = keys.derive_btc_child(account_type, &child_path) else {
        return false;
    };
    let secp = Secp256k1::new();
    let (derived, _) =
        XOnlyPublicKey::from_keypair(&Keypair::from_secret_key(&secp, &child_secret));
    if derived != internal_key {
        return false;
    }
    let (tweaked, _) = internal_key.tap_tweak(&secp, None);
    txout.script_pubkey == ScriptBuf::new_p2tr_tweaked(tweaked)
}

/// Sats that the outputs pay to scripts the enclave cannot prove its own. An
/// output that [`output_is_self_derived`] accepts is exempt in full. `None` on
/// overflow.
pub(crate) fn unowned_output_sats(psbt: &Psbt, keys: &KeyManager) -> Option<u64> {
    unowned_sats(psbt, keys, None)
}

/// [`unowned_output_sats`] of every output but `skip`. A witness mint leaves
/// out the output of its seal, whoever it pays.
pub fn unowned_output_sats_beside(psbt: &Psbt, keys: &KeyManager, skip: usize) -> Option<u64> {
    unowned_sats(psbt, keys, Some(skip))
}

fn unowned_sats(psbt: &Psbt, keys: &KeyManager, skip: Option<usize>) -> Option<u64> {
    let mut unowned: u64 = 0;
    for (index, txout) in psbt.unsigned_tx.output.iter().enumerate() {
        if skip == Some(index) || output_is_self_derived(psbt, index, keys, None) {
            continue;
        }
        unowned = unowned.checked_add(txout.value.to_sat())?;
    }
    Some(unowned)
}

#[cfg(test)]
pub(crate) mod tests;
