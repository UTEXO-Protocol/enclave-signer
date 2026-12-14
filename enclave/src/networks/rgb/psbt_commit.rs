//! The core of the mint signer's PSBT rules: the one transition of the pinned
//! contract that the signer reads, from the fascia rgb-lib writes for the tx
//! being signed (rgb-lib strips the RGB keys from the PSBT). No consignment:
//! each step below is a commitment, so the txid fixes the transition.
//!
//! rgb-lib's wallet-less `inspect_fascia` is the only reader of the fascia. It
//! proves the commitments: the fascia is of the PSBT's tx, that tx commits
//! exactly the bundles the fascia discloses under the entropy the fascia
//! carries, and each bundle commits the transitions it holds and no other. It
//! reports each transition typed.
//!
//! A request runs `inspect_fascia` in a validator child
//! ([`super::validation`]), so a fault of rgb-lib ends the child and not the
//! enclave process. The child runs [`inspect_file`] and sends the inspection
//! back. The rules below run in the enclave process.
//!
//! A fascia does not carry the schema of its assets, so the enclave gives
//! rgb-lib the BFA schema for the pinned asset, the schema this image signs
//! for. rgb-lib then checks the structure of every transition against it: the
//! transition type, and the types, the counts and the encoding of its inputs,
//! assignments, globals and metadata. rgb-lib checks a bundle only against
//! the schema given for its contract, so it reads a bundle of another
//! contract as it reads any fascia without a schema, and the enclave reads
//! past that bundle. rgb-lib runs no validation script, which needs the
//! spent state, and it validates no operation.
//!
//! So the rules of the enclave are the ones the schema leaves open, and the
//! rules around the inspection: the one transition of the pinned asset that
//! the signer reads, every other transition of that asset a move of state to
//! this enclave's own outputs, and the opret close method. The rule ids
//! (F3-F6, M9) are those of `docs/mint-flow.md` section 5.

use std::collections::HashMap;
use std::time::Instant;

use bitcoin::psbt::Psbt;
use rgb_lib::no_wallet::{inspect_fascia, RgbInspection, RgbOutputInfo};
use rgb_lib::{AssetSchema, BitcoinNetwork, CloseMethod, ContractId, OpId, TypeOfTransition};

use super::validation::{decode_opid, RgbValidator};
use crate::config::BridgeConfig;
use crate::error::{EnclaveError, Result};

/// Tells whether `vout` of the tx being signed is an output of this enclave's
/// Colored account, which is where rgb-lib puts the RGB change of a mint.
pub(crate) type OwnVout<'a> = &'a dyn Fn(&Psbt, u32) -> bool;

/// Runs rgb-lib's inspection of the fascia `bytes` of the PSBT's tx under the
/// pins. A request runs it in a validator child ([`in_child`]).
pub(crate) type Inspect<'a> = &'a dyn Fn(&Psbt, &[u8], Pin) -> Result<RgbInspection>;

/// The types rgb-lib moves the other allocations of a spent UTXO with, of
/// those the BFA schema defines. In the pinned contract a burn, a mint or a
/// link is therefore never a side transition.
const MOVE_TYPES: [TypeOfTransition; 3] = [
    TypeOfTransition::Transfer,
    TypeOfTransition::Propagate,
    TypeOfTransition::TransferLink,
];

/// The transition of the pinned contract that the signer reads, as rgb-lib
/// inspected it.
#[derive(Debug, Clone)]
pub struct Committed {
    pub txid: bitcoin::Txid,
    pub opid: OpId,
    pub transition: rgb_lib::no_wallet::RgbTransitionInfo,
}

/// What the core reads a fascia under: the pinned asset and the image's
/// Bitcoin network.
#[derive(Debug, Clone, Copy)]
pub struct Pin {
    /// `RGB_ASSET_ID`, parsed. rgb-lib reports the contract of a bundle as the
    /// canonical text of its id, so a bundle is compared with the text this
    /// id displays as.
    pub contract: ContractId,
    /// rgb-lib renders a concealed seal as an invoice recipient id, which
    /// carries this network's prefix. That id is the blinded recipient the
    /// mint rules report (M7). No binding, hash or signed value reads it: the
    /// lock binds the seal through the OpId, so the prefix only has to name
    /// the image's network.
    pub network: BitcoinNetwork,
}

impl Pin {
    /// The pins of this image, or a refusal when `RGB_ASSET_ID` is unset. The
    /// launch read the id ([`crate::config::AssetPin`]).
    pub fn of(cfg: &BridgeConfig) -> Result<Self> {
        let contract = cfg.rgb_asset_id.contract().ok_or_else(|| {
            EnclaveError::CrossCheck(
                "asset-identity pin missing: RGB_ASSET_ID is not configured - refusing to sign \
                 for an unpinned asset"
                    .into(),
            )
        })?;
        Ok(Self {
            contract,
            network: rgb_lib_network(cfg),
        })
    }
}

#[cfg(test)]
impl Pin {
    /// A regtest image pinned to `contract`, for the tests of the mint paths.
    /// The fixtures build regtest seals.
    pub(crate) fn for_test(contract: ContractId) -> Self {
        Self {
            contract,
            network: BitcoinNetwork::Regtest,
        }
    }
}

/// The network rgb-lib renders a concealed seal's recipient id with. The match
/// is exhaustive, so a new network must be mapped here.
fn rgb_lib_network(cfg: &BridgeConfig) -> BitcoinNetwork {
    use attestation_verify::BitcoinNetwork as Image;
    match cfg.bitcoin_network {
        Image::Mainnet => BitcoinNetwork::Mainnet,
        Image::Testnet3 => BitcoinNetwork::Testnet,
        Image::Testnet4 => BitcoinNetwork::Testnet4,
        Image::Signet => BitcoinNetwork::Signet,
        Image::SignetCustom => BitcoinNetwork::SignetCustom,
        Image::Regtest => BitcoinNetwork::Regtest,
    }
}

/// F3-F6: the fascia `bytes` encode is of the PSBT's tx, whose first OP_RETURN
/// commits exactly its bundles. Each bundle discloses every transition it
/// commits, and the signer reads one of the pinned contract.
///
/// The size bound, `MAX_FASCIA_BYTES`, runs before the bytes reach a scratch
/// file or rgb-lib. It bounds the bytes, and with them the bundles a fascia
/// can hold, not the work of the MPC rebuild in [`inspect_file`].
pub(crate) fn committed_transition(
    psbt: &Psbt,
    bytes: &[u8],
    field: &str,
    pin: Pin,
    own_vout: OwnVout<'_>,
    inspect: Inspect<'_>,
) -> Result<Committed> {
    if bytes.is_empty() {
        return Err(EnclaveError::CrossCheck(format!(
            "{field} required: rgb-lib strips the RGB data from the PSBT and keeps it in the \
             tx's fascia"
        )));
    }
    crate::config::check_fascia_size(field, bytes)?;
    let txid = psbt.unsigned_tx.compute_txid();
    let inspection = inspect(psbt, bytes, pin)?;
    // rgb-lib refuses a fascia of another tx. The inspection comes from
    // another process, so its txid is checked here too.
    if inspection.txid != txid.to_string() {
        return Err(EnclaveError::Internal(format!(
            "the inspection of the {field} is of transaction {}, not of the PSBT's {txid}",
            inspection.txid
        )));
    }
    let transition = pinned_transition(&inspection, field, pin, txid, psbt, own_vout)?;
    let opid = OpId::from(decode_opid(&transition.opid)?);
    Ok(Committed {
        txid,
        opid,
        transition,
    })
}

/// The inspection of a request: [`inspect_file`] in a validator child of
/// `validator`, which the enclave ends before `deadline`. Without a validator
/// the request is refused.
pub(crate) fn in_child(
    validator: Option<&RgbValidator>,
    deadline: Instant,
) -> impl Fn(&Psbt, &[u8], Pin) -> Result<RgbInspection> + '_ {
    move |psbt, bytes, pin| {
        let validator = validator.ok_or_else(|| {
            EnclaveError::CrossCheck(
                "the fascia cannot be inspected: no RGB validator is configured - refusing to sign"
                    .into(),
            )
        })?;
        validator.inspect_in_child(psbt, bytes, pin.network, pin.contract, deadline)
    }
}

/// [`inspect_file`] in this process, over `bytes` in a scratch file. The
/// tests of the rules read a fascia this way; a request reads it through
/// [`in_child`].
#[cfg(test)]
pub(crate) fn in_process(psbt: &Psbt, bytes: &[u8], pin: Pin) -> Result<RgbInspection> {
    super::scratch::with_scratch_file("fascia", bytes, |path| {
        let path = path.to_str().ok_or_else(|| {
            EnclaveError::Internal(format!("scratch path {} is not UTF-8", path.display()))
        })?;
        inspect_file(psbt.to_string(), path, pin.network, pin.contract)
    })
}

/// rgb-lib's wallet-less fascia inspection of the file at `path`, for the tx
/// of `psbt`, the PSBT in base64 as rgb-lib parses it. A validator child runs
/// it: rgb-lib reads a fascia only from a path, so the enclave writes the
/// request bytes to a scratch file first.
///
/// F5: no entropy is passed, so rgb-lib takes the one the fascia's MPC
/// commitment carries, and refuses a concealed commitment that carries none.
///
/// rgb-lib rebuilds the MPC tree of the bundles the file discloses. The tree
/// grows until every contract id has a position of its own, and `root()`
/// hashes every position of that width, taken or not. So the work follows the
/// bundle count and the ids, which the host picks, and not the bytes. rgb-lib
/// refuses a fascia over `MAX_FASCIA_BUNDLES` before the rebuild.
///
/// The BFA schema is passed for the pinned asset. Nothing in a fascia binds an
/// asset to a schema: the binding is this image's, which signs for one BFA
/// asset. The enclave knows the schema of no other contract, so rgb-lib
/// checks the bundles of other contracts against none.
pub(crate) fn inspect_file(
    psbt: String,
    path: &str,
    network: BitcoinNetwork,
    contract: ContractId,
) -> Result<RgbInspection> {
    let max_bytes = crate::config::MAX_FASCIA_BYTES as u64;
    let max_bundles = crate::config::MAX_FASCIA_BUNDLES;
    let inspected = inspect_fascia(
        psbt,
        path.to_string(),
        None,
        max_bytes,
        max_bundles,
        network,
        Some(HashMap::from([(contract.to_string(), AssetSchema::Bfa)])),
    );
    inspected.map_err(|e| {
        EnclaveError::CrossCheck(format!(
            "rgb-lib refused the fascia of this tx: {e} - refusing to sign state moves the \
             enclave cannot see"
        ))
    })
}

/// F4-F6: the one transition of the pinned asset that the signer reads, under
/// an opret proof, beside moves of that asset's state to this enclave's own
/// outputs.
///
/// A bundle of another contract is read past, whatever it assigns. The enclave
/// does not see which state an input holds, so a refusal would not keep that
/// state: the host can spend the UTXO without moving it at all.
///
/// rgb-lib reports the schema it checked each bundle against, and checks a
/// bundle of a contract it was given no schema for against none. The rules of
/// [`super::psbt_validation`] leave the structure of a mint and of a propagate
/// to the BFA schema, so a bundle of the pinned asset that rgb-lib did not
/// check against it is refused.
///
/// F3: rgb-lib verifies the commitment with the DBC proof of the fascia. That
/// proof holds only when the first OP_RETURN or P2TR output of the tx is of
/// the proof's kind, which is the output consensus reads the commitment from.
/// So requiring the opret method here makes that output an OP_RETURN, and a
/// tx with no such output fails the inspection.
///
/// F5 and F6: no rule here compares the transitions of a bundle with its input
/// map. rgb-lib's `inspect_fascia` refuses a fascia whose bundle closes a seal
/// for a transition the fascia does not carry, so the transitions the
/// inspection reports are all the transitions the tx commits. A fascia is the
/// RGB data of the transaction being built, so it carries them all. A
/// consignment is the opposite: its export conceals the history a later
/// holder does not need, so [`super::validation`] requires no such disclosure
/// of one of those.
fn pinned_transition(
    inspection: &RgbInspection,
    field: &str,
    pin: Pin,
    txid: bitcoin::Txid,
    psbt: &Psbt,
    own_vout: OwnVout<'_>,
) -> Result<rgb_lib::no_wallet::RgbTransitionInfo> {
    let refuse = |what: String| Err(EnclaveError::CrossCheck(format!("the {field} {what}")));
    if inspection.close_method != CloseMethod::OpretFirst {
        return refuse(format!(
            "commits with the close method {:?} - the mint signer signs an opret commitment only",
            inspection.close_method
        ));
    }
    let pinned = pin.contract.to_string();
    let mut signing = None;
    for operation in &inspection.operations {
        if operation.asset_id != pinned {
            continue;
        }
        if operation.checked_schema != Some(AssetSchema::Bfa) {
            return refuse(format!(
                "holds transitions of the pinned RGB_ASSET_ID {pinned} that rgb-lib checked \
                 against {:?}, not against the BFA schema",
                operation.checked_schema
            ));
        }
        for transition in &operation.transitions {
            if is_own_move(transition, txid, psbt, own_vout) {
                continue;
            }
            if let Some(first) = signing.replace(transition) {
                return refuse(format!(
                    "discloses transitions {} and {}, neither a move of state to this enclave's \
                     own outputs - the signer reads exactly one",
                    first.opid, transition.opid
                ));
            }
        }
    }
    let Some(signing) = signing else {
        return refuse(format!(
            "discloses no transition of the pinned RGB_ASSET_ID {pinned} to sign for"
        ));
    };
    Ok(signing.clone())
}

/// F6 and M9: a side transition, as rgb-lib moves any other allocation of the
/// pinned asset on a spent UTXO. It is of a move type and assigns one seal for
/// each input it closes, so it cannot turn one right into many. Every seal is
/// revealed on an output of the tx being signed that this enclave derives on
/// its Colored account and that carries sats, so the state stays in the
/// wallet. Any other transition is one the enclave must read, and it reads
/// exactly one.
fn is_own_move(
    transition: &rgb_lib::no_wallet::RgbTransitionInfo,
    txid: bitcoin::Txid,
    psbt: &Psbt,
    own_vout: OwnVout<'_>,
) -> bool {
    let funded = |vout: u32| {
        let output = psbt.unsigned_tx.output.get(vout as usize);
        output.is_some_and(|output| output.value.to_sat() > 0)
    };
    MOVE_TYPES.contains(&transition.r#type)
        && !transition.outputs.is_empty()
        && transition.outputs.len() == transition.inputs.len()
        && transition.outputs.iter().all(|output| {
            !output.is_concealed
                && output.txid.as_deref() == Some(&txid.to_string())
                && output
                    .vout
                    .is_some_and(|vout| funded(vout) && own_vout(psbt, vout))
        })
}

/// The vout of a seal on the tx that commits its transition. A blinded seal
/// could be the host's, and a seal on another tx could be any UTXO. rgb-lib
/// reports a revealed seal of the inspected tx under that tx's txid, so a seal
/// naming any other txid is on another transaction.
pub(crate) fn witness_vout(output: &RgbOutputInfo, txid: bitcoin::Txid, what: &str) -> Result<u32> {
    if output.is_concealed {
        return Err(EnclaveError::CrossCheck(format!(
            "{what} is on blinded seal {} - the enclave cannot prove where a blinded seal is",
            output.recipient_id.as_deref().unwrap_or("(unnamed)")
        )));
    }
    let (Some(seal_txid), Some(vout)) = (output.txid.as_deref(), output.vout) else {
        return Err(EnclaveError::CrossCheck(format!(
            "{what} has no revealed outpoint - it must be on an output of the transaction that \
             makes it"
        )));
    };
    if seal_txid != txid.to_string() {
        return Err(EnclaveError::CrossCheck(format!(
            "{what} is on vout {vout} of transaction {seal_txid} - it must be on an output of \
             {txid}, the transaction that makes it"
        )));
    }
    Ok(vout)
}

#[cfg(test)]
mod tests;
