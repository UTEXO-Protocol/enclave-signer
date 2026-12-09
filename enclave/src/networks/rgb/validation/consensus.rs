//! Validates consignments through rgb-lib's `validate_consignment_with_resolver`.
//!
//! This is the only code that turns a consignment file into a
//! [`super::types::ValidatedConsignment`]. The burn signer runs it in a
//! validator child (`child.rs`) and rebuilds the result from the child's
//! verdict (`runner.rs`). The enclave does not decode the file itself. rgb-lib
//! refuses a consignment of another asset than the one the caller bound
//! before it asks any of these resolvers:
//!
//! - `HeadersOnlyResolver` feeds the SPV-verified witness positions.
//! - [`AnchorBinder`] binds each mint claim to its lock, without RPC.
//! - The enclave's reader supplies the asset's reject list.
//!
//! Every validation warning rejects the consignment. In the same call rgb-lib
//! inspects the terminal bundles of the consignment it found valid, and the
//! burn summary is read from that inspection.

use std::collections::BTreeMap;
use std::num::NonZeroU32;
use std::path::Path;

use bitcoin::hashes::Hash as _;
use rgb_lib::no_wallet::{
    validate_consignment_with_resolver, ConsignmentValidation, ResolveRejectList,
    ValidationOptions, WitnessValidationStatus,
};
use rgb_lib::{BitcoinNetwork, ChainNet, ResolveClaim};

#[cfg(test)]
use super::super::scratch::with_scratch_file;
use super::bfa::{self, AnchorBinder, BindingResolver};
use super::consignment::{transition_summary_of, INSPECTED_BUNDLES};
use super::reject_list::{ListAccess, ListResolver, RejectListContract};
use super::types::WitnessBlock;
use super::types::{TransitionSummary, ValidatedConsignment};
use super::validator::RgbValidator;
use super::witness::{BuriedHeaders, HeadersOnlyResolver};
use rgb_lib::TypeOfTransition;

use crate::error::{EnclaveError, Result};

impl RgbValidator {
    /// Validates the consignment in the file at `path` and returns the
    /// extracted data.
    ///
    /// `bind` is required for histories containing mints. `headers` is the
    /// enclave chain the consignment's SPV proofs are checked against; `lists`
    /// names the asset rgb-lib must find and supplies its reject list.
    // Only the validator child of the burn signer calls it.
    #[cfg_attr(not(all(rgb_to_evm, unix)), allow(dead_code))]
    pub(super) fn validate_consignment_file(
        &self,
        path: &Path,
        bind: Option<AnchorBinder<'_>>,
        headers: &dyn BuriedHeaders,
        lists: &ListAccess<'_>,
    ) -> Result<ValidatedConsignment> {
        let start = std::time::Instant::now();
        let bytes_len = file_len(path)?;
        tracing::info!(bytes_len, "starting RGB consignment validation");
        let resolvers = Resolvers {
            witnesses: HeadersOnlyResolver::new(self.chain_net, headers),
            anchors: bind.map(BindingResolver::new),
            list: lists.read.map(ListResolver::new),
        };
        let path = path.to_str().ok_or_else(|| {
            EnclaveError::Internal(format!("scratch path {} is not UTF-8", path.display()))
        })?;
        let (validation, summary) =
            self.run_rgb_lib(path, &resolvers, lists.asset_id, headers.safe_height())?;
        let witness_blocks = witness_blocks(&validation)?;
        let mint_locks = match resolvers.anchors {
            Some(anchors) => anchors.into_locks()?,
            None => Vec::new(),
        };

        let mint_anchors = mint_locks.len();
        let validated = summarize(
            &validation,
            self.chain_net,
            &summary,
            mint_locks,
            witness_blocks,
        )?;
        tracing::info!(
            contract_id = %validated.contract_id,
            chain_net = %validated.chain_net,
            bytes_len,
            witness_txids_count = validated.witness_txids.len(),
            mint_anchors,
            elapsed_ms = start.elapsed().as_millis() as u64,
            "RGB consignment validated successfully"
        );
        Ok(validated)
    }

    /// [`Self::validate_consignment_file`] of `bytes`, through a scratch file.
    #[cfg(test)]
    pub fn validate_consignment(
        &self,
        bytes: &[u8],
        bind: Option<AnchorBinder<'_>>,
        headers: &dyn BuriedHeaders,
        lists: &ListAccess<'_>,
    ) -> Result<ValidatedConsignment> {
        with_scratch_file("consignment", bytes, |path| {
            self.validate_consignment_file(path, bind, headers, lists)
        })
    }

    /// Validates the file and reads the inspection rgb-lib reports with the
    /// validation, in one rgb-lib call. rgb-lib refuses another asset
    /// than `asset_id` before it asks any resolver. A witness above
    /// `safe_height` is a warning, and every warning refuses.
    fn run_rgb_lib(
        &self,
        path: &str,
        resolvers: &Resolvers<'_>,
        asset_id: &str,
        safe_height: Option<NonZeroU32>,
    ) -> Result<(ConsignmentValidation, Summary)> {
        let options = ValidationOptions {
            bitcoin_network: BitcoinNetwork::try_from(self.chain_net).map_err(|e| {
                EnclaveError::CrossCheck(format!("unsupported RGB chain {}: {e}", self.chain_net))
            })?,
            offchain_txid: None,
            expected_asset_id: Some(asset_id.to_string()),
            inspect: Some(INSPECTED_BUNDLES),
        };
        let validation = validate_consignment_with_resolver(
            path,
            &resolvers.witnesses,
            resolvers.anchors.as_ref().map(|a| a as &dyn ResolveClaim),
            resolvers.list.as_ref().map(|l| l as &dyn ResolveRejectList),
            safe_height,
            &options,
        );
        let list = resolvers.list.as_ref().and_then(ListResolver::asked);
        let validation =
            resolver_failure_first(validation, resolvers.take_failure(), list.as_ref())?;
        check_validation(&validation)?;
        // rgb-lib inspects only the consignment it found valid.
        let inspection = validation.inspection.as_ref().ok_or_else(|| {
            EnclaveError::CrossCheck(
                "rgb-lib reported no inspection of the consignment it validated - refusing to \
                 sign"
                    .into(),
            )
        })?;
        let summary = transition_summary_of(inspection)?;
        Ok((validation, summary))
    }
}

/// A resolver's own failure refuses, even if rgb-lib went on past it.
pub(super) fn resolver_failure_first<T>(
    validation: std::result::Result<T, rgb_lib::Error>,
    failure: Option<EnclaveError>,
    list: Option<&RejectListContract>,
) -> Result<T> {
    match (validation, failure) {
        (_, Some(failure)) => Err(failure),
        (Ok(validation), None) => Ok(validation),
        (Err(e), None) => Err(validation_error(e, list)),
    }
}

/// The length of the file at `path`, for the log. Saturates where a length has
/// no `usize`.
fn file_len(path: &Path) -> Result<usize> {
    let len = std::fs::metadata(path)
        .map_err(|e| {
            // An enclave fault: the enclave wrote the file it reads.
            EnclaveError::Internal(format!(
                "could not read the consignment file {}: {e}",
                path.display()
            ))
        })?
        .len();
    Ok(usize::try_from(len).unwrap_or(usize::MAX))
}

/// The three resolvers rgb-lib asks during one validation.
struct Resolvers<'a> {
    witnesses: HeadersOnlyResolver<'a>,
    anchors: Option<BindingResolver<'a>>,
    list: Option<ListResolver<'a>>,
}

impl Resolvers<'_> {
    /// Our own error behind an rgb-lib one, so the refusal says what failed.
    fn take_failure(&self) -> Option<EnclaveError> {
        let list = self.list.as_ref().and_then(ListResolver::take_failure);
        list.or_else(|| {
            self.anchors
                .as_ref()
                .and_then(BindingResolver::take_failure)
        })
        .or_else(|| self.witnesses.take_failure())
    }
}

/// Every transition, grouped by the witness tx that commits it.
type Summary = Vec<(bitcoin::Txid, Vec<TransitionSummary>)>;

/// rgb-lib validated a transfer, and warned about nothing. rgb-lib validates
/// a contract consignment too, so the enclave refuses one here. rgb-lib
/// refuses another asset than the expected one itself.
pub(super) fn check_validation(validation: &ConsignmentValidation) -> Result<()> {
    if !validation.is_transfer {
        return Err(EnclaveError::CrossCheck(format!(
            "rgb-lib validated a contract consignment of asset {}, not a transfer - refusing \
             to sign",
            validation.asset_id
        )));
    }
    // Every warning refuses.
    match validation.warnings.first() {
        None => Ok(()),
        Some(warning) => Err(EnclaveError::CrossCheck(format!(
            "rgb-lib validated the consignment with the warning {warning:?} - refusing to sign"
        ))),
    }
}

/// Reads what the rest of the enclave binds from the validated consignment.
///
/// rgb-lib reports the witness of every bundle, whatever its status: phase 1
/// of consensus records each one as it reaches its bundle, and phase 2 must
/// resolve each before it ends.
fn summarize(
    validation: &ConsignmentValidation,
    chain_net: ChainNet,
    summary: &Summary,
    mint_locks: Vec<bfa::VerifiedLock>,
    witness_blocks: Vec<WitnessBlock>,
) -> Result<ValidatedConsignment> {
    // Display-order bytes, deduplicated and sorted.
    let mut witness_txids = validation
        .witnesses
        .iter()
        .map(|witness| display_txid(&witness.txid))
        .collect::<Result<Vec<_>>>()?;
    witness_txids.sort_unstable();
    witness_txids.dedup();

    // Every witness is placed in a block: the chain checks read these.
    let placed: Vec<[u8; 32]> = witness_blocks.iter().map(|block| block.txid).collect();
    if placed != witness_txids {
        return Err(EnclaveError::CrossCheck(format!(
            "rgb-lib placed {} witness tx(s) in a block, the consignment has {} - refusing to sign",
            placed.len(),
            witness_txids.len()
        )));
    }

    let (settling_witness_txid, settling_transition) = match settling_summary(summary)? {
        Some((txid, transition)) => (Some(txid), Some(transition)),
        None => (None, None),
    };

    // Consensus refuses a genesis of another network than the one the
    // validation ran for.
    Ok(ValidatedConsignment {
        contract_id: validation.asset_id.clone(),
        chain_net: chain_net.prefix().to_string(),
        witness_txids,
        settling_witness_txid,
        settling_transition,
        witness_blocks,
        mint_locks,
    })
}

/// The block of every witness, sorted by display-order txid. A witness rgb-lib
/// did not see mined, or mined without the hash of its block, refuses.
///
/// rgb-lib reports the hash of the block a witness is mined in only when the
/// SPV proof of the consignment holds against one header that
/// [`HeadersOnlyResolver`] served for that height. It reports none when the
/// proof holds against two served headers that it cannot tell apart.
pub(super) fn witness_blocks(validation: &ConsignmentValidation) -> Result<Vec<WitnessBlock>> {
    let mut blocks = BTreeMap::new();
    for witness in &validation.witnesses {
        let WitnessValidationStatus::Mined {
            height, block_hash, ..
        } = &witness.status
        else {
            return Err(EnclaveError::CrossCheck(format!(
                "rgb-lib validated witness tx {} as {:?}, not mined - refusing to sign",
                witness.txid, witness.status
            )));
        };
        let txid = display_txid(&witness.txid)?;
        let block_hash = block_hash.as_deref().ok_or_else(|| {
            EnclaveError::CrossCheck(format!(
                "rgb-lib placed witness tx {} at height {height} without the hash of the \
                 block its SPV proof holds in - refusing to sign",
                witness.txid
            ))
        })?;
        let block = WitnessBlock {
            txid,
            height: *height,
            hash: internal_block_hash(block_hash)?,
        };
        blocks.insert(txid, block);
    }
    Ok(blocks.into_values().collect())
}

/// A block hash of rgb-lib's report, in internal byte order. rgb-lib writes
/// it as `bitcoin::BlockHash` displays it, which reads it back here.
fn internal_block_hash(block_hash: &str) -> Result<[u8; 32]> {
    block_hash
        .parse::<bitcoin::BlockHash>()
        .map(|hash| hash.to_byte_array())
        .map_err(|e| {
            EnclaveError::CrossCheck(format!(
                "rgb-lib reported a block hash of {} characters that is not a block hash: {e}",
                block_hash.chars().count()
            ))
        })
}

/// A witness txid of rgb-lib's report: display-order hex, as 32 bytes.
fn display_txid(txid: &str) -> Result<[u8; 32]> {
    hex::decode(txid)
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(|| {
            EnclaveError::CrossCheck(format!(
                "rgb-lib reported a witness txid {txid:?} that is not 32-byte hex"
            ))
        })
}

/// The settling transition and the witness tx that anchors it: the one burn of
/// the inspected bundles.
///
/// The inspection reads the terminal bundles, and a burn is always terminal, so
/// a burn anywhere in the consignment is here. Two of them are refused, since
/// only one could ever be released, and the file order of their bundles must
/// not decide which. Without a burn this settles on the last transition read,
/// which every caller of the result refuses: the flow check states that a
/// release needs a burn.
pub(super) fn settling_summary(
    by_witness: &[(bitcoin::Txid, Vec<TransitionSummary>)],
) -> Result<Option<(bitcoin::Txid, TransitionSummary)>> {
    let read = || {
        by_witness
            .iter()
            .flat_map(|(txid, summaries)| summaries.iter().map(move |t| (*txid, t)))
    };
    let mut burns = read().filter(|(_, t)| t.transition_type == TypeOfTransition::Burn);
    let first = burns.next();
    let count = 1 + burns.count();
    match first {
        Some(burn) if count > 1 => Err(EnclaveError::CrossCheck(format!(
            "the terminal operations carry {count} burns - a release settles exactly one, and \
             {} is one of them",
            hex::encode(burn.1.op_id)
        ))),
        Some((txid, burn)) => Ok(Some((txid, burn.clone()))),
        None => Ok(read().last().map(|(txid, t)| (txid, t.clone()))),
    }
}

/// rgb-lib's refusal, with what it means for this enclave.
pub(super) fn validation_error(
    e: rgb_lib::Error,
    list: Option<&RejectListContract>,
) -> EnclaveError {
    use rgb_lib::Error as E;
    let text = match &e {
        // The caller chose the expected asset from its pins before validation.
        E::AssetIdMismatch { expected, actual } => format!(
            "contract_id mismatch: consignment has {actual} but the enclave expects {expected}"
        ),
        // rgb-lib loads a V1 transfer or contract file, and nothing else.
        E::InvalidConsignment => "consignment deserialization failed: the bytes are not a V1 \
                                  transfer file - refusing to validate"
            .to_string(),
        E::NoClaimResolver => "consignment carries BFA mint claims, but no lock binder is set - \
                                refusing to validate"
            .to_string(),
        E::NoRejectListResolver => "the asset declares a reject list, but this build cannot read \
                                    it - refusing to sign"
            .to_string(),
        // The bridge gateway answers 422 on "descends from an opout the reject list".
        // One origin only: a wide burn can reject thousands.
        E::ConsignmentRejected { opouts } => format!(
            "RGB consignment validation failed: Consignment rejected by the reject list, {} \
             rejected opouts, the first {} - reject list: an opout this consignment proves \
             descends from an opout the reject list{} rejects - refusing to sign",
            opouts.len(),
            opouts.first().map_or("none", String::as_str),
            list.map(|l| format!(" 0x{} on chain {}", hex::encode(l.address), l.chain_id))
                .unwrap_or_default()
        ),
        E::EvmChainIdMismatch { expected, actual } => format!(
            "RGB consignment validation failed: the mint anchors were bound on EVM chain \
             {actual}, but the asset's bridge lives on chain {expected} - refusing to validate"
        ),
        E::MintLockNotFound { opid } => format!(
            "RGB consignment validation failed: mint {opid} has no bound lock that confirms it - \
             refusing to validate"
        ),
        // The consignment is valid, and rgb-lib cannot report what it carries.
        E::RgbInspection { details } => format!(
            "rgb-lib could not inspect the consignment it validated: {details} - refusing to sign"
        ),
        E::Network { details } => format!(
            "RGB consignment validation failed: a witness is not proven on chain: {details}"
        ),
        e => format!("RGB consignment validation failed: {e}"),
    };
    tracing::warn!("RGB validation failed: {text}");
    EnclaveError::CrossCheck(text)
}
