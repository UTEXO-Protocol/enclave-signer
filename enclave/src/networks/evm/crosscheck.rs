//! RGB -> EVM `fundsOut` cross-checks: they bind the signed calldata to the
//! validated consignment. The module compiles only with `rgb-validation`,
//! because each check reads a [`ValidatedConsignment`]. It includes the
//! BtcRelay agreement check ([`verify_btc_relay_agreement`]).

use crate::config::BtcRelayMode;
use crate::error::{EnclaveError, Result};
use crate::networks::evm::burn_destination::{self, BurnDestinationRecord};
use crate::networks::evm::validation::ReleaseIdentity;
use crate::networks::rgb::spv::HeaderChain;
use crate::networks::rgb::spv_crosscheck;
use crate::networks::rgb::spv_crosscheck::ChainPins;
use crate::networks::rgb::validation::ValidatedConsignment;

/// Defense-in-depth for RGB -> EVM `fundsOut`: each consignment witness tx must
/// be mined. `witness_blocks` names the block validation proved each one in.
pub fn assert_witnesses_confirmed(validated: &ValidatedConsignment) -> Result<()> {
    let placed = validated.witness_blocks.iter().map(|block| &block.txid);
    if !placed.eq(validated.witness_txids.iter()) {
        return Err(EnclaveError::CrossCheck(format!(
            "fundsOut requires every consignment witness tx to be mined, but validation placed \
             {} of {} witness(es) in a block - refusing to sign",
            validated.witness_blocks.len(),
            validated.witness_txids.len()
        )));
    }
    Ok(())
}

/// Amount cross-check for `fundsOut`. Binds the release `amount` to the
/// consignment asset value:
///
///   1. The settling transition must be a BFA `Burn`.
///   2. The amount that transition burns must equal the EVM release `amount`.
///
/// Both come from [`crate::networks::rgb::flow::funds_out_source_amount`],
/// which also builds the route proof. Thus the two agree on the transition.
///
/// `ReleaseIdentity` exists only after a successful `fundsOut` or
/// `lzFundsOut` decode, so no selector check is necessary.
pub fn validate_funds_out_amount(
    release: &ReleaseIdentity,
    validated: &ValidatedConsignment,
) -> Result<()> {
    use crate::networks::rgb::flow;

    let last = validated.settling_transition.as_ref().ok_or_else(|| {
        EnclaveError::CrossCheck(
            "fundsOut requires a consignment with at least one transition".into(),
        )
    })?;
    // The consignment, not the listener `calldata_amount`, is the authority
    // on the RGB amount.
    let source_amount = flow::funds_out_source_amount(last)?;

    let calldata_amount: u64 = release
        .amount
        .try_into()
        .map_err(|_| EnclaveError::CrossCheck("fundsOut amount exceeds u64 range".into()))?;
    flow::assert_funds_out_amount(source_amount, calldata_amount)
}

/// Payout bind for the burn flow: the release must be the one that the burn's
/// `burnReason` names: route, `dstEid`, `destinationChainId` and payee.
/// Rules: [`burn_destination`] and `docs/burn-destination.md`.
///
/// This makes a redemption unforgeable. The 32 bytes are a global of the burn
/// operation, so its OpId covers them and the burner's Bitcoin signature
/// commits to that OpId. A holder of a consignment copy cannot redirect the
/// release.
///
/// The schema does not require `burnReason`, so this is its only guard. The
/// caller must run [`validate_funds_out_amount`] first. It rejects anything
/// that is not a burn of exactly the released amount.
pub fn validate_funds_out_burn_recipient(
    release: &ReleaseIdentity,
    validated: &ValidatedConsignment,
    record: Option<&BurnDestinationRecord>,
) -> Result<()> {
    let last = validated.settling_transition.as_ref().ok_or_else(|| {
        EnclaveError::CrossCheck(
            "burn fundsOut requires a consignment with at least one transition".into(),
        )
    })?;

    let reason = last.burn_reason.ok_or_else(|| {
        EnclaveError::CrossCheck(
            "burn transition carries no burnReason (GS_BURN_REASON) global - this burn cannot \
             authorise a bridged redemption"
                .into(),
        )
    })?;
    let target = burn_destination::resolve(&reason, record)?;

    // `None` = direct fundsOut. A V0 burn names no chain, so it is
    // direct only.
    if target.dst_eid != release.dst_eid {
        return Err(EnclaveError::CrossCheck(format!(
            "dstEid mismatch: burn names {:?}, calldata sends to {:?} (None = direct fundsOut)",
            target.dst_eid, release.dst_eid
        )));
    }
    if let Some(chain) = target.destination_chain_id {
        if release.destination_chain_id != alloy_primitives::U256::from(chain) {
            return Err(EnclaveError::CrossCheck(format!(
                "destinationChainId mismatch: burn names {chain}, calldata routes to {}",
                release.destination_chain_id
            )));
        }
    }
    if target.recipient != release.recipient {
        return Err(EnclaveError::CrossCheck(format!(
            "recipient mismatch: burn commits to 0x{}, calldata releases to 0x{}",
            hex::encode(target.recipient),
            hex::encode(release.recipient)
        )));
    }
    Ok(())
}

/// Route bind: a LayerZero release must name a (`destinationChainId`,
/// `dstEid`) pair that the operator set at launch. The burn record carries
/// both values and the holder picks them, so nothing else ties the chain that
/// selects the Bridge's route and commission policy to the endpoint that
/// receives the send. A direct release has no `dstEid` and needs no pair.
pub fn validate_lz_route(
    release: &ReleaseIdentity,
    routes: &[crate::config::LzRoute],
) -> Result<()> {
    let Some(eid) = release.dst_eid else {
        return Ok(());
    };
    let chain = u64::try_from(release.destination_chain_id).ok();
    if chain.is_some_and(|chain_id| {
        routes
            .iter()
            .any(|r| r.chain_id == chain_id && r.eid == eid)
    }) {
        return Ok(());
    }
    Err(EnclaveError::CrossCheck(format!(
        "LayerZero route not allowed: destinationChainId {} with dstEid {eid} is not in the launch route list",
        release.destination_chain_id
    )))
}

/// Source-burn bind: `sourceBurnTxId` must be the RGB OpId of
/// the settling transition, which [`validate_funds_out_amount`] reads.
///
/// On chain, `sourceBurnTxId` is the only `burnId` input that identifies the
/// burn. `Bridge.fundsOut` and `rebalanceLiquidity` hash it into the
/// `BURN_TYPEHASH` key and reject zero, but cannot verify it. The enclave
/// attests it. A new id would give a paid burn a new `burnId`. This bind maps
/// one validated burn to one id.
///
/// `op_id` is the 64-char hex form of the 32-byte OpId. The calldata word must
/// equal those bytes.
pub fn validate_funds_out_source_burn_tx_id(
    release: &ReleaseIdentity,
    validated: &ValidatedConsignment,
) -> Result<()> {
    if validated.settling_transition.is_none() {
        return Err(EnclaveError::CrossCheck(
            "fundsOut requires a consignment with at least one transition".into(),
        ));
    }
    // The OpId of the settling transition, which validation decodes from the
    // id the inspection reports for it, so this bind cannot name one burn and
    // pay another.
    let expected = validated.settling_op_id.ok_or_else(|| {
        EnclaveError::CrossCheck(
            "fundsOut requires the validated OpId of the settling burn, but the consignment \
             summary carries none - refusing to sign"
                .into(),
        )
    })?;
    let cited: [u8; 32] = release.source_burn_tx_id;

    // The Bridge also rejects zero (`ZeroSourceBurnTxId`). Refuse here, so the
    // enclave does not attest an intent that cannot settle.
    if cited == [0u8; 32] {
        return Err(EnclaveError::CrossCheck(
            "fundsOut sourceBurnTxId is zero: the calldata must carry the RGB OpId of the \
             transition being settled"
                .into(),
        ));
    }
    if cited != expected {
        return Err(EnclaveError::CrossCheck(format!(
            "fundsOut sourceBurnTxId mismatch: calldata cites 0x{}, but the validated \
             consignment's settling transition is OpId 0x{} - refusing to sign",
            hex::encode(cited),
            hex::encode(expected)
        )));
    }
    Ok(())
}

/// Settlement bind for the BFA burn flow: `settlementData` must cite exactly
/// the deposits behind the burn's mint ancestry.
///
/// `RgbSettlementModule.beforeFundsOut` decodes `settlementData` as
/// `abi.encode(bytes32[] operationIds)` and requires a `FundsIn` record for
/// each id, but does not know which deposits are behind a burn. Each id hashes
/// its deposit's netAmount, so no amounts are cited. The enclave derives one
/// deposit id per ancestry mint from its lockId, `LockId(opid, witness txid)`
/// ([`crate::networks::evm::events::derived_lock`]), without reading the
/// chain. `beforeFundsOut` enforces that deposit's existence, so the release
/// route must use `RgbSettlementModule`.
/// The cited set must equal the derived ancestry, id for id.
///
/// Exact set equality, canonical encoding, and strictly ascending
/// `operationId` order, which also refuses duplicates. `burnId` does not hash
/// `settlementData`, so replay safety does not rest on this order.
/// An empty lock set refuses: each signable
/// asset is bridged, so such a burn settles nothing.
pub fn validate_funds_out_settlement(
    release: &ReleaseIdentity,
    locks: &[crate::networks::rgb::validation::VerifiedLock],
) -> Result<()> {
    use alloy_primitives::B256;
    use alloy_sol_types::SolValue;

    type Settlement = (Vec<B256>,);

    if locks.is_empty() {
        return Err(EnclaveError::CrossCheck(
            "fundsOut settles no verified deposit: the burn's mint ancestry carries no EVM lock \
             this enclave verified - refusing to sign"
                .into(),
        ));
    }

    let decoded: Settlement = Settlement::abi_decode_params_validate(&release.settlement_data)
        .map_err(|e| {
            EnclaveError::CrossCheck(format!("fundsOut settlementData does not decode: {e}"))
        })?;
    if decoded.abi_encode_params() != release.settlement_data {
        return Err(EnclaveError::CrossCheck(
            "fundsOut settlementData is not canonically encoded".into(),
        ));
    }
    let ids = &decoded.0;

    // One byte form per id set. The bridge sorts the same way
    // (`sortSettlementIDs`), and so does `bytes32 <` in Solidity.
    if ids.windows(2).any(|w| w[0] >= w[1]) {
        return Err(EnclaveError::CrossCheck(
            "fundsOut settlementData operationIds are not strictly ascending (reordered or \
             repeated deposit) - refusing to sign"
                .into(),
        ));
    }

    let cited: Vec<[u8; 32]> = ids.iter().map(|id| id.0).collect();

    let mut expected: Vec<[u8; 32]> = locks.iter().map(|lock| lock.operation_id).collect();
    expected.sort();
    expected.dedup();

    if cited != expected {
        return Err(EnclaveError::CrossCheck(format!(
            "fundsOut settlementData mismatch: calldata cites {} deposit(s), the burn's verified \
             mint ancestry has {} - every operationId must match",
            cited.len(),
            expected.len()
        )));
    }
    Ok(())
}

/// One `(height, commitmentHash)` pair of the finality proof.
#[derive(Debug, Clone, Copy)]
struct ProofBlock {
    height: u32,
    /// BtcRelay's `keccak256` of its 160-byte record at `height`, as the
    /// calldata carries it.
    commitment: [u8; 32],
}

/// BtcRelay agreement and consignment source-block bind (spec P8).
/// Before a `fundsOut` is signed:
///
/// 1. Find the block of the settling burn's witness tx from where validation
///    placed it, not from the calldata.
/// 2. Require a header there. This proves the TEE is in sync.
/// 3. Require the calldata `proof` to name that height.
/// 4. Require both commitment words to equal the relay record that the
///    enclave builds from its own chain ([`relay_record`]), and every witness
///    of the consignment `min_confirmations` deep at `latest`, so the relay
///    covers each block and its confirmations (`assert_witnesses_within_relay`).
///
/// The `proof` slot is `abi.encode(uint256 sourceHeight, bytes32 sourceCommit,
/// uint256 latestHeight, bytes32 latestCommit)` (`RGBVerifier` proof `abi.decode`).
/// `source` holds the burn/transfer. `latest` is the relay tip. `latest` must
/// be within `MAX_RELAY_TIP_LAG_BLOCKS` of the enclave tip, so freshness does
/// not depend on a relay that the host also feeds. An empty `proof` is refused.
///
/// `RGBVerifier` checks each commitment by height only. Step 4 proves that the
/// relay holds the enclave's block at that height.
///
/// Step 4 depends on the operator [`BtcRelayMode`] (`BTC_RELAY_MODE`):
///
/// - [`Required`](BtcRelayMode::Required): the default, and the only mode a
///   production policy boots with. Both words must match. A zero word is
///   refused, because the bridge sends zeros only when it has no relay.
/// - [`None`](BtcRelayMode::None): no BtcRelay, on a local stand or a
///   public-Signet image. Both words must be zero, and no compare occurs. A
///   non-zero word means the bridge and the enclave disagree about the relay,
///   so it is refused.
///
/// Steps 1-3 run in both modes. No build flag affects the choice.
///
/// Order is cheapest first. The calldata decode and `latest` checks run
/// before the anchor resolution, which reads the chain and confirms the
/// witness block again. The commitment checks run last, because they sum the work of
/// each header above the checkpoint.
pub fn verify_btc_relay_agreement(
    release: &ReleaseIdentity,
    validated: &ValidatedConsignment,
    chain: &HeaderChain,
    pins: &ChainPins,
    mode: BtcRelayMode,
    min_confirmations: u32,
) -> Result<()> {
    let (source, latest) = decode_funds_out_proof(release)?;

    // The tip cannot be below the block it buries. Check it here for a clear
    // error, not a header-lookup failure.
    if latest.height < source.height {
        return Err(EnclaveError::Spv(format!(
            "fundsOut BtcRelay check: proof latest height {} is below source height {} - \
             the relay tip cannot precede the block that packaged the burn",
            latest.height, source.height
        )));
    }

    assert_header_present(chain, &latest, "latest")?;
    // Pin the relay's `latest` header too. A reorg that replaces it removes
    // the freshness this check proved. The check proved presence: depth 1.
    pins.pin(chain, latest.height, 1)?;

    // `latest` must be near the tip. Else it proves only that a block existed,
    // and the relay can be far behind.
    let lag = chain.tip_height().saturating_sub(latest.height);
    if lag > MAX_RELAY_TIP_LAG_BLOCKS {
        return Err(EnclaveError::Spv(format!(
            "fundsOut BtcRelay check: proof latest height {} is {lag} blocks below the \
             enclave tip {} (max {MAX_RELAY_TIP_LAG_BLOCKS}) - the relay's view is too \
             stale to prove freshness",
            latest.height,
            chain.tip_height()
        )));
    }

    let anchor = resolve_consignment_anchor(validated, chain, min_confirmations)?;
    pins.pin(chain, anchor.height, min_confirmations)?;
    if source.height != anchor.height {
        return Err(EnclaveError::CrossCheck(format!(
            "fundsOut source block mismatch: calldata proof cites height {}, but the \
             witness tx {} of the settling burn is anchored at height {} (enclave header hash \
             {}) - refusing to sign",
            source.height,
            hex::encode(anchor.txid),
            anchor.height,
            hex::encode(anchor.commitment),
        )));
    }

    let zero = |b: &ProofBlock| b.commitment == [0u8; 32];
    match mode {
        BtcRelayMode::Required => {
            for (block, label) in [(&source, "source"), (&latest, "latest")] {
                if zero(block) {
                    return Err(EnclaveError::CrossCheck(format!(
                        "fundsOut relay proof carries a zero {label} commitment at height {}: the \
                         bridge has no BtcRelay configured, but this enclave runs with \
                         {}=required - refusing to sign",
                        block.height,
                        crate::config::BTC_RELAY_MODE_ENV
                    )));
                }
            }
            assert_relay_commitment(chain, &source, "source")?;
            assert_relay_commitment(chain, &latest, "latest")?;
            // After the `latest` compare, so that a wrong word is named as such.
            assert_witnesses_within_relay(validated, &latest, min_confirmations)
        }
        BtcRelayMode::None => {
            for (block, label) in [(&source, "source"), (&latest, "latest")] {
                if !zero(block) {
                    return Err(EnclaveError::CrossCheck(format!(
                        "fundsOut relay proof carries a {label} commitment 0x{} at height {}, but \
                         this enclave runs with {}=none (no BtcRelay on this stand): the bridge \
                         and the enclave disagree about the relay - refusing to sign",
                        hex::encode(block.commitment),
                        block.height,
                        crate::config::BTC_RELAY_MODE_ENV
                    )));
                }
            }
            tracing::warn!(
                source_height = source.height,
                latest_height = latest.height,
                "fundsOut relay commitment compare skipped ({}=none): heights, anchor and \
                 freshness bound only",
                crate::config::BTC_RELAY_MODE_ENV
            );
            Ok(())
        }
    }
}

/// Refuses a consignment with a witness less than `min_confirmations` deep
/// at the proof's `latest` block.
///
/// The `latest` commitment covers its header and so, by hash linkage, every
/// header below it: those blocks are in the relay's chain. A block above it
/// is only in the headers the parent sent. RGB validation does not require a
/// transfer's witness to be mined before the witness of a later transfer, so
/// an older transfer can sit in such a block, or have its confirmations
/// there, mined in private. RGBVerifier bounds the depth of `latest` from
/// above only, so it can be the relay tip, and the enclave counts each
/// confirmation within it. A later relay block in the proof covers more.
fn assert_witnesses_within_relay(
    validated: &ValidatedConsignment,
    latest: &ProofBlock,
    min_confirmations: u32,
) -> Result<()> {
    let deepest_allowed = u64::from(latest.height) + 1;
    if let Some(block) = validated
        .witness_blocks
        .iter()
        .find(|block| u64::from(block.height) + u64::from(min_confirmations) > deepest_allowed)
    {
        // The bridge matches "at height N, above the relay latest height M" and
        // waits for the relay to reach N.
        return Err(EnclaveError::CrossCheck(format!(
            "witness tx {} at height {} has {min_confirmations} confirmations at height {}, above \
             the relay latest height {} - the relay does not cover its confirmations, refusing to \
             sign (a proof with a later latest block covers it)",
            hex::encode(block.txid),
            block.height,
            (u64::from(block.height) + u64::from(min_confirmations)).saturating_sub(1),
            latest.height
        )));
    }
    Ok(())
}

/// Refuses unless the calldata commitment is `keccak256` of the relay record
/// that the enclave builds at that height.
///
/// The relay deploy does not check the timestamps and `lastDiffAdjustment` of
/// its checkpoint record. If they are wrong, its records are wrong for ten
/// blocks or up to the next epoch start. The enclave refuses there (fail
/// closed).
fn assert_relay_commitment(chain: &HeaderChain, block: &ProofBlock, label: &str) -> Result<()> {
    let expected = alloy_primitives::keccak256(relay_record(chain, block.height)?).0;
    if block.commitment != expected {
        return Err(EnclaveError::CrossCheck(format!(
            "fundsOut relay commitment mismatch at {label} height {}: calldata 0x{}, enclave \
             record 0x{}: the relay does not hold the enclave's block there, refusing to sign",
            block.height,
            hex::encode(block.commitment),
            hex::encode(expected),
        )));
    }
    Ok(())
}

/// Builds the BtcRelay 160-byte `StoredBlockHeader` record from the enclave chain.
///
/// Refuses heights that need a block below the checkpoint. The relay sets those
/// values at deploy and does not check them, so the enclave cannot know them.
fn relay_record(chain: &HeaderChain, height: u32) -> Result<[u8; 160]> {
    let cp = chain.checkpoint();
    let header = chain.header_at(height).ok_or_else(|| {
        EnclaveError::Spv(format!(
            "fundsOut relay record: no header at height {height} (checkpoint {}, tip {})",
            cp.height,
            chain.tip_height()
        ))
    })?;
    let cp_work = cp.chain_work.ok_or_else(|| {
        EnclaveError::Spv(format!(
            "fundsOut relay record: the checkpoint at height {} has no chainwork, so the enclave \
             cannot rebuild relay records. Set the fifth field of {}. Refusing to sign",
            cp.height,
            crate::networks::rgb::spv::checkpoint::CHECKPOINT_ENV
        ))
    })?;

    let epoch_start = height - height % crate::networks::rgb::spv::validation::RETARGET_INTERVAL;
    if height < cp.height + 10 || epoch_start < cp.height {
        return Err(EnclaveError::Spv(format!(
            "fundsOut relay record at height {height} needs the times of blocks {}..{height} \
             and of epoch start {epoch_start}, but the enclave holds no block below its \
             checkpoint at height {} - refusing to sign",
            height.saturating_sub(10),
            cp.height
        )));
    }
    // The chain holds every height above the checkpoint. The checkpoint gives
    // only its time.
    let time_at = |h: u32| chain.header_at(h).map_or(cp.time, |header| header.time);

    let work = (cp.height + 1..=height)
        .filter_map(|h| chain.header_at(h))
        .fold(bitcoin::Work::from_be_bytes(cp_work), |w, h| w + h.work());

    let mut record = [0u8; 160];
    record[..80].copy_from_slice(&bitcoin::consensus::serialize(header));
    record[80..112].copy_from_slice(&work.to_be_bytes());
    record[112..116].copy_from_slice(&height.to_be_bytes());
    record[116..120].copy_from_slice(&time_at(epoch_start).to_be_bytes());
    for (i, h) in (height - 10..height).enumerate() {
        record[120 + 4 * i..124 + 4 * i].copy_from_slice(&time_at(h).to_be_bytes());
    }
    Ok(record)
}

/// The Bitcoin block anchoring the witness tx of a consignment's settling burn.
#[derive(Debug, Clone, Copy)]
struct ConsignmentAnchor {
    height: u32,
    /// Block hash in display (big-endian) order, as the calldata carries it.
    commitment: [u8; 32],
    /// Witness txid, display order. Error messages only.
    txid: [u8; 32],
}

/// Finds that block from trusted evidence only: the txid from the consignment
/// that validation accepted, the height its SPV proof was checked at, and the
/// hash from the enclave header chain. Nothing comes from the calldata. If no
/// header is at that height, the enclave is behind, so it refuses.
///
/// The block is confirmed again here. The earlier `validate_source_chain` pass
/// held a different header-chain lock. A concurrent `SubmitHeaders` reorg can
/// replace the header between the two: it goes up to `MAX_REORG_DEPTH`
/// blocks, which can be more than `SPV_MIN_CONFIRMATIONS`. Inclusion and
/// header hash must come from one view.
fn resolve_consignment_anchor(
    validated: &ValidatedConsignment,
    chain: &HeaderChain,
    min_confirmations: u32,
) -> Result<ConsignmentAnchor> {
    use bitcoin::hashes::Hash as _;

    let witness_txid = validated.settling_witness_txid.ok_or_else(|| {
        EnclaveError::CrossCheck(
            "fundsOut requires a consignment with at least one witness bundle, but the validated \
             consignment has no settling witness txid - refusing to sign"
                .into(),
        )
    })?;
    // `WitnessBlock.txid` is display order; `Txid::to_byte_array` is internal.
    let mut txid: [u8; 32] = witness_txid.to_byte_array();
    txid.reverse();

    // Validation places every witness, so a miss means two views disagree.
    let block = validated
        .witness_blocks
        .iter()
        .find(|block| block.txid == txid)
        .ok_or_else(|| {
            EnclaveError::Spv(format!(
                "fundsOut source block: validation placed the witness tx {} of the settling \
                 burn in no block - cannot determine the block that anchors it",
                hex::encode(txid)
            ))
        })?;

    // The same header the proof was checked against, at depth, under this
    // lock guard (see the reorg note above).
    spv_crosscheck::confirm_witness_block(chain, block, min_confirmations)?;
    let mut commitment = block.hash;
    commitment.reverse();

    Ok(ConsignmentAnchor {
        height: block.height,
        commitment,
        txid,
    })
}

/// Hash of the enclave header at `height`, in display (big-endian) order, as
/// calldata `commitmentHash` words carry it. `None` if the enclave has no
/// header there (at or below the checkpoint, or above the tip).
fn display_hash_at(chain: &HeaderChain, height: u32) -> Option<[u8; 32]> {
    use bitcoin::hashes::Hash as _;

    let mut display: [u8; 32] = chain.header_at(height)?.block_hash().to_byte_array();
    display.reverse();
    Some(display)
}

/// Confirms that the enclave header chain has a header at the proof height.
fn assert_header_present(chain: &HeaderChain, block: &ProofBlock, label: &str) -> Result<()> {
    display_hash_at(chain, block.height)
        .map(|_| ())
        .ok_or_else(|| {
            let tip = chain.tip_height();
            let detail = format!(
                "fundsOut BtcRelay check: no header at {label} block height {} \
                 (chain tip = {tip}) - the enclave is behind the chain and cannot confirm the \
                 block the calldata names",
                block.height
            );
            // At or below the checkpoint no header comes, so only above the tip is a wait.
            if block.height > tip {
                EnclaveError::HeadersPending {
                    required_tip: block.height,
                    tip,
                    detail,
                }
            } else {
                EnclaveError::Spv(detail)
            }
        })
}

/// Number of bytes in the finality proof: four ABI words.
const FUNDS_OUT_PROOF_LEN: usize = 4 * 32;

/// Maximum distance of the calldata `latest` block below the enclave tip.
/// Without a bound, a listener can send a very old block, and the freshness
/// check proves nothing.
///
/// Equal to `MAX_REORG_DEPTH`. This is more than the relay posting interval,
/// and the enclave does not reorg deeper. It is an alias, so the two values
/// cannot drift. The host cannot change it.
const MAX_RELAY_TIP_LAG_BLOCKS: u32 = crate::networks::rgb::spv::chain::MAX_REORG_DEPTH;

/// Decodes the `fundsOut` `proof` slot into its `(source, latest)` block pair.
/// An empty slot is refused, because the anchor then has nothing to bind to.
fn decode_funds_out_proof(release: &ReleaseIdentity) -> Result<(ProofBlock, ProofBlock)> {
    let proof = &release.proof;
    if proof.is_empty() {
        return Err(EnclaveError::CrossCheck(
            "fundsOut proof is empty: the calldata must carry the finality proof - \
             abi.encode(uint256 sourceHeight, bytes32 sourceCommit, uint256 latestHeight, \
             bytes32 latestCommit) - so the enclave can bind it to the consignment's \
             anchoring block"
                .into(),
        ));
    }
    if proof.len() != FUNDS_OUT_PROOF_LEN {
        return Err(EnclaveError::CrossCheck(format!(
            "fundsOut proof must be abi.encode(uint256 sourceHeight, bytes32 sourceCommit, \
             uint256 latestHeight, bytes32 latestCommit) = {FUNDS_OUT_PROOF_LEN} bytes, got {}",
            proof.len()
        )));
    }

    let source = ProofBlock {
        height: proof_height(&proof[0..32], "sourceHeight")?,
        commitment: proof[32..64]
            .try_into()
            .expect("32-byte slice always converts"),
    };
    let latest = ProofBlock {
        height: proof_height(&proof[64..96], "latestHeight")?,
        commitment: proof[96..128]
            .try_into()
            .expect("32-byte slice always converts"),
    };

    Ok((source, latest))
}

/// Reads one proof height word as a `u32`. A larger value is rejected, not
/// truncated.
fn proof_height(word: &[u8], field: &str) -> Result<u32> {
    if word[..28].iter().any(|&b| b != 0) {
        return Err(EnclaveError::CrossCheck(format!(
            "fundsOut proof {field} exceeds u32 range"
        )));
    }
    let mut buf = [0u8; 4];
    buf.copy_from_slice(&word[28..32]);
    Ok(u32::from_be_bytes(buf))
}

#[cfg(test)]
mod tests;
