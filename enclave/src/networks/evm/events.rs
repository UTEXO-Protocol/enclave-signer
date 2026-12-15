//! In-enclave verification of the EVM `FundsIn` deposit event for an
//! EVM -> RGB `Sign`.
//!
//! An EVM -> RGB `Sign` mints RGB against an EVM deposit. The enclave does
//! not trust the listener `event_valid` / `event_finalized` flags. It
//! gets the deposit receipt over an in-enclave EVM RPC. It checks that the
//! pinned bridge contract emitted a `BridgeFundsIn` log with the claimed
//! amount, in the canonical chain at or below the configured RPC block tag.
//! Each predicate fails closed.
//!
//! Trust boundary: the untrusted host relays the RPC over vsock, but TLS ends
//! inside the enclave with a pinned CA and host. The host can withhold a
//! receipt (fail closed) but cannot forge one. The RPC operator stays trusted.
//!
//! The module does not match the raw log from the listener. It pins the
//! contract from config and decodes the fields (`operationId`,
//! gross/net/commission) itself.
//!
//! `BridgeFundsIn.operationId` and the RGB lockId are different identifiers.
//! For BFA mints, the caller also verifies the receipt's `FundsIn` lockId
//! (`LockId(opid, witness txid)`) against the mint transition and its tx.
//! Amounts must fit the proto's `u64` fields.
//! Larger values fail (see [`extract_uint256_as_u64`]).

use attestation_verify::EvmFinalityTag;
use sha3::{Digest, Keccak256};

use crate::error::{EnclaveError, Result};
use crate::networks::rgb::validation::VerifiedLock;

/// Reads a uint256 ABI word at a byte offset as u64. Fails if the data is too
/// short or the value is more than u64.
fn extract_uint256_as_u64(data: &[u8], offset: usize) -> Result<u64> {
    let end = offset
        .checked_add(32)
        .ok_or_else(|| EnclaveError::CrossCheck(format!("log data offset {offset} overflows")))?;
    if data.len() < end {
        return Err(EnclaveError::CrossCheck(format!(
            "log data too short: need {} bytes, got {}",
            end,
            data.len()
        )));
    }
    let slot = &data[offset..end];
    if slot[..24].iter().any(|&b| b != 0) {
        return Err(EnclaveError::CrossCheck(
            "uint256 value exceeds u64 range".into(),
        ));
    }
    let mut buf = [0u8; 8];
    buf.copy_from_slice(&slot[24..32]);
    Ok(u64::from_be_bytes(buf))
}

/// Canonical `BridgeFundsIn` signature, verbatim from `bridge-smart-contracts`
/// `IBridge.sol`. A stale signature matches zero logs, and each deposit then
/// reports "no BridgeFundsIn log".
///
/// The enclave does not decode `bytes settlementData`, but it is part of the
/// signature and thus of `topic0`.
pub(crate) const BRIDGE_FUNDS_IN_SIG: &str =
    "BridgeFundsIn(bytes32,bytes32,address,bytes32,uint256,\
     uint256,uint256,uint256,uint256,uint256,string,bytes)";

/// `operationId` is `topic1` (topic0 is the event signature itself).
const BFI_OPERATION_ID_TOPIC: usize = 1;

/// Byte offsets of the NON-INDEXED `BridgeFundsIn` data words (each 32 bytes).
/// Order: authorizationNonce, amount(gross), netAmount, tokenCommission,
/// nativeCommission, sourceChainId, destinationChainId, <string offset>,
/// <settlementData offset>.
///
/// Another `BridgeFundsIn` signature also decodes plausible amounts at these
/// offsets, so a test pins topic0.
const BFI_AMOUNT_OFF: usize = 32;
const BFI_NET_AMOUNT_OFF: usize = 64;
const BFI_TOKEN_COMMISSION_OFF: usize = 96;
const BFI_DEST_CHAIN_ID_OFF: usize = 192;
/// Word 7: the byte offset of the `string destinationAddress` tail, not the
/// string itself.
const BFI_DEST_ADDRESS_HEAD_OFF: usize = 224;
/// Maximum decoded `destinationAddress` length. `Bridge.sol` caps it at 512
/// on chain. This cap bounds the parse of a relayed receipt.
const BFI_MAX_DEST_ADDRESS_LEN: usize = 2048;
/// 7 static words + 2 dynamic-tail offset words (`destinationAddress`,
/// `settlementData`) must be present. The `settlementData` tail is not read.
const BFI_MIN_DATA_LEN: usize = 9 * 32;

/// Bridge `FundsIn` signature. The sender and the RGB lockId are indexed; the
/// uint64 amount is the one data word.
pub(crate) const FUNDS_IN_SIG: &str = "FundsIn(address,uint256,uint64)";

/// One decoded EVM log. It is enclave-local, so no RPC-client types leave this
/// module, and unit tests need no live RPC.
#[derive(Debug, Clone)]
pub struct LogEntry {
    pub address: [u8; 20],
    pub topics: Vec<[u8; 32]>,
    pub data: Vec<u8>,
}

/// The transaction receipt fields that the predicate needs.
#[derive(Debug, Clone)]
pub struct ReceiptData {
    /// Post-Byzantium receipt status: `true` == success (`0x1`).
    pub status_success: bool,
    /// Block that contains the tx (for finality inclusion).
    pub block_number: u64,
    /// Hash of the block containing the tx, checked against the canonical chain.
    pub block_hash: [u8; 32],
    pub logs: Vec<LogEntry>,
}

/// A mined block returned by the pinned RPC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockData {
    pub number: u64,
    pub hash: [u8; 32],
}

/// Read-only EVM RPC calls that the predicate needs. A trait, so unit tests
/// inject synthetic receipts. [`AlloyEvmClient`] is the production impl.
pub trait EvmReceiptProvider {
    /// `eth_getTransactionReceipt`. `Ok(None)` == tx not mined / not found.
    fn get_transaction_receipt(&self, tx_hash: &[u8; 32]) -> Result<Option<ReceiptData>>;
    /// `eth_getBlockByNumber(tag, false)` for the configured finality tag.
    fn get_block_by_tag(&self, tag: EvmFinalityTag) -> Result<Option<BlockData>>;
    /// `eth_getBlockByNumber(number, false)` from the canonical chain.
    fn get_block_by_number(&self, number: u64) -> Result<Option<BlockData>>;
    /// `eth_chainId`: the chain the node itself is on.
    fn get_chain_id(&self) -> Result<u64>;
    /// `eth_call` of `data` to `to` at block `block`. Empty when `to` has no
    /// code. The default refuses, so a provider without it fails closed.
    fn call(&self, to: &[u8; 20], data: &[u8], block: u64) -> Result<Vec<u8>> {
        let _ = (to, data, block);
        Err(EnclaveError::CrossCheck(
            "evm-rpc: this provider makes no eth_call - refusing to sign".into(),
        ))
    }
}

/// keccak256 of an event signature -> its `topic0`.
fn event_topic0(sig: &str) -> [u8; 32] {
    Keccak256::digest(sig.as_bytes()).into()
}

/// `topic0` of the two events that select logs. Hashed once, because each log
/// uses them and the BFA path loops over a full mint ancestry.
static BRIDGE_FUNDS_IN_TOPIC0: std::sync::LazyLock<[u8; 32]> =
    std::sync::LazyLock::new(|| event_topic0(BRIDGE_FUNDS_IN_SIG));
static FUNDS_IN_TOPIC0: std::sync::LazyLock<[u8; 32]> =
    std::sync::LazyLock::new(|| event_topic0(FUNDS_IN_SIG));

/// Verifies the `FundsIn` deposit for an EVM -> RGB `Sign`.
///
/// Selects the `BridgeFundsIn` with the request's operationId. Other deposits in
/// the tx are ignored.
///
/// Fails closed on: a missing or failed receipt, no log with that operationId,
/// two logs with that operationId, a field mismatch, an on-chain value above
/// `u64`, a receipt above the configured finality head, or a noncanonical
/// receipt block. The caller then refuses to sign.
///
/// `bridge_contract` and `finality_tag` come from PINNED config, never the request.
/// `expected_*` are the listener request fields that this function
/// checks against the chain.
///
/// `expected_operation_id` is mandatory: exactly 32 bytes, or refuse. Empty is an
/// error, not a skipped comparison.
#[cfg(evm_to_rgb)]
pub fn verify_funds_in_event(
    provider: &dyn EvmReceiptProvider,
    bridge_contract: &[u8; 20],
    finality_tag: EvmFinalityTag,
    evm_tx_hash: &[u8; 32],
    expected_operation_id: &[u8],
    expected_gross_amount: u64,
    expected_commission: u64,
) -> Result<()> {
    let expected_id = <&[u8; 32]>::try_from(expected_operation_id).map_err(|_| {
        EnclaveError::CrossCheck(format!(
            "FundsIn expected operationId must be exactly 32 bytes (the contract-derived \
             BridgeFundsIn.operationId from indexed topic1), got {}",
            expected_operation_id.len()
        ))
    })?;
    // Snapshot the configured head before reading the receipt, so an advancing
    // head cannot make an earlier receipt from another fork eligible.
    let head = fetch_finality_block(provider, finality_tag)?;
    // 1/2. The receipt must exist and the deposit tx must have succeeded.
    let receipt = fetch_successful_receipt(provider, evm_tx_hash)?;

    // 3/4. Find the one log from the pinned bridge contract with the request's
    //      operationId. Other deposits in the tx are ignored. No fallback to
    //      plain `FundsIn`: it carries an RGB lockId, a different id-space.
    let log = select_unique_log(
        &receipt,
        bridge_contract,
        &BRIDGE_FUNDS_IN_TOPIC0,
        BFI_OPERATION_ID_TOPIC,
        expected_id,
        None,
        "BridgeFundsIn",
        evm_tx_hash,
    )?;

    // 5/6/7. Bind operationId and amounts from the log of the pinned bridge
    //        contract.
    let BridgeFundsInRecord {
        operation_id,
        gross,
        net,
        commission,
        ..
    } = decode_bridge_funds_in(log)?;

    if expected_id != &operation_id {
        return Err(EnclaveError::CrossCheck(format!(
            "FundsIn operationId mismatch: on-chain 0x{} != request 0x{}",
            hex::encode(operation_id),
            hex::encode(expected_operation_id)
        )));
    }

    check_eq("amount", gross, expected_gross_amount)?;
    check_eq("tokenCommission", commission, expected_commission)?;

    // Equal, not bounded. A mint issues exactly gross - commission (M5), and
    // its deposit id hashes that amount. A deposit that nets less, as a
    // fee-on-transfer token does, backs no mint, so refuse it before any RGB
    // work.
    let expected_net = gross.checked_sub(commission).ok_or_else(|| {
        EnclaveError::CrossCheck(format!(
            "BridgeFundsIn commission ({commission}) exceeds gross amount ({gross})"
        ))
    })?;
    if net != expected_net {
        return Err(EnclaveError::CrossCheck(format!(
            "BridgeFundsIn netAmount ({net}) != gross - commission ({expected_net}) - a mint \
             issues exactly gross - commission, so this deposit backs no mint"
        )));
    }

    // 8. Canonical inclusion, with the same tagged head rechecked afterward.
    check_finality_inclusion(provider, finality_tag, &head, &receipt)?;
    check_finality_snapshot(provider, finality_tag, &head)?;

    tracing::info!(
        tx = %hex::encode(evm_tx_hash),
        operation_id = %hex::encode(operation_id),
        "FundsIn event independently verified in-enclave"
    );
    Ok(())
}

/// The fields of one `BridgeFundsIn` log from the pinned emitter. Only the
/// mint direction reads them. Each role runs the decoder on a receipt in its
/// validator child ([`decode_deposit_logs`]).
struct BridgeFundsInRecord {
    operation_id: [u8; 32],
    #[cfg(evm_to_rgb)]
    gross: u64,
    net: u64,
    #[cfg(evm_to_rgb)]
    commission: u64,
    dest_chain_id: u64,
    destination_address: String,
}

/// Decodes a `BridgeFundsIn` log. The indexed `operationId` is in topic1. All
/// other fields are in `data`. Callers must first select `log` by pinned
/// emitter and topic0.
fn decode_bridge_funds_in(log: &LogEntry) -> Result<BridgeFundsInRecord> {
    let operation_id = *log
        .topics
        .get(BFI_OPERATION_ID_TOPIC)
        .ok_or_else(|| {
            EnclaveError::CrossCheck(format!(
                "BridgeFundsIn log has {} topic(s); operationId is expected in topic{BFI_OPERATION_ID_TOPIC}",
                log.topics.len()
            ))
        })?;
    if log.data.len() < BFI_MIN_DATA_LEN {
        return Err(EnclaveError::CrossCheck(format!(
            "BridgeFundsIn data too short: {} bytes (need {BFI_MIN_DATA_LEN})",
            log.data.len()
        )));
    }
    let gross = decode_u64_word(&log.data, BFI_AMOUNT_OFF, "amount")?;
    let net = decode_u64_word(&log.data, BFI_NET_AMOUNT_OFF, "netAmount")?;
    let commission = decode_u64_word(&log.data, BFI_TOKEN_COMMISSION_OFF, "tokenCommission")?;
    // The burn signer keeps neither value, but its decoder refuses the same logs.
    #[cfg(not(evm_to_rgb))]
    let _ = (gross, commission);
    Ok(BridgeFundsInRecord {
        operation_id,
        #[cfg(evm_to_rgb)]
        gross,
        net,
        #[cfg(evm_to_rgb)]
        commission,
        dest_chain_id: decode_u64_word(&log.data, BFI_DEST_CHAIN_ID_OFF, "destinationChainId")?,
        destination_address: decode_abi_string(
            &log.data,
            BFI_DEST_ADDRESS_HEAD_OFF,
            "destinationAddress",
        )?,
    })
}

/// Reads a 32-byte ABI word at `offset` in `data` as a `u64`, with a field
/// name in the error. A value above `u64` is rejected, not truncated.
fn decode_u64_word(data: &[u8], offset: usize, field: &str) -> Result<u64> {
    extract_uint256_as_u64(data, offset).map_err(|e| {
        EnclaveError::CrossCheck(format!(
            "FundsIn {field}: {e} (the proto carries this field as u64; a larger on-chain value \
             is rejected, never truncated)"
        ))
    })
}

/// Decodes the ABI dynamic `string` whose head word is at `head_off`: an
/// offset into `data`, then a length word and the bytes, padded to 32.
///
/// Each bound is checked. A forged offset or length must fail, not read
/// adjacent memory or panic.
fn decode_abi_string(data: &[u8], head_off: usize, field: &str) -> Result<String> {
    let err = |m: String| EnclaveError::CrossCheck(format!("BridgeFundsIn {field}: {m}"));

    let word_at = |off: usize, what: &str| -> Result<usize> {
        let raw = extract_uint256_as_u64(data, off).map_err(|e| err(e.to_string()))?;
        usize::try_from(raw).map_err(|_| err(format!("{what} exceeds usize")))
    };

    let offset = word_at(head_off, "tail offset")?;
    let len_off = offset
        .checked_add(32)
        .ok_or_else(|| err("tail offset overflow".into()))?;
    // This check keeps `offset + 32` in range for the read below.
    if len_off > data.len() {
        return Err(err(format!(
            "tail offset {offset} is past the {} bytes of log data",
            data.len()
        )));
    }
    let len = word_at(offset, "tail length")?;
    if len > BFI_MAX_DEST_ADDRESS_LEN {
        return Err(err(format!(
            "tail length {len} exceeds the {BFI_MAX_DEST_ADDRESS_LEN}-byte cap"
        )));
    }
    let end = len_off
        .checked_add(len)
        .ok_or_else(|| err("tail length overflow".into()))?;
    if end > data.len() {
        return Err(err(format!(
            "tail claims {len} bytes at {len_off} but the log data is {} bytes",
            data.len()
        )));
    }
    String::from_utf8(data[len_off..end].to_vec())
        .map_err(|_| err("tail is not valid UTF-8".into()))
}

#[cfg(evm_to_rgb)]
fn check_eq(field: &str, got: u64, want: u64) -> Result<()> {
    if got != want {
        return Err(EnclaveError::CrossCheck(format!(
            "FundsIn {field} mismatch: on-chain {got} != request {want}"
        )));
    }
    Ok(())
}

/// Gets the receipt for `evm_tx_hash` and requires a successful tx. Both event
/// predicates use it: a withheld or reverted tx authorises nothing.
fn fetch_successful_receipt(
    provider: &dyn EvmReceiptProvider,
    evm_tx_hash: &[u8; 32],
) -> Result<ReceiptData> {
    let receipt = provider
        .get_transaction_receipt(evm_tx_hash)?
        .ok_or_else(|| {
            EnclaveError::CrossCheck(format!(
                "FundsIn receipt not found for tx 0x{} (not mined, or host withheld it) - refusing \
             to sign",
                hex::encode(evm_tx_hash)
            ))
        })?;
    if !receipt.status_success {
        return Err(EnclaveError::CrossCheck(format!(
            "FundsIn tx 0x{} reverted (receipt status != success)",
            hex::encode(evm_tx_hash)
        )));
    }
    Ok(receipt)
}

/// The one log from `emitter` with `topic0`, `id` at `topics[id_topic]` and
/// `data` when given. A look-alike contract cannot match. Zero or many matches
/// refuse.
#[allow(clippy::too_many_arguments)]
fn select_unique_log<'a>(
    receipt: &'a ReceiptData,
    emitter: &[u8; 20],
    topic0: &[u8; 32],
    id_topic: usize,
    id: &[u8; 32],
    data: Option<&[u8]>,
    event: &str,
    evm_tx_hash: &[u8; 32],
) -> Result<&'a LogEntry> {
    let candidates: Vec<&LogEntry> = receipt
        .logs
        .iter()
        .filter(|log| {
            log.address == *emitter
                && log.topics.first() == Some(topic0)
                && log.topics.get(id_topic) == Some(id)
                && data.is_none_or(|d| log.data == d)
        })
        .collect();
    if candidates.len() > 1 {
        return Err(EnclaveError::CrossCheck(format!(
            "ambiguous: multiple {event} logs with topic{id_topic} 0x{} from bridge contract \
             0x{} in tx 0x{} - refusing to guess which authorises this mint",
            hex::encode(id),
            hex::encode(emitter),
            hex::encode(evm_tx_hash)
        )));
    }
    candidates.first().copied().ok_or_else(|| {
        EnclaveError::CrossCheck(format!(
            "no {event} log with topic{id_topic} 0x{} from bridge contract 0x{} in tx 0x{}",
            hex::encode(id),
            hex::encode(emitter),
            hex::encode(evm_tx_hash)
        ))
    })
}

/// Read the configured head before fetching a receipt. Missing tags fail closed.
fn fetch_finality_block(
    provider: &dyn EvmReceiptProvider,
    tag: EvmFinalityTag,
) -> Result<BlockData> {
    provider.get_block_by_tag(tag)?.ok_or_else(|| {
        EnclaveError::CrossCheck(format!(
            "FundsIn {tag} block unavailable from RPC - refusing to sign"
        ))
    })
}

/// Require canonical inclusion at or below the previously observed tagged head.
/// The canonical lookup follows the head snapshot and receipt fetch, detecting
/// stale receipts for an orphaned block. The pinned RPC remains trusted.
fn check_finality_inclusion(
    provider: &dyn EvmReceiptProvider,
    tag: EvmFinalityTag,
    head: &BlockData,
    receipt: &ReceiptData,
) -> Result<()> {
    if receipt.block_number > head.number {
        if matches!(tag, EvmFinalityTag::Safe | EvmFinalityTag::Finalized) {
            return Err(EnclaveError::EvmFinalityPending {
                receipt_block: receipt.block_number,
                tag,
                finality_block: head.number,
            });
        }
        return Err(EnclaveError::CrossCheck(format!(
            "FundsIn receipt block {} is above RPC {tag} block {} - refusing to sign",
            receipt.block_number, head.number
        )));
    }
    let canonical = provider
        .get_block_by_number(receipt.block_number)?
        .ok_or_else(|| {
            EnclaveError::CrossCheck(format!(
                "FundsIn canonical block {} unavailable from RPC - refusing to sign",
                receipt.block_number
            ))
        })?;
    if canonical.number != receipt.block_number {
        return Err(EnclaveError::CrossCheck(format!(
            "FundsIn canonical block number mismatch: RPC returned {} for requested {} - \
             refusing to sign",
            canonical.number, receipt.block_number
        )));
    }
    if canonical.hash != receipt.block_hash {
        return Err(EnclaveError::CrossCheck(format!(
            "FundsIn receipt block hash does not match canonical block {} (reorg?) - \
             refusing to sign",
            receipt.block_number
        )));
    }
    if receipt.block_number == head.number && receipt.block_hash != head.hash {
        return Err(EnclaveError::CrossCheck(format!(
            "FundsIn receipt block hash does not match {tag} block snapshot (reorg?) - \
             refusing to sign"
        )));
    }
    Ok(())
}

/// Recheck the same tag after the receipt and canonical lookups. A reorg must
/// not combine an old head height with a receipt from another fork. If the
/// tagged head advanced, require the original block to remain canonical.
fn check_finality_snapshot(
    provider: &dyn EvmReceiptProvider,
    tag: EvmFinalityTag,
    initial: &BlockData,
) -> Result<()> {
    let current = fetch_finality_block(provider, tag)?;
    if current.number < initial.number {
        return Err(EnclaveError::CrossCheck(format!(
            "FundsIn {tag} block regressed from {} to {} during verification (reorg?) - \
             refusing to sign",
            initial.number, current.number
        )));
    }
    let original = if current.number == initial.number {
        current
    } else {
        provider
            .get_block_by_number(initial.number)?
            .ok_or_else(|| {
                EnclaveError::CrossCheck(format!(
                    "FundsIn original {tag} block {} unavailable from RPC - refusing to sign",
                    initial.number
                ))
            })?
    };
    if original != *initial {
        return Err(EnclaveError::CrossCheck(format!(
            "FundsIn {tag} block snapshot changed during verification (reorg?) - refusing to sign"
        )));
    }
    Ok(())
}

/// Runs the enclave's decoders of a deposit log on each log of `receipt`
/// with the `topic0` of `BridgeFundsIn` or `FundsIn`, whatever its emitter
/// and ids. The enclave decodes only the logs it selects, a subset of these.
/// A validator child runs it on a receipt before the enclave reads the
/// receipt (`capped_http::decode_as_enclave`).
pub(crate) fn decode_deposit_logs(receipt: &ReceiptData) {
    #[cfg(test)]
    crate::test_support::decoder_probe::reached("deposit-logs");
    for log in &receipt.logs {
        match log.topics.first() {
            Some(topic0) if topic0 == &*BRIDGE_FUNDS_IN_TOPIC0 => {
                let _ = decode_bridge_funds_in(log);
            }
            // The lockId only selects the log after its decode.
            Some(topic0) if topic0 == &*FUNDS_IN_TOPIC0 => {
                let _ = decode_funds_in(log, &[0; 32]);
            }
            _ => {}
        }
    }
}

/// `FundsIn` topic that holds the indexed lockId (the contract names it `rgbOpId`).
const FUNDS_IN_LOCK_ID_TOPIC: usize = 2;

/// Decodes a `FundsIn` log, binds it to `expected_lock_id`, and returns the amount.
///
/// Only one layout is accepted: topic0, the indexed sender and the indexed
/// `lockId` (the `LockId` digest bytes as a big-endian uint256), then the amount word.
fn decode_funds_in(log: &LogEntry, expected_lock_id: &[u8; 32]) -> Result<u64> {
    if log.topics.first() != Some(&*FUNDS_IN_TOPIC0) {
        return Err(EnclaveError::CrossCheck(
            "log is not a FundsIn event".into(),
        ));
    }
    if log.topics.len() != 3 || log.data.len() != 32 {
        return Err(EnclaveError::CrossCheck(
            "unexpected FundsIn event layout".into(),
        ));
    }
    let lock_id = log.topics[FUNDS_IN_LOCK_ID_TOPIC];
    let amount = extract_uint256_as_u64(&log.data, 0)?;
    if &lock_id != expected_lock_id {
        return Err(EnclaveError::CrossCheck(format!(
            "FundsIn lockId mismatch: on-chain 0x{} != the mint's 0x{}",
            hex::encode(lock_id),
            hex::encode(expected_lock_id)
        )));
    }
    Ok(amount)
}

/// `Bridge.RGB_MINT_DEPOSIT_TYPEHASH` preimage; bridge-utexo derives the same id.
/// The contract names this word `rgbOpId`; it holds the lockId.
const RGB_MINT_DEPOSIT_TYPEHASH_STR: &str = "UtexoRgbMintDeposit(address bridge,uint256 chainId,\
     address token,uint256 rgbNetwork,uint256 rgbOpId,uint256 netAmount)";

/// The `operationId` of the one deposit that can back a mint. Every input is
/// pinned or in the consignment, so no caller or RPC chooses it.
pub fn rgb_mint_deposit_id(
    cfg: &crate::config::BridgeConfig,
    lock_id: &[u8; 32],
    minted: u64,
) -> Result<[u8; 32]> {
    if cfg.token_contract == [0u8; 20] || cfg.chain_id == 0 {
        return Err(EnclaveError::CrossCheck(
            "TOKEN_CONTRACT and EVM_CHAIN_ID must be pinned to derive a mint's deposit id - \
             refusing to sign"
                .into(),
        ));
    }
    if minted == 0 {
        return Err(EnclaveError::CrossCheck(format!(
            "BFA mint of lockId 0x{} mints nothing, so no deposit can back it",
            hex::encode(lock_id)
        )));
    }

    let word = |value: u64| {
        let mut w = [0u8; 32];
        w[24..].copy_from_slice(&value.to_be_bytes());
        w
    };
    let address = |a: &[u8; 20]| {
        let mut w = [0u8; 32];
        w[12..].copy_from_slice(a);
        w
    };
    let mut hasher = Keccak256::new();
    hasher.update(Keccak256::digest(RGB_MINT_DEPOSIT_TYPEHASH_STR.as_bytes()));
    hasher.update(address(&cfg.funds_in_contract));
    hasher.update(word(cfg.chain_id));
    hasher.update(address(&cfg.token_contract));
    hasher.update(word(crate::networks::evm::RGB_CHAIN_ID));
    hasher.update(lock_id);
    hasher.update(word(minted));
    Ok(hasher.finalize().into())
}

/// The lock of a mint: its deposit id, with the minted units as net amount.
pub(crate) fn derived_lock(
    cfg: &crate::config::BridgeConfig,
    lock_id: [u8; 32],
    minted: u64,
) -> Result<VerifiedLock> {
    Ok(VerifiedLock {
        lock_id,
        minted,
        operation_id: rgb_mint_deposit_id(cfg, &lock_id, minted)?,
        net_amount: minted,
    })
}

/// Verifies the `FundsIn` lock that a BFA mint commits to. Returns the deposit.
///
/// Same fail-closed checks as [`verify_funds_in_event`] (receipt, success,
/// pinned emitter, canonical inclusion below the configured tag). The
/// `FundsIn` is selected by the RGB lockId, not by the bridge `operationId` (a
/// different id-space). `funds_in_contract` and `finality_tag` come from PINNED
/// config. `lock_id` and `minted` select the `FundsIn`, `operation_id` the
/// `BridgeFundsIn`, and `before_block` bounds their block. All come from the
/// committed mint and its tx (`MintFacts`).
///
/// The lock must also follow the RGB rule for a mint claim: a block before
/// `before_block`, with no lower bound (rgb-lib `mint_lock_status`). An RGB
/// receiver refuses any other lock, so a signed mint would strand the deposit.
///
/// The receipt must also have exactly one `BridgeFundsIn` from the pinned
/// contract with `operation_id` (from [`rgb_mint_deposit_id`]), and exactly one
/// `FundsIn` with `lock_id` and `minted` as amount. Other deposits in the tx
/// are ignored. That `BridgeFundsIn` must name the RGB network as its
/// destination chain, and no destination address. A later `fundsOut` must
/// cite its `operationId` in `settlementData` (see
/// `crosscheck::validate_funds_out_settlement`).
#[allow(clippy::too_many_arguments)]
pub fn verify_rgb_funds_in(
    provider: &dyn EvmReceiptProvider,
    funds_in_contract: &[u8; 20],
    finality_tag: EvmFinalityTag,
    evm_tx_hash: &[u8; 32],
    lock_id: &[u8; 32],
    operation_id: &[u8; 32],
    minted: u64,
    before_block: u64,
) -> Result<VerifiedLock> {
    let head = fetch_finality_block(provider, finality_tag)?;
    let receipt = fetch_successful_receipt(provider, evm_tx_hash)?;
    // The Bridge keys a deposit by lockId and net amount, so one tx can hold
    // several FundsIn with the mint's lockId. The minted amount tells them apart.
    let mut amount_word = [0u8; 32];
    amount_word[24..].copy_from_slice(&minted.to_be_bytes());
    let log = select_unique_log(
        &receipt,
        funds_in_contract,
        &FUNDS_IN_TOPIC0,
        FUNDS_IN_LOCK_ID_TOPIC,
        lock_id,
        Some(&amount_word),
        "FundsIn",
        evm_tx_hash,
    )?;
    let minted = decode_funds_in(log, lock_id)?;

    let bridge_log = select_unique_log(
        &receipt,
        funds_in_contract,
        &BRIDGE_FUNDS_IN_TOPIC0,
        BFI_OPERATION_ID_TOPIC,
        operation_id,
        None,
        "BridgeFundsIn",
        evm_tx_hash,
    )?;
    let BridgeFundsInRecord {
        operation_id,
        net: net_amount,
        dest_chain_id,
        destination_address,
        ..
    } = decode_bridge_funds_in(bridge_log)?;
    // FundsIn has no chain field, so the deposit's chain comes from BridgeFundsIn.
    if dest_chain_id != crate::networks::evm::RGB_CHAIN_ID {
        return Err(EnclaveError::CrossCheck(format!(
            "BridgeFundsIn destinationChainId {dest_chain_id} != RGB network id {}",
            crate::networks::evm::RGB_CHAIN_ID
        )));
    }
    // The Bridge refuses an RGB deposit that names an address. The lockId
    // binds the recipient, and no check binds a mint to an address.
    if !destination_address.is_empty() {
        return Err(EnclaveError::CrossCheck(format!(
            "BridgeFundsIn destinationAddress has {} bytes - an RGB deposit names no address, \
             refusing to sign",
            destination_address.len()
        )));
    }

    if receipt.block_number >= before_block {
        return Err(EnclaveError::CrossCheck(format!(
            "FundsIn block {} is not before the mint's beforeBlock {before_block} - an RGB \
             receiver refuses this lock, refusing to sign",
            receipt.block_number
        )));
    }
    // A non-finalized tag is enough: an honest bridge broadcasts only after mint_end sees the
    // lock finalized. An early mint over a later-reorged lock is refused by rgb-lib receivers
    // and its deposit id has no record to release, so it loses the mint right, not funds.
    check_finality_inclusion(provider, finality_tag, &head, &receipt)?;
    check_finality_snapshot(provider, finality_tag, &head)?;

    tracing::info!(
        tx = %hex::encode(evm_tx_hash),
        lock_id = %hex::encode(lock_id),
        operation_id = %hex::encode(operation_id),
        minted,
        net_amount,
        before_block,
        "FundsIn lock for a BFA mint independently verified in-enclave"
    );
    Ok(VerifiedLock {
        lock_id: *lock_id,
        minted,
        operation_id,
        net_amount,
    })
}

/// The node must report the pinned chain. A receipt from a node on another
/// chain (for example a testnet Bridge at the same address) backs nothing.
pub(crate) fn check_node_chain_id(provider: &dyn EvmReceiptProvider, pinned: u64) -> Result<u64> {
    let node = provider.get_chain_id()?;
    if node != pinned {
        return Err(EnclaveError::CrossCheck(format!(
            "EVM RPC node reports chain id {node}, but this enclave is pinned to EVM_CHAIN_ID \
             {pinned} - refusing to read deposits from another chain"
        )));
    }
    Ok(node)
}

std::thread_local! {
    /// When each EVM JSON-RPC call of this thread must end, if
    /// [`with_calls_ending_by`] set it.
    static CALLS_END: std::cell::Cell<Option<std::time::Instant>> =
        const { std::cell::Cell::new(None) };
    /// The end of the time of the EVM JSON-RPC call that this thread runs
    /// now, if one runs ([`CallTime::block_on`]).
    static CALL_END: std::cell::Cell<Option<std::time::Instant>> =
        const { std::cell::Cell::new(None) };
}

/// The end of the time of the EVM JSON-RPC call that this thread runs now, if
/// one runs. The validator child's decode of its response ends by then
/// (`capped_http`), so the call ends within `evm_rpc_timeout_secs` too.
pub(crate) fn call_end() -> Option<std::time::Instant> {
    CALL_END.get()
}

/// Runs `work` with each EVM JSON-RPC call of this thread ending by `end`: a
/// call still open then fails as a request out of time. A burn signer answers
/// the questions of its validator child so.
pub(crate) fn with_calls_ending_by<T>(end: std::time::Instant, work: impl FnOnce() -> T) -> T {
    /// Sets the end of the calls back, also on an unwinding panic.
    struct Restore(Option<std::time::Instant>);
    impl Drop for Restore {
        fn drop(&mut self) {
            CALLS_END.set(self.0);
        }
    }
    let _restore = Restore(CALLS_END.replace(Some(end)));
    work()
}

/// The time one EVM JSON-RPC call may take: `evm_rpc_timeout_secs`, or less
/// when the calls of this thread end sooner.
struct CallTime {
    timeout: std::time::Duration,
    /// When the call must end: its start and `timeout`.
    end: std::time::Instant,
    /// The end of the calls of this thread, not the RPC timeout, sets it.
    cut: bool,
}

impl CallTime {
    fn now() -> Self {
        let start = std::time::Instant::now();
        let timeout = std::time::Duration::from_secs(crate::limits::get().evm_rpc_timeout_secs);
        let left = CALLS_END
            .get()
            .map(|end| end.saturating_duration_since(start));
        let (timeout, cut) = match left {
            Some(left) if left < timeout => (left, true),
            _ => (timeout, false),
        };
        Self {
            timeout,
            end: start + timeout,
            cut,
        }
    }

    /// Runs the call that `call` makes on `runtime`, and ends it at the end
    /// of its time. The validator child's decode of the response ends by the
    /// same time ([`call_end`]): the transport runs it inside this
    /// `block_on`, where the timeout cannot end it.
    ///
    /// `call` builds its future inside the async block. A `timeout` future
    /// built as a `block_on` argument panics with "there is no reactor
    /// running", and `panic = "abort"` stops the enclave.
    fn block_on<F: std::future::IntoFuture>(
        &self,
        runtime: &tokio::runtime::Runtime,
        call: impl FnOnce() -> F,
    ) -> std::result::Result<F::Output, tokio::time::error::Elapsed> {
        /// Sets the end of the call back, also on an unwinding panic.
        struct Restore(Option<std::time::Instant>);
        impl Drop for Restore {
            fn drop(&mut self) {
                CALL_END.set(self.0);
            }
        }
        let _restore = Restore(CALL_END.replace(Some(self.end)));
        runtime.block_on(async { tokio::time::timeout(self.timeout, call()).await })
    }

    /// The error of a call of `method` that took all its time: the RPC
    /// timeout's own `error`, or a timeout of the request.
    fn elapsed(&self, method: &str, error: impl FnOnce() -> EnclaveError) -> EnclaveError {
        if !self.cut {
            return error();
        }
        EnclaveError::Io(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            format!("evm-rpc: {method} did not end before the request deadline"),
        ))
    }
}

/// Production [`EvmReceiptProvider`]: an alloy JSON-RPC client over the
/// in-enclave loopback that a vsock forwarder tunnels to the EVM RPC. alloy is
/// async, so the launch builds a single-worker tokio runtime, and each call uses
/// `block_on`. One worker is sufficient and keeps the type `Send + Sync` for
/// the shared `ServerContext`.
pub struct AlloyEvmClient {
    runtime: tokio::runtime::Runtime,
    provider: alloy::providers::RootProvider,
}

/// Time to open a connection to the EVM RPC: TCP to the forwarder, then the TLS
/// handshake through the host. The call timeout does not end every connect:
/// when a call gets another connection first, the HTTP client finishes the
/// connect it started on its own. A host that accepts and never answers would
/// then hold that connection, and its place in the forwarder
/// (`MAX_CONNECTIONS` of `vsock_forwarder.rs`), for good.
const CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

impl AlloyEvmClient {
    /// Builds a client that ends TLS inside the enclave. It trusts only the
    /// pinned CA, checks the certificate against the pinned host, and sends
    /// the connection to the loopback forwarder. The host relays ciphertext.
    pub fn with_pinned_tls(tls: &crate::config::EvmRpcTls) -> Result<Self> {
        use alloy::transports::http::reqwest;
        let err = |e: reqwest::Error| {
            EnclaveError::CrossCheck(format!("evm-rpc: failed to build the TLS client: {e}"))
        };
        let client = reqwest::Client::builder()
            .https_only(true)
            .tls_certs_only([reqwest::Certificate::from_der(&tls.ca_der).map_err(err)?])
            // The URL port wins over this port. The forwarder listens on the
            // TLS port, so the Host header carries the real port.
            .resolve(&tls.host, ([127, 0, 0, 1], 0).into())
            .no_proxy()
            // Only the pinned host can redirect. It could still point at a
            // peer the CA never certified.
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(CONNECT_TIMEOUT)
            .build()
            .map_err(err)?;
        let mut url: reqwest::Url = format!("https://{}:{}/", tls.host, tls.tls_port)
            .parse()
            .map_err(|e| {
                EnclaveError::CrossCheck(format!("evm-rpc: invalid host {:?}: {e}", tls.host))
            })?;
        // Change only the path; never allow credentials to change the TLS authority.
        url.set_path(&tls.path);
        let transport = crate::networks::evm::capped_http::CappedHttp::new(client, url);
        Ok(Self {
            runtime: Self::runtime()?,
            provider: alloy::providers::RootProvider::new(
                alloy::rpc::client::ClientBuilder::default().transport(transport, false),
            ),
        })
    }

    fn runtime() -> Result<tokio::runtime::Runtime> {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .map_err(|e| {
                EnclaveError::CrossCheck(format!("evm-rpc: failed to build tokio runtime: {e}"))
            })
    }

    fn fetch_block(
        &self,
        number: alloy::rpc::types::BlockNumberOrTag,
    ) -> Result<Option<BlockData>> {
        use alloy::providers::Provider;
        let time = CallTime::now();
        let block = time
            .block_on(&self.runtime, || self.provider.get_block_by_number(number))
            .map_err(|_elapsed| {
                time.elapsed("eth_getBlockByNumber", || {
                    EnclaveError::CrossCheck(format!(
                        "evm-rpc: eth_getBlockByNumber({number:?}) timed out after {}s \
                         (host RPC path stalled) - refusing to sign",
                        time.timeout.as_secs()
                    ))
                })
            })?
            .map_err(|e| {
                // Transport errors can contain the RPC URL and its API key.
                rpc_failed(e, |_| {
                    EnclaveError::CrossCheck(format!(
                        "evm-rpc: eth_getBlockByNumber({number:?}) failed"
                    ))
                })
            })?;
        Ok(block.map(|block| BlockData {
            number: block.header.inner.number,
            hash: block.header.hash.0,
        }))
    }
}

impl EvmReceiptProvider for AlloyEvmClient {
    fn get_transaction_receipt(&self, tx_hash: &[u8; 32]) -> Result<Option<ReceiptData>> {
        use alloy::providers::Provider;
        let hash = alloy::primitives::B256::from_slice(tx_hash);
        let time = CallTime::now();
        // Outer `?`: the deadline passed (fail closed, free the worker). Inner
        // `?`: the RPC failed.
        let receipt = time
            .block_on(&self.runtime, || {
                self.provider.get_transaction_receipt(hash)
            })
            .map_err(|_elapsed| {
                time.elapsed("eth_getTransactionReceipt", || {
                    EnclaveError::CrossCheck(format!(
                        "evm-rpc: eth_getTransactionReceipt timed out after {}s (host RPC path \
                         stalled) - refusing to sign",
                        time.timeout.as_secs()
                    ))
                })
            })?
            .map_err(|e| {
                // Transport errors may hold the RPC URL and key; the size
                // refusal does not.
                rpc_failed(e, |e| {
                    let detail = if super::capped_http::is_too_large(&e) {
                        super::capped_http::RESPONSE_TOO_LARGE
                    } else {
                        "RPC error details redacted"
                    };
                    EnclaveError::CrossCheck(format!(
                        "evm-rpc: eth_getTransactionReceipt failed ({detail})"
                    ))
                })
            })?;
        receipt.map(map_alloy_receipt).transpose()
    }

    fn get_block_by_tag(&self, tag: EvmFinalityTag) -> Result<Option<BlockData>> {
        use alloy::rpc::types::BlockNumberOrTag;
        self.fetch_block(match tag {
            EvmFinalityTag::Latest => BlockNumberOrTag::Latest,
            EvmFinalityTag::Safe => BlockNumberOrTag::Safe,
            EvmFinalityTag::Finalized => BlockNumberOrTag::Finalized,
        })
    }

    fn get_block_by_number(&self, number: u64) -> Result<Option<BlockData>> {
        self.fetch_block(alloy::rpc::types::BlockNumberOrTag::Number(number))
    }

    fn get_chain_id(&self) -> Result<u64> {
        use alloy::providers::Provider;
        let time = CallTime::now();
        time.block_on(&self.runtime, || self.provider.get_chain_id())
            .map_err(|_elapsed| {
                time.elapsed("eth_chainId", || {
                    EnclaveError::CrossCheck(format!(
                        "evm-rpc: eth_chainId timed out after {}s - refusing to sign",
                        time.timeout.as_secs()
                    ))
                })
            })?
            .map_err(|e| {
                rpc_failed(e, |_| {
                    EnclaveError::CrossCheck(
                        "evm-rpc: eth_chainId failed (RPC error details redacted)".into(),
                    )
                })
            })
    }

    fn call(&self, to: &[u8; 20], data: &[u8], block: u64) -> Result<Vec<u8>> {
        use alloy::primitives::{Address, Bytes};
        use alloy::providers::Provider;
        use alloy::rpc::types::{BlockId, TransactionRequest};
        let request = TransactionRequest::default()
            .to(Address::from(*to))
            .input(Bytes::copy_from_slice(data).into());
        let time = CallTime::now();
        let out = time
            .block_on(&self.runtime, || {
                self.provider.call(request).block(BlockId::number(block))
            })
            .map_err(|_elapsed| {
                time.elapsed("eth_call", || {
                    EnclaveError::CrossCheck(format!(
                        "evm-rpc: eth_call timed out after {}s - refusing to sign",
                        time.timeout.as_secs()
                    ))
                })
            })?
            .map_err(|e| {
                rpc_failed(e, |_| {
                    EnclaveError::CrossCheck(
                        "evm-rpc: eth_call failed (RPC error details redacted)".into(),
                    )
                })
            })?;
        Ok(out.to_vec())
    }
}

/// The error of a failed RPC call: the error of the validator child when it
/// did not decode the response to its end (`capped_http`), or else
/// `redacted`, which must not quote the transport error. The transport error
/// can hold the RPC URL and its API key.
fn rpc_failed(
    e: alloy::transports::TransportError,
    redacted: impl FnOnce(alloy::transports::TransportError) -> EnclaveError,
) -> EnclaveError {
    super::capped_http::child_error(e).unwrap_or_else(redacted)
}

/// Maps an alloy receipt into the enclave-local [`ReceiptData`], so no alloy
/// types reach the predicate.
///
/// Fails closed on a missing `block_number` or `block_hash`: both are required
/// to establish canonical inclusion below the configured finality head. An
/// identity field never defaults to zero for a pending or malformed receipt.
pub(crate) fn map_alloy_receipt(r: alloy::rpc::types::TransactionReceipt) -> Result<ReceiptData> {
    let logs = r
        .inner
        .logs()
        .iter()
        .map(|log| LogEntry {
            address: log.address().into_array(),
            topics: log.topics().iter().map(|t| t.0).collect(),
            data: log.data().data.to_vec(),
        })
        .collect();
    let block_number = r.block_number.ok_or_else(|| {
        EnclaveError::CrossCheck(
            "evm-rpc: FundsIn receipt has no block_number (pending/malformed) - refusing to \
             treat an unmined receipt as confirmed"
                .into(),
        )
    })?;
    let block_hash = r.block_hash.ok_or_else(|| {
        EnclaveError::CrossCheck(
            "evm-rpc: FundsIn receipt has no block_hash (pending/malformed) - refusing to \
             treat an unmined receipt as confirmed"
                .into(),
        )
    })?;
    Ok(ReceiptData {
        status_success: r.status(),
        block_number,
        block_hash: block_hash.0,
        logs,
    })
}

#[cfg(test)]
mod tests;
