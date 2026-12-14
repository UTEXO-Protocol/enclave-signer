//! The frames between a signer and its validator child, and the records they
//! carry. Both ends are this binary, so these messages are not part of
//! `enclave-proto`.
//!
//! A frame has the layout of a request frame (`crate::framing`). A message of
//! the child has no repeated field: a list is one `bytes` field of records of
//! fixed width, and each variable field is a `Bytes`. So the enclave decodes a
//! frame of the child without a copy of it. The integers of a record are
//! little-endian. The one exception is the inspection of a fascia, which is
//! rgb-lib's `RgbInspection` in JSON: each element of it takes more bytes in
//! the frame than in memory.
//!
//! A burn signer sends `Validate` jobs and a mint signer `Inspect` jobs. The
//! child of each signer refuses the job of the other one. Both send `Decode`
//! jobs: external bytes that the child decodes before the enclave does
//! (`validation::session`). The child takes one job after another until the
//! enclave closes its end. During a `Validate` job it also takes a `Decode`
//! job while it waits for an answer.

use std::borrow::Cow;

#[cfg(rgb_to_evm)]
use bitcoin::hashes::Hash as _;
use prost::bytes::Bytes;
#[cfg(evm_to_rgb)]
use rgb_lib::BitcoinNetwork;
#[cfg(rgb_to_evm)]
use rgb_lib::TypeOfTransition;

#[cfg(rgb_to_evm)]
use super::bfa::{MintAnchor, VerifiedLock};
#[cfg(rgb_to_evm)]
use super::reject_list::{OpoutKey, RejectListEntry, RejectListLog};
#[cfg(rgb_to_evm)]
use super::types::{ValidatedConsignment, WitnessBlock};
use crate::error::EnclaveError;
#[cfg(rgb_to_evm)]
use crate::limits::Limits;
#[cfg(rgb_to_evm)]
use crate::memory::VALIDATOR_FRAME_FIXED_BYTES;
use crate::server::dispatch::{fit_error_text, MAX_ERROR_TEXT_BYTES};

/// A message with no fields.
#[derive(Clone, PartialEq, prost::Message)]
pub(super) struct Empty {}

/// One frame from the enclave to its child.
#[derive(Clone, PartialEq, prost::Message)]
pub(super) struct ToChild {
    #[prost(oneof = "to_child::Body", tags = "1, 3, 4, 5, 6")]
    pub body: Option<to_child::Body>,
}

pub(super) mod to_child {
    /// What the enclave sends: the start, then one answer for each request.
    #[derive(Clone, PartialEq, prost::Oneof)]
    pub enum Body {
        /// The first frame. Boxed: it carries the limits, so unboxed it
        /// would set the size of every answer.
        #[prost(message, boxed, tag = "1")]
        Start(Box<super::Start>),
        /// The answer to `Anchors`.
        #[prost(message, tag = "3")]
        Bound(super::Bound),
        /// The answer to `Header`: its 80-byte consensus encoding.
        #[prost(bytes = "vec", tag = "4")]
        Header(Vec<u8>),
        /// The answer to `RejectList`.
        #[prost(message, tag = "5")]
        Entries(super::Entries),
        /// The enclave refused the request and keeps the reason.
        #[prost(message, tag = "6")]
        Refused(super::Empty),
    }
}

/// The values in force and the one job of the child.
#[derive(Clone, PartialEq, prost::Message)]
pub(super) struct Start {
    /// The values in force of the enclave.
    #[prost(message, optional, tag = "1")]
    pub limits: Option<crate::proto::Limits>,
    #[prost(oneof = "start::Job", tags = "2, 3, 4, 5")]
    pub job: Option<start::Job>,
}

pub(super) mod start {
    /// The one job of a child.
    #[derive(Clone, PartialEq, prost::Oneof)]
    pub(crate) enum Job {
        /// Validate one consignment file.
        #[prost(message, tag = "2")]
        Validate(super::Validate),
        /// Report how the child set itself up.
        #[prost(message, tag = "3")]
        Probe(super::Empty),
        /// Inspect one fascia file.
        #[prost(message, tag = "4")]
        Inspect(super::Inspect),
        /// Decode external bytes as the enclave will decode them.
        #[prost(message, tag = "5")]
        Decode(super::Decode),
    }
}

/// A consignment file to validate.
#[derive(Clone, PartialEq, prost::Message)]
pub(super) struct Validate {
    /// The absolute UTF-8 path of the file that the enclave wrote.
    #[prost(string, tag = "1")]
    pub consignment_path: String,
    /// `ChainNet::prefix()` of the validator.
    #[prost(string, tag = "2")]
    pub chain_net: String,
    /// The one safe-height read of the validation; 0 when there is none.
    #[prost(uint32, tag = "3")]
    pub safe_height: u32,
    /// The enclave binds mint anchors to their locks.
    #[prost(bool, tag = "4")]
    pub bind_anchors: bool,
    /// The enclave reads the reject list of the asset.
    #[prost(bool, tag = "5")]
    pub read_reject_list: bool,
    /// The contract id the enclave bound to its pins. rgb-lib refuses a
    /// consignment of another asset before it asks any resolver.
    #[prost(string, tag = "6")]
    pub asset_id: String,
}

/// A fascia file to inspect with rgb-lib's `inspect_fascia`.
#[derive(Clone, PartialEq, prost::Message)]
pub(super) struct Inspect {
    /// The PSBT in base64, as rgb-lib parses it. The fascia must be of its
    /// transaction.
    #[prost(string, tag = "1")]
    pub psbt: String,
    /// The absolute UTF-8 path of the fascia file that the enclave wrote.
    #[prost(string, tag = "2")]
    pub fascia_path: String,
    /// The [`network_code`] of the network rgb-lib renders a concealed seal
    /// with.
    #[prost(uint32, tag = "3")]
    pub network: u32,
    /// The contract id of the `RGB_ASSET_ID` pin. rgb-lib checks each bundle
    /// of this contract against the BFA schema.
    #[prost(string, tag = "4")]
    pub asset_id: String,
}

/// External bytes for the child to decode with the decoder the enclave runs
/// on them next. The child reports only that it ended: the enclave decodes
/// the bytes itself and keeps its own result and error.
#[derive(Clone, PartialEq, prost::Message)]
pub(super) struct Decode {
    #[prost(oneof = "decode::Input", tags = "1, 2, 3")]
    pub input: Option<decode::Input>,
}

pub(super) mod decode {
    /// The bytes and the decoder they go to.
    #[derive(Clone, PartialEq, prost::Oneof)]
    pub enum Input {
        /// A serialized PSBT (BIP-174).
        #[prost(bytes = "bytes", tag = "1")]
        Psbt(prost::bytes::Bytes),
        /// The headers of a `SubmitHeaders`, 80 bytes each.
        #[prost(message, tag = "2")]
        Headers(super::Headers),
        /// The body of an EVM JSON-RPC response.
        #[prost(message, tag = "3")]
        EvmResponse(super::EvmResponse),
    }
}

/// The headers of one `SubmitHeaders`, in request order.
#[derive(Clone, PartialEq, prost::Message)]
pub(super) struct Headers {
    #[prost(bytes = "bytes", repeated, tag = "1")]
    pub raw: Vec<prost::bytes::Bytes>,
}

/// An EVM JSON-RPC response and the methods of the request it answers.
#[derive(Clone, PartialEq, prost::Message)]
pub(super) struct EvmResponse {
    /// The HTTP status.
    #[prost(uint32, tag = "1")]
    pub status: u32,
    #[prost(bytes = "bytes", tag = "2")]
    pub body: prost::bytes::Bytes,
    /// The JSON-RPC method of each request of the packet.
    #[prost(string, repeated, tag = "3")]
    pub methods: Vec<String>,
}

/// The answer to `Anchors`.
#[derive(Clone, PartialEq, prost::Message)]
pub(super) struct Bound {
    #[prost(uint64, tag = "1")]
    pub evm_chain_id: u64,
    /// [`LOCK_RECORD_BYTES`] records.
    #[prost(bytes = "vec", tag = "2")]
    pub locks: Vec<u8>,
}

/// The answer to `RejectList`: the entries of the list as the enclave read
/// them.
#[derive(Clone, PartialEq, prost::Message)]
pub(super) struct Entries {
    /// [`ENTRY_RECORD_BYTES`] records, in append order.
    #[prost(bytes = "vec", tag = "1")]
    pub entries: Vec<u8>,
    /// How many of the leading entries were appended in finalized blocks.
    #[prost(uint64, tag = "2")]
    pub finalized: u64,
}

/// One frame from the child to the enclave.
#[derive(Clone, PartialEq, prost::Message)]
pub(super) struct ToEnclave {
    #[prost(oneof = "to_enclave::Body", tags = "2, 3, 4, 5, 6")]
    pub body: Option<to_enclave::Body>,
}

pub(super) mod to_enclave {
    /// What the child sends: requests and then its verdict, or a probe report.
    #[derive(Clone, PartialEq, prost::Oneof)]
    pub enum Body {
        #[prost(message, tag = "2")]
        Anchors(super::Anchors),
        /// The header at this height: `SpvProof.block_height`, at least 1.
        #[prost(uint32, tag = "3")]
        Header(u32),
        #[prost(message, tag = "4")]
        RejectList(super::ListAddress),
        /// The last frame of a `Validate` job.
        #[prost(message, tag = "5")]
        Verdict(super::Verdict),
        /// The only frame of a `Probe` job.
        #[prost(message, tag = "6")]
        Ready(super::Ready),
    }
}

/// Binds mint anchors: no record asks only for the chain id.
#[derive(Clone, PartialEq, prost::Message)]
pub(super) struct Anchors {
    /// [`ANCHOR_RECORD_BYTES`] records.
    #[prost(bytes = "bytes", tag = "1")]
    pub records: Bytes,
}

/// Reads a reject list.
#[derive(Clone, PartialEq, prost::Message)]
pub(super) struct ListAddress {
    #[prost(uint64, tag = "1")]
    pub chain_id: u64,
    /// The 20-byte address of the list contract.
    #[prost(bytes = "bytes", tag = "2")]
    pub address: Bytes,
}

/// The result of a `Validate`, an `Inspect` or a `Decode` job.
#[derive(Clone, PartialEq, prost::Message)]
pub(super) struct Verdict {
    #[prost(oneof = "verdict::Outcome", tags = "1, 2, 4, 5")]
    pub outcome: Option<verdict::Outcome>,
    /// `VmHWM` of the child, 0 where unknown. Only logged.
    #[prost(uint64, tag = "3")]
    pub peak_rss_bytes: u64,
}

pub(super) mod verdict {
    /// The consignment the child validated, the fascia it inspected, the end
    /// of a decode, or why the job failed.
    #[derive(Clone, PartialEq, prost::Oneof)]
    pub enum Outcome {
        /// Boxed, so that a verdict stays as small as the other frames.
        #[prost(message, boxed, tag = "1")]
        Validated(Box<super::Validated>),
        #[prost(message, tag = "2")]
        Refused(super::Refusal),
        /// rgb-lib's `RgbInspection` of the fascia, in JSON.
        #[prost(bytes = "bytes", tag = "4")]
        Inspected(prost::bytes::Bytes),
        /// The child ran the decoder of a `Decode` job to its end, whatever
        /// the decoder returned.
        #[prost(message, tag = "5")]
        Decoded(super::Empty),
    }
}

/// The part of a validated consignment that the enclave reads.
#[derive(Clone, PartialEq, prost::Message)]
pub(super) struct Validated {
    /// UTF-8.
    #[prost(bytes = "bytes", tag = "1")]
    pub contract_id: Bytes,
    /// UTF-8: the rgbstd prefix of the network.
    #[prost(bytes = "bytes", tag = "2")]
    pub chain_net: Bytes,
    /// [`WITNESS_BLOCK_RECORD_BYTES`] records, in ascending txid order.
    #[prost(bytes = "bytes", tag = "3")]
    pub witness_blocks: Bytes,
    #[prost(message, optional, tag = "4")]
    pub settling: Option<Settling>,
    /// [`LOCK_RECORD_BYTES`] records.
    #[prost(bytes = "bytes", tag = "5")]
    pub mint_locks: Bytes,
}

/// The settling transition and the witness tx that anchors it.
#[derive(Clone, PartialEq, prost::Message)]
pub(super) struct Settling {
    /// 32 bytes, in the internal order of a `bitcoin::Txid`.
    #[prost(bytes = "bytes", tag = "1")]
    pub witness_txid: Bytes,
    /// 32 bytes.
    #[prost(bytes = "bytes", tag = "2")]
    pub op_id: Bytes,
    /// A [`transition_code`].
    #[prost(uint32, tag = "3")]
    pub transition_type: u32,
    #[prost(uint64, optional, tag = "4")]
    pub burned_asset_amount: Option<u64>,
    /// Empty for none, else 32 bytes.
    #[prost(bytes = "bytes", tag = "5")]
    pub burn_reason: Bytes,
}

/// A refusal of the child: a `REFUSAL_*` kind and a UTF-8 text.
#[derive(Clone, PartialEq, prost::Message)]
pub(super) struct Refusal {
    #[prost(uint32, tag = "1")]
    pub kind: u32,
    #[prost(bytes = "bytes", tag = "2")]
    pub text: Bytes,
}

/// How a probe child set itself up.
#[derive(Clone, PartialEq, prost::Message)]
pub(super) struct Ready {
    /// Each confinement step passed, and the OOM score reads back at the top.
    #[prost(bool, tag = "1")]
    pub confined: bool,
    #[prost(int32, tag = "2")]
    pub oom_score_adj: i32,
    #[prost(uint64, tag = "3")]
    pub vm_data_bytes: u64,
    #[prost(uint64, tag = "4")]
    pub vm_rss_bytes: u64,
}

/// A refusal with the text of an `EnclaveError::CrossCheck`.
pub(super) const REFUSAL_CROSS_CHECK: u32 = 1;
/// A refusal with the text of an `EnclaveError::Spv`.
pub(super) const REFUSAL_SPV: u32 = 2;
/// A refusal with the text of an `EnclaveError::Internal`, or the display
/// text of any other error.
pub(super) const REFUSAL_INTERNAL: u32 = 3;
/// A refusal with no text: the enclave refused a request and keeps the reason.
pub(super) const REFUSAL_HELD: u32 = 4;

/// A contract id length the frame sizes allow for, in a start frame and in a
/// verdict. The tests size the frames with it. The id the enclave sends is the
/// `RGB_ASSET_ID` pin in its display form, which is far shorter.
#[cfg(all(test, rgb_to_evm))]
pub(super) const MAX_CONTRACT_ID_BYTES: usize = 256;

#[cfg(rgb_to_evm)]
/// A 32-byte id, txid or hash.
const ID_BYTES: usize = size_of::<[u8; 32]>();
#[cfg(rgb_to_evm)]
/// A witness block: txid in display order, height, hash in internal order.
pub(super) const WITNESS_BLOCK_RECORD_BYTES: usize = ID_BYTES + size_of::<u32>() + ID_BYTES;
#[cfg(rgb_to_evm)]
/// A lock: lock id, minted amount, operation id, net amount.
pub(super) const LOCK_RECORD_BYTES: usize =
    ID_BYTES + size_of::<u64>() + ID_BYTES + size_of::<u64>();
#[cfg(rgb_to_evm)]
/// A mint anchor: OpId, lock id, amount, before block.
pub(super) const ANCHOR_RECORD_BYTES: usize =
    ID_BYTES + ID_BYTES + size_of::<u64>() + size_of::<u64>();
#[cfg(rgb_to_evm)]
/// A list entry: OpId, assignment type, output number, then 1 to reject or 0
/// to allow.
pub(super) const ENTRY_RECORD_BYTES: usize =
    ID_BYTES + size_of::<u16>() + size_of::<u16>() + size_of::<u8>();

#[cfg(rgb_to_evm)]
pub(super) fn pack_witness_blocks(blocks: &[WitnessBlock]) -> Vec<u8> {
    let mut out = Vec::with_capacity(blocks.len() * WITNESS_BLOCK_RECORD_BYTES);
    for block in blocks {
        out.extend_from_slice(&block.txid);
        out.extend_from_slice(&block.height.to_le_bytes());
        out.extend_from_slice(&block.hash);
    }
    out
}

#[cfg(rgb_to_evm)]
pub(super) fn unpack_witness_blocks(bytes: &[u8]) -> Result<Vec<WitnessBlock>, String> {
    let records = records::<WITNESS_BLOCK_RECORD_BYTES>(bytes, "witness block")?;
    let mut out = Vec::with_capacity(records.len());
    for record in records {
        let mut f = Fields(record);
        out.push(WitnessBlock {
            txid: f.take()?,
            height: u32::from_le_bytes(f.take()?),
            hash: f.take()?,
        });
    }
    Ok(out)
}

#[cfg(rgb_to_evm)]
pub(super) fn pack_locks(locks: &[VerifiedLock]) -> Vec<u8> {
    let mut out = Vec::with_capacity(locks.len() * LOCK_RECORD_BYTES);
    for lock in locks {
        out.extend_from_slice(&lock.lock_id);
        out.extend_from_slice(&lock.minted.to_le_bytes());
        out.extend_from_slice(&lock.operation_id);
        out.extend_from_slice(&lock.net_amount.to_le_bytes());
    }
    out
}

#[cfg(rgb_to_evm)]
pub(super) fn unpack_locks(bytes: &[u8]) -> Result<Vec<VerifiedLock>, String> {
    let records = records::<LOCK_RECORD_BYTES>(bytes, "lock")?;
    let mut out = Vec::with_capacity(records.len());
    for record in records {
        let mut f = Fields(record);
        out.push(VerifiedLock {
            lock_id: f.take()?,
            minted: u64::from_le_bytes(f.take()?),
            operation_id: f.take()?,
            net_amount: u64::from_le_bytes(f.take()?),
        });
    }
    Ok(out)
}

#[cfg(rgb_to_evm)]
pub(super) fn pack_anchors(anchors: &[MintAnchor]) -> Vec<u8> {
    let mut out = Vec::with_capacity(anchors.len() * ANCHOR_RECORD_BYTES);
    for anchor in anchors {
        out.extend_from_slice(&anchor.opid);
        out.extend_from_slice(&anchor.lock_id);
        out.extend_from_slice(&anchor.amount.to_le_bytes());
        out.extend_from_slice(&anchor.before_block.to_le_bytes());
    }
    out
}

#[cfg(rgb_to_evm)]
pub(super) fn unpack_anchors(bytes: &[u8]) -> Result<Vec<MintAnchor>, String> {
    let records = records::<ANCHOR_RECORD_BYTES>(bytes, "mint anchor")?;
    let mut out = Vec::with_capacity(records.len());
    for record in records {
        let mut f = Fields(record);
        out.push(MintAnchor {
            opid: f.take()?,
            lock_id: f.take()?,
            amount: u64::from_le_bytes(f.take()?),
            before_block: u64::from_le_bytes(f.take()?),
        });
    }
    Ok(out)
}

#[cfg(rgb_to_evm)]
/// The answer to a reject-list read. The log drops once packed.
pub(super) fn pack_entries(log: RejectListLog) -> Entries {
    let mut entries = Vec::with_capacity(log.entries.len() * ENTRY_RECORD_BYTES);
    for entry in &log.entries {
        entries.extend_from_slice(&entry.opout.op);
        entries.extend_from_slice(&entry.opout.ty.to_le_bytes());
        entries.extend_from_slice(&entry.opout.no.to_le_bytes());
        entries.push(u8::from(entry.reject));
    }
    Entries {
        entries,
        finalized: log.finalized as u64,
    }
}

#[cfg(rgb_to_evm)]
/// The log of an answer to a reject-list read. The packed list is freed once
/// the log is built.
pub(super) fn unpack_entries(answer: Entries) -> Result<RejectListLog, String> {
    let records = records::<ENTRY_RECORD_BYTES>(&answer.entries, "reject-list entry")?;
    let mut entries = Vec::with_capacity(records.len());
    for record in records {
        let mut f = Fields(record);
        let opout = OpoutKey {
            op: f.take()?,
            ty: u16::from_le_bytes(f.take()?),
            no: u16::from_le_bytes(f.take()?),
        };
        let reject = match f.take::<1>()? {
            [0] => false,
            [1] => true,
            [other] => return Err(format!("a reject-list entry with the flag {other}")),
        };
        entries.push(RejectListEntry { opout, reject });
    }
    let finalized = usize::try_from(answer.finalized)
        .map_err(|_| format!("{} finalized entries", answer.finalized))?;
    Ok(RejectListLog { entries, finalized })
}

#[cfg(rgb_to_evm)]
/// The largest frame the enclave sends a child that waits for an answer under
/// `limits`: the answer to a reject-list read at `max_reject_list_entries`,
/// which can be longer than a request frame, or a `Decode` job
/// ([`crate::memory::decode_frame_bytes`]). Each other answer fits the fixed
/// part.
pub(super) fn enclave_frame_bytes(limits: &Limits) -> u64 {
    limits
        .max_reject_list_entries
        .saturating_mul(ENTRY_RECORD_BYTES as u64)
        .saturating_add(VALIDATOR_FRAME_FIXED_BYTES as u64)
        .max(crate::memory::decode_frame_bytes(
            limits,
            crate::policy::SignerRole::Burn,
        ))
}

/// The cap on a start frame that a child reads. The enclave is its only peer.
/// It sends no job frame over the largest one of its limits
/// ([`crate::memory::decode_frame_bytes`]), which a child does not know
/// before its first job.
pub(super) const START_FRAME_CAP: u64 = u32::MAX as u64;

#[cfg(rgb_to_evm)]
/// The records of `N` bytes in `bytes`, or why they do not fit exactly.
fn records<'a, const N: usize>(bytes: &'a [u8], what: &str) -> Result<&'a [[u8; N]], String> {
    match bytes.as_chunks::<N>() {
        (records, []) => Ok(records),
        _ => Err(format!(
            "{} bytes of {what} records, not a whole number of {N}-byte records",
            bytes.len()
        )),
    }
}

#[cfg(rgb_to_evm)]
/// The fields of one record, read in order.
struct Fields<'a>(&'a [u8]);

#[cfg(rgb_to_evm)]
impl Fields<'_> {
    fn take<const N: usize>(&mut self) -> Result<[u8; N], String> {
        let (field, rest) = self
            .0
            .split_first_chunk::<N>()
            .ok_or_else(|| format!("a record ends before a field of {N} bytes"))?;
        self.0 = rest;
        Ok(*field)
    }
}

#[cfg(rgb_to_evm)]
/// The wire code of a transition type.
pub(super) fn transition_code(transition: TypeOfTransition) -> u32 {
    match transition {
        TypeOfTransition::Inflate => 1,
        TypeOfTransition::Transfer => 2,
        TypeOfTransition::Burn => 3,
        TypeOfTransition::Link => 4,
        TypeOfTransition::TransferInflation => 5,
        TypeOfTransition::TransferLink => 6,
        TypeOfTransition::Mint => 7,
        TypeOfTransition::Propagate => 8,
    }
}

#[cfg(rgb_to_evm)]
/// The transition type of a wire code, or `None` for a code of no type.
pub(super) fn transition_type(code: u32) -> Option<TypeOfTransition> {
    Some(match code {
        1 => TypeOfTransition::Inflate,
        2 => TypeOfTransition::Transfer,
        3 => TypeOfTransition::Burn,
        4 => TypeOfTransition::Link,
        5 => TypeOfTransition::TransferInflation,
        6 => TypeOfTransition::TransferLink,
        7 => TypeOfTransition::Mint,
        8 => TypeOfTransition::Propagate,
        _ => return None,
    })
}

/// The wire code of a network of rgb-lib.
#[cfg(evm_to_rgb)]
pub(super) fn network_code(network: BitcoinNetwork) -> u32 {
    match network {
        BitcoinNetwork::Mainnet => 1,
        BitcoinNetwork::Testnet => 2,
        BitcoinNetwork::Testnet4 => 3,
        BitcoinNetwork::Signet => 4,
        BitcoinNetwork::SignetCustom => 5,
        BitcoinNetwork::Regtest => 6,
    }
}

/// The network of a wire code, or `None` for a code of no network.
#[cfg(evm_to_rgb)]
pub(super) fn network_of(code: u32) -> Option<BitcoinNetwork> {
    Some(match code {
        1 => BitcoinNetwork::Mainnet,
        2 => BitcoinNetwork::Testnet,
        3 => BitcoinNetwork::Testnet4,
        4 => BitcoinNetwork::Signet,
        5 => BitcoinNetwork::SignetCustom,
        6 => BitcoinNetwork::Regtest,
        _ => return None,
    })
}

/// The refusal a child sends for its own error. A cross-check, SPV or internal
/// error keeps its kind and text. Any other error becomes an internal one with
/// its display text, so a child never chooses a retryable code. The text is
/// cut as dispatch cuts the reply of the error the enclave rebuilds, so
/// dispatch returns that reply unchanged.
pub(super) fn refusal(e: &EnclaveError) -> Refusal {
    let (kind, text) = match e {
        EnclaveError::CrossCheck(text) => (REFUSAL_CROSS_CHECK, Cow::Borrowed(text.as_str())),
        EnclaveError::Spv(text) => (REFUSAL_SPV, Cow::Borrowed(text.as_str())),
        EnclaveError::Internal(text) => (REFUSAL_INTERNAL, Cow::Borrowed(text.as_str())),
        // Listed so that a new variant must choose its kind here.
        #[cfg(feature = "kms-persistence")]
        EnclaveError::Custody { .. } => (REFUSAL_INTERNAL, Cow::Owned(e.to_string())),
        EnclaveError::KeyNotInitialized
        | EnclaveError::AlreadyInitialized
        | EnclaveError::InvalidKey(_)
        | EnclaveError::InvalidRequest(_)
        | EnclaveError::Framing(_)
        | EnclaveError::ProtobufDecode(_)
        | EnclaveError::Io(_)
        | EnclaveError::Signing(_)
        | EnclaveError::EvmFinalityPending { .. }
        | EnclaveError::HeadersPending { .. }
        | EnclaveError::RgbValidationTimedOut
        | EnclaveError::NotReady { .. }
        | EnclaveError::Attestation(_)
        | EnclaveError::Certificate(_)
        | EnclaveError::Clone(_)
        | EnclaveError::PcrMismatch { .. }
        | EnclaveError::NonceReplay
        | EnclaveError::ExportCapReached { .. }
        | EnclaveError::DigestMismatch
        | EnclaveError::PubkeyMismatch
        | EnclaveError::IdentityMismatch => (REFUSAL_INTERNAL, Cow::Owned(e.to_string())),
    };
    let prefix = rebuilt(kind, String::new()).map_or_else(|_| String::new(), |e| e.to_string());
    let shown = fit_error_text(format!("{prefix}{text}"));
    Refusal {
        kind,
        text: Bytes::copy_from_slice(&shown.as_bytes()[prefix.len()..]),
    }
}

/// The error of a refusal the child sent, or why the refusal breaks the
/// protocol. A held refusal has no error of its own: the enclave answers with
/// the one it kept.
pub(super) fn refusal_error(refusal: &Refusal) -> Result<EnclaveError, String> {
    if refusal.text.len() > MAX_ERROR_TEXT_BYTES {
        return Err(format!(
            "a refusal text of {} bytes, over {MAX_ERROR_TEXT_BYTES}",
            refusal.text.len()
        ));
    }
    let text = std::str::from_utf8(&refusal.text)
        .map_err(|e| format!("a refusal text that is not UTF-8: {e}"))?
        .to_owned();
    rebuilt(refusal.kind, text)
}

/// The error of a refusal of `kind` with `text`, as the enclave rebuilds it.
fn rebuilt(kind: u32, text: String) -> Result<EnclaveError, String> {
    match kind {
        REFUSAL_CROSS_CHECK => Ok(EnclaveError::CrossCheck(text)),
        REFUSAL_SPV => Ok(EnclaveError::Spv(text)),
        REFUSAL_INTERNAL => Ok(EnclaveError::Internal(text)),
        REFUSAL_HELD => Err("a held refusal, but the enclave refused no request".into()),
        kind => Err(format!("a refusal of the unknown kind {kind}")),
    }
}

#[cfg(rgb_to_evm)]
/// The outcome of a child after the enclave refused one of its requests.
pub(super) fn held() -> verdict::Outcome {
    verdict::Outcome::Refused(Refusal {
        kind: REFUSAL_HELD,
        text: Bytes::new(),
    })
}

#[cfg(rgb_to_evm)]
/// What a child sends of the consignment it validated. A settling transition
/// comes with its witness txid, or neither does.
pub(super) fn validated(consignment: &ValidatedConsignment) -> Result<Validated, EnclaveError> {
    let settling = match (
        &consignment.settling_transition,
        consignment.settling_witness_txid,
    ) {
        (Some(transition), Some(txid)) => Some(Settling {
            witness_txid: Bytes::copy_from_slice(&txid.to_byte_array()),
            op_id: Bytes::copy_from_slice(&transition.op_id),
            transition_type: transition_code(transition.transition_type),
            burned_asset_amount: transition.burned_asset_amount,
            burn_reason: transition
                .burn_reason
                .map_or_else(Bytes::new, |reason| Bytes::copy_from_slice(&reason)),
        }),
        (None, None) => None,
        _ => {
            return Err(EnclaveError::Internal(
                "a settling transition without its witness txid".into(),
            ))
        }
    };
    Ok(Validated {
        contract_id: Bytes::copy_from_slice(consignment.contract_id.as_bytes()),
        chain_net: Bytes::copy_from_slice(consignment.chain_net.as_bytes()),
        witness_blocks: pack_witness_blocks(&consignment.witness_blocks).into(),
        settling,
        mint_locks: pack_locks(&consignment.mint_locks).into(),
    })
}

#[cfg(all(test, rgb_to_evm))]
mod tests;
