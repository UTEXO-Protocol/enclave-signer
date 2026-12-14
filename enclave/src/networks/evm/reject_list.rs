//! Reads an `IRgbRejectList` contract (bridge-smart-contracts) the way
//! the pinned rgb-lib does (`api/evm.rs` `reject_list_entries_paged`).
//!
//! The list is append-only. `length()` is read at the finalized and at the
//! latest block, every page at the latest one. Each failure refuses.

use std::time::{Duration, Instant};

use alloy_primitives::U256;
use alloy_sol_types::{sol, SolCall};
use attestation_verify::EvmFinalityTag;

use super::events::EvmReceiptProvider;
use crate::conn::RESPONSE_MARGIN;
use crate::error::{EnclaveError, Result};
use crate::networks::rgb::validation::{OpoutKey, RejectListEntry, RejectListLog};

sol! {
    /// `IRgbRejectList.Entry`.
    struct Entry {
        bytes32 opId;
        uint16 assignmentType;
        uint16 no;
        bool reject;
    }

    function length() external view returns (uint256);
    function entries(uint256 start, uint256 end) external view returns (Entry[] memory page);
}

/// Reads the whole list at `contract`. Refuses a list over
/// `max_reject_list_entries`, which bounds the calls and memory of one request.
/// Refuses before an RPC call that would end past `deadline`, the request's,
/// judged by the slowest call so far.
pub fn read_reject_list(
    provider: &dyn EvmReceiptProvider,
    contract: &[u8; 20],
    deadline: Instant,
) -> Result<RejectListLog> {
    let limits = crate::limits::get();
    let mut rpc = Budgeted {
        provider,
        contract,
        deadline,
        slowest: Duration::ZERO,
    };
    let latest = rpc.block_number(EvmFinalityTag::Latest)?;
    // A load-balanced node may report a finalized block past the latest one.
    let finalized = rpc.block_number(EvmFinalityTag::Finalized)?.min(latest);
    // A contract deployed after the finalized block has no finalized entries.
    let finalized_len = rpc.length_at(finalized)?.unwrap_or(0);
    let len = rpc
        .length_at(latest)?
        .ok_or_else(|| list_error(contract, "has no contract code at the latest block".into()))?;
    if finalized_len > len {
        return Err(list_error(
            contract,
            format!("is shorter at the latest block ({len}) than at the finalized one ({finalized_len})"),
        ));
    }
    let max = limits.max_reject_list_entries;
    if len > max {
        return Err(list_error(
            contract,
            format!("holds {len} entries, over the {max} this enclave reads"),
        ));
    }
    Ok(RejectListLog {
        entries: rpc.read_entries(len, limits.reject_list_page_entries, latest)?,
        finalized: finalized_len as usize,
    })
}

/// The provider under the request deadline.
struct Budgeted<'a> {
    provider: &'a dyn EvmReceiptProvider,
    contract: &'a [u8; 20],
    deadline: Instant,
    slowest: Duration,
}

impl Budgeted<'_> {
    /// Runs one RPC call if the slowest call so far still fits the deadline.
    /// The read is the last step of a validation, so a call that no longer
    /// fits is that validation out of time: the list and the provider are not
    /// at fault, and a later request can pass.
    fn run<T>(&mut self, call: impl FnOnce(&dyn EvmReceiptProvider) -> Result<T>) -> Result<T> {
        let started = Instant::now();
        if started + self.slowest + RESPONSE_MARGIN > self.deadline {
            tracing::warn!(
                contract = %hex::encode(self.contract),
                slowest_ms = self.slowest.as_millis() as u64,
                "the reject-list read no longer fits the request deadline"
            );
            return Err(EnclaveError::RgbValidationTimedOut);
        }
        let out = call(self.provider);
        self.slowest = self.slowest.max(started.elapsed());
        out
    }

    fn read_entries(
        &mut self,
        len: u64,
        page_size: u64,
        block: u64,
    ) -> Result<Vec<RejectListEntry>> {
        let contract = self.contract;
        let mut out = Vec::with_capacity(len as usize);
        let mut start = 0;
        while start < len {
            let end = (start + page_size).min(len);
            let data = entriesCall {
                start: U256::from(start),
                end: U256::from(end),
            }
            .abi_encode();
            let raw = self.run(|p| p.call(contract, &data, block))?;
            let page = entriesCall::abi_decode_returns_validate(&raw)
                .map_err(|e| list_error(contract, format!("returned a bad entries page: {e}")))?;
            if page.len() as u64 != end - start {
                return Err(list_error(
                    contract,
                    format!("returned {} entries for [{start}, {end})", page.len()),
                ));
            }
            out.extend(page.into_iter().map(entry));
            start = end;
        }
        Ok(out)
    }

    /// `length()` at `block`; `None` when no code is there.
    fn length_at(&mut self, block: u64) -> Result<Option<u64>> {
        let contract = self.contract;
        let raw = self.run(|p| p.call(contract, &lengthCall {}.abi_encode(), block))?;
        if raw.is_empty() {
            return Ok(None);
        }
        let len = lengthCall::abi_decode_returns_validate(&raw)
            .map_err(|e| list_error(contract, format!("returned a bad length: {e}")))?;
        u64::try_from(len)
            .map(Some)
            .map_err(|_| list_error(contract, format!("length {len} does not fit u64")))
    }

    fn block_number(&mut self, tag: EvmFinalityTag) -> Result<u64> {
        self.run(|p| p.get_block_by_tag(tag))?
            .map(|b| b.number)
            .ok_or_else(|| {
                EnclaveError::CrossCheck(format!(
                    "evm-rpc: the node reports no {tag:?} block - cannot read the reject list"
                ))
            })
    }
}

/// Runs the enclave's decoders of a reject-list `eth_call` output on `out`:
/// the output of `length()` and of `entries`. A validator child runs it on
/// each `eth_call` output before the enclave decodes the output, and does not
/// know which function the call was, so it runs both.
pub(crate) fn decode_call_output(out: &[u8]) {
    #[cfg(all(unix, test))]
    crate::networks::rgb::validation::reached_decoder("call-output");
    let _ = lengthCall::abi_decode_returns_validate(out);
    let _ = entriesCall::abi_decode_returns_validate(out);
}

fn entry(e: Entry) -> RejectListEntry {
    RejectListEntry {
        opout: OpoutKey {
            op: e.opId.0,
            ty: e.assignmentType,
            no: e.no,
        },
        reject: e.reject,
    }
}

fn list_error(contract: &[u8; 20], detail: String) -> EnclaveError {
    EnclaveError::CrossCheck(format!(
        "reject list 0x{} {detail} - refusing to sign",
        hex::encode(contract)
    ))
}

#[cfg(test)]
mod tests;
