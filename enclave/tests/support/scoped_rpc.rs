//! An EVM client that runs each call in a request scope. The scope names the
//! enclave binary as the validator child, which decodes each RPC response
//! before the enclave does. A test binary cannot serve that job, and outside
//! a scope the client would start the running binary.

use attestation_verify::EvmFinalityTag;
use std::time::{Duration, Instant};
use utexo_bridge_enclave::error::Result;
use utexo_bridge_enclave::networks::evm::events::{BlockData, EvmReceiptProvider, ReceiptData};
use utexo_bridge_enclave::networks::rgb::validation::{with_request_child, ChildProgram};

/// How long one scoped call may take.
const CALL_DEADLINE: Duration = Duration::from_secs(60);

/// The client a test calls.
type Provider = Box<dyn EvmReceiptProvider + Send + Sync>;

/// Wraps a client so each call runs in its own request scope.
pub struct Scoped(pub Provider);

impl Scoped {
    fn scope<T>(&self, call: impl FnOnce(&Provider) -> T) -> T {
        let child = ChildProgram::binary(env!("CARGO_BIN_EXE_utexo-bridge-enclave"));
        with_request_child(Some(child), Instant::now() + CALL_DEADLINE, || {
            call(&self.0)
        })
    }
}

impl EvmReceiptProvider for Scoped {
    fn get_transaction_receipt(&self, tx_hash: &[u8; 32]) -> Result<Option<ReceiptData>> {
        self.scope(|p| p.get_transaction_receipt(tx_hash))
    }
    fn get_block_by_tag(&self, tag: EvmFinalityTag) -> Result<Option<BlockData>> {
        self.scope(|p| p.get_block_by_tag(tag))
    }
    fn get_block_by_number(&self, number: u64) -> Result<Option<BlockData>> {
        self.scope(|p| p.get_block_by_number(number))
    }
    fn get_chain_id(&self) -> Result<u64> {
        self.scope(|p| p.get_chain_id())
    }
    fn call(&self, to: &[u8; 20], data: &[u8], block: u64) -> Result<Vec<u8>> {
        self.scope(|p| p.call(to, data, block))
    }
}
