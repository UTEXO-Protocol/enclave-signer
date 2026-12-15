//! The RGB validator for one Bitcoin network: it runs rgb-lib in a validator
//! child.

#[cfg(unix)]
use super::runner::ChildProgram;
use crate::error::EnclaveError;
use crate::error::Result;
use crate::networks::rgb::spv::Network;
#[cfg(any(test, rgb_to_evm))]
use rgb_lib::ChainNet;

/// Runs rgb-lib for the configured Bitcoin network in a validator child: the
/// consignment validation of a burn, and the fascia inspection of a mint or a
/// refill.
///
/// Witness status comes from the enclave's SPV proofs. The validator makes no
/// indexer call.
#[derive(Debug)]
pub struct RgbValidator {
    /// The chain a burn's consignment must be on. A fascia inspection
    /// reads no chain.
    #[cfg(any(test, rgb_to_evm))]
    pub(super) chain_net: ChainNet,
    /// The program a validator child runs; `None` inside a validator child.
    #[cfg(unix)]
    pub(super) program: Option<ChildProgram>,
}

impl RgbValidator {
    /// Creates a validator for `bitcoin_network`, a `BITCOIN_NETWORK` value
    /// (see [`Network::from_env_str`]).
    pub fn new(bitcoin_network: &str) -> Result<Self> {
        let network = Network::from_env_str(bitcoin_network).map_err(|e| {
            EnclaveError::Internal(format!("unknown bitcoin network {bitcoin_network}: {e}"))
        })?;
        // A mint signer keeps no chain, but it still refuses an unknown network.
        #[cfg(not(any(test, rgb_to_evm)))]
        let _ = network;
        tracing::info!(%bitcoin_network, "RGB validator configured");
        Ok(Self {
            #[cfg(any(test, rgb_to_evm))]
            chain_net: network.chain_net(),
            #[cfg(unix)]
            program: Some(child_program()?),
        })
    }

    /// This validator, with its validator children of `program`. A release
    /// build with `vsock`, as each image is, has no such choice.
    #[cfg(all(unix, any(test, debug_assertions, not(feature = "vsock"))))]
    pub fn with_program(mut self, program: ChildProgram) -> Self {
        self.program = Some(program);
        self
    }

    /// The validator of `chain_net` inside a validator child.
    #[cfg(all(rgb_to_evm, unix))]
    pub(super) fn for_chain_net(chain_net: ChainNet) -> Self {
        Self {
            chain_net,
            program: None,
        }
    }
}

/// The program of a validator child: this binary.
#[cfg(all(unix, not(test)))]
pub(super) fn child_program() -> Result<ChildProgram> {
    ChildProgram::this_binary()
}

/// The lib entry of this test binary.
#[cfg(all(unix, test))]
pub(super) fn child_program() -> Result<ChildProgram> {
    ChildProgram::test_entry(super::child::lib_test_entry())
}
