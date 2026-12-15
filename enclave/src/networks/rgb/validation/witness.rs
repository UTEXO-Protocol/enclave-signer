//! The adapter that lets rgb-lib place each witness from the SPV proof the
//! consignment carries, against the enclave's own header chain.

#[cfg(any(test, rgb_to_evm))]
use std::cell::RefCell;
use std::num::NonZeroU32;

use bitcoin::block::Header;
#[cfg(any(test, rgb_to_evm))]
use bitcoin::Txid;
#[cfg(any(test, rgb_to_evm))]
use rgb_lib::{ChainNet, ResolveWitness, WitnessResolverError, WitnessStatus};

#[cfg(any(test, rgb_to_evm))]
use crate::error::EnclaveError;
use crate::error::Result;

/// The enclave's header chain, as consignment validation reads it.
pub trait BuriedHeaders {
    /// The header at `height`, if it is buried at the required depth and at or
    /// below the safe height. `Err` says why not.
    fn buried_header(&self, height: u32) -> Result<Header>;

    /// The highest block buried at the required depth when the validation
    /// began, if any was. It does not move while the validation runs.
    fn safe_height(&self) -> Option<NonZeroU32>;
}

/// Serves block headers and looks no transaction up, so a witness is mined
/// only where its SPV proof holds against a header of the enclave's chain.
/// rgb-lib reports the hash of that header with the witness, so this keeps no
/// record of the headers it served.
#[cfg(any(test, rgb_to_evm))]
pub(super) struct HeadersOnlyResolver<'a> {
    chain_net: ChainNet,
    headers: &'a dyn BuriedHeaders,
    /// The first refusal, with its own reason.
    failure: RefCell<Option<EnclaveError>>,
}

#[cfg(any(test, rgb_to_evm))]
impl<'a> HeadersOnlyResolver<'a> {
    pub(super) fn new(chain_net: ChainNet, headers: &'a dyn BuriedHeaders) -> Self {
        Self {
            chain_net,
            headers,
            failure: RefCell::new(None),
        }
    }

    /// Our own refusal behind an rgb-lib error.
    pub(super) fn take_failure(&self) -> Option<EnclaveError> {
        self.failure.borrow_mut().take()
    }

    fn refuse(&self, failure: EnclaveError) -> String {
        let reason = failure.to_string();
        self.failure.borrow_mut().get_or_insert(failure);
        reason
    }
}

#[cfg(any(test, rgb_to_evm))]
impl ResolveWitness for HeadersOnlyResolver<'_> {
    /// Reached for a witness with no proof, or with one that does not hold.
    fn resolve_witness(
        &self,
        witness_id: Txid,
    ) -> std::result::Result<WitnessStatus, WitnessResolverError> {
        let reason = self.refuse(EnclaveError::Spv(format!(
            "witness tx {witness_id} is not proven on chain: the consignment carries no SPV \
             proof of it that holds against the enclave header chain"
        )));
        Err(WitnessResolverError::ResolverIssue(
            Some(witness_id),
            reason,
        ))
    }

    fn get_block_header(
        &self,
        height: NonZeroU32,
    ) -> std::result::Result<Header, WitnessResolverError> {
        self.headers
            .buried_header(height.get())
            .map_err(|failure| WitnessResolverError::ResolverIssue(None, self.refuse(failure)))
    }

    fn check_chain_net(
        &self,
        chain_net: ChainNet,
    ) -> std::result::Result<(), WitnessResolverError> {
        if chain_net != self.chain_net {
            return Err(WitnessResolverError::WrongChainNet);
        }
        Ok(())
    }
}
