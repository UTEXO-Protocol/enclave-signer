// The `fundsOut` release checks, its EIP-712 digest and its gas tx belong to
// the RGB -> EVM direction only.
#[cfg(all(feature = "rgb-validation", rgb_to_evm))]
pub mod burn_destination;
#[cfg(feature = "rgb-validation")]
pub mod capped_http;
#[cfg(all(feature = "rgb-validation", rgb_to_evm))]
pub(crate) mod crosscheck;
#[cfg(feature = "rgb-validation")]
pub mod events;
#[cfg(rgb_to_evm)]
pub(crate) mod gas_tx;
#[cfg(rgb_to_evm)]
pub(crate) mod lz_options;
#[cfg(feature = "rgb-validation")]
pub mod reject_list;
#[cfg(rgb_to_evm)]
pub mod signing;
pub mod validation;

pub(crate) const HASH_LEN: usize = 32;

/// Chain id of the RGB network in the bridge routes (`<evm> <-> 827166`). It is
/// a protocol constant, so code pins it and PCR0 measures it.
///
/// The RouteRegistry and CommissionManager select the verifier, settlement
/// module and commission rate by `(sourceChainId, destinationChainId)`. A
/// forged value sends an RGB release through a foreign verifier or rate.
/// `validate_rgb_source_identity` enforces it as the release `sourceChainId`;
/// `verify_rgb_funds_in` enforces it as the deposit `destinationChainId`.
pub const RGB_CHAIN_ID: u64 = 827166;

#[cfg(rgb_to_evm)]
pub(crate) const ADDRESS_LEN: usize = 20;
