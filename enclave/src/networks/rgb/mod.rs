//! The RGB/BTC half of the bridge.
//!
//! This module only wires the submodules. Each check lives in a submodule:
//!
//! - `route.rs`: the entry points that `networks::route` calls.
//! - `scratch.rs`: the file rgb-lib reads a consignment or a fascia from.
//! - `validation/`: rgb-lib validation and inspection of a consignment, asset binding,
//!   and the `RgbValidator` of one Bitcoin network.
//! - `psbt_validation.rs`: binds a PSBT to a validated RGB transition.
//! - `psbt_commit.rs`: the mint signer's core: the transitions a PSBT commits.
//! - `btc_crosscheck.rs`: the plain-BTC (`SignBtc`) authorization gate.
//! - `btc_ownership.rs`: proves that the enclave controls an output or input script.
//! - `spv/`: the in-enclave Bitcoin header chain and Merkle verifier.
//! - `spv_crosscheck.rs`: anchors consignment witness txs in that chain.
//! - `signing/`: Taproot key-path signing with BIP-86 account keys.
//! - `flow.rs`: the mint/burn flow rules.

// The PSBT checks (`SignBtc`, the mint PSBT bind) apply to the EVM -> RGB
// direction only.
/// Test vectors only: no signing path reads a number from it.
#[cfg(all(test, feature = "rgb-validation"))]
pub(crate) mod bfa_schema;
#[cfg(evm_to_rgb)]
pub(crate) mod btc_crosscheck;
#[cfg(evm_to_rgb)]
pub mod btc_ownership;
#[cfg(feature = "rgb-validation")]
pub mod flow;
// The mint signer reads mints and refills from their fascias, with no consignment.
#[cfg(all(feature = "rgb-validation", evm_to_rgb))]
pub(crate) mod psbt_commit;
#[cfg(evm_to_rgb)]
mod psbt_fee_size;
#[cfg(evm_to_rgb)]
pub mod psbt_validation;
mod route;
#[cfg(feature = "rgb-validation")]
mod scratch;
pub mod signing;
pub mod spv;
#[cfg(feature = "rgb-validation")]
pub mod spv_crosscheck;
#[cfg(feature = "rgb-validation")]
pub mod validation;

#[cfg(evm_to_rgb)]
pub(crate) use route::validate_destination;
#[cfg(evm_to_rgb)]
pub(crate) use route::validate_destination_anchor;
#[cfg(all(feature = "rgb-validation", evm_to_rgb))]
pub(crate) use route::validate_rights_refill;
#[cfg(rgb_to_evm)]
pub(crate) use route::validate_source;
