//! In-enclave RGB consignment validation through rgb-lib.
//!
//! This module only wires the submodules:
//!
//! - `source.rs`: validate an `RgbSource` payload and its SPV evidence.
//! - `validator.rs`: the validator of one Bitcoin network.
//! - `witness.rs`: the resolver of SPV-verified witness positions.
//! - `consensus.rs`: run rgb-lib validation over a consignment file.
//! - `child.rs`: the validator child, which runs that validation for the burn
//!   signer and asks it for every resolver answer.
//! - `ipc.rs`: the frames between the burn signer and its validator child.
//! - `runner.rs`: run a burn validation in a validator child, answer its
//!   resolvers and end it before the request deadline.
//! - `consignment.rs`: read rgb-lib's inspection of the accepted file into
//!   plain shapes.
//! - `types.rs`: those shapes.
//! - `asset_bind.rs`: the asset a burn validation expects, the operator pin.
//! - `bfa.rs`: the BFA mint claims and their binding to EVM locks by lockId.
//! - `reject_list.rs`: the entries of the issuer's reject list and the
//!   resolver that reads the list rgb-lib names.
//!
//! The enclave does not trust the listener `consignment_valid` boolean.

mod asset_bind;
mod bfa;
#[cfg(all(rgb_to_evm, unix))]
mod child;
mod consensus;
mod consignment;
#[cfg(all(rgb_to_evm, unix))]
mod ipc;
mod reject_list;
#[cfg(all(rgb_to_evm, unix))]
mod runner;
mod source;
mod types;
mod validator;
mod witness;

#[cfg(test)]
mod tests;

pub use asset_bind::pinned_asset;
pub use bfa::lock_id;
pub(crate) use bfa::VerifiedLock;
pub use bfa::{decode_opid, AnchorBinder, BoundAnchors, MintAnchor};
#[cfg(all(rgb_to_evm, unix, any(test, debug_assertions, not(feature = "vsock"))))]
pub use child::run_if_test_child;
#[cfg(all(rgb_to_evm, unix))]
pub use child::{serve as serve_validator_child, CHILD_ARG};
pub use reject_list::{ListAccess, RejectListContract, RejectListReader};
pub(crate) use reject_list::{OpoutKey, RejectListEntry, RejectListLog};
#[cfg(all(rgb_to_evm, unix))]
pub(crate) use runner::ChildReport;
#[cfg(all(rgb_to_evm, unix))]
pub use runner::{probe as probe_validator_child, ChildProgram};
pub use source::assert_consignment_size;
#[cfg(rgb_to_evm)]
pub(crate) use source::validate_source;
pub(crate) use types::ValidatedConsignment;
pub use types::{TransitionSummary, WitnessBlock};
pub use validator::RgbValidator;
pub use witness::BuriedHeaders;
