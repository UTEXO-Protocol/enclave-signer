//! In-enclave RGB consignment validation through rgb-lib.
//!
//! This module only wires the submodules:
//!
//! - `source.rs`: validate an `RgbSource` payload and its SPV evidence.
//! - `validator.rs`: the validator of one Bitcoin network.
//! - `witness.rs`: the resolver of SPV-verified witness positions.
//! - `consensus.rs`: run rgb-lib validation over a consignment file.
//! - `child.rs`: the validator child, which runs that validation for the burn
//!   signer and asks it for every resolver answer, or rgb-lib's fascia
//!   inspection for the mint signer, and the decoders of external bytes for
//!   both.
//! - `ipc.rs`: the frames between a signer and its validator child.
//! - `runner.rs`: run a burn validation, a fascia inspection or a decode in a
//!   validator child, answer the resolvers of a validation and end the child
//!   before the request deadline.
//! - `session.rs`: the one validator child of a request, and the decode of
//!   each PSBT, header batch and EVM RPC response in it before the enclave
//!   decodes it.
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
#[cfg(unix)]
mod child;
#[cfg(any(test, rgb_to_evm))]
mod consensus;
#[cfg(any(test, rgb_to_evm))]
mod consignment;
#[cfg(unix)]
mod ipc;
mod reject_list;
#[cfg(unix)]
mod runner;
#[cfg(unix)]
mod session;
mod source;
mod types;
mod validator;
mod witness;

#[cfg(test)]
mod tests;

pub use asset_bind::pinned_asset;
pub use bfa::{decode_opid, lock_id, AnchorBinder, BoundAnchors, MintAnchor, VerifiedLock};
#[cfg(all(unix, any(test, debug_assertions, not(feature = "vsock"))))]
pub use child::{run_if_test_child, TEST_ENTRY_ENV};
#[cfg(unix)]
pub use child::{serve as serve_validator_child, CHILD_ARG};
#[cfg(all(unix, evm_to_rgb, any(test, debug_assertions, not(feature = "vsock"))))]
pub use child::{serve_stalling_on_inspection, serve_stalling_on_psbt_decode};
pub use reject_list::{
    ListAccess, OpoutKey, RejectListContract, RejectListEntry, RejectListLog, RejectListReader,
};
#[cfg(unix)]
pub use runner::{probe as probe_validator_child, ChildProgram, ChildReport};
#[cfg(all(unix, test))]
pub(crate) use session::faulty_program;
#[cfg(unix)]
pub use session::{decode_first, default_program, with_request_child, DecodeInput};
pub use source::assert_consignment_size;
#[cfg(rgb_to_evm)]
pub(crate) use source::validate_source;
pub use types::{TransitionSummary, ValidatedConsignment, WitnessBlock};
pub use validator::RgbValidator;
pub use witness::BuriedHeaders;
