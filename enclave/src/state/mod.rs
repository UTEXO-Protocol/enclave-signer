//! Enclave runtime state.
//!
//! - `enclave.rs`: the `Phase` machine and `EnclaveState`. All signing entry
//!   points go through `EnclaveState`.
//! - `replay_guard.rs`: the in-memory nonce and bridge-operation guards.
//! - `cloning_session.rs`: per-handshake cloning state.
//! - `hourly_limit.rs`: the mint signer's limits on rights refills and plain-BTC
//!   signing.

mod cloning_session;
mod enclave;
#[cfg(evm_to_rgb)]
mod hourly_limit;
mod replay_guard;

#[cfg(test)]
mod tests;

pub use cloning_session::CloningSession;
pub use enclave::{EnclaveState, ExportQuotaReservation, Phase};
#[cfg(evm_to_rgb)]
pub(crate) use hourly_limit::MAX_BTC_SIGNS_PER_HOUR;
#[cfg(evm_to_rgb)]
pub use hourly_limit::{HourlyLimit, MAX_REFILLS_PER_HOUR};
pub use replay_guard::NonceReplayGuard;
pub(crate) use replay_guard::ReplayReservation;
