//! Per-network validation, one module per chain family.
//!
//! Wiring only. `route.rs` holds the source/destination dispatch and the
//! route amount bind. Each network module owns the checks for its payload.

// `rgb` and `evm` always compile because shared code uses them (keys.rs PSBT
// signing, error.rs SpvError). Their heavy deps are behind `rgb-validation`.
pub mod evm;
pub mod rgb;
mod route;

pub(crate) use route::{validate_destination, validate_route_proofs, validate_source, RouteProof};
pub use route::{DestinationProof, SourceProof, ValidationContext};
