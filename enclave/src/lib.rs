#![deny(unsafe_code)]

// Release guards for three dev-only features:
//
//   * `allow-seed-import` - the parent can install a chosen seed, which
//     defeats in-enclave key custody.
//   * `mock-attestation`  - zero-PCR attestation documents pass, so a forged
//     enclave passes verification.
//   * `allow-debug-pcrs`  - the verifier stops refusing all-zero PCRs. A
//     debug-mode enclave reports those, and they identify no image.
//
// A release build (`debug_assertions` off) with any of them fails to compile.
// `not(test)` exempts the unit-test compilation only. Integration tests also
// compile the library without `cfg(test)`. Dev images build in debug mode.
macro_rules! dev_feature_release_guard {
    ($feature:literal, $msg:literal) => {
        #[cfg(all(feature = $feature, not(debug_assertions), not(test)))]
        compile_error!($msg);
    };
}

dev_feature_release_guard!(
    "allow-seed-import",
    "`allow-seed-import` must not be enabled in a release build (debug_assertions off): \
     it lets the parent install a chosen seed. Build dev images in debug mode."
);
dev_feature_release_guard!(
    "mock-attestation",
    "`mock-attestation` must not be enabled in a release build (debug_assertions off): \
     it accepts zero-PCR attestation documents."
);
dev_feature_release_guard!(
    "allow-debug-pcrs",
    "`allow-debug-pcrs` must not be enabled in a release build (debug_assertions off): \
     it removes the all-zero PCR rejection from the attestation verifier. Build dev images \
     in debug mode."
);

// Exactly one mint/burn signer role: each role is its own image with its own
// seed. `build.rs` derives the direction cfgs from the same two features.
#[cfg(all(feature = "mint-signer", feature = "burn-signer"))]
compile_error!(
    "mint-signer and burn-signer are mutually exclusive: the mint (EVM -> RGB) and burn \
     (RGB -> EVM) signers ship as separate enclave images with separate seeds. Build one \
     image per role"
);
#[cfg(all(
    feature = "rgb-validation",
    not(feature = "mint-signer"),
    not(feature = "burn-signer")
))]
compile_error!(
    "an RGB build requires a signer role: enable exactly one of `mint-signer` \
     (EVM -> RGB) or `burn-signer` (RGB -> EVM), e.g. `--no-default-features --features \
     vsock,kms-recipient,mint-signer`"
);

// The attested role reads the features. The gates read the `build.rs` cfgs.
// A cfg set from outside (for example RUSTFLAGS) must not make them disagree.
#[cfg(all(feature = "mint-signer", rgb_to_evm))]
compile_error!(
    "mint-signer with the `rgb_to_evm` cfg set: the image would attest Mint but compile the \
     release path. Do not set direction cfgs by hand; `build.rs` derives them"
);
#[cfg(all(feature = "burn-signer", evm_to_rgb))]
compile_error!(
    "burn-signer with the `evm_to_rgb` cfg set: the image would attest Burn but compile the \
     mint path. Do not set direction cfgs by hand; `build.rs` derives them"
);

// Each signer runs rgb-lib in a child process, over a Unix socket pair: the burn
// signer its consignment validation, the mint signer its fascia inspection.
#[cfg(all(feature = "rgb-validation", not(unix)))]
compile_error!(
    "a signer role needs a Unix target: it runs rgb-lib in a validator child over a Unix \
     socket pair"
);

// Only the mint signer has a persistent seed.
#[cfg(all(feature = "kms-persistence", not(feature = "mint-signer")))]
compile_error!(
    "kms-persistence requires mint-signer; seed persistence is available only to the RGB mint signer"
);

// One attestation source. The NSM device and the mock documents exclude each
// other: a build with both would attest with one and verify with the other.
#[cfg(all(feature = "nsm-attestation", feature = "mock-attestation"))]
compile_error!(
    "nsm-attestation and mock-attestation are mutually exclusive: enable NSM attestation for \
     an enclave image, or mock attestation for a dev build"
);
#[cfg(all(feature = "nsm-attestation", not(target_os = "linux")))]
compile_error!("nsm-attestation needs a Linux target: the NSM device is Linux only");
// A `vsock` build is an enclave image. Without a source it could not attest.
#[cfg(all(
    feature = "vsock",
    not(feature = "nsm-attestation"),
    not(feature = "mock-attestation")
))]
compile_error!(
    "a vsock build needs an attestation source: enable `nsm-attestation` (or `kms-recipient` \
     for the mint signer), or `mock-attestation` for a dev build"
);
// KMS seals the seed to the key in the NSM document, or, in mock mode, returns
// it in plaintext. Without either, seed custody has no KMS path.
#[cfg(all(
    feature = "kms-persistence",
    not(feature = "kms-recipient"),
    not(feature = "mock-attestation")
))]
compile_error!(
    "kms-persistence needs a KMS attestation source: enable `kms-recipient` (NSM), or \
     `mock-attestation` for a dev build"
);

pub mod attestation;
// Boot sequence for `main.rs`. In the library so clippy and tests cover it.
pub mod bootstrap;
pub mod cloning;
// Keeps CLOCK_REALTIME on the hypervisor PTP clock. Linux-only (`nix::time`).
#[cfg(target_os = "linux")]
pub mod clocksync;
pub mod config;
pub mod conn;
// The TLS rule of the loopback forwarders. Plain std, so tests run on all
// targets.
pub mod egress;
pub mod error;
pub mod framing;
pub mod keys;
#[cfg(feature = "kms-persistence")]
pub mod kms;
// The request memory model and its boot check.
pub mod limits;
pub mod memory;
pub mod networks;
pub mod policy;
#[cfg(feature = "kms-persistence")]
pub mod seed_persistence;
pub mod server;
pub mod state;
#[cfg(test)]
mod test_support;

#[cfg(all(feature = "vsock", target_os = "linux"))]
pub mod vsock_forwarder;

// Only the `enclave` proto package is vendored into the TEE build.
pub use enclave_proto as proto;
