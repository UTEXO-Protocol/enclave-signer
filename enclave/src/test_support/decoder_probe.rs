//! A probe of the decoders that a validator child runs. Test builds only.
//!
//! The module has no role code, so a module that the mint-only test list
//! names can call the probe (`build/ci-mint-only-tests.txt`).

/// The environment variable of a lib-test validator child that names the
/// decoder in which the child panics ([`reached`]).
pub(crate) const PANIC_IN_ENV: &str = "UTEXO_RGB_VALIDATOR_PANIC_IN";

/// Marks that a decode reached `decoder`. A process whose [`PANIC_IN_ENV`]
/// names `decoder` panics here, so a test sees which decoders a decode job of
/// a validator child runs. Any other process goes on.
pub(crate) fn reached(decoder: &str) {
    if std::env::var_os(PANIC_IN_ENV).is_some_and(|name| name == decoder) {
        panic!("the test validator reached the decoder {decoder}");
    }
}
