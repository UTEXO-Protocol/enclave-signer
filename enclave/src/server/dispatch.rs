//! Request router: each proto oneof variant goes to one handler.
//!
//! This is the only place that turns a handler `Err` into an `ErrorResponse`.

#[cfg(not(feature = "kms-persistence"))]
use super::cloning::{handle_get_clone, handle_initiate_cloning, handle_set_clone};
use super::context::ServerContext;
use super::endpoints::handle_set_endpoints;
use super::health::handle_health;
use super::keys::{handle_get_attested_public_key, handle_get_public_key, handle_initialize};
use super::limits::{handle_get_limits, handle_set_limits};
#[cfg(all(feature = "rgb-validation", evm_to_rgb))]
use super::rights_refill::handle_sign_rights_refill;
use super::sign::handle_sign;
#[cfg(evm_to_rgb)]
use super::signers::handle_sign_btc;
#[cfg(rgb_to_evm)]
use super::signers::handle_sign_raw_digest;
#[cfg(feature = "rgb-validation")]
use super::spv::{handle_get_last_saved_block, handle_submit_headers};
use crate::error::EnclaveError;
use crate::proto::enclave_request::Request;
use crate::proto::enclave_response::Response;
use crate::proto::*;
use crate::state::ReplayReservation;

/// Error for a request whose network is not compiled into this build. A
/// build without `rgb-validation` returns it for `SubmitHeaders` and
/// `GetLastSavedBlock`, so callers see a refusal, not a silent no-op.
/// `features` names the build features that add the network.
#[cfg_attr(feature = "rgb-validation", allow(dead_code))]
pub(super) fn unsupported_build(network: &str, features: &str) -> EnclaveError {
    EnclaveError::InvalidRequest(format!(
        "enclave was not built with {network} support: this binary does not handle {network} \
         requests (rebuild with {features})"
    ))
}

/// Error for a request of the other signer role. A mint signer does not
/// release, and a burn signer does not mint.
pub(super) fn wrong_signer_role(what: &str) -> EnclaveError {
    let role = if cfg!(feature = "mint-signer") {
        "the mint signer (EVM -> RGB)"
    } else if cfg!(feature = "burn-signer") {
        "the burn signer (RGB -> EVM)"
    } else {
        "a combined signer"
    };
    EnclaveError::InvalidRequest(format!("this enclave is {role}: it does not sign {what}"))
}

/// Dispatch one request. A sign or `GetClone` that reserves a replay key
/// returns the reservation uncommitted. The caller commits it after the
/// response is written.
///
/// The request runs its validator child jobs in one child, which ends before
/// this returns, so before the reply is written
/// ([`crate::networks::rgb::validation::with_request_child`]).
pub(super) fn dispatch(
    request: EnclaveRequest,
    ctx: &ServerContext,
    deadline: std::time::Instant,
) -> (EnclaveResponse, Option<ReplayReservation<'_>>) {
    #[cfg(feature = "rgb-validation")]
    return crate::networks::rgb::validation::with_request_child(
        ctx.validator_program.clone(),
        deadline,
        || dispatch_request(request, ctx, deadline),
    );
    #[cfg(not(feature = "rgb-validation"))]
    dispatch_request(request, ctx, deadline)
}

fn dispatch_request(
    request: EnclaveRequest,
    ctx: &ServerContext,
    deadline: std::time::Instant,
) -> (EnclaveResponse, Option<ReplayReservation<'_>>) {
    let mut reservation = None;
    let result = match request.request {
        Some(Request::InitializeKey(req)) => {
            let path = if !req.mnemonic.is_empty() {
                "mnemonic-import"
            } else if req.seed.is_empty() {
                if cfg!(feature = "kms-persistence") {
                    "kms"
                } else {
                    "entropy"
                }
            } else {
                "seed-import"
            };
            tracing::info!("request: InitializeKey ({})", path);
            handle_initialize(ctx, req, deadline)
        }
        Some(Request::GetPublicKey(req)) => {
            tracing::info!("request: GetPublicKey");
            handle_get_public_key(ctx, req)
        }
        // Signing waits for the endpoints the operator sets at launch.
        Some(Request::Sign(req)) => {
            ctx.launch()
                .and_then(|_| handle_sign(ctx, req, deadline))
                .map(|(response, reserved)| {
                    reservation = reserved;
                    response
                })
        }
        Some(Request::SignBtc(req)) => {
            tracing::info!("request: SignBtc");
            // Plain-BTC signing prepares the UTXOs a mint spends.
            #[cfg(evm_to_rgb)]
            {
                ctx.launch().and_then(|_| handle_sign_btc(ctx, req))
            }
            #[cfg(not(evm_to_rgb))]
            {
                let _ = req;
                Err(wrong_signer_role("plain-BTC PSBTs"))
            }
        }
        // `SignRawMessage` asks for an EIP-191 `personal_sign` of any caller
        // bytes with the main bridge key. No feature or policy gate limits such
        // a signature. The proto has the variant, so refuse it explicitly.
        Some(Request::SignRawMessage(_)) => {
            tracing::warn!("request: SignRawMessage - not supported, refusing");
            Err(EnclaveError::InvalidRequest(
                "SignRawMessage is not supported".into(),
            ))
        }
        Some(Request::SignRawDigest(req)) => {
            tracing::info!("request: SignRawDigest");
            // The gas tx pays for the `fundsOut` submission.
            #[cfg(rgb_to_evm)]
            {
                ctx.launch().and_then(|_| handle_sign_raw_digest(ctx, req))
            }
            #[cfg(not(rgb_to_evm))]
            {
                let _ = req;
                Err(wrong_signer_role("EVM gas transactions"))
            }
        }
        Some(Request::SignRightsRefill(req)) => {
            tracing::info!("request: SignRightsRefill");
            // Only the mint signer holds mint rights. Like every signing
            // request it waits for launch; the rule itself reads no network.
            #[cfg(all(feature = "rgb-validation", evm_to_rgb))]
            {
                ctx.launch()
                    .and_then(|_| handle_sign_rights_refill(ctx, req, deadline))
            }
            #[cfg(not(all(feature = "rgb-validation", evm_to_rgb)))]
            {
                let _ = req;
                Err(wrong_signer_role("rights refills"))
            }
        }
        #[cfg(feature = "kms-persistence")]
        Some(Request::InitiateCloning(_) | Request::GetClone(_) | Request::SetClone(_)) => {
            Err(EnclaveError::InvalidRequest(
                "cloning is disabled with KMS persistence; initialize each replica from its configured seed"
                    .into(),
            ))
        }
        #[cfg(not(feature = "kms-persistence"))]
        Some(Request::InitiateCloning(req)) => {
            tracing::info!("request: InitiateCloning");
            handle_initiate_cloning(&ctx.state, req)
        }
        #[cfg(not(feature = "kms-persistence"))]
        Some(Request::GetClone(req)) => {
            tracing::info!("request: GetClone");
            return match handle_get_clone(ctx, req) {
                Ok((response, reserved)) => (response, Some(reserved)),
                Err(e) => (error_response(e.clone_error_code(), &e), None),
            };
        }
        #[cfg(not(feature = "kms-persistence"))]
        Some(Request::SetClone(req)) => {
            tracing::info!("request: SetClone");
            handle_set_clone(ctx, req)
        }
        Some(Request::SubmitHeaders(req)) => {
            tracing::info!(
                headers_len = req.headers.len(),
                start_height = req.start_height,
                "request: SubmitHeaders"
            );
            #[cfg(feature = "rgb-validation")]
            {
                handle_submit_headers(ctx, req)
            }
            #[cfg(not(feature = "rgb-validation"))]
            {
                let _ = req;
                Err(unsupported_build(
                    "rgb",
                    "`--features mint-signer` or `--features burn-signer`",
                ))
            }
        }
        Some(Request::GetLastSavedBlock(req)) => {
            tracing::info!("request: GetLastSavedBlock");
            #[cfg(feature = "rgb-validation")]
            {
                handle_get_last_saved_block(ctx, req)
            }
            #[cfg(not(feature = "rgb-validation"))]
            {
                let _ = req;
                Err(unsupported_build(
                    "rgb",
                    "`--features mint-signer` or `--features burn-signer`",
                ))
            }
        }
        Some(Request::GetAttestedPublicKey(req)) => {
            tracing::info!("request: GetAttestedPublicKey");
            handle_get_attested_public_key(ctx, req)
        }
        Some(Request::SetEndpoints(req)) => {
            tracing::info!("request: SetEndpoints");
            handle_set_endpoints(ctx, req)
        }
        Some(Request::SetLimits(req)) => {
            tracing::info!("request: SetLimits");
            handle_set_limits(ctx, req)
        }
        Some(Request::GetLimits(_)) => {
            tracing::debug!("request: GetLimits");
            handle_get_limits(ctx)
        }
        // All builds must answer the readiness probe.
        Some(Request::Health(_)) => {
            tracing::debug!("request: Health");
            handle_health(ctx)
        }
        None => {
            tracing::warn!("received empty request (no oneof variant set)");
            return (
                EnclaveResponse {
                    response: Some(Response::Error(ErrorResponse {
                        code: 1,
                        message: "empty request".into(),
                    })),
                },
                None,
            );
        }
    };

    let response = match result {
        Ok(resp) => resp,
        Err(e) => error_response(e.error_code(), &e),
    };
    (response, reservation)
}

/// The most bytes of an error text that dispatch logs and returns, the full
/// length after a cut included. A text can quote request data, such as a
/// request field. The log formatter keeps a buffer as large as the
/// longest line it wrote on each thread. So a long line would hold heap
/// after its request ends (`memory.rs`).
pub(crate) const MAX_ERROR_TEXT_BYTES: usize = 1024;

/// The text of `e`, as [`fit_error_text`] cuts it.
fn error_text(e: &EnclaveError) -> String {
    fit_error_text(e.to_string())
}

/// `text` within [`MAX_ERROR_TEXT_BYTES`]: a longer text is cut, never inside
/// a character, and ends with its full length. A text that fits stays as it
/// is, so a validator child cuts its refusal text with this too.
pub(crate) fn fit_error_text(mut text: String) -> String {
    if text.len() <= MAX_ERROR_TEXT_BYTES {
        return text;
    }
    let length = format!("... ({} bytes)", text.len());
    text.truncate(text.floor_char_boundary(MAX_ERROR_TEXT_BYTES - length.len()));
    text.push_str(&length);
    text
}

fn error_response(code: u32, e: &EnclaveError) -> EnclaveResponse {
    let message = error_text(e);
    if matches!(e, EnclaveError::EvmFinalityPending { .. }) {
        tracing::debug!("waiting for EVM finality: {message}");
    } else {
        tracing::warn!("handler error: {message}");
    }
    EnclaveResponse {
        response: Some(Response::Error(ErrorResponse { code, message })),
    }
}

#[cfg(test)]
mod error_text_tests {
    use super::*;

    /// A long error text, here one that quotes a request field, is cut to
    /// its limit before dispatch logs or returns it. A cut never splits a
    /// character, and a cut text stays as it is.
    #[test]
    fn a_long_error_text_is_cut_before_it_is_logged_or_returned() {
        let short = EnclaveError::CrossCheck("contract_id mismatch".into());
        assert_eq!(error_text(&short), short.to_string());

        for filler in ["a", "\u{00e9}", "\u{1f600}"] {
            let field = filler.repeat(4 * 1024 * 1024 / filler.len());
            // The text before the filler puts byte `MAX_ERROR_TEXT_BYTES`
            // inside a character of each multibyte filler, so the cut must
            // move back. The assert below checks this.
            let e = EnclaveError::CrossCheck(format!("RGB source declares x{field}"));
            if filler.len() > 1 {
                assert!(!e.to_string().is_char_boundary(MAX_ERROR_TEXT_BYTES));
            }
            let EnclaveResponse {
                response: Some(Response::Error(ErrorResponse { code, message })),
            } = error_response(3, &e)
            else {
                panic!("not an error response");
            };
            assert_eq!(code, 3);
            assert!(message.len() <= MAX_ERROR_TEXT_BYTES, "{}", message.len());
            assert!(
                message.ends_with(&format!("... ({} bytes)", e.to_string().len())),
                "{} bytes",
                message.len()
            );
            assert_eq!(fit_error_text(message.clone()), message);
        }
    }
}
