//! The EVM JSON-RPC HTTP transport. It refuses a response body over
//! [`EVM_RPC_RESPONSE_CAP`] before parsing it: a receipt holds every log of its
//! transaction, so a depositor chooses its size.
//!
//! The validator child of the request decodes each response body first, with
//! the decoders that the enclave runs on it next ([`decode_as_enclave`]). The
//! enclave decodes the body only after the child ended its decode, so a panic
//! in serde_json, alloy or the enclave's own reading of a receipt or an
//! `eth_call` output ends the child, not the enclave.

use alloy::rpc::json_rpc::{RequestPacket, ResponsePacket};
use alloy::transports::http::reqwest;
use alloy::transports::{RpcError, TransportError, TransportErrorKind, TransportFut};
use prost::bytes::Bytes;
use serde_json::value::RawValue;

use crate::error::EnclaveError;

use crate::limits::{MAX_BURN_RPC_RESPONSE_BYTES, MAX_EVM_RPC_RESPONSE_BYTES};

/// The largest response this signer reads. The burn signer reads no receipt.
pub const EVM_RPC_RESPONSE_CAP: usize = if cfg!(rgb_to_evm) {
    MAX_BURN_RPC_RESPONSE_BYTES
} else {
    MAX_EVM_RPC_RESPONSE_BYTES
};

/// A JSON-RPC transport over one reqwest client and URL.
#[derive(Clone)]
pub(crate) struct CappedHttp {
    client: reqwest::Client,
    url: reqwest::Url,
}

impl CappedHttp {
    pub(crate) fn new(client: reqwest::Client, url: reqwest::Url) -> Self {
        Self { client, url }
    }

    async fn send(self, request: RequestPacket) -> Result<ResponsePacket, TransportError> {
        let mut response = self
            .client
            .post(self.url)
            .json(&request)
            .headers(request.headers())
            .send()
            .await
            .map_err(TransportErrorKind::custom)?;
        let status = response.status();
        // Content-Length only refuses early; the loop below enforces the cap.
        if response
            .content_length()
            .is_some_and(|len| len > EVM_RPC_RESPONSE_CAP as u64)
        {
            return Err(too_large());
        }
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(TransportErrorKind::custom)? {
            if body.len() + chunk.len() > EVM_RPC_RESPONSE_CAP {
                return Err(too_large());
            }
            body.extend_from_slice(&chunk);
        }
        let body = Bytes::from(body);
        let methods = request.method_names().map(str::to_owned).collect();
        crate::networks::rgb::validation::decode_first(
            crate::networks::rgb::validation::DecodeInput::EvmResponse {
                status: status.as_u16(),
                body: body.clone(),
                methods,
                ends_by: super::events::call_end(),
            },
        )
        .map_err(|e| TransportErrorKind::custom(ChildRefused(e)))?;
        decode(status.as_u16(), &body)
    }
}

/// Runs, on `body`, each decoder that the enclave runs on a response to a
/// request of `methods`: the JSON-RPC packet ([`decode`]), the result of each
/// method as alloy reads it for the enclave's calls, and the enclave's own
/// reading of a receipt and of an `eth_call` output. The child does not match
/// a response to its request, so it reads each result as each method of the
/// request. A validator child runs this before the enclave decodes the body.
pub(crate) fn decode_as_enclave(methods: &[String], status: u16, body: &[u8]) {
    let Ok(packet) = decode(status, body) else {
        return;
    };
    for payload in packet.payloads() {
        if let Some(result) = payload.as_success() {
            for method in methods {
                let _ = decode_result(method, result);
            }
        }
    }
}

/// Reads `result` as alloy reads the result of `method` for
/// [`super::events::AlloyEvmClient`], and then as the enclave reads that.
fn decode_result(method: &str, result: &RawValue) -> Result<(), TransportError> {
    use alloy::primitives::{Bytes, U64};
    use alloy::rpc::types::{Block, TransactionReceipt};
    match method {
        "eth_getTransactionReceipt" => {
            if let Some(receipt) = typed_result::<Option<TransactionReceipt>>(result)? {
                if let Ok(receipt) = super::events::map_alloy_receipt(receipt) {
                    super::events::decode_deposit_logs(&receipt);
                }
            }
        }
        "eth_getBlockByNumber" => {
            let _ = typed_result::<Option<Block>>(result)?;
        }
        "eth_chainId" => {
            let _ = typed_result::<U64>(result)?;
        }
        "eth_call" => {
            let out = typed_result::<Bytes>(result)?;
            super::reject_list::decode_call_output(&out);
        }
        // The enclave makes no other call.
        _ => {}
    }
    Ok(())
}

/// Alloy's `try_deserialize_ok` reads the typed result and, on a type error,
/// tries the same JSON as an error payload. Borrow the result so the child
/// can run both decoders without copying the response for each method.
fn typed_result<T: alloy::rpc::json_rpc::RpcRecv>(result: &RawValue) -> Result<T, TransportError> {
    let json = result.get();
    serde_json::from_str(json).map_err(|e| {
        let err = TransportError::deser_err(e, json);
        #[cfg(test)]
        if err.is_error_resp() {
            crate::test_support::decoder_probe::reached("error-payload");
        }
        err
    })
}

/// The enclave's error for a response that its validator child did not
/// decode to the end: the child crashed on it, ran past its kill time or
/// broke its protocol. [`child_error`] gives it back to the caller of the
/// RPC, through alloy.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
struct ChildRefused(EnclaveError);

/// The error of the validator child inside `e`, or `e` when it holds none.
pub(crate) fn child_error(e: TransportError) -> Result<EnclaveError, TransportError> {
    match e {
        RpcError::Transport(TransportErrorKind::Custom(custom)) => {
            match custom.downcast::<ChildRefused>() {
                Ok(refused) => Ok(refused.0),
                Err(custom) => Err(RpcError::Transport(TransportErrorKind::Custom(custom))),
            }
        }
        other => Err(other),
    }
}

/// The JSON-RPC answer in `body`, or the HTTP error of `status`.
pub(crate) fn decode(status: u16, body: &[u8]) -> Result<ResponsePacket, TransportError> {
    if !(200..300).contains(&status) {
        return Err(TransportErrorKind::http_error(
            status,
            String::from_utf8_lossy(body).into_owned(),
        ));
    }
    serde_json::from_slice(body)
        .map_err(|e| TransportError::deser_err(e, String::from_utf8_lossy(body)))
}

fn too_large() -> TransportError {
    tracing::warn!(
        max_bytes = EVM_RPC_RESPONSE_CAP,
        "an EVM RPC response is over its size limit; the request is refused"
    );
    TransportErrorKind::custom(ResponseTooLarge)
}

/// The refusal text of an oversized response. It holds no URL or key, so
/// callers may show it. The bridge is to match on it: keep it stable.
pub(crate) const RESPONSE_TOO_LARGE: &str = "response over MAX_EVM_RPC_RESPONSE_BYTES";

#[derive(Debug, thiserror::Error)]
#[error("{}", RESPONSE_TOO_LARGE)]
struct ResponseTooLarge;

pub(crate) fn is_too_large(err: &TransportError) -> bool {
    matches!(err, RpcError::Transport(TransportErrorKind::Custom(e)) if e.is::<ResponseTooLarge>())
}

impl tower_service::Service<RequestPacket> for CappedHttp {
    type Response = ResponsePacket;
    type Error = TransportError;
    type Future = TransportFut<'static>;

    fn poll_ready(
        &mut self,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: RequestPacket) -> Self::Future {
        Box::pin(self.clone().send(request))
    }
}

#[cfg(test)]
mod tests;
