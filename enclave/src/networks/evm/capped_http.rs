//! The EVM JSON-RPC HTTP transport. It refuses a response body over
//! [`EVM_RPC_RESPONSE_CAP`] before parsing it: a receipt holds every log of its
//! transaction, so a depositor chooses its size.

use alloy::rpc::json_rpc::{RequestPacket, ResponsePacket};
use alloy::transports::http::reqwest;
use alloy::transports::{RpcError, TransportError, TransportErrorKind, TransportFut};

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
        decode(status.as_u16(), &body)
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
