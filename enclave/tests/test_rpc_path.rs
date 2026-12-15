//! The configured provider path reaches the pinned TLS host without leaking
//! the API key in errors or logs when Alloy HTTP transport logging is disabled.
#![cfg(feature = "rgb-validation")]
use std::io::Write;
use std::sync::{Arc, Mutex};
use tracing_subscriber::util::SubscriberInitExt;
use utexo_bridge_enclave::config;
use utexo_bridge_enclave::networks::evm::events::{AlloyEvmClient, EvmReceiptProvider};

#[path = "support/rpc_reply.rs"]
mod rpc_reply;
#[path = "support/scoped_rpc.rs"]
mod scoped_rpc;
use scoped_rpc::Scoped;

#[derive(Clone)]
struct LogWriter(Arc<Mutex<Vec<u8>>>);

#[derive(Clone, Copy)]
enum ResponseKind {
    Success,
    RpcError,
    TransportError,
}

impl Write for LogWriter {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn rpc_path_reaches_pinned_tls_host_and_errors_hide_credentials() {
    let logs = LogWriter(Arc::new(Mutex::new(Vec::new())));
    let writer = logs.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::new(
            "trace,alloy_transport_http=off",
        ))
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    // This integration binary has one test. A global subscriber also captures
    // logs from the client's Tokio workers and spawned HTTP tasks. Like enclave
    // bootstrap, try_init also forwards dependencies' `log` events to tracing.
    subscriber.try_init().unwrap();
    tracing::trace!("RPC log capture is active");
    std::thread::spawn(|| tracing::trace!("Background log capture is active"))
        .join()
        .unwrap();
    for (method, response_kind) in [
        "eth_chainId",
        "eth_getTransactionReceipt",
        "eth_getBlockByNumber",
        "eth_call",
    ]
    .into_iter()
    .flat_map(|method| {
        [
            ResponseKind::Success,
            ResponseKind::RpcError,
            ResponseKind::TransportError,
        ]
        .map(|response_kind| (method, response_kind))
    }) {
        let (tls, server) = rpc_reply::serve_once("/v2/fixture-secret", move |request| {
            assert_eq!(request["method"], method);
            if matches!(response_kind, ResponseKind::TransportError) {
                // Closing after the request produces a real reqwest transport
                // error. Its underlying error may contain the credential URL.
                return None;
            }
            Some(if matches!(response_kind, ResponseKind::Success) {
                let result = match method {
                    "eth_chainId" => serde_json::json!("0xa4b1"),
                    "eth_call" => serde_json::json!("0x"),
                    _ => serde_json::Value::Null,
                };
                serde_json::json!({"jsonrpc":"2.0","id":request["id"],"result":result})
            } else {
                serde_json::json!({"jsonrpc":"2.0","id":request["id"],"error":{"code":-32000,"message":"provider echoed /v2/fixture-secret"}})
            })
        });
        let client = Scoped(Box::new(AlloyEvmClient::with_pinned_tls(&tls).unwrap()));
        let result = match method {
            "eth_chainId" => client.get_chain_id().map(|id| assert_eq!(id, 42161)),
            "eth_getTransactionReceipt" => client
                .get_transaction_receipt(&[1; 32])
                .map(|receipt| assert!(receipt.is_none())),
            "eth_getBlockByNumber" => client
                .get_block_by_number(1)
                .map(|block| assert!(block.is_none())),
            "eth_call" => client
                .call(&[2; 20], &[1, 2, 3, 4], 1)
                .map(|bytes| assert!(bytes.is_empty())),
            _ => unreachable!(),
        };
        server.join().unwrap();
        if matches!(response_kind, ResponseKind::Success) {
            result.unwrap();
        } else {
            let error = result.unwrap_err().to_string();
            assert!(!error.contains("fixture-secret"));
            assert!(error.contains(method));
            assert!(error.contains("failed"));
        }
    }
    tracing::trace!("RPC log capture remains active");
    let captured = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
    assert!(captured.contains("RPC log capture is active"));
    assert!(captured.contains("Background log capture is active"));
    assert!(captured.contains("RPC log capture remains active"));
    assert!(
        !captured.contains("fixture-secret"),
        "credential leaked into trace output"
    );
}
