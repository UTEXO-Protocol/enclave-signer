//! A loopback TLS endpoint that serves one JSON-RPC request.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

use rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};
use serde_json::Value;

use crate::config::EvmRpcTls;

/// Serves `reply` at `path`. A missing reply closes the connection.
pub fn serve_once(
    path: &'static str,
    reply: impl FnOnce(Value) -> Option<Value> + Send + 'static,
) -> (EvmRpcTls, JoinHandle<()>) {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let cert =
        CertificateDer::from_pem_slice(include_bytes!("../fixtures/evm_rpc_tls/rpc_test.pem"))
            .unwrap();
    let key =
        PrivateKeyDer::from_pem_slice(include_bytes!("../fixtures/evm_rpc_tls/rpc_test.key.pem"))
            .unwrap();
    let config = Arc::new(
        rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .unwrap(),
    );
    let server = std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let conn = rustls::ServerConnection::new(config).unwrap();
        let mut reader = BufReader::new(rustls::StreamOwned::new(conn, stream));
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        assert_eq!(line, format!("POST {path} HTTP/1.1\r\n"));
        let mut length = 0;
        let mut host_matches = false;
        loop {
            line.clear();
            assert_ne!(
                reader.read_line(&mut line).unwrap(),
                0,
                "incomplete headers"
            );
            if line == "\r\n" {
                break;
            }
            let lower = line.to_ascii_lowercase();
            if let Some(v) = lower.strip_prefix("content-length:") {
                length = v.trim().parse().unwrap();
            }
            if lower.trim() == format!("host: rpc.test:{port}") {
                host_matches = true;
            }
        }
        assert!(host_matches);
        let mut body = vec![0; length];
        reader.read_exact(&mut body).unwrap();
        if let Some(response) = reply(serde_json::from_slice(&body).unwrap()) {
            let body = response.to_string();
            write!(reader.get_mut(), "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
            reader.get_mut().flush().unwrap();
        }
    });
    let tls = EvmRpcTls {
        host: "rpc.test".into(),
        tls_port: port,
        ca_der: hex::decode(include_str!("../fixtures/evm_rpc_tls/ca_a.der.hex").trim()).unwrap(),
        path: path.into(),
    };
    (tls, server)
}
