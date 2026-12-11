use std::time::Duration;

use anyhow::Context;

use crate::header_source::ElectrumSource;

/// Default handler timeout. It must exceed the image deadline plus the wait
/// margin of `grpc_server`; a test checks it.
pub(crate) const DEFAULT_GRPC_REQUEST_TIMEOUT_SECS: u64 = 120;

/// Parent Adapter configuration, populated from environment variables.
pub struct Config {
    /// Bind host for the gRPC server (default 127.0.0.1; use 0.0.0.0 in Docker).
    pub grpc_host: String,

    /// Port for the gRPC server. The Listener connects here.
    pub grpc_port: u16,

    /// Enclave TCP address for local dev.
    pub enclave_addr: String,

    /// Enclave vsock CID (production, Nitro enclave).
    pub enclave_vsock_cid: u32,

    /// Enclave vsock port.
    pub enclave_vsock_port: u32,

    /// Use vsock instead of TCP.
    pub use_vsock: bool,

    /// Maximum active gRPC requests across all connections.
    pub grpc_max_concurrent: usize,

    /// Maximum active `Sign` requests across all connections. A `Sign`
    /// request holds its body and its decoded message (`request_shape`), so
    /// the default is lower than `grpc_max_concurrent`. It also follows the
    /// enclave's worker count and queue depth.
    pub grpc_max_concurrent_sign: usize,

    /// Maximum in-flight gRPC requests and HTTP/2 streams per connection.
    pub grpc_max_concurrent_per_conn: usize,

    /// Time limit for each gRPC handler.
    pub grpc_request_timeout_secs: u64,

    /// How long the reply of an EVM->RGB bridge sign is kept for a retry of
    /// the same request (see `signed_responses`). It stays within the
    /// enclave's replay window.
    pub signed_response_ttl_secs: u64,

    /// Count limit of kept replies.
    pub signed_response_max_entries: usize,

    /// Byte limit over all kept replies.
    pub signed_response_max_bytes: usize,

    /// Host for the `GET /health` readiness endpoint (default loopback).
    /// Do not expose it off-host, not even in Docker.
    pub health_host: String,

    /// Port for the health endpoint. The gRPC listener is h2 only. The probe
    /// is plain HTTP/1.1, so a shell script can curl it.
    pub health_port: u16,
}

impl Config {
    pub fn from_env() -> Self {
        Self {
            grpc_host: std::env::var("GRPC_HOST").unwrap_or_else(|_| "127.0.0.1".into()),
            grpc_port: env_or("GRPC_PORT", 5000),
            enclave_addr: std::env::var("ENCLAVE_ADDR").unwrap_or_else(|_| "127.0.0.1:5000".into()),
            enclave_vsock_cid: env_or("ENCLAVE_VSOCK_CID", 16),
            enclave_vsock_port: env_or("ENCLAVE_VSOCK_PORT", 5000),
            use_vsock: std::env::var("USE_VSOCK")
                .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
                .unwrap_or(false),
            grpc_max_concurrent: env_or("GRPC_MAX_CONCURRENT", 128usize).max(1),
            grpc_max_concurrent_sign: env_or("GRPC_MAX_CONCURRENT_SIGN", 8usize).max(1),
            grpc_max_concurrent_per_conn: env_or("GRPC_MAX_CONCURRENT_PER_CONN", 32usize).max(1),
            grpc_request_timeout_secs: env_or(
                "GRPC_REQUEST_TIMEOUT_SECS",
                DEFAULT_GRPC_REQUEST_TIMEOUT_SECS,
            )
            .max(1),
            signed_response_ttl_secs: env_or("SIGNED_RESPONSE_TTL_SECS", 3600u64),
            signed_response_max_entries: env_or("SIGNED_RESPONSE_MAX_ENTRIES", 1024usize),
            signed_response_max_bytes: env_or("SIGNED_RESPONSE_MAX_BYTES", 16usize << 20),
            health_host: std::env::var("HEALTH_HOST").unwrap_or_else(|_| "127.0.0.1".into()),
            health_port: env_or("HEALTH_PORT", 5001),
        }
    }
}

/// Parse `HEADER_ELECTRUM_URL` and `HEADER_SYNC_INTERVAL_SECS`.
///
/// An unset or empty value takes its default. A bad interval is an error that
/// stops the parent. A bad URL comes back as the inner `Err`. Header sync
/// reports it as `unconfigured`, and signing continues.
pub fn header_sync(
    url: Option<String>,
    interval_secs: Option<String>,
) -> anyhow::Result<(Result<Option<ElectrumSource>, String>, Duration)> {
    let source = match url.as_deref() {
        None | Some("") => Ok(None),
        Some(url) => ElectrumSource::new(url)
            .map(Some)
            .map_err(|e| format!("HEADER_ELECTRUM_URL: {e:#}")),
    };
    let secs = match interval_secs.as_deref() {
        None | Some("") => 10,
        Some(v) => v
            .parse::<u64>()
            .ok()
            .filter(|s| (1..=600).contains(s))
            .with_context(|| format!("HEADER_SYNC_INTERVAL_SECS must be 1..=600, got {v:?}"))?,
    };
    Ok((source, Duration::from_secs(secs)))
}

/// Refuses a vsock setting that is set but not a number. `env_or` would use
/// the default, which can send calls and credentials to a different enclave.
pub fn check_vsock_setting(name: &str, raw: Option<&str>) -> anyhow::Result<()> {
    match raw {
        Some(v) if v.parse::<u32>().is_err() => {
            anyhow::bail!("{name} must be an unsigned 32-bit integer, got {v:?}")
        }
        _ => Ok(()),
    }
}

fn env_or<T: std::str::FromStr>(key: &str, default: T) -> T {
    std::env::var(key)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `(source set, interval)`; the source slot is `Err` for a bad URL.
    fn parse(url: Option<&str>, secs: Option<&str>) -> anyhow::Result<(Result<bool, String>, u64)> {
        header_sync(url.map(Into::into), secs.map(Into::into))
            .map(|(source, interval)| (source.map(|s| s.is_some()), interval.as_secs()))
    }

    #[test]
    fn header_sync_settings() {
        assert_eq!(parse(None, None).unwrap(), (Ok(false), 10));
        assert_eq!(parse(Some(""), Some("")).unwrap(), (Ok(false), 10));
        assert_eq!(
            parse(Some("ssl://e.example.com:50002"), Some("1")).unwrap(),
            (Ok(true), 1)
        );
        assert_eq!(
            parse(Some("tcp://127.0.0.1:50001"), Some("600")).unwrap(),
            (Ok(true), 600)
        );
        // A bad URL does not stop the parent.
        for url in ["tcp://192.0.2.1:50001", "electrum:50002"] {
            let (source, secs) = parse(Some(url), None).unwrap();
            assert!(
                source.unwrap_err().starts_with("HEADER_ELECTRUM_URL: "),
                "{url}"
            );
            assert_eq!(secs, 10);
        }
        for secs in ["0", "601", "-1", "ten"] {
            assert!(parse(None, Some(secs)).is_err(), "{secs}");
        }
    }

    #[test]
    fn a_malformed_vsock_setting_is_refused() {
        assert!(check_vsock_setting("ENCLAVE_VSOCK_CID", None).is_ok());
        assert!(check_vsock_setting("ENCLAVE_VSOCK_CID", Some("17")).is_ok());
        for bad in ["", "sixteen", "-1", "4294967296"] {
            assert!(check_vsock_setting("ENCLAVE_VSOCK_CID", Some(bad)).is_err());
        }
    }
}
