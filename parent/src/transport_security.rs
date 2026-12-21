//! Host gRPC perimeter. mTLS authenticates the peer. The SHA-256 pin of the
//! leaf certificate gives an RPC role before any handler or enclave I/O runs.
//! Plaintext modes: `GRPC_ALLOW_INSECURE_LOOPBACK` on a loopback bind, and
//! any bind in a debug build with the `insecure-dev` feature.
use anyhow::{bail, Context as _, Result};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    future::Future,
    pin::Pin,
    sync::{Arc, Mutex, OnceLock},
    task::{Context, Poll},
    time::{Duration, Instant},
};
use tonic::{
    body::Body,
    transport::{
        server::{TcpConnectInfo, TlsConnectInfo},
        Certificate, ClientTlsConfig, Endpoint, Identity, ServerTlsConfig,
    },
    Status,
};
use tower::{Layer, Service};

#[derive(Clone, Copy, Debug)]
enum Role {
    CloneOperator,
    Listener,
    Observer,
}

pub struct ServerSecurity {
    pub tls: Option<ServerTlsConfig>,
    pub access: AccessLayer,
    pub max_connections: usize,
}

fn value(key: &str) -> Result<Option<String>> {
    match std::env::var(key) {
        Ok(v) if !v.is_empty() => Ok(Some(v)),
        Ok(_) => bail!("{key} must not be empty"),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(e) => Err(e).with_context(|| key.to_string()),
    }
}
fn read(path: &str) -> Result<Vec<u8>> {
    std::fs::read(path).with_context(|| format!("reading TLS file {path}"))
}

#[cfg(not(feature = "insecure-dev"))]
fn per_minute(key: &str, default: &str) -> Result<u32> {
    let limit = value(key)?
        .unwrap_or_else(|| default.into())
        .parse::<u32>()
        .with_context(|| format!("invalid {key}"))?;
    if !(1..=10000).contains(&limit) {
        bail!("{key} must be 1..10000");
    }
    Ok(limit)
}

fn max_connections() -> Result<usize> {
    let max_connections = value("GRPC_MAX_CONNECTIONS")?
        .unwrap_or_else(|| "64".into())
        .parse::<usize>()
        .context("invalid GRPC_MAX_CONNECTIONS")?;
    if !(1..=4096).contains(&max_connections) {
        bail!("GRPC_MAX_CONNECTIONS must be 1..4096");
    }
    Ok(max_connections)
}

impl ServerSecurity {
    /// `insecure-dev` build: plaintext, no ACL, any bind address.
    #[cfg(feature = "insecure-dev")]
    pub fn from_env(bind: std::net::IpAddr) -> Result<Self> {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let tls_vars = [
            "GRPC_TLS_CERT_FILE",
            "GRPC_TLS_KEY_FILE",
            "GRPC_TLS_CLIENT_CA_FILE",
            "GRPC_TLS_ACL_FILE",
        ];
        for key in tls_vars {
            if value(key)?.is_some() {
                bail!("insecure-dev build takes no TLS settings ({key} is set)");
            }
        }
        tracing::warn!(%bind, "insecure-dev build: plaintext gRPC, no client auth. Dev only");
        Ok(Self {
            tls: None,
            access: AccessLayer::unauthenticated(),
            max_connections: max_connections()?,
        })
    }

    #[cfg(not(feature = "insecure-dev"))]
    pub fn from_env(bind: std::net::IpAddr) -> Result<Self> {
        // Other dependencies can enable aws-lc. Select ring, so feature
        // unification cannot make rustls panic at startup.
        let _ = rustls::crypto::ring::default_provider().install_default();
        let max_connections = max_connections()?;
        let cert = value("GRPC_TLS_CERT_FILE")?;
        let key = value("GRPC_TLS_KEY_FILE")?;
        let ca = value("GRPC_TLS_CLIENT_CA_FILE")?;
        let acl = value("GRPC_TLS_ACL_FILE")?;
        let insecure = value("GRPC_ALLOW_INSECURE_LOOPBACK")?;
        if insecure.is_some() && insecure.as_deref() != Some("true") {
            bail!("GRPC_ALLOW_INSECURE_LOOPBACK must be true or absent");
        }
        if insecure.is_some() {
            if !bind.is_loopback()
                || cert.is_some()
                || key.is_some()
                || ca.is_some()
                || acl.is_some()
            {
                bail!("insecure mode requires loopback bind and no TLS settings");
            }
            return Ok(Self {
                tls: None,
                access: AccessLayer::unauthenticated(),
                max_connections,
            });
        }
        let (Some(cert), Some(key), Some(ca), Some(acl)) = (cert, key, ca, acl) else {
            bail!("mTLS requires GRPC_TLS_CERT_FILE, GRPC_TLS_KEY_FILE, GRPC_TLS_CLIENT_CA_FILE and GRPC_TLS_ACL_FILE");
        };
        let clone_limit = per_minute("GRPC_CLONE_MAX_PER_MINUTE", "30")?;
        // Each call makes one NSM document, so keep the rate low.
        let attest_limit = per_minute("GRPC_ATTEST_MAX_PER_MINUTE", "6")?;
        let access = AccessLayer::from_acl(
            &std::fs::read_to_string(acl)?,
            clone_limit,
            attest_limit,
            Duration::from_secs(60),
        )?;
        let tls = ServerTlsConfig::new()
            .identity(Identity::from_pem(read(&cert)?, read(&key)?))
            .client_ca_root(Certificate::from_pem(read(&ca)?))
            .client_auth_optional(false)
            .timeout(Duration::from_secs(5));
        Ok(Self {
            tls: Some(tls),
            access,
            max_connections,
        })
    }
}

/// Plaintext client target: an explicit loopback IP.
#[cfg(not(feature = "insecure-dev"))]
fn plaintext_allowed(host: &str) -> bool {
    host.parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
}
/// Plaintext client target: any host in an `insecure-dev` build.
#[cfg(feature = "insecure-dev")]
fn plaintext_allowed(_host: &str) -> bool {
    true
}

/// Client endpoint for clone and attest-verify. Plaintext is allowed only to
/// `plaintext_allowed` hosts. Partial TLS settings never downgrade to plaintext.
pub fn client_endpoint(url: &str) -> Result<Endpoint> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let endpoint = Endpoint::from_shared(url.to_owned())?
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(60));
    let ca = value("PARENT_TLS_CA_FILE")?;
    let cert = value("PARENT_TLS_CERT_FILE")?;
    let key = value("PARENT_TLS_KEY_FILE")?;
    let name = value("PARENT_TLS_SERVER_NAME")?;
    if endpoint.uri().scheme_str() == Some("http") {
        let host = endpoint.uri().host().unwrap_or("").trim_matches(['[', ']']);
        if !plaintext_allowed(host)
            || ca.is_some()
            || cert.is_some()
            || key.is_some()
            || name.is_some()
        {
            bail!("plaintext is allowed only for explicit loopback IP without TLS settings");
        }
        return Ok(endpoint);
    }
    if endpoint.uri().scheme_str() != Some("https") {
        bail!("Parent endpoint requires https");
    }
    let (Some(ca), Some(cert), Some(key)) = (ca, cert, key) else {
        bail!("https Parent requires PARENT_TLS_CA_FILE, PARENT_TLS_CERT_FILE and PARENT_TLS_KEY_FILE");
    };
    let mut tls = ClientTlsConfig::new()
        .ca_certificate(Certificate::from_pem(read(&ca)?))
        .identity(Identity::from_pem(read(&cert)?, read(&key)?));
    if let Some(name) = name {
        tls = tls.domain_name(name);
    }
    Ok(endpoint.tls_config(tls)?)
}

struct Window {
    start: Instant,
    used: u32,
}
/// A fixed window that all clients share.
struct Budget {
    limit: u32,
    window: Mutex<Window>,
}
impl Budget {
    fn new(limit: u32) -> Self {
        Self {
            limit,
            window: Mutex::new(Window {
                start: Instant::now(),
                used: 0,
            }),
        }
    }
    fn charge(&self, period: Duration, name: &str) -> Result<(), Status> {
        let mut window = self
            .window
            .lock()
            .map_err(|_| Status::unavailable(format!("{name} budget unavailable")))?;
        if window.start.elapsed() >= period {
            *window = Window {
                start: Instant::now(),
                used: 0,
            };
        }
        if window.used >= self.limit {
            return Err(Status::resource_exhausted(format!("{name} rate limit")));
        }
        window.used += 1;
        Ok(())
    }
}
struct Policy {
    roles: HashMap<[u8; 32], Role>,
    period: Duration,
    clone: Budget,
    attest: Budget,
}
#[derive(Clone)]
pub struct AccessLayer {
    policy: Option<Arc<Policy>>,
}
impl AccessLayer {
    fn unauthenticated() -> Self {
        Self { policy: None }
    }
    pub fn from_acl(
        acl: &str,
        clone_limit: u32,
        attest_limit: u32,
        period: Duration,
    ) -> Result<Self> {
        if clone_limit == 0 {
            bail!("invalid Clone budget");
        }
        if attest_limit == 0 {
            bail!("invalid AttestedPublicKey budget");
        }
        if period.is_zero() {
            bail!("invalid budget period");
        }
        let mut roles = HashMap::new();
        for (i, line) in acl.lines().enumerate() {
            let line = line.split('#').next().unwrap().trim();
            if line.is_empty() {
                continue;
            }
            let parts: Vec<_> = line.split_whitespace().collect();
            if parts.len() != 2 {
                bail!("ACL line {}: expected leaf_sha256 role", i + 1);
            }
            let pin: [u8; 32] = hex::decode(parts[0])?
                .try_into()
                .map_err(|_| anyhow::anyhow!("ACL fingerprint must be 32 bytes"))?;
            let role = match parts[1] {
                "clone-operator" => Role::CloneOperator,
                "listener" => Role::Listener,
                "observer" => Role::Observer,
                _ => bail!("unknown ACL role on line {}", i + 1),
            };
            if roles.insert(pin, role).is_some() {
                bail!("duplicate ACL fingerprint");
            }
            if roles.len() > 512 {
                bail!("ACL exceeds 512 identities");
            }
        }
        if roles.is_empty() {
            bail!("empty ACL");
        }
        Ok(Self {
            policy: Some(Arc::new(Policy {
                roles,
                period,
                clone: Budget::new(clone_limit),
                attest: Budget::new(attest_limit),
            })),
        })
    }
    fn authorize(&self, req: &http::Request<Body>) -> Result<(), Status> {
        let Some(policy) = &self.policy else {
            return Ok(());
        };
        let certs = req
            .extensions()
            .get::<TlsConnectInfo<TcpConnectInfo>>()
            .and_then(|info| info.peer_certs())
            .ok_or_else(|| Status::unauthenticated("client certificate required"))?;
        let leaf = certs
            .first()
            .ok_or_else(|| Status::unauthenticated("client certificate required"))?;
        let pin: [u8; 32] = Sha256::digest(leaf.as_ref()).into();
        let role = policy
            .roles
            .get(&pin)
            .ok_or_else(|| Status::permission_denied("client not authorized"))?;
        use tonic::server::NamedService;
        let service = <crate::grpc_proto::parent_service_server::ParentServiceServer<
            crate::grpc_server::ParentAdapterService,
        > as NamedService>::NAME;
        let prefix = format!("/{service}/");
        let method = req
            .uri()
            .path()
            .strip_prefix(&prefix)
            .ok_or_else(|| Status::permission_denied("RPC not authorized"))?;
        let read = matches!(
            method,
            "PublicKey" | "AttestedPublicKey" | "GetLastSavedBlock" | "Health"
        );
        let allowed = read
            || match role {
                Role::CloneOperator => method == "Clone",
                Role::Listener => method == "Sign",
                Role::Observer => false,
            };
        if !allowed {
            return Err(Status::permission_denied("RPC not authorized"));
        }
        match method {
            "Clone" => policy.clone.charge(policy.period, "clone"),
            "AttestedPublicKey" => policy.attest.charge(policy.period, "attestation"),
            _ => Ok(()),
        }
    }
}
impl<S> Layer<S> for AccessLayer {
    type Service = AccessService<S>;
    fn layer(&self, inner: S) -> Self::Service {
        AccessService {
            inner,
            access: self.clone(),
        }
    }
}
#[derive(Clone)]
pub struct AccessService<S> {
    inner: S,
    access: AccessLayer,
}
impl<S> Service<http::Request<Body>> for AccessService<S>
where
    S: Service<http::Request<Body>, Response = http::Response<Body>> + Send + 'static,
    S::Future: Send + 'static,
    S::Error: Send + 'static,
{
    type Response = http::Response<Body>;
    type Error = S::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }
    fn call(&mut self, req: http::Request<Body>) -> Self::Future {
        if let Err(status) = self.access.authorize(&req) {
            return Box::pin(async move { Ok(status.into_http()) });
        }
        Box::pin(self.inner.call(req))
    }
}

/// Limits open sockets for their full lifetime, including TLS handshakes.
/// HTTP/2 request limits do not bound the tonic TLS accept tasks.
pub struct LimitedIncoming {
    listener: tokio::net::TcpListener,
    permits: Arc<tokio::sync::Semaphore>,
    max_connection_duration: Option<Duration>,
}
impl LimitedIncoming {
    pub async fn bind(addr: std::net::SocketAddr, limit: usize) -> std::io::Result<Self> {
        if limit == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "zero connection limit",
            ));
        }
        Ok(Self {
            listener: tokio::net::TcpListener::bind(addr).await?,
            permits: Arc::new(tokio::sync::Semaphore::new(limit)),
            max_connection_duration: None,
        })
    }
    pub fn with_max_connection_duration(mut self, duration: Duration) -> Self {
        self.max_connection_duration = Some(duration);
        self
    }
    pub fn local_addr(&self) -> std::io::Result<std::net::SocketAddr> {
        self.listener.local_addr()
    }
}
impl tokio_stream::Stream for LimitedIncoming {
    type Item = std::io::Result<LimitedSocket>;
    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        match self.listener.poll_accept(cx) {
            Poll::Ready(Ok((stream, _))) => match self.permits.clone().try_acquire_owned() {
                Ok(permit) => Poll::Ready(Some(Ok(LimitedSocket {
                    stream,
                    _permit: permit,
                    max_connection_duration: self.max_connection_duration,
                    deadline: OnceLock::new(),
                }))),
                Err(_) => {
                    // Drop excess sockets. Do not spawn work or log each attempt.
                    drop(stream);
                    cx.waker().wake_by_ref();
                    Poll::Pending
                }
            },
            Poll::Ready(Err(e)) => Poll::Ready(Some(Err(e))),
            Poll::Pending => Poll::Pending,
        }
    }
}
pub struct LimitedSocket {
    stream: tokio::net::TcpStream,
    _permit: tokio::sync::OwnedSemaphorePermit,
    max_connection_duration: Option<Duration>,
    deadline: OnceLock<Pin<Box<tokio::time::Sleep>>>,
}
impl LimitedSocket {
    fn poll_deadline(&mut self, cx: &mut Context<'_>) -> std::io::Result<()> {
        if self
            .deadline
            .get_mut()
            .is_some_and(|deadline| deadline.as_mut().poll(cx).is_ready())
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "connection drain deadline expired",
            ));
        }
        Ok(())
    }
}
impl tonic::transport::server::Connected for LimitedSocket {
    type ConnectInfo = TcpConnectInfo;
    fn connect_info(&self) -> Self::ConnectInfo {
        // tonic calls this after the TLS handshake, before serving HTTP/2.
        if let Some(duration) = self.max_connection_duration {
            self.deadline
                .get_or_init(|| Box::pin(tokio::time::sleep(duration)));
        }
        self.stream.connect_info()
    }
}
impl tokio::io::AsyncRead for LimitedSocket {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        self.poll_deadline(cx)?;
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}
impl tokio::io::AsyncWrite for LimitedSocket {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        self.poll_deadline(cx)?;
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.poll_deadline(cx)?;
        Pin::new(&mut self.stream).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.poll_deadline(cx)?;
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}
