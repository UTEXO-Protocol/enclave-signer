// Used only by the non-vsock TCP fallback at the end of `main`.
#[cfg(not(all(feature = "vsock", target_os = "linux")))]
use std::net::TcpListener;

use utexo_bridge_enclave::bootstrap;
use utexo_bridge_enclave::config::BridgeConfig;
use utexo_bridge_enclave::policy::{BuildContext, SecurityPolicy};
use utexo_bridge_enclave::server::{self, ServerContext};
use utexo_bridge_enclave::state::EnclaveState;

/// The boot sequence, in order. Each step is one call into
/// [`utexo_bridge_enclave::bootstrap`]; nothing here does work itself.
fn main() {
    // A validator child runs its one job and no boot step.
    #[cfg(all(feature = "rgb-validation", unix))]
    if let Some(code) = bootstrap::validator_child() {
        std::process::exit(code);
    }
    bootstrap::init_tracing();
    tracing::info!("starting utexo-bridge-enclave");

    let build_ctx = BuildContext::current();
    // Before any thread starts: glibc marks mallopt MT-Unsafe. Fail closed: a
    // release build whose allocator can keep a freed frame resident beside the
    // next request does not start. See `memory.rs`.
    if let Err(msg) = utexo_bridge_enclave::memory::set_mmap_threshold(&build_ctx) {
        panic!("{msg}");
    }

    // Then the clock, which starts a thread: every later step reads the clock.
    // Fail closed: a release build without the hypervisor PTP clock does not
    // start.
    #[cfg(target_os = "linux")]
    if let Err(msg) = bootstrap::check_clock(&build_ctx, utexo_bridge_enclave::clocksync::start()) {
        panic!("{msg}");
    }

    let network = bootstrap::resolve_network(&bootstrap::bitcoin_network_str());
    let state = EnclaveState::new(network.bitcoin_network());

    // Pinned bridge config. Committed in attestation `user_data` and checked on
    // every signing request.
    let bridge_config = BridgeConfig::from_env();
    bootstrap::log_bridge_config(&bridge_config);
    // Fail closed: a signer without the asset pin does not start.
    #[cfg(feature = "rgb-validation")]
    if let Err(msg) = bootstrap::check_asset_pin(&bridge_config) {
        panic!("{msg}");
    }

    // Validate the build policy before starting the server. SetEndpoints
    // checks endpoint-dependent invariants later.
    let policy = SecurityPolicy::resolve(
        &build_ctx,
        &bridge_config,
        utexo_bridge_enclave::policy::EvmDataSource::Disabled,
        None,
    );
    if let Err(msg) = policy.assert_valid_at_boot(&build_ctx) {
        panic!("{msg}");
    }
    // Fail closed: a release build with too little memory for the largest
    // requests at the limits in force does not start. See `memory.rs`.
    let limits = utexo_bridge_enclave::limits::in_force(&bridge_config);
    if let Err(msg) = utexo_bridge_enclave::memory::check_at_boot(&limits, &build_ctx) {
        panic!("{msg}");
    }
    // Fail closed: a release signer whose validator child does not start
    // or confine itself, or whose kernel could end the enclave instead of a
    // child when memory runs out, does not start.
    #[cfg(all(feature = "rgb-validation", unix))]
    if let Err(msg) = bootstrap::check_validator_child(&build_ctx) {
        panic!("{msg}");
    }

    // No cloning with KMS persistence: every replica recovers its seed from KMS.
    #[cfg(not(feature = "kms-persistence"))]
    if let Err(msg) = bootstrap::install_env_cloning_secret(&state, &build_ctx) {
        panic!("{msg}");
    }

    // The policy and chain clients come with `SetEndpoints`. Until then the
    // enclave signs nothing.
    let ctx = ServerContext::awaiting_launch(
        state,
        bridge_config,
        #[cfg(feature = "rgb-validation")]
        bootstrap::build_header_chain(network),
        build_ctx,
    );

    #[cfg(all(feature = "vsock", target_os = "linux"))]
    {
        use vsock::VsockListener;

        let listener = VsockListener::bind_with_cid_port(vsock::VMADDR_CID_ANY, 5000)
            .expect("failed to bind vsock port 5000");
        tracing::info!("listening on vsock port 5000");

        serve(listener.incoming(), ctx);
    }

    #[cfg(not(all(feature = "vsock", target_os = "linux")))]
    {
        if let Err(msg) = bootstrap::check_tcp_listener(&build_ctx) {
            panic!("{msg}");
        }
        let listen_addr =
            std::env::var("ENCLAVE_LISTEN_ADDR").unwrap_or_else(|_| "127.0.0.1:5000".into());
        let listener = TcpListener::bind(&listen_addr)
            .unwrap_or_else(|_| panic!("failed to bind TCP {listen_addr}"));
        tracing::info!(%listen_addr, "listening on TCP");

        serve(listener.incoming(), ctx);
    }
}

/// Accept loop: a fixed worker pool behind a bounded queue.
/// The deadline starts at accept, so queue wait counts. Excess connections are
/// dropped.
fn serve<I, S>(incoming: I, ctx: ServerContext)
where
    I: IntoIterator<Item = std::io::Result<S>>,
    S: std::io::Read + std::io::Write + utexo_bridge_enclave::conn::SocketTimeout + Send + 'static,
{
    use std::sync::mpsc::{sync_channel, TrySendError};
    use std::sync::{Arc, Mutex};
    use utexo_bridge_enclave::conn::{
        DeadlineStream, MAX_QUEUED_CONNECTIONS, WORKER_STACK_BYTES, WORKER_THREADS,
    };
    use utexo_bridge_enclave::limits;

    let ctx = Arc::new(ctx);
    // The bounded queue is also the connection cap.
    let (tx, rx) = sync_channel::<(S, std::time::Instant)>(MAX_QUEUED_CONNECTIONS);
    let rx = Arc::new(Mutex::new(rx));

    for worker_id in 0..WORKER_THREADS {
        let rx = Arc::clone(&rx);
        let ctx = Arc::clone(&ctx);
        let worker = std::thread::Builder::new().stack_size(WORKER_STACK_BYTES);
        let spawned = worker.spawn(move || loop {
            // Hold the queue lock only to dequeue, so workers run concurrently.
            let next = {
                let guard = match rx.lock() {
                    Ok(g) => g,
                    Err(_) => {
                        tracing::error!(worker_id, "worker queue mutex poisoned; worker exiting");
                        break;
                    }
                };
                guard.recv()
            };
            match next {
                Ok((stream, deadline)) => {
                    // Keep the accept-time budget for framing, dispatch and seed init.
                    let idle = limits::get().io_idle_timeout();
                    let stream = DeadlineStream::with_deadline(stream, deadline, idle);
                    server::handle_connection_until(stream, &ctx, deadline);
                }
                // All senders dropped: the listener is gone.
                Err(_) => break,
            }
        });
        if let Err(e) = spawned {
            panic!("cannot start worker {worker_id}: {e}");
        }
    }

    for stream in incoming {
        match stream {
            // Queue wait counts in the budget, so no work starts after the
            // parent timed out.
            Ok(stream) => {
                let deadline = std::time::Instant::now() + limits::get().total_request_timeout();
                match tx.try_send((stream, deadline)) {
                    Ok(()) => tracing::debug!("connection queued"),
                    Err(TrySendError::Full(_)) => tracing::warn!(
                        cap = MAX_QUEUED_CONNECTIONS,
                        "connection queue full; dropping connection (slow-request backpressure)"
                    ),
                    Err(TrySendError::Disconnected(_)) => {
                        tracing::error!("no workers available; stopping accept loop");
                        break;
                    }
                }
            }
            Err(e) => tracing::error!("accept error: {e}"),
        }
    }
}
