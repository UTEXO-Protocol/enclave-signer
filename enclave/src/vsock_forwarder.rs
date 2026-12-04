//! TCP-to-vsock forwarder from the enclave to its external services (the EVM
//! RPC and KMS). It listens on loopback TCP and sends each connection over vsock
//! to the parent, where `vsock-proxy` relays it to the real endpoint.
//!
//! Trust boundary: the host controls this path. It can drop, delay, reorder or
//! forge bytes. The enclave verifies all data from it (in-enclave TLS) and
//! never trusts it as input.
//!
//! The listener is loopback only, but it is a generic egress path: any code in
//! the enclave process can use it. Each forwarder therefore sends on only a
//! connection that starts with a TLS handshake record ([`crate::egress`]).
//!
//! The host can accept a connection and then never serve it: a proxy whose
//! endpoint does not answer does this too. The client in the enclave gives up
//! and closes, but the host side stays open. So a forwarder holds at most
//! [`MAX_CONNECTIONS`] connections, and it closes a connection whose write
//! moves no byte, or whose second direction stays open after the first has
//! ended, for longer than the runtime limit `io_idle_timeout_secs`. These
//! times end a connection that does not move. A host that moves bytes slowly
//! can keep one for longer, and [`MAX_CONNECTIONS`] is then the bound.
//!
//! A connection that is open in both directions has no time limit: a client
//! can keep it for its next call. So the forwarder relies on each client to
//! close a connection that the host does not serve. Each client has a connect
//! timeout and a call timeout for that.

use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use vsock::VsockStream;

/// Parent instance CID in Nitro enclaves is always 3.
const PARENT_CID: u32 = 3;

/// Open connections of one forwarder. Each holds two threads and two sockets.
/// The clients are the request workers ([`crate::conn::WORKER_THREADS`]) and
/// the seed recovery. A client closes a connection that the host does not
/// serve, and the forwarder then ends it by its timeout, so the enclave's own
/// use stays far below this value. Over it, the forwarder closes a new
/// connection, and the client's call fails.
pub const MAX_CONNECTIONS: usize = 32;

/// Start a background thread that forwards each connection on `listener` to
/// the parent (`PARENT_CID`), port `vsock_port`. A connection that does not
/// start with a TLS handshake record is closed before the vsock is opened.
/// Untrusted path: see the module docs.
///
/// Errors of a connection are logged and never stop the enclave.
pub fn spawn(listener: TcpListener, vsock_port: u32) {
    let local_port = listener.local_addr().map_or(0, |a| a.port());
    tracing::info!(
        local_port,
        vsock_port,
        parent_cid = PARENT_CID,
        "vsock forwarder started: 127.0.0.1:{} -> vsock CID {}:{}",
        local_port,
        PARENT_CID,
        vsock_port
    );

    serve(listener, vsock_port, move || {
        VsockStream::connect_with_cid_port(PARENT_CID, vsock_port)
    });
}

/// The accept loop of one forwarder. `connect` opens the host side of a
/// connection. `vsock_port` is for the logs only.
fn serve<H, C>(listener: TcpListener, vsock_port: u32, connect: C)
where
    H: RelayStream,
    C: Fn() -> io::Result<H> + Send + Sync + 'static,
{
    let connect = Arc::new(connect);
    let open = Arc::new(AtomicUsize::new(0));
    thread::spawn(move || {
        for stream in listener.incoming() {
            match stream {
                Ok(tcp) => accept(tcp, vsock_port, &connect, &open),
                Err(e) => tracing::warn!("forwarder: TCP accept error: {e}"),
            }
        }
    });
}

/// Start the thread of one connection. Close the connection instead when
/// [`MAX_CONNECTIONS`] are open or the thread cannot start.
fn accept<H, C>(tcp: TcpStream, vsock_port: u32, connect: &Arc<C>, open: &Arc<AtomicUsize>)
where
    H: RelayStream,
    C: Fn() -> io::Result<H> + Send + Sync + 'static,
{
    let Some(slot) = Slot::take(open) else {
        tracing::warn!(
            vsock_port,
            "forwarder: {MAX_CONNECTIONS} connections are open, closing a new one"
        );
        return;
    };
    let connect = Arc::clone(connect);
    // Own thread per connection: the TLS check reads from the client, so a
    // slow client must not stop the accept loop.
    let started = thread::Builder::new()
        .name("forwarder".into())
        .spawn(move || {
            let _slot = slot;
            forward(tcp, vsock_port, &*connect);
        });
    if let Err(e) = started {
        tracing::warn!(
            vsock_port,
            "forwarder: cannot start a thread, closing the connection: {e}"
        );
    }
}

/// One of the [`MAX_CONNECTIONS`] places of a forwarder, free again on drop.
struct Slot(Arc<AtomicUsize>);

impl Slot {
    fn take(open: &Arc<AtomicUsize>) -> Option<Self> {
        // Only the accept loop takes a place, so no other thread adds between
        // the check and the add.
        if open.load(Ordering::SeqCst) >= MAX_CONNECTIONS {
            return None;
        }
        open.fetch_add(1, Ordering::SeqCst);
        Some(Self(Arc::clone(open)))
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Forward one connection until both directions have ended. See [`spawn`].
fn forward<H: RelayStream>(
    mut tcp: TcpStream,
    vsock_port: u32,
    connect: &impl Fn() -> io::Result<H>,
) {
    let header = match crate::egress::read_tls_record_header(&mut tcp) {
        Ok(header) => header,
        Err(e) => {
            tracing::warn!(vsock_port, "forwarder: connection refused: {e}");
            return;
        }
    };

    tracing::debug!(
        "forwarder: new connection, opening vsock to CID {}:{}",
        PARENT_CID,
        vsock_port
    );

    let vsock = match connect() {
        Ok(s) => {
            tracing::debug!(
                "forwarder: vsock connected to CID {}:{}",
                PARENT_CID,
                vsock_port
            );
            s
        }
        Err(e) => {
            tracing::error!(
                "forwarder: vsock connect to CID {}:{} failed: {e} \
                 (is vsock-proxy running on the host?)",
                PARENT_CID,
                vsock_port
            );
            return;
        }
    };

    let timeout = crate::limits::get().io_idle_timeout();
    if let Err(e) = relay(tcp, vsock, &header, timeout) {
        tracing::warn!(vsock_port, "forwarder: cannot relay the connection: {e}");
    }
}

/// Relay `client` and `host` in both directions until both have ended.
/// `first` goes to the host first: the bytes the TLS check read.
///
/// A write that moves no byte for `timeout` ends the connection. So does a
/// direction that stays open for `timeout` after the other one has ended.
fn relay<C: RelayStream, H: RelayStream>(
    mut client: C,
    mut host: H,
    first: &[u8],
    timeout: Duration,
) -> io::Result<()> {
    client.set_write_timeout(Some(timeout))?;
    host.set_write_timeout(Some(timeout))?;
    host.write_all(first)?;

    let mut client_w = client.try_clone()?;
    let mut host_r = host.try_clone()?;
    let (request_ended, request_end) = mpsc::channel();
    let (reply_ended, reply_end) = mpsc::channel();
    let reply = thread::Builder::new()
        .name("forwarder-reply".into())
        .spawn(move || {
            relay_half(
                "vsock->tcp",
                &mut host_r,
                &mut client_w,
                reply_ended,
                &request_end,
                timeout,
            );
        })?;
    relay_half(
        "tcp->vsock",
        &mut client,
        &mut host,
        request_ended,
        &reply_end,
        timeout,
    );
    let _ = reply.join();
    Ok(())
}

/// Relay one direction, then give the other direction `timeout` to end. After
/// that time, close both sockets: this wakes the other direction's blocked
/// read. A timeout on the socket cannot do it, because a read that already
/// blocks keeps the timeout it started with.
///
/// Dropping `ended` tells the other direction that this one has ended.
fn relay_half<R, W>(
    direction: &str,
    source: &mut R,
    destination: &mut W,
    ended: Sender<()>,
    other_end: &Receiver<()>,
    timeout: Duration,
) where
    R: Read + ShutdownStream,
    W: Write + ShutdownStream,
{
    match copy_half(source, destination) {
        Ok(bytes) => tracing::debug!("forwarder: {direction} closed ({bytes} bytes)"),
        Err(e) => tracing::debug!("forwarder: {direction} error: {e}"),
    }
    drop(ended);
    if other_end.recv_timeout(timeout) == Err(RecvTimeoutError::Timeout) {
        tracing::warn!(
            "forwarder: {direction} ended and the other direction stayed open \
             for {timeout:?}, closing the connection"
        );
        let _ = source.shutdown(Shutdown::Both);
        let _ = destination.shutdown(Shutdown::Both);
    }
}

/// One side of a relayed connection.
trait RelayStream: Read + Write + ShutdownStream + Send + Sized + 'static {
    fn try_clone(&self) -> io::Result<Self>;
    fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()>;
}

impl RelayStream for TcpStream {
    fn try_clone(&self) -> io::Result<Self> {
        TcpStream::try_clone(self)
    }

    fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        TcpStream::set_write_timeout(self, timeout)
    }
}

impl RelayStream for VsockStream {
    fn try_clone(&self) -> io::Result<Self> {
        VsockStream::try_clone(self)
    }

    fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        VsockStream::set_write_timeout(self, timeout)
    }
}

/// Socket shutdown applies to every cloned descriptor. Dropping just one copy
/// does not send EOF while the other relay direction still owns its clone.
trait ShutdownStream {
    fn shutdown(&self, how: Shutdown) -> io::Result<()>;
}

impl ShutdownStream for TcpStream {
    fn shutdown(&self, how: Shutdown) -> io::Result<()> {
        TcpStream::shutdown(self, how)
    }
}

impl ShutdownStream for VsockStream {
    fn shutdown(&self, how: Shutdown) -> io::Result<()> {
        VsockStream::shutdown(self, how)
    }
}

/// Relay one direction. A clean EOF closes only the destination's write half:
/// the peer can still finish its response through the reverse copy. A failed
/// copy tears down both sockets, waking the reverse copy instead of leaving a
/// thread and an upstream connection blocked indefinitely.
fn copy_half<R: Read + ShutdownStream, W: Write + ShutdownStream>(
    source: &mut R,
    destination: &mut W,
) -> io::Result<u64> {
    let result = io::copy(source, destination).and_then(|bytes| {
        destination.shutdown(Shutdown::Write)?;
        Ok(bytes)
    });
    if result.is_err() {
        let _ = source.shutdown(Shutdown::Both);
        let _ = destination.shutdown(Shutdown::Both);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    const TIMEOUT: Duration = Duration::from_secs(2);
    /// The `timeout` of [`relay`] in these tests.
    const STALL: Duration = Duration::from_millis(300);
    const HELLO: [u8; 3] = [0x16, 0x03, 0x01];

    fn pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let a = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let b = listener.accept().unwrap().0;
        for stream in [&a, &b] {
            stream.set_read_timeout(Some(TIMEOUT)).unwrap();
            stream.set_write_timeout(Some(TIMEOUT)).unwrap();
        }
        (a, b)
    }

    fn copy_both(mut left: TcpStream, mut right: TcpStream) -> mpsc::Receiver<io::Result<u64>> {
        let mut left_reply = left.try_clone().unwrap();
        let mut right_reply = right.try_clone().unwrap();
        let (done, receive) = mpsc::channel();
        let done_reply = done.clone();
        std::thread::spawn(move || {
            let _ = done.send(copy_half(&mut left, &mut right));
        });
        std::thread::spawn(move || {
            let _ = done_reply.send(copy_half(&mut right_reply, &mut left_reply));
        });
        receive
    }

    #[test]
    fn client_eof_reaches_upstream_without_discarding_the_reply() {
        let (mut client, left) = pair();
        let (right, mut upstream) = pair();
        let done = copy_both(left, right);

        client.write_all(b"request").unwrap();
        client.shutdown(Shutdown::Write).unwrap();
        let mut request = Vec::new();
        // The reverse relay holds a clone of the upstream socket. Upstream
        // still sees EOF, because `copy_half` shuts down the write half.
        upstream.read_to_end(&mut request).unwrap();
        assert_eq!(request, b"request");
        upstream.write_all(b"reply after request EOF").unwrap();
        upstream.shutdown(Shutdown::Write).unwrap();
        let mut reply = Vec::new();
        client.read_to_end(&mut reply).unwrap();
        assert_eq!(reply, b"reply after request EOF");
        for _ in 0..2 {
            done.recv_timeout(TIMEOUT).unwrap().unwrap();
        }
    }

    #[test]
    fn upstream_eof_reaches_client_without_discarding_the_remaining_request() {
        let (mut client, left) = pair();
        let (right, mut upstream) = pair();
        let done = copy_both(left, right);

        upstream.write_all(b"early response").unwrap();
        upstream.shutdown(Shutdown::Write).unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).unwrap();
        assert_eq!(response, b"early response");
        client.write_all(b"request after response EOF").unwrap();
        client.shutdown(Shutdown::Write).unwrap();
        let mut request = Vec::new();
        upstream.read_to_end(&mut request).unwrap();
        assert_eq!(request, b"request after response EOF");
        for _ in 0..2 {
            done.recv_timeout(TIMEOUT).unwrap().unwrap();
        }
    }

    struct FailedReader(TcpStream);

    impl Read for FailedReader {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::new(io::ErrorKind::ConnectionReset, "test reset"))
        }
    }

    impl ShutdownStream for FailedReader {
        fn shutdown(&self, how: Shutdown) -> io::Result<()> {
            self.0.shutdown(how)
        }
    }

    #[test]
    fn copy_error_closes_both_sockets_and_wakes_the_reverse_copy() {
        let (mut client, left) = pair();
        let (mut right, mut upstream) = pair();
        let mut left_reply = left.try_clone().unwrap();
        let mut right_reply = right.try_clone().unwrap();
        let (done, receive) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = done.send(copy_half(&mut right_reply, &mut left_reply));
        });
        let error = copy_half(&mut FailedReader(left), &mut right).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
        assert_eq!(client.read(&mut [0]).unwrap(), 0);
        assert_eq!(upstream.read(&mut [0]).unwrap(), 0);
        // A canceled reverse copy may observe EOF or NotConnected, depending
        // on the OS. It must terminate instead of retaining either socket.
        if let Err(error) = receive.recv_timeout(TIMEOUT).unwrap() {
            assert_eq!(error.kind(), io::ErrorKind::NotConnected);
        }
    }

    /// A client and a host with [`relay`] between them on its own thread. The
    /// channel gets a value when `relay` ends. The two sockets of `relay` have
    /// no timeout of their own, as in `forward`.
    fn relayed() -> (TcpStream, TcpStream, mpsc::Receiver<()>) {
        let (client, left) = pair();
        let (right, mut host) = pair();
        for stream in [&left, &right] {
            stream.set_read_timeout(None).unwrap();
            stream.set_write_timeout(None).unwrap();
        }
        let (done, receive) = mpsc::channel();
        thread::spawn(move || {
            relay(left, right, &HELLO, STALL).unwrap();
            let _ = done.send(());
        });
        read_hello(&mut host);
        (client, host, receive)
    }

    fn read_hello(host: &mut TcpStream) {
        let mut hello = [0u8; 3];
        host.read_exact(&mut hello).unwrap();
        assert_eq!(hello, HELLO);
    }

    #[test]
    fn a_silent_host_does_not_hold_the_connection_after_the_client_closes() {
        let (mut client, mut host, done) = relayed();

        client.write_all(b"request").unwrap();
        let closed = Instant::now();
        drop(client);

        // The host keeps its socket open and sends nothing.
        let mut request = Vec::new();
        host.read_to_end(&mut request).unwrap();
        assert_eq!(request, b"request");
        done.recv_timeout(TIMEOUT).unwrap();
        assert!(
            closed.elapsed() >= STALL,
            "the reply direction had its time"
        );
    }

    #[test]
    fn a_host_that_reads_nothing_does_not_hold_a_blocked_write() {
        let (mut client, _host, done) = relayed();

        // Fill every buffer on the way to the host, then give up as a client.
        client.set_write_timeout(Some(STALL)).unwrap();
        let chunk = [0u8; 64 * 1024];
        while client.write_all(&chunk).is_ok() {}
        drop(client);

        done.recv_timeout(TIMEOUT).unwrap();
    }

    #[test]
    fn a_client_that_reads_nothing_does_not_hold_a_blocked_write() {
        let (_client, mut host, done) = relayed();

        // Fill every buffer on the way to the client, then give up as a host.
        host.set_write_timeout(Some(STALL)).unwrap();
        let chunk = [0u8; 64 * 1024];
        while host.write_all(&chunk).is_ok() {}
        drop(host);

        done.recv_timeout(TIMEOUT).unwrap();
    }

    #[test]
    fn a_connection_open_in_both_directions_has_no_time_limit() {
        let (mut client, mut host, done) = relayed();

        assert_eq!(
            done.recv_timeout(3 * STALL),
            Err(mpsc::RecvTimeoutError::Timeout)
        );
        client.write_all(b"ping").unwrap();
        let mut ping = [0u8; 4];
        host.read_exact(&mut ping).unwrap();
        host.write_all(b"pong").unwrap();
        let mut pong = [0u8; 4];
        client.read_exact(&mut pong).unwrap();
        assert_eq!((&ping, &pong), (b"ping", b"pong"));

        drop(client);
        drop(host);
        done.recv_timeout(TIMEOUT).unwrap();
    }

    /// A forwarder whose host side is a TCP listener of the test.
    fn forwarder() -> (std::net::SocketAddr, TcpListener) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let host = TcpListener::bind("127.0.0.1:0").unwrap();
        let host_addr = host.local_addr().unwrap();
        serve(listener, 0, move || TcpStream::connect(host_addr));
        (addr, host)
    }

    /// The next connection to `host`, if one comes within `wait`.
    fn accept_within(host: &TcpListener, wait: Duration) -> Option<TcpStream> {
        host.set_nonblocking(true).unwrap();
        let start = Instant::now();
        let accepted = loop {
            match host.accept() {
                Ok((stream, _)) => break Some(stream),
                Err(e) if e.kind() != io::ErrorKind::WouldBlock => panic!("accept: {e}"),
                Err(_) if start.elapsed() >= wait => break None,
                Err(_) => thread::sleep(Duration::from_millis(5)),
            }
        };
        host.set_nonblocking(false).unwrap();
        if let Some(stream) = &accepted {
            stream.set_nonblocking(false).unwrap();
            stream.set_read_timeout(Some(TIMEOUT)).unwrap();
        }
        accepted
    }

    /// A client that has sent its TLS start to the forwarder.
    fn client_of(addr: std::net::SocketAddr) -> TcpStream {
        let mut client = TcpStream::connect(addr).unwrap();
        client.set_read_timeout(Some(TIMEOUT)).unwrap();
        // The forwarder may have closed a connection over its limit already.
        let _ = client.write_all(&HELLO);
        client
    }

    /// A client connection that has passed the TLS check and reached the host.
    fn connect(addr: std::net::SocketAddr, host: &TcpListener) -> (TcpStream, TcpStream) {
        let client = client_of(addr);
        let mut at_host = accept_within(host, TIMEOUT).expect("the connection reaches the host");
        read_hello(&mut at_host);
        (client, at_host)
    }

    /// True when the peer has closed the connection.
    fn is_closed(read: io::Result<usize>) -> bool {
        match read {
            Ok(n) => n == 0,
            Err(e) => e.kind() == io::ErrorKind::ConnectionReset,
        }
    }

    #[test]
    fn the_forwarder_closes_a_connection_over_its_limit() {
        let (addr, host) = forwarder();
        let mut held: Vec<_> = (0..MAX_CONNECTIONS).map(|_| connect(addr, &host)).collect();

        // One more: the forwarder closes it and opens nothing to the host.
        let mut extra = client_of(addr);
        assert!(is_closed(extra.read(&mut [0])));
        assert!(accept_within(&host, Duration::from_millis(100)).is_none());

        // A connection that ends gives its place back.
        drop(held.pop());
        let start = Instant::now();
        let mut at_host = loop {
            let _client = client_of(addr);
            if let Some(at_host) = accept_within(&host, Duration::from_millis(100)) {
                break at_host;
            }
            assert!(start.elapsed() < TIMEOUT, "the place did not come back");
        };
        read_hello(&mut at_host);
    }
}
