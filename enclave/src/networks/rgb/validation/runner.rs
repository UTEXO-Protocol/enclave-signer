//! Runs the jobs of a request in its validator child (`session`): a burn
//! validation, whose resolvers the enclave answers, the inspection of a
//! mint's or a refill's fascia, and the decode of an input that the enclave
//! decodes next. An inspection and a decode ask nothing. The enclave ends the
//! child at its kill time, before the request deadline, also while the worker
//! answers one of its questions.
//!
//! The child is this binary started with `CHILD_ARG`, so exec gives it a new
//! address space. Of the enclave's environment it gets only `RUST_LOG`, and
//! one socket as its fd 0. The enclave keeps the scratch file, the one safe
//! height and every resolver answer, and it checks the verdict before it uses
//! it. A job that ends without a verdict ends the child too.

use std::cell::RefCell;
use std::ffi::OsString;
use std::io::{self, Read, Write};
#[cfg(rgb_to_evm)]
use std::num::NonZeroU32;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
#[cfg(target_os = "linux")]
use std::os::unix::process::ExitStatusExt;
use std::path::PathBuf;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

#[cfg(rgb_to_evm)]
use bitcoin::hashes::Hash as _;
use prost::bytes::Bytes;
use prost::Message;
#[cfg(rgb_to_evm)]
use rgb_lib::ChainNet;
#[cfg(rgb_to_evm)]
use sha2::{Digest, Sha256};

use super::super::scratch::with_scratch_file;
#[cfg(rgb_to_evm)]
use super::bfa::AnchorBinder;
use super::child::CHILD_ARG;
#[cfg(any(test, debug_assertions, not(feature = "vsock")))]
use super::child::TEST_ENTRY_ENV;
use super::ipc::{self, start, to_child, to_enclave, verdict};
#[cfg(rgb_to_evm)]
use super::reject_list::{ListAccess, RejectListContract};
use super::session;
#[cfg(rgb_to_evm)]
use super::types::{TransitionSummary, ValidatedConsignment, WitnessBlock};
use super::validator::RgbValidator;
#[cfg(rgb_to_evm)]
use super::witness::BuriedHeaders;
use crate::conn::{DeadlineStream, RESPONSE_MARGIN};
use crate::error::{EnclaveError, Result};
use crate::framing;
#[cfg(rgb_to_evm)]
use crate::limits::Limits;
use crate::memory::VALIDATOR_FRAME_FIXED_BYTES;
#[cfg(rgb_to_evm)]
use crate::networks::evm::events::with_calls_ending_by;

/// The program of a validator child, its arguments and its environment beside
/// `RUST_LOG`.
#[derive(Debug, Clone)]
pub struct ChildProgram {
    program: PathBuf,
    args: Vec<OsString>,
    env: Vec<(OsString, OsString)>,
}

impl ChildProgram {
    /// This binary with [`CHILD_ARG`]. On Linux the path names the running
    /// image, even after its file is replaced.
    pub(crate) fn this_binary() -> Result<Self> {
        #[cfg(target_os = "linux")]
        let program = PathBuf::from("/proc/self/exe");
        #[cfg(not(target_os = "linux"))]
        let program = std::env::current_exe().map_err(|e| {
            EnclaveError::Internal(format!(
                "cannot find this binary for the RGB validator: {e}"
            ))
        })?;
        Ok(Self::child_of(program))
    }

    /// The binary at `path` with [`CHILD_ARG`]: an integration test runs the
    /// binary that cargo built. A release build with `vsock`, as each image
    /// is, runs only [`Self::this_binary`].
    #[cfg(any(test, debug_assertions, not(feature = "vsock")))]
    pub fn binary(path: impl Into<PathBuf>) -> Self {
        Self::child_of(path.into())
    }

    /// This test binary, running only its test `entry` as the child.
    #[cfg(any(test, debug_assertions, not(feature = "vsock")))]
    pub fn test_entry(entry: &str) -> Result<Self> {
        let program = std::env::current_exe()
            .map_err(|e| EnclaveError::Internal(format!("cannot find the test binary: {e}")))?;
        Ok(Self {
            program,
            args: ["--exact", entry, "--nocapture"].map(OsString::from).into(),
            env: vec![(TEST_ENTRY_ENV.into(), "1".into())],
        })
    }

    /// Adds `key=value` to the child's environment.
    #[cfg(test)]
    pub(crate) fn with_env(mut self, key: &str, value: &str) -> Self {
        self.env.push((key.into(), value.into()));
        self
    }

    fn child_of(program: PathBuf) -> Self {
        Self {
            program,
            args: vec![CHILD_ARG.into()],
            env: Vec::new(),
        }
    }

    /// Starts the child with one end of a new socket as its fd 0. Each read
    /// and write on the other end stops at `kill_at`.
    pub(super) fn spawn(&self, kill_at: Instant) -> Result<Running> {
        let start_error = |e: io::Error| {
            let e = EnclaveError::Internal(format!(
                "cannot start the RGB validator {}: {e}",
                self.program.display()
            ));
            tracing::error!("{e}");
            e
        };
        let (ours, theirs) = UnixStream::pair().map_err(start_error)?;
        // The command holds a copy of the child's end until it drops here.
        // Then the enclave reads EOF when the child is gone.
        let child = {
            let mut command = Command::new(&self.program);
            command.args(&self.args).env_clear();
            if let Some(filter) = std::env::var_os("RUST_LOG") {
                command.env("RUST_LOG", filter);
            }
            command
                .envs(self.env.iter().map(|(key, value)| (key, value)))
                .stdin(Stdio::from(OwnedFd::from(theirs)))
                .stdout(Stdio::null())
                .stderr(Stdio::inherit())
                .spawn()
                .map_err(start_error)?
        };
        Ok(Running {
            child: Mutex::new(child),
            sock: ours,
            kill_at,
            reaped: AtomicBool::new(false),
            active_job: RefCell::new(()),
        })
    }
}

/// How a probe child set itself up, and the time from its start to its report.
#[derive(Debug, Clone, Copy)]
pub struct ChildReport {
    /// Each confinement step passed.
    pub confined: bool,
    pub oom_score_adj: i32,
    pub vm_data_bytes: u64,
    pub vm_rss_bytes: u64,
    pub spawn_ms: u64,
}

/// Starts a child of `program` that only reports how it set itself up, and
/// ends it within `within`.
pub fn probe(program: &ChildProgram, within: Duration) -> Result<ChildReport> {
    let started = Instant::now();
    let running = program.spawn(started + within)?;
    let ready = ready_of(&mut running.io(running.kill_at));
    let spawn_ms = millis(started.elapsed());
    let _ = running.finish();
    let ready = ready?;
    Ok(ChildReport {
        confined: ready.confined,
        oom_score_adj: ready.oom_score_adj,
        vm_data_bytes: ready.vm_data_bytes,
        vm_rss_bytes: ready.vm_rss_bytes,
        spawn_ms,
    })
}

/// Sends a probe job and reads the report of the child.
fn ready_of(io: &mut DeadlineStream<&UnixStream>) -> Result<ipc::Ready> {
    let start = ipc::Start {
        limits: None,
        job: Some(start::Job::Probe(ipc::Empty {})),
    };
    send(io, to_child::Body::Start(Box::new(start)))?;
    let frame = framing::read_frame_within(io, VALIDATOR_FRAME_FIXED_BYTES as u64)?;
    match ipc::ToEnclave::decode(Bytes::from(frame))?.body {
        Some(to_enclave::Body::Ready(ready)) => Ok(ready),
        _ => Err(EnclaveError::Internal(
            "the RGB validator answered its probe with another frame".into(),
        )),
    }
}

#[cfg(rgb_to_evm)]
impl RgbValidator {
    /// Validates `consignment` in the validator child of the request, and
    /// answers the child's resolvers from `bind`, `headers` and `lists` in
    /// this process. The child takes `limits`, the values in force here, as
    /// they are. It ends at [`kill_time`], and each EVM RPC call of an answer
    /// ends then too, so the reply is still written before `deadline`.
    /// Outside a request, it runs a child of this validator's program.
    pub(super) fn validate_in_child(
        &self,
        consignment: &[u8],
        bind: Option<AnchorBinder<'_>>,
        headers: &dyn BuriedHeaders,
        lists: &ListAccess<'_>,
        limits: &Limits,
        deadline: Instant,
    ) -> Result<ValidatedConsignment> {
        kill_time(deadline)?;
        let safe = headers.safe_height();
        let services = Services {
            headers,
            bind,
            lists,
            list_entries: limits.max_reject_list_entries,
        };
        with_scratch_file("consignment", consignment, |path| {
            let path = path.to_str().ok_or_else(|| {
                EnclaveError::Internal(format!("scratch path {} is not UTF-8", path.display()))
            })?;
            let job = ipc::Validate {
                consignment_path: path.into(),
                chain_net: self.chain_net.prefix().into(),
                safe_height: safe.map_or(0, NonZeroU32::get),
                bind_anchors: bind.is_some(),
                read_reject_list: lists.read.is_some(),
                asset_id: lists.asset_id.into(),
            };
            let start = ipc::Start {
                limits: Some(limits.into()),
                job: Some(start::Job::Validate(job)),
            };
            // The records of a verdict take fewer bytes than the file holds.
            let cap = consignment.len() as u64 + VALIDATOR_FRAME_FIXED_BYTES as u64;
            // The write of the file took time.
            kill_time(deadline)?;
            let started = Instant::now();
            let running = session::child_for_job(self.program.as_ref(), deadline)?;
            let kill_at = running.kill_at;
            let _span = tracing::info_span!("rgb_validator", pid = running.pid()).entered();
            let ex = running.until_killed(kill_at, |io| {
                with_calls_ending_by(kill_at, || exchange(io, start, cap, kill_at, &services))
            })?;
            let status = settle(&running, &ex.ended);
            tracing::info!(
                elapsed_ms = millis(started.elapsed()),
                requests = ex.requests,
                peak_rss_kib = ex.ended.peak_rss_bytes() / 1024,
                outcome = ex.ended.name(),
                "RGB validator job ended"
            );
            outcome(ex, status, lists.asset_id, self.chain_net, safe)
        })
    }
}

#[cfg(evm_to_rgb)]
impl RgbValidator {
    /// Inspects `fascia`, of the tx of `psbt`, with rgb-lib's
    /// `inspect_fascia` in the validator child of the request. It checks each
    /// bundle of `contract` against the BFA schema and renders a concealed
    /// seal for `network`. The child asks nothing. It ends at [`kill_time`],
    /// so the reply is still written before `deadline`. Outside a request,
    /// it runs a child of this validator's program.
    pub(crate) fn inspect_in_child(
        &self,
        psbt: &bitcoin::psbt::Psbt,
        fascia: &[u8],
        network: rgb_lib::BitcoinNetwork,
        contract: rgb_lib::ContractId,
        deadline: Instant,
    ) -> Result<rgb_lib::no_wallet::RgbInspection> {
        kill_time(deadline)?;
        with_scratch_file("fascia", fascia, |path| {
            let path = path.to_str().ok_or_else(|| {
                EnclaveError::Internal(format!("scratch path {} is not UTF-8", path.display()))
            })?;
            let job = ipc::Inspect {
                psbt: psbt.to_string(),
                fascia_path: path.into(),
                network: ipc::network_code(network),
                asset_id: contract.to_string(),
            };
            let start = ipc::Start {
                limits: None,
                job: Some(start::Job::Inspect(job)),
            };
            // The write of the file took time.
            kill_time(deadline)?;
            let started = Instant::now();
            let running = session::child_for_job(self.program.as_ref(), deadline)?;
            let _span = tracing::info_span!("rgb_validator", pid = running.pid()).entered();
            let cap = crate::memory::INSPECTION_FRAME_BYTES as u64;
            let ended = running.until_killed(running.kill_at, |io| {
                one_verdict(io, start, cap, running.kill_at, "a fascia inspection")
            })?;
            let status = settle(&running, &ended);
            tracing::info!(
                elapsed_ms = millis(started.elapsed()),
                peak_rss_kib = ended.peak_rss_bytes() / 1024,
                outcome = ended.name(),
                "RGB validator job ended"
            );
            inspection_outcome(ended, status)
        })
    }
}

/// When the enclave ends a validator child: [`RESPONSE_MARGIN`] before the
/// request deadline, so the reply can still be written. A time already past
/// refuses the validation before it starts.
pub(super) fn kill_time(deadline: Instant) -> Result<Instant> {
    deadline
        .checked_sub(RESPONSE_MARGIN)
        .filter(|at| *at > Instant::now())
        .ok_or_else(|| {
            EnclaveError::Io(io::Error::new(
                io::ErrorKind::TimedOut,
                "request deadline passed before RGB validation",
            ))
        })
}

fn millis(elapsed: Duration) -> u64 {
    u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
}

/// A started child. Several jobs of one request share it, one at a time, and
/// a job that the enclave runs while it answers a validation uses the same
/// socket (`session`). Dropping it ends and reaps the child, also on an early
/// return or an unwinding panic.
pub(super) struct Running {
    /// A [`KillTimer`] kills the child through the lock; only `finish` reaps.
    child: Mutex<Child>,
    sock: UnixStream,
    /// The kill time of the request: no read or write on `sock` goes past it.
    pub(super) kill_at: Instant,
    reaped: AtomicBool,
    /// Borrowed for the duration of the outer job. A resolver can run a
    /// nested decode on the same worker while its validation holds the borrow.
    active_job: RefCell<()>,
}

impl Running {
    pub(super) fn pid(&self) -> u32 {
        lock(&self.child).id()
    }

    /// The socket to the child, each read and write ending at `end`.
    fn io(&self, end: Instant) -> DeadlineStream<&UnixStream> {
        DeadlineStream::with_deadline(&self.sock, end, Duration::MAX)
    }

    /// Runs `work` on the socket, while a timer thread kills the child at
    /// `end`, the kill time or an earlier end of the job: the worker may then
    /// be in an answer that does not watch the time. Each read and write on
    /// the socket ends at `end` too. The timer stops before this returns.
    ///
    /// The timer can kill the child after `work` read a verdict and before
    /// the timer stops. A standalone job keeps its verdict, and the next job
    /// starts a new child. A nested decode reports a timeout because the
    /// kill also ended the validation waiting for the resolver's answer.
    pub(super) fn until_killed<T>(
        &self,
        end: Instant,
        work: impl FnOnce(&mut DeadlineStream<&UnixStream>) -> T,
    ) -> Result<T> {
        let end = end.min(self.kill_at);
        let outer_job = self.active_job.try_borrow_mut();
        let timer = KillTimer::default();
        let child = &self.child;
        let done = std::thread::scope(|scope| -> Result<T> {
            std::thread::Builder::new()
                .name("rgb-validator-timer".into())
                .spawn_scoped(scope, || timer.run(child, end))
                .map_err(|e| {
                    EnclaveError::Internal(format!(
                        "cannot start the kill timer of the RGB validator: {e}"
                    ))
                })?;
            let _stop = StopTimer(&timer);
            Ok(work(&mut self.io(end)))
        })?;
        if timer.fired() {
            let _ = session::end_child(self);
            if outer_job.is_err() {
                let deadline = if end < self.kill_at {
                    "EVM RPC call deadline"
                } else {
                    "validator kill time"
                };
                tracing::warn!(
                    deadline,
                    "the timer ended the shared RGB validator while it waited for a resolver answer"
                );
                return Err(EnclaveError::RgbValidationTimedOut);
            }
        }
        Ok(done)
    }

    /// Ends the child and reaps it. The kill does not change the status of a
    /// child that is already exiting, and a second call returns the status
    /// of the first.
    pub(super) fn finish(&self) -> io::Result<ExitStatus> {
        let mut child = lock(&self.child);
        let _ = child.kill();
        self.reaped.store(true, Ordering::Relaxed);
        child.wait()
    }
}

/// The exit status a job's outcome reads, after a job that ended as `ended`.
/// A verdict leaves the child for the next job of the request, unless the
/// kill timer ended it ([`Running::until_killed`]); any other end ends the
/// child (`session::end_child`), so the outcome can read how it ended.
pub(super) fn settle(running: &Running, ended: &Ended) -> io::Result<ExitStatus> {
    match ended {
        Ended::Verdict(_) => Ok(ExitStatus::default()),
        _ => session::end_child(running),
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Kills a child at its kill time from a thread of its own.
#[derive(Default)]
struct KillTimer {
    state: Mutex<TimerState>,
    wake: Condvar,
}

#[derive(Default)]
struct TimerState {
    stopped: bool,
    /// The timer killed the child.
    fired: bool,
}

impl KillTimer {
    /// Kills `child` at `kill_at`, unless the timer stops first. The kill
    /// holds the lock that a stop takes, and the worker stops the timer before
    /// it reaps, so the kill never reaches a reaped child.
    fn run(&self, child: &Mutex<Child>, kill_at: Instant) {
        let mut state = lock(&self.state);
        while !state.stopped {
            let left = kill_at.saturating_duration_since(Instant::now());
            if left.is_zero() {
                let _ = lock(child).kill();
                state.fired = true;
                return;
            }
            state = self
                .wake
                .wait_timeout(state, left)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }

    /// Whether the timer killed the child. Read after the timer thread ended.
    fn fired(&self) -> bool {
        lock(&self.state).fired
    }
}

/// Stops its timer when it drops: after the work, or on an unwinding panic.
struct StopTimer<'a>(&'a KillTimer);

impl Drop for StopTimer<'_> {
    fn drop(&mut self) {
        lock(&self.0.state).stopped = true;
        self.0.wake.notify_all();
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        if !self.reaped.load(Ordering::Relaxed) {
            let _ = self.finish();
        }
    }
}

/// The resolver answers the enclave gives its child.
#[cfg(rgb_to_evm)]
struct Services<'a> {
    headers: &'a dyn BuriedHeaders,
    bind: Option<AnchorBinder<'a>>,
    lists: &'a ListAccess<'a>,
    /// `max_reject_list_entries` of the start frame: the child reads no
    /// longer list, whatever the limits in force are now.
    list_entries: u64,
}

/// How an exchange with a child ended.
#[derive(Debug)]
pub(super) enum Ended {
    /// The child sent its verdict.
    Verdict(ipc::Verdict),
    /// The kill time came first.
    Deadline,
    /// The child closed its end: an EOF, or a write that failed.
    Closed,
    /// The child broke the protocol, as the text says.
    Protocol(String),
}

impl Ended {
    /// A name for the log line.
    pub(super) fn name(&self) -> &'static str {
        match self {
            _ if self.is_held() => "held",
            Ended::Verdict(verdict) => match &verdict.outcome {
                Some(verdict::Outcome::Validated(_)) => "validated",
                Some(verdict::Outcome::Inspected(_)) => "inspected",
                Some(verdict::Outcome::Decoded(_)) => "decoded",
                Some(verdict::Outcome::Refused(_)) => "refused",
                None => "empty verdict",
            },
            Ended::Deadline => "deadline",
            Ended::Closed => "closed",
            Ended::Protocol(_) => "protocol error",
        }
    }

    /// The child answered a refusal of the enclave with a held refusal.
    fn is_held(&self) -> bool {
        matches!(
            self,
            Ended::Verdict(ipc::Verdict {
                outcome: Some(verdict::Outcome::Refused(refusal)),
                ..
            }) if refusal.kind == ipc::REFUSAL_HELD
        )
    }

    /// The peak resident size the child reported, or 0.
    pub(super) fn peak_rss_bytes(&self) -> u64 {
        match self {
            Ended::Verdict(verdict) => verdict.peak_rss_bytes,
            _ => 0,
        }
    }
}

#[cfg(rgb_to_evm)]
/// The end of an exchange and what the enclave kept from it.
struct Exchange {
    ended: Ended,
    /// The enclave's own error of the request it refused.
    kept: Option<EnclaveError>,
    /// Digest of the lock records the enclave bound, in the order it sent them.
    locks: Sha256,
    /// Requests answered, for the log.
    requests: u64,
}

#[cfg(rgb_to_evm)]
/// Starts the child's job and answers its requests until its verdict, the
/// kill time, its end or a protocol error. A request after a refusal breaks
/// the protocol. No state grows with the number of requests.
fn exchange<S: Read + Write>(
    io: &mut S,
    start: ipc::Start,
    cap: u64,
    kill_at: Instant,
    services: &Services<'_>,
) -> Exchange {
    let mut ex = Exchange {
        ended: Ended::Closed,
        kept: None,
        locks: Sha256::new(),
        requests: 0,
    };
    let mut list_read = false;
    if let Err(e) = send(io, to_child::Body::Start(Box::new(start))) {
        ex.ended = io_end(&e, kill_at);
        return ex;
    }
    ex.ended = loop {
        let frame = match framing::read_frame_within(io, cap) {
            Ok(frame) => frame,
            Err(EnclaveError::Io(e)) => break io_end(&e, kill_at),
            Err(e) => break Ended::Protocol(e.to_string()),
        };
        // The fields of the message share the bytes of the frame.
        let request = match ipc::ToEnclave::decode(Bytes::from(frame)) {
            Ok(ipc::ToEnclave {
                body: Some(to_enclave::Body::Verdict(verdict)),
            }) => break Ended::Verdict(verdict),
            Ok(ipc::ToEnclave {
                body: Some(request),
            }) => request,
            Ok(ipc::ToEnclave { body: None }) => {
                break Ended::Protocol("a frame with no message".into())
            }
            Err(e) => break Ended::Protocol(format!("a frame that does not decode: {e}")),
        };
        if ex.kept.is_some() {
            break Ended::Protocol("a request after the enclave refused one".into());
        }
        let answer = match answer(request, &mut ex, &mut list_read, services) {
            Ok(answer) => answer,
            Err(what) => break Ended::Protocol(what),
        };
        // An answer still open at the kill time is the validation's timeout,
        // not the fault of the call the kill time cut.
        if Instant::now() >= kill_at {
            if let Some(cut) = ex.kept.take() {
                tracing::warn!("an answer to the RGB validator was cut at the kill time: {cut}");
            }
            break Ended::Deadline;
        }
        ex.requests += 1;
        if let Err(e) = send(io, answer) {
            break io_end(&e, kill_at);
        }
    };
    ex
}

#[cfg(rgb_to_evm)]
/// The answer to one request, or why the request breaks the protocol. A
/// refused request keeps the enclave's error, and the child gets `Refused`.
fn answer(
    request: to_enclave::Body,
    ex: &mut Exchange,
    list_read: &mut bool,
    services: &Services<'_>,
) -> std::result::Result<to_child::Body, String> {
    let served = match request {
        to_enclave::Body::Anchors(ask) => {
            let bind = services
                .bind
                .ok_or("mint anchors, but the enclave binds no anchor")?;
            // At most one record, checked before the records are read.
            if ask.records.len() > ipc::ANCHOR_RECORD_BYTES {
                return Err(format!(
                    "{} bytes of mint anchors in one request, over one record",
                    ask.records.len()
                ));
            }
            let anchors = ipc::unpack_anchors(&ask.records)?;
            bind(&anchors).map(|bound| {
                let locks = ipc::pack_locks(&bound.locks);
                ex.locks.update(&locks);
                to_child::Body::Bound(ipc::Bound {
                    evm_chain_id: bound.evm_chain_id,
                    locks,
                })
            })
        }
        to_enclave::Body::Header(height) => {
            if height == 0 {
                return Err("a header at height 0".into());
            }
            services
                .headers
                .buried_header(height)
                .map(|header| to_child::Body::Header(bitcoin::consensus::serialize(&header)))
        }
        to_enclave::Body::RejectList(ask) => {
            let read = services
                .lists
                .read
                .ok_or("a reject list, but the enclave reads no list")?;
            if std::mem::replace(list_read, true) {
                return Err("a second reject-list read".into());
            }
            let address = <[u8; 20]>::try_from(ask.address.as_ref())
                .map_err(|_| format!("a list address of {} bytes", ask.address.len()))?;
            let list = RejectListContract {
                chain_id: ask.chain_id,
                address,
            };
            read(&list).and_then(|log| {
                // The reader caps the list under the limits in force now.
                let entries = log.entries.len();
                if entries as u64 > services.list_entries {
                    return Err(EnclaveError::CrossCheck(format!(
                        "reject list 0x{} holds at least {entries} entries, over the {} in force \
                         when this validation started - refusing to sign",
                        hex::encode(address),
                        services.list_entries
                    )));
                }
                Ok(to_child::Body::Entries(ipc::pack_entries(log)))
            })
        }
        to_enclave::Body::Verdict(_) | to_enclave::Body::Ready(_) => {
            return Err("a frame that is not a request".into())
        }
    };
    Ok(served.unwrap_or_else(|e| {
        ex.kept = Some(e);
        to_child::Body::Refused(ipc::Empty {})
    }))
}

/// A read or write that failed ends the exchange at the kill time, or because
/// the child closed its end.
pub(super) fn io_end(e: &io::Error, kill_at: Instant) -> Ended {
    let timed_out = matches!(
        e.kind(),
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
    );
    if timed_out || Instant::now() >= kill_at {
        Ended::Deadline
    } else {
        Ended::Closed
    }
}

/// Writes one frame to the child. The message drops once it is encoded.
fn send<S: Write>(io: &mut S, body: to_child::Body) -> io::Result<()> {
    let frame = ipc::ToChild { body: Some(body) }.encode_to_vec();
    let len = u32::try_from(frame.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "a frame over 4 GiB"))?;
    io.write_all(&len.to_le_bytes())?;
    io.write_all(&frame)?;
    io.flush()
}

#[cfg(rgb_to_evm)]
/// The result of a validation, from the end of its exchange and the status
/// of its child. The enclave's own error of a refused request comes first.
fn outcome(
    ex: Exchange,
    status: io::Result<ExitStatus>,
    asset_id: &str,
    chain_net: ChainNet,
    safe: Option<NonZeroU32>,
) -> Result<ValidatedConsignment> {
    let Exchange {
        ended, kept, locks, ..
    } = ex;
    if let Some(kept) = kept {
        if !ended.is_held() {
            tracing::warn!(
                ended = ended.name(),
                "the RGB validator did not end with a held refusal after the enclave refused its \
                 request"
            );
        }
        return Err(kept);
    }
    let what = match ended {
        Ended::Verdict(ipc::Verdict {
            outcome: Some(verdict::Outcome::Validated(validated)),
            ..
        }) => match into_validated(*validated, asset_id, &locks.finalize(), chain_net, safe) {
            Ok(validated) => return Ok(validated),
            Err(what) => what,
        },
        Ended::Verdict(ipc::Verdict {
            outcome: Some(verdict::Outcome::Refused(refusal)),
            ..
        }) => match ipc::refusal_error(&refusal) {
            Ok(e) => return Err(e),
            Err(what) => what,
        },
        Ended::Verdict(ipc::Verdict {
            outcome: Some(verdict::Outcome::Inspected(_)),
            ..
        }) => "a fascia inspection for a consignment validation".into(),
        Ended::Verdict(ipc::Verdict {
            outcome: Some(verdict::Outcome::Decoded(_)),
            ..
        }) => "a decode verdict for a consignment validation".into(),
        Ended::Verdict(ipc::Verdict { outcome: None, .. }) => "a verdict with no outcome".into(),
        Ended::Deadline => {
            tracing::warn!("the enclave ended its RGB validator at the kill time");
            return Err(EnclaveError::RgbValidationTimedOut);
        }
        Ended::Closed => {
            let e = ended_without_verdict(status, CONSIGNMENT);
            tracing::error!("{e}");
            return Err(e);
        }
        Ended::Protocol(what) => what,
    };
    Err(broke_protocol(what))
}

/// The error of a child that broke the protocol, as `what` says.
pub(super) fn broke_protocol(what: String) -> EnclaveError {
    let e = EnclaveError::Internal(format!("the RGB validator broke its protocol: {what}"));
    tracing::error!("{e}");
    e
}

/// Starts a job that asks nothing, `job`, and reads its verdict within
/// `cap` bytes: the only frame of the child for the job. A request breaks the
/// protocol.
pub(super) fn one_verdict<S: Read + Write>(
    io: &mut S,
    start: ipc::Start,
    cap: u64,
    kill_at: Instant,
    job: &str,
) -> Ended {
    if let Err(e) = send(io, to_child::Body::Start(Box::new(start))) {
        return io_end(&e, kill_at);
    }
    let frame = match framing::read_frame_within(io, cap) {
        Ok(frame) => frame,
        Err(EnclaveError::Io(e)) => return io_end(&e, kill_at),
        Err(e) => return Ended::Protocol(e.to_string()),
    };
    match ipc::ToEnclave::decode(Bytes::from(frame)) {
        Ok(ipc::ToEnclave {
            body: Some(to_enclave::Body::Verdict(verdict)),
        }) => {
            #[cfg(all(test, rgb_to_evm))]
            tests::after_verdict(&verdict);
            Ended::Verdict(verdict)
        }
        Ok(ipc::ToEnclave { body: Some(_) }) => {
            Ended::Protocol(format!("a request, but {job} asks nothing"))
        }
        Ok(ipc::ToEnclave { body: None }) => Ended::Protocol("a frame with no message".into()),
        Err(e) => Ended::Protocol(format!("a frame that does not decode: {e}")),
    }
}

/// The inspection of a fascia, from the end of its exchange and the status of
/// its child. The enclave applies its own rules to it
/// (`rgb::psbt_commit`).
#[cfg(evm_to_rgb)]
fn inspection_outcome(
    ended: Ended,
    status: io::Result<ExitStatus>,
) -> Result<rgb_lib::no_wallet::RgbInspection> {
    let what = match ended {
        Ended::Verdict(ipc::Verdict {
            outcome: Some(verdict::Outcome::Inspected(json)),
            ..
        }) => match serde_json::from_slice(&json) {
            Ok(inspection) => return Ok(inspection),
            Err(e) => format!("an inspection that does not decode: {e}"),
        },
        // A held refusal breaks the protocol, as the enclave refused nothing.
        Ended::Verdict(ipc::Verdict {
            outcome: Some(verdict::Outcome::Refused(refusal)),
            ..
        }) => match ipc::refusal_error(&refusal) {
            Ok(e) => return Err(e),
            Err(what) => what,
        },
        Ended::Verdict(ipc::Verdict {
            outcome: Some(verdict::Outcome::Validated(_)),
            ..
        }) => "a consignment verdict for a fascia inspection".into(),
        Ended::Verdict(ipc::Verdict {
            outcome: Some(verdict::Outcome::Decoded(_)),
            ..
        }) => "a decode verdict for a fascia inspection".into(),
        Ended::Verdict(ipc::Verdict { outcome: None, .. }) => "a verdict with no outcome".into(),
        Ended::Deadline => {
            tracing::warn!("the enclave ended its RGB validator at the kill time");
            return Err(EnclaveError::RgbValidationTimedOut);
        }
        Ended::Closed => {
            let e = ended_without_verdict(status, FASCIA);
            tracing::error!("{e}");
            return Err(e);
        }
        Ended::Protocol(what) => what,
    };
    Err(broke_protocol(what))
}

#[cfg(rgb_to_evm)]
/// The consignment of a verdict, after the checks that tie it to this
/// validation, or what broke the protocol. Its mint locks must be the ones the
/// enclave bound, whose digest is `answered_locks`.
fn into_validated(
    v: ipc::Validated,
    asset_id: &str,
    answered_locks: &[u8],
    chain_net: ChainNet,
    safe: Option<NonZeroU32>,
) -> std::result::Result<ValidatedConsignment, String> {
    if v.contract_id.as_ref() != asset_id.as_bytes() {
        return Err("a verdict on another asset than the one the enclave sent".into());
    }
    if v.chain_net.as_ref() != chain_net.prefix().as_bytes() {
        return Err(format!(
            "a verdict on another chain than {}",
            chain_net.prefix()
        ));
    }
    let witness_blocks = ipc::unpack_witness_blocks(&v.witness_blocks)?;
    if !witness_blocks.is_sorted_by(|a, b| a.txid < b.txid) {
        return Err("witness blocks out of txid order".into());
    }
    // The one view of the chain: no witness above the safe height of the start.
    let safe = safe.map_or(0, NonZeroU32::get);
    if let Some(block) = witness_blocks
        .iter()
        .find(|block| !(1..=safe).contains(&block.height))
    {
        return Err(format!(
            "a witness block at height {}, not from 1 to {safe}",
            block.height
        ));
    }
    let (settling_witness_txid, settling_transition) = match v.settling {
        Some(settling) => {
            let (txid, transition) = settling_of(settling, &witness_blocks)?;
            (Some(txid), Some(transition))
        }
        None => (None, None),
    };
    if Sha256::digest(&v.mint_locks).as_slice() != answered_locks {
        return Err("mint locks other than the ones the enclave bound".into());
    }
    let mint_locks = ipc::unpack_locks(&v.mint_locks)?;
    Ok(ValidatedConsignment {
        contract_id: asset_id.to_owned(),
        chain_net: chain_net.prefix().to_owned(),
        settling_witness_txid,
        settling_transition,
        witness_blocks,
        mint_locks,
    })
}

#[cfg(rgb_to_evm)]
/// The settling transition of a verdict, with its witness txid. The witness
/// must have a block in `witness_blocks`, which are in ascending order of
/// their display-order txid.
fn settling_of(
    settling: ipc::Settling,
    witness_blocks: &[WitnessBlock],
) -> std::result::Result<(bitcoin::Txid, TransitionSummary), String> {
    let txid = <[u8; 32]>::try_from(settling.witness_txid.as_ref())
        .map_err(|_| format!("a settling txid of {} bytes", settling.witness_txid.len()))?;
    let mut display = txid;
    display.reverse();
    if witness_blocks
        .binary_search_by(|block| block.txid.cmp(&display))
        .is_err()
    {
        return Err("a settling witness that is not a witness of the consignment".into());
    }
    let op_id = <[u8; 32]>::try_from(settling.op_id.as_ref())
        .map_err(|_| format!("a settling OpId of {} bytes", settling.op_id.len()))?;
    let transition_type = ipc::transition_type(settling.transition_type)
        .ok_or_else(|| format!("the unknown transition type {}", settling.transition_type))?;
    let burn_reason = match settling.burn_reason.len() {
        0 => None,
        len => Some(
            <[u8; 32]>::try_from(settling.burn_reason.as_ref())
                .map_err(|_| format!("a burn reason of {len} bytes"))?,
        ),
    };
    let transition = TransitionSummary {
        op_id,
        transition_type,
        burned_asset_amount: settling.burned_asset_amount,
        burn_reason,
    };
    Ok((bitcoin::Txid::from_byte_array(txid), transition))
}

/// What a child read, for the error text of its crash: the job, its input
/// and what the enclave refuses.
#[derive(Clone, Copy)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(super) struct Input {
    pub(super) job: &'static str,
    pub(super) name: &'static str,
    pub(super) refusing: &'static str,
}

/// The input of a burn validation.
#[cfg(rgb_to_evm)]
const CONSIGNMENT: Input = Input {
    job: "RGB consignment validation",
    name: "consignment",
    refusing: "refusing to sign",
};

/// The input of a fascia inspection.
#[cfg(evm_to_rgb)]
const FASCIA: Input = Input {
    job: "RGB fascia inspection",
    name: "fascia",
    refusing: "refusing to sign",
};

/// The error of a child that closed its end before its verdict. A crash
/// refuses the `input` that caused it. Any other end is a fault of the
/// enclave, as a retry may pass.
#[cfg_attr(not(target_os = "linux"), allow(unused_variables))]
pub(super) fn ended_without_verdict(status: io::Result<ExitStatus>, input: Input) -> EnclaveError {
    let status = match status {
        Ok(status) => status,
        Err(e) => return EnclaveError::Internal(format!("could not reap the RGB validator: {e}")),
    };
    #[cfg(target_os = "linux")]
    if let Some(signal) = status.signal() {
        if let Some((_, name)) = CRASH_SIGNALS.iter().find(|(crash, _)| *crash == signal) {
            return EnclaveError::CrossCheck(format!(
                "{} failed: the validator stopped on signal {signal} ({name}): a panic, a failed \
                 allocation or a stack overflow on this {} - {}",
                input.job, input.name, input.refusing
            ));
        }
        // The enclave sends its kill only after the child closed its end.
        if signal == nix::libc::SIGKILL {
            return EnclaveError::Internal(format!(
                "the RGB validator was ended by signal {signal}: the kernel ends a process this \
                 way when the enclave runs out of memory"
            ));
        }
    }
    EnclaveError::Internal(format!(
        "the RGB validator ended with {status} before its verdict"
    ))
}

/// The signals that end a child on a crash: an abort after a panic or a
/// failed allocation, or a fault.
#[cfg(target_os = "linux")]
const CRASH_SIGNALS: [(i32, &str); 5] = [
    (nix::libc::SIGABRT, "SIGABRT"),
    (nix::libc::SIGSEGV, "SIGSEGV"),
    (nix::libc::SIGBUS, "SIGBUS"),
    (nix::libc::SIGILL, "SIGILL"),
    (nix::libc::SIGFPE, "SIGFPE"),
];

#[cfg(all(test, rgb_to_evm))]
mod tests;

#[cfg(all(test, evm_to_rgb))]
mod inspect_tests;
