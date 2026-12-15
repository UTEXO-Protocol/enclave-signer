//! The validator child: this binary started with [`CHILD_ARG`]. It runs the
//! code that reads external data of one request, so a fault in that code ends
//! the child and not the enclave process. It runs the jobs of the request one
//! after another, until the enclave closes its end:
//!
//! - On the burn signer, it validates one consignment file and asks the
//!   enclave for every resolver answer.
//! - On the mint signer, it inspects one fascia file with `inspect_fascia`
//!   and asks the enclave nothing.
//! - On both, it decodes a PSBT, the headers of a `SubmitHeaders` or an EVM
//!   RPC response with the decoder that the enclave runs on them next. It
//!   reports only that the decoder ended. During a validation it does so
//!   while it waits for an answer, as the enclave decodes the EVM RPC
//!   responses of a reject-list read then.
//!
//! The child gets one socket as its fd 0, and of the enclave's environment
//! only `RUST_LOG`.
//! It decodes no request: the enclave sends the path of the file it wrote,
//! the bytes to decode and the values the job needs, such as the asset it
//! bound.

#[cfg(rgb_to_evm)]
use std::cell::Cell;
#[cfg(rgb_to_evm)]
use std::num::NonZeroU32;
use std::os::fd::AsFd;
use std::os::unix::net::UnixStream;
#[cfg(rgb_to_evm)]
use std::path::Path;

#[cfg(rgb_to_evm)]
use prost::bytes::Bytes;
use prost::Message;
#[cfg(rgb_to_evm)]
use rgb_lib::ChainNet;

#[cfg(rgb_to_evm)]
use super::bfa::{AnchorBinder, BoundAnchors, MintAnchor};
use super::ipc::{self, start, to_child, to_enclave};
#[cfg(rgb_to_evm)]
use super::reject_list::{ListAccess, RejectListContract, RejectListLog, RejectListReader};
#[cfg(rgb_to_evm)]
use super::types::ValidatedConsignment;
#[cfg(rgb_to_evm)]
use super::validator::RgbValidator;
#[cfg(rgb_to_evm)]
use super::witness::BuriedHeaders;
use crate::error::{EnclaveError, Result};
use crate::framing;
use crate::memory::DECODE_STACK_BYTES;
use crate::policy::BuildContext;

/// The one argument that starts this binary as a validator child.
pub const CHILD_ARG: &str = "--rgb-validator";

/// Set for a test binary that serves as a validator child.
#[cfg(any(test, debug_assertions, not(feature = "vsock")))]
pub const TEST_ENTRY_ENV: &str = "UTEXO_RGB_VALIDATOR_TEST_ENTRY";

/// Names the fault a test child acts out instead of its job.
#[cfg(test)]
pub(super) const FAULT_ENV: &str = "UTEXO_RGB_VALIDATOR_FAULT";

/// The fault of lib-test children whose first child exits before its job,
/// before the path of a marker file. A child that finds the file runs its
/// jobs.
#[cfg(test)]
pub(super) const EXIT_ONCE: &str = "exit-once:";

/// The highest OOM score adjustment (`include/uapi/linux/oom.h`).
#[cfg(target_os = "linux")]
pub(super) const OOM_SCORE_ADJ_MAX: i32 = 1000;

/// Exit code of a child whose fd 0 is not a usable socket.
const EXIT_NO_CHANNEL: i32 = 2;
/// Exit code of a child that got no valid start frame.
const EXIT_NO_START: i32 = 3;

/// The error a resolver gets when the enclave refused its request. The
/// enclave keeps the real reason, so this text never reaches a reply.
#[cfg(rgb_to_evm)]
const HELD_TEXT: &str = "the enclave refused this request";

/// Runs the jobs of a validator child until the enclave closes its end, and
/// returns the exit code.
pub fn serve() -> i32 {
    serve_jobs(|_, _| false)
}

/// Serves as [`serve`] does, but never answers its first job when that job
/// is the decode of a PSBT, so the enclave ends the child at its kill time: a
/// test child that stalls on the decode of the PSBT of a mint, the first job
/// of its request, and on nothing else.
#[cfg(all(evm_to_rgb, any(test, debug_assertions, not(feature = "vsock"))))]
pub fn serve_stalling_on_psbt_decode() -> i32 {
    serve_jobs(|job, number| {
        number == 1
            && matches!(
                job,
                Some(start::Job::Decode(ipc::Decode {
                    input: Some(ipc::decode::Input::Psbt(_))
                }))
            )
    })
}

/// Serves as [`serve`] does, but never answers a fascia inspection, so the
/// enclave ends the child at its kill time: a test child that decodes the
/// inputs of a mint and stalls on its inspection.
#[cfg(all(evm_to_rgb, any(test, debug_assertions, not(feature = "vsock"))))]
pub fn serve_stalling_on_inspection() -> i32 {
    serve_jobs(|job, _| matches!(job, Some(start::Job::Inspect(_))))
}

/// Runs the jobs of a validator child, and stalls on a job that `stalls`
/// names from the job and its number in this child, counted from 1.
fn serve_jobs(stalls: impl Fn(&Option<start::Job>, u64) -> bool) -> i32 {
    let confined = enter();
    let Ok(mut io) = channel() else {
        return EXIT_NO_CHANNEL;
    };
    crate::bootstrap::init_child_tracing();
    let _span = tracing::info_span!("rgb_validator", pid = std::process::id()).entered();
    let build = BuildContext::current();
    let mut jobs = 0u64;
    loop {
        let start = match read_start(&mut io) {
            Ok(Some(start)) => start,
            // The enclave ends the child once the request has no more jobs.
            Ok(None) if jobs > 0 => return 0,
            Ok(None) => {
                tracing::error!("the enclave closed its end before a start frame");
                return EXIT_NO_START;
            }
            Err(e) => {
                tracing::error!("no start frame from the enclave: {e}");
                return EXIT_NO_START;
            }
        };
        jobs += 1;
        if stalls(&start.job, jobs) {
            loop {
                std::thread::sleep(std::time::Duration::from_secs(3600));
            }
        }
        let body = run_job(start, confined.clone(), &build, &io);
        give_back_freed_heap();
        if let Err(e) = framing::write_message(&mut io, &ipc::ToEnclave { body: Some(body) }) {
            tracing::error!("could not send the result to the enclave: {e}");
            return EXIT_NO_CHANNEL;
        }
    }
}

/// The next start frame, or `None` when the enclave closed its end between
/// two jobs. The frame shares its bytes with the fields of the job, so a
/// `Decode` job holds its input once.
fn read_start(io: &mut UnixStream) -> Result<Option<ipc::Start>> {
    let frame = match framing::read_frame_within(io, ipc::START_FRAME_CAP) {
        Ok(frame) => frame,
        Err(EnclaveError::Io(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
            return Ok(None)
        }
        Err(e) => return Err(e),
    };
    match ipc::ToChild::decode(prost::bytes::Bytes::from(frame))?.body {
        Some(to_child::Body::Start(start)) => Ok(Some(*start)),
        _ => Err(EnclaveError::Internal(
            "a frame of the enclave that is not a start frame".into(),
        )),
    }
}

/// Gives the heap that the last job freed back to the kernel, so the child
/// holds no copy of a decoded input when the enclave decodes it
/// ([`crate::memory`]). Only glibc keeps freed heap resident.
#[allow(unsafe_code)]
fn give_back_freed_heap() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    // SAFETY: malloc_trim only returns free memory of the allocator to the
    // kernel. It has no precondition.
    unsafe {
        nix::libc::malloc_trim(0);
    }
}

/// Serves as a validator child when this is a test binary started with
/// [`TEST_ENTRY_ENV`].
#[cfg(any(test, debug_assertions, not(feature = "vsock")))]
pub fn run_if_test_child() -> Option<i32> {
    std::env::var_os(TEST_ENTRY_ENV).map(|_| serve())
}

/// The libtest name of the lib tests' child entry, without the crate name.
#[cfg(test)]
pub(super) fn lib_test_entry() -> &'static str {
    let full = concat!(module_path!(), "::tests::validator_child_entry");
    full.split_once("::").map_or(full, |(_, name)| name)
}

/// The first steps of a child, before it reads its job: a panic aborts it,
/// and it confines itself.
pub(super) fn enter() -> std::result::Result<(), String> {
    abort_on_panic();
    confine()
}

/// Ends the process with SIGABRT after the report of any panic, in every
/// build profile.
fn abort_on_panic() {
    let report = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        report(info);
        std::process::abort();
    }));
}

/// Drops every inherited descriptor, puts the child first in line for the
/// OOM killer, turns core files off and sets the stack limit.
#[cfg(target_os = "linux")]
fn confine() -> std::result::Result<(), String> {
    use nix::libc::rlim_t;
    use nix::sys::resource::{getrlimit, setrlimit, Resource};

    close_inherited_fds().map_err(|e| format!("could not close inherited descriptors: {e}"))?;
    std::fs::write("/proc/self/oom_score_adj", OOM_SCORE_ADJ_MAX.to_string())
        .map_err(|e| format!("could not raise the OOM score: {e}"))?;
    match oom_score_adj() {
        Some(OOM_SCORE_ADJ_MAX) => {}
        other => return Err(format!("the OOM score adjustment reads {other:?}")),
    }
    setrlimit(Resource::RLIMIT_CORE, 0, 0)
        .map_err(|e| format!("could not turn core files off: {e}"))?;
    let (_, hard) = getrlimit(Resource::RLIMIT_STACK)
        .map_err(|e| format!("could not read the stack limit: {e}"))?;
    let stack = rlim_t::try_from(crate::memory::VALIDATOR_STACK_BYTES)
        .unwrap_or(rlim_t::MAX)
        .min(hard);
    setrlimit(Resource::RLIMIT_STACK, stack, stack)
        .map_err(|e| format!("could not set the stack limit: {e}"))
}

#[cfg(not(target_os = "linux"))]
fn confine() -> std::result::Result<(), String> {
    Err("no validator confinement on this OS".into())
}

/// A release child refuses a job it could not confine. A debug or test child
/// logs it and goes on.
fn confinement_outcome(
    confined: std::result::Result<(), String>,
    build: &BuildContext,
) -> std::result::Result<(), String> {
    let Err(e) = confined else {
        return Ok(());
    };
    if !build.debug_or_test {
        return Err(format!("the validator could not confine itself: {e}"));
    }
    if cfg!(target_os = "linux") {
        tracing::warn!("the validator could not confine itself: {e}; continuing in a debug build");
    } else {
        tracing::debug!("the validator could not confine itself: {e}; continuing in a debug build");
    }
    Ok(())
}

/// Closes each descriptor above 2. The listing's own descriptor is closed
/// before the loop, so its number gives `EBADF`. A listing that fails part
/// way refuses, so no descriptor stays open unseen.
#[cfg(target_os = "linux")]
fn close_inherited_fds() -> std::io::Result<()> {
    let mut fds = Vec::new();
    for entry in std::fs::read_dir("/proc/self/fd")? {
        let name = entry?.file_name();
        let fd: i32 = name.to_str().and_then(|n| n.parse().ok()).ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("a descriptor named {name:?}"),
            )
        })?;
        if fd > 2 {
            fds.push(fd);
        }
    }
    for fd in fds {
        match nix::unistd::close(fd) {
            Ok(()) | Err(nix::errno::Errno::EBADF) => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

/// The OOM score adjustment of this process.
#[cfg(target_os = "linux")]
fn oom_score_adj() -> Option<i32> {
    std::fs::read_to_string("/proc/self/oom_score_adj")
        .ok()?
        .trim()
        .parse()
        .ok()
}

#[cfg(not(target_os = "linux"))]
fn oom_score_adj() -> Option<i32> {
    None
}

/// A `kB` field of `/proc/self/status`, such as `VmHWM`, in bytes.
#[cfg(target_os = "linux")]
fn status_bytes(field: &str) -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let value = status
        .lines()
        .find_map(|line| line.strip_prefix(field)?.strip_prefix(':'))?;
    let kib: u64 = value.trim().strip_suffix("kB")?.trim().parse().ok()?;
    kib.checked_mul(1024)
}

#[cfg(not(target_os = "linux"))]
fn status_bytes(_field: &str) -> Option<u64> {
    None
}

/// The child's end of its socket: fd 0.
fn channel() -> std::io::Result<UnixStream> {
    Ok(UnixStream::from(
        std::io::stdin().as_fd().try_clone_to_owned()?,
    ))
}

/// The last frame of the job that `start` names. A release `build` refuses a
/// job it could not confine. The child of a signer refuses the job of the
/// other signer, so a mint signer runs no consignment validation and a burn
/// signer no fascia inspection.
fn run_job(
    start: ipc::Start,
    confined: std::result::Result<(), String>,
    build: &BuildContext,
    io: &UnixStream,
) -> to_enclave::Body {
    let job = match start.job {
        Some(start::Job::Probe(_)) => {
            // The enclave judges the report; this names the failed step.
            if let Err(e) = &confined {
                if cfg!(target_os = "linux") {
                    tracing::warn!("the validator could not confine itself: {e}");
                } else {
                    tracing::debug!("the validator could not confine itself: {e}");
                }
            }
            return to_enclave::Body::Ready(ready(confined.is_ok()));
        }
        Some(job) => job,
        None => {
            return refused(&EnclaveError::Internal(
                "the start frame names no job".into(),
            ))
        }
    };
    if let Err(e) = confinement_outcome(confined, build) {
        return refused(&EnclaveError::Internal(e));
    }
    match job {
        #[cfg(rgb_to_evm)]
        start::Job::Validate(job) => {
            let Some(limits) = start.limits else {
                return refused(&EnclaveError::Internal(
                    "the start frame carries no limits".into(),
                ));
            };
            crate::limits::adopt(&(&limits).into());
            to_enclave::Body::Verdict(validate(job, io))
        }
        #[cfg(evm_to_rgb)]
        start::Job::Inspect(job) => to_enclave::Body::Verdict(inspect(job)),
        start::Job::Decode(job) => to_enclave::Body::Verdict(decode(job)),
        other => {
            // The burn signer's validation is the only job that reads more
            // than its start frame.
            let _ = io;
            refused(&EnclaveError::Internal(format!(
                "this signer runs no {} job",
                job_name(&other)
            )))
        }
    }
}

/// The name of a job, for an error text.
fn job_name(job: &start::Job) -> &'static str {
    match job {
        start::Job::Validate(_) => "consignment validation",
        start::Job::Probe(_) => "probe",
        start::Job::Inspect(_) => "fascia inspection",
        start::Job::Decode(_) => "decode",
    }
}

/// Runs the decoder of `job` on a thread with [`DECODE_STACK_BYTES`] of
/// stack, and reports that it ended. A panic in the decoder aborts the
/// child, and a stack overflow ends it on a signal. The enclave then refuses
/// the input without decoding it.
fn decode(job: ipc::Decode) -> ipc::Verdict {
    let ran = std::thread::Builder::new()
        .name("decode".into())
        .stack_size(DECODE_STACK_BYTES)
        .spawn(move || run_decoder(job))
        .map_err(|e| EnclaveError::Internal(format!("cannot start the decode thread: {e}")))
        .and_then(|thread| {
            thread.join().map_err(|_| {
                EnclaveError::Internal("the decode thread ended without its result".into())
            })?
        });
    let outcome = match ran {
        Ok(()) => ipc::verdict::Outcome::Decoded(ipc::Empty {}),
        Err(e) => ipc::verdict::Outcome::Refused(ipc::refusal(&e)),
    };
    ipc::Verdict {
        outcome: Some(outcome),
        peak_rss_bytes: status_bytes("VmHWM").unwrap_or(0),
    }
}

/// Inspects the fascia file of `job` with rgb-lib, and sends the inspection
/// in JSON. The enclave applies its own rules to it.
#[cfg(evm_to_rgb)]
fn inspect(job: ipc::Inspect) -> ipc::Verdict {
    let outcome = match inspect_with(job) {
        Ok(json) => ipc::verdict::Outcome::Inspected(json.into()),
        Err(e) => ipc::verdict::Outcome::Refused(ipc::refusal(&e)),
    };
    ipc::Verdict {
        outcome: Some(outcome),
        peak_rss_bytes: status_bytes("VmHWM").unwrap_or(0),
    }
}

/// The JSON of rgb-lib's inspection of the fascia file of `job`.
#[cfg(evm_to_rgb)]
fn inspect_with(job: ipc::Inspect) -> Result<Vec<u8>> {
    let network = ipc::network_of(job.network).ok_or_else(|| {
        EnclaveError::Internal(format!(
            "the enclave sent the unknown network code {}",
            job.network
        ))
    })?;
    let contract = job.asset_id.parse().map_err(|e| {
        EnclaveError::Internal(format!(
            "the enclave sent an asset id that does not parse: {e}"
        ))
    })?;
    let inspection = crate::networks::rgb::psbt_commit::inspect_file(
        job.psbt,
        &job.fascia_path,
        network,
        contract,
    )?;
    serde_json::to_vec(&inspection).map_err(|e| {
        EnclaveError::Internal(format!("cannot encode the inspection of the fascia: {e}"))
    })
}

/// Runs on the input of `job` the decoder that the enclave runs on it next.
/// The decoder's result does not matter: the enclave decodes the input again
/// and keeps its own result.
fn run_decoder(job: ipc::Decode) -> Result<()> {
    match job.input {
        Some(ipc::decode::Input::Psbt(psbt)) => {
            #[cfg(test)]
            crate::test_support::decoder_probe::reached("psbt");
            let _ = bitcoin::psbt::Psbt::deserialize(&psbt);
        }
        Some(ipc::decode::Input::Headers(headers)) => {
            for raw in &headers.raw {
                crate::networks::rgb::spv::chain::decode_header_as_enclave(raw);
            }
        }
        Some(ipc::decode::Input::EvmResponse(response)) => {
            let status = u16::try_from(response.status).map_err(|_| {
                EnclaveError::Internal(format!(
                    "the enclave sent the HTTP status {}",
                    response.status
                ))
            })?;
            crate::networks::evm::capped_http::decode_as_enclave(
                &response.methods,
                status,
                &response.body,
            );
        }
        None => {
            return Err(EnclaveError::Internal(
                "the enclave sent a decode job with no input".into(),
            ))
        }
    }
    Ok(())
}

/// A verdict that refuses with `e`.
fn refused(e: &EnclaveError) -> to_enclave::Body {
    to_enclave::Body::Verdict(ipc::Verdict {
        outcome: Some(ipc::verdict::Outcome::Refused(ipc::refusal(e))),
        peak_rss_bytes: 0,
    })
}

#[cfg(rgb_to_evm)]
/// Validates the file of `job`. A held refusal answers every refusal of the
/// enclave, so the enclave returns the error it kept.
fn validate(job: ipc::Validate, io: &UnixStream) -> ipc::Verdict {
    let link = EnclaveLink {
        io,
        refused: Cell::new(false),
    };
    let result = validate_with(&job, &link);
    let outcome = if link.refused.get() {
        ipc::held()
    } else {
        match result {
            Ok(validated) => match ipc::validated(&validated) {
                Ok(validated) => ipc::verdict::Outcome::Validated(Box::new(validated)),
                Err(e) => ipc::verdict::Outcome::Refused(ipc::refusal(&e)),
            },
            Err(e) => ipc::verdict::Outcome::Refused(ipc::refusal(&e)),
        }
    };
    ipc::Verdict {
        outcome: Some(outcome),
        peak_rss_bytes: status_bytes("VmHWM").unwrap_or(0),
    }
}

#[cfg(rgb_to_evm)]
/// Validates the file of `job` in this process, with each resolver answer
/// from the enclave.
fn validate_with(job: &ipc::Validate, link: &EnclaveLink<'_>) -> Result<ValidatedConsignment> {
    let chain_net: ChainNet = job
        .chain_net
        .parse()
        .map_err(|e| EnclaveError::Internal(format!("the enclave sent an unknown chain: {e}")))?;
    let headers = EnclaveHeaders {
        link,
        safe: NonZeroU32::new(job.safe_height),
    };
    let bind = |anchors: &[MintAnchor]| link.bind(anchors);
    let read = |list: &RejectListContract| link.reject_list(list);
    let lists = ListAccess {
        asset_id: &job.asset_id,
        read: job
            .read_reject_list
            .then_some(&read as RejectListReader<'_>),
    };
    RgbValidator::for_chain_net(chain_net).validate_consignment_file(
        Path::new(&job.consignment_path),
        job.bind_anchors.then_some(&bind as AnchorBinder<'_>),
        &headers,
        &lists,
    )
}

/// How a probe child set itself up.
fn ready(confined: bool) -> ipc::Ready {
    ipc::Ready {
        confined,
        oom_score_adj: oom_score_adj().unwrap_or(0),
        vm_data_bytes: status_bytes("VmData").unwrap_or(0),
        vm_rss_bytes: status_bytes("VmRSS").unwrap_or(0),
    }
}

#[cfg(rgb_to_evm)]
/// The child's end of its socket to the enclave. A resolver asks one question
/// at a time, and `&UnixStream` reads and writes, so it needs no lock.
struct EnclaveLink<'a> {
    io: &'a UnixStream,
    /// The enclave refused a request and keeps the reason.
    refused: Cell<bool>,
}

#[cfg(rgb_to_evm)]
impl EnclaveLink<'_> {
    /// Sends `request` and reads its answer. After a refusal the child asks
    /// nothing more.
    fn ask(&self, request: to_enclave::Body) -> Result<to_child::Body> {
        if self.refused.get() {
            return Err(EnclaveError::Internal(HELD_TEXT.into()));
        }
        let mut io = self.io;
        framing::write_message(
            &mut io,
            &ipc::ToEnclave {
                body: Some(request),
            },
        )?;
        let answer = loop {
            let cap = ipc::enclave_frame_bytes(&crate::limits::get());
            let frame = framing::read_frame_within(&mut io, cap)?;
            // A decode job shares the bytes of its frame.
            let frame = ipc::ToChild::decode(Bytes::from(frame))?;
            match frame.body {
                // The enclave decodes an input of its answer, such as an EVM
                // RPC response, and has this child decode it first.
                Some(to_child::Body::Start(start)) => {
                    let Some(start::Job::Decode(job)) = start.job else {
                        return Err(EnclaveError::Internal(
                            "the enclave started a job other than a decode during a validation"
                                .into(),
                        ));
                    };
                    let verdict = decode(job);
                    give_back_freed_heap();
                    framing::write_message(
                        &mut io,
                        &ipc::ToEnclave {
                            body: Some(to_enclave::Body::Verdict(verdict)),
                        },
                    )?;
                }
                _ => break frame,
            }
        };
        match answer.body {
            Some(to_child::Body::Refused(_)) => {
                self.refused.set(true);
                Err(EnclaveError::Internal(HELD_TEXT.into()))
            }
            Some(answer) => Ok(answer),
            None => Err(EnclaveError::Internal(
                "the enclave sent an empty answer".into(),
            )),
        }
    }

    fn bind(&self, anchors: &[MintAnchor]) -> Result<BoundAnchors> {
        let request = to_enclave::Body::Anchors(ipc::Anchors {
            records: ipc::pack_anchors(anchors).into(),
        });
        match self.ask(request)? {
            to_child::Body::Bound(bound) => Ok(BoundAnchors {
                evm_chain_id: bound.evm_chain_id,
                locks: ipc::unpack_locks(&bound.locks).map_err(EnclaveError::Internal)?,
            }),
            other => Err(unexpected("a lock bind", &other)),
        }
    }

    fn header(&self, height: u32) -> Result<bitcoin::block::Header> {
        match self.ask(to_enclave::Body::Header(height))? {
            to_child::Body::Header(bytes) => bitcoin::consensus::deserialize(&bytes).map_err(|e| {
                EnclaveError::Internal(format!(
                    "the enclave sent a header that does not decode: {e}"
                ))
            }),
            other => Err(unexpected("a header", &other)),
        }
    }

    fn reject_list(&self, list: &RejectListContract) -> Result<RejectListLog> {
        let request = to_enclave::Body::RejectList(ipc::ListAddress {
            chain_id: list.chain_id,
            address: Bytes::copy_from_slice(&list.address),
        });
        match self.ask(request)? {
            to_child::Body::Entries(answer) => {
                ipc::unpack_entries(answer).map_err(EnclaveError::Internal)
            }
            other => Err(unexpected("a reject list", &other)),
        }
    }
}

#[cfg(rgb_to_evm)]
/// The error of an answer of another kind than the request asked for.
fn unexpected(asked: &str, answer: &to_child::Body) -> EnclaveError {
    let kind = match answer {
        to_child::Body::Start(_) => "a start frame",
        to_child::Body::Bound(_) => "a lock bind",
        to_child::Body::Header(_) => "a header",
        to_child::Body::Entries(_) => "a reject list",
        to_child::Body::Refused(_) => "a refusal",
    };
    EnclaveError::Internal(format!("the enclave answered {asked} with {kind}"))
}

#[cfg(rgb_to_evm)]
/// The enclave chain as the child reads it: each header from the enclave, and
/// the one safe height the enclave read before the child started.
struct EnclaveHeaders<'a> {
    link: &'a EnclaveLink<'a>,
    safe: Option<NonZeroU32>,
}

#[cfg(rgb_to_evm)]
impl BuriedHeaders for EnclaveHeaders<'_> {
    fn buried_header(&self, height: u32) -> Result<bitcoin::block::Header> {
        self.link.header(height)
    }

    fn safe_height(&self) -> Option<NonZeroU32> {
        self.safe
    }
}

#[cfg(test)]
mod tests;
