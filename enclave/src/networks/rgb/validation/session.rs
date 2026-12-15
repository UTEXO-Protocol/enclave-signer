//! The validator child of one request.
//!
//! A request runs each job that reads its external data in one validator
//! child: the burn validation or the mint's fascia inspection, and the decode
//! of each PSBT, header batch and EVM RPC response before the enclave decodes
//! it. The first job of the request starts the child, and the child ends when
//! the request ends, before the reply is written (`server::dispatch`). A job
//! that ends without a verdict ends the child, and the next job of the
//! request starts a new one.
//!
//! A decode in the child runs the decoder that the enclave runs next on the
//! same bytes, on a thread with half the stack of a worker thread
//! ([`crate::memory::DECODE_STACK_BYTES`]). The decoders are deterministic.
//! So when the child ends its decode, the enclave's decode of the same bytes
//! ends too, with no panic and no stack overflow. When the child crashes on
//! the bytes instead, the enclave refuses them without decoding them.
//!
//! A decode covers only the code that the child runs. Checks that read the
//! enclave's state, such as the `nBits` rule of a header, stay in the enclave.

use std::cell::RefCell;
use std::io;
use std::process::ExitStatus;
use std::rc::Rc;
use std::time::Instant;

use prost::bytes::Bytes;
use sha2::{Digest, Sha256};

use super::ipc::{self, start, verdict};
use super::runner::{
    broke_protocol, ended_without_verdict, kill_time, one_verdict, settle, ChildProgram, Ended,
    Input, Running,
};
use crate::error::{EnclaveError, Result};
use crate::memory::VALIDATOR_FRAME_FIXED_BYTES;

std::thread_local! {
    /// The request this worker thread serves, if [`with_request_child`] set
    /// one.
    static REQUEST: RefCell<Option<Request>> = const { RefCell::new(None) };
}

/// One request and its validator child.
struct Request {
    /// The program of the child; `None` refuses every job.
    program: Option<ChildProgram>,
    deadline: Instant,
    child: Option<Rc<Running>>,
    /// SHA-256 of each PSBT that the child decoded for this request. The
    /// enclave decodes the PSBT of a request at several steps, and the child
    /// decodes it once.
    decoded_psbts: Vec<[u8; 32]>,
}

/// Runs `work` as one request with the request deadline `deadline`. The first
/// job of the request starts a validator child of `program`. The child ends
/// and is reaped when `work` returns or unwinds.
pub fn with_request_child<T>(
    program: Option<ChildProgram>,
    deadline: Instant,
    work: impl FnOnce() -> T,
) -> T {
    /// Puts the outer request back, and so ends the child of this one.
    struct End(Option<Request>);
    impl Drop for End {
        fn drop(&mut self) {
            let ended = REQUEST.replace(self.0.take());
            drop(ended);
        }
    }
    let _end = End(REQUEST.replace(Some(Request {
        program,
        deadline,
        child: None,
        decoded_psbts: Vec::new(),
    })));
    work()
}

/// The child that runs a job: the child of the request, which the first job
/// of the request starts. Outside a request, as in a unit test, a child of
/// `program` of its own, which ends with the last handle; its kill time comes
/// from `deadline`.
pub(super) fn child_for_job(
    program: Option<&ChildProgram>,
    deadline: Instant,
) -> Result<Rc<Running>> {
    REQUEST.with_borrow_mut(|request| match request {
        Some(request) => {
            if let Some(child) = &request.child {
                return Ok(Rc::clone(child));
            }
            let program = request.program.as_ref().ok_or_else(no_program)?;
            let child = Rc::new(program.spawn(kill_time(request.deadline)?)?);
            request.child = Some(Rc::clone(&child));
            Ok(child)
        }
        None => {
            let program = program.ok_or_else(no_program)?;
            Ok(Rc::new(program.spawn(kill_time(deadline)?)?))
        }
    })
}

/// Ends `child`, after a job that ended without a verdict, and returns its
/// exit status. The next job of the request starts a new child.
pub(super) fn end_child(child: &Running) -> io::Result<ExitStatus> {
    REQUEST.with_borrow_mut(|request| {
        if let Some(request) = request {
            if request
                .child
                .as_deref()
                .is_some_and(|ours| std::ptr::eq(ours, child))
            {
                request.child = None;
            }
        }
    });
    child.finish()
}

fn no_program() -> EnclaveError {
    EnclaveError::Internal("no validator child program is configured".into())
}

/// The program of a validator child when the context names none: this
/// binary, or in the lib tests their child entry.
pub fn default_program() -> Result<ChildProgram> {
    super::validator::child_program()
}

/// A program whose child, the lib tests' child entry, acts out `fault` in
/// place of its jobs. `"panic"` crashes as a panic in a decoder does.
#[cfg(test)]
pub(crate) fn faulty_program(fault: &str) -> ChildProgram {
    ChildProgram::test_entry(super::child::lib_test_entry())
        .expect("the test binary")
        .with_env(super::child::FAULT_ENV, fault)
}

/// The pid of the child of the current request, if it has one.
#[cfg(test)]
pub(super) fn request_child_pid() -> Option<u32> {
    REQUEST.with_borrow(|request| request.as_ref()?.child.as_ref().map(|child| child.pid()))
}

/// External bytes that the enclave decodes next.
pub enum DecodeInput<'a> {
    /// A serialized PSBT.
    Psbt(&'a [u8]),
    /// The headers of a `SubmitHeaders`, each [`crate::networks::rgb::spv::chain::HEADER_BYTES`] long.
    Headers(&'a [Vec<u8>]),
    /// An EVM JSON-RPC response to a request of `methods`. The decode ends by
    /// `ends_by`, the end of the time of its RPC call, if it is set.
    EvmResponse {
        status: u16,
        body: Bytes,
        methods: Vec<String>,
        ends_by: Option<Instant>,
    },
}

/// The input of a PSBT decode.
const PSBT: Input = Input {
    job: "PSBT decoding",
    name: "PSBT",
    refusing: "refusing to sign",
};

/// The input of a header decode.
const HEADERS: Input = Input {
    job: "header decoding",
    name: "header batch",
    refusing: "refusing the batch",
};

/// The input of an EVM RPC response decode.
const EVM_RESPONSE: Input = Input {
    job: "EVM RPC response decoding",
    name: "EVM RPC response",
    refusing: "refusing to sign",
};

/// Has the validator child of this request decode `input` first, with the
/// decoder that the enclave runs on it next, and returns when the child has
/// ended its decode. The enclave then decodes `input` itself, and keeps its
/// own result and error. A crash of the child refuses `input` (code 3). The
/// kill time of the request ends the decode (code 10), and so does the end of
/// the time of an RPC call, `ends_by`, when it comes first; that end ends the
/// child too. Outside a request, as in a test that calls a decode site
/// directly, a child of [`default_program`] of its own decodes it.
pub fn decode_first(input: DecodeInput<'_>) -> Result<()> {
    let psbt_digest = match &input {
        DecodeInput::Psbt(psbt) => Some(<[u8; 32]>::from(Sha256::digest(psbt))),
        _ => None,
    };
    if let Some(digest) = psbt_digest {
        let decoded = REQUEST.with_borrow(|request| {
            request
                .as_ref()
                .is_some_and(|request| request.decoded_psbts.contains(&digest))
        });
        if decoded {
            return Ok(());
        }
    }
    let ends_by = match &input {
        DecodeInput::EvmResponse { ends_by, .. } => *ends_by,
        _ => None,
    };
    // A call whose time is already spent does not end the child.
    if ends_by.is_some_and(|end| end <= Instant::now()) {
        tracing::warn!("the EVM RPC call time ended before its response decoding");
        return Err(EnclaveError::RgbValidationTimedOut);
    }
    let (what, input) = match input {
        DecodeInput::Psbt(psbt) => (PSBT, ipc::decode::Input::Psbt(Bytes::copy_from_slice(psbt))),
        DecodeInput::Headers(headers) => (
            HEADERS,
            ipc::decode::Input::Headers(ipc::Headers {
                raw: headers
                    .iter()
                    .map(|raw| Bytes::copy_from_slice(raw))
                    .collect(),
            }),
        ),
        DecodeInput::EvmResponse {
            status,
            body,
            methods,
            ends_by: _,
        } => (
            EVM_RESPONSE,
            ipc::decode::Input::EvmResponse(ipc::EvmResponse {
                status: u32::from(status),
                body,
                methods,
            }),
        ),
    };
    let start = ipc::Start {
        limits: None,
        job: Some(start::Job::Decode(ipc::Decode { input: Some(input) })),
    };
    // A deadline only for a decode outside a request.
    let deadline = Instant::now() + crate::limits::get().total_request_timeout();
    let program = default_program().ok();
    let child = child_for_job(program.as_ref(), deadline)?;
    let cap = VALIDATOR_FRAME_FIXED_BYTES as u64;
    let end = ends_by.map_or(child.kill_at, |end| end.min(child.kill_at));
    let ended = child.until_killed(end, |io| one_verdict(io, start, cap, end, "a decode"))?;
    let status = settle(&child, &ended);
    tracing::debug!(
        input = what.name,
        peak_rss_kib = ended.peak_rss_bytes() / 1024,
        outcome = ended.name(),
        "RGB validator job ended"
    );
    decode_outcome(ended, status, what, end < child.kill_at)?;
    if let Some(digest) = psbt_digest {
        REQUEST.with_borrow_mut(|request| {
            if let Some(request) = request {
                request.decoded_psbts.push(digest);
            }
        });
    }
    Ok(())
}

/// The result of a decode job, from its end and the status of its child.
/// `call_end` says that the job ended at the end of the time of its RPC call,
/// before the kill time.
fn decode_outcome(
    ended: Ended,
    status: io::Result<ExitStatus>,
    input: Input,
    call_end: bool,
) -> Result<()> {
    let what = match ended {
        Ended::Verdict(ipc::Verdict {
            outcome: Some(verdict::Outcome::Decoded(_)),
            ..
        }) => return Ok(()),
        // A held refusal breaks the protocol, as the enclave refused nothing.
        Ended::Verdict(ipc::Verdict {
            outcome: Some(verdict::Outcome::Refused(refusal)),
            ..
        }) => match ipc::refusal_error(&refusal) {
            Ok(e) => return Err(e),
            Err(what) => what,
        },
        Ended::Verdict(ipc::Verdict {
            outcome: Some(_), ..
        }) => "another verdict for a decode".into(),
        Ended::Verdict(ipc::Verdict { outcome: None, .. }) => "a verdict with no outcome".into(),
        Ended::Deadline => {
            if call_end {
                tracing::warn!(
                    input = input.name,
                    "the enclave ended its RGB validator at the end of the EVM RPC call time"
                );
            } else {
                tracing::warn!(
                    input = input.name,
                    "the enclave ended its RGB validator at the kill time"
                );
            }
            return Err(EnclaveError::RgbValidationTimedOut);
        }
        Ended::Closed => {
            let e = ended_without_verdict(status, input);
            tracing::error!("{e}");
            return Err(e);
        }
        Ended::Protocol(what) => what,
    };
    Err(broke_protocol(what))
}

#[cfg(test)]
mod tests;
