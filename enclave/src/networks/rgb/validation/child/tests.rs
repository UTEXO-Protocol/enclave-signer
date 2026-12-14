use std::io::Write;
use std::time::Duration;

use super::*;

/// The validator child of the lib tests: this test binary run with
/// [`TEST_ENTRY_ENV`], acting out the fault of [`FAULT_ENV`] if one is set. It
/// exits inside the test, so the binary prints no test result.
#[test]
fn validator_child_entry() {
    if std::env::var_os(TEST_ENTRY_ENV).is_none() {
        return;
    }
    let code = match std::env::var(FAULT_ENV).ok().as_deref() {
        None => serve(),
        Some(fault) => run_fault(fault),
    };
    std::process::exit(code);
}

/// Each allocation of the `grow` fault, written so that every page is used.
const GROW_STEP_BYTES: usize = 16 * 1024 * 1024;

/// Acts out `fault` in place of the child's job and returns the exit code.
fn run_fault(fault: &str) -> i32 {
    match fault {
        "panic" => {
            let _ = enter();
            panic!("the test validator panics");
        }
        "abort" => std::process::abort(),
        "exit" => 3,
        // Runs its jobs; `reached` panics in the decoder that it names.
        fault if fault.starts_with(PANIC_IN) => serve(),
        // The first child exits before its job and leaves the file at the
        // path; a child that finds the file runs its jobs.
        fault if fault.starts_with(EXIT_ONCE) => {
            let marker = &fault[EXIT_ONCE.len()..];
            if std::path::Path::new(marker).exists() {
                return serve();
            }
            std::fs::write(marker, b"").unwrap();
            3
        }
        // Reads its start frame, then waits for its end.
        "stall" => {
            let _io = start();
            hang()
        }
        // Answers its start frame with `verdict`, for the enclave to judge.
        #[cfg(evm_to_rgb)]
        "inspected-garbage" => send_verdict(ipc::verdict::Outcome::Inspected(
            prost::bytes::Bytes::from_static(b"not the JSON of an inspection"),
        )),
        #[cfg(evm_to_rgb)]
        "validated" => send_verdict(ipc::verdict::Outcome::Validated(Box::default())),
        #[cfg(evm_to_rgb)]
        "held" => send_verdict(ipc::verdict::Outcome::Refused(ipc::Refusal {
            kind: ipc::REFUSAL_HELD,
            text: prost::bytes::Bytes::new(),
        })),
        // Asks the enclave for a header, which an inspection never does.
        #[cfg(evm_to_rgb)]
        "request" => {
            let mut io = start();
            framing::write_message(
                &mut io,
                &ipc::ToEnclave {
                    body: Some(to_enclave::Body::Header(1)),
                },
            )
            .unwrap();
            hang()
        }
        // Reports its pid as the height of a header, then waits for its end.
        #[cfg(rgb_to_evm)]
        "hang" => {
            let mut io = start();
            ask(&mut io, report_pid());
            hang()
        }
        // Reports its pid as the height of a header, asks for its reject
        // list, then waits for its end.
        #[cfg(rgb_to_evm)]
        "list" => {
            let mut io = start();
            ask(&mut io, report_pid());
            ask(
                &mut io,
                to_enclave::Body::RejectList(ipc::ListAddress {
                    chain_id: 42161,
                    address: Bytes::from_static(&[0x11; 20]),
                }),
            );
            hang()
        }
        "garbage" => {
            let mut io = channel().unwrap();
            io.write_all(&4u32.to_le_bytes()).unwrap();
            io.write_all(&[0xff; 4]).unwrap();
            hang()
        }
        "oversized" => {
            let mut io = channel().unwrap();
            io.write_all(&u32::MAX.to_le_bytes()).unwrap();
            hang()
        }
        #[cfg(rgb_to_evm)]
        "header-then-abort" => {
            let mut io = start();
            ask(&mut io, to_enclave::Body::Header(1));
            std::process::abort()
        }
        "env" => {
            let mut own = vec![TEST_ENTRY_ENV, FAULT_ENV, "RUST_LOG"];
            // CoreFoundation sets it in each macOS process that links it.
            if cfg!(target_os = "macos") {
                own.push("__CF_USER_TEXT_ENCODING");
            }
            let others: Vec<_> = std::env::vars_os()
                .map(|(key, _)| key)
                .filter(|key| !own.iter().any(|name| key == *name))
                .collect();
            if !others.is_empty() {
                eprintln!("the validator child has the variables {others:?}");
                return 3;
            }
            serve()
        }
        // Confines itself as `serve` does, then allocates until it is ended.
        "grow" => {
            let _ = enter();
            let _io = start();
            let mut held = Vec::new();
            loop {
                held.push(vec![1u8; GROW_STEP_BYTES]);
            }
        }
        // Beside 0, 1 and 2, only the descriptor of the listing itself.
        #[cfg(target_os = "linux")]
        "fds" => {
            let _ = enter();
            let open = std::fs::read_dir("/proc/self/fd").unwrap().count();
            if open > 4 {
                return 3;
            }
            serve()
        }
        // No core files, and the stack limit as soft and hard limit.
        #[cfg(target_os = "linux")]
        "limits" => {
            use nix::sys::resource::{getrlimit, Resource};
            let (_, hard) = getrlimit(Resource::RLIMIT_STACK).unwrap();
            let _ = enter();
            let stack = u64::try_from(crate::memory::VALIDATOR_STACK_BYTES)
                .unwrap()
                .min(hard);
            let core = getrlimit(Resource::RLIMIT_CORE).unwrap();
            if core != (0, 0) || getrlimit(Resource::RLIMIT_STACK).unwrap() != (stack, stack) {
                return 3;
            }
            serve()
        }
        other => panic!("no test fault {other}"),
    }
}

/// The child's socket, after the start frame.
fn start() -> UnixStream {
    let mut io = channel().unwrap();
    framing::read_message::<ipc::ToChild>(&mut io).unwrap();
    io
}

/// Reads the start frame and answers it with a verdict of `outcome`.
#[cfg(evm_to_rgb)]
fn send_verdict(outcome: ipc::verdict::Outcome) -> i32 {
    let mut io = start();
    let verdict = to_enclave::Body::Verdict(ipc::Verdict {
        outcome: Some(outcome),
        peak_rss_bytes: 0,
    });
    framing::write_message(
        &mut io,
        &ipc::ToEnclave {
            body: Some(verdict),
        },
    )
    .unwrap();
    hang()
}

/// Sends `request` and reads the answer.
#[cfg(rgb_to_evm)]
fn ask(io: &mut UnixStream, request: to_enclave::Body) {
    framing::write_message(
        io,
        &ipc::ToEnclave {
            body: Some(request),
        },
    )
    .unwrap();
    framing::read_message::<ipc::ToChild>(io).unwrap();
}

/// Asks for the header at the height of this pid, which the test records.
#[cfg(rgb_to_evm)]
fn report_pid() -> to_enclave::Body {
    to_enclave::Body::Header(std::process::id())
}

/// Waits until the enclave ends the child.
fn hang() -> ! {
    loop {
        std::thread::sleep(Duration::from_secs(3600));
    }
}

fn build(debug_or_test: bool) -> BuildContext {
    BuildContext {
        debug_or_test,
        ..BuildContext::current()
    }
}

/// A start frame of a validation, with the limits in force.
fn validate_job() -> ipc::Start {
    ipc::Start {
        limits: Some((&crate::limits::get()).into()),
        job: Some(start::Job::Validate(ipc::Validate::default())),
    }
}

/// The kind and text of a refusal.
fn refusal_of(body: to_enclave::Body) -> (u32, String) {
    match body {
        to_enclave::Body::Verdict(ipc::Verdict {
            outcome: Some(ipc::verdict::Outcome::Refused(refusal)),
            ..
        }) => (
            refusal.kind,
            String::from_utf8(refusal.text.to_vec()).unwrap(),
        ),
        other => panic!("not a refusal: {other:?}"),
    }
}

/// A start frame of a fascia inspection, with no PSBT.
fn inspect_job() -> ipc::Start {
    ipc::Start {
        limits: None,
        job: Some(start::Job::Inspect(ipc::Inspect::default())),
    }
}

/// A release child refuses a job when a confinement step failed. A debug
/// child goes on to the job, whose empty chain it refuses.
#[cfg(rgb_to_evm)]
#[test]
fn a_release_child_refuses_a_job_it_could_not_confine() {
    let (io, _enclave) = UnixStream::pair().unwrap();
    let failed = || Err("no confinement".to_string());
    let refused = refusal_of(run_job(validate_job(), failed(), &build(false), &io));
    let confine = "the validator could not confine itself: no confinement";
    assert_eq!(refused, (ipc::REFUSAL_INTERNAL, confine.into()));
    for (confined, build) in [(failed(), build(true)), (Ok(()), build(false))] {
        let (kind, text) = refusal_of(run_job(validate_job(), confined, &build, &io));
        assert_eq!(kind, ipc::REFUSAL_INTERNAL);
        assert!(text.contains("unknown chain"), "{text}");
    }
}

/// A release child refuses an inspection when a confinement step failed. A
/// debug child goes on to the job, whose network code 0 it refuses.
#[cfg(evm_to_rgb)]
#[test]
fn a_release_child_refuses_an_inspection_it_could_not_confine() {
    let (io, _enclave) = UnixStream::pair().unwrap();
    let failed = || Err("no confinement".to_string());
    let refused = refusal_of(run_job(inspect_job(), failed(), &build(false), &io));
    let confine = "the validator could not confine itself: no confinement";
    assert_eq!(refused, (ipc::REFUSAL_INTERNAL, confine.into()));
    for (confined, build) in [(failed(), build(true)), (Ok(()), build(false))] {
        let (kind, text) = refusal_of(run_job(inspect_job(), confined, &build, &io));
        assert_eq!(kind, ipc::REFUSAL_INTERNAL);
        assert!(text.contains("unknown network code 0"), "{text}");
    }
}

/// The child of each signer refuses the job of the other one: a mint signer
/// validates no consignment, and a burn signer inspects no fascia.
#[test]
fn a_child_refuses_the_job_of_the_other_signer() {
    let (io, _enclave) = UnixStream::pair().unwrap();
    let (other, name) = if cfg!(rgb_to_evm) {
        (inspect_job(), "fascia inspection")
    } else {
        (validate_job(), "consignment validation")
    };
    let refused = refusal_of(run_job(other, Ok(()), &build(false), &io));
    let text = format!("this signer runs no {name} job");
    assert_eq!(refused, (ipc::REFUSAL_INTERNAL, text));
}

/// A start frame needs its job and the limits in force: the child has no
/// default of its own for either.
#[cfg(rgb_to_evm)]
#[test]
fn a_start_frame_without_its_job_or_limits_is_refused() {
    let (io, _enclave) = UnixStream::pair().unwrap();
    let no_job = ipc::Start {
        job: None,
        ..validate_job()
    };
    let refused = refusal_of(run_job(no_job, Ok(()), &build(false), &io));
    assert_eq!(
        refused,
        (ipc::REFUSAL_INTERNAL, "the start frame names no job".into())
    );
    let no_limits = ipc::Start {
        limits: None,
        ..validate_job()
    };
    let refused = refusal_of(run_job(no_limits, Ok(()), &build(false), &io));
    let text = "the start frame carries no limits";
    assert_eq!(refused, (ipc::REFUSAL_INTERNAL, text.into()));
}

#[cfg(rgb_to_evm)]
fn assert_answer_refused<T: std::fmt::Debug>(
    answer: &impl Message,
    resolve: impl FnOnce(&EnclaveLink<'_>) -> Result<T>,
    expected: &str,
) {
    let (child, mut enclave) = UnixStream::pair().unwrap();
    framing::write_message(&mut enclave, answer).unwrap();
    // A second read fails immediately because the fixture sends one answer.
    enclave.shutdown(std::net::Shutdown::Write).unwrap();
    let link = EnclaveLink {
        io: &child,
        refused: Cell::new(false),
    };
    let error = resolve(&link).unwrap_err();
    assert!(
        matches!(error, EnclaveError::Internal(ref text) if text.contains(expected)),
        "expected {expected:?}, got {error}"
    );
}

#[cfg(rgb_to_evm)]
#[test]
fn each_request_refuses_an_answer_of_another_kind() {
    let header = bitcoin::consensus::serialize(
        &bitcoin::constants::genesis_block(bitcoin::Network::Regtest).header,
    );
    let header = ipc::ToChild {
        body: Some(to_child::Body::Header(header)),
    };
    let bound = ipc::ToChild {
        body: Some(to_child::Body::Bound(ipc::Bound::default())),
    };
    let entries = ipc::ToChild {
        body: Some(to_child::Body::Entries(ipc::Entries::default())),
    };
    let list = RejectListContract {
        chain_id: 42161,
        address: [0x11; 20],
    };

    assert_answer_refused(
        &entries,
        |link| link.header(1),
        "a header with a reject list",
    );
    assert_answer_refused(&header, |link| link.bind(&[]), "a lock bind with a header");
    assert_answer_refused(
        &bound,
        |link| link.reject_list(&list),
        "a reject list with a lock bind",
    );
}

#[cfg(rgb_to_evm)]
#[test]
fn a_header_request_refuses_an_answer_without_a_body() {
    // A zero-length payload fails in framing. An unknown protobuf field
    // leaves the answer's body unset while preserving a nonempty frame.
    #[derive(prost::Message)]
    struct AnswerWithoutBody {
        #[prost(bool, tag = "7")]
        unknown: bool,
    }

    assert_answer_refused(
        &AnswerWithoutBody { unknown: true },
        |link| link.header(1),
        "empty answer",
    );
}

#[cfg(rgb_to_evm)]
#[test]
fn a_header_request_refuses_a_truncated_header() {
    let header = bitcoin::constants::genesis_block(bitcoin::Network::Regtest).header;
    let mut bytes = bitcoin::consensus::serialize(&header);
    bytes.truncate(bytes.len() - 1);
    let answer = ipc::ToChild {
        body: Some(to_child::Body::Header(bytes)),
    };
    assert_answer_refused(
        &answer,
        |link| link.header(1),
        "header that does not decode",
    );
}

#[cfg(rgb_to_evm)]
#[test]
fn a_lock_bind_request_refuses_a_truncated_lock_record() {
    let answer = ipc::ToChild {
        body: Some(to_child::Body::Bound(ipc::Bound {
            evm_chain_id: 42161,
            locks: vec![0; ipc::LOCK_RECORD_BYTES - 1],
        })),
    };
    assert_answer_refused(&answer, |link| link.bind(&[]), "bytes of lock records");
}

#[cfg(rgb_to_evm)]
#[test]
fn a_reject_list_request_refuses_an_invalid_decision() {
    let mut entries = vec![0; ipc::ENTRY_RECORD_BYTES];
    entries[ipc::ENTRY_RECORD_BYTES - 1] = 2;
    let answer = ipc::ToChild {
        body: Some(to_child::Body::Entries(ipc::Entries {
            entries,
            finalized: 1,
        })),
    };
    let list = RejectListContract {
        chain_id: 42161,
        address: [0x11; 20],
    };
    assert_answer_refused(&answer, |link| link.reject_list(&list), "the flag 2");
}

/// The fields of `/proc/self/status` read in bytes.
#[cfg(target_os = "linux")]
#[test]
fn the_status_fields_of_this_process_read_in_bytes() {
    let rss = status_bytes("VmRSS").expect("a resident size");
    assert!(rss > 0 && rss.is_multiple_of(1024), "{rss}");
    assert!(status_bytes("VmHWM").unwrap() >= rss);
    assert_eq!(status_bytes("NoSuchField"), None);
}
