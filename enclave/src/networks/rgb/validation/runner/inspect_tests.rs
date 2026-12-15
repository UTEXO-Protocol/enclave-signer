//! The fascia inspection of the mint signer in a validator child: the same
//! inspection as in this process, each way the child can end, and the kill
//! time.

use bitcoin::psbt::Psbt;
use rgb_lib::BitcoinNetwork;

use super::super::child::{lib_test_entry, FAULT_ENV};
use super::*;
use crate::networks::rgb::psbt_commit::{self, Pin};
use crate::test_support::bfa_consignment::{self as gen, Committed, History, Issue};
use crate::test_support::far_deadline;

/// An asset with one genesis right on an outpoint of `tag`, and the rights
/// send of that right to vouts 1 and 2: the PSBT of the send and its fascia.
/// Each test takes its own tag, so the tests that run at once write scratch
/// files of other bytes.
fn rights_send(tag: u8) -> (History, Committed) {
    let outpoint = gen::outpoint(tag, 0);
    let mut history = History::issue(Issue::new(42161, [0xC7; 20], vec![outpoint]));
    let right = history.genesis_right(0, outpoint);
    let sent = history.send_rights(right, &[1, 2], vec![], vec![gen::dust(1), gen::dust(2)]);
    (history, sent)
}

fn psbt_of(sent: &Committed) -> Psbt {
    Psbt::from_unsigned_tx(sent.tx.clone()).unwrap()
}

/// A validator whose child is the lib entry of this test binary.
fn validator() -> RgbValidator {
    RgbValidator::new("regtest").unwrap()
}

/// A validator whose child acts out `fault`.
fn faulty(fault: &str) -> RgbValidator {
    let program = ChildProgram::test_entry(lib_test_entry())
        .unwrap()
        .with_env(FAULT_ENV, fault);
    validator().with_program(program)
}

/// Inspects the fascia of `sent` in a child of `validator`, before
/// `deadline`.
fn inspect(
    validator: &RgbValidator,
    history: &History,
    sent: &Committed,
    deadline: Instant,
) -> Result<rgb_lib::no_wallet::RgbInspection> {
    validator.inspect_in_child(
        &psbt_of(sent),
        &sent.fascia_bytes(),
        BitcoinNetwork::Regtest,
        history.contract_id,
        deadline,
    )
}

/// A request deadline that leaves the child `budget`.
fn deadline_in(budget: Duration) -> Instant {
    Instant::now() + RESPONSE_MARGIN + budget
}

/// The scratch files of this process that hold `bytes`.
fn scratch_files_holding(bytes: &[u8]) -> usize {
    let prefix = format!("utexo-enclave-fascia-{}-", std::process::id());
    std::fs::read_dir(std::env::temp_dir())
        .unwrap()
        .filter_map(|entry| entry.ok())
        .filter(|entry| entry.file_name().to_string_lossy().starts_with(&prefix))
        .filter(|entry| std::fs::read(entry.path()).is_ok_and(|held| held == bytes))
        .count()
}

/// The child sends the inspection that rgb-lib gives in this process, and
/// the enclave decodes it unchanged from its JSON.
#[test]
fn the_inspection_of_a_child_is_the_inspection_in_this_process() {
    let (history, sent) = rights_send(0xA1);
    let in_child = inspect(&validator(), &history, &sent, far_deadline()).unwrap();
    let pin = Pin::for_test(history.contract_id);
    let here = psbt_commit::in_process(&psbt_of(&sent), &sent.fascia_bytes(), pin).unwrap();
    assert_eq!(in_child, here);
    assert_eq!(in_child.txid, sent.tx.compute_txid().to_string());
    assert_eq!(scratch_files_holding(&sent.fascia_bytes()), 0);
}

/// A refusal of rgb-lib in the child reaches the request with its kind and
/// text: a cross-check, code 3.
#[test]
fn a_refusal_of_rgb_lib_crosses_the_boundary_with_its_text() {
    let (history, sent) = rights_send(0xA2);
    let (_, other) = rights_send(0xA3);
    let err = validator()
        .inspect_in_child(
            &psbt_of(&other),
            &sent.fascia_bytes(),
            BitcoinNetwork::Regtest,
            history.contract_id,
            far_deadline(),
        )
        .unwrap_err();
    assert_eq!(err.error_code(), 3, "{err}");
    let text = err.to_string();
    assert!(
        text.contains("rgb-lib refused the fascia of this tx"),
        "{text}"
    );
}

/// A panic in the child ends only the child. On Linux the request is refused
/// with code 3, as a retry repeats the crash on the same fascia.
#[test]
fn a_panicking_inspection_refuses_the_request() {
    let (history, sent) = rights_send(0xA4);
    let err = inspect(&faulty("panic"), &history, &sent, far_deadline()).unwrap_err();
    let text = err.to_string();
    #[cfg(target_os = "linux")]
    {
        assert_eq!(err.error_code(), 3, "{text}");
        assert!(text.contains("RGB fascia inspection failed"), "{text}");
        assert!(text.contains("signal 6 (SIGABRT)"), "{text}");
        assert!(text.contains("on this fascia"), "{text}");
    }
    #[cfg(not(target_os = "linux"))]
    {
        assert_eq!(err.error_code(), 1, "{text}");
        assert!(text.contains("signal: 6"), "{text}");
    }
    assert_eq!(scratch_files_holding(&sent.fascia_bytes()), 0);
}

/// The enclave ends a child at the kill time and refuses with code 10, with
/// time left to reply before the deadline.
#[test]
fn an_inspection_past_the_kill_time_is_ended() {
    let (history, sent) = rights_send(0xA5);
    let deadline = deadline_in(Duration::from_secs(2));
    let err = inspect(&faulty("stall"), &history, &sent, deadline).unwrap_err();
    assert!(Instant::now() < deadline);
    assert!(matches!(err, EnclaveError::RgbValidationTimedOut), "{err}");
    assert_eq!(err.error_code(), 10);
    assert_eq!(scratch_files_holding(&sent.fascia_bytes()), 0);
}

/// A kill time already past writes no scratch file and starts no child.
#[test]
fn no_time_left_starts_no_inspection() {
    let (history, sent) = rights_send(0xA6);
    let err = inspect(&faulty("panic"), &history, &sent, Instant::now()).unwrap_err();
    assert_eq!(err.error_code(), 1, "{err}");
    assert!(err
        .to_string()
        .contains("request deadline passed before RGB validation"));
    assert_eq!(scratch_files_holding(&sent.fascia_bytes()), 0);
}

/// A child that does not start, or a validator with no program, is a fault
/// of the enclave.
#[test]
fn an_inspection_that_cannot_start_is_an_enclave_fault() {
    let (history, sent) = rights_send(0xA7);
    let missing = validator().with_program(ChildProgram::binary("/no/such/validator"));
    let err = inspect(&missing, &history, &sent, far_deadline()).unwrap_err();
    assert_eq!(err.error_code(), 1, "{err}");
    assert!(err
        .to_string()
        .contains("cannot start the RGB validator /no/such/validator"));
    let none = RgbValidator {
        chain_net: rgb_lib::ChainNet::BitcoinRegtest,
        program: None,
    };
    let err = inspect(&none, &history, &sent, far_deadline()).unwrap_err();
    assert_eq!(err.error_code(), 1, "{err}");
    assert!(
        err.to_string().contains("no validator child program"),
        "{err}"
    );
}

/// Each end of a child that is not an inspection or a refusal of its own is a
/// fault of the enclave, code 1: an exit before the verdict, a request, a
/// consignment verdict, a held refusal, an inspection that does not decode,
/// a frame that does not decode and a frame over the cap.
#[test]
fn a_child_that_breaks_the_protocol_is_an_enclave_fault() {
    let (history, sent) = rights_send(0xA8);
    let cases = [
        ("exit", "ended with exit status: 3 before its verdict"),
        ("request", "a request, but a fascia inspection asks nothing"),
        ("validated", "a consignment verdict for a fascia inspection"),
        ("held", "a held refusal, but the enclave refused no request"),
        ("inspected-garbage", "an inspection that does not decode"),
        ("garbage", "a frame that does not decode"),
        ("oversized", "message too large"),
    ];
    for (fault, expected) in cases {
        let err = inspect(&faulty(fault), &history, &sent, far_deadline()).unwrap_err();
        assert_eq!(err.error_code(), 1, "{fault}: {err}");
        assert!(err.to_string().contains(expected), "{fault}: {err}");
    }
}

/// The child sees no variable of the enclave process but `RUST_LOG`, and
/// then inspects the fascia.
#[test]
fn the_inspection_child_gets_only_the_log_filter_of_the_enclave() {
    assert!(std::env::vars_os().any(|(key, _)| key != "RUST_LOG"));
    let (history, sent) = rights_send(0xA9);
    inspect(&faulty("env"), &history, &sent, far_deadline())
        .expect("the child saw no variable of the test process");
}

/// The child of a small inspection reports its own peak, after its exec, and
/// that peak is within the baseline that the memory model counts for a
/// validator child.
#[cfg(target_os = "linux")]
#[test]
fn the_child_of_a_small_inspection_peaks_within_the_baseline() {
    use crate::memory::VALIDATOR_BASELINE_BYTES;

    let (history, sent) = rights_send(0xAA);
    let program = ChildProgram::test_entry(lib_test_entry()).unwrap();
    let start = ipc::Start {
        limits: None,
        job: Some(start::Job::Inspect(ipc::Inspect {
            psbt: psbt_of(&sent).to_string(),
            fascia_path: String::new(),
            network: ipc::network_code(BitcoinNetwork::Regtest),
            asset_id: history.contract_id.to_string(),
        })),
    };
    let bytes = sent.fascia_bytes();
    let peak = with_scratch_file("fascia", &bytes, |path| {
        let mut start = start;
        if let Some(start::Job::Inspect(job)) = &mut start.job {
            job.fascia_path = path.to_str().unwrap().into();
        }
        let kill_at = kill_time(far_deadline())?;
        let running = program.spawn(kill_at)?;
        let cap = crate::memory::INSPECTION_FRAME_BYTES as u64;
        let ended = running.until_killed(kill_at, |io| {
            one_verdict(io, start, cap, kill_at, "an inspection")
        })?;
        let _ = running.finish();
        match ended {
            Ended::Verdict(ipc::Verdict {
                outcome: Some(verdict::Outcome::Inspected(_)),
                peak_rss_bytes,
            }) => Ok(peak_rss_bytes),
            other => panic!("not an inspection: {:?}", other.name()),
        }
    })
    .unwrap();
    println!(
        "validator child of a small fascia inspection: peak resident {} KiB, baseline {} KiB",
        peak / 1024,
        VALIDATOR_BASELINE_BYTES / 1024
    );
    assert!(peak > 0, "the child reported no peak");
    assert!(peak <= VALIDATOR_BASELINE_BYTES as u64, "{peak}");
}
