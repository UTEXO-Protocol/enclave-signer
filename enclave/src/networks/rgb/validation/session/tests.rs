//! The validator child of a request: the decode of each input kind, a crash
//! and the kill time on each, one child for the jobs of a request, the PSBT
//! that it decodes once, and the end of the child.

use std::time::Duration;

use super::*;
use crate::conn::RESPONSE_MARGIN;
use crate::test_support::far_deadline;

/// The child of the lib tests, which runs each job.
fn healthy() -> ChildProgram {
    default_program().unwrap()
}

/// A PSBT with one input and one output.
fn psbt_bytes() -> Vec<u8> {
    let tx = bitcoin::Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![bitcoin::TxIn::default()],
        output: vec![bitcoin::TxOut {
            value: bitcoin::Amount::from_sat(1_000),
            script_pubkey: bitcoin::ScriptBuf::new(),
        }],
    };
    bitcoin::psbt::Psbt::from_unsigned_tx(tx)
        .unwrap()
        .serialize()
}

/// The regtest genesis header.
fn header() -> Vec<u8> {
    bitcoin::consensus::serialize(
        &bitcoin::blockdata::constants::genesis_block(bitcoin::Network::Regtest).header,
    )
}

fn evm_response(body: &'static str, methods: &[&str]) -> DecodeInput<'static> {
    DecodeInput::EvmResponse {
        status: 200,
        body: Bytes::from_static(body.as_bytes()),
        methods: methods.iter().map(|m| m.to_string()).collect(),
        ends_by: None,
    }
}

/// One input of each kind, each built anew.
fn each_input<'a>(psbt: &'a [u8], headers: &'a [Vec<u8>]) -> [DecodeInput<'a>; 3] {
    [
        DecodeInput::Psbt(psbt),
        DecodeInput::Headers(headers),
        evm_response(
            r#"{"jsonrpc":"2.0","id":0,"result":"0xa4b1"}"#,
            &["eth_chainId"],
        ),
    ]
}

/// Whether a process `pid` exists, a zombie included.
#[cfg(target_os = "linux")]
fn exists(pid: u32) -> bool {
    std::path::Path::new(&format!("/proc/{pid}")).exists()
}

/// The child ends the decode of each input kind, of valid bytes and of bytes
/// that its decoder rejects: the enclave keeps the result of its own decode.
#[test]
fn the_child_ends_the_decode_of_each_input() {
    let psbt = psbt_bytes();
    let headers = vec![header(), header()];
    for input in each_input(&psbt, &headers) {
        decode_first(input).unwrap();
    }
    let bad_headers = vec![vec![0xff; 80]];
    for input in [
        DecodeInput::Psbt(b"psbt\xff not a PSBT"),
        DecodeInput::Headers(&bad_headers),
        evm_response("not JSON", &["eth_chainId"]),
        evm_response(
            r#"{"jsonrpc":"2.0","id":0,"result":{"logs":"nope"}}"#,
            &["eth_getTransactionReceipt"],
        ),
    ] {
        decode_first(input).unwrap();
    }
}

/// A receipt reply with one log, which the enclave reads to its deposit logs.
fn receipt_body() -> String {
    let (address, block, tx) = ("b1".repeat(20), "22".repeat(32), "11".repeat(32));
    let bloom = "00".repeat(256);
    format!(
        r#"{{"jsonrpc":"2.0","id":1,"result":{{"type":"0x2","status":"0x1","cumulativeGasUsed":"0x5208","gasUsed":"0x5208","effectiveGasPrice":"0x1","logsBloom":"0x{bloom}","transactionHash":"0x{tx}","transactionIndex":"0x0","blockHash":"0x{block}","blockNumber":"0x64","from":"0x{address}","to":"0x{address}","contractAddress":null,"logs":[{{"address":"0x{address}","topics":[],"data":"0x","blockHash":"0x{block}","blockNumber":"0x64","transactionHash":"0x{tx}","transactionIndex":"0x0","logIndex":"0x0","removed":false}}]}}}}"#
    )
}

/// The child runs, on each input, the decoder that the enclave runs on it
/// next, and no decoder of another input: a child that panics in one decoder
/// (`test_support::decoder_probe`) crashes on the input of that decoder only.
#[test]
fn the_child_runs_the_decoder_of_each_input() {
    use crate::test_support::decoder_probe::PANIC_IN_ENV;
    let psbt = psbt_bytes();
    let headers = vec![header()];
    let receipt = receipt_body();
    let inputs = || {
        [
            ("psbt", DecodeInput::Psbt(&psbt)),
            ("header", DecodeInput::Headers(&headers)),
            (
                "deposit-logs",
                DecodeInput::EvmResponse {
                    status: 200,
                    body: Bytes::from(receipt.clone()),
                    methods: vec!["eth_getTransactionReceipt".into()],
                    ends_by: None,
                },
            ),
            (
                "call-output",
                evm_response(r#"{"jsonrpc":"2.0","id":0,"result":"0x"}"#, &["eth_call"]),
            ),
            (
                "error-payload",
                evm_response(
                    r#"{"jsonrpc":"2.0","id":0,"result":{"code":-32602,"message":"invalid params"}}"#,
                    &["eth_call"],
                ),
            ),
        ]
    };
    for (decoder, _) in inputs() {
        let program = healthy().with_env(PANIC_IN_ENV, decoder);
        for (decoded_by, input) in inputs() {
            let result = with_request_child(Some(program.clone()), far_deadline(), || {
                decode_first(input)
            });
            if decoded_by == decoder {
                let e = result.unwrap_err();
                assert!(
                    e.to_string().contains("SIGABRT"),
                    "{decoder} on its input: {e}"
                );
            } else {
                result.unwrap_or_else(|e| panic!("{decoder} on the {decoded_by} input: {e}"));
            }
        }
    }
}

/// A child that crashes on an input refuses it with a cross-check error,
/// which names the input, and the enclave does not decode it.
#[cfg(target_os = "linux")]
#[test]
fn a_crash_refuses_each_input() {
    let psbt = psbt_bytes();
    let headers = vec![header()];
    for (input, name) in
        each_input(&psbt, &headers)
            .into_iter()
            .zip(["PSBT", "header batch", "EVM RPC response"])
    {
        let e = with_request_child(Some(faulty_program("panic")), far_deadline(), || {
            decode_first(input)
        })
        .unwrap_err();
        assert!(matches!(e, EnclaveError::CrossCheck(_)), "{e}");
        assert_eq!(e.error_code(), 3, "{e}");
        let text = e.to_string();
        assert!(text.contains(&format!("on this {name}")), "{text}");
        assert!(text.contains("stopped on signal"), "{text}");
    }
}

/// The kill time of the request ends a decode that does not end.
#[test]
fn the_kill_time_ends_a_stalled_decode() {
    let deadline = Instant::now() + RESPONSE_MARGIN + Duration::from_millis(500);
    let psbt = psbt_bytes();
    let begun = Instant::now();
    let e = with_request_child(Some(faulty_program("stall")), deadline, || {
        decode_first(DecodeInput::Psbt(&psbt))
    })
    .unwrap_err();
    assert!(matches!(e, EnclaveError::RgbValidationTimedOut), "{e}");
    assert!(begun.elapsed() < Duration::from_secs(10));
}

/// The end of the time of an RPC call ends a decode of its response that
/// does not end, long before the kill time, and ends the child.
#[test]
fn the_call_time_ends_a_stalled_response_decode() {
    let begun = Instant::now();
    let e = with_request_child(Some(faulty_program("stall")), far_deadline(), || {
        let e = decode_first(DecodeInput::EvmResponse {
            status: 200,
            body: Bytes::from_static(br#"{"jsonrpc":"2.0","id":0,"result":"0xa4b1"}"#),
            methods: vec!["eth_chainId".into()],
            ends_by: Some(Instant::now() + Duration::from_millis(500)),
        });
        assert_eq!(request_child_pid(), None);
        e
    })
    .unwrap_err();
    assert!(matches!(e, EnclaveError::RgbValidationTimedOut), "{e}");
    assert!(begun.elapsed() < Duration::from_secs(10));
}

/// A call whose time is spent refuses the decode of its response, and starts
/// no child.
#[test]
fn a_spent_call_time_starts_no_child() {
    with_request_child(None, far_deadline(), || {
        let e = decode_first(DecodeInput::EvmResponse {
            status: 200,
            body: Bytes::from_static(br#"{"jsonrpc":"2.0","id":0,"result":"0xa4b1"}"#),
            methods: vec!["eth_chainId".into()],
            ends_by: Some(Instant::now()),
        })
        .unwrap_err();
        // With no program, a child that the decode tried to start would
        // refuse with another error.
        assert!(matches!(e, EnclaveError::RgbValidationTimedOut), "{e}");
    });
}

/// A request with no child program refuses its first job.
#[test]
fn a_request_without_a_program_refuses_its_decode() {
    let psbt = psbt_bytes();
    let e = with_request_child(None, far_deadline(), || {
        decode_first(DecodeInput::Psbt(&psbt))
    })
    .unwrap_err();
    assert!(e.to_string().contains("no validator child program"), "{e}");
}

/// One child runs each job of a request, and ends with the request.
#[test]
fn one_child_runs_the_jobs_of_a_request() {
    let psbt = psbt_bytes();
    let headers = vec![header()];
    let pid = with_request_child(Some(healthy()), far_deadline(), || {
        let mut pids = Vec::new();
        for input in each_input(&psbt, &headers) {
            decode_first(input).unwrap();
            pids.push(request_child_pid().expect("the request has a child"));
        }
        assert!(pids.iter().all(|pid| *pid == pids[0]), "{pids:?}");
        pids[0]
    });
    assert_eq!(request_child_pid(), None);
    // The request reaped its child: no process, not even a zombie, is left.
    #[cfg(target_os = "linux")]
    assert!(!exists(pid), "the child {pid} outlived its request");
    let _ = pid;
}

/// A job that ends without a verdict ends the child, and the next job of the
/// request starts a new one, which runs it.
#[test]
fn a_job_without_a_verdict_ends_the_child() {
    let psbt = psbt_bytes();
    let marker = std::env::temp_dir().join(format!(
        "exit-once-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_file(&marker);
    let program = faulty_program(&format!(
        "{}{}",
        super::super::child::EXIT_ONCE,
        marker.display()
    ));
    with_request_child(Some(program), far_deadline(), || {
        decode_first(DecodeInput::Psbt(&psbt)).unwrap_err();
        assert_eq!(request_child_pid(), None);
        assert!(marker.exists(), "the first child ran");
        // The next job starts a child of the same program, which decodes.
        decode_first(DecodeInput::Psbt(&psbt)).unwrap();
        assert!(request_child_pid().is_some());
    });
    std::fs::remove_file(&marker).unwrap();
}

/// The kill timer can fire after the job read its verdict and before the
/// timer stops. The verdict stays the result of the job, and the next job of
/// the request starts a new child in place of the killed one.
#[test]
fn a_verdict_read_before_a_late_kill_leaves_no_dead_child() {
    let psbt = psbt_bytes();
    with_request_child(Some(healthy()), far_deadline(), || {
        let child = child_for_job(None, far_deadline()).unwrap();
        let killed = child.pid();
        let start = ipc::Start {
            limits: None,
            job: Some(start::Job::Decode(ipc::Decode {
                input: Some(ipc::decode::Input::Psbt(Bytes::copy_from_slice(&psbt))),
            })),
        };
        let end = Instant::now() + Duration::from_millis(500);
        let ended = child
            .until_killed(end, |io| {
                let ended = one_verdict(
                    io,
                    start,
                    VALIDATOR_FRAME_FIXED_BYTES as u64,
                    end,
                    "a decode",
                );
                // The timer fires while the work still runs.
                std::thread::sleep(end.saturating_duration_since(Instant::now()));
                std::thread::sleep(Duration::from_millis(200));
                ended
            })
            .unwrap();
        assert!(
            matches!(
                &ended,
                Ended::Verdict(ipc::Verdict {
                    outcome: Some(verdict::Outcome::Decoded(_)),
                    ..
                })
            ),
            "{ended:?}"
        );
        settle(&child, &ended).unwrap();
        drop(child);
        assert_eq!(request_child_pid(), None, "the killed child stayed");
        decode_first(DecodeInput::Psbt(&psbt)).unwrap();
        assert_ne!(request_child_pid(), Some(killed));
    });
}

/// The child decodes a PSBT once for a request: a later decode site of the
/// same PSBT sends no job, and another PSBT still goes to the child.
#[test]
fn the_child_decodes_a_psbt_once_per_request() {
    let psbt = psbt_bytes();
    let other = {
        let mut other = bitcoin::psbt::Psbt::deserialize(&psbt).unwrap();
        other.unsigned_tx.output[0].value = bitcoin::Amount::from_sat(2_000);
        other.serialize()
    };
    with_request_child(Some(healthy()), far_deadline(), || {
        decode_first(DecodeInput::Psbt(&psbt)).unwrap();
        // From here on, a job fails: the request has no child and no program.
        REQUEST.with_borrow_mut(|request| {
            let request = request.as_mut().unwrap();
            request.child = None;
            request.program = None;
        });
        decode_first(DecodeInput::Psbt(&psbt)).unwrap();
        let e = decode_first(DecodeInput::Psbt(&other)).unwrap_err();
        assert!(e.to_string().contains("no validator child program"), "{e}");
    });
}

/// A crash leaves the PSBT unrecorded, so a later site sends it again.
#[test]
fn a_refused_psbt_is_not_recorded() {
    let psbt = psbt_bytes();
    with_request_child(Some(faulty_program("exit")), far_deadline(), || {
        decode_first(DecodeInput::Psbt(&psbt)).unwrap_err();
        REQUEST.with_borrow(|request| {
            assert!(request.as_ref().unwrap().decoded_psbts.is_empty());
        });
    });
}

/// A request inside a request has a child of its own, and the outer request
/// gets its own child back.
#[test]
fn an_inner_request_restores_the_outer_one() {
    let psbt = psbt_bytes();
    with_request_child(Some(healthy()), far_deadline(), || {
        decode_first(DecodeInput::Psbt(&psbt)).unwrap();
        let outer = request_child_pid();
        with_request_child(Some(healthy()), far_deadline(), || {
            assert_eq!(request_child_pid(), None);
            decode_first(DecodeInput::Psbt(&psbt)).unwrap();
            assert_ne!(request_child_pid(), outer);
        });
        assert_eq!(request_child_pid(), outer);
    });
}
