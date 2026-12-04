//! The resident memory of a worker that reads a frame of the largest size,
//! against the term the burn memory model counts beside the validator child.
//! The file has one test, so the allocator history of this process is the
//! history of the fixture only.
#![cfg(all(target_os = "linux", target_env = "gnu"))]

use std::io::Cursor;

use utexo_bridge_enclave::framing::{read_request, write_message, MAX_MESSAGE_SIZE};
use utexo_bridge_enclave::limits::Limits;
use utexo_bridge_enclave::memory::check_at_boot;
use utexo_bridge_enclave::policy::BuildContext;
use utexo_bridge_enclave::proto::{enclave_request, EnclaveRequest, SignRawDigestRequest};

// Allowance for the thread, its arena and the readings.
const SLACK: u64 = 4 * 1024 * 1024;

fn vm_rss() -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").expect("read /proc/self/status");
    let line = status
        .lines()
        .find(|line| line.starts_with("VmRSS:"))
        .expect("no VmRSS line");
    let kib: u64 = line
        .trim_start_matches("VmRSS:")
        .trim()
        .trim_end_matches("kB")
        .trim()
        .parse()
        .expect("VmRSS does not parse");
    kib * 1024
}

/// A worker reads two frames of the largest size. While the second decoded
/// request is live, resident memory grew by at most the one frame that
/// `Limits::check` counts beside the validation.
#[test]
fn the_frame_read_leaves_one_frame_beside_the_decoded_request() {
    // The boot step of `main`, before any frame. A debug context, so the
    // memory check of the host does not stop the test.
    let ctx = BuildContext {
        debug_or_test: true,
        ..BuildContext::current()
    };
    check_at_boot(&Limits::DEFAULTS, &ctx).unwrap();
    let wire = {
        let req = EnclaveRequest {
            request: Some(enclave_request::Request::SignRawDigest(
                SignRawDigestRequest {
                    digest: Vec::new(),
                    unsigned_tx: vec![0xc0; MAX_MESSAGE_SIZE as usize - 64],
                },
            )),
        };
        let mut wire = Vec::new();
        write_message(&mut wire, &req).unwrap();
        wire
    };
    assert!(wire.len() <= MAX_MESSAGE_SIZE as usize + 4);

    let (before, after) = std::thread::scope(|s| {
        s.spawn(|| {
            let before = vm_rss();
            drop(read_request(&mut Cursor::new(&wire[..])).unwrap());
            let request = read_request(&mut Cursor::new(&wire[..])).unwrap();
            let after = vm_rss();
            assert!(matches!(
                request.request,
                Some(enclave_request::Request::SignRawDigest(_))
            ));
            (before, after)
        })
        .join()
        .unwrap()
    });

    // The decoded request beside the validation: Limits::check and the burn
    // test count one frame.
    let frame = u64::from(MAX_MESSAGE_SIZE);
    let growth = after.saturating_sub(before);
    let bound = frame + SLACK;
    let frames = growth as f64 / frame as f64;
    println!(
        "worker resident before {} KiB, after {} KiB, growth {} KiB ({frames:.2} frames), \
         bound {} KiB",
        before / 1024,
        after / 1024,
        growth / 1024,
        bound / 1024
    );
    assert!(
        growth <= bound,
        "resident memory grew by {growth} bytes ({frames:.2} frames) while the decoded request \
         is live, over the bound of {bound} bytes"
    );
}
