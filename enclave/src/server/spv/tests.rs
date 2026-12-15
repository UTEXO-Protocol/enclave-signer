//! The validator child decodes a header batch before the enclave does.

use bitcoin::hashes::Hash;

use super::*;
use crate::networks::rgb::validation::{default_program, faulty_program, with_request_child};
use crate::test_support::far_deadline;

fn context() -> ServerContext {
    ServerContext::awaiting_launch(
        crate::state::EnclaveState::new(bitcoin::Network::Regtest),
        crate::config::BridgeConfig::default(),
        crate::test_support::regtest_header_chain(),
        crate::policy::BuildContext::current(),
    )
}

/// The regtest header at height 1, mined on the genesis block.
fn next_header() -> Vec<u8> {
    let genesis = bitcoin::blockdata::constants::genesis_block(bitcoin::Network::Regtest);
    let now = std::time::SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as u32;
    let mut header = bitcoin::block::Header {
        version: bitcoin::block::Version::TWO,
        prev_blockhash: genesis.block_hash(),
        merkle_root: bitcoin::TxMerkleNode::from_byte_array([1; 32]),
        time: now - 600,
        bits: genesis.header.bits,
        nonce: 0,
    };
    while header.validate_pow(header.target()).is_err() {
        header.nonce += 1;
    }
    bitcoin::consensus::serialize(&header)
}

fn submit(ctx: &ServerContext, headers: Vec<Vec<u8>>) -> Result<EnclaveResponse> {
    handle_submit_headers(
        ctx,
        SubmitHeadersRequest {
            start_height: 1,
            headers,
        },
    )
}

fn tip_height(ctx: &ServerContext) -> u32 {
    ctx.header_chain.lock().unwrap().tip_height()
}

/// A valid header is accepted when the child ends its decode.
#[test]
fn a_decoded_batch_extends_the_chain() {
    let ctx = context();
    with_request_child(default_program().ok(), far_deadline(), || {
        submit(&ctx, vec![next_header()])
    })
    .unwrap();
    assert_eq!(tip_height(&ctx), 1);
}

/// A child that crashes on the batch refuses it, and the enclave does not
/// decode it: the chain stays at its checkpoint.
#[cfg(target_os = "linux")]
#[test]
fn a_crash_refuses_the_batch_before_the_chain_reads_it() {
    let ctx = context();
    let e = with_request_child(Some(faulty_program("panic")), far_deadline(), || {
        submit(&ctx, vec![next_header()])
    })
    .unwrap_err();
    assert_eq!(e.error_code(), 3, "{e}");
    assert!(
        e.to_string()
            .contains("on this header batch - refusing the batch"),
        "{e}"
    );
    assert_eq!(tip_height(&ctx), 0);
}

/// A header of another length is refused before the child gets the batch.
#[test]
fn a_header_of_another_length_is_refused_before_the_child() {
    let ctx = context();
    let mut short = next_header();
    short.pop();
    // A request with no child program refuses any job, so only the shape
    // check can give this error.
    let e = with_request_child(None, far_deadline(), || {
        submit(&ctx, vec![next_header(), short])
    })
    .unwrap_err();
    assert!(
        e.to_string().contains("the header has 79 bytes, not 80"),
        "{e}"
    );
}
