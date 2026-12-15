//! Live-chain check of the FundsIn binding against a real `BridgeFundsIn`
//! log in a canonical block at or below the selected RPC head. The unit tests
//! build their own logs, so a wrong event signature or
//! topic index would pass on both sides.
//!
//! Ignored by default; explicit runs require live RPC configuration. The client is the
//! enclave's: TLS to `127.0.0.1:<port>`, under the CA in the DER file. Forward
//! that port to the RPC first, for example
//! `socat TCP-LISTEN:8443,fork TCP:<rpc host>:443`:
//!
//! ```sh
//! UTEXO_LIVE_EVM_RPC_HOST=<rpc host> UTEXO_LIVE_EVM_RPC_TLS_PORT=8443 \
//! UTEXO_LIVE_EVM_RPC_CA_DER_FILE=ca.der \
//! UTEXO_LIVE_BRIDGE=0x... UTEXO_LIVE_TX=0x... UTEXO_LIVE_OP_ID=0x<64 hex> \
//! UTEXO_LIVE_AMOUNT=1000000 UTEXO_LIVE_COMMISSION=0 \
//!     cargo test -p utexo-bridge-enclave --no-default-features --features mint-signer --test test_evm_event_live -- --ignored
//! ```
// FundsIn deposit verification: the EVM -> RGB direction.
#![cfg(all(feature = "rgb-validation", evm_to_rgb))]

use attestation_verify::EvmFinalityTag;

use utexo_bridge_enclave::networks::evm::events::{verify_funds_in_event, AlloyEvmClient};

#[path = "support/scoped_rpc.rs"]
mod scoped_rpc;
use scoped_rpc::Scoped;

struct Live {
    client: Scoped,
    finality_tag: EvmFinalityTag,
    bridge: [u8; 20],
    tx: [u8; 32],
    op_id: Vec<u8>,
    amount: u64,
    commission: u64,
}

fn bytes(var: &str) -> Vec<u8> {
    let v = std::env::var(var).unwrap_or_else(|_| panic!("{var} is required"));
    hex::decode(v.strip_prefix("0x").unwrap_or(&v)).expect("hex")
}

fn num(var: &str, default: u64) -> u64 {
    match std::env::var(var) {
        Ok(value) => value
            .parse()
            .unwrap_or_else(|_| panic!("{var} must be an unsigned integer")),
        Err(std::env::VarError::NotPresent) => default,
        Err(error) => panic!("invalid {var}: {error}"),
    }
}

/// `operationId` is a `bytes32` on chain. Accept hex with or without `0x` and
/// left-pad it to 32 bytes, so a short value from a receipt still binds.
fn op_id(var: &str) -> Vec<u8> {
    let v = std::env::var(var).unwrap_or_else(|_| panic!("{var} is required"));
    let raw = hex::decode(v.strip_prefix("0x").unwrap_or(&v)).expect("operationId hex");
    assert!(raw.len() <= 32, "operationId must be at most 32 bytes");
    let mut id = vec![0u8; 32 - raw.len()];
    id.extend_from_slice(&raw);
    id
}

/// Explicit live runs fail if their required configuration is missing.
fn live() -> Live {
    let tls = utexo_bridge_enclave::config::EvmRpcTls {
        host: std::env::var("UTEXO_LIVE_EVM_RPC_HOST")
            .expect("UTEXO_LIVE_EVM_RPC_HOST is required"),
        ca_der: std::fs::read(
            std::env::var("UTEXO_LIVE_EVM_RPC_CA_DER_FILE")
                .expect("UTEXO_LIVE_EVM_RPC_CA_DER_FILE is required"),
        )
        .expect("read the CA"),
        tls_port: num("UTEXO_LIVE_EVM_RPC_TLS_PORT", 443)
            .try_into()
            .expect("TLS port must fit u16"),
        path: "/".into(),
    };
    Live {
        client: Scoped(Box::new(
            AlloyEvmClient::with_pinned_tls(&tls).expect("build RPC client"),
        )),
        finality_tag: match std::env::var("EVM_FINALITY_TAG") {
            Ok(value) => value.parse().expect("EVM_FINALITY_TAG"),
            Err(std::env::VarError::NotPresent) => EvmFinalityTag::Safe,
            Err(error) => panic!("invalid EVM_FINALITY_TAG: {error}"),
        },
        bridge: bytes("UTEXO_LIVE_BRIDGE")
            .try_into()
            .expect("20-byte bridge"),
        tx: bytes("UTEXO_LIVE_TX").try_into().expect("32-byte tx hash"),
        op_id: op_id("UTEXO_LIVE_OP_ID"),
        amount: num("UTEXO_LIVE_AMOUNT", 0),
        commission: num("UTEXO_LIVE_COMMISSION", 0),
    }
}

/// The real operationId decoded from the chain's own log data must bind.
#[test]
#[ignore = "requires an explicitly configured live EVM RPC and deposit"]
fn live_deposit_binds_operation_id() {
    let l = live();
    verify_funds_in_event(
        &l.client,
        &l.bridge,
        l.finality_tag,
        &l.tx,
        &l.op_id,
        l.amount,
        l.commission,
    )
    .expect("the real deposit must verify");
}

/// A different id must fail. This proves that the comparison runs, not only
/// the decode.
#[test]
#[ignore = "requires an explicitly configured live EVM RPC and deposit"]
fn live_deposit_rejects_wrong_operation_id() {
    let l = live();
    // Flip the last byte so the id is a valid 32-byte value that differs.
    let mut wrong = l.op_id.clone();
    wrong[31] ^= 1;
    let e = verify_funds_in_event(
        &l.client,
        &l.bridge,
        l.finality_tag,
        &l.tx,
        &wrong,
        l.amount,
        l.commission,
    )
    .unwrap_err()
    .to_string();
    assert!(e.contains("no BridgeFundsIn log"), "got: {e}");
}

/// The amount comes from a different word offset in the same log. A wrong
/// offset still binds the id but fails this test.
#[test]
#[ignore = "requires an explicitly configured live EVM RPC and deposit"]
fn live_deposit_rejects_wrong_amount() {
    let l = live();
    let e = verify_funds_in_event(
        &l.client,
        &l.bridge,
        l.finality_tag,
        &l.tx,
        &l.op_id,
        l.amount.wrapping_add(1),
        l.commission,
    )
    .unwrap_err()
    .to_string();
    assert!(e.contains("amount mismatch"), "got: {e}");
}
