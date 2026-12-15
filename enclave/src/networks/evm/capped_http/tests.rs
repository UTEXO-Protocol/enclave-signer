use alloy::rpc::json_rpc::{ResponsePacket, ResponsePayload};

use super::{decode, decode_result};
use crate::limits::{
    EVM_RPC_RESPONSE_RATE, MAX_BURN_RPC_RESPONSE_BYTES, MAX_EVM_RPC_RESPONSE_BYTES,
};
use crate::memory::peak;

/// A receipt reply of `logs` empty logs: the densest case.
fn receipt_reply(logs: usize) -> Vec<u8> {
    let (address, block, tx) = ("b1".repeat(20), "22".repeat(32), "11".repeat(32));
    let log = format!(
        r#"{{"address":"0x{address}","topics":[],"data":"0x","blockHash":"0x{block}","blockNumber":"0x64","transactionHash":"0x{tx}","transactionIndex":"0x0","logIndex":"0x0","removed":false}}"#
    );
    let logs = vec![log.as_str(); logs].join(",");
    format!(
        r#"{{"jsonrpc":"2.0","id":1,"result":{{"type":"0x2","status":"0x1","cumulativeGasUsed":"0x5208","gasUsed":"0x5208","effectiveGasPrice":"0x1","logsBloom":"0x{bloom}","transactionHash":"0x{tx}","transactionIndex":"0x0","blockHash":"0x{block}","blockNumber":"0x64","from":"0x{address}","to":"0x{address}","contractAddress":null,"logs":[{logs}]}}}}"#,
        bloom = "00".repeat(256),
    )
    .into_bytes()
}

/// The reply at the size limit, with as many logs as fit.
fn reply_at_the_limit() -> Vec<u8> {
    let one = receipt_reply(1).len();
    let per_log = receipt_reply(2).len() - one;
    let reply = receipt_reply(1 + (MAX_EVM_RPC_RESPONSE_BYTES - one) / per_log);
    assert!(reply.len() <= MAX_EVM_RPC_RESPONSE_BYTES);
    assert!(reply.len() + per_log > MAX_EVM_RPC_RESPONSE_BYTES);
    reply
}

/// A response at the cap fits the heap rate that `Limits::check` counts.
#[test]
fn a_receipt_at_the_size_limit_fits_its_heap_rate() {
    let (reply, receipt, peak) = peak::measure(reply_at_the_limit, |reply| {
        let mut body = Vec::new();
        for chunk in reply.chunks(16 * 1024) {
            body.extend_from_slice(chunk);
        }
        let ResponsePacket::Single(response) = decode(200, &body).unwrap() else {
            panic!("one reply");
        };
        drop(body);
        let ResponsePayload::Success(raw) = response.payload else {
            panic!("a result");
        };
        let receipt: alloy::rpc::types::TransactionReceipt =
            serde_json::from_str(raw.get()).unwrap();
        drop(raw);
        crate::networks::evm::events::map_alloy_receipt(receipt).unwrap()
    });
    assert!(receipt.logs.len() > 10_000, "{}", receipt.logs.len());
    let budget = EVM_RPC_RESPONSE_RATE as usize * reply.len();
    println!(
        "EVM RPC receipt: {} bytes, peak heap {peak} bytes, factor {:.2}",
        reply.len(),
        peak as f64 / reply.len() as f64
    );
    assert!(
        peak <= budget,
        "peak heap {peak} bytes is above {EVM_RPC_RESPONSE_RATE} times the {}-byte reply",
        reply.len()
    );
}

/// A block of transaction hashes at the burn cap, the densest reply of a
/// burn, fits the same heap rate.
#[test]
fn a_block_at_the_burn_limit_fits_its_heap_rate() {
    let block = || {
        let h = "22".repeat(32);
        let tx = format!(r#""0x{h}""#);
        let head = format!(
            r#"{{"jsonrpc":"2.0","id":1,"result":{{"hash":"0x{h}","parentHash":"0x{h}","sha3Uncles":"0x{h}","miner":"0x{a}","stateRoot":"0x{h}","transactionsRoot":"0x{h}","receiptsRoot":"0x{h}","logsBloom":"0x{b}","difficulty":"0x0","number":"0x64","gasLimit":"0x1","gasUsed":"0x1","timestamp":"0x1","extraData":"0x","mixHash":"0x{h}","nonce":"0x0000000000000000","baseFeePerGas":"0x1","size":"0x1","uncles":[],"transactions":["#,
            a = "11".repeat(20),
            b = "00".repeat(256),
        );
        let txs = (MAX_BURN_RPC_RESPONSE_BYTES - head.len() - 3) / (tx.len() + 1);
        format!("{head}{}]}}}}", vec![tx; txs].join(",")).into_bytes()
    };
    let (reply, _, peak) = peak::measure(block, |reply| {
        let ResponsePacket::Single(response) = decode(200, reply).unwrap() else {
            panic!("one reply");
        };
        let ResponsePayload::Success(raw) = response.payload else {
            panic!("a result");
        };
        serde_json::from_str::<alloy::rpc::types::Block>(raw.get()).unwrap()
    });
    assert!(reply.len() <= MAX_BURN_RPC_RESPONSE_BYTES);
    println!(
        "EVM RPC block: {} bytes, peak heap {peak} bytes, factor {:.2}",
        reply.len(),
        peak as f64 / reply.len() as f64
    );
    assert!(peak <= EVM_RPC_RESPONSE_RATE as usize * reply.len());
}

#[test]
fn an_http_error_is_refused() {
    assert!(decode(502, b"bad gateway").is_err());
    assert!(decode(200, b"not json").is_err());
}

#[test]
fn each_typed_result_reads_an_alloy_error_payload() {
    let body = br#"{"jsonrpc":"2.0","id":1,"result":{"code":-32602,"message":"invalid params"}}"#;
    let ResponsePacket::Single(response) = decode(200, body).unwrap() else {
        panic!("one reply");
    };
    let ResponsePayload::Success(result) = response.payload else {
        panic!("a result");
    };
    for method in [
        "eth_getTransactionReceipt",
        "eth_getBlockByNumber",
        "eth_chainId",
        "eth_call",
    ] {
        let err = decode_result(method, &result).unwrap_err();
        let payload = err.as_error_resp().expect("Alloy's error payload");
        assert_eq!(payload.code, -32602, "{method}");
        assert_eq!(payload.message, "invalid params", "{method}");
    }
}
