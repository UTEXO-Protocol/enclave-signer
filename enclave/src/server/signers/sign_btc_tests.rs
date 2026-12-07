use bitcoin::Network;

use super::*;
use crate::config::BridgeConfig;
use crate::networks::rgb::btc_crosscheck::tests as fx;
use crate::state::{EnclaveState, MAX_BTC_SIGNS_PER_HOUR};

/// The seed of `fx::km()`, so the PSBTs spend the enclave's own outputs.
const SEED: [u8; 64] = [0x42; 64];

/// A mint signer with the fixture keys and a cap that admits the PSBTs.
fn context() -> ServerContext {
    let state = EnclaveState::new(Network::Testnet);
    state.initialize_from_seed(SEED).unwrap();
    let config = BridgeConfig {
        btc_max_total_sats: 100_000,
        ..BridgeConfig::default()
    };
    ServerContext::new(state, config, crate::test_support::regtest_header_chain())
}

/// A create_utxo-like PSBT: one vanilla input back to the same address.
fn request() -> SignBtcRequest {
    let keys = fx::km();
    let ours = fx::our_address(&keys);
    SignBtcRequest {
        psbt_bytes: fx::psbt_from_our_address(&keys, &[60_000], &[(ours.spk, 59_000)]),
    }
}

#[test]
fn refuses_the_next_plain_btc_signature_once_the_hour_is_full() {
    let ctx = context();
    for _ in 0..MAX_BTC_SIGNS_PER_HOUR {
        handle_sign_btc(&ctx, request()).unwrap();
    }
    let err = handle_sign_btc(&ctx, request()).unwrap_err();
    assert!(
        err.to_string().contains("plain-BTC signing rate limit"),
        "{err}"
    );
}

/// A request its checks refuse signs nothing, so it uses no slot.
#[test]
fn a_refused_request_does_not_count_against_the_rate_limit() {
    let ctx = context();
    let keys = fx::km();
    let ours = fx::our_address(&keys);
    let over_cap = SignBtcRequest {
        psbt_bytes: fx::psbt_from_our_address(&keys, &[200_000], &[(ours.spk, 199_000)]),
    };
    for _ in 0..MAX_BTC_SIGNS_PER_HOUR + 1 {
        let err = handle_sign_btc(&ctx, over_cap.clone()).unwrap_err();
        assert!(!err.to_string().contains("rate limit"), "{err}");
    }
    for _ in 0..MAX_BTC_SIGNS_PER_HOUR {
        handle_sign_btc(&ctx, request()).unwrap();
    }
}

/// A PSBT with no input of the enclave's: a foreign P2WPKH input and one 0-sat
/// OP_RETURN output. Its checks pass, and it signs nothing.
fn unsignable_request() -> SignBtcRequest {
    use bitcoin::hashes::Hash;
    use bitcoin::{
        Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, WPubkeyHash, Witness,
    };
    let tx = Transaction {
        version: bitcoin::transaction::Version(2),
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint {
                txid: Txid::from_byte_array([9; 32]),
                vout: 0,
            },
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::ZERO,
            script_pubkey: ScriptBuf::new_op_return([1; 4]),
        }],
    };
    let mut psbt = bitcoin::psbt::Psbt::from_unsigned_tx(tx).unwrap();
    psbt.inputs[0].witness_utxo = Some(TxOut {
        value: Amount::from_sat(5_000),
        script_pubkey: ScriptBuf::new_p2wpkh(&WPubkeyHash::from_byte_array([7; 20])),
    });
    SignBtcRequest {
        psbt_bytes: psbt.serialize(),
    }
}

/// A caller with no enclave key cannot use up the hour.
#[test]
fn a_request_that_signs_nothing_does_not_count_against_the_rate_limit() {
    let ctx = context();
    for _ in 0..MAX_BTC_SIGNS_PER_HOUR {
        let err = handle_sign_btc(&ctx, unsignable_request()).unwrap_err();
        assert!(err.to_string().contains("signed 0 inputs"), "{err}");
    }
    for _ in 0..MAX_BTC_SIGNS_PER_HOUR {
        handle_sign_btc(&ctx, request()).unwrap();
    }
}
