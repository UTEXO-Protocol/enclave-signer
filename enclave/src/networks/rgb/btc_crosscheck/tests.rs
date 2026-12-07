use super::*;
use bitcoin::bip32::{ChildNumber, DerivationPath};
use bitcoin::hashes::Hash;
use bitcoin::psbt::Psbt;
use bitcoin::secp256k1::{Keypair, Secp256k1, SecretKey};
use bitcoin::{
    Amount, Network, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness,
    XOnlyPublicKey,
};

use crate::keys::AccountType;
use crate::networks::rgb::psbt_validation::MAX_FEE_CAP_CROSSOVER_VB;

pub(crate) fn km() -> KeyManager {
    KeyManager::from_seed([0x42u8; 64], Network::Testnet).unwrap()
}

fn foreign_xonly(b: u8) -> XOnlyPublicKey {
    let secp = Secp256k1::new();
    let sk = SecretKey::from_slice(&[b; 32]).unwrap();
    XOnlyPublicKey::from_keypair(&Keypair::from_secret_key(&secp, &sk)).0
}

/// Our BIP-86 key-path address at m/86'/1'/0'/0/0, with the key and origin
/// that make an input controlled.
pub(crate) struct OurAddress {
    pub(crate) spk: ScriptBuf,
    xonly: XOnlyPublicKey,
    path: DerivationPath,
}

pub(crate) fn our_address(keys: &KeyManager) -> OurAddress {
    let secp = Secp256k1::new();
    let child = [
        ChildNumber::Normal { index: 0 },
        ChildNumber::Normal { index: 0 },
    ];
    let sk = keys.derive_btc_child(AccountType::Vanilla, &child).unwrap();
    let xonly = XOnlyPublicKey::from_keypair(&Keypair::from_secret_key(&secp, &sk)).0;
    OurAddress {
        spk: ScriptBuf::new_p2tr(&secp, xonly, None),
        xonly,
        path: DerivationPath::from(vec![
            ChildNumber::from_hardened_idx(86).unwrap(),
            ChildNumber::from_hardened_idx(1).unwrap(),
            ChildNumber::from_hardened_idx(0).unwrap(),
            child[0],
            child[1],
        ]),
    }
}

/// A taproot address with a foreign key.
fn foreign_address() -> ScriptBuf {
    ScriptBuf::new_p2tr(&Secp256k1::new(), foreign_xonly(0xB1), None)
}

/// Plain-BTC PSBT that spends `inputs` (sats each) from our address and pays
/// `outputs`. An output back to that address names its key path, as the
/// wallet's own outputs do, so the enclave proves it its own.
pub(crate) fn psbt_from_our_address(
    keys: &KeyManager,
    inputs: &[u64],
    outputs: &[(ScriptBuf, u64)],
) -> Vec<u8> {
    psbt_inner(keys, inputs, outputs, true)
}

/// Like [`psbt_from_our_address`], but without witness_utxo.
fn psbt_without_witness_utxo(
    keys: &KeyManager,
    inputs: &[u64],
    outputs: &[(ScriptBuf, u64)],
) -> Vec<u8> {
    psbt_inner(keys, inputs, outputs, false)
}

fn psbt_inner(
    keys: &KeyManager,
    inputs: &[u64],
    outputs: &[(ScriptBuf, u64)],
    set_witness_utxo: bool,
) -> Vec<u8> {
    let ours = our_address(keys);
    let unsigned_tx = Transaction {
        version: bitcoin::transaction::Version(2),
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: (0..inputs.len().max(1))
            .map(|i| TxIn {
                previous_output: OutPoint {
                    txid: Txid::from_raw_hash(bitcoin::hashes::sha256d::Hash::from_byte_array(
                        [i as u8; 32],
                    )),
                    vout: 0,
                },
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            })
            .collect(),
        output: outputs
            .iter()
            .map(|(spk, sat)| TxOut {
                value: Amount::from_sat(*sat),
                script_pubkey: spk.clone(),
            })
            .collect(),
    };
    let mut p = Psbt::from_unsigned_tx(unsigned_tx).expect("from_unsigned_tx");
    for (i, sat) in inputs.iter().enumerate() {
        if set_witness_utxo {
            p.inputs[i].witness_utxo = Some(TxOut {
                value: Amount::from_sat(*sat),
                script_pubkey: ours.spk.clone(),
            });
        }
        p.inputs[i].tap_internal_key = Some(ours.xonly);
        p.inputs[i].tap_key_origins.insert(
            ours.xonly,
            (vec![], (*keys.master_fingerprint(), ours.path.clone())),
        );
    }
    for (i, (spk, _)) in outputs.iter().enumerate() {
        if *spk == ours.spk {
            p.outputs[i].tap_internal_key = Some(ours.xonly);
            p.outputs[i].tap_key_origins.insert(
                ours.xonly,
                (vec![], (*keys.master_fingerprint(), ours.path.clone())),
            );
        }
    }
    p.serialize()
}

/// A `create_utxos` PSBT: one vanilla input of `input_sat`, five 1000-sat
/// allocations on the Colored account and `change_sat` of vanilla change. Every
/// output names its key path, as rgb-lib writes it.
fn create_utxos_psbt(keys: &KeyManager, input_sat: u64, change_sat: u64) -> Vec<u8> {
    use crate::networks::rgb::btc_ownership::tests::claim_output;

    let ours = our_address(keys);
    let mut outputs: Vec<_> = (0..5).map(|_| (foreign_address(), 1_000)).collect();
    outputs.push((ours.spk.clone(), change_sat));
    let mut psbt = Psbt::deserialize(&psbt_from_our_address(keys, &[input_sat], &outputs)).unwrap();
    for index in 0..5u32 {
        let child = [
            ChildNumber::Normal { index: 0 },
            ChildNumber::Normal { index },
        ];
        claim_output(
            &mut psbt,
            index as usize,
            keys,
            AccountType::Colored,
            &child,
        );
    }
    psbt.serialize()
}

fn cfg_with_cap(cap: u64) -> BridgeConfig {
    BridgeConfig {
        btc_max_total_sats: cap,
        ..Default::default()
    }
}

// --- witness_utxo required (to bound the value spent) ---

#[test]
fn rejects_missing_witness_utxo() {
    let keys = km();
    let ours = our_address(&keys);
    let req = SignBtcRequest {
        psbt_bytes: psbt_without_witness_utxo(&keys, &[50_000], &[(ours.spk, 40_000)]),
    };
    let err = validate_btc_request(&req, &cfg_with_cap(100_000), &keys).unwrap_err();
    assert!(
        err.to_string().contains("missing witness_utxo"),
        "got: {err}"
    );
}

// --- Output self-ownership and value-spent cap ---

#[test]
fn accepts_self_paying_output_under_cap() {
    let keys = km();
    let ours = our_address(&keys);
    let req = SignBtcRequest {
        psbt_bytes: psbt_from_our_address(&keys, &[60_000], &[(ours.spk, 50_000)]),
    };
    assert!(validate_btc_request(&req, &cfg_with_cap(100_000), &keys).is_ok());
}

#[test]
fn accepts_input_value_at_exact_cap() {
    let keys = km();
    let ours = our_address(&keys);
    let req = SignBtcRequest {
        // input value 100_000 == cap; output pays back to us.
        psbt_bytes: psbt_from_our_address(&keys, &[100_000], &[(ours.spk, 99_000)]),
    };
    assert!(validate_btc_request(&req, &cfg_with_cap(100_000), &keys).is_ok());
}

#[test]
fn rejects_output_the_enclave_does_not_control() {
    let keys = km();
    let req = SignBtcRequest {
        psbt_bytes: psbt_from_our_address(&keys, &[50_000], &[(foreign_address(), 10_000)]),
    };
    let err = validate_btc_request(&req, &cfg_with_cap(100_000), &keys).unwrap_err();
    assert!(
        err.to_string().contains("cannot prove its own"),
        "got: {err}"
    );
}

#[test]
fn rejects_one_foreign_output_among_self_paying_ones() {
    let keys = km();
    let ours = our_address(&keys);
    let req = SignBtcRequest {
        psbt_bytes: psbt_from_our_address(
            &keys,
            &[50_000],
            &[(ours.spk, 10_000), (foreign_address(), 10_000)],
        ),
    };
    let err = validate_btc_request(&req, &cfg_with_cap(100_000), &keys).unwrap_err();
    assert!(
        err.to_string().contains("10000 sats"),
        "only the foreign output counts against the budget; got: {err}"
    );
}

#[test]
fn rejects_empty_output_set() {
    let keys = km();
    let req = SignBtcRequest {
        psbt_bytes: psbt_from_our_address(&keys, &[50_000], &[]),
    };
    let err = validate_btc_request(&req, &cfg_with_cap(100_000), &keys).unwrap_err();
    assert!(err.to_string().contains("no outputs"), "got: {err}");
}

#[test]
fn rejects_input_value_over_cap() {
    let keys = km();
    let ours = our_address(&keys);
    let req = SignBtcRequest {
        // input value 100_001 > cap. The fee is normal, so the cap fails,
        // not the fee policy.
        psbt_bytes: psbt_from_our_address(&keys, &[100_001], &[(ours.spk, 95_000)]),
    };
    let err = validate_btc_request(&req, &cfg_with_cap(100_000), &keys).unwrap_err();
    assert!(err.to_string().contains("exceeds pinned cap"), "got: {err}");
}

#[test]
fn rejects_summed_input_value_over_cap() {
    let keys = km();
    let ours = our_address(&keys);
    let req = SignBtcRequest {
        // two inputs: 70_000 + 50_000 = 120_000 > cap.
        psbt_bytes: psbt_from_our_address(&keys, &[70_000, 50_000], &[(ours.spk, 100_000)]),
    };
    let err = validate_btc_request(&req, &cfg_with_cap(100_000), &keys).unwrap_err();
    assert!(err.to_string().contains("exceeds pinned cap"), "got: {err}");
}

/// Five 1000-sat allocations on the Colored account, funded from a vanilla
/// input, are the enclave's own, as the vanilla change is.
#[test]
fn create_utxo_allocations_on_the_colored_account_are_signed() {
    let keys = km();
    let req = SignBtcRequest {
        psbt_bytes: create_utxos_psbt(&keys, 50_000, 40_000),
    };
    assert!(validate_btc_request(&req, &cfg_with_cap(100_000), &keys).is_ok());
}

/// No sat leaves the wallet, however small: one allocation without the
/// metadata that names its key path refuses the batch.
#[test]
fn refuses_an_allocation_the_enclave_cannot_derive() {
    let keys = km();
    let mut psbt = Psbt::deserialize(&create_utxos_psbt(&keys, 50_000, 40_000)).unwrap();
    psbt.outputs[2] = Default::default();
    let req = SignBtcRequest {
        psbt_bytes: psbt.serialize(),
    };
    let err = validate_btc_request(&req, &cfg_with_cap(100_000), &keys).unwrap_err();
    assert!(err.to_string().contains("pays 1000 sats"), "got: {err}");
}

// --- pinned fee policy on the plain-BTC path ---

/// **The attack.** A compromised host spends a custody UTXO back to custody.
/// All outputs are self-owned and the value cap passes, but approx 98% of the
/// input goes to miners. Repeated per UTXO, this drains the mint wallet.
#[test]
fn rejects_a_fee_that_burns_most_of_the_input() {
    let keys = km();
    let ours = our_address(&keys);
    let req = SignBtcRequest {
        // 60_676 sat in, 1_000 sat out, 59_676 sat fee.
        psbt_bytes: psbt_from_our_address(&keys, &[60_676], &[(ours.spk, 1_000)]),
    };
    let err = validate_btc_request(&req, &cfg_with_cap(100_000), &keys).unwrap_err();
    assert!(
        err.to_string().contains("plain-BTC PSBT fee rate too high"),
        "got: {err}"
    );
}

/// The fee floor needs the signed size, so every input must be classifiable.
/// A second P2TR input with no key-path metadata is not ours. Ownership does
/// not need it, because the output pays back to input 0's script. The request
/// still fails with a size error.
#[test]
fn rejects_an_input_whose_signed_size_cannot_be_estimated() {
    let keys = km();
    let ours = our_address(&keys);
    // Input 0 alone proves the 90_000-sat output (an input exempts outputs up
    // to its value). 20_000 sat over approx 125 unsigned vB is under the rate
    // cap, so only the size estimate can fail.
    let mut psbt = Psbt::deserialize(&psbt_from_our_address(
        &keys,
        &[100_000, 10_000],
        &[(ours.spk.clone(), 90_000)],
    ))
    .unwrap();
    let input = &mut psbt.inputs[1];
    input.witness_utxo.as_mut().unwrap().script_pubkey = foreign_address();
    input.tap_internal_key = None;
    input.tap_key_origins.clear();
    let req = SignBtcRequest {
        psbt_bytes: psbt.serialize(),
    };
    let err = validate_btc_request(&req, &cfg_with_cap(1_000_000), &keys).unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains("cannot estimate signed PSBT size"),
        "got: {msg}"
    );
    assert!(msg.contains("input 1"), "got: {msg}");
}

/// Above the crossover size, the absolute cap refuses a rate that the rate
/// cap accepts. The error must name the crossover, not a rate problem.
#[test]
fn absolute_cap_error_names_the_size_crossover() {
    let keys = km();
    let ours = our_address(&keys);
    // One input and 12 outputs: approx 584 unsigned vB x 180 sat/vB = 105_120.
    let outputs: Vec<_> = (0..12).map(|_| (ours.spk.clone(), 1_000)).collect();
    let fee = 105_120;
    let req = SignBtcRequest {
        psbt_bytes: psbt_from_our_address(&keys, &[12_000 + fee], &outputs),
    };
    let err = validate_btc_request(&req, &cfg_with_cap(10_000_000), &keys).unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("fee too high"), "got: {msg}");
    assert!(
        msg.contains(&format!("above {} vB", MAX_FEE_CAP_CROSSOVER_VB)),
        "got: {msg}"
    );
}

#[test]
fn rejects_a_fee_below_the_signed_size_floor() {
    let keys = km();
    let ours = our_address(&keys);
    let req = SignBtcRequest {
        // 50 sat cannot pay for approx 111 signed vB at `MIN_FEE_RATE_SAT_VB`.
        psbt_bytes: psbt_from_our_address(&keys, &[10_000], &[(ours.spk, 9_950)]),
    };
    let err = validate_btc_request(&req, &cfg_with_cap(100_000), &keys).unwrap_err();
    assert!(err.to_string().contains("fee rate too low"), "got: {err}");
}

/// A normal `create_utxos` batch signs: one input, five allocations and
/// change, approx 50 sat/vB.
#[test]
fn accepts_a_create_utxos_batch_at_a_normal_fee_rate() {
    let keys = km();
    // Approx 310 unsigned vB x 50 sat/vB = 15_500 sat fee.
    let req = SignBtcRequest {
        psbt_bytes: create_utxos_psbt(&keys, 100_000, 100_000 - 5_000 - 15_500),
    };
    validate_btc_request(&req, &cfg_with_cap(100_000), &keys).expect("create_utxos fee");
}

/// The fee policy needs no config. With the value cap unset, the dev fallback
/// must not accept an excessive fee in any build profile.
#[test]
fn fee_policy_holds_without_a_pinned_value_cap() {
    let keys = km();
    let ours = our_address(&keys);
    let req = SignBtcRequest {
        psbt_bytes: psbt_from_our_address(&keys, &[60_676], &[(ours.spk, 1_000)]),
    };
    let err = validate_btc_request(&req, &BridgeConfig::default(), &keys).unwrap_err();
    assert!(err.to_string().contains("fee rate too high"), "got: {err}");
}

/// An output on our key at a path the wallet never scans is not
/// self-owned. The host can compute such a key from the account xpub.
#[test]
fn refuses_an_output_on_a_hidden_child_path() {
    let keys = km();
    let secp = Secp256k1::new();
    let hidden = [
        ChildNumber::Normal { index: 0x1d2c3b4a },
        ChildNumber::Normal { index: 0x5e6f7081 },
    ];
    let sk = keys
        .derive_btc_child(AccountType::Vanilla, &hidden)
        .unwrap();
    let k_h = XOnlyPublicKey::from_keypair(&Keypair::from_secret_key(&secp, &sk)).0;
    let hidden_spk = ScriptBuf::new_p2tr(&secp, k_h, None);
    let mut path = vec![
        ChildNumber::from_hardened_idx(86).unwrap(),
        ChildNumber::from_hardened_idx(1).unwrap(),
        ChildNumber::from_hardened_idx(0).unwrap(),
    ];
    path.extend_from_slice(&hidden);

    let cfg = BridgeConfig {
        btc_max_total_sats: 1_000_000,
        ..Default::default()
    };
    let bytes = psbt_from_our_address(&keys, &[100_000], &[(hidden_spk, 99_000)]);
    let mut psbt = Psbt::deserialize(&bytes).unwrap();
    psbt.outputs[0].tap_internal_key = Some(k_h);
    psbt.outputs[0].tap_key_origins.insert(
        k_h,
        (
            vec![],
            (*keys.master_fingerprint(), DerivationPath::from(path)),
        ),
    );
    let req = SignBtcRequest {
        psbt_bytes: psbt.serialize(),
    };
    assert!(validate_btc_request(&req, &cfg, &keys).is_err());
}
