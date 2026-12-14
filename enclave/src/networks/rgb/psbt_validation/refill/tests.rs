use bitcoin::bip32::ChildNumber;
use bitcoin::blockdata::opcodes::all::OP_RETURN;
use bitcoin::blockdata::script::Builder;
use bitcoin::hashes::Hash;
use bitcoin::{Amount, OutPoint, ScriptBuf};
use rgbstd::contract::AllocatedState;
use rgbstd::{
    GlobalValues, GraphSeal, MetaValue, OpId, Opout, RevealedData, RevealedValue, Transition,
};

use rgb_lib::no_wallet::RgbOutputInfo;
use rgb_lib::Assignment;

use super::super::MAX_FEE_SATS;
use super::*;
use crate::networks::rgb::bfa_schema;
use crate::networks::rgb::btc_ownership::tests as fx;
use crate::test_support::bfa_consignment::{self as gen, History, Issue, Utxo};

/// Sats on each new right's output.
const RIGHT_SATS: u64 = 1_000;
/// Fee the right's input pays on top of the rights.
const FEE: u64 = 1_000;
/// Value of each fee input, paid back as change.
const FEE_INPUT_SATS: u64 = 10_000;

fn normal(i: u32) -> ChildNumber {
    ChildNumber::from_normal_idx(i).unwrap()
}

fn hardened(i: u32) -> ChildNumber {
    ChildNumber::from_hardened_idx(i).unwrap()
}

fn op_return() -> ScriptBuf {
    Builder::new().push_opcode(OP_RETURN).into_script()
}

/// A refill PSBT. Input 0 is our Colored right UTXO, then `fee_inputs` more
/// Colored inputs. Vout 0 is the OP_RETURN, vouts 1..=k the rights at
/// `[0, i]`, then one change output for the fee inputs.
fn refill_with(keys: &KeyManager, k: u32, fee_inputs: u32) -> Psbt {
    let rights = (1..=k).map(|_| (ScriptBuf::new(), RIGHT_SATS));
    let change =
        (fee_inputs > 0).then(|| (ScriptBuf::new(), FEE_INPUT_SATS * u64::from(fee_inputs)));
    let outputs: Vec<_> = std::iter::once((op_return(), 0))
        .chain(rights)
        .chain(change)
        .collect();
    let mut psbt = fx::psbt_with_n(1 + fee_inputs as usize, &outputs);
    let right_value = RIGHT_SATS * u64::from(k) + FEE;
    fx::anchor_input(&mut psbt, 0, keys, AccountType::Colored, 0, 0, right_value);
    for i in 1..=fee_inputs {
        fx::anchor_input(
            &mut psbt,
            i as usize,
            keys,
            AccountType::Colored,
            0,
            100 + i,
            FEE_INPUT_SATS,
        );
    }
    for i in 1..=k {
        fx::claim_output(
            &mut psbt,
            i as usize,
            keys,
            AccountType::Colored,
            &[normal(0), normal(i)],
        );
    }
    if fee_inputs > 0 {
        let change = k as usize + 1;
        fx::claim_output(
            &mut psbt,
            change,
            keys,
            AccountType::Colored,
            &[normal(0), normal(99)],
        );
    }
    psbt
}

fn refill(keys: &KeyManager, k: u32) -> Psbt {
    refill_with(keys, k, 0)
}

fn error_text<T: std::fmt::Debug>(result: Result<T>) -> String {
    result.expect_err("the refill must be refused").to_string()
}

// ===== the gate: RR0, RR10, RR12, RR13 =====

#[test]
fn the_gate_accepts_a_refill_of_our_own_coins() {
    let keys = fx::km();
    refill_gate(&refill(&keys, 2), &keys).unwrap();
    refill_gate(&refill_with(&keys, 3, 1), &keys).unwrap();
}

#[test]
fn the_gate_refuses_two_fee_inputs() {
    let keys = fx::km();
    let err = error_text(refill_gate(&refill_with(&keys, 2, 2), &keys));
    assert!(err.contains("spends 3 inputs"), "{err}");
}

#[test]
fn the_gate_refuses_a_foreign_input() {
    let keys = fx::km();
    let mut psbt = refill_with(&keys, 2, 1);
    let input = &mut psbt.inputs[1];
    input.witness_utxo.as_mut().unwrap().script_pubkey = fx::foreign_address(0xB1);
    input.tap_internal_key = None;
    input.tap_key_origins.clear();
    let err = error_text(refill_gate(&psbt, &keys));
    assert!(
        err.contains("input 1 is not a Colored key-path input"),
        "{err}"
    );
}

/// A Vanilla input is ours, but this path never signs it.
#[test]
fn the_gate_refuses_a_vanilla_input() {
    let keys = fx::km();
    let mut psbt = refill_with(&keys, 2, 1);
    fx::anchor_input(
        &mut psbt,
        1,
        &keys,
        AccountType::Vanilla,
        0,
        0,
        FEE_INPUT_SATS,
    );
    let err = error_text(refill_gate(&psbt, &keys));
    assert!(
        err.contains("input 1 is not a Colored key-path input"),
        "{err}"
    );
}

#[test]
fn the_gate_refuses_change_to_a_foreign_output() {
    let keys = fx::km();
    let mut psbt = refill_with(&keys, 2, 1);
    psbt.unsigned_tx.output[3].script_pubkey = fx::foreign_address(0xB2);
    psbt.outputs[3] = Default::default();
    let err = error_text(refill_gate(&psbt, &keys));
    assert!(err.contains(&format!("pays {FEE_INPUT_SATS} sat")), "{err}");
}

/// Change on an input's script is not the enclave's own without its key-path metadata.
#[test]
fn the_gate_refuses_change_back_to_an_input_script_without_its_key_path() {
    let keys = fx::km();
    let mut psbt = refill_with(&keys, 2, 1);
    let fee_input_script = psbt.inputs[1]
        .witness_utxo
        .as_ref()
        .unwrap()
        .script_pubkey
        .clone();
    psbt.unsigned_tx.output[3].script_pubkey = fee_input_script;
    psbt.outputs[3] = Default::default();
    let err = error_text(refill_gate(&psbt, &keys));
    assert!(err.contains(&format!("pays {FEE_INPUT_SATS} sat")), "{err}");
}

#[test]
fn the_gate_refuses_an_op_return_with_value() {
    let keys = fx::km();
    let mut psbt = refill(&keys, 2);
    psbt.unsigned_tx.output[0].value = Amount::from_sat(1);
    let err = error_text(refill_gate(&psbt, &keys));
    assert!(err.contains("pays 1 sat"), "{err}");
}

#[test]
fn the_gate_refuses_a_fee_over_the_cap() {
    let keys = fx::km();
    let mut psbt = refill(&keys, 2);
    let right = psbt.inputs[0].witness_utxo.as_mut().unwrap();
    right.value = Amount::from_sat(2 * RIGHT_SATS + MAX_FEE_SATS + 1);
    let err = error_text(refill_gate(&psbt, &keys));
    assert!(err.contains("rights-refill PSBT fee too high"), "{err}");
}

// ===== RR9: each right on our Colored keychain at [0, i] =====

#[test]
fn rights_at_colored_zero_i_are_ours() {
    let keys = fx::km();
    assert_refill_rights_owned(&refill(&keys, 3), &[1, 2, 3], &keys).unwrap();
}

/// Moves the right on vout 1 to `child` below `account`.
fn right_moved_to(account: AccountType, child: &[ChildNumber]) -> String {
    let keys = fx::km();
    let mut psbt = refill(&keys, 2);
    psbt.outputs[1] = Default::default();
    fx::claim_output(&mut psbt, 1, &keys, account, child);
    error_text(assert_refill_rights_owned(&psbt, &[1, 2], &keys))
}

#[test]
fn refuses_a_right_on_a_foreign_output() {
    let keys = fx::km();
    let mut psbt = refill(&keys, 2);
    psbt.unsigned_tx.output[1].script_pubkey = fx::foreign_address(0xB3);
    psbt.outputs[1] = Default::default();
    let err = error_text(assert_refill_rights_owned(&psbt, &[1, 2], &keys));
    assert!(err.contains("vout 1"), "{err}");
}

/// rgb-lib would not see it, and `SignBtc` could spend it.
#[test]
fn refuses_a_right_on_a_vanilla_output() {
    let err = right_moved_to(AccountType::Vanilla, &[normal(0), normal(1)]);
    assert!(err.contains("not a Colored key-path output"), "{err}");
}

#[test]
fn refuses_a_right_at_a_hardened_child_path() {
    let err = right_moved_to(AccountType::Colored, &[normal(0), hardened(1)]);
    assert!(err.contains("child path [0, i]"), "{err}");
}

#[test]
fn refuses_a_right_at_a_three_step_child_path() {
    let err = right_moved_to(AccountType::Colored, &[normal(0), normal(1), normal(0)]);
    assert!(err.contains("child path [0, i]"), "{err}");
}

#[test]
fn refuses_a_right_off_the_colored_keychain() {
    let err = right_moved_to(AccountType::Colored, &[normal(1), normal(1)]);
    assert!(err.contains("child path [0, i]"), "{err}");
}

#[test]
fn refuses_a_right_past_the_last_output() {
    let keys = fx::km();
    let err = error_text(assert_refill_rights_owned(&refill(&keys, 2), &[9], &keys));
    assert!(err.contains("vout 9"), "{err}");
}

// ===== RR6-RR8 on the committed transition =====

/// rgb-lib's refusal of a transition whose structure the BFA schema does not
/// allow. RR7 is this check: the enclave has no check of its own for it.
const NOT_BFA: &str = "doesn't follow the BridgedFungibleAsset schema";

/// `transition` as the core reads it: committed in a PSBT whose outputs cover
/// the vouts its seals name, then read back through rgb-lib's inspection.
/// rgb-lib refuses a transition that does not follow the BFA schema, so this
/// returns the refusal instead of unwrapping.
fn committed(history: &mut History, transition: Transition) -> Result<Committed> {
    let outputs: Vec<_> = (0..OUTPUTS).map(|_| gen::dust(1)).collect();
    let sent = history.commit_psbt(vec![transition], vec![gen::outpoint(0xF0, 0)], outputs);
    let psbt = bitcoin::psbt::Psbt::from_unsigned_tx(sent.tx.clone()).unwrap();
    crate::networks::rgb::psbt_commit::committed_transition(
        &psbt,
        &sent.fascia_bytes(),
        "fascia",
        crate::networks::rgb::psbt_commit::Pin::for_test(history.contract_id),
        &|_, _| false,
        &crate::networks::rgb::psbt_commit::in_process,
    )
}

/// Outputs of the PSBTs these tests commit: the opret host on vout 0 and
/// enough outputs for the vouts the fixture seals name.
const OUTPUTS: usize = 4;

/// An asset with one genesis right per tag, and those rights.
fn issued(tags: &[u8]) -> (History, Vec<Utxo>) {
    let outpoints: Vec<OutPoint> = tags.iter().map(|&t| gen::outpoint(t, 0)).collect();
    let history = History::issue(Issue::new(42161, [0xB1; 20], outpoints.clone()));
    let rights = (0u16..)
        .zip(outpoints)
        .map(|(no, outpoint)| history.genesis_right(no, outpoint))
        .collect();
    (history, rights)
}

/// A rights send of one genesis right to `vouts`, and the asset it is of.
fn rights_send(vouts: &[u32]) -> (History, Transition) {
    let (mut history, rights) = issued(&[0xA0]);
    let send = history.rights_transition(rights[0], vouts);
    (history, send)
}

fn refusal_of(mut history: History, transition: Transition) -> String {
    error_text(committed(&mut history, transition).and_then(|c| refill_rights(&c)))
}

/// A right that rgb-lib reports as revealed on `txid`.
fn on_witness(vout: u32, txid: bitcoin::Txid) -> RgbOutputInfo {
    RgbOutputInfo {
        txid: Some(txid.to_string()),
        vout: Some(vout),
        blinding: Some(0),
        assignment: Assignment::MintRight,
        is_concealed: false,
        recipient_id: None,
        is_ours: None,
        is_terminal: None,
    }
}

#[test]
fn reads_one_right_sent_to_two_and_to_three() {
    for k in [2u32, 3] {
        let vouts: Vec<u32> = (1..=k).collect();
        let (mut history, send) = rights_send(&vouts);
        let committed = committed(&mut history, send).unwrap();
        assert_eq!(refill_rights(&committed).unwrap(), vouts);
    }
}

#[test]
fn refuses_zero_one_and_256_rights() {
    let txid = bitcoin::Txid::all_zeros();
    for k in [0u32, 1, 256] {
        let seals: Vec<RgbOutputInfo> = (1..=k).map(|v| on_witness(v, txid)).collect();
        let err = error_text(assert_refill_rights(&seals, txid));
        assert!(err.contains(&format!("makes {k} right(s)")), "{err}");
    }
}

#[test]
fn refuses_a_right_on_a_blinded_seal() {
    let txid = bitcoin::Txid::all_zeros();
    let host = RgbOutputInfo {
        txid: None,
        vout: None,
        blinding: None,
        is_concealed: true,
        recipient_id: Some("utxob:host".into()),
        ..on_witness(1, txid)
    };
    let err = error_text(assert_refill_rights(&[on_witness(1, txid), host], txid));
    assert!(err.contains("blinded seal utxob:host"), "{err}");
}

/// A right on an outpoint this PSBT spends is destroyed at broadcast.
#[test]
fn refuses_a_right_on_another_transaction() {
    let txid = bitcoin::Txid::all_zeros();
    let elsewhere = on_witness(0, bitcoin::Txid::from_byte_array([0x77; 32]));
    let err = error_text(assert_refill_rights(
        &[on_witness(1, txid), elsewhere],
        txid,
    ));
    assert!(err.contains("must be on an output of"), "{err}");
}

/// The same check on a transition: rights built on one vout.
#[test]
fn refuses_a_transition_that_puts_two_rights_on_one_vout() {
    let (mut history, rights) = issued(&[0xA0]);
    let send = history
        .transition("propagate")
        .add_input(rights[0].opout, AllocatedState::Void)
        .unwrap()
        .add_rights("mintRight", GraphSeal::with_blinded_vout(1u32, 1))
        .unwrap()
        .add_rights("mintRight", GraphSeal::with_blinded_vout(1u32, 2))
        .unwrap()
        .complete_transition()
        .unwrap();
    assert!(refusal_of(history, send).contains("two rights on vout 1"));
}

/// RR6: a transfer that follows the BFA schema passes rgb-lib, and the
/// enclave refuses it as the refill: only a propagate moves rights.
#[test]
fn refuses_a_transfer_as_the_refill() {
    let (mut history, _) = issued(&[0xA0]);
    let units = Opout::new(OpId::from([0x55; 32]), bfa_schema::OS_ASSET, 0);
    let transfer = history
        .transition("transfer")
        .add_input(units, AllocatedState::from(RevealedValue::from(5u64)))
        .unwrap()
        .add_fungible_state("assetOwner", GraphSeal::with_blinded_vout(1u32, 1), 5u64)
        .unwrap()
        .complete_transition()
        .unwrap();
    let err = refusal_of(history, transfer);
    assert!(err.contains("requires a propagate transition"), "{err}");
}

/// RR6: so does a mint that follows the BFA schema.
#[test]
fn refuses_a_mint_as_the_refill() {
    let (mut history, rights) = issued(&[0xA0]);
    let mint = history
        .transition("mint")
        .add_input(rights[0].opout, AllocatedState::Void)
        .unwrap()
        .add_metadata("beforeBlock", rgbstd::stl::BlockNumber::from(90u64))
        .unwrap()
        .add_global_state("issuedSupply", rgbstd::Amount::from(5u64))
        .unwrap()
        .add_fungible_state("assetOwner", GraphSeal::with_blinded_vout(1u32, 1), 5u64)
        .unwrap()
        .complete_transition()
        .unwrap();
    let err = refusal_of(history, mint);
    assert!(err.contains("requires a propagate transition"), "{err}");
}

/// Rights under another transition type: the BFA schema gives no other type a
/// `mintRight` output, so rgb-lib refuses each.
#[test]
fn refuses_rights_sent_by_a_transfer_a_mint_or_a_burn() {
    for transition_type in [
        bfa_schema::TS_TRANSFER,
        bfa_schema::TS_MINT,
        bfa_schema::TS_BURN,
    ] {
        let (history, mut send) = rights_send(&[1, 2]);
        send.transition_type = rgbstd::TransitionType::with(transition_type);
        let err = refusal_of(history, send);
        assert!(err.contains(NOT_BFA), "type {transition_type}: {err}");
    }
}

/// RR7: rgb-lib checks the type and the count of the inputs against the BFA
/// schema. A propagate of units breaks both rules, and rgb-lib reports either.
#[test]
fn refuses_an_asset_input() {
    let (mut history, _) = issued(&[0xA0]);
    let units = Opout::new(OpId::from([0x55; 32]), bfa_schema::OS_ASSET, 0);
    let send = history
        .transition("propagate")
        .add_input(units, AllocatedState::from(RevealedValue::from(5u64)))
        .unwrap()
        .add_rights("mintRight", GraphSeal::with_blinded_vout(1u32, 1))
        .unwrap()
        .add_rights("mintRight", GraphSeal::with_blinded_vout(2u32, 1))
        .unwrap()
        .complete_transition()
        .unwrap();
    let err = refusal_of(history, send);
    assert!(
        err.contains(NOT_BFA)
            && (err.contains("uses invalid assignment type 4000")
                || err.contains("invalid number of input entries of type 4013")),
        "{err}"
    );
}

#[test]
fn refuses_two_rights_in() {
    let (mut history, rights) = issued(&[0xA0, 0xA1]);
    let send = history
        .transition("propagate")
        .add_input(rights[0].opout, AllocatedState::Void)
        .unwrap()
        .add_input(rights[1].opout, AllocatedState::Void)
        .unwrap()
        .add_rights("mintRight", GraphSeal::with_blinded_vout(1u32, 1))
        .unwrap()
        .add_rights("mintRight", GraphSeal::with_blinded_vout(2u32, 1))
        .unwrap()
        .complete_transition()
        .unwrap();
    let err = refusal_of(history, send);
    assert!(
        err.contains(NOT_BFA)
            && err.contains("invalid number of input entries of type 4013")
            && err.contains("while 2 were provided"),
        "{err}"
    );
}

#[test]
fn refuses_units_on_the_propagate() {
    let (mut history, rights) = issued(&[0xA0]);
    let send = history
        .transition("propagate")
        .add_input(rights[0].opout, AllocatedState::Void)
        .unwrap()
        .add_rights("mintRight", GraphSeal::with_blinded_vout(1u32, 1))
        .unwrap()
        .add_rights("mintRight", GraphSeal::with_blinded_vout(2u32, 1))
        .unwrap()
        .add_fungible_state("assetOwner", GraphSeal::with_blinded_vout(3u32, 1), 5u64)
        .unwrap()
        .complete_transition()
        .unwrap();
    let err = refusal_of(history, send);
    assert!(
        err.contains(NOT_BFA) && err.contains("uses invalid assignment type 4000"),
        "{err}"
    );
}

/// Consensus refuses a right with an amount, so the spent right would die.
/// rgb-lib represents a `mintRight` only as a declarative assignment, so its
/// inspection refuses this fascia before the refill rules read it.
#[test]
fn refuses_rights_that_carry_an_amount() {
    let (mut history, rights) = issued(&[0xA0]);
    let mut send = history
        .transition("propagate")
        .add_input(rights[0].opout, AllocatedState::Void)
        .unwrap()
        .add_fungible_state("assetOwner", GraphSeal::with_blinded_vout(1u32, 1), 1u64)
        .unwrap()
        .add_fungible_state("assetOwner", GraphSeal::with_blinded_vout(2u32, 1), 1u64)
        .unwrap()
        .complete_transition()
        .unwrap();
    let legs = send.assignments.remove(&bfa_schema::OS_ASSET).unwrap();
    send.assignments
        .insert(bfa_schema::OS_MINT, legs.unwrap())
        .unwrap();
    let err = refusal_of(history, send);
    assert!(
        err.contains("currently unsupported assignment type: 4013"),
        "{err}"
    );
}

#[test]
fn refuses_a_global_on_the_propagate() {
    let (history, mut send) = rights_send(&[1, 2]);
    let value = GlobalValues::with(RevealedData::new(
        amplify::confinement::SmallBlob::try_from(vec![0u8; 8]).unwrap(),
    ));
    send.globals
        .insert(bfa_schema::GS_BURNED_ASSET, value)
        .unwrap();
    let err = refusal_of(history, send);
    assert!(
        err.contains(NOT_BFA) && err.contains("uses invalid global state type 0x07DF"),
        "{err}"
    );
}

#[test]
fn refuses_metadata_on_the_propagate() {
    let (history, mut send) = rights_send(&[1, 2]);
    let before_block =
        amplify::confinement::SmallBlob::try_from(90u64.to_le_bytes().to_vec()).unwrap();
    send.metadata
        .insert(bfa_schema::MS_BEFORE_BLOCK, MetaValue::from(before_block))
        .unwrap();
    let err = refusal_of(history, send);
    assert!(
        err.contains(NOT_BFA) && err.contains("uses invalid metadata type 0x03EB"),
        "{err}"
    );
}
