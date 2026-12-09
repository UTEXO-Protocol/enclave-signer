//! Tests for all of `validation/`. They are in one file because they share
//! the generated consignments (`test_support::bfa_consignment`).

use std::cell::RefCell;

use amplify::ByteArray;
use bitcoin::hashes::Hash as _;
use bitcoin::OutPoint;
use rgb_lib::no_wallet::RgbTransitionInfo;
use rgb_lib::{Assignment, TypeOfTransition};
use rgbstd::containers::FileContent;
use rgbstd::contract::AllocatedState;
use rgbstd::{BuilderSeal, GraphSeal, RevealedValue};
#[cfg(rgb_to_evm)]
use sha3::{Digest, Keccak256};

use super::asset_bind::*;
use super::bfa::*;
use super::consignment::*;
use super::reject_list::*;
#[cfg(rgb_to_evm)]
use super::source::*;
use super::types::*;
use super::validator::*;
use super::witness::*;
use crate::config::BridgeConfig;
use crate::error::Result;
use crate::networks::rgb::bfa_schema;
use crate::test_support::bfa_consignment::{self as gen, History, Issue, Utxo};
use crate::test_support::MinedBlocks;

/// The Bridge the generated assets name, and its chain.
const BRIDGE: [u8; 20] = [0xB1; 20];
const EVM_CHAIN_ID: u64 = 42161;
/// The burner's EVM payout address.
pub(super) const PAYEE: [u8; 20] = [0x43; 20];
const MINTED: u64 = 100_000;

/// The outpoint of the genesis mint right.
fn right_utxo() -> OutPoint {
    gen::outpoint(0xA0, 0)
}

fn issue() -> History {
    History::issue(Issue::new(EVM_CHAIN_ID, BRIDGE, vec![right_utxo()]))
}

/// A mint of `MINTED` units to a revealed seal, as a burner holds them.
fn minted() -> (History, Utxo) {
    let mut history = issue();
    let right = history.genesis_right(0, right_utxo());
    let units = history.mint_owned(right, MINTED, 90);
    (history, units)
}

/// A mint, then a burn of `burned` with the rest as change.
pub(super) fn burn_history(
    burned: Option<u64>,
    reason: Option<[u8; 32]>,
) -> (History, gen::Committed) {
    let (mut history, units) = minted();
    let burn = history.burn(units, MINTED, burned, reason);
    (history, burn)
}

/// The bundle of `witness`, exported as `rgb-ops` exports a history: only the
/// transition the later history needs stays disclosed
/// (`TransitionBundle::to_concealed_except`). The bundle still commits every
/// transition, since its input map is untouched.
fn conceal_except(history: &mut History, witness: bitcoin::Txid, keep: rgbstd::OpId) {
    let bundle = history
        .bundles
        .iter_mut()
        .find(|wb| wb.witness_id() == witness)
        .expect("a bundle of that witness");
    bundle.bundle = bundle
        .bundle
        .to_concealed_except(keep)
        .expect("the bundle holds the transition to keep");
}

/// A wallet burns part of its units, then burns what the first burn's bundle
/// left. A `TS_BURN` has no owned state: the change is an output of the
/// `TS_TRANSFER` that splits the input before it. Exporting the second burn's
/// history keeps that transfer, which its units descend from, and conceals the
/// burn beside it, so the bundle commits two transitions and discloses one.
/// The second burn must still pay out.
#[test]
fn accepts_a_burn_of_the_change_an_earlier_split_left() {
    let (mut history, units) = minted();
    let reason = gen::burn_reason_for(PAYEE);
    let (first, change) = history.burn_keeping_change(units, MINTED, 60_000, Some(reason));
    let rest = MINTED - 60_000;
    history.burn(change, rest, Some(rest), Some(reason));
    // `change.opout.op` is the split transfer, the transition the later
    // history descends from and the only one its export discloses.
    conceal_except(&mut history, first.tx.compute_txid(), change.opout.op);

    let validated = validate(&history.consignment()).expect("the second burn is valid");
    let last = validated.settling_transition.expect("the settling burn");
    assert_eq!(last.burned_asset_amount, Some(rest));
    assert_eq!(last.burn_reason, Some(reason));
}

/// The other half: concealing a transition the later history descends from is
/// refused, by consensus rather than by any rule of the enclave. Here the
/// first bundle keeps its burn and conceals the split, so the second burn's
/// units have no disclosed origin.
#[test]
fn refuses_a_burn_whose_origin_the_history_conceals() {
    let (mut history, units) = minted();
    let reason = gen::burn_reason_for(PAYEE);
    let (first, change) = history.burn_keeping_change(units, MINTED, 60_000, Some(reason));
    let rest = MINTED - 60_000;
    history.burn(change, rest, Some(rest), Some(reason));
    // Keep the burn, conceal the split the second burn's units come from.
    conceal_except(&mut history, first.tx.compute_txid(), first.opid);

    let err = error_of(validate(&history.consignment()));
    assert!(err.contains("cannot be found"), "{err}");
}

pub(super) fn burn_bytes() -> Vec<u8> {
    burn_history(Some(60_000), Some(gen::burn_reason_for(PAYEE)))
        .0
        .consignment()
}

pub(super) fn validator() -> RgbValidator {
    RgbValidator::new("regtest").unwrap()
}

fn lock_for(anchor: &MintAnchor) -> VerifiedLock {
    VerifiedLock {
        lock_id: anchor.lock_id,
        minted: anchor.amount,
        operation_id: [0xd0; 32],
        net_amount: anchor.amount,
    }
}

/// Binds every anchor to a lock with its own `(lockId, amount)`.
pub(super) fn bind_all(anchors: &[MintAnchor]) -> Result<BoundAnchors> {
    Ok(BoundAnchors {
        evm_chain_id: EVM_CHAIN_ID,
        locks: anchors.iter().map(lock_for).collect(),
    })
}

fn empty_list(_: &RejectListContract) -> Result<RejectListLog> {
    Ok(RejectListLog::default())
}

/// Expects `asset_id`, and a listed asset reads an empty list.
pub(super) fn open_lists(asset_id: &str) -> ListAccess<'_> {
    ListAccess {
        asset_id,
        read: Some(&empty_list),
    }
}

/// The contract id of the genesis of `bytes`, read by rgbstd as a test
/// oracle. For bytes that do not load, a well-formed id of no fixture, so that
/// rgb-lib refuses the file for what it is.
pub(super) fn asset_of(bytes: &[u8]) -> String {
    use rgbstd::containers::ConsignmentExt;
    rgbstd::containers::Transfer::load(std::io::Cursor::new(bytes))
        .map(|t| t.contract_id())
        .unwrap_or_else(|_| rgb_lib::ContractId::from_byte_array([0x11; 32]))
        .to_string()
}

fn validate(bytes: &[u8]) -> Result<ValidatedConsignment> {
    validate_bound(bytes, Some(&bind_all))
}

/// Validates on the burn path's terms, with every witness of `bytes` mined.
fn validate_bound(bytes: &[u8], bind: Option<AnchorBinder<'_>>) -> Result<ValidatedConsignment> {
    let chain = mined(&witness_ids(bytes));
    validator().validate_consignment(bytes, bind, &chain, &open_lists(&asset_of(bytes)))
}

/// The witness txids of `bytes`, in bundle order. Empty if they do not load.
pub(super) fn witness_ids(bytes: &[u8]) -> Vec<bitcoin::Txid> {
    rgbstd::containers::Transfer::load(std::io::Cursor::new(bytes))
        .map(|t| t.bundles.iter().map(|wb| wb.witness_id()).collect())
        .unwrap_or_default()
}

/// `txids` mined deep enough, one per block, as the generator proves them.
pub(super) fn mined(txids: &[bitcoin::Txid]) -> MinedBlocks {
    MinedBlocks::of(txids)
}

/// Every field the enclave reads after validation is the same.
#[cfg(all(rgb_to_evm, unix))]
pub(super) fn assert_same(got: &ValidatedConsignment, want: &ValidatedConsignment) {
    assert_eq!(got.contract_id, want.contract_id);
    assert_eq!(got.chain_net, want.chain_net);
    assert_eq!(got.witness_blocks, want.witness_blocks);
    assert_eq!(got.settling_witness_txid, want.settling_witness_txid);
    assert_eq!(got.settling_transition, want.settling_transition);
    assert_eq!(got.mint_locks, want.mint_locks);
}

fn error_of(result: Result<ValidatedConsignment>) -> String {
    result
        .expect_err("the consignment must be refused")
        .to_string()
}

// ===== format and schema =====

#[test]
fn rejects_invalid_bytes() {
    let err = error_of(validate(b"not-a-consignment"));
    assert!(err.contains("deserialization failed"), "{err}");
}

/// A V0 BFA burn does not deserialize, so the enclave refuses it.
#[test]
fn rejects_a_v0_consignment() {
    let v0 = include_bytes!("../../../../tests/fixtures/v0_bfa_burn.rgbc");
    let err = error_of(validate(v0));
    assert!(err.contains("deserialization failed"), "{err}");
}

/// A V1 file that carries a terminals map does not load: the format has no
/// terminals map.
#[test]
fn rejects_a_consignment_with_a_terminals_map() {
    let terminals = include_bytes!("../../../../tests/fixtures/terminals_map_bfa_transfer.rgb");
    let err = error_of(validate(terminals));
    assert!(err.contains("deserialization failed"), "{err}");
}

/// A burn rgb-lib f4971e01 exported on signet, with the SPV proofs it fills:
/// a rights seed, a mint of 10_000 and a burn of the whole mint.
const SIGNET_BURN: &[u8] = include_bytes!("../../../../tests/fixtures/bfa_burn_750cb7a1.rgb");

/// The headers of a fixture's witness blocks, one `height header_hex` per line.
fn fixture_blocks(lines: &str) -> MinedBlocks {
    let headers = lines
        .lines()
        .map(|line| {
            let (height, header) = line.split_once(' ').expect("height and header");
            let header = bitcoin::consensus::encode::deserialize_hex(header).expect("a header");
            (height.parse().expect("a height"), header)
        })
        .collect();
    MinedBlocks { headers }
}

/// The signet blocks that mined `SIGNET_BURN`'s witnesses.
fn signet_burn_blocks() -> MinedBlocks {
    fixture_blocks(include_str!(
        "../../../../tests/fixtures/bfa_burn_750cb7a1.headers"
    ))
}

/// Every other burn test runs on generated consignments. This one is what a
/// real wallet sends, so a format or rule drift between rgb-lib and the
/// enclave shows here first.
#[test]
fn accepts_a_burn_a_real_rgb_lib_wallet_exported() {
    let validated = RgbValidator::new("signet")
        .unwrap()
        .validate_consignment(
            SIGNET_BURN,
            Some(&bind_all),
            &signet_burn_blocks(),
            &open_lists(&asset_of(SIGNET_BURN)),
        )
        .expect("the wallet's burn is valid");

    assert_eq!(
        validated.contract_id,
        "rgb:m7OAJ5DV-1j3~wDk-Ue9zPZQ-uwLtQc1-DltZupb-UqfXm2s"
    );
    assert_eq!(validated.witness_blocks.len(), 3);
    let burn = validated.settling_transition.expect("the settling burn");
    assert_eq!(burn.burned_asset_amount, Some(10_000));
    let payee = hex::decode("436365AaB93332ad6555c78b6ab000FcEa95C2eB").unwrap();
    assert_eq!(burn.burn_reason.expect("a reason")[12..], payee[..]);
    let [lock] = &validated.mint_locks[..] else {
        panic!("one mint lock, got {:?}", validated.mint_locks);
    };
    assert_eq!(lock.minted, 10_000);
}

/// The same burn read on the wrong network is refused.
#[test]
fn refuses_a_real_signet_burn_on_another_network() {
    let err = error_of(validator().validate_consignment(
        SIGNET_BURN,
        Some(&bind_all),
        &signet_burn_blocks(),
        &open_lists(&asset_of(SIGNET_BURN)),
    ));
    assert!(err.contains("chain-network pair doesn't match"), "{err}");
}

/// A regtest burn rgb-lib f4971e01 exported, with its SPV proofs: a mint of 666,
/// a burn of 199 with change, then a burn of the 467 change. Exporting the second
/// burn keeps the split transfer of the first burn's bundle and conceals the
/// first burn, as `accepts_a_burn_of_the_change_an_earlier_split_left` generates.
const REGTEST_BURN_OF_CHANGE: &[u8] =
    include_bytes!("../../../../tests/fixtures/bfa_burn_of_change.rgb");

/// The EVM chain of the Bridge rgb-lib's tests deploy (anvil).
const ANVIL_CHAIN_ID: u64 = 31337;

fn bind_on_anvil(anchors: &[MintAnchor]) -> Result<BoundAnchors> {
    Ok(BoundAnchors {
        evm_chain_id: ANVIL_CHAIN_ID,
        locks: anchors.iter().map(lock_for).collect(),
    })
}

/// Bundles that commit more transitions than they disclose.
fn concealing_bundles(bytes: &[u8]) -> usize {
    let transfer = rgbstd::containers::Transfer::load(std::io::Cursor::new(bytes)).unwrap();
    transfer
        .bundles
        .iter()
        .filter(|wb| {
            let committed: std::collections::BTreeSet<_> = wb.bundle.input_map.values().collect();
            committed.len() > wb.bundle.known_transitions.len()
        })
        .count()
}

#[test]
fn accepts_a_burn_of_change_whose_history_rgb_lib_concealed() {
    assert_eq!(concealing_bundles(REGTEST_BURN_OF_CHANGE), 1);
    let blocks = fixture_blocks(include_str!(
        "../../../../tests/fixtures/bfa_burn_of_change.headers"
    ));

    let validated = validator()
        .validate_consignment(
            REGTEST_BURN_OF_CHANGE,
            Some(&bind_on_anvil),
            &blocks,
            &open_lists(&asset_of(REGTEST_BURN_OF_CHANGE)),
        )
        .expect("the burn of the change is valid");

    let burn = validated.settling_transition.expect("the settling burn");
    assert_eq!(burn.burned_asset_amount, Some(467));
    let reason = hex::decode("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff");
    assert_eq!(burn.burn_reason.map(Vec::from), Some(reason.unwrap()));
}

/// Only a TFR file: the validated copy (VTF) and a contract (CON) of the
/// expected asset are refused.
#[test]
fn rejects_other_containers() {
    let tfr = burn_bytes();
    let asset = asset_of(&tfr);
    // rgb-lib does not load a VTF file. It loads a CON file, whose body still
    // says transfer, and consensus refuses that pair.
    let cases = [
        (b"VTF", "deserialization failed"),
        (b"CON", "invalid consignment type"),
    ];
    for (magic, refusal) in cases {
        let mut bytes = tfr.clone();
        bytes[4..7].copy_from_slice(magic);
        let chain = mined(&witness_ids(&tfr));
        let err = error_of(validator().validate_consignment(
            &bytes,
            Some(&bind_all),
            &chain,
            &open_lists(&asset),
        ));
        assert!(err.contains(refusal), "{err}");
    }
}

// ===== reject list =====

const LIST: [u8; 20] = [0x4e; 20];

/// An asset whose genesis names a reject list on the bridge's chain.
fn listed() -> History {
    History::issue(Issue {
        reject_list: Some(gen::evm_reject_list(EVM_CHAIN_ID, LIST)),
        ..Issue::new(EVM_CHAIN_ID, BRIDGE, vec![right_utxo()])
    })
}

/// A listed asset: a mint, then a burn of 60_000 with change. Returns the
/// genesis right, the minted units and the burn.
pub(super) fn listed_burn() -> (History, Utxo, Utxo, gen::Committed) {
    let mut history = listed();
    let right = history.genesis_right(0, right_utxo());
    let units = history.mint_owned(right, MINTED, 90);
    let burn = history.burn(
        units,
        MINTED,
        Some(60_000),
        Some(gen::burn_reason_for(PAYEE)),
    );
    (history, right, units, burn)
}

fn key(opout: rgbstd::Opout) -> OpoutKey {
    opout.into()
}

/// The enclave has no egress to a URL, and its host would be untrusted.
#[test]
fn url_reject_list_is_refused() {
    use rgbstd::stl::RejectListLocation;
    let url = "https://example.com/list".parse().unwrap();
    let history = History::issue(Issue {
        reject_list: Some(RejectListLocation::Url(url)),
        ..Issue::new(EVM_CHAIN_ID, BRIDGE, vec![right_utxo()])
    });
    let err = error_of(validate(&history.consignment()));
    assert!(err.contains("not an EVM contract"), "{err}");
}

/// Validates `bytes` with every witness mined, against a list of `entries`
/// whose first `finalized` are final. Returns the result and the reads.
fn validate_listed(
    bytes: &[u8],
    entries: &[(rgbstd::Opout, bool)],
    finalized: usize,
) -> (Result<ValidatedConsignment>, usize) {
    let entries: Vec<RejectListEntry> = entries
        .iter()
        .map(|(opout, reject)| RejectListEntry {
            opout: key(*opout),
            reject: *reject,
        })
        .collect();
    let reads = RefCell::new(0);
    let read = |list: &RejectListContract| {
        *reads.borrow_mut() += 1;
        // rgb-lib names the list the genesis publishes.
        assert_eq!(
            *list,
            RejectListContract {
                chain_id: EVM_CHAIN_ID,
                address: LIST
            }
        );
        Ok(RejectListLog {
            entries: entries.clone(),
            finalized,
        })
    };
    let lists = ListAccess {
        asset_id: &asset_of(bytes),
        read: Some(&read),
    };
    let chain = mined(&witness_ids(bytes));
    let result = validator().validate_consignment(bytes, Some(&bind_all), &chain, &lists);
    (result, reads.into_inner())
}

#[test]
fn genesis_with_two_reject_lists_is_refused_before_reading_either() {
    use strict_encoding::StrictSerialize;

    // The genesis alone exercises the schema without changing any witness or claim.
    let mut transfer = listed().as_transfer();
    let (result, reads) = validate_listed(&gen::save(&transfer), &[], 0);
    result.unwrap();
    assert_eq!(reads, 1);

    let field = schemata::GS_REJECT_LIST;
    let second_list = gen::evm_reject_list(EVM_CHAIN_ID, [0x4f; 20]);
    let encoded = second_list.to_strict_serialized().unwrap();
    transfer
        .genesis
        .globals
        .add_state(field, rgbstd::RevealedData::new(encoded))
        .unwrap();

    let (result, reads) = validate_listed(&gen::save(&transfer), &[], 0);
    let err = error_of(result);
    assert!(
        err.contains(&format!("global state entries of type {field}"))
            && err.contains("expected from 0 to 1 elements, while 2 were provided"),
        "{err}"
    );
    assert_eq!(reads, 0);
}

/// [`validate_listed`] with every entry final.
fn listed_result(bytes: &[u8], entries: &[(rgbstd::Opout, bool)]) -> Result<ValidatedConsignment> {
    validate_listed(bytes, entries, entries.len()).0
}

fn assert_rejected(result: Result<ValidatedConsignment>) {
    let err = error_of(result);
    assert!(
        err.contains("Consignment rejected by the reject list"),
        "{err}"
    );
    assert!(err.contains(REJECT_LIST_REFUSAL), "{err}");
    assert!(err.contains(&hex::encode(LIST)), "{err}");
}

/// bridge-utexo's gateway (`unlock.go` rejectListRefusalMsg) answers HTTP 422
/// on this text, so it must not drift.
const REJECT_LIST_REFUSAL: &str = "descends from an opout the reject list";

/// (a) The burned units descend from a rejected opout: the genesis right, or
/// the mint's units.
#[test]
fn a_burn_of_a_rejected_lineage_is_refused() {
    let (history, right, units, _) = listed_burn();
    let bytes = history.consignment();
    for rejected in [right.opout, units.opout] {
        let (result, reads) = validate_listed(&bytes, &[(rejected, true)], 1);
        assert_rejected(result);
        assert_eq!(reads, 1);
    }
}

/// (b) An allowed opout on the path stops the walk before the reject.
#[test]
fn an_allowed_ancestor_shields_the_burn() {
    let (history, right, units, _) = listed_burn();
    listed_result(
        &history.consignment(),
        &[(right.opout, true), (units.opout, false)],
    )
    .expect("the allowed units shield the rejected right");
}

/// (c) An allow counts only once finalized; a pending one shields nothing.
#[test]
fn a_pending_allow_does_not_shield_the_burn() {
    let (history, right, units, _) = listed_burn();
    let entries = [(right.opout, true), (units.opout, false)];
    assert_rejected(validate_listed(&history.consignment(), &entries, 1).0);
}

/// A pending reject counts at once, also over a finalized allow.
#[test]
fn a_pending_reject_overrides_a_finalized_allow() {
    let (history, _, units, _) = listed_burn();
    let entries = [(units.opout, false), (units.opout, true)];
    assert_rejected(validate_listed(&history.consignment(), &entries, 1).0);
    validate_listed(&history.consignment(), &entries[..1], 1)
        .0
        .expect("control: the finalized allow alone releases");
}

/// Of the finalized entries for one opout, the latest wins, in either order.
#[test]
fn the_latest_finalized_entry_for_an_opout_wins() {
    let (history, _, units, _) = listed_burn();
    let bytes = history.consignment();
    let allow_then_reject = [(units.opout, false), (units.opout, true)];
    assert_rejected(validate_listed(&bytes, &allow_then_reject, 2).0);
    let reject_then_allow = [(units.opout, true), (units.opout, false)];
    validate_listed(&bytes, &reject_then_allow, 2)
        .0
        .expect("the later finalized allow releases");
}

/// A finalized reject holds while the allow after it is pending.
#[test]
fn a_pending_allow_does_not_lift_a_finalized_reject() {
    let (history, _, units, _) = listed_burn();
    let entries = [(units.opout, true), (units.opout, false)];
    assert_rejected(validate_listed(&history.consignment(), &entries, 1).0);
}

/// A pending reject holds even when a pending allow follows it.
#[test]
fn a_pending_allow_does_not_undo_a_pending_reject() {
    let (history, _, units, _) = listed_burn();
    let entries = [
        (units.opout, false),
        (units.opout, true),
        (units.opout, false),
    ];
    assert_rejected(validate_listed(&history.consignment(), &entries, 1).0);
}

/// rgb-lib refuses a log that reports more finalized entries than it
/// holds, whatever the entries say.
#[test]
fn a_log_with_too_many_finalized_entries_is_refused() {
    let (history, ..) = listed_burn();
    let err = error_of(validate_listed(&history.consignment(), &[], 1).0);
    assert!(err.contains("Invalid reject list"), "{err}");
    assert!(!err.contains(REJECT_LIST_REFUSAL), "{err}");
}

/// (d) The change stays on the split, which the burn spends, so the split is
/// not terminal and a list entry on its change does not block.
#[test]
fn a_rejected_split_change_does_not_block_the_release() {
    let (history, ..) = listed_burn();
    let change = split_change(&history);
    listed_result(&history.consignment(), &[(change, true)]).expect("the change is not released");
}

/// The change output the burn's split keeps for the holder.
fn split_change(history: &History) -> rgbstd::Opout {
    let split = &history.bundles.last().unwrap().bundle.known_transitions[0];
    let outputs = split
        .transition
        .assignments
        .get(&bfa_schema::OS_ASSET)
        .unwrap()
        .as_fungible();
    let no = outputs
        .iter()
        .position(|a| a.as_state().as_u64() == MINTED - 60_000)
        .expect("the split's change");
    rgbstd::Opout::new(split.opid, bfa_schema::OS_ASSET, u16::try_from(no).unwrap())
}

/// A listed mint, then a transfer that splits the units into two halves on
/// vout 1 and vout 2 of its witness tx.
fn listed_halves() -> (History, [Utxo; 2]) {
    let mut history = listed();
    let right = history.genesis_right(0, right_utxo());
    let units = history.mint_owned(right, MINTED, 90);
    split_in_halves(history, units)
}

/// (e) rgb-lib checks every terminal operation: a rejected line in a companion
/// transfer of the burn's bundle refuses the release, unlike the burn's alone.
#[test]
fn a_rejected_line_in_a_companion_transfer_refuses_the_burn() {
    let (mut history, [kept, burned]) = listed_halves();
    let half = MINTED / 2;
    let companion = history
        .transition("transfer")
        .add_input(kept.opout, AllocatedState::from(RevealedValue::from(half)))
        .unwrap()
        .add_fungible_state("assetOwner", GraphSeal::with_blinded_vout(1u32, 3), half)
        .unwrap()
        .complete_transition()
        .unwrap();
    let burn = history.burn_transition(burned, half, Some(half), Some(gen::burn_reason_for(PAYEE)));
    history.commit(
        vec![companion, burn],
        vec![kept.outpoint, burned.outpoint],
        vec![gen::dust(3)],
    );
    let bytes = history.consignment();
    listed_result(&bytes, &[]).expect("control: nothing rejected");
    assert_rejected(listed_result(&bytes, &[(kept.opout, true)]));
}

/// An allowed opout shields only its own branch: the burn of both halves is
/// refused while one half still reaches the rejected units.
#[test]
fn an_allowed_opout_shields_only_its_own_branch() {
    let (mut history, halves) = listed_halves();
    let units = history.bundles[0].bundle.known_transitions[0].opid;
    let units = rgbstd::Opout::new(units, bfa_schema::OS_ASSET, 0);
    let mut burn = history.transition("burn");
    for half in &halves {
        burn = burn
            .add_input(
                half.opout,
                AllocatedState::from(RevealedValue::from(MINTED / 2)),
            )
            .unwrap();
    }
    let burn = burn
        .add_global_state("burnedAsset", rgbstd::Amount::from(MINTED))
        .unwrap()
        .complete_transition()
        .unwrap();
    let inputs = halves.iter().map(|half| half.outpoint).collect();
    history.commit(vec![burn], inputs, vec![gen::dust(3)]);
    let bytes = history.consignment();
    let one_shield = [(units, true), (halves[0].opout, false)];
    assert_rejected(listed_result(&bytes, &one_shield));
    let both = [one_shield[0], one_shield[1], (halves[1].opout, false)];
    listed_result(&bytes, &both).expect("both halves are shielded");
}

/// A terminal transition's outputs are checked as well as its inputs: a
/// listed mint with its own units rejected is refused.
#[test]
fn the_outputs_of_a_terminal_transition_are_checked() {
    let mut history = listed();
    let right = history.genesis_right(0, right_utxo());
    let units = history.mint_owned(right, MINTED, 90);
    let bytes = history.consignment();
    listed_result(&bytes, &[]).expect("control: nothing rejected");
    assert_rejected(listed_result(&bytes, &[(units.opout, true)]));
}

/// A right from a rights send still descends from the genesis right, so a
/// rejected genesis right reaches the mint through the send.
#[test]
fn a_rights_send_carries_a_rejected_genesis_right_to_the_mint() {
    let mut history = listed();
    let genesis_right = history.genesis_right(0, right_utxo());
    let rights = history.duplicate_right(genesis_right, 3);
    history.mint_owned(rights[1], MINTED, 90);
    assert_rejected(listed_result(
        &history.consignment(),
        &[(genesis_right.opout, true)],
    ));
}

/// (f) The reader runs only for a listed asset, and only for the asset the
/// caller expects: rgb-lib refuses a foreign genesis before it asks any
/// resolver, listed or not.
#[test]
fn the_list_is_read_only_for_the_expected_listed_asset() {
    let reads = RefCell::new(0);
    let read = |_: &RejectListContract| {
        *reads.borrow_mut() += 1;
        Ok(RejectListLog::default())
    };
    let run = |bytes: &[u8], asset_id: &str| {
        let lists = ListAccess {
            asset_id,
            read: Some(&read),
        };
        let chain = mined(&witness_ids(bytes));
        validator().validate_consignment(bytes, Some(&bind_all), &chain, &lists)
    };
    let listed = listed_burn().0.consignment();
    let plain = burn_bytes();
    assert_ne!(asset_of(&listed), asset_of(&plain));
    for (bytes, other) in [(&listed, &plain), (&plain, &listed)] {
        let err = error_of(run(bytes, &asset_of(other)));
        assert!(err.contains("contract_id mismatch"), "{err}");
        assert!(err.contains(&asset_of(bytes)), "{err}");
    }
    assert_eq!(*reads.borrow(), 0);
    run(&plain, &asset_of(&plain)).unwrap();
    assert_eq!(*reads.borrow(), 0);
    run(&listed, &asset_of(&listed)).unwrap();
    assert_eq!(*reads.borrow(), 1);
}

/// A build with no reader refuses a listed asset, and a failing reader's own
/// error is the refusal, not an rgb-lib network error.
#[test]
fn a_listed_asset_is_refused_when_its_list_cannot_be_read() {
    let bytes = listed_burn().0.consignment();
    let chain = mined(&witness_ids(&bytes));
    let failing = |_: &RejectListContract| -> Result<RejectListLog> { Err(not_ready("evm-rpc")) };
    let run = |read| {
        let lists = ListAccess {
            asset_id: &asset_of(&bytes),
            read,
        };
        validator()
            .validate_consignment(&bytes, Some(&bind_all), &chain, &lists)
            .expect_err("a listed asset needs its list")
    };
    let err = run(None).to_string();
    assert!(err.contains("cannot read it"), "{err}");
    assert_own_error(run(Some(&failing)), "evm-rpc");
}

/// A failure that is not a cross-check, so its variant shows it came through.
fn not_ready(what: &str) -> crate::error::EnclaveError {
    crate::error::EnclaveError::NotReady {
        state: format!("{what} down"),
    }
}

/// `err` is the resolver's own error, not rgb-lib's network error about it.
fn assert_own_error(err: crate::error::EnclaveError, what: &str) {
    let text = err.to_string();
    assert!(
        matches!(&err, crate::error::EnclaveError::NotReady { state } if *state == format!("{what} down")),
        "{text}"
    );
    assert!(!text.contains("witness is not proven"), "{text}");
}

/// The resolver reads the EVM list rgb-lib names, keeps it for the refusal
/// text and gives rgb-lib the entries as read: in order, with repeats, and
/// the finalized count. A URL list is refused unread, and the refusal is ours.
#[test]
fn the_list_resolver_reads_only_an_evm_list() {
    use rgb_lib::no_wallet::{RejectListSource, ResolveRejectList};
    use std::str::FromStr;
    let entry = |n: u8, reject| RejectListEntry {
        opout: OpoutKey {
            op: [n; 32],
            ty: 4000 + u16::from(n),
            no: u16::from(n),
        },
        reject,
    };
    let log = RejectListLog {
        entries: vec![entry(1, true), entry(2, false), entry(1, false)],
        finalized: 2,
    };
    let asked = RefCell::new(Vec::new());
    let read = |list: &RejectListContract| {
        asked.borrow_mut().push(*list);
        Ok(log.clone())
    };
    let resolver = ListResolver::new(&read);
    assert!(resolver
        .get_url_reject_list("https://example.com/list")
        .is_err());
    let failure = resolver
        .take_failure()
        .expect("our own refusal")
        .to_string();
    assert!(failure.contains("not an EVM contract"), "{failure}");
    assert!(asked.borrow().is_empty());
    assert_eq!(resolver.asked(), None);

    let list = RejectListContract {
        chain_id: 0x0102_0304_0506_0708,
        address: LIST,
    };
    let RejectListSource::Evm(contract) =
        RejectListSource::from(gen::evm_reject_list(list.chain_id, LIST))
    else {
        panic!("an EVM list location");
    };
    let got = resolver
        .get_evm_reject_list(&contract)
        .expect("an EVM list is read");
    assert_eq!(*asked.borrow(), [list]);
    assert_eq!(resolver.asked(), Some(list));
    assert_eq!(got.finalized, log.finalized);
    let crossed: Vec<RejectListEntry> = got
        .entries
        .iter()
        .map(|e| RejectListEntry {
            opout: rgbstd::Opout::from_str(&e.opout)
                .expect("rgb-lib parses the opout")
                .into(),
            reject: e.reject,
        })
        .collect();
    assert_eq!(crossed, log.entries);
}

/// The pinned asset admits one genesis, under the schema that `rgb-schemas`
/// compiles. A rev bump that changes the schema id therefore changes the
/// consensus rules the pinned asset validates under, which needs a reissue and
/// a new PCR0. It must fail loudly here.
#[test]
fn bfa_schema_id_is_pinned() {
    assert_eq!(
        bfa_schema::BFA_SCHEMA_ID.to_string(),
        "rgb:sch:3I0xZVEQnQxYVk7vDnh5uNtQyUfsmThw6dX9n_Gvb5o#mama-swing-album"
    );
    use rgbstd::contract::IssuerWrapper;
    let rules = schemata::BridgedFungibleAsset::schema_rules();
    assert_eq!(rules.schema().schema_id(), bfa_schema::BFA_SCHEMA_ID);
}

// ===== a burn, end to end =====

/// rgb-lib's burn with change: a split transfer, then the burn of its output,
/// in one bundle. The burn settles and has no outputs.
#[test]
fn validates_rgb_libs_split_burn_shape() {
    let (history, burn) = burn_history(Some(60_000), Some(gen::burn_reason_for(PAYEE)));
    let validated = validate(&history.consignment()).expect("the burn is valid");

    assert_eq!(validated.contract_id, history.contract_id.to_string());
    assert_eq!(validated.chain_net, "bcrt");
    assert_eq!(validated.witness_blocks.len(), 2);
    let witness = burn.tx.compute_txid();
    assert_eq!(validated.settling_witness_txid, Some(witness));

    let last = validated
        .settling_transition
        .as_ref()
        .expect("the settling burn");
    assert_eq!(last.transition_type, TypeOfTransition::Burn);
    assert_eq!(last.op_id, gen::opid_bytes(burn.opid));
    assert_eq!(last.burned_asset_amount, Some(60_000));
    assert_eq!(last.burn_reason, Some(gen::burn_reason_for(PAYEE)));

    // rgb-lib's report of the one terminal bundle: the split, then the burn.
    let inspection = summary::terminal_inspection(&history.consignment());
    let [bundle] = inspection.witnesses.as_slice() else {
        panic!("one terminal bundle");
    };
    assert_eq!(bundle.txid, witness.to_string());
    let [split, burned] = bundle.operations[0].transitions.as_slice() else {
        panic!("the split and the burn");
    };
    assert_eq!(split.r#type, TypeOfTransition::Transfer);
    assert_eq!(burned.r#type, TypeOfTransition::Burn);
    assert!(
        burned.outputs.is_empty(),
        "the schema gives a burn no outputs"
    );
    assert!(
        split.outputs.iter().any(|o| {
            o.assignment == Assignment::Fungible(40_000)
                && o.txid == Some(witness.to_string())
                && o.vout == Some(1)
        }),
        "the burner keeps change"
    );
    let kept: u64 = split
        .outputs
        .iter()
        .map(|o| match o.assignment {
            Assignment::Fungible(amount) => amount,
            _ => 0,
        })
        .sum();
    assert_eq!(kept, MINTED);

    // The mint's claim was confirmed against its lock, and only it.
    let mint = history.mints[0];
    assert_eq!(
        validated.mint_locks,
        vec![VerifiedLock {
            lock_id: mint.lock_id(),
            minted: MINTED,
            operation_id: [0xd0; 32],
            net_amount: MINTED,
        }]
    );
}

/// A rights send carries no anchor, so only the mint of the burned units is
/// bound.
#[test]
fn a_burn_after_a_rights_send_binds_only_its_mint() {
    let mut history = issue();
    let right = history.genesis_right(0, right_utxo());
    let rights = history.duplicate_right(right, 3);
    let units = history.mint_owned(rights[2], MINTED, 90);
    history.burn(
        units,
        MINTED,
        Some(MINTED),
        Some(gen::burn_reason_for(PAYEE)),
    );
    let validated = validate(&history.consignment()).expect("the burn is valid");
    assert_eq!(validated.witness_blocks.len(), 3);
    let locked: Vec<[u8; 32]> = validated.mint_locks.iter().map(|l| l.lock_id).collect();
    assert_eq!(locked, vec![history.mints[0].lock_id()]);
}

/// rgb-lib inspects the bundles holding a terminal operation. The rights send
/// and the mint are spent by what follows them, so only the burn's bundle is
/// read. Validation is what covers the two it skips.
#[test]
fn inspects_the_terminal_bundle_alone() {
    let mut history = issue();
    let right = history.genesis_right(0, right_utxo());
    let rights = history.duplicate_right(right, 3);
    let units = history.mint_owned(rights[2], MINTED, 90);
    let burn = history.burn(
        units,
        MINTED,
        Some(MINTED),
        Some(gen::burn_reason_for(PAYEE)),
    );
    let validated = validate(&history.consignment()).expect("the burn is valid");

    assert_eq!(
        validated.witness_blocks.len(),
        3,
        "the rights send, the mint and the burn"
    );
    let inspected: Vec<bitcoin::Txid> = summary::terminal_bundles(&history.consignment())
        .unwrap()
        .iter()
        .map(|(txid, _)| *txid)
        .collect();
    assert_eq!(
        inspected,
        vec![burn.tx.compute_txid()],
        "the mint's bundle is not inspected"
    );
    assert_ne!(history.mints[0].witness_id, burn.tx.compute_txid());
    assert_eq!(
        validated.settling_transition.map(|t| t.op_id),
        Some(gen::opid_bytes(burn.opid)),
        "the settling burn comes from the one inspected bundle"
    );
}

/// A burn and a later transfer of what it left are both terminal, so both
/// bundles are inspected. The burn settles, with its own witness: the order of
/// the bundles does not decide it.
#[test]
fn settles_the_burn_before_a_terminal_transfer() {
    let (mut history, [burned, kept]) = minted_in_halves();
    let half = MINTED / 2;
    let burn = history.burn(burned, half, Some(half), Some(gen::burn_reason_for(PAYEE)));
    let sent = history.transfer(kept, half);
    assert_ne!(sent.outpoint.txid, burn.tx.compute_txid());

    let validated = validate(&history.consignment()).expect("the burn is valid");
    assert_eq!(
        summary::terminal_bundles(&history.consignment())
            .unwrap()
            .len(),
        2,
        "the burn and the transfer are both terminal"
    );
    assert_eq!(
        validated.settling_witness_txid,
        Some(burn.tx.compute_txid())
    );
    let settling = validated.settling_transition.expect("the settling burn");
    assert_eq!(settling.transition_type, TypeOfTransition::Burn);
    assert_eq!(settling.burned_asset_amount, Some(half));
    assert_eq!(settling.op_id, gen::opid_bytes(burn.opid));
}

/// The enclave and consignment-utils (which the bridge uses) read the same
/// burn facts from the same bytes.
#[test]
fn burn_facts_agree_with_the_bridge_parser() {
    let bytes = burn_bytes();
    let validated = validate(&bytes).unwrap();
    let last = validated.settling_transition.unwrap();

    let rgb_consignment::ConsignmentInfo::Transfer(info) = rgb_consignment::parse(&bytes).unwrap()
    else {
        panic!("a transfer");
    };
    let anchor = info.witnesses.last().unwrap();
    let burn = anchor.transitions.last().unwrap();
    assert_eq!(burn.op_id, hex::encode(last.op_id));
    assert_eq!(
        Some(anchor.txid.parse::<bitcoin::Txid>().unwrap()),
        validated.settling_witness_txid
    );
    let global = |ty: u16| {
        let entry = burn.globals.iter().find(|g| g.global_type == ty).unwrap();
        hex::decode(&entry.value_hex).unwrap()
    };
    let burned = u64::from_le_bytes(global(2015).try_into().unwrap());
    assert_eq!(Some(burned), last.burned_asset_amount);
    assert_eq!(global(3009), last.burn_reason.unwrap().to_vec());
}

/// The schema does not require `burnReason`: validation passes and the release
/// bind refuses it (see `evm::crosscheck`).
#[test]
fn a_burn_without_burn_reason_validates_with_no_reason() {
    let (history, _) = burn_history(Some(MINTED), None);
    let last = validate(&history.consignment())
        .unwrap()
        .settling_transition
        .unwrap();
    assert_eq!(last.burn_reason, None);
    assert_eq!(last.burned_asset_amount, Some(MINTED));
}

/// rgb-lib puts the split before the burn that spends its output. Consensus
/// reads a bundle in order, so the burn first spends state it has not seen.
#[test]
fn refuses_a_split_burn_bundle_with_the_burn_before_the_split() {
    let (mut history, units) = minted();
    let mut burn = history.burn_transitions(units, MINTED, Some(MINTED / 4), None);
    burn.reverse();
    history.commit(burn, vec![units.outpoint], vec![gen::dust(9)]);
    let err = error_of(validate(&history.consignment()));
    assert!(err.contains("cannot be found"), "{err}");
}

/// A mint, then a transfer that splits the units into two halves on vout 1
/// and vout 2 of its witness tx.
fn minted_in_halves() -> (History, [Utxo; 2]) {
    let (history, units) = minted();
    split_in_halves(history, units)
}

/// A transfer that splits `units` (holding `MINTED`) into two halves on vout 1
/// and vout 2 of its witness tx.
fn split_in_halves(mut history: History, units: Utxo) -> (History, [Utxo; 2]) {
    let half = MINTED / 2;
    let split = history
        .transition("transfer")
        .add_input(
            units.opout,
            AllocatedState::from(RevealedValue::from(MINTED)),
        )
        .unwrap()
        .add_fungible_state("assetOwner", GraphSeal::with_blinded_vout(1u32, 1), half)
        .unwrap()
        .add_fungible_state("assetOwner", GraphSeal::with_blinded_vout(2u32, 2), half)
        .unwrap()
        .complete_transition()
        .unwrap();
    let split_opid = rgbstd::Operation::id(&split);
    let tx = history.commit(
        vec![split],
        vec![units.outpoint],
        vec![gen::dust(1), gen::dust(2)],
    );
    let half_at = |no: u16| Utxo {
        opout: rgbstd::Opout::new(split_opid, bfa_schema::OS_ASSET, no),
        outpoint: OutPoint::new(tx.compute_txid(), u32::from(no) + 1),
    };
    (history, [half_at(0), half_at(1)])
}

/// Two burns in one bundle: only one could ever be released.
#[test]
fn refuses_two_burns_of_one_consignment() {
    let (mut history, halves) = minted_in_halves();
    let half = MINTED / 2;
    let burns = halves
        .iter()
        .map(|units| history.burn_transition(*units, half, Some(half), None))
        .collect();
    let inputs = halves.iter().map(|units| units.outpoint).collect();
    history.commit(burns, inputs, vec![gen::dust(3)]);
    let err = error_of(validate(&history.consignment()));
    assert!(err.contains("2 burns"), "{err}");
}

/// rgb-lib's burn shape: the burn and a companion transfer in one bundle.
/// In either order, both walks settle the burn and the group holds both.
#[test]
fn settles_the_burn_beside_a_companion_transfer_in_either_order() {
    for burn_first in [true, false] {
        let (mut history, [kept, burned]) = minted_in_halves();
        let half = MINTED / 2;
        let transfer = history
            .transition("transfer")
            .add_input(kept.opout, AllocatedState::from(RevealedValue::from(half)))
            .unwrap()
            .add_fungible_state("assetOwner", GraphSeal::with_blinded_vout(1u32, 3), half)
            .unwrap()
            .complete_transition()
            .unwrap();
        let burn =
            history.burn_transition(burned, half, Some(half), Some(gen::burn_reason_for(PAYEE)));
        let burn_opid = rgbstd::Operation::id(&burn);
        let bundle = if burn_first {
            vec![burn, transfer]
        } else {
            vec![transfer, burn]
        };
        let tx = history.commit(
            bundle,
            vec![kept.outpoint, burned.outpoint],
            vec![gen::dust(3)],
        );

        let validated = validate(&history.consignment()).expect("burn and transfer");
        let last = validated
            .settling_transition
            .clone()
            .expect("the settling burn");
        assert_eq!(
            last.op_id,
            gen::opid_bytes(burn_opid),
            "burn first: {burn_first}"
        );
        assert_eq!(last.burned_asset_amount, Some(half));
        assert_eq!(last.burn_reason, Some(gen::burn_reason_for(PAYEE)));
        let bundles = summary::terminal_bundles(&history.consignment()).unwrap();
        let [(witness, transitions)] = bundles.as_slice() else {
            panic!("one terminal bundle");
        };
        assert_eq!(*witness, tx.compute_txid());
        assert_eq!(transitions.len(), 2);
    }
}

/// A burn that spends no asset units (here a mint right) cannot declare any
/// burned. The same burn without `burnedAsset` is valid.
#[test]
fn refuses_a_burn_with_no_asset_inputs() {
    for burned in [Some(1_000u64), None] {
        let mut history = issue();
        let right = history.genesis_right(0, right_utxo());
        let mut burn = history
            .transition("burn")
            .add_input(right.opout, AllocatedState::Void)
            .unwrap();
        if let Some(burned) = burned {
            burn = burn
                .add_global_state("burnedAsset", rgbstd::Amount::from(burned))
                .unwrap();
        }
        let burn = burn.complete_transition().unwrap();
        history.commit(vec![burn], vec![right.outpoint], vec![gen::dust(5)]);
        let result = validate(&history.consignment());
        match burned {
            Some(_) => {
                let err = error_of(result);
                let errno = format!("Some({})", schemata::ERRNO_BURN_MISMATCH);
                assert!(err.contains(&errno), "{err}");
            }
            None => {
                result.expect("burning the right alone is valid");
            }
        }
    }
}

// ===== mint anchors =====

/// The mint a PSBT signs: its anchor is in the last bundle, it consumes its
/// right, and the right's seal is what the bundle closes.
#[test]
fn reads_a_mint_and_its_anchor() {
    let mut history = issue();
    let right = history.genesis_right(0, right_utxo());
    let recipient = GraphSeal::with_blinding(gen::outpoint(0xC0, 0).txid, 0u32, 7);
    let secret = recipient.to_secret_seal();
    let mint = history.mint(
        right,
        MINTED,
        90,
        BuilderSeal::Concealed(secret),
        vec![],
        vec![gen::dust(1)],
    );
    let bytes = history.consignment();

    let seen = RefCell::new(Vec::new());
    let record = |anchors: &[MintAnchor]| {
        seen.borrow_mut().extend_from_slice(anchors);
        bind_all(anchors)
    };
    let validated = validate_bound(&bytes, Some(&record)).expect("the mint is valid");

    assert_eq!(
        *seen.borrow(),
        vec![MintAnchor {
            opid: gen::opid_bytes(mint.opid),
            lock_id: lock_id(mint.opid, mint.tx.compute_txid()),
            amount: MINTED,
            before_block: 90,
        }]
    );
    let last = validated.settling_transition.unwrap();
    assert_eq!(last.transition_type, TypeOfTransition::Mint);
    // rgb-lib's report of the mint: its units on one blinded seal.
    let inspection = summary::terminal_inspection(&bytes);
    let [minted] = inspection.witnesses[0].operations[0].transitions.as_slice() else {
        panic!("one mint");
    };
    let [leg] = minted.outputs.as_slice() else {
        panic!("one asset leg");
    };
    assert_eq!(leg.assignment, Assignment::Fungible(MINTED));
    assert!(leg.is_concealed);
}

/// A mint of `MINTED` on `right`, to vout 2 of a witness tx that also spends
/// `fee_inputs`.
fn mint_spending(right: Utxo, fee_inputs: Vec<OutPoint>) -> History {
    let mut history = issue();
    let to = BuilderSeal::from(GraphSeal::with_blinded_vout(2u32, 7));
    history.mint(
        right,
        MINTED,
        90,
        to,
        fee_inputs,
        vec![gen::dust(1), gen::dust(2)],
    );
    history
}

/// Consensus refuses a mint whose witness tx does not spend the UTXO of its
/// right. So every tx that commits a mint spends that one UTXO, and only one
/// of them can confirm. `last_closed_seals` relies on it.
#[test]
fn refuses_a_mint_witness_tx_that_does_not_spend_the_mint_right() {
    let right = issue().genesis_right(0, right_utxo());
    let elsewhere = Utxo {
        outpoint: gen::outpoint(0xEE, 0),
        ..right
    };
    let err = error_of(validate(&mint_spending(elsewhere, vec![]).consignment()));
    assert!(err.contains("does not closes seal"), "{err}");
    assert!(err.contains(&right_utxo().to_string()), "{err}");
}

/// Control: the fee inputs of the mint witness tx do not matter.
#[test]
fn a_mint_witness_tx_may_spend_any_fee_input() {
    let right = issue().genesis_right(0, right_utxo());
    for fee in [gen::outpoint(0xF1, 0), gen::outpoint(0xF2, 3)] {
        validate(&mint_spending(right, vec![fee]).consignment())
            .expect("a different fee input keeps the mint valid");
    }
}

/// A build with no binder refuses any mint ancestry; it never confirms an
/// anchor blind, and never panics in `finalize`.
#[test]
fn refuses_mint_anchors_without_a_binder() {
    let err = error_of(validate_bound(&burn_bytes(), None));
    assert!(err.contains("no lock binder"), "{err}");
}

/// Every anchor needs exactly its own lock: one too few, one too many, or one
/// for another amount is refused.
#[test]
fn refuses_locks_that_do_not_match_the_anchors_one_for_one() {
    let bytes = burn_bytes();
    let none = |_: &[MintAnchor]| {
        Ok(BoundAnchors {
            evm_chain_id: EVM_CHAIN_ID,
            locks: vec![],
        })
    };
    let extra = |anchors: &[MintAnchor]| {
        let mut bound = bind_all(anchors)?;
        if let Some(anchor) = anchors.first() {
            bound.locks.push(VerifiedLock {
                lock_id: [0x77; 32],
                ..lock_for(anchor)
            });
        }
        Ok(bound)
    };
    let other_amount = |anchors: &[MintAnchor]| {
        let mut bound = bind_all(anchors)?;
        if let Some(lock) = bound.locks.first_mut() {
            lock.minted += 1;
        }
        Ok(bound)
    };
    let binders: [AnchorBinder<'_>; 3] = [&none, &extra, &other_amount];
    for bind in binders {
        let err = error_of(validate_bound(&bytes, Some(bind)));
        assert!(err.contains("exactly its own lock"), "{err}");
    }
}

/// Binds every anchor to a lock keyed by `key` instead of its lockId.
fn bind_keyed_by(
    key: impl Fn(&MintAnchor) -> [u8; 32],
) -> impl Fn(&[MintAnchor]) -> Result<BoundAnchors> {
    move |anchors| {
        let mut bound = bind_all(anchors)?;
        for (lock, anchor) in bound.locks.iter_mut().zip(anchors) {
            lock.lock_id = key(anchor);
        }
        Ok(bound)
    }
}

/// The claim names `LockId(opid, witness txid)`: a lock under the bare OpId,
/// or under the same OpId in another tx, backs nothing.
#[test]
fn refuses_a_lock_not_keyed_by_the_mint_lock_id() {
    let bytes = burn_bytes();
    let other_tx = bitcoin::Txid::from_byte_array([0x42; 32]);
    let bare_opid = bind_keyed_by(|a| a.opid);
    let in_other_tx = bind_keyed_by(|a| lock_id(rgbstd::OpId::from(a.opid), other_tx));
    let binders: [AnchorBinder<'_>; 2] = [&bare_opid, &in_other_tx];
    for bind in binders {
        let err = error_of(validate_bound(&bytes, Some(bind)));
        assert!(err.contains("exactly its own lock"), "{err}");
    }
}

/// The two upstream vectors (rgb-ops 0.11.2-rc.2 `claim.rs`). The txid bytes are in
/// internal order, and the digest is the ABI word with no byte reversal.
#[test]
fn lock_id_matches_the_upstream_vectors() {
    let opid = rgbstd::OpId::from(std::array::from_fn::<u8, 32, _>(|i| i as u8));
    let txid = bitcoin::Txid::from_byte_array(std::array::from_fn(|i| 32 + i as u8));
    assert_eq!(
        txid.to_string(),
        "3f3e3d3c3b3a393837363534333231302f2e2d2c2b2a29282726252423222120"
    );
    let zero = (
        rgbstd::OpId::from([0u8; 32]),
        bitcoin::Txid::from_byte_array([0; 32]),
    );
    let cases = [
        (
            (opid, txid),
            "1ce683c92fdfb3ef54e39c7b461e731dad02cd240b366441f34a2c2e849a9876",
        ),
        (
            zero,
            "9b30b6d0fcafbb02dea72ca6f0a1829fe643dfc3ea394df702d96688ff3906a9",
        ),
    ];
    for ((opid, txid), expected) in cases {
        assert_eq!(hex::encode(lock_id(opid, txid)), expected);
        assert_eq!(gen::lock_id_bytes(opid, txid), lock_id(opid, txid));
    }
}

/// The bound chain id must be the genesis one, or rgb-lib's checked resolver
/// refuses before it confirms anything.
#[test]
fn refuses_locks_bound_on_another_chain() {
    let asked = RefCell::new(0);
    let other_chain = |anchors: &[MintAnchor]| {
        *asked.borrow_mut() += anchors.len();
        Ok(BoundAnchors {
            evm_chain_id: 1,
            ..bind_all(anchors)?
        })
    };
    let err = error_of(validate_bound(&burn_bytes(), Some(&other_chain)));
    assert!(err.contains("bound on EVM chain 1"), "{err}");
    assert!(
        err.contains(&format!("lives on chain {EVM_CHAIN_ID}")),
        "{err}"
    );
    assert_eq!(*asked.borrow(), 0, "no anchor is bound on the wrong chain");
}

/// Two mints on two genesis rights, then one burn of both.
fn burn_of_two_mints() -> History {
    let outpoints = vec![right_utxo(), gen::outpoint(0xA1, 0)];
    let mut history = History::issue(Issue::new(EVM_CHAIN_ID, BRIDGE, outpoints.clone()));
    let rights = [0, 1].map(|no| history.genesis_right(no, outpoints[usize::from(no)]));
    let units = rights.map(|right| history.mint_owned(right, MINTED, 90));
    let mut burn = history.transition("burn");
    for unit in &units {
        burn = burn
            .add_input(
                unit.opout,
                AllocatedState::from(RevealedValue::from(MINTED)),
            )
            .unwrap();
    }
    let burn = burn
        .add_global_state("burnedAsset", rgbstd::Amount::from(2 * MINTED))
        .unwrap()
        .complete_transition()
        .unwrap();
    let inputs = units.iter().map(|unit| unit.outpoint).collect();
    history.commit(vec![burn], inputs, vec![gen::dust(4)]);
    history
}

/// rgb-lib asks the binder once with no anchor, for the pins and the chain
/// id, then once for each mint of the history.
#[test]
fn the_binder_is_asked_once_for_the_pins_and_once_per_mint() {
    let history = burn_of_two_mints();
    let calls = RefCell::new(Vec::new());
    let record = |anchors: &[MintAnchor]| {
        calls.borrow_mut().push(anchors.to_vec());
        bind_all(anchors)
    };
    let validated = validate_bound(&history.consignment(), Some(&record)).unwrap();
    let calls = calls.into_inner();
    assert_eq!(calls.len(), 3, "{calls:?}");
    assert!(calls[0].is_empty());
    let mut asked: Vec<[u8; 32]> = calls[1..].iter().map(|c| c[0].lock_id).collect();
    asked.sort();
    let mut minted: Vec<[u8; 32]> = history.mints.iter().map(gen::Mint::lock_id).collect();
    minted.sort();
    assert_eq!(asked, minted);
    assert!(calls[1..].iter().all(|c| c.len() == 1));
    assert_eq!(validated.mint_locks.len(), 2);
}

/// The locks must be the anchors one for one: a missing, an extra or a twice
/// bound pair is refused.
#[test]
fn check_bijection_refuses_a_missing_extra_or_repeated_lock() {
    let anchor = |n: u8| MintAnchor {
        opid: [n; 32],
        lock_id: [n + 0x10; 32],
        amount: MINTED,
        before_block: 90,
    };
    let anchors = [anchor(1), anchor(2)];
    let locks: Vec<VerifiedLock> = anchors.iter().map(lock_for).collect();
    check_bijection(&anchors, &locks).unwrap();
    let cases: [(&[MintAnchor], Vec<VerifiedLock>); 3] = [
        (&anchors, locks[..1].to_vec()),
        (&anchors[..1], locks.clone()),
        (
            &[anchor(1), anchor(1)],
            vec![locks[0].clone(), locks[0].clone()],
        ),
    ];
    for (anchors, locks) in cases {
        let err = check_bijection(anchors, &locks).unwrap_err().to_string();
        assert!(err.contains("exactly its own lock"), "{err}");
    }
}

// ===== the flat summary =====

/// The settling transition is the one burn the terminal bundles hold, with the
/// witness of its own bundle, whichever bundle that is. Two burns are refused,
/// and without a burn the last transition read settles, which the flow check
/// then refuses.
#[test]
fn settling_summary_takes_the_one_burn_of_the_terminal_bundles() {
    use super::consensus::settling_summary;
    let txid = |b: u8| bitcoin::Txid::from_byte_array([b; 32]);
    let of = |ty| transition_summary(&inspected_transition(ty)).unwrap();
    let transfer = of(TypeOfTransition::Transfer);
    let burn = of(TypeOfTransition::Burn);

    assert!(settling_summary(&[]).unwrap().is_none());

    for burn_first in [true, false] {
        let groups = if burn_first {
            vec![
                (txid(1), vec![burn.clone()]),
                (txid(2), vec![transfer.clone()]),
            ]
        } else {
            vec![
                (txid(1), vec![transfer.clone()]),
                (txid(2), vec![burn.clone()]),
            ]
        };
        let (witness, settling) = settling_summary(&groups).unwrap().unwrap();
        assert_eq!(settling.transition_type, TypeOfTransition::Burn);
        assert_eq!(witness, txid(if burn_first { 1 } else { 2 }));
    }

    let two_burns = vec![(txid(1), vec![burn.clone()]), (txid(2), vec![burn.clone()])];
    let err = settling_summary(&two_burns).unwrap_err().to_string();
    assert!(err.contains("2 burns"), "{err}");

    let no_burn = vec![
        (txid(1), vec![transfer.clone()]),
        (txid(2), vec![transfer.clone(), transfer.clone()]),
    ];
    let (witness, settling) = settling_summary(&no_burn).unwrap().unwrap();
    assert_eq!(settling.transition_type, TypeOfTransition::Transfer);
    assert_eq!(witness, txid(2));
}

/// The display-order txid of the witness the inspected transitions sit in.
const WITNESS: [u8; 32] = [0x77; 32];

/// The OpId the inspected transitions carry.
const OPID: [u8; 32] = [0xa6; 32];

fn inspected_transition(ty: TypeOfTransition) -> RgbTransitionInfo {
    RgbTransitionInfo {
        r#type: ty,
        opid: hex::encode(OPID),
        inputs: vec![],
        outputs: vec![],
        globals: vec![],
        metadata: vec![],
    }
}

/// The summary holds the 32 bytes of the OpId rgb-lib reports as hex, and an
/// id that is not 32 bytes of hex refuses.
#[test]
fn transition_summary_refuses_an_op_id_that_is_not_32_bytes_of_hex() {
    let good = inspected_transition(TypeOfTransition::Burn);
    assert_eq!(transition_summary(&good).unwrap().op_id, OPID);
    let hex_id = hex::encode(OPID);
    for bad in [
        format!("0x{hex_id}"),
        hex_id[..62].to_string(),
        format!("{hex_id}00"),
        format!("{}zz", &hex_id[..62]),
        String::new(),
    ] {
        let t = RgbTransitionInfo {
            opid: bad.clone(),
            ..inspected_transition(TypeOfTransition::Burn)
        };
        let err = transition_summary(&t).unwrap_err().to_string();
        assert!(err.contains("opid"), "{bad:?}: {err}");
    }
}

/// The `burnReason` must be 32 bytes of hex.
#[test]
fn transition_summary_refuses_a_burn_reason_that_is_not_32_bytes() {
    use rgb_lib::no_wallet::TransitionGlobal;
    let with = |reason: String| RgbTransitionInfo {
        globals: vec![
            TransitionGlobal::BurnedAsset(7),
            TransitionGlobal::BurnReason(reason),
        ],
        ..inspected_transition(TypeOfTransition::Burn)
    };
    let read = transition_summary(&with(hex::encode([0xab; 32]))).unwrap();
    assert_eq!(read.burned_asset_amount, Some(7));
    assert_eq!(read.burn_reason, Some([0xab; 32]));
    for bad in ["abcd".to_string(), "zz".repeat(32), "ab".repeat(33)] {
        let err = transition_summary(&with(bad)).unwrap_err().to_string();
        assert!(err.contains("not 32 bytes of hex"), "{err}");
    }
}

/// Each inspected type reads as the BFA schema id rgb-lib maps it from.
#[test]
fn transition_summary_keeps_the_schema_transition_type() {
    for ty in [
        bfa_schema::TS_TRANSFER,
        bfa_schema::TS_INFLATION,
        bfa_schema::TS_BURN,
        bfa_schema::TS_LINK,
        bfa_schema::TS_MINT,
        bfa_schema::TS_PROPAGATE,
        bfa_schema::TS_TRANSFER_INFLATION,
        bfa_schema::TS_TRANSFER_LINK,
    ] {
        let t = inspected_transition(bfa_schema::type_of(ty));
        let summary = transition_summary(&t).unwrap();
        assert_eq!(summary.transition_type, bfa_schema::type_of(ty), "{ty}");
    }
}

/// A BFA `mint` is the only mint shape, and a signing shape only in the
/// mint/burn flow. The ids are the schema's, which `bfa_schema::tests` pins.
#[test]
fn mint_transitions_are_the_only_mint_shape() {
    assert_eq!(bfa_schema::type_of(8013), TypeOfTransition::Mint);
    assert_eq!(bfa_schema::type_of(10000), TypeOfTransition::Transfer);
    assert_eq!(bfa_schema::type_of(8010), TypeOfTransition::Burn);
    assert!(super::super::flow::is_signing_transition(
        rgb_lib::TypeOfTransition::Mint
    ));
    assert!(!super::super::flow::is_signing_transition(
        rgb_lib::TypeOfTransition::Propagate
    ));
}

// ===== the validator =====

#[test]
fn rejects_unknown_network() {
    let err = RgbValidator::new("foonet").unwrap_err();
    assert!(err.to_string().contains("unknown bitcoin network"));
}

#[test]
fn maps_each_network_to_its_rgb_chain_net() {
    for (network, prefix) in [
        ("bitcoin", "bc"),
        ("testnet4", "tb4"),
        ("signet", "sb"),
        ("signetcustom", "sbc"),
        ("regtest", "bcrt"),
    ] {
        let v = RgbValidator::new(network).unwrap();
        assert_eq!(v.chain_net.prefix(), prefix, "{network}");
    }
}

#[test]
fn refuses_genesis_on_another_bitcoin_network() {
    let bytes = issue().consignment();
    let asset = asset_of(&bytes);
    let chain = mined(&[]);
    let validate = |network| {
        RgbValidator::new(network).unwrap().validate_consignment(
            &bytes,
            Some(&bind_all),
            &chain,
            &open_lists(&asset),
        )
    };
    validate("regtest").unwrap();
    let err = error_of(validate("testnet4"));
    assert!(
        err.contains("contract chain-network pair doesn't match"),
        "{err}"
    );
}

/// The rgb-lib report of a valid transfer, as it gives it for `bytes`.
fn rgb_lib_report(bytes: &[u8]) -> rgb_lib::no_wallet::ConsignmentValidation {
    let transfer = rgbstd::containers::Transfer::load(std::io::Cursor::new(bytes)).unwrap();
    rgb_lib::no_wallet::ConsignmentValidation {
        consignment_id: transfer.consignment_id().to_string(),
        is_transfer: true,
        asset_id: asset_of(bytes),
        asset_schema: rgb_lib::AssetSchema::Bfa,
        safe_height: None,
        witnesses: vec![],
        warnings: vec![],
        inspection: None,
    }
}

/// rgb-lib must have validated a transfer, and any warning refuses.
#[test]
fn an_rgb_lib_report_of_a_contract_or_with_a_warning_is_refused() {
    use super::consensus::check_validation;
    use rgb_lib::no_wallet::ValidationWarning;
    let bytes = burn_bytes();
    check_validation(&rgb_lib_report(&bytes)).unwrap();
    let contract = rgb_lib::no_wallet::ConsignmentValidation {
        is_transfer: false,
        ..rgb_lib_report(&bytes)
    };
    let err = check_validation(&contract).unwrap_err().to_string();
    assert!(err.contains("not a transfer"), "{err}");
    for warning in [
        ValidationWarning::InvalidSpvProof {
            bundle_id: "b".into(),
            txid: "t".into(),
        },
        ValidationWarning::Other {
            details: "d".into(),
        },
        ValidationWarning::UnsafeHistory {
            txids: vec!["t".into()],
        },
    ] {
        let warned = rgb_lib::no_wallet::ConsignmentValidation {
            warnings: vec![warning],
            ..rgb_lib_report(&bytes)
        };
        let err = check_validation(&warned).unwrap_err().to_string();
        assert!(err.contains("with the warning"), "{err}");
    }
}

/// The block of a witness is the one rgb-lib reports for it. A witness that is
/// not mined, or mined without the hash of its block, refuses.
#[test]
fn a_witness_rgb_lib_reports_without_its_block_is_refused() {
    use super::consensus::witness_blocks;
    use rgb_lib::no_wallet::{ValidatedWitness, WitnessValidationStatus};
    let bytes = burn_bytes();
    let block_hash = mined(&witness_ids(&bytes)).headers[&1].block_hash();
    let report = |status| rgb_lib::no_wallet::ConsignmentValidation {
        witnesses: vec![ValidatedWitness {
            txid: hex::encode(WITNESS),
            status,
            from_consignment: false,
        }],
        ..rgb_lib_report(&bytes)
    };
    let refusal = |status| witness_blocks(&report(status)).unwrap_err().to_string();
    let mined_in = |block_hash: Option<String>| WitnessValidationStatus::Mined {
        height: 1,
        timestamp: 0,
        block_hash,
    };

    // rgb-lib writes the hash as an explorer shows it.
    let placed = witness_blocks(&report(mined_in(Some(block_hash.to_string())))).unwrap();
    assert_eq!(
        placed,
        vec![WitnessBlock {
            txid: WITNESS,
            height: 1,
            hash: block_hash.to_byte_array(),
        }]
    );

    let err = refusal(mined_in(None));
    assert!(err.contains("without the hash of the block"), "{err}");
    for bad in [
        String::new(),
        "abcd".to_string(),
        "zz".repeat(32),
        "ab".repeat(33),
    ] {
        let err = refusal(mined_in(Some(bad)));
        assert!(err.contains("not a block hash"), "{err}");
    }
    for status in [
        WitnessValidationStatus::Tentative,
        WitnessValidationStatus::Ignored,
        WitnessValidationStatus::Archived,
    ] {
        let err = refusal(status);
        assert!(err.contains("not mined"), "{err}");
    }
}

/// rgb-lib must refuse a burn that carries `burnedAsset` or `burnReason`
/// twice. The pinned BFA schema allows a burn at most one of each, and the
/// enclave reads the two globals without counting them, so this fails if
/// rgb-lib stops validating the count.
#[test]
fn rgb_lib_refuses_a_burn_that_carries_a_global_twice() {
    use rgbstd::stl::BurnReason;
    let reason = || {
        BurnReason::from(amplify::Bytes32::from_byte_array(gen::burn_reason_for(
            PAYEE,
        )))
    };
    for twice in ["burnedAsset", "burnReason"] {
        let (mut history, units) = minted();
        let mut burn = history
            .transition("burn")
            .add_input(
                units.opout,
                AllocatedState::from(RevealedValue::from(MINTED)),
            )
            .unwrap()
            .add_global_state("burnedAsset", rgbstd::Amount::from(MINTED))
            .unwrap()
            .add_global_state("burnReason", reason())
            .unwrap();
        burn = match twice {
            "burnedAsset" => burn.add_global_state("burnedAsset", rgbstd::Amount::from(MINTED)),
            _ => burn.add_global_state("burnReason", reason()),
        }
        .unwrap();
        let burn = burn.complete_transition().unwrap();
        history.commit(vec![burn], vec![units.outpoint], vec![gen::dust(3)]);
        let err = error_of(validate(&history.consignment()));
        assert!(
            err.contains("invalid number of global state entries"),
            "{twice}: {err}"
        );
    }
}

/// rgb-lib validates a contract consignment too, and the enclave signs only
/// for a transfer: the contract file of a valid asset is refused.
#[test]
fn refuses_a_contract_consignment() {
    use rgbstd::containers::{ConsignmentExt, Contract};
    let (history, _) = minted();
    let transfer = history.as_transfer();
    let asset = transfer.contract_id().to_string();
    let contract = Contract {
        version: transfer.version,
        transfer: false,
        genesis: transfer.genesis.clone(),
        // A contract file carries the genesis alone.
        bundles: Default::default(),
    };
    let mut bytes = Vec::new();
    contract.save(&mut bytes).unwrap();
    let chain = mined(&[]);
    let result =
        validator().validate_consignment(&bytes, Some(&bind_all), &chain, &open_lists(&asset));
    let err = error_of(result);
    assert!(err.contains("not a transfer"), "{err}");
}

/// The settling transition validation returns is the one of the file's
/// terminal bundles: rgb-lib reports, with the validation, the inspection it
/// makes of the same file on its own.
#[test]
fn the_validated_settling_transition_is_the_one_of_the_terminal_bundles() {
    use super::consensus::settling_summary;
    let bytes = burn_bytes();
    let validated = validate(&bytes).unwrap();
    let inspected = summary::terminal_bundles(&bytes).unwrap();
    let (witness, settling) = settling_summary(&inspected).unwrap().unwrap();
    assert_eq!(validated.settling_witness_txid, Some(witness));
    assert_eq!(validated.settling_transition, Some(settling));
}

/// The split-burn shape has one terminal bundle, and its burn settles.
#[test]
fn the_settling_transition_is_the_burn_of_the_terminal_bundle() {
    use super::consensus::settling_summary;
    let inspected = summary::terminal_bundles(&burn_bytes()).unwrap();
    assert_eq!(inspected.len(), 1, "the burn is the one terminal operation");
    let (witness, settling) = settling_summary(&inspected).unwrap().unwrap();
    assert_eq!(settling.transition_type, TypeOfTransition::Burn);
    assert_eq!(settling.burned_asset_amount, Some(60_000));
    assert_eq!(witness, inspected[0].0);
}

/// The rgb-lib refusals no resolver of ours can raise still read as what they
/// mean for a release.
#[test]
fn each_rgb_lib_refusal_names_what_failed() {
    use super::consensus::validation_error;
    use rgb_lib::Error as E;
    let list = RejectListContract {
        chain_id: EVM_CHAIN_ID,
        address: LIST,
    };
    let cases = [
        (E::MintLockNotFound { opid: "op".into() }, "no bound lock"),
        (E::NoClaimResolver, "no lock binder"),
        (E::NoRejectListResolver, "cannot read it"),
        (
            E::ConsignmentRejected { opouts: vec![] },
            "Consignment rejected by the reject list",
        ),
        (
            E::EvmChainIdMismatch {
                expected: 1,
                actual: 2,
            },
            "bound on EVM chain 2",
        ),
        (
            E::ConsignmentValidationFailed {
                details: "bad".into(),
            },
            "RGB consignment validation failed",
        ),
        (
            E::RgbInspection {
                details: "bad".into(),
            },
            "could not inspect the consignment it validated",
        ),
    ];
    for (e, expected) in cases {
        let err = validation_error(e, Some(&list)).to_string();
        assert!(err.contains(expected), "{err}");
    }
    let rejected = validation_error(E::ConsignmentRejected { opouts: vec![] }, Some(&list));
    assert!(
        rejected.to_string().contains(&hex::encode(LIST)),
        "{rejected}"
    );
}

/// The reject refusal counts the rejected origins and names only the first:
/// a wide burn can reject thousands, and the gateway returns the whole text.
#[test]
fn a_reject_refusal_names_one_rejected_origin_of_many() {
    use super::consensus::validation_error;
    let opouts = ["a/4000/0", "b/4000/1", "c/4000/2"]
        .map(String::from)
        .to_vec();
    let err = validation_error(rgb_lib::Error::ConsignmentRejected { opouts }, None).to_string();
    assert!(
        err.contains("3 rejected opouts, the first a/4000/0"),
        "{err}"
    );
    assert!(
        !err.contains("b/4000/1") && !err.contains("c/4000/2"),
        "{err}"
    );
    assert!(err.contains(REJECT_LIST_REFUSAL), "{err}");
}

/// A failure a resolver recorded refuses, even when rgb-lib returned Ok past it.
#[test]
fn a_recorded_resolver_failure_wins_over_rgb_libs_result() {
    use super::consensus::resolver_failure_first;
    let recorded = || {
        Some(crate::error::EnclaveError::CrossCheck(
            "the list read failed".into(),
        ))
    };
    for rgb_lib in [Ok(()), Err(rgb_lib::Error::NoRejectListResolver)] {
        let err = resolver_failure_first(rgb_lib, recorded(), None).unwrap_err();
        assert!(err.to_string().contains("the list read failed"), "{err}");
    }
    resolver_failure_first(Ok(()), None, None).unwrap();
    let err = resolver_failure_first::<()>(Err(rgb_lib::Error::NoRejectListResolver), None, None);
    assert!(err.unwrap_err().to_string().contains("cannot read it"));
}

// ===== on-chain witnesses =====

/// A mint, a transfer of all of it, then a burn of the moved units.
fn burn_after_transfer() -> Vec<u8> {
    let (mut history, units) = minted();
    let moved = history.transfer(units, MINTED);
    history.burn(
        moved,
        MINTED,
        Some(MINTED),
        Some(gen::burn_reason_for(PAYEE)),
    );
    history.consignment()
}

/// A rights send of the genesis right, then a mint a PSBT would sign on one
/// of the new rights.
fn mint_after_a_rights_send() -> Vec<u8> {
    let mut history = issue();
    let right = history.genesis_right(0, right_utxo());
    let rights = history.duplicate_right(right, 2);
    history.mint_owned(rights[0], MINTED, 90);
    history.consignment()
}

/// `bytes` with each bundle's SPV proof passed through `change`.
fn reproven(
    bytes: &[u8],
    mut change: impl FnMut(bitcoin::Txid, &mut Option<rgbstd::validation::SpvProof>),
) -> Vec<u8> {
    let mut transfer = rgbstd::containers::Transfer::load(std::io::Cursor::new(bytes)).unwrap();
    for bundle in transfer.bundles.iter_mut() {
        change(bundle.witness_id(), &mut bundle.spv_proof);
    }
    gen::save(&transfer)
}

/// Every witness is mined, but the consignment proves all except `unproven`.
fn validate_without(bytes: &[u8], unproven: bitcoin::Txid) -> Result<ValidatedConsignment> {
    let chain = mined(&witness_ids(bytes));
    let bytes = reproven(bytes, |txid, proof| {
        if txid == unproven {
            *proof = None;
        }
    });
    validator().validate_consignment(
        &bytes,
        Some(&bind_all),
        &chain,
        &open_lists(&asset_of(&bytes)),
    )
}

fn display_bytes(txid: bitcoin::Txid) -> [u8; 32] {
    let mut bytes = bitcoin::hashes::Hash::to_byte_array(txid);
    bytes.reverse();
    bytes
}

#[test]
fn a_fully_mined_history_passes() {
    let bytes = burn_after_transfer();
    let validated = validate(&bytes).expect("every witness is mined");
    // The witnesses of the consignment, in display byte order, sorted.
    let mut witnesses: Vec<[u8; 32]> = witness_ids(&bytes)
        .iter()
        .map(|txid| {
            let mut display = txid.to_byte_array();
            display.reverse();
            display
        })
        .collect();
    witnesses.sort_unstable();
    assert_eq!(witnesses.len(), 3);
    let placed: Vec<[u8; 32]> = validated.witness_blocks.iter().map(|b| b.txid).collect();
    assert_eq!(placed, witnesses);
    // Each witness is placed in the block the generator proved it in.
    let chain = mined(&witness_ids(&bytes));
    let mut heights = Vec::new();
    for block in &validated.witness_blocks {
        let header = chain.headers[&block.height];
        assert_eq!(block.hash, header.block_hash().to_byte_array());
        heights.push(block.height);
    }
    assert_eq!(heights, vec![1, 2, 3]);
}

/// Two conflicting off-chain transfers are each valid alone. Only the mined
/// one may back a burn.
#[test]
fn burn_path_refuses_an_unmined_transfer_in_the_history() {
    let bytes = burn_after_transfer();
    let transfer = witness_ids(&bytes)[1];
    let err = error_of(validate_without(&bytes, transfer));
    assert!(err.contains("not proven on chain"), "{err}");
    assert!(err.contains(&transfer.to_string()), "{err}");
}

/// The send is history, and the mint consumes the right it made.
#[test]
fn accepts_a_mint_on_a_right_from_a_rights_send() {
    let validated = validate(&mint_after_a_rights_send()).expect("the history is valid");
    assert_eq!(validated.mint_locks.len(), 1);
}

/// The burn itself needs its proof too: the burn path allows no unmined tx.
#[test]
fn burn_path_refuses_an_unmined_burn_witness() {
    let bytes = burn_bytes();
    let burn = *witness_ids(&bytes).last().unwrap();
    let err = error_of(validate_without(&bytes, burn));
    assert!(err.contains("not proven on chain"), "{err}");
}

/// The enclave checks a proof only against a header of its own chain.
#[test]
fn a_proof_at_a_height_the_enclave_has_no_header_for_is_refused() {
    let bytes = burn_bytes();
    let chain = mined(&witness_ids(&bytes));
    let burn = *witness_ids(&bytes).last().unwrap();
    let bytes = reproven(&bytes, |txid, proof| {
        if txid == burn {
            proof.as_mut().unwrap().block_height = std::num::NonZeroU32::new(900_000).unwrap();
        }
    });
    let err = error_of(validator().validate_consignment(
        &bytes,
        Some(&bind_all),
        &chain,
        &open_lists(&asset_of(&bytes)),
    ));
    assert!(err.contains("no header at height 900000"), "{err}");
}

/// A proof that does not lead to the enclave's header proves nothing, and the
/// enclave looks no transaction up in its place.
#[test]
fn a_proof_that_does_not_hold_against_the_enclave_header_is_refused() {
    use bitcoin::hashes::Hash;
    let bytes = burn_bytes();
    let chain = mined(&witness_ids(&bytes));
    let burn = *witness_ids(&bytes).last().unwrap();
    let bytes = reproven(&bytes, |txid, proof| {
        if txid == burn {
            let proof = proof.as_mut().unwrap();
            proof.pos = 1;
            proof.merkle = amplify::confinement::Confined::try_from(vec![
                bitcoin::TxMerkleNode::from_byte_array([0x5a; 32]),
            ])
            .unwrap();
        }
    });
    let err = error_of(validator().validate_consignment(
        &bytes,
        Some(&bind_all),
        &chain,
        &open_lists(&asset_of(&bytes)),
    ));
    assert!(err.contains("not proven on chain"), "{err}");
    assert!(err.contains(&burn.to_string()), "{err}");
}

/// A header source that serves a block above its safe height: rgb-lib's own
/// depth warning refuses the history.
#[test]
fn a_witness_above_the_safe_height_is_refused() {
    struct Shallow(MinedBlocks);
    impl BuriedHeaders for Shallow {
        fn buried_header(&self, height: u32) -> Result<bitcoin::block::Header> {
            self.0.buried_header(height)
        }
        fn safe_height(&self) -> Option<std::num::NonZeroU32> {
            let safe = self.0.safe_height()?.get() - 1;
            std::num::NonZeroU32::new(safe)
        }
    }
    let bytes = burn_bytes();
    let chain = Shallow(mined(&witness_ids(&bytes)));
    let err = error_of(validator().validate_consignment(
        &bytes,
        Some(&bind_all),
        &chain,
        &open_lists(&asset_of(&bytes)),
    ));
    assert!(err.contains("UnsafeHistory"), "{err}");
}

/// A failing header source, binder or list reader refuses with its own
/// error; none of them is ever read as a pass.
#[test]
fn a_failing_resolver_refuses_with_its_own_error() {
    struct Down;
    impl BuriedHeaders for Down {
        fn buried_header(&self, _: u32) -> Result<bitcoin::block::Header> {
            Err(not_ready("headers"))
        }
        fn safe_height(&self) -> Option<std::num::NonZeroU32> {
            None
        }
    }
    let binder = |_: &[MintAnchor]| -> Result<BoundAnchors> { Err(not_ready("binder")) };
    let reader = |_: &RejectListContract| -> Result<RejectListLog> { Err(not_ready("reader")) };
    let bytes = listed_burn().0.consignment();
    let read_failing = ListAccess {
        asset_id: &asset_of(&bytes),
        read: Some(&reader),
    };
    let chain = mined(&witness_ids(&bytes));
    let v = validator();
    let headers_down = v.validate_consignment(
        &bytes,
        Some(&bind_all),
        &Down,
        &open_lists(&asset_of(&bytes)),
    );
    assert_own_error(
        headers_down.expect_err("the header source is down"),
        "headers",
    );
    let binder_down = v.validate_consignment(
        &bytes,
        Some(&binder),
        &chain,
        &open_lists(&asset_of(&bytes)),
    );
    assert_own_error(binder_down.expect_err("the binder is down"), "binder");
    let reader_down = v.validate_consignment(&bytes, Some(&bind_all), &chain, &read_failing);
    assert_own_error(reader_down.expect_err("the reader is down"), "reader");
}

/// Two rights sends, the second spending a right of the first, then a mint
/// on a right of the second.
fn mint_after_two_rights_sends() -> Vec<u8> {
    let mut history = issue();
    let right = history.genesis_right(0, right_utxo());
    let rights = history.duplicate_right(right, 2);
    let rights = history.duplicate_right(rights[0], 2);
    history.mint_owned(rights[1], MINTED, 90);
    history.consignment()
}

/// A header source that records each height it is asked for.
struct Recording<'a> {
    chain: &'a MinedBlocks,
    asked: RefCell<Vec<u32>>,
}

impl BuriedHeaders for Recording<'_> {
    fn buried_header(&self, height: u32) -> Result<bitcoin::block::Header> {
        self.asked.borrow_mut().push(height);
        self.chain.buried_header(height)
    }

    fn safe_height(&self) -> Option<std::num::NonZeroU32> {
        self.chain.safe_height()
    }
}

/// The burn path places each witness from its own proof and header.
#[test]
fn burn_path_reads_a_header_for_every_witness() {
    let bytes = mint_after_two_rights_sends();
    let ids = witness_ids(&bytes);
    let chain = mined(&ids);
    let source = Recording {
        chain: &chain,
        asked: RefCell::new(Vec::new()),
    };
    validator()
        .validate_consignment(
            &bytes,
            Some(&bind_all),
            &source,
            &open_lists(&asset_of(&bytes)),
        )
        .unwrap();
    let mut asked = source.asked.into_inner();
    asked.sort_unstable();
    let all: Vec<u32> = (1..=u32::try_from(ids.len()).unwrap()).collect();
    assert_eq!(asked, all);
}

// ===== the asset a burn expects =====

mod pinned_asset_rule {
    use super::*;

    const PINNED: &str = "rgb:S6ei9rMO-zGFYJ8l-7y8rlZE-iwOQyCM-lNMcqy5-BcehdQk";

    fn cfg(rgb_asset_id: &str, configured: bool) -> BridgeConfig {
        BridgeConfig {
            chain_id: if configured { 1 } else { 0 },
            bridge_contract: if configured { [0x11; 20] } else { [0u8; 20] },
            rgb_asset_id: crate::config::AssetPin::parse(rgb_asset_id).unwrap(),
            gas_tx_allowed_to: None,
            ..Default::default()
        }
    }

    /// The validation expects the pin's own string, whatever else is set.
    #[test]
    fn the_expected_asset_is_the_pin() {
        for configured in [true, false] {
            let c = cfg(PINNED, configured);
            let expected = pinned_asset(&c).unwrap();
            assert!(
                std::ptr::eq(expected, c.rgb_asset_id.as_str()),
                "{configured}"
            );
        }
    }

    #[test]
    fn an_enclave_without_a_pin_refuses() {
        for configured in [true, false] {
            let err = pinned_asset(&cfg("", configured)).unwrap_err().to_string();
            assert!(
                err.contains("asset-identity pin missing"),
                "{configured}: {err}"
            );
        }
    }
}

// ===== the RGB source payload and path =====

#[cfg(rgb_to_evm)]
fn keccak(bytes: &[u8]) -> Vec<u8> {
    Keccak256::digest(bytes).to_vec()
}

/// A well-formed `RgbSource` around a generated burn. `consignment_valid` is
/// `false` on purpose: a pass proves the flag cannot override the bytes.
#[cfg(rgb_to_evm)]
fn burn_source() -> crate::proto::RgbSource {
    let consignment = burn_bytes();
    crate::proto::RgbSource {
        consignment_valid: false,
        consignment_hash: keccak(&consignment),
        consignment,
        commission: 0,
    }
}

#[cfg(rgb_to_evm)]
mod source_payload {
    use super::*;
    use crate::config::DEFAULT_MAX_CONSIGNMENT_BYTES;

    #[test]
    fn accepts_valid_consignment_hash() {
        assert!(validate_source_payload(&burn_source(), &BridgeConfig::default()).is_ok());
    }

    /// The cap is checked before the rgbstd parse.
    #[test]
    fn rejects_oversized_consignment_before_parse() {
        let mut source = burn_source();
        source.consignment = vec![0u8; DEFAULT_MAX_CONSIGNMENT_BYTES + 1];
        source.consignment_hash = keccak(&source.consignment);
        let err = validate_source_payload(&source, &BridgeConfig::default())
            .unwrap_err()
            .to_string();
        assert!(err.contains("consignment too large"), "unexpected: {err}");
    }

    #[test]
    fn accepts_consignment_at_size_cap() {
        let mut source = burn_source();
        source.consignment = vec![0u8; DEFAULT_MAX_CONSIGNMENT_BYTES];
        source.consignment_hash = keccak(&source.consignment);
        assert!(validate_source_payload(&source, &BridgeConfig::default()).is_ok());
    }

    #[test]
    fn honors_configured_consignment_cap() {
        let mut source = burn_source();
        source.consignment = vec![0u8; 200];
        source.consignment_hash = keccak(&source.consignment);
        assert!(validate_source_payload(&source, &BridgeConfig::default()).is_ok());
        let cfg = BridgeConfig {
            max_consignment_bytes: 100,
            ..BridgeConfig::default()
        };
        let err = validate_source_payload(&source, &cfg)
            .unwrap_err()
            .to_string();
        assert!(err.contains("consignment too large"), "unexpected: {err}");
    }

    #[test]
    fn rejects_empty_consignment_even_with_valid_flag() {
        let mut source = burn_source();
        source.consignment = vec![];
        source.consignment_hash = vec![];
        source.consignment_valid = true;
        let err = validate_source_payload(&source, &BridgeConfig::default()).unwrap_err();
        assert!(err.to_string().contains("requires raw consignment bytes"));
    }

    #[test]
    fn rejects_consignment_hash_mismatch_even_with_valid_flag() {
        let mut source = burn_source();
        source.consignment_hash = vec![0xDE; 32];
        source.consignment_valid = true;
        let err = validate_source_payload(&source, &BridgeConfig::default()).unwrap_err();
        assert!(err.to_string().contains("consignment hash mismatch"));
    }
}

/// The source path end to end: consensus over the consignment's SPV proofs,
/// the asset bind, then the chain check of the witness blocks.
#[cfg(rgb_to_evm)]
mod source_path {
    use super::*;
    use crate::networks::rgb::spv::HeaderChain;
    use crate::networks::ValidationContext;
    use std::sync::Mutex;

    fn pinned_config(rgb_asset_id: &str) -> BridgeConfig {
        BridgeConfig {
            chain_id: 1,
            bridge_contract: [0x11; 20],
            rgb_asset_id: crate::config::AssetPin::parse(rgb_asset_id).unwrap(),
            gas_tx_allowed_to: None,
            ..Default::default()
        }
    }

    /// The display-order txids of `ids`, as the proofs carry them.
    fn display(ids: &[bitcoin::Txid]) -> Vec<[u8; 32]> {
        ids.iter().copied().map(display_bytes).collect()
    }

    /// The chain with every witness of `consignment` mined, 6 deep.
    fn chain_of(consignment: &[u8]) -> Mutex<HeaderChain> {
        crate::test_support::chain_with_witnesses(&display(&witness_ids(consignment)), 5)
    }

    /// Runs `source` with every witness mined, 6 deep.
    fn run(
        source: &crate::proto::RgbSource,
        config: &BridgeConfig,
    ) -> Result<ValidatedConsignment> {
        run_on(source, config, &chain_of(&source.consignment))
    }

    /// Runs `source` with every witness mined, 6 deep, and the proof of
    /// `unproven` taken out of the consignment.
    fn run_without_proof(
        source: &crate::proto::RgbSource,
        config: &BridgeConfig,
        unproven: bitcoin::Txid,
    ) -> Result<ValidatedConsignment> {
        let chain = chain_of(&source.consignment);
        let consignment = reproven(&source.consignment, |txid, proof| {
            if txid == unproven {
                *proof = None;
            }
        });
        let source = crate::proto::RgbSource {
            consignment_hash: keccak(&consignment),
            consignment,
            ..source.clone()
        };
        run_on(&source, config, &chain)
    }

    fn run_on(
        source: &crate::proto::RgbSource,
        config: &BridgeConfig,
        chain: &Mutex<HeaderChain>,
    ) -> Result<ValidatedConsignment> {
        run_reading(source, config, chain, None)
    }

    fn run_reading(
        source: &crate::proto::RgbSource,
        config: &BridgeConfig,
        chain: &Mutex<HeaderChain>,
        reader: Option<RejectListReader<'_>>,
    ) -> Result<ValidatedConsignment> {
        in_context(config, chain, reader, |ctx| validate_source(source, ctx))
    }

    /// The route proof of `source` on the burn path, every witness 6 deep.
    fn route_proof(
        source: &crate::proto::RgbSource,
        config: &BridgeConfig,
    ) -> Result<crate::networks::RouteProof> {
        let chain = chain_of(&source.consignment);
        in_context(config, &chain, None, |ctx| {
            crate::networks::rgb::validate_source(source, ctx).map(|proof| proof.proof)
        })
    }

    /// Runs `check` with the burn path's services and a child of this binary.
    fn in_context<T>(
        config: &BridgeConfig,
        chain: &Mutex<HeaderChain>,
        reader: Option<RejectListReader<'_>>,
        check: impl FnOnce(&ValidationContext<'_>) -> Result<T>,
    ) -> Result<T> {
        let validator = validator();
        let ctx = ValidationContext {
            bridge_config: config,
            rgb_validator: Some(&validator),
            header_chain: chain,
            chain_pins: &crate::networks::rgb::spv_crosscheck::ChainPins::new(),
            anchor_binder: Some(&bind_all),
            reject_list_reader: reader,
            deadline: crate::test_support::far_deadline(),
        };
        check(&ctx)
    }

    fn asset_id() -> String {
        issue().contract_id.to_string()
    }

    #[test]
    fn binds_when_contract_id_matches_pin() {
        let id = asset_id();
        let validated = run(&burn_source(), &pinned_config(&id)).unwrap();
        assert_eq!(validated.contract_id, id);
    }

    /// A history witness the consignment does not prove is unmined to
    /// consensus, which refuses before any later check.
    #[test]
    fn refuses_a_history_witness_without_a_proof() {
        let id = asset_id();
        let source = burn_source();
        let ids = witness_ids(&source.consignment);
        let err = run_without_proof(&source, &pinned_config(&id), ids[0])
            .unwrap_err()
            .to_string();
        assert!(err.contains("not proven on chain"), "{err}");
        assert!(err.contains(&ids[0].to_string()), "{err}");
    }

    /// The unmined transfer of a double spend has no proof to offer.
    #[test]
    fn refuses_a_burn_after_an_unmined_transfer() {
        let bytes = burn_after_transfer();
        let id = issue().contract_id.to_string();
        let source = crate::proto::RgbSource {
            consignment_hash: keccak(&bytes),
            consignment: bytes.clone(),
            ..burn_source()
        };
        let ids = witness_ids(&bytes);
        let err = run_without_proof(&source, &pinned_config(&id), ids[1])
            .unwrap_err()
            .to_string();
        assert!(err.contains("not proven on chain"), "{err}");
        assert!(err.contains(&ids[1].to_string()), "{err}");
    }

    /// The depth comes from `BridgeConfig::spv_min_confirmations`. The last
    /// witness is 2 deep: a config of 2 passes, 3 refuses.
    #[test]
    fn confirmation_depth_comes_from_the_config() {
        let id = asset_id();
        let source = burn_source();
        let witnesses: Vec<[u8; 32]> = validate(&source.consignment)
            .unwrap()
            .witness_blocks
            .iter()
            .map(|block| block.txid)
            .collect();
        let chain = crate::test_support::chain_with_witnesses(&witnesses, 1);

        let mut config = pinned_config(&id);
        config.spv_min_confirmations = 2;
        run_on(&source, &config, &chain).unwrap();

        config.spv_min_confirmations = 3;
        let err = run_on(&source, &config, &chain).unwrap_err().to_string();
        assert!(err.contains("insufficient confirmations"), "{err}");
    }

    /// An enclave with no pin refuses a burn before a child starts.
    #[test]
    fn an_unpinned_enclave_refuses_a_burn() {
        let err = run(&burn_source(), &BridgeConfig::default())
            .unwrap_err()
            .to_string();
        assert!(err.contains("asset-identity pin missing"), "{err}");
    }

    /// A transfer of the genesis alone validates in a validator child as in
    /// this process, and the route refuses it with code 3 for its missing
    /// transition.
    #[test]
    fn a_transfer_of_the_genesis_alone_is_refused_as_in_process() {
        let id = asset_id();
        let bytes = issue().consignment();
        let source = crate::proto::RgbSource {
            consignment_hash: keccak(&bytes),
            consignment: bytes.clone(),
            ..burn_source()
        };
        let config = pinned_config(&id);
        let here = validator()
            .validate_consignment(
                &bytes,
                Some(&bind_all),
                &mined(&witness_ids(&bytes)),
                &open_lists(&asset_of(&bytes)),
            )
            .unwrap();
        let there = run(&source, &config).unwrap();
        assert_same(&there, &here);
        assert!(there.settling_transition.is_none(), "{there:?}");
        let err = route_proof(&source, &config).unwrap_err();
        assert_eq!(err.error_code(), 3, "{err}");
        assert!(
            err.to_string()
                .contains("RGB source requires a consignment with at least one transition"),
            "{err}"
        );
    }

    /// The listed burn as a source, every witness proven 6 deep, its chain
    /// and its asset id.
    fn listed_source() -> (crate::proto::RgbSource, Mutex<HeaderChain>, String) {
        let (history, ..) = listed_burn();
        let bytes = history.consignment();
        let id = history.contract_id.to_string();
        let source = crate::proto::RgbSource {
            consignment_hash: keccak(&bytes),
            consignment: bytes.clone(),
            ..burn_source()
        };
        let chain = chain_of(&bytes);
        (source, chain, id)
    }

    /// Runs the listed burn, 6 deep, with a reader of `entries`, all
    /// finalized. Returns the result and how often the list was read.
    fn run_listed(entries: &[(rgbstd::Opout, bool)]) -> (Result<ValidatedConsignment>, usize) {
        let (source, chain, id) = listed_source();
        let entries: Vec<RejectListEntry> = entries
            .iter()
            .map(|(opout, reject)| RejectListEntry {
                opout: key(*opout),
                reject: *reject,
            })
            .collect();
        let reads = RefCell::new(0);
        let reader = |list: &RejectListContract| {
            *reads.borrow_mut() += 1;
            assert_eq!(list.address, LIST);
            Ok(RejectListLog {
                entries: entries.clone(),
                finalized: entries.len(),
            })
        };
        let config = pinned_config(&id);
        let result = run_reading(&source, &config, &chain, Some(&reader));
        (result, reads.into_inner())
    }

    fn unrelated() -> rgbstd::Opout {
        rgbstd::Opout::new(
            rgbstd::OpId::copy_from_slice([0x99; 32]).unwrap(),
            bfa_schema::OS_ASSET,
            0,
        )
    }

    #[test]
    fn burn_with_rejected_ancestry_is_refused() {
        let (_, right, ..) = listed_burn();
        let (result, reads) = run_listed(&[(right.opout, true)]);
        assert_rejected(result);
        assert_eq!(reads, 1);
    }

    #[test]
    fn burn_with_unrelated_entries_is_signed() {
        let (result, reads) = run_listed(&[(unrelated(), true)]);
        result.unwrap();
        assert_eq!(reads, 1);
    }

    /// A listed burn of another asset than the pin: rgb-lib refuses it as soon
    /// as it loads the file, before it names the list of that genesis, so a
    /// foreign genesis cannot make the enclave read a contract of its choice.
    #[test]
    fn a_consignment_of_another_asset_than_the_pin_is_never_read() {
        let (source, chain, listed_id) = listed_source();
        let pinned = asset_id();
        assert_ne!(listed_id, pinned);
        let reads = RefCell::new(0);
        let reader = |_: &RejectListContract| {
            *reads.borrow_mut() += 1;
            Ok(RejectListLog::default())
        };
        let config = pinned_config(&pinned);
        let err = error_of(run_reading(&source, &config, &chain, Some(&reader)));
        assert!(
            err.contains(&format!(
                "consignment has {listed_id} but the enclave expects {pinned}"
            )),
            "{err}"
        );
        assert_eq!(*reads.borrow(), 0);
    }

    #[test]
    fn burn_is_refused_when_the_list_cannot_be_read() {
        let (source, chain, id) = listed_source();
        let failing = |_: &RejectListContract| -> Result<RejectListLog> {
            Err(crate::error::EnclaveError::CrossCheck(
                "evm-rpc: down".into(),
            ))
        };
        let config = pinned_config(&id);
        let err = error_of(run_reading(&source, &config, &chain, Some(&failing)));
        assert!(err.contains("evm-rpc: down"), "{err}");
        let err = error_of(run_reading(&source, &config, &chain, None));
        assert!(err.contains("cannot read it"), "{err}");
    }

    /// A running child keeps the limits of its start, so a list over them is
    /// refused with code 3 after a raise; a retry under the raise passes.
    #[test]
    fn a_list_over_the_limit_its_validation_started_with_is_refused() {
        let (started, raised, entries) = (1_000, 10_000, 6_000u32);
        crate::limits::change_for_test(|l| l.max_reject_list_entries = started);
        let unrelated: Vec<RejectListEntry> = (0..entries)
            .map(|n| {
                let mut op = [0x99; 32];
                op[..4].copy_from_slice(&n.to_be_bytes());
                RejectListEntry {
                    opout: OpoutKey {
                        op,
                        ty: 4000,
                        no: 0,
                    },
                    reject: n.is_multiple_of(12),
                }
            })
            .collect();
        let log = RejectListLog {
            finalized: unrelated.len(),
            entries: unrelated,
        };
        // The raise lands after the child started, before the list read.
        let read = |_: &RejectListContract| {
            crate::limits::change_for_test(|l| l.max_reject_list_entries = raised);
            Ok(log.clone())
        };
        let (source, chain, id) = listed_source();
        let config = pinned_config(&id);
        let err = run_reading(&source, &config, &chain, Some(&read)).unwrap_err();
        assert_eq!(err.error_code(), 3, "{err}");
        let refusal = format!(
            "holds at least {entries} entries, over the {started} in force when this validation \
             started"
        );
        assert!(err.to_string().contains(&refusal), "{err}");
        run_reading(&source, &config, &chain, Some(&read)).unwrap();
    }
}

// ===== long histories =====

/// A mint, `transfers` transfers, then a full burn.
fn long_history(transfers: usize) -> History {
    let (mut history, mut units) = minted();
    for _ in 0..transfers {
        units = history.transfer(units, MINTED);
    }
    history.burn(
        units,
        MINTED,
        Some(MINTED),
        Some(gen::burn_reason_for(PAYEE)),
    );
    history
}

/// Validates one small burn before a measurement. The one-time build of the
/// schema rules then stays outside the meter: a validator child builds them
/// once, and `memory::VALIDATOR_BASELINE_BYTES` counts them.
fn warm_up() {
    validate(&burn_bytes()).unwrap();
}

/// The request memory model (`memory.rs`): validating a consignment stays
/// within the memory factor. A history of 2_000 transfers is about 1 MiB. The
/// test runs in-process the code of a validator child.
#[test]
fn consignment_validation_stays_within_the_request_memory_factor() {
    use crate::memory::peak;

    warm_up();
    let (consignment, validated, peak) = peak::measure(
        || long_history(2_000).consignment(),
        |consignment| validate(consignment),
    );
    assert_eq!(validated.unwrap().witness_blocks.len(), 2_002);
    peak::assert_within_factor("consignment validation", consignment.len(), peak);
}

/// A mint, then one transfer that splits the units into `outputs` outputs,
/// all on one vout with their own blinding.
fn wide_split(outputs: u16) -> History {
    let (mut history, units) = minted();
    let share = MINTED / u64::from(outputs);
    let mut split = history
        .transition("transfer")
        .add_input(
            units.opout,
            AllocatedState::from(RevealedValue::from(MINTED)),
        )
        .unwrap();
    for no in 0..outputs {
        let seal = GraphSeal::with_blinded_vout(1u32, 0x3000 + u64::from(no));
        split = split.add_fungible_state("assetOwner", seal, share).unwrap();
    }
    let split = split.complete_transition().unwrap();
    history.commit(vec![split], vec![units.outpoint], vec![gen::dust(1)]);
    history
}

/// One transfer that turns the mint right `input` into `outputs` mint
/// rights. The first right sits alone on vout 2, and the others share vout 1
/// with their own blinding. Returns the right on vout 2, which the next
/// transfer can spend.
fn send_wide_rights(history: &mut History, input: Utxo, outputs: u16, salt: u64) -> Utxo {
    let mut send = history
        .transition("propagate")
        .add_input(input.opout, AllocatedState::Void)
        .unwrap();
    for no in 0..outputs {
        let vout = if no == 0 { 2u32 } else { 1u32 };
        let seal = GraphSeal::with_blinded_vout(vout, salt + u64::from(no));
        send = send.add_rights("mintRight", seal).unwrap();
    }
    let send = send.complete_transition().unwrap();
    let index = send
        .assignments
        .get(&bfa_schema::OS_MINT)
        .unwrap()
        .seals()
        .position(|seal| matches!(seal, BuilderSeal::Revealed(s) if s.vout.to_u32() == 2))
        .unwrap() as u16;
    let opid = rgbstd::Operation::id(&send);
    let tx = history.commit(
        vec![send],
        vec![input.outpoint],
        vec![gen::dust(1), gen::dust(2)],
    );
    Utxo {
        opout: rgbstd::Opout::new(opid, bfa_schema::OS_MINT, index),
        outpoint: OutPoint::new(tx.compute_txid(), 2),
    }
}

/// `sends` chained transfers of `outputs` mint rights each on the asset of
/// `history`, then a mint on the last right and a full burn. The history of
/// the burn carries the wide transfers.
fn wide_rights_burn(mut history: History, sends: u64, outputs: u16) -> History {
    let mut right = history.genesis_right(0, right_utxo());
    for k in 1..=sends {
        right = send_wide_rights(&mut history, right, outputs, 0x10_0000 * k);
    }
    let units = history.mint_owned(right, MINTED, 90);
    history.burn(
        units,
        MINTED,
        Some(MINTED),
        Some(gen::burn_reason_for(PAYEE)),
    );
    history
}

/// A genesis of five mint rights whose OpId sorts above every transfer of
/// [`dense_rights_burn`], and the tag of their outpoints.
fn high_genesis() -> (History, u8) {
    (0u8..=255)
        .map(|tag| {
            let rights = (0..5).map(|no| gen::outpoint(tag, no)).collect();
            (
                History::issue(Issue::new(EVM_CHAIN_ID, BRIDGE, rights)),
                tag,
            )
        })
        .find(|(history, _)| rgbstd::Operation::id(&history.genesis).to_byte_array()[0] >= 0xF8)
        .expect("a tag gives a genesis OpId that starts with 0xF8 or more")
}

/// Sets the nonce of `send` so that the first byte of its OpId is in
/// `first`, and returns the OpId. Only the nonce of the commitment changes,
/// so each try is one hash.
fn opid_in(send: &mut rgbstd::Transition, first: std::ops::Range<u8>) -> rgbstd::OpId {
    use rgbstd::rgbcore::commit_verify::CommitId;

    let mut commitment = send.commit();
    send.nonce = (1u64..)
        .find(|&nonce| {
            commitment.nonce = nonce;
            first.contains(&commitment.commit_id().to_byte_array()[0])
        })
        .unwrap();
    rgbstd::Operation::id(&*send)
}

/// The densest rights chain found: `sends` transfers of `outputs` mint
/// rights each, then a mint on the last right and a full burn. The sender
/// sets two layouts that add heap to each right:
///
/// - The number of rights in a transfer. strict_encoding reserves at most
///   64 KiB of a decoded list, which is 1 365 assignments, and then doubles
///   the list. So a decoded list of 1 366, 21 841 or 43 681 rights takes
///   twice its length. Validation clones the decoded consignment, so this
///   layout does not add heap at the peak.
/// - The OpIds. Each transfer has an OpId below the transfer before it.
///   So its opouts go in front of exactly five opouts in a leaf of the two
///   B-trees that RGB validation fills. Then each leaf that they fill keeps
///   5 keys, not 6. The genesis has five rights, and the second transfer
///   spends the first right of the first transfer, so both B-trees start
///   that way.
fn dense_rights_burn(sends: u8, outputs: u16) -> History {
    assert!(sends <= 18, "the OpId ranges are for 18 transfers at most");
    let (mut history, tag) = high_genesis();
    let mut right = history.genesis_right(4, gen::outpoint(tag, 4));
    for k in 1..=sends {
        // The right that the next transfer spends. On vout 1 it sorts first,
        // and on vout 3 it sorts last. The other rights share vout 2.
        let vout = if k == 1 { 1u32 } else { 3 };
        let mut send = history
            .transition("propagate")
            .add_input(right.opout, AllocatedState::Void)
            .unwrap()
            .add_rights("mintRight", GraphSeal::with_blinded_vout(vout, 1))
            .unwrap();
        for no in 1..outputs {
            let blinding = 0x10_0000 * u64::from(k) + u64::from(no);
            send = send
                .add_rights("mintRight", GraphSeal::with_blinded_vout(2u32, blinding))
                .unwrap();
        }
        let mut send = send.complete_transition().unwrap();
        let opid = opid_in(&mut send, 0xF0 - 13 * k..0xF0 - 13 * (k - 1));
        let index = send
            .assignments
            .get(&bfa_schema::OS_MINT)
            .unwrap()
            .seals()
            .position(|seal| matches!(seal, BuilderSeal::Revealed(s) if s.vout.to_u32() == vout))
            .unwrap() as u16;
        assert_eq!(index, if k == 1 { 0 } else { outputs - 1 });
        let tx = history.commit(
            vec![send],
            vec![right.outpoint],
            vec![gen::dust(1), gen::dust(2), gen::dust(3)],
        );
        right = Utxo {
            opout: rgbstd::Opout::new(opid, bfa_schema::OS_MINT, index),
            outpoint: OutPoint::new(tx.compute_txid(), vout),
        };
    }
    let units = history.mint_owned(right, MINTED, 90);
    history.burn(
        units,
        MINTED,
        Some(MINTED),
        Some(gen::burn_reason_for(PAYEE)),
    );
    history
}

/// Size of the consignment of `history`, and the peak heap of [`validate`]
/// on it.
fn validation_peak(history: impl FnOnce() -> History) -> (usize, usize) {
    use crate::memory::peak;

    warm_up();
    let (consignment, validated, peak) = peak::measure(
        || history().consignment(),
        |consignment| validate(consignment).map(|_| ()),
    );
    validated.unwrap();
    (consignment.len(), peak)
}

/// The request memory model (`memory.rs`): consignment validation of the
/// densest shapes measured takes more than the factor. Each output of a wide
/// transfer of rights is about 14 bytes of consignment, and of a split about
/// 23. RGB validation keeps two records of more than 100 bytes for each, in
/// two B-trees. Each further byte of mint rights takes about 43 to 49 bytes
/// of heap, and each further byte of a fungible split about 29. The mint and
/// the burn add about 2 MiB that does not grow with the consignment.
///
/// The test measures each shape at two sizes. It takes the heap of each
/// further byte from the difference, and the rest as the part that does not
/// grow. The rate changes a little with the size. The sender also sets it
/// through the order of the OpIds ([`dense_rights_burn`]). At the test sizes,
/// rights with random OpIds give 42.6, the same on the asset with a reject
/// list. The densest layout found gives 49.2. The split gives 28.7 between
/// 10 000 and 20 000 outputs. A split of fewer outputs takes less per output,
/// so the test measures the split at 10 000 outputs or more. The test adds
/// 1.5 to each rate it measures.
///
/// It then checks that a whole burn request at the limits fits the heap
/// each worker holds. That request carries a consignment of the shape at
/// `DEFAULT_MAX_CONSIGNMENT_BYTES` and the decoded elements. The read and
/// decode of its frame of `MAX_MESSAGE_SIZE` take 3 times the frame. Then
/// `read_request` releases the frame, so the validation in the child runs
/// beside the decoded request in the enclave, which is at most one frame.
#[test]
fn the_densest_consignments_at_the_limit_fit_the_heap_each_worker_holds() {
    use crate::config::DEFAULT_MAX_CONSIGNMENT_BYTES;
    use crate::framing::MAX_MESSAGE_SIZE;
    use crate::memory::{request_bound, ELEMENTS_BYTES};

    type Shape = fn() -> History;
    let shapes: [(&str, Shape, Shape, f64); 4] = [
        (
            "transfers of mint rights, then a burn",
            || wide_rights_burn(issue(), 1, 1_000),
            || wide_rights_burn(issue(), 2, 30_000),
            35.0,
        ),
        (
            "the same on an asset with a reject list",
            || wide_rights_burn(listed(), 1, 1_000),
            || wide_rights_burn(listed(), 2, 30_000),
            35.0,
        ),
        (
            "the same in the densest layout found",
            || dense_rights_burn(2, 1_366),
            || dense_rights_burn(3, 21_841),
            40.0,
        ),
        (
            "one transfer split into many outputs",
            || wide_split(10_000),
            || wide_split(20_000),
            20.0,
        ),
    ];
    let limit = DEFAULT_MAX_CONSIGNMENT_BYTES as f64;
    let frame = MAX_MESSAGE_SIZE as usize;
    let held = request_bound(frame) as f64;
    let mib = |bytes: f64| bytes / (1024.0 * 1024.0);
    for (what, small, large, dense) in shapes {
        let (small_bytes, small_peak) = validation_peak(small);
        let (large_bytes, large_peak) = validation_peak(large);
        let rate = (large_peak as f64 - small_peak as f64) / (large_bytes - small_bytes) as f64;
        let fixed = (large_peak as f64 - rate * large_bytes as f64).max(0.0);
        let validation = (rate + 1.5) * limit + fixed;
        // The read and decode of the frame, or validation beside the decoded
        // request.
        let request = ((3 * frame) as f64).max(frame as f64 + validation) + ELEMENTS_BYTES as f64;
        println!(
            "{what}: {small_bytes} and {large_bytes} bytes, {rate:.1} bytes of heap for each \
             further byte, {:.1} MiB that does not grow; a burn request at the limits \
             {:.0} MiB, heap each worker holds {:.0} MiB",
            mib(fixed),
            mib(request),
            mib(held)
        );
        assert!(rate > dense, "{what}: the shape is not dense: {rate:.1}");
        assert!(
            request <= held,
            "{what}: a burn request at the limits takes {request:.0} bytes, over the heap \
             each worker holds, {held:.0} bytes"
        );
    }
}

/// The 2 000-transfer measurement at a history of 10 000 transfers, the
/// history the default limits are sized for (`config.rs`). Ignored by default
/// because it is slow in a debug build.
#[test]
#[ignore = "measures a history of 10_000 transfers; the burn-signer CI job runs it"]
fn consignment_validation_of_10_000_transfers_stays_within_the_factor() {
    use crate::memory::peak;

    warm_up();
    let (consignment, validated, peak) = peak::measure(
        || long_history(10_000).consignment(),
        |consignment| validate(consignment),
    );
    assert_eq!(validated.unwrap().witness_blocks.len(), 10_002);
    peak::assert_within_factor("consignment validation", consignment.len(), peak);
}

/// A burn with a history of 10_000 transfers and an SPV proof on every bundle
/// passes with the default limits: consensus, `MAX_CONSIGNMENT_BYTES` and the
/// frame. Each proof has 13 siblings, the depth of a full mainnet block, and
/// holds against the header of its own block, which the test chain serves.
///
/// Ignored by default because it is slow in a debug build.
#[cfg(rgb_to_evm)]
#[test]
#[ignore = "validates a history of 10_000 transfers; the burn-signer CI job runs it"]
fn a_history_of_10_000_transfers_fits_the_default_limits() {
    use crate::framing::{self, MAX_MESSAGE_SIZE};
    use crate::networks::evm::validation::MAX_FUNDS_OUT_CALL_DATA_LEN;
    use crate::proto::enclave_request::Request;
    use crate::proto::sign_request::{DestinationNetwork, SourceNetwork};
    use crate::proto::{EnclaveRequest, EvmDestination, SignRequest};
    use bitcoin::hashes::{sha256d, Hash, HashEngine};

    const TRANSFERS: usize = 10_000;
    const DEPTH: usize = 13;
    /// The place of each witness in its block: a tx of a block of 2^13 txs.
    const POS: u32 = 4_000;

    // The root of a block that holds `txid` at `POS` under `siblings`.
    let root_above = |txid: bitcoin::Txid, siblings: &[bitcoin::TxMerkleNode]| {
        let mut node = txid.to_raw_hash();
        let mut pos = POS;
        for sibling in siblings {
            let sibling = sibling.to_raw_hash();
            let (left, right) = if pos.is_multiple_of(2) {
                (node, sibling)
            } else {
                (sibling, node)
            };
            let mut engine = sha256d::Hash::engine();
            engine.input(left.as_byte_array());
            engine.input(right.as_byte_array());
            node = sha256d::Hash::from_engine(engine);
            pos /= 2;
        }
        bitcoin::TxMerkleNode::from_raw_hash(node)
    };

    // One block for each witness, from height 900_000. `as_transfer` proves
    // each witness alone in its block, so the proofs are set after it.
    let siblings = vec![bitcoin::TxMerkleNode::from_byte_array([0x5a; 32]); DEPTH];
    let mut transfer = long_history(TRANSFERS).as_transfer();
    let mut headers = std::collections::BTreeMap::new();
    for (bundle, height) in transfer.bundles.iter_mut().zip(900_000u32..) {
        let header = bitcoin::block::Header {
            version: bitcoin::block::Version::ONE,
            prev_blockhash: bitcoin::BlockHash::all_zeros(),
            merkle_root: root_above(bundle.witness_id(), &siblings),
            time: 1_700_000_000 + height,
            bits: bitcoin::CompactTarget::from_consensus(0x207f_ffff),
            nonce: 0,
        };
        headers.insert(height, header);
        bundle.spv_proof = Some(rgbstd::validation::SpvProof {
            block_height: std::num::NonZeroU32::new(height).unwrap(),
            pos: POS,
            merkle: amplify::confinement::Confined::try_from(siblings.clone()).unwrap(),
        });
    }
    let chain = MinedBlocks { headers };
    let consignment = gen::save(&transfer);

    // The file carries the proofs: a proof of this depth on every bundle.
    let saved = rgbstd::containers::Transfer::load(std::io::Cursor::new(&consignment)).unwrap();
    assert_eq!(saved.bundles.len(), TRANSFERS + 2);
    for bundle in saved.bundles.iter() {
        let proof = bundle.spv_proof.as_ref().expect("a proof on every bundle");
        assert_eq!(proof.merkle.len(), DEPTH);
        assert_eq!(proof.pos, POS);
    }

    let start = std::time::Instant::now();
    let validated = validator()
        .validate_consignment(
            &consignment,
            Some(&bind_all),
            &chain,
            &open_lists(&asset_of(&consignment)),
        )
        .unwrap();
    let validate_ms = start.elapsed().as_millis();
    // Each witness is placed in the block its proof holds in.
    assert_eq!(validated.witness_blocks.len(), TRANSFERS + 2);
    for block in &validated.witness_blocks {
        let header = chain.headers[&block.height];
        assert_eq!(block.hash, header.block_hash().to_byte_array());
    }

    let cfg = BridgeConfig::default();
    assert!(
        consignment.len() <= cfg.max_consignment_bytes,
        "{} bytes over the cap",
        consignment.len()
    );
    let source = crate::proto::RgbSource {
        consignment_hash: keccak(&consignment),
        consignment: consignment.clone(),
        ..burn_source()
    };
    validate_source_payload(&source, &cfg).expect("the source passes the default caps");

    let request = EnclaveRequest {
        request: Some(Request::Sign(SignRequest {
            amount: MINTED,
            source_network: Some(SourceNetwork::RgbSource(source)),
            destination_network: Some(DestinationNetwork::EvmDestination(EvmDestination {
                call_data: vec![0x11; MAX_FUNDS_OUT_CALL_DATA_LEN],
                ..Default::default()
            })),
        })),
    };
    let mut frame = Vec::new();
    framing::write_message(&mut frame, &request).unwrap();
    let body = frame.len() - 4;
    assert!(body <= MAX_MESSAGE_SIZE as usize, "request of {body} bytes");

    println!(
        "10_000 transfers: consignment {} bytes, request {body} bytes, consensus {validate_ms} ms",
        consignment.len()
    );
}

#[cfg(all(rgb_to_evm, unix))]
mod child;
mod shapes;
mod summary;
