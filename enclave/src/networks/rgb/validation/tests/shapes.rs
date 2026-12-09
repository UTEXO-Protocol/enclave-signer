//! Large, forged and uncommon consignment shapes, and what rgb-lib and the
//! enclave do with them.

use rgbstd::{Operation, Opout};

use super::*;
use crate::networks::rgb::bfa_schema;

#[cfg(all(rgb_to_evm, unix))]
fn load(bytes: &[u8]) -> rgbstd::containers::Transfer {
    rgbstd::containers::Transfer::load(std::io::Cursor::new(bytes)).unwrap()
}

/// A propagate of the genesis right to `n` rights, then a burn of all of
/// them in one transition: schema-valid, no mint.
fn rights_burn(mut history: History, n: u16) -> Vec<u8> {
    let right = history.genesis_right(0, right_utxo());
    burn_rights_of(&mut history, right, n, 0);
    history.consignment()
}

/// [`rights_burn`] of genesis right `right`, in two new bundles. The burn tx
/// spends `d` dummy inputs before the real one.
fn burn_rights_of(history: &mut History, right: Utxo, n: u16, d: u32) {
    let (rights, at) = propagate_rights(history, right, n);
    let mut burn = history.transition("burn");
    for no in 0..n {
        let right = Opout::new(rights, bfa_schema::OS_MINT, no);
        burn = burn.add_input(right, AllocatedState::Void).unwrap();
    }
    let burn = burn.complete_transition().unwrap();
    history.commit_bundle(
        gen::bundle_of(vec![burn]),
        dummies_then(d, at),
        vec![gen::dust(4)],
    );
}

/// `d` dummy outpoints, then `real`.
fn dummies_then(d: u32, real: OutPoint) -> Vec<OutPoint> {
    let mut inputs: Vec<OutPoint> = (0..d).map(|i| gen::outpoint(0xD0, i)).collect();
    inputs.push(real);
    inputs
}

/// A propagate of `right` to `n` rights, all on vout 1 of its tx. Returns the
/// propagate and that outpoint.
fn propagate_rights(history: &mut History, right: Utxo, n: u16) -> (rgbstd::OpId, OutPoint) {
    let mut propagate = history
        .transition("propagate")
        .add_input(right.opout, AllocatedState::Void)
        .unwrap();
    for no in 0..u64::from(n) {
        let seal = GraphSeal::with_blinded_vout(1u32, 0x7000 + no);
        propagate = propagate.add_rights("mintRight", seal).unwrap();
    }
    let propagate = propagate.complete_transition().unwrap();
    let rights = propagate.id();
    let tx = history.commit_bundle(
        gen::bundle_of(vec![propagate]),
        vec![right.outpoint],
        vec![gen::dust(5)],
    );
    (rights, OutPoint::new(tx.compute_txid(), 1))
}

/// An asset of `rights` genesis mint rights, right 0 on [`right_utxo`].
#[cfg(all(rgb_to_evm, unix))]
fn issue_of(rights: u32, listed: bool) -> History {
    let outpoints = (0..rights).map(|i| gen::outpoint(0xA0, i)).collect();
    History::issue(Issue {
        reject_list: listed.then(|| gen::evm_reject_list(EVM_CHAIN_ID, LIST)),
        ..Issue::new(EVM_CHAIN_ID, BRIDGE, outpoints)
    })
}

/// Validates `bytes` against a chain with no block. Returns the refusal and
/// how many headers rgb-lib asked for.
fn validate_unmined(bytes: &[u8]) -> (String, usize) {
    let chain = MinedBlocks::of(&[]);
    let source = Recording {
        chain: &chain,
        asked: RefCell::new(Vec::new()),
    };
    let result = validator().validate_consignment(
        bytes,
        Some(&bind_all),
        &source,
        &open_lists(&asset_of(bytes)),
    );
    (error_of(result), source.asked.into_inner().len())
}

/// rgb-consensus 0.11.2-rc.2 builds its DAG in linear time, so a burn of 8193
/// rights reaches the witness checks of rgb-lib.
#[test]
fn a_burn_of_8193_rights_reaches_the_witness_checks() {
    let (err, asked) = validate_unmined(&rights_burn(issue(), 8_193));
    assert!(err.contains("no header at height"), "{err}");
    assert!(asked > 0, "rgb-lib ran: {err}");
}

/// `t` rights, then one bundle of `t` one-right burns in a tx with `d` dummy
/// inputs before the real one: rgb-lib checks each burn against the whole tx.
fn many_burns(mut history: History, t: u16, d: u32) -> Vec<u8> {
    let right = history.genesis_right(0, right_utxo());
    let (rights, at) = propagate_rights(&mut history, right, t);
    let burns = (0..t)
        .map(|no| {
            let right = Opout::new(rights, bfa_schema::OS_MINT, no);
            let burn = history.transition("burn");
            let burn = burn.add_input(right, AllocatedState::Void).unwrap();
            burn.complete_transition().unwrap()
        })
        .collect();
    history.commit_bundle(
        gen::bundle_of(burns),
        dummies_then(d, at),
        vec![gen::dust(4)],
    );
    history.consignment()
}

/// 256 burns in one bundle of a tx with 13,400 inputs: 256 scans of a tx of
/// about 550 KB, more work than any check allowed before rgb-lib ran. No
/// check refuses it now, so it reaches the witness checks of rgb-lib.
#[test]
fn many_burns_in_a_wide_tx_reach_the_witness_checks() {
    let bytes = many_burns(issue(), 256, 13_400);
    let (err, asked) = validate_unmined(&bytes);
    assert!(err.contains("no header at height"), "{err}");
    assert!(asked > 0, "rgb-lib ran: {err}");
}

/// rgb-lib refuses the second copy of a transition in a bundle: the first
/// spent its inputs.
#[test]
fn a_bundle_that_repeats_a_transition_is_refused_by_rgb_lib() {
    let mut history = issue();
    let right = history.genesis_right(0, right_utxo());
    let (rights, at) = propagate_rights(&mut history, right, 1);
    let burn = history
        .transition("burn")
        .add_input(
            Opout::new(rights, bfa_schema::OS_MINT, 0),
            AllocatedState::Void,
        )
        .unwrap()
        .complete_transition()
        .unwrap();
    let bundle = gen::bundle_of(vec![burn.clone(), burn]);
    assert_eq!(bundle.known_transitions.len(), 2);
    history.commit_bundle(bundle, vec![at], vec![gen::dust(4)]);
    let err = error_of(validate(&history.consignment()));
    assert!(err.contains("references previous state"), "{err}");
}

/// The records of a verdict on the burn of 2810 mints take fewer bytes than
/// its file: a witness txid and a witness block for each bundle and a lock
/// for each mint. So the verdict fits the frame the enclave reads from its
/// validator child.
#[cfg(all(rgb_to_evm, unix))]
#[test]
fn the_verdict_records_of_the_burn_of_2810_mints_fit_in_its_file() {
    use super::super::ipc::{
        LOCK_RECORD_BYTES, WITNESS_BLOCK_RECORD_BYTES, WITNESS_TXID_RECORD_BYTES,
    };
    let bytes = honest_burn(issue_of(10, true), 2_810, 0);
    let bundles = load(&bytes).bundles.len();
    let witness = WITNESS_TXID_RECORD_BYTES + WITNESS_BLOCK_RECORD_BYTES;
    let records = bundles * witness + 2_810 * LOCK_RECORD_BYTES;
    println!(
        "{bundles} bundles: {records} record bytes, {} file bytes",
        bytes.len()
    );
    assert!(records <= bytes.len(), "{records}");
}

/// `n` mints, each from its own right of one propagate and moved on by
/// `transfers` transfers, then one burn of all their units in one transition.
#[cfg(all(rgb_to_evm, unix))]
fn honest_burn(mut history: History, n: u16, transfers: usize) -> Vec<u8> {
    let right = history.genesis_right(0, right_utxo());
    let rights = history.duplicate_right(right, n);
    let units: Vec<Utxo> = rights
        .into_iter()
        .map(|right| {
            let mut units = history.mint_owned(right, MINTED, 90);
            for _ in 0..transfers {
                units = history.transfer(units, MINTED);
            }
            units
        })
        .collect();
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
        .add_global_state("burnedAsset", rgbstd::Amount::from(MINTED * u64::from(n)))
        .unwrap()
        .add_global_state(
            "burnReason",
            rgbstd::stl::BurnReason::from(amplify::Bytes32::from_array(gen::burn_reason_for(
                PAYEE,
            ))),
        )
        .unwrap()
        .complete_transition()
        .unwrap();
    let inputs = units.iter().map(|unit| unit.outpoint).collect();
    history.commit_bundle(gen::bundle_of(vec![burn]), inputs, vec![gen::dust(4)]);
    history.consignment()
}

// ===== several witnesses, operations and contracts =====

/// Two burns, each in its own bundle and witness tx: both bundles are
/// terminal, so the inspection reads both, and only one could be released.
#[test]
fn refuses_two_burns_in_separate_witnesses() {
    let (mut history, halves) = minted_in_halves();
    let half = MINTED / 2;
    let mut burns = Vec::new();
    for units in halves {
        let burn = history.burn_transition(units, half, Some(half), None);
        burns.push(burn.id().to_string());
        history.commit(vec![burn], vec![units.outpoint], vec![gen::dust(3)]);
    }
    let err = error_of(validate(&history.consignment()));
    let refusal = |opid: &String| {
        format!(
            "the terminal operations carry 2 burns - a release settles exactly one, and {opid} \
             is one of them"
        )
    };
    assert!(
        burns.iter().any(|opid| err.ends_with(&refusal(opid))),
        "{err}"
    );
}

/// A mint, a transfer and a burn of 60_000 of its units, with the transfer
/// and the burn mined in one block, transfer first. Returns the consignment,
/// its chain, the burn and the witness txids of each block.
pub(super) fn burn_in_a_shared_block() -> (
    Vec<u8>,
    MinedBlocks,
    gen::Committed,
    Vec<Vec<bitcoin::Txid>>,
) {
    let (mut history, units) = minted();
    let moved = history.transfer(units, MINTED);
    let reason = Some(gen::burn_reason_for(PAYEE));
    let burn = history.burn(moved, MINTED, Some(60_000), reason);
    let blocks = vec![
        vec![history.mints[0].witness_id],
        vec![moved.outpoint.txid, burn.tx.compute_txid()],
    ];
    let mut transfer = history.as_transfer();
    gen::prove_in_blocks(&mut transfer, &blocks);
    (
        gen::save(&transfer),
        MinedBlocks::of_blocks(&blocks),
        burn,
        blocks,
    )
}

/// Each witness of a block with two txs proves its place by a real merkle
/// path, and both witness blocks name that one block.
#[test]
fn accepts_a_burn_whose_witnesses_share_a_block() {
    let (bytes, chain, burn, blocks) = burn_in_a_shared_block();
    let validated = validator()
        .validate_consignment(
            &bytes,
            Some(&bind_all),
            &chain,
            &open_lists(&asset_of(&bytes)),
        )
        .expect("witnesses may share a block");
    let mut expected: Vec<_> = (1..)
        .zip(&blocks)
        .flat_map(|(height, txids)| {
            let hash = chain.headers[&height].block_hash().to_byte_array();
            txids
                .iter()
                .map(move |txid| (display_bytes(*txid), height, hash))
        })
        .collect();
    let mut reported: Vec<_> = validated
        .witness_blocks
        .iter()
        .map(|block| (block.txid, block.height, block.hash))
        .collect();
    expected.sort();
    reported.sort();
    assert_eq!(reported, expected);
    assert_eq!(
        validated.settling_transition.map(|settling| settling.op_id),
        Some(gen::opid_bytes(burn.opid))
    );
}

/// A consignment may list one witness in two entries, each disclosing one
/// transition of its bundle and carrying an SPV proof of its own. Consensus
/// verifies the proof of the first entry, and rgb-lib reports the block of
/// that proof. So a second entry whose proof does not hold changes nothing,
/// and a first entry whose proof does not hold refuses the burn: the enclave
/// looks no tx up.
#[test]
fn a_witness_listed_twice_is_placed_by_the_proof_of_its_first_entry() {
    let (mut history, units) = minted();
    let moved = history.transfer(units, MINTED);
    let reason = Some(gen::burn_reason_for(PAYEE));
    let burn = history.burn(moved, MINTED, Some(60_000), reason);
    let burn_txid = burn.tx.compute_txid();
    let blocks = vec![
        vec![history.mints[0].witness_id],
        vec![moved.outpoint.txid, burn_txid],
    ];
    let chain = MinedBlocks::of_blocks(&blocks);
    // The burn's bundle holds the split and the burn that spends it. Each
    // entry discloses one of them, the split first. `broken` is the entry
    // whose proof names a position its merkle path does not lead to.
    let validate_with = |broken: usize| {
        let mut transfer = history.as_transfer();
        gen::prove_in_blocks(&mut transfer, &blocks);
        let mut entries: Vec<_> = transfer.bundles.iter().cloned().collect();
        let at = entries
            .iter()
            .position(|entry| entry.witness_id() == burn_txid)
            .unwrap();
        let whole = entries.remove(at);
        let disclosed: Vec<_> = whole.bundle.known_transitions.iter().collect();
        assert_eq!(disclosed.len(), 2);
        assert_eq!(disclosed[1].opid, burn.opid);
        for (no, known) in disclosed.iter().enumerate() {
            let mut entry = whole.clone();
            entry.bundle = whole.bundle.to_concealed_except(known.opid).unwrap();
            if no == broken {
                entry.spv_proof.as_mut().unwrap().pos ^= 1;
            }
            entries.push(entry);
        }
        transfer.bundles = amplify::confinement::Confined::try_from(entries).unwrap();
        let bytes = gen::save(&transfer);
        validator().validate_consignment(
            &bytes,
            Some(&bind_all),
            &chain,
            &open_lists(&asset_of(&bytes)),
        )
    };

    let validated = validate_with(1).expect("the proof of the first entry holds");
    let block = validated
        .witness_blocks
        .iter()
        .find(|block| block.txid == display_bytes(burn_txid))
        .expect("the burn witness has a block");
    assert_eq!(block.height, 2);
    assert_eq!(block.hash, chain.headers[&2].block_hash().to_byte_array());
    assert_eq!(
        validated.settling_transition.map(|settling| settling.op_id),
        Some(gen::opid_bytes(burn.opid))
    );

    let err = validate_with(0).unwrap_err().to_string();
    assert!(err.contains("is not proven on chain"), "{err}");
}

/// A header source whose block at `height` is `later` after its first read,
/// as a chain is when a reorg replaces a block between two reads.
struct Changing<'a> {
    chain: &'a MinedBlocks,
    height: u32,
    later: bitcoin::block::Header,
    reads: std::cell::Cell<u32>,
}

impl BuriedHeaders for Changing<'_> {
    fn buried_header(&self, height: u32) -> Result<bitcoin::block::Header> {
        if height == self.height {
            let reads = self.reads.get();
            self.reads.set(reads + 1);
            if reads > 0 {
                return Ok(self.later);
            }
        }
        self.chain.buried_header(height)
    }

    fn safe_height(&self) -> Option<std::num::NonZeroU32> {
        self.chain.safe_height()
    }
}

/// The enclave keeps no record of the headers it serves: the block of a
/// witness is the one rgb-lib reports for it. When the header of a block
/// changes between the proofs of its two witnesses, rgb-lib must report for
/// each witness the header its own proof was checked against, and none when
/// it cannot tell the two headers apart. This fails if rgb-lib reports one
/// header of a height for a proof checked against another.
#[test]
fn a_header_that_changes_between_two_proofs_names_each_witness_its_own_block() {
    let (bytes, chain, _, blocks) = burn_in_a_shared_block();
    let (height, shared) = (1u32..)
        .zip(&blocks)
        .find(|(_, txids)| txids.len() == 2)
        .expect("a block with two witnesses");
    let first = chain.headers[&height];
    let validate = |later| {
        let source = Changing {
            chain: &chain,
            height,
            later,
            reads: std::cell::Cell::new(0),
        };
        let validated = validator().validate_consignment(
            &bytes,
            Some(&bind_all),
            &source,
            &open_lists(&asset_of(&bytes)),
        );
        assert_eq!(source.reads.get(), 2, "one read for each proof");
        validated
    };

    // Which witness has the second read: under another merkle root on that
    // read, its proof does not hold, and the refusal names it.
    let other_root = bitcoin::block::Header {
        merkle_root: bitcoin::TxMerkleNode::from_byte_array([0x3c; 32]),
        ..first
    };
    let err = error_of(validate(other_root));
    assert!(err.contains("not proven on chain"), "{err}");
    let read_second = |txid: &&bitcoin::Txid| err.contains(&txid.to_string());
    let [second_read] = shared.iter().filter(read_second).collect::<Vec<_>>()[..] else {
        panic!("the refusal names one witness of the block: {err}");
    };
    let [first_read] = shared
        .iter()
        .filter(|txid| !read_second(txid))
        .collect::<Vec<_>>()[..]
    else {
        panic!("the block has two witnesses");
    };

    // The same merkle root at another time: each proof holds against both
    // headers, and the time rgb-lib placed the witness at tells them apart.
    // Each witness gets the header of its own read.
    let later = bitcoin::block::Header {
        time: first.time + 1,
        ..first
    };
    let validated = validate(later).expect("each witness is placed in one block");
    let mut placed: Vec<([u8; 32], [u8; 32])> = validated
        .witness_blocks
        .iter()
        .filter(|block| block.height == height)
        .map(|block| (block.txid, block.hash))
        .collect();
    placed.sort_unstable();
    let mut expected = [(first_read, first), (second_read, later)]
        .map(|(txid, header)| (display_bytes(*txid), header.block_hash().to_byte_array()));
    expected.sort_unstable();
    // A chain holds one block at a height, so `confirm_witness_block` then
    // refuses the witness whose block the chain no longer holds.
    assert_eq!(placed, expected);

    // The same merkle root and time under another nonce: nothing tells the
    // two headers apart, and rgb-lib reports no block.
    let twin = bitcoin::block::Header {
        nonce: first.nonce + 1,
        ..first
    };
    let err = error_of(validate(twin));
    assert!(err.contains("without the hash of the block"), "{err}");
}

/// rgb-lib gives each inspected witness one operation, the bundle of the
/// asset. Any other count is refused rather than read in part.
#[test]
fn refuses_a_witness_inspected_with_other_than_one_operation() {
    use rgb_lib::no_wallet::{RgbInspection, RgbOperationInfo};

    let operation = RgbOperationInfo {
        asset_id: "rgb:asset".into(),
        committed_transition_count: 1,
        committed_input_count: 1,
        transitions: vec![inspected_transition(TypeOfTransition::Burn)],
        // The inspection of a consignment checks no schema: its validation does.
        checked_schema: None,
    };
    let witness = |count: usize| RgbInspection {
        txid: hex::encode(WITNESS),
        close_method: rgb_lib::CloseMethod::OpretFirst,
        commitment_hex: String::new(),
        operations: vec![operation.clone(); count],
    };
    assert!(witness_summary(&witness(1)).is_ok());
    for count in [0, 2] {
        let err = witness_summary(&witness(count)).unwrap_err().to_string();
        let refusal = format!(
            "rgb-lib inspected {count} operations in witness {}, expected one",
            hex::encode(WITNESS)
        );
        assert!(err.ends_with(&refusal), "{err}");
    }
}

/// The burn's witness tx also commits a bundle of another contract: that
/// contract is one more leaf of the MPC tree, which the burn's proof only
/// passes by.
#[test]
fn accepts_a_burn_whose_witness_also_commits_another_contract() {
    use amplify::ByteArray as _;
    use rgbstd::rgbcore::commit_verify::mpc::{Message, ProtocolId};

    let (mut history, units) = minted();
    let reason = gen::burn_reason_for(PAYEE);
    let transitions = history.burn_transitions(units, MINTED, Some(60_000), Some(reason));
    let burn_opid = transitions.last().unwrap().id();
    let other = (
        ProtocolId::from_byte_array([0x0c; 32]),
        Message::from_byte_array([0x0d; 32]),
    );
    history.commit_bundle_beside(
        gen::bundle_of(transitions),
        other,
        vec![units.outpoint],
        vec![gen::dust(4)],
    );

    let validated = validate(&history.consignment()).expect("a burn beside another contract");
    let settling = validated.settling_transition.expect("the settling burn");
    assert_eq!(settling.op_id, gen::opid_bytes(burn_opid));
    assert_eq!(settling.burned_asset_amount, Some(60_000));
    assert_eq!(settling.burn_reason, Some(reason));
}
