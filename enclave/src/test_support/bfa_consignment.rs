//! Builds BFA consignments in process with the pinned RGB crates: a real
//! genesis, then mints, transfers, right propagations and burns. Each one sits
//! in a witness tx that commits its bundle in an OP_RETURN output
//! (`rgb_commit_tapret` commits in a P2TR output instead). It is
//! committed as the pinned rgb-lib does it, through psbtu's `rgb_commit`, and
//! the RGB keys are then stripped, so the PSBT and fascia match what a signer
//! gets. Tests need no stored fixture. Deterministic: fixed times, nonces,
//! blinding and entropy.
//!
//! It uses only external crates, so integration tests include it with
//! `#[path]`.

use std::collections::BTreeMap;
use std::num::NonZeroU32;

use amplify::confinement::{Confined, U32};
use amplify::{ByteArray, Bytes20, Bytes32};
use bitcoin::blockdata::opcodes::all::OP_RETURN;
use bitcoin::blockdata::script::Builder;
use bitcoin::hashes::{sha256d, Hash, HashEngine};
use bitcoin::psbt::Psbt;
use bitcoin::{absolute, transaction, Amount, OutPoint, ScriptBuf, Sequence, Transaction};
use bitcoin::{TxIn, TxMerkleNode, TxOut, Witness};
use psrgbt::{
    RgbOutExt, RgbPsbtExt, PSBT_MPC_PREFIX, PSBT_OPRET_PREFIX, PSBT_RGB_PREFIX, PSBT_TAPRET_PREFIX,
};
use rgbstd::containers::{
    ConsignmentVer, Fascia, FileContent, LockId, SpvProof, Transfer, WitnessBundle,
};
use rgbstd::contract::{AllocatedState, ContractBuilder, IssuerWrapper, TransitionBuilder};
use rgbstd::opret::{OpretFirst, OpretProof};
use rgbstd::rgbcore::commit_verify::mpc::{
    Commitment, MerkleBlock, MerkleTree, Message, MultiSource, ProtocolId,
};
use rgbstd::rgbcore::commit_verify::{CommitId, EmbedCommitVerify, TryCommitVerify};
use rgbstd::stl::{
    BlockNumber, BridgeLocation, BurnReason, ContractTerms, EvmAddress, EvmContract, Name,
    RejectListLocation, RicardianContract, UnicodeTicker,
};
use rgbstd::txout::CloseMethod;
use rgbstd::validation::{DbcProof, SchemaRules};
use rgbstd::{
    Amount as RgbAmount, Anchor, BuilderSeal, ChainNet, ContractId, Genesis, GenesisSeal,
    GraphSeal, Identity, KnownTransition, OpId, Operation, Opout, Precision, RevealedValue,
    Transition, TransitionBundle,
};
use schemata::{BridgedFungibleAsset, OS_ASSET, OS_MINT};
use strict_encoding::StrictSerialize;

/// The genesis timestamp of every generated asset.
pub const ISSUED_AT: i64 = 1_700_000_000;

/// An unspent allocation: the opout that assigns it and the outpoint of its
/// seal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Utxo {
    pub opout: Opout,
    pub outpoint: OutPoint,
}

/// A mint the history made, as its claim names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mint {
    pub opid: OpId,
    /// The txid of the mint's witness tx, which its lockId commits to.
    pub witness_id: bitcoin::Txid,
    pub amount: u64,
    pub before_block: u64,
}

impl Mint {
    /// The lockId its EVM lock is keyed by.
    pub fn lock_id(&self) -> [u8; 32] {
        lock_id_bytes(self.opid, self.witness_id)
    }
}

/// One transition committed in its witness tx, the PSBT of that tx with its
/// RGB keys stripped, and the fascia rgb-lib writes for it.
#[derive(Debug, Clone)]
pub struct Committed {
    pub opid: OpId,
    pub tx: Transaction,
    // Only the mint signer's tests read the PSBT and the fascia.
    #[allow(dead_code)]
    pub psbt: Psbt,
    #[allow(dead_code)]
    pub fascia: Fascia,
}

impl Committed {
    fn of(opid: OpId, psbt: Psbt, fascia: Fascia) -> Self {
        Self {
            opid,
            tx: psbt.unsigned_tx.clone(),
            psbt,
            fascia,
        }
    }

    /// The lockId of this transition in this tx, as a mint's lock names it.
    #[allow(dead_code)]
    pub fn lock_id(&self) -> [u8; 32] {
        lock_id_bytes(self.opid, self.tx.compute_txid())
    }

    /// The fascia file bytes, as the bridge sends them.
    #[allow(dead_code)]
    pub fn fascia_bytes(&self) -> Vec<u8> {
        fascia_bytes(&self.fascia)
    }

    /// The committed transition, as the fascia discloses it.
    #[allow(dead_code)]
    pub fn transition(&self) -> Transition {
        self.fascia
            .bundles()
            .values()
            .flat_map(|bundle| bundle.known_transitions.iter())
            .find(|known| known.opid == self.opid)
            .expect("the fascia discloses the committed transition")
            .transition
            .clone()
    }
}

/// A BFA contract and the bundles built on it, in order.
pub struct History {
    pub contract_id: ContractId,
    /// Built once: a schema build per transition is slow.
    rules: SchemaRules,
    pub genesis: Genesis,
    pub bundles: Vec<WitnessBundle>,
    pub mints: Vec<Mint>,
    nonce: u64,
}

/// The genesis global state a test may vary.
pub struct Issue {
    pub chain_id: u64,
    pub bridge: [u8; 20],
    pub rights: Vec<OutPoint>,
    pub reject_list: Option<RejectListLocation>,
    pub chain_net: ChainNet,
    /// The outpoint of the genesis link right, if the asset has one.
    pub link_right: Option<OutPoint>,
}

impl Issue {
    /// One mint right per outpoint, on regtest, without a reject list or link right.
    pub fn new(chain_id: u64, bridge: [u8; 20], rights: Vec<OutPoint>) -> Self {
        Self {
            chain_id,
            bridge,
            rights,
            reject_list: None,
            chain_net: ChainNet::BitcoinRegtest,
            link_right: None,
        }
    }
}

/// A distinct outpoint of a funding tx nobody needs to see.
pub fn outpoint(tag: u8, vout: u32) -> OutPoint {
    OutPoint::new(bitcoin::Txid::from_byte_array([tag; 32]), vout)
}

/// The OpId as the bridge carries it.
pub fn opid_bytes(opid: OpId) -> [u8; 32] {
    opid.to_byte_array()
}

/// `LockId(opid, witness_id)` as the EVM `FundsIn` topic and the deposit id carry it.
pub fn lock_id_bytes(opid: OpId, witness_id: bitcoin::Txid) -> [u8; 32] {
    LockId::with(opid, witness_id).to_byte_array()
}

/// A `burnReason` of 12 zero bytes, then `address`. Consensus reads it as any
/// 32 bytes; the enclave releases it only with a record that hashes to it.
pub fn burn_reason_for(address: [u8; 20]) -> [u8; 32] {
    let mut reason = [0u8; 32];
    reason[12..].copy_from_slice(&address);
    reason
}

/// A reject list kept by the contract at `address` on chain `chain_id`.
pub fn evm_reject_list(chain_id: u64, address: [u8; 20]) -> RejectListLocation {
    RejectListLocation::Evm(EvmContract {
        chain_id,
        address: EvmAddress::from(Bytes20::from_byte_array(address)),
    })
}

fn bridge_location(chain_id: u64, address: [u8; 20]) -> BridgeLocation {
    BridgeLocation::Evm(EvmContract {
        chain_id,
        address: EvmAddress::from(Bytes20::from_byte_array(address)),
    })
}

impl History {
    /// Issues a BFA asset. Genesis right `i` sits on `issue.rights[i]`.
    pub fn issue(issue: Issue) -> Self {
        let mut builder = ContractBuilder::with(
            Identity::default(),
            BridgedFungibleAsset::schema_rules(),
            issue.chain_net,
        )
        .add_global_state("ticker", UnicodeTicker::from("BUSDT"))
        .unwrap()
        .add_global_state("name", Name::from("Bridged USDT"))
        .unwrap()
        .add_global_state("precision", Precision::Micro)
        .unwrap()
        .add_global_state(
            "terms",
            ContractTerms {
                text: RicardianContract::default(),
                media: None,
            },
        )
        .unwrap()
        .add_global_state(
            "bridgeLocation",
            bridge_location(issue.chain_id, issue.bridge),
        )
        .unwrap();
        if let Some(list) = issue.reject_list {
            builder = builder.add_global_state("rejectList", list).unwrap();
        }
        for (i, right) in issue.rights.iter().enumerate() {
            let seal = GenesisSeal::with_blinding(right.txid, right.vout, 0x1000 + i as u64);
            builder = builder.add_rights("mintRight", seal).unwrap();
        }
        if let Some(link) = issue.link_right {
            let seal = GenesisSeal::with_blinding(link.txid, link.vout, 0x1100);
            builder = builder.add_rights("linkRight", seal).unwrap();
        }
        let genesis = builder
            .issue_contract_raw(ISSUED_AT)
            .unwrap()
            .into_consignment()
            .genesis;
        Self {
            contract_id: genesis.contract_id(),
            genesis,
            bundles: Vec::new(),
            mints: Vec::new(),
            rules: BridgedFungibleAsset::schema_rules(),
            nonce: 0,
        }
    }

    /// Genesis mint right `no`.
    pub fn genesis_right(&self, no: u16, outpoint: OutPoint) -> Utxo {
        Utxo {
            opout: Opout::new(self.genesis.id(), OS_MINT, no),
            outpoint,
        }
    }

    /// A transition of `name`, with a fresh nonce.
    pub fn transition(&mut self, name: &'static str) -> TransitionBuilder {
        self.nonce += 1;
        TransitionBuilder::named_transition(
            self.contract_id,
            self.rules.schema().clone(),
            name,
            self.rules.types().clone(),
        )
        .unwrap()
        .set_nonce(self.nonce)
    }

    /// Commits `transitions` as one bundle in a witness tx that spends
    /// `inputs` and pays `outputs` after its OP_RETURN (which is vout 0).
    pub fn commit(
        &mut self,
        transitions: Vec<Transition>,
        inputs: Vec<OutPoint>,
        outputs: Vec<TxOut>,
    ) -> Transaction {
        self.commit_psbt(transitions, inputs, outputs).tx
    }

    /// [`Self::commit`] as rgb-lib's `prepare_rgb_psbt` does it: each
    /// transition pushed to the PSBT, the OP_RETURN marked as host with the
    /// entropy, then [`rgb_commit`]. Named by the last transition's opid.
    pub fn commit_psbt(
        &mut self,
        transitions: Vec<Transition>,
        inputs: Vec<OutPoint>,
        outputs: Vec<TxOut>,
    ) -> Committed {
        let opid = transitions
            .last()
            .expect("a bundle commits a transition")
            .id();
        // psbtu orders known transitions by a hash map; the bundle keeps ours.
        let bundle = bundle_of(transitions.clone());
        let tree = self.mpc_tree(&bundle);
        let mut psbt = witness_psbt(inputs, outputs);
        for transition in transitions {
            psbt.push_rgb_transition(transition).unwrap();
        }
        let fascia = rgb_commit(&mut psbt, 0, tree.entropy());
        self.push_bundle(bundle, psbt.unsigned_tx.clone(), tree);
        Committed::of(opid, psbt, fascia)
    }

    /// [`Self::commit`] for a bundle the caller built, which no PSBT holds.
    pub fn commit_bundle(
        &mut self,
        bundle: TransitionBundle,
        inputs: Vec<OutPoint>,
        outputs: Vec<TxOut>,
    ) -> Transaction {
        let tree = self.mpc_tree(&bundle);
        self.commit_tree(bundle, tree, inputs, outputs)
    }

    /// [`Self::commit_bundle`] in a tx whose MPC tree also holds `other`, the
    /// message of another contract, as a wallet commits two assets in one tx.
    pub fn commit_bundle_beside(
        &mut self,
        bundle: TransitionBundle,
        other: (ProtocolId, Message),
        inputs: Vec<OutPoint>,
        outputs: Vec<TxOut>,
    ) -> Transaction {
        let mut source = self.mpc_source(&bundle);
        source.messages.insert(other.0, other.1).unwrap();
        let tree = MerkleTree::try_commit(&source).unwrap();
        self.commit_tree(bundle, tree, inputs, outputs)
    }

    /// Commits `tree` in the OP_RETURN of a new witness tx and records `bundle`.
    fn commit_tree(
        &mut self,
        bundle: TransitionBundle,
        tree: MerkleTree,
        inputs: Vec<OutPoint>,
        outputs: Vec<TxOut>,
    ) -> Transaction {
        let mut tx = witness_tx(inputs, outputs);
        <Transaction as EmbedCommitVerify<Commitment, OpretFirst>>::embed_commit(
            &mut tx,
            &tree.commit_id(),
        )
        .unwrap();
        self.push_bundle(bundle, tx.clone(), tree);
        tx
    }

    /// The MPC tree of the next bundle: its one message, fixed entropy.
    fn mpc_tree(&self, bundle: &TransitionBundle) -> MerkleTree {
        MerkleTree::try_commit(&self.mpc_source(bundle)).unwrap()
    }

    /// The MPC source of the next bundle: its one message, fixed entropy.
    fn mpc_source(&self, bundle: &TransitionBundle) -> MultiSource {
        let mut source = MultiSource {
            static_entropy: Some(0x5eed + self.bundles.len() as u64),
            ..Default::default()
        };
        source
            .messages
            .insert(
                ProtocolId::from(self.contract_id),
                Message::from(bundle.bundle_id()),
            )
            .unwrap();
        source
    }

    /// Records `bundle`, committed by `tx` under `tree`'s root in an OP_RETURN.
    fn push_bundle(&mut self, bundle: TransitionBundle, tx: Transaction, tree: MerkleTree) {
        let protocol = ProtocolId::from(self.contract_id);
        let mpc_proof = MerkleBlock::from(tree).to_merkle_proof(protocol).unwrap();
        self.bundles.push(WitnessBundle {
            tx,
            spv_proof: None,
            anchor: Anchor::new(mpc_proof, DbcProof::Opret(OpretProof::default())),
            bundle,
        });
    }

    /// Mints `amount` to `to`. The mint consumes the right, as rgb-lib builds
    /// it. The tx spends the right, then `extra_inputs`, and pays `outputs`
    /// (vout 1..).
    pub fn mint(
        &mut self,
        right: Utxo,
        amount: u64,
        before_block: u64,
        to: BuilderSeal<GraphSeal>,
        extra_inputs: Vec<OutPoint>,
        outputs: Vec<TxOut>,
    ) -> Committed {
        let mint = self
            .mint_transition(right, amount, before_block, to)
            .complete_transition()
            .unwrap();
        self.commit_mint(
            vec![mint],
            amount,
            before_block,
            right,
            extra_inputs,
            outputs,
        )
    }

    #[cfg(evm_to_rgb)]
    /// A [`Self::mint`] whose bundle also moves the right `beside`, on the
    /// UTXO of `right`, to `vout`, as rgb-lib moves other state of the UTXO it
    /// spends. A fixture of the mint wire test only.
    #[allow(dead_code, clippy::too_many_arguments)]
    pub fn mint_moving_right(
        &mut self,
        right: Utxo,
        amount: u64,
        before_block: u64,
        to: BuilderSeal<GraphSeal>,
        beside: Utxo,
        vout: u32,
        outputs: Vec<TxOut>,
    ) -> Committed {
        assert_eq!(
            beside.outpoint, right.outpoint,
            "this fixture's mint tx spends only the UTXO of its right"
        );
        let moved = self.rights_transition(beside, &[vout]);
        let mint = self
            .mint_transition(right, amount, before_block, to)
            .complete_transition()
            .unwrap();
        self.commit_mint(
            vec![moved, mint],
            amount,
            before_block,
            right,
            vec![],
            outputs,
        )
    }

    #[cfg(evm_to_rgb)]
    /// A [`Self::mint`] that also passes a new right on to vout 1. The schema
    /// refuses it; a refusal fixture of the mint wire test only.
    #[allow(dead_code)]
    pub fn mint_keeping_right(
        &mut self,
        right: Utxo,
        amount: u64,
        before_block: u64,
        to: BuilderSeal<GraphSeal>,
        extra_inputs: Vec<OutPoint>,
        outputs: Vec<TxOut>,
    ) -> Committed {
        let mint = self
            .mint_transition(right, amount, before_block, to)
            .add_rights("mintRight", GraphSeal::with_blinded_vout(1u32, self.nonce))
            .unwrap()
            .complete_transition()
            .unwrap();
        self.commit_mint(
            vec![mint],
            amount,
            before_block,
            right,
            extra_inputs,
            outputs,
        )
    }

    /// The mint of `amount` to `to` on `right`, still open for more outputs.
    fn mint_transition(
        &mut self,
        right: Utxo,
        amount: u64,
        before_block: u64,
        to: BuilderSeal<GraphSeal>,
    ) -> TransitionBuilder {
        self.transition("mint")
            .add_input(right.opout, AllocatedState::Void)
            .unwrap()
            .add_metadata("beforeBlock", BlockNumber::from(before_block))
            .unwrap()
            .add_global_state("issuedSupply", RgbAmount::from(amount))
            .unwrap()
            .add_fungible_state("assetOwner", to, amount)
            .unwrap()
    }

    /// Commits `transitions`, the mint last, in a tx that spends `right`, then
    /// `extra_inputs`, and records the mint's claim.
    fn commit_mint(
        &mut self,
        transitions: Vec<Transition>,
        amount: u64,
        before_block: u64,
        right: Utxo,
        extra_inputs: Vec<OutPoint>,
        outputs: Vec<TxOut>,
    ) -> Committed {
        let inputs = std::iter::once(right.outpoint)
            .chain(extra_inputs)
            .collect();
        let minted = self.commit_psbt(transitions, inputs, outputs);
        self.mints.push(Mint {
            opid: minted.opid,
            witness_id: minted.tx.compute_txid(),
            amount,
            before_block,
        });
        minted
    }

    /// Mints `amount` to a revealed seal on vout 2 of its witness tx, so a
    /// later transition can spend it. Returns the units.
    pub fn mint_owned(&mut self, right: Utxo, amount: u64, before_block: u64) -> Utxo {
        let to = BuilderSeal::from(GraphSeal::with_blinded_vout(2u32, 0x2000 + self.nonce));
        let minted = self.mint(
            right,
            amount,
            before_block,
            to,
            vec![],
            vec![dust(0x01), dust(0x02)],
        );
        Utxo {
            opout: Opout::new(minted.opid, OS_ASSET, 0),
            outpoint: OutPoint::new(minted.tx.compute_txid(), 2),
        }
    }

    /// A rights send to witness invoices: spends `right` and makes `count`
    /// rights, on vouts 1..=count of its witness tx. One right in, any number
    /// out.
    pub fn duplicate_right(&mut self, right: Utxo, count: u16) -> Vec<Utxo> {
        let vouts: Vec<u32> = (1..=u32::from(count)).collect();
        let outputs = (1..=count).map(|_| dust(0x05)).collect();
        let sent = self.send_rights(right, &vouts, vec![], outputs);
        rights_made(&sent, &vouts)
    }

    /// The rights send a mint wallet refills with: spends `right`, then
    /// `extra_inputs`, and puts one right on each of `vouts` of a tx that pays
    /// `outputs` (vout 1..).
    pub fn send_rights(
        &mut self,
        right: Utxo,
        vouts: &[u32],
        extra_inputs: Vec<OutPoint>,
        outputs: Vec<TxOut>,
    ) -> Committed {
        let send = self.rights_transition(right, vouts);
        let inputs = std::iter::once(right.outpoint)
            .chain(extra_inputs)
            .collect();
        self.commit_psbt(vec![send], inputs, outputs)
    }

    /// The propagate [`Self::send_rights`] commits, for a bundle the caller
    /// builds. Rights move only by propagate, one right in.
    pub fn rights_transition(&mut self, right: Utxo, vouts: &[u32]) -> Transition {
        let mut send = self
            .transition("propagate")
            .add_input(right.opout, AllocatedState::Void)
            .unwrap();
        for &vout in vouts {
            let seal = GraphSeal::with_blinded_vout(vout, self.nonce);
            send = send.add_rights("mintRight", seal).unwrap();
        }
        send.complete_transition().unwrap()
    }

    /// Moves `input` (holding `amount`) to vout 1 of a new witness tx.
    pub fn transfer(&mut self, input: Utxo, amount: u64) -> Utxo {
        let transfer = self
            .transition("transfer")
            .add_input(
                input.opout,
                AllocatedState::from(RevealedValue::from(amount)),
            )
            .unwrap()
            .add_fungible_state(
                "assetOwner",
                GraphSeal::with_blinded_vout(1u32, self.nonce),
                amount,
            )
            .unwrap()
            .complete_transition()
            .unwrap();
        let opid = transfer.id();
        let tx = self.commit(vec![transfer], vec![input.outpoint], vec![dust(0x03)]);
        Utxo {
            opout: Opout::new(opid, OS_ASSET, 0),
            outpoint: OutPoint::new(tx.compute_txid(), 1),
        }
    }

    /// Burns `burned` of `input` (holding `held`). The rest goes to vout 1 as
    /// rgb-lib does it: a split transfer first, then the burn of its output.
    /// `None` burns it all without the global, which consensus refuses.
    pub fn burn(
        &mut self,
        input: Utxo,
        held: u64,
        burned: Option<u64>,
        reason: Option<[u8; 32]>,
    ) -> Committed {
        let transitions = self.burn_transitions(input, held, burned, reason);
        self.commit_psbt(transitions, vec![input.outpoint], vec![dust(0x04)])
    }

    /// The transitions [`Self::burn`] commits, in bundle order: the split, if
    /// there is change, then the burn.
    pub fn burn_transitions(
        &mut self,
        input: Utxo,
        held: u64,
        burned: Option<u64>,
        reason: Option<[u8; 32]>,
    ) -> Vec<Transition> {
        let change = burned.map_or(0, |burned| held - burned);
        if change == 0 {
            return vec![self.burn_transition(input, held, burned, reason)];
        }
        let (split, burnable, _) = self.split(input, held, change);
        let burn = self.burn_transition(burnable, held - change, burned, reason);
        vec![split, burn]
    }

    /// The split of a burn with change: `change` to vout 1, the rest to a seal
    /// on the outpoint the burn tx spends, as rgb-lib puts it.
    fn split(&mut self, input: Utxo, held: u64, change: u64) -> (Transition, Utxo, GraphSeal) {
        let burnable_seal = GraphSeal::with_blinding(
            input.outpoint.txid,
            input.outpoint.vout,
            0x6000 + self.nonce,
        );
        let change_seal = GraphSeal::with_blinded_vout(1u32, self.nonce);
        let split = self
            .transition("transfer")
            .add_input(input.opout, AllocatedState::from(RevealedValue::from(held)))
            .unwrap()
            .add_fungible_state("assetOwner", change_seal, change)
            .unwrap()
            .add_fungible_state("assetOwner", burnable_seal, held - change)
            .unwrap()
            .complete_transition()
            .unwrap();
        let opout = Opout::new(split.id(), OS_ASSET, seal_index(&split, burnable_seal));
        (
            split,
            Utxo {
                opout,
                outpoint: input.outpoint,
            },
            change_seal,
        )
    }

    /// [`Self::burn`] of `burned` out of `held`, and the change its split
    /// leaves on vout 1. A `TS_BURN` has no owned state, so the change is an
    /// output of the `TS_TRANSFER` that splits the input before it, and that
    /// transfer is what a later burn of the rest spends.
    pub fn burn_keeping_change(
        &mut self,
        input: Utxo,
        held: u64,
        burned: u64,
        reason: Option<[u8; 32]>,
    ) -> (Committed, Utxo) {
        let (split, burnable, change_seal) = self.split(input, held, held - burned);
        let (split_opid, change_index) = (split.id(), seal_index(&split, change_seal));
        let burn = self.burn_transition(burnable, burned, Some(burned), reason);
        let committed = self.commit_psbt(vec![split, burn], vec![input.outpoint], vec![dust(0x04)]);
        let change = Utxo {
            opout: Opout::new(split_opid, OS_ASSET, change_index),
            outpoint: OutPoint::new(committed.tx.compute_txid(), 1),
        };
        (committed, change)
    }

    /// The burn of the whole of `input` (holding `held`), for a bundle the
    /// caller builds. The schema gives a burn no outputs.
    pub fn burn_transition(
        &mut self,
        input: Utxo,
        held: u64,
        burned: Option<u64>,
        reason: Option<[u8; 32]>,
    ) -> Transition {
        let mut burn = self
            .transition("burn")
            .add_input(input.opout, AllocatedState::from(RevealedValue::from(held)))
            .unwrap();
        if let Some(burned) = burned {
            burn = burn
                .add_global_state("burnedAsset", RgbAmount::from(burned))
                .unwrap();
        }
        if let Some(reason) = reason {
            burn = burn
                .add_global_state(
                    "burnReason",
                    BurnReason::from(Bytes32::from_byte_array(reason)),
                )
                .unwrap();
        }
        burn.complete_transition().unwrap()
    }

    /// The consignment of the history, every witness proven (see [`prove_witnesses`]).
    pub fn as_transfer(&self) -> Transfer {
        let mut transfer = Transfer {
            version: ConsignmentVer::V1,
            transfer: true,
            genesis: self.genesis.clone(),
            bundles: Confined::try_from(self.bundles.clone()).unwrap(),
        };
        prove_witnesses(&mut transfer);
        transfer
    }

    /// The TFR file bytes, as the bridge sends them.
    pub fn consignment(&self) -> Vec<u8> {
        save(&self.as_transfer())
    }
}

/// The index of the `OS_ASSET` output on `seal`: the builder sorts outputs by seal.
fn seal_index(transition: &Transition, seal: GraphSeal) -> u16 {
    let assigns = transition.assignments.get(&OS_ASSET).unwrap().as_fungible();
    let no = assigns
        .iter()
        .position(|a| a.revealed_seal() == Some(seal))
        .unwrap();
    u16::try_from(no).unwrap()
}

/// The rights `sent` made, one per vout of `vouts` in ascending order, as
/// [`History::send_rights`] numbers them.
pub fn rights_made(sent: &Committed, vouts: &[u32]) -> Vec<Utxo> {
    let txid = sent.tx.compute_txid();
    vouts
        .iter()
        .zip(0u16..)
        .map(|(&vout, no)| Utxo {
            opout: Opout::new(sent.opid, OS_MINT, no),
            outpoint: OutPoint::new(txid, vout),
        })
        .collect()
}

/// The witness txids of `transfer` in display byte order, sorted, each once.
/// A test chain mines them one per block in this order, from height 1.
pub fn mined_order(transfer: &Transfer) -> Vec<[u8; 32]> {
    let mut txids: Vec<[u8; 32]> = transfer
        .bundles
        .iter()
        .map(|bundle| {
            let mut txid = bundle.witness_id().to_byte_array();
            txid.reverse();
            txid
        })
        .collect();
    txids.sort_unstable();
    txids.dedup();
    txids
}

/// Gives every witness the SPV proof of a block it is the only transaction
/// of, at its [`mined_order`] height.
pub fn prove_witnesses(transfer: &mut Transfer) {
    let order = mined_order(transfer);
    for bundle in transfer.bundles.iter_mut() {
        let mut txid = bundle.witness_id().to_byte_array();
        txid.reverse();
        let height = order.iter().position(|mined| *mined == txid).unwrap() + 1;
        bundle.spv_proof = Some(SpvProof {
            block_height: NonZeroU32::new(u32::try_from(height).unwrap()).unwrap(),
            pos: 0,
            merkle: Confined::default(),
        });
    }
}

/// Gives every witness the SPV proof of its block in `blocks`: block `i` at
/// height `i + 1`, its txs in the given order. A block may hold several
/// witnesses, unlike in [`prove_witnesses`].
pub fn prove_in_blocks(transfer: &mut Transfer, blocks: &[Vec<bitcoin::Txid>]) {
    for bundle in transfer.bundles.iter_mut() {
        let txid = bundle.witness_id();
        let (height, txids, pos) = blocks
            .iter()
            .zip(1u32..)
            .find_map(|(txids, height)| {
                let pos = txids.iter().position(|t| *t == txid)?;
                Some((height, txids, pos))
            })
            .expect("every witness is in a block");
        bundle.spv_proof = Some(SpvProof {
            block_height: NonZeroU32::new(height).unwrap(),
            pos: u32::try_from(pos).unwrap(),
            merkle: Confined::try_from(merkle_path(txids, pos)).unwrap(),
        });
    }
}

/// The sibling hashes from the tx at `pos` of a block of `txids` up to its
/// merkle root. Bitcoin pairs the last node of an odd level with itself.
fn merkle_path(txids: &[bitcoin::Txid], mut pos: usize) -> Vec<TxMerkleNode> {
    let mut level: Vec<sha256d::Hash> = txids.iter().map(|t| t.to_raw_hash()).collect();
    let mut path = Vec::new();
    while level.len() > 1 {
        if level.len() % 2 == 1 {
            level.push(*level.last().unwrap());
        }
        path.push(TxMerkleNode::from_raw_hash(level[pos ^ 1]));
        level = level
            .chunks(2)
            .map(|pair| {
                let mut engine = sha256d::Hash::engine();
                engine.input(pair[0].as_byte_array());
                engine.input(pair[1].as_byte_array());
                sha256d::Hash::from_engine(engine)
            })
            .collect();
        pos /= 2;
    }
    path
}

/// The TFR file bytes of `transfer`.
pub fn save(transfer: &Transfer) -> Vec<u8> {
    let mut bytes = Vec::new();
    transfer.save(&mut bytes).unwrap();
    bytes
}

/// The PSBT of a witness tx that spends `inputs` and pays `outputs` after an
/// empty OP_RETURN at vout 0. It holds no RGB data yet.
pub fn witness_psbt(inputs: Vec<OutPoint>, outputs: Vec<TxOut>) -> Psbt {
    Psbt::from_unsigned_tx(witness_tx(inputs, outputs)).unwrap()
}

/// Commits `psbt` as the pinned rgb-lib does: opret host `host` with `entropy`,
/// psbtu's `rgb_commit`, then the RGB keys stripped. Returns the fascia.
pub fn rgb_commit(psbt: &mut Psbt, host: usize, entropy: u64) -> Fascia {
    let output = &mut psbt.outputs[host];
    output.set_opret_host();
    output.set_mpc_entropy(entropy).unwrap();
    psbt.set_rgb_close_method(CloseMethod::OpretFirst);
    let fascia = psbt.rgb_commit().unwrap();
    strip_rgb_data(psbt);
    fascia
}

/// [`rgb_commit`] with a tapret commitment in output `host`, a P2TR output
/// with an empty tap tree. psbtu tweaks `internal_key` with the commitment
/// and rewrites the output script. A refusal fixture of the mint signer only.
#[cfg(evm_to_rgb)]
pub fn rgb_commit_tapret(
    psbt: &mut Psbt,
    host: usize,
    internal_key: bitcoin::XOnlyPublicKey,
    entropy: u64,
) -> Fascia {
    let output = &mut psbt.outputs[host];
    output.tap_internal_key = Some(internal_key);
    output.set_tapret_host();
    output.set_mpc_entropy(entropy).unwrap();
    psbt.set_rgb_close_method(CloseMethod::TapretFirst);
    let fascia = psbt.rgb_commit().unwrap();
    strip_rgb_data(psbt);
    fascia
}

/// rgb-lib's `strip_rgb_data`: drops the RGB, MPC, OPRET and TAPRET
/// proprietary keys from the global map, the inputs and the outputs.
fn strip_rgb_data(psbt: &mut Psbt) {
    let is_rgb = |key: &bitcoin::psbt::raw::ProprietaryKey| {
        [
            &PSBT_RGB_PREFIX[..],
            &PSBT_MPC_PREFIX[..],
            &PSBT_OPRET_PREFIX[..],
            &PSBT_TAPRET_PREFIX[..],
        ]
        .contains(&key.prefix.as_slice())
    };
    psbt.proprietary.retain(|key, _| !is_rgb(key));
    for input in &mut psbt.inputs {
        input.proprietary.retain(|key, _| !is_rgb(key));
    }
    for output in &mut psbt.outputs {
        output.proprietary.retain(|key, _| !is_rgb(key));
    }
}

/// The fascia file bytes, as rgb-lib's `write_fascia` writes them.
pub fn fascia_bytes(fascia: &Fascia) -> Vec<u8> {
    fascia.to_strict_serialized::<U32>().unwrap().release()
}

/// A 1000-sat output to a throwaway P2WPKH.
pub fn dust(tag: u8) -> TxOut {
    TxOut {
        value: Amount::from_sat(1_000),
        script_pubkey: ScriptBuf::new_p2wpkh(&bitcoin::WPubkeyHash::from_byte_array([tag; 20])),
    }
}

/// One bundle of `transitions`: each input maps to its transition.
pub fn bundle_of(transitions: Vec<Transition>) -> TransitionBundle {
    let known: Vec<KnownTransition> = transitions
        .into_iter()
        .map(|t| KnownTransition::new(t.id(), t))
        .collect();
    let input_map: BTreeMap<Opout, OpId> = known
        .iter()
        .flat_map(|k| k.transition.inputs.iter().map(|input| (*input, k.opid)))
        .collect();
    TransitionBundle {
        input_map: Confined::try_from(input_map).unwrap(),
        known_transitions: Confined::try_from(known).unwrap(),
    }
}

fn witness_tx(inputs: Vec<OutPoint>, outputs: Vec<TxOut>) -> Transaction {
    let commitment = TxOut {
        value: Amount::ZERO,
        script_pubkey: Builder::new().push_opcode(OP_RETURN).into_script(),
    };
    Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: inputs
            .into_iter()
            .map(|previous_output| TxIn {
                previous_output,
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            })
            .collect(),
        output: std::iter::once(commitment).chain(outputs).collect(),
    }
}
