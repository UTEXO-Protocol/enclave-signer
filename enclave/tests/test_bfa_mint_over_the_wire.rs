//! A BFA mint over the wire, end to end, and the txid bind.
//!
//! The mint signer reads the mint from the fascia rgb-lib writes for the PSBT's
//! tx. The txid bind assumes every input finalizes with an empty `scriptSig`. A
//! P2SH-wrapped SegWit input pushes its redeemScript there (BIP-16), which
//! changes the txid, so the broadcastable tx is not the one the PSBT commits.
//!
//! Runs over the wire through `handle_sign`, so the `FundsIn` read with its
//! finality and the mint-right rule are on the path. A receiving consumer then
//! validates the consignment in full.
//! Mint/burn flow only.
// A full mint over the wire: the EVM -> RGB direction.
#![cfg(all(feature = "rgb-validation", evm_to_rgb))]

// Shared with the unit tests; this file uses only the mint half.
#[allow(dead_code)]
#[path = "../src/test_support/bfa_consignment.rs"]
mod bfa_consignment;

use std::io::{self, Cursor, Read, Write};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use alloy_sol_types::{sol, SolCall, SolEvent};
use bfa_consignment::Committed;
use bfa_consignment::{History, Issue, Utxo};
use bitcoin::bip32::{ChildNumber, DerivationPath};
use bitcoin::blockdata::script::{Builder, PushBytesBuf};
use bitcoin::hashes::Hash;
use bitcoin::key::TapTweak;
use bitcoin::psbt::Psbt;
use bitcoin::secp256k1::{Keypair, Message, Secp256k1, SecretKey};
use bitcoin::sighash::{EcdsaSighashType, Prevouts, SighashCache, TapSighashType};
use bitcoin::{
    absolute, transaction, Amount, Network, OutPoint, ScriptBuf, Sequence, Transaction, TxIn,
    TxOut, Txid, Witness, XOnlyPublicKey,
};
use rgbstd::containers::{
    ClaimResolverError, ConsignmentExt, FileContent, LockId, ResolveClaim, Transfer,
};
use rgbstd::contract::IssuerWrapper;
use rgbstd::stl::{BridgeLocation, RejectListLocation};
use rgbstd::validation::{
    Claim, Failure, ResolveWitness, ValidationConfig, ValidationError, WitnessResolverError,
    WitnessStatus,
};
use rgbstd::vm::WitnessOrd;
use rgbstd::{BuilderSeal, ChainNet, ContractId, GraphSeal, Opout};
use schemata::BridgedFungibleAsset;
use utexo_bridge_enclave::config::{BridgeConfig, DEFAULT_MINT_WITNESS_SAT};
use utexo_bridge_enclave::conn::RESPONSE_MARGIN;
use utexo_bridge_enclave::framing;
use utexo_bridge_enclave::keys::{AccountType, KeyManager};
use utexo_bridge_enclave::networks::evm::events::{EvmReceiptProvider, LogEntry, ReceiptData};
use utexo_bridge_enclave::networks::evm::reject_list::{entriesCall, lengthCall, Entry};
use utexo_bridge_enclave::networks::rgb::spv::{checkpoint_for, HeaderChain, Network as SpvNet};
use utexo_bridge_enclave::networks::rgb::validation::{
    serve_stalling_on_inspection, serve_stalling_on_psbt_decode, ChildProgram, RgbValidator,
    TEST_ENTRY_ENV,
};
use utexo_bridge_enclave::policy::{BuildContext, EvmDataSource, SecurityPolicy};
use utexo_bridge_enclave::proto::enclave_request::Request;
use utexo_bridge_enclave::proto::enclave_response::Response;
use utexo_bridge_enclave::proto::sign_request::{DestinationNetwork, SourceNetwork};
use utexo_bridge_enclave::proto::{
    EnclaveRequest, EnclaveResponse, EvmSource, RgbDestination, SignRequest,
};
use utexo_bridge_enclave::server::{self, ServerContext};
use utexo_bridge_enclave::state::EnclaveState;

const SEED: [u8; 64] = [0x42; 64];
/// The bridge entry contract: pinned in the enclave and written into genesis.
const FUNDS_IN_CONTRACT: [u8; 20] = [0xB1; 20];
/// `EVM_CHAIN_ID` of the enclave and the chain in genesis.
const EVM_CHAIN_ID: u64 = 1;
const DEPOSIT_TX: [u8; 32] = [0x11; 32];
const TOKEN_CONTRACT: [u8; 20] = [0x7E; 20];
const MINTED: u64 = 100_000;
/// The mint's `beforeBlock`. The lock is at `LOCK_BLOCK`, which the node's
/// `EVM_FINALITY_TAG` head covers.
const BEFORE_BLOCK: u64 = 110;
const LOCK_BLOCK: u64 = 100;
const BRIDGE_FUNDS: u64 = 10_000;
const BRIDGE_CHANGE: u64 = 9_700;
/// What a mint of `Shape::MovesRightBesideVanilla` pays our Vanilla output,
/// out of the bridge change.
const VANILLA_SATS: u64 = 500;
/// A witness mint's change: the right's sats less the witness output and the fee.
const WITNESS_BRIDGE_CHANGE: u64 = BRIDGE_FUNDS - DEFAULT_MINT_WITNESS_SAT - 300;
const AUX_FUNDS: u64 = 2_000;
/// The free Colored UTXO a mint of `Shape::FeeInput` spends beside its right.
/// The change then holds more than the right alone, so the right cannot fund
/// the mint on its own.
const FEE_INPUT_SATS: u64 = 5_000;
const USER_FUNDS: u64 = 1_000;
/// The `IRgbRejectList` a listed asset names, on `EVM_CHAIN_ID`.
const LIST: [u8; 20] = [0x4e; 20];

// The two logs `handle_sign` reads from the deposit receipt, in the shape
// `IBridge.sol` emits them.
sol! {
    event FundsIn(address indexed sender, uint256 indexed lockId, uint64 amount);
    event BridgeFundsIn(
        bytes32 indexed operationId, bytes32 indexed sourceSender, address indexed sender,
        bytes32 authorizationNonce, uint256 amount, uint256 netAmount, uint256 tokenCommission,
        uint256 nativeCommission, uint256 sourceChainId, uint256 destinationChainId,
        string destinationAddress, bytes settlementData
    );
}

fn foreign(b: u8) -> Keypair {
    Keypair::from_secret_key(&Secp256k1::new(), &SecretKey::from_slice(&[b; 32]).unwrap())
}

/// Our Colored key at m/86'/827167'/0'/0/0. A deposit is signed under it.
fn colored_key(keys: &KeyManager) -> (XOnlyPublicKey, DerivationPath) {
    colored_key_at(keys, 0)
}

/// Our Colored key at m/86'/827167'/0'/0/`index`.
fn colored_key_at(keys: &KeyManager, index: u32) -> (XOnlyPublicKey, DerivationPath) {
    let child = [ChildNumber::from(0), ChildNumber::from(index)];
    let sk = keys.derive_btc_child(AccountType::Colored, &child).unwrap();
    let xonly = XOnlyPublicKey::from_keypair(&Keypair::from_secret_key(&Secp256k1::new(), &sk)).0;
    let path = DerivationPath::from(vec![
        ChildNumber::from_hardened_idx(86).unwrap(),
        ChildNumber::from_hardened_idx(827167).unwrap(),
        ChildNumber::from_hardened_idx(0).unwrap(),
        child[0],
        child[1],
    ]);
    (xonly, path)
}

/// Our Vanilla key at m/86'/1'/0'/0/0, the account the plain-BTC path signs.
fn vanilla_key(keys: &KeyManager) -> (XOnlyPublicKey, DerivationPath) {
    let child = [ChildNumber::from(0), ChildNumber::from(0)];
    let sk = keys.derive_btc_child(AccountType::Vanilla, &child).unwrap();
    let xonly = XOnlyPublicKey::from_keypair(&Keypair::from_secret_key(&Secp256k1::new(), &sk)).0;
    let path = DerivationPath::from(vec![
        ChildNumber::from_hardened_idx(86).unwrap(),
        ChildNumber::from_hardened_idx(1).unwrap(),
        ChildNumber::from_hardened_idx(0).unwrap(),
        child[0],
        child[1],
    ]);
    (xonly, path)
}

/// The bridge's own BIP-86 key-path address for `our` key.
fn bridge_address(our: XOnlyPublicKey) -> ScriptBuf {
    ScriptBuf::new_p2tr(&Secp256k1::new(), our, None)
}

/// A regtest coinbase paying `value` to `spk` at output 0. `height` keeps the
/// txids distinct.
fn coinbase(height: i64, value: u64, spk: ScriptBuf) -> Transaction {
    Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::null(),
            script_sig: Builder::new().push_int(height).into_script(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(value),
            script_pubkey: spk,
        }],
    }
}

/// The free Colored UTXO of our key at index 1 that a mint of
/// `Shape::FeeInput` spends as its fee input.
fn fee_input_funding() -> Transaction {
    let keys = KeyManager::from_seed(SEED, Network::Regtest).unwrap();
    coinbase(
        104,
        FEE_INPUT_SATS,
        bridge_address(colored_key_at(&keys, 1).0),
    )
}

/// The BIP-16 `scriptSig` of a P2SH-wrapped input: one push of the redeemScript.
fn push_redeem(redeem: &ScriptBuf) -> ScriptBuf {
    Builder::new()
        .push_slice(PushBytesBuf::try_from(redeem.to_bytes()).unwrap())
        .into_script()
}

/// The auxiliary input under test: P2SH-wrapped P2WPKH with its own funding.
/// Its only consensus-valid finalization pushes the redeemScript into `scriptSig`.
struct Aux {
    funding: Transaction,
    redeem: ScriptBuf,
    key: Keypair,
}

fn wrapped_segwit_aux() -> Aux {
    let key = foreign(0xC1);
    let pk = bitcoin::PublicKey::new(key.public_key());
    let redeem = ScriptBuf::new_p2wpkh(&pk.wpubkey_hash().unwrap());
    let funding = coinbase(102, AUX_FUNDS, ScriptBuf::new_p2sh(&redeem.script_hash()));
    Aux {
        funding,
        redeem,
        key,
    }
}

/// One BFA deposit, as the coordinator hands it to the enclave.
struct Deposit {
    consignment: Vec<u8>,
    /// The issuer's seed send, which made the right.
    seed: Committed,
    mint: Committed,
    contract_id: ContractId,
    /// The seeded right the mint spent.
    right: Opout,
    /// The deposit's `destinationAddress`. The Bridge keeps it empty.
    destination_address: String,
    user_funding: Transaction,
}

/// Where a mint puts its units.
#[derive(Clone, Copy)]
enum Payee {
    /// The user's blinded seal.
    Blinded,
    /// The user's output on vout 1 of the mint tx.
    Witness,
}

/// The mint's seal and the outputs it pays from vout 1, for `payee`. The user
/// holds `user_funding`'s output.
fn pay(
    payee: Payee,
    user_funding: &Transaction,
    bridge_spk: &ScriptBuf,
) -> (BuilderSeal<GraphSeal>, Vec<TxOut>) {
    let change = |sats| TxOut {
        value: Amount::from_sat(sats),
        script_pubkey: bridge_spk.clone(),
    };
    match payee {
        Payee::Blinded => {
            let secret = GraphSeal::with_blinding(user_funding.compute_txid(), 0u32, 0x2222)
                .to_secret_seal();
            (BuilderSeal::Concealed(secret), vec![change(BRIDGE_CHANGE)])
        }
        Payee::Witness => {
            let to_user = TxOut {
                value: Amount::from_sat(DEFAULT_MINT_WITNESS_SAT),
                script_pubkey: user_funding.output[0].script_pubkey.clone(),
            };
            let outputs = vec![to_user, change(WITNESS_BRIDGE_CHANGE)];
            let seal = BuilderSeal::from(GraphSeal::with_blinded_vout(1u32, 0x2222));
            (seal, outputs)
        }
    }
}

/// What a mint does beside paying its units.
#[derive(Clone, Copy)]
enum Shape {
    /// Consumes its right, as rgb-lib builds it.
    Plain,
    /// Passes its right on to the bridge change.
    KeepsRight,
    /// Moves a second right on the spent UTXO to this vout by a second
    /// transition, as rgb-lib moves other state of the UTXO it spends.
    MovesRightTo(u32),
    /// [`Shape::MovesRightTo`] in a tx that pays an output of our Vanilla
    /// account on vout 1, before the bridge change.
    MovesRightBesideVanilla(u32),
    /// Consumes its right and spends [`fee_input_funding`] as a fee input
    /// (F7), with that UTXO's sats in the bridge change.
    FeeInput,
}

/// Issues a BFA asset, with `reject_list` if any. The issuer seeds its right
/// to the bridge's key-path output (`bridge_spk`, vout 1 of the seed). A
/// `mint` of `shape` gives `issued` units to `payee`. Its witness tx spends
/// the right and `aux` (if any).
fn issue_and_mint(
    bridge_spk: &ScriptBuf,
    aux: Option<&Aux>,
    reject_list: Option<RejectListLocation>,
    shape: Shape,
    payee: Payee,
    issued: u64,
) -> Deposit {
    let issuer_utxo = OutPoint::new(Txid::from_byte_array([0x15; 32]), 0);
    let mut history = History::issue(Issue {
        reject_list,
        ..Issue::new(EVM_CHAIN_ID, FUNDS_IN_CONTRACT, vec![issuer_utxo])
    });
    let genesis_right = history.genesis_right(0, issuer_utxo);
    let seeded_to = TxOut {
        value: Amount::from_sat(BRIDGE_FUNDS),
        script_pubkey: bridge_spk.clone(),
    };
    // These mints spend only the UTXO of their right, so the right they move
    // shares it.
    let seeded_vouts: &[u32] = match shape {
        Shape::MovesRightTo(_) | Shape::MovesRightBesideVanilla(_) => &[1, 1],
        Shape::Plain | Shape::KeepsRight | Shape::FeeInput => &[1],
    };
    let seed = history.send_rights(genesis_right, seeded_vouts, vec![], vec![seeded_to]);
    let rights: Vec<Utxo> = bfa_consignment::rights_made(&seed, seeded_vouts);
    let right = rights[0];

    // A UTXO of the user's key: a blinded seal sits on it, a witness mint pays its script.
    let user_spk =
        ScriptBuf::new_p2tr(&Secp256k1::new(), foreign(0xD1).x_only_public_key().0, None);
    let user_funding = coinbase(103, USER_FUNDS, user_spk);

    let mut extra = aux
        .map(|aux| vec![OutPoint::new(aux.funding.compute_txid(), 0)])
        .unwrap_or_default();
    let (to, mut outputs) = pay(payee, &user_funding, bridge_spk);
    if let Shape::FeeInput = shape {
        extra.push(OutPoint::new(fee_input_funding().compute_txid(), 0));
        let change = outputs.last_mut().expect("the bridge change");
        change.value += Amount::from_sat(FEE_INPUT_SATS);
    }
    if let Shape::MovesRightBesideVanilla(_) = shape {
        let keys = KeyManager::from_seed(SEED, Network::Regtest).unwrap();
        let change = outputs.last_mut().expect("the bridge change");
        change.value -= Amount::from_sat(VANILLA_SATS);
        let vanilla = TxOut {
            value: Amount::from_sat(VANILLA_SATS),
            script_pubkey: bridge_address(vanilla_key(&keys).0),
        };
        outputs.insert(0, vanilla);
    }
    let mint = match shape {
        Shape::Plain | Shape::FeeInput => {
            history.mint(right, issued, BEFORE_BLOCK, to, extra, outputs)
        }
        Shape::KeepsRight => mint_keeping_right(
            &mut history,
            right,
            issued,
            BEFORE_BLOCK,
            to,
            extra,
            outputs,
        ),
        Shape::MovesRightTo(vout) | Shape::MovesRightBesideVanilla(vout) => mint_moving_right(
            &mut history,
            right,
            issued,
            BEFORE_BLOCK,
            to,
            rights[1],
            vout,
            outputs,
        ),
    };

    Deposit {
        consignment: history.consignment(),
        seed,
        mint,
        contract_id: history.contract_id,
        right: right.opout,
        destination_address: String::new(),
        user_funding,
    }
}

/// A [`History::mint`] that also passes a new right on to vout 1. The schema
/// refuses it.
fn mint_keeping_right(
    history: &mut History,
    right: Utxo,
    amount: u64,
    before_block: u64,
    to: BuilderSeal<GraphSeal>,
    extra_inputs: Vec<OutPoint>,
    outputs: Vec<TxOut>,
) -> Committed {
    let mint = history
        .mint_transition(right, amount, before_block, to)
        .add_rights(
            "mintRight",
            GraphSeal::with_blinded_vout(1u32, history.nonce),
        )
        .unwrap()
        .complete_transition()
        .unwrap();
    history.commit_mint(
        vec![mint],
        amount,
        before_block,
        right,
        extra_inputs,
        outputs,
    )
}

/// A [`History::mint`] whose bundle also moves the right `beside`, on the UTXO
/// of `right`, to `vout`, as rgb-lib moves other state of the UTXO it spends.
#[allow(clippy::too_many_arguments)]
fn mint_moving_right(
    history: &mut History,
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
    let moved = history.rights_transition(beside, &[vout]);
    let mint = history
        .mint_transition(right, amount, before_block, to)
        .complete_transition()
        .unwrap();
    history.commit_mint(
        vec![moved, mint],
        amount,
        before_block,
        right,
        vec![],
        outputs,
    )
}

fn log<E: SolEvent>(event: &E) -> LogEntry {
    LogEntry {
        address: FUNDS_IN_CONTRACT,
        topics: event.encode_topics().into_iter().map(|t| t.0 .0).collect(),
        data: event.encode_data(),
    }
}

/// The EVM deposit receipt: `FundsIn` under `lock_id` and `BridgeFundsIn`
/// with `destination_address`, both from the pinned contract, at `block`. The
/// enclave reads this receipt and does not trust the listener.
fn deposit_receipt(
    lock_id: [u8; 32],
    operation_id: [u8; 32],
    destination_address: &str,
    block: u64,
) -> ReceiptData {
    let funds_in = FundsIn {
        sender: [0xde; 20].into(),
        lockId: alloy_primitives::U256::from_be_bytes(lock_id),
        amount: MINTED,
    };
    let bridge_funds_in = BridgeFundsIn {
        operationId: operation_id.into(),
        sourceSender: [0x5c; 32].into(),
        sender: [0xde; 20].into(),
        authorizationNonce: [0u8; 32].into(),
        amount: alloy_primitives::U256::from(MINTED),
        netAmount: alloy_primitives::U256::from(MINTED),
        tokenCommission: alloy_primitives::U256::ZERO,
        nativeCommission: alloy_primitives::U256::ZERO,
        sourceChainId: alloy_primitives::U256::ZERO,
        destinationChainId: alloy_primitives::U256::from(
            utexo_bridge_enclave::networks::evm::RGB_CHAIN_ID,
        ),
        destinationAddress: destination_address.into(),
        settlementData: Default::default(),
    };
    ReceiptData {
        status_success: true,
        block_number: block,
        block_hash: [0x42; 32],
        logs: vec![log(&funds_in), log(&bridge_funds_in)],
    }
}

/// The EVM node: the deposit's receipt, the block its finality tag reports,
/// and the reject list at `LIST` as (opout, reject), all finalized.
struct DepositChain {
    receipt: ReceiptData,
    tagged_head: u64,
    list: Vec<(Opout, bool)>,
    /// The selector of each `eth_call` the enclave made.
    calls: Arc<Mutex<Vec<[u8; 4]>>>,
}

impl DepositChain {
    fn entries(&self, args: &[u8]) -> Vec<u8> {
        let call = entriesCall::abi_decode_raw(args).unwrap();
        let start = usize::try_from(call.start).unwrap();
        let end = usize::try_from(call.end).unwrap();
        let page: Vec<Entry> = self.list[start..end]
            .iter()
            .map(|(opout, reject)| Entry {
                opId: bfa_consignment::opid_bytes(opout.op).into(),
                assignmentType: amplify::Wrapper::to_inner(&opout.ty),
                no: opout.no,
                reject: *reject,
            })
            .collect();
        entriesCall::abi_encode_returns(&page)
    }
}

impl EvmReceiptProvider for DepositChain {
    fn get_transaction_receipt(
        &self,
        tx_hash: &[u8; 32],
    ) -> utexo_bridge_enclave::error::Result<Option<ReceiptData>> {
        Ok((*tx_hash == DEPOSIT_TX).then(|| self.receipt.clone()))
    }

    fn get_block_by_tag(
        &self,
        _tag: attestation_verify::EvmFinalityTag,
    ) -> utexo_bridge_enclave::error::Result<
        Option<utexo_bridge_enclave::networks::evm::events::BlockData>,
    > {
        self.get_block_by_number(self.tagged_head)
    }

    fn get_block_by_number(
        &self,
        number: u64,
    ) -> utexo_bridge_enclave::error::Result<
        Option<utexo_bridge_enclave::networks::evm::events::BlockData>,
    > {
        Ok(Some(
            utexo_bridge_enclave::networks::evm::events::BlockData {
                number,
                hash: self.receipt.block_hash,
            },
        ))
    }

    fn get_chain_id(&self) -> utexo_bridge_enclave::error::Result<u64> {
        Ok(EVM_CHAIN_ID)
    }

    fn call(
        &self,
        to: &[u8; 20],
        data: &[u8],
        _block: u64,
    ) -> utexo_bridge_enclave::error::Result<Vec<u8>> {
        assert_eq!(*to, LIST, "an eth_call to another contract");
        let selector: [u8; 4] = data[..4].try_into().unwrap();
        self.calls.lock().unwrap().push(selector);
        Ok(match selector {
            lengthCall::SELECTOR => {
                lengthCall::abi_encode_returns(&alloy_primitives::U256::from(self.list.len()))
            }
            entriesCall::SELECTOR => self.entries(&data[4..]),
            _ => panic!("unexpected eth_call selector 0x{}", hex::encode(selector)),
        })
    }
}

/// A production-shaped context: pinned bridge config, real validator, the
/// deposit's chain behind the EVM client, keys from `SEED`.
fn bridge_config(contract_id: &ContractId) -> BridgeConfig {
    BridgeConfig {
        chain_id: EVM_CHAIN_ID,
        bridge_contract: [0x11; 20],
        funds_in_contract: FUNDS_IN_CONTRACT,
        token_contract: TOKEN_CONTRACT,
        rgb_asset_id: (*contract_id).into(),
        ..Default::default()
    }
}

/// The operationId the Bridge derives for the deposit that backs this mint.
fn operation_id(deposit: &Deposit) -> [u8; 32] {
    utexo_bridge_enclave::networks::evm::events::rgb_mint_deposit_id(
        &bridge_config(&deposit.contract_id),
        &deposit.mint.lock_id(),
        MINTED,
    )
    .unwrap()
}

fn context(bridge_config: BridgeConfig, chain: DepositChain) -> ServerContext {
    let state = EnclaveState::new(Network::Regtest);
    state.initialize_from_seed(SEED).unwrap();
    let policy = SecurityPolicy::resolve(
        &BuildContext::current(),
        &bridge_config,
        EvmDataSource::Disabled,
        None,
    );
    let mut ctx = ServerContext::new(
        state,
        bridge_config,
        Mutex::new(HeaderChain::new(
            SpvNet::Regtest,
            checkpoint_for(SpvNet::Regtest),
        )),
    );
    // The PSBT, the EVM RPC responses and the fascia inspection go to the
    // validator child of the request: the enclave binary that cargo built for
    // this test.
    ctx.validator_program = Some(ChildProgram::binary(env!(
        "CARGO_BIN_EXE_utexo-bridge-enclave"
    )));
    let launch = ctx.launch_mut().unwrap();
    launch.policy = policy;
    launch.rgb_validator = Some(RgbValidator::new("regtest").unwrap());
    launch.evm_rpc_client = Some(Box::new(chain));
    ctx
}

/// One framed request in, one framed response out, as over vsock. The handler
/// writes the response after the request in the cursor.
fn sign_over_the_wire(ctx: &ServerContext, req: SignRequest) -> EnclaveResponse {
    exchange(req, |wire| server::handle_connection(wire, ctx))
}

/// [`sign_over_the_wire`] with the request deadline at `deadline`.
fn sign_over_the_wire_until(
    ctx: &ServerContext,
    req: SignRequest,
    deadline: Instant,
) -> EnclaveResponse {
    exchange(req, |wire| {
        server::handle_connection_until(wire, ctx, deadline)
    })
}

fn exchange(req: SignRequest, handle: impl FnOnce(&mut Cursor<Vec<u8>>)) -> EnclaveResponse {
    let mut wire = Cursor::new(Vec::new());
    let request = EnclaveRequest {
        request: Some(Request::Sign(req)),
    };
    framing::write_message(&mut wire, &request).unwrap();
    let request_len = wire.position();
    wire.set_position(0);
    handle(&mut wire);
    wire.set_position(request_len);
    framing::read_message(&mut wire).unwrap()
}

struct Built {
    psbt: Psbt,
    deposit: Deposit,
}

/// One deposit as the coordinator would hand it over: the PSBT rgb-lib
/// committed, with the metadata it writes. The bridge's input is the seeded
/// right's output; `aux`, if any, is appended. The change is ours (rule C).
fn build_on(
    aux: Option<&Aux>,
    reject_list: Option<RejectListLocation>,
    shape: Shape,
    payee: Payee,
) -> Built {
    build_issuing(aux, reject_list, shape, payee, MINTED)
}

/// The same valid mint shape, with `issued` units committed in its fascia.
/// The request and both EVM receipt events still name `MINTED` units.
fn build_issuing(
    aux: Option<&Aux>,
    reject_list: Option<RejectListLocation>,
    shape: Shape,
    payee: Payee,
    issued: u64,
) -> Built {
    let keys = KeyManager::from_seed(SEED, Network::Regtest).unwrap();
    let (our, our_path) = colored_key(&keys);
    let bridge_spk = bridge_address(our);
    let deposit = issue_and_mint(&bridge_spk, aux, reject_list, shape, payee, issued);

    let origin = (vec![], (*keys.master_fingerprint(), our_path));
    let mut psbt = deposit.mint.psbt.clone();
    psbt.inputs[0].witness_utxo = Some(deposit.seed.tx.output[1].clone());
    psbt.inputs[0].non_witness_utxo = Some(deposit.seed.tx.clone());
    psbt.inputs[0].tap_internal_key = Some(our);
    psbt.inputs[0].tap_key_origins.insert(our, origin.clone());
    if let Some(aux) = aux {
        psbt.inputs[1].witness_utxo = Some(aux.funding.output[0].clone());
        psbt.inputs[1].non_witness_utxo = Some(aux.funding.clone());
        psbt.inputs[1].redeem_script = Some(aux.redeem.clone());
    }
    if let Shape::FeeInput = shape {
        let funding = fee_input_funding();
        let (key, path) = colored_key_at(&keys, 1);
        psbt.inputs[1].witness_utxo = Some(funding.output[0].clone());
        psbt.inputs[1].non_witness_utxo = Some(funding);
        psbt.inputs[1].tap_internal_key = Some(key);
        psbt.inputs[1]
            .tap_key_origins
            .insert(key, (vec![], (*keys.master_fingerprint(), path)));
    }
    let change = psbt.outputs.len() - 1;
    psbt.outputs[change].tap_internal_key = Some(our);
    psbt.outputs[change].tap_key_origins.insert(our, origin);
    if let Shape::MovesRightBesideVanilla(_) = shape {
        let (vanilla, path) = vanilla_key(&keys);
        let origin = (vec![], (*keys.master_fingerprint(), path));
        psbt.outputs[1].tap_internal_key = Some(vanilla);
        psbt.outputs[1].tap_key_origins.insert(vanilla, origin);
    }

    Built { psbt, deposit }
}

fn build(aux: Option<&Aux>) -> Built {
    build_on(aux, None, Shape::Plain, Payee::Blinded)
}

/// The built deposit through the front door, over the wire, against a lock
/// at `lock_block` and a node whose finality tag reports `tagged_head`.
fn drive_with(built: &Built, lock_block: u64, tagged_head: u64) -> EnclaveResponse {
    let chain = deposit_chain(built, lock_block, tagged_head, vec![]);
    let ctx = context(bridge_config(&built.deposit.contract_id), chain);
    sign_over_the_wire(&ctx, sign_request(built))
}

/// The built deposit through the front door, the node holding `list`.
/// Returns the response and the selector of each `eth_call` made.
fn drive_listed(built: &Built, list: Vec<(Opout, bool)>) -> (EnclaveResponse, Vec<[u8; 4]>) {
    let chain = deposit_chain(built, LOCK_BLOCK, LOCK_BLOCK, list);
    let calls = Arc::clone(&chain.calls);
    let ctx = context(bridge_config(&built.deposit.contract_id), chain);
    let response = sign_over_the_wire(&ctx, sign_request(built));
    let calls = calls.lock().unwrap().clone();
    (response, calls)
}

fn deposit_chain(
    built: &Built,
    lock_block: u64,
    tagged_head: u64,
    list: Vec<(Opout, bool)>,
) -> DepositChain {
    DepositChain {
        receipt: deposit_receipt(
            built.deposit.mint.lock_id(),
            operation_id(&built.deposit),
            &built.deposit.destination_address,
            lock_block,
        ),
        tagged_head,
        list,
        calls: Arc::default(),
    }
}

fn sign_request(built: &Built) -> SignRequest {
    SignRequest {
        amount: MINTED,
        source_network: Some(SourceNetwork::EvmSource(EvmSource {
            tx_hash: DEPOSIT_TX.to_vec(),
            event_valid: true,
            event_finalized: true,
            token: Vec::new(),
            recipient: Vec::new(),
            commission: 0,
            funds_in_operation_id: operation_id(&built.deposit).to_vec(),
        })),
        destination_network: Some(DestinationNetwork::RgbDestination(RgbDestination {
            psbt_bytes: built.psbt.serialize(),
            fascia: built.deposit.mint.fascia_bytes(),
        })),
    }
}

fn drive(built: &Built) -> EnclaveResponse {
    drive_with(built, LOCK_BLOCK, LOCK_BLOCK)
}

fn signed_psbt(response: &EnclaveResponse) -> Result<(Psbt, u32), String> {
    match &response.response {
        Some(Response::SignedPsbt(r)) => {
            Ok((Psbt::deserialize(&r.signed_psbt).unwrap(), r.inputs_signed))
        }
        Some(Response::Error(e)) => Err(e.message.clone()),
        other => panic!("unexpected response: {other:?}"),
    }
}

/// Our key-path signature on input 0, from the enclave seed. A test can then
/// build the finalizer's broadcast tx even when the enclave refuses to sign.
fn sign_ours(psbt: &mut Psbt) {
    let secp = Secp256k1::new();
    let keys = KeyManager::from_seed(SEED, Network::Regtest).unwrap();
    let child = [ChildNumber::from(0), ChildNumber::from(0)];
    let sk = keys.derive_btc_child(AccountType::Colored, &child).unwrap();
    let prevouts: Vec<TxOut> = psbt
        .inputs
        .iter()
        .map(|i| i.witness_utxo.clone().unwrap())
        .collect();
    let sighash = SighashCache::new(psbt.unsigned_tx.clone())
        .taproot_key_spend_signature_hash(0, &Prevouts::All(&prevouts), TapSighashType::Default)
        .unwrap();
    let tweaked = Keypair::from_secret_key(&secp, &sk).tap_tweak(&secp, None);
    let signature = secp.sign_schnorr_no_aux_rand(
        &Message::from_digest(*sighash.as_byte_array()),
        &tweaked.to_keypair(),
    );
    psbt.inputs[0].tap_key_sig = Some(bitcoin::taproot::Signature {
        signature,
        sighash_type: TapSighashType::Default,
    });
}

/// Completes the PSBT as a finalizer does, with our key-path signature and the
/// auxiliary input signature. It extracts the tx and verifies both signatures.
fn finalize(signed: &Psbt, aux: Option<&Aux>) -> Transaction {
    let secp = Secp256k1::new();
    let mut psbt = signed.clone();
    let prevouts: Vec<TxOut> = psbt
        .inputs
        .iter()
        .zip(&psbt.unsigned_tx.input)
        .map(|(input, txin)| {
            let funding = input.non_witness_utxo.as_ref().unwrap();
            assert_eq!(funding.compute_txid(), txin.previous_output.txid);
            let prevout = funding.output[txin.previous_output.vout as usize].clone();
            assert_eq!(input.witness_utxo.as_ref(), Some(&prevout));
            prevout
        })
        .collect();

    let ours = psbt.inputs[0].tap_key_sig.expect("our key-path signature");
    assert_eq!(ours.sighash_type, TapSighashType::Default);
    psbt.inputs[0].final_script_witness = Some(Witness::p2tr_key_spend(&ours));
    if aux.is_none() {
        for input in psbt.inputs.iter_mut().skip(1) {
            let sig = input
                .tap_key_sig
                .expect("our key-path signature on a fee input");
            input.final_script_witness = Some(Witness::p2tr_key_spend(&sig));
        }
    }

    let mut cache = SighashCache::new(psbt.unsigned_tx.clone());
    if let Some(aux) = aux {
        let sighash = cache
            .p2wpkh_signature_hash(1, &aux.redeem, prevouts[1].value, EcdsaSighashType::All)
            .unwrap();
        let sig = bitcoin::ecdsa::Signature::sighash_all(secp.sign_ecdsa(
            &Message::from_digest(*sighash.as_byte_array()),
            &aux.key.secret_key(),
        ));
        psbt.inputs[1].final_script_witness = Some(Witness::p2wpkh(&sig, &aux.key.public_key()));
        psbt.inputs[1].final_script_sig = Some(push_redeem(&aux.redeem));
    }
    let tx = psbt.extract_tx().unwrap();

    let mut cache = SighashCache::new(&tx);
    let key_path_inputs = if aux.is_some() { 1 } else { tx.input.len() };
    for i in 0..key_path_inputs {
        let output_key =
            XOnlyPublicKey::from_slice(&prevouts[i].script_pubkey.as_bytes()[2..]).unwrap();
        let w = tx.input[i].witness.to_vec();
        assert_eq!(w.len(), 1, "a key-path spend carries one signature");
        let sighash = cache
            .taproot_key_spend_signature_hash(i, &Prevouts::All(&prevouts), TapSighashType::Default)
            .unwrap();
        let sig = bitcoin::secp256k1::schnorr::Signature::from_slice(&w[0]).unwrap();
        secp.verify_schnorr(
            &sig,
            &Message::from_digest(*sighash.as_byte_array()),
            &output_key,
        )
        .expect("key-path signature verifies on the final tx");
    }
    if aux.is_some() {
        let w = tx.input[1].witness.to_vec();
        let pubkey = bitcoin::PublicKey::from_slice(&w[1]).unwrap();
        let redeem = ScriptBuf::new_p2wpkh(&pubkey.wpubkey_hash().unwrap());
        assert_eq!(
            prevouts[1].script_pubkey,
            ScriptBuf::new_p2sh(&redeem.script_hash())
        );
        assert_eq!(tx.input[1].script_sig, push_redeem(&redeem));
        let sighash = cache
            .p2wpkh_signature_hash(1, &redeem, prevouts[1].value, EcdsaSighashType::All)
            .unwrap();
        let sig = bitcoin::ecdsa::Signature::from_slice(&w[0]).unwrap();
        secp.verify_ecdsa(
            &Message::from_digest(*sighash.as_byte_array()),
            &sig.signature,
            &pubkey.inner,
        )
        .unwrap();
    }
    let funded: u64 = prevouts.iter().map(|o| o.value.to_sat()).sum();
    let paid: u64 = tx.output.iter().map(|o| o.value.to_sat()).sum();
    assert!(funded >= paid, "spends more than it is funded");
    tx
}

/// A consumer resolving witnesses against the transactions that exist.
struct ChainWith(Vec<Transaction>);

impl ResolveWitness for ChainWith {
    fn resolve_witness(&self, witness_id: Txid) -> Result<WitnessStatus, WitnessResolverError> {
        Ok(self
            .0
            .iter()
            .find(|tx| tx.compute_txid() == witness_id)
            .map_or(WitnessStatus::Unresolved, |tx| {
                WitnessStatus::Resolved(tx.clone(), WitnessOrd::Tentative)
            }))
    }
    fn check_chain_net(&self, _: ChainNet) -> Result<(), WitnessResolverError> {
        Ok(())
    }
}

/// The consumer's view of the EVM chain: the deposit's `FundsIn` exists
/// under this lockId.
struct LockedOnChain(LockId);

impl ResolveClaim for LockedOnChain {
    fn evm_chain_id(&self) -> Result<u64, ClaimResolverError> {
        Ok(EVM_CHAIN_ID)
    }
    fn is_confirmed(&self, _: &BridgeLocation, claim: &Claim) -> Result<bool, ClaimResolverError> {
        let Claim::Lock { amount, .. } = claim;
        Ok(LockId::from(claim) == self.0 && *amount == MINTED)
    }
}

/// The RGB consumer result when it validates the signed consignment against
/// the given chain, as the release rgb-lib does.
fn consumer_validates(deposit: &Deposit, chain: Vec<Transaction>) -> Result<(), ValidationError> {
    let transfer = Transfer::load(Cursor::new(&deposit.consignment)).unwrap();
    let config = ValidationConfig {
        chain_net: ChainNet::BitcoinRegtest,
        safe_height: None,
        build_ops_dag: true,
    };
    let mut pending =
        transfer.validate_deterministic(&BridgedFungibleAsset::schema_rules(), &config)?;
    let location = BridgedFungibleAsset::bridge_location(pending.consignment().genesis()).unwrap();
    pending
        .resolve_all_claims(location, &LockedOnChain(deposit.mint.lock_id().into()))
        .expect("the consumer confirms the mint against its lock");
    pending.pending().resolve_all(&ChainWith(chain))?;
    assert!(pending.pending().is_resolved());
    pending.finalize();
    Ok(())
}

fn bound_witness(consignment: &[u8]) -> Txid {
    Transfer::load(Cursor::new(consignment))
        .unwrap()
        .bundled_witnesses()
        .last()
        .unwrap()
        .witness_id()
}

fn refusal(response: &EnclaveResponse) -> String {
    match signed_psbt(response) {
        Err(reason) => reason,
        Ok(_) => panic!("the enclave signed"),
    }
}

/// Control: the bridge native input alone. The enclave signs it, it finalizes
/// to the bound txid, and the consumer accepts it.
#[test]
fn signs_valid_mint_that_finalizes_to_the_bound_txid() {
    let native = build(None);
    let (signed, inputs_signed) = signed_psbt(&drive(&native)).expect("native deposit signs");
    assert_eq!(inputs_signed, 1);
    let bound = native.psbt.unsigned_tx.compute_txid();
    assert_eq!(bound_witness(&native.deposit.consignment), bound);
    let final_tx = finalize(&signed, None);
    assert_eq!(final_tx.compute_txid(), bound);
    consumer_validates(
        &native.deposit,
        vec![
            native.deposit.seed.tx.clone(),
            native.deposit.user_funding.clone(),
            final_tx,
        ],
    )
    .expect("consumer resolves the bound witness");
}

/// M5 compares the amount committed by the mint with the deposit.
#[test]
fn refuses_a_mint_whose_committed_amount_differs_from_the_deposit() {
    for issued in [MINTED - 1, MINTED + 1] {
        let minted = build_issuing(None, None, Shape::Plain, Payee::Blinded, issued);
        let request = sign_request(&minted);
        let chain = deposit_chain(&minted, LOCK_BLOCK, LOCK_BLOCK, vec![]);
        let ctx = context(bridge_config(&minted.deposit.contract_id), chain);
        let response = sign_over_the_wire(&ctx, request);
        let Some(Response::Error(error)) = response.response else {
            panic!("a mint of {issued} units must not be signed");
        };
        assert_eq!(error.code, 3);
        assert_eq!(
            error.message,
            format!(
                "cross-check failed: mint-RGB amount mismatch: the mint issues {issued} != \
                 net credited (source_amount {MINTED} - source_commission 0 = {MINTED})"
            )
        );
    }

    // The same shape with the correct committed amount reaches signing.
    let valid = build(None);
    let (signed, count) = signed_psbt(&drive(&valid)).expect("matching mint signs");
    assert_eq!(count, 1);
    assert_eq!(
        finalize(&signed, None).compute_txid(),
        valid.deposit.mint.tx.compute_txid()
    );
}

/// Records the response the handler tries to send, but fails the body write.
/// Recording attempted bytes lets the test prove it reached actual signing.
struct DisconnectedCaller {
    request: Cursor<Vec<u8>>,
    attempted_response: Vec<u8>,
    body_write_failed: bool,
}

impl Read for DisconnectedCaller {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        self.request.read(bytes)
    }
}

impl Write for DisconnectedCaller {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let is_body = !self.attempted_response.is_empty();
        self.attempted_response.extend_from_slice(bytes);
        if is_body {
            self.body_write_failed = true;
            Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "caller disconnected",
            ))
        } else {
            Ok(bytes.len())
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        panic!("the failed body write must stop the response before flush")
    }
}

#[test]
fn retries_a_mint_after_a_failed_response_write() {
    let minted = build(None);
    let chain = deposit_chain(&minted, LOCK_BLOCK, LOCK_BLOCK, vec![]);
    let ctx = context(bridge_config(&minted.deposit.contract_id), chain);
    let mut request = Vec::new();
    framing::write_message(
        &mut request,
        &EnclaveRequest {
            request: Some(Request::Sign(sign_request(&minted))),
        },
    )
    .unwrap();
    let mut disconnected = DisconnectedCaller {
        request: Cursor::new(request),
        attempted_response: vec![],
        body_write_failed: false,
    };
    server::handle_connection(&mut disconnected, &ctx);
    assert!(
        disconnected.body_write_failed,
        "the response write must fail"
    );
    let attempted: EnclaveResponse =
        framing::read_message(&mut Cursor::new(disconnected.attempted_response)).unwrap();
    let (signed, count) = signed_psbt(&attempted).expect("the first attempt reached signing");
    assert_eq!(count, 1);
    let expected_txid = minted.deposit.mint.tx.compute_txid();
    assert_eq!(finalize(&signed, None).compute_txid(), expected_txid);

    let retried = sign_over_the_wire(&ctx, sign_request(&minted));
    let (signed, count) = signed_psbt(&retried).expect("an undelivered mint may be retried");
    assert_eq!(count, 1);
    assert_eq!(finalize(&signed, None).compute_txid(), expected_txid);

    let refused = refusal(&sign_over_the_wire(&ctx, sign_request(&minted)));
    assert!(
        refused.to_lowercase().contains("duplicate"),
        "a delivered mint must be refused as a duplicate, got: {refused}"
    );
}

/// The validator child of [`a_mint_whose_psbt_decode_timed_out_signs_on_retry`]:
/// this test binary run with [`TEST_ENTRY_ENV`]. It stalls when its first job
/// is the decode of a PSBT, so the enclave ends it at the kill time of that
/// decode, and it runs any other job. A mint that sent another job first would
/// sign, and the test would fail.
#[test]
fn psbt_decode_stalling_child_entry() {
    if std::env::var_os(TEST_ENTRY_ENV).is_none() {
        return;
    }
    std::process::exit(serve_stalling_on_psbt_decode());
}

/// The validator child of [`a_mint_whose_inspection_timed_out_signs_on_retry`]:
/// this test binary run with [`TEST_ENTRY_ENV`]. It runs each decode and
/// stalls on the fascia inspection, so the enclave ends it at the kill time of
/// the inspection.
#[test]
fn inspection_stalling_child_entry() {
    if std::env::var_os(TEST_ENTRY_ENV).is_none() {
        return;
    }
    std::process::exit(serve_stalling_on_inspection());
}

/// A mint whose validator child the enclave ends at the kill time of the job
/// of `entry` gets code 10 and reserves no replay key. The same request then
/// signs on the same signer, with no restart, and only once.
fn a_mint_whose_child_timed_out_signs_on_retry(entry: &str) {
    let minted = build(None);
    let chain = deposit_chain(&minted, LOCK_BLOCK, LOCK_BLOCK, vec![]);
    let mut ctx = context(bridge_config(&minted.deposit.contract_id), chain);
    let working = ctx.validator_program.take();
    ctx.validator_program = Some(ChildProgram::test_entry(entry).unwrap());

    let deadline = Instant::now() + RESPONSE_MARGIN + Duration::from_secs(3);
    let response = sign_over_the_wire_until(&ctx, sign_request(&minted), deadline);
    assert!(
        Instant::now() < deadline,
        "the reply came after its deadline"
    );
    let Some(Response::Error(error)) = response.response else {
        panic!("expected the timeout refusal: {response:?}");
    };
    assert_eq!(error.code, 10, "{error:?}");

    ctx.validator_program = working;
    let retried = sign_over_the_wire(&ctx, sign_request(&minted));
    let (signed, count) = signed_psbt(&retried).expect("a timed-out mint may be retried");
    assert_eq!(count, 1);
    assert_eq!(
        finalize(&signed, None).compute_txid(),
        minted.deposit.mint.tx.compute_txid()
    );
    let refused = refusal(&sign_over_the_wire(&ctx, sign_request(&minted)));
    assert!(
        refused.contains("duplicate bridge operation"),
        "a delivered mint must be refused as a duplicate, got: {refused}"
    );
}

/// The kill time of the decode of the PSBT, the first job of the mint.
#[test]
fn a_mint_whose_psbt_decode_timed_out_signs_on_retry() {
    a_mint_whose_child_timed_out_signs_on_retry("psbt_decode_stalling_child_entry");
}

/// The kill time of the fascia inspection, after the child decoded the PSBT.
#[test]
fn a_mint_whose_inspection_timed_out_signs_on_retry() {
    a_mint_whose_child_timed_out_signs_on_retry("inspection_stalling_child_entry");
}

/// After the response is written, the deposit is spent: a changed request for
/// it gets the same duplicate refusal as an identical retry.
#[test]
fn a_delivered_deposit_refuses_a_changed_request() {
    let built = build(None);
    let ctx = context(
        bridge_config(&built.deposit.contract_id),
        deposit_chain(&built, LOCK_BLOCK, LOCK_BLOCK, vec![]),
    );
    signed_psbt(&sign_over_the_wire(&ctx, sign_request(&built))).expect("the first request signs");

    let mut changed = sign_request(&built);
    changed.amount += 1;
    let refused = refusal(&sign_over_the_wire(&ctx, changed));
    assert!(
        refused.contains("duplicate bridge operation"),
        "expected a duplicate refusal, got: {refused}"
    );
}

/// The native deposit's refusal once `edit` changes its RGB destination.
fn refusal_of_edited(edit: impl FnOnce(&mut RgbDestination)) -> String {
    let native = build(None);
    let chain = deposit_chain(&native, LOCK_BLOCK, LOCK_BLOCK, vec![]);
    let ctx = context(bridge_config(&native.deposit.contract_id), chain);
    let mut request = sign_request(&native);
    if let Some(DestinationNetwork::RgbDestination(destination)) =
        request.destination_network.as_mut()
    {
        edit(destination);
    }
    refusal(&sign_over_the_wire(&ctx, request))
}

/// rgb-lib strips the mint's PSBT, so without its fascia the request shows nothing.
#[test]
fn refuses_a_mint_without_its_fascia() {
    let refusal = refusal_of_edited(|destination| destination.fascia.clear());
    assert!(refusal.contains("fascia required"), "{refusal}");
}

/// The same deposit plus one P2SH-P2WPKH input. The enclave must refuse it.
#[test]
fn refuses_input_whose_finalized_script_sig_changes_the_bound_txid() {
    let aux = wrapped_segwit_aux();
    let wrapped = build(Some(&aux));
    let bound = wrapped.psbt.unsigned_tx.compute_txid();
    assert_eq!(bound_witness(&wrapped.deposit.consignment), bound);
    let refusal = refusal(&drive(&wrapped));
    assert!(
        refusal.contains("scriptSig"),
        "refused for another reason: {refusal}"
    );
}

/// Why the refusal exists: the finalized tx has a different txid, so a consumer
/// cannot resolve the witness that the consignment names. The test signs
/// locally with the enclave seed, so the result does not need the enclave to sign.
#[test]
fn finalized_wrapped_input_leaves_the_bound_witness_unresolvable() {
    let aux = wrapped_segwit_aux();
    let wrapped = build(Some(&aux));
    let bound = wrapped.psbt.unsigned_tx.compute_txid();
    assert_eq!(bound_witness(&wrapped.deposit.consignment), bound);

    let mut psbt = wrapped.psbt.clone();
    sign_ours(&mut psbt);
    let final_tx = finalize(&psbt, Some(&aux));
    assert_ne!(final_tx.compute_txid(), bound);

    let err = consumer_validates(
        &wrapped.deposit,
        vec![
            wrapped.deposit.seed.tx.clone(),
            aux.funding.clone(),
            wrapped.deposit.user_funding.clone(),
            final_tx,
        ],
    )
    .unwrap_err();
    assert!(
        matches!(err, ValidationError::InvalidConsignment(Failure::SealNoPubWitness(_, w)) if w == bound),
        "expected SealNoPubWitness({bound}), got: {err:?}"
    );
}

/// The lock is real but above the `EVM_FINALITY_TAG` head: retry later.
#[test]
fn refuses_a_lock_above_the_finality_head() {
    let response = drive_with(&build(None), LOCK_BLOCK, LOCK_BLOCK - 1);
    let Some(Response::Error(error)) = &response.response else {
        panic!("an unsafe deposit must not be signed");
    };
    assert_eq!(error.code, 8, "the caller must recognize a finality wait");
    let refusal = refusal(&response);
    assert!(refusal.contains("above RPC finalized block"), "{refusal}");
}

/// The built deposit over the wire, its `FundsIn` naming `lock_id`.
fn drive_locked(built: &Built, lock_id: [u8; 32]) -> EnclaveResponse {
    let mut chain = deposit_chain(built, LOCK_BLOCK, LOCK_BLOCK, vec![]);
    chain.receipt = deposit_receipt(
        lock_id,
        operation_id(&built.deposit),
        &built.deposit.destination_address,
        LOCK_BLOCK,
    );
    let ctx = context(bridge_config(&built.deposit.contract_id), chain);
    sign_over_the_wire(&ctx, sign_request(built))
}

/// The lock names `LockId(opid, txid)` of the signed tx: a deposit under the
/// bare OpId, or under the OpId in another tx, backs no signature.
#[test]
fn refuses_a_deposit_not_locked_under_the_mint_lock_id() {
    let built = build(None);
    let opid = built.deposit.mint.opid;
    let other_tx = bfa_consignment::lock_id_bytes(opid, Txid::from_byte_array([0x42; 32]));
    for lock_id in [bfa_consignment::opid_bytes(opid), other_tx] {
        let refusal = refusal(&drive_locked(&built, lock_id));
        assert!(refusal.contains("no FundsIn log"), "{refusal}");
    }
}

/// An RGB receiver refuses a lock at or after the mint's `beforeBlock`.
#[test]
fn refuses_a_lock_at_or_after_before_block() {
    for lock_block in [BEFORE_BLOCK, BEFORE_BLOCK + 1] {
        let refusal = refusal(&drive_with(&build(None), lock_block, lock_block));
        assert!(
            refusal.contains("not before the mint's beforeBlock"),
            "{refusal}"
        );
    }
}

/// A mint that passes its right on to the bridge change, an output the
/// enclave owns. The BFA schema gives a mint asset units only, so rgb-lib
/// refuses the fascia and the mint signer signs nothing.
#[test]
fn refuses_a_mint_that_passes_its_right_on() {
    let refusal = refusal(&drive(&build_on(
        None,
        None,
        Shape::KeepsRight,
        Payee::Blinded,
    )));
    assert!(
        refusal.contains("doesn't follow the BridgedFungibleAsset schema")
            && refusal.contains("uses invalid assignment type 4013"),
        "{refusal}"
    );
}

/// Other state of the right's UTXO moves to the bridge change by a second
/// transition. It stays in the wallet, so the mint is signed.
#[test]
fn signs_a_mint_that_moves_other_state_to_the_bridge_change() {
    for (payee, change) in [(Payee::Blinded, 1), (Payee::Witness, 2)] {
        let built = build_on(None, None, Shape::MovesRightTo(change), payee);
        let (_, inputs_signed) = signed_psbt(&drive(&built)).expect("the state stays ours");
        assert_eq!(inputs_signed, 1);
    }
}

/// M9: that state may not leave with the user's output, nor sit on the
/// OP_RETURN.
#[test]
fn refuses_a_mint_that_moves_other_state_off_the_bridge_outputs() {
    for vout in [0, 1] {
        let built = build_on(None, None, Shape::MovesRightTo(vout), Payee::Witness);
        let refusal = refusal(&drive(&built));
        let want = "neither a move of state to this enclave's own outputs";
        assert!(refusal.contains(want), "vout {vout}: {refusal}");
    }
}

/// M9 with the owned-output resolver the server wires in. The mint tx pays an
/// output of our Vanilla account on vout 1 and the bridge change on vout 2.
/// With the second right on the change, the mint is signed. On the Vanilla
/// output it is refused: the plain-BTC path signs a Vanilla input and reads no
/// RGB data. The output is the enclave's own, so only its account refuses it.
#[test]
fn refuses_a_mint_that_moves_a_right_to_our_vanilla_output() {
    let on_change = build_on(
        None,
        None,
        Shape::MovesRightBesideVanilla(2),
        Payee::Blinded,
    );
    let (_, inputs_signed) = signed_psbt(&drive(&on_change)).expect("the right stays Colored");
    assert_eq!(inputs_signed, 1);

    let on_vanilla = build_on(
        None,
        None,
        Shape::MovesRightBesideVanilla(1),
        Payee::Blinded,
    );
    let refusal = refusal(&drive(&on_vanilla));
    let want = "neither a move of state to this enclave's own outputs";
    assert!(refusal.contains(want), "{refusal}");
}

fn build_listed() -> Built {
    let list = bfa_consignment::evm_reject_list(EVM_CHAIN_ID, LIST);
    build_on(None, Some(list), Shape::Plain, Payee::Blinded)
}

/// The mint signer reads no reject list: the connector's rgb-lib checks it
/// before `mint_begin`, and a deposit already names this mint. Even a list
/// that rejects the right is never read.
#[test]
fn signs_a_listed_mint_without_reading_the_list() {
    let listed = build_listed();
    let (response, calls) = drive_listed(&listed, vec![(listed.deposit.right, true)]);
    signed_psbt(&response).expect("the mint signer does not read the list");
    assert!(calls.is_empty(), "eth_call made: {calls:?}");
}

/// The enclave signs a witness mint. It finalizes to the bound txid, and the
/// consumer accepts it. The user's output carries exactly `MINT_WITNESS_SAT`.
#[test]
fn signs_a_witness_mint_paying_exactly_mint_witness_sat() {
    let witness = build_on(None, None, Shape::Plain, Payee::Witness);
    let (signed, inputs_signed) = signed_psbt(&drive(&witness)).expect("witness mint signs");
    assert_eq!(inputs_signed, 1);
    let bound = witness.psbt.unsigned_tx.compute_txid();
    assert_eq!(bound_witness(&witness.deposit.consignment), bound);
    let final_tx = finalize(&signed, None);
    assert_eq!(final_tx.compute_txid(), bound);
    let to_user = &final_tx.output[1];
    assert_eq!(to_user.value.to_sat(), DEFAULT_MINT_WITNESS_SAT);
    assert_eq!(
        to_user.script_pubkey,
        witness.deposit.user_funding.output[0].script_pubkey
    );
    consumer_validates(
        &witness.deposit,
        vec![witness.deposit.seed.tx.clone(), final_tx],
    )
    .expect("consumer resolves the bound witness");
}

/// F7: a witness mint whose right cannot fund it alone spends one free
/// Colored UTXO of the enclave as its fee input. The enclave signs both
/// inputs, the tx finalizes to the bound txid, and the consumer accepts it.
#[test]
fn signs_both_inputs_of_a_witness_mint_with_a_fee_input() {
    let built = build_on(None, None, Shape::FeeInput, Payee::Witness);
    let right_sats = built.psbt.inputs[0].witness_utxo.as_ref().unwrap().value;
    let paid: Amount = built.psbt.unsigned_tx.output.iter().map(|o| o.value).sum();
    assert!(paid > right_sats, "the right alone cannot fund this mint");

    let (signed, inputs_signed) = signed_psbt(&drive(&built)).expect("the mint signs");
    assert_eq!(inputs_signed, 2);
    let bound = built.psbt.unsigned_tx.compute_txid();
    assert_eq!(bound_witness(&built.deposit.consignment), bound);
    let final_tx = finalize(&signed, None);
    assert_eq!(final_tx.compute_txid(), bound);
    assert_eq!(final_tx.output[1].value.to_sat(), DEFAULT_MINT_WITNESS_SAT);
    consumer_validates(
        &built.deposit,
        vec![built.deposit.seed.tx.clone(), fee_input_funding(), final_tx],
    )
    .expect("consumer resolves the bound witness");
}

/// The Bridge refuses an RGB deposit that names an address, and no check
/// binds a mint to one. So the enclave refuses such a deposit for a blinded
/// mint and for a witness mint.
#[test]
fn refuses_a_deposit_that_names_a_destination_address() {
    for payee in [Payee::Blinded, Payee::Witness] {
        let mut built = build_on(None, None, Shape::Plain, payee);
        built.deposit.destination_address = "bcrt:utxob:a-recipient".into();
        let refusal = refusal(&drive(&built));
        assert!(
            refusal.contains("destinationAddress has 22 bytes"),
            "{refusal}"
        );
    }
}

/// M8 takes W from the pinned config: an enclave pinned to 1000 refuses a mint
/// whose PSBT pays the default [`DEFAULT_MINT_WITNESS_SAT`] to the user.
#[test]
fn refuses_a_witness_mint_paying_other_than_the_pinned_mint_witness_sat() {
    let witness = build_on(None, None, Shape::Plain, Payee::Witness);
    let config = BridgeConfig {
        mint_witness_sat: 1_000,
        ..bridge_config(&witness.deposit.contract_id)
    };
    let chain = deposit_chain(&witness, LOCK_BLOCK, LOCK_BLOCK, vec![]);
    let ctx = context(config, chain);
    let refusal = refusal(&sign_over_the_wire(&ctx, sign_request(&witness)));
    assert!(
        refusal.contains("pays 1500 sat to its recipient's vout 1")
            && refusal.contains("MINT_WITNESS_SAT (1000 sat)"),
        "{refusal}"
    );
}

/// M8 refuses a blinded mint that pays sats out: here the change without its
/// rule C metadata.
#[test]
fn refuses_a_mint_that_pays_sats_out_over_the_wire() {
    let mut native = build(None);
    native.psbt.outputs[1] = Default::default();
    let refusal = refusal(&drive(&native));
    assert!(
        refusal.contains("mint PSBT pays 9700 sat to outputs this enclave does not derive"),
        "{refusal}"
    );
}
