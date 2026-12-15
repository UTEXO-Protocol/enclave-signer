//! Real BFA/SPV Burn fixtures and independent release-signature oracles.

#[allow(dead_code)]
#[path = "../../src/test_support/bfa_consignment.rs"]
pub(super) mod bfa_consignment;

use std::io::Cursor;
use std::num::NonZeroU32;
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc, Mutex,
};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use alloy_primitives::{keccak256, Address, Bytes, B256, U256};
use alloy_sol_types::{sol, Eip712Domain, SolCall, SolStruct, SolValue};
use amplify::confinement::Confined;
use attestation_verify::EvmFinalityTag;
use bfa_consignment::{History, Issue};
use bitcoin::block::{Header, Version};
use bitcoin::consensus::serialize;
use bitcoin::hashes::{sha256d, Hash};
use bitcoin::{BlockHash, CompactTarget, Network, TxMerkleNode};
use k256::ecdsa::{RecoveryId, Signature, VerifyingKey};
use rgbstd::validation::SpvProof;
use utexo_bridge_enclave::config::BridgeConfig;
use utexo_bridge_enclave::error::Result;
use utexo_bridge_enclave::framing;
use utexo_bridge_enclave::keys::KeyManager;
use utexo_bridge_enclave::networks::evm::events::{BlockData, EvmReceiptProvider, ReceiptData};
use utexo_bridge_enclave::networks::evm::reject_list::lengthCall;
use utexo_bridge_enclave::networks::rgb::spv::{Checkpoint, HeaderChain, Network as SpvNet};
use utexo_bridge_enclave::networks::rgb::validation::{ChildProgram, RgbValidator};
use utexo_bridge_enclave::proto::enclave_request::Request;
use utexo_bridge_enclave::proto::enclave_response::Response;
use utexo_bridge_enclave::proto::sign_request::{DestinationNetwork, SourceNetwork};
use utexo_bridge_enclave::proto::{
    BurnDestination, EnclaveRequest, EnclaveResponse, EvmDestination, LzReleaseParams, RgbSource,
    SignRequest,
};
use utexo_bridge_enclave::server::{self, ServerContext};
use utexo_bridge_enclave::state::EnclaveState;

pub(super) const SEED: [u8; 64] = [0x42; 64];
pub(super) const CHAIN_ID: u64 = 42161;
pub(super) const RGB_CHAIN_ID: u64 = 827166;
pub(super) const BRIDGE: [u8; 20] = [0xb1; 20];
pub(super) const PROXY: [u8; 20] = [0x11; 20];
pub(super) const TOKEN: [u8; 20] = [0x7e; 20];
pub(super) const LIST: [u8; 20] = [0x4e; 20];
pub(super) const PAYEE: [u8; 20] = [0x43; 20];
pub(super) const MINTED: u64 = 100_000;
pub(super) const BURNED: u64 = 60_000;
/// The block of the first witness: the mint's.
const FIRST_WITNESS: u32 = 11;
/// The block of a burn right after its mint.
pub(super) const BURN_HEIGHT: u32 = 12;
/// The tip above that burn.
pub(super) const TIP: u32 = 18;

// ABI and EIP-712 types are independently declared here, as a consumer of the
// signed response would declare them. Do not call the enclave digest helpers.
sol! {
    struct FundsOutParams {
        address recipient;
        uint256 amount;
        uint256 burnId;
        uint256 sourceChainId;
        uint256 destinationChainId;
        string sourceAddress;
        bytes proof;
        bytes settlementData;
        bytes32 sourceBurnTxId;
    }
    function fundsOut(FundsOutParams params);
    function lzFundsOut(
        uint256 amount, uint256 burnId, uint256 sourceChainId,
        uint256 destinationChainId, string sourceAddress, bytes proof,
        bytes settlementData, uint32 dstEid, bytes32 recipient,
        uint256 minAmountLD, bytes extraOptions, bytes32 sourceBurnTxId
    );
    struct TeeFundsOut {
        address recipient; uint256 amount; uint256 burnId;
        uint256 sourceChainId; uint256 destinationChainId; string sourceAddress;
        bytes proof; bytes settlementData; bytes32 sourceBurnTxId;
        uint256 nonce; uint256 deadline;
    }
    struct TeeLzFundsOut {
        uint256 amount; uint256 burnId; uint256 sourceChainId;
        uint256 destinationChainId; string sourceAddress; bytes proof;
        bytes settlementData; uint32 dstEid; bytes32 recipient;
        uint256 minAmountLD; bytes extraOptions; bytes32 sourceBurnTxId;
        uint256 nonce; uint256 deadline;
    }
    struct UtexoBurnDestinationV1 {
        uint64 destinationChainId; uint32 dstEid; bytes recipient;
    }
}

#[derive(Clone, Copy, Debug)]
pub(super) enum Route {
    Direct,
    LayerZero,
}

impl Route {
    fn chain(self) -> u64 {
        match self {
            Self::Direct => CHAIN_ID,
            Self::LayerZero => 137,
        }
    }
    fn eid(self) -> u32 {
        match self {
            Self::Direct => 0,
            Self::LayerZero => 30109,
        }
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn mine(mut header: Header) -> Header {
    while header.validate_pow(header.target()).is_err() {
        header.nonce += 1;
    }
    header
}

/// Blocks of one Bitcoin difficulty period.
const DIFFICULTY_PERIOD: u32 = 2016;

/// The relay contract's stored-header layout: header, cumulative work,
/// height, difficulty-epoch timestamp and ten prior timestamps. Calculated
/// independently from the fixture headers, not by the enclave relay helper.
fn relay_commit(headers: &[Header], height: u32) -> B256 {
    let mut work = headers[0].work();
    let mut times = [headers[0].time; 10];
    for h in 1..=height as usize {
        times.rotate_left(1);
        times[9] = headers[h - 1].time;
        work = work + headers[h].work();
    }
    // The first block of the difficulty period that holds `height`.
    let period_start = height - height % DIFFICULTY_PERIOD;
    let mut record = serialize(&headers[height as usize]);
    record.extend_from_slice(&work.to_be_bytes());
    record.extend_from_slice(&height.to_be_bytes());
    record.extend_from_slice(&headers[period_start as usize].time.to_be_bytes());
    for time in times {
        record.extend_from_slice(&time.to_be_bytes());
    }
    assert_eq!(record.len(), 160);
    keccak256(record)
}

fn merkle_parent(left: [u8; 32], right: [u8; 32]) -> [u8; 32] {
    let mut pair = [0u8; 64];
    pair[..32].copy_from_slice(&left);
    pair[32..].copy_from_slice(&right);
    sha256d::Hash::hash(&pair).to_byte_array()
}

/// The chain, the SPV proof of each bundle's witness in it, and the relay
/// proof. Each bundle has a block of its own from [`FIRST_WITNESS`], the burn
/// last, and the tip is as far above the burn as [`TIP`] is above
/// [`BURN_HEIGHT`].
fn chain(history: &History) -> (HeaderChain, Vec<SpvProof>, Bytes) {
    let bundles = u32::try_from(history.bundles.len()).unwrap();
    let burn_height = FIRST_WITNESS + bundles - 1;
    let tip = burn_height + (TIP - BURN_HEIGHT);
    let checkpoint = mine(Header {
        version: Version::ONE,
        prev_blockhash: BlockHash::all_zeros(),
        merkle_root: TxMerkleNode::all_zeros(),
        // The tip is as old as the tip of a burn right after its mint.
        time: (now() - 120 - u64::from(tip - TIP)) as u32,
        bits: CompactTarget::from_consensus(0x207fffff),
        nonce: 0,
    });
    let mut chain = HeaderChain::new(
        SpvNet::Regtest,
        Checkpoint {
            height: 0,
            hash: checkpoint.block_hash().to_byte_array(),
            bits: checkpoint.bits.to_consensus(),
            time: checkpoint.time,
            is_real: false,
            chain_work: Some(checkpoint.work().to_be_bytes()),
        },
    );
    let mut headers = vec![checkpoint];
    let mut proofs = Vec::new();
    for height in 1..=tip {
        let merkle_root = if (FIRST_WITNESS..=burn_height).contains(&height) {
            let txid = history.bundles[(height - FIRST_WITNESS) as usize].witness_id();
            // A nonzero position and both path levels must survive transport.
            // Build the root independently of the enclave's Merkle verifier.
            let left = [0xa1; 32];
            let right = merkle_parent([0xa2; 32], [0xa3; 32]);
            let root = merkle_parent(merkle_parent(left, txid.to_byte_array()), right);
            proofs.push(SpvProof {
                block_height: NonZeroU32::new(height).unwrap(),
                pos: 1,
                merkle: Confined::try_from(vec![
                    TxMerkleNode::from_byte_array(left),
                    TxMerkleNode::from_byte_array(right),
                ])
                .unwrap(),
            });
            TxMerkleNode::from_byte_array(root)
        } else {
            TxMerkleNode::from_byte_array([0xab; 32])
        };
        let header = mine(Header {
            version: Version::ONE,
            prev_blockhash: headers.last().unwrap().block_hash(),
            merkle_root,
            time: checkpoint.time + height,
            bits: checkpoint.bits,
            nonce: 0,
        });
        chain
            .submit_headers(height, &[serialize(&header)], now())
            .unwrap();
        headers.push(header);
    }
    let proof = (
        U256::from(burn_height),
        relay_commit(&headers, burn_height),
        U256::from(tip),
        relay_commit(&headers, tip),
    )
        .abi_encode()
        .into();
    (chain, proofs, proof)
}

/// Empty, deployed reject list. Any unexpected receipt/network call is a
/// fixture failure: burn ancestry derives settlement IDs; it does not fetch
/// a deposit receipt.
struct EmptyRejectList(Arc<AtomicUsize>);
impl EvmReceiptProvider for EmptyRejectList {
    fn get_transaction_receipt(&self, _: &[u8; 32]) -> Result<Option<ReceiptData>> {
        panic!("burn must derive ancestry deposits, not read receipts")
    }
    fn get_block_by_tag(&self, tag: EvmFinalityTag) -> Result<Option<BlockData>> {
        let number = match tag {
            EvmFinalityTag::Latest => 200,
            EvmFinalityTag::Finalized => 100,
            other => panic!("unexpected reject-list block tag {other:?}"),
        };
        Ok(Some(BlockData {
            number,
            hash: [0x22; 32],
        }))
    }
    fn get_block_by_number(&self, _: u64) -> Result<Option<BlockData>> {
        panic!("unexpected canonical receipt lookup")
    }
    fn get_chain_id(&self) -> Result<u64> {
        Ok(CHAIN_ID)
    }
    fn call(&self, to: &[u8; 20], data: &[u8], block: u64) -> Result<Vec<u8>> {
        assert_eq!(to, &LIST);
        assert_eq!(data, lengthCall::SELECTOR);
        assert!(matches!(block, 100 | 200));
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(U256::ZERO.abi_encode())
    }
}

// The contract's typehash names this word `rgbOpId`, but it holds the
// LockId of the mint transition in its exact Bitcoin witness transaction.
pub(super) fn mint_deposit_id(lock_id: [u8; 32]) -> B256 {
    keccak256((
        keccak256("UtexoRgbMintDeposit(address bridge,uint256 chainId,address token,uint256 rgbNetwork,uint256 rgbOpId,uint256 netAmount)"),
        Address::from(BRIDGE), U256::from(CHAIN_ID), Address::from(TOKEN),
        U256::from(RGB_CHAIN_ID), B256::from(lock_id), U256::from(MINTED),
    ).abi_encode())
}

pub(super) fn burn_id(p: &FundsOutParams) -> U256 {
    U256::from_be_bytes(keccak256((
        keccak256("UtexoBurnId(address bridge,uint256 chainId,address token,uint256 amount,uint256 sourceChainId,bytes32 sourceAddressHash,bytes32 sourceBurnTxId)"),
        Address::from(BRIDGE), U256::from(CHAIN_ID), Address::from(TOKEN), p.amount,
        p.sourceChainId, keccak256(p.sourceAddress.as_bytes()), p.sourceBurnTxId,
    ).abi_encode()).0)
}

/// The validator child of the burns: the enclave binary that cargo built for
/// an enclave test, or the `rgb_validator_child` entry of a test binary of a
/// package without that binary, the parent's.
fn child() -> ChildProgram {
    match option_env!("CARGO_BIN_EXE_utexo-bridge-enclave") {
        Some(binary) => ChildProgram::binary(binary),
        None => ChildProgram::test_entry("rgb_validator_child").unwrap(),
    }
}

pub(super) struct Fixture {
    pub(super) ctx: ServerContext,
    pub(super) source: RgbSource,
    pub(super) mint: bfa_consignment::Mint,
    pub(super) params: FundsOutParams,
    pub(super) route: Route,
    pub(super) burn_destination: Option<BurnDestination>,
    pub(super) list_reads: Arc<AtomicUsize>,
}

impl Fixture {
    pub(super) fn new(route: Route) -> Self {
        Self::with_claimed_burn(route, BURNED)
    }

    pub(super) fn with_claimed_burn(route: Route, claimed_burned: u64) -> Self {
        Self::with_destination(route, claimed_burned, Some(PAYEE.to_vec()), 0)
    }

    /// [`Fixture::new`] of units that passed through `transfers` transfers
    /// between their mint and the burn.
    #[allow(dead_code)]
    pub(super) fn after_transfers(route: Route, transfers: usize) -> Self {
        Self::with_destination(route, BURNED, Some(PAYEE.to_vec()), transfers)
    }

    /// A burn whose `burnReason` is `PAYEE` behind 12 zero bytes, sent without
    /// a record.
    #[allow(dead_code)]
    pub(super) fn left_padded_address(route: Route) -> Self {
        Self::with_destination(route, BURNED, None, 0)
    }

    #[allow(dead_code)]
    pub(super) fn v1_with_recipient(route: Route, recipient: Vec<u8>) -> Self {
        match route {
            Route::Direct => assert_eq!(recipient.len(), 20),
            Route::LayerZero => assert!((1..=32).contains(&recipient.len())),
        }
        Self::with_destination(route, BURNED, Some(recipient), 0)
    }

    fn with_destination(
        route: Route,
        claimed_burned: u64,
        recipient: Option<Vec<u8>>,
        transfers: usize,
    ) -> Self {
        let burn_destination = recipient.map(|recipient| BurnDestination {
            version: 1,
            destination_chain_id: route.chain(),
            dst_eid: route.eid(),
            recipient,
        });
        let right = bfa_consignment::outpoint(0xa0, 0);
        let mut issue = Issue::new(CHAIN_ID, BRIDGE, vec![right]);
        issue.reject_list = Some(bfa_consignment::evm_reject_list(CHAIN_ID, LIST));
        let mut history = History::issue(issue);
        let mut units = history.mint_owned(history.genesis_right(0, right), MINTED, 90);
        for _ in 0..transfers {
            units = history.transfer(units, MINTED);
        }
        let reason = match &burn_destination {
            Some(record) => {
                UtexoBurnDestinationV1 {
                    destinationChainId: record.destination_chain_id,
                    dstEid: record.dst_eid,
                    recipient: record.recipient.clone().into(),
                }
                .eip712_hash_struct()
                .0
            }
            None => bfa_consignment::burn_reason_for(PAYEE),
        };
        let recipient = burn_destination
            .as_ref()
            .map_or(PAYEE.as_slice(), |record| record.recipient.as_slice());
        let mut padded_recipient = [0u8; 32];
        padded_recipient[32 - recipient.len()..].copy_from_slice(recipient);
        let mut transitions = history.burn_transitions(units, MINTED, Some(BURNED), Some(reason));
        // The allocation consumed by the burn always holds BURNED units. A
        // mismatched global below makes a well-formed, fully anchored file
        // that only RGB consensus can refuse; its wire hash and SPV match.
        let value = rgbstd::GlobalValues::with(rgbstd::RevealedData::new(
            amplify::confinement::SmallBlob::try_from(claimed_burned.to_le_bytes().to_vec())
                .unwrap(),
        ));
        transitions
            .last_mut()
            .unwrap()
            .globals
            .insert(schemata::GS_BURNED_ASSET, value)
            .unwrap();
        let burn = history.commit_psbt(
            transitions,
            vec![units.outpoint],
            vec![bfa_consignment::dust(0x04)],
        );
        let (chain, spv_proofs, proof) = chain(&history);
        // The consignment proves each witness in the block `chain` mined it in.
        let mut transfer = history.as_transfer();
        for (bundle, spv_proof) in transfer.bundles.iter_mut().zip(spv_proofs) {
            bundle.spv_proof = Some(spv_proof);
        }
        let consignment = bfa_consignment::save(&transfer);
        let source = RgbSource {
            consignment_valid: false, // The host flag cannot authorize this burn.
            consignment_hash: keccak256(&consignment).to_vec(),
            consignment,
            commission: 0,
        };
        let mut params = FundsOutParams {
            recipient: Address::from_slice(&padded_recipient[12..]),
            amount: U256::from(BURNED),
            burnId: U256::ZERO,
            sourceChainId: U256::from(RGB_CHAIN_ID),
            destinationChainId: U256::from(route.chain()),
            sourceAddress: String::new(),
            proof,
            settlementData: (vec![mint_deposit_id(history.mints[0].lock_id())],)
                .abi_encode_params()
                .into(),
            sourceBurnTxId: bfa_consignment::opid_bytes(burn.opid).into(),
        };
        params.burnId = burn_id(&params);
        let config = BridgeConfig {
            chain_id: CHAIN_ID,
            bridge_contract: PROXY,
            funds_in_contract: BRIDGE,
            token_contract: TOKEN,
            rgb_asset_id: history.contract_id.into(),
            bitcoin_network: utexo_bridge_enclave::policy::BitcoinNetwork::Regtest,
            ..Default::default()
        };
        let state = EnclaveState::new(Network::Regtest);
        state.initialize_from_seed(SEED).unwrap();
        let mut ctx = ServerContext::new(state, config, Mutex::new(chain));
        // The validation and the EVM RPC responses of each request go to its
        // validator child.
        ctx.validator_program = Some(child());
        let list_reads = Arc::new(AtomicUsize::new(0));
        let launch = ctx.launch_mut().unwrap();
        // SPV supplies every witness.
        launch.rgb_validator = Some(RgbValidator::new("regtest").unwrap());
        launch.evm_rpc_client = Some(Box::new(EmptyRejectList(list_reads.clone())));
        // The operator's route list holds the pair of the LayerZero burn.
        launch.endpoints.lz_routes = vec![utexo_bridge_enclave::config::LzRoute {
            chain_id: Route::LayerZero.chain(),
            eid: Route::LayerZero.eid(),
        }];
        Self {
            ctx,
            source,
            mint: history.mints[0],
            params,
            route,
            burn_destination,
            list_reads,
        }
    }

    pub(super) fn request(&self, p: FundsOutParams) -> SignRequest {
        let mut recipient = [0u8; 32];
        if let Some(record) = &self.burn_destination {
            recipient[32 - record.recipient.len()..].copy_from_slice(&record.recipient);
        }
        // The common release mutations use its address field; retain any
        // longer LayerZero recipient prefix while applying that mutation.
        recipient[12..].copy_from_slice(p.recipient.as_slice());
        let amount: u64 = p.amount.try_into().unwrap();
        let (call_data, lz_release) = match self.route {
            Route::Direct => (fundsOutCall { params: p }.abi_encode(), None),
            Route::LayerZero => (
                lzFundsOutCall {
                    amount: p.amount,
                    burnId: p.burnId,
                    sourceChainId: p.sourceChainId,
                    destinationChainId: p.destinationChainId,
                    sourceAddress: p.sourceAddress,
                    proof: p.proof,
                    settlementData: p.settlementData,
                    dstEid: self.route.eid(),
                    recipient: recipient.into(),
                    minAmountLD: U256::from(amount - 10),
                    extraOptions: [vec![0, 3, 1, 0, 17, 1], 200_000u128.to_be_bytes().to_vec()]
                        .concat()
                        .into(),
                    sourceBurnTxId: p.sourceBurnTxId,
                }
                .abi_encode(),
                Some(LzReleaseParams {
                    dst_eid: self.route.eid(),
                    min_amount_ld: amount - 10,
                    recipient: recipient.to_vec(),
                }),
            ),
        };
        SignRequest {
            amount: BURNED,
            source_network: Some(SourceNetwork::RgbSource(self.source.clone())),
            destination_network: Some(DestinationNetwork::EvmDestination(EvmDestination {
                call_data,
                nonce: 7,
                deadline: now() + 3600,
                chain_id: CHAIN_ID,
                proxy_contract: PROXY.to_vec(),
                calldata_amount: amount,
                calldata_commission: 0,
                lz_release,
                burn_destination: self.burn_destination.clone(),
            })),
        }
    }

    pub(super) fn control(&self) {
        let request = self.request(self.params.clone());
        let destination = destination(&request);
        let response = exchange(&self.ctx, request.clone());
        let Some(Response::EvmSignature(signed)) = response.response else {
            panic!("valid {:?} burn must sign: {response:?}", self.route);
        };
        assert_eq!(signed.call_data, destination.call_data);
        let want = KeyManager::from_seed(SEED, Network::Regtest).unwrap();
        assert_eq!(
            recover(&signed.signature, digest(destination)),
            *want.evm_address()
        );
        // The signature must not verify as this signer for another nonce.
        let mut changed = destination.clone();
        changed.nonce += 1;
        assert_ne!(
            recover(&signed.signature, digest(&changed)),
            *want.evm_address()
        );
        assert!(
            self.list_reads.load(Ordering::SeqCst) >= 2,
            "consensus must consult the issuer's list"
        );
    }
}

pub(super) fn destination(request: &SignRequest) -> &EvmDestination {
    let Some(DestinationNetwork::EvmDestination(d)) = &request.destination_network else {
        panic!("EVM destination")
    };
    d
}

pub(super) fn exchange(ctx: &ServerContext, request: SignRequest) -> EnclaveResponse {
    let timeout = utexo_bridge_enclave::limits::get().total_request_timeout();
    exchange_until(ctx, request, Instant::now() + timeout)
}

/// [`exchange`] of a request whose deadline is `deadline`.
pub(super) fn exchange_until(
    ctx: &ServerContext,
    request: SignRequest,
    deadline: Instant,
) -> EnclaveResponse {
    let mut wire = Cursor::new(Vec::new());
    framing::write_message(
        &mut wire,
        &EnclaveRequest {
            request: Some(Request::Sign(request)),
        },
    )
    .unwrap();
    let response_at = wire.position();
    wire.set_position(0);
    server::handle_connection_until(&mut wire, ctx, deadline);
    wire.set_position(response_at);
    framing::read_message(&mut wire).unwrap()
}

pub(super) fn digest(d: &EvmDestination) -> [u8; 32] {
    let domain = Eip712Domain::new(
        Some("MultisigProxy".into()),
        Some("1".into()),
        Some(U256::from(d.chain_id)),
        Some(Address::from_slice(&d.proxy_contract)),
        None,
    );
    if d.lz_release.is_some() {
        let p = lzFundsOutCall::abi_decode(&d.call_data).unwrap();
        TeeLzFundsOut {
            amount: p.amount,
            burnId: p.burnId,
            sourceChainId: p.sourceChainId,
            destinationChainId: p.destinationChainId,
            sourceAddress: p.sourceAddress,
            proof: p.proof,
            settlementData: p.settlementData,
            dstEid: p.dstEid,
            recipient: p.recipient,
            minAmountLD: p.minAmountLD,
            extraOptions: p.extraOptions,
            sourceBurnTxId: p.sourceBurnTxId,
            nonce: U256::from(d.nonce),
            deadline: U256::from(d.deadline),
        }
        .eip712_signing_hash(&domain)
        .0
    } else {
        let p = fundsOutCall::abi_decode(&d.call_data).unwrap().params;
        TeeFundsOut {
            recipient: p.recipient,
            amount: p.amount,
            burnId: p.burnId,
            sourceChainId: p.sourceChainId,
            destinationChainId: p.destinationChainId,
            sourceAddress: p.sourceAddress,
            proof: p.proof,
            settlementData: p.settlementData,
            sourceBurnTxId: p.sourceBurnTxId,
            nonce: U256::from(d.nonce),
            deadline: U256::from(d.deadline),
        }
        .eip712_signing_hash(&domain)
        .0
    }
}

pub(super) fn recover(bytes: &[u8], digest: [u8; 32]) -> [u8; 20] {
    assert_eq!(bytes.len(), 65);
    let signature = Signature::from_slice(&bytes[..64]).unwrap();
    let recovery = RecoveryId::from_byte(bytes[64]).unwrap();
    let key = VerifyingKey::recover_from_prehash(&digest, &signature, recovery).unwrap();
    keccak256(&key.to_sec1_point(false).as_bytes()[1..])[12..]
        .try_into()
        .unwrap()
}
