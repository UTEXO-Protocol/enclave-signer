use rgb_lib::TypeOfTransition;

use super::*;

use alloy_primitives::{Address, Bytes, FixedBytes, U256};
use alloy_sol_types::SolCall;

use crate::networks::evm::validation::{
    decode_funds_out_params, fundsOutCall, FundsOutParams, ReleaseIdentity,
    FUNDS_OUT_SELECTOR_DIRECT,
};

/// Decodes a fixture blob into the release that the cross-checks take.
fn params_of(call_data: &[u8]) -> ReleaseIdentity {
    ReleaseIdentity::from_funds_out(
        &decode_funds_out_params(call_data).expect("fixture calldata must decode"),
    )
}

/// Builds a `fundsOut(FundsOutParams)` calldata with the real `sol!` ABI
/// encoder, so the tests do not repeat the dynamic-tail arithmetic.
fn mock_funds_out_calldata(amount: u64) -> Vec<u8> {
    mock_funds_out_calldata_with_proof(amount, Bytes::new())
}

fn mock_funds_out_calldata_with_proof(amount: u64, proof: Bytes) -> Vec<u8> {
    mock_funds_out_calldata_to(Address::ZERO, amount, proof)
}

fn mock_funds_out_calldata_to(recipient: Address, amount: u64, proof: Bytes) -> Vec<u8> {
    mock_funds_out_calldata_full(recipient, amount, proof, Bytes::new())
}

fn mock_funds_out_calldata_full(
    recipient: Address,
    amount: u64,
    proof: Bytes,
    settlement_data: Bytes,
) -> Vec<u8> {
    mock_funds_out_calldata_identity(
        recipient,
        amount,
        proof,
        settlement_data,
        String::new(),
        SOURCE_BURN_TX_ID,
    )
}

/// A non-zero `sourceBurnTxId` for fixtures that do not test this field.
/// [`source_burn`] tests the real bind.
const SOURCE_BURN_TX_ID: [u8; 32] = [0x5b; 32];

fn mock_funds_out_calldata_identity(
    recipient: Address,
    amount: u64,
    proof: Bytes,
    settlement_data: Bytes,
    source_address: String,
    source_burn_tx_id: [u8; 32],
) -> Vec<u8> {
    fundsOutCall {
        params: FundsOutParams {
            recipient,
            amount: U256::from(amount),
            burnId: U256::ZERO,
            sourceChainId: U256::ZERO,
            destinationChainId: U256::ZERO,
            sourceAddress: source_address,
            proof,
            settlementData: settlement_data,
            sourceBurnTxId: FixedBytes(source_burn_tx_id),
        },
    }
    .abi_encode()
}

/// A `ValidatedConsignment` with only `transition` as its settling transition.
/// `settling_op_id` gets the same OpId when it decodes as 32 bytes, as
/// validation does. A malformed OpId leaves it `None`.
fn validated_with_last(
    transition: crate::networks::rgb::validation::TransitionSummary,
) -> crate::networks::rgb::validation::ValidatedConsignment {
    let settling_op_id = hex::decode(
        transition
            .op_id
            .strip_prefix("0x")
            .unwrap_or(&transition.op_id),
    )
    .ok()
    .and_then(|b| <[u8; 32]>::try_from(b).ok());
    crate::networks::rgb::validation::ValidatedConsignment {
        contract_id: "rgb:test".into(),
        chain_net: "bc".into(),
        witness_txids: vec![],
        settling_transition: Some(transition),
        settling_witness_txid: None,
        settling_op_id,
        transitions_by_witness: vec![],
        ..Default::default()
    }
}

/// A flat 9-argument body must not decode as the tuple shape.
///
/// With a zero `recipient`, the ABI decoder accepts the flat body: the
/// leading zero word is a tuple head pointer of 0, so all fields align. Only
/// the canonical re-encode check in [`decode_funds_out_params`] rejects it. A
/// non-zero recipient fails the decode alone, so this tests the harder case.
fn flat_calldata(recipient: [u8; 32]) -> Vec<u8> {
    let mut flat = Vec::with_capacity(4 + 9 * 32);
    flat.extend_from_slice(&FUNDS_OUT_SELECTOR_DIRECT);
    flat.extend_from_slice(&recipient);
    let mut amt = [0u8; 32];
    amt[24..].copy_from_slice(&1_000u64.to_be_bytes());
    flat.extend_from_slice(&amt); // amount, at flat offset 36
    flat.extend_from_slice(&[0u8; 32 * 7]); // remaining flat head slots
    flat
}

#[test]
fn rejects_flat_encoding_zero_recipient() {
    assert!(
        decode_funds_out_params(&flat_calldata([0u8; 32])).is_err(),
        "a flat-encoded body must fail closed, not alias onto the tuple layout"
    );
}

// Source-burn identity: `validate_funds_out_source_burn_tx_id`. The bind reads
// only the settling transition OpId, of any type. `validate_rgb_source_identity`
// in `validation.rs` binds `sourceChainId` / `sourceAddress`.
mod source_burn {
    use super::*;
    use crate::networks::rgb::validation::TransitionSummary;

    /// OpId as the consignment parser yields it: 64 lowercase hex chars.
    const OP_ID_HEX: &str = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";

    fn op_id_bytes() -> [u8; 32] {
        hex::decode(OP_ID_HEX).unwrap().try_into().unwrap()
    }

    fn settling_transition(op_id: &str) -> TransitionSummary {
        TransitionSummary {
            op_id: op_id.into(),
            transition_type: TypeOfTransition::Transfer,
            asset_output_amount: 1000,
            outputs: Vec::new(),
            burned_asset_amount: None,
            burn_reason: None,
        }
    }

    fn calldata_with(source_address: &str, source_burn_tx_id: [u8; 32]) -> Vec<u8> {
        mock_funds_out_calldata_identity(
            Address::ZERO,
            1000,
            Bytes::new(),
            Bytes::new(),
            source_address.to_string(),
            source_burn_tx_id,
        )
    }

    #[test]
    fn passes_when_the_calldata_cites_the_settling_op_id() {
        let cd = calldata_with("", op_id_bytes());
        let validated = validated_with_last(settling_transition(OP_ID_HEX));
        assert!(validate_funds_out_source_burn_tx_id(&params_of(&cd), &validated).is_ok());
    }

    /// The purpose of the bind: a new id gives a settled burn a new `burnId`.
    #[test]
    fn rejects_an_id_that_is_not_the_settling_op_id() {
        let mut other = op_id_bytes();
        other[31] ^= 0x01;
        let cd = calldata_with("", other);
        let validated = validated_with_last(settling_transition(OP_ID_HEX));
        let err = validate_funds_out_source_burn_tx_id(&params_of(&cd), &validated).unwrap_err();
        assert!(err.to_string().contains("sourceBurnTxId mismatch"), "{err}");
    }

    #[test]
    fn rejects_a_zero_id() {
        let cd = calldata_with("", [0u8; 32]);
        let validated = validated_with_last(settling_transition(OP_ID_HEX));
        let err = validate_funds_out_source_burn_tx_id(&params_of(&cd), &validated).unwrap_err();
        assert!(err.to_string().contains("is zero"), "{err}");
    }

    #[test]
    fn rejects_a_consignment_with_no_transition() {
        let cd = calldata_with("", op_id_bytes());
        let mut validated = validated_with_last(settling_transition(OP_ID_HEX));
        validated.settling_transition = None;
        assert!(validate_funds_out_source_burn_tx_id(&params_of(&cd), &validated).is_err());
    }

    /// The bind reads `settling_op_id`, not the settling transition's own
    /// `op_id` string. Validation decodes the one from the other, so the two
    /// agree on any consignment it accepts; this pins the field the bind reads
    /// if that ever stops being true.
    #[test]
    fn binds_to_the_op_id_field_not_the_summary_string() {
        let mut validated = validated_with_last(settling_transition(OP_ID_HEX));
        let mut other = op_id_bytes();
        other[0] ^= 0x80;
        validated.settling_op_id = Some(other);

        // The calldata cites the settling transition's own id string.
        let cd = calldata_with("", op_id_bytes());
        let err = validate_funds_out_source_burn_tx_id(&params_of(&cd), &validated).unwrap_err();
        assert!(err.to_string().contains("sourceBurnTxId mismatch"), "{err}");

        // The calldata cites the validated OpId.
        let cd = calldata_with("", other);
        assert!(validate_funds_out_source_burn_tx_id(&params_of(&cd), &validated).is_ok());
    }

    /// A burn summary with no validated OpId cannot bind a release.
    #[test]
    fn rejects_a_summary_without_a_validated_op_id() {
        let cd = calldata_with("", op_id_bytes());
        let mut validated = validated_with_last(settling_transition(OP_ID_HEX));
        validated.settling_op_id = None;
        let err = validate_funds_out_source_burn_tx_id(&params_of(&cd), &validated).unwrap_err();
        assert!(err.to_string().contains("validated OpId"), "{err}");
    }
}

// fundsOut amount tests: `validate_funds_out_amount` and the witness recency
// guard `assert_witnesses_confirmed`.

// Redemption fundsOut tests: `validate_funds_out_burn_recipient`. The shape
// and amount checks are tested with `validate_funds_out_amount` and the
// mint-burn flow.
mod burn {
    use super::*;
    use crate::networks::evm::burn_destination::BurnDestinationRecord;
    use crate::networks::rgb::validation::TransitionSummary;

    const RECIPIENT: [u8; 20] = [0x42; 20];

    fn burn_transition(burned: Option<u64>, reason: Option<[u8; 32]>) -> TransitionSummary {
        TransitionSummary {
            op_id: "burn-op".into(),
            transition_type: TypeOfTransition::Burn,
            asset_output_amount: 0,
            outputs: Vec::new(),
            burned_asset_amount: burned,
            burn_reason: reason,
        }
    }

    fn padded(addr: [u8; 20]) -> [u8; 32] {
        let mut v = [0u8; 32];
        v[12..].copy_from_slice(&addr);
        v
    }

    #[test]
    fn passes_when_the_burn_names_the_calldata_recipient() {
        let cd = mock_funds_out_calldata_to(Address::from(RECIPIENT), 1000, Bytes::new());
        let validated = validated_with_last(burn_transition(Some(1000), Some(padded(RECIPIENT))));
        assert!(validate_funds_out_burn_recipient(&params_of(&cd), &validated, None).is_ok());
    }

    #[test]
    fn rejects_a_burn_that_names_no_recipient() {
        let cd = mock_funds_out_calldata_to(Address::from(RECIPIENT), 1000, Bytes::new());
        let validated = validated_with_last(burn_transition(Some(1000), None));
        assert!(validate_funds_out_burn_recipient(&params_of(&cd), &validated, None).is_err());
    }

    /// The purpose of the field: a release must go only to the burner's
    /// committed target.
    #[test]
    fn rejects_a_recipient_the_burn_did_not_commit_to() {
        let cd = mock_funds_out_calldata_to(Address::from([0x99; 20]), 1000, Bytes::new());
        let validated = validated_with_last(burn_transition(Some(1000), Some(padded(RECIPIENT))));
        assert!(validate_funds_out_burn_recipient(&params_of(&cd), &validated, None).is_err());
    }

    /// A non-zero high part is a V1 hash, not this address. With no record it
    /// fails. Truncation to the low 20 bytes would pay a target nobody signed.
    #[test]
    fn rejects_a_recipient_with_a_dirty_high_half() {
        let cd = mock_funds_out_calldata_to(Address::from(RECIPIENT), 1000, Bytes::new());
        let mut dirty = padded(RECIPIENT);
        dirty[0] = 1;
        let validated = validated_with_last(burn_transition(Some(1000), Some(dirty)));
        assert!(validate_funds_out_burn_recipient(&params_of(&cd), &validated, None).is_err());
    }

    // ---- V1 (hashed record) on the direct route ----

    const HOME: u64 = 42161;

    /// A direct release to `RECIPIENT` on `HOME`.
    fn direct_release() -> ReleaseIdentity {
        let cd = mock_funds_out_calldata_to(Address::from(RECIPIENT), 1000, Bytes::new());
        let mut r = params_of(&cd);
        r.destination_chain_id = U256::from(HOME);
        r
    }

    fn v1_burn(rec: &BurnDestinationRecord) -> ValidatedConsignment {
        validated_with_last(burn_transition(Some(1000), Some(rec.hash_v1())))
    }

    /// Checks `direct_release` against a V1 burn of this record.
    fn check_v1(chain: u64, eid: u32, recipient: &[u8]) -> Result<()> {
        let rec = BurnDestinationRecord::v1(chain, eid, recipient);
        validate_funds_out_burn_recipient(&direct_release(), &v1_burn(&rec), Some(&rec))
    }

    #[test]
    fn v1_direct_passes() {
        check_v1(HOME, 0, &RECIPIENT).expect("V1 direct release must pass");
    }

    #[test]
    fn v1_direct_rejects_another_chain() {
        let err = check_v1(1, 0, &RECIPIENT).unwrap_err();
        assert!(
            err.to_string().contains("destinationChainId mismatch"),
            "{err}"
        );
    }

    #[test]
    fn v1_direct_rejects_another_recipient() {
        let err = check_v1(HOME, 0, &[0x99; 20]).unwrap_err();
        assert!(err.to_string().contains("recipient mismatch"), "{err}");
    }

    #[test]
    fn v1_layerzero_burn_rejects_a_direct_release() {
        let err = check_v1(HOME, 30101, &RECIPIENT).unwrap_err();
        assert!(err.to_string().contains("dstEid mismatch"), "{err}");
    }

    #[test]
    fn v1_rejects_a_missing_record() {
        let rec = BurnDestinationRecord::v1(HOME, 0, &RECIPIENT);
        assert!(
            validate_funds_out_burn_recipient(&direct_release(), &v1_burn(&rec), None).is_err()
        );
    }

    #[test]
    fn v0_rejects_a_record() {
        let validated = validated_with_last(burn_transition(Some(1000), Some(padded(RECIPIENT))));
        let rec = BurnDestinationRecord::v1(HOME, 0, &RECIPIENT);
        assert!(
            validate_funds_out_burn_recipient(&direct_release(), &validated, Some(&rec)).is_err()
        );
    }
}

mod transfer {
    use super::*;
    use crate::networks::rgb::validation::TransitionSummary;

    fn source_transition(amount: u64) -> TransitionSummary {
        TransitionSummary {
            op_id: "burn-op".into(),
            // The destroyed amount is the burnedAsset global, never the
            // outputs.
            transition_type: TypeOfTransition::Burn,
            asset_output_amount: 0,
            outputs: Vec::new(),
            burned_asset_amount: Some(amount),
            // The payout target is a separate bind
            // (`validate_funds_out_burn_recipient`, tested in `mod burn`).
            burn_reason: None,
        }
    }

    #[test]
    fn passes_when_source_amount_covers_calldata_amount() {
        let cd = mock_funds_out_calldata(1000);
        let validated = validated_with_last(source_transition(1000));
        assert!(validate_funds_out_amount(&params_of(&cd), &validated).is_ok());
    }

    #[test]
    fn witnesses_confirmed_rejects_non_mined() {
        // A witness validation placed in no block is an anomaly in the
        // RGB -> EVM direction: the unlock settles a confirmed transfer.
        let mut validated = validated_with_last(source_transition(1000));
        validated.witness_txids = vec![[0xABu8; 32]];
        let err = super::super::assert_witnesses_confirmed(&validated).unwrap_err();
        assert!(
            err.to_string().contains("mined"),
            "expected not-mined rejection, got: {err}"
        );
    }

    /// A burn has no change leg and `fundsOut.amount` is gross, so the
    /// release must equal the burned amount. A lower release strands the
    /// difference.
    #[test]
    fn rejects_when_source_amount_exceeds_calldata_amount() {
        let cd = mock_funds_out_calldata(1000);
        let validated = validated_with_last(source_transition(2000));
        let err = validate_funds_out_amount(&params_of(&cd), &validated).unwrap_err();
        assert!(
            err.to_string().contains("exact equality"),
            "expected exact-equality rejection, got: {err}"
        );
    }

    /// With a valid consignment, the EVM release cannot be more than the RGB
    /// amount that left the source. A consignment for 1 unit must not
    /// authorise a withdrawal of 10^9.
    #[test]
    fn rejects_when_source_amount_less_than_calldata_amount() {
        let cd = mock_funds_out_calldata(1_000_000_000);
        let validated = validated_with_last(source_transition(1));
        let err = validate_funds_out_amount(&params_of(&cd), &validated).unwrap_err();
        assert!(
            err.to_string().contains("fundsOut amount mismatch"),
            "expected fundsOut amount mismatch, got: {err}"
        );
    }

    /// A settling transition that is not a burn must be refused. `TS_MINT` is the
    /// deposit shape of this flow, so the build refuses a consignment that
    /// settles on a mint: a mint destroys no units, so it cannot back a
    /// release.
    #[test]
    fn rejects_when_the_settling_transition_is_not_the_flow_shape() {
        let cd = mock_funds_out_calldata(500);
        let mut t = source_transition(500);
        t.transition_type = TypeOfTransition::Mint;
        let validated = validated_with_last(t);
        let err = validate_funds_out_amount(&params_of(&cd), &validated).unwrap_err();
        assert!(
            err.to_string().contains("this enclave is built for the"),
            "expected flow-shape rejection, got: {err}"
        );
    }

    #[test]
    fn rejects_when_consignment_has_no_transition() {
        let cd = mock_funds_out_calldata(500);
        let validated = ValidatedConsignment {
            contract_id: "rgb:test".into(),
            chain_net: "bc".into(),
            witness_txids: vec![],
            settling_transition: None,
            settling_witness_txid: None,
            settling_op_id: None,
            transitions_by_witness: vec![],
            ..Default::default()
        };
        let err = validate_funds_out_amount(&params_of(&cd), &validated).unwrap_err();
        assert!(
            err.to_string().contains("at least one transition"),
            "expected no-transition rejection, got: {err}"
        );
    }
}

// Settlement bind - `validate_funds_out_settlement`.
mod settlement {
    use super::*;
    use crate::networks::rgb::validation::VerifiedLock;
    use alloy_primitives::B256;
    use alloy_sol_types::SolValue;

    const LOCK_A: VerifiedLock = VerifiedLock {
        lock_id: [0x51; 32],
        minted: 100,
        operation_id: [0xA1; 32],
        net_amount: 950,
    };

    const LOCK_B: VerifiedLock = VerifiedLock {
        lock_id: [0x62; 32],
        minted: 30,
        operation_id: [0xB2; 32],
        net_amount: 20,
    };

    fn settlement(ids: &[u8]) -> Bytes {
        let ids: Vec<B256> = ids.iter().map(|t| B256::from([*t; 32])).collect();
        Bytes::from((ids,).abi_encode_params())
    }

    fn check(ids: &[u8], locks: &[VerifiedLock]) -> Result<()> {
        let cd = mock_funds_out_calldata_full(Address::ZERO, 1000, Bytes::new(), settlement(ids));
        validate_funds_out_settlement(&params_of(&cd), locks)
    }

    #[test]
    fn passes_when_the_cited_ids_are_the_verified_locks() {
        assert!(check(&[0xA1, 0xB2], &[LOCK_A, LOCK_B]).is_ok());
    }

    /// Only the ascending order is signable.
    #[test]
    fn rejects_reordered_settlement() {
        let locks = [LOCK_A, LOCK_B];
        assert!(check(&[0xA1, 0xB2], &locks).is_ok());
        let err = check(&[0xB2, 0xA1], &locks).unwrap_err();
        assert!(err.to_string().contains("strictly ascending"), "{err}");
    }

    /// Lock order does not matter: only the calldata order is checked.
    #[test]
    fn passes_when_locks_arrive_in_any_order() {
        assert!(check(&[0xA1, 0xB2], &[LOCK_B, LOCK_A]).is_ok());
    }

    /// Order is by the full 32 bytes, not by the first byte only.
    #[test]
    fn orders_by_full_operation_id() {
        let mut hi_id = [0x10; 32];
        hi_id[31] = 0x11;
        let locks = [
            VerifiedLock {
                operation_id: [0x10; 32],
                ..LOCK_A
            },
            VerifiedLock {
                operation_id: hi_id,
                ..LOCK_B
            },
        ];
        let run = |order: [usize; 2]| {
            let ids: Vec<B256> = order
                .iter()
                .map(|&i| B256::from(locks[i].operation_id))
                .collect();
            let data = Bytes::from((ids,).abi_encode_params());
            let cd = mock_funds_out_calldata_full(Address::ZERO, 1000, Bytes::new(), data);
            validate_funds_out_settlement(&params_of(&cd), &locks)
        };
        assert!(run([0, 1]).is_ok());
        let err = run([1, 0]).unwrap_err();
        assert!(err.to_string().contains("strictly ascending"), "{err}");
    }

    /// A valid burn citing a deposit it does not descend from. A deposit of
    /// another amount for the same mint has another id, so it lands here too.
    #[test]
    fn rejects_a_deposit_the_burn_does_not_descend_from() {
        let err = check(&[0xC3], &[LOCK_A]).unwrap_err();
        assert!(err.to_string().contains("settlementData mismatch"), "{err}");
    }

    #[test]
    fn rejects_a_citation_of_the_mint_lock_id_instead_of_the_bridge_record() {
        let err = check(&[LOCK_A.lock_id[0]], &[LOCK_A]).unwrap_err();
        assert!(err.to_string().contains("settlementData mismatch"), "{err}");
    }

    #[test]
    fn rejects_a_missing_ancestry_deposit() {
        let err = check(&[0xA1], &[LOCK_A, LOCK_B]).unwrap_err();
        assert!(err.to_string().contains("settlementData mismatch"), "{err}");
    }

    #[test]
    fn rejects_an_extra_cited_deposit() {
        let err = check(&[0xA1, 0xB2], &[LOCK_A]).unwrap_err();
        assert!(err.to_string().contains("settlementData mismatch"), "{err}");
    }

    #[test]
    fn rejects_a_duplicated_citation() {
        let err = check(&[0xA1, 0xA1], &[LOCK_A]).unwrap_err();
        assert!(err.to_string().contains("strictly ascending"), "{err}");
    }

    #[test]
    fn rejects_when_no_lock_was_verified() {
        let err = check(&[0xA1], &[]).unwrap_err();
        assert!(err.to_string().contains("no verified deposit"), "{err}");
    }

    #[test]
    fn rejects_empty_settlement_data() {
        let cd = mock_funds_out_calldata_full(Address::ZERO, 1000, Bytes::new(), Bytes::new());
        let err = validate_funds_out_settlement(&params_of(&cd), &[LOCK_A]).unwrap_err();
        assert!(err.to_string().contains("does not decode"), "{err}");
    }

    #[test]
    fn rejects_non_canonical_settlement_data() {
        let mut padded = settlement(&[0xA1]).to_vec();
        padded.extend_from_slice(&[0u8; 32]);
        let cd =
            mock_funds_out_calldata_full(Address::ZERO, 1000, Bytes::new(), Bytes::from(padded));
        let err = validate_funds_out_settlement(&params_of(&cd), &[LOCK_A]).unwrap_err();
        assert!(
            err.to_string().contains("canonically") || err.to_string().contains("decode"),
            "{err}"
        );
    }

    /// The `(bytes32[] ids, uint256[] amounts)` layout is refused: the module
    /// reads no amounts, and the bytes must be canonical.
    #[test]
    fn rejects_the_ids_and_amounts_layout() {
        let ids_and_amounts = (vec![B256::from([0xA1; 32])], vec![U256::from(950u64)]);
        let cd = mock_funds_out_calldata_full(
            Address::ZERO,
            1000,
            Bytes::new(),
            Bytes::from(ids_and_amounts.abi_encode_params()),
        );
        assert!(validate_funds_out_settlement(&params_of(&cd), &[LOCK_A]).is_err());
    }
}

// LayerZero route: `lzFundsOut` runs the same burn binds as `fundsOut`.
// Each case decodes real `lzFundsOut` calldata through the LZ path.
mod lz_route {
    use super::*;
    use crate::networks::evm::burn_destination::BurnDestinationRecord;
    use crate::networks::evm::validation::{decode_lz_funds_out_params, lzFundsOutCall};
    use crate::networks::rgb::validation::TransitionSummary;
    use crate::networks::rgb::validation::VerifiedLock;
    use alloy_primitives::B256;
    use alloy_sol_types::SolValue;

    const OP_ID_HEX: &str = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";
    const BURNED: u64 = 1000;

    const LOCK: VerifiedLock = VerifiedLock {
        lock_id: [0x51; 32],
        minted: 100,
        operation_id: [0xA1; 32],
        net_amount: 950,
    };

    fn padded_recipient() -> [u8; 32] {
        let mut r = [0u8; 32];
        r[12..].copy_from_slice(&[0x42; 20]);
        r
    }

    const DST_CHAIN: u64 = 137;
    const DST_EID: u32 = 30109;

    /// The V1 record the burner signed: `DST_CHAIN` via `DST_EID` to `0x42..`.
    fn record() -> BurnDestinationRecord {
        BurnDestinationRecord::v1(DST_CHAIN, DST_EID, &[0x42; 20])
    }

    fn burn_with_reason(reason: [u8; 32]) -> ValidatedConsignment {
        validated_with_last(TransitionSummary {
            op_id: OP_ID_HEX.into(),
            transition_type: TypeOfTransition::Burn,
            asset_output_amount: 0,
            outputs: Vec::new(),
            burned_asset_amount: Some(BURNED),
            burn_reason: Some(reason),
        })
    }

    fn burn() -> ValidatedConsignment {
        burn_with_reason(record().hash_v1())
    }

    /// An LZ release that matches [`burn`] and [`LOCK`] in every bound field.
    fn honest() -> lzFundsOutCall {
        let settlement = (vec![B256::from(LOCK.operation_id)],);
        lzFundsOutCall {
            amount: U256::from(BURNED),
            burnId: U256::ZERO,
            sourceChainId: U256::ZERO,
            destinationChainId: U256::from(DST_CHAIN),
            sourceAddress: String::new(),
            proof: Bytes::new(),
            settlementData: Bytes::from(settlement.abi_encode_params()),
            dstEid: DST_EID,
            recipient: FixedBytes(padded_recipient()),
            minAmountLD: U256::from(BURNED),
            extraOptions: Bytes::new(),
            sourceBurnTxId: FixedBytes(hex::decode(OP_ID_HEX).unwrap().try_into().unwrap()),
        }
    }

    /// Encode, then decode through the LZ path, as `validate_destination` does.
    fn release(call: lzFundsOutCall) -> ReleaseIdentity {
        let decoded = decode_lz_funds_out_params(&call.abi_encode()).expect("LZ fixture decodes");
        ReleaseIdentity::from_lz_funds_out(&decoded)
    }

    fn check(call: lzFundsOutCall) -> Result<()> {
        let r = release(call);
        let validated = burn();
        validate_funds_out_amount(&r, &validated)?;
        validate_funds_out_source_burn_tx_id(&r, &validated)?;
        validate_funds_out_burn_recipient(&r, &validated, Some(&record()))?;
        validate_funds_out_settlement(&r, &[LOCK])
    }

    /// The backend picks another LayerZero endpoint.
    #[test]
    fn rejects_an_lz_dst_eid_the_burn_did_not_name() {
        let err = check(lzFundsOutCall {
            dstEid: 30110,
            ..honest()
        })
        .unwrap_err();
        assert!(err.to_string().contains("dstEid mismatch"), "{err}");
    }

    /// Route and commission of another chain.
    #[test]
    fn rejects_an_lz_destination_chain_the_burn_did_not_name() {
        let err = check(lzFundsOutCall {
            destinationChainId: U256::from(10u64),
            ..honest()
        })
        .unwrap_err();
        assert!(
            err.to_string().contains("destinationChainId mismatch"),
            "{err}"
        );
    }

    /// A V0 burn names no chain, so it cannot leave via LayerZero.
    #[test]
    fn rejects_a_v0_burn_on_the_lz_route() {
        let r = release(honest());
        let validated = burn_with_reason(padded_recipient());
        let err = validate_funds_out_burn_recipient(&r, &validated, None).unwrap_err();
        assert!(err.to_string().contains("dstEid mismatch"), "{err}");
    }

    fn lz_route(chain_id: u64, eid: u32) -> crate::config::LzRoute {
        crate::config::LzRoute { chain_id, eid }
    }

    /// The pair of the burn record is on the launch list.
    #[test]
    fn passes_an_lz_pair_on_the_launch_list() {
        let r = release(honest());
        validate_lz_route(&r, &[lz_route(1, 30101), lz_route(DST_CHAIN, DST_EID)])
            .expect("a listed pair passes");
    }

    /// The burner picked a valid chain and a valid EID of another network.
    /// Each value is on the list, but not as a pair.
    #[test]
    fn rejects_an_lz_chain_and_eid_of_different_networks() {
        let r = release(honest());
        let err =
            validate_lz_route(&r, &[lz_route(DST_CHAIN, 30101), lz_route(1, DST_EID)]).unwrap_err();
        assert!(err.to_string().contains("route not allowed"), "{err}");
    }

    /// An empty list refuses every LayerZero release.
    #[test]
    fn rejects_an_lz_release_when_no_route_is_set() {
        assert!(validate_lz_route(&release(honest()), &[]).is_err());
    }

    /// A chain ID above u64 is on no list.
    #[test]
    fn rejects_an_lz_chain_id_above_u64() {
        let r = release(lzFundsOutCall {
            destinationChainId: U256::from(u64::MAX) + U256::from(1u64),
            ..honest()
        });
        assert!(validate_lz_route(&r, &[lz_route(DST_CHAIN, DST_EID)]).is_err());
    }

    /// A direct release has no EID and needs no pair.
    #[test]
    fn a_direct_release_needs_no_lz_route() {
        let mut r = release(honest());
        r.dst_eid = None;
        validate_lz_route(&r, &[]).expect("a direct release passes");
    }

    #[test]
    fn rejects_an_lz_release_without_the_record() {
        let r = release(honest());
        assert!(validate_funds_out_burn_recipient(&r, &burn(), None).is_err());
    }

    /// A 32-byte (non-EVM) recipient fills the whole LayerZero word.
    #[test]
    fn passes_a_32_byte_lz_recipient() {
        let rec = BurnDestinationRecord::v1(DST_CHAIN, DST_EID, &[0x77; 32]);
        let validated = burn_with_reason(rec.hash_v1());
        let r = release(lzFundsOutCall {
            recipient: FixedBytes([0x77; 32]),
            ..honest()
        });
        validate_funds_out_burn_recipient(&r, &validated, Some(&rec))
            .expect("32-byte LZ recipient must pass");
    }

    #[test]
    fn passes_an_lz_release_that_matches_the_burn() {
        check(honest()).expect("honest LZ release must pass");
    }

    #[test]
    fn rejects_an_lz_recipient_the_burn_did_not_commit_to() {
        let err = check(lzFundsOutCall {
            recipient: FixedBytes([0x99; 32]),
            ..honest()
        })
        .unwrap_err();
        assert!(err.to_string().contains("recipient mismatch"), "{err}");
    }

    #[test]
    fn rejects_an_lz_source_burn_tx_id_that_is_not_the_burn() {
        let err = check(lzFundsOutCall {
            sourceBurnTxId: FixedBytes([0x6c; 32]),
            ..honest()
        })
        .unwrap_err();
        assert!(err.to_string().contains("sourceBurnTxId mismatch"), "{err}");
    }

    #[test]
    fn rejects_lz_settlement_data_that_is_not_the_ancestry() {
        let other = (vec![B256::from([0xC3; 32])],);
        let err = check(lzFundsOutCall {
            settlementData: Bytes::from(other.abi_encode_params()),
            ..honest()
        })
        .unwrap_err();
        assert!(err.to_string().contains("settlementData mismatch"), "{err}");
    }

    #[test]
    fn rejects_an_lz_amount_below_the_burned_amount() {
        let err = check(lzFundsOutCall {
            amount: U256::from(BURNED - 100),
            ..honest()
        })
        .unwrap_err();
        assert!(err.to_string().contains("exact equality"), "{err}");
    }
}

// BtcRelay-agreement cross-check: `verify_btc_relay_agreement`. These test
// `proof` decoding and header comparison against a synthetic regtest chain.

mod btc_relay {
    use super::*;
    use crate::networks::rgb::spv::checkpoint::{parse_checkpoint_spec, REGTEST_CHECKPOINT};
    use crate::networks::rgb::spv::{Checkpoint, HeaderChain, Network};
    use crate::networks::rgb::validation::WitnessBlock;
    use crate::test_support::ANY_HEADER_CLOCK;
    use bitcoin::block::{Header, Version};
    use bitcoin::consensus::serialize;
    use bitcoin::hashes::Hash as _;

    /// Display-order txid of the consignment's single witness tx. NOT a
    /// palindrome, so a byte-order error in `resolve_consignment_anchor`
    /// fails the tests.
    const WITNESS_TXID: [u8; 32] = [
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e,
        0x1f, 0x20,
    ];

    /// Depth that these tests require. It does not follow the default: the
    /// reorg tests need a depth above the 4 blocks that they leave.
    const MIN_CONFIRMATIONS: u32 = 6;

    /// Block holding [`WITNESS_TXID`]. Its ten prior timestamps are above
    /// the checkpoint.
    const ANCHOR_HEIGHT: u32 = 11;
    /// Default tip: leaves the anchor 7 deep, past [`MIN_CONFIRMATIONS`].
    const TIP_HEIGHT: u32 = 17;

    /// Encode `n` as a big-endian 32-byte ABI word.
    fn u256_be(n: u64) -> [u8; 32] {
        U256::from(n).to_be_bytes()
    }

    /// Increases the nonce until the header meets its target, so the relay
    /// also accepts it.
    fn mined(mut header: Header) -> Header {
        while header.validate_pow(header.target()).is_err() {
            header.nonce += 1;
        }
        header
    }

    /// The checkpoint block every fixture chain starts from.
    fn h0() -> Header {
        mined(Header {
            version: Version::ONE,
            prev_blockhash: bitcoin::BlockHash::from_byte_array([0u8; 32]),
            merkle_root: bitcoin::TxMerkleNode::from_byte_array([0u8; 32]),
            time: 1_700_000_000,
            bits: bitcoin::CompactTarget::from_consensus(0x207fffff),
            nonce: 0,
        })
    }

    /// BtcRelay's 160-byte `StoredBlockHeader` at `height`, as
    /// `updateChain` derives it from the record seeded at [`h0`].
    fn relay_model(chain: &HeaderChain, height: u32) -> Vec<u8> {
        let mut header = h0();
        let mut times = [header.time; 10];
        let mut last_diff = header.time;
        let mut work = bitcoin::Work::from_be_bytes(chain.checkpoint().chain_work.unwrap());
        for h in 1..=height {
            times.rotate_left(1);
            times[9] = header.time;
            header = *chain.header_at(h).expect("model needs every header");
            work = work + header.work();
            if h % 2016 == 0 {
                last_diff = header.time;
            }
        }
        let mut record = serialize(&header);
        record.extend_from_slice(&work.to_be_bytes());
        record.extend_from_slice(&height.to_be_bytes());
        record.extend_from_slice(&last_diff.to_be_bytes());
        for t in times {
            record.extend_from_slice(&t.to_be_bytes());
        }
        record
    }

    /// BtcRelay's commitment at `height`: `keccak256` of [`relay_model`].
    fn relay_commit(chain: &HeaderChain, height: u32) -> [u8; 32] {
        alloy_primitives::keccak256(relay_model(chain, height)).0
    }

    /// A regtest chain of `tip` mined headers above [`h0`]. The header at
    /// [`ANCHOR_HEIGHT`] commits exactly one transaction, [`WITNESS_TXID`],
    /// so a proof with an empty path reconstructs its Merkle root.
    ///
    /// Returns the chain and the relay commitment at every height.
    fn chain_to(tip: u32) -> (HeaderChain, Vec<[u8; 32]>) {
        chain_to_with_work(tip, REGTEST_CHECKPOINT.chain_work)
    }

    /// [`chain_to`] over a checkpoint with the given `chain_work`. With
    /// `None` no relay record can be rebuilt, so the returned commitment
    /// list is empty.
    fn chain_to_with_work(tip: u32, chain_work: Option<[u8; 32]>) -> (HeaderChain, Vec<[u8; 32]>) {
        let h0 = h0();
        let mut chain = HeaderChain::new(
            Network::Regtest,
            Checkpoint {
                height: 0,
                hash: h0.block_hash().to_byte_array(),
                bits: 0x207fffff,
                time: h0.time,
                is_real: false,
                chain_work,
            },
        );
        let mut prev = h0.block_hash();
        for height in 1..=tip {
            let merkle_root = if height == ANCHOR_HEIGHT {
                let mut internal = WITNESS_TXID;
                internal.reverse(); // Merkle math works in internal order
                bitcoin::TxMerkleNode::from_byte_array(internal)
            } else {
                bitcoin::TxMerkleNode::from_byte_array([0xAB; 32])
            };
            let header = mined(Header {
                version: Version::ONE,
                prev_blockhash: prev,
                merkle_root,
                time: 1_700_000_000 + height,
                bits: bitcoin::CompactTarget::from_consensus(0x207fffff),
                nonce: 0,
            });
            chain
                .submit_headers(height, &[serialize(&header)], ANY_HEADER_CLOCK)
                .unwrap();
            prev = header.block_hash();
        }
        let commits = if chain_work.is_some() {
            (0..=tip).map(|h| relay_commit(&chain, h)).collect()
        } else {
            Vec::new()
        };
        (chain, commits)
    }

    fn chain() -> (HeaderChain, Vec<[u8; 32]>) {
        chain_to(TIP_HEIGHT)
    }

    /// The 4-field finality proof payload:
    /// `abi.encode(sourceHeight, sourceCommit, latestHeight, latestCommit)`.
    fn proof_bytes(
        source_height: u32,
        source_commit: [u8; 32],
        latest_height: u32,
        latest_commit: [u8; 32],
    ) -> Bytes {
        let mut p = Vec::with_capacity(FUNDS_OUT_PROOF_LEN);
        p.extend_from_slice(&u256_be(source_height as u64));
        p.extend_from_slice(&source_commit);
        p.extend_from_slice(&u256_be(latest_height as u64));
        p.extend_from_slice(&latest_commit);
        Bytes::from(p)
    }

    /// `fundsOut` calldata carrying the four-field finality proof.
    fn calldata(sh: u32, sc: [u8; 32], lh: u32, lc: [u8; 32]) -> Vec<u8> {
        mock_funds_out_calldata_with_proof(1_000, proof_bytes(sh, sc, lh, lc))
    }

    /// The well-formed case: `source` is the anchor block, `latest` the tip.
    fn good_calldata(hashes: &[[u8; 32]]) -> Vec<u8> {
        calldata(
            ANCHOR_HEIGHT,
            hashes[ANCHOR_HEIGHT as usize],
            TIP_HEIGHT,
            hashes[TIP_HEIGHT as usize],
        )
    }

    /// A consignment anchored by [`WITNESS_TXID`], which validation placed
    /// in the block `chain` holds at `height`.
    fn anchored_at(chain: &HeaderChain, height: u32) -> ValidatedConsignment {
        let mut internal = WITNESS_TXID;
        internal.reverse();
        ValidatedConsignment {
            contract_id: "rgb:test".into(),
            chain_net: "bc".into(),
            witness_txids: vec![WITNESS_TXID],
            settling_transition: None,
            settling_witness_txid: Some(bitcoin::Txid::from_byte_array(internal)),
            settling_op_id: None,
            witness_blocks: vec![WitnessBlock {
                txid: WITNESS_TXID,
                height,
                hash: chain.hash_at(height).unwrap_or_default(),
            }],
            transitions_by_witness: vec![],
            ..Default::default()
        }
    }

    /// Run the check against a consignment anchored at [`ANCHOR_HEIGHT`],
    /// in the default `BTC_RELAY_MODE=required`.
    fn check(cd: &[u8], chain: &HeaderChain) -> Result<()> {
        check_at(cd, chain, ANCHOR_HEIGHT)
    }

    /// Run the check against a consignment anchored at `anchor_height`, in
    /// the default `BTC_RELAY_MODE=required`.
    fn check_at(cd: &[u8], chain: &HeaderChain, anchor_height: u32) -> Result<()> {
        check_in(cd, chain, anchor_height, BtcRelayMode::Required)
    }

    /// [`check`] on a stand without a BtcRelay (`BTC_RELAY_MODE=none`).
    fn check_no_relay(cd: &[u8], chain: &HeaderChain) -> Result<()> {
        check_in(cd, chain, ANCHOR_HEIGHT, BtcRelayMode::None)
    }

    fn check_in(
        cd: &[u8],
        chain: &HeaderChain,
        anchor_height: u32,
        mode: BtcRelayMode,
    ) -> Result<()> {
        check_consignment(cd, chain, &anchored_at(chain, anchor_height), mode)
    }

    /// Run the check against `validated`.
    fn check_consignment(
        cd: &[u8],
        chain: &HeaderChain,
        validated: &ValidatedConsignment,
        mode: BtcRelayMode,
    ) -> Result<()> {
        verify_btc_relay_agreement(
            &params_of(cd),
            validated,
            chain,
            &ChainPins::new(),
            mode,
            MIN_CONFIRMATIONS,
        )
    }

    /// The proof the bridge sends when it has no BtcRelay configured: real
    /// heights, both commitment words zero.
    fn zero_commit_calldata() -> Vec<u8> {
        calldata(ANCHOR_HEIGHT, [0u8; 32], TIP_HEIGHT, [0u8; 32])
    }

    // -- Calldata proof vs the enclave's own headers.

    /// A consignment that also has an older transfer, whose witness validation
    /// placed at `ancestor_height`. Both lists stay sorted by txid, as
    /// validation leaves them.
    fn with_ancestor_at(chain: &HeaderChain, ancestor_height: u32) -> ValidatedConsignment {
        let mut validated = anchored_at(chain, ANCHOR_HEIGHT);
        let txid = [0x77; 32];
        validated.witness_txids.push(txid);
        validated.witness_txids.sort_unstable();
        validated.witness_blocks.push(WitnessBlock {
            txid,
            height: ancestor_height,
            hash: chain.hash_at(ancestor_height).unwrap(),
        });
        validated
            .witness_blocks
            .sort_unstable_by_key(|block| block.txid);
        validated
    }

    /// The `required` check of a consignment with an older transfer at
    /// `ancestor_height`.
    fn check_with_ancestor_at(cd: &[u8], chain: &HeaderChain, ancestor_height: u32) -> Result<()> {
        check_consignment(
            cd,
            chain,
            &with_ancestor_at(chain, ancestor_height),
            BtcRelayMode::Required,
        )
    }

    /// The relay commits the chain up to `latest` only. A witness above it
    /// sits in headers that only the parent vouches for, deep enough on the
    /// enclave's chain but possibly mined in private, so it is refused, as is
    /// a witness whose confirmations reach above it. A witness at least
    /// `MIN_CONFIRMATIONS` deep at `latest` passes.
    #[test]
    fn refuses_a_witness_above_the_relay_latest_block() {
        let (chain, hashes) = chain_to(30);
        let cd = good_calldata(&hashes);
        // Deep enough on the enclave's chain: 30 - 24 + 1 >= MIN_CONFIRMATIONS.
        let shallowest = TIP_HEIGHT + 1 - MIN_CONFIRMATIONS;
        for height in [shallowest + 1, TIP_HEIGHT + 1, 24] {
            let err = check_with_ancestor_at(&cd, &chain, height).unwrap_err();
            assert!(
                // The bridge reads the height the relay must reach from this text.
                err.to_string().contains(&format!(
                    "at height {}, above the relay latest height",
                    height + MIN_CONFIRMATIONS - 1
                )),
                "{height}: {err}"
            );
        }
        for height in [ANCHOR_HEIGHT - 1, shallowest] {
            check_with_ancestor_at(&cd, &chain, height).unwrap();
        }
    }

    /// With no relay there is nothing to cover a witness, so `none` keeps its
    /// height, anchor and freshness checks only.
    #[test]
    fn none_mode_accepts_a_witness_above_the_latest_block() {
        let (chain, _) = chain_to(30);
        let validated = with_ancestor_at(&chain, 24);
        check_consignment(
            &zero_commit_calldata(),
            &chain,
            &validated,
            BtcRelayMode::None,
        )
        .unwrap();
    }

    #[test]
    fn passes_on_matching_commitment() {
        let (chain, hashes) = chain();
        assert!(check(&good_calldata(&hashes), &chain).is_ok());
    }

    // -- BTC_RELAY_MODE. The bridge zeroes both commitment words when it has
    // no BtcRelay. Only an enclave in `none` mode accepts that.

    /// `required` (the default) refuses a zero word before it reads the
    /// chain. The message names the setting.
    #[test]
    fn required_mode_rejects_zero_commitments() {
        let (chain, hashes) = chain();
        let err = check(&zero_commit_calldata(), &chain).unwrap_err();
        assert!(
            err.to_string().contains("zero source commitment")
                && err.to_string().contains("BTC_RELAY_MODE=required"),
            "got: {err}"
        );

        // One zero word is also refused.
        let cd = calldata(
            ANCHOR_HEIGHT,
            hashes[ANCHOR_HEIGHT as usize],
            TIP_HEIGHT,
            [0u8; 32],
        );
        let err = check(&cd, &chain).unwrap_err();
        assert!(
            err.to_string().contains("zero latest commitment"),
            "got: {err}"
        );
    }

    /// `none`: both words zero, heights bound, compare skipped.
    #[test]
    fn none_mode_accepts_zero_commitments() {
        let (chain, _) = chain();
        assert!(check_no_relay(&zero_commit_calldata(), &chain).is_ok());
    }

    /// `none` needs no relay record, so no checkpoint chainwork either (the
    /// shape of the built-in signet checkpoint).
    #[test]
    fn none_mode_needs_no_checkpoint_chainwork() {
        let (chain, _) = chain_to_with_work(TIP_HEIGHT, None);
        assert!(check_no_relay(&zero_commit_calldata(), &chain).is_ok());
    }

    /// `none` refuses a real commitment: the bridge has a relay, but the
    /// enclave config has none.
    #[test]
    fn none_mode_rejects_a_non_zero_commitment() {
        let (chain, hashes) = chain();
        let err = check_no_relay(&good_calldata(&hashes), &chain).unwrap_err();
        assert!(
            err.to_string().contains("BTC_RELAY_MODE=none")
                && err.to_string().contains("disagree about the relay"),
            "got: {err}"
        );

        let cd = calldata(
            ANCHOR_HEIGHT,
            [0u8; 32],
            TIP_HEIGHT,
            hashes[TIP_HEIGHT as usize],
        );
        let err = check_no_relay(&cd, &chain).unwrap_err();
        assert!(err.to_string().contains("latest commitment"), "got: {err}");
    }

    /// `none` skips only step 4. The source height must be the consignment
    /// anchor.
    #[test]
    fn none_mode_still_binds_the_source_height() {
        let (chain, _) = chain();
        let cd = calldata(ANCHOR_HEIGHT + 1, [0u8; 32], TIP_HEIGHT, [0u8; 32]);
        let err = check_no_relay(&cd, &chain).unwrap_err();
        assert!(
            err.to_string().contains("fundsOut source block mismatch"),
            "got: {err}"
        );
    }

    /// ... and the relay tip must be fresh.
    #[test]
    fn none_mode_still_binds_relay_freshness() {
        let (chain, _) = chain_to(TIP_HEIGHT + MAX_RELAY_TIP_LAG_BLOCKS + 1);
        let err = check_no_relay(&zero_commit_calldata(), &chain).unwrap_err();
        assert!(
            err.to_string().contains("too stale to prove freshness"),
            "got: {err}"
        );
    }

    /// A source height that is not the consignment anchor is refused, with
    /// any commitment.
    #[test]
    fn rejects_a_source_height_that_is_not_the_anchor() {
        let (chain, hashes) = chain();
        let cd = calldata(
            ANCHOR_HEIGHT + 1,
            hashes[(ANCHOR_HEIGHT + 1) as usize],
            TIP_HEIGHT,
            hashes[TIP_HEIGHT as usize],
        );
        let err = check(&cd, &chain).unwrap_err();
        assert!(
            err.to_string().contains("source block mismatch"),
            "got: {err}"
        );
    }

    /// The relay's tip is on another branch above the anchor.
    #[test]
    fn rejects_a_latest_commitment_from_another_branch() {
        let (mut chain_a, hashes) = chain();
        submit_extension(&mut chain_a, 3);
        let (mut chain_b, _) = chain();
        submit_reorg(&mut chain_b, ANCHOR_HEIGHT + 3, 1);
        let cd = calldata(
            ANCHOR_HEIGHT,
            hashes[ANCHOR_HEIGHT as usize],
            TIP_HEIGHT,
            relay_commit(&chain_b, TIP_HEIGHT),
        );
        let err = check(&cd, &chain_a).unwrap_err();
        assert!(
            err.to_string()
                .contains("relay commitment mismatch at latest height 17"),
            "got: {err}"
        );
    }

    /// `latest` proves that the enclave has a header there, so it is in sync
    /// with the chain that the relay follows.
    #[test]
    fn rejects_a_latest_height_the_enclave_has_no_header_for() {
        let (chain, hashes) = chain();
        let cd = calldata(
            ANCHOR_HEIGHT,
            hashes[ANCHOR_HEIGHT as usize],
            TIP_HEIGHT + 1,
            [0x11; 32],
        );
        let err = check(&cd, &chain).unwrap_err();
        assert!(
            err.to_string().contains("no header at latest block height"),
            "got: {err}"
        );
        assert!(
            err.to_string().ends_with(&format!(
                "[needs tip {}, has tip {TIP_HEIGHT}]",
                TIP_HEIGHT + 1
            )),
            "got: {err}"
        );
        assert_eq!(err.error_code(), 9, "the enclave is behind: a wait");
    }

    #[test]
    fn rejects_latest_below_source() {
        let (chain, hashes) = chain();
        let cd = calldata(
            TIP_HEIGHT,
            hashes[TIP_HEIGHT as usize],
            ANCHOR_HEIGHT,
            hashes[ANCHOR_HEIGHT as usize],
        );
        let err = check(&cd, &chain).unwrap_err();
        assert!(
            err.to_string().contains("cannot precede"),
            "expected the tip-ordering guard, got: {err}"
        );
    }

    /// A `latest` far below the enclave tip proves only that a block existed.
    /// The freshness check then proves nothing.
    #[test]
    fn rejects_stale_relay_tip() {
        let (chain, hashes) = chain_to(MAX_RELAY_TIP_LAG_BLOCKS + 20);
        let cd = calldata(
            ANCHOR_HEIGHT,
            hashes[ANCHOR_HEIGHT as usize],
            ANCHOR_HEIGHT,
            hashes[ANCHOR_HEIGHT as usize],
        );
        let err = check(&cd, &chain).unwrap_err();
        assert!(
            err.to_string().contains("too stale to prove freshness"),
            "got: {err}"
        );
    }

    /// A relay lag within the bound is accepted.
    #[test]
    fn accepts_relay_tip_within_lag_bound() {
        let (chain, hashes) = chain_to(MAX_RELAY_TIP_LAG_BLOCKS);
        let latest = MAX_RELAY_TIP_LAG_BLOCKS / 2;
        let cd = calldata(
            ANCHOR_HEIGHT,
            hashes[ANCHOR_HEIGHT as usize],
            latest,
            hashes[latest as usize],
        );
        assert!(check(&cd, &chain).is_ok());
    }

    /// Fail closed: a zero-filled `proof` gives the anchor block nothing to
    /// bind to.
    #[test]
    fn rejects_empty_proof() {
        let (chain, _) = chain();
        let cd = mock_funds_out_calldata(1_000);
        let err = check(&cd, &chain).unwrap_err();
        assert!(err.to_string().contains("proof is empty"), "got: {err}");
    }

    /// A two-field proof, one 64-byte `(blockHeight, commitmentHash)` pair,
    /// verifies the source block but not relay freshness, so it is refused.
    #[test]
    fn rejects_a_two_field_proof() {
        let (chain, hashes) = chain();
        let mut two_fields = Vec::with_capacity(64);
        two_fields.extend_from_slice(&u256_be(ANCHOR_HEIGHT as u64));
        two_fields.extend_from_slice(&hashes[ANCHOR_HEIGHT as usize]);
        let cd = mock_funds_out_calldata_with_proof(1_000, Bytes::from(two_fields));
        let err = check(&cd, &chain).unwrap_err();
        assert!(err.to_string().contains("128 bytes"), "got: {err}");
    }

    #[test]
    fn rejects_blockheight_over_u32() {
        let (chain, hashes) = chain();
        let mut huge = [0u8; 32];
        huge[20] = 0x01; // a bit set above the low 4 bytes
        let mut payload = Vec::with_capacity(FUNDS_OUT_PROOF_LEN);
        payload.extend_from_slice(&huge); // sourceHeight
        payload.extend_from_slice(&hashes[ANCHOR_HEIGHT as usize]);
        payload.extend_from_slice(&u256_be(TIP_HEIGHT as u64));
        payload.extend_from_slice(&hashes[TIP_HEIGHT as usize]);
        let cd = mock_funds_out_calldata_with_proof(1_000, Bytes::from(payload));
        let err = check(&cd, &chain).unwrap_err();
        assert!(err.to_string().contains("u32 range"), "got: {err}");
    }

    // -- Source-block bind: the calldata `source` pair must be the block
    // -- anchoring the witness tx of the consignment's settling burn.

    /// No header at the anchor height: refuse, and do not trust the calldata.
    #[test]
    fn rejects_when_tee_has_no_header_at_anchor_height() {
        let (chain, hashes) = chain();
        let err = check_at(&good_calldata(&hashes), &chain, 99).unwrap_err();
        assert!(
            err.to_string().contains("no header at height 99"),
            "got: {err}"
        );
    }

    /// Depth is also checked again: an anchor at the tip has 1 confirmation,
    /// less than `SPV_MIN_CONFIRMATIONS`.
    #[test]
    fn rejects_when_anchor_is_too_shallow() {
        let (chain, hashes) = chain();
        let err = check_at(&good_calldata(&hashes), &chain, TIP_HEIGHT).unwrap_err();
        assert!(
            err.to_string().contains("insufficient confirmations"),
            "got: {err}"
        );
    }

    #[test]
    fn rejects_when_no_block_holds_the_settling_witness_tx() {
        let (chain, hashes) = chain();
        let mut validated = anchored_at(&chain, ANCHOR_HEIGHT);
        validated.witness_blocks.clear();
        let err = check_consignment(
            &good_calldata(&hashes),
            &chain,
            &validated,
            BtcRelayMode::Required,
        )
        .unwrap_err();
        assert!(err.to_string().contains("in no block"), "got: {err}");
    }

    // -- The chain can move after the last check.
    //
    // `verify_btc_relay_agreement` is the last chain read on the direct
    // route. Its lock ends at return. A real reorg must close the gate.
    // A real extension must not.

    /// Builds a longer chain from `from_height` and submits it normally. No
    /// test state is written directly, so the real accept rule applies.
    fn submit_reorg(chain: &mut HeaderChain, from_height: u32, extra: u32) {
        let pred = chain
            .hash_at(from_height - 1)
            .expect("reorg fixture needs a predecessor header");
        let mut prev = <bitcoin::BlockHash as bitcoin::hashes::Hash>::from_byte_array(pred);
        let mut raw = Vec::new();
        for height in from_height..=(TIP_HEIGHT + extra) {
            let header = mined(Header {
                version: Version::ONE,
                prev_blockhash: prev,
                // Different from `chain_to`, so each new block gets a new
                // hash.
                merkle_root: bitcoin::TxMerkleNode::from_byte_array([0xCD; 32]),
                time: 1_700_000_000 + height,
                bits: bitcoin::CompactTarget::from_consensus(0x207fffff),
                nonce: 0,
            });
            prev = header.block_hash();
            raw.push(serialize(&header));
        }
        let outcome = chain
            .submit_headers(from_height, &raw, ANY_HEADER_CLOCK)
            .unwrap();
        assert!(
            outcome.reorg_depth > 0,
            "fixture must be a real reorg, got depth 0"
        );
    }

    /// Extends the tip and rewrites nothing. The harmless control.
    fn submit_extension(chain: &mut HeaderChain, count: u32) {
        let mut prev = <bitcoin::BlockHash as bitcoin::hashes::Hash>::from_byte_array(
            chain.hash_at(chain.tip_height()).expect("tip present"),
        );
        let start = chain.tip_height() + 1;
        let mut raw = Vec::new();
        for height in start..start + count {
            let header = mined(Header {
                version: Version::ONE,
                prev_blockhash: prev,
                merkle_root: bitcoin::TxMerkleNode::from_byte_array([0xEF; 32]),
                time: 1_700_000_000 + height,
                bits: bitcoin::CompactTarget::from_consensus(0x207fffff),
                nonce: 0,
            });
            prev = header.block_hash();
            raw.push(serialize(&header));
        }
        let outcome = chain.submit_headers(start, &raw, ANY_HEADER_CLOCK).unwrap();
        assert_eq!(outcome.reorg_depth, 0, "control must not be a reorg");
    }

    /// Runs the last check and returns what it pinned.
    fn check_pinning(chain: &HeaderChain, hashes: &[[u8; 32]]) -> ChainPins {
        let pins = ChainPins::new();
        let validated = anchored_at(chain, ANCHOR_HEIGHT);
        verify_btc_relay_agreement(
            &params_of(&good_calldata(hashes)),
            &validated,
            chain,
            &pins,
            BtcRelayMode::Required,
            MIN_CONFIRMATIONS,
        )
        .expect("terminal check passes on the fixture chain");
        pins
    }

    #[test]
    fn pins_the_anchor_and_the_relay_latest_header() {
        let (chain, hashes) = chain();
        let pins = check_pinning(&chain, &hashes);
        // The anchor block, and the relay's `latest` header.
        assert_eq!(pins.pinned_count(), 2);
    }

    #[test]
    fn accepted_extension_after_the_final_check_still_signs() {
        let (mut chain, hashes) = chain();
        let pins = check_pinning(&chain, &hashes);

        submit_extension(&mut chain, 3);

        pins.assert_unchanged(&chain)
            .expect("an extension touches no pinned block");
    }

    #[test]
    fn accepted_reorg_removing_the_anchor_after_the_final_check_refuses() {
        let (mut chain, hashes) = chain();
        let pins = check_pinning(&chain, &hashes);

        submit_reorg(&mut chain, ANCHOR_HEIGHT, 2);

        let err = pins.assert_unchanged(&chain).unwrap_err();
        assert!(
            matches!(err, EnclaveError::Spv(_)),
            "reorg must surface as an Spv refusal, got: {err}"
        );
        assert!(
            err.to_string().contains("chain reorg after validation"),
            "got: {err}"
        );
    }

    /// A reorg above the anchor rewrites the relay `latest` header. The
    /// proven freshness is then not valid.
    #[test]
    fn accepted_reorg_replacing_the_relay_latest_header_refuses() {
        let (mut chain, hashes) = chain();
        let pins = check_pinning(&chain, &hashes);

        submit_reorg(&mut chain, ANCHOR_HEIGHT + 3, 2);

        let err = pins.assert_unchanged(&chain).unwrap_err();
        assert!(
            err.to_string().contains("chain reorg after validation"),
            "got: {err}"
        );
    }

    /// A replacement chain of fewer, heavier blocks above the relay `latest`
    /// header keeps both pinned blocks and leaves the anchor shallower than
    /// the check required. Only the anchor depth refuses the signature. The
    /// test fails if the anchor pin records depth 1. It runs in `none` mode:
    /// `required` refuses a `latest` that leaves the anchor shallower than
    /// that, so there the pin is the second guard.
    #[test]
    fn accepted_shorter_heavier_reorg_above_the_anchor_refuses() {
        let (mut chain, _) = chain();
        // The proof cites the block above the anchor as `latest`, so the
        // replacement chain keeps that pin too.
        let latest = ANCHOR_HEIGHT + 1;
        let cd = calldata(ANCHOR_HEIGHT, [0; 32], latest, [0; 32]);
        let validated = anchored_at(&chain, ANCHOR_HEIGHT);
        let pins = ChainPins::new();
        verify_btc_relay_agreement(
            &params_of(&cd),
            &validated,
            &chain,
            &pins,
            BtcRelayMode::None,
            MIN_CONFIRMATIONS,
        )
        .unwrap();
        let pinned = [ANCHOR_HEIGHT, latest].map(|h| chain.hash_at(h));

        // Two blocks of the mainnet genesis target out-work the five regtest
        // blocks above `latest`. Regtest checks no proof of work.
        let mut prev =
            <bitcoin::BlockHash as bitcoin::hashes::Hash>::from_byte_array(pinned[1].unwrap());
        let mut raw = Vec::new();
        for height in latest + 1..=latest + 2 {
            let header = Header {
                version: Version::ONE,
                prev_blockhash: prev,
                merkle_root: bitcoin::TxMerkleNode::from_byte_array([0xEE; 32]),
                time: 1_700_000_000 + height,
                bits: bitcoin::CompactTarget::from_consensus(0x1d00ffff),
                nonce: 0,
            };
            prev = header.block_hash();
            raw.push(serialize(&header));
        }
        chain
            .submit_headers(latest + 1, &raw, ANY_HEADER_CLOCK)
            .unwrap();
        assert_eq!(chain.tip_height(), latest + 2);
        assert_eq!(
            [ANCHOR_HEIGHT, latest].map(|h| chain.hash_at(h)),
            pinned,
            "both pinned blocks stay"
        );

        let err = pins.assert_unchanged(&chain).unwrap_err();
        assert!(
            err.to_string().contains("fewer confirmations"),
            "got: {err}"
        );
    }

    /// The enclave holds branch A, with the burn in `A[11]`. The relay
    /// follows branch B. The proof cites B's relay records at the anchor
    /// height and at B's tip. The heights agree, the blocks do not.
    #[test]
    fn rejects_a_source_commitment_from_another_branch() {
        let (mut chain_a, _) = chain();
        submit_extension(&mut chain_a, 3);
        let (mut chain_b, _) = chain();
        submit_reorg(&mut chain_b, ANCHOR_HEIGHT, 2);

        let h = ANCHOR_HEIGHT;
        assert_eq!(chain_a.hash_at(h - 1), chain_b.hash_at(h - 1));
        assert_ne!(chain_a.hash_at(h), chain_b.hash_at(h));
        for chain in [&chain_a, &chain_b] {
            for j in 1..=chain.tip_height() {
                let header = chain.header_at(j).unwrap();
                assert!(header.validate_pow(header.target()).is_ok());
            }
        }

        let latest = chain_b.tip_height();
        let source_b = relay_commit(&chain_b, h);
        let cd = calldata(h, source_b, latest, relay_commit(&chain_b, latest));
        let err = check(&cd, &chain_a).expect_err("a branch-B source commitment must be refused");
        let msg = err.to_string();
        assert!(
            msg.contains(&format!("relay commitment mismatch at source height {h}")),
            "got: {msg}"
        );
        assert!(msg.contains(&hex::encode(source_b)), "got: {msg}");
        assert!(
            msg.contains(&hex::encode(relay_commit(&chain_a, h))),
            "got: {msg}"
        );
    }

    /// Honest commitments across a retarget boundary.
    #[test]
    fn accepts_relay_commitments_across_a_retarget_boundary() {
        let (chain, hashes) = chain_to(2030);
        let cd = calldata(ANCHOR_HEIGHT, hashes[11], 2016, hashes[2016]);
        check(&cd, &chain).expect("honest commitments pass");
    }

    #[test]
    fn relay_record_refuses_a_height_below_the_checkpoint_window() {
        let (chain, _) = chain();
        let err = relay_record(&chain, 9).unwrap_err();
        assert!(
            err.to_string().contains("below its checkpoint"),
            "got: {err}"
        );
    }

    /// A chain of 30 mined headers above a checkpoint at height 2000, from
    /// a `SPV_CHECKPOINT` spec. `chain_work` is appended to the spec.
    fn chain_above_2000(chain_work: &str) -> HeaderChain {
        let base = h0();
        let spec = format!(
            "2000:{}:0x207fffff:{}{chain_work}",
            base.block_hash(),
            base.time
        );
        let cp = parse_checkpoint_spec(&spec).unwrap();
        let mut chain = HeaderChain::new(Network::Regtest, cp);
        let mut prev = base.block_hash();
        for height in 2001..=2030 {
            let header = mined(Header {
                version: Version::ONE,
                prev_blockhash: prev,
                merkle_root: bitcoin::TxMerkleNode::from_byte_array([0xAB; 32]),
                time: 1_700_000_000 + height,
                bits: bitcoin::CompactTarget::from_consensus(0x207fffff),
                nonce: 0,
            });
            chain
                .submit_headers(height, &[serialize(&header)], ANY_HEADER_CLOCK)
                .unwrap();
            prev = header.block_hash();
        }
        chain
    }

    #[test]
    fn relay_record_refuses_a_missing_epoch_start() {
        // Work of 2001 regtest blocks: 2001 * 2.
        let chain = chain_above_2000(&format!(":{:064x}", 2001 * 2));
        // Epoch start 0 is below the checkpoint.
        let err = relay_record(&chain, 2015).unwrap_err();
        assert!(err.to_string().contains("epoch start 0"), "got: {err}");

        // Epoch start 2016 is held.
        let record = relay_record(&chain, 2020).unwrap();
        assert_eq!(&record[..80], serialize(chain.header_at(2020).unwrap()));
        assert_eq!(record[80..112], u256_be(2021 * 2));
        assert_eq!(record[112..116], 2020u32.to_be_bytes());
        assert_eq!(record[116..120], (1_700_000_000u32 + 2016).to_be_bytes());
        for (i, h) in (2010..2020u32).enumerate() {
            assert_eq!(
                record[120 + 4 * i..124 + 4 * i],
                (1_700_000_000 + h).to_be_bytes()
            );
        }
    }

    #[test]
    fn relay_record_refuses_a_checkpoint_without_chainwork() {
        let chain = chain_above_2000("");
        let err = relay_record(&chain, 2020).unwrap_err();
        assert!(err.to_string().contains("has no chainwork"), "got: {err}");
    }

    /// Fixed records are checked against a separate packing model over the same
    /// deterministic regtest headers. This does not execute the Solidity relay
    /// or independently verify Bitcoin consensus.
    #[test]
    fn relay_record_matches_reference_model_vectors() {
        let (chain, _) = chain_to(2030);
        let fixture = include_str!("../../../../tests/fixtures/btc_relay_records.txt");
        let mut lines = 0;
        for line in fixture.lines() {
            let (height, record) = line.split_once(' ').unwrap();
            let height: u32 = height.parse().unwrap();
            let record = hex::decode(record).unwrap();
            assert_eq!(
                relay_record(&chain, height).unwrap().to_vec(),
                record,
                "height {height}"
            );
            assert_eq!(
                relay_model(&chain, height),
                record,
                "model at height {height}"
            );
            lines += 1;
        }
        assert_eq!(lines, 5);
        let shared: serde_json::Value =
            serde_json::from_str(include_str!("../../../../../docs/burn-shared-vectors.json"))
                .unwrap();
        let calldata = hex::decode(
            shared["releases"][0]["expected"]["calldata"]
                .as_str()
                .unwrap()
                .strip_prefix("0x")
                .unwrap(),
        )
        .unwrap();
        let (source, latest) = decode_funds_out_proof(&params_of(&calldata)).unwrap();
        assert_eq!((source.height, latest.height), (11, 2017));
        for (block, label) in [(source, "source"), (latest, "latest")] {
            assert_eq!(
                block.height.to_string(),
                shared["proof"][format!("{label}Height")].as_str().unwrap()
            );
            assert_eq!(
                format!("0x{}", hex::encode(block.commitment)),
                shared["proof"][format!("{label}Commitment")]
                    .as_str()
                    .unwrap()
            );
            assert_eq!(block.commitment, relay_commit(&chain, block.height));
        }
    }

    #[test]
    fn rejects_when_consignment_has_no_witness_bundle() {
        let (chain, hashes) = chain();
        let mut validated = anchored_at(&chain, ANCHOR_HEIGHT);
        validated.settling_witness_txid = None;
        let err = check_consignment(
            &good_calldata(&hashes),
            &chain,
            &validated,
            BtcRelayMode::Required,
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("no settling witness txid"),
            "got: {err}"
        );
    }
}
