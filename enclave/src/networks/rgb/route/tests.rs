#[cfg(rgb_to_evm)]
use rgb_lib::TypeOfTransition;

use super::*;
#[cfg(rgb_to_evm)]
#[cfg(rgb_to_evm)]
use validation::{TransitionSummary, ValidatedConsignment};

#[cfg(rgb_to_evm)]
fn validated_consignment(
    transition_type: TypeOfTransition,
    burned_asset_amount: Option<u64>,
    op_id: [u8; 32],
) -> ValidatedConsignment {
    ValidatedConsignment {
        contract_id: "rgb:test-asset".into(),
        chain_net: "bc:regtest".into(),
        witness_txids: vec![],
        settling_transition: Some(TransitionSummary {
            op_id,
            transition_type,
            burned_asset_amount,
            burn_reason: None,
        }),
        settling_witness_txid: None,
        ..Default::default()
    }
}

#[cfg(all(feature = "rgb-validation", rgb_to_evm))]
#[test]
fn route_proof_uses_burn_metadata_amount() {
    let op_id = [0xbb; 32];
    let proof = route_proof_from_validated_consignment(&validated_consignment(
        TypeOfTransition::Burn,
        Some(700),
        op_id,
    ))
    .unwrap();

    assert_eq!(proof.amount, 700);
}

#[cfg(all(feature = "rgb-validation", rgb_to_evm))]
#[test]
fn route_proof_rejects_burn_without_burned_amount() {
    let err = route_proof_from_validated_consignment(&validated_consignment(
        TypeOfTransition::Burn,
        None,
        [0xcc; 32],
    ))
    .unwrap_err();

    assert!(err.to_string().contains("no burnedAsset"), "{err}");
}

/// A plain transfer must not authorize a release.
#[cfg(rgb_to_evm)]
#[test]
fn route_proof_rejects_a_transfer() {
    let wrong = validated_consignment(TypeOfTransition::Transfer, None, [0xdd; 32]);

    let err = route_proof_from_validated_consignment(&wrong).unwrap_err();
    assert!(
        err.to_string().contains("this enclave is built for the"),
        "expected flow-shape rejection, got: {err}"
    );
}

/// The mint signer's routes, from the PSBT and its fascia alone.
#[cfg(all(feature = "rgb-validation", evm_to_rgb))]
mod psbt_path;
