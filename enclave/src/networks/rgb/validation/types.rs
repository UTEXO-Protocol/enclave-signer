//! Plain data extracted from a validated consignment.
//!
//! All of it passed rgb-lib validation. The rest of the enclave reads these
//! shapes and does not parse RGB again.

use rgb_lib::TypeOfTransition;

use super::bfa::VerifiedLock;

/// Data extracted from a successfully validated RGB consignment.
#[derive(Debug, Clone, Default)]
pub struct ValidatedConsignment {
    /// RGB contract identifier (for example "rgb:2TGhRyP3-..."). Unique per
    /// asset. RGB 0.11 derives it from the genesis operation.
    pub contract_id: String,
    /// Bitcoin network of the consignment, in rgbstd prefix form: `"bc"`,
    /// `"tb3"`, `"tb4"`, `"sb"`, `"sbc"` or `"bcrt"`.
    /// Used to reject cross-network replay (for example regtest on mainnet).
    pub chain_net: String,
    /// Bitcoin txids that anchor each transition bundle, in **display
    /// (big-endian) byte order**. Deduplicated and sorted, so set comparisons
    /// are stable.
    pub witness_txids: Vec<[u8; 32]>,
    /// The settling transition: the one burn the inspected bundles hold, or the
    /// last transition read when none burns. `None` only for a transfer with no
    /// bundles, which rgb-lib validates and the route check refuses.
    pub settling_transition: Option<TransitionSummary>,
    /// Bitcoin txid of the witness tx that anchors [`Self::settling_transition`],
    /// for all transition types (burn included). The bundle of the settling
    /// burn, which need not be the last bundle of the file.
    ///
    /// No PSBT check reads it: the mint signer runs no consensus and reads its
    /// tx from the PSBT and the fascia (`rgb::route`). The RGB->EVM `fundsOut`
    /// source-block bind reads it. It is set for all types, so the bind works
    /// for transfer and burn.
    ///
    /// A `bitcoin::Txid`, not display-order bytes, to prevent byte-order
    /// errors. `None` only for a consignment with no bundles.
    pub settling_witness_txid: Option<bitcoin::Txid>,
    /// The block each witness tx is mined in, one per [`Self::witness_txids`]
    /// entry and in its order. The SPV proof of the consignment was checked
    /// against the header named here; the chain checks confirm it is still in
    /// the enclave chain, deep enough, before the key is used.
    pub witness_blocks: Vec<WitnessBlock>,
    /// The locks every mint anchor of the consignment was confirmed against.
    /// A `fundsOut` must cite exactly these deposits in `settlementData`.
    pub mint_locks: Vec<VerifiedLock>,
}

/// Where validation placed one witness tx.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WitnessBlock {
    /// Display-order bytes, as in `witness_txids`.
    pub txid: [u8; 32],
    pub height: u32,
    /// Hash of the header the SPV proof holds against, as rgb-lib reports it
    /// for the witness, in internal byte order.
    pub hash: [u8; 32],
}

/// Flat summary of one RGB state transition, read by rgb-lib's inspection
/// (`rgb_lib::no_wallet::RgbTransitionInfo`). Local types keep it out of the public API.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransitionSummary {
    /// OpId (32-byte commitment hash), decoded from the inspection's hex id
    /// by `validation::bfa::decode_opid`. rgb-lib refuses to inspect a
    /// transition stored under an id that is not its own commitment.
    ///
    /// The `fundsOut` bind of `sourceBurnTxId` reads the OpId of the settling
    /// transition, so the burn that a release names is the burn that
    /// consensus validated.
    pub op_id: [u8; 32],
    /// The transition type rgb-lib read under the pinned BFA schema, which it
    /// refuses to inspect for a type that schema does not define.
    pub transition_type: TypeOfTransition,
    /// Asset units that this burn destroys, from its `burnedAsset`
    /// (`GS_BURNED_ASSET`) global. Consensus refuses zero. `None` for a
    /// non-burn, or a burn without the global.
    pub burned_asset_amount: Option<u64>,
    /// The burn's `burnReason` (`GS_BURN_REASON`) global: 32 bytes. A V0
    /// left-padded EVM address or a V1 destination record hash, see
    /// `networks::evm::burn_destination`. `None` for a non-burn, or a burn
    /// without the global.
    pub burn_reason: Option<[u8; 32]>,
}
