# Sign (EVM → RGB, mint PSBT) — mint signer

The mint signer path, in code order. Step-by-step text:
[mint flow](../mint-flow.md).

The request must have the EVM deposit hash, the PSBT rgb-lib committed and its
fascia. The mint signer reads no consignment and no RGB key of the PSBT
(rgb-lib strips them). It uses Taproot key-path signatures from the colored
BIP-86 account. A blinded mint pays no sat out; a witness mint pays exactly
`MINT_WITNESS_SAT` to its seal's output (M8).

Plain-BTC PSBTs do not use this path. They use the separate `SignBtc` request
(vanilla account, attested `allow_vanilla_psbt`, `BTC_MAX_TOTAL_SATS`, and no
sat on an output the enclave does not derive).

```mermaid
sequenceDiagram
    actor Orc as Orchestrator
    participant Listener as Go Listener
    participant Parent as utexo-bridge-parent<br/>(grpc_server.rs)
    participant Wire as enclave/server/wire.rs
    participant Srv as enclave/server/sign.rs<br/>handle_sign
    participant Evt as networks::evm::events
    participant Rpc as EVM RPC<br/>(TLS to pinned host, ends in enclave)
    participant Core as networks::rgb::psbt_commit<br/>(fascia)
    participant Anchor as networks::rgb::psbt_validation
    participant State as EnclaveState<br/>op_replay_guard
    participant Km as KeyManager::sign_psbt_scoped

    Orc->>Listener: FundsIn deposit observed on EVM
    Listener->>Parent: gRPC Sign(TRANSACTION, PSBT + fascia)
    Parent->>Wire: Sign{EvmSource, RgbDestination}
    Wire->>Srv: dispatch (endpoints must be set)

    Note over Srv: 0 - role check, key ready
    Srv->>Srv: RgbSource or EvmDestination ⇒ REFUSE (wrong signer role)
    Srv->>State: key ready, else KeyNotInitialized ⇒ REFUSE

    Note over Srv,State: 1 — replay precheck (read only, before network I/O)
    Srv->>State: check(keccak(chain_id, proxy, evm_tx_hash,<br/>funds_in_operation_id, RGB_ASSET_ID))
    State-->>Srv: unexpired entry still in cache ⇒ REFUSE<br/>(the parent answers a retry of the same request from its kept reply, so this is usually a different request, and an identical retry gets here only when the parent has no reply for it, mint-flow S7.6)

    Note over Srv,Rpc: 2 — this deposit (verify_funds_in_event)
    Srv->>Evt: tx_hash, funds_in_operation_id (32 bytes each), amount, commission
    Evt->>Rpc: eth_getTransactionReceipt<br/>eth_getBlockByNumber(EVM_FINALITY_TAG, false) / block at receipt height (evm_rpc_timeout_secs per call)
    Rpc-->>Evt: receipt / selected head / canonical block
    Evt->>Evt: receipt exists + status success
    Evt->>Evt: the ONE BridgeFundsIn from FUNDS_IN_CONTRACT with topic1 == funds_in_operation_id<br/>(none or two ⇒ REFUSE, other deposits ignored, no plain FundsIn fallback)
    Evt->>Evt: topic1 operationId == funds_in_operation_id<br/>gross == amount, tokenCommission == commission<br/>netAmount == gross − commission, u64 only
    Evt->>Evt: receipt height ≤ selected head, canonical blockHash matches,<br/>revalidate head snapshot,<br/>missing head or receipt above head ⇒ REFUSE
    Evt-->>Srv: this deposit backs the request's amount

    Note over Srv,Core: 3 - the committed mint (validate_destination_anchor)
    Srv->>Anchor: F1 parse, M0 inputs ≤ mint_max_inputs, outputs ≤ mint_max_outputs,<br/>F2 witness_utxo native SegWit, sighash ALL / DEFAULT
    Srv->>Core: F4 fascia decodes, one bundle of RGB_ASSET_ID<br/>F5/F6 rgb-lib inspect_fascia on the fascia bytes in a scratch file, in a validator child:<br/>its witness txid == the PSBT txid,<br/>F3 opret close method, whose proof holds only if the first OP_RETURN-or-P2TR output is the OP_RETURN,<br/>MPC tree of every fascia bundle under the entropy it carries == opret commitment,<br/>every disclosed transition under its own id, each input map == the inputs of its bundle's transitions,<br/>every transition of the pinned asset follows the BFA schema, which the enclave gives for that asset only:<br/>M2 a mint closes one OS_MINT, M3 assigns OS_ASSET only, M4 carries issuedSupply and beforeBlock (8 bytes each),<br/>exactly one transition that is no move of state, of the pinned asset<br/>M9 every other transition of the pinned asset a move of one seal per input to a funded Colored vout we derive,<br/>bundles of other contracts read past
    Srv->>Anchor: M1 TS_MINT, M4 issuedSupply > 0,<br/>M5 units == issuedSupply == amount − commission,<br/>M7 one leg, blinded or a witness seal of this tx
    Srv->>Anchor: F7 the right + at most MAX_MINT_FEE_INPUTS fee input,<br/>each a Colored key path of this enclave
    Srv->>Anchor: fee ≤ MAX_FEE_SATS, ≤ MAX_FEE_RATE_SAT_VB (unsigned size),<br/>≥ MIN_FEE_RATE_SAT_VB (estimated signed size)
    Srv->>Anchor: M8 blinded: no sat out<br/>witness: exactly MINT_WITNESS_SAT to the seal's output, nothing else
    Note over Srv,Rpc: 4 - M6 the deposit is this mint's (server::bfa::bind_mint_deposit)
    Srv->>Srv: TOKEN_CONTRACT, EVM_CHAIN_ID pinned (before any RPC)
    Srv->>Rpc: eth_chainId, receipt of evm_tx_hash,<br/>EVM_FINALITY_TAG head, canonical block
    Srv->>Srv: eth_chainId == EVM_CHAIN_ID, the FundsIn with lockId == LockId(mint OpId, PSBT txid) and amount == issuedSupply<br/>+ the BridgeFundsIn with operationId == derived id (other deposits ignored),<br/>destinationChainId == RGB_CHAIN_ID, destinationAddress empty, block < beforeBlock, height ≤ selected head,<br/>canonical blockHash matches, head snapshot revalidated,<br/>deposit == the mint's derived lock

    Note over Srv: 5 - route
    Srv->>Srv: amount ≥ minted units + commission
    Note right of Srv: recipient bound by the mint lockId (step 4, M6)

    Note over Srv,State: 6 — reserve replay key
    Srv->>State: reserve (rolled back on error)

    Note over Srv,Km: 7 — sign
    Srv->>Km: sign_psbt_scoped(psbt, Colored)
    Km->>Km: per input: P2TR, origin fp == ours,<br/>derived key == tap_internal_key,<br/>tweak(internal, merkle_root) == output key<br/>⇒ Schnorr key-path signature
    Km-->>Srv: signed PSBT, inputs_signed
    Srv->>Srv: inputs_signed == 0 ⇒ REFUSE
    Srv-->>Wire: SignedPsbtResponse + reservation
    Wire->>Parent: write response
    Wire->>State: commit replay key only after the write succeeds
    Note over Wire,Parent: A successful write does not prove receipt by the caller.
    Parent-->>Listener: signed PSBT (not finalized)
    Listener-->>Orc: finalize + broadcast
```

The mint signer checks no RGB history and reads no indexer: a bad history
makes the mint invalid for every receiver. The deposit names one lockId (M6),
so every signature for the deposit is for one transaction. The replay cache
is in memory and per enclave. It is not a durable deposit ledger.

See [mint-flow.md](../mint-flow.md#5-checks-in-order) for each rule.
