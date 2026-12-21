# UTEXO Bridge Enclave-Signer — Component Structure

```mermaid
flowchart TB
    %% External actors
    V[External verifier<br/>attest-verify]
    Op[Operator / CLI user]
    L[Go Listener<br/>federated-signer-node]

    %% parent crate
    subgraph PARENT [parent crate — utexo-bridge-parent]
        PMain[main.rs<br/>tonic gRPC server,<br/>mTLS + client ACL - transport_security.rs]
        Grpc[grpc_server.rs<br/>ParentAdapterService - gRPC ↔ enclave wire<br/>TRANSACTION → Sign, EVM_GAS_TX → SignRawDigest,<br/>BTC_UTXO → SignBtc, RGB_RIGHTS_REFILL → SignRightsRefill]
        PClient[client.rs<br/>EnclaveClient<br/>TCP / vsock]
        PFr[framing.rs<br/>u32 LE len + protobuf]
        PALib[attest_verify.rs<br/>library half of CLI —<br/>rebuilds expected policy + bundle]
        PCli[bin/cli.rs<br/>utexo-bridge-parent-cli]
        AVCli[attest-verify CLI<br/>--pcr0/1/2, --expect-signer-role,<br/>--expect-vanilla-psbt,<br/>--expect-evm-source tls or disabled,<br/>--expect-evm-finality-tag safe or finalized,<br/>--expect-evm-rpc-host, --expect-evm-rpc-ca-sha256]
        PMisc[config.rs / error.rs / health.rs<br/>header_sync.rs - Electrum headers to SubmitHeaders<br/>seed_persistence.rs - KMS custody broker, mint only]
    end

    %% attestation-verify shared crate
    subgraph ATTV [attestation-verify crate — shared]
        AV[verify_attestation<br/>COSE_Sign1, alg pinned ES384, raw 96-byte sig,<br/>cert chain + CA constraints + PCR0/1/2]
        AVPol[policy.rs<br/>AttestedPolicy - canonical policy<br/>commitment encoding v1]
        AVMock[verify_mock_attestation<br/>feature 'mock']
        Root[Embedded AWS Nitro<br/>root CA PEM]
    end

    %% vendored schema
    subgraph EP [enclave-proto crate — vendored]
        EPr[enclave.proto + pre-generated enclave.rs<br/>no build.rs, provenance test]
    end

    %% enclave crate
    subgraph ENC [enclave crate — utexo-bridge-enclave]
        EMain["main.rs + bootstrap.rs<br/>with --rgb-validator: the validator child jobs of one request, no boot step.<br/>boot: a release bridge build panics<br/>unless the boot policy is valid Production<br/>or public-Signet Development,<br/>a release signer also unless a probe<br/>validator child confines itself,<br/>then listener loop: vsock,<br/>or TCP in a dev build"]
        EConn[conn.rs<br/>DeadlineStream: io_idle_timeout_secs, total_request_timeout_secs<br/>4 worker threads, queue of 16]
        ESrv[server/<br/>context.rs ServerContext + dispatch.rs router<br/>+ rate_limit.rs SubmitHeaders budget]
        EPol[policy.rs<br/>SecurityPolicy<br/>Production / Development,<br/>resolved once at SetEndpoints<br/>server/endpoints.rs]
        EState[state/<br/>enclave.rs Phase Initial / Initializing /<br/>Cloning / Active<br/>replay_guard.rs NonceReplayGuard<br/>+ op_replay_guard, mint_replay_ttl_secs<br/>hourly_limit.rs RR15: MAX_REFILLS_PER_HOUR,<br/>MAX_BTC_SIGNS_PER_HOUR]
        EFr[framing.rs<br/>len-prefixed proto, max_message_bytes]
        BCfg[config.rs - BridgeConfig env pins<br/>EVM_CHAIN_ID / EVM_PROXY_CONTRACT_ADDRESS / RGB_ASSET_ID<br/>GAS_TX_ALLOWED_TO<br/>GAS_TX_ALLOWED_SELECTORS<br/>FUNDS_IN_CONTRACT / TOKEN_CONTRACT / BTC_RELAY_MODE<br/>BTC_MAX_TOTAL_SATS<br/>MINT_WITNESS_SAT<br/>EVM_FINALITY_TAG / SPV_MIN_CONFIRMATIONS]
        EKms[kms/ + seed_persistence.rs<br/>KMS seed custody, mint only:<br/>TLS to KMS ends in the enclave]
        VFwd["vsock_forwarder.rs<br/>loopback -> vsock, per-port instances<br/>started at SetEndpoints<br/>connection limit, closes a stalled connection<br/>EVM RPC TLS port -> 8002,<br/>KMS 443 -> 8003 (mint only)"]
        KM[keys.rs — KeyManager<br/>BIP-39/32/44/86<br/>SecretBox seed + keys]

        subgraph NEVM [networks/evm/]
            NEV[validation.rs<br/>selectors fundsOut 0x340276aa + lzFundsOut,<br/>canonical ABI decode + re-encode,<br/>max_funds_out_call_data_bytes, pins, destinationChainId, deadline]
            NEC[crosscheck.rs<br/>witnesses-confirmed, BtcRelay proof<br/>anchored to consignment block,<br/>flow amount bind, burn recipient,<br/>sourceBurnTxId bind, settlementData ids]
            NEE[events.rs<br/>independent FundsIn verify,<br/>pinned-TLS RPC,<br/>TLS ends in the enclave]
            NER[reject_list.rs<br/>asset reject list read:<br/>length at finalized and latest,<br/>entries pages at latest]
            NEB[burn_destination.rs<br/>V1 burnReason record]
            NEL[lz_options.rs<br/>lzFundsOut extraOptions bound]
            NEG[gas_tx.rs<br/>gas-tx preimage allowlist:<br/>strict RLP + chain / to pins]
            NES[signing.rs<br/>EIP-712 MultisigProxy v1<br/>TeeFundsOut / TeeLzFundsOut digest]
        end
        subgraph NRGB [networks/rgb/]
            NRV["validation/<br/>witness.rs on-chain witness resolver,<br/>validator.rs the validator of one network,<br/>consensus.rs one rgb-lib validate_consignment_with_resolver,<br/>which also reports the inspection,<br/>reject_list.rs the resolver that gives rgb-lib<br/>the entries of the list it names,<br/>bfa.rs mint anchors bound to locks,<br/>consignment.rs reads the inspection,<br/>runner.rs runs consensus.rs (burn) or inspect_fascia (mint)<br/>in a validator child, answers its resolvers (burn),<br/>ends it before the deadline,<br/>session.rs the one child of a request,<br/>which decodes each PSBT, header batch<br/>and EVM RPC response first,<br/>ipc.rs the frames between them"]
            NRCH["child.rs - validator child<br/>this binary with --rgb-validator, one per request,<br/>fd 0 a socket pair, no key, only RUST_LOG of the environment:<br/>burn: consensus.rs on the scratch file,<br/>each resolver question to the enclave;<br/>mint: inspect_fascia on the scratch file"]
            NRSC[scratch.rs<br/>the file rgb-lib reads a consignment<br/>or a fascia from]
            NRF["flow.rs<br/>accepted transitions + amount rule"]
            NRP["psbt_validation.rs<br/>mint signer: mint and refill rules;<br/>pinned fee policy (max rate + max fee, both PSBT paths)<br/>psbt_commit.rs<br/>mint signer: the transition a PSBT commits,<br/>by rgb-lib inspect_fascia in a validator child"]
            NRB[btc_crosscheck.rs<br/>plain-BTC sats gate<br/>btc_ownership.rs custody rule<br/>+ total-sats cap]
            NRS[spv_crosscheck.rs<br/>depth ≥ SPV_MIN_CONFIRMATIONS<br/>+ staleness]
            NRSIG[signing/<br/>taproot.rs BIP-341 Schnorr<br/>key path only]
            subgraph SPVMOD [spv/]
                SCh[chain.rs — HeaderChain<br/>full retention, 1M cap,<br/>bounded reorg ≤ 100]
                SCp[checkpoint.rs<br/>compile-time anchors → PCR0]
                SVal[validation.rs<br/>linkage + PoW + nBits]
            end
        end
        subgraph ATTGRP [attestation + cloning]
            AF[attestation.rs<br/>NSM facade<br/>+ verify_peer_attestation]
            CL[cloning.rs<br/>X25519 + HKDF-SHA256<br/>+ ChaCha20Poly1305]
        end
    end

    %% External
    NSM[(AWS NSM device<br/>/dev/nsm)]
    EvmRpc{{EVM JSON-RPC}}
    VPe[(host vsock-proxy<br/>port 8002)]

    %% Wires
    L -->|"gRPC parent.ParentService<br/>Sign (data_type TRANSACTION /<br/>EVM_GAS_TX / BTC_UTXO / RGB_RIGHTS_REFILL; EVM / RGB payload) /<br/>PublicKey / Clone /<br/>GetLastSavedBlock /<br/>AttestedPublicKey / Health"| PMain
    Op --> PCli
    V --> AVCli
    PCli --> PClient
    AVCli --> PALib
    PALib -->|"verify_attestation()"| AV
    PALib -->|"expected policy commitment"| AVPol
    PALib -->|"feature mock"| AVMock

    PMain --> Grpc
    Grpc --> PFr
    Grpc -.->|"u32 LE len + EnclaveRequest<br/>TCP 127.0.0.1:5000 or vsock CID:5000"| EFr
    EPr -.-> EFr
    EPr -.-> PFr

    EMain --> EPol
    EMain --> EConn
    EConn --> ESrv
    ESrv --> EFr
    ESrv --> EState
    ESrv --> NEV
    ESrv --> NEC
    ESrv --> NEE
    ESrv --> NEG
    ESrv --> NRV
    ESrv --> NRP
    NRV --> NRSC
    NRV -->|"spawn, ipc frames"| NRCH
    NRCH -->|"reads the file"| NRSC
    NRP --> NRSC
    ESrv --> NRB
    ESrv --> NRS
    NRV --> NRF
    NRP --> NRF
    ESrv -->|"InitiateCloning / GetClone / SetClone /<br/>GetAttestedPublicKey"| AF
    ESrv --> CL
    ESrv -->|"SubmitHeaders / lookup"| SCh

    EState -->|"Phase::Active(km)"| KM
    KM --> NES
    KM --> NRSIG

    NEE -.->|"eth_getTransactionReceipt /<br/>eth_getBlockByNumber / eth_chainId - TLS to pinned host and CA"| VFwd
    NER -.->|"eth_chainId / eth_call, burn signer"| VFwd
    NRV -->|"reject-list resolver"| NER
    NEC --> NEB
    NEV --> NEL
    EKms -.->|"KMS 443, mint only"| VFwd
    VFwd -->|"vsock 8002"| VPe
    VPe -->|"TLS bytes (ends in enclave)"| EvmRpc

    NRS --> SCh
    SCh --> SVal
    SCh --> SCp

    AF -->|"Linux only — Request::Attestation /<br/>DescribePCR"| NSM
    AF -->|"peer verification (real)"| AV
    AF -->|"peer verification (mock)"| AVMock
    CL -.->|"ephemeral pubkey ↔ attestation user_data"| AF
    AV --> Root

    BCfg -->|"pinned chain / contract / asset cross-check"| NEV
    BCfg -->|"gas-tx to-pin"| NEG
    BCfg -->|"BTC total-sats cap"| NRB
    BCfg --> EPol
    EPol -.->|"user_data = sha256(pubkey_bundle ‖<br/>attested_policy)"| AF
```
