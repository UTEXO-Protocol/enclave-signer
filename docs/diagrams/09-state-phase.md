# Enclave key-state machine (`state/enclave.rs :: Phase`)

```mermaid
stateDiagram-v2
    [*] --> Initial : enclave boot (no key material)

    Initial : signing DISABLED
    Initial : get_keys() returns KeyNotInitialized

    Initializing : kms-persistence only (mint signer)
    Initializing : KMS seed recovery in progress, signing DISABLED

    Cloning : holds CloningSession (ephemeral X25519 + cluster pubkey + pending donor secret in SecretBox)
    Cloning : signing DISABLED

    Active : holds Box of KeyManager (seed in SecretBox)
    Active : signing permitted subject to validation and policy
    Active : get_keys() available; signing remains feature and policy gated

    Initial --> Active : initialize_from_entropy() - first enclave, OS entropy (no kms-persistence)
    Initial --> Active : initialize_from_seed/mnemonic() - feature allow-seed-import, dev only
    Initial --> Initializing : initialize_from_persistence_until() (InitializeKey, kms-persistence)
    Initializing --> Active : seed loaded from KMS persistence
    Initializing --> Initial : recovery failed or expired
    Initial --> Cloning : enter_cloning() (InitiateCloning - requester, no kms-persistence)
    Cloning --> Cloning : enter_cloning() replaces an expired session

    Cloning --> Active : complete_cloning() (SetClone - decrypt, assert evm_address == cluster_public_key, verify clone commitment, atomically install keys + session donor secret)

    Active --> Active : Sign / SignBtc / SignRightsRefill / SignRawDigest / GetAttestedPublicKey (no state change)
    Initial --> Initial : SubmitHeaders / GetLastSavedBlock (no keys needed, any phase)
    Initial --> Initial : GetAttestedPublicKey after SetEndpoints - attests the policy only
    Active --> Active : GetClone (donor - exports sealed seed, stays Active)

    note right of Active
        Active is terminal. There is no transition out of Active:
        no re-init, no re-clone, no key rotation in-place.
        Re-initialization from Active returns AlreadyInitialized.
        An upgrade starts a new enclave process.
        Mint signers can recover the existing KMS seed if the
        KMS policy permits the new image and the encryption
        context of its launch. Peer cloning needs matching PCRs.
    end note
```
