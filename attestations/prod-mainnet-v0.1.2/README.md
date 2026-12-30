# Burn signer attestations: prod-mainnet-v0.1.2

This directory has one attestation bundle per burn signer of the bridge on
Arbitrum One. Each bundle binds the EVM address of the signer to the measured
burn image of the release `prod-mainnet-v0.1.2`.

[Verify a burn signer](../../docs/verify-a-signer.md) says what a bundle
proves and what it does not prove. The replicas of one signer share one seed
and one address, and count as one signer.

## Signers

`signers.json` lists the signers. Each entry has these fields:

| Field | Value |
|---|---|
| `name` | The name of the signer. |
| `evm_address` | The burn signing address. |
| `evm_rpc_host`, `evm_rpc_ca_sha256` | The EVM RPC host, and the SHA-256 of its CA in DER form, without `0x`. |
| `bundles` | The bundle files of the signer in this directory. Several files are copies of one signer. |

The list is a statement of the publisher. Confirm each address with its
operator through another channel. The RPC host and the CA hash are launch
values, so the PCRs do not cover them. Decide whether you accept them.

## Get the expected values

Take the PCRs and the image settings from the release, not from a bundle:

```bash
BASE=https://github.com/UTEXO-Protocol/enclave-signer/releases/download/prod-mainnet-v0.1.2
curl -fLO "$BASE/PCR-burn.json"
curl -fLO "$BASE/prod-mainnet-v0.1.2-burn.tar.gz"
curl -fLO "$BASE/SHA256SUMS"
sha256sum --ignore-missing -c SHA256SUMS
tar xzf prod-mainnet-v0.1.2-burn.tar.gz burn/IMAGE-ENV.json
```

To check the PCRs without trust in the publisher,
[reproduce the release](../../docs/reproduce-a-release.md). Read
`burn/IMAGE-ENV.json`, and decide whether you accept each value: the script
below uses these values as the expected policy.

## Check all signers

Get `cast` and build `attest-verify` from the release tag
([what you need](../../docs/verify-a-signer.md#what-you-need)). Then run, in
the repository root:

```bash
ARB_RPC_URL=https://arb1.arbitrum.io/rpc \
ATTEST_VERIFY=parent/target/release/attest-verify \
python3 build/verify-attestations.py attestations/prod-mainnet-v0.1.2 \
  --pcr-file PCR-burn.json --image-env burn/IMAGE-ENV.json
```

Exit 0 means that every bundle passes and that the attested addresses equal
the enclave signers of the contract.
[Check all signers](../../docs/verify-a-signer.md#check-all-signers) describes
the checks, and the check of a proposed signer list before its approval.
