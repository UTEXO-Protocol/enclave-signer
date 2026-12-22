# Building

How to build the binaries and the enclave image (EIF), and what makes the
image measurements reproducible. Launching an image is in
[operations.md](operations.md).

## Requirements

- **Rust.** The exact version in `rust-toolchain.toml`. The patch version
  matters: another compiler gives another PCR0.
- **Access to the private repository, for the parent only.**
  - The enclave workspace needs no credential. rgb-lib and the RGB protocol
    crates come from crates.io, at the versions in `Cargo.lock`.
  - The parent needs `federated-signer-proto`, through the
    `github-federated-signer` SSH alias (deploy key `federated_key`).
  - CI wires it in `.github/workflows/ci.yml` (secret
    `FEDERATED_SIGNER_PROTO_DEPLOY_KEY`). `build/with-private-deps.sh` runs
    cargo with that access and keeps the credential out of the build layers.
- **Docker with Buildx, `nitro-cli` and `jq`** for an EIF. Any x86_64 Linux
  host with Docker can build an EIF and read its PCRs. Nitro hardware is
  needed only to run it.

## Workspaces

The root workspace has the enclave, the vendored enclave protocol and the
attestation verifier. `parent/` is a separate workspace with its own
`Cargo.lock`. Cargo fetches every git source of a workspace before it knows
which crates a build compiles. Keeping the parent out of the root workspace
keeps its private proto dependency out of the enclave's dependency graph.
Build the parent with `--manifest-path parent/Cargo.toml`, never with `-p`.

```bash
cargo build                                   # enclave workspace
cargo build --manifest-path parent/Cargo.toml # parent workspace
```

The parent and its CLI reach a Nitro enclave over vsock only when they are
built with the parent feature `vsock` (Linux):
`cargo build --release --locked --manifest-path parent/Cargo.toml --features vsock`.

The enclave's wire schema is vendored in `enclave-proto/`, with its generated
Rust committed, so that no code generator enters the measured build. Both
workspaces pin the same upstream commit, and a test fails when they differ.
[`enclave-proto/README.md`](../enclave-proto/README.md) has the sync
procedure. A sync changes PCR0.

## Features

The default feature set is empty. A production image has one signer role and
NSM attestation:

```bash
# Mint signer (EVM -> RGB)
cargo build --release -p utexo-bridge-enclave --no-default-features --features vsock,kms-recipient,mint-signer

# Burn signer (RGB -> EVM)
cargo build --release -p utexo-bridge-enclave --no-default-features --features vsock,nsm-attestation,burn-signer

# Local TCP dev build (debug profile, seed import and mock attestation)
cargo build -p utexo-bridge-enclave --no-default-features --features allow-seed-import,mock-attestation,mint-signer
```

| Feature | Implies | Description |
|---------|---------|-------------|
| `mint-signer` | `rgb-validation`, `kms-persistence` | Signer role: EVM -> RGB only (mint PSBT, `SignBtc`, `SignRightsRefill`). |
| `burn-signer` | `rgb-validation` | Signer role: RGB -> EVM only (`fundsOut`, gas transaction). |
| `rgb-validation` | The RGB crates and the EVM client | Consignment validation, the BFA checks, the Bitcoin header chain with the witness inclusion proofs, and the EVM RPC client. Without it the enclave refuses every bridge request. |
| `kms-persistence` | The AWS SDK for KMS | KMS seed generation and recovery with an encrypted copy in S3. Requires `mint-signer`, and `kms-recipient` or `mock-attestation`. |
| `kms-recipient` | `kms-persistence`, `nsm-attestation`, the CMS and RSA crates | KMS seals the seed to a one-use RSA key in the NSM attestation document. The production mint signer has it. |
| `nsm-attestation` | The NSM crate | Attestation documents and the enclave's own PCRs from the NSM device (Linux). Every production image has it. Without it and without `mock-attestation`, the enclave cannot attest. |
| `vsock` | The `vsock` crate | The vsock listener and forwarders (Linux). |
| `allow-seed-import` | - | Mnemonic and raw-seed import. Dev only. |
| `mock-attestation` | - | Raw-CBOR attestation with zero PCRs. Dev only. Excludes `nsm-attestation`. |
| `allow-debug-pcrs` | - | Removes the all-zero PCR rejection from the attestation verifier. Dev only. |
| `test-utils` | - | Test support: `ServerContext::new` with a preset launch, access to the launch slot, the `Default` values of `BridgeConfig` and `EnclaveState`, an `AssetPin` from a contract id, and `EnclaveState::with_seed_source` and `initialize_from_persistence`. The dev-dependencies of the enclave and the parent turn it on. An image build does not compile it. The Dockerfiles refuse an `ENCLAVE_FEATURES` that includes it. |

Compile-time guards in `enclave/src/lib.rs`, each checked in CI:

- `rgb-validation` needs exactly one of `mint-signer` and `burn-signer`.
- `kms-persistence` needs `mint-signer`.
- `kms-persistence` needs `kms-recipient` or `mock-attestation`.
- `nsm-attestation` and `mock-attestation` exclude each other.
- `nsm-attestation` needs a Linux target.
- A `vsock` build needs `nsm-attestation` or `mock-attestation`.
- The three dev features do not compile in a release profile.

Do not combine mutually exclusive features with `--all-features`.

The release profile builds for size with LTO, one codegen unit,
`panic = "abort"` and a stripped binary.

## Enclave image (EIF)

```bash
RGB_ASSET_ID="rgb:<approved-bfa-contract-id>" KMS_ALLOWED_ACCOUNT_IDS="<12-digit AWS account id>" \
  DOCKERFILE=Dockerfile.enclave.mint ./build/build-enclave.sh   # mint signer
RGB_ASSET_ID="rgb:<approved-bfa-contract-id>" DOCKERFILE=Dockerfile.enclave.burn ./build/build-enclave.sh   # burn signer
```

The script builds the Docker image, converts it with
`nitro-cli build-enclave`, and writes the EIF, `PCR.json`, `SHA256SUMS` and
`IMAGE-ENV.json` to `build/`. Each recipe checks the binary with the dynamic
loader of its runtime image before the conversion, so a missing library
fails the build, not the launch.

**Inputs.**

- `RGB_ASSET_ID`: the id of the approved BFA contract. There is no default.
  The helper refuses an empty value; it does not validate the id.
- `KMS_ALLOWED_ACCOUNT_IDS` (mint only): the 12-digit AWS account ids of the
  seed KMS key, comma-separated. The helper refuses a missing or malformed
  list.
- Optional measured overrides. When `ENCLAVE_FEATURES`, `BITCOIN_NETWORK`,
  `BTC_RELAY_MODE`, a bridge pin, a `GAS_TX_*` setting or `RUST_LOG` is set
  in the environment, the helper passes it to the recipe, and PCR0 changes.
  Unset them to get the values of the recipe.

**What the image holds.** The recipes set the bridge pins and the acceptance
rules as `ENV` ([configuration.md](configuration.md#image-settings)), so PCR0
measures them. The image holds no cloning secret, no endpoint and no KMS key
ARN: a rebuild reproduces PCR0 without knowing them.

**The asset and its schema.** The BFA schema id is
`rgb:sch:8bXZ1WTxWbsiG6iaHXJppEOlTPV46BWbtyc4mHCOBIk#british-organic-hippie`. The
enclave validates under those rules only. A contract id is the genesis
commitment, so the `RGB_ASSET_ID` pin fixes the schema of the asset: an id of
a contract on another schema does not validate. Use the id of a BFA contract
issued on this schema, for the mint image and the burn image.

**Named profiles.** `BUILD_PROFILE=stage-signet` builds both roles for public
Signet, with relay checks off. `BUILD_PROFILE=stage-mainnet` builds both roles
for Bitcoin mainnet, with required relay checks and the Stage mainnet
contracts. `BUILD_PROFILE=prod-mainnet` requires explicit production pins; see
[production EIFs](production-eif.md). Each profile
uses dedicated release inputs and its own S3 subdirectory; see
[build/profiles/README.md](../build/profiles/README.md).

**CI.** `.github/workflows/build-eif.yml` builds the `rgb-mint` and
`rgb-burn` variants and uploads their EIFs, PCRs, checksums, image environment,
metadata, builder evidence and host binaries. The default profile uses
`s3://<bucket>/eif/<git_sha>/rgb-<role>/`; named profiles add `<profile>/`
between the SHA and role directory. Each profile selects its documented inputs
and records the measured asset in `metadata.json`.

`release-eif.yml` selects the deployment environment, then
runs `deploy/deploy-host.sh` for one role and CID (16, 18, 20 or 24).
For either role, set `deployment_config` to the absolute path of a root-owned
JSON file on each target host. Set its `signer_role` and `enclave_cid` to the
deployment target and its `settings.EVM_RPC_TLS_CA_DER_FILE` to the RPC CA file.
Launch configuration, KMS prerequisites and readiness checks are described in
[operations](operations.md) and [Mint release](mint-release.md). Production
build and publication settings are in [production EIFs](production-eif.md).
The `cd-*.yml` workflows publish parent and development enclave container images;
they do not replace the EIF release/deployment workflows.

## Reproducibility

The recipes and builder profile pin the inputs below to support reproducing
PCR0, PCR1 and PCR2 from the same commit and measured inputs. Confirm matching
measurements with independent builds before approving them. Every source of the
enclave workspace is public, so a rebuild needs no credential.

- the Rust toolchain, and the dependencies through `--locked`;
- both base images and the Dockerfile frontend, by digest, in both EIF
  recipes;
- the OS packages, from a signed Debian snapshot named in each recipe. APT
  checks the repository signatures; its expiry check is off, because a fixed
  snapshot stays in use after its metadata expires;
- the build timestamps, through `SOURCE_DATE_EPOCH`: the commit time. In a Git
  checkout, `build/build-enclave.sh` stops when it inherits another value;
- the build paths, through path-prefix remapping, with `CARGO_INCREMENTAL=0`;
- the generated proto code, which is committed;
- Docker, Buildx, BuildKit and the host tool installers, in
  [`build/toolchain.json`](../build/toolchain.json);
- `nitro-cli` and its kernel and init blobs, by source commit in that profile. PCR0 and
  PCR1 depend on them, so a local rebuild must use the same version and
  blobs.

**CI check.** For a pull request that changes more than documentation,
[`reproducible-eif.yml`](../.github/workflows/reproducible-eif.yml) builds the
mint and burn EIFs twice, a `standard` build and a `varied` build, each on a
fresh GitHub-hosted Ubuntu 22.04 runner with the tools in
`build/toolchain.json`. `reproducible-eif.yml` fails when PCR0, PCR1 or PCR2 of
the `standard` and `varied` builds differ. The `varied` build checks the source
out at another path with group-writable files. On a mismatch,
`build/eif-reproducibility.py` lists the image layers and files that differ.
The `standard` and `varied` builds run on one runner type with a test asset id
and a test KMS account, so a pass of `reproducible-eif.yml` does not replace an
independent build.

Limits:

- The builder host's APT support packages are recorded, not frozen. The
  upstream Nitro helper image also installs live packages and additional Rust
  tools. Pinning its base image does not freeze all those downloads. The
  resulting CLI and kernel/init blob hashes are recorded for comparison.
- The parent image and the dev images use live APT repositories. They are
  not measured.

To reproduce a published EIF, follow [reproduce a release](reproduce-a-release.md).
`build/reproduce-release.py` takes the measured inputs from the values recorded
with the release (`toolchain.json`, `builder-info.json`, `metadata.json`,
`IMAGE-ENV.json`), not from the current repository variables.
A change of a base image, the toolchain or a measured input changes the
measurements: build new EIFs and approve their PCRs before you update an
attestation allowlist or a KMS policy.

Record with each release: the source commit, the role and profile, the asset
and the other measured inputs, the tool versions, the checksums and the PCRs.
An upload to S3 is not a public release, and it is not proof of a
deployment.

To publish a Stage Signet or Stage mainnet build and its measurements for cosigners, use
[Publish EIF Release](github-releases.md). It promotes existing build artifacts
without rebuilding or deploying them.

## Builder profile

[`build/toolchain.json`](../build/toolchain.json) is the versioned builder input
for this source revision. It uses the same flat schema as the TEE deployment
guide's `00-builder/toolchain.example.json`:

- `docker_version`, `buildx_version`, `rustup_version`, `awscli_version` are
  exact three-part versions; the corresponding `*_sha256` fields verify the
  downloaded Linux x86_64 archive/binary before installation.
- `rust_version` must equal `rust-toolchain.toml`. It selects the host compiler
  for Parent/CLI; the EIF recipes also pin their own compiler image.
- `nitro_version` is the expected CLI version; `nitro_commit` selects its exact
  source and kernel/init blobs. `nitro_build_image` pins the base of its upstream
  helper Dockerfile.
- `buildkit_image` pins the BuildKit image by SHA-256 digest for the selected
  `docker-container` builder that exports the EIF's Docker image.

There are no defaults or repository-variable overrides. Missing fields,
floating versions/tags, invalid hashes, a Rust mismatch or observed tools that
differ from the profile fail the build. Tool versions change only when the
build environment changes; an ordinary signer-code or asset change can keep
this file unchanged. Review profile updates in the same change as their use.

Build EIF uses a disposable **Ubuntu 22.04 x86_64** GitHub-hosted runner.
`build/prepare-ci-builder.py` installs the profile, uses fresh Docker state,
builds Nitro from the pinned commit and selects the digest-pinned BuildKit.
It replaces the runner's Docker service and refuses other host types. Do not
run this CI installer on a signer, a shared host or a local workstation.
For an independent EC2 build, use the TEE guide's builder setup with the
`toolchain.json` downloaded from the specific release.

Before the EIF build, `build/toolchain.py record` checks the actual Docker
client/server, Buildx, Rust, rustup, AWS CLI and Nitro versions, plus the selected
BuildKit container image. It writes these public files alongside each EIF:

- `toolchain.json`: an exact copy of the committed profile.
- `builder-info.json`: observed versions, BuildKit image and Nitro CLI/blob hashes.
- `host-packages.txt`: installed host packages for diagnosis.
- `TOOLCHAIN-SHA256SUMS`: hashes of those three files.

`metadata.json` binds the profile with `toolchain_sha256`. Both Actions and S3
receive these files. No credentials or runtime endpoint configuration belong
in this profile or its evidence. Check the schema locally without installing:

```sh
python3 build/toolchain.py check build/toolchain.json
```

A profile and a successful CI run do not prove independent reproducibility.
Compare PCR0/PCR1/PCR2 from two fresh builders with the release before claiming
that result ([reproduce a release](reproduce-a-release.md)). Profiles cannot
be retroactively assigned to older builds whose actual tools were not recorded;
build and publish a new source revision.

## Parent image

```bash
docker build --secret id=federated_key,src=<absolute-path> \
  -f build/Dockerfile.parent -t utexo-bridge-parent .
```

`make build_parent*` passes `DOCKER_AUTH_ARGS` to `docker build`: set it to
the `--secret` argument above. `make build_enclave*` takes no secret. The
`insecure-dev` parent feature (plaintext gRPC with no client check) is for
dev images only (`make build_parent_dev`); a release build with it does not
compile. The `test-utils` parent feature compiles
`ParentAdapterService::with_enclave_deadline_secs` for the tests of the
parent: its dev-dependencies turn it on, and `build/Dockerfile.parent`
refuses a `CARGO_ARGS` that includes it or `--all-features`.
