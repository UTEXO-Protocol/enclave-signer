# syntax=docker/dockerfile:1.7@sha256:a57df69d0ea827fb7266491f2813635de6f17269be881f696fbfdf2d83dda33e
# Mint signer enclave image: EVM -> RGB only (vsock + mint-signer).
# Every dependency of the enclave workspace is public: the build takes no secret.
# Example: docker build --build-arg RGB_ASSET_ID="$RGB_ASSET_ID" -f build/Dockerfile.enclave.mint .
# Use the same Debian release for the builder and runtime.
FROM rust:1.100.0-slim-trixie@sha256:6f14b2b4b278ec0d50aa1d69541c304ce0f95e0f6268487aa9924af1c2e9aebe AS builder

# Pin packages to a signed snapshot over HTTPS.
# Disable expiry checks so the fixed snapshot remains usable after Valid-Until.
RUN --mount=type=bind,source=build/apt-snapshot-install.sh,target=/usr/local/bin/apt-snapshot-install.sh \
    set -eux; \
    printf '%s\n' \
      'deb https://snapshot.debian.org/archive/debian/20261007T000000Z trixie main' \
      'deb https://snapshot.debian.org/archive/debian-security/20261007T000000Z trixie-security main' \
      > /etc/apt/sources.list; \
    rm -f /etc/apt/sources.list.d/*; \
    printf 'Acquire::Check-Valid-Until "false";\nAcquire::Retries "5";\n' > /etc/apt/apt.conf.d/99snapshot; \
    sh /usr/local/bin/apt-snapshot-install.sh \
    pkg-config libssl-dev git ca-certificates openssh-client make cmake \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /build
COPY . /build/

WORKDIR /build/enclave

# Deterministic compilation (PCR0 reproducibility), same as Dockerfile.enclave.burn:
#   CARGO_INCREMENTAL=0   no incremental artifacts
#   --remap-path-prefix   strip the absolute build path from embedded paths
#   -C debuginfo=0 / strip=symbols  drop debug info + symbol tables
ENV CARGO_INCREMENTAL=0 \
    RUSTFLAGS="--remap-path-prefix=/build=/src -C debuginfo=0 -C strip=symbols"
# `--no-default-features` keeps the feature list explicit (so this binary is
# RGB-only). The signer role implies `rgb-validation`, which includes the SPV
# header chain and in-enclave FundsIn verification (alloy + tokio). It needs the
# host vsock-proxy of the EVM RPC (`EVM_RPC_VSOCK_PORT`).
#
# `mint-signer` (implies `rgb-validation`: the mint/burn flow + BFA validation)
# builds the EVM -> RGB direction only: it signs the RGB mint PSBT after
# verifying the EVM lock, and signs create_utxo (`SignBtc`). It carries no
# `fundsOut` release rule at all - the burn signer is Dockerfile.enclave.burn.
# Two roles, two PCR0s, two seeds, two running enclaves.
#
# `kms-recipient` (implies `nsm-attestation` and `kms-persistence`) attests
# with the NSM device and has KMS seal the seed to the enclave's one-use key.
ARG ENCLAVE_FEATURES=vsock,kms-recipient,mint-signer
# `test-utils` compiles the preset launch, which skips SetEndpoints. It is
# test support only, so an image build refuses it.
RUN case ",$ENCLAVE_FEATURES," in *test-utils*) \
        echo "ENCLAVE_FEATURES must not include test-utils in an image build" >&2; exit 1;; \
    esac
RUN cargo build --release --locked --no-default-features --features "$ENCLAVE_FEATURES"


# --- Runtime ---
# Pin the measured rootfs by digest. Update both stages together.
FROM debian:trixie-slim@sha256:a29215f6a35e51e22adffa17f89e9d2ef06214e64a2bad10d765c46aea49f11f AS runtime

# Bootstrap HTTPS before the runtime installs its CA package.
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt

# Disable expiry checks for the fixed snapshot; keep signature checks enabled.
# Remove package-manager logs and caches in the installation layer.
RUN --mount=type=bind,source=build/apt-snapshot-install.sh,target=/usr/local/bin/apt-snapshot-install.sh \
    set -eux; \
    printf '%s\n' \
      'deb https://snapshot.debian.org/archive/debian/20261007T000000Z trixie main' \
      'deb https://snapshot.debian.org/archive/debian-security/20261007T000000Z trixie-security main' \
      > /etc/apt/sources.list; \
    rm -f /etc/apt/sources.list.d/*; \
    printf 'Acquire::Check-Valid-Until "false";\nAcquire::Retries "5";\n' > /etc/apt/apt.conf.d/99snapshot; \
    printf 'Acquire::https::CaInfo "/etc/ssl/certs/ca-certificates.crt";\n' > /etc/apt/apt.conf.d/98ca; \
    sh /usr/local/bin/apt-snapshot-install.sh \
    bash ca-certificates iproute2 libssl3t64 libstdc++6 \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/* /var/cache/apt/* \
        /var/cache/debconf /var/cache/ldconfig /var/log/* /tmp/*

WORKDIR /app
COPY --from=builder /build/target/release/utexo-bridge-enclave /app/utexo-bridge-enclave
COPY --chmod=0755 build/entrypoint.sh /app/entrypoint.sh

RUN chmod +x /app/utexo-bridge-enclave /app/entrypoint.sh
# Reject missing libraries or incompatible symbol versions before EIF conversion.
RUN /lib64/ld-linux-x86-64.so.2 --list /app/utexo-bridge-enclave > /dev/null

# The mint signer restores its KMS-protected seed instead of peer cloning.

# Bridge pins are baked into PCR0. Defaults use Bitcoin mainnet + Arbitrum One
# (chain_id 42161) and Production policy. A public-Signet image
# (BITCOIN_NETWORK=signet, BTC_RELAY_MODE=none) attests Development policy.
# TWO-CONTRACT deployment: the EVM funds-out EIP-712 verifyingContract is the
# MultisigProxy (EVM_PROXY_CONTRACT_ADDRESS), which DIFFERS from the bridge
# *entry* contract that emits FundsIn (FUNDS_IN_CONTRACT, set below).
# The BFA asset id is a build arg with no default: each BFA contract id is per
# deployment. An empty value fails the build (`test -n` below).
#   --build-arg RGB_ASSET_ID=rgb:<the issued BFA contract id>
# Note the pin is single-valued, so this EIF signs for the BFA asset only.
ARG EVM_CHAIN_ID=42161
ARG EVM_PROXY_CONTRACT_ADDRESS=0xC985c12bbCECe96A13A72A62FD75d8aB9381ef5A
ARG FUNDS_IN_CONTRACT=0x6711f1a319B37847fa0234181C34D883774c4951
ARG TOKEN_CONTRACT=0xFd086bC7CD5C481DCC9C85ebE478A1C0b69FCbb9
ARG BITCOIN_NETWORK=bitcoin
ARG BTC_RELAY_MODE=required
ARG RGB_ASSET_ID=""
RUN test -n "$RGB_ASSET_ID"
# The AWS accounts the seed KMS key may live in (comma-separated 12-digit ids).
# Without it the host could name a key in its own account at bootstrap.
#   --build-arg KMS_ALLOWED_ACCOUNT_IDS=<account id of the federation KMS key>
ARG KMS_ALLOWED_ACCOUNT_IDS=""
RUN test -n "$KMS_ALLOWED_ACCOUNT_IDS"
ENV KMS_ALLOWED_ACCOUNT_IDS=${KMS_ALLOWED_ACCOUNT_IDS} \
    EVM_CHAIN_ID=${EVM_CHAIN_ID} \
    EVM_PROXY_CONTRACT_ADDRESS=${EVM_PROXY_CONTRACT_ADDRESS} \
    RGB_ASSET_ID=${RGB_ASSET_ID} \
    BITCOIN_NETWORK=${BITCOIN_NETWORK}

# In-enclave EVM verification. The enclave reaches the EVM RPC only
# through the vsock forwarder (host runs
# `vsock-proxy <EVM_RPC_VSOCK_PORT=8002> <rpc host> <tls port>`).
# Receipts require EVM_FINALITY_TAG coverage and a matching canonical block hash.
# Production accepts safe or finalized and refuses latest at boot; missing tag
# support refuses signing. Every image takes finalized, like the federation
# listener: RGB receivers accept a mint only once its lock is finalized, so
# signing earlier gains no time, and a mint signed over a lock that is then
# reorged out loses its mint right.
# FUNDS_IN_CONTRACT is set EXPLICITLY because it differs from
# EVM_PROXY_CONTRACT_ADDRESS - unset, it falls back to the proxy address and
# points FundsIn verification at the wrong contract.
# The mint signer also signs plain-BTC create_utxo PSBTs (`SignBtc`), which fail
# closed unless BTC_MAX_TOTAL_SATS is pinned. The gas-tx path is not compiled in.
# The operator supplies the EVM endpoint at launch (SetEndpoints). It remains
# outside the image. Production policy commits the EVM host and CA;
# Development policy does not commit them.
# A Production policy attests SPV_MIN_CONFIRMATIONS (at least 1), but no mint check reads it:
# the mint signer signs from the PSBT alone and checks no Bitcoin witness depth.
# It only decides when the health check reports the SPV header chain
# synced, that many blocks past the checkpoint. Both role images set 3, the depth
# the burn signer checks every burn witness at.
# MINT_WITNESS_SAT: the exact sats a witness mint pays to the user's output
# (546 to 10000). It must equal the connector's MINT_WITNESS_SAT, or every
# witness mint is refused after its lock. Measured, not attested.
ENV BTC_RELAY_MODE=${BTC_RELAY_MODE} \
    EVM_FINALITY_TAG=finalized \
    SPV_MIN_CONFIRMATIONS=3 \
    FUNDS_IN_CONTRACT=${FUNDS_IN_CONTRACT} \
    TOKEN_CONTRACT=${TOKEN_CONTRACT} \
    BTC_MAX_TOTAL_SATS=1000000 \
    MINT_WITNESS_SAT=1500

# Production logging. This env is measured into PCR0 - do not flip it to `debug`
# for a production EIF.
ARG RUST_LOG=info
ENV RUST_LOG=${RUST_LOG}
ENTRYPOINT ["/app/entrypoint.sh"]
