#!/usr/bin/env bash
# Build an enclave image and convert it to an EIF.
# IMAGE-ENV.json is the env of the measured image. The deploy launch check
# reads the expected policy pins from it.
# The caller uploads these files to S3.
#
# Usage: ./build/build-enclave.sh
# Environment:
#   OUT_DIR          output directory (default: build/)
#   IMAGE_TAG        image tag (default: utexo-bridge-enclave:latest)
#   DOCKERFILE       recipe name (required)
#   EIF_NAME         output name (default: utexo-bridge-enclave.eif)
#   NITRO_CLI_BLOBS  optional Nitro kernel/init directory
#   RGB_ASSET_ID     required when the recipe declares ARG RGB_ASSET_ID
#                    (mint, burn)
#   KMS_ALLOWED_ACCOUNT_IDS  mint only: AWS accounts of the seed KMS key; the
#                    recipe fails the build without it
#   SOURCE_DATE_EPOCH build timestamp. In a Git checkout it is the commit
#                    time, and another inherited value stops the build.
#
# Reproducible PCRs: PCR0/PCR1 depend on the nitro-cli version and its blobs
# (kernel/init), not just our code. Pin nitro-cli to the same version the target
# hosts run (stage is on 1.4.5) or the PCRs will not match.
#
# On the build side the EIF packs the runtime-stage rootfs, so the image build
# must be deterministic: both base images are digest-pinned in each enclave
# Dockerfile, and layer timestamps are normalised via SOURCE_DATE_EPOCH
# plus BuildKit's `rewrite-timestamp` exporter (needs `docker buildx` with a
# container/containerd builder). SOURCE_DATE_EPOCH is the commit time.
# EIF recipes pin OS packages to a signed Debian snapshot.
#
# NOTE: the donor cloning secret is NOT baked into the EIF. It is delivered at
# runtime via the InitializeKey message (CLI: `init --cloning-secret <secret>`),
# keeping it out of the image and the PCRs reproducible.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

OUT_DIR="${OUT_DIR:-$SCRIPT_DIR}"
IMAGE_TAG="${IMAGE_TAG:-utexo-bridge-enclave:latest}"
# Which enclave image to build. Required. Production is
# DOCKERFILE=Dockerfile.enclave.mint / Dockerfile.enclave.burn (the two BFA
# signer EIFs). EIF_NAME names the
# output .eif and its SHA256SUMS entry.
DOCKERFILE="${DOCKERFILE:?DOCKERFILE required (Dockerfile.enclave.mint or .burn)}"
BUILD_PROFILE="${BUILD_PROFILE:-default}"
case "$BUILD_PROFILE" in
    default) ;;
    stage-signet|stage-mainnet|prod-mainnet) source "$SCRIPT_DIR/profiles/$BUILD_PROFILE.sh" ;;
    *) echo "Error: unknown BUILD_PROFILE: $BUILD_PROFILE" >&2; exit 1 ;;
esac
EIF_NAME="${EIF_NAME:-utexo-bridge-enclave.eif}"
EIF_PATH="$OUT_DIR/$EIF_NAME"

echo "=== Building UTEXO Bridge Enclave ==="
echo "    project root : $PROJECT_ROOT"
echo "    output dir   : $OUT_DIR"
echo "    image tag    : $IMAGE_TAG"
echo "    dockerfile   : $DOCKERFILE"
echo "    eif name     : $EIF_NAME"

command -v docker   &>/dev/null || { echo "Error: docker not found"; exit 1; }
command -v nitro-cli &>/dev/null || { echo "Error: nitro-cli not found (install + pin to the host version)"; exit 1; }
command -v jq       &>/dev/null || { echo "Error: jq not found"; exit 1; }

mkdir -p "$OUT_DIR"

# Require an asset when the selected Dockerfile declares RGB_ASSET_ID.
# Reject a missing asset before the build starts.
BUILD_ARGS=()
declares_build_arg() {
    grep -qE "^[[:space:]]*ARG[[:space:]]+$1([=[:space:]]|$)" "$SCRIPT_DIR/$DOCKERFILE"
}
if declares_build_arg RGB_ASSET_ID; then
    if [ -z "${RGB_ASSET_ID:-}" ]; then
        echo "Error: $DOCKERFILE requires RGB_ASSET_ID (the issued BFA contract id, e.g. rgb:<...>)." >&2
        echo "       Set RGB_ASSET_ID=rgb:<contract-id> and re-run; the image build fails without it." >&2
        exit 1
    fi
    BUILD_ARGS+=(--build-arg "RGB_ASSET_ID=$RGB_ASSET_ID")
    echo "    rgb asset id : $RGB_ASSET_ID"
fi

# The mint recipe pins the AWS accounts of the seed KMS key. Refuse a missing
# or malformed list here, before the long build: the recipe's own check only
# tests that it is not empty.
if declares_build_arg KMS_ALLOWED_ACCOUNT_IDS; then
    if [ -z "${KMS_ALLOWED_ACCOUNT_IDS:-}" ]; then
        echo "Error: $DOCKERFILE requires KMS_ALLOWED_ACCOUNT_IDS (the AWS account id of the seed KMS key)." >&2
        echo "       Set KMS_ALLOWED_ACCOUNT_IDS=<12-digit id>[,<12-digit id>...] and re-run." >&2
        exit 1
    fi
    if ! [[ "$KMS_ALLOWED_ACCOUNT_IDS" =~ ^[0-9]{12}(,[0-9]{12})*$ ]]; then
        echo "Error: KMS_ALLOWED_ACCOUNT_IDS must be comma-separated 12-digit AWS account ids, got '$KMS_ALLOWED_ACCOUNT_IDS'." >&2
        exit 1
    fi
    BUILD_ARGS+=(--build-arg "KMS_ALLOWED_ACCOUNT_IDS=$KMS_ALLOWED_ACCOUNT_IDS")
    echo "    kms accounts : $KMS_ALLOWED_ACCOUNT_IDS"
fi

# Optional measured protocol configuration for the mint/burn recipes. Member
# endpoints are launch inputs in every profile. Unset protocol values retain
# each Dockerfile's production defaults.
if declares_build_arg ENCLAVE_FEATURES; then
    for arg in ENCLAVE_FEATURES BITCOIN_NETWORK BTC_RELAY_MODE EVM_CHAIN_ID \
        EVM_PROXY_CONTRACT_ADDRESS FUNDS_IN_CONTRACT TOKEN_CONTRACT \
        GAS_TX_ALLOWED_TO GAS_TX_ALLOWED_SELECTORS RUST_LOG; do
        if [ -n "${!arg:-}" ] && declares_build_arg "$arg"; then
            BUILD_ARGS+=(--build-arg "$arg=${!arg}")
            echo "    build override: $arg=${!arg}"
        fi
    done
fi

# --- 1. Build the docker image ---------------------------------------------
# Deterministic timestamps: SOURCE_DATE_EPOCH (commit time, stable per git_sha)
# + `rewrite-timestamp=true` make BuildKit normalise file mtimes in the exported
# layers, so two builds of the same commit yield the same rootfs -> same PCR0.
# In a Git checkout the commit time is the only accepted value. A value
# inherited from the caller's environment, such as the 1980 timestamp that a
# Nix shell exports, would change PCR0 and PCR2 without a change of source.
COMMIT_TIME="$(git -C "$PROJECT_ROOT" log -1 --format=%ct 2>/dev/null || true)"
if [ -n "$COMMIT_TIME" ]; then
    if [ -n "${SOURCE_DATE_EPOCH:-}" ] && [ "$SOURCE_DATE_EPOCH" != "$COMMIT_TIME" ]; then
        echo "Error: SOURCE_DATE_EPOCH=$SOURCE_DATE_EPOCH differs from the commit time $COMMIT_TIME." >&2
        echo "       The build uses the commit time. Unset SOURCE_DATE_EPOCH and re-run." >&2
        exit 1
    fi
    SOURCE_DATE_EPOCH="$COMMIT_TIME"
else
    SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-1700000000}"
fi
export SOURCE_DATE_EPOCH

echo "Building Docker image (buildx, SOURCE_DATE_EPOCH=$SOURCE_DATE_EPOCH)..."
# `${a[@]+...}`: bash 3.2 treats an empty array as unset under `set -u`.
DOCKER_BUILDKIT=1 docker buildx build \
    --build-arg SOURCE_DATE_EPOCH="$SOURCE_DATE_EPOCH" \
    ${BUILD_ARGS[@]+"${BUILD_ARGS[@]}"} \
    -f "$SCRIPT_DIR/$DOCKERFILE" \
    -t "$IMAGE_TAG" \
    --output "type=docker,rewrite-timestamp=true" \
    "$PROJECT_ROOT"

# --- 2. Convert to EIF ------------------------------------------------------
# nitro-cli picks up an alternate blobs dir from the NITRO_CLI_BLOBS env var
# (no dedicated flag); export it if the caller provided one.
echo "Building EIF..."
[ -n "${NITRO_CLI_BLOBS:-}" ] && export NITRO_CLI_BLOBS
nitro-cli build-enclave \
    --docker-uri "$IMAGE_TAG" \
    --output-file "$EIF_PATH"

# --- 3. Emit measurements + checksums --------------------------------------
echo "Extracting PCRs..."
nitro-cli describe-eif --eif-path "$EIF_PATH" \
    | jq '.Measurements' > "$OUT_DIR/PCR.json"
docker image inspect --format '{{json .Config.Env}}' "$IMAGE_TAG" > "$OUT_DIR/IMAGE-ENV.json"

echo "Writing SHA256SUMS..."
( cd "$OUT_DIR" && sha256sum "$(basename "$EIF_PATH")" > SHA256SUMS )

echo ""
echo "=== Build Complete ==="
echo "EIF       : $EIF_PATH"
echo "PCR.json  : $OUT_DIR/PCR.json"
echo "IMAGE-ENV : $OUT_DIR/IMAGE-ENV.json"
echo "SHA256SUMS: $OUT_DIR/SHA256SUMS"
echo ""
echo "PCRs:"
cat "$OUT_DIR/PCR.json"
echo ""
