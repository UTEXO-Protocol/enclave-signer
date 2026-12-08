#!/usr/bin/env bash
# Deploy the matching EIF, Parent, and CLI from S3 for one git_sha and one
# signer role (SIGNER_ROLE=mint or burn).
# Verify checksums and PCRs before starting the services.
# Start one enclave on CID 16 and Parent port 50051 by default.
# Set ENCLAVE_CID=18, 20 or 24 to deploy one of the other supported CIDs.
#
# Chain endpoints, set on each enclave at start:
#   EVM_RPC_TLS_CA_DER_FILE=<CA in DER>
#   EVM_RPC_PATH_FILE=<optional restricted file with a private RPC path, for example /v2/<key>>
# The EVM RPC host and port come from host-prep-evmrpc.sh.
# The release keeps a copy of each file. The private RPC path can hold a provider
# API key, so its copy has owner root, group utexo and mode 0640. A deploy without
# EVM_RPC_PATH_FILE keeps the path of the current release. To use the path /,
# pass a file that holds /.
# Each parent reads Bitcoin headers from HEADER_ELECTRUM_URL, passed through as
# set: ssl://<host>:<port> (WebPKI roots) or tcp:// to a loopback IP. An invalid
# header source leaves header sync unconfigured. The parent still starts.
# KMS values, set on each enclave at start. A mint enclave requires the first three:
#   KMS_KEY_ARN=<key ARN>  KMS_REGION=<region>  KMS_SEED_ID=<seed id>
#   KMS_EXPECTED_EVM_ADDRESS=<approved 0x address for recovery>
#   KMS_S3_BUCKET=<seed bucket in KMS_REGION> KMS_S3_KEY=<exact object key>
#   MINT_MODE=recovery (default) or explicit bootstrap for an absent object.
# DEPLOY_CONFIG_FILE optionally loads approved per-CID JSON (see docs/mint-release.md).
# Mint requires the matching KMS proxy provisioned before deployment.
# LayerZero routes, set on each burn enclave at start (docs/configuration.md):
#   LZ_ROUTES=<CHAIN_ID:EID,CHAIN_ID:EID,...>
# Without it the enclave refuses every LayerZero release.
# ENCLAVE_LIMITS_FILE names the runtime limits file that each launch sends
# (docs/runtime-limits.md). The script writes it into enclave-<CID>.env. It stops
# before it changes anything when that file exists and utexo cannot read it.
# GRPC_REQUEST_TIMEOUT_SECS sets the parent request timeout (default 120).
# Keep it above the enclave deadline plus its 10-second parent wait margin.
# GRPC_MAX_CONCURRENT_SIGN sets the parent's admission limit for Sign (default 8).
#
# After set-endpoints, verify each enclave's attested launch policy.
# ENCLAVE_DEBUG_MODE=1 skips this check, because the PCRs are zero.
#
# Initialize or clone keys after deployment.
# Put --addr vsock://<CID>:5000 before the CLI subcommand, and run the CLI
# through utexo-run: only utexo.slice can open a vsock socket.
# Donor: utexo-run <cli> --addr vsock://16:5000 init --cloning-secret-file <path>
# Requester: utexo-run <cli> --addr vsock://16:5000 clone ...
# Restart clears enclave keys; systemd restores only the processes.
#
# The services run as the utexo user in utexo.slice, and they start only while
# the vsock guard runs. Prepare the host with deploy/host-prep-vsock.sh before the
# first deploy (docs/operations.md, Vsock access).
#
# Keep the embedded service files in sync with deploy/systemd/.
set -euo pipefail

# Optional operator-provisioned per-CID JSON. Never source a configuration file
# as root: parse a fixed allowlist, reject shell syntax, and bind it to the target.
DEPLOY_CONFIG_FILE="${DEPLOY_CONFIG_FILE:-}"
if [ -n "$DEPLOY_CONFIG_FILE" ]; then
  CONFIG_VALUES=$(python3 - "$DEPLOY_CONFIG_FILE" "${SIGNER_ROLE:-}" "${ENCLAVE_CID:-16}" <<'PYCONFIG'
import json, os, re, stat, sys
path, role, cid = sys.argv[1:]
allowed = {
    'KMS_KEY_ARN', 'KMS_REGION', 'KMS_SEED_ID', 'KMS_EXPECTED_EVM_ADDRESS',
    'KMS_S3_BUCKET', 'KMS_S3_KEY', 'HEADER_ELECTRUM_URL',
    'EVM_RPC_TLS_CA_DER_FILE', 'EVM_RPC_PATH_FILE', 'ENCLAVE_LIMITS_FILE',
    'ENCLAVE_CPU_COUNT', 'ENCLAVE_MEMORY', 'GRPC_REQUEST_TIMEOUT_SECS',
    'GRPC_MAX_CONCURRENT_SIGN', 'LZ_ROUTES',
}
try:
    if not os.path.isabs(path):
        raise ValueError('path must be absolute')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd) as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o022:
            raise ValueError('file must be regular, root-owned, not group/world writable')
        def unique(pairs):
            result = {}
            for k, v in pairs:
                if k in result:
                    raise ValueError('duplicate key')
                result[k] = v
            return result
        data = json.load(f, object_pairs_hook=unique)
    if set(data) != {'signer_role', 'enclave_cid', 'settings'}:
        raise ValueError('expected signer_role, enclave_cid and settings')
    if data['signer_role'] != role or str(data['enclave_cid']) != cid:
        raise ValueError('role/CID does not match deployment target')
    settings = data['settings']
    if not isinstance(settings, dict) or set(settings) - allowed:
        raise ValueError('unknown setting')
    for key, value in settings.items():
        if not isinstance(value, str) or not re.fullmatch(r'[A-Za-z0-9_./:@%+=,~\[\]-]*', value):
            raise ValueError('settings must be plain single-line strings without shell syntax')
    for key, value in settings.items():
        print(key + '\t' + value)
except (OSError, ValueError, TypeError) as e:
    sys.exit('invalid DEPLOY_CONFIG_FILE: ' + str(e))
PYCONFIG
  ) || exit 1
  # A selected file is the complete custody configuration; never fill gaps
  # with a stale KMS environment inherited by the caller.
  unset KMS_KEY_ARN KMS_REGION KMS_SEED_ID KMS_EXPECTED_EVM_ADDRESS KMS_S3_BUCKET KMS_S3_KEY
  while IFS=$'\t' read -r name value; do
    [ -z "$name" ] || printf -v "$name" '%s' "$value"
  done <<< "$CONFIG_VALUES"
  unset CONFIG_VALUES
fi

GIT_SHA="${GIT_SHA:?GIT_SHA required (40-hex commit)}"
[[ "$GIT_SHA" =~ ^[0-9a-f]{40}$ ]] || { echo "GIT_SHA must be a 40-hex commit" >&2; exit 1; }
BUCKET="${BUCKET:?BUCKET required (S3 artifact bucket)}"
REGION="${AWS_REGION:?AWS_REGION required (e.g. eu-central-1)}"
CLUSTER_DIR="${CLUSTER_DIR:?CLUSTER_DIR required (root of the working directories, writable by utexo)}"
[[ "$CLUSTER_DIR" =~ ^/[a-zA-Z0-9_./-]+$ ]] || { echo "CLUSTER_DIR must be an absolute path of letters, digits, '_', '.', '/' and '-'" >&2; exit 1; }
# The services run with ProtectHome=yes, so they cannot read a file there. The
# check reads only the name: root does not follow links in the cluster tree.
case "$(python3 -c 'import os, sys; print(os.path.normpath(sys.argv[1]))' "$CLUSTER_DIR")/" in
  /home/*|/root/*|/run/user/*) echo "CLUSTER_DIR must not be under /home, /root or /run/user: the services cannot read it there" >&2; exit 1 ;;
esac
SIGNER_ROLE="${SIGNER_ROLE:?SIGNER_ROLE required (mint or burn)}"
case "$SIGNER_ROLE" in mint|burn) ;; *) echo "SIGNER_ROLE must be mint or burn" >&2; exit 1 ;; esac
# build-eif publishes one S3 subpath per signer role.
SRC="s3://$BUCKET/eif/$GIT_SHA/rgb-$SIGNER_ROLE"
ENCLAVE_CPU_COUNT="${ENCLAVE_CPU_COUNT-2}"
ENCLAVE_MEMORY="${ENCLAVE_MEMORY:-4096}"
GRPC_REQUEST_TIMEOUT_SECS="${GRPC_REQUEST_TIMEOUT_SECS-120}"
GRPC_MAX_CONCURRENT_SIGN="${GRPC_MAX_CONCURRENT_SIGN-8}"
for name in ENCLAVE_CPU_COUNT GRPC_REQUEST_TIMEOUT_SECS GRPC_MAX_CONCURRENT_SIGN; do
  case "${!name}" in
    ''|0*|*[!0-9]*|????????*) echo "$name must be a positive whole number with at most 7 digits and no leading zero" >&2; exit 1 ;;
  esac
done
# A release enclave refuses to start below 3072 MiB of usable memory
# (enclave/src/memory.rs). The kernel keeps part of the launch value for
# itself, so the launch value must be at least 4096 MiB. Refuse here, where
# the message is read, instead of on the enclave console.
case "$ENCLAVE_MEMORY" in
  ''|0?*|*[!0-9]*|????????*) echo "ENCLAVE_MEMORY must be a whole number of MiB with at most 7 digits and no leading zero, got '$ENCLAVE_MEMORY'" >&2; exit 1 ;;
esac
if [ "$ENCLAVE_MEMORY" -lt 4096 ]; then
  echo "ENCLAVE_MEMORY=$ENCLAVE_MEMORY MiB is below the 4096 MiB minimum (enclave/src/memory.rs)" >&2
  exit 1
fi
# nitro-cli gives an enclave whole hugepages, 1 GiB pages first. A value that
# is not a whole number of GiB can take a further 1 GiB page.
if [ $((ENCLAVE_MEMORY % 1024)) -ne 0 ]; then
  echo "ENCLAVE_MEMORY=$ENCLAVE_MEMORY MiB is not a whole number of GiB (enclave/src/memory.rs)" >&2
  exit 1
fi
# DEBUG-MODE: when set to 1, enclaves run with --debug-mode so
# `nitro-cli console` can attach. This ZEROES runtime PCR0/1/2, so the step-6
# runtime-PCR check is skipped (the static describe-eif measurement in step 3
# still verifies the EIF file). Default 0 keeps the normal production path.
ENCLAVE_DEBUG_MODE="${ENCLAVE_DEBUG_MODE:-0}"
HEADER_ELECTRUM_URL="${HEADER_ELECTRUM_URL:-}"
EVM_RPC_TLS_CA_DER_FILE="${EVM_RPC_TLS_CA_DER_FILE:-}"
EVM_RPC_PATH_FILE="${EVM_RPC_PATH_FILE:-}"
LZ_ROUTES="${LZ_ROUTES:-}"
if [ -n "$LZ_ROUTES" ] && ! [[ "$LZ_ROUTES" =~ ^[1-9][0-9]*:[1-9][0-9]*(,[1-9][0-9]*:[1-9][0-9]*)*$ ]]; then
  echo "LZ_ROUTES must be CHAIN_ID:EID pairs separated by commas" >&2
  exit 1
fi
KMS_KEY_ARN="${KMS_KEY_ARN:-}"
KMS_REGION="${KMS_REGION:-}"
KMS_SEED_ID="${KMS_SEED_ID:-}"
KMS_EXPECTED_EVM_ADDRESS="${KMS_EXPECTED_EVM_ADDRESS:-}"
KMS_S3_BUCKET="${KMS_S3_BUCKET:-}"
KMS_S3_KEY="${KMS_S3_KEY:-}"
# Recovery is the safe default. Bootstrap must be explicitly requested and
# still requires an absent S3 object; deployment never calls init itself.
MINT_MODE="${MINT_MODE:-recovery}"
if [ "$SIGNER_ROLE" = mint ]; then
  for name in KMS_KEY_ARN KMS_REGION KMS_SEED_ID KMS_S3_BUCKET KMS_S3_KEY; do
    [ -n "${!name}" ] || { echo "$name required for mint before deployment" >&2; exit 1; }
  done
  [[ "$KMS_REGION" =~ ^[a-z]{2}-[a-z]+-[0-9]+$ && "$KMS_REGION" != cn-* && "$KMS_REGION" != us-iso* ]] \
    && [[ "$KMS_KEY_ARN" =~ ^arn:aws:kms:$KMS_REGION:[0-9]{12}:key/([a-fA-F0-9]{8}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{12}|mrk-[a-fA-F0-9]{32})$ ]] \
    || { echo "KMS key ARN must name a key in KMS_REGION (commercial AWS)" >&2; exit 1; }
  [[ "$KMS_SEED_ID" =~ ^[A-Za-z0-9._-]{1,128}$ ]] \
    && [[ "$KMS_S3_BUCKET" =~ ^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$ ]] \
    && [[ "$KMS_S3_KEY" =~ ^[A-Za-z0-9._/-]{1,1024}$ ]] \
    || { echo "invalid KMS seed/storage setting" >&2; exit 1; }
  case "$MINT_MODE" in
    bootstrap)
      [ -z "$KMS_EXPECTED_EVM_ADDRESS" ] || { echo "bootstrap requires an empty address pin" >&2; exit 1; } ;;
    recovery)
      [[ "$KMS_EXPECTED_EVM_ADDRESS" =~ ^0x[0-9a-fA-F]{40}$ ]] \
        && [[ ! "$KMS_EXPECTED_EVM_ADDRESS" =~ ^0x0{40}$ ]] \
        || { echo "recovery requires approved nonzero KMS_EXPECTED_EVM_ADDRESS" >&2; exit 1; } ;;
    *) echo "MINT_MODE must be bootstrap or recovery" >&2; exit 1 ;;
  esac
elif [ -n "$KMS_KEY_ARN$KMS_REGION$KMS_SEED_ID$KMS_EXPECTED_EVM_ADDRESS$KMS_S3_BUCKET$KMS_S3_KEY" ]; then
  echo "burn deployment must not configure a KMS seed broker" >&2
  exit 1
fi
# The path goes into the enclave env file and a shell command below, so it has only
# plain characters.
ENCLAVE_LIMITS_FILE="${ENCLAVE_LIMITS_FILE:-/etc/utexo/enclave-limits.conf}"
if ! [[ "$ENCLAVE_LIMITS_FILE" =~ ^/[a-zA-Z0-9_./-]+$ ]]; then
  echo "ENCLAVE_LIMITS_FILE must be an absolute path of letters, digits, '_', '.', '/' and '-', got '$ENCLAVE_LIMITS_FILE'" >&2
  exit 1
fi
# Deploy exactly one enclave per invocation. Run the command again with another
# ENCLAVE_CID when an operator wants another enclave.
ENCLAVE_CID="${ENCLAVE_CID:-16}"
case "$ENCLAVE_CID" in
  16|18|20|24) ;;
  *) echo "ENCLAVE_CID must be 16, 18, 20 or 24, got '$ENCLAVE_CID'" >&2; exit 1 ;;
esac
CIDS=("$ENCLAVE_CID")
# Artifacts and launch files belong to one CID. A peer's next restart must use
# its own release even when both deployments have the same CLUSTER_DIR.
DIR="$CLUSTER_DIR/enclave-$ENCLAVE_CID/$GIT_SHA/rgb-$SIGNER_ROLE"
CONTROL_DIR="/usr/local/lib/utexo/$ENCLAVE_CID"
# The hugepage pool must hold this enclave at the launch value. Refuse here,
# before the script downloads or stops anything. The allocator applies the file
# at its next start, and the kernel holds the pool now.
NITRO_ALLOCATOR_CONFIG="${NITRO_ALLOCATOR_CONFIG:-/etc/nitro_enclaves/allocator.yaml}"
NITRO_HUGEPAGES_DIR="${NITRO_HUGEPAGES_DIR:-/sys/kernel/mm/hugepages}"
POOL_NEED=$ENCLAVE_MEMORY
# memory_mib in the allocator file, read as the control script below reads it.
POOL_FILE="$NITRO_ALLOCATOR_CONFIG"
file_pool_mib() {
  local line value='' data=''
  while read line; do
    [[ $line =~ ^[[:space:]]*# ]] && continue
    [ "$line" = --- ] && { data=1; continue; }
    [ -n "$data" ] || continue
    [[ ${line%%:*} =~ ^[-_a-zA-Z0-9]+ ]] && [ "${BASH_REMATCH[0]}" = memory_mib ] || continue
    value="$(printf '%s\n' "$line" | sed -E 's/^.+://; s/[[:space:]]+"?//; s/"?$//')"
  done 2>/dev/null < "$POOL_FILE"
  printf '%s\n' "$value"
}
# Under set -e a missing file must reach the message below, not end the script.
POOL_MIB="$(file_pool_mib)" || POOL_MIB=""
# The allocator refuses a value that is not a number, and it reads a leading
# zero as an octal number.
case "$POOL_MIB" in
  ''|0*|*[!0-9]*|????????*) echo "cannot read memory_mib from $NITRO_ALLOCATOR_CONFIG, got '$POOL_MIB'" >&2; exit 1 ;;
esac
if [ "$POOL_MIB" -lt "$POOL_NEED" ]; then
  echo "memory_mib in $NITRO_ALLOCATOR_CONFIG is $POOL_MIB MiB, and one enclave of $ENCLAVE_MEMORY MiB needs $POOL_NEED MiB. Set it to at least $POOL_NEED. The allocator applies it when its service starts, and a restart of that service restarts every enclave of this host (docs/operations.md)." >&2
  exit 1
fi
HELD_MIB=0
for dir in "$NITRO_HUGEPAGES_DIR"/hugepages-*kB; do
  n="$(cat "$dir/nr_hugepages" 2>/dev/null)" || n=""
  kb="${dir##*/hugepages-}"
  kb="${kb%kB}"
  case "$n" in ''|*[!0-9]*) continue ;; esac
  case "$kb" in ''|*[!0-9]*) continue ;; esac
  HELD_MIB=$((HELD_MIB + n * kb / 1024))
done
if [ "$HELD_MIB" -lt "$POOL_NEED" ]; then
  echo "the kernel holds $HELD_MIB MiB of hugepages in $NITRO_HUGEPAGES_DIR, and one enclave of $ENCLAVE_MEMORY MiB needs $POOL_NEED MiB. The allocator applies memory_mib when its service starts, and a restart of that service restarts every enclave of this host (docs/operations.md)." >&2
  exit 1
fi
declare -A PORT=([16]=50051 [18]=50052 [20]=50053 [24]=50055)
# Readiness probe (`GET /health`), one per parent. Loopback-only. This script is
# a cold deploy that ends before identity bootstrap, so it only provisions the
# port; the rolling restart in `devops` is what polls it to hold the 2-of-3
# quorum. Named HPORT so it cannot collide with the env var it emits - the same
# reason PORT above is not named GRPC_PORT.
declare -A HPORT=([16]=50061 [18]=50062 [20]=50063 [24]=50065)

log(){ echo "[deploy $(date -u +%H:%M:%S)] $*"; }
# Run a deploy step as the service user, which has no login shell. The step does
# not get the deploy lock (fd 8).
asutexo(){ runuser -u utexo -- env HOME=/var/lib/utexo bash -c "$1" 8<&-; }
# Run a check as utexo with the PrivateTmp and ProtectHome of the units, so a
# path that the units cannot see fails it.
as_unit(){ systemd-run --quiet --wait --pipe --collect --property=User=utexo \
  --property=PrivateTmp=yes --property=ProtectHome=yes -- "$@"; }
# The files that the units read are staged under new names next to their paths.
# activate renames them over the paths, in the order of staging, once the units
# of the CID have stopped. Until then each path keeps its old file.
STAGED=()
stage(){  # <mode> <path>, with the content on stdin
  local tmp
  tmp="$(mktemp "${2%/*}/.${2##*/}.XXXXXX")" || return 1
  STAGED+=("$tmp" "$2")
  cat > "$tmp" && chmod "$1" "$tmp"
}
activate(){
  local i
  for ((i = 0; i < ${#STAGED[@]}; i += 2)); do mv -f "${STAGED[i]}" "${STAGED[i + 1]}"; done
  STAGED=()
}
DESC_JSON=$(mktemp)
# The release directory of this deploy. At exit it goes unless the enclave env
# names it, and so do the staged files that activate did not rename.
REL=
cleanup(){
  local i
  rm -f "$DESC_JSON"
  for ((i = 0; i < ${#STAGED[@]}; i += 2)); do rm -f -- "${STAGED[i]}"; done
  [ -z "$REL" ] || grep -qxF "RELEASE_DIR=$REL" "/etc/utexo/enclave-$ENCLAVE_CID.env" 2>/dev/null || rm -rf -- "$REL"
}
trap cleanup EXIT

# Bind Parent gRPC to the private host address.
# Set GRPC_HOST to override the address.
if [ -z "${GRPC_HOST:-}" ]; then
  _tok=$(curl -fsS -X PUT "http://169.254.169.254/latest/api/token" \
    -H "X-aws-ec2-metadata-token-ttl-seconds: 60")
  GRPC_HOST=$(curl -fsS -H "X-aws-ec2-metadata-token: $_tok" \
    http://169.254.169.254/latest/meta-data/local-ipv4)
  unset _tok
  [ -n "$GRPC_HOST" ] || { log "FATAL: empty private IPv4 from IMDS"; exit 1; }
fi
log "parent gRPC bind GRPC_HOST=$GRPC_HOST (private ENI)"

# The services run as utexo in utexo.slice, the only slice that can open a
# vsock socket while the vsock guard runs. deploy/host-prep-vsock.sh sets up
# both. Check them before anything changes.
getent group ne | cut -d: -f4 | tr ',' '\n' | grep -qx utexo || {
  log "FATAL: user utexo is missing or not in group ne. Prepare the host with deploy/host-prep-vsock.sh (docs/operations.md, Vsock access)"
  exit 1
}
/usr/local/lib/utexo/vsock-guard check || {
  log "FATAL: the vsock guard does not run. Prepare the host with deploy/host-prep-vsock.sh (docs/operations.md, Vsock access)"
  exit 1
}

# Each launch sends the runtime limits file from the enclave unit. When the unit
# cannot read the file, the enclave keeps the image values. Stop here instead,
# before anything changes. With no file there is nothing to send.
if [ -e "$ENCLAVE_LIMITS_FILE" ] || [ -L "$ENCLAVE_LIMITS_FILE" ]; then
  as_unit /bin/sh -c 'test -r "$1"' check "$ENCLAVE_LIMITS_FILE" || {
    log "FATAL: user utexo cannot read $ENCLAVE_LIMITS_FILE in the units. Make it readable for utexo outside /home, /root, /run/user, /tmp and /var/tmp, which the units do not see, or remove it to launch with the image values (docs/runtime-limits.md)"
    exit 1
  }
fi

# Check each CID certificate and ACL before stopping services.
# Keep private keys out of build artifacts.
PARENT_TLS_DIR="${PARENT_TLS_DIR:-/etc/utexo/tls}"
[[ "$PARENT_TLS_DIR" =~ ^/[a-zA-Z0-9_./-]+$ ]] || { log "invalid PARENT_TLS_DIR"; exit 1; }
for CID in "${CIDS[@]}"; do
  for file in server.pem server.key client-ca.pem clients.acl; do
    tls_file="$PARENT_TLS_DIR/$CID/$file"
    [ -s "$tls_file" ] && as_unit /bin/sh -c 'test -r "$1"' check "$tls_file" || {
      log "FATAL: provision mTLS file $tls_file, readable by utexo in the units, before deployment (docs/parent-mtls.md)"
      exit 1
    }
  done
done

# One deploy at a time on this host, from the check of the Mint broker below to
# the check of the started parent: a Mint deploy of another CID could otherwise
# take the broker too. Only root can open the lock file.
(umask 077; : >> /run/utexo-deploy.lock)
exec 8< /run/utexo-deploy.lock
flock -n 8 || { log "FATAL: another deploy runs on this host. Run this one again when it ends"; exit 1; }

# Read-only Mint prerequisites, BEFORE downloads, config writes or service stops.
# One broker owns host vsock port 8004. A second Mint parent would race for it.
if [ "$SIGNER_ROLE" = mint ]; then
  for peer_env in /etc/utexo/parent-*.env; do
    [ "$peer_env" = "/etc/utexo/parent-$ENCLAVE_CID.env" ] && continue
    if [ -f "$peer_env" ] && grep -Eq '^KMS_(SEED_ID|S3_BUCKET|S3_KEY|ALLOWED_CIDS)=' "$peer_env"; then
      log "FATAL: another parent config owns the KMS broker: $peer_env (one Mint per host)"
      exit 1
    fi
  done
  grep -Fxq "KMS_REGION=$KMS_REGION" /etc/nitro_enclaves/vsock-proxy-kms.env \
    && systemctl is-active --quiet vsock-proxy-kms.service \
    || { log "FATAL: provision matching active KMS proxy with deploy/host-prep-kms.sh first"; exit 1; }
  # Run as the Parent service user, using the same instance role, never deploy OIDC credentials.
  OBJECTS=$(runuser -u utexo -- env HOME=/var/lib/utexo aws s3api list-objects-v2 \
    --bucket "$KMS_S3_BUCKET" --prefix "$KMS_S3_KEY" --max-keys 1 --no-paginate \
    --region "$KMS_REGION" --output json 8<&-) \
    || { log "FATAL: cannot inspect seed object (ListBucket/network/region)"; exit 1; }
  EXISTS=$(printf '%s' "$OBJECTS" | python3 -c \
    'import json,sys; print(int(any(o["Key"] == sys.argv[1] for o in json.load(sys.stdin).get("Contents", []))))' "$KMS_S3_KEY")
  if [ "$MINT_MODE" = bootstrap ]; then
    [ "$EXISTS" = 0 ] || { log "FATAL: seed object exists; use recovery with its approved address"; exit 1; }
  else
    [ "$EXISTS" = 1 ] || { log "FATAL: recovery seed object is absent; refusing a new identity"; exit 1; }
    OBJECT_INFO=$(runuser -u utexo -- env HOME=/var/lib/utexo aws s3api head-object \
      --bucket "$KMS_S3_BUCKET" --key "$KMS_S3_KEY" --region "$KMS_REGION" --output json 8<&-) \
      || { log "FATAL: recovery seed object is not readable"; exit 1; }
    printf '%s' "$OBJECT_INFO" | python3 -c \
      'import json,sys; sys.exit(0 if 0 < json.load(sys.stdin)["ContentLength"] <= 6144 else 1)' \
      || { log "FATAL: recovery seed object has invalid ciphertext size"; exit 1; }
  fi
  # Recipient-attested KMS authorization and the derived address are checked
  # by init, not by this host preflight. Never decrypt/create a seed here.
fi

# The proxies that the enclave of this CID uses must run, as utexo-enclave-ctl.sh
# checks them. Check them before any change, and again just before the running
# enclave stops.
require_proxies(){
  local proxy host port label='[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?'
  local config=/etc/nitro_enclaves/vsock-proxy-evmrpc.env
  # host-prep-evmrpc.sh writes plain KEY=value lines. Read the same last
  # assignment as the enclave unit, without executing the file as root.
  host=$(sed -n 's/^EVM_RPC_HOST=//p' "$config" | tail -n 1) &&
    [[ ${#host} -le 253 && "$host" =~ ^$label(\.$label)*$ && ! ${host##*.} =~ ^[0-9]+$ ]] || {
    log "FATAL: provision a valid EVM_RPC_HOST with host-prep-evmrpc.sh"; return 1
  }
  port=$(sed -n 's/^EVM_RPC_TLS_PORT=//p' "$config" | tail -n 1) &&
    [[ "$port" =~ ^[0-9]+$ ]] && [ "$port" -ge 1 ] && [ "$port" -le 65535 ] || {
    log "FATAL: EVM_RPC_TLS_PORT must be 1-65535 in $config"; return 1
  }
  for proxy in vsock-proxy-evmrpc.service ${KMS_REGION:+vsock-proxy-kms.service}; do
    systemctl is-active --quiet "$proxy" || { log "FATAL: CID $ENCLAVE_CID needs $proxy, which does not run"; return 1; }
  done
}
require_proxies || exit 1

asutexo "mkdir -p '$DIR'" || {
  log "FATAL: user utexo cannot create $DIR. Set a CLUSTER_DIR that utexo can write (docs/operations.md)"
  exit 1
}
# verify-identity.sh writes the bundles of this CID in the directory as utexo,
# and the parent unit runs in it. A directory of an earlier deploy must suit both.
asutexo "test -w '$DIR'" || { log "FATAL: user utexo cannot write $DIR (docs/operations.md)"; exit 1; }
as_unit /bin/sh -c 'cd "$1"' check "$DIR" || {
  log "FATAL: the parent unit cannot enter $DIR. Set a CLUSTER_DIR outside /tmp and /var/tmp, which the units do not see (docs/operations.md)"
  exit 1
}

# utexo executes the per-CID wrappers: set the mode of the shared parent too, as
# install -d otherwise uses the umask of the caller.
install -d -m 0755 /usr/local/lib/utexo "$CONTROL_DIR"

# --- 1. fetch artifacts ----------------------------------------------------
# root downloads the artifacts and their checksums into a new release directory
# that only root can write. The units run the release that the env files name,
# and the env files name it only after its checks, so a process with the UID of
# utexo can change none of the files that the units run.
REL="$(mktemp -d "$CONTROL_DIR/release-${GIT_SHA:0:12}-$SIGNER_ROLE.XXXXXX")"
EIF="$REL/utexo-bridge-enclave.eif"
log "pulling artifacts from $SRC into $REL"
fetch(){ aws s3 cp "$SRC/$1" "$REL/$2" --region "$REGION" --no-progress; }
fetch "utexo-bridge-enclave-$SIGNER_ROLE.eif" "${EIF##*/}"
fetch PCR.json PCR.json
fetch IMAGE-ENV.json IMAGE-ENV.json
fetch SHA256SUMS SHA256SUMS.eif
fetch utexo-bridge-parent utexo-bridge-parent
fetch utexo-bridge-parent-cli utexo-bridge-parent-cli
fetch HOST-SHA256SUMS HOST-SHA256SUMS
chmod 0644 "$REL"/*
chmod 0755 "$REL" "$REL/utexo-bridge-parent" "$REL/utexo-bridge-parent-cli"

# --- 2. verify checksums ---------------------------------------------------
EXP=$(awk '{print $1}' "$REL/SHA256SUMS.eif")
ACT=$(sha256sum "$EIF" | awk '{print $1}')
[ "$EXP" = "$ACT" ] || { log "EIF sha mismatch ($ACT != $EXP)"; exit 1; }
# utexo hashes the files that HOST-SHA256SUMS names: root reads no path that a
# downloaded list chooses.
asutexo "cd '$REL' && sha256sum -c HOST-SHA256SUMS" || { log "host binary sha mismatch"; exit 1; }
log "checksums OK"

# --- 3. pre-flight PCR (static EIF measurement vs manifest) ----------------
# nitro-cli runs as utexo: as root, it follows a link that the ne group can put
# in its log directory.
EIF_PCR=$(runuser -u utexo -- nitro-cli describe-eif --eif-path "$EIF" 8<&- \
  | python3 -c 'import json,sys;print(json.load(sys.stdin)["Measurements"]["PCR0"])')
MAN_PCR=$(python3 -c 'import json,sys;print(json.load(sys.stdin)["PCR0"])' < "$REL/PCR.json")
[ "$EIF_PCR" = "$MAN_PCR" ] || { log "PCR0 manifest mismatch ($EIF_PCR != $MAN_PCR)"; exit 1; }
log "PCR0 (manifest) = $MAN_PCR"

# --- 4. stage the files of the units ---------------------------------------
# Nothing that the units read changes before they stop: each file goes to a new
# name next to its path, and step 5 renames them.
log "staging the files of CID $ENCLAVE_CID"
install -d /etc/utexo

# env files (host-specific values; not in the repo). The enclave env names the
# release with its EVM RPC CA and private path. The parent starts only while its
# env and the enclave env name the same release.
# utexo reads each RPC input: root reads no path that the service user controls.
[ -n "$EVM_RPC_TLS_CA_DER_FILE" ] || { log "FATAL: EVM_RPC_TLS_CA_DER_FILE is required"; exit 1; }
runuser -u utexo -- cat -- "$EVM_RPC_TLS_CA_DER_FILE" > "$REL/evm-rpc-ca.der" 8<&- || {
  log "FATAL: utexo cannot read EVM_RPC_TLS_CA_DER_FILE"; exit 1
}
[ -s "$REL/evm-rpc-ca.der" ] || { log "FATAL: EVM_RPC_TLS_CA_DER_FILE is empty"; exit 1; }
chmod 0644 "$REL/evm-rpc-ca.der"
EVM_RPC_TLS_CA_DER_FILE=$REL/evm-rpc-ca.der
if [ -z "$EVM_RPC_PATH_FILE" ] && [ -e "/etc/utexo/enclave-$ENCLAVE_CID.env" ]; then
  EVM_RPC_PATH_FILE=$(sed -n 's/^EVM_RPC_PATH_FILE=//p' "/etc/utexo/enclave-$ENCLAVE_CID.env" | tail -n 1)
  if [ -n "$EVM_RPC_PATH_FILE" ]; then
    echo "NOTICE: reusing $EVM_RPC_PATH_FILE from an earlier deploy of CID $ENCLAVE_CID." >&2
    echo "  If the RPC provider changed, pass EVM_RPC_PATH_FILE. Else the old provider" >&2
    echo "  key goes to the new provider." >&2
  fi
fi
# The private path can hold a provider API key: utexo reads its copy through its
# group and cannot change it.
if [ -n "$EVM_RPC_PATH_FILE" ]; then
  # Match the release CLI's read_rpc_path. The contents never enter argv or logs.
  (umask 077
   runuser -u utexo -- python3 -I - "$EVM_RPC_PATH_FILE" > "$REL/evm-rpc-path" 8<&- <<'PYPATH'
import re, sys
try:
    with open(sys.argv[1], 'rb') as file:
        raw = file.read(2051)
except OSError:
    sys.exit('utexo cannot read EVM_RPC_PATH_FILE')
path = raw.rstrip(b'\r\n')
if (len(raw) > 2050 or len(path) > 2048 or not re.fullmatch(rb'/[A-Za-z0-9/._~-]*', path)
        or path.startswith(b'//') or any(part in (b'.', b'..') for part in path.split(b'/'))):
    sys.exit('EVM_RPC_PATH_FILE must contain a valid absolute ASCII RPC path (docs/configuration.md)')
sys.stdout.buffer.write(raw)
PYPATH
  )
  chown root:utexo "$REL/evm-rpc-path"
  chmod 0640 "$REL/evm-rpc-path"
  EVM_RPC_PATH_FILE=$REL/evm-rpc-path
fi

# udev: give the `ne` group the Nitro device on every boot.
cat > /etc/udev/rules.d/99-nitro-enclaves.rules <<'EOF'
# Give the `ne` group access to the Nitro device on every boot. utexo is the only
# member of ne (deploy/host-prep-vsock.sh).
KERNEL=="nitro_enclaves", GROUP="ne", MODE="0660"
EOF

# tmpfiles: recreate /run/nitro_enclaves on boot (tmpfs is wiped each boot).
cat > /etc/tmpfiles.d/10-nitro-enclaves.conf <<'EOF'
# Recreate the Nitro runtime dir on boot (tmpfs /run is wiped each boot).
# nitro-cli writes here; without it run/terminate-enclave fail (E19).
d /run/nitro_enclaves 0770 root ne -
EOF

# apply udev + tmpfiles now (so this run doesn't depend on a reboot).
udevadm control --reload
udevadm trigger --settle --subsystem-match=misc --sysname-match=nitro_enclaves
systemd-tmpfiles --create /etc/tmpfiles.d/10-nitro-enclaves.conf || true

stage 0644 "/etc/utexo/enclave-$ENCLAVE_CID.env" <<EOF
RELEASE_DIR=$REL
EIF=$EIF
ENCLAVE_CPU_COUNT=$ENCLAVE_CPU_COUNT
ENCLAVE_MEMORY=$ENCLAVE_MEMORY
NITRO_ALLOCATOR_CONFIG=$NITRO_ALLOCATOR_CONFIG
NITRO_HUGEPAGES_DIR=$NITRO_HUGEPAGES_DIR
ENCLAVE_DEBUG_MODE=$ENCLAVE_DEBUG_MODE
CLI=$REL/utexo-bridge-parent-cli
PCR_FILE=$REL/PCR.json
IMAGE_ENV=$REL/IMAGE-ENV.json
ENCLAVE_LIMITS_FILE=$ENCLAVE_LIMITS_FILE
SIGNER_ROLE=$SIGNER_ROLE
EVM_RPC_TLS_CA_DER_FILE=$EVM_RPC_TLS_CA_DER_FILE
EVM_RPC_PATH_FILE=$EVM_RPC_PATH_FILE
KMS_KEY_ARN=$KMS_KEY_ARN
KMS_REGION=$KMS_REGION
KMS_SEED_ID=$KMS_SEED_ID
KMS_EXPECTED_EVM_ADDRESS=$KMS_EXPECTED_EVM_ADDRESS
LZ_ROUTES=$LZ_ROUTES
EOF
# The settings of the parent of the CID. The file holds no secret.
parent_env(){
  cat <<EOF
RELEASE_DIR=$REL
CLUSTER_DIR=$DIR
GRPC_HOST=$GRPC_HOST
GRPC_PORT=${PORT[$CID]}
GRPC_TLS_CERT_FILE=$PARENT_TLS_DIR/$CID/server.pem
GRPC_TLS_KEY_FILE=$PARENT_TLS_DIR/$CID/server.key
GRPC_TLS_CLIENT_CA_FILE=$PARENT_TLS_DIR/$CID/client-ca.pem
GRPC_TLS_ACL_FILE=$PARENT_TLS_DIR/$CID/clients.acl
GRPC_CLONE_MAX_PER_MINUTE=30
GRPC_MAX_CONNECTIONS=64
GRPC_REQUEST_TIMEOUT_SECS=$GRPC_REQUEST_TIMEOUT_SECS
GRPC_MAX_CONCURRENT_SIGN=$GRPC_MAX_CONCURRENT_SIGN
HEALTH_HOST=127.0.0.1
HEALTH_PORT=${HPORT[$CID]}
USE_VSOCK=true
ENCLAVE_VSOCK_CID=$CID
ENCLAVE_VSOCK_PORT=5000
HEADER_ELECTRUM_URL=$HEADER_ELECTRUM_URL
EOF
  if [ "$SIGNER_ROLE" = mint ]; then
    cat <<EOF
AWS_REGION=$KMS_REGION
KMS_SEED_ID=$KMS_SEED_ID
KMS_S3_BUCKET=$KMS_S3_BUCKET
KMS_S3_KEY=$KMS_S3_KEY
KMS_ALLOWED_CIDS=$CID
EOF
  fi
}
for CID in "${CIDS[@]}"; do
  stage 0644 "/etc/utexo/parent-$CID.env" < <(parent_env)
done

# enclave control wrapper (serialized + retried: at boot all enclave units start
# in parallel and concurrent run-enclave calls race on the pool -> E36/E39).
stage 0755 "$CONTROL_DIR/utexo-enclave-ctl.sh" <<'EOF'
#!/usr/bin/env bash
# Manage one Nitro enclave by CID. deploy-host.sh uses describe to check the
# selected enclave before and after switching releases.
# `check` refuses a launch value or a hugepage pool too small for this one
# enclave, and changes nothing. Run it before a rolling restart:
# under `systemctl restart` the old enclave stops before `start` runs.
# `start` sets the chain endpoints on the fresh enclave. Identity is NOT
# bootstrapped here - a freshly (re)started enclave is empty; run `init`/`clone`
# separately (keys live only in enclave memory).
#
# At boot systemd starts all per-CID enclave units in parallel, but concurrent
# `nitro-cli run-enclave` calls race on the shared CPU/memory pool and fail with
# E36/E39. We therefore serialize starts host-wide with flock and retry the
# transient pool failures.
set -uo pipefail

ACTION="${1:?usage: utexo-enclave-ctl.sh start|check|describe|stop <cid>}"
CID="${2:?cid required}"
[[ "$CID" =~ ^[1-9][0-9]{0,9}$ ]] && (( CID >= 4 && CID < 4294967295 )) || {
  echo "invalid enclave CID: $CID" >&2; exit 2;
}
# systemd gives `start` the values in /etc/utexo/enclave-<CID>.env. `check` takes
# the three keys below from this file only, and a key that is not in the file
# gets its default. A drop-in or the systemd manager can still give `start` a
# value for such a key, but deploy-host.sh writes all three keys. `check`
# refuses a file that it cannot read. It reads only these plain lines:
# - KEY=value. The key has only ASCII letters, digits and `_`, and its first
#   character is not a digit. The key and the `=` can have blanks around
#   them. The value has no backslash. A value can have one pair of the same
#   quotes around it, and no other quote.
# - A comment line. Its first character that is not a blank is `#` or `;`.
# - A blank line.
# A plain line can end with a carriage return. It has no other carriage
# return, no backslash at its end, and only tabs and printable ASCII.
# A plain line has at most 4096 bytes, and the file has at most 65536
# bytes. systemd does not start the unit with some much larger values and
# files.
#
# On plain lines, `check` reads the values as systemd reads them. The last
# line of a key wins. `check` removes the blanks around the key and the value,
# and one pair of quotes around the whole value. A comment after a value stays
# in the value. systemd joins, splits, changes or ignores some other lines, or
# refuses the file, so `check` refuses a file with them. An empty ENCLAVE_ENV
# makes `check` use the environment.
ENV_FILE="${ENCLAVE_ENV-/etc/utexo/enclave-$CID.env}"
if [ "$ACTION" = check ] && [ -n "$ENV_FILE" ]; then
  # The number of the first line that is not plain, or 0. awk can miss a NUL
  # byte, so tr changes it to a byte that is not plain.
  bad=
  if [ -f "$ENV_FILE" ] && [ -r "$ENV_FILE" ]; then
    bad="$(LC_ALL=C tr '\000' '\001' < "$ENV_FILE" | LC_ALL=C awk -v q="'" '
      bad { next }
      { size += length($0) + 1; sub(/\r$/, "") }
      /[^\t -~]/ || /\\$/ || length($0) > 4096 || size > 65536 { bad = NR; next }
      /^[ \t]*[#;]/ || /^[ \t]*$/ { next }
      {
        n = index($0, "="); v = substr($0, n + 1); sub(/^[ \t]+/, "", v); sub(/[ \t]+$/, "", v)
        f = substr(v, 1, 1); w = substr(v, 2, length(v) - 2)
        if (!n || substr($0, 1, n - 1) !~ /^[ \t]*[A-Za-z_][A-Za-z0-9_]*[ \t]*$/ || /\\/)
          bad = NR
        else if ((index(v, "\"") || index(v, q)) && (length(v) < 2 || (f != "\"" && f != q) ||
                 substr(v, length(v)) != f || index(w, "\"") || index(w, q)))
          bad = NR
      }
      END { print bad + 0 }')" || bad=
  fi
  case "$bad" in
    0) ;;
    '') echo "cannot read $ENV_FILE. systemd gives start the values in this file. Run check as root or as a user that can read the file." >&2; exit 1 ;;
    *) echo "line $bad of $ENV_FILE is not a plain line. Write the file again with plain KEY=value lines, comment lines and blank lines only (docs/operations.md)." >&2; exit 1 ;;
  esac
  for key in ENCLAVE_MEMORY NITRO_ALLOCATOR_CONFIG NITRO_HUGEPAGES_DIR; do
    value="$(awk -v k="$key" -v q="'" '
      { l = $0; sub(/^[ \t\r]+/, "", l); n = index(l, "=") }
      n > 0 && substr(l, 1, n - 1) ~ ("^" k "[ \t]*$") {
        v = substr(l, n + 1); sub(/^[ \t\r]+/, "", v); sub(/[ \t\r]+$/, "", v)
        f = substr(v, 1, 1)
        if (length(v) > 1 && (f == "\"" || f == q) && substr(v, length(v)) == f)
          v = substr(v, 2, length(v) - 2)
        out = "=" v
      }
      END { printf "%s", out }' "$ENV_FILE")" || { echo "cannot read $ENV_FILE." >&2; exit 1; }
    if [ -n "$value" ]; then export "$key=${value#=}"; else unset "$key"; fi
  done
else
  ENV_FILE="the environment"
fi
NAME="enclave-${CID}"
CPU="${ENCLAVE_CPU_COUNT:-2}"
MEM="${ENCLAVE_MEMORY:-4096}"
LOCK="${UTEXO_ENCLAVE_LOCK:-/run/utexo/enclave-start.lock}"

# Nitro terminates by ID. Require a unique mapping between names, CIDs and IDs
# before returning this enclave or reporting it absent.
select_enclave() {
  nitro-cli describe-enclaves 9>&- | python3 -c 'import json, re, sys
name, cid, output = sys.argv[1], int(sys.argv[2]), sys.argv[3]
def unique_fields(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        sys.exit("duplicate field in Nitro inventory")
    return obj
def invalid_constant(value):
    sys.exit("invalid number in Nitro inventory")
try:
    entries = json.load(sys.stdin, object_pairs_hook=unique_fields, parse_constant=invalid_constant)
except ValueError:
    sys.exit("invalid JSON in Nitro inventory")
if not isinstance(entries, list):
    sys.exit("expected a list in Nitro inventory")
names, cids, ids = set(), set(), set()
selected = None
for entry in entries:
    if not isinstance(entry, dict):
        sys.exit("expected an enclave record in Nitro inventory")
    entry_name, entry_cid, entry_id = (entry.get(key) for key in ("EnclaveName", "EnclaveCID", "EnclaveID"))
    if (not isinstance(entry_name, str) or not entry_name.strip() or not entry_name.isprintable()
            or type(entry_cid) is not int or not 4 <= entry_cid < 4294967295
            or not isinstance(entry_id, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]*", entry_id)):
        sys.exit("invalid enclave identity in Nitro inventory")
    if entry_name in names or entry_cid in cids or entry_id in ids:
        sys.exit("duplicate enclave name, CID or ID in Nitro inventory")
    names.add(entry_name)
    cids.add(entry_cid)
    ids.add(entry_id)
    if (entry_name == name) != (entry_cid == cid):
        sys.exit("the enclave name and CID identify different enclaves")
    if entry_cid == cid:
        selected = entry
if output == "json":
    print(json.dumps(selected))
elif selected is not None:
    print(selected["EnclaveID"])' "$NAME" "$CID" "$1"
}

# Send the limits of the operator. They do not survive a restart, so each launch
# sends them again. The file is optional: with no file, nothing is sent or said.
# If this user cannot read the file, or the enclave refuses it, the enclave keeps
# the image values. The launch says so and goes on.
send_limits() {
  LIMITS_FILE="${ENCLAVE_LIMITS_FILE:-/etc/utexo/enclave-limits.conf}"
  if [ ! -r "$LIMITS_FILE" ]; then
    if [ -e "$LIMITS_FILE" ] || [ -L "$LIMITS_FILE" ]; then
      echo "cannot read $LIMITS_FILE as user $(id -un): CID $CID keeps the image values" >&2
    fi
    return 0
  fi
  "$CLI" --addr "vsock://$CID:5000" limits set --file "$LIMITS_FILE" >/dev/null \
    || echo "CID $CID refused $LIMITS_FILE and keeps the image values" >&2
}
# Set endpoints and KMS values once from the unit env.
set_endpoints() {
  : "${CLI:?CLI env required (set in the per-CID enclave env file)}"
  # systemd sources this via EnvironmentFile; a manual `start` does not, so
  # source it here too (idempotent: harmless if already in the environment).
  if [ -r /etc/nitro_enclaves/vsock-proxy-evmrpc.env ]; then
    set -a; . /etc/nitro_enclaves/vsock-proxy-evmrpc.env; set +a
  fi
  for _ in $(seq 30); do
    # `health` exits 1 until the enclave is ready. Any answer will do.
    case "$("$CLI" --addr "vsock://$CID:5000" health 2>/dev/null)" in
      *"Endpoints set:"*)
        send_limits
        "$CLI" --addr "vsock://$CID:5000" set-endpoints
        return
        ;;
    esac
    sleep 2
  done
  echo "enclave CID $CID did not answer health" >&2
  return 1
}

# Terminate this enclave if it runs. Fail if it still runs after, or if nitro-cli
# cannot list the enclaves.
terminate() {
  local id
  id="$(select_enclave id)" || { echo "FATAL: cannot list the enclaves for CID $CID" >&2; return 1; }
  [ -n "$id" ] || return 0
  nitro-cli terminate-enclave --enclave-id "$id" 9>&- || return 1
  id="$(select_enclave id)" || { echo "FATAL: cannot list the enclaves for CID $CID" >&2; return 1; }
  [ -z "$id" ] && return 0
  echo "FATAL: enclave CID $CID still running after terminate" >&2
  return 1
}
# Compare the attested launch policy with the deploy inputs. Debug mode
# zeroes the PCRs, so it skips the check.
verify_launch() {
  if [ "${ENCLAVE_DEBUG_MODE:-0}" = "1" ]; then
    echo "debug mode: PCRs are zero, launch attestation check skipped"
    return 0
  fi
  timeout --kill-after=5 "${VERIFY_LAUNCH_TIMEOUT:-45}" \
    "$CLI" --addr "vsock://$CID:5000" verify-launch \
    --pcr-file "$PCR_FILE" --image-env "$IMAGE_ENV" --signer-role "$SIGNER_ROLE"
}
# The Nitro allocator reserves hugepages for the enclaves of the host.
# nitro-cli gives an enclave whole pages, 1 GiB pages first.
POOL_FILE="${NITRO_ALLOCATOR_CONFIG:-/etc/nitro_enclaves/allocator.yaml}"
PAGES_DIR="${NITRO_HUGEPAGES_DIR:-/sys/kernel/mm/hugepages}"
# memory_mib in the allocator file, read with the loop of the allocator. It
# reads each line with `read`, so it ignores a last line with no newline. It
# reads only the lines after "---". It edits the value with the same sed
# commands, so a comment after the value stays in the value. The allocator
# also refuses other errors in the file, which this function does not check.
file_pool_mib() {
  local line value='' data=''
  while read line; do
    [[ $line =~ ^[[:space:]]*# ]] && continue
    [ "$line" = --- ] && { data=1; continue; }
    [ -n "$data" ] || continue
    [[ ${line%%:*} =~ ^[-_a-zA-Z0-9]+ ]] && [ "${BASH_REMATCH[0]}" = memory_mib ] || continue
    value="$(printf '%s\n' "$line" | sed -E 's/^.+://; s/[[:space:]]+"?//; s/"?$//')"
  done 2>/dev/null < "$POOL_FILE"
  printf '%s\n' "$value"
}
# The MiB in hugepages of all sizes: the kernel holds nr_hugepages, and no
# enclave uses free_hugepages.
pages_mib() {
  total=0
  for dir in "$PAGES_DIR"/hugepages-*kB; do
    n="$(cat "$dir/$1" 2>/dev/null)"
    kb="${dir##*/hugepages-}"
    kb="${kb%kB}"
    case "$n" in ''|*[!0-9]*) continue ;; esac
    case "$kb" in ''|*[!0-9]*) continue ;; esac
    total=$((total + n * kb / 1024))
  done
  echo "$total"
}

# The proxies that this enclave uses must run. A proxy unit counts as started only
# once it listens on its vsock port (vsock-proxy-sandbox.conf).
require_proxies() {
  local proxy
  for proxy in ${EVM_RPC_HOST:+vsock-proxy-evmrpc.service} ${KMS_REGION:+vsock-proxy-kms.service}; do
    systemctl is-active --quiet "$proxy" \
      || { echo "CID $CID needs $proxy, which does not run" >&2; return 1; }
  done
}

case "$ACTION" in
  start|check)
    # The enclave refuses to start below 3072 MiB of usable memory
    # (enclave/src/memory.rs), and the kernel keeps part of the launch value.
    # Refuse a value under 4096 MiB here, where the message is read.
    case "$MEM" in
      ''|0?*|*[!0-9]*|????????*) echo "ENCLAVE_MEMORY must be a whole number of MiB with at most 7 digits and no leading zero, got '$MEM'" >&2; exit 1 ;;
    esac
    if [ "$MEM" -lt 4096 ]; then
      echo "ENCLAVE_MEMORY=$MEM MiB is below the 4096 MiB minimum (enclave/src/memory.rs)" >&2
      exit 1
    fi
    # A value that is not a whole number of GiB can take a further 1 GiB page.
    if [ $((MEM % 1024)) -ne 0 ]; then
      echo "ENCLAVE_MEMORY=$MEM MiB is not a whole number of GiB (enclave/src/memory.rs)" >&2
      exit 1
    fi
    if [ "$ACTION" = check ]; then
      # Each control invocation checks exactly one enclave. Operators run the
      # command again for any other CID.
      need=$MEM
      file="$(file_pool_mib)"
      # The allocator refuses a value that is not a number, and it reads a
      # leading zero as an octal number.
      case "$file" in
        ''|0*|*[!0-9]*|????????*) echo "cannot read memory_mib from $POOL_FILE, got '$file'" >&2; exit 1 ;;
      esac
      if [ "$file" -lt "$need" ]; then
        echo "memory_mib in $POOL_FILE is $file MiB, and one enclave of $MEM MiB needs $need MiB. Set it to at least $need. The allocator applies it when its service starts, and a restart of that service restarts every enclave of this host (docs/operations.md)." >&2
        exit 1
      fi
      held="$(pages_mib nr_hugepages)"
      if [ "$held" -lt "$need" ]; then
        echo "the kernel holds $held MiB of hugepages in $PAGES_DIR, and one enclave of $MEM MiB needs $need MiB. The allocator applies memory_mib when its service starts, and a restart of that service restarts every enclave of this host (docs/operations.md)." >&2
        exit 1
      fi
      echo "CID $CID: one enclave of $MEM MiB fits: memory_mib $file MiB, hugepages $held MiB, values from $ENV_FILE"
      exit 0
    fi
    : "${EIF:?EIF env required (set in the per-CID enclave env file)}"
    : "${PCR_FILE:?PCR_FILE env required}" "${IMAGE_ENV:?IMAGE_ENV env required}" "${SIGNER_ROLE:?SIGNER_ROLE env required}"
    # The unit runs only the files of a release that deploy-host.sh checked, in a
    # directory of this CID that only root can write.
    [[ "${RELEASE_DIR:-}" =~ ^/usr/local/lib/utexo/$CID/release-[A-Za-z0-9.-]+$ ]] \
      && [ "$EIF" = "$RELEASE_DIR/utexo-bridge-enclave.eif" ] && [ "${CLI:-}" = "$RELEASE_DIR/utexo-bridge-parent-cli" ] \
      && [ "$PCR_FILE" = "$RELEASE_DIR/PCR.json" ] && [ "$IMAGE_ENV" = "$RELEASE_DIR/IMAGE-ENV.json" ] \
      && [[ -z "${EVM_RPC_TLS_CA_DER_FILE:-}" || "$EVM_RPC_TLS_CA_DER_FILE" == "$RELEASE_DIR/evm-rpc-ca.der" ]] \
      && [[ -z "${EVM_RPC_PATH_FILE:-}" || "$EVM_RPC_PATH_FILE" == "$RELEASE_DIR/evm-rpc-path" ]] || {
      echo "CID $CID runs only the files of a release that deploy-host.sh installed: run deploy-host.sh again" >&2
      exit 1
    }
    # Hold a host-wide lock so only one run-enclave runs at a time (anti-race).
    # `nitro-cli` children are spawned with fd 9 closed (9>&-) so an occasionally
    # orphaned/lingering run-enclave can never keep holding the lock and deadlock
    # the next CID; the lock is released the moment this shell exits.
    exec 9>"$LOCK"
    flock -w 180 9 || { echo "could not acquire enclave start lock for CID $CID" >&2; exit 1; }
    # A proxy can stop during the wait. Check the proxies before a stale enclave
    # stops, and again before each launch attempt.
    require_proxies || exit 1
    # DEBUG-MODE: ENCLAVE_DEBUG_MODE=1 (unit env) -> run with --debug-mode so
    # `nitro-cli console` can attach. This zeroes PCR0/1/2, so attestation is
    # insecure. Never enable it on a production host.
    DEBUG_ARG=()
    [ "${ENCLAVE_DEBUG_MODE:-0}" = "1" ] && DEBUG_ARG=(--debug-mode)
    # Clear a stale instance of THIS enclave so the CPU pool is free (anti-E39).
    terminate || exit 1
    # Refuse with one clear message, not five failed attempts, when the free
    # hugepages cannot hold this enclave. A stopped enclave frees its pages.
    free=0
    for _ in 1 2 3 4 5; do
      free="$(pages_mib free_hugepages)"
      [ "$free" -ge "$MEM" ] && break
      sleep 1
    done
    if [ "$free" -lt "$MEM" ]; then
      echo "only $free MiB of hugepages are free in $PAGES_DIR, and CID $CID needs $MEM MiB" >&2
      exit 1
    fi
    for attempt in 1 2 3 4 5; do
      require_proxies || exit 1
      if nitro-cli run-enclave \
        --eif-path "$EIF" --cpu-count "$CPU" --memory "$MEM" \
        --enclave-cid "$CID" --enclave-name "$NAME" "${DEBUG_ARG[@]}" 9>&-; then
        exec 9>&-
        set_endpoints && verify_launch && exit 0
        echo "set-endpoints or launch check CID $CID failed; terminating the enclave" >&2
        terminate
        exit 1
      fi
      echo "run-enclave CID $CID attempt $attempt failed; cleaning up and retrying" >&2
      terminate || exit 1
      sleep 3
    done
    echo "run-enclave CID $CID failed after retries" >&2
    exit 1
    ;;
  describe)
    select_enclave json
    ;;
  stop)
    terminate
    ;;
  *)
    echo "usage: utexo-enclave-ctl.sh start|check|describe|stop <cid>" >&2
    exit 2
    ;;
esac
EOF
# stage records the temporary file immediately before its destination.
STAGED_ENCLAVE_CTL="${STAGED[-2]}"

# parent launcher wrapper.
stage 0755 "$CONTROL_DIR/utexo-parent-ctl.sh" <<'EOF'
#!/usr/bin/env bash
# Launch the parent gRPC adapter in the cluster dir, used by utexo-parent@.service.
# The parent binary reads its settings (GRPC_*, SIGNED_RESPONSE_*, HEALTH_*,
# USE_VSOCK, ENCLAVE_VSOCK_*, HEADER_*) from the per-CID EnvironmentFile. A
# setting that the file omits takes its default.
set -uo pipefail

CID="${1:?usage: utexo-parent-ctl.sh <cid>}"
[[ "$CID" =~ ^[1-9][0-9]{0,9}$ ]] || { echo "invalid enclave CID: $CID" >&2; exit 2; }
: "${RELEASE_DIR:?RELEASE_DIR env required (set in /etc/utexo/parent-<cid>.env)}"
# The parent runs only the release of its enclave: a directory of this CID that
# deploy-host.sh installed, which the enclave env names too. A deploy that
# stopped between the two env files leaves them on different releases.
[[ "$RELEASE_DIR" =~ ^/usr/local/lib/utexo/$CID/release-[A-Za-z0-9.-]+$ ]] \
  && grep -qxF "RELEASE_DIR=$RELEASE_DIR" "/etc/utexo/enclave-$CID.env" || {
  echo "the env files of CID $CID name different releases: run deploy-host.sh again" >&2
  exit 1
}
cd "${CLUSTER_DIR:?CLUSTER_DIR env required (set in /etc/utexo/parent-<cid>.env)}" || exit 1
exec "$RELEASE_DIR/utexo-bridge-parent"
EOF

# Install only this instance. An explicit instance unit takes precedence over
# a template, including a template used by a peer that has not been migrated.
stage 0644 "/etc/systemd/system/utexo-enclave@$ENCLAVE_CID.service" <<'EOF'
[Unit]
Description=UTEXO Nitro enclave (CID %i)
# Enclaves need the allocator (CPU/memory pool) up first.
After=nitro-enclaves-allocator.service
Requires=nitro-enclaves-allocator.service
# Only utexo.slice can open a vsock socket. The proxies take their vsock ports
# before the enclave starts.
Wants=utexo-vsock-guard.service
After=utexo-vsock-guard.service vsock-proxy-evmrpc.service vsock-proxy-kms.service

[Service]
Type=oneshot
RemainAfterExit=yes
User=utexo
Slice=utexo.slice
# Refuse to start while the vsock guard does not run.
ExecStartPre=+/usr/local/lib/utexo/vsock-guard check
# Allow for the serialized start lock (flock -w 180), run-enclave retries,
# 60 s for the endpoint set and 50 s for the launch check.
TimeoutStartSec=390
# The deploy-written env file gives the release (EIF, CLI and manifests), the
# cpu/memory, and the EVM RPC CA and private RPC path file. The EVM RPC host and
# port come from host-prep-evmrpc.sh.
EnvironmentFile=/etc/utexo/enclave-%i.env
EnvironmentFile=-/etc/nitro_enclaves/vsock-proxy-evmrpc.env
ExecStart=/usr/local/lib/utexo/%i/utexo-enclave-ctl.sh start %i
# Also runs after a failed or timed-out start, so no enclave stays up.
ExecStopPost=/usr/local/lib/utexo/%i/utexo-enclave-ctl.sh stop %i
# /run/utexo holds the start lock of all enclave units until reboot.
RuntimeDirectory=utexo
RuntimeDirectoryMode=0700
RuntimeDirectoryPreserve=yes
# nitro-cli writes its sockets and its log.
ReadWritePaths=/run/nitro_enclaves -/var/log/nitro_enclaves
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
RestrictAddressFamilies=AF_UNIX AF_VSOCK

[Install]
WantedBy=multi-user.target
EOF

stage 0644 "/etc/systemd/system/utexo-parent@$ENCLAVE_CID.service" <<'EOF'
[Unit]
Description=UTEXO parent gRPC adapter (CID %i)
# Parent talks to its enclave over vsock, so the enclave must be up first.
After=utexo-enclave@%i.service
Requires=utexo-enclave@%i.service
# Only utexo.slice can open a vsock socket.
Wants=utexo-vsock-guard.service
After=utexo-vsock-guard.service

[Service]
Type=simple
User=utexo
Slice=utexo.slice
# Refuse to start while the vsock guard does not run.
ExecStartPre=+/usr/local/lib/utexo/vsock-guard check
# deploy-host.sh writes the per-CID env (RELEASE_DIR, CLUSTER_DIR, GRPC_*,
# HEALTH_*, USE_VSOCK, ENCLAVE_VSOCK_*, HEADER_ELECTRUM_URL) on each run. It sets
# no GRPC_MAX_CONCURRENT, GRPC_MAX_CONCURRENT_PER_CONN or SIGNED_RESPONSE_*, so
# the parent uses their defaults.
EnvironmentFile=/etc/utexo/parent-%i.env
ExecStart=/usr/local/lib/utexo/%i/utexo-parent-ctl.sh %i
Restart=on-failure
RestartSec=2
MemoryMax=1G
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_VSOCK

[Install]
WantedBy=multi-user.target
EOF

# --- 5. switch the units to the release and start them ---------------------
# The installed controller can select by name alone. Check the mapping before
# asking that unit to stop. Use the staged controller until activate installs it.
describe_target(){ runuser -u utexo -- "$1" describe "$ENCLAVE_CID" 8<&-; }
as_unit python3 -c 'import os; os.close(os.open("/dev/nitro_enclaves", os.O_RDWR))' || {
  log "FATAL: utexo cannot open /dev/nitro_enclaves for reading and writing"
  exit 1
}
describe_target "$STAGED_ENCLAVE_CTL" > /dev/null || {
  log "FATAL: cannot identify the enclave for CID $ENCLAVE_CID before the stop"
  exit 1
}
# Stopping this CID releases its CPUs. The other enclaves keep theirs.
runuser -u utexo -- nitro-cli describe-enclaves 8<&- | python3 -I -c '
import json, pathlib, sys
def cpu_count(path):
    cpus = set()
    for item in pathlib.Path(path).read_text().replace(",", " ").split():
        first, _, last = item.partition("-")
        cpus.update(range(int(first), int(last or first) + 1))
    return len(cpus)
requested, cid = map(int, sys.argv[1:])
pool = cpu_count("/sys/module/nitro_enclaves/parameters/ne_cpus")
siblings = cpu_count("/sys/devices/system/cpu/cpu0/topology/thread_siblings_list")
peers = [e["NumberOfCPUs"] for e in json.load(sys.stdin) if e["EnclaveCID"] != cid]
if not all(type(n) is int and n > 0 for n in peers):
    sys.exit("Cannot read peer CPU counts from Nitro inventory")
if not siblings or requested % siblings or requested > pool - sum(peers):
    sys.exit(f"ENCLAVE_CPU_COUNT must use whole cores ({siblings} vCPUs per core) and fit the {pool - sum(peers)} vCPUs available for this CID")' "$ENCLAVE_CPU_COUNT" "$ENCLAVE_CID"
# A proxy can stop while the artifacts download. Check the proxies again just
# before the running enclave stops and loses its keys.
require_proxies || exit 1
# Stop only the selected unit instances.
for CID in "${CIDS[@]}"; do
  systemctl stop "utexo-parent@$CID" "utexo-enclave@$CID" 2>/dev/null || true
  # Switch only stopped units: a failed stop can leave one running.
  for unit in "utexo-parent@$CID" "utexo-enclave@$CID"; do
    state="$(systemctl show -P ActiveState "$unit" 2>/dev/null)" || state=
    case "$state" in
      inactive|failed) ;;
      *) log "FATAL: $unit is ${state:-in an unknown state} after the stop. Its files stay as they were"; exit 1 ;;
    esac
  done
done
# A stopped unit can leave its enclave running. Switch only after Nitro confirms
# that both its name and its CID are absent.
describe_target "$STAGED_ENCLAVE_CTL" > "$DESC_JSON" && grep -qxF null "$DESC_JSON" || {
  log "FATAL: the enclave of CID $ENCLAVE_CID still runs after the stop, or nitro-cli cannot identify the enclave. The files of the units stay as they were"
  exit 1
}
# A wrapper refuses an env file of another release. So activate renames the env
# files first, then the wrappers, then the units.
activate
systemctl daemon-reload
# An unmanaged process holding this CID's port must be stopped by its operator.
# A name-based kill would also interrupt parents serving other enclaves.
sleep 2

# A unit fails when its enclave fails the launch check. Stop only this deployment.
failed=()
for CID in "${CIDS[@]}"; do
  systemctl enable "utexo-enclave@$CID" "utexo-parent@$CID" >/dev/null 2>&1 || true
  systemctl restart "utexo-enclave@$CID" || failed+=("$CID")
  sleep 2
done
if [ "${#failed[@]}" -gt 0 ]; then
  for CID in "${CIDS[@]}"; do
    systemctl stop "utexo-enclave@$CID" 2>/dev/null || true
  done
  log "enclave start or launch check failed on CID ${failed[*]}; selected enclave stopped, no parent started"
  exit 1
fi

# --- 6. verify only the selected CID ---------------------------------------
# Peers can run another image or role. Never apply this release's PCR to them.
describe_target "$CONTROL_DIR/utexo-enclave-ctl.sh" > "$DESC_JSON" || {
  log "FATAL: nitro-cli could not identify the enclave for CID $ENCLAVE_CID after the start"
  exit 1
}
python3 - "$MAN_PCR" "$ENCLAVE_DEBUG_MODE" "$ENCLAVE_CID" "$DESC_JSON" <<'PYVERIFY'
import json, sys
man, debug, cid = sys.argv[1], sys.argv[2] == "1", int(sys.argv[3])
selected = json.load(open(sys.argv[4]))
if selected is None or selected.get("State") != "RUNNING":
    sys.exit(f"expected exactly one RUNNING enclave for CID {cid}")
measurements = selected.get("Measurements")
if not debug and (not isinstance(measurements, dict) or measurements.get("PCR0") != man):
    sys.exit(f"runtime PCR0 mismatch on CID {cid}")
if debug:
    print(f"OK: CID {cid} RUNNING (debug mode; PCR verification skipped)")
else:
    print(f"OK: CID {cid} RUNNING with matching PCR0")
PYVERIFY

# --- 7. start the selected parent via systemd -------------------------------
parent_unit="utexo-parent@$ENCLAVE_CID"
systemctl restart "$parent_unit"
sleep 4
# Readiness waits for init/clone. Both TCP listeners must already belong to
# the Parent process that systemd runs for this CID.
grpc="${PORT[$ENCLAVE_CID]}"
health="${HPORT[$ENCLAVE_CID]}"
parent_owns_listeners() {
  python3 -I - "$@" <<'PYLISTEN'
import os
import sys
from pathlib import Path

proc = Path("/proc") / sys.argv[1]
ports = set(map(int, sys.argv[2:]))
owned = set()
for fd in (proc / "fd").iterdir():
    try:
        owned.add(os.readlink(fd))
    except FileNotFoundError:
        pass  # The Parent may close an unrelated descriptor during the check.

found = set()
for family in ("tcp", "tcp6"):
    try:
        rows = (proc / "net" / family).read_text().splitlines()[1:]
    except FileNotFoundError:
        if family == "tcp6":  # The kernel may have IPv6 disabled.
            continue
        raise
    for row in rows:
        fields = row.split()
        port = int(fields[1].rsplit(":", 1)[1], 16)
        if fields[3] == "0A" and port in ports:  # TCP_LISTEN
            if f"socket:[{fields[9]}]" not in owned:
                sys.exit(1)
            found.add(port)
sys.exit(0 if found == ports else 1)
PYLISTEN
}
pid=$(systemctl show -P MainPID "$parent_unit")
if ! systemctl is-active --quiet "$parent_unit" || ! [[ "$pid" =~ ^[1-9][0-9]*$ ]] ||
   ! parent_owns_listeners "$pid" "$grpc" "$health" ||
   [[ "$(systemctl show -P MainPID "$parent_unit")" != "$pid" ]]; then
  log "FATAL: $parent_unit must be active and listen on TCP ports $grpc and $health"
  exit 1
fi
log "$parent_unit listens on TCP ports $grpc and $health"

# The units run the new release: the older releases of this CID go.
for old in "$CONTROL_DIR"/release-*; do
  [ "$old" = "$REL" ] || rm -rf -- "$old"
done
log "deploy OK (git_sha $GIT_SHA, CID $ENCLAVE_CID) — run init/clone to bootstrap identity"
log "verify-identity.sh needs CIDS=$ENCLAVE_CID, CLUSTER_DIR=$DIR, ENCLAVE_ENV=/etc/utexo/enclave-$ENCLAVE_CID.env, approved EVM/endpoint pins and Mint account xpubs/fingerprint; follow docs/role-rollout.md before routing traffic"
