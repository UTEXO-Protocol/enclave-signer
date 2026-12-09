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
