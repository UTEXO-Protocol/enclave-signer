#!/bin/sh
# Wait until a vsock proxy listens on the vsock port that the enclave uses for it.
# Usage: vsock-listen-wait <unit name without .service> <main PID of the unit>
# Exits 1 for a unit with no known port, or when the process does not listen on
# that port in time.
set -u
# The endpoint proxy units use these fixed host ports. tee-deploy-guide
# (03-host-bootstrap/tls-endpoints.py) gives its vsock-proxy-electrs this wait too.
case "$1" in
  vsock-proxy-electrs) port=8001 ;;
  vsock-proxy-evmrpc) port=8002 ;;
  vsock-proxy-kms) port=8003 ;;
  *) echo "vsock-listen-wait: $1 has no known vsock port" >&2; exit 1 ;;
esac
for try in $(seq 100); do
  # Inspect the local endpoint and PID on the same row of a complete dump.
  if rows=$(ss -H -n -l --vsock -p); then
    printf '%s\n' "$rows" | awk -v port="$port" -v pid="\",pid=$2,fd=" '
      $2 == "LISTEN" && $5 ~ (":" port "$") && index($0, pid) { found = 1 }
      END { exit !found }' && exit 0
  fi
  sleep 0.1
done
echo "$1 does not listen on vsock port $port" >&2
exit 1
