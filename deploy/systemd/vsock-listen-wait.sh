#!/bin/sh
# Wait until a vsock proxy listens on the vsock port that the enclave uses for it.
# Usage: vsock-listen-wait <unit name without .service> <main PID of the unit>
# Exits 1 for a unit with no known port, or when the process does not listen on
# that port in time.
set -u
# The vsock ports of deploy/host-prep-evmrpc.sh and deploy/host-prep-kms.sh.
case "$1" in
  vsock-proxy-evmrpc) port=8002 ;;
  vsock-proxy-kms) port=8003 ;;
  *) echo "vsock-listen-wait: $1 has no known vsock port" >&2; exit 1 ;;
esac
for try in $(seq 100); do
  # The port and the process must be on the same listener record.
  ss -H -l --vsock -p | awk -v port="$port" -v pid="pid=$2," '
    $0 ~ "(^|[ \t])[^ \t]*:" port "([ \t]|$)" && index($0, pid) { found = 1 }
    END { exit !found }' && exit 0
  sleep 0.1
done
echo "$1 does not listen on vsock port $port" >&2
exit 1
