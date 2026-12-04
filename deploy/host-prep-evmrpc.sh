#!/usr/bin/env bash
# Host-prep for the enclave evm-rpc egress path (run as root, e.g. via SSM).
#
# Stands up, idempotently and reboot-safe, the host side of the in-enclave EVM
# FundsIn verification:
#
#   enclave https://<EVM_RPC_HOST> via 127.0.0.1:<EVM_RPC_TLS_PORT> (TLS ends in the enclave)
#     -> in-enclave vsock forwarder -> vsock port 8002
#     -> [this host] vsock-proxy-evmrpc.service  (raw Vsock<->TCP, ciphertext)
#     -> <EVM_RPC_HOST>:<EVM_RPC_TLS_PORT>
#
# utexo-enclave@.service reads the same env file and passes the host and port
# to the enclave at launch.
#
# Usage (root):
#   EVM_RPC_HOST=<rpc host> [EVM_RPC_TLS_PORT=443] [EVM_RPC_PATH_FILE=<file with /v2/<key>>] \
#     bash host-prep-evmrpc.sh
set -euo pipefail

HOST="${EVM_RPC_HOST:?EVM_RPC_HOST required (the host name the enclave gets at launch)}"
PORT="${EVM_RPC_TLS_PORT:-443}"

log(){ echo "[host-prep-evmrpc $(date -u +%H:%M:%S)] $*"; }

# The enclave applies the same rules at launch.
if [ "${#HOST}" -gt 253 ] || ! [[ "$HOST" =~ ^[A-Za-z0-9-]([A-Za-z0-9.-]*[A-Za-z0-9-])?$ ]]; then
  log "ERROR: EVM_RPC_HOST is not a host name"; exit 1
fi
if ! [[ "$PORT" =~ ^[0-9]+$ ]] || [ "$PORT" -lt 1 ] || [ "$PORT" -gt 65535 ]; then
  log "ERROR: EVM_RPC_TLS_PORT is not 1-65535"; exit 1
fi

# --- 0. self-test: eth_chainId direct to the pinned endpoint, before installing ---
# A provider with a private path serves JSON-RPC only there; the path is a secret, so it is not logged.
RPC_PATH=/
if [ -n "${EVM_RPC_PATH_FILE:-}" ]; then
  RPC_PATH=$(tr -d '\r\n' < "$EVM_RPC_PATH_FILE") || { log "ERROR: cannot read EVM_RPC_PATH_FILE"; exit 1; }
  [[ "$RPC_PATH" =~ ^/[A-Za-z0-9._~%/-]*$ ]] || { log "ERROR: EVM_RPC_PATH_FILE must hold a URL path that starts with /"; exit 1; }
fi
log "self-test: eth_chainId via https://${HOST}:${PORT}"
# curl reads the URL from stdin, so the path stays out of the process list.
RESP=$(printf 'url = "https://%s:%s%s"\n' "$HOST" "$PORT" "$RPC_PATH" | curl -s --max-time 10 --config - \
  -H 'content-type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}') || RESP=""
CHAIN=$(printf '%s' "$RESP" | jq -r '.result // empty' 2>/dev/null) || CHAIN=""
[ "$CHAIN" = "0xa4b1" ] || { log "ERROR: chainId != 0xa4b1 (Arbitrum One 42161), wrong EVM_RPC_HOST or EVM_RPC_PATH_FILE?"; exit 1; }
log "OK: EVM_RPC_HOST reachable (chain 42161)"

# --- 1. vsock-proxy environment + allowlist ---------------------------------
install -d /etc/nitro_enclaves
log "writing /etc/nitro_enclaves/vsock-proxy-evmrpc.env"
cat > /etc/nitro_enclaves/vsock-proxy-evmrpc.env <<ENV
EVM_RPC_HOST=${HOST}
EVM_RPC_TLS_PORT=${PORT}
ENV
log "writing /etc/nitro_enclaves/vsock-proxy-evmrpc.yaml"
cat > /etc/nitro_enclaves/vsock-proxy-evmrpc.yaml <<YAML
allowlist:
- {address: ${HOST}, port: ${PORT}}
YAML
# The proxy reads the allowlist as a dynamic user (deploy/host-prep-vsock.sh).
chmod 0644 /etc/nitro_enclaves/vsock-proxy-evmrpc.yaml

# --- 2. systemd unit ---------------------------------------------------------
log "writing /etc/systemd/system/vsock-proxy-evmrpc.service"
cat > /etc/systemd/system/vsock-proxy-evmrpc.service <<'UNIT'
[Unit]
Description=vsock-proxy for enclave EVM RPC (evm-rpc FundsIn verify: vsock 8002 -> EVM_RPC_HOST:EVM_RPC_TLS_PORT)
After=network-online.target nitro-enclaves-allocator.service
Wants=network-online.target

[Service]
Type=simple
EnvironmentFile=/etc/nitro_enclaves/vsock-proxy-evmrpc.env
ExecStart=/usr/bin/vsock-proxy 8002 ${EVM_RPC_HOST} ${EVM_RPC_TLS_PORT} --config /etc/nitro_enclaves/vsock-proxy-evmrpc.yaml
Restart=always
RestartSec=2

[Install]
WantedBy=multi-user.target
UNIT

systemctl daemon-reload
systemctl enable --now vsock-proxy-evmrpc.service >/dev/null 2>&1 || true
systemctl restart vsock-proxy-evmrpc.service
sleep 1

# --- 3. status summary -------------------------------------------------------
systemctl --no-pager --lines=0 status vsock-proxy-evmrpc.service 2>/dev/null | grep -E 'Active:|Loaded:' || true
log "host-prep-evmrpc DONE"
