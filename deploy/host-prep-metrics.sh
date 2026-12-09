#!/usr/bin/env bash
# Host-prep for enclave-host LIVENESS METRICS (run as root, e.g. via SSM).
#
# host-prep-observability.sh ships journald logs; this script ships the
# "is it alive?" SIGNAL that drives alarms. A systemd
# timer runs a tiny reporter every 60s and publishes 3 custom CloudWatch metrics
# per CID (namespace `Utexo/EnclaveHost`, dims Host=<instance-id>, Cid=<16|18|20|24>):
#
#   EnclaveRunning     nitro-cli describe-enclaves has this CID in State=RUNNING   (1/0)
#   ParentListening    the parent gRPC port for this CID listens (1/0)
#   EnclaveResponsive  cli `get-keys` over vsock returns OK = enclave initialized  (1/0)
#                      + not wedged (catches "process up but empty" — a port check
#                      alone would miss this).
#
# All HOST-SIDE (describe-enclaves + a port check + a read-only get-keys over
# vsock straight to the enclave — does NOT touch the parent or the EIF). PCR0
# unchanged, no rebuild. Reboot-safe (systemd timer enabled). The reporter runs
# as utexo in utexo.slice, the only slice that can open a vsock socket
# (deploy/host-prep-vsock.sh).
#
# ── IAM (attach ONCE to the hosts' instance role) ──────────────
# Least-privilege policy `utexo-stage-enclave-metrics-put` (PutMetricData cannot
# be resource-scoped, so it is constrained by the metric namespace condition):
#   {
#     "Version": "2012-10-17",
#     "Statement": [{
#       "Sid": "EnclaveHostMetricsPut",
#       "Effect": "Allow",
#       "Action": "cloudwatch:PutMetricData",
#       "Resource": "*",
#       "Condition": { "StringEquals": { "cloudwatch:namespace": "Utexo/EnclaveHost" } }
#     }]
#   }
#
# Usage (root):  AWS_REGION=eu-central-1 bash host-prep-metrics.sh
set -euo pipefail

REGION="${AWS_REGION:-eu-central-1}"
NS="${METRIC_NAMESPACE:-Utexo/EnclaveHost}"
INTERVAL_SEC="${INTERVAL_SEC:-60}"
REPORTER=/usr/local/bin/utexo-enclave-metrics.sh

log(){ echo "[host-prep-metrics $(date -u +%H:%M:%S)] $*"; }

# --- 1. install the reporter script ----------------------------------------
log "writing $REPORTER"
cat > "$REPORTER" <<'REPORTER_EOF'
#!/usr/bin/env bash
# Emit enclave/parent liveness metrics to CloudWatch. Installed by
# deploy/host-prep-metrics.sh; run by utexo-enclave-metrics.timer as utexo in
# utexo.slice.
set -uo pipefail
REGION="${AWS_REGION:-eu-central-1}"
NS="${METRIC_NAMESPACE:-Utexo/EnclaveHost}"

# instance-id via IMDSv2 (dimension Host)
TOK=$(curl -sS -X PUT "http://169.254.169.254/latest/api/token" \
        -H "X-aws-ec2-metadata-token-ttl-seconds: 120" 2>/dev/null || true)
IID=$(curl -sS -H "X-aws-ec2-metadata-token: $TOK" \
        "http://169.254.169.254/latest/meta-data/instance-id" 2>/dev/null || true)
IID="${IID:-unknown}"

DESC=$(nitro-cli describe-enclaves 2>/dev/null || echo '[]')
SS=$(ss -ltnH 2>/dev/null || true)

METRICS=()
# Each pair names a supported CID and its parent gRPC port.
for cid_port in 16:50051 18:50052 20:50053 24:50055; do
  CID=${cid_port%:*}
  P=${cid_port#*:}
  RUN=$(printf '%s' "$DESC" | jq -r --argjson c "$CID" \
        'if any(.[]?; .EnclaveCID==$c and .State=="RUNNING") then 1 else 0 end' 2>/dev/null)
  [ "$RUN" = "1" ] || RUN=0

  if printf '%s' "$SS" | grep -qE ":${P}([^0-9]|$)"; then LIS=1; else LIS=0; fi

  # The root-owned CLI of the release that the enclave env of this CID names.
  CLI=$(sed -n 's/^CLI=//p' "/etc/utexo/enclave-${CID}.env" 2>/dev/null | tail -n 1) || CLI=
  RESP=0
  if [ "$RUN" = "1" ] && [ -n "$CLI" ] && [ -x "$CLI" ]; then
    if "$CLI" --addr "vsock://${CID}:5000" get-keys >/dev/null 2>&1; then RESP=1; fi
  fi

  D="Dimensions=[{Name=Host,Value=${IID}},{Name=Cid,Value=${CID}}]"
  METRICS+=( "MetricName=EnclaveRunning,${D},Value=${RUN},Unit=Count" )
  METRICS+=( "MetricName=ParentListening,${D},Value=${LIS},Unit=Count" )
  METRICS+=( "MetricName=EnclaveResponsive,${D},Value=${RESP},Unit=Count" )
done

# vsock-proxy liveness (egress: evm-rpc 8002). vsock ports are NOT
# TCP so `ss -ltn` can't see them — use systemctl. Dimension Proxy=evmrpc.
declare -A PROXY=([evmrpc]=vsock-proxy-evmrpc)
for PNAME in "${!PROXY[@]}"; do
  if systemctl is-active --quiet "${PROXY[$PNAME]}"; then UP=1; else UP=0; fi
  DP="Dimensions=[{Name=Host,Value=${IID}},{Name=Proxy,Value=${PNAME}}]"
  METRICS+=( "MetricName=VsockProxyUp,${DP},Value=${UP},Unit=Count" )
done

aws cloudwatch put-metric-data --namespace "$NS" --region "$REGION" \
  --metric-data "${METRICS[@]}"
REPORTER_EOF
chmod 755 "$REPORTER"

# --- 2. systemd service + timer --------------------------------------------
log "writing utexo-enclave-metrics.service + .timer (every ${INTERVAL_SEC}s)"
cat > /etc/systemd/system/utexo-enclave-metrics.service <<EOF
[Unit]
Description=Publish enclave/parent liveness metrics to CloudWatch (Utexo/EnclaveHost)
After=network-online.target nitro-enclaves-allocator.service utexo-vsock-guard.service
Wants=network-online.target utexo-vsock-guard.service

[Service]
Type=oneshot
# get-keys needs a vsock socket, which only utexo.slice can open.
User=utexo
Slice=utexo.slice
ExecStartPre=+/usr/local/lib/utexo/vsock-guard check
Environment=AWS_REGION=${REGION}
Environment=METRIC_NAMESPACE=${NS}
ExecStart=${REPORTER}
# nitro-cli writes its log.
ReadWritePaths=-/var/log/nitro_enclaves
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
# Without netlink, ss reads the TCP listeners from /proc/net.
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_VSOCK
EOF

cat > /etc/systemd/system/utexo-enclave-metrics.timer <<EOF
[Unit]
Description=Run utexo-enclave-metrics every ${INTERVAL_SEC}s

[Timer]
OnBootSec=${INTERVAL_SEC}
OnUnitActiveSec=${INTERVAL_SEC}
AccuracySec=5s

[Install]
WantedBy=timers.target
EOF

systemctl daemon-reload
systemctl enable --now utexo-enclave-metrics.timer >/dev/null 2>&1 || true

# --- 3. run once now + show what would be published ------------------------
# Run the unit, not the script: root outside utexo.slice cannot open a vsock socket.
log "running the reporter once (utexo-enclave-metrics.service)"
if systemctl start utexo-enclave-metrics.service; then
  log "put-metric-data OK"
else
  log "NOTE: reporter run failed (journalctl -u utexo-enclave-metrics.service) — if it is 'AccessDenied', attach utexo-stage-enclave-metrics-put to the instance role, then: systemctl start utexo-enclave-metrics.service"
fi

log "timer status:"
systemctl --no-pager --lines=0 status utexo-enclave-metrics.timer 2>/dev/null | grep -E 'Active:|Trigger:' || true
log "host-prep-metrics DONE — metrics -> namespace $NS (Host/Cid dims)"
